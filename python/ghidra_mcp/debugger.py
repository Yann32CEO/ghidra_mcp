"""Owned native Linux debugger sessions using radare2's NUL-delimited pipe protocol.

These are live processes, independent of Ghidra program/database sessions. No caller
text is evaluated as an r2 command: commands below are fixed or use validated integers.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import re
import shutil
import signal
import sys
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from pathlib import Path
from uuid import uuid4

from .backend import BridgeError, private_dir

# How long a call on a stopped session waits for another call on the same session.
BUSY_WAIT_SECONDS = 10


def address_value(address: str) -> int:
    if not re.fullmatch(r"(?:ram:)?(?:0x)?[0-9a-fA-F]{1,16}", address):
        raise BridgeError("INVALID_ADDRESS", "Expected a literal hexadecimal process address")
    return int(address.removeprefix("ram:").removeprefix("0x"), 16)


def hex_bytes(value: str) -> bytes:
    if len(value) > 2 * 1024 * 1024 or not re.fullmatch(r"(?:[0-9a-fA-F]{2})*", value):
        raise BridgeError("INVALID_ARGUMENT", "stdin_hex must be even-length hex, at most 1 MiB")
    return bytes.fromhex(value)


def format_addresses(value):
    """Keep runtime pointers lossless for JSON clients with 53-bit numeric precision."""
    if isinstance(value, list):
        return [format_addresses(item) for item in value]
    if isinstance(value, dict):
        return {
            key: f"0x{item:x}"
            if key in ("addr", "addr_end", "baddr", "stopaddr", "inbp") and isinstance(item, int)
            else format_addresses(item)
            for key, item in value.items()
        }
    return value


def file_digest(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


@dataclass
class DebugSession:
    id: str
    process: asyncio.subprocess.Process
    directory: Path
    binary: Path
    launched_binary: Path
    digest: str
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    close_lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    state: str = "starting"
    pid: int | None = None
    stop: dict = field(default_factory=dict)
    diagnostic: bytes = b""
    stderr_task: asyncio.Task | None = None

    async def drain_stderr(self):
        while chunk := await self.process.stderr.read(4096):
            self.diagnostic = (self.diagnostic + chunk)[-16384:]

    def signal_inferior(self, signum: int) -> bool:
        # Verify the process is still traced by our debugger before signalling a PID.
        if self.pid and self.process.returncode is None:
            try:
                status = Path(f"/proc/{self.pid}/status").read_text()
                if re.search(rf"^TracerPid:\s+{self.process.pid}$", status, re.M):
                    os.kill(self.pid, signum)
                    return True
            except (FileNotFoundError, ProcessLookupError):
                pass
        return False

    async def exchange(self, command: str | None, timeout: float = 10) -> str:
        if self.process.returncode is not None:
            raise BridgeError("DEBUGGER_EXITED", self.diagnostic.decode(errors="replace")[-2000:])
        if command is not None:
            self.process.stdin.write(command.encode() + b"\n")
            await self.process.stdin.drain()
        reader = asyncio.create_task(self.process.stdout.readuntil(b"\0"))
        try:
            raw = await asyncio.wait_for(asyncio.shield(reader), timeout)
        except BaseException:
            # A timed-out/cancelled request must never leave a stale response on the pipe.
            reader.cancel()
            await asyncio.gather(reader, return_exceptions=True)
            await self.close()
            raise
        return raw[:-1].decode(errors="replace").strip()

    async def json(self, command: str):
        text = await self.exchange(command)
        try:
            return json.loads(text)
        except ValueError as exc:
            raise BridgeError(
                "DEBUGGER_PROTOCOL", f"Invalid response to {command}: {text[:200]}"
            ) from exc

    async def refresh(self) -> dict:
        self.stop = await self.json("dij")
        if self.stop.get("type") in ("exit-pid", "dead"):
            self.state = "exited"
        else:
            self.state = "stopped"
            self.pid = self.stop.get("pid")
        result = self.summary()
        if self.state == "stopped":
            result["breakpoints"] = format_addresses(await self.json("dbj"))
            result["registers"] = {
                key: f"0x{value:x}" for key, value in (await self.json("drj")).items()
            }
        return result

    def summary(self) -> dict:
        return {
            "debug_session_id": self.id,
            "backend": "radare2",
            "state_source": "live_process",
            "state": self.state,
            "pid": self.pid,
            "binary_path": str(self.binary),
            "launched_binary_path": str(self.launched_binary),
            "sha256": self.digest,
            "artifact_directory": str(self.directory),
            "stop": format_addresses(self.stop),
        }

    async def close(self):
        async with self.close_lock:
            await self._close()

    async def _close(self):
        self.state = "closed"
        self.signal_inferior(signal.SIGKILL)
        if self.process.returncode is None:
            try:
                # Let r2 consume the inferior's wait status and reap it before exiting.
                # This also queues behind a pending dc without competing for its reader.
                self.process.stdin.write(b"q!\n")
                await self.process.stdin.drain()
            except (BrokenPipeError, ConnectionResetError):
                pass
            try:
                await asyncio.wait_for(self.process.wait(), 2)
            except TimeoutError:
                try:
                    os.killpg(self.process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                await self.process.wait()
        # r2 may exit just before the kernel/adopting parent removes its inferior's
        # final /proc entry. Await that short transition rather than report early.
        if self.pid:
            for _ in range(100):
                if not Path(f"/proc/{self.pid}").exists():
                    break
                await asyncio.sleep(0.01)
        if self.stderr_task:
            self.stderr_task.cancel()
            await asyncio.gather(self.stderr_task, return_exceptions=True)
        self.state = "closed"


class DebuggerManager:
    def __init__(self, workspace: Path):
        self.workspace = workspace
        self.sessions: dict[str, DebugSession] = {}
        self.launch_lock = asyncio.Lock()

    def get(self, debug_session_id: str) -> DebugSession:
        session = self.sessions.get(debug_session_id)
        if session is None:
            raise BridgeError("DEBUG_SESSION_NOT_FOUND", debug_session_id)
        return session

    @asynccontextmanager
    async def stopped(self, debug_session_id: str) -> AsyncIterator[DebugSession]:
        """Hold the session lock for an operation that needs a stopped inferior.

        Calls on a stopped session queue behind each other (bounded by BUSY_WAIT_SECONDS)
        instead of failing; a running, exited or closed inferior is still refused at once.
        """
        session = self.get(debug_session_id)
        if session.state != "stopped":
            raise BridgeError("DEBUG_STATE", f"Requires a stopped process; state={session.state}")
        try:
            await asyncio.wait_for(session.lock.acquire(), BUSY_WAIT_SECONDS)
        except TimeoutError:
            raise BridgeError(
                "DEBUG_BUSY",
                f"Another call on this debugger session is still in progress; retry (state={session.state})",
            ) from None
        try:
            # The state can change while waiting (continue, exit or close ran first).
            if session.state != "stopped":
                raise BridgeError(
                    "DEBUG_STATE", f"Requires a stopped process; state={session.state}"
                )
            yield session
        finally:
            session.lock.release()

    async def launch(
        self,
        binary_path: str,
        stdin_hex: str = "",
        argv: list[str] | None = None,
        cwd: str | None = None,
    ) -> dict:
        async with self.launch_lock:
            return await self._launch(binary_path, stdin_hex, argv or [], cwd)

    async def _launch(self, binary_path: str, stdin_hex: str, argv: list[str], cwd: str | None):
        if not sys.platform.startswith("linux"):
            raise BridgeError("UNSUPPORTED_PLATFORM", "Native Linux debugging only")
        executable = shutil.which(os.environ.get("GHIDRA_MCP_RADARE2", "r2"))
        if not executable:
            raise BridgeError("DEBUGGER_NOT_FOUND", "Install radare2 or set GHIDRA_MCP_RADARE2")
        if len(self.sessions) >= 4:
            raise BridgeError("DEBUG_SESSION_LIMIT", "Close a debugger session first (limit 4)")
        binary = Path(binary_path).expanduser().resolve(strict=True)
        workdir = Path(cwd).expanduser().resolve(strict=True) if cwd else binary.parent
        if not binary.is_file() or not workdir.is_dir():
            raise BridgeError("INVALID_ARGUMENT", "Expected an ELF file and a working directory")
        with binary.open("rb") as stream:
            if stream.read(4) != b"\x7fELF":
                raise BridgeError(
                    "UNSUPPORTED_FORMAT", "This backend launches native Linux ELF files"
                )
        data = hex_bytes(stdin_hex)
        if len(argv) > 128 or any("\0" in arg or len(arg.encode()) > 65536 for arg in argv):
            raise BridgeError("INVALID_ARGUMENT", "At most 128 NUL-free arguments, 64 KiB each")
        directory = private_dir(self.workspace / f"debug-{uuid4().hex}")
        # Snapshot bytes to make even non-executable challenge downloads runnable.
        launched = directory / "target.bin"
        await asyncio.to_thread(shutil.copyfile, binary, launched)
        launched.chmod(0o700)
        digest = await asyncio.to_thread(file_digest, launched)
        for path in (directory, workdir):
            if any(c in str(path) for c in "\n\r") or str(path).startswith("!"):
                raise BridgeError("INVALID_ARGUMENT", "Paths cannot contain line breaks")
        for name, content in (("stdin.bin", data), ("stdout.bin", b""), ("stderr.bin", b"")):
            path = directory / name
            path.touch(mode=0o600)
            path.write_bytes(content)
        profile = directory / "launch.rr2"
        lines = [
            f"program={launched}",
            f"chdir={workdir}",
            "aslr=yes",
            f"stdin={directory / 'stdin.bin'}",
            f"stdout={directory / 'stdout.bin'}",
            f"stderr={directory / 'stderr.bin'}",
        ]
        lines.extend(f"arg{i}=:" + arg.encode().hex() for i, arg in enumerate(argv, 1))
        profile.touch(mode=0o600)
        profile.write_text("\n".join(lines) + "\n")
        process = await asyncio.create_subprocess_exec(
            executable,
            "-N",
            "-q0",
            "-d",
            "-e",
            "scr.color=0",
            "-e",
            "scr.interactive=false",
            "-r",
            str(profile),
            str(launched),
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            start_new_session=True,
            limit=4 * 1024 * 1024,
        )
        session = DebugSession(
            str(uuid4()),
            process,
            directory,
            binary,
            launched,
            digest,
        )
        session.stderr_task = asyncio.create_task(session.drain_stderr())
        try:
            await session.exchange(None, 15)
            result = await session.refresh()
            if not session.pid or session.pid <= 0:
                raise BridgeError(
                    "DEBUG_LAUNCH_FAILED", session.diagnostic.decode(errors="replace")
                )
            self.sessions[session.id] = session
            return result
        except BaseException:
            await session.close()
            raise

    async def list_sessions(self) -> dict:
        return {"sessions": [session.summary() for session in self.sessions.values()]}

    async def status(self, debug_session_id: str) -> dict:
        session = self.get(debug_session_id)
        if session.lock.locked() or session.state in ("running", "closed"):
            return session.summary()
        async with session.lock:
            return await session.refresh()

    async def set_breakpoint(
        self, debug_session_id: str, address: str, kind: str = "hardware"
    ) -> dict:
        value = address_value(address)
        if kind not in ("hardware", "software"):
            raise BridgeError("INVALID_ARGUMENT", "kind must be hardware or software")
        async with self.stopped(debug_session_id) as session:
            existing = await session.json("dbj")
            if any(bp["addr"] == value for bp in existing):
                raise BridgeError("BREAKPOINT_EXISTS", f"0x{value:x}")
            mappings = await session.json("dmj")
            if not any(
                m["addr"] <= value < m["addr_end"] and "x" in m.get("perm", "") for m in mappings
            ):
                raise BridgeError("INVALID_BREAKPOINT_ADDRESS", "Address is not executable memory")
            if kind == "hardware" and sum(bool(bp.get("hw")) for bp in existing) >= 4:
                raise BridgeError(
                    "HARDWARE_BREAKPOINT_LIMIT", "At most four hardware execution breakpoints"
                )
            await session.exchange(f"{'dbH' if kind == 'hardware' else 'db'} 0x{value:x}")
            breakpoints = await session.json("dbj")
            bp = next((bp for bp in breakpoints if bp["addr"] == value), None)
            if not bp or bool(bp.get("hw")) != (kind == "hardware"):
                raise BridgeError("BREAKPOINT_FAILED", "Requested breakpoint was not installed")
            return {
                "debug_session_id": session.id,
                "breakpoint": format_addresses(bp),
                "note": "Hardware slots are limited; insertion can also fail on resume.",
            }

    async def remove_breakpoint(self, debug_session_id: str, address: str) -> dict:
        value = address_value(address)
        async with self.stopped(debug_session_id) as session:
            if not any(bp["addr"] == value for bp in await session.json("dbj")):
                raise BridgeError("BREAKPOINT_NOT_FOUND", f"0x{value:x}")
            await session.exchange(f"db- 0x{value:x}")
            if any(bp["addr"] == value for bp in await session.json("dbj")):
                raise BridgeError("BREAKPOINT_FAILED", "Breakpoint removal failed")
            return {"removed": True, "address": f"0x{value:x}"}

    async def resume(
        self, debug_session_id: str, timeout_seconds: int = 10, steps: int = 0
    ) -> dict:
        if not 1 <= timeout_seconds <= 30 or not 0 <= steps <= 100:
            raise BridgeError("INVALID_ARGUMENT", "Timeout 1..30 seconds; steps 0..100")
        async with self.stopped(debug_session_id) as session:
            session.state = "running"
            # exchange has its own larger transport deadline; timeout interrupts the inferior.
            pending = asyncio.create_task(
                session.exchange(f"ds {steps}" if steps else "dc", timeout_seconds + 7)
            )
            timed_out = False
            try:
                try:
                    await asyncio.wait_for(asyncio.shield(pending), timeout_seconds)
                except TimeoutError:
                    timed_out = True
                    session.signal_inferior(signal.SIGINT)
                    await asyncio.wait_for(asyncio.shield(pending), 5)
                result = await session.refresh()
                result["interrupted_on_timeout"] = timed_out
                return result
            except BaseException:
                pending.cancel()
                await asyncio.gather(pending, return_exceptions=True)
                await session.close()
                raise

    async def interrupt(self, debug_session_id: str) -> dict:
        session = self.get(debug_session_id)
        sent = session.state == "running" and session.signal_inferior(signal.SIGINT)
        return {
            "debug_session_id": session.id,
            "interrupt_sent": bool(sent),
            "state": session.state,
            "note": "Poll debug_status for the resulting stop.",
        }

    async def registers(self, debug_session_id: str) -> dict:
        async with self.stopped(debug_session_id) as session:
            return {
                "debug_session_id": session.id,
                "registers": {
                    key: f"0x{value:x}" for key, value in (await session.json("drj")).items()
                },
            }

    async def memory_map(self, debug_session_id: str) -> dict:
        async with self.stopped(debug_session_id) as session:
            return {
                "debug_session_id": session.id,
                "mappings": format_addresses(await session.json("dmj")),
            }

    async def read_memory(self, debug_session_id: str, address: str, length: int = 64) -> dict:
        value = address_value(address)
        if not 1 <= length <= 65536:
            raise BridgeError("INVALID_ARGUMENT", "length must be 1..65536")
        async with self.stopped(debug_session_id) as session:
            maps = await session.json("dmj")
            mapping = next(
                (
                    m
                    for m in maps
                    if m["addr"] <= value < m["addr_end"] and "r" in m.get("perm", "")
                ),
                None,
            )
            if not mapping:
                raise BridgeError("UNREADABLE_MEMORY", f"No readable mapping at 0x{value:x}")
            size = min(length, mapping["addr_end"] - value)
            content = await session.json(f"pxj {size} @ 0x{value:x}")
            if not isinstance(content, list) or len(content) != size:
                raise BridgeError("MEMORY_READ_FAILED", "Debugger returned an incomplete read")
            return {
                "debug_session_id": session.id,
                "address": f"0x{value:x}",
                "hex": bytes(content).hex(),
                "bytes_read": size,
                "partial": size < length,
                "state_source": "live_process",
            }

    @staticmethod
    def _guarded_bytes(value: str, label: str, max_bytes: int = 4096) -> bytes:
        if (
            not isinstance(value, str)
            or not value
            or len(value) % 2
            or len(value) > max_bytes * 2
            or not re.fullmatch(r"[0-9a-fA-F]+", value)
        ):
            raise BridgeError(
                "INVALID_ARGUMENT", f"{label} must be non-empty even-length hex, at most {max_bytes} bytes"
            )
        return bytes.fromhex(value)

    async def write_memory(
        self, debug_session_id: str, address: str, expected_hex: str, patch_hex: str
    ) -> dict:
        value = address_value(address)
        expected = self._guarded_bytes(expected_hex, "expected_hex")
        replacement = self._guarded_bytes(patch_hex, "patch_hex")
        if len(expected) != len(replacement):
            raise BridgeError("INVALID_ARGUMENT", "expected_hex and patch_hex must have the same length")
        if value + len(expected) > 1 << 64:
            raise BridgeError("INVALID_ADDRESS", "Patch crosses the process address-space boundary")
        async with self.stopped(debug_session_id) as session:
            maps = await session.json("dmj")
            mapping = next(
                (
                    m
                    for m in maps
                    if m["addr"] <= value
                    and value + len(expected) <= m["addr_end"]
                    and "w" in m.get("perm", "")
                ),
                None,
            )
            if not mapping:
                raise BridgeError("UNWRITABLE_MEMORY", f"No writable mapping covers 0x{value:x}")
            before = await session.json(f"pxj {len(expected)} @ 0x{value:x}")
            if not isinstance(before, list) or len(before) != len(expected):
                raise BridgeError("MEMORY_READ_FAILED", "Debugger returned an incomplete pre-patch read")
            before_bytes = bytes(before)
            if before_bytes != expected:
                raise BridgeError("MEMORY_PATCH_CONFLICT", "Expected bytes do not match current process memory")
            await session.exchange(f"wx {replacement.hex()} @ 0x{value:x}")
            after = await session.json(f"pxj {len(replacement)} @ 0x{value:x}")
            if not isinstance(after, list) or bytes(after) != replacement:
                raise BridgeError("MEMORY_PATCH_FAILED", "Written process bytes did not verify")
            return {
                "debug_session_id": session.id,
                "address": f"0x{value:x}",
                "before_hex": before_bytes.hex(),
                "after_hex": replacement.hex(),
                "bytes_written": len(replacement),
                "state_source": "live_process",
            }

    @staticmethod
    def _register_value(value, label: str) -> int:
        if isinstance(value, bool):
            raise BridgeError("INVALID_ARGUMENT", f"{label} must be hexadecimal")
        if isinstance(value, int):
            return value
        if not isinstance(value, str) or not re.fullmatch(r"(?:0x)?[0-9a-fA-F]{1,32}", value):
            raise BridgeError("INVALID_ARGUMENT", f"{label} must be hexadecimal (up to 128 bits)")
        return int(value.removeprefix("0x"), 16)

    async def write_register(
        self,
        debug_session_id: str,
        register: str,
        expected_value_hex: str,
        value_hex: str,
    ) -> dict:
        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,31}", register):
            raise BridgeError("INVALID_ARGUMENT", "register must be a simple register name")
        expected = self._register_value(expected_value_hex, "expected_value_hex")
        replacement = self._register_value(value_hex, "value_hex")
        async with self.stopped(debug_session_id) as session:
            registers = await session.json("drj")
            actual_name = next((name for name in registers if name.casefold() == register.casefold()), None)
            if actual_name is None:
                raise BridgeError("REGISTER_NOT_FOUND", f"Register {register} is not available")
            current = self._register_value(registers[actual_name], "current register value")
            if current != expected:
                raise BridgeError("REGISTER_CONFLICT", "Expected register value does not match current state")
            await session.exchange(f"dr {actual_name}=0x{replacement:x}")
            updated = await session.json("drj")
            result = self._register_value(updated.get(actual_name), "updated register value")
            if result != replacement:
                raise BridgeError("REGISTER_WRITE_FAILED", "Written register value did not verify")
            return {
                "debug_session_id": session.id,
                "register": actual_name,
                "before_value": f"0x{current:x}",
                "after_value": f"0x{result:x}",
                "state_source": "live_process",
            }

    async def read_output(
        self, debug_session_id: str, stream: str = "stdout", offset: int = 0, length: int = 4096
    ) -> dict:
        if stream not in ("stdout", "stderr") or offset < 0 or not 1 <= length <= 65536:
            raise BridgeError("INVALID_ARGUMENT", "Invalid stream, offset or length")
        session = self.get(debug_session_id)
        path = session.directory / f"{stream}.bin"
        with path.open("rb") as file:
            file.seek(offset)
            content = file.read(length)
            size = os.fstat(file.fileno()).st_size
        return {
            "debug_session_id": session.id,
            "stream": stream,
            "offset": offset,
            "hex": content.hex(),
            "text": content.decode(errors="replace"),
            "next_offset": offset + len(content),
            "available_bytes": size,
            "truncated": offset + len(content) < size,
        }

    async def close_session(self, debug_session_id: str) -> dict:
        session = self.get(debug_session_id)
        # Closing is allowed while continue holds the lock, and unblocks that request.
        await session.close()
        self.sessions.pop(debug_session_id, None)
        return {"debug_session_id": session.id, "closed": True}

    async def close(self):
        for sid in list(self.sessions):
            await self.close_session(sid)
