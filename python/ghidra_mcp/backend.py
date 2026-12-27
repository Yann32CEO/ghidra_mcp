"""Authenticated bridge access, explicit program sessions, owned headless workers."""

from __future__ import annotations

import asyncio
import json
import os
import re
import signal
import stat
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse
from uuid import uuid4

import httpx

REPAIR_OPERATIONS = frozenset(
    {
        "get_memory_map",
        "read_memory",
        "decode_instructions",
        "clear_listing",
        "disassemble_range",
        "create_function",
        "set_function_body",
        "set_instruction_flow",
    }
)
OPERATION_CAPABILITIES = {
    "search_memory": "memory_search",
    "patch_memory": "memory_patch",
    "list_data_types": "types",
    "get_data_at": "types",
    "create_structure": "types",
    "apply_data_type": "types",
    "get_function_cfg": "function_cfg",
    "list_external_symbols": "external_symbols",
    "get_call_graph": "call_graph",
}
# Arguments added to existing operations by bridge 0.5.0 and later. Older bridges ignore unknown
# arguments silently, so a request that sets one is refused rather than half-honoured.
ARGUMENT_CAPABILITIES = {
    "list_functions": ("listing_filters", ("exclude_thunks", "compact")),
    "search_strings": ("listing_filters", ("include_non_loaded", "raw")),
    "apply_data_type": ("listing_filters", ("length",)),
    "get_xrefs": ("xref_filters", ("exclude_metadata",)),
}


def required_capabilities(operation: str, arguments: dict | None) -> list[str]:
    needed = [OPERATION_CAPABILITIES[operation]] if operation in OPERATION_CAPABILITIES else []
    capability, keys = ARGUMENT_CAPABILITIES.get(operation, (None, ()))
    arguments = arguments or {}
    if any(arguments.get(key) for key in keys) or (
        operation == "apply_data_type" and "[" in str(arguments.get("data_type_path", ""))
    ):
        needed.append(capability)
    return needed


SCRIPTS = Path(__file__).resolve().parent / "ghidra_scripts"
PROGRESS_SCRIPT = SCRIPTS / "McpAnalysisProgress.java"
PROGRESS_FILE = "analysis-progress.json"
MAX_ANALYSIS_TIMEOUT = 86400
# Ghidra 12.2 ProgramLoader's message for a loader option it could not apply.
LOADER_OPTION_REJECTED = b'Failed to apply "-loader-'
LOG_POLL_SECONDS = 0.5
_BASE_ADDRESS = re.compile(r"(?:([A-Za-z_][A-Za-z0-9_]{0,31}):)?(?:0[xX])?([0-9a-fA-F]{1,16})")


class BridgeError(Exception):
    def __init__(self, code: str, message: str):
        self.code = code
        super().__init__(f"{code}: {message}")


class LogScanner:
    """Searches a growing log for a byte pattern, reading only what was appended."""

    def __init__(self, log: Path | None, pattern: bytes):
        self.log, self.pattern = log, pattern
        self.offset, self.tail = 0, b""

    def found(self) -> bool:
        if self.log is None:
            return False
        try:
            with self.log.open("rb") as handle:
                handle.seek(self.offset)
                chunk = handle.read()
        except OSError:
            return False
        self.offset += len(chunk)
        data = self.tail + chunk
        if self.pattern in data:
            return True
        # Keep enough to catch a match split across two reads.
        self.tail = data[-(len(self.pattern) - 1) :]
        return False


def state_dir() -> Path:
    """Default root for workspaces, test artifacts and backups.

    $XDG_STATE_HOME/ghidra-mcp, else ~/.local/state/ghidra-mcp. The XDG spec ignores a
    relative XDG_STATE_HOME, and so does this.
    """
    xdg = os.environ.get("XDG_STATE_HOME", "")
    root = Path(xdg) if xdg and Path(xdg).is_absolute() else Path.home() / ".local/state"
    return root / "ghidra-mcp"


def base_address_argument(value: str) -> str:
    """Normalize a raw-import base address to a form Ghidra parses; reject anything else.

    Accepts hex with or without 0x, optionally space-qualified (ram:08000000). The result
    can never start with '-', so it cannot be read as an analyzeHeadless switch.
    """
    match = _BASE_ADDRESS.fullmatch(value.strip())
    if match is None:
        raise BridgeError(
            "INVALID_ARGUMENT",
            "base_address must be hex such as 0x08000000 or ram:08000000",
        )
    space, offset = match.group(1), int(match.group(2), 16)
    return f"{space}:{offset:x}" if space else f"0x{offset:x}"


def private_dir(path: Path) -> Path:
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    if path.is_symlink() or path.stat().st_uid != os.getuid():
        raise BridgeError("INVALID_DIRECTORY", "Runtime/workspace must be owned by this user")
    path.chmod(0o700)
    return path


@dataclass
class Config:
    ghidra: Path = field(
        default_factory=lambda: Path(
            os.environ.get("GHIDRA_INSTALL_DIR", str(Path.home() / "Downloads/ghidra_12.2_PUBLIC"))
        )
    )
    runtime: Path = field(
        default_factory=lambda: Path(
            os.environ.get("GHIDRA_MCP_RUNTIME_DIR", str(Path.home() / ".local/run/ghidra-mcp"))
        )
    )
    workspace: Path = field(
        default_factory=lambda: Path(
            os.environ.get("GHIDRA_MCP_WORKSPACE", str(state_dir() / f"session-{uuid4().hex[:12]}"))
        )
    )
    max_workers: int = field(
        default_factory=lambda: int(os.environ.get("GHIDRA_MCP_MAX_WORKERS", "1"))
    )
    startup_timeout: float = 300
    analysis_timeout: int = field(
        default_factory=lambda: int(os.environ.get("GHIDRA_MCP_ANALYSIS_TIMEOUT", "180"))
    )

    def __post_init__(self):
        if self.max_workers < 1:
            raise ValueError("GHIDRA_MCP_MAX_WORKERS must be a positive integer")
        if self.analysis_timeout < 1:
            raise ValueError("GHIDRA_MCP_ANALYSIS_TIMEOUT must be a positive integer")
        # Headless runs in the artifact directory, so relative paths would resolve twice.
        # absolute() rather than resolve(): private_dir must still see and refuse symlinks.
        self.ghidra = self.ghidra.absolute()
        self.runtime = self.runtime.absolute()
        self.workspace = self.workspace.absolute()


class BridgeClient:
    def __init__(self, descriptor: dict[str, Any]):
        self.descriptor = descriptor
        url = urlparse(descriptor["endpoint"])
        if (
            url.scheme != "http"
            or url.hostname != "127.0.0.1"
            or not url.port
            or url.path not in ("", "/")
            or url.username
            or url.password
            or url.query
            or url.fragment
        ):
            raise BridgeError("INVALID_DESCRIPTOR", "Expected a loopback HTTP endpoint")
        if descriptor.get("api_version") != "1":
            raise BridgeError("VERSION_MISMATCH", "Expected bridge API 1")
        self.http = httpx.AsyncClient(
            base_url=descriptor["endpoint"],
            trust_env=False,
            headers={"Authorization": f"Bearer {descriptor['token']}"},
            timeout=50,
        )

    async def health(self) -> dict:
        response = await self.http.get("/health")
        response.raise_for_status()
        data = response.json()
        if (
            data.get("instance_id") != self.descriptor["instance_id"]
            or data.get("api_version") != "1"
        ):
            raise BridgeError("INSTANCE_MISMATCH", "Descriptor does not match the live bridge")
        return data

    async def call(
        self,
        operation: str,
        program_id: str = "",
        arguments: dict | None = None,
        timeout: int = 45,
        request_id: str | None = None,
    ) -> dict:
        if operation in REPAIR_OPERATIONS and "analysis_repair" not in self.descriptor.get(
            "capabilities", []
        ):
            raise BridgeError(
                "BRIDGE_UPGRADE_REQUIRED",
                "Restart Ghidra or reopen the headless worker to load bridge 0.2 with analysis-repair tools",
            )
        for capability in required_capabilities(operation, arguments):
            if capability in self.descriptor.get("capabilities", []):
                continue
            raise BridgeError(
                "BRIDGE_UPGRADE_REQUIRED",
                f"Install the updated extension and restart Ghidra or reopen the worker for {capability} support",
            )
        rid = request_id or str(uuid4())
        try:
            response = await self.http.post(
                "/rpc",
                json={
                    "api_version": "1",
                    "request_id": rid,
                    "operation": operation,
                    "program_id": program_id,
                    "arguments": arguments or {},
                    "timeout_seconds": timeout,
                },
                timeout=timeout + 5,
            )
            payload = response.json()
            if "error" in payload:
                raise BridgeError(payload["error"]["code"], payload["error"]["message"])
            response.raise_for_status()
            return payload["result"]
        except httpx.HTTPError as exc:
            raise BridgeError(
                "CONNECTION_LOST", f"Request {rid} outcome unknown: {type(exc).__name__}"
            ) from exc

    async def close(self):
        await self.http.aclose()


# How long close_session(stop_worker=True) waits for a foreign worker's JVM to exit.
FOREIGN_STOP_SECONDS = 15


def process_alive(pid) -> bool:
    """True while pid runs; a zombie (exited, not yet reaped by its parent) counts as gone."""
    if not isinstance(pid, int) or pid <= 0:
        return False
    try:
        stat = Path(f"/proc/{pid}/stat").read_text()
    except OSError:
        return False
    # The state field follows the parenthesised command name, which may contain spaces.
    return stat.rsplit(")", 1)[1].split()[0] not in ("Z", "X")


@dataclass
class Session:
    instance_id: str
    program_id: str


@dataclass
class Worker:
    job_id: str
    process: asyncio.subprocess.Process | None = None
    instance_id: str | None = None
    log: Path | None = None


class Manager:
    def __init__(self, config: Config | None = None):
        self.config = config or Config()
        private_dir(self.config.runtime)
        private_dir(self.config.workspace)
        self.clients: dict[str, BridgeClient] = {}
        self.sessions: dict[str, Session] = {}
        self.workers: dict[str, Worker] = {}
        self.jobs: dict[str, dict] = {}
        self.tasks: dict[str, asyncio.Task] = {}
        self.analysis_jobs: dict[str, tuple[str, str]] = {}
        # Per-import analysis bound in seconds, keyed by import job ID.
        self.analysis_timeouts: dict[str, int] = {}
        self.worker_lock = asyncio.Lock()
        from .debugger import DebuggerManager

        self.debuggers = DebuggerManager(self.config.workspace)

    async def debugger(self, operation: str, **arguments) -> dict:
        return await getattr(self.debuggers, operation)(**arguments)

    def descriptors(self):
        for path in self.config.runtime.glob("*.json"):
            try:
                st = path.lstat()
                if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o077:
                    continue
                data = json.loads(path.read_text())
                if data["instance_id"] != path.stem:
                    continue
                yield data
            except (OSError, ValueError, KeyError, TypeError):
                continue

    async def discover(self) -> dict:
        instances = []
        owned = {w.instance_id for w in self.workers.values() if w.instance_id}
        for descriptor in self.descriptors():
            iid = descriptor["instance_id"]
            client = self.clients.get(iid)
            try:
                if client is None:
                    client = BridgeClient(descriptor)
                    self.clients[iid] = client
                health = await asyncio.wait_for(client.health(), 2)
                # Workers left by an earlier server stay discoverable but are not ours.
                instances.append({**health, "owned_by_this_server": iid in owned})
            except (BridgeError, httpx.HTTPError, TimeoutError, KeyError, ValueError):
                stale = self.clients.pop(iid, None)
                if stale:
                    await stale.close()
        return {"instances": instances}

    async def client(self, instance_id: str) -> BridgeClient:
        if instance_id not in self.clients:
            await self.discover()
        if instance_id not in self.clients:
            raise BridgeError("INSTANCE_NOT_FOUND", instance_id)
        return self.clients[instance_id]

    async def list_programs(self, instance_id: str) -> dict:
        return await (await self.client(instance_id)).call("list_programs")

    async def open_session(self, instance_id: str, program_id: str) -> dict:
        client = await self.client(instance_id)
        info = await client.call("get_program_info", program_id)
        sid = str(uuid4())
        self.sessions[sid] = Session(instance_id, program_id)
        return {"session_id": sid, "instance_id": instance_id, "program": info}

    async def operation(
        self, session_id: str, operation: str, arguments: dict | None = None, timeout: int = 45
    ) -> dict:
        session = self.sessions.get(session_id)
        if not session:
            raise BridgeError("SESSION_NOT_FOUND", session_id)
        request_id = str(uuid4())
        try:
            return await (await self.client(session.instance_id)).call(
                operation, session.program_id, arguments, timeout, request_id=request_id
            )
        except BridgeError as exc:
            if exc.code in ("TIMEOUT", "CONNECTION_LOST"):
                self.analysis_jobs[request_id] = (session.instance_id, session_id)
            raise

    async def start_analysis(self, session_id: str) -> dict:
        result = await self.operation(session_id, "start_analysis")
        self.analysis_jobs[result["job_id"]] = (self.sessions[session_id].instance_id, session_id)
        return result

    async def get_job(self, job_id: str, cancel: bool = False) -> dict:
        if job_id in self.analysis_jobs:
            iid, _ = self.analysis_jobs[job_id]
            return await (await self.client(iid)).call(
                "cancel_job" if cancel else "get_job", arguments={"job_id": job_id}
            )
        if job_id not in self.jobs:
            raise BridgeError("JOB_NOT_FOUND", job_id)
        if cancel and not self.tasks[job_id].done():
            self.tasks[job_id].cancel()
            await asyncio.gather(self.tasks[job_id], return_exceptions=True)
            # Cancelling before the coroutine's first step bypasses its exception handler.
            if self.tasks[job_id].cancelled():
                self.jobs[job_id].update(
                    state="cancelled", stage="cancelled", finished_at=time.time()
                )
                worker = self.workers.pop(job_id, None)
                if worker:
                    await self.stop_process(worker)
        worker = self.workers.get(job_id)
        if (
            self.jobs[job_id]["state"] == "completed"
            and worker is not None
            and worker.process is not None
            and worker.process.returncode is not None
        ):
            # A ready worker can die between polls; reconcile before handing out its session.
            # Lock only then: close_session can hold worker_lock for a long save and shutdown.
            async with self.worker_lock:
                await self._reap_dead_workers()
        return self._describe_import(job_id)

    def _describe_import(self, job_id: str) -> dict:
        job = dict(self.jobs[job_id])
        end = job.get("finished_at") or time.time()
        job["elapsed_seconds"] = round(end - job["started_at"], 1)
        progress = self._read_progress(job_id, job)
        if progress is not None:
            job["analysis"] = progress
        if job["state"] == "completed":
            alive = job["result"]["session_id"] in self.sessions
            job["session_alive"] = alive
            if not alive:
                job["stage"] = "worker_stopped" if "worker_exit_code" in job else "session_closed"
        return job

    def _read_progress(self, job_id: str, job: dict) -> dict | None:
        """Summarize the import-phase observer's snapshot, written by McpAnalysisProgress.java."""
        try:
            data = json.loads((self.config.workspace / job_id / PROGRESS_FILE).read_text())
            updated = data.pop("updated_at_ms") / 1000
            started = data.pop("started_at_ms") / 1000
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            return None
        data["analysis_seconds"] = round(updated - started, 1)
        data["timeout_seconds"] = self.analysis_timeouts.get(job_id, self.config.analysis_timeout)
        if data.get("state") == "analyzing":
            if job["state"] == "running" and job["stage"] == "import_and_analysis":
                # Snapshots refresh every 2 s; a growing age means the import JVM stopped reporting.
                data["seconds_since_update"] = round(time.time() - updated, 1)
            elif job.get("import_exit_code") == 0:
                # Ghidra skips the end callback when no analysis task was ever queued.
                data["state"] = "unreported"
            else:
                # The import JVM was cancelled, killed or crashed before analysis ended.
                data["state"] = "interrupted"
        return data

    async def stop_process(self, worker: Worker):
        process = worker.process
        if process is None or process.returncode is not None:
            return
        try:
            os.killpg(process.pid, signal.SIGTERM)
        except ProcessLookupError:
            return
        try:
            await asyncio.wait_for(process.wait(), 10)
        except TimeoutError:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            await process.wait()

    async def _forget_worker(self, worker: Worker):
        """Release bookkeeping only after an owned worker has stopped."""
        self.workers.pop(worker.job_id, None)
        job = self.jobs.get(worker.job_id)
        if job is not None and worker.process is not None:
            job["worker_exit_code"] = worker.process.returncode
        iid = worker.instance_id
        if iid is None:
            return
        for sid, session in list(self.sessions.items()):
            if session.instance_id == iid:
                del self.sessions[sid]
        for jid, (instance_id, _) in list(self.analysis_jobs.items()):
            if instance_id == iid:
                del self.analysis_jobs[jid]
        client = self.clients.pop(iid, None)
        if client:
            await client.close()

    async def _reap_dead_workers(self):
        for worker in list(self.workers.values()):
            task = self.tasks.get(worker.job_id)
            # Import uses two processes in sequence. Never reap between those phases.
            if (
                task is not None
                and task.done()
                and worker.process is not None
                and worker.process.returncode is not None
            ):
                await self._forget_worker(worker)

    async def close_session(
        self, session_id: str, save: bool = False, stop_worker: bool = False
    ) -> dict:
        async with self.worker_lock:
            return await self._close_session(session_id, save, stop_worker)

    async def _close_session(
        self, session_id: str, save: bool = False, stop_worker: bool = False
    ) -> dict:
        session = self.sessions.get(session_id)
        if session is None:
            raise BridgeError("SESSION_NOT_FOUND", session_id)
        # A headless worker may have several attached sessions; only the last closes it.
        others = any(
            sid != session_id and s.instance_id == session.instance_id
            for sid, s in self.sessions.items()
        )
        owned = next(
            (w for w in self.workers.values() if w.instance_id == session.instance_id), None
        )
        if save:
            await self.operation(session_id, "save_program")
        if owned and not others:
            try:
                await (await self.client(session.instance_id)).call(
                    "shutdown", arguments={"save": False}
                )
            except BridgeError as exc:
                # Shutdown can close the connection before its reply arrives. A dead
                # bridge must not leave a permanent reservation in the worker pool.
                # Preserve explicit refusals such as BUSY and failed save requests.
                if exc.code not in ("CONNECTION_LOST", "INSTANCE_NOT_FOUND"):
                    raise
                await self.stop_process(owned)
            try:
                if owned.process:
                    await asyncio.wait_for(owned.process.wait(), 15)
            except TimeoutError:
                await self.stop_process(owned)
            await self._forget_worker(owned)
        elif stop_worker and not owned and not others:
            # Explicit opt-in: a headless worker started by an earlier or another server.
            await self._stop_foreign_worker(session.instance_id)
            return {"closed": True, "saved": save, "worker_stopped": True}
        self.sessions.pop(session_id, None)
        return {"closed": True, "saved": save, "worker_stopped": bool(owned and not others)}

    async def _stop_foreign_worker(self, instance_id: str) -> None:
        """Shut down a headless bridge this server did not start, and wait for its JVM."""
        # Not self.client(): discover() drops a bridge that does not answer, and a dead
        # worker's leftover descriptor is exactly what must be inspected here.
        client = self.clients.get(instance_id)
        if client is None:
            descriptor = next(
                (d for d in self.descriptors() if d["instance_id"] == instance_id), None
            )
            # A bridge removes its descriptor when it exits; with none left the worker is gone.
            client = BridgeClient(descriptor) if descriptor else None
            if client:
                self.clients[instance_id] = client
        health = None
        if client:
            try:
                # Short bound, as in discover(): worker_lock is held and the default is 50 s.
                health = await asyncio.wait_for(client.health(), 2)
            except (httpx.HTTPError, OSError, TimeoutError, ValueError, AttributeError):
                pass  # Unreachable or not this bridge: decide from its descriptor.
            except BridgeError as exc:
                if exc.code != "INSTANCE_MISMATCH":
                    raise
        info = health or (client.descriptor if client else {"mode": "headless"})
        if info.get("mode") != "headless":
            raise BridgeError("UNSUPPORTED_CAPABILITY", "Only headless workers can be stopped; the GUI is user-owned")
        pid = info.get("pid")
        if health is None:
            if client and not isinstance(pid, int):
                raise BridgeError(
                    "WORKER_UNREACHABLE",
                    "The bridge does not answer and its descriptor has no pid to check",
                )
            if client and process_alive(pid):
                raise BridgeError(
                    "WORKER_UNREACHABLE",
                    f"Headless worker pid {pid} is running but its bridge does not answer",
                )
            # Already gone (no or a stale descriptor): only the bookkeeping is left.
        else:
            try:
                await client.call("shutdown", arguments={"save": False})
            except BridgeError as exc:
                # The bridge may drop the connection before replying; BUSY and others stand.
                if exc.code not in ("CONNECTION_LOST", "INSTANCE_NOT_FOUND"):
                    raise
            deadline = asyncio.get_running_loop().time() + FOREIGN_STOP_SECONDS
            while process_alive(pid) and asyncio.get_running_loop().time() < deadline:
                await asyncio.sleep(0.2)
            if process_alive(pid):
                raise BridgeError(
                    "WORKER_STOP_FAILED", f"Headless worker pid {pid} did not exit after shutdown"
                )
        for sid, attached in list(self.sessions.items()):
            if attached.instance_id == instance_id:
                del self.sessions[sid]
        for jid, (iid, _) in list(self.analysis_jobs.items()):
            if iid == instance_id:
                del self.analysis_jobs[jid]
        stale = self.clients.pop(instance_id, None)
        if stale:
            await stale.close()

    async def import_binary(
        self,
        binary_path: str,
        analyze: bool = True,
        language_id: str | None = None,
        compiler_id: str | None = None,
        base_address: str | None = None,
        analysis_timeout_seconds: int | None = None,
    ) -> dict:
        async with self.worker_lock:
            await self._reap_dead_workers()
            return self._queue_import(
                binary_path,
                analyze,
                language_id,
                compiler_id,
                base_address,
                analysis_timeout_seconds,
            )

    def _queue_import(
        self,
        binary_path: str,
        analyze: bool,
        language_id: str | None,
        compiler_id: str | None,
        base_address: str | None = None,
        analysis_timeout_seconds: int | None = None,
    ) -> dict:
        binary = Path(binary_path).expanduser().resolve(strict=True)
        if not binary.is_file():
            raise BridgeError("INVALID_ARGUMENT", "binary_path must be a file")
        if compiler_id and not language_id:
            raise BridgeError("INVALID_ARGUMENT", "compiler_id requires language_id")
        if base_address is not None:
            # Only Ghidra's raw BinaryLoader takes a base address, and a raw load has no
            # header to infer the architecture from.
            if not language_id:
                raise BridgeError(
                    "INVALID_ARGUMENT", "base_address loads the file raw and requires language_id"
                )
            base_address = base_address_argument(base_address)
        if analysis_timeout_seconds is not None:
            if not analyze:
                raise BridgeError(
                    "INVALID_ARGUMENT", "analysis_timeout_seconds requires analyze=true"
                )
            if (
                isinstance(analysis_timeout_seconds, bool)
                or not isinstance(analysis_timeout_seconds, int)
                or not 1 <= analysis_timeout_seconds <= MAX_ANALYSIS_TIMEOUT
            ):
                raise BridgeError(
                    "INVALID_ARGUMENT",
                    f"analysis_timeout_seconds must be an integer from 1 to {MAX_ANALYSIS_TIMEOUT}",
                )
        timeout = analysis_timeout_seconds or self.config.analysis_timeout
        if len(self.workers) >= self.config.max_workers:
            raise BridgeError(
                "WORKER_LIMIT",
                f"All {self.config.max_workers} headless worker slots are reserved; "
                "close attached sessions or set GHIDRA_MCP_MAX_WORKERS before starting the server",
            )
        if not (self.config.ghidra / "support/analyzeHeadless").is_file():
            raise BridgeError("GHIDRA_NOT_FOUND", str(self.config.ghidra))
        jid = str(uuid4())
        directory = private_dir(self.config.workspace / jid)
        worker = Worker(jid, log=directory / "worker.log")
        self.workers[jid] = worker
        self.jobs[jid] = {
            "job_id": jid,
            "state": "queued",
            "stage": "queued",
            "started_at": time.time(),
            "log_path": str(worker.log),
        }
        self.analysis_timeouts[jid] = timeout
        self.tasks[jid] = asyncio.create_task(
            self._import(worker, binary, analyze, language_id, compiler_id, base_address)
        )
        return dict(self.jobs[jid])

    async def _wait_import(
        self, worker: Worker, job: dict, budget: float, rejected: LogScanner | None, refusal: str
    ) -> int:
        """Wait for the import JVM; with a scanner, fail as soon as Ghidra logs the refusal.

        Ghidra keeps going after rejecting a loader option, analysis included, so waiting for
        the exit would hold the worker slot for the whole analysis bound.
        """
        assert worker.process
        loop = asyncio.get_running_loop()
        deadline = loop.time() + budget
        waiter = asyncio.ensure_future(worker.process.wait())
        try:
            while True:
                remaining = deadline - loop.time()
                if remaining <= 0:
                    raise BridgeError(
                        "IMPORT_TIMEOUT",
                        f"Import did not finish within {budget:g}s; see {worker.log}",
                    )
                poll = min(remaining, LOG_POLL_SECONDS) if rejected else remaining
                done, _ = await asyncio.wait({waiter}, timeout=poll)
                if done:
                    job["import_exit_code"] = waiter.result()
                # Scan after an exit too: the line can land just before the JVM ends.
                if rejected is not None and await asyncio.to_thread(rejected.found):
                    raise BridgeError("IMPORT_FAILED", refusal)
                if done:
                    return waiter.result()
        finally:
            if not waiter.done():
                waiter.cancel()

    @staticmethod
    def _same_process_group(pid: int | None, group: int) -> bool:
        try:
            return isinstance(pid, int) and os.getpgid(pid) == group
        except ProcessLookupError:
            return False

    async def _spawn(self, worker: Worker, args: list[str]):
        env = os.environ.copy()
        env["GHIDRA_MCP_RUNTIME_DIR"] = str(self.config.runtime.resolve())
        env.setdefault("GHIDRA_MAXMEM", "1G")
        assert worker.log
        with worker.log.open("ab") as log:
            worker.process = await asyncio.create_subprocess_exec(
                str(self.config.ghidra / "support/analyzeHeadless"),
                *args,
                stdout=log,
                stderr=asyncio.subprocess.STDOUT,
                stdin=asyncio.subprocess.DEVNULL,
                env=env,
                start_new_session=True,
                # Ghidra resolves script names against the working directory before its
                # script paths; run where no same-named script can shadow ours.
                cwd=worker.log.parent,
            )

    async def _import(
        self,
        worker: Worker,
        binary: Path,
        analyze: bool,
        language_id: str | None,
        compiler_id: str | None,
        base_address: str | None = None,
    ):
        job = self.jobs[worker.job_id]
        directory = self.config.workspace / worker.job_id
        timeout = self.analysis_timeouts.get(worker.job_id, self.config.analysis_timeout)
        try:
            # Ghidra's ProjectLocator rejects ANY path component starting with '.'.
            # Alias only the project location; actual artifacts remain in the private workspace.
            aliases = private_dir(Path.home() / "ghidra-mcp-workspaces")
            project_location = aliases / worker.job_id
            project_location.symlink_to(directory.resolve(), target_is_directory=True)
            # Stage a safe name: filenames beginning with '-' cannot become CLI switches.
            staged = directory / "input.bin"
            import shutil

            await asyncio.to_thread(shutil.copyfile, binary, staged)
            job.update(state="running", stage="import_and_analysis")
            args = [
                str(project_location),
                "project",
                "-import",
                str(staged),
                "-max-cpu",
                "2",
                "-analysisTimeoutPerFile",
                str(timeout),
                "-log",
                str(directory / "ghidra.log"),
            ]
            if not analyze:
                args.append("-noanalysis")
            elif PROGRESS_SCRIPT.is_file():
                # Progress is optional: a missing script must not make Ghidra refuse the import.
                # An absolute name stops Ghidra preferring a same-named file in the working dir.
                args += [
                    "-scriptPath",
                    str(SCRIPTS),
                    "-preScript",
                    str(PROGRESS_SCRIPT),
                    str(directory / PROGRESS_FILE),
                ]
            else:
                # The pre-script also carries the marker that stops the bridge worker from
                # re-analyzing a timed-out program without a bound; say so rather than degrade.
                job.setdefault("warnings", []).append(
                    f"{PROGRESS_SCRIPT} is missing: no analysis progress, and a timed-out "
                    "analysis will be repeated without a timeout when the worker opens it"
                )
            if language_id:
                args.extend(["-processor", language_id])
            if compiler_id:
                args.extend(["-cspec", compiler_id])
            if base_address:
                args.extend(["-loader", "BinaryLoader", "-loader-baseAddr", base_address])
            await self._spawn(worker, args)
            assert worker.process
            # Ghidra enforces the analysis timeout itself; allow it plus load and save time.
            budget = self.config.startup_timeout + (timeout if analyze else 0)
            # Ghidra logs a rejected loader option, loads at its default base and still exits
            # 0; a program at the wrong address must never be handed out as ready.
            rejected = LogScanner(worker.log, LOADER_OPTION_REJECTED) if base_address else None
            code = await self._wait_import(
                worker,
                job,
                budget,
                rejected,
                f"Ghidra rejected base_address {base_address} for {language_id} "
                f"(unknown space or out of range); see {worker.log}",
            )
            if code != 0:
                raise BridgeError("IMPORT_FAILED", f"Headless exited {code}; see {worker.log}")
            job["stage"] = "starting_bridge"
            await self._spawn(
                worker,
                [
                    str(project_location),
                    "project",
                    "-process",
                    "*",
                    "-recursive",
                    "-noanalysis",
                    "-max-cpu",
                    "2",
                    "-postScript",
                    "McpHeadless.java",
                    str(analyze).lower(),
                    "-log",
                    str(directory / "ghidra.log"),
                ],
            )
            deadline = asyncio.get_running_loop().time() + self.config.startup_timeout
            while asyncio.get_running_loop().time() < deadline:
                assert worker.process
                if worker.process.returncode is not None:
                    raise BridgeError("WORKER_FAILED", f"Headless bridge exited; see {worker.log}")
                for descriptor in self.descriptors():
                    if descriptor.get("mode") == "headless" and self._same_process_group(
                        descriptor.get("pid"), worker.process.pid
                    ):
                        client = BridgeClient(descriptor)
                        try:
                            await client.health()
                        except Exception:
                            await client.close()
                            raise
                        worker.instance_id = descriptor["instance_id"]
                        self.clients[worker.instance_id] = client
                        programs = (await client.call("list_programs"))["programs"]
                        if not programs:
                            raise BridgeError("WORKER_FAILED", "No imported programs available")
                        session = await self.open_session(
                            worker.instance_id, programs[0]["program_id"]
                        )
                        job.update(
                            state="completed",
                            stage="ready",
                            finished_at=time.time(),
                            result={
                                **session,
                                "programs": programs,
                                "original_binary_path": str(binary),
                                "project_directory": str(project_location),
                                "artifact_directory": str(directory),
                            },
                        )
                        return
                await asyncio.sleep(0.3)
            raise BridgeError("STARTUP_TIMEOUT", f"No bridge appeared; see {worker.log}")
        except asyncio.CancelledError:
            job.update(state="cancelled", stage="cancelled", finished_at=time.time())
            await self.stop_process(worker)
            self.workers.pop(worker.job_id, None)
        except Exception as exc:
            job.update(
                state="failed",
                finished_at=time.time(),
                error={"code": getattr(exc, "code", "WORKER_FAILED"), "message": str(exc)},
            )
            await self.stop_process(worker)
            self.workers.pop(worker.job_id, None)

    async def close(self):
        await self.debuggers.close()
        for task in self.tasks.values():
            if not task.done():
                task.cancel()
        await asyncio.gather(*self.tasks.values(), return_exceptions=True)
        for worker in list(self.workers.values()):
            if worker.instance_id in self.clients:
                try:
                    await self.clients[worker.instance_id].call(
                        "shutdown", arguments={"save": False}
                    )
                    if worker.process:
                        await asyncio.wait_for(worker.process.wait(), 5)
                except Exception:
                    pass
            await self.stop_process(worker)
        for client in self.clients.values():
            await client.close()
        self.workers.clear()
        self.sessions.clear()
