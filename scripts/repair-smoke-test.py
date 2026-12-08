#!/usr/bin/env python3
"""Real MCP/Ghidra regression for undefined bytes and truncated function boundaries."""

import asyncio
import json
import os
import subprocess
import sys
import time
import zipfile
from pathlib import Path
from uuid import uuid4

from ghidra_mcp.backend import state_dir
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

ROOT = Path(__file__).resolve().parents[1]


def data(result):
    return result.structuredContent or json.loads(result.content[0].text)


def plus(address, amount):
    space, value = address.split(":")
    return f"{space}:{int(value, 16) + amount:08x}"


async def main():
    scratch = state_dir() / f"repair-{uuid4().hex[:12]}"
    scratch.mkdir(mode=0o700, parents=True)
    archive = max((ROOT / "java/dist").glob("*.zip"), key=lambda p: p.stat().st_mtime)
    with zipfile.ZipFile(archive) as z:
        z.extractall(scratch / "extension")
    module = scratch / "extension/GhidraMCP"
    sample = scratch / "trap-gap"
    subprocess.run(
        [
            "gcc",
            "-nostdlib",
            "-no-pie",
            "-Wl,-e,main",
            "-Wl,--build-id=none",
            str(ROOT / "tests/trap_gap.S"),
            "-o",
            str(sample),
        ],
        check=True,
    )
    env = {
        **os.environ,
        "GHIDRA_MCP_WORKSPACE": str(scratch / "projects"),
        "GHIDRA_MCP_RUNTIME_DIR": str(scratch / "runtime"),
        "GHIDRA_JAVA_OPTIONS": f"-Dapplication.settingsdir={scratch}/settings -Dghidra.external.modules={module}",
    }
    parameters = StdioServerParameters(command=str(ROOT / ".venv/bin/ghidra-mcp"), env=env)
    checks = []
    async with stdio_client(parameters) as (read, write):
        async with ClientSession(read, write) as client:
            await client.initialize()
            assert len((await client.list_tools()).tools) == 55

            async def call(tool, **arguments):
                response = await client.call_tool(tool, arguments)
                assert not response.isError, (tool, response.content)
                checks.append(tool)
                return data(response)

            async def error(tool, code, **arguments):
                response = await client.call_tool(tool, arguments)
                assert response.isError and code in str(response.content), (tool, response)
                checks.append(f"{tool}: {code}")

            async def imported(path):
                job = await call("import_binary", binary_path=str(path))
                deadline = time.monotonic() + 300
                while time.monotonic() < deadline:
                    state = await call("get_job", job_id=job["job_id"])
                    if state["state"] in ("failed", "completed", "cancelled"):
                        break
                    await asyncio.sleep(0.4)
                assert state["state"] == "completed", state
                return state["result"]["session_id"]

            sid = await imported(sample)
            main_function = (await call("list_functions", session_id=sid, query="main"))["items"][0]
            entry = main_function["address"]
            tail, end = plus(entry, 4), plus(entry, 13)
            assert main_function["size"] == 4, main_function
            terminal_page = await call(
                "get_disassembly", session_id=sid, address=plus(entry, 2), limit=1
            )
            assert terminal_page["gaps"] and terminal_page["next_byte_address"] == tail
            before = await call("get_program_info", session_id=sid)
            memory_map = await call("get_memory_map", session_id=sid)
            assert any(b["execute"] for b in memory_map["blocks"])
            raw = await call("read_memory", session_id=sid, address=tail, length=10)
            assert raw["hex"] == "83ff410f94c00fb6c0c3", raw
            listing = await call("get_disassembly", session_id=sid, address=tail, limit=2)
            assert listing["items"][0]["address"] != tail and listing["gaps"]
            preview = await call(
                "decode_instructions", session_id=sid, address=tail, limit=4, max_bytes=10
            )
            assert len(preview["items"]) == 4 and preview["items"][0]["address"] == tail
            assert not preview["items"][0]["defined_in_listing"]
            assert preview["items"][-1]["instruction"].upper() == "RET"
            assert (await call("get_program_info", session_id=sid))["revision"] == before[
                "revision"
            ]
            short = await call("decode_instructions", session_id=sid, address=tail, max_bytes=1)
            assert (
                not short["items"]
                and short["stop_reason"] == "byte_limit"
                and short["next_address"] == tail
            )
            await error("read_memory", "INVALID_ADDRESS", session_id=sid, address="ram:deadbeef")
            await error(
                "disassemble_range",
                "MISALIGNED_RANGE",
                session_id=sid,
                start=tail,
                end=plus(tail, 1),
            )
            assert not (await call("decode_instructions", session_id=sid, address=tail, limit=1))[
                "items"
            ][0]["defined_in_listing"]
            await call("disassemble_range", session_id=sid, start=tail, end=end)
            assert (await call("get_disassembly", session_id=sid, address=tail, limit=1))["items"][
                0
            ]["address"] == tail
            await error(
                "clear_listing", "MISALIGNED_RANGE", session_id=sid, start=tail, end=plus(tail, 1)
            )
            await call(
                "set_function_body",
                session_id=sid,
                address=entry,
                ranges=[{"start": entry, "end": end}],
            )
            assert (await call("get_function", session_id=sid, address=entry))["size"] == 14
            flow = await call(
                "set_instruction_flow", session_id=sid, address=plus(entry, 2), fallthrough=tail
            )
            assert flow["after"]["fallthrough_overridden"] and not flow["bytes_patched"]
            modeled = await call("decompile_function", session_id=sid, address=entry)
            (scratch / "modeled-main.json").write_text(json.dumps(modeled, indent=2))
            await call(
                "set_instruction_flow",
                session_id=sid,
                address=plus(entry, 2),
                clear_fallthrough=True,
            )
            await call(
                "set_function_body",
                session_id=sid,
                address=entry,
                ranges=[{"start": entry, "end": plus(entry, 3)}],
            )
            created = await call(
                "create_function",
                session_id=sid,
                address=tail,
                name="recovered_tail",
                ranges=[{"start": tail, "end": end}],
            )
            assert created["function"]["name"] == "recovered_tail"
            code = await call("decompile_function", session_id=sid, address=tail)
            assert "0x41" in code["code"], code
            await error(
                "set_function_body",
                "FUNCTION_OVERLAP",
                session_id=sid,
                address=entry,
                ranges=[{"start": entry, "end": end}],
            )
            assert (await call("get_function", session_id=sid, address=entry))["size"] == 4
            await error(
                "create_function",
                "FUNCTION_EXISTS",
                session_id=sid,
                address=tail,
                ranges=[{"start": tail, "end": end}],
            )
            await call("clear_listing", session_id=sid, start=tail, end=end)
            assert (await call("read_memory", session_id=sid, address=tail, length=10))[
                "hex"
            ] == raw["hex"]
            await call("disassemble_range", session_id=sid, start=tail, end=end)
            assert (
                "0x41" in (await call("decompile_function", session_id=sid, address=tail))["code"]
            )
            await call("close_session", session_id=sid, save=False)
            if len(sys.argv) > 1:
                # Regression on a COPY of the user's failing binary. Inspect only; no password execution/recovery.
                sid = await imported(Path(sys.argv[1]))
                function = next(
                    f
                    for f in (await call("list_functions", session_id=sid, query="main"))["items"]
                    if f["name"] == "main"
                )
                last = max(function["body_ranges"], key=lambda r: int(r["end"].split(":")[1], 16))[
                    "end"
                ]
                address = plus(last, 1)
                raw = await call("read_memory", session_id=sid, address=address, length=64)
                decoded = await call(
                    "decode_instructions", session_id=sid, address=address, limit=12, max_bytes=64
                )
                assert decoded["items"] and decoded["items"][0]["address"] == address, decoded
                (scratch / "challenge-gap.json").write_text(
                    json.dumps({"function": function, "memory": raw, "decode": decoded}, indent=2)
                )
                await call("close_session", session_id=sid, save=False)
                print(
                    f"Challenge gap now accessible at {address}: {len(decoded['items'])} decoded instructions",
                    flush=True,
                )
    (scratch / "checks.json").write_text(json.dumps(checks, indent=2))
    print(f"PASS: {len(checks)} repair MCP calls; artifacts: {scratch}", flush=True)


asyncio.run(main())
