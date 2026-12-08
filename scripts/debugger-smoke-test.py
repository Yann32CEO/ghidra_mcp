#!/usr/bin/env python3
"""Exercise native debugging through the actual MCP stdio transport (no Ghidra needed)."""

import asyncio
import json
import os
import subprocess
from pathlib import Path
from uuid import uuid4

from ghidra_mcp.backend import state_dir
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

ROOT = Path(__file__).resolve().parents[1]


async def main():
    scratch = state_dir() / f"debug-smoke-{uuid4().hex[:12]}"
    scratch.mkdir(mode=0o700, parents=True)
    fixture = scratch / "fixture"
    subprocess.run(
        ["gcc", "-g", "-O0", "-no-pie", str(ROOT / "tests/debug_fixture.c"), "-o", str(fixture)],
        check=True,
    )
    names = subprocess.check_output(["nm", str(fixture)], text=True)
    symbols = {
        line.split()[2]: "0x" + line.split()[0]
        for line in names.splitlines()
        if len(line.split()) == 3
    }
    env = {
        **os.environ,
        "GHIDRA_MCP_WORKSPACE": str(scratch / "workspace"),
        "GHIDRA_MCP_RUNTIME_DIR": str(scratch / "runtime"),
    }
    params = StdioServerParameters(command=str(ROOT / ".venv/bin/ghidra-mcp"), env=env)
    checks = []
    pids = []
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as client:
            await client.initialize()
            tools = await client.list_tools()
            assert len(tools.tools) == 55

            async def call(tool, **arguments):
                result = await client.call_tool(tool, arguments)
                assert not result.isError, (tool, result.content)
                checks.append(tool)
                return result.structuredContent or json.loads(result.content[0].text)

            async def error(tool, code, **arguments):
                result = await client.call_tool(tool, arguments)
                assert result.isError and code in str(result.content), (tool, result)
                checks.append(f"{tool}: {code}")

            launch = await call(
                "debug_launch",
                binary_path=str(fixture),
                stdin_hex="00ff0a0d80c3411b",
                argv=["MCP raw bytes"],
            )
            sid = launch["debug_session_id"]
            pids.append(launch["pid"])
            assert (await call("debug_list_sessions"))["sessions"][0]["debug_session_id"] == sid
            assert (await call("debug_status", debug_session_id=sid))["state"] == "stopped"
            await call("debug_get_memory_map", debug_session_id=sid)
            original = await call(
                "debug_read_memory", debug_session_id=sid, address=symbols["input_bytes"], length=8
            )
            patched = await call(
                "debug_write_memory",
                debug_session_id=sid,
                address=symbols["input_bytes"],
                expected_hex=original["hex"],
                patch_hex="0102030405060708",
            )
            assert patched["after_hex"] == "0102030405060708"
            await call(
                "debug_write_memory",
                debug_session_id=sid,
                address=symbols["input_bytes"],
                expected_hex="0102030405060708",
                patch_hex=original["hex"],
            )
            registers = await call("debug_read_registers", debug_session_id=sid)
            old_rax = registers["registers"]["rax"]
            replacement_rax = hex(int(old_rax, 16) ^ 1)
            await call(
                "debug_write_register",
                debug_session_id=sid,
                register="rax",
                expected_value_hex=old_rax,
                value_hex=replacement_rax,
            )
            await call(
                "debug_write_register",
                debug_session_id=sid,
                register="rax",
                expected_value_hex=replacement_rax,
                value_hex=old_rax,
            )
            bp = await call(
                "debug_set_breakpoint", debug_session_id=sid, address=symbols["checkpoint"]
            )
            assert bp["breakpoint"]["hw"]
            await error(
                "debug_set_breakpoint",
                "INVALID_ADDRESS",
                debug_session_id=sid,
                address="0x401000;!id",
            )
            stopped = await call("debug_continue", debug_session_id=sid)
            assert stopped["stop"]["type"] == "breakpoint"
            memory = await call(
                "debug_read_memory", debug_session_id=sid, address=symbols["input_bytes"], length=8
            )
            assert memory["hex"] == "00ff0a0d80c3411b"
            regs = await call("debug_read_registers", debug_session_id=sid)
            assert int(regs["registers"]["rip"], 16) == int(symbols["checkpoint"], 16)
            await call(
                "debug_remove_breakpoint", debug_session_id=sid, address=symbols["checkpoint"]
            )
            await call("debug_step", debug_session_id=sid)
            assert (await call("debug_continue", debug_session_id=sid))["state"] == "exited"
            assert (await call("debug_read_output", debug_session_id=sid))[
                "hex"
            ] == "00ff0a0d80c3411b"
            assert (await call("debug_read_output", debug_session_id=sid, stream="stderr"))[
                "text"
            ] == "MCP raw bytes"
            await call("debug_close_session", debug_session_id=sid)
            await error("debug_status", "DEBUG_SESSION_NOT_FOUND", debug_session_id=sid)

            loop = await call("debug_launch", binary_path=str(fixture), argv=["loop"])
            loop_id = loop["debug_session_id"]
            pids.append(loop["pid"])
            timed = await call("debug_continue", debug_session_id=loop_id, timeout_seconds=1)
            assert timed["interrupted_on_timeout"] and timed["state"] == "stopped"
            run = asyncio.create_task(
                call("debug_continue", debug_session_id=loop_id, timeout_seconds=10)
            )
            await asyncio.sleep(0.25)
            assert (await call("debug_interrupt", debug_session_id=loop_id))["interrupt_sent"]
            assert (await run)["state"] == "stopped"
            # Leave an owned session open: server EOF must terminate/reap it.

    for pid in pids:
        assert not Path(f"/proc/{pid}").exists(), f"inferior {pid} leaked"
    summary = {
        "checks": checks,
        "calls": len(checks),
        "artifact_directory": str(scratch),
        "inferior_pids_reaped": pids,
        "passed": True,
    }
    (scratch / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    asyncio.run(main())
