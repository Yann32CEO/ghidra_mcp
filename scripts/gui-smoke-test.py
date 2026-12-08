#!/usr/bin/env python3
"""Launch a disposable CodeBrowser under Xvfb; exercise GUI tools over MCP stdio."""

import asyncio
import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path
from uuid import uuid4

from ghidra_mcp.backend import state_dir
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

ROOT = Path(__file__).resolve().parents[1]
GHIDRA = Path(os.environ.get("GHIDRA_INSTALL_DIR", str(Path.home() / "Downloads/ghidra_12.2_PUBLIC")))


async def main():
    project, binary = Path(sys.argv[1]), Path(sys.argv[2])
    scratch = state_dir() / f"gui-{uuid4().hex[:12]}"
    scratch.mkdir(mode=0o700, parents=True)
    module = scratch / "Harness"
    (module / "lib").mkdir(parents=True)
    (module / "Module.manifest").touch()
    classes = scratch / "classes"
    classes.mkdir()
    extension = Path.home() / ".config/ghidra/ghidra_12.2_PUBLIC/Extensions/GhidraMCP"
    cp = ":".join(str(p) for root in (GHIDRA / "Ghidra", extension) for p in root.rglob("*.jar"))
    subprocess.run(
        [
            "javac",
            "--release",
            "25",
            "-cp",
            cp,
            "-d",
            str(classes),
            str(ROOT / "tests/java/GuiIntegrationHarness.java"),
        ],
        check=True,
    )
    subprocess.run(
        ["jar", "cf", str(module / "lib/harness.jar"), "-C", str(classes), "."], check=True
    )
    env = {**os.environ, "GHIDRA_MCP_RUNTIME_DIR": str(scratch / "runtime")}
    log = (scratch / "gui.log").open("wb")
    process = subprocess.Popen(
        [
            "xvfb-run",
            "-a",
            "-s",
            "-screen 0 1280x900x24 -nolisten tcp",
            str(GHIDRA / "support/launch.sh"),
            "fg",
            "jdk",
            "MCP-Test",
            "1G",
            f"-Dghidra.external.modules={module}",
            "ghidramcp.testing.GuiIntegrationHarness",
            str(project),
            str(binary),
            str(scratch),
        ],
        env=env,
        stdout=log,
        stderr=subprocess.STDOUT,
        start_new_session=True,
    )
    try:
        deadline = time.monotonic() + 120
        while not (scratch / "ready").exists():
            if process.poll() is not None or time.monotonic() > deadline:
                raise AssertionError(f"GUI failed to start; see {scratch / 'gui.log'}")
            await asyncio.sleep(0.3)
        params = StdioServerParameters(command=str(ROOT / ".venv/bin/ghidra-mcp"), env=env)
        async with stdio_client(params) as (read, write):
            async with ClientSession(read, write) as client:
                await client.initialize()

                async def call(tool_name, **arguments):
                    result = await client.call_tool(tool_name, arguments)
                    assert not result.isError, result.content
                    return result.structuredContent or json.loads(result.content[0].text)

                async def command(text):
                    (scratch / "ack").unlink(missing_ok=True)
                    (scratch / "command").write_text(text)
                    for _ in range(100):
                        if (scratch / "ack").exists():
                            return
                        await asyncio.sleep(0.1)
                    raise AssertionError(f"GUI command {text} timed out")

                instances = (await call("list_instances"))["instances"]
                assert len(instances) == 1 and instances[0]["mode"] == "gui"
                iid = instances[0]["instance_id"]
                programs = (await call("list_programs", instance_id=iid))["programs"]
                assert len(programs) == 2
                primary = next(p for p in programs if p["name"] == "input.bin")
                sid = (
                    await call("open_session", instance_id=iid, program_id=primary["program_id"])
                )["session_id"]
                address = (await call("list_functions", session_id=sid, query="password_matches"))[
                    "items"
                ][0]["address"]
                assert (await call("navigate_to", session_id=sid, address=address))["navigated"]
                assert (await call("get_current_location", session_id=sid))["address"] == address
                await command("select")
                selection = await call("get_selection", session_id=sid)
                assert selection["ranges"][0]["start"] == address
                await command("switch")
                assert (await call("get_program_info", session_id=sid))["program_id"] == primary[
                    "program_id"
                ]
                result = await client.call_tool("get_current_location", {"session_id": sid})
                assert result.isError and "PROGRAM_NOT_ACTIVE" in str(result.content), result
                await call("navigate_to", session_id=sid, address=address)
                assert (
                    "password_matches"
                    in (await call("decompile_function", session_id=sid, address=address))["code"]
                )
                raw = await call("read_memory", session_id=sid, address=address, length=16)
                decoded = await call(
                    "decode_instructions", session_id=sid, address=address, limit=2
                )
                assert raw["bytes_read"] == 16 and len(decoded["items"]) == 2
                assert (await call("get_memory_map", session_id=sid))["blocks"]
                body = (await call("get_function", session_id=sid, address=address))["body_ranges"]
                await call("set_function_body", session_id=sid, address=address, ranges=body)
                await call(
                    "rename_function", session_id=sid, address=address, name="gui_password_matches"
                )
                await call("set_comment", session_id=sid, address=address, comment="GUI test")
                await call("save_program", session_id=sid)
                await command("close")
                result = await client.call_tool("get_program_info", {"session_id": sid})
                assert result.isError and "PROGRAM_CLOSED" in str(result.content)
                await call("close_session", session_id=sid)
                assert len((await call("list_instances"))["instances"]) == 1
        (scratch / "command").write_text("stop")
        await asyncio.to_thread(process.wait, 20)
        assert process.returncode == 0
        print(
            f"PASS: live GUI navigation, selection, pinned sessions, edits, closed-program handling; {scratch}"
        )
    finally:
        if process.poll() is None:
            os.killpg(process.pid, signal.SIGTERM)
            await asyncio.to_thread(process.wait, 10)
        log.close()


asyncio.run(main())
