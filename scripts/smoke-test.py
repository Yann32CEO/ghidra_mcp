#!/usr/bin/env python3
"""Real MCP stdio → Java → Ghidra headless integration test; artifacts stay private."""

import asyncio
import json
import os
import sys
import time
from pathlib import Path
from uuid import uuid4

import httpx
from ghidra_mcp.backend import state_dir
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

ROOT = Path(__file__).resolve().parents[1]


async def main():
    binary = Path(sys.argv[1]).resolve()
    scratch = state_dir() / f"smoke-{uuid4().hex[:12]}"
    scratch.mkdir(mode=0o700, parents=True)
    env = {
        **os.environ,
        "GHIDRA_MCP_WORKSPACE": str(scratch / "projects"),
        "GHIDRA_MCP_RUNTIME_DIR": str(scratch / "runtime"),
    }
    params = StdioServerParameters(command=str(ROOT / ".venv/bin/ghidra-mcp"), env=env)
    results = []
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as client:
            await client.initialize()
            tools = await client.list_tools()
            assert len(tools.tools) == 55

            async def call(tool_name, **args):
                result = await client.call_tool(tool_name, args)
                if result.isError:
                    raise AssertionError(f"{tool_name}: {result.content}")
                data = result.structuredContent
                if data is None:
                    data = json.loads(result.content[0].text)
                results.append(tool_name)
                return data

            async def error(tool_name, code, **args):
                result = await client.call_tool(tool_name, args)
                assert result.isError and code in str(result.content), result
                results.append(f"{tool_name}: expected {code}")

            cancelled = await call("import_binary", binary_path=str(binary))
            cancellation = await call("cancel_job", job_id=cancelled["job_id"])
            assert cancellation["state"] == "cancelled"
            job = await call("import_binary", binary_path=str(binary), analyze=False)
            deadline = time.monotonic() + 300
            while time.monotonic() < deadline:
                status = await call("get_job", job_id=job["job_id"])
                if status["state"] in ("completed", "failed", "cancelled"):
                    break
                await asyncio.sleep(1)
            assert status["state"] == "completed", status
            sid = status["result"]["session_id"]
            print(f"Headless session ready. Artifacts: {scratch}", flush=True)
            instances = await call("list_instances")
            assert len(instances["instances"]) == 1
            iid = instances["instances"][0]["instance_id"]
            descriptor = json.loads((scratch / "runtime" / f"{iid}.json").read_text())
            async with httpx.AsyncClient(trust_env=False) as transport:
                assert (await transport.get(descriptor["endpoint"] + "/health")).status_code == 401
                assert (
                    await transport.get(
                        descriptor["endpoint"] + "/health",
                        headers={
                            "Authorization": "Bearer " + descriptor["token"],
                            "Origin": "http://example.com",
                        },
                    )
                ).status_code == 401
                version_error = await transport.post(
                    descriptor["endpoint"] + "/rpc",
                    headers={
                        "Authorization": "Bearer " + descriptor["token"],
                    },
                    json={"api_version": "0"},
                )
                assert version_error.json()["error"]["code"] == "VERSION_MISMATCH"
            programs = await call("list_programs", instance_id=iid)
            pid = programs["programs"][0]["program_id"]
            second = await call("open_session", instance_id=iid, program_id=pid)
            assert not (await call("close_session", session_id=second["session_id"]))[
                "worker_stopped"
            ]

            # Exercise analyzer writes on a program imported without auto-analysis.
            async def analyze():
                analysis = await call("start_analysis", session_id=sid)
                for _ in range(180):
                    state = await call("get_job", job_id=analysis["job_id"])
                    if state["state"] in ("completed", "failed", "cancelled"):
                        break
                    await asyncio.sleep(0.2)
                assert state["state"] == "completed", state

            assert not (await call("search_strings", session_id=sid, query="ctf_mcp_test_secret"))[
                "items"
            ]
            await analyze()
            info = await call("get_program_info", session_id=sid)
            assert info["function_count"] > 0
            functions = await call("list_functions", session_id=sid, query="check_password")
            address = functions["items"][0]["address"]
            main_function = (await call("list_functions", session_id=sid, query="main"))["items"][0]
            assert (await call("get_function", session_id=sid, address=address))["name"].endswith(
                "check_password"
            )
            code = await call("decompile_function", session_id=sid, address=address)
            assert "ctf_mcp_test_secret" in code["code"]
            truncated = await call(
                "decompile_function", session_id=sid, address=address, max_chars=10
            )
            assert truncated["truncated"] and len(truncated["code"]) == 10
            instructions = await call("get_disassembly", session_id=sid, address=address, limit=2)
            assert len(instructions["items"]) == 2 and instructions["next_address"]
            strings = await call("search_strings", session_id=sid, query="ctf_mcp_test_secret")
            assert len(strings["items"]) == 1
            refs = await call("get_xrefs", session_id=sid, address=strings["items"][0]["address"])
            assert refs["items"]
            await call(
                "get_xrefs", session_id=sid, address=refs["items"][0]["from"], direction="from"
            )
            context = await call("get_function_context", session_id=sid, address=address)
            assert context["callers"] and context["callees"] and context["strings"]
            await call("rename_function", session_id=sid, address=address, name="password_matches")
            assert (
                "password_matches"
                in (
                    await call(
                        "decompile_function", session_id=sid, address=main_function["address"]
                    )
                )["code"]
            )
            await call(
                "rename_symbol",
                session_id=sid,
                address=strings["items"][0]["address"],
                name="secret_text",
            )
            await call(
                "set_comment",
                session_id=sid,
                address=address,
                comment="Integration test annotation",
                comment_type="PLATE",
            )
            comment = await call(
                "set_comment",
                session_id=sid,
                address=address,
                comment="Replacement",
                comment_type="PLATE",
            )
            assert comment["old_comment"] == "Integration test annotation"
            revision = (await call("get_program_info", session_id=sid))["revision"]
            # Checked against Ghidra's name rules before the transaction (was GHIDRA_ERROR).
            await error(
                "rename_function", "INVALID_ARGUMENT", session_id=sid, address=address,
                name="bad name",
            )
            assert (await call("get_program_info", session_id=sid))["revision"] == revision
            assert (await call("get_function", session_id=sid, address=address))["name"].endswith(
                "password_matches"
            )
            await error("get_function", "INVALID_ADDRESS", session_id=sid, address="ram:deadbeef")
            await error("get_current_location", "UNSUPPORTED_CAPABILITY", session_id=sid)
            await error("get_selection", "UNSUPPORTED_CAPABILITY", session_id=sid)
            await error("navigate_to", "UNSUPPORTED_CAPABILITY", session_id=sid, address=address)
            await call("save_program", session_id=sid)
            await analyze()
            await call("save_program", session_id=sid)
            await call("rename_function", session_id=sid, address=address, name="discard_me")
            await call("close_session", session_id=sid, save=False)
            await error("get_program_info", "SESSION_NOT_FOUND", session_id=sid)
            assert not (await call("list_instances"))["instances"]
    (scratch / "results.json").write_text(json.dumps(results, indent=2))
    (scratch / "summary.json").write_text(json.dumps(status["result"], indent=2))
    print(f"PASS: {len(results)} MCP calls/assertions; {scratch}", flush=True)


asyncio.run(main())
