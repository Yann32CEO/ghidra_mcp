#!/usr/bin/env python3
"""Exercise the added memory, datatype, call-graph and debugger MCP tools."""

import asyncio
import json
import os
import subprocess
import time
import zipfile
from pathlib import Path
from uuid import uuid4

from ghidra_mcp.backend import BridgeClient, BridgeError, state_dir
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

ROOT = Path(__file__).resolve().parents[1]


def data(result):
    return result.structuredContent or json.loads(result.content[0].text)


def plus(address, amount):
    space, value = address.split(":")
    return f"{space}:{int(value, 16) + amount:08x}"


async def main():
    scratch = state_dir() / f"tools-{uuid4().hex[:12]}"
    scratch.mkdir(mode=0o700, parents=True)
    fixture = scratch / "tool-fixture"
    nested_import = scratch / "nested-import.o"
    subprocess.run(
        ["g++", "-c", str(ROOT / "tests/nested_import_fixture.cpp"), "-o", str(nested_import)],
        check=True,
    )
    subprocess.run(
        ["gcc", "-g", "-O0", "-fno-pie", "-no-pie", str(ROOT / "tests/tool_fixture.c"),
         str(nested_import), "-lstdc++", "-o", str(fixture)],
        check=True,
    )
    archive = max((ROOT / "java/dist").glob("*.zip"), key=lambda path: path.stat().st_mtime)
    with zipfile.ZipFile(archive) as bundle:
        bundle.extractall(scratch / "extension")
    module = scratch / "extension/GhidraMCP"
    env = {
        **os.environ,
        "GHIDRA_MCP_WORKSPACE": str(scratch / "projects"),
        "GHIDRA_MCP_RUNTIME_DIR": str(scratch / "runtime"),
        "GHIDRA_JAVA_OPTIONS": (
            f"-Dapplication.settingsdir={scratch}/settings "
            f"-Dghidra.external.modules={module}"
        ),
    }
    parameters = StdioServerParameters(command=str(ROOT / ".venv/bin/ghidra-mcp"), env=env)
    checks = []
    async with stdio_client(parameters) as (read, write):
        async with ClientSession(read, write) as client:
            await client.initialize()
            names = {tool.name for tool in (await client.list_tools()).tools}
            assert len(names) == 55, sorted(names)
            for required in {
                "search_memory", "patch_memory", "list_data_types", "get_data_at",
                "create_structure", "apply_data_type", "get_call_graph",
                "debug_write_memory", "debug_write_register",
            }:
                assert required in names

            async def call(tool, **arguments):
                response = await client.call_tool(tool, arguments)
                assert not response.isError, (tool, response.content)
                checks.append(tool)
                return data(response)

            async def error(tool, code, **arguments):
                response = await client.call_tool(tool, arguments)
                assert response.isError and code in str(response.content), (tool, response)
                checks.append(f"{tool}: {code}")

            job = await call("import_binary", binary_path=str(fixture))
            deadline = time.monotonic() + 300
            while time.monotonic() < deadline:
                state = await call("get_job", job_id=job["job_id"])
                if state["state"] in ("failed", "completed", "cancelled"):
                    break
                await asyncio.sleep(0.4)
            assert state["state"] == "completed", state
            sid = state["result"]["session_id"]
            instances = await call("list_instances")
            assert len(instances["instances"]) == 1, instances
            bridge = instances["instances"][0]
            assert bridge["bridge_version"] == "0.5.1", bridge
            assert {"memory_search", "memory_patch", "types", "call_graph", "function_cfg", "external_symbols"}.issubset(
                bridge["capabilities"]
            ), bridge

            externals = await call("list_external_symbols", session_id=sid, query="STRCMP")
            external = next(item for item in externals["items"] if item["name"] == "strcmp")
            # Exercise Java validation directly because the MCP schema rejects zero first.
            descriptor = scratch / "runtime" / f"{bridge['instance_id']}.json"
            direct = BridgeClient(json.loads(descriptor.read_text()))
            try:
                await direct.call("list_external_symbols", externals["program_id"], {"query": "strcmp", "limit": 0})
            except BridgeError as exc:
                assert exc.code == "INVALID_ARGUMENT", exc
            else:
                raise AssertionError("Java bridge accepted limit=0")
            finally:
                await direct.close()
            page = await call("list_external_symbols", session_id=sid, limit=1)
            assert page["truncated"] and page["next_offset"] == 1, page
            second = await call("list_external_symbols", session_id=sid, limit=1, offset=1)
            assert second["items"][0]["address"] != page["items"][0]["address"], second
            filtered = await call(
                "list_external_symbols", session_id=sid, library=external["library"], query="strcmp",
            )
            assert external in filtered["items"], filtered
            nested = await call("list_external_symbols", session_id=sid, query="terminate")
            assert any(item["qualified_name"].endswith("::std::terminate") for item in nested["items"]), nested
            pending = [*external["thunk_addresses"], external["address"]]
            seen = set()
            caller = None
            while pending and len(seen) < 32 and caller is None:
                address = pending.pop()
                if address in seen:
                    continue
                seen.add(address)
                refs = await call("get_xrefs", session_id=sid, address=address)
                for ref in refs["items"]:
                    owner = ref.get("function")
                    if owner and owner["name"] == "main":
                        caller = ref["from"]
                        break
                    pending.append(owner["address"] if owner else ref["from"])
            assert caller, (external, seen)
            cfg = await call("get_function_cfg", session_id=sid, address=caller)
            starts = {block["start"] for block in cfg["blocks"]}
            assert cfg["function"] in starts and not cfg["truncated"], cfg
            assert any(sum(edge["from"] == start for edge in cfg["edges"]) == 2 for start in starts), cfg
            assert all(edge["to"] in starts for edge in cfg["edges"] if edge.get("in_function")), cfg
            small = await call("get_function_cfg", session_id=sid, address=caller, max_blocks=1)
            assert len(small["blocks"]) == 1 and small["truncated"], small

            patch_bytes = (await call(
                "search_memory", session_id=sid, pattern_hex="deadbeef", limit=10
            ))["items"]
            assert len(patch_bytes) == 1, patch_bytes
            patch_address = patch_bytes[0]["address"]
            assert len((await call(
                "search_memory", session_id=sid, pattern_hex="de00be00", mask_hex="ff00ff00", limit=10
            ))["items"]) == 1
            await error(
                "patch_memory", "PATCH_CONFLICT", session_id=sid, address=patch_address,
                expected_hex="00000000", patch_hex="01020304",
            )
            assert (await call(
                "read_memory", session_id=sid, address=patch_address, length=4
            ))["hex"] == "deadbeef"
            patched = await call(
                "patch_memory", session_id=sid, address=patch_address,
                expected_hex="deadbeef", patch_hex="aabbccdd",
            )
            assert patched["after_hex"] == "aabbccdd" and patched["listing_cleared"]
            assert len((await call(
                "search_memory", session_id=sid, pattern_hex="aabbccdd", limit=10
            ))["items"]) == 1
            await call(
                "patch_memory", session_id=sid, address=patch_address,
                expected_hex="aabbccdd", patch_hex="deadbeef",
            )

            type_bytes = (await call(
                "search_memory", session_id=sid, pattern_hex="1122334455667788", limit=10
            ))["items"]
            assert len(type_bytes) == 1, type_bytes
            type_address = type_bytes[0]["address"]
            types = await call("list_data_types", session_id=sid, limit=1000)
            byte_types = [item for item in types["items"] if item["length"] == 1]
            assert byte_types, types
            byte_type = byte_types[0]["path"]
            await call(
                "clear_listing", session_id=sid, start=type_address, end=plus(type_address, 7)
            )
            structure = await call(
                "create_structure", session_id=sid, name="MCPHeader", length=8,
                fields=[
                    {"offset": 0, "name": "magic", "data_type_path": byte_type},
                    {"offset": 4, "name": "kind", "data_type_path": byte_type},
                ],
            )
            assert structure["data_type"]["path"] == "/MCP/MCPHeader", structure
            assert structure["data_type"]["length"] == 8, structure
            (scratch / "type-setup.json").write_text(json.dumps({
                "address": type_address, "structure": structure,
                "memory_map": await call("get_memory_map", session_id=sid),
            }, indent=2) + "\n")
            applied = await call(
                "apply_data_type", session_id=sid, address=type_address,
                data_type_path="/MCP/MCPHeader",
            )
            assert applied["type"]["name"] == "MCPHeader", applied
            inspected = await call("get_data_at", session_id=sid, address=type_address)
            assert inspected["type"]["path"] == "/MCP/MCPHeader", inspected
            assert any(item["name"] == "magic" for item in inspected["components"]), inspected
            assert any(item["name"] == "MCPHeader" for item in (
                await call("list_data_types", session_id=sid, query="MCPHeader")
            )["items"])

            # Bridge 0.5.0: refused edits keep the revision; arrays and variable-length types.
            revision = (await call("get_program_info", session_id=sid))["revision"]
            await error(
                "apply_data_type", "DATA_CONFLICT", session_id=sid, address=type_address,
                data_type_path="/byte[4]",
            )
            await error(
                "patch_memory", "PATCH_CONFLICT", session_id=sid, address=patch_address,
                expected_hex="00000000", patch_hex="01020304",
            )
            await error(
                "apply_data_type", "INVALID_DATA_TYPE", session_id=sid, address=type_address,
                data_type_path="/byte[0]",
            )
            await error(
                "rename_symbol", "INVALID_ARGUMENT", session_id=sid, address=type_address, name=" "
            )
            await error(
                "rename_symbol", "INVALID_ARGUMENT", session_id=sid, address=type_address,
                name="bad name",
            )
            assert (await call("get_program_info", session_id=sid))["revision"] == revision
            # Bridge 0.5.1: exclude_metadata drops bookkeeping sources and nothing else.
            async def xrefs(address, **arguments):
                return await call("get_xrefs", session_id=sid, address=address, **arguments)

            blocks = (await call("get_memory_map", session_id=sid))["blocks"]

            def is_metadata(ref):
                space, _, value = ref["from"].rpartition(":")
                return space != "ram" or any(
                    block["name"] in (".eh_frame", ".eh_frame_hdr")
                    and block["start"] <= ref["from"] <= block["end"]
                    for block in blocks
                )

            leaf = next(
                item["address"] for item in (
                    await call("list_functions", session_id=sid, query="leaf")
                )["items"] if item["name"] == "leaf"
            )
            init_target = None
            for item in (await call("list_functions", session_id=sid, limit=1000))["items"]:
                everything = (await xrefs(item["address"], limit=1000))["items"]
                kept = (await xrefs(item["address"], limit=1000, exclude_metadata=True))["items"]
                assert kept == [ref for ref in everything if not is_metadata(ref)], item
                if item["name"] == "frame_dummy":
                    init_target = kept
                if item["address"] == leaf:
                    assert len(everything) > len(kept) == 1, everything
                    assert kept[0]["function"]["name"] == "middle", kept
            assert init_target, "the .init_array pointer to frame_dummy must be kept"
            page = await xrefs(leaf, limit=1, exclude_metadata=True)
            assert not page["truncated"] and page["next_offset"] is None, page
            page = await xrefs(leaf, offset=1, exclude_metadata=True)
            assert page["items"] == [] and not page["truncated"], page
            await error(
                "get_xrefs", "INVALID_ARGUMENT", session_id=sid, address=leaf,
                direction="from", exclude_metadata=True,
            )

            # Bridge 0.5.1: a name already used at the same address is refused before the edit.
            symbols = {
                fields[2]: f"ram:{int(fields[0], 16):08x}"
                for fields in map(str.split, subprocess.run(
                    ["nm", str(fixture)], check=True, capture_output=True, text=True,
                ).stdout.splitlines())
                if len(fields) == 3
            }
            assert symbols["alias_target"] == symbols["alias_twin"], symbols
            assert symbols["data_start"] == symbols["__data_start"], symbols
            aliased = await call("get_function", session_id=sid, address=symbols["alias_target"])
            taken = ({"alias_target", "alias_twin"} - {aliased["name"]}).pop()
            for tool in ("rename_function", "rename_symbol"):
                await error(
                    tool, "SYMBOL_EXISTS", session_id=sid, address=symbols["alias_target"],
                    name=taken,
                )
            assert (await call("get_program_info", session_id=sid))["revision"] == revision
            # Only one of the two is primary, so exactly one of these names is taken.
            refused = 0
            for name in ("data_start", "__data_start"):
                response = await client.call_tool("rename_symbol", {
                    "session_id": sid, "address": symbols["data_start"], "name": name,
                })
                if response.isError:
                    assert "SYMBOL_EXISTS" in response.content[0].text, response.content
                    refused += 1
                    assert (
                        await call("get_program_info", session_id=sid)
                    )["revision"] == revision
                else:
                    revision = (await call("get_program_info", session_id=sid))["revision"]
            assert refused == 1, refused
            # The same name at a different address is legal in Ghidra and stays allowed.
            await call(
                "rename_symbol", session_id=sid, address=symbols["data_start"], name="alias_twin"
            )
            await call("clear_listing", session_id=sid, start=type_address, end=plus(type_address, 7))
            grid = await call(
                "apply_data_type", session_id=sid, address=type_address,
                data_type_path="/MCP/MCPHeader[1]",
            )
            assert grid["length"] == 8 and grid["type"]["name"] == "MCPHeader[1]", grid
            await call("clear_listing", session_id=sid, start=type_address, end=plus(type_address, 7))
            # Built-ins are sized by the program (x86-64), not Ghidra's defaults (wchar_t = 2).
            wide = await call(
                "apply_data_type", session_id=sid, address=type_address, data_type_path="/wchar_t[2]"
            )
            assert wide["length"] == 8, wide
            await call("clear_listing", session_id=sid, start=type_address, end=plus(type_address, 7))
            await call(
                "apply_data_type", session_id=sid, address=type_address,
                data_type_path="/MCP/MCPHeader",
            )

            utf8 = (await call(
                "search_strings", session_id=sid, query="café", raw=True
            ))["items"]
            assert [item["value"] for item in utf8] == ["MCP UTF-8 café fixture"], utf8
            utf8_address = utf8[0]["address"]
            assert utf8[0]["length"] == len("MCP UTF-8 café fixture".encode()), utf8
            await call(
                "clear_listing", session_id=sid, start=utf8_address,
                end=plus(utf8_address, utf8[0]["length"]),
            )
            text = await call(
                "apply_data_type", session_id=sid, address=utf8_address, data_type_path="/string-utf8"
            )
            assert text["value"].strip('"') == "MCP UTF-8 café fixture", text
            # The query matches past the 4096 characters returned in value.
            tail = (await call(
                "search_strings", session_id=sid, query="mcp_tail_marker", raw=True
            ))["items"]
            assert len(tail) == 1 and tail[0]["truncated"], tail
            assert len(tail[0]["value"]) == 4096 and tail[0]["length"] == 5120 + 15, tail
            loaded = await call("search_strings", session_id=sid, limit=1000)
            everything = await call(
                "search_strings", session_id=sid, limit=1000, include_non_loaded=True
            )
            assert not any(item["value"].startswith("GCC:") for item in loaded["items"]), loaded
            assert any(item["value"].startswith("GCC:") for item in everything["items"]), everything

            listed = (await call("list_functions", session_id=sid, limit=1000))["items"]
            compact = (await call(
                "list_functions", session_id=sid, limit=1000, exclude_thunks=True, compact=True
            ))["items"]
            assert any("strcmp" in item["name"] for item in listed), listed
            assert compact and not any(item["thunk"] for item in compact), compact
            assert set(compact[0]) == {"address", "name", "size", "thunk"}, compact
            assert len(compact) < len(listed)

            jump = (await call("list_functions", session_id=sid, query="unresolved_jump"))["items"][0]
            jump_cfg = await call("get_function_cfg", session_id=sid, address=jump["address"])
            unresolved = [edge for edge in jump_cfg["edges"] if edge["unresolved"]]
            assert len(unresolved) == 1 and unresolved[0]["in_function"] is False, jump_cfg

            main_function = next(
                item for item in (await call("list_functions", session_id=sid, query="main"))["items"]
                if item["name"] == "main"
            )
            graph = await call(
                "get_call_graph", session_id=sid, address=main_function["address"],
                direction="callees", max_depth=2,
            )
            graph_names = {node["name"] for node in graph["nodes"]}
            assert {"main", "middle", "leaf"}.issubset(graph_names), graph
            entry = main_function["address"]
            insns = (await call("get_disassembly", session_id=sid, address=entry, limit=4))["items"]
            # Keep two straight-line instructions separated by a hole, before main's first branch.
            kept = [insns[0], insns[2]]
            ranges = [
                {"start": insn["address"], "end": plus(insn["address"], len(bytes.fromhex(insn["bytes"])) - 1)}
                for insn in kept
            ]
            await call("set_function_body", session_id=sid, address=entry, ranges=ranges)
            clipped = await call("get_function_cfg", session_id=sid, address=entry)
            assert not clipped["truncated"], clipped
            assert [(b["start"], b["end"], b["flow_type"]) for b in clipped["blocks"]] == [
                (r["start"], r["end"], insn["flow_type"]) for r, insn in zip(ranges, kept, strict=True)
            ], clipped
            assert [(e["from"], e["to"], e["in_function"]) for e in clipped["edges"]] == [
                (insn["address"], insn["fallthrough"], False) for insn in kept
            ], clipped
            limited = await call("get_function_cfg", session_id=sid, address=entry, max_blocks=1)
            assert limited["truncated"] and limited["blocks"] == clipped["blocks"][:1], limited
            # Retaining the branch at the other end must preserve both of its original exits.
            original = next(b for b in cfg["blocks"] if b["start"] == entry)
            listing = (await call("get_disassembly", session_id=sid, address=entry, limit=32))["items"]
            branch = next(i for i in listing if plus(i["address"], len(bytes.fromhex(i["bytes"])) - 1) == original["end"])
            await call("set_function_body", session_id=sid, address=entry, ranges=[
                ranges[0], {"start": branch["address"], "end": original["end"]},
            ])
            tail = await call("get_function_cfg", session_id=sid, address=entry)
            assert {(e["type"], e["to"]) for e in tail["edges"] if e["from"] == branch["address"]} == {
                (e["type"], e["to"]) for e in cfg["edges"] if e["from"] == entry
            }, tail

            # A default-named thunk shows its target's name; renaming it to that is a no-op.
            thunk = await call("get_function", session_id=sid, address=symbols["plain_thunk"])
            assert thunk["name"] == "plain_thunk" and thunk["thunk"], thunk
            await call(
                "rename_function", session_id=sid, address=symbols["thunk_target"], name="thunk_twin"
            )
            await error(
                "rename_function", "SYMBOL_EXISTS", session_id=sid, address=thunk["address"],
                name="thunk_twin",
            )
            default_name = "FUN_" + thunk["address"].split(":")[1]
            for name in (default_name, "thunk_twin"):
                renamed = await call(
                    "rename_function", session_id=sid, address=thunk["address"], name=name
                )
                assert renamed["function"]["name"] == "thunk_twin", renamed

            # Code hidden in a frame table is a real caller, so exclude_metadata keeps it.
            frame = next(block for block in blocks if block["name"] == ".eh_frame")
            cave = plus(frame["start"], 16)
            distance = int(leaf.split(":")[1], 16) - int(plus(cave, 5).split(":")[1], 16)
            code = b"\xe8" + distance.to_bytes(4, "little", signed=True) + b"\xc3"
            original_bytes = await call("read_memory", session_id=sid, address=cave, length=len(code))
            await call("clear_listing", session_id=sid, start=frame["start"], end=frame["end"])
            await call(
                "patch_memory", session_id=sid, address=cave,
                expected_hex=original_bytes["hex"], patch_hex=code.hex(),
            )
            await call("disassemble_range", session_id=sid, start=cave, end=plus(cave, 5))
            hidden = [ref["from"] for ref in (await xrefs(leaf, exclude_metadata=True))["items"]]
            assert cave in hidden, hidden
            await call("close_session", session_id=sid, save=False)

            # Ghidra never renames a memory-mapped register's label.
            raw_image = scratch / "raw.bin"
            raw_image.write_bytes(bytes(64))
            job = await call(
                "import_binary", binary_path=str(raw_image), language_id="PIC-16:LE:16:PIC-16C5x",
                base_address="0x0", analyze=False,
            )
            deadline = time.monotonic() + 120
            while time.monotonic() < deadline:
                state = await call("get_job", job_id=job["job_id"])
                if state["state"] in ("failed", "completed", "cancelled"):
                    break
                await asyncio.sleep(0.4)
            assert state["state"] == "completed", state
            sid = state["result"]["session_id"]
            revision = (await call("get_program_info", session_id=sid))["revision"]
            await error(
                "rename_symbol", "INVALID_ARGUMENT", session_id=sid, address="DATA:0", name="renamed"
            )
            assert (await call("get_program_info", session_id=sid))["revision"] == revision
            await call("close_session", session_id=sid, save=False)

    summary = {"checks": checks, "calls": len(checks), "artifact_directory": str(scratch), "passed": True}
    (scratch / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    asyncio.run(main())
