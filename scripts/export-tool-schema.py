#!/usr/bin/env python3
"""Refresh the checked-in MCP tool catalog from the running local server code."""

import asyncio
import json
import os
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

ROOT = Path(__file__).resolve().parents[1]


async def main():
    parameters = StdioServerParameters(
        command=str(ROOT / ".venv/bin/ghidra-mcp"),
        env={
            **os.environ,
            "GHIDRA_MCP_RUNTIME_DIR": str(Path.home() / ".local/run/ghidra-mcp"),
        },
    )
    async with stdio_client(parameters) as (read, write):
        async with ClientSession(read, write) as client:
            await client.initialize()
            result = await client.list_tools()
    tools = [tool.model_dump(mode="json", exclude_none=True) for tool in result.tools]
    if len(tools) != 53:
        raise SystemExit(f"Expected 53 tools, received {len(tools)}")
    target = ROOT / "schemas/mcp-tools.json"
    target.write_text(json.dumps(tools, indent=2) + "\n")
    print(f"Wrote {len(tools)} tool schemas to {target}")


if __name__ == "__main__":
    asyncio.run(main())
