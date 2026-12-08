#!/usr/bin/env python3
"""Exercise container import and all returned program sessions through real MCP."""
import argparse
import asyncio
import json
import os
import time
from pathlib import Path
from uuid import uuid4

from ghidra_mcp.backend import state_dir
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

ROOT = Path(__file__).resolve().parents[1]


async def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=Path)
    parser.add_argument('programs', nargs='*', help='expected program names')
    parser.add_argument('--decompile', nargs=2, metavar=('PROGRAM', 'FUNCTION'),
                        help='also check decompilation of a named function in that program')
    args = parser.parse_args()
    scratch = state_dir() / f'import-{uuid4().hex[:12]}'
    scratch.mkdir(mode=0o700, parents=True)
    params = StdioServerParameters(
        command=str(ROOT / '.venv/bin/ghidra-mcp'),
        env={**os.environ, 'GHIDRA_MCP_WORKSPACE': str(scratch / 'projects'),
             'GHIDRA_MCP_RUNTIME_DIR': str(scratch / 'runtime')},
    )
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as client:
            await client.initialize()

            async def call(name, **args):
                result = await client.call_tool(name, args)
                assert not result.isError, result.content
                return result.structuredContent or json.loads(result.content[0].text)

            job = await call('import_binary', binary_path=str(args.binary.resolve()))
            deadline = time.monotonic() + 360
            while time.monotonic() < deadline:
                job = await call('get_job', job_id=job['job_id'])
                if job['state'] in ('completed', 'failed', 'cancelled'):
                    break
                await asyncio.sleep(2)
            assert job['state'] == 'completed', job
            result = job['result']
            print(f'Ready: {scratch}', flush=True)
            listed = await call('list_programs', instance_id=result['instance_id'])
            assert listed['programs'] == result['programs']
            names = {p['name'] for p in listed['programs']}
            if args.programs:
                assert names == set(args.programs), names
                assert len(listed["programs"]) == len(args.programs)
            if args.decompile:
                assert args.decompile[0] in names, names
            sessions = [result['session_id']]
            for program in listed['programs']:
                session = await call('open_session', instance_id=result['instance_id'],
                                     program_id=program['program_id'])
                sid = session['session_id']
                sessions.append(sid)
                info = await call('get_program_info', session_id=sid)
                assert info['program_id'] == program['program_id']
                if args.decompile and program['name'] == args.decompile[0]:
                    funcs = await call('list_functions', session_id=sid, query=args.decompile[1])
                    matches = [f for f in funcs['items'] if f['name'] == args.decompile[1]]
                    assert len(matches) == 1, matches
                    code = await call('decompile_function', session_id=sid,
                                      address=matches[0]['address'])
                    assert code['code'].strip()
            for index, sid in enumerate(sessions):
                closed = await call('close_session', session_id=sid, save=False)
                assert closed['worker_stopped'] == (index == len(sessions) - 1)
            assert not (await call('list_instances'))['instances']
            print(f'PASS: {sorted(names)}; all sessions inspected; worker stopped', flush=True)


if __name__ == '__main__':
    asyncio.run(main())
