# Ghidra MCP architecture

The local Python MCP server connects GUI and headless Ghidra programs to the same analysis tools. It also manages native debugger sessions through radare2. The [README](README.md) covers installation, tool names and runtime limits.

## System shape

```mermaid
flowchart TD
    C[MCP client] -->|MCP over stdio| P[Python MCP server]
    P --> S[Session and job manager]
    S -->|Authenticated loopback HTTP / JSON| G[Java GUI extension]
    S -->|Authenticated loopback HTTP / JSON| H[Java headless worker]
    G --> E1[Shared Java analysis engine]
    H --> E2[Shared Java analysis engine]
    E1 --> GUI[Open program in Ghidra GUI]
    E2 --> HP[Program in dedicated headless project]
```

The shared engine is library code instantiated inside each Ghidra process. It is not an additional service. GUI navigation is provided only by the GUI adapter. The Python server and Java worker use a private versioned bridge API; only Python implements MCP.

## Responsibilities

| Component | Responsibilities |
| --- | --- |
| Python MCP server | Typed MCP tools, input/output schemas, pagination, configuration, bridge client, structured errors; protocol stdout remains clean and logging goes to stderr |
| Session manager | Discover GUI instances; launch headless workers; bind sessions to explicit instance and program identities; enforce ownership and capabilities |
| Job manager | Track import/analysis jobs, progress, deadlines, cancellation, and bounded worker concurrency |
| Java bridge core | Authentication, protocol negotiation, request dispatch, limits, health and capability reporting |
| Java analysis engine | Functions, decompilation, instructions, strings, xrefs, datatype/structure operations, comments, renaming, guarded byte patches and transactions |
| GUI adapter | Track program open/close events, cursor and selection; execute GUI actions on the Swing event thread; expose extension status and stop control |
| Headless adapter | Bootstrap shared services inside Ghidra without GUI dependencies, retain the program during the session, and save/release it on shutdown |

The server uses the Python MCP SDK, Pydantic and httpx. Python dependencies are locked in `uv.lock`. Gradle builds the extension against Ghidra 12.2, targeting Java 25.

## GUI lifecycle

1. User opens Ghidra and enables the extension. The extension starts a loopback listener on an available port.
2. It publishes a private instance descriptor containing instance ID, endpoint, token, PID, Ghidra version, and bridge version under a user-only runtime directory. Python verifies the live instance through an authenticated handshake.
3. The client lists available instances and programs, then opens an MCP session bound to one explicit program ID.
4. Requests operate on that program even if the user switches tabs. A closed program invalidates its session; requests do not silently switch to another program.
5. Renames/comments appear in the same program being viewed. Save is an explicit operation. Closing the MCP client leaves the user's GUI running.

Multiple GUI instances and multiple programs must be distinguishable. The active cursor is a convenience for GUI tools, not an implicit target for every operation.

## Headless lifecycle

1. The client calls `import_binary` with a local file. Python reserves a worker slot, copies the input to a private project directory and returns a job ID.
2. Ghidra's `analyzeHeadless` imports the file and optionally runs auto-analysis, bounded by the call's `analysis_timeout_seconds` or else `GHIDRA_MCP_ANALYSIS_TIMEOUT`, then saves the baseline and exits. When analysing, the `McpAnalysisProgress.java` pre-script, shipped with the Python package and passed by absolute path, writes a progress snapshot to the artifact directory every two seconds. `get_job` reads it. The pre-script also marks the main program so a timed-out analysis is not repeated without a bound in step 3. Python adds it only when the file is present, so a missing script never blocks an import; the job then carries a warning, because both the progress and that marker are lost. Ghidra runs pre-scripts only for the main program. Secondary container programs are therefore analyzed in step 3, before the bridge is published, with no Ghidra time limit and no progress reporting; past the 300 s startup timeout the job fails with `STARTUP_TIMEOUT`. Both headless processes run with the artifact directory as their working directory, because Ghidra resolves script names there before its script paths. Python allows the whole step the analysis timeout plus the startup timeout before failing it with `IMPORT_TIMEOUT`. With `base_address`, the step forces Ghidra's `BinaryLoader` with `-loader-baseAddr`. Ghidra logs a rejected loader option, then loads at its default base, runs analysis and still exits 0. Python therefore scans the worker log incrementally while the import runs, and once more after it exits. On the first rejection it stops the import and fails the job with `IMPORT_FAILED`, rather than holding the slot through analysis or starting the bridge.
3. A second `analyzeHeadless` process reopens the project. The `McpHeadless.java` post-script loads the imported programs, ends its outer script transaction and serves requests using the shared Java engine. The completed job returns a session and the list of imported programs.
4. Closing the final session applies its save policy and releases the worker. On shutdown, the server stops its owned workers. An import also reclaims slots from any workers that exited unexpectedly. When the polled job's own worker has exited, `get_job` does the same reclaim (covering every exited worker) and reports the job's session as no longer alive.

`GHIDRA_MCP_MAX_WORKERS` sets the concurrent worker limit and defaults to one. Clients can open a separate session for each program in a multi-program import. After a worker closes, its saved project can be opened from the GUI.

## Tool surface

| Group | Examples |
| --- | --- |
| Discovery/session | `list_instances`, `list_programs`, `open_session`, `close_session`, `get_program_info` |
| Inspection | `list_functions`, `decompile_function`, `get_disassembly`, `search_strings`, `search_memory`, `get_xrefs`, `get_function_cfg`, `list_external_symbols`, `get_call_graph`, `get_memory_map` |
| Annotation/types | `rename_symbol`, `set_comment`, `list_data_types`, `create_structure`, `apply_data_type`, `save_program` |
| GUI | `get_current_location`, `get_selection`, `navigate_to` |
| Analysis/jobs | `start_analysis`, `get_job`, `cancel_job` |

Both backends share the same inspection and edit contracts. GUI-only calls on headless sessions return `UNSUPPORTED_CAPABILITY`.

## Request and result contract

MCP callers supply a `session_id` and typed operation parameters. The server resolves those to an explicit instance/program pair and sends a bridge request containing an API version, request ID, operation, arguments, and execution budget.

Represent addresses as strings with an address space, e.g. `ram:00401230`; never as JSON numbers. Prefer function entry addresses or stable IDs over ambiguous names. Responses carry program identity, analysis state/revision, structured data, and pagination/truncation information. Large outputs have explicit limits and continuation cursors where applicable.

Use specific error codes such as `PROGRAM_CLOSED`, `PROJECT_BUSY`, `ANALYSIS_RUNNING`, `INVALID_ADDRESS`, `TIMEOUT`, `UNSUPPORTED_CAPABILITY`, and `VERSION_MISMATCH`. Preserve useful Ghidra errors without dumping stack traces into normal tool output.

## Execution and consistency

- Each bridge serializes engine requests. The GUI adapter dispatches navigation and selection changes to Swing's event thread.
- Wrap mutations in Ghidra transactions and roll back failed operations. A successful transaction changes the open program; disk persistence requires save.
- Results include a program revision. Each decompilation uses a fresh interface, a timeout and a bounded output length.
- Return job IDs promptly for long work and use explicit status/cancel tools. Cancellation requests Ghidra cancellation through its task monitor; cancelling an HTTP wait alone does not cancel Java work.
- Do not automatically retry mutations after a lost response. Use request IDs and bounded duplicate detection; return an unknown outcome when completion cannot be established.
- Use loopback-only authenticated endpoints, private descriptors, bounded requests and explicit operations. Generic shell or arbitrary script execution is outside the initial tool API.

## Storage and project layout

Ghidra projects store the analysis database. Private instance descriptors provide discovery. Each headless import has its own directory containing the staged binary, project and logs.

```text
python/ghidra_mcp/                  MCP tools, bridge client, sessions, jobs and debugger
java/src/main/java/ghidramcp/       Bridge, analysis engine and GUI plugin
java/ghidra_scripts/                Persistent headless bootstrap
schemas/                            Bridge request and MCP tool schemas
scripts/                            Build, install and integration checks
tests/                              Unit tests and integration fixtures
```

## References

- Official MCP Python SDK: https://github.com/modelcontextprotocol/python-sdk
- MCP tool schemas/results: https://modelcontextprotocol.io/specification/2025-06-18/server/tools
- Ghidra Headless Analyzer: https://github.com/NationalSecurityAgency/ghidra/blob/master/Ghidra/RuntimeScripts/support/analyzeHeadlessREADME.md
- Runtime and compiler requirements are in `Ghidra/application.properties` in the Ghidra installation.

## Native debugger sessions

The Python session manager also owns a separate `DebuggerManager`. Typed `debug_*` MCP tools
use radare2's NUL-delimited pipe protocol to drive an owned native Linux inferior. This path
is MCP → Python → radare2 → process; it does not traverse the Java bridge or create Ghidra
Debugger traces. Native hardware execution breakpoints, exact file-backed stdin, process memory,
registers and output are exposed without a generic command or shell tool. Stopped-process memory
and register writes require the expected prior value and verify their result. Debugger IDs and
static Ghidra session IDs are distinct. The private bridge protocol remains unchanged.

Each session has a serialized command lock, bounded reads, an execution deadline with SIGINT
recovery, and a separate close lock. Interrupt and close can operate during continue. A
transport timeout or cancellation closes the debugger to avoid consuming stale pipe responses.
The server signals only inferiors whose TracerPid matches its owned debugger. Graceful debugger
quit allows the inferior's wait status to be consumed before a bounded process-group fallback.
Input/output profiles and executable snapshots remain in the private session workspace.

This is native execution with user permissions, not an isolation boundary. Launch uses an
executable snapshot (affecting `$ORIGIN`); remote debugging, attach, interactive input and
emulation are deferred. Future Ghidra Debugger integration can consume this typed interface,
but is not implemented by this backend.
