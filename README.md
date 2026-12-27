# Ghidra MCP

Use Ghidra from a local MCP client to decompile functions, trace callers, search memory and edit a program database. The Python stdio server exposes 55 tools and connects to Ghidra's GUI or a managed headless worker. Native Linux debugging uses radare2.

## Architecture

```mermaid
flowchart TD
    Client[MCP client] -->|MCP over stdio| Server[Local Python MCP server]
    Server -->|Authenticated loopback HTTP| GUI[Ghidra GUI extension]
    Server -->|Authenticated loopback HTTP| Worker[Headless Ghidra worker]
    Server -->|Native debugger tools| R2[radare2]
    GUI --> Open[Open program in CodeBrowser]
    Worker --> Project[Program in a dedicated Ghidra project]
    R2 --> Process[Local Linux process]
```

Each Ghidra session selects one program. GUI and headless sessions run the same Java analysis engine inside their respective Ghidra processes. For native debugging, the Python server starts radare2 and returns a separate debugger session ID. [Architecture details](ARCHITECTURE.md)

## Install

You need Linux, Ghidra 12.2, JDK 25 or newer and Python 3.12 or newer. Install radare2 for the optional native debugger.

### From a release

1. Download the Python wheel and the Ghidra extension ZIP from [GitHub Releases](https://github.com/Yann32CEO/ghidra_mcp/releases).
2. In the directory where you want to keep the server, install the wheel in a virtual environment.

   ```bash
   python3 -m venv .venv
   .venv/bin/python -m pip install /path/to/ghidra_local_mcp-0.8.1-py3-none-any.whl
   ```

3. In the Ghidra project window, choose **File → Install Extensions**, click the green plus button and select the downloaded extension ZIP. Restart Ghidra.
4. Configure your MCP client using the absolute paths to the server and your Ghidra installation, as shown below.

### From source

With uv installed, run these commands in the repository root. Set `GHIDRA_INSTALL_DIR` to your extracted Ghidra installation. The build uses Ghidra's bundled Gradle wrapper.

```bash
export GHIDRA_INSTALL_DIR="$HOME/Downloads/ghidra_12.2_PUBLIC"
uv sync --frozen --group dev
./scripts/build-extension.sh
.venv/bin/python scripts/install-extension.py
```

The installer places the extension in `~/.config/ghidra/ghidra_12.2_PUBLIC/Extensions/GhidraMCP` and backs up any previous installation. Restart Ghidra after installing.

## Connect your client

Configure your local stdio MCP host with the paths from your installation. For clients that use `mcpServers`, the entry looks like this.

```json
{
  "mcpServers": {
    "ghidra": {
      "command": "/absolute/path/to/.venv/bin/ghidra-mcp",
      "env": {
        "GHIDRA_INSTALL_DIR": "/absolute/path/to/ghidra_12.2_PUBLIC"
      }
    }
  }
}
```

For a GUI session, open a program in Ghidra's CodeBrowser. Choose **File → Configure → Configure All Plugins**, enable **GhidraMCPPlugin**, and save the tool configuration. In your MCP client, call `list_instances`, then `list_programs` and `open_session` with the returned IDs. **Tools → Toggle MCP Bridge** stops or restarts the GUI bridge.

For a headless session, call `import_binary` with the absolute path to a local binary and poll `get_job` until the job returns a session ID.

## Tools

| Group | Tools |
| --- | --- |
| Sessions | `list_instances`, `list_programs`, `open_session`, `close_session` |
| Program/functions | `get_program_info`, `list_functions`, `get_function` |
| Inspection | `decompile_function`, `get_disassembly`, `search_strings`, `get_xrefs`, `get_function_cfg`, `list_external_symbols`, `get_function_context`, `get_call_graph` |
| Memory/decoding | `get_memory_map`, `read_memory`, `search_memory`, `decode_instructions`, `patch_memory` |
| Analysis repair | `clear_listing`, `disassemble_range`, `create_function`, `set_function_body`, `set_instruction_flow` |
| Datatypes | `list_data_types`, `get_data_at`, `create_structure`, `apply_data_type` |
| Edits | `rename_function`, `rename_symbol`, `set_comment`, `save_program` |
| GUI | `get_current_location`, `get_selection`, `navigate_to` |
| Headless/jobs | `import_binary`, `start_analysis`, `get_job`, `cancel_job` |

All program operations take `session_id`. Addresses are strings such as `ram:00401136`. Function tools accept an address within a function; xrefs address one exact location. Paginated tools return `next_offset`; disassembly returns `next_address`. Revisions identify the program state when a result was produced. Repeated offset queries across intervening edits are not a consistent snapshot.

`get_function_context` combines pseudocode, a signature, direct callers/callees, and referenced defined strings. Output is bounded. Indirect calls and computed string references may be unresolved. `search_strings` searches Ghidra-defined strings in loaded memory; `include_non_loaded=true` adds file-only sections such as `.comment` and `.strtab`. `raw=true` instead scans initialized bytes for printable UTF-8 runs (`min_length`, default 4), which finds text that Ghidra's ASCII analyzer cut short at a non-ASCII byte or never defined. The query matches anywhere in a run; `value` holds its first 4096 characters, with `truncated` set for longer runs. `list_functions(exclude_thunks=true, compact=true)` drops PLT stubs and `<EXTERNAL>` entries and returns only address, name, size and thunk. These options need bridge 0.5.0; with an older one the server refuses them with `BRIDGE_UPGRADE_REQUIRED` instead of letting the bridge ignore them.

`get_xrefs` returns every reference Ghidra records. With `direction=to`, `exclude_metadata=true` (bridge 0.5.1) drops the ones that are bookkeeping rather than use: "Entry Point" markers, non-loaded file structures such as ELF section headers, and frame tables such as `.eh_frame` and `.pdata`. It keeps every reference made by an instruction, even one inside a frame table, and pointers in `.init_array`, `.got`, vtables and exception handler tables, and paging counts only the references kept.

`list_external_symbols` lists Ghidra's external functions and data. Filter by case-insensitive name substring or exact library, then pass a result's external address or one of its mapped `thunk_addresses` to `get_xrefs`. References can lead through a pointer or thunk before reaching a caller.

`get_function_cfg` accepts any address inside a function and returns Ghidra basic blocks with inclusive bounds and static jump and fallthrough edges. When a function body covers only part of a basic block, each contiguous range inside the body is reported separately. A fallthrough at a cut can point outside the body. An unresolved computed jump has `unresolved: true`. An edge can lead outside the function or beyond the returned block limit. Check `truncated` when using block and edge limits.

`get_call_graph` walks direct call references from the containing function, with depth and node/edge limits. Indirect calls may be absent. `search_memory` scans initialized bytes for an exact pattern or a mask; optional start/end addresses must lie in one initialized memory block. `patch_memory` is a guarded database edit: the expected bytes must match, the range must be initialized, and the patch is limited to 4096 bytes. It clears aligned listing units in that range, then you can decode or disassemble the changed bytes. Patches remain unsaved until `save_program`.

`list_data_types` returns full datatype paths. `create_structure` creates a fixed layout under `/MCP` using existing fixed-size types and explicit offsets; gaps become padding. `apply_data_type` places a type at an initialized address after conflicting listing units are cleared. Paths may name built-in types the program has not used yet (`/qword`, `/string-utf8`), take an array suffix (`/char[16]`, `/MCP/Entry[4][2]`), or name a variable-length string type, which is sized from its terminator in memory or by an explicit `length`; arrays and `length` need bridge 0.5.0. Edits check their arguments and preconditions (names, including one already used at the same address, ranges, expected bytes, decodability, overlapping code or data) before opening a Ghidra transaction, so those refusals leave `revision` unchanged. An error found only while the change is applied is rolled back but still advances `revision`: for example, `RANGE_ESCAPE` when Ghidra's disassembler defines code outside the requested range. `get_data_at` reports the type, value and bounded top-level components.

## Working around truncated functions and undefined code

`get_disassembly` reads Ghidra's existing listing; it does not decode undefined bytes. It now reports `gaps` explicitly, including gaps before a paginated continuation. `next_address` is the next defined instruction; `next_byte_address` is the byte immediately after the returned instructions. Function metadata includes inclusive `body_ranges` and a truncation indicator. Decompilation states that it follows the current function body and control-flow model.

For a function ending at a trap instruction such as `UD2`:

1. Use `get_function` to inspect its actual body. Use `get_memory_map` to find the containing executable block.
2. Read the region after the terminator with `read_memory`, then inspect it with `decode_instructions`.
3. Decoding is a read-only linear preview, independent of listing definitions and function boundaries. It stops on undecodable/unreadable bytes and reports `stop_reason`; it does not silently skip the failure. It does not follow branches or infer signal-handler control flow.
4. If the preview establishes valid code, `disassemble_range(start, end)` defines instructions across the explicit inclusive range. Conflicting defined data requires a separate `clear_listing` call. Partial instructions are rejected; failed repairs roll back.
5. Use `create_function(address, ranges, name)` to decompile a separate recovered code region, or `set_function_body(address, ranges)` to correct the original function's exact body. Ranges are explicit and inclusive; overlap with another function is rejected.
6. Use `set_instruction_flow` only when control-flow evidence supports an explicit override. It changes Ghidra's metadata without changing executable bytes. `clear_fallthrough=true` and `flow_override="NONE"` reset the respective overrides. Enlarging a body or adding a fallthrough does **not** guarantee that the decompiler will continue past exception-raising p-code.
7. Review the resulting analysis before `save_program`.

Bounds: memory reads and preview decoding use at most 65536 bytes per request; listing disassembly is limited to a 65536-byte range. Clear/body operations are limited to 1 MiB; function bodies accept up to 128 ranges. Clearing definitions removes associated references but preserves bytes, function objects and processor context.

After an update, restart Ghidra or reopen the headless worker to load the new bridge, then restart the Python server from your MCP client. The Python server compares each request with the capabilities the bridge advertises: an operation, or an argument such as `raw`, `exclude_metadata` or an array datatype path, that needs one an older bridge lacks is refused with `BRIDGE_UPGRADE_REQUIRED` and never sent. A behaviour change inside an existing operation (for example, bridge 0.5.0 skipping non-loaded sections in `search_strings` by default) is not detected, so after reinstalling the extension check `bridge_version` with `list_instances`.

## Headless use

1. `import_binary(binary_path="/absolute/path/to/binary")` returns a job ID. Optional `analyze=false` skips initial analysis; optional `language_id` and `compiler_id` select an architecture/compiler for inputs that need it. Optional `base_address` (hex such as `0x08000000` or `ram:08000000`, requires `language_id`) loads the file as raw bytes at that address with Ghidra's `BinaryLoader`, for firmware and other images with no recognised header. Segmented `segment:offset` addresses (x86 real mode) are not supported. The memory block starts at that address, while the reported `image_base` stays `0`. If Ghidra rejects the address (an unknown space, or out of range for the language), the job fails with `IMPORT_FAILED` instead of loading at the wrong base. Optional `analysis_timeout_seconds` (1–86400, requires analysis) replaces `GHIDRA_MCP_ANALYSIS_TIMEOUT` for this import, and `get_job` reports it as `analysis.timeout_seconds`.
2. Poll `get_job(job_id=...)`. While auto-analysis runs, `analysis` reports the active analyzer and how long it has run, queued tasks, the slowest completed analyzers, and function/instruction/data counts. It refreshes every two seconds; a growing `seconds_since_update` means the import JVM has stopped reporting. Analysis that hits `timeout_seconds` finishes with `analysis.state` `timed_out_or_cancelled` and the program is left partially analyzed. The main imported program is not re-analyzed when the worker opens it. Secondary programs from container formats, such as extra APK DEX files, are not covered by the import timeout or by progress reporting. The worker analyzes them during `starting_bridge`, before the session exists, with no Ghidra time limit; if that takes longer than 300 s the job fails with `STARTUP_TIMEOUT` and the worker is stopped. If the packaged progress script is missing, the job carries a `warnings` entry: progress is unavailable and a timed-out main program is re-analyzed the same way. If the import process stops before analysis ends, `analysis.state` reads `interrupted`; `unreported` means the import process exited cleanly but the end of analysis was not observed. Usually no analysis task was queued; rarely, an error outside an analyzer ended analysis early or the final snapshot could not be written. The whole import phase is allowed `timeout_seconds` plus 300 s for loading and saving, after which the job fails with `IMPORT_TIMEOUT`. On completion, `result.session_id` is ready for the same inspection/edit tools used in GUI sessions. `result.programs` lists all imported programs. Container formats such as multi-DEX APKs can produce several programs; use `open_session(instance_id=result.instance_id, program_id=...)` to inspect each one. The default session targets the first program Ghidra opens; it does not identify the application entry point automatically.
3. For further auto-analysis, call `start_analysis(session_id=...)` and poll its job. Cancellation is cooperative and may leave partial analysis changes.
4. `save_program` persists changes. `close_session(save=true)` also saves. `close_session(save=false)` discards edits made since the last save when closing the final session of an owned headless worker. A headless worker this server did not start (`list_instances` shows `owned_by_this_server: false`, for example one left by a previous server process) keeps running after `close_session` unless you pass `stop_worker=true`; GUI instances are never stopped.

Initial import/analysis finishes and saves a baseline before the persistent worker opens it. The default worker limit is one per Python server. Set `GHIDRA_MCP_MAX_WORKERS` to a positive integer (for example `2`) before starting the server to allow concurrent imports and independent headless sessions. Each worker uses up to the configured Java heap (`GHIDRA_MAXMEM`, default `1G`) plus JVM overhead and two analysis CPUs. Close every session attached to a worker to release it. Imports reclaim slots from all exited workers. `get_job` does the same, but only when its own job's worker has exited. A completed job reports `session_alive`; when false, `stage` is `worker_stopped` (with `worker_exit_code`) or `session_closed`, and its `session_id` is no longer usable; closing an owned worker also cleans up after a lost shutdown reply. Explicit `BUSY` refusals and failed saves preserve the session. Closing the MCP server stops workers it owns and leaves GUI instances running. Closing a GUI session detaches it; it does not discard that GUI program's edits.

Artifacts and logs are stored under a private `~/.local/state/ghidra-mcp/session-<id>/` directory (`$XDG_STATE_HOME/ghidra-mcp/` when that is set). Ghidra rejects project paths containing hidden directory components, so `~/ghidra-mcp-workspaces/<job-id>` is a symlink to each project's artifact directory. The completed job returns both `project_directory` (the visible alias) and `artifact_directory` (the real storage). Use the visible alias when opening its `project.gpr` in Ghidra after closing the worker. Aliases and saved artifacts remain available after shutdown.

Reopening an existing project headlessly through a dedicated MCP tool is deferred; reopening it in the GUI and attaching a session is supported. Do not open a project's GUI while its headless worker owns that project.

## Debugger sessions

Requires native Linux and `r2` on PATH (validated with radare2 5.9.8, x86-64).
Debuggers are managed by the Python server and work without a Ghidra GUI or headless worker.
They execute the target on the workstation with the current user's permissions; this backend
provides no sandbox. Runtime process state uses `debug_session_id`, independently of static
Ghidra `session_id`. It does not create a Ghidra Debugger trace or update static program bytes.

| Tools | Purpose |
| --- | --- |
| `debug_launch`, `debug_list_sessions`, `debug_status`, `debug_close_session` | Own and inspect native debugger sessions |
| `debug_set_breakpoint`, `debug_remove_breakpoint` | Hardware execution breakpoints by default; optional software breakpoints |
| `debug_continue`, `debug_step`, `debug_interrupt` | Bounded execution, instruction stepping, interruption |
| `debug_read_registers`, `debug_read_memory`, `debug_get_memory_map` | Inspect stopped live process state |
| `debug_write_register`, `debug_write_memory` | Guarded, verified writes to stopped process state |
| `debug_read_output` | Page through exact stdout/stderr bytes and readable text |

For example, run the system `printf` executable and read its output. Replace `ID` with the `debug_session_id` from the launch result.

```text
debug_launch(binary_path="/usr/bin/printf", argv=["hello"])
debug_read_registers(debug_session_id=ID)
debug_continue(debug_session_id=ID)
debug_read_output(debug_session_id=ID)
debug_close_session(debug_session_id=ID)
```

`stdin_hex` is strict even-length hex (maximum 1 MiB), staged in a private file. No newline
is added; reads see EOF after those bytes. Input cannot be appended after launch. `argv` excludes
argv[0] and is encoded literally in the launch profile; no shell evaluates arguments. `cwd`
defaults to the original binary's parent. Launch snapshots the executable into a private artifact
directory, preserves its bytes, and makes that copy executable, supporting downloaded crackmes
without modifying the original. This changes `$ORIGIN` and argv[0]; binaries with libraries
relative to their original executable may need a future launch mode. Artifact paths and SHA-256
are returned. Streams remain as private files after session close; captured output is spooled to
disk, so long-running noisy targets can grow those files.

Launch stops at the loader/initial entry stop. Addresses are literal hexadecimal process
addresses (`0x401000` or `ram:00401000`), with no expressions or command evaluation. Results
encode pointers as hex strings. PIE/shared-library addresses depend on runtime mappings; use
`debug_get_memory_map` to determine module addresses before setting breakpoints. Reads stop at
a readable mapping boundary and report partial results.

Four simultaneous sessions and four hardware execution breakpoints per session are allowed.
Hardware breakpoints preserve code bytes; software breakpoints can change checksummed code.
Unsupported hardware breakpoints fail without conversion to software breakpoints. The backend
also verifies executable mappings and reports installed breakpoint metadata.

Continue/step wait at most 30 seconds before sending SIGINT, with up to five seconds of recovery.
If recovery fails or the request is cancelled, the owned debugger is closed. An explicit
`debug_interrupt` bypasses the command lock. Register/memory/breakpoint operations require a
stopped process. Writes require an expected current value, verify the result, and memory writes
are limited to writable mappings. `debug_status` and output reads remain available while running.
Closing a session or shutting down the server kills its owned inferior and stops its debugger;
it leaves user GUI programs alone. Process attachment, remote targets, Windows PE execution,
interactive stdin, watchpoints, and emulation are outside this version.

Reload the `ghidra` MCP server to discover new tools after updating. A Ghidra GUI restart is
not required for these Python-side tools.

## Behavior and limits

- A session stays attached to its program when GUI tabs change. Cursor/selection tools require that program to be active. `navigate_to` can activate it. Closing the program invalidates its sessions.
- GUI-only tools return `UNSUPPORTED_CAPABILITY` headlessly.
- Edits use transactions. Failed edits roll back. Operations that require writes return `PROJECT_BUSY` when another transaction is active.
- Java operations are serialized per bridge. Each tool has bounded output; decompilation has a timeout. Bridge timeouts request cancellation. A lost response can leave the operation's outcome unknown; edits are not retried automatically.
- The bridge uses loopback HTTP, per-instance tokens, private instance descriptors, and rejects browser Origin headers. Descriptors contain credentials and should not be shared.
- Arbitrary script/shell execution tools, automatic vulnerability verdicts, and external model calls are not implemented. Static patches and debugger writes are explicit, expected-value guarded operations.
- This first release targets Linux and Ghidra 12.2. Small ELF tests establish functionality; large, obfuscated and other-architecture inputs need further coverage. Idle worker expiry and cross-client worker quotas are deferred.

## Configuration

| Environment variable | Default |
| --- | --- |
| `GHIDRA_INSTALL_DIR` | `~/Downloads/ghidra_12.2_PUBLIC` |
| `GHIDRA_MCP_RUNTIME_DIR` | `~/.local/run/ghidra-mcp` |
| `GHIDRA_MCP_WORKSPACE` | A fresh private `session-<id>` directory under `${XDG_STATE_HOME:-~/.local/state}/ghidra-mcp` |
| `GHIDRA_MCP_MAX_WORKERS` | `1` (positive integer; per Python server) |
| `GHIDRA_MCP_ANALYSIS_TIMEOUT` | `180` (seconds of import auto-analysis per program) |
| `GHIDRA_MCP_RADARE2` | `r2` (executable name or absolute path) |
| `GHIDRA_MAXMEM` | `1G` for managed headless launches unless already set |

Set the same runtime directory in the Ghidra process and Python server when overriding discovery. Do not point the artifact workspace at a disposable cache if you want to retain saved projects.

## Validation

From the source checkout, build the extension and install the dev dependencies as shown above. The following commands use GCC and write test output to a private directory.

```bash
CHECK="${XDG_STATE_HOME:-$HOME/.local/state}/ghidra-mcp/check"
mkdir -p -m 700 "$CHECK"
gcc -g -O0 -fno-pie -no-pie tests/sample.c -o "$CHECK/sample"
.venv/bin/ruff check python scripts tests
.venv/bin/pytest -q --basetemp="$CHECK/pytest"
.venv/bin/python scripts/smoke-test.py "$CHECK/sample"
.venv/bin/python scripts/tool-expansion-smoke-test.py
```

The headless smoke test launches a real MCP client and JVM, checks queries/edits, authentication, rollback, saving/discard, jobs and cleanup. It prints its private artifact directory and writes `summary.json` with the saved project's visible alias. For GUI coverage, use that alias:

```bash
CHECK="${XDG_STATE_HOME:-$HOME/.local/state}/ghidra-mcp/check"
.venv/bin/python scripts/gui-smoke-test.py "$HOME/ghidra-mcp-workspaces/JOB_ID" \
  "$CHECK/sample"
```

The GUI test requires `Xvfb`, `xvfb-run`, `javac`, and `jar`. It opens a disposable real CodeBrowser on a virtual display and verifies persistence, navigation, selection, tab changes, edits and program closure. It modifies its test project. The test harness is not included in the extension.

The analysis-repair regression can run against a staged extension without replacing the running GUI's classes:

```bash
.venv/bin/python scripts/repair-smoke-test.py
# Optional: also verify byte decoding on a separate import of a specific binary:
.venv/bin/python scripts/repair-smoke-test.py /absolute/path/to/binary
```

It builds a fixture with undefined code after `UD2`, checks non-mutating preview, gap visibility, transactional disassembly, function creation/body edits, flow metadata, overlap rejection and rollback. The optional binary must contain a function named `main` with omitted bytes immediately after its body; it is inspected in a separate disposable project and is never executed. The fixture demonstrates recovered-tail decompilation; it does not claim generic exception-flow recovery.

For container imports, `.venv/bin/python scripts/import-smoke-test.py /path/to/app.apk classes.dex classes2.dex` checks the expected program names, opens a session for each one, and verifies worker cleanup. Use `--decompile PROGRAM FUNCTION` to check a particular function.

Run the native debugger regression on x86-64 Linux with GCC, binutils and radare2 installed.

```bash
.venv/bin/python scripts/debugger-smoke-test.py
```

The test builds its fixture from `tests/debug_fixture.c`. It verifies breakpoint stops, raw input and output, guarded memory and register writes, timeout recovery, interruption and process cleanup through the MCP stdio transport.
