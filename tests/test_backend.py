import asyncio
import json
from pathlib import Path

import httpx
import pytest
from ghidra_mcp.backend import BridgeClient, BridgeError, Config, Manager


@pytest.mark.parametrize(
    "endpoint",
    [
        "http://example.com:80",
        "https://127.0.0.1:1234",
        "http://127.0.0.1:1234/rpc",
        "http://user:password@127.0.0.1:1234",
        "http://127.0.0.1:1234?redirect=evil",
    ],
)
def test_descriptor_rejects_nonlocal_or_ambiguous_endpoints(endpoint):
    with pytest.raises(BridgeError, match="INVALID_DESCRIPTOR"):
        BridgeClient(
            {"endpoint": endpoint, "api_version": "1", "token": "secret", "instance_id": "id"}
        )


async def test_health_requires_same_instance():
    client = BridgeClient(
        {
            "endpoint": "http://127.0.0.1:1234",
            "api_version": "1",
            "token": "secret",
            "instance_id": "expected",
        }
    )
    await client.http.aclose()
    client.http = httpx.AsyncClient(
        base_url="http://127.0.0.1:1234",
        transport=httpx.MockTransport(
            lambda request: httpx.Response(
                200, json={"instance_id": "different", "api_version": "1"}
            )
        ),
    )
    try:
        with pytest.raises(BridgeError, match="INSTANCE_MISMATCH"):
            await client.health()
    finally:
        await client.close()


async def test_registry_ignores_public_files_and_symlinks(tmp_path):
    manager = Manager(Config(runtime=tmp_path / "runtime", workspace=tmp_path / "workspace"))
    descriptor = {"instance_id": "safe", "token": "secret"}
    safe = manager.config.runtime / "safe.json"
    safe.write_text(json.dumps(descriptor))
    safe.chmod(0o600)
    public = manager.config.runtime / "public.json"
    public.write_text(json.dumps({**descriptor, "instance_id": "public"}))
    public.chmod(0o644)
    (manager.config.runtime / "link.json").symlink_to(safe)
    assert list(manager.descriptors()) == [descriptor]
    await manager.close()


async def test_cancel_before_import_task_starts_releases_worker_slot(tmp_path):
    # This exercises a real asyncio cancellation race without starting a JVM.
    manager = Manager(Config(runtime=tmp_path / "runtime", workspace=tmp_path / "workspace"))
    binary = tmp_path / "binary"
    binary.write_bytes(b"test")
    try:
        job = await manager.import_binary(str(binary))
        result = await manager.get_job(job["job_id"], cancel=True)
        assert result["state"] == "cancelled"
        assert not manager.workers
        second = await manager.import_binary(str(binary))
        assert (await manager.get_job(second["job_id"], cancel=True))["state"] == "cancelled"
    finally:
        await manager.close()


async def test_failed_import_reports_error_and_releases_worker(tmp_path):
    fake = tmp_path / "fake-ghidra"
    (fake / "support").mkdir(parents=True)
    command = fake / "support/analyzeHeadless"
    command.write_text("#!/bin/sh\nexit 7\n")
    command.chmod(0o700)
    manager = Manager(
        Config(ghidra=fake, runtime=tmp_path / "runtime", workspace=tmp_path / "workspace")
    )
    binary = tmp_path / "binary"
    binary.write_bytes(b"test")
    try:
        job = await manager.import_binary(str(binary))
        await asyncio.wait_for(manager.tasks[job["job_id"]], 5)
        status = await manager.get_job(job["job_id"])
        assert status["state"] == "failed"
        assert status["error"]["code"] == "IMPORT_FAILED"
        assert Path(status["log_path"]).exists()
        assert not manager.workers
    finally:
        await manager.close()
        (Path.home() / "ghidra-mcp-workspaces" / job["job_id"]).unlink(missing_ok=True)


async def test_old_bridge_reports_actionable_upgrade_before_repair_call():
    client = BridgeClient(
        {
            "endpoint": "http://127.0.0.1:1234",
            "api_version": "1",
            "token": "secret",
            "instance_id": "old",
            "capabilities": ["inspect"],
        }
    )
    try:
        with pytest.raises(BridgeError, match="BRIDGE_UPGRADE_REQUIRED"):
            await client.call("decode_instructions", "program", {"address": "ram:00401000"})
    finally:
        await client.close()


async def test_v03_tools_report_actionable_bridge_upgrade():
    client = BridgeClient(
        {
            "endpoint": "http://127.0.0.1:1234",
            "api_version": "1",
            "token": "secret",
            "instance_id": "old",
            "capabilities": ["inspect", "edit", "analysis", "memory", "analysis_repair"],
        }
    )
    try:
        with pytest.raises(BridgeError, match="BRIDGE_UPGRADE_REQUIRED"):
            await client.call("patch_memory", "program", {"address": "ram:00401000"})
        with pytest.raises(BridgeError, match="BRIDGE_UPGRADE_REQUIRED"):
            await client.call("create_structure", "program", {"name": "Header"})
    finally:
        await client.close()


@pytest.mark.parametrize("value", ["1", "2", "4"])
def test_worker_limit_environment(monkeypatch, value):
    monkeypatch.setenv("GHIDRA_MCP_MAX_WORKERS", value)
    assert Config().max_workers == int(value)


@pytest.mark.parametrize("value", ["0", "-1", "invalid"])
def test_worker_limit_rejects_invalid_environment(monkeypatch, value):
    monkeypatch.setenv("GHIDRA_MCP_MAX_WORKERS", value)
    with pytest.raises(ValueError):
        Config()


async def test_concurrent_imports_obey_two_worker_limit(tmp_path):
    manager = Manager(
        Config(runtime=tmp_path / "runtime", workspace=tmp_path / "workspace", max_workers=2)
    )
    binary = tmp_path / "binary"
    binary.write_bytes(b"test")
    gate = asyncio.Event()

    async def pending_import(*args):
        await gate.wait()

    manager._import = pending_import
    try:
        results = await asyncio.gather(
            *(manager.import_binary(str(binary)) for _ in range(3)), return_exceptions=True
        )
        assert sum(isinstance(r, dict) for r in results) == 2
        errors = [r for r in results if isinstance(r, BridgeError)]
        assert len(errors) == 1 and errors[0].code == "WORKER_LIMIT"
        assert len(manager.workers) == 2
    finally:
        await manager.close()


async def test_exited_ready_worker_releases_slot_and_stale_sessions(tmp_path):
    from unittest.mock import AsyncMock

    from ghidra_mcp.backend import Session, Worker

    manager = Manager(Config(runtime=tmp_path / "runtime", workspace=tmp_path / "workspace"))
    process = await asyncio.create_subprocess_exec("/bin/true")
    await process.wait()
    done = asyncio.create_task(asyncio.sleep(0))
    await done
    manager.workers["dead"] = Worker("dead", process=process, instance_id="dead-instance")
    manager.tasks["dead"] = done
    manager.sessions["old"] = Session("dead-instance", "program")
    manager.sessions["gui"] = Session("user-gui", "program")
    manager.analysis_jobs["analysis"] = ("dead-instance", "old")
    client = AsyncMock()
    manager.clients["dead-instance"] = client
    binary = tmp_path / "binary"
    binary.write_bytes(b"test")
    gate = asyncio.Event()

    async def pending_import(*args):
        await gate.wait()

    manager._import = pending_import
    try:
        job = await manager.import_binary(str(binary))
        assert job["job_id"] in manager.workers and "dead" not in manager.workers
        assert "old" not in manager.sessions and "gui" in manager.sessions
        assert "analysis" not in manager.analysis_jobs
        client.close.assert_awaited_once()
    finally:
        await manager.close()


async def test_import_phase_exit_does_not_release_slot(tmp_path):
    from ghidra_mcp.backend import Worker

    manager = Manager(Config(runtime=tmp_path / "runtime", workspace=tmp_path / "workspace"))
    process = await asyncio.create_subprocess_exec("/bin/true")
    await process.wait()
    task = asyncio.create_task(asyncio.Event().wait())
    manager.workers["starting"] = Worker("starting", process=process)
    manager.tasks["starting"] = task
    try:
        await manager._reap_dead_workers()
        assert "starting" in manager.workers
    finally:
        await manager.close()


@pytest.mark.parametrize("error", ["CONNECTION_LOST", "INSTANCE_NOT_FOUND", "BUSY", "SAVE_FAILED"])
async def test_close_handles_transport_loss_but_preserves_refusals(tmp_path, error):
    from unittest.mock import AsyncMock

    from ghidra_mcp.backend import Session, Worker

    manager = Manager(Config(runtime=tmp_path / "runtime", workspace=tmp_path / "workspace"))
    process = await asyncio.create_subprocess_exec("/bin/sleep", "60", start_new_session=True)
    worker = Worker("job", process=process, instance_id="owned")
    manager.workers["job"] = worker
    manager.sessions["session"] = Session("owned", "program")
    client = AsyncMock()
    client.call.side_effect = BridgeError(error, "simulated failure")
    manager.clients["owned"] = client
    try:
        if error in ("BUSY", "SAVE_FAILED"):
            with pytest.raises(BridgeError, match=error):
                await manager.close_session("session", save=error == "SAVE_FAILED")
            assert process.returncode is None
            assert "job" in manager.workers and "session" in manager.sessions
        else:
            result = await manager.close_session("session")
            assert result == {"closed": True, "saved": False, "worker_stopped": True}
            assert process.returncode is not None
            assert not manager.workers and not manager.sessions
    finally:
        await manager.stop_process(worker)
        await manager._forget_worker(worker)
        await manager.close()


async def test_import_passes_progress_prescript_only_when_analyzing(tmp_path):
    fake = tmp_path / "fake-ghidra"
    (fake / "support").mkdir(parents=True)
    argv = tmp_path / "argv"
    command = fake / "support/analyzeHeadless"
    command.write_text(f'#!/bin/sh\nprintf "%s\\n" "$@" >> {argv}\nexit 7\n')
    command.chmod(0o700)
    manager = Manager(
        Config(
            ghidra=fake,
            runtime=tmp_path / "runtime",
            workspace=tmp_path / "workspace",
            analysis_timeout=42,
        )
    )
    binary = tmp_path / "binary"
    binary.write_bytes(b"test")
    jobs = []
    try:
        for analyze in (True, False):
            job = await manager.import_binary(str(binary), analyze=analyze)
            jobs.append(job["job_id"])
            await asyncio.wait_for(manager.tasks[job["job_id"]], 5)
            args = argv.read_text().splitlines()
            argv.unlink()
            assert args[args.index("-analysisTimeoutPerFile") + 1] == "42"
            if analyze:
                script_dir = Path(args[args.index("-scriptPath") + 1])
                script = Path(args[args.index("-preScript") + 1])
                assert script.is_absolute() and script == script_dir / "McpAnalysisProgress.java"
                assert script.is_file()
                assert args[args.index("-preScript") + 2].endswith("analysis-progress.json")
                assert "-noanalysis" not in args
            else:
                assert "-preScript" not in args and "-noanalysis" in args
    finally:
        await manager.close()
        for jid in jobs:
            (Path.home() / "ghidra-mcp-workspaces" / jid).unlink(missing_ok=True)


async def test_get_job_reports_import_analysis_progress(tmp_path):
    import time

    manager = Manager(Config(runtime=tmp_path / "runtime", workspace=tmp_path / "workspace"))
    binary = tmp_path / "binary"
    binary.write_bytes(b"test")

    async def pending_import(*args):
        await asyncio.Event().wait()

    manager._import = pending_import
    try:
        job = await manager.import_binary(str(binary))
        manager.jobs[job["job_id"]].update(state="running", stage="import_and_analysis")
        status = await manager.get_job(job["job_id"])
        assert "analysis" not in status and status["elapsed_seconds"] >= 0
        now = time.time() * 1000
        progress = {
            "state": "analyzing",
            "program": "input.bin",
            "started_at_ms": now - 30000,
            "updated_at_ms": now - 10000,
            "active_analyzer": "Decompiler Switch Analysis",
            "active_analyzer_ms": 12000,
            "functions": 1200,
        }
        path = manager.config.workspace / job["job_id"] / "analysis-progress.json"
        path.write_text(json.dumps(progress))
        analysis = (await manager.get_job(job["job_id"]))["analysis"]
        assert analysis["active_analyzer"] == "Decompiler Switch Analysis"
        assert analysis["analysis_seconds"] == 20.0
        assert analysis["seconds_since_update"] >= 10
        assert analysis["timeout_seconds"] == 180
        path.write_text("{truncated")
        assert "analysis" not in await manager.get_job(job["job_id"])
        path.write_text(json.dumps({**progress, "state": "ended"}))
        assert "seconds_since_update" not in (await manager.get_job(job["job_id"]))["analysis"]
        # A snapshot left mid-analysis by a dead import JVM is not presented as a live stall.
        path.write_text(json.dumps(progress))
        manager.jobs[job["job_id"]].update(state="cancelled", stage="cancelled")
        analysis = (await manager.get_job(job["job_id"]))["analysis"]
        assert analysis["state"] == "interrupted" and "seconds_since_update" not in analysis
        # A clean import exit without an end callback (no analysis task queued) is not a crash.
        manager.jobs[job["job_id"]].update(state="running", stage="starting_bridge")
        manager.jobs[job["job_id"]]["import_exit_code"] = 0
        analysis = (await manager.get_job(job["job_id"]))["analysis"]
        assert analysis["state"] == "unreported" and "seconds_since_update" not in analysis
    finally:
        await manager.close()


async def test_get_job_reconciles_dead_ready_worker(tmp_path):
    from ghidra_mcp.backend import Session, Worker

    manager = Manager(Config(runtime=tmp_path / "runtime", workspace=tmp_path / "workspace"))
    process = await asyncio.create_subprocess_exec("/bin/sh", "-c", "exit 9")
    done = asyncio.create_task(asyncio.sleep(0))
    await done
    manager.workers["job"] = Worker("job", process=process, instance_id="iid")
    manager.tasks["job"] = done
    manager.sessions["sid"] = Session("iid", "program")
    manager.jobs["job"] = {
        "job_id": "job",
        "state": "completed",
        "stage": "ready",
        "started_at": 0.0,
        "finished_at": 5.0,
        "result": {"session_id": "sid", "instance_id": "iid"},
    }
    try:
        assert manager._describe_import("job")["session_alive"]
        await process.wait()
        status = await manager.get_job("job")
        assert status["state"] == "completed" and status["elapsed_seconds"] == 5.0
        assert status["session_alive"] is False
        assert status["stage"] == "worker_stopped" and status["worker_exit_code"] == 9
        assert "sid" not in manager.sessions and "job" not in manager.workers
    finally:
        await manager.close()


async def test_get_job_reports_closed_session_on_live_worker(tmp_path):
    from ghidra_mcp.backend import Session

    manager = Manager(Config(runtime=tmp_path / "runtime", workspace=tmp_path / "workspace"))
    manager.sessions["other"] = Session("iid", "program")
    manager.jobs["job"] = {
        "job_id": "job",
        "state": "completed",
        "stage": "ready",
        "started_at": 0.0,
        "finished_at": 1.0,
        "result": {"session_id": "closed", "instance_id": "iid"},
    }
    manager.tasks["job"] = asyncio.create_task(asyncio.sleep(0))
    try:
        status = await manager.get_job("job")
        assert status["session_alive"] is False and status["stage"] == "session_closed"
    finally:
        await manager.close()


def _fake_headless(tmp_path, body):
    fake = tmp_path / "fake-ghidra"
    (fake / "support").mkdir(parents=True)
    command = fake / "support/analyzeHeadless"
    command.write_text("#!/bin/sh\n" + body + "\n")
    command.chmod(0o700)
    return fake


async def test_import_phase_timeout_includes_analysis_budget(tmp_path):
    fake = _fake_headless(tmp_path, "exec sleep 30")
    manager = Manager(
        Config(
            ghidra=fake,
            runtime=tmp_path / "runtime",
            workspace=tmp_path / "workspace",
            startup_timeout=0.5,
            analysis_timeout=1,
        )
    )
    binary = tmp_path / "binary"
    binary.write_bytes(b"test")
    try:
        job = await manager.import_binary(str(binary))
        start = asyncio.get_running_loop().time()
        await asyncio.wait_for(manager.tasks[job["job_id"]], 15)
        assert asyncio.get_running_loop().time() - start >= 1.5
        status = await manager.get_job(job["job_id"])
        assert status["state"] == "failed" and status["error"]["code"] == "IMPORT_TIMEOUT"
        assert "1.5s" in status["error"]["message"] and not manager.workers
    finally:
        await manager.close()
        (Path.home() / "ghidra-mcp-workspaces" / job["job_id"]).unlink(missing_ok=True)


async def test_missing_progress_script_does_not_block_import(tmp_path, monkeypatch):
    import ghidra_mcp.backend as backend

    argv = tmp_path / "argv"
    cwd = tmp_path / "cwd"
    fake = _fake_headless(tmp_path, f'printf "%s\\n" "$@" > {argv}; pwd -P > {cwd}; exit 7')
    monkeypatch.setattr(backend, "PROGRESS_SCRIPT", tmp_path / "missing.java")
    manager = Manager(
        Config(ghidra=fake, runtime=tmp_path / "runtime", workspace=tmp_path / "workspace")
    )
    binary = tmp_path / "binary"
    binary.write_bytes(b"test")
    try:
        job = await manager.import_binary(str(binary))
        await asyncio.wait_for(manager.tasks[job["job_id"]], 5)
        args = argv.read_text().splitlines()
        assert "-import" in args and "-analysisTimeoutPerFile" in args
        assert "-preScript" not in args and "-noanalysis" not in args
        status = await manager.get_job(job["job_id"])
        assert "missing.java is missing" in status["warnings"][0]
        # Headless runs in the private artifact directory, never the server's working directory.
        artifact = (manager.config.workspace / job["job_id"]).resolve()
        assert Path(cwd.read_text().strip()) == artifact
    finally:
        await manager.close()
        (Path.home() / "ghidra-mcp-workspaces" / job["job_id"]).unlink(missing_ok=True)


async def test_get_job_on_live_worker_does_not_wait_for_worker_lock(tmp_path):
    from ghidra_mcp.backend import Session, Worker

    manager = Manager(Config(runtime=tmp_path / "runtime", workspace=tmp_path / "workspace"))
    process = await asyncio.create_subprocess_exec("sleep", "30", start_new_session=True)
    done = asyncio.create_task(asyncio.sleep(0))
    await done
    manager.workers["job"] = Worker("job", process=process, instance_id="iid")
    manager.tasks["job"] = done
    manager.sessions["sid"] = Session("iid", "program")
    manager.jobs["job"] = {
        "job_id": "job",
        "state": "completed",
        "stage": "ready",
        "started_at": 0.0,
        "finished_at": 1.0,
        "result": {"session_id": "sid", "instance_id": "iid"},
    }
    try:
        async with manager.worker_lock:  # e.g. a long close_session(save=True) elsewhere
            status = await asyncio.wait_for(manager.get_job("job"), 1)
        assert status["session_alive"] and status["stage"] == "ready"
    finally:
        await manager.close()


async def test_relative_config_paths_survive_artifact_cwd(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    _fake_headless(tmp_path, 'printf "%s\\n" "$@" > ../../argv; exit 7')
    manager = Manager(Config(ghidra=Path("fake-ghidra"), runtime=Path("rt"), workspace=Path("ws")))
    assert manager.config.ghidra.is_absolute() and manager.config.workspace.is_absolute()
    binary = tmp_path / "binary"
    binary.write_bytes(b"test")
    try:
        job = await manager.import_binary(str(binary))
        await asyncio.wait_for(manager.tasks[job["job_id"]], 5)
        status = await manager.get_job(job["job_id"])
        assert status["error"]["code"] == "IMPORT_FAILED"  # spawned, not "No such file"
        args = (tmp_path / "argv").read_text().splitlines()
        staged = Path(args[args.index("-import") + 1])
        assert staged.is_absolute() and staged.is_file()
    finally:
        await manager.close()
        (Path.home() / "ghidra-mcp-workspaces" / job["job_id"]).unlink(missing_ok=True)


def test_config_keeps_symlinked_workspace_refusable(tmp_path):
    target = tmp_path / "target"
    target.mkdir()
    (tmp_path / "link").symlink_to(target)
    with pytest.raises(BridgeError, match="INVALID_DIRECTORY"):
        Manager(Config(runtime=tmp_path / "rt", workspace=tmp_path / "link"))
