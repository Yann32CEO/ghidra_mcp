import asyncio
import os
import shutil
import subprocess
from pathlib import Path

import pytest
from ghidra_mcp.backend import BridgeError
from ghidra_mcp.debugger import DebuggerManager, address_value, hex_bytes


@pytest.mark.parametrize("value", ["0x401000;!id", "rip", "-1", "0x10000000000000000", "0x", "1\n"])
def test_address_is_literal_only(value):
    with pytest.raises(BridgeError, match="INVALID_ADDRESS"):
        address_value(value)


@pytest.mark.parametrize("value", ["0", "gg", "00 ff", "\n", "00" * (1024 * 1024 + 1)])
def test_input_hex_is_exact_and_bounded(value):
    with pytest.raises(BridgeError, match="INVALID_ARGUMENT"):
        hex_bytes(value)


@pytest.fixture
async def debugger(tmp_path):
    if not shutil.which("r2") or not shutil.which("gcc"):
        pytest.skip("radare2 and gcc required for native debugger integration")
    binary = tmp_path / "fixture"
    source = Path(__file__).with_name("debug_fixture.c")
    subprocess.run(["gcc", "-g", "-O0", "-no-pie", str(source), "-o", str(binary)], check=True)
    names = subprocess.check_output(["nm", str(binary)], text=True)
    symbols = {
        line.split()[2]: "0x" + line.split()[0]
        for line in names.splitlines()
        if len(line.split()) == 3
    }
    manager = DebuggerManager(tmp_path / "sessions")
    try:
        yield manager, binary, symbols
    finally:
        await manager.close()


async def test_raw_input_hardware_breakpoint_memory_and_exit(debugger):
    manager, binary, symbols = debugger
    raw = "00ff0a0d80c3411b"
    arg = 'literal ; $(touch DO_NOT_CREATE) "quotes" \\ newline\n'
    launch = await manager.launch(str(binary), raw, [arg])
    sid = launch["debug_session_id"]
    assert launch["state"] == "stopped"
    address = symbols["checkpoint"]
    before = await manager.read_memory(sid, address, 8)
    bp = await manager.set_breakpoint(sid, address)
    assert bp["breakpoint"]["hw"]
    assert (await manager.read_memory(sid, address, 8))["hex"] == before["hex"]
    result = await manager.resume(sid)
    assert result["stop"]["type"] == "breakpoint"
    assert result["registers"]["rip"] == hex(int(address, 16))
    assert (await manager.read_memory(sid, symbols["input_bytes"], 8))["hex"] == raw
    await manager.remove_breakpoint(sid, address)
    stepped = await manager.resume(sid, steps=1)
    assert stepped["state"] == "stopped"
    assert stepped["registers"]["rip"] != result["registers"]["rip"]
    assert (await manager.resume(sid))["state"] == "exited"
    assert (await manager.read_output(sid))["hex"] == raw
    assert (await manager.read_output(sid, "stderr"))["text"] == arg
    page = await manager.read_output(sid, offset=1, length=2)
    assert page["hex"] == raw[2:6] and page["truncated"]
    with pytest.raises(BridgeError, match="DEBUG_STATE"):
        await manager.registers(sid)
    await manager.close_session(sid)
    assert not manager.sessions
    with pytest.raises(BridgeError, match="DEBUG_SESSION_NOT_FOUND"):
        await manager.status(sid)


async def test_timeout_interrupts_and_session_remains_usable(debugger):
    manager, binary, _ = debugger
    sid = (await manager.launch(str(binary), argv=["loop"]))["debug_session_id"]
    state = await asyncio.wait_for(manager.resume(sid, timeout_seconds=1), 8)
    assert state["interrupted_on_timeout"]
    assert state["state"] == "stopped"
    assert state["stop"]["signum"] == 2
    assert (await manager.registers(sid))["registers"]


async def test_explicit_interrupt_and_cleanup_while_running(debugger):
    manager, binary, _ = debugger
    launch = await manager.launch(str(binary), argv=["loop"])
    sid = launch["debug_session_id"]
    run = asyncio.create_task(manager.resume(sid, timeout_seconds=10))
    await asyncio.sleep(0.2)
    assert (await manager.status(sid))["state"] == "running"
    with pytest.raises(BridgeError, match="DEBUG_STATE"):
        await manager.registers(sid)
    assert (await manager.interrupt(sid))["interrupt_sent"]
    assert (await asyncio.wait_for(run, 5))["state"] == "stopped"
    run = asyncio.create_task(manager.resume(sid, timeout_seconds=10))
    await asyncio.sleep(0.2)
    await manager.close_session(sid)
    await asyncio.gather(run, return_exceptions=True)
    assert not Path(f"/proc/{launch['pid']}").exists()


async def test_software_breakpoint_removal_and_mapping_boundary(debugger):
    manager, binary, symbols = debugger
    sid = (await manager.launch(str(binary)))["debug_session_id"]
    address = symbols["checkpoint"]
    bp = await manager.set_breakpoint(sid, address, "software")
    assert not bp["breakpoint"]["hw"]
    with pytest.raises(BridgeError, match="BREAKPOINT_EXISTS"):
        await manager.set_breakpoint(sid, address)
    await manager.remove_breakpoint(sid, address)
    with pytest.raises(BridgeError, match="BREAKPOINT_NOT_FOUND"):
        await manager.remove_breakpoint(sid, address)
    with pytest.raises(BridgeError, match="UNREADABLE_MEMORY"):
        await manager.read_memory(sid, "0x1")
    maps = (await manager.memory_map(sid))["mappings"]
    end = int(next(m["addr_end"] for m in maps if m["perm"] == "r-x"), 16)
    partial = await manager.read_memory(sid, hex(end - 2), 8)
    assert partial["partial"] and partial["bytes_read"] == 2
    assert os.stat(manager.get(sid).directory).st_mode & 0o777 == 0o700


async def test_hardware_slot_limit_and_unmapped_breakpoint(debugger):
    manager, binary, symbols = debugger
    sid = (await manager.launch(str(binary)))["debug_session_id"]
    with pytest.raises(BridgeError, match="INVALID_BREAKPOINT_ADDRESS"):
        await manager.set_breakpoint(sid, "0x1")
    base = int(symbols["checkpoint"], 16)
    for offset in range(4):
        await manager.set_breakpoint(sid, hex(base + offset))
    with pytest.raises(BridgeError, match="HARDWARE_BREAKPOINT_LIMIT"):
        await manager.set_breakpoint(sid, hex(base + 4))
    status = await manager.status(sid)
    assert len(status["breakpoints"]) == 4
    await manager.remove_breakpoint(sid, hex(base))
    await manager.set_breakpoint(sid, hex(base + 4))


async def test_guarded_memory_and_register_writes(debugger):
    manager, binary, symbols = debugger
    launch = await manager.launch(str(binary), stdin_hex="00ff0a0d80c3411b")
    sid = launch["debug_session_id"]
    address = symbols["input_bytes"]
    original = await manager.read_memory(sid, address, 8)
    written = await manager.write_memory(
        sid, address, original["hex"], "0102030405060708"
    )
    assert written["before_hex"] == original["hex"]
    assert (await manager.read_memory(sid, address, 8))["hex"] == "0102030405060708"
    with pytest.raises(BridgeError, match="MEMORY_PATCH_CONFLICT"):
        await manager.write_memory(sid, address, original["hex"], "0102030405060708")
    await manager.write_memory(sid, address, "0102030405060708", original["hex"])
    with pytest.raises(BridgeError, match="UNWRITABLE_MEMORY"):
        await manager.write_memory(sid, symbols["checkpoint"], "90", "91")

    registers = (await manager.registers(sid))["registers"]
    old = registers["rax"]
    replacement = hex(int(old, 16) ^ 1)
    updated = await manager.write_register(sid, "rax", old, replacement)
    assert updated["before_value"] == old and updated["after_value"] == replacement
    with pytest.raises(BridgeError, match="REGISTER_CONFLICT"):
        await manager.write_register(sid, "rax", old, replacement)
    restored = await manager.write_register(sid, "rax", replacement, old)
    assert restored["after_value"] == old
    await manager.close_session(sid)


async def test_cancelled_continue_closes_and_reaps_inferior(debugger):
    manager, binary, _ = debugger
    launch = await manager.launch(str(binary), argv=["loop"])
    sid = launch["debug_session_id"]
    pending = asyncio.create_task(manager.resume(sid))
    await asyncio.sleep(0.2)
    pending.cancel()
    with pytest.raises(asyncio.CancelledError):
        await pending
    assert (await manager.status(sid))["state"] == "closed"
    assert not Path(f"/proc/{launch['pid']}").exists()


async def test_concurrent_calls_on_stopped_session_queue(debugger):
    # Regression: parallel reads used to fail with "Requires a stopped process; state=stopped".
    manager, binary, symbols = debugger
    launch = await manager.launch(str(binary), stdin_hex="00ff0a0d80c3411b")
    sid = launch["debug_session_id"]
    address = symbols["input_bytes"]
    reads = await asyncio.gather(
        manager.read_memory(sid, address, 8),
        manager.read_memory(sid, symbols["checkpoint"], 4),
        manager.registers(sid),
        manager.memory_map(sid),
        manager.read_memory(sid, address, 8),
    )
    assert reads[0]["hex"] == reads[4]["hex"]
    assert reads[2]["registers"]["rip"] and reads[3]["mappings"]
    await manager.close_session(sid)


async def test_busy_session_times_out_with_clear_error(debugger, monkeypatch):
    manager, binary, symbols = debugger
    monkeypatch.setattr("ghidra_mcp.debugger.BUSY_WAIT_SECONDS", 0.2)
    sid = (await manager.launch(str(binary)))["debug_session_id"]
    session = manager.get(sid)
    async with session.lock:  # another call holds the session
        with pytest.raises(BridgeError, match="DEBUG_BUSY"):
            await manager.registers(sid)
    assert (await manager.registers(sid))["registers"]
    await manager.close_session(sid)


async def test_waiting_call_rechecks_state_after_close(debugger):
    manager, binary, _ = debugger
    sid = (await manager.launch(str(binary)))["debug_session_id"]
    session = manager.get(sid)
    await session.lock.acquire()
    waiting = asyncio.create_task(manager.registers(sid))
    await asyncio.sleep(0.1)
    await manager.close_session(sid)
    session.lock.release()
    with pytest.raises(BridgeError, match="DEBUG_STATE"):
        await waiting
    assert not session.lock.locked()
