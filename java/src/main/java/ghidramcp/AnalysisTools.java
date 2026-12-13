package ghidramcp;

import static ghidramcp.Engine.*;
import java.util.*;
import com.google.gson.*;
import ghidra.app.util.PseudoDisassembler;
import ghidra.app.util.PseudoDisassemblerContext;
import ghidra.program.disassemble.Disassembler;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.task.TaskMonitor;

/** Byte-level inspection, guarded byte patching and explicit transactional analysis repair. */
public class AnalysisTools {
    public static final Set<String> READ = Set.of("read_memory", "get_memory_map", "decode_instructions", "search_memory");
    public static final Set<String> EDIT = Set.of("clear_listing", "disassemble_range", "create_function", "set_function_body", "set_instruction_flow", "patch_memory");
    private final Engine engine;
    public AnalysisTools(Engine engine) { this.engine = engine; }

    public static JsonArray ranges(AddressSetView set, int max) {
        JsonArray rows = new JsonArray();
        for (AddressRange range : set.getAddressRanges()) {
            if (rows.size() >= max) break;
            rows.add(obj("start", address(range.getMinAddress()), "end", address(range.getMaxAddress())));
        }
        return rows;
    }
    private int positive(JsonObject args, String key, int fallback, int max) {
        int value = number(args, key, fallback, max);
        if (value == 0) throw new BridgeException("INVALID_ARGUMENT", key + " must be positive");
        return value;
    }
    private byte[] hex(JsonObject args, String key, int maxBytes) {
        String value = str(args, key, "");
        if (value.isEmpty() || value.length() % 2 != 0 || value.length() > maxBytes * 2 ||
            !value.matches("[0-9a-fA-F]+"))
            throw new BridgeException("INVALID_ARGUMENT", key + " must be non-empty, even-length hex (max " + maxBytes + " bytes)");
        return HexFormat.of().parseHex(value);
    }
    private AddressRange range(Program p, JsonObject args) throws Exception {
        Address start = engine.parse(p, str(args, "start", ""));
        Address end = engine.parse(p, str(args, "end", ""));
        if (!start.getAddressSpace().equals(end.getAddressSpace()) || start.compareTo(end) > 0)
            throw new BridgeException("INVALID_RANGE", "Use an ordered range in one address space");
        if (end.subtract(start) >= 1048576)
            throw new BridgeException("INVALID_RANGE", "Range exceeds 1 MiB");
        AddressRange range = new AddressRangeImpl(start, end);
        if (!p.getMemory().getAllInitializedAddressSet().contains(start, end))
            throw new BridgeException("UNREADABLE_MEMORY", "Entire range must be initialized memory");
        return range;
    }
    private JsonObject instruction(Instruction i) throws Exception {
        JsonArray flows = new JsonArray();
        for (Address a : i.getFlows()) flows.add(address(a));
        return obj("address", address(i.getAddress()), "instruction", i.toString(),
            "bytes", HexFormat.of().formatHex(i.getBytes()), "length", i.getLength(),
            "flow_type", i.getFlowType().toString(), "fallthrough", address(i.getFallThrough()),
            "flows", flows, "flow_override", i.getFlowOverride().toString(),
            "fallthrough_overridden", i.isFallThroughOverridden());
    }
    public JsonObject execute(String op, Program p, JsonObject args, TaskMonitor monitor) throws Exception {
        if (READ.contains(op)) return inspect(op, p, args, monitor);
        try (LazyTransaction tx = new LazyTransaction(p, "Ghidra MCP " + op)) {
            monitor.checkCancelled();
            JsonObject result = edit(op, p, args, monitor, tx);
            monitor.checkCancelled(); tx.commit();
            return result;
        }
    }
    private JsonObject inspect(String op, Program p, JsonObject args, TaskMonitor monitor) throws Exception {
        if (op.equals("get_memory_map")) {
            JsonArray rows = new JsonArray(); MemoryBlock[] blocks = p.getMemory().getBlocks();
            for (MemoryBlock block : blocks) {
                monitor.checkCancelled(); if (rows.size() == 4096) break;
                rows.add(obj("name", block.getName(), "start", address(block.getStart()),
                    "end", address(block.getEnd()), "size", block.getSize(), "read", block.isRead(),
                    "write", block.isWrite(), "execute", block.isExecute(), "initialized", block.isInitialized()));
            }
            return obj("blocks", rows, "truncated", blocks.length > rows.size());
        }
        if (op.equals("search_memory")) return searchMemory(p, args, monitor);
        Address start = engine.parse(p, str(args, "address", ""));
        if (op.equals("read_memory")) {
            int length = positive(args, "length", 256, 65536);
            MemoryBlock block = p.getMemory().getBlock(start);
            if (!block.isInitialized()) throw new BridgeException("UNREADABLE_MEMORY", "Uninitialized block");
            int count = (int) Math.min(length, block.getEnd().subtract(start) + 1);
            byte[] bytes = new byte[count]; int read = p.getMemory().getBytes(start, bytes);
            if (read != count) throw new BridgeException("UNREADABLE_MEMORY", "Could not read requested bytes");
            StringBuilder ascii = new StringBuilder();
            for (byte b : bytes) { int v = Byte.toUnsignedInt(b); ascii.append(v >= 32 && v <= 126 ? (char) v : '.'); }
            return obj("address", address(start), "hex", HexFormat.of().formatHex(bytes), "ascii", ascii.toString(),
                "bytes_read", count, "requested_length", length, "partial", count < length,
                "next_address", block.getEnd().equals(start.add(count - 1)) ? null : address(start.add(count)));
        }
        int limit = positive(args, "limit", 100, 1000);
        int maxBytes = positive(args, "max_bytes", 4096, 65536);
        PseudoDisassembler decoder = new PseudoDisassembler(p);
        decoder.setRespectExecuteFlag(false);
        PseudoDisassemblerContext context = new PseudoDisassemblerContext(p.getProgramContext());
        JsonArray rows = new JsonArray(); Address cursor = start; int used = 0;
        String stop = "instruction_limit", detail = null;
        while (rows.size() < limit && used < maxBytes) {
            monitor.checkCancelled();
            if (!p.getMemory().getAllInitializedAddressSet().contains(cursor)) { stop = "unreadable_memory"; break; }
            Instruction i;
            try { i = decoder.disassemble(cursor, context, false); }
            catch (ghidra.program.model.lang.InsufficientBytesException |
                   ghidra.program.model.lang.UnknownInstructionException |
                   ghidra.program.model.lang.UnknownContextException e) {
                stop = "decode_error"; detail = e.getMessage(); break;
            }
            if (i == null) { stop = "decode_error"; break; }
            if (i.getLength() + used > maxBytes) { stop = "byte_limit"; break; }
            JsonObject row = instruction(i);
            row.addProperty("defined_in_listing", p.getListing().getInstructionAt(cursor) != null);
            rows.add(row); used += i.getLength();
            try { cursor = cursor.addNoWrap(i.getLength()); }
            catch (AddressOverflowException e) { cursor = null; stop = "address_space_end"; break; }
        }
        if (used >= maxBytes) stop = "byte_limit";
        return obj("items", rows, "next_address", address(cursor), "bytes_decoded", used,
            "stop_reason", stop, "detail", detail, "mode", "linear_preview", "program_modified", false,
            "warning", "Decodes sequential bytes; does not establish reachability or follow branches, exceptions, or delay-slot execution");
    }
    private JsonObject searchMemory(Program p, JsonObject args, TaskMonitor monitor) throws Exception {
        byte[] pattern = hex(args, "pattern_hex", 256);
        byte[] masks;
        if (args.has("mask_hex")) {
            masks = hex(args, "mask_hex", 256);
            if (masks.length != pattern.length)
                throw new BridgeException("INVALID_ARGUMENT", "mask_hex must have the same byte length as pattern_hex");
        } else {
            masks = new byte[pattern.length]; Arrays.fill(masks, (byte) 0xff);
        }
        int offset = number(args, "offset", 0, 10000000);
        int limit = positive(args, "limit", 100, 1000);
        boolean hasStart = args.has("start_address") && !args.get("start_address").isJsonNull();
        boolean hasEnd = args.has("end_address") && !args.get("end_address").isJsonNull();
        if (hasStart != hasEnd)
            throw new BridgeException("INVALID_ARGUMENT", "Provide both start_address and end_address, or neither");
        List<MemoryBlock> blocks = new ArrayList<>();
        if (hasStart) {
            Address start = engine.parse(p, str(args, "start_address", ""));
            Address end = engine.parse(p, str(args, "end_address", ""));
            MemoryBlock block = p.getMemory().getBlock(start);
            if (!start.getAddressSpace().equals(end.getAddressSpace()) || start.compareTo(end) > 0 ||
                block == null || !block.isInitialized() || end.compareTo(block.getEnd()) > 0)
                throw new BridgeException("INVALID_RANGE", "Search range must be ordered within one initialized memory block");
            if (end.subtract(start) >= 67108864)
                throw new BridgeException("INVALID_RANGE", "Search range is limited to 64 MiB");
            blocks.add(block);
        } else {
            for (MemoryBlock block : p.getMemory().getBlocks()) if (block.isInitialized()) blocks.add(block);
        }
        JsonArray rows = new JsonArray(); int skipped = 0; boolean more = false;
        Address rangeStart = hasStart ? engine.parse(p, str(args, "start_address", "")) : null;
        Address rangeEnd = hasEnd ? engine.parse(p, str(args, "end_address", "")) : null;
        for (MemoryBlock block : blocks) {
            monitor.checkCancelled();
            Address cursor = rangeStart == null || rangeStart.compareTo(block.getStart()) < 0 ? block.getStart() : rangeStart;
            Address end = rangeEnd == null || rangeEnd.compareTo(block.getEnd()) > 0 ? block.getEnd() : rangeEnd;
            if (end.subtract(cursor) < pattern.length - 1L) continue;
            // findBytes bounds candidate starts, so keep the whole pattern inside the range.
            Address lastCandidate = end.addNoWrap(1L - pattern.length);
            while (cursor.compareTo(lastCandidate) <= 0) {
                monitor.checkCancelled();
                Address found = p.getMemory().findBytes(cursor, lastCandidate, pattern, masks, true, monitor);
                if (found == null) break;
                if (skipped < offset) skipped++;
                else if (rows.size() < limit) rows.add(obj("address", address(found)));
                else { more = true; break; }
                try { cursor = found.addNoWrap(1); }
                catch (AddressOverflowException e) { break; }
            }
            if (more) break;
        }
        return obj("items", rows, "offset", offset, "next_offset", more ? offset + rows.size() : null,
            "truncated", more, "pattern_hex", HexFormat.of().formatHex(pattern),
            "mask_hex", HexFormat.of().formatHex(masks), "scope", hasStart ? "one_memory_range" : "all_initialized_memory");
    }
    private void aligned(Program p, AddressRange range) {
        CodeUnit first = p.getListing().getCodeUnitContaining(range.getMinAddress());
        CodeUnit last = p.getListing().getCodeUnitContaining(range.getMaxAddress());
        if ((first != null && !first.getMinAddress().equals(range.getMinAddress())) ||
            (last != null && !last.getMaxAddress().equals(range.getMaxAddress())))
            throw new BridgeException("MISALIGNED_RANGE", "Range cuts an existing instruction/data unit; select whole units");
    }
    private JsonObject edit(String op, Program p, JsonObject args, TaskMonitor monitor, LazyTransaction tx) throws Exception {
        if (op.equals("patch_memory")) return patchMemory(p, args, monitor, tx);
        if (op.equals("set_instruction_flow")) {
            Address a = engine.parse(p, str(args, "address", ""));
            Instruction i = p.getListing().getInstructionAt(a);
            if (i == null) throw new BridgeException("INSTRUCTION_NOT_FOUND", "No defined instruction at address");
            JsonObject before = instruction(i);
            boolean reset = args.has("clear_fallthrough") && args.get("clear_fallthrough").getAsBoolean();
            if (reset && args.has("fallthrough")) throw new BridgeException("INVALID_ARGUMENT", "Cannot set and clear fallthrough together");
            if (!args.has("flow_override") && !args.has("fallthrough") && !reset)
                throw new BridgeException("INVALID_ARGUMENT", "Provide a flow override, fallthrough, or clear_fallthrough");
            FlowOverride override = null;
            if (args.has("flow_override")) {
                try { override = FlowOverride.valueOf(args.get("flow_override").getAsString()); }
                catch (IllegalArgumentException e) { throw new BridgeException("INVALID_ARGUMENT", "Invalid flow override"); }
            }
            Address fallthrough = args.has("fallthrough") ? engine.parse(p, args.get("fallthrough").getAsString()) : null;
            tx.begin();
            if (override != null) i.setFlowOverride(override);
            if (fallthrough != null) i.setFallThrough(fallthrough);
            if (reset) i.clearFallThroughOverride();
            return obj("before", before, "after", instruction(i), "bytes_patched", false);
        }
        if (op.equals("create_function") || op.equals("set_function_body")) {
            Address entry = engine.parse(p, str(args, "address", ""));
            JsonArray inputs = args.getAsJsonArray("ranges");
            if (inputs == null || inputs.isEmpty() || inputs.size() > 128)
                throw new BridgeException("INVALID_ARGUMENT", "Provide 1..128 inclusive body ranges");
            AddressSet body = new AddressSet();
            for (JsonElement input : inputs) {
                monitor.checkCancelled(); AddressRange range = range(p, input.getAsJsonObject());
                aligned(p, range); body.add(range);
            }
            if (body.getNumAddresses() > 1048576 || !body.contains(entry))
                throw new BridgeException("INVALID_RANGE", "Body must contain entry and be at most 1 MiB");
            if (p.getListing().getInstructionAt(entry) == null)
                throw new BridgeException("INSTRUCTION_NOT_FOUND", "Disassemble the function entry first");
            Function f = p.getFunctionManager().getFunctionAt(entry);
            if (op.equals("set_function_body") && f == null)
                throw new BridgeException("FUNCTION_NOT_FOUND", "Use the exact function entry address");
            if (op.equals("create_function") && f != null)
                throw new BridgeException("FUNCTION_EXISTS", "Function already exists at entry");
            Iterator<Function> overlaps = p.getFunctionManager().getFunctionsOverlapping(body);
            while (overlaps.hasNext()) if (overlaps.next() != f)
                throw new BridgeException("FUNCTION_OVERLAP", "Requested body overlaps another function");
            // A blank name keeps Ghidra's default (FUN_...) name, as before.
            String name = op.equals("create_function") ? str(args, "name", "") : "";
            if (name.isBlank()) name = null;
            else Engine.validName(name);
            JsonArray previous = f == null ? new JsonArray() : ranges(f.getBody(), 128);
            tx.begin();
            if (f == null) f = p.getFunctionManager().createFunction(name, entry, body, SourceType.USER_DEFINED);
            else f.setBody(body);
            return obj("function", Engine.functionInfo(f), "previous_body", previous,
                "warning", "Body membership does not prove reachability; trap/branch semantics may still terminate decompilation");
        }
        AddressRange range = range(p, args); aligned(p, range);
        Address start = range.getMinAddress(), end = range.getMaxAddress();
        if (op.equals("clear_listing")) {
            tx.begin();
            p.getListing().clearCodeUnits(start, end, false, monitor);
            return obj("cleared", ranges(new AddressSet(start, end), 1), "bytes_patched", false,
                "functions_preserved", true, "warning", "Removed code/data definitions and their references; memory bytes are unchanged");
        }
        if (!op.equals("disassemble_range")) throw new BridgeException("UNKNOWN_OPERATION", op);
        if (range.getLength() > 65536) throw new BridgeException("INVALID_RANGE", "Disassembly is limited to 65536 bytes");
        Data conflict = p.getListing().getDefinedDataContaining(start);
        if (conflict == null) {
            DataIterator inRange = p.getListing().getDefinedData(new AddressSet(start, end), true);
            if (inRange.hasNext()) conflict = inRange.next();
        }
        if (conflict != null)
            throw new BridgeException("DEFINED_DATA_CONFLICT", "Clear conflicting data explicitly before disassembly");
        PseudoDisassembler preview = new PseudoDisassembler(p);
        // Dry run: refuse undecodable or misaligned ranges before any transaction opens.
        for (Address probe = start; probe != null && probe.compareTo(end) <= 0; ) {
            monitor.checkCancelled();
            Instruction existing = p.getListing().getInstructionAt(probe);
            Instruction decoded = existing != null ? existing : preview.disassemble(probe);
            if (decoded == null) throw new BridgeException("DECODE_FAILED", "Cannot decode " + address(probe));
            Address last = probe.addNoWrap(decoded.getLength() - 1);
            if (last.compareTo(end) > 0) throw new BridgeException("MISALIGNED_RANGE", "Range ends inside decoded instruction");
            // A new instruction must not overlap an existing one further on in the range.
            if (existing == null && !p.getListing().isUndefined(probe, last))
                throw new BridgeException("CODE_CONFLICT", "Instruction decoded at " + address(probe) + " overlaps an existing code unit; clear it first");
            try { probe = last.next(); }
            catch (RuntimeException e) { probe = null; }
        }
        tx.begin();
        Address cursor = start; JsonArray messages = new JsonArray();
        Disassembler disassembler = Disassembler.getDisassembler(p, monitor,
            message -> { if (messages.size() < 20) messages.add(message); });
        while (cursor != null && cursor.compareTo(end) <= 0) {
            monitor.checkCancelled();
            Instruction current = p.getListing().getInstructionAt(cursor);
            if (current == null) {
                if (p.getListing().getDefinedDataContaining(cursor) != null)
                    throw new BridgeException("DEFINED_DATA_CONFLICT", "Clear conflicting data explicitly before disassembly");
                Instruction decoded = preview.disassemble(cursor);
                if (decoded == null) throw new BridgeException("DECODE_FAILED", "Cannot decode " + address(cursor));
                Address instructionEnd = cursor.addNoWrap(decoded.getLength() - 1);
                if (instructionEnd.compareTo(end) > 0) throw new BridgeException("MISALIGNED_RANGE", "Range ends inside decoded instruction");
                AddressSet changed = disassembler.disassemble(cursor, new AddressSet(cursor, instructionEnd), false);
                if (!new AddressSet(start, end).contains(changed))
                    throw new BridgeException("RANGE_ESCAPE", "Decoder attempted to define code outside the requested range");
                current = p.getListing().getInstructionAt(cursor);
                if (current == null) throw new BridgeException("DISASSEMBLY_FAILED", "Could not define instruction at " + address(cursor));
            }
            try { cursor = current.getMaxAddress().next(); }
            catch (RuntimeException e) { cursor = null; }
        }
        return obj("defined_range", ranges(new AddressSet(start, end), 1), "messages", messages,
            "mode", "linear", "bytes_patched", false);
    }
    private JsonObject patchMemory(Program p, JsonObject args, TaskMonitor monitor, LazyTransaction tx) throws Exception {
        Address start = engine.parse(p, str(args, "address", ""));
        byte[] expected = hex(args, "expected_hex", 4096);
        byte[] replacement = hex(args, "patch_hex", 4096);
        if (expected.length != replacement.length)
            throw new BridgeException("INVALID_ARGUMENT", "expected_hex and patch_hex must have the same byte length");
        Address end;
        try { end = start.addNoWrap(expected.length - 1); }
        catch (AddressOverflowException e) { throw new BridgeException("INVALID_RANGE", "Patch crosses the address-space boundary"); }
        MemoryBlock block = p.getMemory().getBlock(start);
        if (block == null || !block.isInitialized() || end.compareTo(block.getEnd()) > 0)
            throw new BridgeException("UNREADABLE_MEMORY", "Patch must fit in one initialized memory block");
        AddressRange patchRange = new AddressRangeImpl(start, end);
        aligned(p, patchRange);
        byte[] before = new byte[expected.length];
        if (p.getMemory().getBytes(start, before) != before.length)
            throw new BridgeException("UNREADABLE_MEMORY", "Could not read the full patch range");
        if (!Arrays.equals(before, expected))
            throw new BridgeException("PATCH_CONFLICT", "Expected bytes do not match current memory; read_memory the range and retry with the current bytes");
        tx.begin();
        p.getListing().clearCodeUnits(start, end, false, monitor);
        p.getMemory().setBytes(start, replacement);
        byte[] after = new byte[replacement.length];
        if (p.getMemory().getBytes(start, after) != after.length || !Arrays.equals(after, replacement))
            throw new BridgeException("PATCH_FAILED", "Patched bytes did not verify");
        return obj("address", address(start), "before_hex", HexFormat.of().formatHex(before),
            "after_hex", HexFormat.of().formatHex(after), "bytes_patched", after.length,
            "listing_cleared", true, "functions_preserved", true,
            "warning", "Defined listing units in the aligned patch range were cleared. Re-decode or disassemble afterward; save_program persists the patch.");
    }
}
