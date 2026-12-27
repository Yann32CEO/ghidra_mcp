package ghidramcp;

import java.util.*;
import com.google.gson.*;
import ghidra.app.decompiler.*;
import ghidra.program.flatapi.FlatProgramAPI;
import ghidra.program.model.address.*;
import ghidra.program.model.block.*;
import ghidra.program.model.data.StringDataInstance;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.*;
import ghidra.program.util.DefinedDataIterator;
import ghidra.util.task.TaskMonitor;

/** Shared GUI/headless operations. BridgeServer serializes calls to this engine. */
public class Engine {
    private final Host host;
    private final IdentityHashMap<Program, String> ids = new IdentityHashMap<>();
    public Engine(Host host) { this.host = host; }

    public static JsonObject obj(Object... values) {
        JsonObject out = new JsonObject();
        for (int i = 0; i < values.length; i += 2) {
            Object value = values[i + 1];
            out.add((String) values[i], value instanceof JsonElement e ? e : new Gson().toJsonTree(value));
        }
        return out;
    }
    public static String str(JsonObject o, String key, String fallback) {
        return o.has(key) && !o.get(key).isJsonNull() ? o.get(key).getAsString() : fallback;
    }
    public static int number(JsonObject o, String key, int fallback, int max) {
        int n = o.has(key) ? o.get(key).getAsInt() : fallback;
        if (n < 0 || n > max) throw new BridgeException("INVALID_ARGUMENT", key + " must be 0.." + max);
        return n;
    }
    public static String address(Address a) { return a == null ? null : a.toString(true); }
    private String id(Program p) { return ids.computeIfAbsent(p, x -> UUID.randomUUID().toString()); }
    public Program program(String programId) throws Exception {
        for (Program p : host.programs()) {
            if (!p.isClosed() && id(p).equals(programId)) return p;
        }
        throw new BridgeException("PROGRAM_CLOSED", "Program is no longer open: " + programId);
    }
    public JsonObject programs() throws Exception {
        JsonArray rows = new JsonArray();
        Program[] current = host.programs();
        ids.keySet().removeIf(p -> p.isClosed() || Arrays.stream(current).noneMatch(v -> v == p));
        for (Program p : current) if (!p.isClosed()) rows.add(info(p));
        return obj("programs", rows);
    }
    private JsonObject info(Program p) {
        return obj("program_id", id(p), "name", p.getName(), "executable_path", p.getExecutablePath(),
            "format", p.getExecutableFormat(), "language", p.getLanguageID().toString(),
            "compiler", p.getCompilerSpec().getCompilerSpecID().toString(),
            "image_base", address(p.getImageBase()), "sha256", p.getExecutableSHA256(),
            "function_count", p.getFunctionManager().getFunctionCount(), "changed", p.isChanged(),
            "revision", p.getModificationNumber(), "project_path", p.getDomainFile().getPathname());
    }
    public Address parse(Program p, String value) {
        return parse(p, value, false);
    }
    private Address parse(Program p, String value, boolean allowExternal) {
        try {
            Address a = p.getAddressFactory().getAddress(value);
            if (a != null && (p.getMemory().contains(a) || (allowExternal && a.isExternalAddress()))) return a;
        } catch (RuntimeException ignored) { }
        throw new BridgeException("INVALID_ADDRESS", "Address is not mapped: " + value);
    }
    private Function function(Program p, JsonObject args) {
        Address a = parse(p, str(args, "address", ""));
        Function f = p.getFunctionManager().getFunctionContaining(a);
        if (f == null) throw new BridgeException("FUNCTION_NOT_FOUND", "No function at " + address(a));
        return f;
    }
    static JsonObject functionInfo(Function f) {
        return obj("address", address(f.getEntryPoint()), "name", f.getName(true),
            "signature", f.getSignature().toString(), "size", f.getBody().getNumAddresses(),
            "external", f.isExternal(), "thunk", f.isThunk(),
            "body_ranges", AnalysisTools.ranges(f.getBody(), 128), "body_ranges_truncated", f.getBody().getNumAddressRanges() > 128);
    }
    private JsonObject page(JsonArray rows, int offset, boolean more) {
        return obj("items", rows, "offset", offset, "next_offset", more ? offset + rows.size() : null,
            "truncated", more);
    }
    public JsonObject execute(String operation, String programId, JsonObject args, TaskMonitor monitor)
            throws Exception {
        if (operation.equals("list_programs")) return programs();
        Program p = program(programId);
        if ((Set.of("rename_function", "rename_symbol", "set_comment", "save_program", "start_analysis").contains(operation) || AnalysisTools.EDIT.contains(operation) || DataTypeTools.EDIT.contains(operation))
                && p.getCurrentTransactionInfo() != null)
            throw new BridgeException("PROJECT_BUSY", "Program has an active transaction; finish the current GUI/script operation first");
        JsonObject out;
        if (AnalysisTools.READ.contains(operation) || AnalysisTools.EDIT.contains(operation)) {
            out = new AnalysisTools(this).execute(operation, p, args, monitor);
            out.addProperty("program_id", id(p)); out.addProperty("revision", p.getModificationNumber());
            return out;
        }
        if (DataTypeTools.READ.contains(operation) || DataTypeTools.EDIT.contains(operation)) {
            out = new DataTypeTools(this).execute(operation, p, args, monitor);
            out.addProperty("program_id", id(p)); out.addProperty("revision", p.getModificationNumber());
            return out;
        }
        switch (operation) {
            case "get_program_info": out = info(p); break;
            case "list_functions": {
                int offset = number(args, "offset", 0, 10000000), limit = number(args, "limit", 100, 1000);
                String query = str(args, "query", "").toLowerCase(Locale.ROOT);
                boolean excludeThunks = bool(args, "exclude_thunks"), compact = bool(args, "compact");
                JsonArray rows = new JsonArray(); int matched = 0; boolean more = false;
                for (Function f : p.getFunctionManager().getFunctions(true)) {
                    monitor.checkCancelled();
                    // PLT stubs and ELF EXTERNAL-block entries are both thunks named <EXTERNAL>::x.
                    if (excludeThunks && f.isThunk()) continue;
                    if (!f.getName(true).toLowerCase(Locale.ROOT).contains(query)) continue;
                    if (matched++ < offset) continue;
                    if (rows.size() >= limit) { more = true; break; }
                    rows.add(compact ? obj("address", address(f.getEntryPoint()), "name", f.getName(true),
                        "size", f.getBody().getNumAddresses(), "thunk", f.isThunk()) : functionInfo(f));
                }
                out = page(rows, offset, more); break;
            }
            case "get_function": out = functionInfo(function(p, args)); break;
            case "decompile_function": out = decompile(p, function(p, args), args, monitor); break;
            case "get_disassembly": {
                Address start = parse(p, str(args, "address", ""));
                int limit = number(args, "limit", 100, 1000);
                InstructionIterator it = p.getListing().getInstructions(start, true);
                JsonArray rows = new JsonArray(), gaps = new JsonArray(); Address expected = start;
                while (it.hasNext() && rows.size() < limit) {
                    monitor.checkCancelled(); Instruction i = it.next();
                    if (expected != null && !expected.equals(i.getAddress())) {
                        gaps.add(obj("start", address(expected), "end", address(i.getAddress().previous()),
                            "reason", expected.getAddressSpace().equals(i.getAddress().getAddressSpace()) ? "not_returned_as_defined_instructions" : "address_space_transition"));
                    }
                    rows.add(obj("address", address(i.getAddress()), "instruction", i.toString(),
                        "bytes", HexFormat.of().formatHex(i.getBytes()), "fallthrough", address(i.getFallThrough()),
                        "flow_type", i.getFlowType().toString()));
                    expected = i.getMaxAddress().next();
                }
                Instruction continuation = it.hasNext() ? it.next() : null;
                if (continuation != null && expected != null && !expected.equals(continuation.getAddress())) {
                    gaps.add(obj("start", address(expected), "end", address(continuation.getAddress().previous()),
                        "reason", expected.getAddressSpace().equals(continuation.getAddress().getAddressSpace()) ? "not_returned_as_defined_instructions" : "address_space_transition",
                        "before_continuation", true));
                }
                out = obj("items", rows, "next_address", continuation == null ? null : address(continuation.getAddress()),
                    "next_byte_address", address(expected),
                    "requested_address", address(start), "gaps", gaps, "listing_only", true,
                    "warning", "Only defined instructions are returned. Use read_memory/decode_instructions to inspect gaps and undefined regions.");
                break;
            }
            case "search_strings": out = strings(p, args, monitor); break;
            case "get_xrefs": out = xrefs(p, args, monitor); break;
            case "get_function_context": out = context(p, args, monitor); break;
            case "get_function_cfg": out = functionCfg(p, args, monitor); break;
            case "list_external_symbols": out = externalSymbols(p, args, monitor); break;
            case "get_call_graph": out = callGraph(p, args, monitor); break;
            case "rename_function": {
                Function f = function(p, args); String old = f.getName(), name = validName(required(args, "name"));
                checkRename(p, f.getSymbol(), name);
                mutate(p, () -> f.setName(name, SourceType.USER_DEFINED));
                out = obj("old_name", old, "function", functionInfo(f)); break;
            }
            case "rename_symbol": {
                Address a = parse(p, required(args, "address"));
                Symbol symbol = p.getSymbolTable().getPrimarySymbol(a);
                String old = symbol == null ? null : symbol.getName(), name = validName(required(args, "name"));
                if (symbol != null) checkRename(p, symbol, name);
                mutate(p, () -> {
                    if (symbol == null) p.getSymbolTable().createLabel(a, name, SourceType.USER_DEFINED);
                    else symbol.setName(name, SourceType.USER_DEFINED);
                });
                out = obj("address", address(a), "old_name", old, "name", name); break;
            }
            case "set_comment": {
                Address a = parse(p, required(args, "address"));
                CommentType type;
                try { type = CommentType.valueOf(str(args, "comment_type", "EOL").toUpperCase(Locale.ROOT)); }
                catch (IllegalArgumentException e) { throw new BridgeException("INVALID_ARGUMENT", "Invalid comment type"); }
                String text = str(args, "comment", "");
                if (text.length() > 32000) throw new BridgeException("INVALID_ARGUMENT", "Comment exceeds 32000 characters");
                String old = p.getListing().getComment(type, a);
                mutate(p, () -> p.getListing().setComment(a, type, text.isEmpty() ? null : text));
                out = obj("address", address(a), "old_comment", old, "comment", text); break;
            }
            case "save_program":
                p.save("Ghidra MCP explicit save", monitor); out = obj("saved", true); break;
            case "start_analysis": {
                mutate(p, () -> new FlatProgramAPI(p, monitor).analyzeAll(p));
                monitor.checkCancelled(); out = obj("analyzed", true); break;
            }
            case "get_current_location": case "get_selection": case "navigate_to":
                out = host.gui(operation, p, args); break;
            default: throw new BridgeException("UNKNOWN_OPERATION", operation);
        }
        out.addProperty("program_id", id(p));
        out.addProperty("revision", p.getModificationNumber());
        return out;
    }
    /** Ghidra's own symbol-name rules, checked before any transaction opens. */
    static String validName(String name) {
        try { SymbolUtilities.validateName(name); }
        catch (ghidra.util.exception.InvalidInputException e) {
            throw new BridgeException("INVALID_ARGUMENT", "Invalid symbol name: " + e.getMessage());
        }
        return name;
    }
    /** The refusals Symbol.setName would raise mid-transaction, checked before one opens. */
    private static void checkRename(Program p, Symbol symbol, String name) {
        Address a = symbol.getAddress();
        if (symbol.getSymbolType() == SymbolType.LABEL)
            for (var register : p.getRegisters(a))
                if (register.getName().equals(symbol.getName()))
                    throw new BridgeException("INVALID_ARGUMENT", "Register symbol may not be renamed: " + symbol.getName());
        // Unchanged is a no-op, even for a default thunk that shows its target's name.
        if (name.equals(symbol.getName())) return;
        // Ghidra resets a function given its own default name to that default, without a duplicate check.
        if (symbol.getSymbolType() == SymbolType.FUNCTION && name.equals(SymbolUtilities.getDefaultFunctionName(a))) return;
        // Functions and labels may share a name across addresses, but not at one address.
        Symbol existing = p.getSymbolTable().getSymbol(name, a, symbol.getParentNamespace());
        if (existing != null && !existing.equals(symbol))
            throw new BridgeException("SYMBOL_EXISTS", "A symbol named " + name + " already exists at " + address(a));
    }
    private String required(JsonObject a, String key) {
        String value = str(a, key, "");
        if (value.isBlank()) throw new BridgeException("INVALID_ARGUMENT", key + " is required");
        return value;
    }
    private interface Mutation { void run() throws Exception; }
    private void mutate(Program p, Mutation action) throws Exception {
        int tx = p.startTransaction("Ghidra MCP edit"); boolean commit = false;
        try { action.run(); commit = true; } finally { p.endTransaction(tx, commit); }
    }
    private JsonObject decompile(Program p, Function f, JsonObject args, TaskMonitor monitor) throws Exception {
        int seconds = number(args, "timeout_seconds", 30, 120);
        int maxChars = number(args, "max_chars", 32000, 200000);
        DecompInterface d = new DecompInterface();
        try {
            if (!d.openProgram(p)) throw new BridgeException("DECOMPILATION_FAILED", d.getLastMessage());
            DecompileResults result = d.decompileFunction(f, Math.max(1, seconds), monitor);
            monitor.checkCancelled();
            if (!result.decompileCompleted() || result.getDecompiledFunction() == null)
                throw new BridgeException(result.isTimedOut() ? "TIMEOUT" : "DECOMPILATION_FAILED", result.getErrorMessage());
            String code = result.getDecompiledFunction().getC();
            return obj("function", functionInfo(f), "code", code.substring(0, Math.min(code.length(), maxChars)),
                "truncated", code.length() > maxChars, "total_chars", code.length(),
                "decompiler_message", result.getErrorMessage());
        } finally { d.dispose(); }
    }
    private JsonObject strings(Program p, JsonObject args, TaskMonitor monitor) throws Exception {
        String query = str(args, "query", "").toLowerCase(Locale.ROOT);
        int offset = number(args, "offset", 0, 10000000), limit = number(args, "limit", 100, 1000);
        boolean includeNonLoaded = bool(args, "include_non_loaded");
        if (bool(args, "raw")) return rawStrings(p, query, number(args, "min_length", 4, 4096), includeNonLoaded, offset, limit, monitor);
        DefinedDataIterator it = DefinedDataIterator.byDataInstance(p, StringDataInstance::isString);
        JsonArray rows = new JsonArray(); int matched = 0; boolean more = false;
        while (it.hasNext()) {
            monitor.checkCancelled(); Data data = it.next();
            // Non-loaded ELF sections (.comment, .shstrtab, .strtab) are file metadata, not program memory.
            if (!includeNonLoaded && !loaded(p, data.getAddress())) continue;
            String value = StringDataInstance.getStringDataInstance(data).getStringValue();
            if (value == null || !value.toLowerCase(Locale.ROOT).contains(query)) continue;
            if (matched++ < offset) continue;
            if (rows.size() >= limit) { more = true; break; }
            rows.add(obj("address", address(data.getAddress()), "value", value.substring(0, Math.min(value.length(), 4096)),
                "truncated", value.length() > 4096, "length", data.getLength()));
        }
        return page(rows, offset, more);
    }
    static boolean bool(JsonObject args, String key) {
        return args.has(key) && !args.get(key).isJsonNull() && args.get(key).getAsBoolean();
    }
    private static boolean loaded(Program p, Address a) {
        MemoryBlock block = p.getMemory().getBlock(a);
        return block != null && block.isLoaded();
    }
    /**
     * Scan initialized memory for printable UTF-8 runs, independent of Ghidra's defined strings
     * (its ASCII analyzer stops at the first non-ASCII byte, e.g. "esp\u00e9rons").
     */
    private JsonObject rawStrings(Program p, String query, int minLength, boolean includeNonLoaded,
            int offset, int limit, TaskMonitor monitor) throws Exception {
        JsonArray rows = new JsonArray(); int[] matched = {0}; boolean more = false;
        Memory memory = p.getMemory(); byte[] chunk = new byte[65536];
        RawRun run = new RawRun(query);
        for (MemoryBlock block : memory.getBlocks()) {
            if (!block.isInitialized() || (!includeNonLoaded && !block.isLoaded())) continue;
            run.reset();
            byte[] pending = new byte[4]; int need = 0, have = 0; long pendingStart = 0;
            long size = block.getSize();
            for (long base = 0; base < size && !more; base += chunk.length) {
                monitor.checkCancelled();
                int n = memory.getBytes(block.getStart().add(base), chunk, 0, (int) Math.min(chunk.length, size - base));
                for (int i = 0; i < n && !more; i++) {
                    int b = chunk[i] & 0xff; long at = base + i;  // block offset; an Address only per run
                    int cp = -1, width = 0;
                    if (need > 0) {
                        if ((b & 0xc0) == 0x80) {
                            pending[have++] = (byte) b;
                            if (have < need) continue;
                            cp = decode(pending, need); width = need; at = pendingStart; need = 0;
                        } else {
                            // A truncated sequence is invalid: it ends the run, then b is examined afresh.
                            need = 0;
                            more = emitRaw(rows, run, minLength, offset, limit, matched);
                            run.reset();
                            if (more) break;
                        }
                    }
                    if (width == 0) {
                        int expect = b < 0x80 ? 1 : (b & 0xe0) == 0xc0 ? 2 : (b & 0xf0) == 0xe0 ? 3 : (b & 0xf8) == 0xf0 ? 4 : 0;
                        if (expect > 1) { pending[0] = (byte) b; have = 1; need = expect; pendingStart = at; continue; }
                        if (expect == 1) { cp = b; width = 1; }
                    }
                    if (printable(cp)) {
                        if (run.start == null) run.start = block.getStart().add(at);
                        run.add(cp, width);
                        continue;
                    }
                    more = emitRaw(rows, run, minLength, offset, limit, matched);
                    run.reset();
                }
            }
            if (!more) more = emitRaw(rows, run, minLength, offset, limit, matched);
            if (more) break;
        }
        JsonObject out = page(rows, offset, more);
        out.addProperty("source", "raw_utf8_scan");
        return out;
    }
    /**
     * One printable run. value keeps the first MAX_VALUE code points; a sliding window over
     * the whole run lets the query match anywhere in it, with memory bounded by the query.
     */
    private static final class RawRun {
        static final int MAX_VALUE = 4096;
        final String query; final int window;
        final StringBuilder value = new StringBuilder(), tail = new StringBuilder();
        Address start; int bytes, codePoints; boolean matched;
        RawRun(String query) { this.query = query; window = 2 * query.length() + 16; reset(); }
        void reset() {
            start = null; value.setLength(0); tail.setLength(0);
            bytes = 0; codePoints = 0; matched = query.isEmpty();
        }
        void add(int cp, int width) {
            if (codePoints < MAX_VALUE) value.appendCodePoint(cp);
            bytes += width; codePoints++;
            if (matched) return;
            tail.appendCodePoint(cp);
            // Check 2*window characters, then keep the last window: consecutive checks overlap
            // by window, so every match up to window characters long falls inside one of them.
            if (tail.length() >= 2 * window) {
                matched = contains(tail);
                tail.delete(0, tail.length() - window);
            }
        }
        boolean matches() { return matched || (matched = contains(tail)); }
        private boolean contains(CharSequence text) {
            return text.toString().toLowerCase(Locale.ROOT).contains(query);
        }
    }
    private static int decode(byte[] bytes, int width) {
        int cp = bytes[0] & (width == 2 ? 0x1f : width == 3 ? 0x0f : 0x07);
        for (int i = 1; i < width; i++) cp = (cp << 6) | (bytes[i] & 0x3f);
        int min = width == 2 ? 0x80 : width == 3 ? 0x800 : 0x10000;  // reject overlong encodings
        return cp < min || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff) ? -1 : cp;
    }
    private static boolean printable(int cp) {
        if (cp < 0) return false;
        if (cp == '\t' || cp == '\n' || cp == '\r') return true;
        return cp >= 0x20 && cp != 0x7f && !(cp >= 0x80 && cp <= 0x9f);
    }
    private boolean emitRaw(JsonArray rows, RawRun run, int minLength, int offset, int limit, int[] matched) {
        if (run.start == null || run.codePoints < minLength || !run.matches()) return false;
        if (matched[0]++ < offset) return false;
        if (rows.size() >= limit) return true;
        rows.add(obj("address", address(run.start), "value", run.value.toString(),
            "truncated", run.codePoints > RawRun.MAX_VALUE, "length", run.bytes));
        return false;
    }
    private JsonObject ref(Program p, Reference r) {
        Function owner = p.getFunctionManager().getFunctionContaining(r.getFromAddress());
        return obj("from", address(r.getFromAddress()), "to", address(r.getToAddress()),
            "type", r.getReferenceType().toString(), "function", owner == null ? null : functionInfo(owner));
    }
    private JsonObject xrefs(Program p, JsonObject args, TaskMonitor monitor) throws Exception {
        Address a = parse(p, required(args, "address"), true);
        String direction = str(args, "direction", "to");
        Iterator<Reference> it;
        if (direction.equals("to")) it = p.getReferenceManager().getReferencesTo(a);
        else if (direction.equals("from")) it = Arrays.asList(p.getReferenceManager().getReferencesFrom(a)).iterator();
        else throw new BridgeException("INVALID_ARGUMENT", "direction must be to or from");
        boolean excludeMetadata = bool(args, "exclude_metadata");
        if (excludeMetadata && !direction.equals("to"))
            throw new BridgeException("INVALID_ARGUMENT", "exclude_metadata applies to direction=to only");
        int offset = number(args, "offset", 0, 10000000), limit = number(args, "limit", 100, 1000);
        JsonArray rows = new JsonArray(); int matched = 0; boolean more = false;
        while (it.hasNext()) {
            monitor.checkCancelled(); Reference r = it.next();
            if (excludeMetadata && metadata(p, r)) continue;
            if (matched++ < offset) continue;
            if (rows.size() >= limit) { more = true; break; }
            rows.add(ref(p, r));
        }
        return page(rows, offset, more);
    }
    /** Frame tables that list every function. Exception handler tables (.xdata, .gcc_except_table) are not here: they are evidence. */
    private static final Set<String> FRAME_TABLES = Set.of(".eh_frame", ".eh_frame_hdr", ".debug_frame",
        ".pdata", ".ARM.exidx", "__eh_frame", "__unwind_info");
    /** Bookkeeping, not use by the program: entry-point markers, non-loaded file structures, frame tables. */
    private static boolean metadata(Program p, Reference r) {
        if (r.isEntryPointReference()) return true;
        Address from = r.getFromAddress();
        if (from.isMemoryAddress() && !from.isLoadedMemoryAddress()) return true;
        MemoryBlock block = p.getMemory().getBlock(from);
        // Code can be hidden in a frame table (or a section named like one): never drop its references.
        return block != null && FRAME_TABLES.contains(block.getName())
            && p.getListing().getInstructionContaining(from) == null;
    }
    private JsonObject context(Program p, JsonObject args, TaskMonitor monitor) throws Exception {
        Function f = function(p, args);
        JsonObject out = decompile(p, f, args, monitor);
        int limit = number(args, "context_limit", 50, 200);
        JsonArray callers = new JsonArray(), callees = new JsonArray(), strings = new JsonArray();
        Set<Address> called = new HashSet<>(), seenStrings = new HashSet<>();
        Iterator<Reference> incoming = p.getReferenceManager().getReferencesTo(f.getEntryPoint());
        while (incoming.hasNext() && callers.size() < limit) {
            monitor.checkCancelled(); Reference r = incoming.next();
            if (r.getReferenceType().isCall()) callers.add(ref(p, r));
        }
        boolean truncated = incoming.hasNext(); int visited = 0;
        for (Instruction i : p.getListing().getInstructions(f.getBody(), true)) {
            monitor.checkCancelled();
            if (++visited > 20000) { truncated = true; break; }
            for (Reference r : i.getReferencesFrom()) {
                if (r.getReferenceType().isCall()) {
                    Function target = p.getFunctionManager().getFunctionAt(r.getToAddress());
                    if (target != null && called.add(target.getEntryPoint())) {
                        if (callees.size() < limit) callees.add(functionInfo(target)); else truncated = true;
                    }
                }
                Data data = p.getListing().getDataContaining(r.getToAddress());
                if (data != null && StringDataInstance.isString(data) && seenStrings.add(data.getAddress())) {
                    if (strings.size() < limit) {
                        String value = StringDataInstance.getStringDataInstance(data).getStringValue();
                        strings.add(obj("address", address(data.getAddress()), "value", value == null ? null : value.substring(0, Math.min(value.length(), 4096))));
                    } else truncated = true;
                }
            }
        }
        out.add("callers", callers); out.add("callees", callees); out.add("strings", strings);
        out.addProperty("context_truncated", truncated);
        out.addProperty("call_resolution", "static direct references; indirect calls may be unresolved");
        return out;
    }

    private JsonObject externalSymbols(Program p, JsonObject args, TaskMonitor monitor) throws Exception {
        int offset = number(args, "offset", 0, 10000000), limit = number(args, "limit", 100, 1000);
        if (limit == 0) throw new BridgeException("INVALID_ARGUMENT", "limit must be 1..1000");
        String query = str(args, "query", "").toLowerCase(Locale.ROOT);
        String library = str(args, "library", "");
        ExternalManager manager = p.getExternalManager();
        SymbolIterator symbols = p.getSymbolTable().getExternalSymbols();
        JsonArray rows = new JsonArray();
        int matched = 0;
        while (symbols.hasNext()) {
            monitor.checkCancelled();
            Symbol symbol = symbols.next();
            ExternalLocation loc = manager.getExternalLocation(symbol);
            if (loc == null) continue;
            String name = loc.getLibraryName();
            if (!library.isEmpty() && !library.equals(name)) continue;
            if (!loc.getLabel().toLowerCase(Locale.ROOT).contains(query)) continue;
            if (matched++ < offset) continue;
            if (rows.size() == limit) return page(rows, offset, true);
            Function external = loc.getFunction();
            Address[] thunks = external == null ? null : external.getFunctionThunkAddresses(true);
            JsonArray thunkAddresses = new JsonArray();
            if (thunks != null) {
                for (int i = 0; i < Math.min(32, thunks.length); i++) thunkAddresses.add(address(thunks[i]));
            }
            rows.add(obj("thunk_addresses", thunkAddresses, "thunks_truncated", thunks != null && thunks.length > 32,
                "name", loc.getLabel(), "qualified_name", symbol.getName(true), "library", name,
                "address", address(loc.getExternalSpaceAddress()), "is_function", loc.isFunction()));
        }
        return page(rows, offset, false);
    }

    private JsonObject functionCfg(Program p, JsonObject args, TaskMonitor monitor) throws Exception {
        Function f = function(p, args);
        int blockLimit = number(args, "max_blocks", 100, 500);
        int edgeLimit = number(args, "max_edges", 500, 2000);
        AddressSetView body = f.getBody();
        CodeBlockIterator blocks = new BasicBlockModel(p, true).getCodeBlocksContaining(body, monitor);
        JsonArray nodes = new JsonArray(), edges = new JsonArray();
        boolean truncated = false;
        while (blocks.hasNext()) {
            monitor.checkCancelled();
            CodeBlock block = blocks.next();
            for (AddressRange range : block.intersect(body)) {
                if (nodes.size() == blockLimit)
                    return obj("function", address(f.getEntryPoint()), "blocks", nodes, "edges", edges, "truncated", true);
                truncated |= appendCfgRange(p, body, block, range, nodes, edges, edgeLimit, monitor);
            }
        }
        return obj("function", address(f.getEntryPoint()), "blocks", nodes, "edges", edges, "truncated", truncated);
    }

    private boolean appendCfgRange(Program p, AddressSetView body, CodeBlock block, AddressRange range,
            JsonArray nodes, JsonArray edges, int edgeLimit, TaskMonitor monitor) throws Exception {
        monitor.checkCancelled();
        String start = address(range.getMinAddress());
        Address end = range.getMaxAddress();
        Instruction last = p.getListing().getInstructionContaining(end);
        boolean complete = last != null && range.contains(last.getMinAddress()) && end.equals(last.getMaxAddress());
        // Ghidra attributes a delayed branch to the instruction before its delay slots.
        Instruction exit = last;
        while (exit != null && exit.isInDelaySlot()) {
            Address previous = exit.getFallFrom();
            exit = previous == null ? null : p.getListing().getInstructionAt(previous);
        }
        boolean hasExit = complete && exit != null && range.contains(exit.getMinAddress());
        boolean modelExit = end.equals(block.getMaxAddress());
        FlowType flow = !hasExit ? RefType.INVALID : modelExit ? block.getFlowType() : exit.getFlowType();
        nodes.add(obj("start", start, "end", address(end), "flow_type", flow.toString()));

        // A body boundary inside a straight-line block creates a new fallthrough edge.
        if (!modelExit && (!hasExit || !flow.isJump() && !flow.isTerminal())) {
            Address target = hasExit ? exit.getFallThrough() : null;
            if (target == null) return false;
            if (edges.size() == edgeLimit) return true;
            edges.add(obj("from", start, "to", address(target), "type", RefType.FALL_THROUGH.toString(),
                "in_function", body.contains(target), "unresolved", false));
            return false;
        }

        CodeBlockReferenceIterator refs = block.getDestinations(monitor);
        boolean resolvedJump = false;
        while (refs.hasNext()) {
            monitor.checkCancelled();
            CodeBlockReference ref = refs.next();
            FlowType type = ref.getFlowType();
            if (!type.isJump() && !type.isFallthrough()) continue;
            if (!range.contains(ref.getReferent())) continue;
            if (edges.size() == edgeLimit) return true;
            Address target = ref.getReference();
            resolvedJump |= type.isJump() && target != null;
            edges.add(obj("from", start, "to", address(target), "type", type.toString(),
                "in_function", target != null && body.contains(target), "unresolved", target == null));
        }
        if (flow.isComputed() && flow.isJump() && !resolvedJump) {
            if (edges.size() == edgeLimit) return true;
            edges.add(obj("from", start, "to", null, "type", flow.toString(), "in_function", false, "unresolved", true));
        }
        return false;
    }

    private record CallEdge(Address from, Address to, Address site, String type) {}
    private JsonObject callGraph(Program p, JsonObject args, TaskMonitor monitor) throws Exception {
        Function root = function(p, args);
        String direction = str(args, "direction", "callees");
        if (!Set.of("callees", "callers", "both").contains(direction))
            throw new BridgeException("INVALID_ARGUMENT", "direction must be callees, callers, or both");
        int depthLimit = number(args, "max_depth", 2, 4);
        if (depthLimit == 0) throw new BridgeException("INVALID_ARGUMENT", "max_depth must be 1..4");
        int nodeLimit = number(args, "max_nodes", 100, 500);
        int edgeLimit = number(args, "max_edges", 500, 2000);
        if (nodeLimit == 0 || edgeLimit == 0)
            throw new BridgeException("INVALID_ARGUMENT", "max_nodes and max_edges must be positive");

        LinkedHashMap<Address, Function> nodes = new LinkedHashMap<>();
        LinkedHashMap<String, CallEdge> edges = new LinkedHashMap<>();
        Map<Address, Integer> depths = new HashMap<>();
        ArrayDeque<Function> queue = new ArrayDeque<>();
        nodes.put(root.getEntryPoint(), root);
        depths.put(root.getEntryPoint(), 0);
        queue.add(root);
        boolean truncated = false;
        boolean edgeBudgetExceeded = false;
        int unresolved = 0;

        while (!queue.isEmpty()) {
            monitor.checkCancelled();
            Function current = queue.removeFirst();
            int depth = depths.get(current.getEntryPoint());
            if (depth >= depthLimit) continue;
            List<CallEdge> discovered = new ArrayList<>();
            if (direction.equals("callees") || direction.equals("both")) {
                CallCollection outgoing = outgoingCalls(p, current, monitor);
                discovered.addAll(outgoing.edges());
                unresolved += outgoing.unresolved();
                truncated |= outgoing.truncated();
            }
            if (direction.equals("callers") || direction.equals("both")) {
                CallCollection incoming = incomingCalls(p, current, monitor);
                discovered.addAll(incoming.edges());
                truncated |= incoming.truncated();
            }
            for (CallEdge edge : discovered) {
                monitor.checkCancelled();
                String key = edge.from() + "|" + edge.to() + "|" + edge.site();
                if (edges.containsKey(key)) continue;
                Address neighbor = edge.from().equals(current.getEntryPoint()) ? edge.to() : edge.from();
                Function target = null;
                if (!nodes.containsKey(neighbor)) {
                    target = p.getFunctionManager().getFunctionAt(neighbor);
                    if (target == null) continue;
                    if (nodes.size() >= nodeLimit) { truncated = true; continue; }
                }
                if (edges.size() >= edgeLimit) {
                    truncated = true;
                    edgeBudgetExceeded = true;
                    break;
                }
                if (target != null) {
                    nodes.put(neighbor, target);
                    depths.put(neighbor, depth + 1);
                    queue.addLast(target);
                }
                edges.put(key, edge);
            }
            if (edgeBudgetExceeded) break;
        }
        JsonArray nodeRows = new JsonArray();
        for (Map.Entry<Address, Function> entry : nodes.entrySet()) {
            JsonObject node = functionInfo(entry.getValue());
            node.addProperty("depth", depths.get(entry.getKey()));
            nodeRows.add(node);
        }
        JsonArray edgeRows = new JsonArray();
        for (CallEdge edge : edges.values())
            edgeRows.add(obj("from", address(edge.from()), "to", address(edge.to()),
                "callsite", address(edge.site()), "reference_type", edge.type()));
        return obj("root", address(root.getEntryPoint()), "direction", direction,
            "nodes", nodeRows, "edges", edgeRows, "truncated", truncated,
            "unresolved_direct_calls", unresolved,
            "warning", "Static direct references only; indirect calls and computed targets may be missing");
    }

    private record CallCollection(List<CallEdge> edges, int unresolved, boolean truncated) {}
    private CallCollection outgoingCalls(Program p, Function function, TaskMonitor monitor) throws Exception {
        List<CallEdge> edges = new ArrayList<>();
        int visited = 0, unresolved = 0;
        boolean truncated = false;
        Set<String> seen = new HashSet<>();
        for (Instruction instruction : p.getListing().getInstructions(function.getBody(), true)) {
            monitor.checkCancelled();
            if (++visited > 20000) { truncated = true; break; }
            for (Reference reference : instruction.getReferencesFrom()) {
                if (!reference.getReferenceType().isCall()) continue;
                Function target = p.getFunctionManager().getFunctionContaining(reference.getToAddress());
                if (target == null) { unresolved++; continue; }
                CallEdge edge = new CallEdge(function.getEntryPoint(), target.getEntryPoint(),
                    reference.getFromAddress(), reference.getReferenceType().toString());
                String key = edge.from() + "|" + edge.to() + "|" + edge.site();
                if (seen.add(key)) edges.add(edge);
            }
        }
        return new CallCollection(edges, unresolved, truncated);
    }

    private CallCollection incomingCalls(Program p, Function function, TaskMonitor monitor) throws Exception {
        List<CallEdge> edges = new ArrayList<>();
        Iterator<Reference> references = p.getReferenceManager().getReferencesTo(function.getEntryPoint());
        Set<String> seen = new HashSet<>();
        boolean truncated = false;
        while (references.hasNext()) {
            monitor.checkCancelled();
            Reference reference = references.next();
            if (!reference.getReferenceType().isCall()) continue;
            Function caller = p.getFunctionManager().getFunctionContaining(reference.getFromAddress());
            if (caller == null) continue;
            CallEdge edge = new CallEdge(caller.getEntryPoint(), function.getEntryPoint(),
                reference.getFromAddress(), reference.getReferenceType().toString());
            String key = edge.from() + "|" + edge.to() + "|" + edge.site();
            if (seen.add(key)) edges.add(edge);
            if (edges.size() >= 20000) { truncated = references.hasNext(); break; }
        }
        return new CallCollection(edges, 0, truncated);
    }
}
