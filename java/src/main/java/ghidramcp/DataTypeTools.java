package ghidramcp;

import static ghidramcp.Engine.*;
import java.util.*;
import com.google.gson.*;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.*;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.util.CodeUnitInsertionException;
import ghidra.util.task.TaskMonitor;

/** Bounded datatype inspection, structure creation, and explicit datatype application. */
public class DataTypeTools {
    public static final Set<String> READ = Set.of("list_data_types", "get_data_at");
    public static final Set<String> EDIT = Set.of("create_structure", "apply_data_type");
    private final Engine engine;

    public DataTypeTools(Engine engine) { this.engine = engine; }

    public JsonObject execute(String op, Program p, JsonObject args, TaskMonitor monitor) throws Exception {
        if (READ.contains(op)) return inspect(op, p, args, monitor);
        int tx = p.startTransaction("Ghidra MCP " + op);
        boolean commit = false;
        try {
            monitor.checkCancelled();
            JsonObject result = edit(op, p, args, monitor);
            monitor.checkCancelled();
            commit = true;
            return result;
        } finally {
            p.endTransaction(tx, commit);
        }
    }

    private int number(JsonObject args, String key, int fallback, int max) {
        int value = Engine.number(args, key, fallback, max);
        return value;
    }

    private DataType resolve(Program p, String path) {
        if (path == null || path.length() > 1024 || !path.startsWith("/") || path.endsWith("/"))
            throw new BridgeException("INVALID_ARGUMENT", "data_type_path must be a full path such as /MCP/Header");
        int split = path.lastIndexOf('/');
        String category = split == 0 ? "/" : path.substring(0, split);
        String name = path.substring(split + 1);
        DataType type = p.getDataTypeManager().getDataType(new CategoryPath(category), name);
        if (type == null) throw new BridgeException("DATA_TYPE_NOT_FOUND", "No datatype at " + path);
        return type;
    }

    private JsonObject typeInfo(DataType type) {
        return obj("path", type.getDataTypePath().toString(), "name", type.getName(),
            "length", type.getLength(), "kind", type.getClass().getSimpleName(),
            "description", type.getDescription());
    }

    private JsonObject inspect(String op, Program p, JsonObject args, TaskMonitor monitor) throws Exception {
        if (op.equals("list_data_types")) {
            String query = Engine.str(args, "query", "").toLowerCase(Locale.ROOT);
            int offset = number(args, "offset", 0, 10000000);
            int limit = number(args, "limit", 100, 1000);
            Iterator<DataType> types = p.getDataTypeManager().getAllDataTypes();
            JsonArray rows = new JsonArray();
            int matched = 0;
            boolean more = false;
            while (types.hasNext()) {
                monitor.checkCancelled();
                DataType type = types.next();
                if (!type.getName().toLowerCase(Locale.ROOT).contains(query) &&
                    !type.getDataTypePath().toString().toLowerCase(Locale.ROOT).contains(query)) continue;
                if (matched++ < offset) continue;
                if (rows.size() >= limit) { more = true; break; }
                rows.add(typeInfo(type));
            }
            return obj("items", rows, "offset", offset, "next_offset", more ? offset + rows.size() : null,
                "truncated", more);
        }
        Address address = engine.parse(p, Engine.str(args, "address", ""));
        Data data = p.getListing().getDefinedDataContaining(address);
        if (data == null) throw new BridgeException("DATA_NOT_FOUND", "No defined data at " + address(address));
        int componentLimit = number(args, "component_limit", 64, 256);
        return dataInfo(data, componentLimit);
    }

    private JsonObject dataInfo(Data data, int componentLimit) {
        DataType type = data.getDataType();
        Object raw = data.getValue();
        String value = raw == null ? null : String.valueOf(raw);
        JsonArray components = new JsonArray();
        int count = data.getNumComponents();
        for (int i = 0; i < Math.min(count, componentLimit); i++) {
            Data child = data.getComponent(i);
            Object childRaw = child.getValue();
            String childValue = childRaw == null ? null : String.valueOf(childRaw);
            components.add(obj("index", i, "offset", child.getAddress().subtract(data.getAddress()),
                "address", address(child.getAddress()), "name", child.getFieldName(),
                "type", child.getDataType().getDataTypePath().toString(),
                "length", child.getLength(), "value", childValue == null ? null : childValue.substring(0, Math.min(childValue.length(), 4096))));
        }
        return obj("address", address(data.getAddress()), "type", typeInfo(type), "length", data.getLength(),
            "value", value == null ? null : value.substring(0, Math.min(value.length(), 4096)),
            "value_truncated", value != null && value.length() > 4096,
            "components", components, "component_count", count,
            "components_truncated", count > components.size());
    }

    private JsonObject edit(String op, Program p, JsonObject args, TaskMonitor monitor) throws Exception {
        if (op.equals("create_structure")) return createStructure(p, args, monitor);
        if (op.equals("apply_data_type")) return applyType(p, args);
        throw new BridgeException("UNKNOWN_OPERATION", op);
    }

    private JsonObject createStructure(Program p, JsonObject args, TaskMonitor monitor) throws Exception {
        String name = Engine.str(args, "name", "");
        if (!name.matches("[A-Za-z_][A-Za-z0-9_]{0,127}"))
            throw new BridgeException("INVALID_ARGUMENT", "name must be a simple C-style identifier");
        DataTypeManager manager = p.getDataTypeManager();
        CategoryPath category = new CategoryPath("/MCP");
        if (manager.getDataType(category, name) != null)
            throw new BridgeException("DATA_TYPE_EXISTS", "Remove or rename /MCP/" + name + " before creating it again");
        JsonArray fields = args.getAsJsonArray("fields");
        if (fields == null || fields.isEmpty() || fields.size() > 128)
            throw new BridgeException("INVALID_ARGUMENT", "Provide 1..128 structure fields");
        record Field(int offset, String name, DataType type, String comment) {}
        List<Field> parsed = new ArrayList<>();
        for (JsonElement element : fields) {
            monitor.checkCancelled();
            JsonObject field = element.getAsJsonObject();
            int offset = Engine.number(field, "offset", 0, 1048575);
            String fieldName = Engine.str(field, "name", "");
            if (!fieldName.matches("[A-Za-z_][A-Za-z0-9_]{0,127}"))
                throw new BridgeException("INVALID_ARGUMENT", "Field names must be simple C-style identifiers");
            DataType type = resolve(p, Engine.str(field, "data_type_path", ""));
            if (type.getLength() <= 0 || type.getLength() > 1048576)
                throw new BridgeException("INVALID_DATA_TYPE", "Structure fields need a fixed size from 1 byte to 1 MiB");
            parsed.add(new Field(offset, fieldName, type, Engine.str(field, "comment", "")));
        }
        parsed.sort(Comparator.comparingInt(Field::offset));
        int end = 0;
        StructureDataType structure = new StructureDataType(category, name, 0, manager);
        for (Field field : parsed) {
            if (field.offset() < end)
                throw new BridgeException("INVALID_LAYOUT", "Structure fields overlap");
            end = Math.addExact(field.offset(), field.type().getLength());
            if (end > 1048576) throw new BridgeException("INVALID_LAYOUT", "Structure exceeds 1 MiB");
            structure.insertAtOffset(field.offset(), field.type(), field.type().getLength(), field.name(), field.comment());
        }
        int requestedLength = Engine.number(args, "length", 0, 1048576);
        if (requestedLength != 0 && requestedLength < end)
            throw new BridgeException("INVALID_LAYOUT", "length cannot be smaller than the final field");
        if (requestedLength > structure.getLength())
            structure.growStructure(requestedLength - structure.getLength());
        DataType added = manager.addDataType(structure, DataTypeConflictHandler.KEEP_HANDLER);
        return obj("data_type", typeInfo(added), "fields", fields.size(),
            "warning", "The structure is added to this program's datatype manager. Use apply_data_type to place it in memory.");
    }

    private JsonObject applyType(Program p, JsonObject args) throws Exception {
        Address start = engine.parse(p, Engine.str(args, "address", ""));
        DataType type = resolve(p, Engine.str(args, "data_type_path", ""));
        int length = type.getLength();
        if (length <= 0 || length > 1048576)
            throw new BridgeException("INVALID_DATA_TYPE", "Datatype needs a fixed size from 1 byte to 1 MiB");
        Address end;
        try { end = start.addNoWrap(length - 1); }
        catch (RuntimeException e) { throw new BridgeException("INVALID_RANGE", "Datatype crosses the address-space boundary"); }
        MemoryBlock block = p.getMemory().getBlock(start);
        if (block == null || !block.isInitialized() || end.compareTo(block.getEnd()) > 0)
            throw new BridgeException("UNREADABLE_MEMORY", "Datatype range " + address(start) + ".." + address(end) +
                " does not fit in one initialized block" + (block == null ? "" : " (block ends at " + address(block.getEnd()) + ")"));
        try {
            Data data = p.getListing().createData(start, type);
            return dataInfo(data, 64);
        } catch (CodeUnitInsertionException e) {
            throw new BridgeException("DATA_CONFLICT", "Clear existing listing units across the datatype range before applying it");
        }
    }
}
