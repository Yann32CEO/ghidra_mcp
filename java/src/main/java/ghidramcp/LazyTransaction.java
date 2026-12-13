package ghidramcp;

import ghidra.program.model.listing.Program;

/**
 * A program transaction opened only at the first real change.
 *
 * <p>Ghidra advances the program's modification number when a transaction ends, even on
 * rollback. Edits therefore validate first and call {@link #begin()} just before mutating,
 * so a refused request leaves the reported revision unchanged.
 */
final class LazyTransaction implements AutoCloseable {
    private final Program program;
    private final String name;
    private int id = -1;
    private boolean commit;

    LazyTransaction(Program program, String name) {
        this.program = program;
        this.name = name;
    }

    void begin() {
        if (id < 0) id = program.startTransaction(name);
    }

    void commit() { commit = true; }

    @Override
    public void close() {
        if (id >= 0) program.endTransaction(id, commit);
    }
}
