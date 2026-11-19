package ghidramcp;

import com.google.gson.JsonObject;
import ghidra.program.model.listing.Program;

public interface Host {
    String mode();
    Program[] programs() throws Exception;
    default JsonObject gui(String operation, Program program, JsonObject args) throws Exception {
        throw new BridgeException("UNSUPPORTED_CAPABILITY", "GUI operation on a headless session");
    }
    default void shutdown(boolean save) throws Exception {
        throw new BridgeException("UNSUPPORTED_CAPABILITY", "Cannot stop a user-owned GUI");
    }
}
