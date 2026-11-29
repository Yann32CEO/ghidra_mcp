// Persistent headless bridge; invoke after a separate import has saved the program.
// @category MCP
import ghidra.app.util.headless.HeadlessScript;
import ghidra.framework.model.DomainFolder;
import ghidra.framework.model.DomainFile;
import ghidra.program.model.listing.Program;
import ghidramcp.*;
import java.util.concurrent.CountDownLatch;
import java.util.ArrayList;

public class McpHeadless extends HeadlessScript {
    private final ArrayList<Program> programs = new ArrayList<>();
    private final ArrayList<Program> acquired = new ArrayList<>();

    private void loadPrograms(DomainFolder folder) throws Exception {
        for (DomainFile file : folder.getFiles()) {
            monitor.checkCancelled();
            if (file.equals(currentProgram.getDomainFile())) continue;
            if (Program.class.isAssignableFrom(file.getDomainObjectClass())) {
                Program program = (Program) file.getDomainObject(this, false, false, monitor);
                acquired.add(program);
                programs.add(program);
            }
        }
        for (DomainFolder child : folder.getFolders()) loadPrograms(child);
    }

    @Override public void run() throws Exception {
        if (currentProgram == null) throw new IllegalStateException("A program must be open");
        // GhidraScript opens an outer transaction before run(); each MCP edit owns its own.
        end(true);
        // The importer owns a dedicated project. Container loaders can create several
        // programs with names unrelated to the staged input (e.g. APK classes*.dex).
        // Stop wildcard processing after this bridge closes instead of serving each twice.
        setHeadlessContinuationOption(HeadlessContinuationOption.ABORT);
        programs.add(currentProgram);
        try {
            loadPrograms(currentProgram.getDomainFile().getParent().getProjectData().getRootFolder());
            // APK loaders can save secondary DEX programs without analyzing them.
            if (getScriptArgs().length > 0 && Boolean.parseBoolean(getScriptArgs()[0])) {
                for (Program program : programs) {
                    // A per-file analysis timeout leaves "Analyzed" unset; the import-phase
                    // progress script marks such programs so they are not re-analyzed unbounded.
                    ghidra.framework.options.Options info = program.getOptions(Program.PROGRAM_INFO);
                    if (!info.getBoolean("Analyzed", false)
                            && !info.getBoolean("MCP Import Analysis Attempted", false)) {
                        int transaction = program.startTransaction("Analyze imported program");
                        boolean commit = false;
                        try {
                            analyzeAll(program);
                            commit = true;
                        } finally {
                            program.endTransaction(transaction, commit);
                        }
                        program.save("Imported analysis baseline", monitor);
                    }
                }
            }
            serve();
        } finally {
            for (Program program : acquired) program.release(this);
        }
    }

    private void serve() throws Exception {
        CountDownLatch stop = new CountDownLatch(1);
        boolean[] save = { false };
        Host host = new Host() {
            public String mode() { return "headless"; }
            public Program[] programs() { return programs.toArray(new Program[0]); }
            public void shutdown(boolean requestedSave) {
                save[0] = requestedSave; stop.countDown();
            }
        };
        BridgeServer bridge = new BridgeServer(host);
        Thread hook = new Thread(bridge::close, "mcp-shutdown");
        Runtime.getRuntime().addShutdownHook(hook);
        try {
            println("MCP worker ready: " + bridge.instanceId());
            stop.await();
            if (save[0]) for (Program program : programs) program.save("Ghidra MCP close", monitor);
        } finally {
            bridge.close();
            // Prevent HeadlessAnalyzer's implicit save; explicit save operations still persist.
            currentProgram.setTemporary(true);
            Runtime.getRuntime().removeShutdownHook(hook);
        }
    }
}
