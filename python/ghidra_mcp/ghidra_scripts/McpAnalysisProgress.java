// Import-phase pre-script: publishes auto-analysis progress for the MCP job.
// Ships with the Python package, not the extension, so reader and writer never skew.
// @category MCP
import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.app.plugin.core.analysis.AutoAnalysisManagerListener;
import ghidra.app.script.GhidraScript;
import ghidra.framework.cmd.BackgroundCommand;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.util.datastruct.PriorityQueue;
import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

public class McpAnalysisProgress extends GhidraScript {
    private static final long INTERVAL_MS = 2000;
    static final String IMPORT_ANALYZED = "MCP Import Analysis Attempted";

    @Override public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 1) throw new IllegalArgumentException("Expected a progress file path");
        // The bridge worker re-analyzes programs lacking Ghidra's "Analyzed" flag, which a
        // timed-out import never receives. Mark programs this import already analyzed so the
        // per-file timeout stays a bound rather than becoming an unbounded second pass.
        currentProgram.getOptions(Program.PROGRAM_INFO).setBoolean(IMPORT_ANALYZED, true);
        Observer observer = new Observer(currentProgram, Path.of(args[0]));
        observer.manager.addListener(observer);
        observer.publish("analyzing");
        Thread thread = new Thread(observer, "mcp-analysis-progress");
        thread.setDaemon(true);
        thread.start();
    }

    /** Polls without the program lock: only atomic record counts and manager internals. */
    static final class Observer implements Runnable, AutoAnalysisManagerListener {
        final Program program;
        final AutoAnalysisManager manager;
        final Path out;
        final long started = System.currentTimeMillis();
        volatile boolean ended;
        Map<String, Long> lastTimes = new HashMap<>();
        // Introspection of private manager state is best-effort; Ghidra may rename fields.
        Field activeTask, timedTasks, queue;

        Observer(Program program, Path out) {
            this.program = program;
            this.manager = AutoAnalysisManager.getAnalysisManager(program);
            this.out = out;
            activeTask = field(AutoAnalysisManager.class, "activeTask");
            timedTasks = field(AutoAnalysisManager.class, "timedTasks");
            queue = field(AutoAnalysisManager.class, "queue");
        }

        static Field field(Class<?> type, String name) {
            try {
                Field f = type.getDeclaredField(name);
                f.setAccessible(true);
                return f;
            } catch (Throwable t) {
                return null;
            }
        }

        @Override public void analysisEnded(AutoAnalysisManager m, boolean cancelled) {
            ended = true;
            manager.removeListener(this);
            // Headless cancels the analysis monitor only when -analysisTimeoutPerFile expires.
            publish(cancelled ? "timed_out_or_cancelled" : "ended");
        }

        @Override public void run() {
            while (!ended && !program.isClosed()) {
                try {
                    Thread.sleep(INTERVAL_MS);
                } catch (InterruptedException e) {
                    return;
                }
                if (!ended) publish("analyzing");
            }
        }

        synchronized void publish(String state) {
            // analysisEnded sets `ended` before publishing, so a poll that loses the race to
            // the monitor must not overwrite the final state with a late "analyzing".
            if (ended && "analyzing".equals(state)) return;
            try {
                write(snapshot(state));
            } catch (Throwable t) {
                // Observability must never disturb the import it observes.
            }
        }

        String snapshot(String state) {
            long now = System.currentTimeMillis();
            String analyzer = null;
            Long analyzerMs = null;
            Integer queued = null;
            boolean introspected = activeTask != null;
            synchronized (manager) {
                try {
                    Object wrapper = activeTask == null ? null : activeTask.get(manager);
                    if (wrapper != null) {
                        BackgroundCommand<?> task =
                            (BackgroundCommand<?>) field(wrapper.getClass(), "task").get(wrapper);
                        analyzer = task.getName();
                        long start = field(wrapper.getClass(), "startTime").getLong(wrapper);
                        if (start > 0) analyzerMs = now - start;
                    }
                    if (queue != null) {
                        queued = ((PriorityQueue<?>) queue.get(manager)).size();
                    }
                } catch (Throwable t) {
                    introspected = false;
                }
            }
            Map<String, Long> times = lastTimes;
            try {
                @SuppressWarnings("unchecked")
                Map<String, Long> live = timedTasks == null ? null : (Map<String, Long>) timedTasks.get(manager);
                // The analysis thread mutates this map unsynchronized; keep the prior copy on a race.
                if (live != null) times = lastTimes = new HashMap<>(live);
            } catch (Throwable t) {
                // keep lastTimes
            }
            List<Map.Entry<String, Long>> slowest = new ArrayList<>(times.entrySet());
            slowest.sort((a, b) -> Long.compare(b.getValue(), a.getValue()));
            StringBuilder top = new StringBuilder("[");
            for (int i = 0; i < Math.min(5, slowest.size()); i++) {
                if (i > 0) top.append(',');
                top.append("{\"name\":").append(quote(slowest.get(i).getKey()))
                    .append(",\"ms\":").append(slowest.get(i).getValue()).append('}');
            }
            top.append(']');
            Listing listing = program.getListing();
            return "{\"state\":" + quote(state)
                + ",\"program\":" + quote(program.getName())
                + ",\"started_at_ms\":" + started
                + ",\"updated_at_ms\":" + now
                + ",\"active_analyzer\":" + quote(analyzer)
                + ",\"active_analyzer_ms\":" + analyzerMs
                + ",\"queued_tasks\":" + queued
                + ",\"completed_analyzers\":" + times.size()
                + ",\"slowest_analyzers\":" + top
                + ",\"functions\":" + program.getFunctionManager().getFunctionCount()
                + ",\"instructions\":" + listing.getNumInstructions()
                + ",\"defined_data\":" + listing.getNumDefinedData()
                + ",\"introspection\":" + introspected + "}";
        }

        void write(String json) throws Exception {
            Path tmp = out.resolveSibling(out.getFileName() + ".tmp");
            Files.writeString(tmp, json, StandardCharsets.UTF_8);
            Files.move(tmp, out, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        }

        static String quote(String s) {
            if (s == null) return "null";
            StringBuilder b = new StringBuilder("\"");
            for (char c : s.toCharArray()) {
                if (c == '"' || c == '\\') b.append('\\').append(c);
                else if (c < 0x20) b.append(String.format("\\u%04x", (int) c));
                else b.append(c);
            }
            return b.append('"').toString();
        }
    }
}
