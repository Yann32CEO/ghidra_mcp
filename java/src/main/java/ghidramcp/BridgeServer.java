package ghidramcp;

import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.*;
import java.util.*;
import java.util.concurrent.*;
import com.google.gson.*;
import com.sun.net.httpserver.*;
import ghidra.framework.Application;
import ghidra.util.task.TaskMonitorAdapter;

/** Private loopback bridge. All Ghidra operations use one bounded execution queue. */
public class BridgeServer implements AutoCloseable {
    public static final String API_VERSION = "1";
    private final Host host;
    private final Engine engine;
    private final HttpServer http;
    private final String instanceId = UUID.randomUUID().toString();
    private final String token;
    private final Path descriptor;
    private final ThreadPoolExecutor worker = new ThreadPoolExecutor(1, 1, 0, TimeUnit.SECONDS,
        new ArrayBlockingQueue<>(32), runnable -> daemon(runnable, "ghidra-mcp-worker"));
    private final ExecutorService httpThreads = Executors.newFixedThreadPool(4,
        runnable -> daemon(runnable, "ghidra-mcp-http"));
    private final Map<String, Work> requests = new LinkedHashMap<>();
    private volatile boolean closed;

    private static Thread daemon(Runnable r, String name) {
        Thread t = new Thread(r, name); t.setDaemon(true); return t;
    }
    private static class Work {
        final TaskMonitorAdapter monitor = new TaskMonitorAdapter(true);
        volatile String state = "queued";
        volatile JsonObject result, error;
        Future<?> future;
    }
    public BridgeServer(Host host) throws Exception {
        this.host = host; this.engine = new Engine(host);
        byte[] secret = new byte[32]; new SecureRandom().nextBytes(secret);
        token = HexFormat.of().formatHex(secret);
        http = HttpServer.create(new InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0), 16);
        http.setExecutor(httpThreads);
        http.createContext("/", this::handle);
        String override = System.getenv("GHIDRA_MCP_RUNTIME_DIR");
        Path runtime = override == null || override.isBlank()
            ? Path.of(System.getProperty("user.home"), ".local", "run", "ghidra-mcp") : Path.of(override);
        Files.createDirectories(runtime);
        if (Files.isSymbolicLink(runtime) || !Files.getOwner(runtime).equals(
                Files.getOwner(Path.of(System.getProperty("user.home")))))
            throw new IOException("Runtime directory must be owned by this user and not a symlink");
        Files.setPosixFilePermissions(runtime, PosixFilePermissions.fromString("rwx------"));
        descriptor = runtime.resolve(instanceId + ".json");
        http.start();
        JsonObject desc = health();
        desc.addProperty("endpoint", "http://127.0.0.1:" + http.getAddress().getPort());
        desc.addProperty("token", token);
        Path temp = Files.createTempFile(runtime, ".instance-", ".json",
            PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
        try {
            Files.writeString(temp, desc.toString());
            Files.move(temp, descriptor, StandardCopyOption.ATOMIC_MOVE);
        } finally { Files.deleteIfExists(temp); }
    }
    public String instanceId() { return instanceId; }
    public JsonObject health() {
        return Engine.obj("instance_id", instanceId, "api_version", API_VERSION, "mode", host.mode(),
            "pid", ProcessHandle.current().pid(), "ghidra_version", Application.getApplicationVersion(), "bridge_version", "0.5.1",
            "capabilities", host.mode().equals("gui")
                ? List.of("inspect", "edit", "analysis", "gui", "memory", "analysis_repair", "memory_search", "memory_patch", "types", "call_graph", "function_cfg", "external_symbols", "listing_filters", "xref_filters")
                : List.of("inspect", "edit", "analysis", "memory", "analysis_repair", "memory_search", "memory_patch", "types", "call_graph", "function_cfg", "external_symbols", "listing_filters", "xref_filters"));
    }
    private JsonObject error(String code, String message) {
        return Engine.obj("error", Engine.obj("code", code, "message", message == null ? code : message));
    }
    private Work submit(String requestId, String op, String program, JsonObject args) {
        synchronized (requests) {
            if (requests.containsKey(requestId)) return requests.get(requestId);
            if (requests.size() >= 256) {
                var it = requests.entrySet().iterator();
                while (it.hasNext()) {
                    Work w = it.next().getValue();
                    if (w.future.isDone()) { it.remove(); break; }
                }
                if (requests.size() >= 256) throw new BridgeException("BUSY", "Request history is full");
            }
            Work work = new Work();
            work.future = worker.submit(() -> {
                work.state = "running";
                try {
                    work.monitor.checkCancelled();
                    work.result = engine.execute(op, program, args, work.monitor);
                    work.state = "completed";
                } catch (Exception e) {
                    String code = e instanceof BridgeException b ? b.code :
                        work.monitor.isCancelled() ? "CANCELLED" : "GHIDRA_ERROR";
                    work.error = error(code, e.getMessage());
                    work.state = code.equals("CANCELLED") ? "cancelled" : "failed";
                }
            });
            requests.put(requestId, work); return work;
        }
    }
    private JsonObject job(String id, boolean cancel) {
        Work w;
        synchronized (requests) { w = requests.get(id); }
        if (w == null) throw new BridgeException("JOB_NOT_FOUND", id);
        if (cancel && !w.future.isDone()) w.monitor.cancel();
        return Engine.obj("job_id", id, "state", w.state, "cancel_requested", w.monitor.isCancelled(),
            "progress", w.monitor.getProgress(), "maximum", w.monitor.getMaximum(),
            "message", w.monitor.getMessage(), "result", w.result, "error", w.error);
    }
    private void handle(HttpExchange exchange) throws IOException {
        try {
            if (closed) { send(exchange, 503, error("STOPPED", "Bridge stopped")); return; }
            // Do not expose this endpoint to browser-origin requests or unauthenticated local callers.
            String supplied = exchange.getRequestHeaders().getFirst("Authorization");
            if (exchange.getRequestHeaders().containsKey("Origin") || supplied == null ||
                !MessageDigest.isEqual(("Bearer " + token).getBytes(StandardCharsets.UTF_8), supplied.getBytes(StandardCharsets.UTF_8))) {
                send(exchange, 401, error("UNAUTHORIZED", "Authentication required")); return;
            }
            String path = exchange.getRequestURI().getPath();
            if (path.equals("/health") && exchange.getRequestMethod().equals("GET")) {
                send(exchange, 200, health()); return;
            }
            if (!path.equals("/rpc") || !exchange.getRequestMethod().equals("POST")) {
                send(exchange, 404, error("NOT_FOUND", "Use POST /rpc")); return;
            }
            byte[] body = exchange.getRequestBody().readNBytes(262145);
            if (body.length > 262144) { send(exchange, 413, error("TOO_LARGE", "Request exceeds 256 KiB")); return; }
            JsonObject request = JsonParser.parseString(new String(body, StandardCharsets.UTF_8)).getAsJsonObject();
            if (!API_VERSION.equals(Engine.str(request, "api_version", "")))
                throw new BridgeException("VERSION_MISMATCH", "Bridge API version mismatch");
            String op = Engine.str(request, "operation", "");
            JsonObject args = request.has("arguments") ? request.getAsJsonObject("arguments") : new JsonObject();
            if (op.equals("get_job") || op.equals("cancel_job")) {
                send(exchange, 200, Engine.obj("result", job(Engine.str(args, "job_id", ""), op.equals("cancel_job")))); return;
            }
            if (op.equals("shutdown")) {
                if (!host.mode().equals("headless")) throw new BridgeException("UNSUPPORTED_CAPABILITY", "GUI is user-owned");
                if (worker.getActiveCount() > 0 || !worker.getQueue().isEmpty())
                    throw new BridgeException("BUSY", "Finish or cancel outstanding work before closing");
                send(exchange, 200, Engine.obj("result", Engine.obj("stopping", true)));
                host.shutdown(args.has("save") && args.get("save").getAsBoolean()); return;
            }
            String requestId = Engine.str(request, "request_id", "");
            if (requestId.isBlank() || requestId.length() > 128) throw new BridgeException("INVALID_ARGUMENT", "request_id required, max 128 characters");
            Work work = submit(requestId, op, Engine.str(request, "program_id", ""), args);
            if (op.equals("start_analysis")) {
                send(exchange, 200, Engine.obj("result", Engine.obj("job_id", requestId, "state", work.state))); return;
            }
            int seconds = Engine.number(request, "timeout_seconds", 45, 180);
            try { work.future.get(Math.max(1, seconds), TimeUnit.SECONDS); }
            catch (TimeoutException e) {
                work.monitor.cancel();
                send(exchange, 200, error("TIMEOUT", "Cancellation requested; request outcome may be pending. Query job " + requestId)); return;
            }
            send(exchange, 200, work.error != null ? work.error : Engine.obj("result", work.result));
        } catch (BridgeException e) { send(exchange, 200, error(e.code, e.getMessage())); }
        catch (RejectedExecutionException e) { send(exchange, 503, error("BUSY", "Bridge queue is full")); }
        catch (Exception e) { send(exchange, 400, error("INVALID_REQUEST", e.getMessage())); }
        finally { exchange.close(); }
    }
    private void send(HttpExchange exchange, int code, JsonObject data) throws IOException {
        byte[] bytes = data.toString().getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/json; charset=utf-8");
        exchange.getResponseHeaders().set("Cache-Control", "no-store");
        exchange.sendResponseHeaders(code, bytes.length);
        exchange.getResponseBody().write(bytes);
    }
    public void close() {
        closed = true;
        synchronized (requests) { for (Work w : requests.values()) if (!w.future.isDone()) w.monitor.cancel(); }
        http.stop(0); worker.shutdownNow(); httpThreads.shutdownNow();
        try { Files.deleteIfExists(descriptor); } catch (IOException ignored) { }
    }
}
