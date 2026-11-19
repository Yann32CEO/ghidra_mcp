package ghidramcp;

import java.util.concurrent.Callable;
import java.util.concurrent.FutureTask;
import java.util.concurrent.ExecutionException;
import javax.swing.SwingUtilities;
import com.google.gson.*;
import docking.ActionContext;
import docking.action.*;
import ghidra.app.plugin.ProgramPlugin;
import ghidra.app.services.*;
import ghidra.framework.plugintool.*;
import ghidra.framework.plugintool.util.PluginStatus;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.Program;
import ghidra.util.Msg;

@PluginInfo(status = PluginStatus.STABLE, packageName = "Ghidra MCP", category = "Analysis",
    shortDescription = "Ghidra MCP bridge", description = "Authenticated local MCP bridge for open programs",
    servicesRequired = { ProgramManager.class, GoToService.class })
public class GhidraMCPPlugin extends ProgramPlugin implements Host {
    private BridgeServer bridge;
    public GhidraMCPPlugin(PluginTool tool) { super(tool); }
    public static <T> T onSwing(Callable<T> action) throws Exception {
        if (SwingUtilities.isEventDispatchThread()) return action.call();
        FutureTask<T> task = new FutureTask<>(action); SwingUtilities.invokeAndWait(task);
        try { return task.get(); }
        catch (ExecutionException e) {
            if (e.getCause() instanceof Exception cause) throw cause;
            if (e.getCause() instanceof Error cause) throw cause;
            throw e;
        }
    }
    @Override public void init() {
        super.init();
        DockingAction action = new DockingAction("Toggle MCP Bridge", getName()) {
            @Override public void actionPerformed(ActionContext context) {
                if (bridge == null) start();
                else { BridgeServer old = bridge; bridge = null; new Thread(old::close, "mcp-stop").start(); }
            }
        };
        action.setMenuBarData(new MenuData(new String[] { "Tools", "Toggle MCP Bridge" }));
        action.markHelpUnnecessary(); tool.addAction(action); start();
    }
    private void start() {
        try { bridge = new BridgeServer(this); }
        catch (Exception e) { Msg.showError(this, null, "Ghidra MCP", "Could not start bridge", e); }
    }
    @Override public String mode() { return "gui"; }
    @Override public Program[] programs() throws Exception {
        return onSwing(() -> tool.getService(ProgramManager.class).getAllOpenPrograms());
    }
    @Override public JsonObject gui(String operation, Program p, JsonObject args) throws Exception {
        return onSwing(() -> {
            if (p.isClosed()) throw new BridgeException("PROGRAM_CLOSED", "Program closed");
            if (operation.equals("navigate_to")) {
                Address address = p.getAddressFactory().getAddress(Engine.str(args, "address", ""));
                if (address == null || !p.getMemory().contains(address)) throw new BridgeException("INVALID_ADDRESS", "Address not mapped");
                return Engine.obj("navigated", tool.getService(GoToService.class).goTo(address, p), "address", Engine.address(address));
            }
            if (tool.getService(ProgramManager.class).getCurrentProgram() != p) throw new BridgeException("PROGRAM_NOT_ACTIVE", "Session program is not the selected GUI tab");
            if (operation.equals("get_current_location"))
                return Engine.obj("address", currentLocation == null ? null : Engine.address(currentLocation.getAddress()));
            JsonArray ranges = new JsonArray(); boolean more = false;
            if (currentSelection != null) for (AddressRange range : currentSelection.getAddressRanges()) {
                if (ranges.size() >= 1000) { more = true; break; }
                ranges.add(Engine.obj("start", Engine.address(range.getMinAddress()), "end", Engine.address(range.getMaxAddress())));
            }
            return Engine.obj("ranges", ranges, "truncated", more);
        });
    }
    @Override protected void dispose() {
        if (bridge != null) { BridgeServer old = bridge; bridge = null; new Thread(old::close, "mcp-stop").start(); }
        super.dispose();
    }
}
