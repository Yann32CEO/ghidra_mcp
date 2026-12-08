package ghidramcp.testing;

import java.nio.file.*;
import java.util.*;
import javax.swing.*;
import ghidra.*;
import ghidra.base.project.GhidraProject;
import ghidra.framework.*;
import ghidra.framework.project.tool.GhidraTool;
import ghidra.app.services.ProgramManager;
import ghidra.app.util.importer.ProgramLoader;
import ghidra.app.util.opinion.LoadResults;
import ghidra.framework.model.DomainFile;
import ghidra.app.events.ProgramSelectionPluginEvent;
import ghidra.program.model.listing.*;
import ghidra.program.model.address.*;
import ghidra.program.util.ProgramSelection;
import ghidramcp.GhidraMCPPlugin;

/** Disposable real Swing/CodeBrowser test fixture, never shipped in the extension. */
public class GuiIntegrationHarness implements GhidraLaunchable {
    public void launch(GhidraApplicationLayout layout, String[] args) throws Exception {
        GhidraApplicationConfiguration config = new GhidraApplicationConfiguration();
        config.setShowSplashScreen(false);
        Application.initializeApplication(layout, config);
        Path control = Path.of(args[2]);
        GhidraProject project = GhidraProject.openProject(args[0], "project");
        Object consumer = new Object();
        Program primary = (Program) project.getRootFolder().getFile("input.bin").getDomainObject(
            consumer, true, false, ghidra.util.task.TaskMonitor.DUMMY);
        Function function = primary.getFunctionManager().getFunctions(true).next();
        for (Function f : primary.getFunctionManager().getFunctions(true))
            if (f.getName().equals("password_matches")) function = f;
        if (!function.getName().equals("password_matches")) throw new AssertionError("Saved rename missing");
        if (!"Replacement".equals(primary.getListing().getComment(CommentType.PLATE, function.getEntryPoint())))
            throw new AssertionError("Saved comment missing");
        // GhidraProject.importProgram is deprecated for removal since 12.0; use ProgramLoader.
        // Loaded.save appends a counter instead of overwriting, so drop a previous run's copy
        // and open the file the save actually created.
        DomainFile stale = project.getRootFolder().getFile("second.bin");
        if (stale != null) stale.delete();
        DomainFile secondFile;
        try (LoadResults<Program> loaded = ProgramLoader.builder()
                .source(new java.io.File(args[1]))
                .project(project.getProject())
                .projectFolderPath("/")
                .name("second.bin")
                .monitor(ghidra.util.task.TaskMonitor.DUMMY)
                .load()) {
            secondFile = loaded.getPrimary().save(ghidra.util.task.TaskMonitor.DUMMY);
        }
        Program secondary = (Program) secondFile.getDomainObject(
            consumer, true, false, ghidra.util.task.TaskMonitor.DUMMY);
        Address entry = function.getEntryPoint();
        GhidraTool tool = GhidraMCPPlugin.onSwing(() -> {
            GhidraTool t = new GhidraTool(project.getProject(), "Ghidra MCP integration");
            t.addPlugins(List.of("ghidra.app.plugin.core.progmgr.ProgramManagerPlugin",
                "ghidra.app.plugin.core.codebrowser.CodeBrowserPlugin", "ghidramcp.GhidraMCPPlugin"));
            ProgramManager pm = t.getService(ProgramManager.class);
            pm.openProgram(primary, ProgramManager.OPEN_CURRENT);
            pm.openProgram(secondary, ProgramManager.OPEN_VISIBLE);
            t.setVisible(true); return t;
        });
        Files.writeString(control.resolve("ready"), "ready");
        try {
            while (true) {
                Path command = control.resolve("command");
                if (!Files.exists(command)) { Thread.sleep(100); continue; }
                String cmd = Files.readString(command).trim(); Files.delete(command);
                if (cmd.equals("stop")) break;
                GhidraMCPPlugin.onSwing(() -> {
                    ProgramManager pm = tool.getService(ProgramManager.class);
                    if (cmd.equals("switch")) pm.setCurrentProgram(secondary);
                    else if (cmd.equals("select")) tool.firePluginEvent(new ProgramSelectionPluginEvent(
                        "MCP test", new ProgramSelection(new AddressSet(entry, entry.add(3))), primary));
                    else if (cmd.equals("close")) pm.closeProgram(primary, true);
                    else throw new IllegalArgumentException(cmd);
                    return null;
                });
                Files.writeString(control.resolve("ack"), cmd);
            }
        } finally {
            GhidraMCPPlugin.onSwing(() -> { tool.dispose(); return null; });
            primary.release(consumer); secondary.release(consumer); project.close();
        }
        System.exit(0);
    }
}
