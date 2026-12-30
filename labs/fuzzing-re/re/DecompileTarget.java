// Decompile user-space functions from a stripped ELF binary and export
// pseudocode plus function metadata for offline root-cause analysis.
//@category Analysis

import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.FunctionManager;
import java.io.FileWriter;
import java.io.PrintWriter;

public class DecompileTarget extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        String outC = args.length > 0 ? args[0] : "re/ghidra_decompiled.c";
        String outJson = args.length > 1 ? args[1] : "re/ghidra_functions.json";

        DecompInterface ifc = new DecompInterface();
        ifc.openProgram(currentProgram);

        FunctionManager fm = currentProgram.getFunctionManager();
        FunctionIterator funcs = fm.getFunctions(true);

        PrintWriter cw = new PrintWriter(new FileWriter(outC));
        PrintWriter jw = new PrintWriter(new FileWriter(outJson));
        cw.println("/* Ghidra Headless Decompilation of " + currentProgram.getName() + " */");
        jw.println("[");

        boolean first = true;
        int count = 0;
        while (funcs.hasNext() && !monitor.isCancelled()) {
            Function fn = funcs.next();
            if (fn.isExternal() || fn.isThunk()) {
                continue;
            }
            long size = fn.getBody().getNumAddresses();
            // Skip tiny CRT stubs (< 48 bytes) unless named main
            if (size < 48 && !fn.getName().equals("main")) {
                continue;
            }
            DecompileResults res = ifc.decompileFunction(fn, 30, monitor);
            if (res == null || !res.decompileCompleted()) {
                continue;
            }
            String code = res.getDecompiledFunction().getC();
            cw.println("/* Function: " + fn.getName() + " @ " + fn.getEntryPoint() + " (size=" + size + ") */");
            cw.println(code);
            cw.println();

            if (!first) {
                jw.println(",");
            }
            first = false;
            jw.printf("  {\"name\": \"%s\", \"entry\": \"%s\", \"size\": %d}",
                      fn.getName(), fn.getEntryPoint().toString(), size);
            count++;
        }
        jw.println();
        jw.println("]");
        cw.close();
        jw.close();
        ifc.dispose();
        println("Decompiled " + count + " functions to " + outC + " and " + outJson);
    }
}
