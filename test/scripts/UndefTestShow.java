// Post-script: prints decompiled C for the given entry addresses
import ghidra.app.decompiler.*;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;

public class UndefTestShow extends GhidraScript {
	@Override
	protected void run() throws Exception {
		DecompInterface d = new DecompInterface();
		DecompileOptions o = new DecompileOptions();
		o.grabFromProgram(currentProgram);
		d.setOptions(o);
		d.openProgram(currentProgram);
		for (String a : getScriptArgs()) {
			Function f = getFunctionAt(toAddr(a));
			long t = System.currentTimeMillis();
			DecompileResults r = d.decompileFunction(f, 120, monitor);
			System.out.println("@@ " + a + " " + (System.currentTimeMillis() - t) + "ms size " +
				f.getBody().getNumAddresses());
			if (r.getDecompiledFunction() != null) System.out.println(r.getDecompiledFunction().getC());
		}
		d.dispose();
	}
}
