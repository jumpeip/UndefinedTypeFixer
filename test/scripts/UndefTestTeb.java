// Post-script: prints every function that uses the thread or process block, and how much of that use is named.
import ghidra.app.decompiler.*;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;

public class UndefTestTeb extends GhidraScript {
	@Override
	protected void run() throws Exception {
		DecompInterface d = new DecompInterface();
		DecompileOptions o = new DecompileOptions();
		o.grabFromProgram(currentProgram);
		d.setOptions(o);
		d.openProgram(currentProgram);
		int uses = 0, typed = 0;
		for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
			boolean seg = false;
			for (Instruction i : currentProgram.getListing().getInstructions(f.getBody(), true)) {
				String s = i.toString();
				seg |= s.contains("FS:") || s.contains("GS:");
			}
			if (!seg) continue;
			DecompileResults r = d.decompileFunction(f, 60, monitor);
			if (r.getDecompiledFunction() == null) continue;
			String c = r.getDecompiledFunction().getC();
			uses++;
			if (c.matches("(?s).*(TEB \\*|ProcessEnvironmentBlock|ExceptionList|LastErrorValue).*")) typed++;
			if (uses <= 40) System.out.println("@@ " + c.replaceAll("(?s)/\\*.*?\\*/", "").replaceAll("\\s*\n\\s*\n", "\n"));
		}
		System.out.println("@@ " + typed + " of " + uses + " functions using FS or GS are typed\n@end");
		d.dispose();
	}
}
