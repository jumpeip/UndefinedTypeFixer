// Post-script: lists RTTI related symbols
import ghidra.app.script.GhidraScript;
import ghidra.program.model.symbol.*;
public class UndefTestSyms extends GhidraScript {
	@Override
	protected void run() throws Exception {
		int n = 0;
		for (Symbol s : currentProgram.getSymbolTable().getAllSymbols(false)) {
			String x = s.getName();
			if (!x.contains("ftable") && !x.contains("RTTI_Complete")) continue;
			if (n++ < 60) System.out.println("@@ " + s.getAddress() + " " + s.getName(true) + " " + s.getSource() + " " + s.getParentNamespace().getClass().getSimpleName() + " " + getDataAt(s.getAddress()));
		}
		System.out.println("@@ total " + n);
	}
}
