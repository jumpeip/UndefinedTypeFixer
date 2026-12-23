// Post-script: out:<file>. What the decompiler shows for each function's parameters and return, with where they
// live, for scoring Go programs register by register against test/gotruth.
//   P entry location type     a parameter (location: base register name, or S<offset from the first stack argument>)
//   R entry location type     the return value
import java.io.PrintWriter;
import java.util.*;

import ghidra.app.decompiler.*;
import ghidra.app.decompiler.parallel.*;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.*;
import ghidra.program.model.pcode.*;

public class UndefTestGoSig extends GhidraScript {

	private String where(VariableStorage s) {
		if (s == null || s.isVoidStorage() || s.getVarnodeCount() == 0) return null;
		Varnode v = s.getFirstVarnode();
		if (v.isRegister()) {
			Register r = currentProgram.getRegister(v.getAddress(), v.getSize());
			if (r == null) r = currentProgram.getRegister(v.getAddress());
			if (r == null) return null;
			Register b = r.getBaseRegister();
			String n = b.getName();
			if (n.matches("[XYZ]MM\\d+")) return "X" + n.substring(3);
			if (r.getName().matches("XMM\\d+.*")) return "X" + r.getName().replaceAll("XMM(\\d+).*", "$1");
			return n.equals("EAX") ? "RAX" : n;
		}
		if (v.getAddress().isStackAddress()) {
			long o = v.getOffset() - currentProgram.getDefaultPointerSize();
			return o < 0 ? null : "S" + Long.toHexString(o);
		}
		return null;
	}

	@Override
	protected void run() throws Exception {
		String path = getScriptArgs()[0].substring(4);
		List<Function> fs = new ArrayList<>();
		for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
			if (!f.isThunk() && !f.isExternal()) fs.add(f);
		}
		DecompilerCallback<String> cb = new DecompilerCallback<>(currentProgram, d -> {
			d.toggleCCode(false);
			DecompileOptions o = new DecompileOptions();
			o.grabFromProgram(currentProgram);
			d.setOptions(o);
		}) {
			@Override
			public String process(DecompileResults r, ghidra.util.task.TaskMonitor m) {
				HighFunction h = r.getHighFunction();
				if (h == null) return null;
				String e = r.getFunction().getEntryPoint().toString();
				StringBuilder s = new StringBuilder();
				LocalSymbolMap lm = h.getLocalSymbolMap();
				for (int i = 0; i < lm.getNumParams(); i++) {
					HighSymbol p = lm.getParamSymbol(i);
					String w = where(p.getStorage());
					if (w != null) s.append("P ").append(e).append(' ').append(w).append(' ').append(UndefTestDump.kind(p.getDataType()).replace(' ', '_')).append('\n');
				}
				FunctionPrototype fp = h.getFunctionPrototype();
				String w = where(fp.getReturnStorage());
				String k = UndefTestDump.kind(fp.getReturnType()).replace(' ', '_');
				s.append("R ").append(e).append(' ').append(w == null ? "-" : w).append(' ').append(k).append('\n');
				return s.toString();
			}
		};
		cb.setTimeout(60);
		List<String> out = ParallelDecompiler.decompileFunctions(cb, fs, monitor);
		cb.dispose();
		try (PrintWriter w = new PrintWriter(path, "UTF-8")) {
			for (String s : out) if (s != null) w.print(s);
		}
		println("UndefTestGoSig: " + out.size() + " functions");
	}
}
