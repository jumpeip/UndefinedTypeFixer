// Post-script: runs the fixer on an already analyzed program. report:<file> fallback:<bool>
// Also checks that nothing that had a type was changed, and what a second run still finds.
import java.io.PrintWriter;
import java.util.*;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.data.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.SourceType;
import undeffix.TypeFixer;

public class UndefTestFix extends GhidraScript {

	private static boolean open(DataType t) {
		while (t instanceof Pointer p && p.getDataType() != null) t = p.getDataType();
		return Undefined.isUndefined(t);
	}

	/** Every defined type in the program, by a stable name. */
	private Map<String, String> snapshot() {
		Map<String, String> m = new TreeMap<>();
		for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
			String e = f.getEntryPoint() + " ";
			if (f.getSignatureSource() != SourceType.DEFAULT) {
				m.put(e + "source", f.getSignatureSource() + " " + f.getParameterCount());
				if (!open(f.getReturnType())) m.put(e + "ret", f.getReturnType().getPathName());
				for (Parameter p : f.getParameters()) {
					if (!open(p.getDataType())) {
						m.put(e + p.getOrdinal(), p.getName() + " " + p.getDataType().getPathName());
					}
				}
			}
			for (Variable v : f.getLocalVariables()) {
				if (!open(v.getDataType())) {
					m.put(e + v.getVariableStorage() + v.getFirstUseOffset(), v.getDataType().getPathName());
				}
			}
		}
		for (Data d : currentProgram.getListing().getDefinedData(true)) {
			if (!open(d.getDataType())) m.put("data " + d.getAddress(), d.getDataType().getPathName());
		}
		return m;
	}

	@Override
	protected void run() throws Exception {
		List<ghidra.app.services.Analyzer> all = new ArrayList<>(
			ghidra.util.classfinder.ClassSearcher.getInstances(ghidra.app.services.Analyzer.class));
		all.sort(Comparator.comparingInt(a -> -a.getPriority().priority()));
		println("UndefTest order: last " + all.get(0).getName() + " " + all.get(0).getPriority().priority() +
			", before it " + all.get(1).getName() + " " + all.get(1).getPriority().priority() + " of " + all.size());
		TypeFixer.Settings cfg = new TypeFixer.Settings();
		cfg.integerFallback = Boolean.parseBoolean(getScriptArgs()[1].substring(9));
		cfg.retypeAnalysis = List.of(getScriptArgs()).contains("retype");
		// a user who typed one parameter and left the other, plus a user-typed local
		Function user = null;
		for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
			if (!f.isThunk() && f.getSignatureSource() == SourceType.DEFAULT && f.getBody().getNumAddresses() > 60) {
				user = f;
				f.updateFunction(null, null, List.of(
					new ParameterImpl("mine", new PointerDataType(CharDataType.dataType), currentProgram),
					new ParameterImpl("open", Undefined4DataType.dataType, currentProgram)),
					Function.FunctionUpdateType.DYNAMIC_STORAGE_ALL_PARAMS, true, SourceType.USER_DEFINED);
				break;
			}
		}
		if (currentProgram.getFunctionManager().getFunctionCount() < 400) {
			TypeFixer.Settings p = new TypeFixer.Settings();
			p.dryRun = true;
			long mod = currentProgram.getModificationNumber();
			int types = currentProgram.getDataTypeManager().getDataTypeCount(true);
			TypeFixer preview = new TypeFixer(currentProgram, p, monitor, null);
			preview.run(currentProgram.getMemory());
			println("UndefTest preview: " + (mod == currentProgram.getModificationNumber() &&
				types == currentProgram.getDataTypeManager().getDataTypeCount(true) ? "nothing written" : "WROTE TO PROGRAM") +
				"; " + preview.stats);
		}
		Map<String, String> before = snapshot();
		try (PrintWriter w = new PrintWriter(getScriptArgs()[0].substring(7), "UTF-8")) {
			TypeFixer f = new TypeFixer(currentProgram, cfg, monitor, w);
			long t = System.currentTimeMillis();
			f.run(currentProgram.getMemory());
			println("Undefined Type Fixer: " + (System.currentTimeMillis() - t) / 1000 + "s " + f.stats);
		}
		Map<String, String> after = snapshot();
		int certain = 0, bad = 0, thisRetyped = 0;
		for (var e : before.entrySet()) {
			if (e.getValue().replaceAll("^param_\\d+ ", "").equals(String.valueOf(after.get(e.getKey())).replaceAll("^param_\\d+ ", ""))) continue;
			Function m = e.getKey().startsWith("data") ? null : getFunctionAt(toAddr(e.getKey().split(" ")[0]));
			if (m != null && !m.isThunk() && e.getKey().endsWith(" 0") && m.getParameterCount() > 0 && m.getParameter(0) == null) {
				println("UndefTest CHANGED no parameter 0: " + m.getEntryPoint() + " " + m.getPrototypeString(true, true) + " " + Arrays.toString(m.getParameters()) + " custom " + m.hasCustomVariableStorage() + " was " + e);
			}
			else if (m != null && !m.isThunk() && e.getKey().endsWith(" 0") && m.getParameterCount() > 0 && m.getParameter(0).isAutoParameter()) {
				thisRetyped++;
				continue;
			}
			String now = String.valueOf(after.get(e.getKey())), was = e.getValue().replaceAll(".* ", "");
			if (!now.contains("/rec_") && now.endsWith("*") && (was.matches("/u?longlong( \\*)?|/u?int( \\*)?|/void \\*|/.*\\* \\*") || was.matches("\\*"))) {
				certain++;
				continue;
			}
			if (bad++ < 10) println("UndefTest CHANGED " + e + " => " + after.get(e.getKey()));
		}
		println("UndefTest safety: " + before.size() + " defined types checked, " + bad + " changed, " + thisRetyped + " became this, " + certain + " vague to class or std; user function: " +
			(user == null ? "none" : user.getPrototypeString(false, false) + " " + user.getSignatureSource()));
		ghidra.app.decompiler.DecompInterface d = new ghidra.app.decompiler.DecompInterface();
		d.openProgram(currentProgram);
		int shown = 0;
		for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
			String ns = f.getParentNamespace().getName();
			if (!List.of("Shape", "Circle", "Rect", "Canvas", "Logger").contains(ns) && !f.getName().equals(System.getenv("UNDEF_SHOW")) || shown++ > 40) continue;
			System.out.println("@@ " + f.getEntryPoint() + " " + f.getPrototypeString(true, true));
			System.out.println(d.decompileFunction(f, 60, monitor).getDecompiledFunction().getC());
		}
		for (Iterator<Structure> it = currentProgram.getDataTypeManager().getAllStructures(); it.hasNext();) {
			Structure x = it.next();
			if (List.of("Shape", "Circle", "Rect", "Canvas", "Logger", "Shape_vftable", "Canvas_vftable").contains(x.getName())) System.out.println("@@ " + x + "@@end");
		}
		d.dispose();
		if (getScriptArgs().length > 2) {
			TypeFixer again = new TypeFixer(currentProgram, cfg, monitor, null);
			again.run(currentProgram.getMemory());
			println("UndefTest second run: " + again.stats);
		}
	}
}
