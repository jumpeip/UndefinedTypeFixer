// Post-script: out:<file>. Independent of the extension's own counters.
// F entry name sigsource dbReturn dbParams...   what the program database holds
// D entry return params...                       what the decompiler shows
// L entry n undefined-locals total-locals        S entry undefined-stack total-stack
// G addr type                                    defined data
import java.io.PrintWriter;
import java.util.*;

import ghidra.app.decompiler.*;
import ghidra.app.decompiler.parallel.*;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.data.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.pcode.*;

public class UndefTestDump extends GhidraScript {

	static String kind(DataType t) {
		if (t == null) return "undefined";
		DataType b = t;
		while (b instanceof TypeDef d) b = d.getDataType();
		String n = t.getName().replace('\t', ' ');
		if (b instanceof Pointer p) return "ptr:" + t.getLength() + ":" + pointee(p) + ":" + name(p, n);
		if (Undefined.isUndefined(b)) return "undef:" + t.getLength() + "::" + n;
		if (b instanceof VoidDataType) return "void:0::void";
		if (b instanceof AbstractFloatDataType) return "float:" + t.getLength() + "::" + n;
		if (b instanceof Composite) return "comp:" + t.getLength() + "::" + n;
		if (b instanceof Array) return "array:" + t.getLength() + "::" + n;
		return "int:" + t.getLength() + "::" + n;
	}

	/** The structure's own name, so PFOO, FOO * and _FOO * compare equal. */
	static String name(Pointer p, String n) {
		DataType t = p.getDataType();
		while (t instanceof TypeDef d) t = d.getDataType();
		return t instanceof Composite ? t.getName().replace('\t', ' ') : n;
	}

	/** offset:size:class of every member, down to the innermost. */
	static void flat(DataType t, int off, Set<String> out, int depth) {
		while (t instanceof TypeDef d) t = d.getDataType();
		if (depth > 12 || out.size() > 4000) return;
		if (t instanceof Composite c) {
			for (DataTypeComponent x : c.getDefinedComponents()) {
				if (!x.isBitFieldComponent()) flat(x.getDataType(), off + x.getOffset(), out, depth + 1);
			}
		}
		else if (t instanceof Array a) {
			int n = Math.min(a.getNumElements(), 256);
			for (int i = 0; i < n; i++) flat(a.getDataType(), off + i * a.getElementLength(), out, depth + 1);
		}
		else out.add(off + ":" + t.getLength() + ":" + kind(t).split(":")[0]);
	}

	static String pointee(Pointer p) {
		DataType t = p.getDataType();
		while (t instanceof TypeDef d) t = d.getDataType();
		if (t == null || t instanceof DefaultDataType) return "code";
		if (Undefined.isUndefined(t)) return "undef";
		if (t instanceof VoidDataType) return "void";
		if (t instanceof Pointer) return "ptr";
		if (t instanceof Composite) return "comp";
		if (t instanceof AbstractFloatDataType) return "float" + t.getLength();
		return t instanceof FunctionDefinition ? "code" : "int" + t.getLength();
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
				if (h == null) return "X\t" + r.getFunction().getEntryPoint() + "\t" + String.valueOf(r.getErrorMessage()).replace('\n', ' ') + "\n";
				StringBuilder sb = new StringBuilder("D\t" + h.getFunction().getEntryPoint());
				sb.append('\t').append(kind(h.getFunctionPrototype().getReturnType()));
				LocalSymbolMap map = h.getLocalSymbolMap();
				for (int i = 0; i < map.getNumParams(); i++) {
					sb.append('\t').append(kind(map.getParamSymbol(i).getDataType()));
				}
				int undef = 0, all = 0;
				StringBuilder names = new StringBuilder();
				for (Iterator<HighSymbol> it = map.getSymbols(); it.hasNext();) {
					HighSymbol s = it.next();
					if (s.isParameter() || s.isGlobal()) continue;
					all++;
					String k = kind(s.getDataType());
					if (k.startsWith("undef") || k.contains(":undef:")) {
						undef++;
						names.append(' ').append(s.getName()).append('=')
								.append(s.getDataType().getName().replace(' ', '_'));
					}
				}
				return sb + "\nL\t" + h.getFunction().getEntryPoint() + "\t" + undef + "\t" + all +
					"\t" + names + "\n";
			}
		};
		cb.setTimeout(30);
		List<String> res;
		try {
			res = ParallelDecompiler.decompileFunctions(cb, fs, monitor);
		}
		finally {
			cb.dispose();
		}
		Collections.sort(res);
		try (PrintWriter w = new PrintWriter(path, "UTF-8")) {
			for (Function f : fs) {
				StringBuilder sb = new StringBuilder("F\t" + f.getEntryPoint() + "\t" + f.getName() +
					"\t" + f.getSignatureSource() + "\t" + kind(f.getReturnType()));
				for (Parameter p : f.getParameters()) sb.append('\t').append(kind(p.getDataType()));
				w.println(sb);
				int u = 0, n = 0;
				for (Variable v : f.getLocalVariables()) {
					if (!v.isStackVariable()) continue;
					n++;
					if (kind(v.getDataType()).startsWith("undef")) u++;
				}
				w.println("S\t" + f.getEntryPoint() + "\t" + u + "\t" + n);
			}
			for (String s : res) w.print(s);
			for (Data d : currentProgram.getListing().getDefinedData(true)) {
				w.println("G\t" + d.getAddress() + "\t" + kind(d.getDataType()));
			}
		}
		try (PrintWriter w = new PrintWriter(path.replace("dump.tsv", "structs.tsv"), "UTF-8")) {
			for (Iterator<Composite> it = currentProgram.getDataTypeManager().getAllComposites(); it.hasNext();) {
				Composite c = it.next();
				Set<String> parts = new TreeSet<>();
				if (c.getLength() < 0x8000) flat(c, 0, parts, 0);
				w.println(c.getName().replace('\t', ' ') + "\t" + c.getLength() + "\t" + String.join(" ", parts));
			}
		}
		println("UndefTest: dumped " + fs.size() + " functions");
	}
}
