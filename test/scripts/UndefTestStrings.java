// Post-script: <out>. For Delphi 2009 and later: every string constant says in its header how wide its characters are.
// Compares that with the parameter types of the functions they are passed to.
// ok = right string type or PChar of that width, wrong = other width, vague = anything else
import java.io.PrintWriter;
import java.util.*;

import ghidra.app.decompiler.*;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.pcode.*;

public class UndefTestStrings extends GhidraScript {
	int width(long at) {
		try {
			Address a = toAddr(at);
			if (at % 4 != 0 || getInt(a.subtract(8)) != -1) return 0;
			int n = getInt(a.subtract(4)), w = getShort(a.subtract(10)), cp = getShort(a.subtract(12)) & 0xffff;
			if (n <= 0 || n > 0x10000 || w != 1 && w != 2 || (w == 2) != (cp == 1200)) return 0;
			return (w == 2 ? getShort(a.add(2L * n)) : getByte(a.add(n))) == 0 ? w : 0;
		}
		catch (Exception e) {
			return 0;
		}
	}

	@Override
	protected void run() throws Exception {
		DecompInterface d = new DecompInterface();
		DecompileOptions o = new DecompileOptions();
		o.grabFromProgram(currentProgram);
		d.setOptions(o);
		d.toggleCCode(false);
		d.openProgram(currentProgram);
		Map<String, Integer> n = new TreeMap<>(), seen = new TreeMap<>();
		try (PrintWriter w = new PrintWriter(getScriptArgs()[0])) {
			for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
				if (f.isThunk()) continue;
				HighFunction h = d.decompileFunction(f, 30, monitor).getHighFunction();
				if (h == null) continue;
				for (var it = h.getPcodeOps(); it.hasNext();) {
					PcodeOpAST op = it.next();
					if (op.getOpcode() != PcodeOp.CALL) continue;
					Function c = getFunctionAt(op.getInput(0).getAddress());
					for (int i = 1; c != null && i < op.getNumInputs(); i++) {
						Varnode v = op.getInput(i);
						for (int k = 0; k < 6 && v.getDef() != null; k++) {
							PcodeOp x = v.getDef();
							if (x.getOpcode() == PcodeOp.PTRSUB && x.getInput(0).isConstant()) v = x.getInput(1);
							else if (x.getOpcode() == PcodeOp.COPY || x.getOpcode() == PcodeOp.CAST) v = x.getInput(0);
							else break;
						}
						int s = v.isConstant() ? width(v.getOffset()) : 0;
						if (s == 0) continue;
						Parameter p = c.getParameter(i - 1);
						DataType t = p == null ? null : p.getDataType(), b = t;
						while (b instanceof TypeDef y) b = y.getDataType();
						DataType e = b instanceof Pointer q ? q.getDataType() : null;
						while (e instanceof TypeDef y) e = y.getDataType();
						boolean chars = e instanceof CharDataType || e instanceof WideCharDataType || e instanceof WideChar16DataType;
						String r = !chars ? "vague" : e.getLength() == s ? "ok" : "wrong";
						n.merge(r, 1, Integer::sum);
						if (seen.putIfAbsent(c.getEntryPoint() + " " + i + " " + s, 1) == null) {
							n.merge("params " + r, 1, Integer::sum);
							w.println(r + "\t" + c.getEntryPoint() + "\t" + c.getName(true) + "\tp" + i + "\t" + (t == null ? "none" : t.getName()) + "\t" + (s == 2 ? "unicode" : "ansi"));
						}
					}
				}
			}
		}
		System.out.println("@S " + n);
		d.dispose();
	}
}
