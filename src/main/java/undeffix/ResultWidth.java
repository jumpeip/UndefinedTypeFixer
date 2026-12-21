package undeffix;

import java.util.*;

import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.*;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.Reference;

/**
 * "mov al,1; ret" and "mov eax,1; ret" both decompile as "return 1", but the first function returns one byte. Looks for the
 * instructions that set the result, backwards from every return.
 */
final class ResultWidth {

	private static final int LIMIT = 300;

	private record Step(Instruction at, boolean low) {
	}

	private ResultWidth() {
	}

	/** Some path sets just the low byte, with something unrelated above it, and none sets the whole register. */
	static boolean onlyLowByte(Function f, VariableStorage result) {
		Program p = f.getProgram();
		if (!p.getLanguage().getProcessor().toString().equals("x86") || result == null || !result.isRegisterStorage() ||
			result.getRegister() == null) return false;
		Register a = result.getRegister().getBaseRegister();
		if (!a.getName().equals("RAX") && !a.getName().equals("EAX")) return false;
		Listing l = p.getListing();
		Deque<Step> todo = new ArrayDeque<>();
		for (Instruction i : l.getInstructions(f.getBody(), true)) {
			if (i.getFlowType().isTerminal() && i.getMnemonicString().startsWith("RET")) todo.add(new Step(i, false));
		}
		Set<Step> seen = new HashSet<>(todo);
		boolean found = false;
		while (!todo.isEmpty()) {
			Step s = todo.remove();
			if (seen.size() > LIMIT) return false;
			boolean entry = s.at.getAddress().equals(f.getEntryPoint());
			if (entry && s.low) found = true;
			for (Instruction i : before(p, f, s.at)) {
				boolean low = s.low;
				if (i.getFlowType().isCall()) {
					if (!keepsResult(p, i)) {
						found |= low;
						continue;
					}
				}
				else {
					Register w = written(i, a);
					if (w != null) {
						if (w.getMinimumByteSize() == 1 && w.getLeastSignificantBitInBaseRegister() == 0) low = true;
						else if (low && !clears(i)) {
							found = true;              // the rest is left over from something else
							continue;
						}
						else return false;
					}
				}
				Step n = new Step(i, low);
				if (seen.add(n)) todo.add(n);
			}
		}
		return found;
	}

	private static List<Instruction> before(Program p, Function f, Instruction i) {
		List<Instruction> out = new ArrayList<>(2);
		Address a = i.getAddress();
		Instruction prev = p.getListing().getInstructionBefore(a);
		if (prev != null && a.equals(prev.getFallThrough()) && f.getBody().contains(prev.getAddress())) out.add(prev);
		for (Reference r : p.getReferenceManager().getReferencesTo(a)) {
			if (!r.getReferenceType().isJump() || !f.getBody().contains(r.getFromAddress())) continue;
			Instruction j = p.getListing().getInstructionAt(r.getFromAddress());
			if (j != null) out.add(j);
		}
		return out;
	}

	/** Largest part of a that i writes. */
	private static Register written(Instruction i, Register a) {
		Register w = null;
		for (Object o : i.getResultObjects()) {
			if (o instanceof Register r && r.getBaseRegister().equals(a) &&
				(w == null || r.getMinimumByteSize() > w.getMinimumByteSize())) w = r;
		}
		return w;
	}

	/** Leaves nothing above the low byte: "xor eax,eax; sete al" makes an int. */
	private static boolean clears(Instruction i) {
		String m = i.getMnemonicString();
		if (m.equals("MOVZX") || m.equals("POP")) return true;
		if (m.equals("XOR") || m.equals("SUB")) return i.getRegister(0) != null && i.getRegister(0).equals(i.getRegister(1));
		Scalar s = m.equals("MOV") || m.equals("AND") ? i.getScalar(1) : null;
		return s != null && s.getUnsignedValue() < 0x100;
	}

	/** Epilogue helpers of the Microsoft compiler that leave the result alone. */
	private static boolean keepsResult(Program p, Instruction call) {
		for (Address t : call.getFlows()) {
			Function c = p.getFunctionManager().getFunctionAt(t);
			String n = c == null ? "" : c.getName();
			if (n.contains("security_check_cookie") || n.contains("EH_epilog")) return true;
		}
		return false;
	}
}
