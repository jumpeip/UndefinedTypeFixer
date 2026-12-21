package undeffix;

import java.util.*;

import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.*;

/**
 * "push ecx" is the shortest way to make room for a local variable on x86. The decompiler takes it for the use of a
 * parameter in ECX.
 */
final class Prologue {

	private Prologue() {
	}

	/** ECX is pushed at the start and not read again before something else is put into it. */
	static boolean onlyReservesSpace(Function f) {
		Program p = f.getProgram();
		if (p.getDefaultPointerSize() != 4 || !p.getLanguage().getProcessor().toString().equals("x86")) return false;
		Register ecx = p.getRegister("ECX");
		Listing l = p.getListing();
		Instruction i = l.getInstructionAt(f.getEntryPoint());
		boolean pushed = false;
		for (int n = 0; i != null && n < 24; n++, i = l.getInstructionAfter(i.getAddress())) {
			String m = i.getMnemonicString();
			Register r = i.getNumOperands() > 0 ? i.getRegister(0) : null;
			if (m.equals("PUSH") && ecx.equals(r)) pushed = true;
			else if (!(m.equals("PUSH") && r != null) && !(m.equals("MOV") && r != null && r.equals(i.getRegister(1))) &&
				!(m.equals("MOV") && r != null && r.getName().equals("EBP")) &&
				!((m.equals("ADD") || m.equals("SUB")) && r != null && r.getName().equals("ESP"))) break;
		}
		if (!pushed || i == null) return false;
		Deque<Instruction> todo = new ArrayDeque<>(List.of(i));
		Set<Address> seen = new HashSet<>();
		while (!todo.isEmpty()) {
			i = todo.remove();
			if (i == null || !seen.add(i.getAddress())) continue;
			if (seen.size() > 300) return false;
			boolean sets = has(i.getResultObjects(), ecx);
			String m = i.getMnemonicString();
			// "or ecx,-1" and "xor ecx,ecx" do not depend on what was there
			boolean constant = sets && (m.equals("OR") && i.getScalar(1) != null && i.getScalar(1).getSignedValue() == -1 ||
				(m.equals("XOR") || m.equals("SUB")) && ecx.equals(i.getRegister(0)) && ecx.equals(i.getRegister(1)));
			if (has(i.getInputObjects(), ecx) && !constant) return false;
			if (sets || i.getFlowType().isTerminal()) continue;
			if (i.getFlowType().isCall()) {
				// a function called with this ECX would be told apart by the decompiler; it does not survive
				continue;
			}
			if (i.getFallThrough() != null) todo.add(l.getInstructionAt(i.getFallThrough()));
			for (Address a : i.getFlows()) if (f.getBody().contains(a)) todo.add(l.getInstructionAt(a));
		}
		return true;
	}

	private static boolean has(Object[] list, Register r) {
		for (Object o : list) {
			if (o instanceof Register x && x.getBaseRegister().equals(r.getBaseRegister())) return true;
		}
		return false;
	}

	/** Some return removes arguments from the stack. */
	static boolean cleansStack(Function f) {
		for (Instruction i : f.getProgram().getListing().getInstructions(f.getBody(), true)) {
			if (i.getMnemonicString().startsWith("RET") && i.getNumOperands() > 0) return true;
		}
		return false;
	}

	/**
	 * Does the code after this call take a result? Only for calls outside of any function, such as exception handlers.
	 * "Maybe" counts as yes.
	 */
	static boolean resultMayBeUsed(Program p, Address call) {
		Listing l = p.getListing();
		Register eax = p.getRegister("EAX");
		Instruction i = l.getInstructionAt(call);
		if (eax == null || i == null || !i.getFlowType().isCall()) return true;
		for (int n = 0; n < 16; n++) {
			Address next = i.getFallThrough();
			i = next == null ? null : l.getInstructionAt(next);
			if (i == null) return true;
			if (has(i.getInputObjects(), eax)) return true;
			if (has(i.getResultObjects(), eax)) return false;
			if (i.getFlowType().isUnConditional() && i.getFlowType().isJump() && i.getFlows().length == 1) {
				Instruction t = l.getInstructionAt(i.getFlows()[0]);
				if (t == null || has(t.getInputObjects(), eax)) return true;
				if (has(t.getResultObjects(), eax)) return false;
				i = t;
			}
			else if (!i.getFlowType().isFallthrough()) return true;
		}
		return true;
	}
}
