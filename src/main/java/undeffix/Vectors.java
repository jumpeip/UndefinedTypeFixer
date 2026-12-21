package undeffix;

import java.util.*;

import ghidra.program.model.data.*;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.*;

/**
 * SSE registers holding whole vectors, which the decompiler shows as undefined1[16]. The instruction set has separate
 * instructions for integers and floating point numbers, so the ones working on a value tell what it is.
 */
final class Vectors {

	private static final CategoryPath CATEGORY = new CategoryPath("/Vectors");

	private Vectors() {
	}

	/** __m128i, byte[16] if single bytes are used too, or null if nothing says that these are integers. */
	static DataType type(Program p, HighVariable h) {
		if (h == null || h.getSize() != 16 || !Types.isUndefined(h.getDataType()) ||
			!p.getLanguage().getProcessor().toString().equals("x86")) return null;
		boolean integer = false, parts = false;
		for (Varnode v : h.getInstances()) {
			List<PcodeOp> ops = new ArrayList<>();
			if (v.getDef() != null) ops.add(v.getDef());
			v.getDescendants().forEachRemaining(ops::add);
			for (PcodeOp op : ops) {
				int c = op.getOpcode();
				if (c == PcodeOp.MULTIEQUAL || c == PcodeOp.INDIRECT) continue;
				if (c == PcodeOp.CALL || c == PcodeOp.CALLIND) return null;
				parts |= c == PcodeOp.SUBPIECE || c == PcodeOp.PIECE;
				Instruction i = p.getListing().getInstructionAt(op.getSeqnum().getTarget());
				int kind = i == null ? 0 : kind(i.getMnemonicString());
				if (kind < 0) return null;
				integer |= kind > 0;
			}
		}
		if (!integer) return null;
		DataTypeManager dtm = p.getDataTypeManager();
		return parts ? new ArrayDataType(ByteDataType.dataType, 16, 1, dtm)
				: new TypedefDataType(CATEGORY, "__m128i", UnsignedInteger16DataType.dataType, dtm);
	}

	/** 1 for integers, -1 for floating point, 0 for instructions that compilers use for both. */
	static int kind(String m) {
		if (m.startsWith("V")) m = m.substring(1);
		if (m.startsWith("MOVDQ") || m.startsWith("MOVNTDQ") || m.equals("LDDQU")) return 1;
		if (m.startsWith("P") && !m.startsWith("PUSH") && !m.startsWith("POP") && !m.startsWith("PREFETCH") &&
			!m.equals("PAUSE") && !m.equals("PEXT") && !m.equals("PDEP")) return 1;
		if (m.startsWith("CVT")) return -1;
		if (m.startsWith("MOV") || m.startsWith("AND") || m.startsWith("OR") || m.startsWith("XOR")) return 0;
		return m.endsWith("PS") || m.endsWith("PD") || m.endsWith("SS") || m.endsWith("SD") ? -1 : 0;
	}

	/** Ghidra lets lddqu read the register it loads. If that is the only use, the register is no input. */
	static boolean onlyOverwritten(Program p, HighVariable h) {
		if (h == null || h.getSize() != 16) return false;
		Set<Varnode> seen = Collections.newSetFromMap(new IdentityHashMap<>());
		boolean input = false;
		for (Varnode v : h.getInstances()) {
			if (!v.isInput()) continue;
			input = true;
			if (!overwritten(p, v, seen)) return false;
		}
		return input;
	}

	private static boolean overwritten(Program p, Varnode v, Set<Varnode> seen) {
		if (!seen.add(v)) return true;
		for (Iterator<PcodeOp> it = v.getDescendants(); it.hasNext();) {
			PcodeOp u = it.next();
			switch (u.getOpcode()) {
				case PcodeOp.COPY:
				case PcodeOp.CAST:
				case PcodeOp.MULTIEQUAL:
				case PcodeOp.INDIRECT:
					if (!overwritten(p, u.getOutput(), seen)) return false;
					break;
				case PcodeOp.CALLOTHER:
					String n = p.getLanguage().getUserDefinedOpName((int) u.getInput(0).getOffset());
					if (n == null || !n.equals("lddqu") || u.getNumInputs() < 3 || u.getInput(1) != v || u.getInput(2) == v) return false;
					break;
				default:
					return false;
			}
		}
		return true;
	}
}
