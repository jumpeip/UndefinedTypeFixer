package undeffix;

import java.util.Map;

import ghidra.app.util.datatype.microsoft.ThreadEnvironmentBlock;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.*;
import ghidra.program.model.pcode.HighSymbol;

/**
 * FS (x86) or GS (x64) leads to the thread environment block in Windows user mode. Ghidra's own analyzer sets that up
 * for programs built by Visual Studio or Clang only, and without a type for the process environment block.
 */
final class ThreadBlock {

	private static final int SUBSYSTEM_NATIVE = 1;

	private final Program program;
	private final boolean wide;

	ThreadBlock(Program program) {
		this.program = program;
		this.wide = program.getDefaultPointerSize() == 8;
	}

	/** Is this Windows user mode? Linux keeps other things there, and so does the Windows kernel. */
	static boolean applies(Program p) {
		int ptr = p.getDefaultPointerSize();
		if (!p.getLanguage().getProcessor().toString().equals("x86") || ptr != 4 && ptr != 8) return false;
		String format = String.valueOf(p.getExecutableFormat());
		if (format.contains("(PE)")) return subsystem(p) != SUBSYSTEM_NATIVE;
		if (!format.equals("Raw Binary")) return false;
		// shellcode and dumps: whoever imported them chose the compiler
		String cspec = p.getCompilerSpec().getCompilerSpecID().getIdAsString();
		return cspec.equals("windows") || cspec.startsWith("borland");
	}

	private static int subsystem(Program p) {
		try {
			Memory m = p.getMemory();
			Address base = p.getImageBase();
			return m.getShort(base.add(m.getInt(base.add(0x3c), false) + 0x5cL), false);
		}
		catch (MemoryAccessException | RuntimeException e) {
			return -1;                             // no headers in memory
		}
	}

	static boolean isPointerToIt(HighSymbol s, int ptrSize) {
		return s.getName().endsWith(ptrSize == 8 ? "_GS_OFFSET" : "_FS_OFFSET") &&
			s.getStorage().isRegisterStorage() && s.getSize() == ptrSize;
	}

	DataType pointer() {
		DataTypeManager dtm = program.getDataTypeManager();
		return new PointerDataType(WindowsTypes.addTo(dtm).get("TEB"), dtm);
	}

	/** Ghidra's block exists: give its untyped pointers a type. Returns how many. */
	int improveBlock(boolean dryRun) {
		MemoryBlock b = program.getMemory().getBlock(ThreadEnvironmentBlock.BLOCK_NAME);
		if (b == null) return 0;
		DataTypeManager dtm = program.getDataTypeManager();
		Structure teb = null;
		int n = 0;
		for (Map.Entry<Integer, String> e : Map.of(0, "ExceptionList", wide ? 0x30 : 0x18, "Self", wide ? 0x60 : 0x30,
			"ProcessEnvironmentBlock").entrySet()) {
			Address a = b.getStart().add(e.getKey());
			Data d = program.getListing().getDefinedDataAt(a);
			if (d == null || !(d.getDataType() instanceof Pointer p) || !(p.getDataType() instanceof VoidDataType)) continue;
			n++;
			if (dryRun) continue;
			if (teb == null) teb = (Structure) WindowsTypes.addTo(dtm).get("TEB");
			try {
				DataUtilities.createData(program, a, teb.getComponentAt(e.getKey()).getDataType(), -1,
					DataUtilities.ClearDataMode.CLEAR_SINGLE_DATA);
			}
			catch (ghidra.program.model.util.CodeUnitInsertionException x) {
				n--;
			}
		}
		return n;
	}
}
