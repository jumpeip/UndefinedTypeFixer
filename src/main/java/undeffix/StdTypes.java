package undeffix;

import ghidra.program.model.data.*;
import ghidra.program.model.listing.Program;

/** std::string, std::wstring and std::vector as laid out by the Microsoft library (release). */
final class StdTypes {

	static final CategoryPath CATEGORY = new CategoryPath(Records.CATEGORY, "std");

	private final DataTypeManager dtm;
	private final int ptrSize;
	private final boolean dryRun;
	final boolean supported;
	private final java.util.Set<String> names = new java.util.HashSet<>();

	StdTypes(Program program, boolean enabled, boolean dryRun) {
		this.dtm = program.getDataTypeManager();
		this.ptrSize = program.getDefaultPointerSize();
		this.dryRun = dryRun;
		this.supported = enabled && Classes.isMsvc(program);
	}

	int created() {
		return names.size();
	}

	static boolean isStd(DataType t) {
		return t != null && CATEGORY.equals(t.getCategoryPath());
	}

	int sizeOffset() {
		return 16;
	}

	int capacityOffset() {
		return 16 + ptrSize;
	}

	private DataType add(DataType t) {
		DataType old = dtm.getDataType(t.getCategoryPath(), t.getName());
		if (old != null) return old;
		names.add(t.getName());
		return dryRun ? t : dtm.addDataType(t, DataTypeConflictHandler.KEEP_HANDLER);
	}

	DataType string(boolean wide) {
		String name = wide ? "std::wstring" : "std::string";
		DataType old = dtm.getDataType(CATEGORY, name);
		if (old != null) return old;
		DataType c = wide ? WideChar16DataType.dataType : CharDataType.dataType;
		UnionDataType bx = new UnionDataType(CATEGORY, name + "_Bx", dtm);
		bx.add(new ArrayDataType(c, 16 / c.getLength(), c.getLength(), dtm), "_Buf", null);
		bx.add(Types.pointerTo(c, ptrSize, dtm), "_Ptr", null);
		DataType size = Types.intType(ptrSize, false, dtm);
		StructureDataType s = new StructureDataType(CATEGORY, name, 0, dtm);
		s.add(bx, 16, "_Bx", null);
		s.add(size, ptrSize, "_Mysize", "length in characters");
		s.add(size, ptrSize, "_Myres", "capacity; the text is in _Ptr if above " + (wide ? 7 : 15));
		return add(s);
	}

	/** @param element type of one element, or null if unknown */
	DataType vector(DataType element) {
		DataType e = element == null || Types.isOpen(element) ? VoidDataType.dataType : element;
		DataType p = Types.pointerTo(e, ptrSize, dtm);
		StructureDataType s = new StructureDataType(CATEGORY,
			"std::vector<" + e.getName().replace(" *", "*") + ">", 0, dtm);
		s.add(p, ptrSize, "_Myfirst", null);
		s.add(p, ptrSize, "_Mylast", null);
		s.add(p, ptrSize, "_Myend", null);
		return add(s);
	}
}
