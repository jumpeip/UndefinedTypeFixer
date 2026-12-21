package undeffix;

import ghidra.program.model.address.Address;
import ghidra.program.model.data.*;
import ghidra.program.model.data.Enum;
import ghidra.program.model.listing.*;

/** Data type classification: what counts as undefined, and how much a type tells us. */
final class Types {

	static final double GENERIC_PTR = 0.50;

	private Types() {
	}

	static DataType strip(DataType dt) {
		while (dt instanceof TypeDef t) dt = t.getDataType();
		return dt;
	}

	/** undefined, undefinedN or an array of them. */
	static boolean isUndefined(DataType dt) {
		return dt == null || Undefined.isUndefined(dt);
	}

	/**
	 * Pointer (any depth) to undefinedN. A pointer to the size-less default type is NOT included:
	 * the decompiler's "code *" reaches Java in that form.
	 */
	static boolean isUndefinedPointer(DataType dt) {
		boolean ptr = false;
		while (dt instanceof Pointer p) {
			dt = p.getDataType();
			ptr = true;
		}
		return ptr && dt != null && !(dt instanceof DefaultDataType) && Undefined.isUndefined(dt);
	}

	/**
	 * Exception registration, or a pointer to it. It lies on the stack between other variables, whose addresses are easily
	 * taken for its own, so it must not be used to type anything else.
	 */
	static boolean isHandlerRecord(DataType dt) {
		dt = strip(dt);
		while (dt instanceof Pointer || dt instanceof Array) {
			dt = strip(dt instanceof Pointer p ? p.getDataType() : ((Array) dt).getDataType());
		}
		return dt instanceof Structure && dt.getName().replaceFirst("^_", "").startsWith("EXCEPTION_REGISTRATION_RECORD");
	}

	/** "undefined *", or "code *" when it comes from the decompiler. */
	static boolean isDefaultPointer(DataType dt) {
		return dt instanceof Pointer p && (p.getDataType() == null || p.getDataType() instanceof DefaultDataType);
	}

	/** Anything this extension tries to improve. */
	static boolean isOpen(DataType dt) {
		return isUndefined(dt) || isUndefinedPointer(dt);
	}

	/** Pointer that says nothing about what it points to. */
	static boolean isGenericPointer(DataType dt) {
		dt = strip(dt);
		if (!(dt instanceof Pointer p)) return false;
		DataType t = strip(p.getDataType());
		return t == null || t instanceof VoidDataType || t instanceof DefaultDataType || isOpen(t);
	}

	/**
	 * Says little more than "a machine word": a plain integer of pointer size, or a pointer to
	 * nothing in particular. Analysis puts these where it did not recognize a record.
	 */
	static boolean isVague(DataType dt, int ptrSize) {
		if (isOpen(dt)) return true;
		if (dt.getLength() != ptrSize || isNamed(dt)) return false;
		return isPlainNumber(dt, ptrSize) || isGenericPointer(dt) || isScalarPointer(dt);
	}

	static boolean isPointer(DataType dt) {
		return strip(dt) instanceof Pointer;
	}

	static boolean isFloat(DataType dt) {
		return strip(dt) instanceof AbstractFloatDataType;
	}

	static boolean isIntegral(DataType dt) {
		DataType b = strip(dt);
		return b instanceof AbstractIntegerDataType || b instanceof Enum ||
			b instanceof WideCharDataType || b instanceof WideChar16DataType ||
			b instanceof WideChar32DataType;
	}

	/** An unnamed integer of at least the given size: a storage width more than a type. */
	static boolean isPlainNumber(DataType t, int min) {
		return t instanceof AbstractIntegerDataType && t.getLength() >= min;
	}

	/** Pointer to one number or pointer, as opposed to a record or text. */
	static boolean isScalarPointer(DataType dt) {
		if (!(strip(dt) instanceof Pointer p)) return false;
		DataType t = strip(p.getDataType());
		return t instanceof Pointer || t instanceof AbstractFloatDataType ||
			isPlainNumber(t, 4);
	}

	static boolean isComposite(DataType dt) {
		return strip(dt) instanceof Composite;
	}

	/** Named type that carries more meaning than its storage class (HANDLE, DWORD, enum...). */
	static boolean isNamed(DataType dt) {
		return dt instanceof TypeDef || dt instanceof Enum;
	}

	/** How specific a type is, 0..1. */
	static double rank(DataType dt) {
		if (isUndefined(dt) || dt instanceof VoidDataType) return 0;
		DataType b = strip(dt);
		if (b instanceof Pointer) {
			if (isNamed(dt)) return 0.9;
			if (isGenericPointer(dt)) return GENERIC_PTR;
			// "longlong *" is what the decompiler makes of any record that starts with a pointer
			return isPlainNumber(((Pointer) b).getDataType(), 4) ? 0.68 : 0.9;
		}
		if (isNamed(dt) || b instanceof Composite) return 0.9;
		if (b instanceof AbstractFloatDataType) return 0.85;
		if (b instanceof BooleanDataType || b instanceof CharDataType ||
			b instanceof WideCharDataType || b instanceof WideChar16DataType) return 0.75;
		if (b instanceof AbstractIntegerDataType) return 0.52;
		return 0.6;
	}

	static DataType intType(int size, boolean signed, DataTypeManager dtm) {
		return signed ? AbstractIntegerDataType.getSignedDataType(size, dtm)
				: AbstractIntegerDataType.getUnsignedDataType(size, dtm);
	}

	static DataType pointerTo(DataType t, int size, DataTypeManager dtm) {
		// an explicit size shows up in the name ("char *64"): only give one when it is unusual
		boolean normal = size == dtm.getDataOrganization().getPointerSize();
		return normal ? new PointerDataType(t, dtm) : new PointerDataType(t, size, dtm);
	}

	/**
	 * Stored in the program, the decompiler's "code *" would read "undefined *". Calls through a
	 * void pointer decompile just as well.
	 */
	static DataType storable(DataType dt, DataTypeManager dtm) {
		if (!(dt instanceof Pointer p)) return dt;
		DataType t = p.getDataType();
		if (t == null || t instanceof DefaultDataType) return voidPointer(p.getLength(), dtm);
		DataType s = storable(t, dtm);
		return s == t ? dt : pointerTo(s, p.getLength(), dtm);
	}

	static DataType voidPointer(int size, DataTypeManager dtm) {
		return pointerTo(VoidDataType.dataType, size, dtm);
	}

	/**
	 * Turn types that only make sense at one use into the type a variable should have: pointers to
	 * arrays and string data become pointers to their element. Returns null when unusable.
	 */
	static DataType normalize(DataType dt, DataTypeManager dtm) {
		if (dt == null || dt instanceof Dynamic || dt instanceof FactoryDataType || isHandlerRecord(dt)) return null;
		if (dt instanceof Pointer p) {
			DataType t = p.getDataType();
			DataType e = element(t);
			return e == t ? dt : pointerTo(e, p.getLength(), dtm);
		}
		// an empty class stands in for one that may still be filled in and grow
		if (strip(dt) instanceof Composite c && (c.isNotYetDefined() || c.getLength() <= 1)) {
			return null;
		}
		// part of a union member: only exists inside the decompiler
		if (dt instanceof ghidra.program.model.pcode.PartialUnion || dt instanceof FunctionDefinition || dt.getLength() <= 0) {
			return null;
		}
		return dt;
	}

	static DataType element(DataType t) {
		while (t instanceof Array a) t = a.getDataType();
		if (t instanceof AbstractStringDataType s) {
			DataType c = s.getReplacementBaseType();
			return c == null ? CharDataType.dataType : c;
		}
		return t;
	}

	/** Pointer type for the address of something already laid down in the listing, else null. */
	static DataType typeOfAddress(Program program, Address a, int ptrSize) {
		DataTypeManager dtm = program.getDataTypeManager();
		DataType text = DelphiRuntime.constantType(program, a);
		if (text != null) return text;
		if (program.getFunctionManager().getFunctionAt(a) != null) {
			return voidPointer(ptrSize, dtm);
		}
		Data d = program.getListing().getDefinedDataAt(a);
		if (d == null) return null;
		DataType e = element(d.getDataType());
		if (isUndefined(e) || e.getLength() <= 0) return voidPointer(ptrSize, dtm);
		return pointerTo(e, ptrSize, dtm);
	}
}
