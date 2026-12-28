package undeffix;

import ghidra.program.model.address.Address;

/** A value visible across functions: a parameter, a return value or a global variable. */
record Key(Kind kind, Address addr, int slot) {
	enum Kind {
		PARAM, RETURN, GLOBAL,
		/** A result a function stores above its return address, slot = its stack offset (Go on 386). */
		RESULT
	}

	static Key param(Address f, int slot) {
		return new Key(Kind.PARAM, f, slot);
	}

	static Key ret(Address f) {
		return new Key(Kind.RETURN, f, -1);
	}

	static Key result(Address f, int offset) {
		return new Key(Kind.RESULT, f, offset);
	}

	static Key global(Address a) {
		return new Key(Kind.GLOBAL, a, -1);
	}

	@Override
	public String toString() {
		return switch (kind) {
			case PARAM -> addr + ":param_" + (slot + 1);
			case RETURN -> addr + ":return";
			case GLOBAL -> "global:" + addr;
			case RESULT -> addr + ":result+" + Integer.toHexString(slot);
		};
	}
}
