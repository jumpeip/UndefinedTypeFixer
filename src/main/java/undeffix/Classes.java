package undeffix;

import java.util.*;

import ghidra.program.model.address.Address;
import ghidra.program.model.data.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.symbol.*;

/**
 * Classes of a Microsoft C++ program, read from its RTTI. Starts from the vftable symbols that
 * Ghidra's "Windows x86 PE RTTI Analyzer" puts into each class namespace.
 */
final class Classes {

	/** One virtual function table. */
	static final class Table {
		Info owner;
		Address addr;
		int offset;                                // where its pointer sits in the complete object
		final List<Function> functions = new ArrayList<>();
	}

	record Base(Info info, int offset, boolean virtual) {
	}

	static final class Info {
		String name;
		GhidraClass namespace;
		Address descriptor;
		final List<Table> tables = new ArrayList<>(1);
		/** All base classes, nearest first. */
		final List<Base> bases = new ArrayList<>();

		Table primary() {
			for (Table t : tables) {
				if (t.offset == 0) return t;
			}
			return null;
		}

		boolean derivesFrom(Info other) {
			if (other == this) return true;
			for (Base b : bases) {
				if (b.info == other) return true;
			}
			return false;
		}
	}

	private static final int MAX_FUNCTIONS = 2000;

	final Map<Address, Table> tables = new TreeMap<>();
	final List<Info> all = new ArrayList<>();
	private final Map<Function, Info> owners = new HashMap<>();
	private final Map<Function, Integer> slots = new HashMap<>();

	private final Program program;
	private final Memory mem;
	private final int ptrSize;

	Classes(Program program, boolean enabled) {
		this.program = program;
		this.mem = program.getMemory();
		this.ptrSize = program.getDefaultPointerSize();
		if (!enabled || !isMsvc(program)) return;
		read();
		findOwners();
	}

	static boolean isMsvc(Program p) {
		return p.getCompilerSpec().getCompilerSpecID().getIdAsString().startsWith("windows");
	}

	// ------------------------------------------------------------------ reading
	private void read() {
		Map<Address, Info> byDescriptor = new TreeMap<>();
		Map<Info, Address> hierarchy = new LinkedHashMap<>();
		for (Symbol s : program.getSymbolTable().getSymbols("vftable")) {
			if (!(s.getParentNamespace() instanceof GhidraClass ns)) continue;
			Address a = s.getAddress();
			try {
				Address col = pointer(a.subtract(ptrSize));
				if (col == null) continue;
				Address desc = reference(col.add(12)), chd = reference(col.add(16));
				if (desc == null || chd == null) continue;
				Info info = byDescriptor.computeIfAbsent(desc, d -> new Info());
				info.descriptor = desc;
				info.namespace = ns;
				info.name = ns.getName(true);
				Table t = new Table();
				t.owner = info;
				t.addr = a;
				t.offset = mem.getInt(col.add(4));
				readFunctions(t);
				info.tables.add(t);
				tables.put(a, t);
				hierarchy.put(info, chd);
			}
			catch (Exception e) {
				// damaged or not RTTI at all: this table is of no use
			}
		}
		all.addAll(byDescriptor.values());
		hierarchy.forEach((info, chd) -> {
			try {
				int n = mem.getInt(chd.add(8));
				Address array = reference(chd.add(12));
				for (int i = 1; array != null && i < n && i < 500; i++) {
					Address b = reference(array.add(4L * i));
					Info base = b == null ? null : byDescriptor.get(reference(b));
					if (base == null) continue;
					info.bases.add(new Base(base, mem.getInt(b.add(8)), mem.getInt(b.add(12)) != -1));
				}
			}
			catch (Exception e) {
				info.bases.clear();
			}
		});
		// bases before the classes derived from them
		all.sort(Comparator.comparingInt((Info i) -> i.bases.size()).thenComparing(i -> i.name)
				.thenComparing(i -> i.descriptor));
	}

	private Address pointer(Address at) throws MemoryAccessException {
		long v = ptrSize == 8 ? mem.getLong(at) : mem.getInt(at) & 0xffffffffL;
		Address a = at.getNewAddress(v);
		return mem.contains(a) ? a : null;
	}

	/** RTTI links: plain pointers on 32-bit, offsets from the image base on 64-bit. */
	private Address reference(Address at) throws MemoryAccessException {
		long v = mem.getInt(at) & 0xffffffffL;
		if (v == 0) return null;
		Address a = ptrSize == 8 ? program.getImageBase().add(v) : at.getNewAddress(v);
		return mem.contains(a) ? a : null;
	}

	private void readFunctions(Table t) throws MemoryAccessException {
		FunctionManager fm = program.getFunctionManager();
		Address a = t.addr;
		while (t.functions.size() < MAX_FUNCTIONS && mem.contains(a)) {
			// the next table starts with a symbol or a locator, neither of which is code
			if (!a.equals(t.addr) && isVftableStart(a)) break;
			Address f = pointer(a);
			Function fn = f == null ? null : fm.getFunctionAt(f);
			if (fn == null) break;
			if (fn.isThunk() && fn.getThunkedFunction(true) != null && !fn.isExternal()) {
				Function to = fn.getThunkedFunction(true);
				if (!to.isExternal()) fn = to;
			}
			t.functions.add(fn);
			a = a.add(ptrSize);
		}
	}

	private boolean isVftableStart(Address a) {
		for (Symbol s : program.getSymbolTable().getSymbols(a)) {
			if (s.getName().startsWith("vftable")) return true;
		}
		return false;
	}

	// ------------------------------------------------------------------ questions
	/** The class that has all others as bases, or null if they are not in one line. */
	static Info mostDerived(Collection<Info> list) {
		for (Info i : list) {
			boolean all = true;
			for (Info o : list) all &= i.derivesFrom(o);
			if (all) return i;
		}
		return null;
	}

	private void findOwners() {
		Map<Function, Set<Info>> users = new LinkedHashMap<>();
		for (Info i : all) {
			Table t = i.primary();
			if (t == null) continue;
			for (int n = 0; n < t.functions.size(); n++) {
				Function f = t.functions.get(n);
				users.computeIfAbsent(f, x -> new LinkedHashSet<>()).add(i);
				Integer old = slots.putIfAbsent(f, n);
				if (old != null && old != n) slots.put(f, -1);
			}
		}
		// An inherited function belongs to the base. One body shared by unrelated classes (linker
		// folding, _purecall) belongs to nobody.
		users.forEach((f, set) -> {
			if (slots.get(f) < 0) return;
			for (Info i : set) {
				boolean root = true;
				for (Info o : set) root &= o.derivesFrom(i);
				if (root) {
					owners.put(f, i);
					return;
				}
			}
		});
	}

	/** Class whose virtual function f is; its first parameter is an object of that class. */
	Info ownerOf(Function f) {
		return owners.get(f);
	}

	int slotOf(Function f) {
		return slots.getOrDefault(f, -1);
	}

	boolean isVirtual(Function f) {
		return slots.containsKey(f);
	}

	/** The structure Ghidra uses for "this" in the class, created empty if there is none. */
	Structure structure(Info i, boolean dryRun) {
		DataTypeManager dtm = program.getDataTypeManager();
		Structure s = VariableUtilities.findOrCreateClassStruct(i.namespace, dtm);
		if (s == null) {
			s = new StructureDataType(Records.CATEGORY, i.name, 0, dtm);
		}
		if (!dryRun && s.getDataTypeManager() != dtm || !dryRun && dtm.getID(s) <= 0) {
			s = (Structure) dtm.addDataType(s, DataTypeConflictHandler.KEEP_HANDLER);
		}
		return s;
	}
}
