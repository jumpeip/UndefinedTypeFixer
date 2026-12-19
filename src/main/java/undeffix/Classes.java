package undeffix;

import java.util.*;

import ghidra.program.flatapi.FlatProgramAPI;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.*;
import ghidra.program.model.symbol.*;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Classes of a C++ program, read from its RTTI. For Microsoft compilers this starts from the vftable
 * symbols that Ghidra's "Windows x86 PE RTTI Analyzer" puts into each class namespace; GCC and Clang
 * programs are read by {@link Itanium}.
 */
final class Classes {

	/** One virtual function table. */
	static final class Table {
		Info owner;
		Address addr;
		int offset;                                // where its pointer sits in the complete object
		boolean microsoft;
		/** By slot; null where an abstract class has none. */
		final List<Function> functions = new ArrayList<>();
	}

	/** @param offset place in the complete object, negative if unknown (virtual bases) */
	record Base(Info info, int offset, boolean virtual) {
	}

	static final class Info {
		String name;
		GhidraClass namespace;
		Address descriptor;
		final List<Table> tables = new ArrayList<>(1);
		/** All base classes, nearest first. */
		final List<Base> bases = new ArrayList<>();
		/** Tables of virtual base offsets (Microsoft), by where their pointer sits. */
		final Map<Integer, Address> vbtables = new TreeMap<>();
		/** Virtual bases still to be placed: index in bases, mdisp, pdisp, vdisp. */
		private final List<int[]> unplaced = new ArrayList<>(0);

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

	static final int MAX_FUNCTIONS = 2000;

	final Map<Address, Table> tables = new TreeMap<>();
	final List<Info> all = new ArrayList<>();
	private final Map<Function, Info> owners = new HashMap<>();
	private final Map<Function, Integer> slots = new HashMap<>();
	/** Functions of all tables, also of those that get an adjusted object. */
	private final Set<Function> inTables = new HashSet<>();

	private final Program program;
	private final Memory mem;
	private final int ptrSize;

	/** The program follows the Itanium C++ ABI (GCC, Clang). */
	final boolean itanium;

	/** Functions that the tables lead to but no analyzer had found. */
	final List<Function> created = new ArrayList<>();
	private final boolean mayCreate;
	private final FlatProgramAPI api;

	/** @param mayCreate make functions out of code that only a table refers to */
	Classes(Program program, boolean enabled, boolean dryRun, boolean mayCreate,
			TaskMonitor monitor)
			throws CancelledException {
		this.program = program;
		this.mem = program.getMemory();
		this.ptrSize = program.getDefaultPointerSize();
		this.mayCreate = mayCreate && !dryRun;
		this.api = new FlatProgramAPI(program, monitor);
		if (enabled && isMsvc(program)) read();
		if (enabled && tables.isEmpty()) {
			all.addAll(new Itanium(program, this, dryRun, monitor).read(tables));
		}
		itanium = enabled && !all.isEmpty() && all.get(0).tables.stream().noneMatch(t -> t.microsoft);
		// bases before the classes derived from them
		all.sort(Comparator.comparingInt((Info i) -> i.bases.size()).thenComparing(i -> i.name)
				.thenComparing(i -> i.descriptor));
		if (this.mayCreate) findUnownedCode(monitor);
		findOwners();
	}

	static boolean isMsvc(Program p) {
		return p.getCompilerSpec().getCompilerSpecID().getIdAsString().startsWith("windows");
	}

	// ------------------------------------------------------------------ reading
	private void read() {
		Map<Address, Info> byDescriptor = new TreeMap<>();
		Map<Info, Address> hierarchy = new LinkedHashMap<>();
		for (Symbol s : program.getSymbolTable().getSymbolIterator("vftable*", true)) {
			// class recovery names further tables of a class "vftable_for_<base>"
			if (!s.getName().equals("vftable") && !s.getName().startsWith("vftable_for_")) continue;
			if (tables.containsKey(s.getAddress())) continue;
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
				t.microsoft = true;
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
					int mdisp = mem.getInt(b.add(8)), pdisp = mem.getInt(b.add(12));
					if (pdisp != -1) {
						info.unplaced.add(
							new int[] { info.bases.size(), mdisp, pdisp, mem.getInt(b.add(16)) });
					}
					info.bases.add(new Base(base, pdisp != -1 ? -1 : mdisp, pdisp != -1));
				}
			}
			catch (Exception e) {
				info.bases.clear();
				info.unplaced.clear();
			}
		});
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
			if (fn == null) {
				fn = f == null ? null : create(f);
				if (fn == null) break;
			}
			t.functions.add(real(fn));
			a = a.add(ptrSize);
		}
	}

	// ------------------------------------------------------------------ missed functions
	Function create(Address a) {
		if (!mayCreate) return null;
		MemoryBlock b = mem.getBlock(a);
		if (b == null || !b.isExecute() || b.isExternalBlock() ||
			program.getFunctionManager().getFunctionContaining(a) != null) return null;
		Listing l = program.getListing();
		if (l.getInstructionAt(a) == null &&
			(l.getUndefinedDataAt(a) == null || !api.disassemble(a))) return null;
		Function f = api.createFunction(a, null);
		if (f != null) created.add(f);
		return f;
	}

	/** Code storing a table is a constructor or destructor, even if nobody seems to call it. */
	private void findUnownedCode(TaskMonitor monitor) throws CancelledException {
		for (Address t : new ArrayList<>(tables.keySet())) {
			for (Reference r : program.getReferenceManager().getReferencesTo(t)) {
				monitor.checkCancelled();
				Instruction i = program.getListing().getInstructionAt(r.getFromAddress());
				if (i == null ||
					program.getFunctionManager().getFunctionContaining(i.getAddress()) != null) {
					continue;
				}
				for (int n = 0; n < 2000; n++) {
					Address before = i.getFallFrom();
					Instruction p = before == null ? null
							: program.getListing().getInstructionAt(before);
					if (p == null) break;
					i = p;
				}
				// something else jumps here: the middle of a function, not its start
				if (!i.getReferenceIteratorTo().hasNext()) create(i.getAddress());
			}
		}
	}

	/** The function behind a thunk, if it is in the program. */
	static Function real(Function f) {
		Function to = f.isThunk() ? f.getThunkedFunction(true) : null;
		return to == null || to.isExternal() ? f : to;
	}

	/** Is there a table of virtual base offsets? It starts with the way back to the object. */
	boolean isVbtable(Address a) {
		try {
			if (tables.containsKey(a) || a.getOffset() % 4 != 0 || mem.getBlock(a).isExecute() ||
				mem.getBlock(a).isWrite()) return false;
			int back = mem.getInt(a), first = mem.getInt(a.add(4));
			return back <= 0 && back >= -0x1000 && back % 4 == 0 && first > 0 && first < 0x100000 &&
				first % 4 == 0;
		}
		catch (Exception e) {
			return false;
		}
	}

	/** vbtables of a class and of the bases inside it, by offset. */
	Map<Integer, Address> vbtablesOf(Info i) {
		Map<Integer, Address> out = new TreeMap<>(i.vbtables);
		for (Base b : i.bases) {
			if (b.offset >= 0) b.info.vbtables.forEach((o, a) -> out.putIfAbsent(o + b.offset, a));
		}
		return out;
	}

	/** Note a vbtable found in an object of class i, and place the virtual bases it tells about. */
	void vbtable(Info i, int offset, Address a) {
		if (i.unplaced.stream().noneMatch(u -> u[2] == offset) ||
			i.vbtables.putIfAbsent(offset, a) != null) return;
		for (int[] u : i.unplaced) {
			if (u[2] != offset) continue;
			try {
				Base b = i.bases.get(u[0]);
				int at = u[1] + offset + mem.getInt(a.add(u[3]));
				if (at >= 0 && at < 0x100000) i.bases.set(u[0], new Base(b.info, at, true));
			}
			catch (MemoryAccessException e) {
				// stays unplaced
			}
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
		for (Table t : tables.values()) inTables.addAll(t.functions);
		Map<Function, Set<Info>> users = new LinkedHashMap<>();
		for (Info i : all) {
			Table t = i.primary();
			if (t == null) continue;
			for (int n = 0; n < t.functions.size(); n++) {
				Function f = t.functions.get(n);
				if (f == null) continue;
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
		return inTables.contains(f);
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
