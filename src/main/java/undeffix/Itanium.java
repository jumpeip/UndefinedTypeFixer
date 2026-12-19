package undeffix;

import java.util.*;

import ghidra.app.util.NamespaceUtils;
import ghidra.app.util.demangler.*;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.*;
import ghidra.program.model.symbol.*;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Classes of a GCC or Clang program (Itanium C++ ABI), read from its RTTI. Needs no symbols: type
 * descriptors are found by the three library classes they belong to, tables by their descriptor.
 */
final class Itanium {

	private static final String[] KINDS = { "N10__cxxabiv117__class_type_infoE",
		"N10__cxxabiv120__si_class_type_infoE", "N10__cxxabiv121__vmi_class_type_infoE" };

	private static final class Type {
		Address addr;
		int kind, size;
		Classes.Info info;
		final List<long[]> bases = new ArrayList<>(1);   // type address, offset, virtual
	}

	private final Program program;
	private final Memory mem;
	private final int ptr;
	private final boolean dryRun;
	private final TaskMonitor monitor;
	private final Map<Long, Type> types = new TreeMap<>();

	private final Classes classes;

	Itanium(Program program, Classes classes, boolean dryRun, TaskMonitor monitor) {
		this.program = program;
		this.classes = classes;
		this.mem = program.getMemory();
		this.ptr = program.getDefaultPointerSize();
		this.dryRun = dryRun;
		this.monitor = monitor;
	}

	/** Fills in the tables and returns the classes. */
	Collection<Classes.Info> read(Map<Address, Classes.Table> tables) throws CancelledException {
		if (ptr != 4 && ptr != 8) return List.of();
		Map<Long, Integer> libs = libraryTables();
		if (libs.isEmpty()) return List.of();
		find(libs.keySet()).forEach((v, list) -> {
			for (Address a : list) descriptor(a, libs.get(v));
		});
		if (types.isEmpty()) return List.of();
		for (Type t : types.values()) {
			monitor.checkCancelled();
			name(t);
		}
		types.values().removeIf(t -> t.info == null);
		find(types.keySet()).forEach((v, list) -> {
			for (Address a : list) table(types.get(v), a, tables);
		});
		List<Classes.Info> out = new ArrayList<>();
		for (Type t : types.values()) {
			bases(t, t, 0, false, 0);
			out.add(t.info);
		}
		return out;
	}

	// ------------------------------------------------------------------ finding
	/** Where each of the pointer values occurs in initialized data. */
	private Map<Long, List<Address>> find(Set<Long> values) throws CancelledException {
		Map<Long, List<Address>> found = new TreeMap<>();
		byte[] buf = new byte[1 << 16];
		boolean big = mem.isBigEndian();
		for (MemoryBlock b : mem.getBlocks()) {
			if (!b.isInitialized() || b.isOverlay() || !b.isLoaded() || b.isExternalBlock()) continue;
			long skip = (ptr - b.getStart().getOffset() % ptr) % ptr;
			for (long at = skip; at + ptr <= b.getSize(); at += buf.length) {
				monitor.checkCancelled();
				Address start = b.getStart().add(at);
				int n;
				try {
					n = b.getBytes(start, buf, 0, (int) Math.min(buf.length, b.getSize() - at));
				}
				catch (MemoryAccessException e) {
					break;
				}
				for (int i = 0; i + ptr <= n; i += ptr) {
					long v = 0;
					for (int j = 0; j < ptr; j++) {
						v = v << 8 | buf[i + (big ? j : ptr - 1 - j)] & 0xff;
					}
					if (v != 0 && values.contains(v)) {
						found.computeIfAbsent(v, x -> new ArrayList<>()).add(start.add(i));
					}
				}
			}
		}
		return found;
	}

	/** What the first word of a descriptor looks like, for each of the three kinds. */
	private Map<Long, Integer> libraryTables() throws CancelledException {
		Map<Long, Integer> out = new HashMap<>();
		for (Symbol s : program.getSymbolTable().getSymbolIterator("*_ZTVN10__cxxabiv1*", true)) {
			for (int k = 0; k < 3; k++) {
				if (s.getName().contains("_ZTV" + KINDS[k])) {
					out.put(s.getAddress().getOffset() + 2 * ptr, k);
				}
			}
		}
		// statically linked: the library's own descriptors lead from the names to the tables
		Map<Long, Integer> names = new HashMap<>();
		for (int k = 0; k < 3; k++) {
			byte[] text = ("\0" + KINDS[k] + "\0").getBytes();
			Address a = mem.findBytes(program.getMinAddress(), text, null, true, monitor);
			if (a != null) names.put(a.getOffset() + 1, k);
		}
		if (names.isEmpty()) return out;
		Map<Long, Integer> descriptors = new HashMap<>();
		find(names.keySet()).forEach((v, list) -> {
			for (Address a : list) descriptors.put(a.getOffset() - ptr, names.get(v));
		});
		find(descriptors.keySet()).forEach((v, list) -> {
			for (Address a : list) {
				if (word(a.subtract(ptr)) == 0 && isCode(word(a.add(ptr)))) {
					out.put(a.getOffset() + ptr, descriptors.get(v));
				}
			}
		});
		return out;
	}

	private long word(Address a) {
		try {
			return ptr == 8 ? mem.getLong(a) : mem.getInt(a);
		}
		catch (MemoryAccessException | RuntimeException e) {
			return Long.MIN_VALUE;
		}
	}

	private Address at(long offset) {
		try {
			return program.getAddressFactory().getDefaultAddressSpace()
					.getAddress(ptr == 8 ? offset : offset & 0xffffffffL);
		}
		catch (RuntimeException e) {
			return null;
		}
	}

	private boolean isCode(long v) {
		Address a = at(v);
		if (a == null || v == 0) return false;
		MemoryBlock b = mem.getBlock(a);
		return b != null && (b.isExecute() || b.isExternalBlock());
	}

	// ------------------------------------------------------------------ descriptors
	private void descriptor(Address a, int kind) {
		Type t = new Type();
		t.addr = a;
		t.kind = kind;
		t.size = 2 * ptr;
		if (kind == 1) {
			t.bases.add(new long[] { key(word(a.add(2 * ptr))), 0, 0 });
			t.size = 3 * ptr;
		}
		else if (kind == 2) {
			try {
				int n = mem.getInt(a.add(2 * ptr + 4));
				if (n < 0 || n > 200) return;
				for (int i = 0; i < n; i++) {
					Address e = a.add(2 * ptr + 8 + 2L * ptr * i);
					long f = word(e.add(ptr));
					t.bases.add(new long[] { key(word(e)), f >> 8, f & 1 });
				}
				t.size = 2 * ptr + 8 + 2 * ptr * n;
			}
			catch (MemoryAccessException e) {
				return;
			}
		}
		types.put(a.getOffset(), t);
	}

	private long key(long v) {
		return ptr == 8 ? v : v & 0xffffffffL;
	}

	private void name(Type t) {
		Address a = at(word(t.addr.add(ptr)));
		StringBuilder sb = new StringBuilder();
		try {
			while (a != null && sb.length() < 4000) {
				byte c = mem.getByte(a);
				if (c == 0) break;
				if (c < 0x20 || c > 0x7e) return;
				sb.append((char) c);
				a = a.next();
			}
		}
		catch (MemoryAccessException e) {
			return;
		}
		// a leading star marks names that are compared by address
		String raw = sb.length() > 0 && sb.charAt(0) == '*' ? sb.substring(1) : sb.toString();
		if (raw.isEmpty()) return;
		Namespace ns = null;
		try {
			for (DemangledObject d : DemanglerUtil.demangle(program, "_ZTI" + raw, t.addr)) {
				if (d.getNamespace() == null) continue;
				ns = namespace(d.getNamespace());
				if (ns != null) break;
			}
			if (ns == null && !dryRun) {
				ns = NamespaceUtils.createNamespaceHierarchy(raw, null, program,
					SourceType.ANALYSIS);
			}
			if (ns == null || ns.isGlobal()) return;
			if (!(ns instanceof GhidraClass)) {
				if (dryRun || ns instanceof Library || ns instanceof Function) return;
				ns = NamespaceUtils.convertNamespaceToClass(ns);
			}
		}
		catch (Exception e) {
			return;                                // a name Ghidra cannot represent
		}
		t.info = new Classes.Info();
		t.info.descriptor = t.addr;
		t.info.namespace = (GhidraClass) ns;
		t.info.name = ns.getName(true);
		label(t.addr, "typeinfo", ns);
	}

	private Namespace namespace(Demangled d) throws Exception {
		if (!dryRun) return DemangledObject.createNamespace(program, d, null, false);
		List<Namespace> l = NamespaceUtils.getNamespaceByPath(program, null, d.getNamespaceString());
		return l.isEmpty() ? null : l.get(0);
	}

	/** Stripped programs get a name here; existing names stay. */
	private void label(Address a, String name, Namespace ns) {
		if (dryRun) return;
		Symbol old = program.getSymbolTable().getPrimarySymbol(a);
		if (old != null && old.getSource() != SourceType.DEFAULT) return;
		try {
			program.getSymbolTable().createLabel(a, name, ns, SourceType.ANALYSIS);
		}
		catch (ghidra.util.exception.InvalidInputException e) {
			// not worth more
		}
	}

	// ------------------------------------------------------------------ tables and bases
	private void table(Type t, Address at, Map<Address, Classes.Table> tables) {
		// references from other descriptors are not tables
		Map.Entry<Long, Type> before = ((TreeMap<Long, Type>) types).floorEntry(at.getOffset());
		if (before != null && at.getOffset() < before.getKey() + before.getValue().size) return;
		long top = word(at.subtract(ptr));
		if (top > 0 || top < -0x1000000) return;
		Classes.Table x = new Classes.Table();
		x.owner = t.info;
		x.addr = at.add(ptr);
		x.offset = (int) -top;
		// abstract classes have empty slots in place of their two destructors
		if (!isCode(word(x.addr)) && !(word(x.addr) == 0 && word(x.addr.add(ptr)) == 0 &&
			isCode(word(x.addr.add(2 * ptr))))) return;
		functions(x);
		if (x.functions.isEmpty()) return;
		tables.put(x.addr, x);
		for (Classes.Table o : t.info.tables) {
			if (o.offset != x.offset) continue;
			// one used while a derived object is under construction has the same functions at most
			if (o.functions.size() < x.functions.size()) {
				t.info.tables.remove(o);
				break;
			}
			return;
		}
		t.info.tables.add(x);
		label(x.addr, x.offset == 0 ? "vftable" : "vftable_0x" + Integer.toHexString(x.offset),
			t.info.namespace);
	}

	private void functions(Classes.Table t) {
		for (Address a = t.addr; t.functions.size() < Classes.MAX_FUNCTIONS; a = a.add(ptr)) {
			long v = word(a);
			if (v == 0 && t.functions.size() < 2 && isCode(word(t.addr.add(2 * ptr)))) {
				t.functions.add(null);
				continue;
			}
			if (!isCode(v)) break;
			Address to = at(v);
			Function f = program.getFunctionManager().getFunctionAt(to);
			if (f == null) f = classes.create(to);
			if (f == null) break;
			t.functions.add(Classes.real(f));
		}
	}

	/** All bases of t with their place in the complete object. */
	private void bases(Type t, Type in, long offset, boolean virtual, int depth) {
		if (depth > 50) return;
		for (long[] b : in.bases) {
			Type x = types.get(b[0]);
			if (x == null) continue;
			long at = offset + b[1];
			boolean v = virtual || b[2] != 0;
			if (b[2] != 0) {
				// the offset is stored in front of the table, at a (negative) distance
				Classes.Table p = t.info.primary();
				long w = p == null || in != t ? Long.MIN_VALUE : word(p.addr.add(b[1]));
				at = w >= 0 && w < 0x100000 ? w : -1;
			}
			if (t.info.bases.size() > 500) return;
			t.info.bases.add(new Classes.Base(x.info, (int) at, v));
			if (at >= 0) bases(t, x, at, v, depth + 1);
		}
	}
}
