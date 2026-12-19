package undeffix;

import java.util.*;
import java.util.function.BiFunction;
import java.util.function.Predicate;

import ghidra.program.model.address.Address;
import ghidra.program.model.data.*;
import ghidra.program.model.listing.*;

import undeffix.RecordFacts.Access;
import undeffix.RecordFacts.Root;

/**
 * Merges the pointers of all functions that must lead to the same kind of object and builds one
 * structure for each kind. A caller's object is only identified with a parameter if the
 * called function itself uses that parameter as a record, so helpers that take anything (memcpy,
 * free, containers) do not melt unrelated objects together.
 */
final class Records {

	static final CategoryPath CATEGORY = new CategoryPath("/UndefinedTypeFixer");

	private static final class Field {
		final TreeMap<Integer, Integer> sizes = new TreeMap<>();   // access size -> times seen
		final List<Evidence> evidence = new ArrayList<>(2);
		Kind value;                                // what the field points to
		boolean isFloat, isOther;

		boolean small() {
			return sizes.firstKey() <= 8;
		}
	}

	/** A kind of object, reached through all pointers merged so far. */
	private static final class Kind {
		Kind up;
		TreeMap<Integer, Field> fields = new TreeMap<>();
		TreeSet<Key> keys = new TreeSet<>(Comparator.comparing(Key::kind)
				.thenComparing(Key::addr).thenComparing(Key::slot));
		boolean indexed, called, isVector;
		DataType known;
		Named named;
		Structure made;
		boolean making;
		final Map<Integer, Set<Key>> members = new TreeMap<>();
		final Map<Integer, Set<Long>> constants = new TreeMap<>();
		final Set<RecordFacts.Pair> pairs = new HashSet<>(0);
		final TreeSet<Integer> allocated = new TreeSet<>();

		final Set<Integer> vftables = new HashSet<>(0);

		/** A table pointer lies inside this range, so one plain member cannot cover it. */
		boolean vftable(int offset, int length) {
			for (int v : vftables) {
				if (v >= offset && v < offset + length) return true;
			}
			return false;
		}

		int extent() {
			int n = 0;
			for (Map.Entry<Integer, Field> e : fields.entrySet()) {
				n = Math.max(n, e.getKey() + e.getValue().sizes.lastKey());
			}
			return n;
		}
	}

	/** A class known by name: from RTTI, or just from a mangled symbol. */
	static final class Named {
		Structure struct;
		Classes.Info info;
		Kind kind;                                 // the best description of its members
		boolean complete;                          // struct was already filled in by someone else
	}

	/** A complete object inside another one. */
	private record Part(int offset, DataType type) {
	}

	private final Program program;
	private final DataTypeManager dtm;
	private final int ptrSize;
	private final boolean dryRun;
	private final BiFunction<FunctionFacts.Group, Integer, Evidence> solved;
	private final Map<Root, Kind> kinds = new IdentityHashMap<>();
	private final Map<Key, Kind> byKey = new LinkedHashMap<>();
	private final Deque<Kind> toFill = new ArrayDeque<>();
	final List<Structure> created = new ArrayList<>();
	private final Classes classes;
	final StdTypes std;
	private final Map<Classes.Info, Named> named = new LinkedHashMap<>();
	private final Map<String, Named> byPath = new HashMap<>();
	/** Structure of function pointers for every virtual function table. */
	final Map<Classes.Table, Structure> tableTypes = new LinkedHashMap<>();
	int filledClasses;

	/** @param solved type found for an undefined value of the given size, or null */
	Records(Program program, Collection<FunctionFacts> facts, Classes classes, StdTypes std,
			boolean dryRun,
			BiFunction<FunctionFacts.Group, Integer, Evidence> solved) {
		this.program = program;
		this.dtm = program.getDataTypeManager();
		this.ptrSize = program.getDefaultPointerSize();
		this.dryRun = dryRun;
		this.solved = solved;
		this.classes = classes;
		this.std = std;
		for (Classes.Info i : classes.all) {
			Named n = named(classes.structure(i, dryRun));
			if (n.info == null) n.info = i;
			named.put(i, n);
		}
		for (FunctionFacts f : facts) {
			for (Root r : f.records) {
				Classes.Info c = r.stores.isEmpty() ? null : classOf(r, classes);
				if (c == null) continue;
				for (RecordFacts.Store s : r.stores) {
					if (classes.isVbtable(s.table())) classes.vbtable(c, s.offset(), s.table());
				}
			}
		}
		merge(facts);
	}

	// ------------------------------------------------------------------ merging
	private static Kind find(Kind k) {
		while (k.up != null) {
			if (k.up.up != null) k.up = k.up.up;
			k = k.up;
		}
		return k;
	}

	private Named named(Structure s) {
		return byPath.computeIfAbsent(s.getPathName(), p -> {
			Named n = new Named();
			n.struct = s;
			n.complete = !s.isNotYetDefined() && s.getLength() > 1;
			return n;
		});
	}

	private static void name(Kind k, Named n) {
		if (n == null) return;
		if (n.complete) k.known = n.struct;
		else k.named = n;
	}

	/** Class of an object from the tables stored at its start; the last constructor wins. */
	static Classes.Info classOf(Root r, Classes classes) {
		List<Classes.Info> found = new ArrayList<>();
		for (Address a : r.vftables.getOrDefault(0, Set.of())) {
			Classes.Table t = classes.tables.get(a);
			if (t != null && t.offset == 0) found.add(t.owner);
		}
		// with virtual bases the table sits at an offset that is read at run time
		if (found.isEmpty() && r.stores.stream().anyMatch(s -> classes.isVbtable(s.table()))) {
			for (Address a : r.loose) {
				Classes.Table t = classes.tables.get(a);
				if (t != null) found.add(t.owner);
			}
		}
		return Classes.mostDerived(found);
	}

	private static void member(Kind k, int offset, Set<Key> to) {
		k.members.computeIfAbsent(offset, x -> new LinkedHashSet<>()).addAll(to);
	}

	private static void constant(Kind k, int offset, Set<Long> values) {
		k.constants.computeIfAbsent(offset, x -> new HashSet<>()).addAll(values);
	}

	private Kind of(Root r) {
		Kind old = kinds.get(r);
		if (old != null) return find(old);
		Kind k = new Kind();
		kinds.put(r, k);
		k.known = r.known;
		k.indexed = r.indexed;
		k.called = r.called;
		Classes.Info c = classOf(r, classes);
		if (c != null) name(k, named.get(c));
		else if (r.placeholder != null) name(k, named(r.placeholder));
		r.members.forEach((o, l) -> member(k, o, l));
		r.constants.forEach((o, l) -> constant(k, o, l));
		k.pairs.addAll(r.pairs);
		if (r.allocated > 0) k.allocated.add(r.allocated);
		return k;
	}

	private Kind of(Key key) {
		Kind k = byKey.get(key);
		if (k != null) return find(k);
		k = new Kind();
		k.keys.add(key);
		DataType t = declared(key);
		k.known = RecordFacts.known(t);
		if (k.known == null) {
			Structure p = RecordFacts.placeholder(t);
			if (p != null) name(k, named(p));
			else if (key.kind() == Key.Kind.PARAM && key.slot() == 0) {
				Function f = program.getFunctionManager().getFunctionAt(key.addr());
				Classes.Info c = f == null ? null : classes.ownerOf(f);
				if (c != null) name(k, named.get(c));
			}
		}
		byKey.put(key, k);
		return k;
	}

	private DataType declared(Key k) {
		if (k.kind() == Key.Kind.GLOBAL) {
			Data d = program.getListing().getDefinedDataAt(k.addr());
			return d == null ? null : d.getDataType();
		}
		Function f = program.getFunctionManager().getFunctionAt(k.addr());
		if (f == null) return null;
		if (k.kind() == Key.Kind.RETURN) return f.getReturnType();
		Parameter p = f.getParameter(k.slot());
		return p == null ? null : p.getDataType();
	}

	private void merge(Collection<FunctionFacts> facts) {
		for (FunctionFacts f : facts) {
			for (Root r : f.records) {
				Kind k = of(r);
				for (Access a : r.accesses) {
					Field x = k.fields.computeIfAbsent(a.offset(), o -> new Field());
					x.sizes.merge(a.size(), 1, Integer::sum);
					if (a.type() != null) {
						note(x, new Evidence(a.type(), a.strength(), ""));
					}
					else if (a.group() != null) {
						Evidence e = solved.apply(a.group(), a.size());
						if (e != null) note(x, e);
					}
				}
			}
		}
		// what is stored in a field or loaded from it is one kind of thing
		for (FunctionFacts f : facts) {
			for (Root r : f.records) {
				for (Access a : r.accesses) {
					if (a.value() == null) continue;
					Field x = of(r).fields.get(a.offset());
					if (x == null) continue;
					if (x.value == null) x.value = of(a.value());
					else union(x.value, of(a.value()));
				}
			}
		}
		for (FunctionFacts f : facts) {
			for (Root r : f.records) {
				for (Key k : r.links) {
					if (inside(k, f)) union(of(k), of(r));
				}
			}
		}
		for (Classes.Info i : classes.all) {       // their first parameter is the object
			if (i.primary() == null) continue;
			for (Function f : i.primary().functions) {
				if (f != null) of(Key.param(f.getEntryPoint(), 0));
			}
		}
		gatherClasses();
		for (int round = 0; round < 12; round++) {
			boolean changed = false;
			recognizeStd();
			for (FunctionFacts f : facts) {
				for (Root r : f.records) {
					// after "p = cond ? a : b" both are the same kind only if p is used as one
					if (!r.joined.isEmpty() && !isTextChoice(r) && isRecord(of(r))) {
						for (Root j : r.joined) changed |= union(of(r), of(j));
					}
					Kind best = mostDerived(r, f);
					for (Key k : r.links) {
						if (inside(k, f) || !isRecord(of(k)) || isCopier(of(k))) continue;
						// an object passed to methods of its class and of its bases is the former
						if (best != null && of(k).named != null && of(k) != find(best)) continue;
						changed |= union(of(k), of(r));
					}
				}
			}
			if (!changed) break;
		}
		gatherClasses();
		recognizeStd();
		findWalkers(facts);
		inherit();
	}

	private Kind mostDerived(Root r, FunctionFacts f) {
		List<Classes.Info> list = new ArrayList<>();
		Kind one = null;
		for (Key k : r.links) {
			if (inside(k, f)) continue;
			Kind x = of(k);
			if (x.named == null || x.named.info == null) continue;
			if (one == null) one = x;
			list.add(x.named.info);
		}
		Classes.Info c = Classes.mostDerived(list);
		if (c == null) return one;
		for (Key k : r.links) {
			if (!inside(k, f) && of(k).named != null && of(k).named.info == c) return of(k);
		}
		return one;
	}

	/** All that is known about one class goes into one kind. */
	private void gatherClasses() {
		Set<Kind> all = Collections.newSetFromMap(new IdentityHashMap<>());
		List<Kind> order = new ArrayList<>();
		for (Kind k : kinds.values()) {
			if (all.add(find(k))) order.add(find(k));
		}
		for (Kind k : byKey.values()) {
			if (all.add(find(k))) order.add(find(k));
		}
		// identity maps have no order: make the result repeatable
		order.removeIf(k -> k.named == null);
		order.sort(Comparator.comparingInt((Kind k) -> -k.fields.size())
				.thenComparing(k -> k.fields.keySet().toString())
				.thenComparing(k -> k.keys.toString()));
		for (Kind k : order) {
			k = find(k);
			Named n = k.named;
			if (n.kind == null) n.kind = k;
			else union(find(n.kind), k);
			n.kind = find(n.kind);
		}
	}

	// ------------------------------------------------------------------ std::string, std::vector
	/** "long ? s->_Ptr : s" in a std::string: text, although one side is the string itself. */
	private boolean isTextChoice(Root r) {
		for (Root j : r.joined) {
			if (j.from != null && j.fromOffset == 0 && r.joined.contains(j.from) &&
				StdTypes.isStd(of(j.from).known)) return true;
		}
		return false;
	}

	private final Map<Kind, List<Kind>> walkers = new IdentityHashMap<>();

	private void findWalkers(Collection<FunctionFacts> facts) {
		for (FunctionFacts f : facts) {
			for (Root r : f.records) {
				for (Root j : r.joined) {
					if (j.from == null || of(r) == of(j)) continue;
					walkers.computeIfAbsent(of(j), x -> new ArrayList<>(1)).add(of(r));
				}
			}
		}
	}

	private void recognizeStd() {
		if (!std.supported) return;
		Set<Kind> seen = Collections.newSetFromMap(new IdentityHashMap<>());
		List<Kind> all = new ArrayList<>(kinds.values());
		all.addAll(byKey.values());
		for (Kind x : all) {
			Kind k = find(x);
			if (!seen.add(k) || k.known != null || k.named != null || k.called) continue;
			if (k.fields.isEmpty() || k.fields.firstKey() < 0) continue;
			DataType t = stringAt(k, 0);
			if (t == null && isVectorAt(k, 0)) {
				// the element type is not settled yet: only remember what it is
				if (k.extent() <= 3 * ptrSize) k.isVector = true;
				continue;
			}
			if (t != null && k.extent() <= t.getLength()) {
				k.known = t;
			}
		}
	}

	/** Capacity is compared with or set to the size of the inline buffer. */
	private DataType stringAt(Kind k, int at) {
		Set<Long> c = k.constants.get(at + std.capacityOffset());
		if (!std.supported || c == null) return null;
		boolean text = k.fields.containsKey(at);
		boolean size = k.fields.containsKey(at + std.sizeOffset());
		if ((c.contains(15L) || c.contains(16L)) && (text || size)) return std.string(false);
		if ((c.contains(7L) || c.contains(8L)) && text && size) return std.string(true);
		return null;
	}

	private boolean isVectorAt(Kind k, int at) {
		if (!std.supported) return false;
		int last = at + ptrSize, end = at + 2 * ptrSize;
		for (int o : new int[] { at, last, end }) {
			Field f = k.fields.get(o);
			if (f == null || !f.sizes.containsKey(ptrSize) || f.sizes.size() > 1) return false;
			Set<Long> c = k.constants.get(o);
			if (c != null && !c.equals(Set.of(0L))) return false;
		}
		Set<Integer> relations = new HashSet<>();
		boolean length = false;
		for (RecordFacts.Pair p : k.pairs) {
			int a = p.a() - at, b = p.b() - at;
			if (a < 0 || b < 0 || a > 2 * ptrSize || b > 2 * ptrSize || a == b) continue;
			relations.add(Math.min(a, b) * 1000 + Math.max(a, b));
			length |= p.subtracted();
		}
		return relations.size() > 1 || relations.contains(ptrSize * 1000 + 2 * ptrSize) ||
			length && !relations.isEmpty();
	}

	private DataType vectorAt(Kind k, int at) {
		Field f = k.fields.get(at);
		// Elements are used through first, through last (push_back), or, in
		// "for (p = first; p != last; p++)", through the moving pointer
		List<Kind> uses = new ArrayList<>();
		for (int i = 0; i < 2; i++) {
			Field x = k.fields.get(at + i * ptrSize);
			if (x == null || x.value == null) continue;
			Kind v = find(x.value);
			uses.add(v);
			for (Kind w : walkers.getOrDefault(v, List.of())) uses.add(find(w));
		}
		DataType generic = null;
		for (Kind m : uses) {
			if (isRecord(m)) return std.vector(((Pointer) Types.strip(pointer(m))).getDataType());
			Field e = m.fields.size() == 1 ? m.fields.get(0) : null;
			if (e == null || e.sizes.size() > 1 || !e.small()) continue;
			DataType t = fieldType(e, e.sizes.lastKey());
			if (Types.isOpen(t)) continue;
			if (!Types.isGenericPointer(t)) return std.vector(t);
			generic = t;
		}
		if (generic != null) return std.vector(generic);
		if (f == null) return std.vector(null);
		DataType p = f.value == null ? null : pointer(f.value);
		if (p == null || Types.isGenericPointer(p)) {
			DataType t = fieldType(f, ptrSize);
			if (Types.isPointer(t)) p = t;
		}
		return std.vector(p != null && Types.strip(p) instanceof Pointer q && !Types.isGenericPointer(p)
				? q.getDataType() : null);
	}

	// ------------------------------------------------------------------ inheritance
	/** A derived object starts with (or contains) everything its bases have. */
	private void inherit() {
		for (Classes.Info i : classes.all) {
			Named n = named.get(i);
			if (n.complete || n.info != i) continue;
			if (n.kind == null) {
				n.kind = new Kind();
				n.kind.named = n;
			}
			Kind k = find(n.kind);
			for (Classes.Base b : i.bases) {
				Named bn = named.get(b.info());
				if (b.offset() < 0 || bn.kind == null || bn == n) continue;
				Kind from = find(bn.kind);
				if (from == k) continue;
				int at = b.offset();
				from.fields.forEach((o, f) -> {
					Field have = k.fields.get(o + at);
					if (have != null) {
						for (Evidence e : f.evidence) note(have, e);
						if (have.value == null) have.value = f.value;
					}
					else if (o >= 0 && !cuts(k, o + at, f)) {
						k.fields.put(o + at, f);
					}
				});
				from.members.forEach((o, l) -> member(k, o + at, l));
				from.constants.forEach((o, l) -> constant(k, o + at, l));
				for (RecordFacts.Pair p : from.pairs) {
					k.pairs.add(new RecordFacts.Pair(p.a() + at, p.b() + at, p.subtracted()));
				}
			}
		}
	}

	private static boolean inside(Key k, FunctionFacts f) {
		return k.kind() == Key.Kind.GLOBAL || k.addr().equals(f.entry);
	}

	private static void note(Field x, Evidence e) {
		if (Types.isFloat(e.type())) x.isFloat = true;
		else x.isOther = true;
		for (int i = 0; i < x.evidence.size(); i++) {
			Evidence o = x.evidence.get(i);
			if (!o.type().isEquivalent(e.type())) continue;
			if (o.strength() < e.strength()) x.evidence.set(i, e);
			return;
		}
		x.evidence.add(e);
	}

	/** Merge two kinds, and what their fields point to, unless their layouts contradict. */
	private boolean union(Kind a, Kind b) {
		boolean any = false;
		Deque<Kind[]> work = new ArrayDeque<>();
		work.add(new Kind[] { a, b });
		while (!work.isEmpty()) {
			Kind[] p = work.poll();
			Kind x = find(p[0]), y = find(p[1]);
			if (x == y || !compatible(x, y)) continue;
			y.up = x;
			any = true;
			x.keys.addAll(y.keys);
			x.indexed |= y.indexed;
			x.called |= y.called;
			if (x.known == null) x.known = y.known;
			if (x.named == null) x.named = y.named;
			x.isVector |= y.isVector;
			y.members.forEach((o, l) -> member(x, o, l));
			y.constants.forEach((o, l) -> constant(x, o, l));
			x.pairs.addAll(y.pairs);
			x.allocated.addAll(y.allocated);
			for (Map.Entry<Integer, Field> e : y.fields.entrySet()) {
				Field n = e.getValue(), o = x.fields.putIfAbsent(e.getKey(), n);
				if (o == null) continue;
				n.sizes.forEach((s, c) -> o.sizes.merge(s, c, Integer::sum));
				for (Evidence v : n.evidence) note(o, v);
				if (o.value == null) o.value = n.value;
				else if (n.value != null) work.add(new Kind[] { o.value, n.value });
			}
			y.fields = null;
			y.keys = null;
		}
		return any;
	}

	private boolean compatible(Kind a, Kind b) {
		if (a.known != null && b.known != null && !a.known.isEquivalent(b.known)) return false;
		if (a.named != null && b.named != null && a.named != b.named ||
			a.named != null && b.known != null || b.named != null && a.known != null) return false;
		if (a.isVector && b.extent() > 3 * ptrSize || b.isVector && a.extent() > 3 * ptrSize) {
			return false;
		}
		if (a.called != b.called && (isRecord(a) || isRecord(b))) return false;
		if (a.known != null && !fits(b, a.known) || b.known != null && !fits(a, b.known)) {
			return false;
		}
		int agree = 0, clash = 0;
		for (Map.Entry<Integer, Field> e : b.fields.entrySet()) {
			Field y = e.getValue();
			if (!y.small()) continue;
			Field x = a.fields.get(e.getKey());
			if (x != null && x.small()) {
				boolean kind = x.isFloat && !x.isOther && y.isOther && !y.isFloat ||
					y.isFloat && !y.isOther && x.isOther && !x.isFloat;
				if (kind || Collections.disjoint(x.sizes.keySet(), y.sizes.keySet())) clash++;
				else agree++;
			}
			else if (cuts(a, e.getKey(), y) || cuts(b, a, e.getKey(), y)) {
				clash++;
			}
		}
		return clash == 0 || agree > 2 * clash;
	}

	/** A field of k covers the start of y. */
	private static boolean cuts(Kind k, int offset, Field y) {
		Map.Entry<Integer, Field> p = k.fields.lowerEntry(offset);
		return p != null && p.getValue().small() &&
			p.getKey() + p.getValue().sizes.firstKey() > offset;
	}

	/** y covers the start of a field of other. */
	private static boolean cuts(Kind self, Kind other, int offset, Field y) {
		Map.Entry<Integer, Field> n = other.fields.higherEntry(offset);
		return n != null && n.getValue().small() && offset + y.sizes.firstKey() > n.getKey();
	}

	private static boolean fits(Kind k, DataType known) {
		return k.fields.isEmpty() ||
			k.fields.firstKey() >= 0 && k.fields.lastKey() < known.getLength();
	}

	// ------------------------------------------------------------------ what is a record
	private boolean isRecord(Kind k) {
		k = find(k);
		if (k.known != null || k.named != null || k.isVector) return true;
		if (ptrSize == 4 && isLongNumber(k)) return false;
		if (k.called || k.fields.isEmpty() || k.fields.firstKey() < 0) return false;
		boolean elsewhere = false, wide = false, data = false;
		Set<Integer> sizes = new HashSet<>();
		for (Map.Entry<Integer, Field> e : k.fields.entrySet()) {
			Field f = e.getValue();
			if (!f.small()) continue;
			elsewhere |= e.getKey() > 0;
			wide |= f.sizes.lastKey() > 2;         // only characters: text
			data |= f.value == null || !find(f.value).called;  // only code addresses: a vtable
			sizes.addAll(f.sizes.keySet());
		}
		if (!elsewhere || !wide || !data) return false;
		if (isRawMemory(k)) return false;
		return !k.indexed || sizes.size() > 1;     // one width and a variable index: an array
	}

	/** On 32-bit, words at 0 and 4 that lead nowhere are more likely the halves of an int64. */
	private static boolean isLongNumber(Kind k) {
		if (k.fields.size() != 2 || k.fields.firstKey() != 0 || k.fields.lastKey() != 4) return false;
		for (Field f : k.fields.values()) {
			if (f.sizes.lastKey() != 4 || f.value != null && !find(f.value).fields.isEmpty()) return false;
			for (Evidence e : f.evidence) {
				if (Types.isPointer(e.type()) || Types.isNamed(e.type())) return false;
			}
		}
		return true;
	}

	/** Words, and single bytes within those same words: memory being copied or scanned. */
	private static boolean isRawMemory(Kind k) {
		int word = 0;
		for (Map.Entry<Integer, Field> e : k.fields.entrySet()) {
			if (!e.getValue().small()) continue;
			if (e.getKey() >= word && e.getKey() > 0) return false;
			word = Math.max(word, e.getKey() + Math.min(8, e.getValue().sizes.lastKey()));
		}
		return true;
	}

	/** Unrolled memcpy and the like: many words moved, none of them looked at. */
	private static boolean isCopier(Kind k) {
		k = find(k);
		if (k.known != null || k.named != null || k.isVector || k.fields.size() < 4 ||
			!k.pairs.isEmpty()) return false;
		for (Field f : k.fields.values()) {
			if (f.value != null && !find(f.value).fields.isEmpty()) return false;
			for (Evidence e : f.evidence) {
				if (!(Types.strip(e.type()) instanceof AbstractIntegerDataType)) return false;
			}
		}
		return true;
	}

	private static boolean isVtable(Kind k) {
		k = find(k);
		if (k.known != null || k.named != null || k.called || k.fields.isEmpty()) return false;
		for (Field f : k.fields.values()) {
			if (f.value == null || !find(f.value).called) return false;
		}
		return true;
	}

	// ------------------------------------------------------------------ building
	/** Pointer types for all wanted parameters, returns and globals that lead to a record. */
	Map<Key, DataType> build(Predicate<Key> wanted) {
		Map<Key, DataType> out = new LinkedHashMap<>();
		List<Key> keys = new ArrayList<>(byKey.keySet());
		keys.sort(Comparator.comparing(Key::addr).thenComparing(Key::kind).thenComparing(Key::slot));
		for (Key key : keys) {
			Kind k = find(byKey.get(key));
			if ((isRecord(k) || isVtable(k)) && wanted.test(key)) out.put(key, pointer(k));
		}
		for (Named n : byPath.values()) {          // "this" of every class, wanted or not
			if (!n.complete && n.kind != null) pointer(n.kind);
		}
		while (!toFill.isEmpty()) fill(toFill.poll());
		return out;
	}

	/** Type of a pointer to k, or null if nothing is known. */
	private DataType pointer(Kind kind) {
		Kind k = find(kind);
		if (k.known != null) return Types.pointerTo(k.known, ptrSize, dtm);
		if (k.named != null && k.made == null) {
			Kind main = k.named.kind == null ? k : find(k.named.kind);
			if (main == k) make(k);
			else {
				pointer(main);
				k.made = k.named.struct;
			}
		}
		if (k.isVector && k.named == null) {
			if (k.making) return Types.voidPointer(ptrSize, dtm);   // a vector of itself
			k.making = true;
			k.known = vectorAt(k, 0);
			return Types.pointerTo(k.known, ptrSize, dtm);
		}
		if (isRecord(k)) {
			if (k.made == null) make(k);
			return Types.pointerTo(k.made, ptrSize, dtm);
		}
		if (k.called) return Types.voidPointer(ptrSize, dtm);
		if (isVtable(k)) {
			return Types.pointerTo(Types.voidPointer(ptrSize, dtm), ptrSize, dtm);
		}
		return k.fields.isEmpty() && !k.indexed ? null : Types.voidPointer(ptrSize, dtm);
	}

	private void make(Kind k) {
		if (k.named != null) {
			k.made = k.named.struct;               // before its members: it may contain itself
			filledClasses++;
		}
		else {
			String base = "rec_" + (k.keys.isEmpty() ? "field" : k.keys.first().addr());
			Structure s = new StructureDataType(CATEGORY, dtm.getUniqueName(CATEGORY, base),
				roundUp(k.extent()), dtm);
			if (!dryRun) {
				s = (Structure) dtm.addDataType(s, DataTypeConflictHandler.DEFAULT_HANDLER);
			}
			k.made = s;
			created.add(s);
		}
		toFill.add(k);
	}

	private int roundUp(int n) {
		return Math.max(ptrSize, (n + ptrSize - 1) / ptrSize * ptrSize);
	}

	/** Strings, vectors and known objects inside k. */
	private List<Part> parts(Kind k) {
		TreeMap<Integer, DataType> found = new TreeMap<>();
		Set<Integer> at = new TreeSet<>(k.fields.keySet());
		for (int o : k.constants.keySet()) at.add(o - std.capacityOffset());
		at.addAll(k.members.keySet());
		for (int o : at) {
			if (o < 0 || o % ptrSize != 0) continue;
			DataType t = stringAt(k, o);
			if (t == null) t = memberType(k, o);
			if (t == null ? isVectorAt(k, o) : t.getName().equals("std::vector<void>")) {
				t = vectorAt(k, o);                // our own use may tell more than the callee's
			}
			if (t != null && !(o == 0 && t == k.made)) found.put(o, t);
		}
		List<Part> out = new ArrayList<>();
		int free = 0;
		for (Map.Entry<Integer, DataType> e : found.entrySet()) {
			if (e.getKey() < free || k.vftable(e.getKey(), e.getValue().getLength())) continue;
			out.add(new Part(e.getKey(), e.getValue()));
			free = e.getKey() + e.getValue().getLength();
		}
		return out;
	}

	/** Type of the object whose address (k + offset) is handed to functions that know it. */
	private DataType memberType(Kind k, int offset) {
		DataType t = null;
		for (Key key : k.members.getOrDefault(offset, Set.of())) {
			Kind m = byKey.containsKey(key) ? find(byKey.get(key)) : null;
			if (m == null || m == k) continue;
			if (m.isVector && m.known == null) pointer(m);
			DataType x = m.known;
			if (x == null || x.getLength() <= 1 || x.getLength() > 0x1000) continue;
			if (t != null && !t.isEquivalent(x)) {
				// the more telling of two vectors is the one with a known element
				if (!StdTypes.isStd(t) || !StdTypes.isStd(x)) return null;
				if (x.getName().contains("<void>")) continue;
				if (!t.getName().contains("<void>")) return null;
			}
			t = x;
		}
		return t;
	}

	private void fill(Kind k) {
		Map<Integer, Structure> vtables = new TreeMap<>();
		if (k.named != null && k.named.info != null) {
			for (Classes.Table t : k.named.info.tables) {
				vtables.put(t.offset, tableType(t));
				k.vftables.add(t.offset);
			}
			for (int o : classes.vbtablesOf(k.named.info).keySet()) k.vftables.add(o);
		}
		List<Part> parts = parts(k);
		int len = k.extent();
		for (Part p : parts) len = Math.max(len, p.offset + p.type.getLength());
		for (int o : k.vftables) len = Math.max(len, o + ptrSize);
		// what operator new was asked for is the size, if all agree and nothing lies behind it
		if (k.allocated.size() == 1 && k.allocated.first() >= len) len = k.allocated.first();
		len = roundUp(len);
		if (dryRun && k.named != null) return;
		if (k.made.isNotYetDefined() || k.made.getLength() < len) {
			k.made.setLength(len);
		}
		if (k.named != null && k.named.info != null && k.made.getDescription().isEmpty()) {
			k.made.setDescription(describe(k.named.info));
		}
		BitSet used = new BitSet();
		vtables.forEach((o, t) -> put(k, o, Types.pointerTo(t, ptrSize, dtm), ptrSize,
			o == 0 ? "vftable" : "vftable_0x" + Integer.toHexString(o), used));
		if (k.named != null && k.named.info != null) {
			classes.vbtablesOf(k.named.info).forEach((o, a) -> put(k, o, Types.pointerTo(
				IntegerDataType.dataType, ptrSize, dtm), ptrSize,
				o == 0 ? "vbtable" : "vbtable_0x" + Integer.toHexString(o), used));
		}
		for (Part p : parts) put(k, p.offset, p.type, p.type.getLength(), null, used);
		List<Integer> offsets = new ArrayList<>();
		k.fields.forEach((o, f) -> {
			if (o >= 0 && f.small() && !used.get(o)) offsets.add(o);
		});
		for (int i = 0; i < offsets.size(); i++) {
			int off = offsets.get(i);
			int room = (i + 1 < offsets.size() ? offsets.get(i + 1) : len) - off;
			int taken = used.nextSetBit(off);
			if (taken >= 0) room = Math.min(room, taken - off);
			Field f = k.fields.get(off);
			int size = 0, best = 0;
			for (Map.Entry<Integer, Integer> e : f.sizes.entrySet()) {
				if (e.getKey() <= room && e.getKey() <= 8 && e.getValue() >= best) {
					size = e.getKey();
					best = e.getValue();
				}
			}
			// size 0: only seen as part of a bigger copy
			if (size > 0) put(k, off, fieldType(f, size), size, null, used);
		}
	}

	private static void put(Kind k, int off, DataType t, int size, String name, BitSet used) {
		if (off + size > k.made.getLength()) return;
		try {
			k.made.replaceAtOffset(off, t, size, name, null);
			used.set(off, off + size);
		}
		catch (IllegalArgumentException e) {
			// leave these bytes undefined
		}
	}

	private static String describe(Classes.Info i) {
		StringJoiner j = new StringJoiner(", ", "class " + i.name + " : ", "").setEmptyValue(
			"class " + i.name);
		for (Classes.Base b : i.bases) {
			j.add((b.virtual() ? "virtual " : "") + b.info().name +
				(b.offset() > 0 ? " (at 0x" + Integer.toHexString(b.offset()) + ")" : ""));
		}
		return j.toString();
	}

	/** k leads to a class from RTTI or a std type, not just to some record. */
	boolean isCertain(Key key) {
		if (!byKey.containsKey(key)) return false;
		Kind k = find(byKey.get(key));
		return k.isVector || k.named != null && k.named.info != null || StdTypes.isStd(k.known) ||
			k.known != null && classes.all.stream().anyMatch(i -> named.get(i).struct == k.known);
	}

	List<Structure> classStructures() {
		List<Structure> out = new ArrayList<>();
		for (Named n : byPath.values()) {
			if (!n.complete && n.kind != null) out.add(n.struct);
		}
		out.sort(Comparator.comparing(Structure::getPathName));
		return out;
	}

	// ------------------------------------------------------------------ virtual function tables
	private Structure tableType(Classes.Table t) {
		return tableTypes.computeIfAbsent(t, x -> {
			String name = t.owner.name + "_vftable" +
				(t.offset == 0 ? "" : "_0x" + Integer.toHexString(t.offset));
			int n = Math.max(1, t.functions.size());
			if (dtm.getDataType(CATEGORY, name) instanceof Structure old &&
				old.getLength() == n * ptrSize) return old;
			Structure s = new StructureDataType(CATEGORY, dtm.getUniqueName(CATEGORY, name), 0, dtm);
			for (int i = 0; i < n; i++) {
				s.add(Types.voidPointer(ptrSize, dtm), ptrSize, "vfunc_" + i, null);
			}
			return dryRun ? s : (Structure) dtm.addDataType(s, DataTypeConflictHandler.KEEP_HANDLER);
		});
	}

	private DataType fieldType(Field f, int size) {
		DataType p = size == ptrSize && f.value != null ? pointer(f.value) : null;
		if (p != null && !Types.isGenericPointer(p)) return p;
		Evidence best = null;
		boolean isFloat = false, other = false;
		for (Evidence e : f.evidence) {
			DataType t = Types.normalize(e.type(), dtm);
			if (t == null || t.getLength() != size || Types.isOpen(t)) continue;
			if (p != null && !Types.isPointer(t)) continue;
			if (Types.isFloat(t)) isFloat = true;
			else other = true;
			if (best == null || e.strength() > best.strength() ||
				e.strength() == best.strength() &&
					t.getPathName().compareTo(best.type().getPathName()) < 0) {
				best = new Evidence(t, e.strength(), "");
			}
		}
		if (best != null && !(isFloat && other)) return Types.storable(best.type(), dtm);
		return p != null ? p : Undefined.getUndefinedDataType(size);
	}
}
