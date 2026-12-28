package undeffix;

import java.util.*;

import ghidra.program.model.address.Address;
import ghidra.program.model.data.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.SourceType;

import undeffix.FunctionFacts.Group;

/**
 * Spreads evidence over the program-wide graph of parameters, returns, globals and undefined
 * value groups. Strength decays on every step, so a type can never confirm itself around a loop.
 */
final class TypeSolver {

	/** Loss per step between values. */
	static final double DECAY = 0.94;
	/** Evidence this close to the best is considered to compete with it. */
	static final double TIE = 0.10;

	record Result(DataType type, double strength, String why, boolean conflict) {
	}

	private static final class Node {
		int size;
		Result fixed;                              // type already in the program
		Result value;                              // everything considered
		Result inner;                              // without what callers say: safe to tell callers
		final List<Evidence> evidence = new ArrayList<>(2);
		final Set<Node> links = new LinkedHashSet<>(4);
		final Set<Node> calls = new LinkedHashSet<>(0);       // group: parameters it is passed as
		final Map<Address, Caller> callers = new LinkedHashMap<>(0);   // parameter or return
		final Set<Node> pointees = new LinkedHashSet<>(0);
		final Set<Node> pointers = new LinkedHashSet<>(0);
		boolean pointer;
		boolean structLike;
		int width;
		int registerClass;                         // see FunctionFacts.Param
	}

	/** What one calling function says about a parameter or return value. */
	private static final class Caller {
		final List<Evidence> evidence = new ArrayList<>(1);
		final Set<Node> links = new LinkedHashSet<>(1);
	}

	private final Program program;
	private final DataTypeManager dtm;
	private final int ptrSize;
	private final Map<Address, FunctionFacts> facts;
	private final Map<Key, Node> keys = new LinkedHashMap<>();
	private final Map<Group, Node> groups = new IdentityHashMap<>();
	private final List<Node> nodes = new ArrayList<>();
	private final Map<Address, Integer> usedReturn = new HashMap<>();
	private final TreeMap<Address, Integer> globalSize = new TreeMap<>();
	private final Map<Address, Integer> minGlobal = new HashMap<>();
	private final Set<Address> mixedGlobals = new HashSet<>();

	/** Go on 386: size of a stack result, from what its callers read. */
	private final Map<Key, Integer> resultSize = new HashMap<>();

	TypeSolver(Program program, Map<Address, FunctionFacts> facts) {
		this.program = program;
		this.dtm = program.getDataTypeManager();
		this.ptrSize = program.getDefaultPointerSize();
		this.facts = facts;
		for (FunctionFacts f : facts.values()) {
			f.resultReads.forEach((k, s) -> resultSize.merge(k, s, Math::max));
			f.usedReturns.forEach((a, s) -> usedReturn.merge(a, s, Math::max));
			f.globals.forEach((a, s) -> {
				Integer old = globalSize.merge(a, s, Math::max);
				if (!old.equals(s)) mixedGlobals.add(a);
				else if (minGlobal.merge(a, s, Math::min) < s) mixedGlobals.add(a);
			});
		}
		forwardUses();
		for (FunctionFacts f : facts.values()) addFacts(f);
	}

	/** "return g();" uses as much of g's result as our own callers use of ours. */
	private void forwardUses() {
		for (int i = 0; i < 8; i++) {
			boolean changed = false;
			for (FunctionFacts f : facts.values()) {
				int own = usedReturn.getOrDefault(f.entry, 0);
				if (own == 0) continue;
				for (Address callee : f.forwarded) {
					if (usedReturn.getOrDefault(callee, 0) < own) {
						usedReturn.put(callee, own);
						changed = true;
					}
				}
			}
			if (!changed) return;
		}
	}

	/** Largest size in which any analyzed caller uses the result, 0 if unused. */
	int usedReturnSize(Address f) {
		return usedReturn.getOrDefault(f, 0);
	}

	TreeMap<Address, Integer> globals() {
		return globalSize;
	}

	/** Accessed in different widths: part of something bigger, or a union. */
	boolean mixedAccess(Address global) {
		return mixedGlobals.contains(global);
	}

	// ------------------------------------------------------------------ graph
	private Node node(Key k) {
		if (keys.containsKey(k)) return keys.get(k);
		DataType db = null;
		int size = 0;
		FunctionFacts ff = facts.get(k.addr());
		switch (k.kind()) {
			case PARAM: {
				Function f = program.getFunctionManager().getFunctionAt(k.addr());
				Parameter p = f == null ? null : f.getParameter(k.slot());
				// with no signature yet, the decompiler's parameter list is the one that will be used
				if (ff != null && f != null && f.getSignatureSource() == SourceType.DEFAULT) {
					if (k.slot() < ff.params.size()) size = ff.params.get(k.slot()).size;
				}
				else if (p != null) {
					db = p.getDataType();
					size = p.getLength();
				}
				break;
			}
			case RETURN: {
				Function f = program.getFunctionManager().getFunctionAt(k.addr());
				db = f == null ? null : f.getReturnType();
				if (db != null && !Types.isUndefined(db)) {
					size = db.getLength();
				}
				else if (ff != null && ff.returnType != null) {
					size = returnSize(ff);
				}
				break;
			}
			case RESULT: {
				// the decompiler drops the callee's stores, so the callers' reads tell the size
				Integer n = ff == null ? null : ff.stackResults.get(k.slot());
				size = n != null ? n : resultSize.getOrDefault(k, 0);
				break;
			}
			case GLOBAL: {
				Data d = program.getListing().getDefinedDataAt(k.addr());
				if (d != null && !Types.isUndefined(d.getDataType())) {
					db = d.getDataType();
					size = d.getLength();
				}
				else {
					size = globalSize.getOrDefault(k.addr(), 0);
				}
				break;
			}
		}
		if (size <= 0) {
			keys.put(k, null);                     // nothing we could ever type
			return null;
		}
		Node n = new Node();
		n.size = size;
		// "undefined *" in a signature is no more settled than "undefined4"
		boolean untyped = Types.isDefaultPointer(db) && k.kind() != Key.Kind.GLOBAL && k.kind() != Key.Kind.RESULT &&
			program.getFunctionManager().getFunctionAt(k.addr()).getSignatureSource() == SourceType.ANALYSIS;
		if (db != null && !Types.isOpen(db) && !untyped && !(db instanceof VoidDataType)) {
			DataType t = Types.normalize(db, dtm);
			n.fixed = t != null && t.getLength() == size
					? new Result(t, Types.rank(t), "declared", false)
					: new Result(null, 0, "declared", true);
		}
		n.value = n.inner = n.fixed;
		if (k.kind() == Key.Kind.PARAM && ff != null && k.slot() < ff.params.size()) {
			n.registerClass = ff.params.get(k.slot()).registerClass;
		}
		keys.put(k, n);
		nodes.add(n);
		return n;
	}

	/**
	 * Width of the returned value. "xor eax,eax; ret" looks 8 bytes wide to the decompiler; the
	 * callers, or the constants themselves, show that only the low part is meant. 0 if unknown.
	 */
	int returnSize(FunctionFacts f) {
		int used = usedReturnSize(f.entry);
		// Looks void, yet callers read a result: it comes from a call this function ends with
		if (f.returnType instanceof VoidDataType) return f.callees.isEmpty() ? 0 : used;
		int own = f.returnType.getLength();
		if ((own == 8 || own == ptrSize && own == 4) && (Types.isUndefined(f.returnType) ||
			Types.strip(f.returnType) instanceof AbstractIntegerDataType)) {
			if (f.returnsLowByte && (used < 4 || f.returnsOnlyFlags)) return 1;
			if (used < own && (used == 1 || used == 2 || used == 4)) return used;
			if (used == 0 && f.returns32) return 4;
		}
		return own;
	}

	private Node node(Group g) {
		Node n = groups.get(g);
		if (n == null) {
			n = new Node();
			n.size = g.size;
			n.pointer = g.pointer;
			n.structLike = g.structLike();
			n.width = g.width;
			n.evidence.addAll(g.evidence);
			groups.put(g, n);
			nodes.add(n);
		}
		return n;
	}

	/** f sees this value as a caller. */
	private static boolean outside(Key k, FunctionFacts f) {
		return k.kind() != Key.Kind.GLOBAL && !k.addr().equals(f.entry);
	}

	private void addFacts(FunctionFacts f) {
		for (Group g : f.groups) {
			Node n = node(g);
			for (Key k : g.links) {
				Node m = node(k);
				if (m != null && g.structLike() && k.addr().equals(f.entry)) {
					m.structLike = true;
					m.width = Math.max(m.width, g.width);
				}
				if (m == null || m.size != n.size) continue;
				if (outside(k, f)) {
					n.calls.add(m);
					m.callers.computeIfAbsent(f.entry, x -> new Caller()).links.add(n);
				}
				else {
					n.links.add(m);
					m.links.add(n);
				}
			}
			for (Group v : g.pointees) {
				Node m = node(v);
				n.pointees.add(m);
				m.pointers.add(n);
			}
		}
		f.shared.forEach((k, list) -> {
			Node n = node(k);
			if (n == null || n.fixed != null) return;
			List<Evidence> to = outside(k, f)
					? n.callers.computeIfAbsent(f.entry, x -> new Caller()).evidence
					: n.evidence;
			for (Evidence e : list) {
				if (e.type().getLength() == n.size) to.add(e);
			}
		});
		// "return 0" / "return 1" everywhere, used as 4 bytes: an int status
		if (f.returns32 || f.returnsOnlyFlags) {
			Node n = node(Key.ret(f.entry));
			if (n != null && n.fixed == null && n.size == 4 && f.returns32 &&
				(ptrSize == 8 || f.returnsOnlyConstants)) {
				n.evidence.add(new Evidence(Types.intType(4, true, dtm), ptrSize == 8 ? 0.40 : 0.34,
					"32-bit values returned"));
			}
			else if (n != null && n.fixed == null && n.size == 1 && f.returnsOnlyFlags) {
				n.evidence.add(new Evidence(BooleanDataType.dataType, 0.85, "returns 0 or 1"));
			}
		}
		if (f.returnsLowByte && f.returnsFlagsOrCalls && !f.returnsOnlyFlags) {
			Node n = node(Key.ret(f.entry));
			if (n != null && n.fixed == null && n.size == 1) {
				n.evidence.add(new Evidence(BooleanDataType.dataType, 0.6, "returns 0, 1 or a result"));
			}
		}
	}

	// ------------------------------------------------------------------ solving
	void solve() {
		for (int round = 0; round < 24; round++) {
			Map<Node, Result[]> next = new IdentityHashMap<>();
			for (Node n : nodes) {
				if (n.fixed != null) continue;
				List<Evidence> own = gather(n);
				Result inner = join(own, n), r = inner;
				if (!n.callers.isEmpty()) {
					own.addAll(fromCallers(n));
					r = join(own, n);
				}
				if (!same(r, n.value) || !same(inner, n.inner)) next.put(n, new Result[] { r, inner });
			}
			if (next.isEmpty()) return;
			next.forEach((n, r) -> {
				n.value = r[0];
				n.inner = r[1];
			});
		}
	}

	private static boolean same(Result a, Result b) {
		if (a == b) return true;
		if (a == null || b == null) return false;
		return a.conflict == b.conflict && Math.abs(a.strength - b.strength) < 1e-6 &&
			(a.type == b.type || a.type != null && b.type != null && a.type.isEquivalent(b.type));
	}

	/**
	 * For a pointer used with several fixed offsets: neither a pointer to one number, nor to text
	 * when the fields are wider than a character. (std::string's "long ? *s : s" mixes the two.)
	 */
	private static boolean notRecord(DataType t, int fieldWidth) {
		if (Types.isScalarPointer(t)) return true;
		if (!(Types.strip(t) instanceof Pointer p) || Types.isGenericPointer(t)) return false;
		DataType e = Types.strip(p.getDataType());
		return !(e instanceof Composite) && e.getLength() > 0 && e.getLength() < fieldWidth;
	}

	private static void hear(Result r, List<Evidence> out) {
		if (r != null && r.type != null) out.add(new Evidence(r.type, r.strength * DECAY, r.why));
	}

	/**
	 * Evidence from call sites. A shared helper is often called with many kinds of records, of
	 * which only a few are known; those must not decide for all.
	 */
	private List<Evidence> fromCallers(Node n) {
		List<Evidence> all = new ArrayList<>();
		int knowing = 0;
		for (Caller c : n.callers.values()) {
			int before = all.size();
			all.addAll(c.evidence);
			for (Node g : c.links) hear(g.value, all);
			for (int i = before; i < all.size(); i++) {
				if (isRecordPointer(all.get(i).type())) {
					knowing++;
					break;
				}
			}
		}
		if (knowing * 2 < n.callers.size()) all.removeIf(e -> isRecordPointer(e.type()));
		return all;
	}

	private static boolean isRecordPointer(DataType dt) {
		// HWND, HKEY and the like are typedefs of such pointers: one caller's handle is no better a guess
		if (!(Types.strip(dt) instanceof Pointer p)) return false;
		DataType t = Types.strip(p.getDataType());
		return t instanceof Composite || t instanceof Pointer;
	}

	private List<Evidence> gather(Node n) {
		List<Evidence> all = new ArrayList<>(n.evidence);
		for (Node m : n.links) hear(m.value, all);
		for (Node m : n.calls) hear(m.inner, all);
		if (n.pointer && !n.structLike) {
			for (Node v : n.pointees) {
				if (v.value != null && v.value.type != null) {
					all.add(new Evidence(Types.pointerTo(v.value.type, n.size, dtm),
						v.value.strength * DECAY, "points to value " + v.value.why));
				}
			}
		}
		for (Node p : n.pointers) {
			if (p.value != null && !p.structLike &&
				Types.strip(p.value.type) instanceof Pointer pt && !Types.isGenericPointer(pt)) {
				DataType t = Types.normalize(pt.getDataType(), dtm);
				if (t != null && t.getLength() == n.size) {
					all.add(new Evidence(t, Types.rank(t) * p.value.strength * DECAY,
						"pointed to"));
				}
			}
		}
		return all;
	}

	private Result join(List<Evidence> in, Node n) {
		List<Evidence> all = new ArrayList<>(in);
		all.removeIf(e -> e.type().getLength() != n.size ||
			n.pointer && !Types.isPointer(e.type()) ||     // it is dereferenced: a pointer
			n.structLike && notRecord(e.type(), n.width) ||
			n.registerClass != 0 && Types.isFloat(e.type()) != (n.registerClass > 0));
		if (all.isEmpty()) return null;
		all.sort(ORDER);
		Evidence best = all.get(0);
		// A pointer whose target is only weakly known still beats "some pointer"
		for (Evidence e : all) {
			if (Types.isPointer(best.type()) && Types.isGenericPointer(best.type()) &&
				Types.isPointer(e.type()) && !Types.isGenericPointer(e.type())) {
				best = e;
				break;
			}
		}
		DataType t = best.type();
		double s = best.strength();
		for (Evidence e : all) {
			if (e == best || e.strength() < s - TIE) continue;
			DataType j = merge(t, e.type());
			if (j == null) return new Result(null, 0, best.why() + " vs " + e.why(), true);
			// two different targets: a pointer to something, and no third opinion can settle that
			if (Types.isGenericPointer(j) && !Types.isGenericPointer(t) && !Types.isGenericPointer(e.type())) {
				return new Result(j, Math.min(s, 0.6), best.why() + " vs " + e.why(), false);
			}
			t = j;
		}
		if (t != best.type() && Types.isGenericPointer(t)) s = Math.min(s, 0.6);
		return new Result(t, s, best.why(), false);
	}

	/** Total order, so the sequence in which evidence arrives cannot change the result. */
	private static final Comparator<Evidence> ORDER =
		Comparator.comparingDouble((Evidence e) -> -Math.round(e.strength() * 1e6))
				.thenComparing(e -> e.type().getPathName())
				.thenComparing(Evidence::why);

	/** Combine two about equally well supported types; null if they contradict. */
	private DataType merge(DataType a, DataType b) {
		if (a.isEquivalent(b)) return a;
		boolean pa = Types.isPointer(a), pb = Types.isPointer(b);
		if (pa && pb) {
			if (Types.isGenericPointer(b)) return a;
			if (Types.isGenericPointer(a)) return b;
			DataType ta = Types.strip(((Pointer) Types.strip(a)).getDataType());
			DataType tb = Types.strip(((Pointer) Types.strip(b)).getDataType());
			if (ta.isEquivalent(tb)) return Types.isNamed(a) ? a : b;
			boolean ca = Types.isComposite(ta), cb = Types.isComposite(tb);
			if (ca != cb) return ca ? a : b;       // int * into a struct: its first member
			if (Types.isIntegral(ta) && Types.isIntegral(tb) &&
				ta.getLength() == tb.getLength()) return a;
			return Types.voidPointer(a.getLength(), dtm);
		}
		if (pa || pb) {
			DataType o = pa ? b : a;
			return Types.isIntegral(o) && o.getLength() == ptrSize ? (pa ? a : b) : null;
		}
		if (Types.isFloat(a) != Types.isFloat(b)) return null;
		if (Types.isComposite(a) || Types.isComposite(b)) return null;
		return !Types.isNamed(a) && Types.isNamed(b) ? b : a;
	}

	// ------------------------------------------------------------------ results
	Result get(Key k, double min) {
		Node n = keys.get(k);
		return n == null ? null : accept(n.value, min);
	}

	Result get(Group g, double min) {
		Node n = groups.get(g);
		return n == null ? null : accept(n.value, min);
	}

	private static Result accept(Result r, double min) {
		if (r == null || r.conflict || r.type == null || r.strength < min) return null;
		return Types.isOpen(r.type) ? null : r;
	}

	boolean conflicted(Group g) {
		Node n = groups.get(g);
		return n != null && n.value != null && n.value.conflict;
	}

	/** Why the evidence for k contradicts itself, or null if it does not. */
	String conflict(Key k) {
		Node n = keys.get(k);
		return n != null && n.value != null && n.value.conflict && n.fixed == null ? n.value.why
				: null;
	}
}
