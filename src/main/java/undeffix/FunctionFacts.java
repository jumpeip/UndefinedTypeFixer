package undeffix;

import java.util.*;
import java.util.function.BiConsumer;

import ghidra.program.model.address.*;
import ghidra.program.model.data.*;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.*;
import ghidra.program.model.pcode.*;
import ghidra.program.model.scalar.Scalar;

/**
 * What one decompiled function says about types. Values that the decompiler left undefined and
 * that flow into each other form a {@link Group}; each group carries its evidence and the
 * parameters / returns / globals it is connected to. No decompiler objects are kept (except
 * symbols when asked to), so facts for a whole program stay small.
 */
final class FunctionFacts {

	static final class Group {
		final int size;
		final boolean pointer;                     // decompiler already knows it is a pointer
		int width;                                 // ... to something this wide
		final List<Evidence> evidence = new ArrayList<>(2);
		final Set<Key> links = new LinkedHashSet<>();
		final Set<Group> pointees = new LinkedHashSet<>();   // values accessed through this pointer
		final Set<Long> offsets = new TreeSet<>(); // constant offsets accessed off this pointer

		Group(int size, boolean pointer) {
			this.size = size;
			this.pointer = pointer;
		}

		/** Accessed like a record: a single pointee type would be wrong. */
		boolean structLike() {
			return !offsets.isEmpty();
		}
	}

	static final class Param {
		/** Kind of register the value arrives in: 1 float/vector, -1 general, 0 cannot tell. */
		int registerClass;
		String name;
		int size;
		int index;
		DataType type;
		VariableStorage storage;
		/** Never read. */
		boolean unused;
		/** Not a parameter at all, see {@link Prologue}. */
		boolean phantom;
	}

	/** A local variable the decompiler shows as undefined. */
	static final class Local {
		String name;
		DataType type;
		HighSymbol symbol;                         // only when symbols are kept
		HighVariable high;                         // likewise
		DataType vector;                           // likewise; see Vectors
		boolean overwritten;                       // an input only in the decompiler's view
		Group group;
		final Set<Group> addressIn = new LinkedHashSet<>(); // pointer values holding its address
		final Set<Key> addressTo = new LinkedHashSet<>();   // parameters receiving its address
	}

	final Address entry;
	final List<Group> groups = new ArrayList<>();
	/** Groups for the results of particular calls, in variables that hold several. */
	private final Map<List<Object>, Group> parts = new HashMap<>();
	final List<Param> params = new ArrayList<>();
	final List<Local> locals = new ArrayList<>();
	/** Local pointers of no particular type that nobody has fixed; when symbols are kept. */
	final List<Local> vague = new ArrayList<>();
	/** FS or GS is read here, as a pointer of no particular type. */
	boolean usesThreadBlock;
	/** ... and the symbol for it; when symbols are kept. */
	final List<HighSymbol> threadBlock = new ArrayList<>(0);
	/** Pointers and the offsets accessed through them. */
	List<RecordFacts.Root> records = List.of();
	/** Stack variables of any type; only filled when symbols are kept. */
	final List<HighSymbol> frame = new ArrayList<>();
	/** Evidence this function gives about values it shares with others. */
	final Map<Key, List<Evidence>> shared = new LinkedHashMap<>();
	/** Parameters that get a Delphi string constant here. */
	final Map<Key, DataType> texts = new HashMap<>(0);
	/** Functions called directly (thunks resolved). */
	final Set<Address> callees = new HashSet<>();
	/** Largest size in which a call result is really used, by callee. */
	final Map<Address, Integer> usedReturns = new HashMap<>();
	/** Go on 386 returns on the stack: offset above the return address -> size of what this function stores there. */
	final Map<Integer, Integer> stackResults = new TreeMap<>();
	/** Go on 386: in_stack_ reads of this function linked to the result of the call before them. */
	final List<String> resultLinks = new ArrayList<>(0);
	/** Go on 386: in_stack_ symbol name -> the call result it reads, and the size read of each. */
	final Map<String, Key> resultOf = new HashMap<>(0);
	final Map<Key, Integer> resultReads = new HashMap<>(0);
	/** Go on 386: the type the decompiler guessed for each linked slot, from this function alone. */
	final Map<Key, DataType> resultGuess = new HashMap<>(0);
	/** Callees whose result is only passed on as this function's own result. */
	final Set<Address> forwarded = new HashSet<>();
	/** Globals without a defined type seen here, with access size. */
	final Map<Address, Integer> globals = new HashMap<>();
	String model;
	boolean varArgs;
	/** Registers are read that are neither parameters nor set: the prototype is not reliable. */
	boolean inconsistent;
	DataType returnType;
	VariableStorage returnStorage;
	boolean returnsOnlyConstants;
	/** Every returned value fits what a 32-bit register write leaves behind. */
	boolean returns32;
	/** Some path sets only the low byte of the result register. */
	boolean returnsLowByte;
	/** Undefined 8 bytes in EDX:EAX that are not simply a parameter handed back. */
	boolean returnsPair;
	/** Some returned constant is neither 0 nor an address, so the result is no pointer. */
	boolean returnsNumber;
	/** The low byte is 0 or 1 wherever it is not another function's result. */
	boolean returnsFlagsOrCalls;
	/** The low byte is always 0 or 1. */
	boolean returnsOnlyFlags;

	private final Program program;
	private final DataTypeManager dtm;
	private final int ptrSize;
	private HighFunction hf;
	private Map<HighVariable, HighVariable> parent = new IdentityHashMap<>();
	private Map<HighVariable, Group> groupOf = new IdentityHashMap<>();
	private Map<HighVariable, Boolean> addressUse = new IdentityHashMap<>();
	private Set<HighVariable> seenGlobal = Collections.newSetFromMap(new IdentityHashMap<>());

	static FunctionFacts extract(HighFunction hf, boolean keepSymbols) {
		FunctionFacts f = new FunctionFacts(hf);
		f.build(keepSymbols);
		return f;
	}

	private FunctionFacts(HighFunction hf) {
		this.hf = hf;
		this.entry = hf.getFunction().getEntryPoint();
		this.program = hf.getFunction().getProgram();
		this.dtm = program.getDataTypeManager();
		this.ptrSize = program.getDefaultPointerSize();
	}

	// ------------------------------------------------------------------ grouping
	private boolean open(HighVariable h) {
		return h != null && !(h instanceof HighConstant) &&
			(Types.isOpen(h.getDataType()) || untypedPointer(h));
	}

	private final Map<HighVariable, Boolean> untyped = new IdentityHashMap<>();

	/** "undefined *" and "code *" are the same type here; only the latter is called. */
	private boolean untypedPointer(HighVariable h) {
		if (!Types.isDefaultPointer(h.getDataType())) return false;
		return untyped.computeIfAbsent(h, x -> {
			for (Varnode v : x.getInstances()) {
				for (Iterator<PcodeOp> it = v.getDescendants(); it.hasNext();) {
					PcodeOp u = it.next();
					if (u.getOpcode() == PcodeOp.CAST && u.getOutput().getLoneDescend() != null) {
						v = u.getOutput();
						u = v.getLoneDescend();
						if (u.getOpcode() == PcodeOp.CALLIND && u.getInput(0) == v) return false;
						break;
					}
					if (u.getOpcode() == PcodeOp.CALLIND && u.getInput(0) == v) return false;
				}
			}
			return true;
		});
	}

	private boolean pointerOpen(HighVariable h) {
		return Types.isUndefinedPointer(h.getDataType()) || untypedPointer(h);
	}

	private HighVariable find(HighVariable h) {
		HighVariable root = h, p;
		while ((p = parent.get(root)) != null) root = p;
		while (h != root) {
			p = parent.put(h, root);
			h = p;
		}
		return root;
	}

	private static boolean whole(Varnode v) {
		HighVariable h = v.getHigh();
		return h != null && h.getSize() == v.getSize();
	}

	private boolean sameKind(HighVariable a, HighVariable b) {
		return a.getSize() == b.getSize() && pointerOpen(a) == pointerOpen(b);
	}

	private Group group(HighVariable h) {
		HighVariable r = find(h);
		Group g = groupOf.get(r);
		if (g == null) {
			g = new Group(r.getSize(), pointerOpen(r));
			if (g.pointer && Types.isUndefinedPointer(r.getDataType())) {
				g.width = ((Pointer) r.getDataType()).getDataType().getLength();
			}
			groupOf.put(r, g);
			groups.add(g);
		}
		return g;
	}

	private static void forFlow(PcodeOpAST op, BiConsumer<Varnode, Varnode> c) {
		Varnode out = op.getOutput();
		switch (op.getOpcode()) {
			case PcodeOp.COPY:
			case PcodeOp.CAST:
			case PcodeOp.INDIRECT:
				c.accept(op.getInput(0), out);
				break;
			case PcodeOp.MULTIEQUAL:
				for (Varnode in : op.getInputs()) c.accept(in, out);
				break;
			case PcodeOp.INT_EQUAL:
			case PcodeOp.INT_NOTEQUAL:
				c.accept(op.getInput(0), op.getInput(1));
				break;
			default:
				break;
		}
	}

	private void build(boolean keepSymbols) {
		List<PcodeOpAST> ops = new ArrayList<>();
		for (Iterator<PcodeOpAST> it = hf.getPcodeOps(); it.hasNext();) ops.add(it.next());

		for (PcodeOpAST op : ops) {
			forFlow(op, (a, b) -> {
				if (a == null || b == null || !whole(a) || !whole(b)) return;
				HighVariable x = a.getHigh(), y = b.getHigh();
				if (open(x) && open(y) && sameKind(x, y)) {
					HighVariable rx = find(x), ry = find(y);
					if (rx != ry) parent.put(rx, ry);
				}
			});
		}
		for (PcodeOpAST op : ops) visit(op);
		if (ptrSize == 4 && "golang".equals(program.getCompilerSpec().getCompilerSpecID().getIdAsString())) {
			stackResults(ops);
		}
		prototype(ops);
		symbols(ops, keepSymbols);
		records = RecordFacts.extract(program, entry, ops,
			v -> whole(v) && open(v.getHigh()) ? group(v.getHigh()) : null, keepSymbols);
		// let go of the decompiler's object graph
		hf = null;
		parent = null;
		groupOf = null;
		seenGlobal = null;
		addressUse = null;
	}

	// ------------------------------------------------------------------ evidence
	private void add(Group g, DataType t, double strength, String why) {
		t = Types.normalize(t, dtm);
		if (t == null || t.getLength() != g.size || strength <= 0) return;
		merge(g.evidence, t, strength, why);
	}

	private void share(Key k, DataType t, double strength, String why) {
		t = Types.normalize(t, dtm);
		if (t == null || Types.isUndefined(t) || strength <= 0) return;
		merge(shared.computeIfAbsent(k, x -> new ArrayList<>(2)), t, strength, why);
	}

	/** One entry per type: many uses of one variable all say the same thing. */
	private static void merge(List<Evidence> l, DataType t, double strength, String why) {
		for (int i = 0; i < l.size(); i++) {
			Evidence e = l.get(i);
			if (e.type().isEquivalent(t)) {
				if (e.strength() < strength) l.set(i, new Evidence(t, strength, why));
				return;
			}
		}
		l.add(new Evidence(t, strength, why));
	}

	private void visit(PcodeOpAST op) {
		Varnode out = op.getOutput();
		if (out != null) global(out);
		for (Varnode in : op.getInputs()) global(in);

		forFlow(op, (a, b) -> {
			flow(a, b, op);
			flow(b, a, op);
		});
		switch (op.getOpcode()) {
			case PcodeOp.CBRANCH:
				Varnode c = op.getInput(1);
				if (c.getSize() == 1 && whole(c) && open(c.getHigh())) {
					add(group(c.getHigh()), BooleanDataType.dataType, 0.6, "branch condition");
				}
				break;
			case PcodeOp.CALL:
				call(op);
				break;
			case PcodeOp.CALLOTHER:
				String n = program.getLanguage().getUserDefinedOpName((int) op.getInput(0).getOffset());
				if (out != null && n != null && n.startsWith("cpuid")) registers(out, 0);
				break;
			case PcodeOp.CALLIND:
				Varnode t = op.getInput(0);
				if (whole(t) && open(t.getHigh())) {
					add(group(t.getHigh()), Types.pointerTo(DataType.DEFAULT, t.getSize(), dtm),
						0.9, "called");
				}
				break;
			case PcodeOp.RETURN:
				if (op.getNumInputs() > 1) value(op.getInput(1), Key.ret(entry), "returned");
				break;
			case PcodeOp.LOAD:
				deref(op.getInput(1), out);
				break;
			case PcodeOp.STORE:
				deref(op.getInput(1), op.getInput(2));
				break;
			case PcodeOp.PTRADD:
			case PcodeOp.PTRSUB:
			case PcodeOp.INT_ADD:
				offset(op);
				break;
			default:
				break;                             // the decompiler has used these already
		}
	}

	/** cpuid gives a pointer to four registers. */
	private void registers(Varnode v, int depth) {
		if (whole(v) && open(v.getHigh()) && v.getSize() == ptrSize) {
			add(group(v.getHigh()), Types.pointerTo(UnsignedIntegerDataType.dataType, ptrSize, dtm), 0.9, "cpuid result");
		}
		for (Iterator<PcodeOp> it = v.getDescendants(); it.hasNext() && depth < 3;) {
			PcodeOp u = it.next();
			if (u.getOpcode() == PcodeOp.CAST || u.getOpcode() == PcodeOp.COPY) registers(u.getOutput(), depth + 1);
		}
	}

	/** {@code to} is open: learn from {@code from}. */
	private void flow(Varnode from, Varnode to, PcodeOpAST op) {
		if (from == null || to == null || !whole(to) || !open(to.getHigh())) return;
		if (from.getSize() != to.getSize()) return;
		Group g = group(to.getHigh());
		boolean compare = op.getOpcode() == PcodeOp.INT_EQUAL ||
			op.getOpcode() == PcodeOp.INT_NOTEQUAL;
		if (from.isConstant()) {
			constant(g, from, compare ? "compared with" : "assigned");
			return;
		}
		HighVariable h = from.getHigh();
		if (h == null || h.getSize() != from.getSize() ||
			open(h) && find(h) == find(to.getHigh())) return;
		DataType t = h.getDataType();
		if (Types.isUndefinedPointer(t)) {
			add(g, Types.voidPointer(g.size, dtm), 0.5, "pointer flow");
		}
		else if (!Types.isUndefined(t)) {
			Evidence e = typed(h);
			add(g, e.type(), e.strength() * (compare ? 0.85 : 0.95),
				compare ? "compared with typed value" : "moved to/from");
		}
	}

	private void constant(Group g, Varnode c, String why) {
		if (g.pointer) return;
		DataType at = addressType(c);
		if (at != null) {
			add(g, at, 0.9 * Types.rank(at), why + " address");
			return;
		}
		if (c.getOffset() == 0) {
			// NULL, 0 and false look alike; only a size that cannot be a pointer says something
			if (g.size < ptrSize && (g.size == 2 || g.size == 4)) {
				add(g, Types.intType(g.size, true, dtm), 0.32, why + " 0");
			}
			return;
		}
		number(c, (t, w, what) -> add(g, t, w, why + what));
	}

	private interface NumberSink {
		void accept(DataType t, double strength, String what);
	}

	private void number(Varnode c, NumberSink sink) {
		int size = c.getSize();
		long v = c.getOffset();
		if (size == 1) {
			if (v >= 0x20 && v < 0x7f) sink.accept(CharDataType.dataType, 0.42, " character");
			else if (v != 1) sink.accept(ByteDataType.dataType, 0.40, " byte");
			return;
		}
		if (size != 2 && size != 4 && size != 8) return;
		long s = new Scalar(size * 8, v).getSignedValue();
		// pointer sized -1 is INVALID_HANDLE_VALUE as often as a number
		double w = size == ptrSize ? (s == -1 ? 0.2 : 0.34) : 0.42;
		sink.accept(Types.intType(size, size != 2, dtm), w, " number");
	}

	/** Pointer type if v is the address of known code or data. */
	private DataType addressType(Varnode v) {
		if (v.getSize() != ptrSize) return null;
		long off;
		if (v.isConstant()) {
			off = v.getOffset();
		}
		else {
			PcodeOp d = v.getDef();
			for (int i = 0; i < 8 && d != null &&
				(d.getOpcode() == PcodeOp.COPY || d.getOpcode() == PcodeOp.CAST); i++) {
				Varnode in = d.getInput(0);
				if (in.isConstant()) return addressType(in);
				d = in.getDef();
			}
			if (d == null || d.getOpcode() != PcodeOp.PTRSUB || !d.getInput(0).isConstant() ||
				d.getInput(0).getOffset() != 0) return null;
			off = d.getInput(1).getOffset();
		}
		if (off == 0) return null;
		try {
			Address a = program.getAddressFactory().getDefaultAddressSpace().getAddress(off, true);
			if (!program.getMemory().contains(a)) return null;
			return Types.typeOfAddress(program, a, ptrSize);
		}
		catch (AddressOutOfBoundsException e) {
			return null;
		}
	}

	/** A value handed to (or received from) something shared between functions. */
	private void value(Varnode v, Key k, String why) {
		DataType at = addressType(v);
		if (at != null) {
			share(k, at, 0.9 * Types.rank(at), why + " address");
			return;
		}
		if (v.isConstant()) {
			if (v.getOffset() != 0) number(v, (t, w, what) -> share(k, t, w, why + what));
			return;
		}
		HighVariable h = v.getHigh();
		if (h == null || h.getSize() != v.getSize()) return;
		List<Function> from = merged(h) ? calledFrom(v, new HashSet<>(), new ArrayList<>(2)) : null;
		if (from != null && !from.isEmpty() && from.stream().allMatch(f -> declared(f, v.getSize())) &&
			!(from.size() == 1 && Key.ret(from.get(0).getEntryPoint()).equals(k))) {
			// The decompiler keeps the results of several calls in one variable, like
			// p = strchr(s, '.'); n = p ? atoi(p + 1) : 0; with p and n in one. This value is only
			// what the calls it comes from return, whatever the rest of the variable is.
			for (Function f : from) share(k, f.getReturnType(), 0.9 * Types.rank(f.getReturnType()), why + " from call");
			return;
		}
		if (from != null && !from.isEmpty() && (open(h) || Types.isPointer(h.getDataType()))) {
			// Split by the calls the value comes from: the result of one call, where it is passed on
			// and returned, is one value; the other calls' results in the same variable are others.
			List<Object> id = new ArrayList<>();
			id.add(h);
			for (Varnode c : callResults(v, new HashSet<>(), new ArrayList<>())) id.add(c.getDef().getSeqnum());
			Group g = parts.computeIfAbsent(id, x -> {
				Group n = new Group(v.getSize(), false);
				groups.add(n);
				for (Function f : from) n.links.add(Key.ret(f.getEntryPoint()));
				return n;
			});
			g.links.add(k);
			return;
		}
		if (open(h)) {
			group(h).links.add(k);
			if (Types.isUndefinedPointer(h.getDataType())) {
				share(k, Types.voidPointer(h.getSize(), dtm), 0.5, why + " pointer");
			}
		}
		else {
			Evidence e = typed(h, v);
			share(k, e.type(), 0.95 * e.strength(), why);
		}
	}

	/** f has a declaration (not a guess of an analyzer) that says what it returns, in this size. */
	private static boolean declared(Function f, int size) {
		DataType r = f.getReturnType();
		var src = f.getSignatureSource();
		return (src == ghidra.program.model.symbol.SourceType.IMPORTED || src == ghidra.program.model.symbol.SourceType.USER_DEFINED) && !Types.isOpen(r) &&
			r.getLength() == size;
	}

	/** h holds the results of more than one call. */
	private static boolean merged(HighVariable h) {
		int n = 0;
		for (Varnode i : h.getInstances()) {
			PcodeOp d = i.getDef();
			if (d != null && (d.getOpcode() == PcodeOp.CALL || d.getOpcode() == PcodeOp.CALLIND) && ++n > 1) {
				return true;
			}
		}
		return false;
	}

	/** The call outputs v comes from (after calledFrom said it comes from nothing else). */
	private static List<Varnode> callResults(Varnode v, Set<Varnode> seen, List<Varnode> out) {
		if (!seen.add(v) || v.isConstant() || v.getDef() == null) return out;
		PcodeOp d = v.getDef();
		switch (d.getOpcode()) {
			case PcodeOp.COPY, PcodeOp.CAST, PcodeOp.INDIRECT -> callResults(d.getInput(0), seen, out);
			case PcodeOp.MULTIEQUAL -> {
				for (int i = 0; i < d.getNumInputs(); i++) callResults(d.getInput(i), seen, out);
			}
			case PcodeOp.CALL -> out.add(v);
			default -> { }
		}
		out.sort(Comparator.comparing(x -> x.getDef().getSeqnum()));
		return out;
	}

	/** The functions whose results v is, if it is nothing else than those and zero; else null. */
	private List<Function> calledFrom(Varnode v, Set<Varnode> seen, List<Function> from) {
		if (!seen.add(v)) return from;
		if (seen.size() > 32) return null;
		if (v.isConstant()) return v.getOffset() == 0 ? from : null;
		PcodeOp d = v.getDef();
		if (d == null) return null;
		switch (d.getOpcode()) {
			case PcodeOp.COPY, PcodeOp.CAST, PcodeOp.INDIRECT -> {
				return calledFrom(d.getInput(0), seen, from);
			}
			case PcodeOp.MULTIEQUAL -> {
				for (int i = 0; i < d.getNumInputs(); i++) {
					if (calledFrom(d.getInput(i), seen, from) == null) return null;
				}
				return from;
			}
			case PcodeOp.CALL -> {
				Function f = callee(d);
				if (f == null) return null;
				if (!from.contains(f)) from.add(f);
				return from;
			}
			default -> {
				return null;
			}
		}
	}

	/** The decompiler's type for h, except that an integer used as an address is a pointer. */
	private Evidence typed(HighVariable h) {
		DataType t = h.getDataType();
		if (h.getSize() == ptrSize && Types.strip(t) instanceof AbstractIntegerDataType &&
			!Types.isNamed(t) && addressUse.computeIfAbsent(h, FunctionFacts::usedAsAddress)) {
			return new Evidence(Types.voidPointer(ptrSize, dtm), 0.62, "used as address");
		}
		return new Evidence(t, Types.rank(t), "");
	}

	/**
	 * The same for one value: the decompiler often keeps unrelated values in one variable, and what
	 * is done with another one says nothing about this one.
	 */
	private Evidence typed(HighVariable h, Varnode v) {
		DataType t = h.getDataType();
		if (h.getSize() == ptrSize && Types.strip(t) instanceof AbstractIntegerDataType &&
			!Types.isNamed(t)) {
			PcodeOp d = v.getDef();
			for (int i = 0; i < 8 && d != null &&
				(d.getOpcode() == PcodeOp.COPY || d.getOpcode() == PcodeOp.CAST); i++) {
				v = d.getInput(0);
				d = v.getDef();
			}
			if (valueUsedAsAddress(v, Collections.newSetFromMap(new IdentityHashMap<>()))) {
				return new Evidence(Types.voidPointer(ptrSize, dtm), 0.62, "used as address");
			}
		}
		return new Evidence(t, Types.rank(t), "");
	}

	private static boolean valueUsedAsAddress(Varnode v, Set<Varnode> seen) {
		if (!seen.add(v)) return false;
		if (usedAsAddress(List.of(v))) return true;
		for (Iterator<PcodeOp> it = v.getDescendants(); it.hasNext();) {
			PcodeOp u = it.next();
			int op = u.getOpcode();
			if ((op == PcodeOp.COPY || op == PcodeOp.CAST || op == PcodeOp.MULTIEQUAL ||
				op == PcodeOp.INDIRECT) && valueUsedAsAddress(u.getOutput(), seen)) return true;
		}
		return false;
	}

	private static boolean usedAsAddress(HighVariable h) {
		return usedAsAddress(Arrays.asList(h.getInstances()));
	}

	/** *(T *)h or *(T *)(h + small constant). */
	private static boolean usedAsAddress(List<Varnode> values) {
		for (Varnode v : values) {
			for (Iterator<PcodeOp> it = v.getDescendants(); it.hasNext();) {
				PcodeOp u = it.next();
				if (dereferenced(u, v)) return true;
				if (u.getOpcode() != PcodeOp.INT_ADD) continue;
				Varnode o = u.getInput(0) == v ? u.getInput(1) : u.getInput(0);
				if (!o.isConstant()) continue;
				long c = new Scalar(o.getSize() * 8, o.getOffset()).getSignedValue();
				if (c > -0x8000 && c < 0x10000 && dereferenced(u.getOutput())) return true;
			}
		}
		return false;
	}

	private static boolean dereferenced(Varnode v) {
		for (Iterator<PcodeOp> it = v.getDescendants(); it.hasNext();) {
			if (dereferenced(it.next(), v)) return true;
		}
		return false;
	}

	private static boolean dereferenced(PcodeOp u, Varnode v) {
		if (u.getOpcode() == PcodeOp.LOAD) return true;
		if (u.getOpcode() == PcodeOp.STORE) return u.getInput(1) == v;
		return u.getOpcode() == PcodeOp.CAST && dereferenced(u.getOutput());
	}

	/** 0xffffff00 in the given size: everything but the low byte. */
	private static long upperMask(int size) {
		return (size >= 8 ? -1L : (1L << size * 8) - 1) & ~0xffL;
	}

	private static final int FORWARD = -1;

	/**
	 * How many low bytes of v are really looked at; {@link #FORWARD} if it is only returned again,
	 * 0 if not at all.
	 */
	private static int consumed(Varnode v, int depth) {
		int max = 0;
		boolean forward = false;
		for (Iterator<PcodeOp> it = v.getDescendants(); it.hasNext() && max < v.getSize();) {
			PcodeOp u = it.next();
			int n = v.getSize();
			switch (u.getOpcode()) {
				case PcodeOp.RETURN:
					n = FORWARD;
					break;
				case PcodeOp.SUBPIECE:
					if (u.getInput(1).getOffset() == 0) n = u.getOutput().getSize();
					else if (leftover(u.getOutput())) n = 0;
					break;
				case PcodeOp.INT_RIGHT:
				case PcodeOp.INT_SRIGHT:
					if (shiftedLeftover(u)) n = 0;
					break;
				case PcodeOp.INT_AND:
					if (u.getInput(1).isConstant()) {
						long m = u.getInput(1).getOffset();
						n = m == upperMask(v.getSize()) ? 0 : m >>> 8 == 0 ? 1 : m >>> 16 == 0 ? 2 : m >>> 32 == 0 ? 4 : n;
					}
					break;
				case PcodeOp.COPY:
				case PcodeOp.CAST:
				case PcodeOp.MULTIEQUAL:
				case PcodeOp.INDIRECT:
					if (depth < 5) n = consumed(u.getOutput(), depth + 1);
					break;
				default:
					break;
			}
			if (n == FORWARD) forward = true;
			else max = Math.max(max, Math.min(n, v.getSize()));
		}
		return max == 0 && forward ? FORWARD : max;
	}

	/** Upper register bytes that are only glued to another low part: nobody asked for them. */
	private static boolean leftover(Varnode v) {
		for (Iterator<PcodeOp> it = v.getDescendants(); it.hasNext();) {
			PcodeOp u = it.next();
			if (u.getOpcode() == PcodeOp.PIECE && u.getInput(0) == v) continue;
			if ((u.getOpcode() == PcodeOp.COPY || u.getOpcode() == PcodeOp.CAST) &&
				leftover(u.getOutput())) continue;
			return false;
		}
		return true;
	}

	/** CONCAT31((int3)(v >> 8), low): the other way to write the same. */
	private static boolean shiftedLeftover(PcodeOp shift) {
		Varnode by = shift.getInput(1);
		if (!by.isConstant() || by.getOffset() < 8 || by.getOffset() % 8 != 0) return false;
		for (Iterator<PcodeOp> it = shift.getOutput().getDescendants(); it.hasNext();) {
			PcodeOp u = it.next();
			if (u.getOpcode() != PcodeOp.SUBPIECE || u.getInput(1).getOffset() != 0 ||
				!leftover(u.getOutput())) return false;
		}
		return true;
	}

	/** The register results are returned in; the usual conventions pass no argument in it. */
	private boolean isResultRegister(VariableStorage s) {
		if (returnStorage == null || !returnStorage.isRegisterStorage()) return false;
		Register r = s.getRegister(), result = returnStorage.getRegister();
		if (r == null || result == null || !r.getBaseRegister().equals(result.getBaseRegister())) {
			return false;
		}
		for (FunctionFacts.Param p : params) {
			if (p.storage != null && p.storage.intersects(s)) return false;
		}
		return true;
	}

	/**
	 * "mov al,1; ret" returns one byte, but the decompiler shows the whole register, with whatever
	 * was in its upper part before. That is no input of the function.
	 */
	private static boolean onlyLeftover(HighVariable h) {
		Set<Varnode> seen = Collections.newSetFromMap(new IdentityHashMap<>());
		for (Varnode v : h.getInstances()) {
			if (v.isInput() && !unread(v, seen)) return false;
		}
		return true;
	}

	/** Nothing but the upper bytes of v is used, and those only next to a new low part. */
	private static boolean unread(Varnode v, Set<Varnode> seen) {
		if (!seen.add(v)) return true;
		for (Iterator<PcodeOp> it = v.getDescendants(); it.hasNext();) {
			PcodeOp u = it.next();
			switch (u.getOpcode()) {
				case PcodeOp.COPY:
				case PcodeOp.CAST:
				case PcodeOp.INDIRECT:
				case PcodeOp.MULTIEQUAL:
					if (!unread(u.getOutput(), seen)) return false;
					break;
				case PcodeOp.SUBPIECE:
					if (u.getInput(1).getOffset() == 0 || !leftover(u.getOutput())) return false;
					break;
				case PcodeOp.INT_RIGHT:
				case PcodeOp.INT_SRIGHT:
					if (!shiftedLeftover(u)) return false;
					break;
				case PcodeOp.INT_AND:                  // x & 0xffffff00
					if (!u.getInput(1).isConstant() ||
						u.getInput(1).getOffset() != upperMask(v.getSize())) return false;
					break;
				default:
					return false;
			}
		}
		return true;
	}

	private Function callee(PcodeOp op) {
		Function f = program.getFunctionManager().getFunctionAt(op.getInput(0).getAddress());
		if (f != null && f.isThunk()) {
			Function t = f.getThunkedFunction(true);
			if (t != null) return t;
		}
		return f;
	}

	private void call(PcodeOpAST op) {
		Function f = callee(op);
		if (f == null) return;
		Address callee = f.getEntryPoint();
		callees.add(callee);
		// A call that never returns is a panic or abort: callers pass whatever the registers hold (Go's
		// runtime.panicBounds), so the arguments tell nothing about either side.
		boolean junk = f.hasNoReturn();
		for (int i = 1; i < op.getNumInputs(); i++) {
			if (!junk) value(op.getInput(i), Key.param(callee, i - 1), "passed");
			DataType at = DelphiRuntime.mayHaveStrings(program) ? addressType(op.getInput(i)) : null;
			if (at instanceof TypeDef) texts.put(Key.param(callee, i - 1), at);
		}
		Varnode out = op.getOutput();
		if (out != null) {
			int n = consumed(out, 0);
			if (n == FORWARD) forwarded.add(callee);
			else if (n > 0) usedReturns.merge(callee, n, Math::max);
			value(out, Key.ret(callee), "result used");
		}
	}

	/**
	 * Go's ABI0 on 386 passes arguments and results on the stack: the callee stores its results after its
	 * arguments, and the caller reads them back from its own frame after the call. The decompiler only knows a
	 * return in EAX, so the stores look like writes to the caller's frame and the reads like in_stack_ values.
	 * Both are linked here to the callee's result slot, Key.result(callee, offset above its return address).
	 */
	private void stackResults(List<PcodeOpAST> ops) {
		// stores: what this function returns
		for (PcodeOpAST op : ops) {
			Varnode out = op.getOutput();
			if (out == null || !out.getAddress().isStackAddress() || op.getOpcode() == PcodeOp.INDIRECT) continue;
			long off = out.getAddress().getOffset();
			if (off <= 0 || off >= 0x10000 || !whole(out)) continue;
			stackResults.merge((int) off, out.getSize(), Math::max);
			Varnode val = op.getOpcode() == PcodeOp.COPY ? op.getInput(0) : out;
			value(val, Key.result(entry, (int) off), "returned");
		}
		// reads: results of the call before them
		ghidra.app.cmd.function.CallDepthChangeInfo depth = null;
		for (Iterator<HighSymbol> it = hf.getLocalSymbolMap().getSymbols(); it.hasNext();) {
			HighSymbol s = it.next();
			if (!s.getName().startsWith("in_stack_") || s.getHighVariable() == null) continue;
			VariableStorage st = s.getStorage();
			if (st == null || !st.isStackStorage() || st.getStackOffset() >= 0) continue;
			Set<Key> linked = new HashSet<>();
			for (Varnode v : s.getHighVariable().getInstances()) {
				for (Iterator<PcodeOp> uses = v.getDescendants(); uses.hasNext();) {
					PcodeOp use = uses.next();
					// Go's stack check loops back to the entry: the slot comes in through a MULTIEQUAL there
					if (use.getOpcode() == PcodeOp.MULTIEQUAL || use.getOpcode() == PcodeOp.INDIRECT) continue;
					PcodeOp call = callBefore(use);
					if (call == null) continue;
					Function callee = callee((PcodeOpAST) call);
					if (callee == null || callee.hasNoReturn()) continue;
					if (depth == null) {
						try {
							depth = new ghidra.app.cmd.function.CallDepthChangeInfo(hf.getFunction(), ghidra.util.task.TaskMonitor.DUMMY);
						}
						catch (Exception e) {
							return;
						}
					}
					int d = depth.getDepth(call.getSeqnum().getTarget());
					if (d == Function.UNKNOWN_STACK_DEPTH_CHANGE || d == Function.INVALID_STACK_DEPTH_CHANGE || d >= 0) continue;
					int rel = st.getStackOffset() - d + ptrSize;    // where the callee sees it
					if (rel <= 0) continue;
					Key k = Key.result(callee.getEntryPoint(), rel);
					if (!linked.add(k)) continue;
					resultReads.merge(k, s.getSize(), Math::max);
					value(v, k, "result used");
					resultLinks.add(st.getStackOffset() + " " + k);
					// one result per slot; a slot read after different calls says nothing on its own
					if (linked.size() == 1) {
						resultOf.put(s.getName(), k);
						if (!Types.isOpen(s.getDataType())) resultGuess.put(k, s.getDataType());
					}
					else {
						resultOf.remove(s.getName());
						resultGuess.remove(k);
					}
				}
			}
		}
	}

	/** The direct call last before use in its block; null if there is none or an indirect call is later. */
	private static PcodeOp callBefore(PcodeOp use) {
		PcodeBlockBasic b = use.getParent();
		if (b == null) return null;
		PcodeOp last = null;
		for (Iterator<PcodeOp> ops = b.getIterator(); ops.hasNext();) {
			PcodeOp o = ops.next();
			if (o == use) return last;
			if (o.getOpcode() == PcodeOp.CALL) last = o;
			else if (o.getOpcode() == PcodeOp.CALLIND) last = null;
		}
		return null;
	}

	private void deref(Varnode ptr, Varnode val) {
		if (ptr == null || val == null || !whole(ptr) || !open(ptr.getHigh())) return;
		Group p = group(ptr.getHigh());
		if (!p.pointer || val.isConstant()) return;
		if (whole(val) && open(val.getHigh())) p.pointees.add(group(val.getHigh()));
	}

	private void offset(PcodeOpAST op) {
		Varnode base = op.getInput(0), idx = op.getInput(1), out = op.getOutput();
		if (!idx.isConstant() || idx.getOffset() == 0 || !whole(base) || !open(base.getHigh())) {
			return;
		}
		if (out.getHigh() == base.getHigh()) return;      // p = p + 1: walking an array
		group(base.getHigh()).offsets.add(idx.getOffset());
	}

	private void global(Varnode v) {
		if (!v.isAddress() || !(v.getHigh() instanceof HighGlobal h) || !whole(v) ||
			!seenGlobal.add(h)) return;
		Address a = v.getAddress();
		if (program.getListing().getDefinedDataAt(a) instanceof Data d &&
			!Types.isOpen(d.getDataType())) return;
		Key k = Key.global(a);
		globals.merge(a, v.getSize(), Math::max);
		if (open(h)) {
			group(h).links.add(k);
		}
		else {
			Evidence e = typed(h);
			share(k, e.type(), 0.95 * e.strength(), "global use");
		}
	}

	// ------------------------------------------------------------------ prototype and symbols
	private int registerClass(VariableStorage s) {
		if (s == null || !s.isRegisterStorage()) return 0;
		Register r = s.getRegister();
		if (r == null) return 0;
		if (r.isVectorRegister() || r.getBaseRegister().isVectorRegister()) return 1;
		// soft-float and x87 conventions pass floats elsewhere; only claim what x86-64/ARM64 fix
		String proc = program.getLanguage().getProcessor().toString();
		return ptrSize == 8 && (proc.equals("x86") || proc.equals("AARCH64")) ? -1 : 0;
	}

	/** float/double for a scalar the calling convention passes in a vector register. */
	private static DataType floatFor(VariableStorage s, int size) {
		if (size != 4 && size != 8 || s == null || !s.isRegisterStorage()) return null;
		Register r = s.getRegister();
		if (r == null || !r.isVectorRegister() && !r.getBaseRegister().isVectorRegister()) {
			return null;
		}
		return size == 4 ? FloatDataType.dataType : DoubleDataType.dataType;
	}

	/** EDX:EAX. Floating point results are returned in ST0, so this is a 64-bit integer. */
	private boolean isRegisterPair(VariableStorage s) {
		return ptrSize == 4 && s != null && s.isValid() && s.getVarnodeCount() == 2 &&
			s.getRegisters() != null && s.getRegisters().size() == 2 &&
			program.getLanguage().getProcessor().toString().equals("x86") &&
			s.getRegisters().stream().allMatch(r -> r.getName().equals("EAX") ||
				r.getName().equals("EDX"));
	}

	private Boolean reserves;

	private boolean reservesSpace() {
		if (reserves == null) reserves = Prologue.onlyReservesSpace(hf.getFunction());
		return reserves;
	}

	private static boolean isEcx(VariableStorage s) {
		return s != null && s.isRegisterStorage() && s.getRegister() != null && s.getRegister().getName().equals("ECX");
	}

	private static boolean passedOn(HighVariable h) {
		if (h == null) return false;
		for (Varnode v : h.getInstances()) {
			for (Iterator<PcodeOp> it = v.getDescendants(); v.isInput() && it.hasNext();) {
				int op = it.next().getOpcode();
				if (op == PcodeOp.CALL || op == PcodeOp.CALLIND) return true;
			}
		}
		return false;
	}

	/** A register read only to be passed to calls that never return: whatever it holds, the caller does not take it. */
	private boolean onlyToNoReturn(HighVariable h) {
		if (h == null) return false;
		boolean any = false;
		for (Varnode v : h.getInstances()) {
			for (Iterator<PcodeOp> it = v.getDescendants(); it.hasNext();) {
				PcodeOp u = it.next();
				if (u.getOpcode() != PcodeOp.CALL || u.getInput(0) == v) return false;
				Function f = program.getFunctionManager().getFunctionAt(u.getInput(0).getAddress());
				if (f != null && f.isThunk()) f = f.getThunkedFunction(true);
				if (f == null || !f.hasNoReturn()) return false;
				any = true;
			}
		}
		return any;
	}

	private static Varnode incoming(HighVariable h) {
		for (Varnode v : h.getInstances()) if (v.isInput()) return v;
		return h.getRepresentative();
	}

	/**
	 * A parameter pushed as 4 bytes of which only the low one or two are ever read: char, bool or
	 * short. Anything else is not narrowed.
	 */
	private void narrow(Param p, HighVariable h) {
		if (ptrSize != 4 || p.size != 4 || h == null || h.getSize() != 4 || !p.storage.isStackStorage() ||
			program.getLanguage().isBigEndian() || Types.isNamed(p.type) ||
			!Types.isUndefined(p.type) && !Types.isPlainNumber(p.type, 4)) return;
		int used = 0;
		for (Varnode v : h.getInstances()) {
			if (!v.isInput()) continue;
			for (Iterator<PcodeOp> it = v.getDescendants(); it.hasNext();) {
				PcodeOp u = it.next();                 // a test of flags says nothing about the width
				if (u.getOpcode() == PcodeOp.INT_AND && !(u.getInput(1).isConstant() &&
					(u.getInput(1).getOffset() == 0xff || u.getInput(1).getOffset() == 0xffff))) return;
			}
			int n = consumed(v, 0);
			if (n < 0) return;
			used = Math.max(used, n);
		}
		if (used != 1 && used != 2) return;
		try {
			p.storage = new VariableStorage(program, p.storage.getStackOffset(), used);
			p.size = used;
			p.type = Undefined.getUndefinedDataType(used);
		}
		catch (ghidra.util.exception.InvalidInputException e) {
			// stays as it is
		}
	}

	private void prototype(List<PcodeOpAST> ops) {
		FunctionPrototype proto = hf.getFunctionPrototype();
		model = proto.getModelName();
		varArgs = proto.isVarArg();
		returnType = proto.getReturnType();
		returnStorage = proto.getReturnStorage();
		LocalSymbolMap map = hf.getLocalSymbolMap();
		for (int i = 0; i < map.getNumParams(); i++) {
			HighSymbol s = map.getParamSymbol(i);
			Param p = new Param();
			p.index = i;
			p.name = s.getName();
			p.size = s.getSize();
			p.type = s.getDataType();
			p.storage = s.getStorage();
			p.registerClass = registerClass(p.storage);
			params.add(p);
			Key k = Key.param(entry, i);
			HighVariable h = s.getHighVariable();
			p.unused = h == null || Arrays.stream(h.getInstances()).noneMatch(v -> v.getDescendants().hasNext());
			p.phantom = isEcx(p.storage) && !passedOn(h) && reservesSpace();
			if (hf.getFunction().getSignatureSource() == ghidra.program.model.symbol.SourceType.DEFAULT) narrow(p, h);
			if (!Types.isOpen(p.type) && !(h != null && h.getSize() == p.size && untypedPointer(h))) {
				Evidence e = h != null && h.getSize() == p.size && !Types.isOpen(h.getDataType())
						? typed(h, incoming(h)) : new Evidence(p.type, Types.rank(p.type), "");
				share(k, e.type(), 0.97 * e.strength(), "own use");
				continue;
			}
			if (open(h) && h.getSize() == p.size) group(h).links.add(k);
			if (Types.isUndefinedPointer(p.type)) {
				share(k, Types.voidPointer(p.size, dtm), 0.5, "dereferenced");
			}
			DataType ft = floatFor(p.storage, p.size);
			if (ft != null) share(k, ft, 0.6, "float register");
		}
		if (returnType != null && !(returnType instanceof VoidDataType)) {
			Key r = Key.ret(entry);
			if (!Types.isOpen(returnType)) {
				share(r, returnType, 0.97 * Types.rank(returnType), "own return");
			}
			else {
				DataType ft = floatFor(returnStorage, returnType.getLength());
				if (ft != null) share(r, ft, 0.6, "float register");
				else returnsPair = isRegisterPair(returnStorage) && returnType.getLength() == 8;
			}
		}
		boolean any = false;
		returnsOnlyConstants = returnsOnlyFlags = returnsFlagsOrCalls = returns32 = true;
		for (PcodeOpAST op : ops) {
			if (op.getOpcode() != PcodeOp.RETURN || op.getNumInputs() < 2) continue;
			any = true;
			returned(op.getInput(1), 0);
		}
		if (returnsPair) {
			for (Group g : groups) {
				returnsPair &= !g.links.contains(Key.ret(entry)) || g.links.stream().noneMatch(
					k -> k.kind() == Key.Kind.PARAM && k.addr().equals(entry));
			}
		}
		if (any && ResultWidth.onlyLowByte(hf.getFunction(), returnStorage)) returnsLowByte = true;
		if (!any) returnsOnlyConstants = returnsOnlyFlags = returns32 = false;
	}

	/** Looks at every value that can be returned, to tell how wide the result really is. */
	private void returned(Varnode v, int depth) {
		if (v.isConstant()) {
			long c = v.getOffset();
			returnsNumber |= c != 0 && v.getSize() == ptrSize && addressType(v) == null;
			returns32 &= c >>> 32 == 0;
			returnsOnlyFlags &= (c & 0xff) <= 1;
			returnsFlagsOrCalls &= (c & 0xff) <= 1;
			return;
		}
		PcodeOp d = v.getDef();
		int op = d == null || depth > 6 ? -1 : d.getOpcode();
		switch (op) {
			case PcodeOp.COPY:
			case PcodeOp.CAST:
				returned(d.getInput(0), depth + 1);
				return;
			case PcodeOp.MULTIEQUAL:
				for (Varnode in : d.getInputs()) returned(in, depth + 1);
				return;
			case PcodeOp.INT_ZEXT:
				returnsOnlyConstants = false;
				returns32 &= d.getInput(0).getSize() <= 4;
				low(d.getInput(0), depth);
				return;
			case PcodeOp.PIECE:                    // CONCAT71(whatever was there, result)
				returnsOnlyConstants = false;
				if (d.getInput(1).getSize() == 1) returnsLowByte = true;
				else returns32 = false;
				low(d.getInput(1), depth);
				return;
			case PcodeOp.INT_AND:                  // x & 0xffffffffffffff00: false
				returnsOnlyConstants = false;
				Varnode m = d.getInput(1);
				if (m.isConstant() && m.getOffset() == upperMask(v.getSize())) {
					returnsLowByte = true;
					return;
				}
				break;
			default:
				break;
		}
		returnsOnlyConstants = false;
		returns32 &= v.getSize() <= 4;
		DataType t = v.getHigh() == null ? null : v.getHigh().getDataType();
		boolean flag = v.getSize() == 1 && t instanceof BooleanDataType;
		returnsOnlyFlags &= flag;
		returnsFlagsOrCalls &= flag || op == PcodeOp.CALL;
	}

	/** The meaningful low part of a returned register; only used if its size turns out right. */
	private void low(Varnode v, int depth) {
		if (v.isConstant()) {
			returnsOnlyFlags &= (v.getOffset() & 0xff) <= 1;
			returnsFlagsOrCalls &= (v.getOffset() & 0xff) <= 1;
			return;
		}
		value(v, Key.ret(entry), "returned");
		returned(v, depth + 1);
	}

	private void symbols(List<PcodeOpAST> ops, boolean keep) {
		Map<Long, Local> stack = new HashMap<>();
		for (Iterator<HighSymbol> it = hf.getLocalSymbolMap().getSymbols(); it.hasNext();) {
			HighSymbol s = it.next();
			VariableStorage st = s.getStorage();
			if (s.isParameter() || s.isGlobal()) continue;
			if (s.getName().startsWith("in_") && s.getHighVariable() != null &&
				st.isRegisterStorage() && !s.getName().endsWith("S_OFFSET") &&
				!(isResultRegister(st) && onlyLeftover(s.getHighVariable())) &&
				!s.getName().equals("in_XCR0") && !Vectors.onlyOverwritten(program, s.getHighVariable()) &&
				!(isEcx(st) && !passedOn(s.getHighVariable()) && reservesSpace()) &&
				!onlyToNoReturn(s.getHighVariable())) {
				inconsistent = true;
			}
			if (ThreadBlock.isPointerToIt(s, ptrSize) && !s.isTypeLocked()) {
				usesThreadBlock = true;
				if (keep) threadBlock.add(s);
			}
			if (keep && st.isStackStorage()) frame.add(s);
			if (!Types.isOpen(s.getDataType())) {
				if (keep && !s.isTypeLocked() && Types.isVague(s.getDataType(), ptrSize)) {
					Local v = new Local();
					v.name = s.getName();
					v.type = s.getDataType();
					v.symbol = s;
					v.high = s.getHighVariable();
					vague.add(v);
				}
				continue;
			}
			Local l = new Local();
			l.name = s.getName();
			l.type = s.getDataType();
			HighVariable h = s.getHighVariable();
			if (keep) {
				l.symbol = s;
				l.high = h;
				l.vector = Vectors.type(program, h);
				l.overwritten = l.vector != null && Vectors.onlyOverwritten(program, h);
			}
			if (open(h) && h.getSize() == s.getSize()) l.group = group(h);
			locals.add(l);
			if (st.isStackStorage()) stack.put((long) st.getStackOffset(), l);
		}
		if (stack.isEmpty()) return;
		for (PcodeOpAST op : ops) {                // &local is PTRSUB(stack pointer, offset)
			if (op.getOpcode() != PcodeOp.PTRSUB || !op.getInput(1).isConstant()) continue;
			Varnode sp = op.getInput(0);
			if (!sp.isRegister() || !sp.isInput()) continue;
			long off = new Scalar(sp.getSize() * 8, op.getInput(1).getOffset()).getSignedValue();
			Local l = stack.get(off);
			if (l != null) address(l, op.getOutput(), 0);
		}
	}

	private void address(Local l, Varnode ptr, int depth) {
		if (ptr == null || depth > 3) return;
		if (whole(ptr) && open(ptr.getHigh())) l.addressIn.add(group(ptr.getHigh()));
		for (Iterator<PcodeOp> it = ptr.getDescendants(); it.hasNext();) {
			PcodeOp u = it.next();
			if (u.getOpcode() == PcodeOp.COPY || u.getOpcode() == PcodeOp.CAST) {
				address(l, u.getOutput(), depth + 1);
			}
			else if (u.getOpcode() == PcodeOp.CALL) {
				Function f = callee(u);
				if (f == null) continue;
				for (int i = 1; i < u.getNumInputs(); i++) {
					if (u.getInput(i) == ptr) l.addressTo.add(Key.param(f.getEntryPoint(), i - 1));
				}
			}
		}
	}
}
