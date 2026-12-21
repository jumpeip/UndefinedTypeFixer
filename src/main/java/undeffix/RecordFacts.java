package undeffix;

import java.util.*;

import ghidra.program.model.address.Address;
import ghidra.program.model.data.*;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.*;
import ghidra.program.model.scalar.Scalar;

/**
 * Which offsets one function accesses through which pointers. Works on single assignments instead of
 * the decompiler's merged variables, because one variable often holds an object first and
 * something read out of it later.
 */
final class RecordFacts {

	/** One pointer value: where it came from, where it goes, and what is accessed through it. */
	static final class Root {
		final List<Access> accesses = new ArrayList<>(2);
		final Set<Key> links = new LinkedHashSet<>(2);
		/** Values merged into this one at a join; they need not be the same kind of object. */
		final Set<Root> joined = new LinkedHashSet<>(0);
		boolean indexed;                           // accessed at a variable offset
		boolean called;                            // it is the address of code
		DataType known;                            // structure the program already has for it
		Structure placeholder;                     // or its name only, from a mangled symbol
		/** Virtual function tables stored into it, by offset. */
		final Map<Integer, Set<Address>> vftables = new HashMap<>(0);
		/** The same in program order, at fixed offsets. */
		final List<Store> stores = new ArrayList<>(0);
		/** Tables stored where a virtual base offset says. */
		final Set<Address> loose = new LinkedHashSet<>(0);
		/** First call that gets this object as its first argument. */
		Address firstCall;
		Address firstCallee;
		/** Address of a member (offset) handed to a parameter. */
		final Map<Integer, Set<Key>> members = new HashMap<>(0);
		/** Constants a member is compared with or set to. */
		final Map<Integer, Set<Long>> constants = new HashMap<>(0);
		/** Members subtracted from or compared with each other. */
		final Set<Pair> pairs = new HashSet<>(0);
		int fresh;                                 // the same, or any call f(constant)
		int allocated;                             // size asked from operator new
		Root from;                                 // loaded out of this object ...
		int fromOffset;                            // ... at this offset
		Set<HighVariable> highs;                   // only when variables are tracked

		boolean useless() {
			return accesses.isEmpty() && links.isEmpty() && joined.isEmpty() && !called &&
				members.isEmpty();
		}
	}

	record Store(int offset, Address table, Address at) {
	}

	record Pair(int a, int b, boolean subtracted) {
	}

	record Access(int offset, int size, DataType type, double strength,
			FunctionFacts.Group group, Root value) {
	}

	private record Ref(Root root, int offset) {
	}

	interface Grouper {
		/** Group of a value the decompiler left undefined, or null. */
		FunctionFacts.Group of(Varnode v);
	}

	private static final int MAX_OFFSET = 0x4000;
	private static final Ref NONE = new Ref(null, 0);

	private final Program program;
	private final Address entry;
	private final int ptrSize;
	private final Grouper grouper;
	private final boolean track;
	private final Map<Varnode, Ref> memo = new IdentityHashMap<>();
	private final Map<Integer, Root> params = new HashMap<>();
	private final Map<Address, Root> globals = new HashMap<>();
	private final List<Root> roots = new ArrayList<>();

	static List<Root> extract(Program program, Address entry, List<PcodeOpAST> ops,
			Grouper grouper, boolean track) {
		RecordFacts r = new RecordFacts(program, entry, grouper, track);
		for (PcodeOpAST op : ops) r.visit(op);
		r.roots.removeIf(Root::useless);
		return r.roots;
	}

	private RecordFacts(Program program, Address entry, Grouper grouper, boolean track) {
		this.track = track;
		this.program = program;
		this.entry = entry;
		this.grouper = grouper;
		this.ptrSize = program.getDefaultPointerSize();
	}

	// ------------------------------------------------------------------ where a pointer comes from
	private Root root(Varnode v) {
		Root r = new Root();
		DataType t = v.getHigh() == null ? null : v.getHigh().getDataType();
		r.known = known(t);
		r.placeholder = placeholder(t);
		roots.add(r);
		return r;
	}

	/** Structure behind a pointer type, unless it is an empty placeholder. */
	static DataType known(DataType t) {
		if (Types.isHandlerRecord(t)) return null;
		if (!(Types.strip(t) instanceof Pointer p)) return null;
		DataType s = Types.strip(p.getDataType());
		return s instanceof Composite c && !c.isNotYetDefined() && c.getLength() > 1 ? s : null;
	}

	/** Empty structure standing for a class known by name only. */
	static Structure placeholder(DataType t) {
		if (!(Types.strip(t) instanceof Pointer p)) return null;
		return Types.strip(p.getDataType()) instanceof Structure s &&
			(s.isNotYetDefined() || s.getLength() <= 1) ? s : null;
	}

	private Ref resolve(Varnode v, int depth) {
		if (v == null || v.getSize() != ptrSize || v.isConstant()) return NONE;
		Ref r = memo.get(v);
		if (r != null) return r;
		if (depth > 200) return NONE;
		r = source(v, depth);
		memo.put(v, r);
		if (track && r.root != null && r.offset == 0 && v.getHigh() != null) {
			if (r.root.highs == null) {
				r.root.highs = Collections.newSetFromMap(new IdentityHashMap<>());
			}
			r.root.highs.add(v.getHigh());
		}
		return r;
	}

	private Ref source(Varnode v, int depth) {
		PcodeOp d = v.getDef();
		boolean global = v.isAddress();
		if (global && (d == null || d.getOpcode() != PcodeOp.COPY)) {
			return new Ref(globals.computeIfAbsent(v.getAddress(), a -> {
				Root r = root(v);
				r.links.add(Key.global(a));
				return r;
			}), 0);
		}
		if (d == null) {
			if (!v.isInput() || !(v.getHigh() instanceof HighParam p) || p.getSize() != ptrSize) {
				return NONE;
			}
			return new Ref(params.computeIfAbsent(p.getSlot(), s -> {
				Root r = root(v);
				r.links.add(Key.param(entry, s));
				return r;
			}), 0);
		}
		switch (d.getOpcode()) {
			case PcodeOp.COPY: {
				Ref r = resolve(d.getInput(0), depth + 1);
				if (global && r.root != null && r.offset == 0) {
					r.root.links.add(Key.global(v.getAddress()));
				}
				return r;
			}
			case PcodeOp.CAST:
			case PcodeOp.INDIRECT:
				return resolve(d.getInput(0), depth + 1);
			case PcodeOp.INT_ADD:
			case PcodeOp.PTRSUB:
				return shifted(d.getInput(0), d.getInput(1), 1, depth);
			case PcodeOp.PTRADD:
				return shifted(d.getInput(0), d.getInput(1), (int) d.getInput(2).getOffset(), depth);
			case PcodeOp.LOAD: {
				Root r = root(v);
				Ref o = resolve(d.getInput(1), depth + 1);
				r.from = o.root;
				r.fromOffset = o.offset;
				return new Ref(r, 0);
			}
			case PcodeOp.CALL: {
				Root r = root(v);
				Function f = callee(d);
				if (f != null) {
					r.links.add(Key.ret(f.getEntryPoint()));
					if (d.getNumInputs() > 1 && d.getInput(1).isConstant()) {
						long n = d.getInput(1).getOffset();
						if (n > 0 && n <= MAX_OFFSET) {
							r.fresh = (int) n;
							if (allocates(f)) r.allocated = (int) n;
						}
					}
				}
				return new Ref(r, 0);
			}
			case PcodeOp.MULTIEQUAL: {
				Root r = root(v);
				Ref self = new Ref(r, 0);
				memo.put(v, self);                 // loops lead back here
				for (Varnode in : d.getInputs()) {
					Ref i = resolve(in, depth + 1);
					if (i.root != null && i.root != r && i.offset == 0) r.joined.add(i.root);
				}
				return self;
			}
			default:
				return NONE;
		}
	}

	private Ref shifted(Varnode base, Varnode index, int scale, int depth) {
		Ref b = resolve(base, depth + 1);
		if (b.root == null) return NONE;
		if (!index.isConstant()) {
			b.root.indexed = true;
			return NONE;
		}
		long off = b.offset +
			new Scalar(index.getSize() * 8, index.getOffset()).getSignedValue() * scale;
		return Math.abs(off) > MAX_OFFSET ? NONE : new Ref(b.root, (int) off);
	}

	// ------------------------------------------------------------------ where it goes
	private Function callee(PcodeOp op) {
		Function f = program.getFunctionManager().getFunctionAt(op.getInput(0).getAddress());
		if (f != null && f.isThunk() && f.getThunkedFunction(true) != null) {
			return f.getThunkedFunction(true);
		}
		return f;
	}

	private static boolean allocates(Function f) {
		String n = f.getName();
		return n.startsWith("operator_new") || n.startsWith("operator.new") || n.equals("malloc") || n.equals("_malloc_base");
	}

	private void link(Varnode v, Key k) {
		Ref r = resolve(v, 0);
		if (r.root == null) return;
		if (r.offset == 0) r.root.links.add(k);
		else r.root.members.computeIfAbsent(r.offset, o -> new LinkedHashSet<>()).add(k);
	}

	/** Value read from a member: where it was read. */
	private Root member(Varnode v) {
		Ref r = resolve(v, 0);
		return r.root != null && r.offset == 0 && r.root.from != null ? r.root : null;
	}

	private void relate(Varnode a, Varnode b, boolean subtracted) {
		Root x = member(a), y = member(b);
		if (x != null && y != null) {
			if (x.from == y.from) x.from.pairs.add(new Pair(x.fromOffset, y.fromOffset, subtracted));
		}
		else if (x != null && b.isConstant()) constant(x.from, x.fromOffset, b);
		else if (y != null && a.isConstant()) constant(y.from, y.fromOffset, a);
	}

	private static void constant(Root r, int offset, Varnode c) {
		r.constants.computeIfAbsent(offset, o -> new HashSet<>()).add(c.getOffset());
	}

	/** Address that v is, if it is a fixed one. */
	private Address fixed(Varnode v) {
		for (int i = 0; i < 8 && v != null; i++) {
			if (v.isConstant()) return address(v.getOffset());
			PcodeOp d = v.getDef();
			if (d == null) return null;
			if (d.getOpcode() == PcodeOp.PTRSUB) {
				return d.getInput(0).isConstant() && d.getInput(0).getOffset() == 0
						? address(d.getInput(1).getOffset()) : null;
			}
			if (d.getOpcode() != PcodeOp.COPY && d.getOpcode() != PcodeOp.CAST) return null;
			v = d.getInput(0);
		}
		return null;
	}

	private Address address(long offset) {
		try {
			return program.getAddressFactory().getDefaultAddressSpace().getAddress(offset, true);
		}
		catch (ghidra.program.model.address.AddressOutOfBoundsException e) {
			return null;
		}
	}

	private void visit(PcodeOpAST op) {
		Varnode out = op.getOutput();
		if (out != null && out.isAddress()) resolve(out, 0);
		switch (op.getOpcode()) {
			case PcodeOp.LOAD:
				access(op.getInput(1), out);
				break;
			case PcodeOp.STORE:
				access(op.getInput(1), op.getInput(2));
				table(op);
				break;
			case PcodeOp.CALL: {
				Function f = callee(op);
				if (f == null) break;
				if (op.getNumInputs() > 1) {
					Ref o = resolve(op.getInput(1), 0);
					Address at = op.getSeqnum().getTarget();
					if (o.root != null && o.offset == 0 &&
						(o.root.firstCall == null || at.compareTo(o.root.firstCall) < 0)) {
						o.root.firstCall = at;
						o.root.firstCallee = f.getEntryPoint();
					}
				}
				for (int i = 1; i < op.getNumInputs(); i++) {
					link(op.getInput(i), Key.param(f.getEntryPoint(), i - 1));
				}
				break;
			}
			case PcodeOp.CALLIND: {
				Ref r = resolve(op.getInput(0), 0);
				if (r.root != null) r.root.called = true;
				break;
			}
			case PcodeOp.INT_SUB:
				relate(op.getInput(0), op.getInput(1), true);
				break;
			case PcodeOp.INT_EQUAL:
			case PcodeOp.INT_NOTEQUAL:
			case PcodeOp.INT_LESS:
			case PcodeOp.INT_LESSEQUAL:
				relate(op.getInput(0), op.getInput(1), false);
				break;
			case PcodeOp.RETURN:
				if (op.getNumInputs() > 1) link(op.getInput(1), Key.ret(entry));
				break;
			default:
				break;
		}
	}

	/** A constant address stored into an object: maybe its virtual function table. */
	private void table(PcodeOpAST op) {
		Address a = op.getInput(2).getSize() == ptrSize ? fixed(op.getInput(2)) : null;
		if (a == null || !program.getMemory().contains(a)) return;
		Varnode to = op.getInput(1);
		Ref r = resolve(to, 0);
		if (r.root != null) {
			r.root.stores.add(new Store(r.offset, a, op.getSeqnum().getTarget()));
			return;
		}
		// object + (offset read from a table)
		for (int i = 0; i < 8 && to.getDef() != null; i++) {
			PcodeOp d = to.getDef();
			int c = d.getOpcode();
			if (c == PcodeOp.CAST || c == PcodeOp.COPY) to = d.getInput(0);
			else if (c == PcodeOp.INT_ADD || c == PcodeOp.PTRADD) {
				for (int j = 0; j < 2; j++) {
					Ref o = resolve(d.getInput(j), 0);
					if (o.root != null && o.root.from == null) {
						o.root.loose.add(a);
						return;
					}
				}
				to = d.getInput(d.getInput(0).isConstant() ? 1 : 0);
			}
			else return;
		}
	}

	private void access(Varnode ptr, Varnode val) {
		Ref p = resolve(ptr, 0);
		if (p.root == null || val == null) return;
		if (val.getSize() == ptrSize && val.getDef() != null || val.isConstant()) {
			if (val.isConstant()) constant(p.root, p.offset, val);
			Address a = val.getSize() == ptrSize ? fixed(val) : null;
			if (a != null && program.getMemory().contains(a)) {
				p.root.vftables.computeIfAbsent(p.offset, o -> new LinkedHashSet<>()).add(a);
			}
		}
		Ref v = resolve(val, 0);
		DataType t = null;
		double strength = 0;
		FunctionFacts.Group g = null;
		HighVariable h = val.getHigh();
		if (val.isConstant()) {
			if (val.getOffset() != 0 && (val.getSize() == 2 || val.getSize() == 4)) {
				t = Types.intType(val.getSize(), val.getSize() == 4, program.getDataTypeManager());
				strength = 0.4;
			}
		}
		else if (h != null && h.getSize() == val.getSize()) {
			if (Types.isOpen(h.getDataType())) {
				g = grouper.of(val);
			}
			else {
				t = h.getDataType();
				strength = Types.rank(t);
			}
		}
		p.root.accesses.add(new Access(p.offset, val.getSize(), t, strength, g,
			v.root != null && v.offset == 0 ? v.root : null));
	}
}
