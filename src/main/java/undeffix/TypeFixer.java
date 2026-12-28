package undeffix;

import java.io.PrintWriter;
import java.util.*;

import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.app.decompiler.*;
import ghidra.app.decompiler.parallel.DecompilerCallback;
import ghidra.app.decompiler.parallel.ParallelDecompiler;
import ghidra.program.model.address.*;
import ghidra.program.model.data.*;
import ghidra.program.model.lang.CompilerSpec;
import ghidra.program.model.listing.*;
import ghidra.program.model.listing.Function.FunctionUpdateType;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.pcode.*;
import ghidra.program.model.symbol.*;
import ghidra.util.Msg;
import ghidra.util.exception.*;
import ghidra.util.task.TaskMonitor;

/**
 * Decompiles the program, works out types for everything left undefined and writes them back.
 * Signatures and globals are committed in rounds, because every committed type lets the
 * decompiler work out more on its own; local variables follow once the signatures are stable.
 */
public final class TypeFixer {

	public static final class Settings {
		public double minStrength = 0.30;
		public int maxRounds = 3;
		public int timeoutSecs = 60;
		public boolean signatures = true;
		public boolean userSignatures = true;
		public boolean voidReturns = true;
		public boolean locals = true;
		public boolean stackFrame = true;
		public boolean globals = true;
		public boolean structures = true;
		/** Also replace plain integers and vague pointers that other analyzers had set. */
		public boolean retypeAnalysis = false;
		/** Classes, their virtual function tables and methods, from RTTI. */
		public boolean classes = true;
		/** Bookmarks at constructors and destructors, comments where they were inlined. */
		public boolean annotate = true;
		/** std::string and std::vector, from the way their members are used. */
		public boolean stdTypes = true;
		/** FS and GS lead to the TEB in Windows programs. */
		public boolean threadBlock = true;
		/** Declared types for Delphi library functions that have a name. */
		public boolean delphi = true;
		public boolean integerFallback = false;
		public boolean dryRun = false;
	}

	public static final class Stats {
		public int functions, failed, inconsistent, rounds;
		public int params, returns, voids, locals, stack, globals, fallback;
		public int structures, structureUses, classes, methods, stdTypes;
		/** Library functions typed from their declaration, and parameters that were none. */
		public int library, phantoms;
		/** Jumps to an imported function that Ghidra had not made thunks. */
		public int stubs;
		/** Uses of the thread environment block. */
		public int threadBlock;
		/** Functions nobody had found, and wrong Function ID names replaced. */
		public int created, renamed;
		public int openParams, openReturns, openLocals, openGlobals;

		public int fixed() {
			return params + returns + voids + locals + stack + globals;
		}

		@Override
		public String toString() {
			return String.format(
				"%d functions, %d round(s); fixed %d parameters, %d returns (+%d void), " +
					"%d local variables, %d stack frame variables, %d globals%s; created %d " +
					"structures, %d classes with %d methods and %d std types, used by %d " +
					"parameters, returns and globals; still undefined: " +
					"%d parameters, %d returns, %d local variables, %d globals%s%s",
				functions, rounds, params, returns, voids, locals, stack, globals,
				fallback > 0 ? " (" + fallback + " by size only)" : "", structures,
				classes, methods, stdTypes, structureUses, openParams, openReturns,
				openLocals, openGlobals, (library > 0 ? "; typed " + library + " Delphi library functions" : "") + (phantoms > 0 ? "; removed " + phantoms + " parameters that are none" : "") + (threadBlock > 0 ? "; typed " + threadBlock + " pointers to the thread or process block" : "") + (stubs > 0 ? "; linked " + stubs + " import jumps to their library functions" : "") + (created > 0 ? "; found " + created + " missed functions" : "") +
					(renamed > 0 ? "; corrected " + renamed + " Function ID names" : "") + (failed > 0 ? "; " + failed + " did not decompile" : ""),
				inconsistent > 0 ? "; " + inconsistent + " skipped (unreliable parameters)" : "");
		}
	}

	public final Stats stats = new Stats();

	private final Program program;
	private final DataTypeManager dtm;
	private final Settings cfg;
	private final TaskMonitor monitor;
	private final PrintWriter report;
	private final Map<Address, FunctionFacts> facts = new TreeMap<>();
	/** Keys already counted, so later rounds that refine a type do not count twice. */
	private final Set<Key> counted = new HashSet<>();
	private final Set<Key> fellBack = new HashSet<>();

	public TypeFixer(Program program, Settings cfg, TaskMonitor monitor, PrintWriter report) {
		this.program = program;
		this.dtm = program.getDataTypeManager();
		this.cfg = cfg;
		this.monitor = monitor;
		this.report = report;
	}

	// ------------------------------------------------------------------ driver
	public void run(AddressSetView set) throws CancelledException {
		set = readClasses(set);
		if (cfg.signatures && !cfg.dryRun) linkImportJumps(set);
		List<Function> scope = new ArrayList<>();
		for (Function f : program.getFunctionManager().getFunctions(set, true)) {
			if (eligible(f)) scope.add(f);
		}
		if (scope.isEmpty()) return;
		stats.functions = scope.size();
		boolean windows = cfg.threadBlock && ThreadBlock.applies(program);
		if (windows) stats.threadBlock += new ThreadBlock(program).improveBlock(cfg.dryRun);
		if (cfg.delphi && cfg.signatures) {
			DelphiRuntime lib = new DelphiRuntime(program);
			for (Function f : lib.apply(cfg.dryRun)) library(f);
			declared = lib.withoutSignature();
		}
		refresh(scope);
		if (!declared.isEmpty() && !cfg.dryRun) declare();
		if (cfg.signatures && !cfg.dryRun) dropPhantoms();
		if (windows) typeThreadBlock();
		for (FunctionFacts f : facts.values()) {
			if (f.inconsistent) stats.inconsistent++;
		}
		stats.failed = scope.size() - facts.size();

		TypeSolver solver = null;
		Set<Address> dirty = Set.of();
		int rounds = cfg.dryRun ? 1 : Math.max(1, cfg.maxRounds);
		for (int r = 1; r <= rounds; r++) {
			monitor.checkCancelled();
			if (r > 1) {
				refresh(functions(dirty));
				renewSignatures();
			}
			phase("round " + r + " decompile");
			monitor.setMessage("Undefined types: solving (round " + r + ")");
			solver = solved();
			stats.rounds = r;
			Set<Address> changed = commit(solver, false);
			dirty = affected(changed);
			phase("round " + r + " solve and commit, " + changed.size() + " changed");
			if (changed.isEmpty()) break;
		}
		if (cfg.structures) {
			if (!dirty.isEmpty() && !cfg.dryRun) {
				refresh(functions(dirty));
				renewSignatures();
				solver = solved();
			}
			Set<Address> changed = structures(solver);
			dirty = affected(changed);
			phase("structures, " + changed.size() + " changed");
			if (cfg.classes && !cfg.dryRun) {
				changed.addAll(methods());
				dirty = affected(changed);
				phase("classes, " + stats.methods + " methods");
			}
			if (!changed.isEmpty() && !cfg.dryRun) {
				// known fields type the values read from them
				refresh(functions(dirty));
				solver = solved();
				changed = commit(solver, false);
				dirty = affected(changed);
				phase("after structures, " + changed.size() + " changed");
			}
			if (!cfg.dryRun) fillTables();
		}
		if (cfg.integerFallback) {
			if (!dirty.isEmpty() && !cfg.dryRun) {
				refresh(functions(dirty));
				solver = solved();
			}
			Set<Address> changed = commit(solver, true);
			Set<Address> d = new TreeSet<>(dirty);
			d.addAll(affected(changed));
			dirty = d;
		}
		if (cfg.locals || cfg.stackFrame) fixLocals(dirty);
		phase("locals");
		countOpen(solver);
	}

	/** Types of library functions that have no signature yet. */
	private Map<Address, DataType[]> declared = Map.of();

	private final Set<Address> libraryFunctions = new HashSet<>();

	private void library(Function f) {
		libraryFunctions.add(f.getEntryPoint());
		stats.library++;
		note("LIBRARY", f, "", null, null, "declaration of the Delphi runtime library");
	}

	/** Gives them the parameters that the decompiler found, if those fit the declaration. */
	private void declare() throws CancelledException {
		Set<Address> changed = new TreeSet<>();
		declared.forEach((a, types) -> {
			FunctionFacts ff = facts.get(a);
			Function f = program.getFunctionManager().getFunctionAt(a);
			if (ff == null || f == null || ff.inconsistent || ff.params.size() != types.length) return;
			List<Parameter> list = new ArrayList<>();
			try {
				for (FunctionFacts.Param p : ff.params) {
					DataType t = types[p.index];
					if (t != null && t.getLength() != p.size) {
						if (t.getLength() > p.size || p.size > 4) return;
						t = null;
					}
					if (p.storage == null || p.storage.isBadStorage() || p.storage.isUnassignedStorage()) return;
					list.add(new ParameterImpl(p.name, t != null ? t : unproven(p), p.storage, program));
				}
				String model = modelName(ff.model);
				f.updateFunction(model, null, list, FunctionUpdateType.DYNAMIC_STORAGE_ALL_PARAMS, true, SourceType.ANALYSIS);
				if (!VariableUtilities.storageMatches(list, f.getParameters())) {
					f.updateFunction(model, null, list, FunctionUpdateType.CUSTOM_STORAGE, true, SourceType.ANALYSIS);
				}
				changed.add(a);
				library(f);
			}
			catch (InvalidInputException | DuplicateNameException e) {
				note("FAILED", f, "declaration", null, null, e.getMessage());
			}
		});
		if (!changed.isEmpty()) refresh(functions(affected(changed)));
	}

	/** Signatures from other analyzers that count "push ecx" as a parameter. */
	private void dropPhantoms() throws CancelledException {
		Set<Address> changed = new TreeSet<>();
		for (FunctionFacts ff : facts.values()) {
			Function f = program.getFunctionManager().getFunctionAt(ff.entry);
			if (f == null || f.getSignatureSource() != SourceType.ANALYSIS || f.hasCustomVariableStorage() ||
				f.getParameterCount() != ff.params.size()) continue;
			int at = phantom(ff);
			if (at < 0) continue;
			List<Variable> keep = new ArrayList<>();
			Parameter[] ps = f.getParameters();
			int last = kept(ff, at);
			try {
				for (int i = 0; i < ps.length; i++) {
					if (i != at && i < last) keep.add(new ParameterImpl(ps[i].getName(), ps[i].getDataType(), program));
				}
				ReturnParameterImpl ret = new ReturnParameterImpl(f.getReturnType(), program);
				f.updateFunction(conventionWithout(f, ff.model), ret, keep, FunctionUpdateType.DYNAMIC_STORAGE_ALL_PARAMS, true,
					SourceType.ANALYSIS);
				stats.phantoms += ps.length - keep.size();
				changed.add(ff.entry);
				note("DROPPED", f, ps[at].getName(), null, null, "only makes room on the stack");
			}
			catch (InvalidInputException | DuplicateNameException e) {
				note("FAILED", f, "drop parameter", null, null, e.getMessage());
			}
		}
		if (!changed.isEmpty()) refresh(functions(affected(changed)));
	}

	/** Position of the parameter that is none, -1 if all are real. */
	private static int phantom(FunctionFacts ff) {
		for (FunctionFacts.Param p : ff.params) if (p.phantom) return p.index;
		return -1;
	}

	/**
	 * Number of parameters left when the one at the given place goes and is the last: Delphi fills EAX and EDX before ECX, so
	 * unused ones in front of it were only assumed.
	 */
	private static int kept(FunctionFacts ff, int at) {
		int n = ff.params.size();
		if (at == n - 1) while (n > 0 && (n - 1 == at || ff.params.get(n - 1).unused && ff.params.get(n - 1).storage.isRegisterStorage())) n--;
		return n;
	}

	/** Conventions of Microsoft and GNU compilers that use ECX become the ones that do not. */
	private String conventionWithout(Function f, String model) {
		if (!CompilerSpec.CALLING_CONVENTION_fastcall.equals(model) && !CompilerSpec.CALLING_CONVENTION_thiscall.equals(model)) {
			return modelName(model);
		}
		return modelName(Prologue.cleansStack(f) ? CompilerSpec.CALLING_CONVENTION_stdcall
				: CompilerSpec.CALLING_CONVENTION_cdecl);
	}

	/** Functions that had no signature before this run. */
	private final Set<Address> own = new HashSet<>();
	private final Set<Address> renewed = new HashSet<>();

	/**
	 * Once a called function is known to take its object in ECX, its caller turns out to need one too:
	 * the parameters we gave it were too few. Work them out again, callers of callers included.
	 */
	private void renewSignatures() throws CancelledException {
		for (int i = 0; i < 6; i++) {
			Map<Address, Runnable> old = new TreeMap<>();
			for (FunctionFacts ff : facts.values()) {
				Function f = program.getFunctionManager().getFunctionAt(ff.entry);
				if (!ff.inconsistent || f == null || !own.contains(ff.entry) || renewed.contains(ff.entry) ||
					f.getSignatureSource() != SourceType.ANALYSIS || f.hasVarArgs()) continue;
				old.put(ff.entry, clearSignature(f));
			}
			if (old.isEmpty()) return;
			renewed.addAll(old.keySet());
			refresh(functions(old.keySet()));
			Set<Address> changed = new TreeSet<>();
			TypeSolver solver = solved();
			for (Map.Entry<Address, Runnable> e : old.entrySet()) {
				FunctionFacts ff = facts.get(e.getKey());
				if (ff != null && !ff.inconsistent && commitSignature(ff, solver, false)) changed.add(e.getKey());
				else {
					e.getValue().run();
					changed.add(e.getKey());
				}
			}
			phase("renewed " + old.size() + " signatures");
			refresh(functions(affected(changed)));
		}
	}

	/** Back to no signature at all; the result restores it. */
	private Runnable clearSignature(Function f) {
		String conv = f.getCallingConventionName();
		boolean custom = f.hasCustomVariableStorage();
		List<Variable> params = new ArrayList<>();
		try {
			for (Parameter p : f.getParameters()) params.add(new ParameterImpl(p, program));
			ReturnParameterImpl ret = new ReturnParameterImpl(f.getReturnType(), f.getReturn().getVariableStorage(), program);
			f.updateFunction(Function.UNKNOWN_CALLING_CONVENTION_STRING, new ReturnParameterImpl(DataType.DEFAULT, program),
				List.of(), FunctionUpdateType.DYNAMIC_STORAGE_FORMAL_PARAMS, true, SourceType.DEFAULT);
			f.setSignatureSource(SourceType.DEFAULT);
			return () -> {
				try {
					f.updateFunction(conv, ret, params, custom ? FunctionUpdateType.CUSTOM_STORAGE
							: FunctionUpdateType.DYNAMIC_STORAGE_ALL_PARAMS, true, SourceType.ANALYSIS);
				}
				catch (InvalidInputException | DuplicateNameException e) {
					note("FAILED", f, "restore signature", null, null, e.getMessage());
				}
			};
		}
		catch (InvalidInputException | DuplicateNameException e) {
			note("FAILED", f, "clear signature", null, null, e.getMessage());
			return () -> {
			};
		}
	}

	/** Before anything else, because the known members type the values read from them. */
	private void typeThreadBlock() throws CancelledException {
		Set<Address> users = new TreeSet<>();
		for (FunctionFacts f : facts.values()) if (f.usesThreadBlock) users.add(f.entry);
		if (users.isEmpty()) return;
		if (cfg.dryRun) {
			stats.threadBlock += users.size();
			return;
		}
		DataType teb = new ThreadBlock(program).pointer();
		for (FunctionFacts ff : decompile(functions(users), true)) {
			Function f = program.getFunctionManager().getFunctionAt(ff.entry);
			for (HighSymbol s : ff.threadBlock) {
				if (update(f, s, s.getName(), s.getDataType(), new Choice(teb, "thread environment block", false))) {
					stats.threadBlock++;
				}
			}
		}
		refresh(functions(users));
		phase("thread environment block, " + users.size() + " functions");
	}

	/** Reads the RTTI. Returns the set, plus functions found on the way. */
	private AddressSetView readClasses(AddressSetView set) throws CancelledException {
		monitor.setMessage("Undefined types: classes");
		boolean on = cfg.structures && cfg.classes;
		classes = new Classes(program, on, cfg.dryRun, on && isWholeProgram(set), monitor);
		phase("read RTTI, " + classes.all.size() + " classes");
		stats.created = classes.created.size();
		if (classes.created.isEmpty()) return set;
		AddressSet all = new AddressSet(set);
		for (Function f : classes.created) {
			note("CREATED", f, "", null, null, "found through a virtual function table");
			all.add(f.getBody());
		}
		// other analyzers look at them first; this one has the last priority
		AutoAnalysisManager.getAnalysisManager(program)
				.waitForAnalysis(UndefinedTypeAnalyzer.PRIORITY, monitor);
		return all;
	}

	/** Not after the user disassembled one more function, nor on a selection. */
	private boolean isWholeProgram(AddressSetView set) {
		int in = 0;
		for (Function f : program.getFunctionManager().getFunctions(set, true)) in++;
		return in * 2 > program.getFunctionManager().getFunctionCount();
	}

	// ------------------------------------------------------------------ structures
	/** Types for values used as records; preferred over anything vague. */
	private Map<Key, DataType> records = Map.of();

	private Classes classes;
	private Records recovered;

	/** Functions that return numbers such as -1, themselves or by passing on another's result. */
	private Set<Address> numbers = Set.of();

	private Set<Address> returningNumbers() {
		Set<Address> out = new HashSet<>();
		for (FunctionFacts f : facts.values()) if (f.returnsNumber) out.add(f.entry);
		for (boolean more = !out.isEmpty(); more;) {
			more = false;
			for (FunctionFacts f : facts.values()) {
				if (out.contains(f.entry)) continue;
				Key own = Key.ret(f.entry);
				for (FunctionFacts.Group g : f.groups) {
					if (g.links.contains(own) && g.links.stream().anyMatch(
						k -> k.kind() == Key.Kind.RETURN && out.contains(k.addr()))) {
						more |= out.add(f.entry);
						break;
					}
				}
			}
		}
		return out;
	}

	private Set<Address> structures(TypeSolver solver) throws CancelledException {
		numbers = returningNumbers();
		monitor.setMessage("Undefined types: structures");
		StdTypes std = new StdTypes(program, cfg.stdTypes, cfg.dryRun);
		Records rec = new Records(program, facts.values(), classes, std, cfg.dryRun, (g, size) -> {
			TypeSolver.Result r = solver.get(g, cfg.minStrength);
			return r == null || r.type().getLength() != size ? null
					: new Evidence(r.type(), r.strength(), r.why());
		});
		recovered = rec;
		records = rec.build(k -> wantsRecord(k, solver));
		Set<Address> changed = commit(solver, false);
		stats.structures = rec.created.size();
		stats.classes = rec.filledClasses;
		stats.stdTypes = std.created();
		if (report != null) {
			List<Structure> list = new ArrayList<>(rec.classStructures());
			list.addAll(rec.created);
			for (Structure s : list) {
				StringBuilder sb = new StringBuilder();
				for (DataTypeComponent c : s.getDefinedComponents()) {
					sb.append(String.format(" +0x%x %s;", c.getOffset(), c.getDataType().getName()));
				}
				report.println("STRUCT\t" + s.getName() + "\t" + s.getLength() + " bytes\t" + sb);
			}
		}
		return changed;
	}

	// ------------------------------------------------------------------ methods
	/** Virtual functions, constructors and destructors become methods of their class. */
	private Set<Address> methods() throws CancelledException {
		Set<Address> changed = new TreeSet<>();
		Map<Address, RecordFacts.Root> selves = new HashMap<>();
		for (FunctionFacts ff : facts.values()) {
			RecordFacts.Root r = self(ff);
			if (r != null) selves.put(ff.entry, r);
		}
		Map<Address, Classes.Info> builds = new HashMap<>();
		selves.forEach((a, r) -> {
			Classes.Info c = Records.classOf(r, classes);
			if (c != null) builds.put(a, c);
		});
		Set<Address> deleting = deletingDestructors(selves);
		for (FunctionFacts ff : facts.values()) {
			monitor.checkCancelled();
			Function f = program.getFunctionManager().getFunctionAt(ff.entry);
			if (f == null) continue;
			RecordFacts.Root self = selves.get(ff.entry);
			Classes.Info stored = builds.get(ff.entry);
			Classes.Info owner = classes.ownerOf(f);
			Classes.Info whole = adjusted(self);
			if (whole != null) {
				annotate(ff, null, false, true);
				try {
					// the name only: "this" would be the wrong pointer
					if (f.getSymbol().getSource() == SourceType.DEFAULT) {
						f.setName(ff.params.size() > 1 ? "scalar_deleting_destructor"
								: "~" + whole.namespace.getName(), SourceType.ANALYSIS);
						f.setParentNamespace(whole.namespace);
						stats.methods++;
						changed.add(ff.entry);
						note("METHOD", f, "adjusted", null, null, whole.name);
						bookmark(f.getEntryPoint(), "Destructor of " + whole.name);
					}
				}
				catch (InvalidInputException | DuplicateNameException |
						CircularDependencyException e) {
					note("FAILED", f, "method of " + whole.name, null, null, e.getMessage());
				}
				continue;
			}
			boolean frees = frees(ff), constructor = false, destructor = false;
			String name;
			if (owner != null) {
				// with inlined base destructors only the last, outermost table may be left
				destructor = stored != null && owner.derivesFrom(stored) ||
					deleting.contains(ff.entry) || deleting.contains(nextSlot(owner, f));
				if (!destructor) {
					name = clones(ff, owner, builds) ? "clone" : "vfunc_" + classes.slotOf(f);
				}
				else if (classes.itanium) {
					name = deleting.contains(ff.entry) ? "deleting_destructor"
							: "~" + owner.namespace.getName();
				}
				else {
					name = calls(ff, "eh_vector_destructor") || calls(ff, "_eh_vector_destructor")
							? "vector_deleting_destructor"
							: frees || ff.params.size() > 1 ? "scalar_deleting_destructor"
									: "~" + owner.namespace.getName();
				}
			}
			else if (stored != null && !classes.isVirtual(f) &&
				self.members.keySet().stream().noneMatch(o -> o < 0)) {
				owner = stored;
				String c = owner.namespace.getName();
				frees = freesObject(self);         // not just some string of its own
				constructor = isConstructor(ff, self, stored, frees, builds);
				destructor = !constructor;
				name = constructor ? c
						: frees && ff.params.size() > 1 ? "scalar_deleting_destructor" : "~" + c;
			}
			else {
				annotate(ff, null, false, false);
				continue;
			}
			annotate(ff, self, constructor, destructor);
			try {
				if (constructor) repairName(f, owner, name);
				if (makeMethod(f, owner, name)) {
					stats.methods++;
					changed.add(ff.entry);
					note("METHOD", f, "", null, null, owner.name);
				}
				if (constructor || destructor) {
					bookmark(f.getEntryPoint(), (constructor ? "Constructor" : "Destructor") +
						" of " + owner.name);
				}
			}
			catch (InvalidInputException | DuplicateNameException | CircularDependencyException |
					IllegalArgumentException e) {
				note("FAILED", f, "method of " + owner.name, null, null, e.getMessage());
			}
		}
		return changed;
	}

	private static RecordFacts.Root self(FunctionFacts ff) {
		Key first = Key.param(ff.entry, 0);
		for (RecordFacts.Root r : ff.records) {
			if (r.links.contains(first)) return r;
		}
		return null;
	}

	private boolean isConstructor(FunctionFacts ff, RecordFacts.Root self, Classes.Info c,
			boolean frees, Map<Address, Classes.Info> builds) {
		if (frees) return false;
		// Microsoft constructors say where the virtual bases are, destructors only look it up
		if (!classes.itanium && hasVirtualBase(c)) {
			return self.stores.stream().anyMatch(s -> classes.isVbtable(s.table()));
		}
		// Microsoft constructors return the object, destructors never do
		if (!classes.itanium && self.links.contains(Key.ret(ff.entry))) return true;
		// what a member points to is freed at the end of its life, not at the start
		for (RecordFacts.Root r : ff.records) {
			if (r.from == self && freesObject(r)) return false;
		}
		// destructors have no arguments
		if (ff.params.size() > 1) return true;
		// bases are constructed before the table is set, and destroyed after it
		Address stored = null;
		for (RecordFacts.Store s : self.stores) {
			if (classes.tables.containsKey(s.table()) &&
				(stored == null || s.at().compareTo(stored) < 0)) stored = s.at();
		}
		Classes.Info called = self.firstCallee == null ? null : builds.get(self.firstCallee);
		boolean base = called != null && called != c && c.derivesFrom(called);
		if (base && stored != null) return self.firstCall.compareTo(stored) < 0;
		// GCC destructors of classes with virtual functions are nearly always virtual themselves
		return classes.itanium;
	}

	private static boolean hasVirtualBase(Classes.Info c) {
		return c.bases.stream().anyMatch(Classes.Base::virtual);
	}

	/** GCC puts two destructors next to each other; the second one also frees the object. */
	private Set<Address> deletingDestructors(Map<Address, RecordFacts.Root> selves) {
		Set<Address> out = new HashSet<>();
		if (!classes.itanium) return out;
		for (Classes.Info i : classes.all) {
			Classes.Table t = i.primary();
			if (t == null) continue;
			for (int n = 1; n < t.functions.size(); n++) {
				Function d = t.functions.get(n);
				if (d == null) continue;
				Address a = d.getEntryPoint();
				Function jump = d.isThunk() ? d.getThunkedFunction(true) : null;
				if (jump != null && isDelete(jump.getName())) {
					out.add(a);                    // nothing to destroy: frees it and that is all
					continue;
				}
				RecordFacts.Root r = selves.get(a);
				FunctionFacts ff = facts.get(a);
				if (r == null || ff == null || ff.params.size() != 1) continue;
				if (freesObject(r)) out.add(a);
			}
		}
		return out;
	}

	private boolean freesObject(RecordFacts.Root r) {
		for (Key k : r.links) {
			Function to = k.kind() != Key.Kind.PARAM || k.slot() != 0 ? null
					: program.getFunctionManager().getFunctionAt(k.addr());
			if (to != null && isDelete(to.getName())) return true;
		}
		return false;
	}

	/**
	 * Class of a destructor that gets a pointer to a (virtual) base inside its object, so that the
	 * object itself starts before it. Null for everything else.
	 */
	private Classes.Info adjusted(RecordFacts.Root self) {
		RecordFacts.Store first = null;
		for (RecordFacts.Store s : self == null ? List.<RecordFacts.Store>of() : self.stores) {
			if (s.offset() < 0 && classes.tables.containsKey(s.table()) &&
				(first == null || s.offset() < first.offset())) first = s;
		}
		return first == null ? null : classes.tables.get(first.table()).owner;
	}

	private Address nextSlot(Classes.Info owner, Function f) {
		Classes.Table t = owner.primary();
		int n = classes.slotOf(f) + 1;
		return t == null || n >= t.functions.size() || t.functions.get(n) == null ? null : t.functions.get(n).getEntryPoint();
	}

	/** Returns a new object of its own class. */
	private boolean clones(FunctionFacts ff, Classes.Info owner, Map<Address, Classes.Info> builds) {
		for (RecordFacts.Root r : ff.records) {
			Set<RecordFacts.Root> from = new LinkedHashSet<>(r.joined);
			from.add(r);
			// the decompiler overlooks a result that no caller seems to want: then it is made for
			// nothing, as far as one can see
			boolean lost = ff.returnType instanceof VoidDataType && ff.params.size() == 1 &&
				r.links.stream().allMatch(k -> k.kind() == Key.Kind.RETURN);
			if (!lost && !r.links.contains(Key.ret(ff.entry))) continue;
			for (RecordFacts.Root o : from) {
				if (o.fresh < program.getDefaultPointerSize()) continue;
				Classes.Info c = Records.classOf(o, classes);
				for (Key k : o.links) {
					if (c == null && k.kind() == Key.Kind.PARAM && k.slot() == 0) {
						c = builds.get(k.addr());
					}
				}
				if (c == owner) return true;
			}
		}
		return false;
	}

	private static boolean isDelete(String name) {
		return name.startsWith("operator_delete") || name.startsWith("operator.delete") ||
			name.equals("free");
	}

	private boolean frees(FunctionFacts ff) {
		return calls(ff, "operator_delete") || calls(ff, "operator.delete") || calls(ff, "free");
	}

	/**
	 * Function ID often finds the same small constructor in several classes and takes the wrong
	 * one. The table it stores is proof of the right one.
	 */
	private void repairName(Function f, Classes.Info c, String name)
			throws InvalidInputException, DuplicateNameException, CircularDependencyException {
		if (f.getSymbol().getSource() != SourceType.ANALYSIS) return;
		String now = f.getName().replaceFirst("^FID_conflict:", ""), old = f.getName(true);
		boolean conflict = !now.equals(f.getName());
		Namespace ns = f.getParentNamespace();
		if (ns.equals(c.namespace)) return;
		boolean special = ns instanceof GhidraClass &&
			now.replaceFirst("^~", "").equals(ns.getName().replaceFirst("<.*", ""));
		if (!special && !conflict) return;
		for (Classes.Info i : classes.all) {       // also right if c is only its inlined base
			if (i.namespace.equals(ns) && i.derivesFrom(c)) return;
		}
		f.setName(name, SourceType.ANALYSIS);
		f.setParentNamespace(c.namespace);
		stats.renamed++;
		note("RENAMED", f, "", null, null, "was " + old);
	}

	/** Says where constructors and destructors were inlined. */
	private void annotate(FunctionFacts ff, RecordFacts.Root self, boolean constructor,
			boolean destructor) {
		if (!cfg.annotate) return;
		for (RecordFacts.Root r : ff.records) {
			Classes.Info own = r == self ? Records.classOf(r, classes) : null;
			for (RecordFacts.Store s : r.stores) {
				Classes.Table t = classes.tables.get(s.table());
				if (t == null || t.offset != 0 || t.owner == own) continue;
				String what = r != self ? "constructor or destructor"
						: constructor ? "constructor" : destructor ? "destructor"
								: "constructor or destructor";
				Listing l = program.getListing();
				if (l.getComment(CommentType.PRE, s.at()) == null) {
					l.setComment(s.at(), CommentType.PRE, "inlined " + what + " of " + t.owner.name);
				}
			}
		}
	}

	private void bookmark(Address a, String text) {
		if (!cfg.annotate) return;
		program.getBookmarkManager().setBookmark(a, BookmarkType.ANALYSIS, "Recovered class", text);
	}

	private boolean calls(FunctionFacts ff, String name) {
		for (Address a : ff.callees) {
			Function c = program.getFunctionManager().getFunctionAt(a);
			if (c != null && (c.getName().startsWith(name) || c.getName().equals("_" + name))) {
				return true;
			}
		}
		return false;
	}

	private boolean makeMethod(Function f, Classes.Info owner, String name)
			throws InvalidInputException, DuplicateNameException, CircularDependencyException {
		boolean changed = false;
		if (f.getSymbol().getSource() == SourceType.DEFAULT) {
			f.setName(name, SourceType.ANALYSIS);
			f.setParentNamespace(owner.namespace);
			changed = true;
		}
		if (!f.getParentNamespace().equals(owner.namespace)) return changed;
		SourceType src = f.getSignatureSource();
		String conv = CompilerSpec.CALLING_CONVENTION_thiscall;
		if (src != SourceType.ANALYSIS || conv.equals(f.getCallingConventionName()) ||
			program.getCompilerSpec().getCallingConvention(conv) == null) return changed;
		Parameter[] old = f.getParameters();
		if (old.length == 0 || old[0].isAutoParameter() ||
			!old[0].isRegisterVariable() || f.hasVarArgs()) return changed;
		List<Variable> all = new ArrayList<>(), rest = new ArrayList<>();
		for (Parameter p : old) all.add(new ParameterImpl(p, program));
		int ptr = program.getDefaultPointerSize();
		if (Types.isVague(old[0].getDataType(), ptr)) {
			all.set(0, new ParameterImpl(old[0].getName(), Types.pointerTo(
				classes.structure(owner, false), ptr, dtm), old[0].getVariableStorage(), program));
			changed = true;
		}
		rest.addAll(all.subList(1, all.size()));
		String before = f.getCallingConventionName();
		boolean custom = f.hasCustomVariableStorage();
		VariableStorage oldReturn = f.getReturn().getVariableStorage();
		DataType returned = f.getReturnType();
		ReturnParameterImpl ret = new ReturnParameterImpl(returned, program);
		f.updateFunction(conv, ret, rest, FunctionUpdateType.DYNAMIC_STORAGE_FORMAL_PARAMS, true, src);
		Parameter[] now = f.getParameters();
		boolean same = now.length == old.length &&
			f.getReturn().getVariableStorage().compareTo(oldReturn) == 0;
		for (int i = 0; same && i < now.length; i++) {
			// compareTo looks at the registers only, equals also at the automatic "this" flag
			same = now[i].getVariableStorage().compareTo(all.get(i).getVariableStorage()) == 0;
		}
		if (!same) {
			note("KEPT", f, "convention", null, null, Arrays.toString(now) + " was " + all);
			// not how this function takes its arguments
			if (custom) {
				ret = new ReturnParameterImpl(returned, oldReturn, program);
			}
			f.updateFunction(before, ret, all, custom ? FunctionUpdateType.CUSTOM_STORAGE
					: FunctionUpdateType.DYNAMIC_STORAGE_FORMAL_PARAMS, true, src);
			return changed;
		}
		return true;
	}

	/** Give the slots of virtual function tables the signatures of their functions. */
	private void fillTables() {
		CategoryPath cat = new CategoryPath(Records.CATEGORY, "vftables");
		recovered.tableTypes.forEach((t, s) -> {
			Set<String> names = new HashSet<>();
			for (int i = 0; i < t.functions.size(); i++) {
				DataTypeComponent c = s.getComponentAt(i * program.getDefaultPointerSize());
				if (c == null || !Types.isGenericPointer(c.getDataType())) continue;
				Function f = t.functions.get(i);
				if (f == null) continue;
				if (f.getName().contains("purecall") || f.getName().contains("pure_virtual")) f = implementation(t, i);
				if (f == null || f.getSignatureSource() == SourceType.DEFAULT) continue;
				String name = f.getSymbol().getSource() == SourceType.DEFAULT ? "vfunc_" + i
						: f.getName();
				if (!names.add(name)) name += "_" + i;
				try {
					FunctionDefinitionDataType d = new FunctionDefinitionDataType(f, false);
					d.setCategoryPath(cat);
					d.setName(s.getName() + "_" + i);
					ParameterDefinition[] args = d.getArguments();
					if (t.offset == 0 && args.length > 0 && Types.isPointer(args[0].getDataType())) {
						args[0].setDataType(Types.pointerTo(classes.structure(t.owner, false),
							program.getDefaultPointerSize(), dtm));
						d.setArguments(args);
					}
					DataType dt = dtm.addDataType(d, DataTypeConflictHandler.REPLACE_HANDLER);
					s.replaceAtOffset(c.getOffset(),
						Types.pointerTo(dt, program.getDefaultPointerSize(), dtm), c.getLength(), name,
						null);
				}
				catch (ghidra.util.InvalidNameException | IllegalArgumentException e) {
					// the slot stays void *
				}
			}
		});
	}

	/** Some derived class's version of a pure virtual function. */
	private Function implementation(Classes.Table t, int slot) {
		for (Classes.Info i : classes.all) {
			Classes.Table d = i.primary();
			if (t.offset != 0 || d == null || i == t.owner || !i.derivesFrom(t.owner)) continue;
			if (slot < d.functions.size() && !d.functions.get(slot).getName().contains("purecall")) {
				return d.functions.get(slot);
			}
		}
		return null;
	}

	/** Class of the object a local pointer holds: one that gets the class's table stored into it. */
	private Classes.Info localClass(FunctionFacts ff, HighVariable h) {
		if (h == null || classes == null) return null;
		Set<Classes.Info> found = new LinkedHashSet<>();
		for (RecordFacts.Root r : ff.records) {
			if (r.highs == null || !r.highs.contains(h)) continue;
			if (r.known != null) return null;
			Classes.Info c = Records.classOf(r, classes);
			if (c != null) found.add(c);
		}
		return found.size() == 1 ? found.iterator().next() : null;
	}

	private void localObjects(Function f, FunctionFacts ff, Set<HighSymbol> done) {
		for (List<FunctionFacts.Local> list : List.of(ff.locals, ff.vague)) {
			for (Iterator<FunctionFacts.Local> it = list.iterator(); it.hasNext();) {
				FunctionFacts.Local l = it.next();
				Classes.Info c = localClass(ff, l.high);
				if (c == null || l.type.getLength() != program.getDefaultPointerSize() ||
					l.name.startsWith("in_") || l.name.startsWith("extraout_")) continue;
				DataType t = Types.pointerTo(classes.structure(c, cfg.dryRun), l.type.getLength(), dtm);
				if (update(f, l.symbol, l.name, l.type, new Choice(t, "holds an object", false))) {
					stats.locals++;
					done.add(l.symbol);
					it.remove();
				}
			}
		}
	}

	private boolean wantsRecord(Key k, TypeSolver solver) {
		TypeSolver.Result r = solver.get(k, cfg.minStrength);
		int ptr = program.getDefaultPointerSize();
		if (r != null && !Types.isVague(r.type(), ptr)) return false;
		if (k.kind() == Key.Kind.GLOBAL) {
			if (!cfg.globals || solver.mixedAccess(k.addr())) return false;
			Data d = program.getListing().getDefinedDataAt(k.addr());
			return d == null || replaceable(k, d.getDataType(), SourceType.DEFAULT);
		}
		Function f = program.getFunctionManager().getFunctionAt(k.addr());
		FunctionFacts ff = facts.get(k.addr());
		if (!cfg.signatures || f == null || ff == null || ff.inconsistent) return false;
		SourceType src = f.getSignatureSource();
		if (src == SourceType.USER_DEFINED && !cfg.userSignatures) return false;
		boolean param = k.kind() == Key.Kind.PARAM;
		if (!param && numbers.contains(k.addr())) return false;
		if (src == SourceType.DEFAULT) {
			if (param && k.slot() >= ff.params.size()) return false;
			DataType t = param ? ff.params.get(k.slot()).type : ff.returnType;
			return t != null && t.getLength() == ptr && Types.isVague(t, ptr);
		}
		Parameter p = param ? f.getParameter(k.slot()) : f.getReturn();
		return p != null && !p.isAutoParameter() && replaceable(k, p.getDataType(), src) &&
			(param || ff.returnType != null && ff.returnType.getLength() == ptr);
	}

	/** Undefined, or a vague type that did not come from the user. */
	private boolean replaceable(Key k, DataType old, SourceType src) {
		if (Types.isOpen(old)) return true;
		if (!Types.isVague(old, program.getDefaultPointerSize())) return false;
		if (counted.contains(k)) return true;
		// a class known from RTTI or a std type is better than another analyzer's "longlong"
		return (cfg.retypeAnalysis || recovered != null && recovered.isCertain(k)) &&
			src == SourceType.ANALYSIS;
	}

	/** Parameters that get string constants, all of the same kind. */
	private final Map<Key, DataType> texts = new HashMap<>();

	/**
	 * String constants are passed where another analyzer has put a number or a handle: that was wrong. Pointers to
	 * characters or to anything (void *) may be meant so.
	 */
	private DataType disproved(Key k, DataType old, SourceType src, Function f) {
		DataType t = src != SourceType.ANALYSIS || libraryFunctions.contains(f.getEntryPoint()) ? null : texts.get(k);
		if (t == null || old.getLength() != t.getLength() || Types.isOpen(old)) return null;
		if (old instanceof AbstractIntegerDataType || Types.isGenericPointer(old)) return t;
		return old instanceof TypeDef d && d.getName().startsWith("H") && Types.isPointer(d) ? t : null;
	}

	/** A signature slot that may be written: open, or about to become a record. */
	private boolean writable(Key k, DataType old, SourceType src) {
		return Types.isOpen(old) || Types.isDefaultPointer(old) && src != SourceType.USER_DEFINED || records.containsKey(k) && replaceable(k, old, src);
	}

	private Choice choose(Key k, TypeSolver solver, DataType shown, int size, boolean fallback) {
		TypeSolver.Result r = solver.get(k, cfg.minStrength);
		DataType rec = records.get(k);
		if (rec != null && rec.getLength() == size &&
			(r == null || Types.isVague(r.type(), size))) {
			return new Choice(rec, "used as record", false);
		}
		return choose(r, shown, size, solver.conflict(k) != null, fallback);
	}

	private long last = System.currentTimeMillis();

	private void phase(String what) {
		long now = System.currentTimeMillis();
		if (report != null) report.println("# " + what + ": " + (now - last) + " ms");
		last = now;
	}

	private TypeSolver solved() {
		TypeSolver s = new TypeSolver(program, facts);
		s.solve();
		guesses = null;
		return s;
	}

	/** Go on 386: per stack result, the callers' own guesses for the slot that reads it. */
	private Map<Key, List<DataType>> guesses;

	private static int kind(DataType t) {
		DataType b = Types.strip(t);
		return b instanceof Pointer ? 1 : b instanceof AbstractFloatDataType ? 2 : 0;
	}

	/**
	 * Go on 386: the type most callers of a call guessed for one of its stack results, when this slot's own guess
	 * is of another kind (pointer, integer, float) and at least two callers and most of them agree. Each caller's
	 * decompile sees only its own use of the value; together they see more. Measured on Go programs against
	 * their DWARF, the majority is right about two times in three, a single caller's guess about one in two.
	 */
	private Choice agreedResult(FunctionFacts ff, HighSymbol s, DataType shown) {
		Key k = ff.resultOf.get(s.getName());
		if (k == null) return null;
		if (guesses == null) {
			guesses = new HashMap<>();
			for (FunctionFacts c : facts.values()) {
				c.resultGuess.forEach((key, t) -> guesses.computeIfAbsent(key, x -> new ArrayList<>()).add(t));
			}
		}
		List<DataType> g = guesses.get(k);
		if (g == null || g.size() < 2) return null;
		int[] n = new int[3];
		for (DataType t : g) n[kind(t)]++;
		int best = n[1] > n[0] && n[1] > n[2] ? 1 : n[2] > n[0] ? 2 : 0;
		if (2 * n[best] <= g.size()) return null;                  // no clear majority
		if (shown != null && !Types.isOpen(shown) && kind(shown) == best) return null;
		Map<String, Integer> names = new HashMap<>();
		DataType pick = null;
		for (DataType t : g) {
			if (kind(t) != best || t.getLength() != s.getSize()) continue;
			int c = names.merge(t.getPathName(), 1, Integer::sum);
			if (pick == null || c > names.get(pick.getPathName())) pick = t;
		}
		if (pick == null) return null;
		Function callee = program.getFunctionManager().getFunctionAt(k.addr());
		return new Choice(Types.storable(pick, dtm), n[best] + " of " + g.size() + " callers of " +
			(callee == null ? k.addr() : callee.getName()) + " agree", false);
	}

	private Set<Address> commit(TypeSolver solver, boolean fallback) throws CancelledException {
		Set<Address> changed = new TreeSet<>();
		texts.clear();
		Set<Key> mixed = new HashSet<>();
		for (FunctionFacts ff : facts.values()) {
			ff.texts.forEach((k, t) -> {
				DataType old = texts.putIfAbsent(k, t);
				if (old != null && !old.isEquivalent(t)) mixed.add(k);
			});
		}
		texts.keySet().removeAll(mixed);
		if (cfg.signatures) {
			for (FunctionFacts ff : facts.values()) {
				monitor.checkCancelled();
				if (commitSignature(ff, solver, fallback)) changed.add(ff.entry);
			}
		}
		if (cfg.globals) commitGlobals(solver, fallback, changed);
		return changed;
	}

	/** Changed functions and everyone calling them: their decompilation can now be better. */
	private Set<Address> affected(Set<Address> changed) {
		Set<Address> out = new TreeSet<>(changed);
		if (changed.isEmpty()) return out;
		for (FunctionFacts f : facts.values()) {
			if (!Collections.disjoint(f.callees, changed)) out.add(f.entry);
		}
		return out;
	}

	/**
	 * A function that is only JMP [__imp_x], where x is an imported function, is a thunk of x.
	 * Ghidra makes most of these thunks, but not always: in MinGW programs the stubs named after
	 * the C runtime functions (atoi, strchr, malloc) were left as functions of their own with no
	 * signature, though the imported functions have their declarations.
	 */
	private void linkImportJumps(AddressSetView set) {
		for (Function f : program.getFunctionManager().getFunctions(set, true)) {
			if (f.isThunk() || f.isExternal()) continue;
			SourceType src = f.getSignatureSource();
			if (src != SourceType.DEFAULT && src != SourceType.ANALYSIS) continue;
			Instruction i = program.getListing().getInstructionAt(f.getEntryPoint());
			if (i == null || !i.getFlowType().isJump() || !i.getFlowType().isComputed() ||
				f.getBody().getNumAddresses() != i.getLength()) continue;
			Function target = null;
			int n = 0;
			for (Reference r : i.getReferencesFrom()) {
				if (!r.getToAddress().isMemoryAddress()) continue;
				n++;
				for (Reference x : program.getReferenceManager().getReferencesFrom(r.getToAddress())) {
					if (x instanceof ExternalReference e && e.getExternalLocation().getFunction() != null) {
						target = e.getExternalLocation().getFunction();
					}
				}
			}
			if (n != 1 || target == null || target.getSignatureSource() == SourceType.DEFAULT) continue;
			f.setThunkedFunction(target);
			stats.stubs++;
			note("THUNK", f, "", null, null, "jumps to the imported " + target.getName(true));
		}
	}

	private boolean eligible(Function f) {
		if (f == null || f.isThunk() || f.isExternal()) return false;
		MemoryBlock b = program.getMemory().getBlock(f.getEntryPoint());
		return b != null && !b.isExternalBlock() &&
			!MemoryBlock.EXTERNAL_BLOCK_NAME.equals(b.getName()) && !".plt".equals(b.getName()) &&
			!"__stub_helper".equals(b.getName());
	}

	private List<Function> functions(Collection<Address> entries) {
		List<Function> out = new ArrayList<>(entries.size());
		for (Address a : entries) {
			Function f = program.getFunctionManager().getFunctionAt(a);
			if (eligible(f)) out.add(f);
		}
		return out;
	}

	// ------------------------------------------------------------------ decompiling
	private void refresh(List<Function> list) throws CancelledException {
		// A single huge function can take longer than all others together: once is enough
		list.removeIf(f -> slow.contains(f.getEntryPoint()));
		for (Function f : list) facts.remove(f.getEntryPoint());
		for (FunctionFacts f : decompile(list, false)) facts.put(f.entry, f);
	}

	/** A fresh decompiler per pass: a running one caches prototypes we have since changed. */
	private List<FunctionFacts> decompile(List<Function> list, boolean keepSymbols)
			throws CancelledException {
		Callback cb = new Callback(keepSymbols);
		cb.setTimeout(cfg.timeoutSecs);
		List<FunctionFacts> out = new ArrayList<>(list.size());
		try {
			for (FunctionFacts f : ParallelDecompiler.decompileFunctions(cb, list, monitor)) {
				if (f != null) out.add(f);
			}
		}
		catch (CancelledException e) {
			throw e;
		}
		catch (InterruptedException e) {
			Thread.currentThread().interrupt();
			throw new CancelledException("interrupted");
		}
		catch (Exception e) {
			monitor.checkCancelled();
			throw new RuntimeException("Decompiling failed: " + e.getMessage(), e);
		}
		finally {
			cb.dispose();
		}
		monitor.checkCancelled();
		return out;
	}

	private static final long SLOW_MS = 2000;
	private final Set<Address> slow = java.util.concurrent.ConcurrentHashMap.newKeySet();

	private final class Callback extends DecompilerCallback<FunctionFacts> {
		private final boolean keepSymbols;

		Callback(boolean keepSymbols) {
			super(program, d -> {
				DecompileOptions o = new DecompileOptions();
				o.grabFromProgram(program);
				d.setOptions(o);
				d.toggleCCode(false);
				d.toggleSyntaxTree(true);
				d.setSimplificationStyle("decompile");
			});
			this.keepSymbols = keepSymbols;
		}

		@Override
		public FunctionFacts process(Function f, TaskMonitor m) throws Exception {
			long t = System.currentTimeMillis();
			FunctionFacts r = super.process(f, m);
			if (System.currentTimeMillis() - t > SLOW_MS) slow.add(f.getEntryPoint());
			return r;
		}

		@Override
		public FunctionFacts process(DecompileResults res, TaskMonitor m) {
			HighFunction hf = res == null ? null : res.getHighFunction();
			if (hf == null || !res.decompileCompleted()) return null;
			try {
				return FunctionFacts.extract(hf, keepSymbols);
			}
			catch (RuntimeException e) {
				Msg.warn(TypeFixer.this, "Undefined types: cannot use decompilation of " +
					hf.getFunction().getName() + " at " + hf.getFunction().getEntryPoint(), e);
				return null;
			}
		}
	}

	// ------------------------------------------------------------------ signatures
	private record Choice(DataType type, String why, boolean bySize) {
	}

	private Choice choose(TypeSolver.Result r, DataType shown, int size, boolean conflict,
			boolean fallback) {
		// "undefined4 *" at least tells the access width: void * would not be an improvement
		boolean vague = r != null && Types.isUndefinedPointer(shown) &&
			Types.isGenericPointer(r.type()) && !Types.isNamed(r.type());
		if (r != null && !vague) {
			return new Choice(Types.storable(r.type(), dtm), String.format("%.2f %s", r.strength(), r.why()), false);
		}
		if (shown != null && !Types.isOpen(shown) && !Types.isHandlerRecord(shown) && shown.getLength() == size) {
			return new Choice(Types.storable(shown, dtm), "decompiler", false);
		}
		if (fallback && !conflict && !Types.isUndefinedPointer(shown) &&
			(size == 1 || size == 2 || size == 4 || size == 8)) {
			return new Choice(Types.intType(size, false, dtm), "size only", true);
		}
		return null;
	}

	private boolean commitSignature(FunctionFacts ff, TypeSolver solver, boolean fallback) {
		Function f = program.getFunctionManager().getFunctionAt(ff.entry);
		if (f == null || ff.inconsistent) return false;
		SourceType src = f.getSignatureSource();
		if (src == SourceType.USER_DEFINED && !cfg.userSignatures) return false;
		try {
			return src == SourceType.DEFAULT ? newSignature(f, ff, solver, fallback)
					: fillSignature(f, ff, solver, fallback);
		}
		catch (InvalidInputException | DuplicateNameException | IllegalArgumentException e) {
			note("FAILED", f, "signature", null, null, e.getMessage());
			return false;
		}
	}

	private Choice chooseReturn(Function f, FunctionFacts ff, TypeSolver solver,
			boolean fallback) {
		if (ff.returnType == null) return null;
		int used = solver.usedReturnSize(ff.entry);
		if (ff.returnType instanceof VoidDataType && (used == 0 || ff.callees.isEmpty())) {
			if (used != 0) return null;
			return cfg.voidReturns && callersKnown(f)
					? new Choice(VoidDataType.dataType, "no value set, none used", false)
					: null;
		}
		Key k = Key.ret(ff.entry);
		Choice c = choose(k, solver, ff.returnType, solver.returnSize(ff), fallback);
		// says something about the register only, so other values must not learn from it
		if (c == null && ff.returnsPair && solver.returnSize(ff) == 8 && solver.conflict(k) == null) {
			c = new Choice(Types.intType(8, true, dtm), "returned in two registers", false);
		}
		// Nobody reads it: a full register of "number" is as likely a narrower value or garbage
		if (c != null && used == 0 && c.type.getLength() == 8 && !c.bySize &&
			Types.strip(c.type) instanceof AbstractIntegerDataType && !Types.isNamed(c.type)) {
			return null;
		}
		return c;
	}

	/** The type the decompiler shows for a parameter nothing else is known about. */
	private static DataType unproven(FunctionFacts.Param p) {
		return Types.isHandlerRecord(p.type) ? Undefined.getUndefinedDataType(p.size) : p.type;
	}

	/** Function without any signature: commit the decompiler's prototype with better types. */
	private boolean newSignature(Function f, FunctionFacts ff, TypeSolver solver,
			boolean fallback) throws InvalidInputException, DuplicateNameException {
		List<Choice> types = new ArrayList<>();
		boolean any = false;
		for (int i = 0; i < ff.params.size(); i++) {
			FunctionFacts.Param p = ff.params.get(i);
			if (p.storage == null || p.storage.isBadStorage() || p.storage.isUnassignedStorage()) {
				return false;
			}
			Key k = Key.param(ff.entry, i);
			Choice c = choose(k, solver, p.type, p.size, fallback);
			types.add(c);
			any |= c != null;
		}
		Choice ret = chooseReturn(f, ff, solver, fallback);
		if (!any && ret == null) return false;

		List<Parameter> list = new ArrayList<>();
		int none = phantom(ff), last = none < 0 ? types.size() : kept(ff, none);
		if (none >= 0) stats.phantoms++;
		for (int i = 0; i < last; i++) {
			if (i == none) continue;
			FunctionFacts.Param p = ff.params.get(i);
			Choice c = types.get(i);
			DataType dt = c != null ? c.type : unproven(p);
			list.add(new ParameterImpl(p.name, dt, p.storage, program));
			if (c != null) fixed(Key.param(ff.entry, i), f, p.name, p.type, c);
		}
		if (ret != null) fixed(Key.ret(ff.entry), f, "return", f.getReturnType(), ret);
		if (cfg.dryRun) return true;
		own.add(ff.entry);

		ReturnParameterImpl rp = null;
		boolean checkReturn = false;
		if (ret != null) {
			boolean isVoid = ret.type instanceof VoidDataType;
			checkReturn = !isVoid && ret.type.getLength() == ff.returnType.getLength() &&
				ff.returnStorage != null && ff.returnStorage.isValid();
			rp = checkReturn ? new ReturnParameterImpl(ret.type, ff.returnStorage, program)
					: new ReturnParameterImpl(ret.type, program);
		}
		String model = none >= 0 ? conventionWithout(f, ff.model) : modelName(ff.model);
		f.updateFunction(model, rp, list, FunctionUpdateType.DYNAMIC_STORAGE_ALL_PARAMS, true,
			SourceType.ANALYSIS);
		boolean custom = !VariableUtilities.storageMatches(list, f.getParameters()) ||
			checkReturn && !ff.returnStorage.equals(f.getReturn().getVariableStorage());
		if (custom) {
			if (rp != null && !checkReturn) {
				rp = new ReturnParameterImpl(ret.type, f.getReturn().getVariableStorage(), program);
			}
			f.updateFunction(model, rp, list, FunctionUpdateType.CUSTOM_STORAGE, true,
				SourceType.ANALYSIS);
		}
		if (f.hasVarArgs() != ff.varArgs) f.setVarArgs(ff.varArgs);
		return true;
	}

	private String modelName(String name) {
		CompilerSpec cs = program.getCompilerSpec();
		if (name != null && !Function.UNKNOWN_CALLING_CONVENTION_STRING.equals(name) &&
			cs.getCallingConvention(name) != null) return name;
		return cs.getDefaultCallingConvention() == null ? null
				: cs.getDefaultCallingConvention().getName();
	}

	/** Function with a signature: touch only what is undefined in it. */
	private boolean fillSignature(Function f, FunctionFacts ff, TypeSolver solver,
			boolean fallback) throws InvalidInputException {
		boolean changed = false;
		SourceType src = f.getSignatureSource();
		Parameter[] ps = f.getParameters();
		for (int i = 0; i < ps.length; i++) {
			DataType old = ps[i].getDataType();
			Key k = Key.param(ff.entry, i);
			DataType text = disproved(k, old, src, f);
			if (ps[i].isAutoParameter() || text == null && !writable(k, old, src)) continue;
			DataType shown = i < ff.params.size() ? ff.params.get(i).type : null;
			Choice c = text != null ? new Choice(text, "gets string constants", false)
					: choose(k, solver, shown, ps[i].getLength(), fallback);
			if (c == null || c.type.isEquivalent(old)) continue;
			fixed(k, f, ps[i].getName(), old, c);
			if (!cfg.dryRun) {
				SourceType ps0 = ps[i].getSource();
				ps[i].setDataType(c.type, ps0 == SourceType.DEFAULT ? SourceType.ANALYSIS : ps0);
			}
			changed = true;
		}
		DataType old = f.getReturnType();
		if (writable(Key.ret(ff.entry), old, src)) {
			Choice c = chooseReturn(f, ff, solver, fallback);
			if (c != null && c.type.isEquivalent(old)) c = null;
			// with custom storage the register is fixed: the width cannot be changed
			if (c != null && (!f.hasCustomVariableStorage() ||
				c.type.getLength() == old.getLength())) {
				fixed(Key.ret(ff.entry), f, "return", old, c);
				if (!cfg.dryRun) f.setReturnType(c.type, src);
				changed = true;
			}
		}
		return changed;
	}

	/** Every direct caller was decompiled, so "nobody uses the result" can be trusted. */
	private boolean callersKnown(Function f) {
		List<Address> targets = new ArrayList<>();
		targets.add(f.getEntryPoint());
		Address[] thunks = f.getFunctionThunkAddresses(true);
		if (thunks != null) targets.addAll(Arrays.asList(thunks));
		FunctionManager fm = program.getFunctionManager();
		for (Address t : targets) {
			for (Reference r : program.getReferenceManager().getReferencesTo(t)) {
				if (!r.getReferenceType().isCall() && !r.getReferenceType().isJump()) continue;
				Function c = fm.getFunctionContaining(r.getFromAddress());
				if (c == null) {
					if (Prologue.resultMayBeUsed(program, r.getFromAddress())) return false;
					continue;
				}
				if (!c.isThunk() && !c.equals(f) && !facts.containsKey(c.getEntryPoint())) {
					return false;
				}
			}
		}
		return true;
	}

	// ------------------------------------------------------------------ globals
	private void commitGlobals(TypeSolver solver, boolean fallback, Set<Address> changed)
			throws CancelledException {
		Set<Address> touched = new HashSet<>();
		TreeMap<Address, Integer> all = solver.globals();
		Listing listing = program.getListing();
		for (Map.Entry<Address, Integer> e : all.entrySet()) {
			monitor.checkCancelled();
			Address a = e.getKey();
			int size = e.getValue();
			if (solver.mixedAccess(a) || overlaps(all, a, size)) continue;
			Key k = Key.global(a);
			Choice c = choose(k, solver, null, size, fallback);
			if (c == null || c.type.getLength() != size) continue;
			MemoryBlock b = program.getMemory().getBlock(a);
			// stay inside real memory: ELF section headers and the like live in their own spaces
			if (b == null || !a.isLoadedMemoryAddress() || b.isExternalBlock() || b.isExecute() || !b.contains(a.add(size - 1))) {
				continue;
			}
			Data d = listing.getDefinedDataAt(a);
			if (d != null && (d.getLength() > size || c.type.isEquivalent(d.getDataType()) ||
				!writable(k, d.getDataType(), SourceType.DEFAULT))) continue;
			if (d == null && listing.getDefinedDataContaining(a) != null) continue;
			Data next = listing.getDefinedDataAfter(a);
			if (next != null && next.getAddress().hasSameAddressSpace(a) &&
				next.getAddress().subtract(a) < size) continue;
			Symbol s = program.getSymbolTable().getPrimarySymbol(a);
			String name = s == null ? "DAT_" + a : s.getName();
			if (!cfg.dryRun) {
				try {
					DataUtilities.createData(program, a, c.type, size,
						d != null ? DataUtilities.ClearDataMode.CLEAR_SINGLE_DATA
								: DataUtilities.ClearDataMode.CLEAR_ALL_UNDEFINED_CONFLICT_DATA);
				}
				catch (ghidra.program.model.util.CodeUnitInsertionException x) {
					continue;
				}
			}
			fixed(k, null, a + " " + name, d == null ? DataType.DEFAULT : d.getDataType(), c);
			touched.add(a);
		}
		if (touched.isEmpty()) return;
		for (FunctionFacts f : facts.values()) {
			if (!Collections.disjoint(f.globals.keySet(), touched)) changed.add(f.entry);
		}
	}

	/** Another access starts inside this one: an array or structure, not a plain variable. */
	private static boolean overlaps(TreeMap<Address, Integer> all, Address a, int size) {
		Map.Entry<Address, Integer> n = all.higherEntry(a), p = all.lowerEntry(a);
		return n != null && n.getKey().hasSameAddressSpace(a) && n.getKey().subtract(a) < size ||
			p != null && p.getKey().hasSameAddressSpace(a) && a.subtract(p.getKey()) < p.getValue();
	}

	// ------------------------------------------------------------------ locals
	private void fixLocals(Set<Address> dirty) throws CancelledException {
		Set<Address> todo = new TreeSet<>(dirty);
		for (FunctionFacts f : facts.values()) {
			if (cfg.locals && !f.locals.isEmpty()) todo.add(f.entry);
			else if (cfg.stackFrame && hasOpenStack(f.entry)) todo.add(f.entry);
		}
		List<Function> list = functions(todo);
		int chunk = 32 * Math.max(1, Runtime.getRuntime().availableProcessors());
		for (int i = 0; i < list.size(); i += chunk) {
			List<Function> part = list.subList(i, Math.min(list.size(), i + chunk));
			long t = System.currentTimeMillis();
			for (FunctionFacts f : decompile(part, true)) {
				monitor.checkCancelled();
				applyLocals(f);
				f.frame.clear();
				for (FunctionFacts.Local l : f.locals) {
					l.symbol = null;
					l.high = null;
				}
				f.vague.clear();
				f.records = List.of();
				facts.put(f.entry, f);
			}
			if (report != null) report.println("# chunk of " + part.size() + ": " +
				(System.currentTimeMillis() - t) + " ms");
			monitor.setMessage("Undefined types: local variables " +
				Math.min(list.size(), i + chunk) + "/" + list.size());
		}
	}

	private boolean hasOpenStack(Address entry) {
		Function f = program.getFunctionManager().getFunctionAt(entry);
		if (f == null) return false;
		for (Variable v : f.getLocalVariables()) {
			if (v.isStackVariable() && Types.isOpen(v.getDataType())) return true;
		}
		return false;
	}

	private void applyLocals(FunctionFacts ff) {
		Function f = program.getFunctionManager().getFunctionAt(ff.entry);
		for (String l : ff.resultLinks) note("LINK", f, l, null, null, "stack result of the call before");
		// Callee signatures are in the program by now, so this function alone is enough
		TypeSolver solver = new TypeSolver(program, Map.of(ff.entry, ff));
		solver.solve();
		Set<HighSymbol> done = Collections.newSetFromMap(new IdentityHashMap<>());
		if (cfg.locals) {
			localObjects(f, ff, done);
			for (Iterator<FunctionFacts.Local> it = ff.locals.iterator(); it.hasNext();) {
				FunctionFacts.Local l = it.next();
				if (l.vector != null && (l.overwritten || !l.name.startsWith("in_"))) {
					String n = l.overwritten ? l.name.replaceFirst("^in_XMM", "xmm") : l.name;
					if (update(f, l.symbol, n, l.type, new Choice(l.vector, "integer vector instructions", false))) {
						stats.locals++;
						done.add(l.symbol);
						it.remove();
					}
					continue;
				}
				String name = l.name;
				if (l.name.startsWith("in_stack_")) {
					name = frameSlot(f, l.symbol);         // read in its own frame: a call's result (Go 386)
					if (name == null) continue;
				}
				else if (l.name.startsWith("in_") || l.name.startsWith("unaff_") ||
					l.name.startsWith("extraout_")) continue;
				TypeSolver.Result r = l.group == null ? null : solver.get(l.group, cfg.minStrength);
				Choice agreed = l.name.startsWith("in_stack_") ? agreedResult(ff, l.symbol, null) : null;
				Choice c = agreed != null ? agreed : r != null ? choose(r, null, l.type.getLength(), false, false)
						: buffer(l, solver);
				if (c == null) {
					c = choose(null, l.type, l.type.getLength(),
						l.group == null || solver.conflicted(l.group), cfg.integerFallback);
				}
				if (c == null || Types.isGenericPointer(c.type) && Types.isPointer(l.type)) continue;
				if (c.type.getLength() != l.type.getLength()) continue;
				if (update(f, l.symbol, name, l.type, c)) {
					stats.locals++;
					if (c.bySize) stats.fallback++;
					done.add(l.symbol);
					it.remove();
				}
			}
		}
		if (cfg.stackFrame) {
			for (HighSymbol s : ff.frame) {
				if (done.contains(s) || Types.isOpen(s.getDataType())) continue;
				DataType old = openFrameType(f, s);
				Choice agreed = s.getName().startsWith("in_stack_") ? agreedResult(ff, s, s.getDataType()) : null;
				String slot = agreed != null ? frameSlot(f, s) : null;
				if (agreed != null && slot != null) {
					if (update(f, s, slot, s.getDataType(), agreed)) stats.locals++;
					continue;
				}
				if (old == null) continue;
				if (update(f, s, s.getName(), old,
					new Choice(Types.storable(s.getDataType(), dtm), "decompiler", false))) stats.stack++;
			}
		}
	}

	/**
	 * The name for a stack slot read before it is written, if it lies in the function's own frame and no typed
	 * variable overlaps it (local_2c for offset -0x2c); null otherwise. Slots above the return address are the
	 * caller's.
	 */
	private static String frameSlot(Function f, HighSymbol s) {
		VariableStorage st = s.getStorage();
		if (st == null || !st.isStackStorage() || st.getStackOffset() >= 0) return null;
		for (Variable v : f.getAllVariables()) {
			if (v.isStackVariable() && v.getVariableStorage().intersects(st) && !Types.isOpen(v.getDataType())) {
				return null;
			}
		}
		return "local_" + Integer.toHexString(-st.getStackOffset());
	}

	/** Type of the undefined frame variables s would replace; null if it would hit a typed one. */
	private static DataType openFrameType(Function f, HighSymbol s) {
		DataType old = null;
		for (Variable v : f.getLocalVariables()) {
			if (!v.isStackVariable() || !v.getVariableStorage().intersects(s.getStorage())) continue;
			if (!Types.isOpen(v.getDataType())) return null;
			if (v.getStackOffset() == s.getStorage().getStackOffset()) old = v.getDataType();
		}
		return old;
	}

	/** Undefined stack buffer whose address goes to a typed pointer. */
	private Choice buffer(FunctionFacts.Local l, TypeSolver solver) {
		DataType found = null;
		List<TypeSolver.Result> rs = new ArrayList<>();
		for (Key k : l.addressTo) rs.add(solver.get(k, cfg.minStrength));
		for (FunctionFacts.Group g : l.addressIn) rs.add(solver.get(g, cfg.minStrength));
		int size = l.type.getLength();
		for (TypeSolver.Result r : rs) {
			if (r == null || Types.isGenericPointer(r.type()) ||
				!(Types.strip(r.type()) instanceof Pointer p)) continue;
			DataType t = Types.normalize(p.getDataType(), dtm);
			if (t == null || Types.isOpen(t)) continue;
			if (found != null && !found.isEquivalent(t)) return null;
			found = t;
		}
		if (found == null) return null;
		int len = found.getLength();
		if (len == size) return new Choice(found, "address passed", false);
		if (Types.isComposite(found) || Types.isPointer(found) || size % len != 0 ||
			len > 2 && size / len < 4) return null;
		return new Choice(new ArrayDataType(found, size / len, len, dtm), "address passed", false);
	}

	private boolean update(Function f, HighSymbol s, String name, DataType old, Choice c) {
		if (!cfg.dryRun) {
			try {
				String n = name.startsWith("xmm") ? name : rename(name, c.type);
				try {
					HighFunctionDBUtil.updateDBVariable(s, n, c.type, SourceType.ANALYSIS);
				}
				catch (DuplicateNameException e) {
					HighFunctionDBUtil.updateDBVariable(s, null, c.type, SourceType.ANALYSIS);
				}
			}
			catch (InvalidInputException | DuplicateNameException | RuntimeException e) {
				note("FAILED", f, name, old, c.type, e.getMessage());
				return false;
			}
		}
		note("FIXED", f, name, old, c.type, c.why);
		return true;
	}

	/** uVar3 that turned out to be an int becomes iVar3, as the decompiler would name it. */
	static String rename(String name, DataType dt) {
		java.util.regex.Matcher m =
			java.util.regex.Pattern.compile("[a-z]{1,4}Var(\\d+)").matcher(name);
		return m.matches() ? prefix(dt) + "Var" + m.group(1) : null;
	}

	private static String prefix(DataType dt) {
		DataType b = Types.strip(dt);
		if (b instanceof Pointer p) {
			DataType t = Types.strip(p.getDataType());
			return "p" + (t == null || t instanceof VoidDataType ? "v"
					: t instanceof Pointer ? "p" : prefix(t));
		}
		if (b instanceof BooleanDataType || b instanceof ByteDataType) return "b";
		if (b instanceof CharDataType) return "c";
		if (b instanceof FloatDataType) return "f";
		if (b instanceof AbstractFloatDataType) return "d";
		if (b instanceof Array x) return "a" + prefix(x.getDataType());
		if (b instanceof Composite) return "a";
		if (b instanceof AbstractIntegerDataType i) {
			if (!i.isSigned()) return "u";
			return i.getLength() == 8 ? "l" : i.getLength() == 2 ? "s" : "i";
		}
		return "u";
	}

	// ------------------------------------------------------------------ reporting
	private void fixed(Key k, Function f, String what, DataType old, Choice c) {
		if (c.bySize && fellBack.add(k)) stats.fallback++;
		if (records.containsKey(k) && "used as record".equals(c.why)) stats.structureUses++;
		if (counted.add(k)) {
			switch (k.kind()) {
				case PARAM -> stats.params++;
				case GLOBAL -> stats.globals++;
				case RETURN -> {
					if (c.type instanceof VoidDataType) stats.voids++;
					else stats.returns++;
				}
			}
		}
		note("FIXED", f, what, old, c.type, c.why);
	}

	private void note(String tag, Function f, String what, DataType old, DataType now,
			String why) {
		if (report == null) return;
		report.println(tag + "\t" +
			(f == null ? "global" : f.getEntryPoint() + " " + f.getName(true)) + "\t" + what +
			"\t" + (old == null ? "" : old.getName()) + " -> " + (now == null ? "" : now.getName()) +
			"\t" + (why == null ? "" : why));
	}

	private void countOpen(TypeSolver solver) {
		FunctionManager fm = program.getFunctionManager();
		for (FunctionFacts ff : facts.values()) {
			Function f = fm.getFunctionAt(ff.entry);
			boolean none = f.getSignatureSource() == SourceType.DEFAULT;
			if (ff.inconsistent) note("SKIPPED", f, "", null, null, "reads registers that are no parameters");
			for (int i = 0; i < ff.params.size(); i++) {
				Parameter p = none ? null : f.getParameter(i);
				DataType t = p != null ? p.getDataType() : ff.params.get(i).type;
				if (!Types.isOpen(t)) continue;
				stats.openParams++;
				open(f, ff.params.get(i).name, t, solver.conflict(Key.param(ff.entry, i)));
			}
			if (Types.isOpen(f.getReturnType())) {
				stats.openReturns++;
				open(f, "return", ff.returnType, solver.conflict(Key.ret(ff.entry)));
			}
			for (FunctionFacts.Local l : ff.locals) {
				stats.openLocals++;
				open(f, l.name, l.type, null);
			}
		}
		for (Address a : solver.globals().keySet()) {
			Data d = program.getListing().getDefinedDataAt(a);
			if (d != null && !Types.isOpen(d.getDataType())) continue;
			stats.openGlobals++;
			open(null, "global " + a, d == null ? null : d.getDataType(),
				solver.mixedAccess(a) ? "accessed in several sizes" : solver.conflict(Key.global(a)));
		}
	}

	private void open(Function f, String what, DataType t, String conflict) {
		note("OPEN", f, what, t, t, conflict == null ? "no evidence" : "conflict: " + conflict);
	}
}
