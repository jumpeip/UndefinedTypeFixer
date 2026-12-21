package undeffix;

import java.io.*;
import java.nio.charset.StandardCharsets;

import ghidra.app.services.*;
import ghidra.app.util.importer.MessageLog;
import ghidra.framework.options.Options;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Program;
import ghidra.util.Msg;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** Runs {@link TypeFixer} once every other analyzer is done. */
public class UndefinedTypeAnalyzer extends AbstractAnalyzer {

	static final int PRIORITY = Integer.MAX_VALUE;
	static final String NAME = "Undefined Type Fixer";
	private static final String DESCRIPTION =
		"Runs after all other analyzers. Decompiles every function and replaces undefined " +
			"parameter, return, local, stack and global types with types inferred from p-code " +
			"data flow within and between functions.";

	static final String OPT_STRENGTH = "Minimum confidence (percent)";
	static final String OPT_ROUNDS = "Maximum rounds";
	static final String OPT_TIMEOUT = "Decompiler timeout (sec)";
	static final String OPT_SIGNATURES = "Fix parameters and returns";
	static final String OPT_USER = "Fix undefined types in user-defined signatures";
	static final String OPT_VOID = "Set void returns";
	static final String OPT_LOCALS = "Fix local variables";
	static final String OPT_STACK = "Fix stack frame variables";
	static final String OPT_GLOBALS = "Fix global variables";
	static final String OPT_STRUCTS = "Create structures";
	static final String OPT_CLASSES = "Recover classes from RTTI";
	static final String OPT_NOTES = "Bookmark constructors and destructors";
	static final String OPT_STD = "Recognize std::string and std::vector";
	static final String OPT_RETYPE = "Replace vague types set by other analyzers with structures";
	static final String OPT_FALLBACK = "Use integers when nothing is known";
	static final String OPT_TEB = "Type the Windows thread block (FS, GS)";
	static final String OPT_DELPHI = "Declare Delphi library functions";
	static final String OPT_REPORT = "Report file";

	private final TypeFixer.Settings cfg = new TypeFixer.Settings();
	private String reportPath = "";

	public UndefinedTypeAnalyzer() {
		super(NAME, DESCRIPTION, AnalyzerType.FUNCTION_ANALYZER);
		// Well behind LOW_PRIORITY, the default of analyzers that do not choose one
		setPriority(new AnalysisPriority("LAST", PRIORITY));
		setDefaultEnablement(true);
		setSupportsOneTimeAnalysis();
	}

	@Override
	public boolean canAnalyze(Program program) {
		return program.getLanguage().supportsPcode();
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		PrintWriter report = null;
		try {
			if (!reportPath.isBlank()) {
				report = new PrintWriter(
					new FileWriter(reportPath.trim(), StandardCharsets.UTF_8, true));
				report.println("# " + program.getName() + "  " + program.getExecutablePath());
			}
			TypeFixer fixer = new TypeFixer(program, cfg, monitor, report);
			fixer.run(set);
			if (fixer.stats.functions == 0) return true;
			String msg = NAME + ": " + fixer.stats;
			Msg.info(this, msg);
			if (report != null) report.println("# " + msg);
			return true;
		}
		catch (IOException e) {
			log.appendMsg(NAME + ": cannot write report " + reportPath + ": " + e.getMessage());
			return false;
		}
		finally {
			if (report != null) report.close();
		}
	}

	@Override
	public void registerOptions(Options o, Program program) {
		o.registerOption(OPT_STRENGTH, percent(), null,
			"Evidence weaker than this leaves a variable undefined. 30 accepts plain number " +
				"use as an integer; 60 and up keeps mostly typed pointers, floats and named types.");
		o.registerOption(OPT_ROUNDS, cfg.maxRounds, null,
			"Each round decompiles the functions affected by the previous one again.");
		o.registerOption(OPT_TIMEOUT, cfg.timeoutSecs, null, "Per function.");
		o.registerOption(OPT_SIGNATURES, cfg.signatures, null,
			"Commit parameter and return types. Functions without a signature get the " +
				"decompiler's parameter list.");
		o.registerOption(OPT_USER, cfg.userSignatures, null,
			"Also fill in undefined types in signatures you edited. Defined types are never " +
				"changed.");
		o.registerOption(OPT_VOID, cfg.voidReturns, null,
			"Set void where the function returns nothing and no caller uses a result.");
		o.registerOption(OPT_LOCALS, cfg.locals, null,
			"Retype local variables the decompiler shows as undefined.");
		o.registerOption(OPT_STACK, cfg.stackFrame, null,
			"Copy types the decompiler already knows to undefined variables in the stack frame " +
				"shown in the listing.");
		o.registerOption(OPT_GLOBALS, cfg.globals, null,
			"Create data at globals that have no type yet. Existing typed data is kept.");
		o.registerOption(OPT_STRUCTS, cfg.structures, null,
			"Create a structure for pointers accessed at fixed offsets and use it wherever the " +
				"same object is passed. They are put in the category " + Records.CATEGORY + ".");
		o.registerOption(OPT_CLASSES, cfg.classes, null,
			"Microsoft, GCC and Clang C++. Fill in the structure of every class with a virtual " +
				"function table, including inherited members, and turn unnamed virtual " +
				"functions, constructors and destructors into __thiscall methods. Creates " +
				"functions that only a table refers to, and corrects constructors that " +
				"Function ID took for another class's. Microsoft programs need the RTTI analyzer.");
		o.registerOption(OPT_NOTES, cfg.annotate, null,
			"Also adds a comment where a constructor or destructor was inlined.");
		o.registerOption(OPT_STD, cfg.stdTypes, null,
			"Microsoft C++ only. Recognized by how the members are used.");
		o.registerOption(OPT_RETYPE, cfg.retypeAnalysis, null,
			"Also use structures where an analyzer (usually Decompiler Parameter ID) had set " +
				"longlong, void * or similar. Types you set yourself are never changed.");
		o.registerOption(OPT_FALLBACK, cfg.integerFallback, null,
			"Give values without any evidence an unsigned integer of their size. This removes " +
				"more undefined types, but these are guesses.");
		o.registerOption(OPT_TEB, cfg.threadBlock, null,
			"Windows user mode programs, and raw binaries imported with a Windows compiler: FS_OFFSET " +
				"(x86) and GS_OFFSET (x64) become TEB *, with the PEB, the list of modules and the process parameters.");
		o.registerOption(OPT_DELPHI, cfg.delphi, null,
			"Gives functions of System and SysUtils their declared types (AnsiString, PChar, ...). They need their names " +
				"first, for example from FLIRT signatures.");
		o.registerOption(OPT_REPORT, reportPath, null,
			"Optional text file listing every change, the reason for it, and what stayed " +
				"undefined. Appended to.");
	}

	private int percent() {
		return (int) Math.round(cfg.minStrength * 100);
	}

	@Override
	public void optionsChanged(Options o, Program program) {
		cfg.minStrength = Math.max(1, Math.min(100, o.getInt(OPT_STRENGTH, percent()))) / 100.0;
		cfg.maxRounds = Math.max(1, o.getInt(OPT_ROUNDS, cfg.maxRounds));
		cfg.timeoutSecs = Math.max(1, o.getInt(OPT_TIMEOUT, cfg.timeoutSecs));
		cfg.signatures = o.getBoolean(OPT_SIGNATURES, cfg.signatures);
		cfg.userSignatures = o.getBoolean(OPT_USER, cfg.userSignatures);
		cfg.voidReturns = o.getBoolean(OPT_VOID, cfg.voidReturns);
		cfg.locals = o.getBoolean(OPT_LOCALS, cfg.locals);
		cfg.stackFrame = o.getBoolean(OPT_STACK, cfg.stackFrame);
		cfg.globals = o.getBoolean(OPT_GLOBALS, cfg.globals);
		cfg.structures = o.getBoolean(OPT_STRUCTS, cfg.structures);
		cfg.classes = o.getBoolean(OPT_CLASSES, cfg.classes);
		cfg.annotate = o.getBoolean(OPT_NOTES, cfg.annotate);
		cfg.stdTypes = o.getBoolean(OPT_STD, cfg.stdTypes);
		cfg.retypeAnalysis = o.getBoolean(OPT_RETYPE, cfg.retypeAnalysis);
		cfg.integerFallback = o.getBoolean(OPT_FALLBACK, cfg.integerFallback);
		cfg.threadBlock = o.getBoolean(OPT_TEB, cfg.threadBlock);
		cfg.delphi = o.getBoolean(OPT_DELPHI, cfg.delphi);
		reportPath = o.getString(OPT_REPORT, reportPath);
	}
}
