package undeffix;

import java.util.*;

import ghidra.program.model.address.*;
import ghidra.program.model.data.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.*;
import ghidra.program.model.symbol.*;

/**
 * Declarations of Delphi's runtime library, for functions that signatures (FLIRT, Function ID) have named. Only the types
 * of parameters that are there are set, and only if all of them have the declared size: later versions differ.
 */
final class DelphiRuntime {

	static final CategoryPath CATEGORY = new CategoryPath("/Delphi");

	/**
	 * unit.name result parameters. S String (AnsiString before Delphi 2009), A AnsiString, W WideString, C PAnsiChar,
	 * X PWideChar, P Pointer, I Integer, D Cardinal, H THandle, w Word, b Byte, c AnsiChar, B Boolean, L LongBool,
	 * d Double, z PChar (the Unicode one since Delphi 2009); + after a type: a pointer to it (var, out and string results), v no result, _ do not touch.
	 */
	private static final String DECLARATIONS = """
		System.@LStrClr _ A+|System.@LStrArrayClr _ A+ I|System.@LStrAsg _ A+ A|System.@LStrLAsg _ A+ A
		System.@NewAnsiString A I|System.@LStrFromPCharLen _ A+ C I|System.@LStrFromPWCharLen _ A+ X I
		System.@LStrFromChar _ A+ c|System.@LStrFromPChar _ A+ C|System.@LStrFromPWChar _ A+ X
		System.@LStrFromArray _ A+ C I|System.@LStrFromWStr _ A+ W|System.@LStrLen I A|System.@LStrCat _ A+ A
		System.@LStrCat3 _ A+ A A|System.@LStrCmp _ A A|System.@LStrAddRef _ A|System.@LStrToPChar C A
		System.@LStrCopy _ A I I A+|System.@LStrDelete _ A+ I I|System.@LStrInsert _ A A+ I|System.@LStrPos I A A
		System.@LStrSetLength _ A+ I|System.InternalUniqueString A A+|System.UniqueString _ S+|System.@WriteLString _ _ A I
		System.@NewWideString W I|System.@WStrClr _ W+|System.@WStrArrayClr _ W+ I|System.@WStrAsg _ W+ W
		System.@WStrFromPCharLen _ W+ C I|System.@WStrFromPWCharLen _ W+ X I|System.@WStrFromPWChar _ W+ X
		System.@WStrFromLStr _ W+ A|System.@WStrToPWChar X W|System.@WStrLen I W|System.@WStrCmp _ W W
		System.@WStrCopy _ W I I W+|System.@WStrSetLength _ W+ I|System.@WStrCat _ W+ W|System.@WStrCat3 _ W+ W W
		System.Move _ P P I|System.@FillChar _ P I c|System.ParamCount I|System.ParamStr _ I S+|System.GetParamStr z z S+
		System.@GetMem P I|System.@FreeMem _ P|System.@ReallocMem _ P+ I|System.SysGetMem P I|System.SysFreeMem I P
		System.SysReallocMem P P I|System.LoadResString _ P S+|System.UTF8Encode _ _ A+|System.UTF8Decode _ A W+
		System.AnsiToUtf8 _ S A+|System.Utf8ToAnsi _ A S+|System.UnicodeToUtf8 D C D X D|System.Utf8ToUnicode D X D C D
		System.FindHInstance H P|System.LoadResourceModule H z|System.ToLongPath z z|System.@RunError _ b|System.@ValLong I S I+
		SysUtils.UpperCase _ S S+|SysUtils.LowerCase _ S S+|SysUtils.AnsiUpperCase _ S S+|SysUtils.AnsiLowerCase _ S S+
		SysUtils.CompareStr I S S|SysUtils.CompareText I S S|SysUtils.SameText B S S|SysUtils.AnsiCompareStr I S S
		SysUtils.AnsiCompareText I S S|SysUtils.AnsiSameText B S S|SysUtils.AnsiSameStr B S S|SysUtils.CompareMem B P P I
		SysUtils.Trim _ S S+|SysUtils.TrimLeft _ S S+|SysUtils.TrimRight _ S S+|SysUtils.QuotedStr _ S S+
		SysUtils.IntToStr _ I S+|SysUtils.IntToHex _ I I S+|SysUtils.StrToInt I S|SysUtils.StrToIntDef I S I
		SysUtils.TryStrToInt B S I+|SysUtils.BoolToStr _ B B S+|SysUtils.StrToBool B S|SysUtils.TryStrToBool B S B+
		SysUtils.FileOpen I S D|SysUtils.FileCreate I S|SysUtils.FileRead I I P D|SysUtils.FileWrite I I P D
		SysUtils.FileSeek I I I I|SysUtils.FileClose _ I|SysUtils.FileAge I S|SysUtils.FileExists B S
		SysUtils.DirectoryExists B S|SysUtils.ForceDirectories B S|SysUtils.CreateDir B S|SysUtils.RemoveDir B S
		SysUtils.DeleteFile B S|SysUtils.RenameFile B S S|SysUtils.GetCurrentDir _ S+|SysUtils.SetCurrentDir B S
		SysUtils.GetEnvironmentVariable _ S S+|SysUtils.LastDelimiter I S S|SysUtils.ChangeFileExt _ S S S+
		SysUtils.ExtractFilePath _ S S+|SysUtils.ExtractFileDir _ S S+|SysUtils.ExtractFileName _ S S+
		SysUtils.ExtractFileExt _ S S+|SysUtils.ExtractFileDrive _ S S+|SysUtils.ExpandFileName _ S S+
		SysUtils.IncludeTrailingPathDelimiter _ S S+|SysUtils.ExcludeTrailingPathDelimiter _ S S+
		SysUtils.IncludeTrailingBackslash _ S S+|SysUtils.ExcludeTrailingBackslash _ S S+
		SysUtils.StringReplace _ S S S b S+|SysUtils.WrapText _ S S S I S+|SysUtils.SysErrorMessage _ I S+
		SysUtils.StrLen D C|SysUtils.StrEnd C C|SysUtils.StrMove C C C D|SysUtils.StrCopy C C C|SysUtils.StrLCopy C C C D
		SysUtils.StrECopy C C C|SysUtils.StrPCopy C C A|SysUtils.StrPLCopy C C A D|SysUtils.StrCat C C C
		SysUtils.StrLCat C C C D|SysUtils.StrComp I C C|SysUtils.StrIComp I C C|SysUtils.StrLComp I C C D
		SysUtils.StrLIComp I C C D|SysUtils.StrScan C C c|SysUtils.StrRScan C C c|SysUtils.StrPos C C C|SysUtils.StrUpper C C
		SysUtils.StrLower C C|SysUtils.StrPas _ C A+|SysUtils.StrAlloc C D|SysUtils.StrNew C C|SysUtils.StrDispose _ C
		SysUtils.StrBufSize D C|SysUtils.Format _ S P I S+|SysUtils.FmtStr _ S+ S P I|SysUtils.FormatBuf D P D P D P I
		SysUtils.TextToFloat B C P b|SysUtils.GetLocaleStr _ I I S S+|SysUtils.ByteType b S I|SysUtils.StrByteType b C D
		SysUtils.ByteToCharLen I S I|SysUtils.ByteToCharIndex I S I|SysUtils.CountChars I S I|SysUtils.CharToByteLen I S I
		SysUtils.CharToByteIndex I S I|SysUtils.StrCharLength I C|SysUtils.NextCharIndex I S I|SysUtils.AnsiPos I S S
		SysUtils.AnsiStrPos C C C|SysUtils.AnsiStrScan C C c|SysUtils.LCIDToCodePage D D|SysUtils.Win32Check L L
		SysUtils.DateTimeToString _ S+ S d|SysUtils.IsLeapYear B w|SysUtils.ScanBlanks _ S I+|SysUtils.ScanNumber B S I+ w+ b+
		SysUtils.ScanString B S I+ S|SysUtils.ScanChar B S I+ c|SysUtils.GetDateOrder b S|SysUtils.ScanToNumber _ S I+
		System.@UStrClr _ U+|System.@UStrArrayClr _ U+ I|System.@UStrAddRef _ U|System.@UStrAsg _ U+ U|System.@UStrLAsg _ U+ U
		System.@NewUnicodeString U I|System.@UStrFromPWCharLen _ U+ X I|System.@UStrFromPCharLen _ U+ C I
		System.@UStrFromPWChar _ U+ X|System.@UStrFromPChar _ U+ C|System.@UStrFromWChar _ U+ _|System.@UStrFromChar _ U+ c
		System.@UStrFromWArray _ U+ X I|System.@UStrFromArray _ U+ C I|System.@UStrFromLStr _ U+ A|System.@UStrFromWStr _ U+ W
		System.@UStrToPWChar X U|System.@UStrLen I U|System.@UStrCat _ U+ U|System.@UStrCat3 _ U+ U U|System.@UStrCmp _ U U
		System.@UStrEqual _ U U|System.@UStrCopy _ U I I U+|System.@UStrDelete _ U+ I I|System.@UStrInsert _ U U+ I
		System.@UStrPos I U U|System.@UStrSetLength _ U+ I|System.@WStrFromUStr _ W+ U|System.InternalUniqueStringU U U+
		System.InternalUniqueStringA A A+|System.UniqueStringU _ U+|System.UniqueStringA _ A+|System.@WriteUString _ _ U I
		System.@WriteBytes _ _ P I|System.@PCharLen I C|System.@PWCharLen I X
		""";

	/** Since Delphi 2009 the same code exists for both kinds of string, and signatures cannot tell which one it is. */
	private static final Set<String> TWINS = Set.of("Clr", "ArrayClr", "AddRef", "Asg", "LAsg", "Len", "ToPChar", "ToPWChar");
	/** Since then these come in two versions, for PAnsiChar and PWideChar. */
	private static final Set<String> OVERLOADED = Set.of("StrLen", "StrEnd", "StrMove", "StrCopy", "StrLCopy", "StrECopy",
		"StrPCopy", "StrPLCopy", "StrCat", "StrLCat", "StrComp", "StrIComp", "StrLComp", "StrLIComp", "StrScan", "StrRScan",
		"StrPos", "StrUpper", "StrLower", "StrPas", "StrAlloc", "StrNew", "StrDispose", "StrBufSize", "TextToFloat",
		"StrByteType", "StrCharLength", "AnsiStrPos", "AnsiStrScan");

	private static final byte[] LSTR_LEN = { (byte) 0x85, (byte) 0xc0, 0x74, 3, (byte) 0x8b, 0x40, (byte) 0xfc, (byte) 0xc3 };
	private static final byte[] LSTR_TO_PCHAR = { (byte) 0x85, (byte) 0xc0, 0x74, 2, (byte) 0xc3, 0, (byte) 0xb8 };

	private final Program program;
	private final DataTypeManager dtm;
	private final Map<String, String[]> table = new HashMap<>();
	private boolean unicode;

	DelphiRuntime(Program program) {
		this.program = program;
		this.dtm = program.getDataTypeManager();
	}

	static boolean isDelphi(Program p) {
		return p.getDefaultPointerSize() == 4 && p.getCompilerSpec().getCompilerSpecID().getIdAsString().equals("borlanddelphi");
	}

	/** Can there be Delphi string constants? 64-bit programs do not say what they were made with. */
	static boolean mayHaveStrings(Program p) {
		return isDelphi(p) || p.getDefaultPointerSize() == 8 && String.valueOf(p.getExecutableFormat()).contains("(PE)") &&
			p.getLanguage().getProcessor().toString().equals("x86");
	}

	/**
	 * Type of the string constant at a, null if there is none. In front of the characters are their number and a reference
	 * count of -1, since Delphi 2009 also the size of a character and the code page.
	 */
	static DataType constantType(Program p, Address a) {
		if (!mayHaveStrings(p) || a.getOffset() % 4 != 0) return null;
		try {
			Memory m = p.getMemory();
			if (m.getInt(a.subtract(8), false) != -1) return null;
			int n = m.getInt(a.subtract(4), false), size = m.getShort(a.subtract(10), false);
			boolean wide = size == 2 && m.getShort(a.subtract(12), false) == 1200;
			int page = m.getShort(a.subtract(12), false) & 0xffff;
			if (!isDelphi(p) && !wide && (size != 1 || page != 0 && page != 65001 && page != 65535 && page != 20127 &&
				(page < 1250 || page > 1258) && (page < 874 || page > 950))) return null;
			if (n <= 0 || n > 0x100000 || (wide ? m.getShort(a.add(2L * n), false) : m.getByte(a.add(n))) != 0) return null;
			for (int i = 0; i < Math.min(n, 64); i++) {
				if ((wide ? m.getShort(a.add(2L * i), false) : m.getByte(a.add(i))) == 0) return null;
			}
			return new DelphiRuntime(p).type(wide ? "U" : "A");
		}
		catch (MemoryAccessException | AddressOutOfBoundsException e) {
			return null;
		}
	}

	private final Map<Function, String[]> found = new LinkedHashMap<>();

	/** Declarations for functions that have no signature at all yet: type by parameter number, null where unknown. */
	Map<Address, DataType[]> withoutSignature() {
		Map<Address, DataType[]> out = new LinkedHashMap<>();
		found.forEach((f, d) -> {
			if (f.getSignatureSource() != SourceType.DEFAULT) return;
			DataType[] t = new DataType[d.length - 2];
			for (int i = 0; i < t.length; i++) t[i] = type(d[i + 2]);
			out.put(f.getEntryPoint(), t);
		});
		return out;
	}

	/** Functions with types taken from their declaration. */
	Set<Function> apply(boolean dryRun) {
		Set<Function> done = new LinkedHashSet<>();
		List<Function> named = new ArrayList<>();
		int system = 0;
		FunctionManager fm = program.getFunctionManager();
		for (Function f : fm.getFunctions(true)) {
			String n = f.getName(true).replace("::", ".");
			if (n.startsWith("System.@")) system++;
			unicode |= n.startsWith("System.@UStr") || n.equals("System.@NewUnicodeString") || n.equals("System.@WriteUString");
			named.add(f);
		}
		if (system < 5) return done;               // not Delphi, or nobody has named its library
		for (String d : DECLARATIONS.strip().split("[|\\n]")) {
			String[] p = d.strip().split(" ");
			table.put(p[0], p);
		}
		Function next = null;
		for (int i = named.size() - 1; i >= 0; i--) {
			Function f = named.get(i);
			String n = f.getName(true).replace("::", ".");
			String[] d = n.startsWith(CONFLICT) ? agreed(f) : declaration(n);
			if (d == null && !unicode && f.getSymbol().getSource() == SourceType.DEFAULT) {
				// too short for a signature. The same code gives the length of dynamic arrays, elsewhere in the unit.
				if (starts(f, LSTR_TO_PCHAR)) d = table.get("System.@LStrToPChar");
				else if (starts(f, LSTR_LEN) && next != null && next.getName(true).replace("::", ".").equals("System.@LStrCat")) {
					d = table.get("System.@LStrLen");
				}
			}
			next = f;
			if (d != null && !f.isThunk()) found.put(f, d);
			if (d != null && !f.isThunk() && set(f, d, dryRun)) done.add(f);
		}
		return done;
	}

	/** Function ID found several functions with this code and took one of their names. */
	private static final String CONFLICT = "FID_conflict:";

	private String[] declaration(String name) {
		return unicode && ambiguous(name) ? null : table.get(name);
	}

	/**
	 * What the declarations of all the functions have in common that it can be. Function ID lists them in the comment, unless
	 * there are too many.
	 */
	private String[] agreed(Function f) {
		String c = f.getComment();
		if (c == null || !c.contains("Multiple Matches")) return null;
		String[] all = null;
		boolean first = true;
		for (String line : c.strip().split("\\s*\n\\s*")) {
			if (first) {
				first = false;                     // Library Function - Multiple Matches With ...
				continue;
			}
			if (line.isBlank()) continue;
			if (line.startsWith("Libraries:") || line.startsWith("Library:")) break;
			String[] d = declaration(line.strip().replace("::", "."));
			if (d == null || all != null && d.length != all.length) return null;
			if (all == null) all = d.clone();
			for (int i = 1; i < d.length; i++) if (!all[i].equals(d[i])) all[i] = "_";
		}
		return all;
	}

	private static boolean ambiguous(String n) {
		if (n.startsWith("System.@LStr") || n.startsWith("System.@UStr")) return TWINS.contains(n.substring(12));
		return n.startsWith("SysUtils.") && OVERLOADED.contains(n.substring(9));
	}

	private boolean starts(Function f, byte[] code) {
		byte[] b = new byte[code.length];
		try {
			return program.getMemory().getBytes(f.getEntryPoint(), b) == b.length && Arrays.equals(b, code);
		}
		catch (MemoryAccessException e) {
			return false;
		}
	}

	private boolean set(Function f, String[] d, boolean dryRun) {
		Parameter[] ps = f.getParameters();
		SourceType src = f.getSignatureSource();
		if (src != SourceType.ANALYSIS || ps.length != d.length - 2) return false;
		DataType[] types = new DataType[ps.length];
		for (int i = 0; i < ps.length; i++) {
			types[i] = type(d[i + 2]);
			if (types[i] == null) continue;
			int have = ps[i].getLength(), want = types[i].getLength();
			// "undefined4" may hold a byte, never the other way round
			if (have != want && !(have == 4 && want < 4 && ps[i].isRegisterVariable())) return false;
			if (have != want) types[i] = null;
		}
		if (dryRun) return true;
		boolean changed = false;
		try {
			for (int i = 0; i < ps.length; i++) {
				if (types[i] == null || ps[i].getSource() == SourceType.USER_DEFINED || ps[i].getDataType().isEquivalent(types[i])) continue;
				ps[i].setDataType(types[i], SourceType.ANALYSIS);
				changed = true;
			}
			DataType r = type(d[1]), old = f.getReturnType();
			if (r != null && !(old instanceof VoidDataType) && !old.isEquivalent(r) &&
				(old.getLength() == r.getLength() || Types.isUndefined(old) && !f.hasCustomVariableStorage())) {
				f.setReturnType(r, SourceType.ANALYSIS);
				changed = true;
			}
		}
		catch (ghidra.util.exception.InvalidInputException e) {
			return changed;
		}
		return changed;
	}

	private DataType type(String t) {
		if (t.endsWith("+")) return pointer(type(t.substring(0, t.length() - 1)));
		return switch (t) {
			case "S" -> type(unicode ? "U" : "A");
			case "A" -> named("AnsiString", pointer(CharDataType.dataType));
			case "U" -> named("UnicodeString", pointer(WideChar16DataType.dataType));
			case "W" -> named("WideString", pointer(WideChar16DataType.dataType));
			case "z" -> type(unicode ? "X" : "C");
			case "C" -> pointer(CharDataType.dataType);
			case "X" -> pointer(WideChar16DataType.dataType);
			case "P" -> pointer(VoidDataType.dataType);
			case "H" -> named("THandle", pointer(VoidDataType.dataType));
			case "I" -> IntegerDataType.dataType;
			case "D" -> UnsignedIntegerDataType.dataType;
			case "w" -> WordDataType.dataType;
			case "b" -> ByteDataType.dataType;
			case "c" -> CharDataType.dataType;
			case "B" -> BooleanDataType.dataType;
			case "L" -> IntegerDataType.dataType;
			case "d" -> DoubleDataType.dataType;
			default -> null;
		};
	}

	private DataType pointer(DataType t) {
		return new PointerDataType(t, dtm);
	}

	private DataType named(String n, DataType t) {
		return dtm.resolve(new TypedefDataType(CATEGORY, n, t, dtm), DataTypeConflictHandler.KEEP_HANDLER);
	}
}
