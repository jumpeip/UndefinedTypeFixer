package undeffix;

import java.util.*;

import ghidra.program.model.data.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.MemoryAccessException;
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
	 * d Double; + after a type: a pointer to it (var, out and string results), v no result, _ do not touch.
	 */
	private static final String DECLARATIONS = """
		System.@LStrClr _ A+|System.@LStrArrayClr _ A+ I|System.@LStrAsg _ A+ A|System.@LStrLAsg _ A+ A
		System.@NewAnsiString A I|System.@LStrFromPCharLen _ A+ C I|System.@LStrFromPWCharLen _ A+ X I
		System.@LStrFromChar _ A+ c|System.@LStrFromPChar _ A+ C|System.@LStrFromPWChar _ A+ X
		System.@LStrFromArray _ A+ C I|System.@LStrFromWStr _ A+ W|System.@LStrLen I A|System.@LStrCat _ A+ A
		System.@LStrCat3 _ A+ A A|System.@LStrCmp _ A A|System.@LStrAddRef _ A|System.@LStrToPChar C A
		System.@LStrCopy _ A I I A+|System.@LStrDelete _ A+ I I|System.@LStrInsert _ A A+ I|System.@LStrPos I A A
		System.@LStrSetLength _ A+ I|System.InternalUniqueString A A+|System.UniqueString _ A+|System.@WriteLString _ _ A I
		System.@NewWideString W I|System.@WStrClr _ W+|System.@WStrArrayClr _ W+ I|System.@WStrAsg _ W+ W
		System.@WStrFromPCharLen _ W+ C I|System.@WStrFromPWCharLen _ W+ X I|System.@WStrFromPWChar _ W+ X
		System.@WStrFromLStr _ W+ A|System.@WStrToPWChar X W|System.@WStrLen I W|System.@WStrCmp _ W W
		System.@WStrCopy _ W I I W+|System.@WStrSetLength _ W+ I|System.@WStrCat _ W+ W|System.@WStrCat3 _ W+ W W
		System.Move _ P P I|System.@FillChar _ P I c|System.ParamCount I|System.ParamStr _ I A+|System.GetParamStr C C A+
		System.@GetMem P I|System.@FreeMem _ P|System.@ReallocMem _ P+ I|System.SysGetMem P I|System.SysFreeMem I P
		System.SysReallocMem P P I|System.LoadResString _ P A+|System.UTF8Encode _ W A+|System.UTF8Decode _ A W+
		System.AnsiToUtf8 _ A A+|System.Utf8ToAnsi _ A A+|System.UnicodeToUtf8 D C D X D|System.Utf8ToUnicode D X D C D
		System.FindHInstance H P|System.LoadResourceModule H C|System.ToLongPath C C|System.@RunError _ b|System.@ValLong I A I+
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
		""";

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

	/** Functions with types taken from their declaration. */
	Set<Function> apply(boolean dryRun) {
		Set<Function> done = new LinkedHashSet<>();
		List<Function> named = new ArrayList<>();
		int system = 0;
		FunctionManager fm = program.getFunctionManager();
		for (Function f : fm.getFunctions(true)) {
			String n = f.getName(true).replace("::", ".");
			if (n.startsWith("System.@")) system++;
			unicode |= n.startsWith("System.@UStr");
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
			String[] d = table.get(n);
			if (d == null && f.getSymbol().getSource() == SourceType.DEFAULT) {
				// too short for a signature. The same code gives the length of dynamic arrays, elsewhere in the unit.
				if (starts(f, LSTR_TO_PCHAR)) d = table.get("System.@LStrToPChar");
				else if (starts(f, LSTR_LEN) && next != null && next.getName(true).replace("::", ".").equals("System.@LStrCat")) {
					d = table.get("System.@LStrLen");
				}
			}
			next = f;
			if (d != null && !f.isThunk() && set(f, d, dryRun)) done.add(f);
		}
		return done;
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
