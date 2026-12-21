package undeffix;

import java.util.*;

import ghidra.program.model.data.*;

/**
 * Thread and process environment blocks as user mode code sees them through FS (x86) and GS (x64).
 * Ghidra's own archives only have an empty _TEB. The layout is that of Windows 10 and 11; what
 * programs commonly read has had the same place since Windows 7 or earlier. Undocumented gaps stay undefined.
 *
 * The archives in data/typeinfo/win32 are made from this by test/make_gdt.sh.
 */
public final class WindowsTypes {

	public static final CategoryPath CATEGORY = new CategoryPath("/Windows/TEB");

	/**
	 * One member per entry: offset on x86, on x64 (hex), type, name. "-" where a member does not exist.
	 * P void *, H HANDLE, Z pointer sized number, D DWORD, W WORD, B BYTE, T BOOLEAN, Q 64 bits, U UNICODE_STRING,
	 * L LIST_ENTRY, G GUID, C wchar_t, S *: pointer to structure S, S: the structure itself, [n] or [n32/n64]: array.
	 */
	private static final String[][] LAYOUT = {
		{ "UNICODE_STRING", "8", "10", "0 0 W Length", "2 2 W MaximumLength", "4 8 C* Buffer" },
		{ "LIST_ENTRY", "8", "10", "0 0 LIST_ENTRY* Flink", "4 8 LIST_ENTRY* Blink" },
		{ "GUID", "10", "10", "0 0 D Data1", "4 4 W Data2", "6 6 W Data3", "8 8 B[8] Data4" },
		{ "CLIENT_ID", "8", "10", "0 0 H UniqueProcess", "4 8 H UniqueThread" },
		{ "CURDIR", "c", "18", "0 0 U DosPath", "8 10 H Handle" },
		{ "EXCEPTION_REGISTRATION_RECORD", "8", "10", "0 0 EXCEPTION_REGISTRATION_RECORD* Next",
			"4 8 P Handler" },

		{ "RTL_USER_PROCESS_PARAMETERS", "90", "f0",
			"0 0 D MaximumLength", "4 4 D Length", "8 8 D Flags", "c c D DebugFlags",
			"10 10 H ConsoleHandle", "14 18 D ConsoleFlags", "18 20 H StandardInput",
			"1c 28 H StandardOutput", "20 30 H StandardError", "24 38 CURDIR CurrentDirectory",
			"30 50 U DllPath", "38 60 U ImagePathName", "40 70 U CommandLine", "48 80 P Environment",
			"4c 88 D StartingX", "50 8c D StartingY", "54 90 D CountX", "58 94 D CountY",
			"5c 98 D CountCharsX", "60 9c D CountCharsY", "64 a0 D FillAttribute",
			"68 a4 D WindowFlags", "6c a8 D ShowWindowFlags", "70 b0 U WindowTitle",
			"78 c0 U DesktopInfo", "80 d0 U ShellInfo", "88 e0 U RuntimeData" },

		{ "LDR_DATA_TABLE_ENTRY", "98", "110",
			"0 0 LDR_LOAD_ORDER_LINKS InLoadOrderLinks",
			"8 10 LDR_MEMORY_ORDER_LINKS InMemoryOrderLinks",
			"10 20 LDR_INIT_ORDER_LINKS InInitializationOrderLinks",
			"18 30 P DllBase", "1c 38 P EntryPoint", "20 40 D SizeOfImage", "24 48 U FullDllName",
			"2c 58 U BaseDllName", "34 68 D Flags", "38 6c W ObsoleteLoadCount", "3a 6e W TlsIndex",
			"3c 70 L HashLinks", "44 80 D TimeDateStamp", "48 88 P EntryPointActivationContext",
			"4c 90 P Lock", "50 98 P DdagNode", "54 a0 L NodeModuleLink", "5c b0 P LoadContext",
			"60 b8 P ParentDllBase", "64 c0 P SwitchBackContext", "80 f8 Z OriginalBase",
			"88 100 Q LoadTime", "90 108 D BaseNameHashValue", "94 10c D LoadReason" },
		{ "LDR_LOAD_ORDER_LINKS", "8", "10", "0 0 LDR_DATA_TABLE_ENTRY* Flink",
			"4 8 LDR_DATA_TABLE_ENTRY* Blink" },
		{ "LDR_MEMORY_ORDER_LINKS", "8", "10", "0 0 LDR_ENTRY_FROM_MEMORY_ORDER* Flink",
			"4 8 LDR_ENTRY_FROM_MEMORY_ORDER* Blink" },
		{ "LDR_INIT_ORDER_LINKS", "8", "10", "0 0 LDR_ENTRY_FROM_INIT_ORDER* Flink",
			"4 8 LDR_ENTRY_FROM_INIT_ORDER* Blink" },
		// The two lists lead into the middle of an entry: the rest of it, counted from there
		{ "LDR_ENTRY_FROM_MEMORY_ORDER", "90", "100",
			"0 0 LDR_MEMORY_ORDER_LINKS InMemoryOrderLinks",
			"8 10 LDR_INIT_ORDER_LINKS InInitializationOrderLinks",
			"10 20 P DllBase", "14 28 P EntryPoint", "18 30 D SizeOfImage", "1c 38 U FullDllName",
			"24 48 U BaseDllName", "2c 58 D Flags", "30 5c W ObsoleteLoadCount", "32 5e W TlsIndex",
			"3c 70 D TimeDateStamp", "88 f8 D BaseNameHashValue" },
		{ "LDR_ENTRY_FROM_INIT_ORDER", "88", "f0",
			"0 0 LDR_INIT_ORDER_LINKS InInitializationOrderLinks",
			"8 10 P DllBase", "c 18 P EntryPoint", "10 20 D SizeOfImage", "14 28 U FullDllName",
			"1c 38 U BaseDllName", "24 48 D Flags", "28 4c W ObsoleteLoadCount", "2a 4e W TlsIndex",
			"34 60 D TimeDateStamp", "80 e8 D BaseNameHashValue" },
		{ "PEB_LDR_DATA", "30", "58", "0 0 D Length", "4 4 T Initialized", "8 8 H SsHandle",
			"c 10 LDR_LOAD_ORDER_LINKS InLoadOrderModuleList",
			"14 20 LDR_MEMORY_ORDER_LINKS InMemoryOrderModuleList",
			"1c 30 LDR_INIT_ORDER_LINKS InInitializationOrderModuleList",
			"24 40 P EntryInProgress", "28 48 T ShutdownInProgress", "2c 50 H ShutdownThreadId" },

		{ "PEB", "250", "388",
			"0 0 T InheritedAddressSpace", "1 1 T ReadImageFileExecOptions", "2 2 T BeingDebugged",
			"3 3 B BitField", "4 8 H Mutant", "8 10 P ImageBaseAddress", "c 18 PEB_LDR_DATA* Ldr",
			"10 20 RTL_USER_PROCESS_PARAMETERS* ProcessParameters", "14 28 P SubSystemData",
			"18 30 H ProcessHeap", "1c 38 P FastPebLock", "20 40 P AtlThunkSListPtr", "24 48 P IFEOKey",
			"28 50 D CrossProcessFlags", "2c 58 P KernelCallbackTable", "30 60 D SystemReserved",
			"34 64 D AtlThunkSListPtr32", "38 68 P ApiSetMap", "3c 70 D TlsExpansionCounter",
			"40 78 P TlsBitmap", "44 80 D[2] TlsBitmapBits", "4c 88 P ReadOnlySharedMemoryBase",
			"50 90 P SharedData", "54 98 P ReadOnlyStaticServerData", "58 a0 P AnsiCodePageData",
			"5c a8 P OemCodePageData", "60 b0 P UnicodeCaseTableData", "64 b8 D NumberOfProcessors",
			"68 bc D NtGlobalFlag", "70 c0 Q CriticalSectionTimeout", "78 c8 Z HeapSegmentReserve",
			"7c d0 Z HeapSegmentCommit", "80 d8 Z HeapDeCommitTotalFreeThreshold",
			"84 e0 Z HeapDeCommitFreeBlockThreshold", "88 e8 D NumberOfHeaps",
			"8c ec D MaximumNumberOfHeaps", "90 f0 H* ProcessHeaps", "94 f8 P GdiSharedHandleTable",
			"98 100 P ProcessStarterHelper", "9c 108 D GdiDCAttributeList", "a0 110 P LoaderLock",
			"a4 118 D OSMajorVersion", "a8 11c D OSMinorVersion", "ac 120 W OSBuildNumber",
			"ae 122 W OSCSDVersion", "b0 124 D OSPlatformId", "b4 128 D ImageSubsystem",
			"b8 12c D ImageSubsystemMajorVersion", "bc 130 D ImageSubsystemMinorVersion",
			"c0 138 Z ActiveProcessAffinityMask", "c4 140 D[34/60] GdiHandleBuffer",
			"14c 230 P PostProcessInitRoutine", "150 238 P TlsExpansionBitmap",
			"154 240 D[32] TlsExpansionBitmapBits", "1d4 2c0 D SessionId", "1d8 2c8 Q AppCompatFlags",
			"1e0 2d0 Q AppCompatFlagsUser", "1e8 2d8 P pShimData", "1ec 2e0 P AppCompatInfo",
			"1f0 2e8 U CSDVersion", "1f8 2f8 P ActivationContextData",
			"1fc 300 P ProcessAssemblyStorageMap", "200 308 P SystemDefaultActivationContextData",
			"204 310 P SystemAssemblyStorageMap", "208 318 Z MinimumStackCommit" },

		{ "TEB", "1000", "1838",
			"0 0 EXCEPTION_REGISTRATION_RECORD* ExceptionList", "4 8 P StackBase", "8 10 P StackLimit",
			"c 18 P SubSystemTib", "10 20 P FiberData", "14 28 P ArbitraryUserPointer", "18 30 TEB* Self",
			"1c 38 P EnvironmentPointer", "20 40 CLIENT_ID ClientId", "28 50 P ActiveRpcHandle",
			"2c 58 PP ThreadLocalStoragePointer", "30 60 PEB* ProcessEnvironmentBlock",
			"34 68 D LastErrorValue", "38 6c D CountOfOwnedCriticalSections", "3c 70 P CsrClientThread",
			"40 78 P Win32ThreadInfo", "44 80 D[26] User32Reserved", "ac e8 D[5] UserReserved",
			"c0 100 P WOW32Reserved", "c4 108 D CurrentLocale", "c8 10c D FpSoftwareStatusRegister",
			"1a4 2c0 D ExceptionCode", "1a8 2c8 P ActivationContextStackPointer",
			"6b4 7d8 CLIENT_ID RealClientId", "6bc 7e8 H GdiCachedProcessHandle",
			"6c0 7f0 D GdiClientPID", "6c4 7f4 D GdiClientTID", "6c8 7f8 P GdiThreadLocalInfo",
			"6cc 800 Z[62] Win32ClientInfo", "bf4 1250 D LastStatusValue",
			"bf8 1258 U StaticUnicodeString", "c00 1268 C[261] StaticUnicodeBuffer",
			"e0c 1478 P DeallocationStack", "e10 1480 P[64] TlsSlots", "f10 1680 L TlsLinks",
			"f18 1690 P Vdm", "f1c 1698 P ReservedForNtRpc", "f20 16a0 P[2] DbgSsReserved",
			"f28 16b0 D HardErrorMode", "f50 1710 G ActivityId", "f60 1720 P SubProcessTag",
			"f64 1728 P PerflibData", "f68 1730 P EtwTraceData", "f6c 1738 P WinSockData",
			"f70 1740 D GdiBatchCount", "f74 1744 D IdealProcessorValue",
			"f78 1748 D GuaranteedStackBytes", "f7c 1750 P ReservedForPerf", "f80 1758 P ReservedForOle",
			"f84 1760 D WaitingOnLoaderLock", "f88 1768 P SavedPriorityState",
			"f90 1778 P ThreadPoolData", "f94 1780 PP TlsExpansionSlots",
			"- 1788 P DeallocationBStore", "- 1790 P BStoreLimit", "f98 1798 D MuiGeneration",
			"f9c 179c D IsImpersonating", "fa0 17a0 P NlsCache", "fa4 17a8 P pShimData",
			"fac 17b8 H CurrentTransactionHandle", "fb0 17c0 P ActiveFrame", "fb4 17c8 P FlsData",
			"fb8 17d0 P PreferredLanguages", "fbc 17d8 P UserPrefLanguages",
			"fc0 17e0 P MergedPrefLanguages", "fc4 17e8 D MuiImpersonation", "fc8 17ec W CrossTebFlags",
			"fca 17ee W SameTebFlags", "fcc 17f0 P TxnScopeEnterCallback",
			"fd0 17f8 P TxnScopeExitCallback", "fd4 1800 P TxnScopeContext", "fd8 1808 D LockCount",
			"fdc 180c D WowTebOffset", "fe0 1810 P ResourceRetValue", "fe4 1818 P ReservedForWdf",
			"fe8 1820 Q ReservedForCrt", "ff0 1828 G EffectiveContainerId" },
	};

	private final DataTypeManager dtm;
	private final boolean wide;
	private final Map<String, StructureDataType> made = new LinkedHashMap<>();

	private WindowsTypes(DataTypeManager dtm) {
		this.dtm = dtm;
		this.wide = dtm.getDataOrganization().getPointerSize() == 8;
	}

	/** All structures, by name, resolved into dtm. What is there already under the same name is kept. */
	public static Map<String, DataType> addTo(DataTypeManager dtm) {
		WindowsTypes w = new WindowsTypes(dtm);
		for (String[] s : LAYOUT) {
			StructureDataType t = new StructureDataType(CATEGORY, s[0], w.hex(s[1], s[2]), dtm);
			t.setPackingEnabled(false);
			w.made.put(s[0], t);
		}
		for (String[] s : LAYOUT) if (!s[0].equals("TEB") && !s[0].equals("PEB")) w.fill(s);
		for (String[] s : LAYOUT) if (s[0].equals("TEB") || s[0].equals("PEB")) w.fill(s);
		Map<String, DataType> out = new LinkedHashMap<>();
		w.made.forEach((n, t) -> {
			DataType old = dtm.getDataType(CATEGORY, n);
			out.put(n, old != null ? old : dtm.addDataType(t, DataTypeConflictHandler.KEEP_HANDLER));
		});
		return out;
	}

	private int hex(String x86, String x64) {
		return Integer.parseInt(wide ? x64 : x86, 16);
	}

	private void fill(String[] s) {
		StructureDataType t = made.get(s[0]);
		int size = t.getLength(), end = 0;
		for (int i = 3; i < s.length; i++) {
			String[] f = s[i].split(" ");
			if ((wide ? f[1] : f[0]).equals("-")) continue;
			int at = hex(f[0].equals("-") ? "0" : f[0], f[1]);
			DataType m = type(f[2]);
			if (at < end || at + m.getLength() > size) {
				throw new IllegalStateException(s[0] + "." + f[3] + " does not fit");
			}
			t.replaceAtOffset(at, m, m.getLength(), f[3], null);
			end = at + m.getLength();
		}
		if (t.getLength() != size) throw new IllegalStateException(s[0] + " has changed its size");
	}

	private DataType type(String n) {
		int b = n.indexOf('[');
		if (b > 0) {
			String[] c = n.substring(b + 1, n.length() - 1).split("/");
			DataType e = type(n.substring(0, b));
			return new ArrayDataType(e, Integer.parseInt(c[wide ? c.length - 1 : 0]), e.getLength(), dtm);
		}
		if (n.endsWith("*")) return new PointerDataType(type(n.substring(0, n.length() - 1)), dtm);
		return switch (n) {
			case "P" -> new PointerDataType(VoidDataType.dataType, dtm);
			case "PP" -> new PointerDataType(type("P"), dtm);
			case "H" -> new TypedefDataType(CATEGORY, "HANDLE", type("P"), dtm);
			case "Z" -> new TypedefDataType(CATEGORY, "ULONG_PTR", wide ? UnsignedLongLongDataType.dataType : UnsignedIntegerDataType.dataType, dtm);
			case "D" -> DWordDataType.dataType;
			case "W" -> WordDataType.dataType;
			case "B" -> ByteDataType.dataType;
			case "T" -> BooleanDataType.dataType;
			case "Q" -> QWordDataType.dataType;
			case "C" -> WideChar16DataType.dataType;
			case "G" -> member("GUID");
			case "U" -> member("UNICODE_STRING");
			case "L" -> member("LIST_ENTRY");
			default -> member(n);
		};
	}

	private DataType member(String n) {
		StructureDataType t = made.get(n);
		if (t == null) throw new IllegalStateException(n);
		return t;
	}
}
