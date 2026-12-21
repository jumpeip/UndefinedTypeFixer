/* Compares the offsets of the archives with this very process. Build per bitness, with OFFSETS set to the
 * header MakeGdt.java wrote. */
#include <windows.h>
#include <intrin.h>
#include <stdio.h>
#include <string.h>
#include OFFSETS
#define AT(type, base, off) (*(type *)((char *)(base) + (off)))
static int bad, n;
static void check(const char *what, int ok) { n++; if (!ok) { bad++; printf("WRONG %s\n", what); } }
typedef struct { USHORT Length, Max; wchar_t *Buffer; } US;
typedef LONG (WINAPI *RtlGetVersion_t)(OSVERSIONINFOEXW *);
#define EQ(s, f, type, want) check(#s "." #f, AT(type, s##_, s##_##f) == (type)(want))
int main(void) {
#ifdef _WIN64
    char *TEB_ = (char *)__readgsqword(TEB_Self);
#else
    char *TEB_ = (char *)__readfsdword(TEB_Self);
#endif
    char *PEB_ = AT(char *, TEB_, TEB_ProcessEnvironmentBlock);
    char *PEB_LDR_DATA_ = AT(char *, PEB_, PEB_Ldr), *RTL_USER_PROCESS_PARAMETERS_ = AT(char *, PEB_, PEB_ProcessParameters);
    int local; DWORD tls = TlsAlloc(), fls, sid = 0; SYSTEM_INFO si; ULONG_PTR pm, sm; STARTUPINFOW su; OSVERSIONINFOEXW v = { sizeof v };
    GetNativeSystemInfo(&si); GetProcessAffinityMask(GetCurrentProcess(), &pm, &sm); GetStartupInfoW(&su);
    ProcessIdToSessionId(GetCurrentProcessId(), &sid);
    ((RtlGetVersion_t)GetProcAddress(GetModuleHandleA("ntdll"), "RtlGetVersion"))(&v);
    EQ(TEB, Self, char *, TEB_);
    check("TEB.StackBase", AT(char *, TEB_, TEB_StackBase) > (char *)&local);
    check("TEB.StackLimit", AT(char *, TEB_, TEB_StackLimit) <= (char *)&local);
    check("TEB.DeallocationStack", AT(char *, TEB_, TEB_DeallocationStack) < AT(char *, TEB_, TEB_StackLimit));
    check("TEB.ClientId.UniqueProcess", AT(ULONG_PTR, TEB_, TEB_ClientId) == GetCurrentProcessId());
    check("TEB.ClientId.UniqueThread", AT(ULONG_PTR, TEB_, TEB_ClientId + CLIENT_ID_UniqueThread) == GetCurrentThreadId());
    check("TEB.RealClientId", AT(ULONG_PTR, TEB_, TEB_RealClientId) == GetCurrentProcessId());
    SetLastError(0x1234567); EQ(TEB, LastErrorValue, DWORD, 0x1234567);
    TlsSetValue(tls, &local); check("TEB.TlsSlots", tls < 64 && AT(void *, TEB_, TEB_TlsSlots + tls * sizeof(void *)) == &local);
    fls = FlsAlloc(0); FlsSetValue(fls, &local); check("TEB.FlsData", AT(void *, TEB_, TEB_FlsData) != 0);
    check("TEB.StaticUnicodeString", AT(US, TEB_, TEB_StaticUnicodeString).Buffer == (wchar_t *)(TEB_ + TEB_StaticUnicodeBuffer));
    check("TEB.StaticUnicodeString.Max", AT(US, TEB_, TEB_StaticUnicodeString).Max == 522);
    { ULONG g = 0x20000; SetThreadStackGuarantee(&g); EQ(TEB, GuaranteedStackBytes, DWORD, 0x20000); }
#ifdef _WIN64 /* a 32-bit process has it in its 64-bit block */
    SetThreadErrorMode(SEM_FAILCRITICALERRORS, 0); check("TEB.HardErrorMode", AT(DWORD, TEB_, TEB_HardErrorMode) != 0);
#else
    check("TEB.ExceptionList", AT(char *, TEB_, TEB_ExceptionList) > (char *)&local - 4096 && AT(char *, TEB_, TEB_ExceptionList) < AT(char *, TEB_, TEB_StackBase));
#endif
    EQ(PEB, BeingDebugged, BYTE, IsDebuggerPresent());
    EQ(PEB, ImageBaseAddress, HMODULE, GetModuleHandleA(0)); EQ(PEB, ProcessHeap, HANDLE, GetProcessHeap());
    EQ(PEB, NumberOfProcessors, DWORD, GetActiveProcessorCount(0)); EQ(PEB, SessionId, DWORD, sid);
    EQ(PEB, OSMajorVersion, DWORD, v.dwMajorVersion); EQ(PEB, OSMinorVersion, DWORD, v.dwMinorVersion);
    EQ(PEB, OSBuildNumber, WORD, v.dwBuildNumber); EQ(PEB, OSPlatformId, DWORD, v.dwPlatformId);
    EQ(PEB, ImageSubsystem, DWORD, IMAGE_SUBSYSTEM_WINDOWS_CUI); EQ(PEB, MaximumNumberOfHeaps, DWORD, 16);
    check("PEB.NumberOfHeaps", AT(DWORD, PEB_, PEB_NumberOfHeaps) - 1 < 16); /* leaves out heaps made later */
    check("PEB.ProcessHeaps", AT(HANDLE *, PEB_, PEB_ProcessHeaps)[0] == GetProcessHeap());
    check("PEB.TlsBitmapBits", AT(DWORD, PEB_, PEB_TlsBitmapBits) >> tls & 1);
    check("PEB.TlsBitmap", AT(DWORD *, AT(char *, PEB_, PEB_TlsBitmap), sizeof(void *)) == (DWORD *)(PEB_ + PEB_TlsBitmapBits));
    check("PEB.HeapSegmentReserve", AT(ULONG_PTR, PEB_, PEB_HeapSegmentReserve) == 0x100000);
    check("PEB.LoaderLock", AT(char *, PEB_, PEB_LoaderLock) != 0);
    { CRITICAL_SECTION *l = AT(CRITICAL_SECTION *, PEB_, PEB_LoaderLock); (void)l; }
    { US *c = &AT(US, RTL_USER_PROCESS_PARAMETERS_, RTL_USER_PROCESS_PARAMETERS_CommandLine), *i = &AT(US, RTL_USER_PROCESS_PARAMETERS_, RTL_USER_PROCESS_PARAMETERS_ImagePathName);
      wchar_t p[MAX_PATH], d[MAX_PATH]; US *cd = &AT(US, RTL_USER_PROCESS_PARAMETERS_, RTL_USER_PROCESS_PARAMETERS_CurrentDirectory);
      GetModuleFileNameW(0, p, MAX_PATH); GetCurrentDirectoryW(MAX_PATH, d);
      check("Params.CommandLine", !wcscmp(c->Buffer, GetCommandLineW())); check("Params.ImagePathName", !_wcsicmp(i->Buffer, p));
      check("Params.CurrentDirectory", !_wcsnicmp(cd->Buffer, d, wcslen(d)));
      EQ(RTL_USER_PROCESS_PARAMETERS, StandardOutput, HANDLE, GetStdHandle(STD_OUTPUT_HANDLE));
      EQ(RTL_USER_PROCESS_PARAMETERS, StandardInput, HANDLE, GetStdHandle(STD_INPUT_HANDLE));
      EQ(RTL_USER_PROCESS_PARAMETERS, WindowFlags, DWORD, su.dwFlags);
      check("Params.WindowTitle", AT(US, RTL_USER_PROCESS_PARAMETERS_, RTL_USER_PROCESS_PARAMETERS_WindowTitle).Buffer == su.lpTitle); }
    EQ(PEB_LDR_DATA, Length, DWORD, SIZE_PEB_LDR_DATA); EQ(PEB_LDR_DATA, Initialized, BYTE, 1);
    /* every module, through each of the three lists and with that list's own structure */
#define WALK(list, S) { char *h = PEB_LDR_DATA_ + PEB_LDR_DATA_##list, *e; int k = 0, m = 0; \
      for (e = *(char **)h; e != h; e = *(char **)e, m++) { MEMORY_BASIC_INFORMATION mi; wchar_t f[MAX_PATH]; IMAGE_NT_HEADERS *nt; \
        HMODULE b = AT(HMODULE, e, S##_DllBase); if (!VirtualQuery(b, &mi, sizeof mi) || mi.State != MEM_COMMIT) continue; \
        nt = (IMAGE_NT_HEADERS *)((char *)b + ((IMAGE_DOS_HEADER *)b)->e_lfanew); GetModuleFileNameW(b, f, MAX_PATH); \
        k += AT(DWORD, e, S##_SizeOfImage) == nt->OptionalHeader.SizeOfImage && AT(DWORD, e, S##_TimeDateStamp) == nt->FileHeader.TimeDateStamp \
          && !_wcsicmp(AT(US, e, S##_FullDllName).Buffer, f) && !_wcsicmp(AT(US, e, S##_BaseDllName).Buffer, wcsrchr(f, '\\') + 1) \
          && (!AT(char *, e, S##_EntryPoint) || AT(char *, e, S##_EntryPoint) == (char *)b + nt->OptionalHeader.AddressOfEntryPoint); } \
      printf("%s: %d of %d modules\n", #list, k, m); check(#list, m && k == m); }
    WALK(InLoadOrderModuleList, LDR_DATA_TABLE_ENTRY)
    WALK(InMemoryOrderModuleList, LDR_ENTRY_FROM_MEMORY_ORDER)
    WALK(InInitializationOrderModuleList, LDR_ENTRY_FROM_INIT_ORDER)
    printf("%d-bit: %d of %d checks passed\n", (int)sizeof(void *) * 8, n - bad, n);
    return bad;
}
