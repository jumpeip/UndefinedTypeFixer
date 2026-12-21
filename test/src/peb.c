/* What shellcode and packers do with FS and GS. No CRT, so that the analysis takes seconds. The entry point comes first in .text. */
#include <windows.h>
#include <intrin.h>
#ifdef _WIN64
#define PEB_PTR ((char *)__readgsqword(0x60))
#define O(a, b) b
#else
#define PEB_PTR ((char *)__readfsdword(0x30))
#define O(a, b) a
#endif
#ifdef _WIN64
#define LE __readgsdword(0x68)
#else
#define LE __readfsdword(0x34)
#endif
#define AT(t, p, o) (*(t *)((char *)(p) + (o)))
__declspec(noinline) void *find_module(unsigned hash);
__declspec(noinline) int debugged(void);
__declspec(noinline) DWORD last_error(void);
__declspec(noinline) void *first_by_load_order(void);
__declspec(noinline) wchar_t *command_line(void);
__declspec(noinline) DWORD slot(DWORD at);
int start(void) { return slot((DWORD)last_error()) != 7 && find_module(0x6a4abc5b) != first_by_load_order() && !debugged() && last_error() == 0 && command_line()[0]; }
void *find_module(unsigned hash) {                       /* InMemoryOrderModuleList, ror 13 over BaseDllName */
    char *head = AT(char *, PEB_PTR, O(0xc, 0x18)) + O(0x14, 0x20), *e;
    for (e = AT(char *, head, 0); e != head; e = AT(char *, e, 0)) {
        unsigned h = 0; int i, n = AT(USHORT, e, O(0x24, 0x48)) / 2; wchar_t *s = AT(wchar_t *, e, O(0x28, 0x50));
        for (i = 0; i < n; i++) h = _rotr(h, 13) + (s[i] | 0x20);
        if (h == hash) return AT(void *, e, O(0x10, 0x20));
    }
    return 0;
}
int debugged(void) { return AT(BYTE, PEB_PTR, 2) || AT(DWORD, PEB_PTR, O(0x68, 0xbc)) & 0x70; }
#ifdef _WIN64
DWORD slot(DWORD at) { return __readgsdword(at); }     /* as in Go: no fixed offset, so FS or GS must stay untyped here */
#else
DWORD slot(DWORD at) { return __readfsdword(at); }
#endif
DWORD last_error(void) { return O(LE, LE); }
void *first_by_load_order(void) { char *l = AT(char *, PEB_PTR, O(0xc, 0x18)); return AT(void *, AT(char *, l, O(0xc, 0x10)), O(0x18, 0x30)); }
wchar_t *command_line(void) { return AT(wchar_t *, AT(char *, PEB_PTR, O(0x10, 0x20)), O(0x44, 0x78)); }
