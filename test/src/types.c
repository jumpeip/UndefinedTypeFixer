/* Known types, then forgotten: build with a PDB for the truth, analyze without it. */
#include <windows.h>
#include <stdio.h>
#include <string.h>

#define NI __declspec(noinline)

typedef struct node { struct node *next; char *name; int id; double weight; } node;

int g_count;
char *g_name;
double g_ratio = 1.5;
HANDLE g_heap;
volatile int g_sink;

/* pass-through string: only the callers and a distant callee know the type */
NI void keep_name(char *s) { g_name = s; }
NI void relay_name(char *s) { if (s) keep_name(s); g_sink++; }

NI size_t name_len(const char *s) { return s ? strlen(s) : 0; }
NI int is_ready(int state) { if (state == 3) return 1; return 0; }
NI float scale(float v) { g_sink++; return v; }
NI double ratio(double v) { if (g_sink == 77) return g_ratio; return v; }
NI void *grab(size_t n) { void *p = HeapAlloc(g_heap, 0, n); if (!p) g_sink++; return p; }
NI void set_heap(HANDLE h) { g_heap = h; }
NI void set_count(int n) { g_count = n; }
NI node *push(node *head, char *name, int id) {
	node *n = (node *)grab(sizeof *n);
	if (!n) return head;
	n->next = head; n->name = name; n->id = id; n->weight = ratio(2.25);
	return n;
}
NI node *find(node *n, int id) { while (n && n->id != id) n = n->next; return n; }
NI void store(int *out, int v) { *out = v; }
NI int read_file(const wchar_t *path, char *buf, DWORD cap) {
	DWORD got = 0;
	HANDLE h = CreateFileW(path, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
	if (h == INVALID_HANDLE_VALUE) return -1;
	ReadFile(h, buf, cap, &got, NULL);
	CloseHandle(h);
	return (int)got;
}
NI int relay_file(const wchar_t *path, char *buf, DWORD cap) { g_sink++; return read_file(path, buf, cap); }

int main(int argc, char **argv) {
	char buf[256];
	int tmp;
	node *l = NULL;
	set_heap(GetProcessHeap());
	set_count(argc);
	relay_name(argv[0]);
	l = push(l, "first", 1);
	l = push(l, argv[0], 2);
	store(&tmp, argc * 3);
	buf[0] = 0;
	if (relay_file(L"C:\\x.txt", buf, 255) > 0) printf("%s\n", buf);
	if (is_ready(argc) && find(l, 2)) printf("%s %d\n", g_name, g_count);
	printf("%f %f %d %d\n", scale((float)argc), ratio(3.0), (int)name_len(argv[0]), tmp);
	return 0;
}
