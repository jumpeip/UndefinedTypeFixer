"""gcc_methods.py <tag> <unstripped elf>: methods and tables found in a stripped program against its symbols."""
import collections, os, re, struct, subprocess, sys
tag, elf = sys.argv[1:3]
here = os.path.dirname(os.path.abspath(__file__))
d = open(elf, "rb").read()
shoff = struct.unpack_from("<Q", d, 0x28)[0]; es, cnt = struct.unpack_from("<HH", d, 0x3A)
S = [struct.unpack_from("<IIQQQQIIQQ", d, shoff + i * es) for i in range(cnt)]
syms = collections.defaultdict(list)
for s in S:
    if s[1] != 2: continue                                   # SHT_SYMTAB
    st = S[s[6]][4]
    for o in range(s[4], s[4] + s[5], 24):
        n, info, _, shn, val, size = struct.unpack_from("<IBBHQQ", d, o)
        if shn: syms[val].append(d[st + n:].split(b"\0", 1)[0].decode())
tool = os.path.join(os.environ["GHIDRA_INSTALL_DIR"], "GPL/DemanglerGnu/os/win_x86_64/demangler_gnu_v2_41.exe")
names = sorted({n for l in syms.values() for n in l if n.startswith("_Z")})
out = subprocess.run([tool], input="\n".join(names) + "\n", capture_output=True, text=True).stdout.splitlines()
dem = dict(zip(names, out))
norm = lambda n: re.sub(r"\s|__cxx11::|\[abi:cxx11\]", "", n)
def split(full):
    """class, method of a demangled function, ignoring template and call arguments"""
    full = re.sub(r"\(anonymous namespace\)", "{anon}", full)
    depth, cut, end = 0, -1, len(full)
    for i, c in enumerate(full):
        if c == "<" : depth += 1
        elif c == ">": depth -= 1
        elif c == "(" and depth == 0: end = i; break
        elif c == ":" and depth == 0 and full[i-1] == ":": cut = i
    return full[:cut - 1], full[cut + 1:end]
def kind(mangled, m):
    if re.search(r"D0Ev$", mangled): return "deleting destructor"
    if m.startswith("~"): return "destructor"
    return None
vt = {a + 16: dem[n] for a, l in syms.items() for n in l if n.startswith("_ZTV")}
res, bad, seen = collections.Counter(), [], set()
for l in open(f"{here}/work/{tag}.fix/report.tsv", encoding="utf-8"):
    c = l.rstrip("\n").split("\t")
    if c[0] != "METHOD": continue
    a, full = c[1].split(" ", 1); a = int(a, 16)
    real = [n for n in syms.get(a, []) if n.startswith("_ZN")]
    if not real: res["no symbol"] += 1; continue
    seen.add(a); ok = False
    last = full[len(c[4]) + 2:] if full.startswith(c[4]) else full.split("::")[-1]
    simple = re.sub("<.*", "", c[4]).split("::")[-1]
    got = "deleting destructor" if "deleting" in last else "destructor" if last.startswith("~") else "constructor" if re.sub("<.*", "", last) == simple else "virtual"
    for n in real:
        cls, m = split(dem[n])
        want = kind(n, m) or ("constructor" if re.sub("<.*", "", m) == re.sub("<.*", "", cls).split("::")[-1] else "virtual")
        if norm(cls) == norm(c[4]):
            ok = True; res["class right"] += 1; res[f"  {got}: " + ("right" if got == want else "is " + want)] += 1
            if got != want: bad.append((full, dem[n]))
            break
    if not ok: res["class wrong"] += 1; bad.append((full, dem[real[0]]))
ctors = {a for a, l in syms.items() for n in l if re.match(r"_ZN.*C[12]E[^.]*$", n) and n in dem and "std::vtable for " + split(dem[n])[0] not in vt.values() and "vtable for " + split(dem[n])[0] in vt.values()}
print(tag, dict(res)); print("   constructors of classes with tables: found", len(ctors & seen), "of", len(ctors))
for b in bad[:14]: print("   ", b)
