"""Compare dumps: score.py <tag> [-v]. Reads test/work/<tag>.{base,fix,truth}/dump.tsv"""
import collections, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))


def load(tag, mode):
    d = {"F": {}, "D": {}, "L": {}, "S": {}, "G": {}, "X": {}}
    p = os.path.join(HERE, "work", f"{tag}.{mode}", "dump.tsv")
    if not os.path.exists(p):
        return None
    for line in open(p, encoding="utf-8"):
        c = line.rstrip("\n").split("\t")
        d[c[0]][c[1]] = c[2:]
    return d


def undef(k):
    return k.startswith("undef") or ":undef:" in k


def counts(d):
    r = collections.Counter()
    for c in d["F"].values():
        r["db return undefined"] += undef(c[2])
        r["db params undefined"] += sum(map(undef, c[3:]))
    for c in d["D"].values():
        r["shown return undefined"] += undef(c[0])
        r["shown params undefined"] += sum(map(undef, c[1:]))
        r["shown params total"] += len(c) - 1
    r["shown locals undefined"] = sum(int(c[0]) for c in d["L"].values())
    r["shown locals total"] = sum(int(c[1]) for c in d["L"].values())
    r["stack frame undefined"] = sum(int(c[0]) for c in d["S"].values())
    r["decompile failures"] = len(d["X"])
    return r


def std_name(n):
    if n.startswith("basic_string<char,"):
        return "std::string"
    if n.startswith("basic_string<wchar_t,"):
        return "std::wstring"
    return n


def verdict(got, want):
    """right / compatible / wrong for one value, or None if it cannot be judged."""
    if undef(want):
        return None
    if undef(got):
        return "undefined"
    g, w = got.split(":", 3), want.split(":", 3)
    w[3] = std_name(w[3])
    if g[0] != w[0]:
        # a pointer-size integer in place of a pointer is the classic miss
        return "wrong class"
    if g[0] == "ptr":
        if g[3].startswith("std::vector<") and w[3].startswith("vector<"):
            return "right"
        if g[2] == "comp" and g[3].startswith("rec_"):
            return "pointer to new structure" if w[2] == "comp" else "new structure, not one"
        if g[2] == w[2] and (g[2] != "comp" or g[3] == w[3]):
            return "right"
        return "pointer, vague" if g[2] in ("void", "code") or w[2] == "void" else "pointer, other target"
    return "right" if g[1] == w[1] else "wrong size"


def untyped(a, truth, base):
    """A symbol without a type in the PDB (Rust's precompiled std has only line tables): Ghidra makes it
    void f(void). Taken as such when Ghidra found more without the PDB; such functions cannot be judged."""
    t = truth["F"][a]
    if t[2] != "void:0::void" or len(t) > 3 or base is None or a not in base["D"]:
        return False
    b = base["D"][a]
    return len(b) > 1 or not b[0].startswith("void")


def accuracy(d, truth, verbose, base=None):
    """Judged on what the decompiler shows, which includes everything committed."""
    r = {"params": collections.Counter(), "return": collections.Counter()}
    for a, t in truth["F"].items():
        if t[1] != "IMPORTED" or a not in d["D"] or a not in truth["D"] or untyped(a, truth, base or d):
            continue
        g, w = d["D"][a], truth["D"][a]
        name = t[0]
        v = verdict(g[0], w[0])
        if v:
            r["return"][v] += 1
            if verbose and v.startswith("wrong"):
                print(f"   {a} {name} return: {g[0]}  truth {w[0]}")
        if len(g) != len(w):
            r["params"]["different count"] += len(w) - 1
            continue
        for i, (x, y) in enumerate(zip(g[1:], w[1:])):
            v = verdict(x, y)
            if v:
                r["params"][v] += 1
                if verbose and (v.startswith("wrong") or v == "pointer, other target"):
                    print(f"   {a} {name} param_{i + 1}: {x}  truth {y}")
    return r


def resolved(base, fix, truth, verbose):
    """What became of the values the decompiler showed as undefined before, and what got worse."""
    was, worse = collections.Counter(), collections.Counter()
    for a, t in truth["F"].items():
        if t[1] != "IMPORTED" or any(a not in d["D"] for d in (base, fix, truth)) or untyped(a, truth, base):
            continue
        b, f, w = base["D"][a], fix["D"][a], truth["D"][a]
        if not len(b) == len(f) == len(w):
            b, f, w = b[:1], f[:1], w[:1]
        for i, (x, y, z) in enumerate(zip(b, f, w)):
            before, after = verdict(x, z), verdict(y, z)
            if before == "undefined":
                was[after] += 1
                if verbose and after.startswith("wrong"):
                    print(f"   {a} {t[0]} {'param_%d' % i if i else 'return'}: {y}  truth {z}")
            elif before and before != after:
                worse[f"{before} => {after}"] += 1
    return was, worse


def main():
    tag, verbose = sys.argv[1], "-v" in sys.argv
    base, fix, truth = (load(tag, m) for m in ("base", "fix", "truth"))
    b, f = counts(base), counts(fix)
    print(f"== {tag}: {len(fix['F'])} functions")
    for k in f | b:
        print(f"  {k:28} {b[k]:6} -> {f[k]:6}")
    print(f"  {'defined data':28} {len(base['G']):6} -> {len(fix['G']):6}")
    if truth:
        n = sum(untyped(a, truth, base) for a, t in truth["F"].items() if t[1] == "IMPORTED")
        if n:
            print(f"  {n} functions without a type in the PDB/DWARF, not judged")
        for what in ("params", "return"):
            rb, rf = accuracy(base, truth, False, base)[what], accuracy(fix, truth, False, base)[what]
            print(f"  {what} against PDB (baseline -> fixed)")
            for k in sorted(rb | rf):
                print(f"    {k:26} {rb[k]:6} -> {rf[k]:6}")
        was, moved = resolved(base, fix, truth, verbose)
        n = sum(was.values())
        print(f"  {n} values shown as undefined before and known from the PDB became")
        for k, v in was.most_common():
            print(f"    {k:26} {v:6}  {100 * v / n:5.1f}%")
        print("  values that had a type before and changed")
        for k, v in moved.most_common():
            print(f"    {v:5}  {k}")


if __name__ == "__main__":
    main()
