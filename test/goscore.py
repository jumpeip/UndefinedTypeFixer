"""Scores Go programs word by word: goscore.py <tag> [-v]
Truth: test/work/<tag>.truth.tsv from test/gotruth (Go's calling convention applied to the DWARF types).
Got:   test/work/<tag>.{base,fix}/gosig.tsv from scripts/UndefTestGoSig.java (what the decompiler shows)."""
import collections, os, sys
from score import verdict

HERE = os.path.dirname(os.path.abspath(__file__))


def truth(tag):
    args, res, names = collections.defaultdict(dict), collections.defaultdict(dict), {}
    for line in open(os.path.join(HERE, "work", f"{tag}.truth.tsv"), encoding="utf-8"):
        c = line.split()
        if c[0] == "N":
            continue
        a = c[1].lstrip("0") or "0"
        names[a] = c[2]
        (args if c[0] == "A" else res)[a][c[3]] = c[4]
    return args, res, names


def got(tag, mode):
    p = os.path.join(HERE, "work", f"{tag}.{mode}", "gosig.tsv")
    if not os.path.exists(p):
        return None
    ps, rs = collections.defaultdict(dict), {}
    for line in open(p, encoding="utf-8"):
        c = line.split()
        a = c[1].lstrip("0") or "0"
        if c[0] == "P":
            ps[a][c[2]] = c[3]
        else:
            rs[a] = (c[2], c[3])
    return ps, rs


def judge(g, args, res, stackres):
    """Counters for parameters and returns. Parameters are judged where the program reads them; on 386
    results live in the caller's frame, so a 'parameter' there may be a result word (stackres)."""
    ps, rs = g
    out = {"params": collections.Counter(), "return": collections.Counter()}
    detail = []
    for a, want in args.items():
        if a not in rs:
            continue
        have = ps.get(a, {})
        for loc, w in want.items():
            if loc in have:
                v = verdict(have[loc], w)
            else:
                v = "not shown"
            if v:
                out["params"][v] += 1
                detail.append((a, loc, have.get(loc, "-"), w, v))
        if stackres:
            for loc, w in res.get(a, {}).items():
                if loc in have:
                    v = verdict(have[loc], w)
                    if v:
                        out["params"]["(result word) " + v] += 1
    for a, want in res.items():
        if a not in rs or not want:
            continue
        loc, k = rs[a]
        first = next(iter(want))
        if stackres:
            continue
        v = "not shown" if k.startswith("void") else verdict(k, want[first]) if loc == first else "other location"
        if v:
            out["return"][v] += 1
            detail.append((a, "return", k, want[first], v))
    return out, detail


tag, verbose = sys.argv[1], "-v" in sys.argv
args, res, names = truth(tag)
base, fix = got(tag, "base"), got(tag, "fix")
stackres = tag.endswith("x86")
jb, db = judge(base, args, res, stackres)
jf, df = judge(fix, args, res, stackres)
print(f"== {tag}: {len(names)} functions with DWARF parameters")
for what in ("params", "return"):
    if not (jb[what] or jf[what]):
        continue
    print(f"  {what} against DWARF, Go calling convention (baseline -> fixed)")
    for k in sorted(jb[what] | jf[what]):
        print(f"    {k:34} {jb[what][k]:6} -> {jf[what][k]:6}")
before = {(a, l): v for a, l, _, _, v in db}
moved = collections.Counter()
for a, l, h, w, v in df:
    b = before.get((a, l))
    if b != v:
        moved[f"{b} => {v}"] += 1
        if verbose and v.startswith(("wrong", "pointer, other")):
            print(f"   {a} {names.get(a)} {l}: {h}  truth {w}")
print("  changed by the fixer")
for k, n in moved.most_common(14):
    print(f"    {n:5}  {k}")
