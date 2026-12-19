"""methods.py <tag>: recovered constructors, destructors and virtual functions against the PDB."""
import collections, io, contextlib, re, sys
tag = sys.argv[1]
with contextlib.redirect_stdout(io.StringIO()):
    import score
def bare(n):
    while re.search(r"<[^<>]*>", n):          # innermost template arguments first
        n = re.sub(r"<[^<>]*>", "", n)
    return n.split("<")[0]
last = lambda n: bare(n).split("::")[-1]
kind, cls, bad = collections.Counter(), collections.Counter(), []
for l in open(f"{score.HERE}/work/{tag}.fix/report.tsv", encoding="utf-8"):
    c = l.rstrip("\n").split("\t")
    if c[0] != "METHOD":
        continue
    a, full = c[1].split(" ", 1)
    t = score.truth["F"].get(a)
    if not t or t[1] != "IMPORTED":
        continue
    owner = c[4]
    got, real = last(full), t[0]
    k = "constructor" if bare(got) == bare(last(owner)) else "destructor" if "~" in got or "destructor" in got else "virtual"
    r = "constructor" if real[:1] not in "~`" and bare(real) == bare(last(owner)) else "destructor" if "~" in real or "destructor" in real else "virtual"
    kind[(k, "right" if k == r else "is " + real)] += 1
    if len(t) > 3:
        p = t[3].split(":", 3)
        ok = p[0] == "ptr" and bare(p[3]) == bare(last(owner))
        cls["class right" if ok else "class wrong"] += 1
        if not ok: bad.append((full, real, p[3]))
print(tag, dict(cls)); print("  ", dict(kind)); print("  ", bad[:8])
