"""Join wrong results with the reason the fixer gave: why.py <tag> <verdict prefix> [max]"""
import sys, collections
sys.argv, args = [sys.argv[0], sys.argv[1]], sys.argv[1:]
import io, contextlib
with contextlib.redirect_stdout(io.StringIO()):
    import score
rep = {}
for l in open(f"{score.HERE}/work/{args[0]}.fix/report.tsv", encoding="utf-8"):
    c = l.rstrip("\n").split("\t")
    if c[0] == "FIXED" and len(c) == 5: rep[(c[1].split()[0], c[2])] = c[3] + " | " + c[4]
n = collections.Counter(); out = []
for a, t in score.truth["F"].items():
    if t[1] != "IMPORTED" or any(a not in d["D"] for d in (score.base, score.fix, score.truth)): continue
    b, f, w = (d["D"][a] for d in (score.base, score.fix, score.truth))
    if not len(b) == len(f) == len(w): b, f, w = b[:1], f[:1], w[:1]
    for i, (x, y, z) in enumerate(zip(b, f, w)):
        v = score.verdict(y, z)
        if v and v.startswith(args[1]) and score.verdict(x, z) != v:
            r = rep.get((a, f"param_{i}" if i else "return"), "(not committed)")
            why = r.split(" | ")[-1]
            n[(why.split(" ", 1)[-1], x.split(":")[-1] + " -> " + y.split(":")[-1], z.split(":")[0] + z.split(":")[1])] += 1
            out.append(f"{a} {t[0][:28]:28} {'p%d' % i if i else 'ret'} {x.split(':')[-1]} => {y.split(':')[-1]}  truth {z.split(':')[-1][:40]}  [{why}]")
for k, c in n.most_common(22): print(c, *k, sep="  ")
print(*out[::max(1, len(out) // int(args[2]))], sep="\n")
