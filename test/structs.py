"""structs.py <tag>: are created structures used for one real structure each, and do fields line up?"""
import collections, io, contextlib, sys
tag = sys.argv[1]
with contextlib.redirect_stdout(io.StringIO()):
    import score


def layouts(mode):
    d = {}
    for l in open(f"{score.HERE}/work/{tag}.{mode}/structs.tsv", encoding="utf-8"):
        c = l.rstrip("\n").split("\t")
        m = {}
        for p in c[2].split():
            o, s, k = p.split(":")
            m.setdefault(int(o), set()).add((int(s), k))
        if c[0] not in d or len(m) > len(d[c[0]][1]):
            d[c[0]] = (int(c[1]), m)
    return d


new, real = layouts("fix"), layouts("truth")
uses, where = collections.defaultdict(collections.Counter), collections.defaultdict(list)
for a, t in score.truth["F"].items():
    if t[1] != "IMPORTED" or a not in score.fix["D"] or a not in score.truth["D"]:
        continue
    f, w = score.fix["D"][a], score.truth["D"][a]
    if len(f) != len(w):
        continue
    for i, (y, z) in enumerate(zip(f, w)):
        g, t2 = y.split(":", 3), z.split(":", 3)
        if g[0] == "ptr" and g[2] == "comp" and g[3].startswith("rec_") and not score.undef(z):
            name = t2[3] if t2[0] == "ptr" and t2[2] == "comp" else "(" + z + ")"
            uses[g[3]][name] += 1
            where[g[3]].append(f"{a}:{i}")
n = sum(sum(c.values()) for c in uses.values())
shared = {k: c for k, c in uses.items() if sum(c.values()) > 1}
ns = sum(sum(c.values()) for c in shared.values())
pure = sum(c.most_common(1)[0][1] for c in shared.values())
print(f"== {tag}: {sum(k.startswith('rec_') for k in new)} structures, {len(uses)} used where the PDB knows the type ({n} uses)")
if ns:
    print(f"  used more than once: {len(shared)}; uses that agree with the structure's main real type: {pure}/{ns} = {100*pure/ns:.0f}%")
per = collections.defaultdict(set)
for k, c in uses.items():
    per[c.most_common(1)[0][0]].add(k)
real_n = [r for r in per if not r.startswith("(")]
print(f"  real structures found: {len(real_n)}, split over {sum(len(per[r]) for r in real_n)} created ones")
res = collections.Counter()
for k, c in uses.items():
    r = c.most_common(1)[0][0]
    if r not in real or not real[r][1]:
        continue
    size, m = real[r]
    for o, ks in new[k][1].items():
        (s, cl), = list(ks)[:1]
        if o not in m:
            res["offset outside" if o >= size else "no member starts there"] += 1
        elif not any(s == x for x, _ in m[o]):
            res["right offset, other size"] += 1
        elif cl == "undef":
            res["right offset and size, type open"] += 1
        else:
            res["right offset, size and class" if any((s, cl) == x for x in m[o]) else "right offset and size, other class"] += 1
t = sum(res.values())
for k, v in res.most_common():
    print(f"    {v:5} {100*v/t:5.1f}%  {k}")
for k, c in sorted(shared.items(), key=lambda x: -sum(x[1].values()))[:int(sys.argv[2]) if len(sys.argv) > 2 else 0]:
    print("  ", k, dict(c.most_common(5)))
