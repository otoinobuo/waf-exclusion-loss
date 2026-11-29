#!/usr/bin/env python3
"""R2 母集団 (plan.md R2 §0): data/pop_r2.jsonl = P0 (R1 最終) と P1 (感度集合) の和。sets に 'P0' / 'P1' を入れる。"""
import os, re, sys, json, glob, tarfile, collections
HERE = os.path.dirname(os.path.abspath(__file__))
exec(open(HERE + '/analyze.py').read().split('stages = []')[0], globals())
exec(open(HERE + '/r1_check.py').read().split("cur = dict(files)")[0].split("exec(src, globals())")[1], globals())
cur = {k: v for k, v in files.items() if meta.get(k[0]) and not meta[k[0]]['fork'] and not meta[k[0]]['archived']}
txt = {k: open(f"{D}/blobs/{v['sha']}", 'rb').read() for k, v in cur.items()}
cur = {k: v for k, v in cur.items() if has_directive(txt[k].decode('utf-8', 'replace'))}
cur = {k: v for k, v in cur.items() if not DOC.search(k[1])}
p0 = {(p['repo'], p['path']): p for p in map(json.loads, open(D + '/population.jsonl'))}
p0hash = {norm(txt[k]) for k in p0}
out = {}
for k, p in p0.items():
    cov, n, ne, oe = prof(k)
    out[k] = dict(repo=k[0], path=k[1], sha=p['sha'], sets=['P0'] + ([] if (ne > 0 and oe == 0) else ['P1']))
resc = {}
for k in sorted(cur):
    if not VENDOR.search(k[1]) or k in p0: continue
    if meta[k[0]]['owner'].lower() in OFFICIAL_OWNERS: continue
    cov, n, ne, oe = prof(k)
    if cov < .5 and oe > 0:
        h = norm(txt[k])
        if h in p0hash or h in resc: continue
        resc[h] = k
for h, k in resc.items(): out[k] = dict(repo=k[0], path=k[1], sha=cur[k]['sha'], sets=['P1'])
with open(D + '/pop_r2.jsonl', 'w') as f:
    for v in out.values(): f.write(json.dumps(v) + '\n')
c = collections.Counter(s for v in out.values() for s in v['sets'])
print('P0', c['P0'], 'P1', c['P1'], 'rescued', len(resc), 'dropped_from_P0', sum('P1' not in v['sets'] for v in out.values() if 'P0' in v['sets']))
print('repos P0', len({v['repo'] for v in out.values() if 'P0' in v['sets']}), 'P1', len({v['repo'] for v in out.values() if 'P1' in v['sets']}))
