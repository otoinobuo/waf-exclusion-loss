#!/usr/bin/env python3
"""R6 の測るファイルの一覧 (docs/plan.md R6 §2、§8 段 1)。v1 の出力から作る。標準ライブラリのみ。
名前は書かず、鍵 sha1(repo \\0 path \\0 sha) だけを書く -> data/r6/lists/{asis,all,cal}.txt。標準出力は件数だけ。
  asis = 計画どおりの集合 (loss.jsonl で status が asis/after_drop、t・w の両方あり) の P0 と P1 の和
  all  = 全文構成の集合 (r3/all.modsec.jsonl で status が asis/after_drop、t あり) の P0 と P1 の和
  cal  = 計画どおりの集合 (P0) の 3 層 (G / G でなく 0<loss(t)<5% / G でないその他) から 20 件ずつ (sha1(repo + "/" + path + "r6cal") の小さい順)
         + v1 で R2 の t と R3 の t が違ったファイル (P0、r4_dist §7.5)"""
import os, sys, json, hashlib
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
import ir as IR
D = HERE + '/../data'; OUT = D + '/r6/lists'
OK = {'asis', 'after_drop'}
G_LABELS = {'R_WIDE', 'R_TAG_WIDE', 'R_TAG_HUGE', 'ENGINE:off', 'ENGINE:bodyoff'}   # r4_dist §3.1
def rj(p): return [json.loads(l) for l in open(p)]
def fkey(x): return hashlib.sha1(f"{x['repo']}\0{x['path']}\0{x['sha']}".encode()).hexdigest()
def calord(x): return hashlib.sha1((x['repo'] + '/' + x['path'] + 'r6cal').encode()).hexdigest()
LS = rj(D + '/loss.jsonl'); AL = rj(D + '/r3/all.modsec.jsonl')
LAB = {}
for l in open(D + '/ir.jsonl'):
    r = json.loads(l); s = set()
    for x in r['recs']: s.update(IR.labels(x))
    LAB[fkey(r)] = s
plan = [x for x in LS if x['status'] in OK and x.get('t') and x.get('w')]
full = [x for x in AL if x['status'] in OK and x.get('t')]
A = sorted({fkey(x) for x in plan}); F = sorted({fkey(x) for x in full})
p0 = [x for x in plan if 'P0' in x['sets']]
G = lambda x: bool(LAB[fkey(x)] & G_LABELS)
strata = [[x for x in p0 if G(x)], [x for x in p0 if not G(x) and 0 < x['t']['loss'] < 0.05], [x for x in p0 if not G(x) and not (0 < x['t']['loss'] < 0.05)]]
pick = []
for s in strata: pick += sorted(s, key=calord)[:20]
F3 = {fkey(x): x for x in full if 'P0' in x['sets']}
six = [x for x in p0 if fkey(x) in F3 and abs(x['t']['loss'] - F3[fkey(x)]['t']['loss']) > 1e-9]
cal = sorted({fkey(x) for x in pick} | {fkey(x) for x in six})
os.makedirs(OUT, exist_ok=True)
for name, ks in (('asis', A), ('all', F), ('cal', cal)): open(f'{OUT}/{name}.txt', 'w').write('\n'.join(ks) + '\n')
print(f'asis {len(A)} (P0 {len(p0)})  all {len(F)} (P0 {len(F3)})  strata {[len(s) for s in strata]}  picked {len(pick)}  six {len(six)}  cal {len(cal)}  asis<=all {set(A) <= set(F)}')
