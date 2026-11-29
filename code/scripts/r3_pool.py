#!/usr/bin/env python3
"""R3 S1 ペイロードの抽出 (plan.md R3 S1)。標準ライブラリのみ。
ModSecurity 基準 (検出 PL4、DetectionOnly の詳細出力 data/r3/base_det.modsec.tsv) で期待規則がすべて発火する D のうち、
期待規則 (949110・949111・959100・980130 を除く) がすべて同じ 1 つの変数で発火するテストを選び、その変数の値を「ペイロード」とする。
-> data/r3/pool.jsonl (固定シード 17 で最大 600、(ペイロード, 期待規則集合) の重複は 1 つに)、results/ 用の件数は data/r3/pool_counts.json"""
import os, sys, json, random, collections, base64
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from r3_common import *
tests = load_tests(); meta = load_meta(); base = load_base(R3 + '/base_det.modsec.tsv')
def varkind(v):
    """'ARGS:n' -> ('ARGS', n)。MATCHED_VARS:X は X を取り出す。"""
    if v.startswith('MATCHED_VARS:'): v = v[len('MATCHED_VARS:'):]
    c, _, n = v.partition(':'); return c, n
def cookie_value(hdrs, name):
    for hn, hv in hdrs:
        if hn.lower() == b'cookie':
            for part in hv.split(b';'):
                k, _, val = part.strip().partition(b'=')
                if k == name: return val
    return None
def payload_of(i, v):
    c, n = varkind(v); t = tests[i]; nb = n.encode('utf-8', 'surrogateescape') if n else b''
    if c in ('ARGS', 'ARGS_GET', 'ARGS_POST'):
        for k, val in base[i]['args']:
            if k == n: return 'ARGS', n, val.encode('utf-8', 'surrogateescape')
        return None
    if c in ('ARGS_NAMES', 'ARGS_GET_NAMES', 'ARGS_POST_NAMES'): return 'ARGS_NAMES', n, nb
    if c == 'REQUEST_HEADERS':
        for hn, hv in t['headers']:
            if hn.lower() == nb.lower(): return 'REQUEST_HEADERS', n, hv
        return None
    if c == 'REQUEST_COOKIES':
        val = cookie_value(t['headers'], nb); return ('REQUEST_COOKIES', n, val) if val is not None else None
    if c == 'REQUEST_BODY': return 'REQUEST_BODY', '', t['body']
    return None
cnt = collections.Counter(); cand = []
P = [m['idx'] for m in meta if m['expect']]
D_ = [i for i in P if set(meta[i]['expect']) <= base[i]['ids']]
cnt['D'] = len(D_)
for i in D_:
    exp = [e for e in meta[i]['expect'] if e not in EXPECT_SKIP]
    if not exp: cnt['no_expect_left'] += 1; continue
    vs = []
    for e in exp:
        vs.append({v for (a, v) in base[i]['fired'] if a == e})
    common = set.intersection(*vs); allv = set.union(*vs)
    if not common or '' in allv and not (allv - {''}): cnt['no_var(protocol/no logdata)'] += 1; continue
    if len(common) != 1: cnt['multi_var'] += 1; continue
    v = next(iter(common)); c, n = varkind(v)
    if c in ('REQUEST_FILENAME', 'REQUEST_URI', 'REQUEST_URI_RAW', 'QUERY_STRING', 'REQUEST_BASENAME', 'REQUEST_LINE'): cnt['place_uri'] += 1; continue
    if c in ('TX', 'FILES', 'FILES_NAMES', 'REQBODY_PROCESSOR', 'XML'): cnt['place_' + c] += 1; continue
    p = payload_of(i, v)
    if p is None: cnt['payload_not_found:' + c] += 1; continue
    kind, name, val = p
    if kind == 'REQUEST_COOKIES_NAMES': continue
    cand.append(dict(idx=i, kind=kind, name=name, payload=b64e(val), expect=sorted(meta[i]['expect'])))
cnt['candidates'] = len(cand)
seen = set(); uniq = []
for x in cand:
    k = (x['kind'], x['payload'], tuple(x['expect']))
    if k in seen: continue
    seen.add(k); uniq.append(x)
cnt['unique'] = len(uniq)
rng = random.Random(17)
sel = sorted(rng.sample(uniq, min(600, len(uniq))), key=lambda x: x['idx'])
cnt['selected'] = len(sel); cnt['by_kind'] = dict(collections.Counter(x['kind'] for x in sel))
with open(R3 + '/pool.jsonl', 'w') as f:
    for x in sel: f.write(json.dumps(x) + '\n')
json.dump(dict(cnt), open(R3 + '/pool_counts.json', 'w'), ensure_ascii=False, indent=1)
print(json.dumps(dict(cnt), ensure_ascii=False, indent=1))
