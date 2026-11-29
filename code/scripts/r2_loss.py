#!/usr/bin/env python3
"""R2 損失の測定 (plan.md R2 §3)。 python3 r2_loss.py [workers]  -> data/loss.jsonl (済みはスキップ)。 nice 15。"""
import os, sys, re, json, hashlib, subprocess, collections
from concurrent.futures import ThreadPoolExecutor
HERE = os.path.dirname(os.path.abspath(__file__)); D = HERE + '/../data'; ENG = D + '/engine'
base = open(ENG + '/base_pl4.conf').read().split('\n')
inc = [i for i, l in enumerate(base) if l.startswith('Include')]
HDR = [l for l in base[:inc[0]]]; INCS = base[inc[0]:]
meta = [json.loads(l) for l in open(D + '/r2/tests_meta.jsonl')]
def parse_out(path_or_bytes):
    out = []
    for l in path_or_bytes.decode().split('\n'):
        if not l: continue
        a, _, b = l.partition('\t'); out.append({int(x) for x in b.split(',') if x})
    return out
BASE = parse_out(open(D + '/r2/base_pl4.tsv', 'rb').read())
P = [m['idx'] for m in meta if m['expect']]
DSET = [i for i in P if set(meta[i]['expect']) <= BASE[i]]
DB = [i for i in P if 949110 in BASE[i]]
def reason(msg):
    m = msg.lower()
    if 'not a number or range' in m or 'failed to load' in m: return 'bad_argument'
    if 'invalid input' in m: return 'unknown_directive'
    if 'duplicate' in m: return 'dup_id'
    if 'failed to open' in m or 'looking at' in m or 'no such file' in m: return 'missing_file'
    if 'expecting' in m or 'unknown' in m or 'unsupported' in m or 'could not' in m: return 'bad_syntax_or_action'
    return 'other'
def unit_lines(u, variant, k):
    if u['mode'] == 'runtime' and variant == 't' and u['raw'].lstrip().lower().startswith('secrule'):
        return ['SecAction "id:%d,phase:1,pass,nolog,%s"' % (7100000 + k, ','.join(c.replace('"', '\\"') for c in u['ctl']))]
    return u['raw'].split('\n')
def build(units, variant):
    """units: [(k, unit)] -> conf text, ranges {k:(start,end)}"""
    pre = [(k, u) for k, u in units if u['mode'] == 'runtime']; post = [(k, u) for k, u in units if u['mode'] != 'runtime']
    lines = list(HDR); rng = {}
    for k, u in pre:
        ls = unit_lines(u, variant, k); rng[k] = (len(lines) + 1, len(lines) + len(ls)); lines += ls
    lines += INCS
    for k, u in post:
        ls = unit_lines(u, variant, k); rng[k] = (len(lines) + 1, len(lines) + len(ls)); lines += ls
    return '\n'.join(lines) + '\n', rng
def load_check(text, tag, with_crs=True):
    fn = f'{ENG}/chk_{tag}.conf'
    if not with_crs: text = '\n'.join(l for l in text.split('\n') if not l.startswith('Include'))
    open(fn, 'w').write(text)
    try: r = subprocess.run(['nice', '-n', '15', './modsecr', os.path.basename(fn)], cwd=ENG, input=b'', capture_output=True, timeout=120)
    finally: os.unlink(fn)
    return r.returncode == 0, r.stderr.decode(errors='replace')
def settle(units, variant, tag):
    """エラー文を除いて読める集合にする。-> (kept units, dropped [(k, reason)])"""
    cur = list(enumerate(units)); dropped = []
    for _ in range(60):
        if not cur: break
        text, rng = build(cur, variant); ok, err = load_check(text, tag, with_crs=False)
        if ok:
            ok2, err2 = load_check(text, tag, with_crs=True)
            if ok2: return cur, dropped
            err = err2
        m = re.search(r'File: ([^.]*?)\.\s*Line: (\d+)', err); k = None
        if m and os.path.basename(m.group(1)) == f'chk_{tag}.conf':
            ln = int(m.group(2))
            for kk, (a, b) in rng.items():
                if a <= ln <= b: k = kk
        if k is None:   # 位置が特定できない: 1 文ずつ検査して最初の不良を除く
            for kk, u in cur:
                t1, _ = build([(kk, u)], variant)
                o1, e1 = load_check(t1, tag, with_crs=True)
                if not o1: k, err = kk, e1; break
        if k is None: dropped += [(kk, 'unlocated') for kk, _ in cur]; cur = []; break
        dropped.append((k, reason(err))); cur = [(kk, u) for kk, u in cur if kk != k]
    return cur, dropped
CACHE = {}
def run_conf(text, tag):
    h = hashlib.sha1(text.encode()).hexdigest()
    if h in CACHE: return CACHE[h]
    fn = f'{ENG}/run_{tag}.conf'; open(fn, 'w').write(text)
    try: r = subprocess.run(f'nice -n 15 ./modsecr run_{tag}.conf < ../r2/tests.tsv', shell=True, cwd=ENG, capture_output=True, timeout=900)
    finally: os.unlink(fn)
    out = parse_out(r.stdout) if r.returncode == 0 and r.stdout else None
    CACHE[h] = out; return out
def losses(out):
    lost = [i for i in DSET if not set(meta[i]['expect']) <= out[i]]
    lb = [i for i in DB if 949110 not in out[i]]
    fam = collections.Counter(str(meta[i]['rule'])[:3] for i in lost)
    return dict(loss=len(lost) / len(DSET), loss_block=len(lb) / max(1, len(DB)), lost=len(lost), fam=dict(fam))
def do(x):
    tag = str(abs(hash(x['sha'] + x['repo'] + x['path'])) % 10**9)
    units = x['units']; res = dict(repo=x['repo'], path=x['path'], sha=x['sha'], sets=x['sets'], n_units=len(units))
    if not units: res['status'] = 'no_records'; return res
    kept, dropped = settle(units, 'w', tag)
    res['dropped'] = collections.Counter(r for _, r in dropped); res['dropped_n'] = len(dropped)
    if not kept: res['status'] = 'unloadable'; return res
    res['status'] = 'asis' if not dropped else 'after_drop'
    for v in ('w', 't'):
        if v == 't' and not any(u['mode'] == 'runtime' and u['raw'].lstrip().lower().startswith('secrule') for _, u in kept): res['t'] = res['w']; continue
        text, _ = build(kept, v); out = run_conf(text, tag + v)
        res[v] = losses(out) if out else None
        if out is None: res['run_fail_' + v] = True
    return res
if __name__ == '__main__':
    W = int(sys.argv[1]) if len(sys.argv) > 1 else 1
    outp = D + '/loss.jsonl'; done = set()
    if os.path.exists(outp): done = {(r['repo'], r['path']) for r in map(json.loads, open(outp))}
    rows = [x for x in map(json.loads, open(D + '/ir.jsonl')) if (x['repo'], x['path']) not in done]
    print('todo', len(rows), '|D|', len(DSET), '|DB|', len(DB), flush=True)
    with open(outp, 'a') as f, ThreadPoolExecutor(W) as ex:
        for n, r in enumerate(ex.map(do, rows)):
            f.write(json.dumps(r) + '\n'); f.flush()
            if n % 50 == 0: print(n, flush=True)
