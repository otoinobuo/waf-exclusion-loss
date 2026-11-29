#!/usr/bin/env python3
"""R3 実行 (plan.md R3 S1・S3)。標準ライブラリのみ。
  python3 r3_run.py base --engine modsec|coraza [-w N]   場所 (種類×鍵) ごとの基準集合 D'(L) -> data/r3/locbase.<engine>.jsonl
  python3 r3_run.py tgt  --engine E [-w N]               ファイルの「対象除外だけ」構成での場所別損失 -> data/r3/tgt.<engine>.jsonl
  python3 r3_run.py all  --engine E [-w N]               ファイルの全文構成 (変種 t) の損失・遮断損失 -> data/r3/all.<engine>.jsonl
済み (出力 jsonl に行があるファイル・場所) はスキップ = 再開可。1 ファイルの時間切れ・例外は status=timeout/exception の行にして続行。検出 = DetectionOnly (発火集合)、遮断 = SecRuleEngine On (介入の有無)。nice 15。"""
import os, sys, re, json, hashlib, subprocess, collections, argparse
from concurrent.futures import ThreadPoolExecutor
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from r3_common import *
BIN = {'modsec': './modsecr_i', 'coraza': './corazar_i'}
base_lines = open(ENG + '/base_pl4.conf').read().split('\n')
_inc = [i for i, l in enumerate(base_lines) if l.startswith('Include')]
HDR = base_lines[:_inc[0]]; INCS = base_lines[_inc[0]:]
meta = load_meta(); tests_raw = [l.rstrip('\n') for l in open(D + '/r2/tests.tsv')]
pool = [json.loads(l) for l in open(R3 + '/pool.jsonl')]
for p in pool: p['pb'] = b64d(p['payload']); p['rule'] = meta[p['idx']]['rule']
MIN_COVER = 20; MAX_LOCS = 100
def reason(msg):
    m = msg.lower()
    if 'not a number or range' in m or 'failed to load' in m or 'strconv' in m: return 'bad_argument'
    if 'invalid input' in m: return 'unknown_directive'
    if 'duplicate' in m: return 'dup_id'
    if 'failed to open' in m or 'looking at' in m or 'no such file' in m: return 'missing_file'
    if 'expecting' in m or 'unknown' in m or 'unsupported' in m or 'could not' in m or 'invalid' in m or 'failed to compile' in m: return 'bad_syntax_or_action'
    return 'other'
# IR の ctl 名は小文字化済み。Coraza は ctl 名の大小を区別するので正式表記に戻す (ModSecurity は区別しない)
_CTL = {n.lower(): n for n in ['ruleRemoveTargetById', 'ruleRemoveTargetByTag', 'ruleRemoveTargetByMsg', 'ruleRemoveById', 'ruleRemoveByTag', 'ruleRemoveByMsg',
        'ruleEngine', 'auditEngine', 'auditLogParts', 'requestBodyProcessor', 'requestBodyAccess', 'responseBodyAccess', 'forceRequestBodyVariable', 'requestBodyLimit']}
def canon_ctl(c):
    m = re.match(r'ctl:(\w+)(=.*)', c, re.S)
    return 'ctl:' + _CTL.get(m.group(1).lower(), m.group(1)) + m.group(2) if m else c
# ---------- 構成の組み立て (R2 の build と同じ: runtime は CRS の前、static は後) ----------
def unit_lines(u, k):
    if u['mode'] == 'runtime' and u['raw'].lstrip().lower().startswith('secrule'):
        return ['SecAction "id:%d,phase:1,pass,nolog,%s"' % (7100000 + k, ','.join(canon_ctl(c).replace('"', '\\"') for c in u['ctl']))]
    return u['raw'].split('\n')
def build(units):
    pre = [(k, u) for k, u in units if u['mode'] == 'runtime']; post = [(k, u) for k, u in units if u['mode'] != 'runtime']
    lines = list(HDR); rng = {}
    for k, u in pre:
        ls = unit_lines(u, k); rng[k] = (len(lines) + 1, len(lines) + len(ls)); lines += ls
    lines += INCS
    for k, u in post:
        ls = unit_lines(u, k); rng[k] = (len(lines) + 1, len(lines) + len(ls)); lines += ls
    return '\n'.join(lines) + '\n', rng
def as_on(text): return re.sub(r'^SecRuleEngine .*$', 'SecRuleEngine On', text, count=1, flags=re.M)
def check(engine, text, tag):
    fn = f'{ENG}/chk_{tag}.conf'; open(fn, 'w').write(text)
    try: r = subprocess.run(['nice', '-n', '15', BIN[engine], os.path.basename(fn)], cwd=ENG, input=b'', capture_output=True, timeout=120)
    finally: os.unlink(fn)
    return r.returncode == 0, (r.stderr + r.stdout).decode(errors='replace')
def settle(engine, units, tag):
    """エラー文を除いて読める集合にする (CRS を読み込んだ状態で検査)。-> (kept [(k,u)], dropped [(k, reason)])"""
    cur = list(enumerate(units)); dropped = []
    for _ in range(60):
        if not cur: break
        text, rng = build(cur); ok, err = check(engine, text, tag)
        if ok: return cur, dropped
        k = None
        m = re.search(r'File: ([^.]*?)\.\s*Line: (\d+)', err)
        if m and os.path.basename(m.group(1)) == f'chk_{tag}.conf':
            ln = int(m.group(2))
            for kk, (a, b) in rng.items():
                if a <= ln <= b: k = kk
        if k is not None: dropped.append((k, reason(err))); cur = [x for x in cur if x[0] != k]; continue
        bad = []   # 位置が特定できない: 1 文ずつ検査して不良をすべて除く
        for kk, u in cur:
            t1, _ = build([(kk, u)]); o1, e1 = check(engine, t1, tag)
            if not o1: bad.append((kk, reason(e1)))
        if bad:
            dropped += bad; bs = {kk for kk, _ in bad}; cur = [x for x in cur if x[0] not in bs]
        else:   # 単独では読めるが合わせると読めない (id 重複など): 最後の文から除く
            dropped.append((cur[-1][0], reason(err) if reason(err) != 'other' else 'combined')); cur = cur[:len(cur) - 1]
    else:
        dropped += [(k, 'unlocated') for k, _ in cur]; cur = []
    return cur, dropped
def run_engine(engine, text, lines, tag, verbose=False):
    """conf と要求行 -> [(ids, int)]。失敗は None。"""
    fn = f'{ENG}/run_{tag}.conf'; open(fn, 'w').write(text)
    try:
        r = subprocess.run(['nice', '-n', '15', BIN[engine], os.path.basename(fn)] + (['-v'] if verbose else []), cwd=ENG,
                           input=('\n'.join(lines) + '\n').encode() if lines else b'', capture_output=True, timeout=3600)
    finally: os.unlink(fn)
    if r.returncode != 0: return None
    out = parse_out(r.stdout)
    return out if len(out) == len(lines) else None
def det_on(engine, text, lines_det, lines_on, tag):
    """検出 (DetectionOnly) の発火集合 と 遮断 (On) の介入。lines_on は遮断を見たい要求だけ。"""
    a = run_engine(engine, text, lines_det, tag + 'd') if lines_det else []
    b = run_engine(engine, as_on(text), lines_on, tag + 'o', verbose=True) if lines_on else []
    return a, b
# ---------- 基準 (engine ごと) ----------
def engine_base(engine):
    bd = load_base(R3 + f'/base_det.{engine}.tsv'); bo = load_base(R3 + f'/base.{engine}.tsv')
    P = [m['idx'] for m in meta if m['expect']]
    Dset = [i for i in P if set(meta[i]['expect']) <= bd[i]['ids']]
    DBset = [i for i in Dset if bo[i]['int']]
    return Dset, DBset
# ---------- base: D'(L) ----------
def all_locations():
    locs = set()
    for l in open(D + '/ir.jsonl'):
        r = json.loads(l)
        for x in r['recs']:
            if x['kind'].startswith(('ut_', 'ctl_target_')):
                for c, k, kind in locations_of(x)[0]: locs.add((c, k if c != 'NAMES' else b''))
    return sorted(locs)
def do_base_chunk(arg):
    engine, chunk, tag = arg
    text = '\n'.join(HDR + INCS) + '\n'
    lines = []; own = []
    for c, k in chunk:
        for j, p in enumerate(pool):
            ln = place(c, k, p['pb'])
            if ln is not None: lines.append(ln); own.append((c, k, j))
    out = run_engine(engine, text, lines, tag + 'd')
    if out is None: return [dict(c=c, key=b64e(k), fail=True) for c, k in chunk]
    dp = collections.defaultdict(list)
    for (c, k, j), (ids, _) in zip(own, out):
        if set(meta[pool[j]['idx']]['expect']) <= ids: dp[(c, k)].append(j)
    ln_on = []; own2 = []
    for (c, k), js in dp.items():
        for j in js: ln_on.append(place(c, k, pool[j]['pb'])); own2.append((c, k, j))
    out2 = run_engine(engine, as_on(text), ln_on, tag + 'o', verbose=True) if ln_on else []
    blk = collections.defaultdict(list)
    if out2 is None: return [dict(c=c, key=b64e(k), fail=True) for c, k in chunk]
    for (c, k, j), (_, it) in zip(own2, out2):
        if it: blk[(c, k)].append(j)
    return [dict(c=c, key=b64e(k), n_placed=sum(1 for o in own if o[0] == c and o[1] == k), dp=dp.get((c, k), []), blk=blk.get((c, k), [])) for c, k in chunk]
def cmd_base(engine, W):
    outp = R3 + f'/locbase.{engine}.jsonl'; done = set()
    if os.path.exists(outp): done = {(r['c'], r['key']) for r in map(json.loads, open(outp)) if not r.get('fail')}
    locs = [(c, k) for c, k in all_locations() if (c, b64e(k)) not in done]
    chunks = [locs[i:i + 12] for i in range(0, len(locs), 12)]
    print('locations todo', len(locs), 'chunks', len(chunks), flush=True)
    with open(outp, 'a') as f, ThreadPoolExecutor(W) as ex:
        for n, rs in enumerate(ex.map(do_base_chunk, [(engine, ch, f'b{i}_{os.getpid()}') for i, ch in enumerate(chunks)])):
            for r in rs: f.write(json.dumps(r) + '\n')
            f.flush()
            if n % 10 == 0: print('chunk', n, flush=True)
# ---------- tgt: ファイルの対象除外だけの構成 ----------
TGT_KINDS = ('ut_id', 'ut_tag', 'ut_msg', 'ctl_target_id', 'ctl_target_tag', 'ctl_target_msg')
def tgt_units(x):
    """IR -> (対象除外だけの units, 場所 [(c,key,kind)], skipped Counter)。"""
    units = []; locs = {}; skipped = collections.Counter(); seen_u = set(); n = 0
    for r in x['recs']:
        if r['kind'] not in TGT_KINDS: continue
        ls, sk = locations_of(r)
        if sk: skipped[sk] += 1
        for c, k, kind in ls: locs[(c, k if c != 'NAMES' else b'', kind)] = 1
        u = x['units'][r['unit']]
        if r['unit'] in seen_u: continue
        seen_u.add(r['unit'])
        if u['mode'] == 'static': units.append(dict(mode='static', raw=u['raw']))
        else:
            ctl = [canon_ctl(c) for c in u['ctl'] if c.lower().startswith('ctl:ruleremovetarget')]
            if ctl:
                n += 1
                units.append(dict(mode='runtime', raw='SecAction "id:%d,phase:1,pass,nolog,%s"' % (7200000 + n, ','.join(c.replace('"', '\\"') for c in ctl)), ctl=ctl))
    return units, sorted(locs), skipped
def do_tgt(arg):
    engine, x, LB = arg
    tag = hashlib.sha1((engine + x['sha'] + x['repo'] + x['path']).encode()).hexdigest()[:12]
    units, locs, skipped = tgt_units(x)
    res = dict(repo=x['repo'], path=x['path'], sha=x['sha'], sets=x['sets'], n_units=len(units), skipped=dict(skipped))
    if not units: res['status'] = 'no_target_units'; return res
    kept, dropped = settle(engine, units, 't' + tag)
    res['dropped'] = dict(collections.Counter(r for _, r in dropped)); res['dropped_n'] = len(dropped)
    if not kept: res['status'] = 'unloadable'; return res
    res['status'] = 'asis' if not dropped else 'after_drop'
    text, _ = build(kept)
    locs = sorted(locs, key=lambda l: hashlib.sha1(repr(l).encode()).hexdigest())
    res['n_locs_total'] = len(locs); res['capped'] = len(locs) > MAX_LOCS; locs = locs[:MAX_LOCS]
    out = []; todo = []
    for c, k, kind in locs:
        if c == 'NAMES' and kind == 'KEY': out.append(dict(c=c, kind=kind, key=b64e(k), zero_by_def=True, loss=0.0, loss_block=None, n_dp=0, n_blk=0)); continue
        lb = LB.get((c, b64e(k)))
        if lb is None or lb.get('fail'): out.append(dict(c=c, kind=kind, key=b64e(k), uncovered=True, n_dp=-1)); continue
        if len(lb['dp']) < MIN_COVER: out.append(dict(c=c, kind=kind, key=b64e(k), uncovered=True, n_dp=len(lb['dp']))); continue
        todo.append((c, k, kind, lb))
    ld = []; lo = []; own = []
    for c, k, kind, lb in todo:
        for j in lb['dp']: ld.append(place(c, k, pool[j]['pb']))
        for j in lb['blk']: lo.append(place(c, k, pool[j]['pb']))
    a, b = det_on(engine, text, ld, lo, 't' + tag)
    if a is None or b is None: res['status'] = 'run_fail'; return res
    ia = ib = 0; ncrash = 0
    for c, k, kind, lb in todo:
        lost = []; nd = 0
        for j in lb['dp']:
            ids = a[ia][0]; ia += 1
            if -1 in ids: ncrash += 1; continue   # Coraza の実行時の失敗: 分母から外して件数を残す
            nd += 1
            if not set(meta[pool[j]['idx']]['expect']) <= ids: lost.append(j)
        lb_ = 0; nb = 0
        for j in lb['blk']:
            if b[ib][1] == 9: ib += 1; continue
            nb += 1
            if not b[ib][1]: lb_ += 1
            ib += 1
        out.append(dict(c=c, kind=kind, key=b64e(k), n_dp=len(lb['dp']), n_dp_eval=nd, n_blk=nb, lost=len(lost), loss=(len(lost) / nd) if nd else None,
                        lost_block=lb_, loss_block=(lb_ / nb) if nb else None,
                        fam=dict(collections.Counter(str(pool[j]['rule'])[:3] for j in lost))))
    res['n_crash'] = ncrash
    res['locs'] = out
    return res
def safe(fn):
    """1 ファイルの時間切れ・例外は、そのファイルの行の status に書いて先へ進む (段全体を落とさない)。"""
    def w(arg):
        try: return fn(arg)
        except subprocess.TimeoutExpired: st, er = 'timeout', 'TimeoutExpired'
        except Exception as e: st, er = 'exception', type(e).__name__ + ': ' + str(e)[:200]
        x = arg[1]
        return dict(repo=x['repo'], path=x['path'], sha=x['sha'], sets=x['sets'], n_units=len(x.get('units', [])), status=st, error=er)
    return w
def cmd_tgt(engine, W):
    LB = {(r['c'], r['key']): r for r in map(json.loads, open(R3 + f'/locbase.{engine}.jsonl'))}
    outp = R3 + f'/tgt.{engine}.jsonl'; done = set()
    if os.path.exists(outp): done = {(r['repo'], r['path']) for r in map(json.loads, open(outp))}
    rows = []
    for l in open(D + '/ir.jsonl'):
        x = json.loads(l)
        if (x['repo'], x['path']) in done: continue
        if any(r['kind'] in TGT_KINDS for r in x['recs']): rows.append(x)
    print('todo', len(rows), flush=True)
    with open(outp, 'a') as f, ThreadPoolExecutor(W) as ex:
        for n, r in enumerate(ex.map(safe(do_tgt), [(engine, x, LB) for x in rows])):
            f.write(json.dumps(r) + '\n'); f.flush()
            if n % 20 == 0: print(n, flush=True)
# ---------- all: 全文構成 (変種 t) ----------
def do_all(arg):
    engine, x, Dset, DBset = arg
    tag = hashlib.sha1((engine + 'A' + x['sha'] + x['repo'] + x['path']).encode()).hexdigest()[:12]
    units = x['units']; res = dict(repo=x['repo'], path=x['path'], sha=x['sha'], sets=x['sets'], n_units=len(units))
    if not units: res['status'] = 'no_records'; return res
    kept, dropped = settle(engine, units, 'a' + tag)
    res['dropped'] = dict(collections.Counter(r for _, r in dropped)); res['dropped_n'] = len(dropped)
    if not kept: res['status'] = 'unloadable'; return res
    res['status'] = 'asis' if not dropped else 'after_drop'
    text, _ = build(kept)
    a, b = det_on(engine, text, [tests_raw[i] for i in Dset], [tests_raw[i] for i in DBset], 'a' + tag)
    if a is None or b is None: res['status'] = 'run_fail'; return res
    ok = [(i, ids) for i, (ids, _) in zip(Dset, a) if -1 not in ids]; okb = [it for _, it in b if it != 9]   # Coraza の run-time failure は分母から外す
    lost = [i for i, ids in ok if not set(meta[i]['expect']) <= ids]
    lb = sum(1 for it in okb if not it)
    res['n_crash'] = (len(a) - len(ok)) + (len(b) - len(okb))
    res['t'] = dict(loss=len(lost) / max(1, len(ok)), lost=len(lost), loss_block=lb / max(1, len(okb)), lost_block=lb, n_D=len(ok), n_DB=len(okb),
                    fam=dict(collections.Counter(str(meta[i]['rule'])[:3] for i in lost)))
    return res
def cmd_all(engine, W):
    Dset, DBset = engine_base(engine); print('|D|', len(Dset), '|DB|', len(DBset), flush=True)
    outp = R3 + f'/all.{engine}.jsonl'; done = set()
    if os.path.exists(outp): done = {(r['repo'], r['path']) for r in map(json.loads, open(outp))}
    rows = [x for x in map(json.loads, open(D + '/ir.jsonl')) if (x['repo'], x['path']) not in done]
    print('todo', len(rows), flush=True)
    with open(outp, 'a') as f, ThreadPoolExecutor(W) as ex:
        for n, r in enumerate(ex.map(safe(do_all), [(engine, x, Dset, DBset) for x in rows])):
            f.write(json.dumps(r) + '\n'); f.flush()
            if n % 50 == 0: print(n, flush=True)
if __name__ == '__main__':
    ap = argparse.ArgumentParser(); ap.add_argument('cmd', choices=['base', 'tgt', 'all']); ap.add_argument('--engine', required=True, choices=['modsec', 'coraza'])
    ap.add_argument('-w', type=int, default=4); a = ap.parse_args()
    {'base': cmd_base, 'tgt': cmd_tgt, 'all': cmd_all}[a.cmd](a.engine, a.w)
