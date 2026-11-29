#!/usr/bin/env python3
"""R6 の実行 (docs/plan.md R6 節、6d80e53)。標準ライブラリのみ。
測り方は v1 と同じ。as-is は scripts/r2_loss.py、全文構成は scripts/r3_run.py の all で、下の r2_* と r3_* の関数はその写し。
変えたのは、PL・出力先・ドライバの場所・測るファイルの一覧を選べること、行に足した欄 (plan R6 §3)、止め方 (plan R6 §8) だけ。PL=4 なら v1 と同じ構成。
  python3 r6_run.py base --pl P                               基準 -> data/r6/pl<P>/base_asis.tsv (modsecr、R2 の形)、base_det.tsv・base_on.tsv (modsecr_i -v、R3 の形)、base_sets.json
  python3 r6_run.py asis --pl P --list L [-w N] [--out DIR]   as-is (変種 w・t) -> DIR/asis.jsonl (DIR の既定は data/r6/pl<P>)
  python3 r6_run.py all  --pl P --list L [-w N] [--out DIR]   全文構成 (変種 t) -> DIR/all.jsonl
L = 測るファイルの鍵 sha1(repo \\0 path \\0 sha) の一覧 (scripts/r6_lists.py が v1 の出力から作る)。済みの行 (key) は飛ばす (再開可)。
止め方: data/r6/STOP があると新しいファイルを始めず、走っているものを終えて止まる (終了コード 4)。MemAvailable < 8GB の間は新しいファイルを始めずに待ち、
< 3GB なら止まる (5)。実行の失敗 (run_fail・timeout・exception) が 10 件を超えたら止まる (3)。ドライバがシグナルで殺されたら (OOM など) その行は書かずに
測り直し、3 回を超えたら止まる (6)。プロセスは oom_score_adj=800 にする (子に継がれる。メモリが足りないとき R6 が先に止まる)。"""
import os, sys, re, json, time, hashlib, subprocess, collections, argparse, datetime, socket
from concurrent.futures import ThreadPoolExecutor, wait, FIRST_COMPLETED
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
from r3_common import load_meta, load_base, parse_out as r3_parse_out
D = os.path.normpath(HERE + '/../data'); ENG = D + '/engine'; R6 = D + '/r6'
TOOLS = os.environ.get('TOOLS', os.path.expanduser('~/tools'))
STOP = R6 + '/STOP'; MEM_WAIT, MEM_STOP = 8.0, 3.0; MAX_FAIL, MAX_KILL = 10, 3
KILL_RC = {-9, -15, 137, 143}   # SIGKILL・SIGTERM (シェル経由は 128+n)。ほかの異常終了は v1 と同じく run_fail
PL4_SET = 'setvar:tx.blocking_paranoia_level=4,setvar:tx.detection_paranoia_level=4'

def now(): return datetime.datetime.now().astimezone().isoformat(timespec='seconds')
def log(*a): print(now(), *a, flush=True)
def mem_gb():
    for l in open('/proc/meminfo'):
        if l.startswith('MemAvailable:'): return int(l.split()[1]) / 1048576
    return 99.0
def load1(): return float(open('/proc/loadavg').read().split()[0])
def sha16(p):
    try: return hashlib.sha256(open(p, 'rb').read()).hexdigest()[:16]
    except OSError: return None
def fkey(x): return hashlib.sha1(f"{x['repo']}\0{x['path']}\0{x['sha']}".encode()).hexdigest()
class Killed(Exception): pass

# ---------- PL ごとの構成 (plan R6 §1) ----------
def conf_names(pl): return f'base_pl{pl}.conf', f'base_on_pl{pl}.conf'
def make_confs(pl):
    """base_pl4.conf の id:900000 の setvar だけを PL に替える。介入用は SecRuleEngine の行だけ On (r3_base.sh と同じ)。"""
    src = open(ENG + '/base_pl4.conf').read()
    assert src.count(PL4_SET) == 1, 'base_pl4.conf の PL の行が想定と違う'
    det = src.replace(PL4_SET, f'setvar:tx.blocking_paranoia_level={pl},setvar:tx.detection_paranoia_level={pl}')
    on = re.sub(r'^SecRuleEngine .*$', 'SecRuleEngine On', det, flags=re.M)
    for name, txt in zip(conf_names(pl), (det, on)):
        p = f'{ENG}/{name}'
        if os.path.exists(p): assert open(p).read() == txt, f'{name} が既にあり、中身が違う'
        else: open(p, 'w').write(txt)
    return det
def split_conf(text):
    lines = text.split('\n'); inc = [i for i, l in enumerate(lines) if l.startswith('Include')]
    return lines[:inc[0]], lines[inc[0]:]

# ---------- as-is (scripts/r2_loss.py の写し。./modsecr を BIN_A に、基準を PL のものに) ----------
def r2_parse_out(path_or_bytes):
    out = []
    for l in path_or_bytes.decode().split('\n'):
        if not l: continue
        a, _, b = l.partition('\t'); out.append({int(x) for x in b.split(',') if x})
    return out
def r2_reason(msg):
    m = msg.lower()
    if 'not a number or range' in m or 'failed to load' in m: return 'bad_argument'
    if 'invalid input' in m: return 'unknown_directive'
    if 'duplicate' in m: return 'dup_id'
    if 'failed to open' in m or 'looking at' in m or 'no such file' in m: return 'missing_file'
    if 'expecting' in m or 'unknown' in m or 'unsupported' in m or 'could not' in m: return 'bad_syntax_or_action'
    return 'other'
def r2_unit_lines(u, variant, k):
    if u['mode'] == 'runtime' and variant == 't' and u['raw'].lstrip().lower().startswith('secrule'):
        return ['SecAction "id:%d,phase:1,pass,nolog,%s"' % (7100000 + k, ','.join(c.replace('"', '\\"') for c in u['ctl']))]
    return u['raw'].split('\n')
def r2_build(units, variant):
    pre = [(k, u) for k, u in units if u['mode'] == 'runtime']; post = [(k, u) for k, u in units if u['mode'] != 'runtime']
    lines = list(HDR); rng = {}
    for k, u in pre:
        ls = r2_unit_lines(u, variant, k); rng[k] = (len(lines) + 1, len(lines) + len(ls)); lines += ls
    lines += INCS
    for k, u in post:
        ls = r2_unit_lines(u, variant, k); rng[k] = (len(lines) + 1, len(lines) + len(ls)); lines += ls
    return '\n'.join(lines) + '\n', rng
def r2_load_check(text, tag, with_crs=True):
    fn = f'{ENG}/chk_{tag}.conf'
    if not with_crs: text = '\n'.join(l for l in text.split('\n') if not l.startswith('Include'))
    open(fn, 'w').write(text)
    try: r = subprocess.run(['nice', '-n', '15', BIN_A, os.path.basename(fn)], cwd=ENG, input=b'', capture_output=True, timeout=120)
    finally: os.unlink(fn)
    if r.returncode in KILL_RC: raise Killed(f'load_check rc={r.returncode}')
    return r.returncode == 0, r.stderr.decode(errors='replace')
def r2_settle(units, variant, tag):
    cur = list(enumerate(units)); dropped = []
    for _ in range(60):
        if not cur: break
        text, rng = r2_build(cur, variant); ok, err = r2_load_check(text, tag, with_crs=False)
        if ok:
            ok2, err2 = r2_load_check(text, tag, with_crs=True)
            if ok2: return cur, dropped
            err = err2
        m = re.search(r'File: ([^.]*?)\.\s*Line: (\d+)', err); k = None
        if m and os.path.basename(m.group(1)) == f'chk_{tag}.conf':
            ln = int(m.group(2))
            for kk, (a, b) in rng.items():
                if a <= ln <= b: k = kk
        if k is None:   # 位置が特定できない: 1 文ずつ検査して最初の不良を除く
            for kk, u in cur:
                t1, _ = r2_build([(kk, u)], variant)
                o1, e1 = r2_load_check(t1, tag, with_crs=True)
                if not o1: k, err = kk, e1; break
        if k is None: dropped += [(kk, 'unlocated') for kk, _ in cur]; cur = []; break
        dropped.append((k, r2_reason(err))); cur = [(kk, u) for kk, u in cur if kk != k]
    return cur, dropped
CACHE = {}
def r2_run_conf(text, tag):
    h = hashlib.sha1(text.encode()).hexdigest()
    if h in CACHE: return CACHE[h]
    fn = f'{ENG}/run_{tag}.conf'; open(fn, 'w').write(text)
    try: r = subprocess.run(f'nice -n 15 {BIN_A} run_{tag}.conf < ../r2/tests.tsv', shell=True, cwd=ENG, capture_output=True, timeout=900)
    finally: os.unlink(fn)
    if r.returncode in KILL_RC: raise Killed(f'run_conf rc={r.returncode}')
    out = r2_parse_out(r.stdout) if r.returncode == 0 and r.stdout else None
    CACHE[h] = out; return out
def r2_losses(out):
    lost = [i for i in DSET if not set(meta[i]['expect']) <= out[i]]
    lb = [i for i in DB if 949110 not in out[i]]
    fam = collections.Counter(str(meta[i]['rule'])[:3] for i in lost)
    return dict(loss=len(lost) / len(DSET), loss_block=len(lb) / max(1, len(DB)), lost=len(lost), fam=dict(fam),
                lost_block=len(lb), lost_idx=lost, lost_block_idx=lb)   # 最後の 3 つは R6 で足した欄
def do_asis(x):
    tag = f'a{PL}_' + hashlib.sha1((x['sha'] + x['repo'] + x['path']).encode()).hexdigest()[:12]
    units = x['units']; res = dict(repo=x['repo'], path=x['path'], sha=x['sha'], sets=x['sets'], n_units=len(units))
    if not units: res['status'] = 'no_records'; return res
    kept, dropped = r2_settle(units, 'w', tag)
    res['dropped'] = collections.Counter(r for _, r in dropped); res['dropped_n'] = len(dropped)
    if not kept: res['status'] = 'unloadable'; return res
    res['status'] = 'asis' if not dropped else 'after_drop'
    for v in ('w', 't'):
        if v == 't' and not any(u['mode'] == 'runtime' and u['raw'].lstrip().lower().startswith('secrule') for _, u in kept): res['t'] = res['w']; continue
        text, _ = r2_build(kept, v); out = r2_run_conf(text, tag + v)
        res[v] = r2_losses(out) if out else None
        if out is None: res['run_fail_' + v] = True
    return res

# ---------- 全文構成 (scripts/r3_run.py の all の写し。ModSecurity だけ。./modsecr_i を BIN_F に、基準を PL のものに) ----------
def r3_reason(msg):
    m = msg.lower()
    if 'not a number or range' in m or 'failed to load' in m or 'strconv' in m: return 'bad_argument'
    if 'invalid input' in m: return 'unknown_directive'
    if 'duplicate' in m: return 'dup_id'
    if 'failed to open' in m or 'looking at' in m or 'no such file' in m: return 'missing_file'
    if 'expecting' in m or 'unknown' in m or 'unsupported' in m or 'could not' in m or 'invalid' in m or 'failed to compile' in m: return 'bad_syntax_or_action'
    return 'other'
_CTL = {n.lower(): n for n in ['ruleRemoveTargetById', 'ruleRemoveTargetByTag', 'ruleRemoveTargetByMsg', 'ruleRemoveById', 'ruleRemoveByTag', 'ruleRemoveByMsg',
        'ruleEngine', 'auditEngine', 'auditLogParts', 'requestBodyProcessor', 'requestBodyAccess', 'responseBodyAccess', 'forceRequestBodyVariable', 'requestBodyLimit']}
def canon_ctl(c):
    m = re.match(r'ctl:(\w+)(=.*)', c, re.S)
    return 'ctl:' + _CTL.get(m.group(1).lower(), m.group(1)) + m.group(2) if m else c
def r3_unit_lines(u, k):
    if u['mode'] == 'runtime' and u['raw'].lstrip().lower().startswith('secrule'):
        return ['SecAction "id:%d,phase:1,pass,nolog,%s"' % (7100000 + k, ','.join(canon_ctl(c).replace('"', '\\"') for c in u['ctl']))]
    return u['raw'].split('\n')
def r3_build(units):
    pre = [(k, u) for k, u in units if u['mode'] == 'runtime']; post = [(k, u) for k, u in units if u['mode'] != 'runtime']
    lines = list(HDR); rng = {}
    for k, u in pre:
        ls = r3_unit_lines(u, k); rng[k] = (len(lines) + 1, len(lines) + len(ls)); lines += ls
    lines += INCS
    for k, u in post:
        ls = r3_unit_lines(u, k); rng[k] = (len(lines) + 1, len(lines) + len(ls)); lines += ls
    return '\n'.join(lines) + '\n', rng
def as_on(text): return re.sub(r'^SecRuleEngine .*$', 'SecRuleEngine On', text, count=1, flags=re.M)
def r3_check(text, tag):
    fn = f'{ENG}/chk_{tag}.conf'; open(fn, 'w').write(text)
    try: r = subprocess.run(['nice', '-n', '15', BIN_F, os.path.basename(fn)], cwd=ENG, input=b'', capture_output=True, timeout=120)
    finally: os.unlink(fn)
    if r.returncode in KILL_RC: raise Killed(f'check rc={r.returncode}')
    return r.returncode == 0, (r.stderr + r.stdout).decode(errors='replace')
def r3_settle(units, tag):
    cur = list(enumerate(units)); dropped = []
    for _ in range(60):
        if not cur: break
        text, rng = r3_build(cur); ok, err = r3_check(text, tag)
        if ok: return cur, dropped
        k = None
        m = re.search(r'File: ([^.]*?)\.\s*Line: (\d+)', err)
        if m and os.path.basename(m.group(1)) == f'chk_{tag}.conf':
            ln = int(m.group(2))
            for kk, (a, b) in rng.items():
                if a <= ln <= b: k = kk
        if k is not None: dropped.append((k, r3_reason(err))); cur = [x for x in cur if x[0] != k]; continue
        bad = []   # 位置が特定できない: 1 文ずつ検査して不良をすべて除く
        for kk, u in cur:
            t1, _ = r3_build([(kk, u)]); o1, e1 = r3_check(t1, tag)
            if not o1: bad.append((kk, r3_reason(e1)))
        if bad:
            dropped += bad; bs = {kk for kk, _ in bad}; cur = [x for x in cur if x[0] not in bs]
        else:   # 単独では読めるが合わせると読めない (id 重複など): 最後の文から除く
            dropped.append((cur[-1][0], r3_reason(err) if r3_reason(err) != 'other' else 'combined')); cur = cur[:len(cur) - 1]
    else:
        dropped += [(k, 'unlocated') for k, _ in cur]; cur = []
    return cur, dropped
def r3_run_engine(text, lines, tag, verbose=False):
    fn = f'{ENG}/run_{tag}.conf'; open(fn, 'w').write(text)
    try:
        r = subprocess.run(['nice', '-n', '15', BIN_F, os.path.basename(fn)] + (['-v'] if verbose else []), cwd=ENG,
                           input=('\n'.join(lines) + '\n').encode() if lines else b'', capture_output=True, timeout=3600)
    finally: os.unlink(fn)
    if r.returncode in KILL_RC: raise Killed(f'run_engine rc={r.returncode}')
    if r.returncode != 0: return None
    out = r3_parse_out(r.stdout)
    return out if len(out) == len(lines) else None
def r3_det_on(text, lines_det, lines_on, tag):
    a = r3_run_engine(text, lines_det, tag + 'd') if lines_det else []
    b = r3_run_engine(as_on(text), lines_on, tag + 'o', verbose=True) if lines_on else []
    return a, b
def do_all(x):
    tag = f'f{PL}_' + hashlib.sha1(('modsecA' + x['sha'] + x['repo'] + x['path']).encode()).hexdigest()[:12]
    units = x['units']; res = dict(repo=x['repo'], path=x['path'], sha=x['sha'], sets=x['sets'], n_units=len(units))
    if not units: res['status'] = 'no_records'; return res
    kept, dropped = r3_settle(units, 'a' + tag)
    res['dropped'] = dict(collections.Counter(r for _, r in dropped)); res['dropped_n'] = len(dropped)
    if not kept: res['status'] = 'unloadable'; return res
    res['status'] = 'asis' if not dropped else 'after_drop'
    text, _ = r3_build(kept)
    a, b = r3_det_on(text, [tests_raw[i] for i in DSETF], [tests_raw[i] for i in DBINT], 'a' + tag)
    if a is None or b is None: res['status'] = 'run_fail'; return res
    ok = [(i, ids) for i, (ids, _) in zip(DSETF, a) if -1 not in ids]; okb = [(i, it) for i, (_, it) in zip(DBINT, b) if it != 9]
    lost = [i for i, ids in ok if not set(meta[i]['expect']) <= ids]
    lbi = [i for i, it in okb if not it]; lb = len(lbi)
    res['n_crash'] = (len(a) - len(ok)) + (len(b) - len(okb))
    res['t'] = dict(loss=len(lost) / max(1, len(ok)), lost=len(lost), loss_block=lb / max(1, len(okb)), lost_block=lb, n_D=len(ok), n_DB=len(okb),
                    fam=dict(collections.Counter(str(meta[i]['rule'])[:3] for i in lost)), lost_idx=lost, lost_block_idx=lbi)   # 最後の 2 つは R6 で足した欄
    return res

# ---------- 基準 (plan R6 §1) ----------
def cmd_base():
    od = f'{R6}/pl{PL}'; os.makedirs(od, exist_ok=True)
    make_confs(PL); dn, onn = conf_names(PL); t0 = now()
    for name, b, conf, v in (('base_asis', BIN_A, dn, False), ('base_det', BIN_F, dn, True), ('base_on', BIN_F, onn, True)):
        with open(D + '/r2/tests.tsv', 'rb') as fin:
            r = subprocess.run(['nice', '-n', '15', b, conf] + (['-v'] if v else []), cwd=ENG, stdin=fin, capture_output=True, timeout=3600)
        open(f'{od}/{name}.tsv', 'wb').write(r.stdout); open(f'{od}/{name}.err', 'wb').write(r.stderr)
        n = r.stdout.count(b'\n')
        if r.returncode != 0 or n != len(meta): log(f'base pl{PL} {name} failed rc={r.returncode} lines={n}'); return 2
    BA = r2_parse_out(open(f'{od}/base_asis.tsv', 'rb').read())
    Da = [i for i in P if set(meta[i]['expect']) <= BA[i]]; DBa = [i for i in P if 949110 in BA[i]]
    bd = load_base(f'{od}/base_det.tsv'); bo = load_base(f'{od}/base_on.tsv')
    Df = [i for i in P if set(meta[i]['expect']) <= bd[i]['ids']]; DBi = [i for i in Df if bo[i]['int']]
    js = dict(pl=PL, t_start=t0, t_end=now(), env=ENV, n_tests=len(meta), n_P=len(P), n_D_asis=len(Da), n_DB949=len(DBa), n_D_full=len(Df), n_DBint=len(DBi),
              D_equal=(Da == Df), tests_same_ids_asis_vs_full=sum(1 for i in range(len(meta)) if BA[i] == bd[i]['ids']))
    json.dump(js, open(f'{od}/base_sets.json', 'w'), indent=1)
    log(f'base pl{PL}', json.dumps({k: v for k, v in js.items() if k != 'env'}))
    return 0 if js['D_equal'] else 2

# ---------- 実行の回し方 (plan R6 §8 の止め方) ----------
def fail_row(x, st, er): return dict(repo=x['repo'], path=x['path'], sha=x['sha'], sets=x['sets'], n_units=len(x.get('units', [])), status=st, error=er)
def is_fail(r): return bool(r.get('status') in ('timeout', 'exception', 'run_fail') or r.get('run_fail_w') or r.get('run_fail_t'))
def job(fn, x):
    t0 = now()
    try: r = fn(x)
    except Killed as e: return None, x, str(e)
    except subprocess.TimeoutExpired: r = fail_row(x, 'timeout', 'TimeoutExpired')
    except Exception as e: r = fail_row(x, 'exception', type(e).__name__ + ': ' + str(e)[:200])
    r.update(key=fkey(x), pl=PL, stage=STAGE, t_start=t0, t_end=now(), env=ENV)
    return r, x, None
def read_done(outp):
    done, nfail = set(), 0
    if not os.path.exists(outp): return done, nfail
    raw = open(outp, 'rb').read()
    if raw and not raw.endswith(b'\n'):
        cut = raw.rfind(b'\n') + 1
        with open(outp, 'r+b') as f: f.truncate(cut)
        raw = raw[:cut]; log('discarded a partial last line in', os.path.relpath(outp, D))
    for l in raw.split(b'\n'):
        if l:
            r = json.loads(l); done.add(r['key']); nfail += is_fail(r)
    return done, nfail
def run_stage(fn, rows, outp, W):
    done, nfail = read_done(outp)
    todo = collections.deque(x for x in rows if fkey(x) not in done); total = len(todo)
    log(f'{STAGE} pl{PL} start: todo {total} done {len(done)} fails {nfail} W {W} load1 {load1():.2f} mem {mem_gb():.1f}GB git {ENV["git"]} out {os.path.relpath(outp, D)}')
    stop, nkill, n, hold, pend = 0, 0, 0, False, set()
    with open(outp, 'a') as f, ThreadPoolExecutor(W) as ex:
        while True:
            while not stop and todo and len(pend) < W:
                if os.path.exists(STOP): stop = 4; log('STOP file found: finishing the running files'); break
                m = mem_gb()
                if m < MEM_STOP: stop = 5; log(f'MemAvailable {m:.1f}GB < {MEM_STOP}GB: stopping'); break
                if m < MEM_WAIT:
                    if not hold: log(f'MemAvailable {m:.1f}GB < {MEM_WAIT}GB: holding new files'); hold = True
                    break
                if hold: log(f'MemAvailable {m:.1f}GB: resuming'); hold = False
                pend.add(ex.submit(job, fn, todo.popleft()))
            if not pend:
                if stop or not todo: break
                time.sleep(30); continue
            fin, pend = wait(pend, timeout=30, return_when=FIRST_COMPLETED)
            for fu in fin:
                r, x, err = fu.result()
                if r is None:
                    nkill += 1; todo.appendleft(x); log(f'driver killed by a signal ({err}); the file will be measured again ({nkill}/{MAX_KILL})')
                    if nkill > MAX_KILL and not stop: stop = 6; log('too many kills: stopping')
                    continue
                f.write(json.dumps(r) + '\n'); f.flush(); n += 1
                if is_fail(r):
                    nfail += 1; log(f'failure row: status={r.get("status")} ({nfail}/{MAX_FAIL})')
                    if nfail > MAX_FAIL and not stop: stop = 3; log('too many failures: stopping')
                if n % 25 == 0 or n == total: log(f'{STAGE} pl{PL} {n}/{total} fails {nfail} mem {mem_gb():.1f}GB load1 {load1():.2f}')
    log(f'{STAGE} pl{PL} end rc={stop} written {n} remaining {len(todo)}')
    return stop

if __name__ == '__main__':
    ap = argparse.ArgumentParser(); ap.add_argument('cmd', choices=['base', 'asis', 'all']); ap.add_argument('--pl', type=int, required=True, choices=[1, 2, 3, 4])
    ap.add_argument('--list'); ap.add_argument('-w', type=int, default=8); ap.add_argument('--out'); ap.add_argument('--bin-dir', default='linux')
    a = ap.parse_args(); PL, STAGE = a.pl, a.cmd
    try:
        with open('/proc/self/oom_score_adj', 'w') as f: f.write('800')
    except OSError as e: log('oom_score_adj not set:', e)
    BIN_A, BIN_F = f'./{a.bin_dir}/modsecr', f'./{a.bin_dir}/modsecr_i'
    sp = HERE + '/../.exp_sha'
    ENV = dict(host=socket.gethostname(), git=(open(sp).read().strip()[:12] if os.path.exists(sp) else 'none'),
               lib=sha16(TOOLS + '/ms3/lib/libmodsecurity.so.3.0.17'), drv_a=sha16(f'{ENG}/{a.bin_dir}/modsecr'), drv_f=sha16(f'{ENG}/{a.bin_dir}/modsecr_i'))
    meta = load_meta(); P = [m['idx'] for m in meta if m['expect']]
    HDR, INCS = split_conf(make_confs(PL))
    if STAGE == 'base': sys.exit(cmd_base())
    keys = {l.strip() for l in open(a.list) if l.strip()}
    rows = [x for x in map(json.loads, open(D + '/ir.jsonl')) if fkey(x) in keys]
    if len(rows) != len(keys): log(f'list has {len(keys)} keys but {len(rows)} rows matched'); sys.exit(2)
    od = a.out or f'{R6}/pl{PL}'; os.makedirs(od, exist_ok=True)
    if STAGE == 'asis':
        BA = r2_parse_out(open(f'{R6}/pl{PL}/base_asis.tsv', 'rb').read())
        DSET = [i for i in P if set(meta[i]['expect']) <= BA[i]]; DB = [i for i in P if 949110 in BA[i]]
        log(f'asis pl{PL} |D| {len(DSET)} |DB949| {len(DB)}')
        sys.exit(run_stage(do_asis, rows, od + '/asis.jsonl', a.w))
    bd = load_base(f'{R6}/pl{PL}/base_det.tsv'); bo = load_base(f'{R6}/pl{PL}/base_on.tsv')
    DSETF = [i for i in P if set(meta[i]['expect']) <= bd[i]['ids']]; DBINT = [i for i in DSETF if bo[i]['int']]
    tests_raw = [l.rstrip('\n') for l in open(D + '/r2/tests.tsv')]
    log(f'all pl{PL} |D| {len(DSETF)} |DBint| {len(DBINT)}')
    sys.exit(run_stage(do_all, rows, od + '/all.jsonl', a.w))
