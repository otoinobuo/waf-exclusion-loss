"""R3 集計の共通部 (numpy)。r3_report.py・r3_linter_l3.py・r3_fp_tradeoff.py が使う。ペイロード (pool.jsonl の payload 項目) は読まない。"""
import os, sys, json, hashlib, collections, base64
import numpy as np
HERE = os.path.dirname(os.path.abspath(__file__)); D = HERE + '/../data'; R3 = D + '/r3'; RES = HERE + '/../results'
sys.path.insert(0, HERE)
from r2_common import load_ir, boot_ratio, boot_stat
from r3_common import locations_of, load_meta, load_base, FIXED_KEY
TGT_KINDS = ('ut_id', 'ut_tag', 'ut_msg', 'ctl_target_id', 'ctl_target_tag', 'ctl_target_msg')
OK_STATUS = ('asis', 'after_drop')
def pct(x): return f'{100*x:.1f}%'
def read_jsonl(p): return [json.loads(l) for l in open(p)] if os.path.exists(p) else []
IR = load_ir(); IRD = {(r['repo'], r['path']): r for r in IR}
N_TGT_EXPECT = sum(1 for r in IR if any(x['kind'] in TGT_KINDS for x in r['recs'])); N_ALL_EXPECT = len(IR)
def load(engine):
    """-> (tgt {key: row}, all {key: row}, complete bool)"""
    def tag(r):   # Coraza v3.0.4 の実行時の失敗 (CRASH) が 1 件でもあるファイルは、評価した要求が偏るので status=crash として比較から外し、別に件数を出す
        return dict(r, status='crash', status0=r['status']) if r.get('n_crash') else r
    t = {(r['repo'], r['path']): tag(r) for r in read_jsonl(R3 + f'/tgt.{engine}.jsonl')}
    a = {(r['repo'], r['path']): tag(r) for r in read_jsonl(R3 + f'/all.{engine}.jsonl')}
    return t, a, (len(t) >= N_TGT_EXPECT and len(a) >= N_ALL_EXPECT)
def tgt_summary(row):
    """tgt の 1 行 -> dict(max, mean, maxb, fam, kinds, n_eval) か None (評価できる場所なし)。ARGS_NAMES の KEY は損失 0 (定義) として含める。"""
    if not row or row.get('status') not in OK_STATUS: return None
    ls = [l for l in row.get('locs', []) if l.get('loss') is not None]
    if not ls: return None
    best = max(ls, key=lambda l: l['loss'])
    return dict(max=best['loss'], mean=float(np.mean([l['loss'] for l in ls])), maxb=max((l.get('loss_block') or 0.0) for l in ls),
                fam=best.get('fam', {}), kinds=sorted({l['kind'] for l in ls}), n_eval=len(ls), locs=ls)
def qs(v, ps=(0, 25, 50, 75, 90, 100)):
    return [float(np.percentile(v, p)) for p in ps] if len(v) else [float('nan')] * len(ps)
def ranks(a):
    a = np.asarray(a, float); o = np.argsort(a, kind='stable'); r = np.empty(len(a)); i = 0
    while i < len(a):
        j = i
        while j + 1 < len(a) and a[o[j + 1]] == a[o[i]]: j += 1
        r[o[i:j + 1]] = (i + j) / 2; i = j + 1
    return r
def spearman(x, y):
    if len(x) < 3: return float('nan')
    rx, ry = ranks(x), ranks(y)
    if rx.std() == 0 or ry.std() == 0: return float('nan')
    return float(np.corrcoef(rx, ry)[0, 1])
# ---------- 真値 ----------
def truth(engine):
    """-> {key: dict(det, blk, t_loss, t_blk, tgt_max, tgt_maxb, has_tgt)}。読み込めたファイルのみ (全文構成が読め、対象除外ありなら tgt も読めた)。"""
    t, a, _ = load(engine); out = {}
    for k, ar in a.items():
        if ar.get('status') not in OK_STATUS or 't' not in ar: continue
        ir = IRD.get(k)
        has_tgt = any(x['kind'] in TGT_KINDS for x in ir['recs'])
        ts = tgt_summary(t.get(k)) if has_tgt else None
        if has_tgt and k in t and t[k].get('status') in OK_STATUS and ts is None: has_tgt = False   # 評価できる場所が 0 (対象外のみ)
        elif has_tgt and ts is None: continue                                                          # tgt が読めない/未了 -> 評価から除く
        tl, tb = ar['t']['loss'], ar['t']['loss_block']
        out[k] = dict(det=max(tl, ts['max'] if ts else 0.0), blk=max(tb, ts['maxb'] if ts else 0.0), t_loss=tl, t_blk=tb, tgt_max=ts['max'] if ts else None, tgt_maxb=ts['maxb'] if ts else None, has_tgt=bool(ts))
    return out
# ---------- 予測器 L1 / L2 / L3 (入力は IR と CRS 回帰テストの表だけ) ----------
FLAG1 = {'R_WIDE', 'R_TAG_WIDE', 'R_BLOCKEVAL', 'ENGINE', 'T_COLL'}
meta = load_meta()
_bd = load_base(R3 + '/base_det.modsec.tsv')
DSET = [m['idx'] for m in meta if m['expect'] and set(m['expect']) <= _bd[m['idx']]['ids']]
EXPD = [set(meta[i]['expect']) for i in DSET]
pool = [json.loads(l) for l in open(R3 + '/pool.jsonl')]
POOL_EXP = [set(meta[p['idx']]['expect']) for p in pool]; del pool      # payload は保持しない
_lb = {(r['c'], r['key']): r for r in read_jsonl(R3 + '/locbase.modsec.jsonl') if not r.get('fail')}
def std_key(c): return base64.b64encode(FIXED_KEY.get(c, b'')).decode()
CLS_TAB = {c: [POOL_EXP[j] for j in _lb[(c, std_key(c))]['dp']] for c in ('GET', 'POST', 'NAMES', 'COOKIE', 'HEADER', 'BODY') if (c, std_key(c)) in _lb}
def l1(r): return bool(r['labels'] & FLAG1)
def rm_ids(r):
    s = set()
    for x in r['recs']:
        if x['kind'].startswith(('remove', 'ctl_remove')): s |= set(x.get('ids', []))
    return s
def eng_subs(r): return {x.get('sub') for x in r['recs'] if x['kind'] == 'engine'}
def l2(r):
    R_ = rm_ids(r)
    for x in r['recs']:
        if x.get('target') and x['target']['kind'] == 'COLL': R_ |= set(x.get('ids', []))
    return sum(1 for e in EXPD if e & R_) / len(EXPD)
def l3(r, cap=100):
    """-> dict(rm=削除部分の予測損失, tgt=場所最大の予測損失)。"""
    R_ = rm_ids(r); rm = sum(1 for e in EXPD if e & R_) / len(EXPD) if R_ else 0.0
    locs = collections.defaultdict(set)
    for x in r['recs']:
        if x['kind'] not in TGT_KINDS: continue
        ls, sk = locations_of(x)
        for c, k, kind in ls: locs[(c, k if c != 'NAMES' else b'', kind)] |= set(x.get('ids', []))
    keys = sorted(locs, key=lambda l: hashlib.sha1(repr(l).encode()).hexdigest())[:cap]    # r3_run.py と同じ 100 場所の上限
    tg = 0.0
    for c, k, kind in keys:
        if c == 'NAMES' and kind == 'KEY': continue
        tab = CLS_TAB.get(c)
        if not tab: continue
        I = locs[(c, k, kind)]
        tg = max(tg, sum(1 for e in tab if e & I) / len(tab))
    return dict(rm=rm, tgt=tg)
def preds(r, thr=0.05):
    """-> {名前: (det 判定, blk 判定)}"""
    s = eng_subs(r); off = bool(s & {'off', 'bodyoff'}); det_only = 'detectiononly' in s
    p2 = l2(r) >= thr; p3 = l3(r); loss3 = max(p3['rm'], p3['tgt']) >= thr
    f1 = l1(r)
    return {'L1': (f1, f1), 'L2': (p2, p2), 'L1 or L2': (f1 or p2, f1 or p2),
            'L3': (off or loss3, off or det_only or loss3),
            'L3 (DetectionOnly を区別しない)': (off or det_only or loss3, off or det_only or loss3),
            'L3 (損失予測だけ・ENGINE なし)': (loss3, loss3)}
def evaluate(T, sets=('P0', 'P1'), thrs=(0.05, 0.01, 0.20)):
    """T = truth(engine)。-> markdown 行のリスト"""
    L = []
    for S in sets:
        keys = [k for k in T if S in IRD[k]['sets']]
        rp = [k[0] for k in keys]
        L += [f'## {S} (評価 {len(keys)} ファイル。うち対象除外つきで場所別損失ありの {sum(1 for k in keys if T[k]["has_tgt"])})', '']
        for thr in thrs:
            P = {k: preds(IRD[k], 0.05 if thr == 0.05 else thr) for k in keys}
            for tname, ti in (('検知損失 G_det', 'det'), ('遮断損失 G_blk', 'blk')):
                G = [T[k][ti] >= thr for k in keys]
                L += [f'### {S}: 正解 = {tname} ≥ {int(thr*100)}% (正解率 {pct(np.mean(G)) if G else "-"}, {sum(G)} ファイル)' + (' (主)' if thr == 0.05 else ' (感度)'), '',
                      '| チェック器 | 危険判定 | TP | FP | FN | 精度 [区間] | 再現率 [区間] |', '|---|---|---|---|---|---|---|']
                for nm in P[keys[0]] if keys else []:
                    fl = [P[k][nm][0 if ti == 'det' else 1] for k in keys]
                    tp = [int(f and g) for f, g in zip(fl, G)]; fp = [int(f and not g) for f, g in zip(fl, G)]; fn = [int((not f) and g) for f, g in zip(fl, G)]
                    if sum(tp) + sum(fp) == 0 or sum(tp) + sum(fn) == 0:
                        L.append(f'| {nm} | {sum(fl)} | {sum(tp)} | {sum(fp)} | {sum(fn)} | - | - |'); continue
                    p = boot_ratio(rp, tp, [a + b for a, b in zip(tp, fp)]); r = boot_ratio(rp, tp, [a + b for a, b in zip(tp, fn)])
                    L.append(f'| {nm} | {sum(fl)} | {sum(tp)} | {sum(fp)} | {sum(fn)} | {pct(p[0])} [{pct(p[1])}–{pct(p[2])}] | {pct(r[0])} [{pct(r[1])}–{pct(r[2])}] |')
                L.append('')
    return L
