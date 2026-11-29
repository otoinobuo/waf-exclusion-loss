#!/usr/bin/env python3
"""R6 の集計 (docs/plan.md R6 節の §5「測る前に固定する分析」A1〜A8 と §6「判定の線」、6d80e53)。numpy を使う。
  python3.10 scripts/r6_report.py [--r6 DIR] [--out FILE]
入力: DIR (既定 data/r6) の pl{1,2,4}/ にある base_asis.tsv・base_det.tsv・base_on.tsv・asis.jsonl・all.jsonl。v1 の data/loss.jsonl と
data/r3/all.modsec.jsonl (集合の同一性と、PL4 の測り直しがないときの PL4 の値)。data/ir.jsonl (型・エンジンの値・消した規則 ID)、
data/r2/tests_meta.jsonl (期待規則と規則 ID)、CRS 4.18.0 の規則定義 (id と phase だけ。A6)。出力 FILE (既定 results/r6_pl.md)。
名前・パス・設定の中身は出さない (件数と数値だけ)。計画にない分析は入れていない。足すときは見出しに「事後（日付）」と書く (plan R6 §7)。
集合・型・区間の決まりは v1 と同じ (results/r2_loss.md・r4_dist.md。クラスタ bootstrap は B=2000・シード 17・95% パーセンタイル)。"""
import os, sys, re, json, glob, hashlib, argparse, collections
import numpy as np
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
import ir as IRM
from r2_common import boot_ratio, boot_stat
from r3_common import load_meta, load_base
D = os.path.normpath(HERE + '/../data'); RES = os.path.normpath(HERE + '/../results')
OK = {'asis', 'after_drop'}
WIDE = {'R_WIDE', 'R_TAG_WIDE', 'R_TAG_HUGE'}; SWITCH = {'ENGINE:off', 'ENGINE:bodyoff'}; GLAB = WIDE | SWITCH      # 群 G (r4_dist §3.1)
MAIN = {'R_ID', 'R_WIDE', 'R_TAG_NARROW', 'R_TAG_WIDE', 'R_BLOCKEVAL', 'T_COLL', 'T_KEYRE', 'T_KEY', 'ENGINE'}      # 主要型 (results/r2_loss.md)
FAM7 = ['920', '932', '933', '934', '941', '942', '944']                                                          # v1 の D ≥ 50 の 7 系統
B, SEED, EPS = 2000, 17, 1e-9
PL_NEW = (1, 2); PLS = (1, 2, 4)
FIXED = '（R6 計画で固定、plan R6 §5 {}）'

def rj(p): return [json.loads(l) for l in open(p)]
def fkey(x): return hashlib.sha1(f"{x['repo']}\0{x['path']}\0{x['sha']}".encode()).hexdigest()
def r2parse(raw):
    out = []
    for l in raw.decode().split('\n'):
        if l: a, _, b = l.partition('\t'); out.append({int(x) for x in b.split(',') if x})
    return out
def pc(x): return '-' if x is None or (isinstance(x, float) and np.isnan(x)) else f'{100 * x:.1f}%'
def pt(x): return '-' if x is None or (isinstance(x, float) and np.isnan(x)) else f'{100 * x:+.1f}'
def ci(lo, hi, f=pc): return f'[{f(lo)}–{f(hi)}]'
def table(head, rows): return ['| ' + ' | '.join(head) + ' |', '|' + '---|' * len(head)] + ['| ' + ' | '.join(str(c) for c in r) + ' |' for r in rows] + ['']
def ranks(a):   # r4_dist と同じ (同順位は平均順位)
    a = np.asarray(a, float); o = np.argsort(a, kind='stable'); rk = np.empty(len(a)); i = 0
    while i < len(a):
        j = i
        while j + 1 < len(a) and a[o[j + 1]] == a[o[i]]: j += 1
        rk[o[i:j + 1]] = (i + j) / 2; i = j + 1
    return rk
def spearman(x, y):
    if len(x) < 3: return float('nan')
    rx, ry = ranks(x), ranks(y)
    if rx.std() == 0 or ry.std() == 0: return float('nan')
    return float(np.corrcoef(rx, ry)[0, 1])

ap = argparse.ArgumentParser(); ap.add_argument('--r6', default=D + '/r6'); ap.add_argument('--out', default=RES + '/r6_pl.md'); A = ap.parse_args()
R6 = A.r6
# ---------- 試験・型 ----------
meta = load_meta(); P = [m['idx'] for m in meta if m['expect']]
def fam_of(i): return str(meta[i]['rule'])[:3]
IRX = {}
for l in open(D + '/ir.jsonl'):
    r = json.loads(l); lab = set()
    for x in r['recs']: lab.update(IRM.labels(x))
    eng = {(x['sub'], x['phase']) for x in r['recs'] if x['kind'] == 'engine'}
    rm = {i for x in r['recs'] if x['kind'].startswith(('remove', 'ctl_remove')) for i in x.get('ids', []) if i > 0}
    IRX[fkey(r)] = dict(lab=lab, eng=eng, rm=rm)
def isG(r): return bool(r['lab'] & GLAB)
def rid_only(r): return (r['lab'] & MAIN) == {'R_ID'}
def wide(r): return bool(r['lab'] & WIDE)
def wide_clean(r): return wide(r) and 'ENGINE' not in r['lab'] and 'R_BLOCKEVAL' not in r['lab']
# ---------- v1 の集合 (plan R6 §2) ----------
V1P = {fkey(x): x for x in rj(D + '/loss.jsonl') if x['status'] in OK and x.get('t') and x.get('w')}
V1F = {fkey(x): x for x in rj(D + '/r3/all.modsec.jsonl') if x['status'] in OK and x.get('t')}
# ---------- 基準 (plan R6 §1) ----------
def load_bases(pl):
    d = f'{R6}/pl{pl}'
    if not all(os.path.exists(f'{d}/{n}.tsv') for n in ('base_asis', 'base_det', 'base_on')): return None
    BA = r2parse(open(f'{d}/base_asis.tsv', 'rb').read()); bd = load_base(f'{d}/base_det.tsv'); bo = load_base(f'{d}/base_on.tsv')
    Da = [i for i in P if set(meta[i]['expect']) <= BA[i]]; Df = [i for i in P if set(meta[i]['expect']) <= bd[i]['ids']]
    return dict(D=Da, DB949=[i for i in P if 949110 in BA[i]], DF=Df, DBint=[i for i in Df if bo[i]['int']])
BASES = {pl: load_bases(pl) for pl in PLS}
# ---------- 行 ----------
def load_rows(pl, st):
    p = f'{R6}/pl{pl}/{st}.jsonl'
    return {r['key']: r for r in rj(p)} if os.path.exists(p) else {}
RAW = {pl: dict(plan=load_rows(pl, 'asis'), full=load_rows(pl, 'all')) for pl in PLS}
PL4SRC = 'R6' if set(V1P) <= set(RAW[4]['plan']) and set(V1F) <= set(RAW[4]['full']) else 'v1'
if PL4SRC == 'v1': RAW[4] = dict(plan=V1P, full=V1F)   # 段 4 を流さなかったとき (段 1 の較正で一致を確かめた。plan R6 §5 A4)
SKIP = {}
def build(pl):
    out = dict(plan=[], full=[]); sk = dict(plan=collections.Counter(), full=collections.Counter())
    for k, v in V1P.items():
        r = RAW[pl]['plan'].get(k)
        if r is None: sk['plan']['未測定'] += 1; continue
        if r['status'] not in OK: sk['plan'][r['status']] += 1; continue
        if not r.get('t') or not r.get('w'): sk['plan']['run_fail（t か w）'] += 1; continue
        out['plan'].append(dict(key=k, repo=v['repo'], sets=v['sets'], **IRX[k], t=r['t']['loss'], w=r['w']['loss'], bt=r['t']['loss_block'], bw=r['w']['loss_block'],
                                fam_t=r['t']['fam'], fam_w=r['w']['fam'], idx_t=r['t'].get('lost_idx'), idx_w=r['w'].get('lost_idx')))
    for k, v in V1F.items():
        r = RAW[pl]['full'].get(k)
        if r is None: sk['full']['未測定'] += 1; continue
        if r['status'] not in OK: sk['full'][r['status']] += 1; continue
        if not r.get('t'): sk['full']['run_fail'] += 1; continue
        out['full'].append(dict(key=k, repo=v['repo'], sets=v['sets'], **IRX[k], t=r['t']['loss'], i=r['t']['loss_block'], fam_t=r['t']['fam'], idx_t=r['t'].get('lost_idx')))
    SKIP[pl] = sk
    return out
REC = {pl: build(pl) for pl in PLS if BASES[pl] is not None}
AVAIL = [pl for pl in PLS if pl in REC and REC[pl]['plan']]
def sub(pl, s, Pn): return [r for r in REC[pl][s] if Pn in r['sets']]
QTY = [('plan', 't', 'as-is loss(t)'), ('plan', 'w', 'as-is loss(w)'), ('plan', 'bt', 'loss_949(t)'), ('plan', 'bw', 'loss_949(w)'),
       ('full', 't', '全文構成 loss(t)'), ('full', 'i', 'loss_int')]
SETNAME = dict(plan='計画どおり', full='全文構成')
# ---------- 系統をそろえた損失 (plan R6 §6) ----------
def fam_counts(pl, s): return collections.Counter(fam_of(i) for i in BASES[pl]['D' if s == 'plan' else 'DF'])
def eq_val(r, famkey, fc, fams): return float(np.mean([r[famkey].get(f, 0) / fc[f] for f in fams])) if fams else float('nan')
def eq_fams(pl, s):
    fc = fam_counts(pl, s); f7 = [f for f in FAM7 if fc[f] >= 20]; f50 = sorted(f for f in fc if fc[f] >= 50)
    return fc, f7, f50
# ---------- 区間 ----------
def ab_stats(rows, val, excl=None):
    """群 G とそれ以外の ≥5% の割合 a・b と差 (同じ bootstrap の標本)。"""
    rs = [r for r in rows if not (excl and excl(r))]
    repos = sorted({r['repo'] for r in rs}); ix = {p: j for j, p in enumerate(repos)}
    M = np.zeros((len(repos), 4))
    for r in rs:
        g = isG(r); j = ix[r['repo']]; M[j, 0 if g else 2] += 1; M[j, 1 if g else 3] += val(r) >= .05
    tot = M.sum(axis=0)
    a = tot[1] / tot[0] if tot[0] else float('nan'); b = tot[3] / tot[2] if tot[2] else float('nan')
    res = dict(nG=int(tot[0]), nN=int(tot[2]), kG=int(tot[1]), kN=int(tot[3]), a=a, b=b, d=a - b,
               g_among5=(tot[1] / (tot[1] + tot[3])) if tot[1] + tot[3] else float('nan'))
    if len(repos) and tot[0] and tot[2]:
        rng = np.random.default_rng(SEED); S = M[rng.integers(0, len(repos), (B, len(repos)))].sum(axis=1)
        okb = (S[:, 0] > 0) & (S[:, 2] > 0); ab, bb = S[okb, 1] / S[okb, 0], S[okb, 3] / S[okb, 2]
        res.update(d_ci=np.percentile(ab - bb, [2.5, 97.5]))
        for nm, sel in (('a_ci', [r for r in rs if isG(r)]), ('b_ci', [r for r in rs if not isG(r)])):   # a・b それぞれの区間は v1 と同じ求め方 (群の中で boot_ratio)
            res[nm] = boot_ratio([r['repo'] for r in sel], [int(val(r) >= .05) for r in sel], [1] * len(sel))[1:]
    else: res.update(a_ci=(np.nan, np.nan), b_ci=(np.nan, np.nan), d_ci=(np.nan, np.nan))
    return res
def pair_ab(pairs):
    """対 (r, v_p, v_4) で a・b の PL4 からの差 (同じ標本で両方の PL)。"""
    repos = sorted({r['repo'] for r, _, _ in pairs}); ix = {p: j for j, p in enumerate(repos)}
    M = np.zeros((len(repos), 6))
    for r, vp, v4 in pairs:
        j = ix[r['repo']]; o = 0 if isG(r) else 3; M[j, o] += 1; M[j, o + 1] += vp >= .05; M[j, o + 2] += v4 >= .05
    tot = M.sum(axis=0)
    if not (len(repos) and tot[0] and tot[3]): return (np.nan, (np.nan, np.nan), np.nan, (np.nan, np.nan))
    da = (tot[1] - tot[2]) / tot[0]; db = (tot[4] - tot[5]) / tot[3]
    rng = np.random.default_rng(SEED); S = M[rng.integers(0, len(repos), (B, len(repos)))].sum(axis=1)
    okb = (S[:, 0] > 0) & (S[:, 3] > 0)
    return (da, np.percentile((S[okb, 1] - S[okb, 2]) / S[okb, 0], [2.5, 97.5]), db, np.percentile((S[okb, 4] - S[okb, 5]) / S[okb, 3], [2.5, 97.5]))
def pair_summary(pairs):
    d = np.array([vp - v4 for _, vp, v4 in pairs]); vp = [x for _, x, _ in pairs]; v4 = [x for _, _, x in pairs]
    q = np.percentile(d, [10, 25, 50, 75, 90]) if len(d) else [np.nan] * 5
    da, dac, db, dbc = pair_ab(pairs)
    return [len(pairs)] + [pt(x) for x in q] + [int((d < -EPS).sum()), int((np.abs(d) <= EPS).sum()), int((d > EPS).sum()),
            sum(1 for _, a, b in pairs if b >= .05 and a < .05), sum(1 for _, a, b in pairs if b < .05 and a >= .05),
            f'{spearman(vp, v4):.3f}', f'{pt(da)} {ci(*dac, f=pt)}', f'{pt(db)} {ci(*dbc, f=pt)}']
PAIR_HEAD = ['集合・量・P', '対の数', 'Δ 10%', '25%', '中央値', '75%', '90%', 'Δ<0', 'Δ=0', 'Δ>0', '4 で ≥5% → p で <5%', '4 で <5% → p で ≥5%', 'Spearman', 'Δa [区間]', 'Δb [区間]']

L = ['# R6: PL1・PL2 での測り直しの集計（自動生成: scripts/r6_report.py）', '',
     '分析と判定の線は docs/plan.md の R6 節（6d80e53、2026-11-30 03:20:30 +0900、測る前）のとおり。表の見出しの「R6 計画で固定」はその節の項目。計画にない表はない（足したら「事後（日付）」と書く）。',
     f'検査器は libmodsecurity 3.0.17・CRS 4.18.0（較正は results/r6_env.md）。PL4 の値の出どころ: {"R6 の段 4（同じビルドでの測り直し）" if PL4SRC == "R6" else "v1（段 4 の行がそろっていないため。段 1 の較正で一致を確かめた）"}。',
     '損失の割合と 1%・5%・20% の線は、その PL の分母（D_p・DB949_p・DBint_p）に対するもの。a = 群 G（R_WIDE・R_TAG_WIDE・R_TAG_HUGE・ENGINE:off・ENGINE:bodyoff のどれかを持つ）の ≥5% の割合、b = それ以外の ≥5% の割合。区間はリポジトリ単位のクラスタ bootstrap（B=2000、シード 17、95%）。', '']
# ---------- 集合と状態 (plan R6 §2) ----------
L += ['## 集合（plan R6 §2）', '', f'v1 の集合: 計画どおり {len(V1P)} 件（P0 {sum(1 for x in V1P.values() if "P0" in x["sets"])}、P1 {sum(1 for x in V1P.values() if "P1" in x["sets"])}）、全文構成 {len(V1F)} 件（P0 {sum(1 for x in V1F.values() if "P0" in x["sets"])}、P1 {sum(1 for x in V1F.values() if "P1" in x["sets"])}）。', '']
rows = []
for pl in AVAIL:
    for s in ('plan', 'full'):
        rows.append([f'PL{pl}', SETNAME[s], len(REC[pl][s]), len(sub(pl, s, 'P0')), len(sub(pl, s, 'P1')), '、'.join(f'{k} {v}' for k, v in sorted(SKIP[pl][s].items())) or 'なし'])
L += table(['PL', '集合', '測れた', 'P0', 'P1', 'v1 から外れた（区分 件数）'], rows)
if PL4SRC == 'R6':
    def vals_p(r): return (r['status'],) + tuple(tuple(r[v][f] for f in ('lost', 'loss', 'loss_block')) if r.get(v) else None for v in ('w', 't'))
    def vals_f(r): return (r['status'], tuple(r['t'][f] for f in ('lost', 'lost_block', 'loss', 'loss_block')) if r.get('t') else None)
    nd_p = sum(1 for k, v in V1P.items() if vals_p(RAW[4]['plan'][k]) != vals_p(v))
    nd_f = sum(1 for k, v in V1F.items() if vals_f(RAW[4]['full'][k]) != vals_f(v))
    L += [f'段 4（PL4 の測り直し）で v1 と値が違うファイル（plan R6 §8 段 4）: 計画どおり {nd_p} / {len(V1P)}、全文構成 {nd_f} / {len(V1F)}。', '']
# ---------- 基準の記述 (plan R6 §1) ----------
fams_all = sorted({fam_of(i) for pl in AVAIL for i in BASES[pl]['D']})
rows = []
for pl in AVAIL:
    b = BASES[pl]; fc = collections.Counter(fam_of(i) for i in b['D'])
    rows.append([f'PL{pl}', len(b['D']), len(b['DB949']), len(b['DF']), len(b['DBint']), len(set(b['D']) - set(BASES[4]['D'])) if BASES[4] else '-'] + [f'{fc[f]} ({100 * fc[f] / max(1, len(b["D"])):.1f}%)' for f in fams_all])
L += ['## 基準（plan R6 §1。記述で、判定には使わない）', ''] + table(['PL', 'D_p', 'DB949_p', 'D_p（全文構成）', 'DBint_p', 'D_p にあって D_4 にない'] + [f'系統 {f}' for f in fams_all], rows)
# ---------- A1 分布 ----------
BINS = [('0', lambda v: v == 0), ('(0,1%)', lambda v: 0 < v < .01), ('[1,5%)', lambda v: .01 <= v < .05), ('[5,20%)', lambda v: .05 <= v < .2),
        ('[20,50%)', lambda v: .2 <= v < .5), ('[50,80%)', lambda v: .5 <= v < .8), ('[80,100%]', lambda v: v >= .8)]
for pl in AVAIL:
    rows, brows = [], []
    for s, q, nm in QTY:
        for Pn in ('P0', 'P1'):
            rs = sub(pl, s, Pn)
            if not rs: continue
            v = [r[q] for r in rs]; g = [r['repo'] for r in rs]
            qs = np.percentile(v, [0, 50, 75, 90, 100]); m, mlo, mhi = boot_stat(g, v, lambda x: float(np.median(x)))
            s5, lo5, hi5 = boot_ratio(g, [int(x >= .05) for x in v], [1] * len(v))
            rows.append([f'{SETNAME[s]}・{nm}・{Pn}', f'{len(v)} ({len(set(g))})', pc(qs[0]), f'{pc(m)} {ci(mlo, mhi)}', pc(qs[2]), pc(qs[3]), pc(qs[4]),
                         pc(np.mean([x == 0 for x in v])), pc(np.mean([x >= .01 for x in v])), f'{pc(s5)} {ci(lo5, hi5)}', pc(np.mean([x >= .2 for x in v]))])
            brows.append([f'{SETNAME[s]}・{nm}・{Pn}'] + [f'{sum(1 for x in v if f(x))} ({100 * sum(1 for x in v if f(x)) / len(v):.1f}%)' for _, f in BINS])
    L += [f'## A1 分布・PL{pl}' + FIXED.format('A1'), ''] + table(['集合・量・P', 'n（リポジトリ）', '最小', '中央値 [区間]', '75%', '90%', '最大', '=0', '≥1%', '≥5% [区間]', '≥20%'], rows)
    L += [f'区間表・PL{pl}:', ''] + table(['集合・量・P'] + [b for b, _ in BINS], brows)
# ---------- A2 主張の比較・A5 遮断の量の補助行 ----------
AB = {}
for pl in AVAIL:
    rows = []
    for s, q, nm in QTY:
        for Pn in ('P0', 'P1'):
            rs = sub(pl, s, Pn)
            if not rs: continue
            x = AB[(pl, s, q, Pn)] = ab_stats(rs, lambda r: r[q])
            rows.append([f'{SETNAME[s]}・{nm}・{Pn}', x['nG'], x['nN'], f'{pc(x["a"])} {ci(*x["a_ci"])}', f'{pc(x["b"])} {ci(*x["b_ci"])}', f'{pt(x["d"])} {ci(*x["d_ci"], f=pt)}', pc(x['g_among5'])])
    L += [f'## A2 主張の比較・PL{pl}' + FIXED.format('A2'), '', '≥5% のファイルのうち G の割合は記述だけ（判定に使わない）。差の単位はポイント。', '']
    L += table(['集合・量・P', 'G の数', 'それ以外の数', 'a [区間]', 'b [区間]', 'a − b [区間]', '≥5% のうち G'], rows)
    rows = []
    for (s, q, nm, ex, exn) in (('plan', 'bt', 'loss_949(t)', lambda r: 'R_BLOCKEVAL' in r['lab'], 'R_BLOCKEVAL を持つファイルを除く'),
                               ('plan', 'bw', 'loss_949(w)', lambda r: 'R_BLOCKEVAL' in r['lab'], 'R_BLOCKEVAL を持つファイルを除く'),
                               ('full', 'i', 'loss_int', lambda r: 'ENGINE:detectiononly' in r['lab'], 'ENGINE:detectiononly を持つファイルを除く')):
        for Pn in ('P0', 'P1'):
            rs = sub(pl, s, Pn)
            if not rs: continue
            x = ab_stats(rs, lambda r: r[q], excl=ex)
            rows.append([f'{SETNAME[s]}・{nm}・{Pn}', exn, x['nG'], x['nN'], f'{pc(x["a"])} {ci(*x["a_ci"])}', f'{pc(x["b"])} {ci(*x["b_ci"])}', f'{pt(x["d"])} {ci(*x["d_ci"], f=pt)}'])
    L += [f'## A5 遮断の量の補助行・PL{pl}' + FIXED.format('A5'), ''] + table(['集合・量・P', '除いたもの', 'G の数', 'それ以外の数', 'a [区間]', 'b [区間]', 'a − b [区間]'], rows)
# ---------- A3 型の行 ----------
def kn(rs, f, q): sel = [r for r in rs if f(r)]; k = sum(1 for r in sel if r[q] >= .05); return k, len(sel)
A3 = {}
for pl in AVAIL:
    rows = []
    for s, q, nm in (('plan', 't', 'as-is loss(t)'), ('plan', 'w', 'as-is loss(w)'), ('full', 't', '全文構成 loss(t)')):
        for Pn in ('P0', 'P1'):
            rs = sub(pl, s, Pn)
            if not rs: continue
            c = [kn(rs, f, q) for f in (rid_only, wide, wide_clean)]; A3[(pl, s, q, Pn)] = c
            rows.append([f'{SETNAME[s]}・{nm}・{Pn}'] + [f'{k}/{n} ({pc(k / n) if n else "-"})' for k, n in c])
    L += [f'## A3 型の行・PL{pl}' + FIXED.format('A3'), '', 'セルは「≥5% のファイル数 / その型のファイル数（割合）」。広い削除 = R_WIDE・R_TAG_WIDE・R_TAG_HUGE のどれか。', '']
    L += table(['集合・量・P', 'R_ID だけ', '広い削除を持つ', '広い削除を持ち ENGINE・R_BLOCKEVAL を持たない'], rows)
# ---------- A4 PL4 との対・A7 同じ試験での比較 ----------
def pairs_of(pl, s, q, Pn, common=None):
    m4 = {r['key']: r for r in REC[4][s] if Pn in r['sets']}; out = []
    for r in sub(pl, s, Pn):
        r4 = m4.get(r['key'])
        if r4 is None: continue
        if common is None: out.append((r, r[q], r4[q]))
        else:
            ik = 'idx_' + q
            if r.get(ik) is None or r4.get(ik) is None: return None
            C = common; out.append((r, len(set(r[ik]) & C) / len(C), len(set(r4[ik]) & C) / len(C)))
    return out
for pl in [p for p in PL_NEW if p in AVAIL and 4 in AVAIL]:
    rows = []
    for s, q, nm in QTY:
        for Pn in ('P0', 'P1'):
            pr = pairs_of(pl, s, q, Pn)
            if pr: rows.append([f'{SETNAME[s]}・{nm}・{Pn}'] + pair_summary(pr))
    L += [f'## A4 PL4 との対・PL{pl}' + FIXED.format('A4'), '', f'Δ = loss_{pl} − loss_4（ポイント）。|Δ| ≤ 1e-9 を 0。Δa・Δb = a・b の PL4 からの差（同じ標本で両方の PL を求めた区間）。', '']
    L += table(PAIR_HEAD, rows)
    rows = []
    for s, q, nm, dk in (('plan', 't', 'as-is loss(t)', 'D'), ('plan', 'w', 'as-is loss(w)', 'D'), ('full', 't', '全文構成 loss(t)', 'DF')):
        C = set(BASES[pl][dk]) & set(BASES[4][dk])
        for Pn in ('P0', 'P1'):
            pr = pairs_of(pl, s, q, Pn, common=C) if C else None
            if pr: rows.append([f'{SETNAME[s]}・{nm}・{Pn}'] + pair_summary(pr))
    L += [f'## A7 同じ試験での比較・PL{pl}' + FIXED.format('A7'), '']
    if rows:
        nca, ncf = len(set(BASES[pl]['D']) & set(BASES[4]['D'])), len(set(BASES[pl]['DF']) & set(BASES[4]['DF']))
        L += [f'試験 = D_{pl} ∩ D_4（as-is は {nca} 件、全文構成は {ncf} 件）。各ファイルの損失はその試験の中の割合。', ''] + table(PAIR_HEAD, rows)
    else: L += ['段 4 の失った試験の並びがないので出さない（plan R6 §5 A7）。', '']
# ---------- A6 定義どおりの確認 ----------
phase = {}
for f in sorted(glob.glob(IRM.CRSDIR + '/*.conf')):
    for dv, s, _ in IRM.statements(open(f, encoding='utf-8', errors='replace').read()):
        if dv not in ('secrule', 'secaction'): continue
        m = re.search(r'\bid:(\d+)', s)
        if not m: continue
        p_ = re.search(r'\bphase:(\w+)', s)
        phase[int(m.group(1))] = {'request': '2', 'response': '4', 'logging': '5'}.get(p_.group(1), p_.group(1)) if p_ else '?'
def subs(r): return {sb for sb, _ in r['eng']}
G_OFF = lambda r: ('off', 'static') in r['eng']
G_DO = lambda r: ('detectiononly', 'static') in r['eng'] and not (subs(r) & {'off', 'bodyoff'})
G_BODY = lambda r: 'bodyoff' in subs(r) and 'off' not in subs(r)
def mm(v): return f'{pc(min(v))} / {pc(float(np.median(v)))} / {pc(max(v))}' if v else '-'
for pl in AVAIL:
    Dp = BASES[pl]['D']; p1 = sum(1 for i in Dp if all(phase.get(e) == '1' for e in meta[i]['expect'])) / len(Dp); exp_body = 1 - p1
    rows = []
    for Pn in ('P0', 'P1'):
        rp, rf = sub(pl, 'plan', Pn), sub(pl, 'full', Pn)
        off = [r['t'] for r in rp if G_OFF(r)]; do_t = [r['t'] for r in rp if G_DO(r)]; do_i = [r['i'] for r in rf if G_DO(r)]
        body = [r['t'] for r in rp if G_BODY(r)]
        rows.append([Pn, f'{len(off)}: {mm(off)}', f'{len(do_t)}: {mm(do_t)}', f'{len(do_i)}: {mm(do_i)}', f'{len(body)}: {mm(body)}', pc(exp_body),
                     sum(1 for v in body if abs(v - exp_body) <= EPS)])
    L += [f'## A6 定義どおりの確認・PL{pl}' + FIXED.format('A6'), '',
          f'発見としては書かない。期待規則がすべて phase 1 の試験は D_{pl} の {pc(p1)}（CRS 4.18.0 の規則定義の id・phase から）。要求本文の検査を切ると phase 2 の規則が飛ぶなら、損失は {pc(exp_body)} になる。'
          'セルは「ファイル数: 最小 / 中央値 / 最大」。静的な Off = 静的な SecRuleEngine Off を持つ。静的な DetectionOnly = 静的な DetectionOnly を持ち、Off・本文の検査を切る指令を持たない。本文の検査を切る = 要求本文の検査を切る指令（静的か runtime）を持ち、Off を持たない。', '']
    L += table(['P', '静的な Off の loss(t)', '静的な DetectionOnly の loss(t)', '静的な DetectionOnly の loss_int', '本文の検査を切るファイルの loss(t)', '1 − phase 1 だけの試験の割合', 'それとちょうど同じファイル'], rows)
# ---------- A8 ファイルから計算した損失 ----------
for pl in AVAIL:
    rows = []
    for s, dk in (('plan', 'D'), ('full', 'DF')):
        Dp = BASES[pl][dk]; inv = collections.defaultdict(set)
        for j, i in enumerate(Dp):
            for e in meta[i]['expect']: inv[e].add(j)
        def frac(r):
            t = set()
            for i in r['rm']: t |= inv.get(i, set())
            return len(t) / len(Dp)
        for Pn in ('P0', 'P1'):
            rs = [r for r in sub(pl, s, Pn) if 'ENGINE' not in r['lab']]
            if rs: rows.append([f'{SETNAME[s]}・loss(t)・{Pn}', len(rs), f'{spearman([frac(r) for r in rs], [r["t"] for r in rs]):.3f}'])
    L += [f'## A8 ファイルから計算した損失・PL{pl}' + FIXED.format('A8'), '', f'ENGINE を持たないファイルで、消した規則の和集合の割合（D_{pl} のうち期待規則が和集合に入る試験の割合。r4_dist §4.1 と同じ）と loss(t) の Spearman。', '']
    L += table(['集合・量・P', 'n', 'Spearman'], rows)
# ---------- §6 判定 ----------
def verdict(x, x4):
    dirn = bool(x['d_ci'][0] > 0); mag = bool(x['d'] >= x4['d'] / 2)
    return dirn, mag, ('成り立つ' if dirn and mag else '向きは同じだが差は小さくなる' if dirn else '向きが崩れる')
def eq_rows(pl, s, q, Pn, fams):
    fc = fam_counts(pl, s); fk = 'fam_' + q
    return [dict(r, eq=eq_val(r, fk, fc, fams)) for r in sub(pl, s, Pn)]
def sens_spec(pl):
    """(名前, 比べる主の変種, この PL の ab, PL4 の ab)"""
    out = []
    for nm, s, q, Pn, cmpv in (('全文構成の集合・loss(t)・P0', 'full', 't', 'P0', 't'), ('計画どおり・loss(t)・P1', 'plan', 't', 'P1', 't'),
                                ('全文構成の集合・loss(t)・P1', 'full', 't', 'P1', 't'), ('計画どおり・loss_949(t)・P0', 'plan', 'bt', 'P0', 't'),
                                ('全文構成・loss_int・P0', 'full', 'i', 'P0', 't'), ('計画どおり・loss(w)・P1', 'plan', 'w', 'P1', 'w'),
                                ('計画どおり・loss_949(w)・P0', 'plan', 'bw', 'P0', 'w')):
        out.append((nm, cmpv, AB[(pl, s, q, Pn)], AB[(4, s, q, Pn)]))
    for q, cmpv in (('t', 't'), ('w', 'w')):
        _, f7p, f50p = eq_fams(pl, 'plan'); _, f74, _ = eq_fams(4, 'plan')
        out.append((f'計画どおり・loss_eq7({q})・P0（系統 {len(f7p)}）', cmpv, ab_stats(eq_rows(pl, 'plan', q, 'P0', f7p), lambda r: r['eq']), ab_stats(eq_rows(4, 'plan', q, 'P0', f74), lambda r: r['eq'])))
        if set(f50p) != set(FAM7):
            _, _, f504 = eq_fams(4, 'plan')
            out.append((f'計画どおり・D_{pl} ≥50 の系統の平均({q})・P0（{"・".join(f50p)}）', cmpv, ab_stats(eq_rows(pl, 'plan', q, 'P0', f50p), lambda r: r['eq']), ab_stats(eq_rows(4, 'plan', q, 'P0', f50p), lambda r: r['eq'])))
    return out
for pl in [p for p in PL_NEW if p in AVAIL and 4 in AVAIL]:
    rows = []; V = {}
    for q, nm in (('t', 'as-is loss(t)（主）'), ('w', 'as-is loss(w)')):
        x, x4 = AB[(pl, 'plan', q, 'P0')], AB[(4, 'plan', q, 'P0')]; dirn, mag, v = verdict(x, x4); V[q] = v
        rows.append([nm, f'{pc(x["a"])}', f'{pc(x["b"])}', f'{pt(x["d"])} {ci(*x["d_ci"], f=pt)}', f'{pt(x4["d"])}（半分 {pt(x4["d"] / 2)}）', '立つ' if dirn else '立たない', '満たす' if mag else '満たさない', v])
    rp = sub(pl, 'plan', 'P0'); med_t = float(np.median([r['t'] for r in rp])); med_w = float(np.median([r['w'] for r in rp]))
    (kr, nr), (kw, nw), _ = A3[(pl, 'plan', 't', 'P0')]
    L += [f'## §6 判定・PL{pl}（R6 計画で固定、plan R6 §6）', '', '主の判定 = 計画どおりの集合・P0・as-is の t。w も同じ線で判定して並べる。向き = a − b の 95% 区間の下限が 0 より大きい。大きさ = a − b が PL4 の a − b の半分以上。', '']
    L += table(['量', 'a', 'b', 'a − b [区間]', 'PL4 の a − b', '向き', '大きさ', '判定'], rows)
    L += [f'- 主の判定: **PL{pl} でも主張の向きは{V["t"]}**' if V['t'] == '成り立つ' else f'- 主の判定: **PL{pl} では{V["t"]}**', f'- w（書かれたとおり）: {V["w"]}',
          f'- 主張の 1 文目（中央値 ≤ 1%）: loss(t) の中央値 {pc(med_t)}、loss(w) の中央値 {pc(med_w)} → {"言える" if med_t <= .01 and med_w <= .01 else "言えない"}',
          f'- 型の線（v1 と同じ線）: R_ID だけの ≥5%（t）は {kr}/{nr}（{pc(kr / nr) if nr else "-"}）→ {"5% を超えるので R_ID の文を弱める" if nr and kr / nr > .05 else "5% 以下"}。広い削除を持つファイルの ≥5%（t）は {kw}/{nw}（{pc(kw / nw) if nw else "-"}）→ {"50% を下回るので広い削除の文を弱める" if nw and kw / nw < .5 else "50% 以上"}。', '']
    srows = []; shaky = []
    for nm, cmpv, x, x4 in sens_spec(pl):
        dirn, mag, v = verdict(x, x4); same = v == V[cmpv]
        if not same: shaky.append(nm)
        srows.append([nm, f'{pc(x["a"])}', f'{pc(x["b"])}', f'{pt(x["d"])} {ci(*x["d_ci"], f=pt)}', pt(x4['d']), v, f'主（{cmpv}）と{"同じ" if same else "違う"}'])
    L += [f'### 感度・PL{pl}（R6 計画で固定、plan R6 §6。主の判定は変えない）', ''] + table(['行', 'a', 'b', 'a − b [区間]', 'PL4 の a − b', '判定', '主との比較'], srows)
    fc, f7, f50 = eq_fams(pl, 'plan')
    L += [f'- 系統をそろえた損失: 使った系統 {"・".join(f7)}（D_{pl} の件数 {", ".join(f"{f}:{fc[f]}" for f in f7)}）。外した系統: {"・".join(f for f in FAM7 if f not in f7) or "なし"}。D_{pl} ≥50 の系統: {"・".join(f50)}（7 系統と{"同じ" if set(f50) == set(FAM7) else "違うので、その平均の行も並べた"}）。',
          f'- {"感度で揺れる: " + "、".join(shaky) if shaky else "感度の行はすべて主の判定と同じ。"}', '']
os.makedirs(os.path.dirname(os.path.abspath(A.out)), exist_ok=True)
open(A.out, 'w').write('\n'.join(L) + '\n')
print('wrote', A.out, 'lines', len(L), 'PL4 source', PL4SRC, 'PLs', AVAIL)
