#!/usr/bin/env python3.10
"""R4 追加の集計（分布と型）。results/r4_dist.md を生成する。新しい測定はしない。
入力: data/loss.jsonl, data/r3/all.modsec.jsonl, data/ir.jsonl（集計だけ。raw 列・対象の鍵・出どころは使わず表示しない）、
data/r2/tests_meta.jsonl の idx・expect と data/r3/base_det.modsec.tsv の ids だけ（項目 4 の D の試験件数の重み用。入力の欄は読まない・出さない）。
共通の部分は r2_common.py を使う（既存の scripts・results は書き換えない）。"""
import collections, json, re, sys, os
import numpy as np
from r2_common import load_ir, boot_ratio, D, R, HERE
import ir as IRM
from r3_common import load_meta, load_base

OK = ('asis', 'after_drop')
POST = '事後（2026-11-29）'
def pct(x): return f'{100*x:.1f}%'
def rj(p): return [json.loads(l) for l in open(p)]
def med(v): return float(np.median(v))
def p90(v): return float(np.percentile(v, 90))

# ---------------- データ ----------------
IR = load_ir(); IRD = {(r['repo'], r['path']): r for r in IR}
LS = rj(D + '/loss.jsonl'); AL = rj(D + '/r3/all.modsec.jsonl')
MAIN = ['R_ID', 'R_WIDE', 'R_TAG_NARROW', 'R_TAG_WIDE', 'R_BLOCKEVAL', 'T_COLL', 'T_KEYRE', 'T_KEY', 'ENGINE']
MAINSET = set(MAIN)
EXTRA_T = ['R_TAG_HUGE', 'R_UNMATCHED']
WIDE = {'R_WIDE', 'R_TAG_WIDE', 'R_TAG_HUGE'}
SWITCH = {'ENGINE:off', 'ENGINE:bodyoff'}

def zero_class(ir):
    """構成上のゼロ: 全レコードが (エンジンでなく、展開された規則が 0 か、対象が T_KEY) のファイル。レコード 0 の runtime 単位だけ (requestBodyProcessor のみ) も含む。"""
    recs = ir['recs']
    if not recs: return 'requestBodyProcessor だけ（レコード 0）'
    def z(x): return x['kind'] != 'engine' and (x['n_rules'] == 0 or (x.get('target') and x['target']['kind'] == 'KEY'))
    if not all(z(x) for x in recs): return None
    ks = all(x.get('target') and x['target']['kind'] == 'KEY' for x in recs)
    e0 = all(x['n_rules'] == 0 and not (x.get('target') and x['target']['kind'] == 'KEY') for x in recs)
    return 'T_KEY だけ' if ks else '展開 0 だけ' if e0 else 'T_KEY と展開 0 の混在'

def mkrow(x, loss, lb, ir):
    return dict(repo=x['repo'], key=(x['repo'], x['path']), sets=x['sets'], labels=ir['labels'], ir=ir, loss=loss, lb=lb,
                engine='ENGINE' in ir['labels'], zero=zero_class(ir))
DS = {'817t': [], '817w': [], '960t': []}
for x in LS:
    if x['status'] in OK and x.get('t') and x.get('w'):
        ir = IRD[(x['repo'], x['path'])]
        DS['817t'].append(mkrow(x, x['t']['loss'], x['t']['loss_block'], ir)); DS['817w'].append(mkrow(x, x['w']['loss'], x['w']['loss_block'], ir))
for x in AL:
    if x['status'] in OK and x.get('t'):
        DS['960t'].append(mkrow(x, x['t']['loss'], x['t']['loss_block'], IRD[(x['repo'], x['path'])]))
DSNAME = {'817t': '計画どおりの集合・変種 t', '817w': '計画どおりの集合・変種 w', '960t': '全文構成の集合（R3 の as-is 全ファイル構成）・変種 t'}
COMBOS = [(d, P) for d in ('817t', '817w', '960t') for P in ('P0', 'P1')]
def sub(d, P): return [r for r in DS[d] if P in r['sets']]

# ---------------- 部品 ----------------
def share(rows, pred):
    sel = [bool(pred(r)) for r in rows]; n = sum(sel)
    if not rows: return 0, 0, float('nan'), float('nan'), float('nan')
    rep = len({r['repo'] for r, s in zip(rows, sel) if s})
    p, lo, hi = boot_ratio([r['repo'] for r in rows], [int(s) for s in sel], [1] * len(rows))
    return n, rep, p, lo, hi
def cell(rows, pred):
    n, rep, p, lo, hi = share(rows, pred)
    return f'{n} ({rep}) {pct(p)} [{pct(lo)}–{pct(hi)}]'
BINS = [('0 (ちょうど 0)', lambda v: v == 0), ('(0, 1%)', lambda v: 0 < v < .01), ('[1%, 5%)', lambda v: .01 <= v < .05),
        ('[5%, 20%)', lambda v: .05 <= v < .2), ('[20%, 50%)', lambda v: .2 <= v < .5), ('[50%, 80%)', lambda v: .5 <= v < .8), ('[80%, 100%]', lambda v: v >= .8)]
SCOPES = [('全体', lambda r: True), ('(i) ENGINE を持つファイルを除く', lambda r: not r['engine']),
          ('(ii) 構成上のゼロを除く', lambda r: r['zero'] is None), ('(i)+(ii) 両方除く', lambda r: (not r['engine']) and r['zero'] is None)]
def table(head, rows): return ['| ' + ' | '.join(head) + ' |', '|' + '---|' * len(head)] + ['| ' + ' | '.join(str(c) for c in r) + ' |' for r in rows]
L = []; MISSING = []

# ---------------- 照合 ----------------
chk = []
def parse_r2loss():
    t = open(R + '/r2_loss.md').read().split('## P1')[0]
    out = {}
    for key in ('t', 'w'):
        m = re.search(r'- loss \(%s\)[^\n]*' % key, t); out[key] = m.group(0)
    return out
old = parse_r2loss()
def stats_line(v):
    v = np.array(v); return dict(n=len(v), med=pct(np.median(v)), p75=pct(np.percentile(v, 75)), p90=pct(np.percentile(v, 90)), mx=pct(v.max()),
        ge1=pct((v >= .01).mean()), ge5=pct((v >= .05).mean()), ge20=pct((v >= .2).mean()), z=pct((v == 0).mean()))
ok_all = True
for key, d in (('t', '817t'), ('w', '817w')):
    s = stats_line([r['loss'] for r in sub(d, 'P0')])
    expect = old[key]
    want = [f"中央値 {s['med']}", f"75% {s['p75']}", f"90% {s['p90']}", f"最大 {s['mx']}", f"損失 ≥1%: {s['ge1']}", f"≥5%: {s['ge5']}", f"≥20%: {s['ge20']}", f"ちょうど 0: {s['z']}"]
    hit = [w for w in want if w in expect]
    ok_all &= len(hit) == len(want)
    chk.append(f'- loss({key}) P0 n={s["n"]}: ' + '、'.join(f'{w}{"（一致）" if w in expect else "（不一致）"}' for w in want))
vb = [r['lb'] for r in sub('817t', 'P0')]
m = re.search(r'- loss_block \(t\)[^\n]*', open(R + '/r2_loss.md').read().split('## P1')[0]).group(0)
chk.append(f'- loss_block(t) P0: 中央値 {pct(np.median(vb))}、≥50% {pct(np.mean([a >= .5 for a in vb]))}、ちょうど 0 {pct(np.mean([a == 0 for a in vb]))} ／ 既存: {m[m.index("中央値"):]}')
n960 = len(sub('960t', 'P0')); s960 = stats_line([r['loss'] for r in sub('960t', 'P0')])
chk.append(f'- 全文構成の集合 P0 n={n960}（results/r3_coraza.md の ModSecurity all の 960 と一致するか: {"一致" if n960 == 960 else "不一致"}）。loss(t) 中央値 {s960["med"]}、≥5% {s960["ge5"]}、≥20% {s960["ge20"]}。P1 n={len(sub("960t", "P1"))}。')
chk.append(f'- 計画どおりの集合 n: P0 {len(sub("817t", "P0"))}、P1 {len(sub("817t", "P1"))}（既存 r2_loss: P0 は 741 + 76/77 = 817/818 のうち t・w の両方を測れた数）。')

# ---------------- 1. 区間表 ----------------
L += ['## 1. 損失の区間表', '',
      f'{POST}。損失 loss はファイル単位（loss(t)・loss(w) の定義は results/r2_loss.md 冒頭）。セルは「ファイル数 (リポジトリ数) 割合 [95% 区間]」。区間はリポジトリ単位のクラスタ bootstrap（B=2000、シード 17、results/r2_loss.md と同じ boot_ratio）。分母は各表の「全体」の行（n）。',
      '絞り込み (i) は ENGINE 型（SecRuleEngine Off・DetectionOnly・requestBodyAccess Off とその ctl）のレコードを 1 つでも持つファイルを除く。(ii) は構成上のゼロ（全レコードが「T_KEY の対象」か「展開した規則が 0」のもの、およびレコードが無く requestBodyProcessor の ctl だけを持つファイル）を除く。(ii) の中身は下の内訳表。', '']
zrows = []
for d, P in COMBOS:
    rows = sub(d, P); zc = collections.Counter(r['zero'] for r in rows if r['zero'])
    zrows.append([DSNAME[d], P, len(rows), sum(r['engine'] for r in rows), sum(zc.values())] + [zc.get(k, 0) for k in ('T_KEY だけ', '展開 0 だけ', 'T_KEY と展開 0 の混在', 'requestBodyProcessor だけ（レコード 0）')] +
                 [sum(1 for r in rows if r['engine'] and r['zero'])])
L += ['### 1.0 絞り込みの内訳（ファイル数）', ''] + table(['集合・変種', 'P', 'n', 'ENGINE あり', '構成上のゼロ（計）', 'T_KEY だけ', '展開 0 だけ', 'T_KEY と展開 0 の混在', 'requestBodyProcessor だけ', 'ENGINE かつゼロ'], zrows) + ['']
for d, P in COMBOS:
    rows = sub(d, P)
    L += [f'### 1.{COMBOS.index((d, P)) + 1} {DSNAME[d]}、{P}（{POST}）', '', f'集合: {DSNAME[d]}。分母: 全体 n={len(rows)} ファイル / {len({r["repo"] for r in rows})} リポジトリ。変種 {d[-1]}、{P}。', '']
    out = []
    for nm, f in BINS + [('≥ 50%（計）', lambda v: v >= .5), ('≥ 5%（計）', lambda v: v >= .05)]:
        out.append([nm] + [cell([r for r in rows if sf(r)], lambda r, f=f: f(r['loss'])) for _, sf in SCOPES])
    out.append(['n（ファイル / リポジトリ）'] + [f'{len([r for r in rows if sf(r)])} / {len({r["repo"] for r in rows if sf(r)})}' for _, sf in SCOPES])
    out.append(['中央値'] + [pct(med([r['loss'] for r in rows if sf(r)])) for _, sf in SCOPES])
    L += table(['区間'] + [n for n, _ in SCOPES], out) + ['']

# ---------------- 2. 型別の表 1 ----------------
L += ['## 2. 型別の表 1 の作り直し', '',
      f'{POST}（型の分割と only の定義は results/r2_loss.md と同じ。R_TAG_HUGE と R_UNMATCHED の行は全体のみ）。「全体」はその型を持つ全ファイル、「only」は主要型（R_ID・R_WIDE・R_TAG_NARROW・R_TAG_WIDE・R_BLOCKEVAL・T_COLL・T_KEYRE・T_KEY・ENGINE）のうちその型だけを持つファイル。n<3 は「-」。リポジトリ数 = そのファイル集合のリポジトリ数（「その型だけ」の集合ごと）。',
      '列の ≥5% は損失が 5% 以上の割合、lb≥50% は loss_block が 50% 以上の割合。', '']
def typ_rows(rows):
    out = []
    for lab in MAIN + EXTRA_T:
        for scope in ('全体', 'only'):
            if scope == 'only' and lab not in MAIN: continue
            xs = [r for r in rows if lab in r['labels'] and (scope == '全体' or (r['labels'] & MAINSET) == {lab})]
            if len(xs) < 3: out.append([lab, scope, len(xs), len({r['repo'] for r in xs})] + ['-'] * 5); continue
            v = [r['loss'] for r in xs]
            out.append([lab, scope, len(xs), len({r['repo'] for r in xs}), pct(med(v)), pct(p90(v)), pct(max(v)), pct(np.mean([a >= .05 for a in v])), pct(np.mean([r['lb'] >= .5 for r in xs]))])
    return out
for i, (d, P) in enumerate(COMBOS):
    rows = sub(d, P)
    L += [f'### 2.{i + 1} {DSNAME[d]}、{P}（{POST}）', '', f'集合: {DSNAME[d]}。分母: n={len(rows)}。変種 {d[-1]}、{P}。', ''] + table(['型', '範囲', 'n', 'リポジトリ数', '中央値', '90% 点', '最大', '≥5%', 'lb≥50%'], typ_rows(rows)) + ['']
PAIRS = [('R_WIDE', 'R_ID', '計画'), ('T_COLL', 'T_KEY', '計画'), ('R_TAG_WIDE', 'R_ID', '事後'), ('ENGINE', 'R_ID', '事後')]
def loo(rows, a, b):
    A = [r for r in rows if (r['labels'] & MAINSET) == {a}]; B = [r for r in rows if (r['labels'] & MAINSET) == {b}]
    if len(A) < 3 or len(B) < 3: return None
    d0 = med([r['loss'] for r in A]) - med([r['loss'] for r in B]); ds = []
    reps = sorted({r['repo'] for r in A + B})
    for rp in reps:
        a_ = [r['loss'] for r in A if r['repo'] != rp]; b_ = [r['loss'] for r in B if r['repo'] != rp]
        if a_ and b_: ds.append(med(a_) - med(b_))
    return len(A), len(B), len({r['repo'] for r in A}), len({r['repo'] for r in B}), d0, min(ds), max(ds), sum(1 for x in ds if x <= 0), len(ds)
L += ['### 2.7 リポジトリを 1 つずつ抜いたときの中央値差の幅（only 集合の対）', '',
      f'{POST}。差は 損失の中央値（a の only 集合）− 損失の中央値（b の only 集合）。「抜く」は 1 リポジトリのファイルを a・b の両方から外して再計算（全リポジトリについて）。「差≤0 になる抜き方」は差が 0 以下になった抜き方の数 / 抜き方の総数。対の印は、計画 = plan R2 §3 で測る前に固定した対、事後 = 結果を見た後に足した対。', '']
out = []
for d, P in COMBOS:
    for a, b, mark in PAIRS:
        r_ = loo(sub(d, P), a, b)
        if r_ is None: out.append([DSNAME[d], P, f'{a} − {b}', mark, '-', '-', '-', '-', '-']); continue
        na, nb, ra, rb, d0, lo, hi, nz, nt = r_
        out.append([DSNAME[d], P, f'{a} − {b}', mark, f'{na} ({ra}) / {nb} ({rb})', f'{100*d0:.1f}', f'{100*lo:.1f} から {100*hi:.1f}', f'{nz} / {nt}', ''])
L += table(['集合・変種', 'P', '対 a − b', '印', 'n_a (リポジトリ) / n_b (リポジトリ)', '差（pt）', '抜いた差の幅（pt）', '差≤0 になる抜き方', ''], out) + ['']

# ---------------- 3. 集中 ----------------
L += ['## 3. 5% 以上を失うファイルへの「集中」', '',
      f'{POST}。広い削除 = R_WIDE・R_TAG_WIDE・R_TAG_HUGE のいずれかを持つ。エンジンの切替 = ENGINE:off か ENGINE:bodyoff（DetectionOnly は含めない）を持つ。セルは「ファイル数 / 分母（リポジトリ数）割合 [95% 区間]」（リポジトリ単位のクラスタ bootstrap）。', '']
def c2(rows, num, den=lambda r: True):
    s = [r for r in rows if den(r)]
    n, rep, p, lo, hi = share(s, num)
    return f'{n} / {len(s)} ({rep}) {pct(p)} [{pct(lo)}–{pct(hi)}]'
HW = lambda r: bool(r['labels'] & WIDE); HS = lambda r: bool(r['labels'] & SWITCH); HE = lambda r: HW(r) or HS(r); G5 = lambda r: r['loss'] >= .05
rowsA = []
metrics = [('5% 以上を失うファイルのうち、広い削除を持つ', lambda rs: c2(rs, HW, G5)), ('同じく、エンジンの切替（Off・bodyoff）を持つ', lambda rs: c2(rs, HS, G5)),
           ('同じく、どちらかを持つ', lambda rs: c2(rs, HE, G5)), ('同じく、どちらも持たない', lambda rs: c2(rs, lambda r: not HE(r), G5)),
           ('参考: 全ファイルのうち広い削除を持つ割合', lambda rs: c2(rs, HW)), ('参考: 全ファイルのうちエンジンの切替を持つ割合', lambda rs: c2(rs, HS)),
           ('参考: 全ファイルのうちどちらかを持つ割合', lambda rs: c2(rs, HE)),
           ('広い削除を持つファイルのうち 5% 以上を失う割合', lambda rs: c2(rs, G5, HW)), ('広い削除を持たないファイルのうち 5% 以上を失う割合', lambda rs: c2(rs, G5, lambda r: not HW(r))),
           ('どちらかを持つファイルのうち 5% 以上を失う割合', lambda rs: c2(rs, G5, HE)), ('どちらも持たないファイルのうち 5% 以上を失う割合', lambda rs: c2(rs, G5, lambda r: not HE(r)))]
L += ['### 3.1 5% 以上を失うファイルの内訳', ''] + table(['項目'] + [f'{DSNAME[d].split("、")[0] if False else d}・{P}' for d, P in COMBOS], [[nm] + [f(sub(d, P)) for d, P in COMBOS] for nm, f in metrics]) + ['', '列の d は 817t = 計画どおりの集合・t、817w = 計画どおりの集合・w、960t = 全文構成の集合・t。', '']
NOEB = lambda r: not (r['engine'] or 'R_BLOCKEVAL' in r['labels'])
rowsB = []
for lab in ('R_WIDE', 'R_TAG_WIDE', 'R_TAG_HUGE'):
    rowsB.append([f'{lab}（全体）'] + [c2(sub(d, P), G5, lambda r, lab=lab: lab in r['labels']) for d, P in COMBOS])
    rowsB.append([f'{lab}（ENGINE か R_BLOCKEVAL を持つファイルを除く）'] + [c2(sub(d, P), G5, lambda r, lab=lab: lab in r['labels'] and NOEB(r)) for d, P in COMBOS])
rowsB.append(['広い削除のどれか（全体）'] + [c2(sub(d, P), G5, HW) for d, P in COMBOS])
rowsB.append(['広い削除のどれか（ENGINE か R_BLOCKEVAL を持つファイルを除く）'] + [c2(sub(d, P), G5, lambda r: HW(r) and NOEB(r)) for d, P in COMBOS])
L += ['### 3.2 広い削除を持つファイルのうち 5% 以上を失う割合（ENGINE・R_BLOCKEVAL を除いたもの）', '', f'{POST}。セルは「≥5% のファイル数 / 分母（リポジトリ数）割合 [区間]」。', ''] + table(['型'] + [f'{d}・{P}' for d, P in COMBOS], rowsB) + ['']

# ---------------- 4. 別の説明 ----------------
CRS_N = len(IRM.crs_rules())
meta = load_meta(); bd = load_base(D + '/r3/base_det.modsec.tsv')
DIDX = [m['idx'] for m in meta if m['expect'] and set(m['expect']) <= bd[m['idx']]['ids']]
inv = collections.defaultdict(set)
for j, i in enumerate(DIDX):
    for e in meta[i]['expect']: inv[e].add(j)
ND = len(DIDX)
def union_stats(ir):
    rm = set(); tg = set()
    for x in ir['recs']:
        if x['kind'].startswith(('remove', 'ctl_remove')): rm |= {i for i in x.get('ids', []) if i > 0}
        elif x.get('target') and x['target']['kind'] == 'COLL': tg |= {i for i in x.get('ids', []) if i > 0}
    def frac(s):
        t = set()
        for i in s: t |= inv.get(i, set())
        return len(t) / ND
    return len(rm), frac(rm), frac(rm | tg)
UNI = {}
for r in IR: UNI[(r['repo'], r['path'])] = union_stats(r)
for d in DS:
    for r in DS[d]: r['usz'], r['ufr'], r['ufr2'] = UNI[r['key']]
def ranks(a):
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
ntrunc = sum(1 for r in IR for x in r['recs'] if x.get('n_rules', 0) > 700)
L += ['## 4. 別の説明の点検: 消した規則の和集合と損失', '',
      f'{POST}。ファイルごとに、削除系レコード（SecRuleRemoveById・ByTag・ByMsg と ctl の ruleRemove*）が消す規則 ID の和集合を求める（CRS 4.18.0 の規則 ID。展開は ir.jsonl のもの）。和集合の大きさ = 規則の数。和集合の割合 = 基準で検出される正例 D（|D| = {ND}、results/r2_loss.md と同じ）のうち、期待規則が和集合に入る試験の割合（試験の件数で重み。r3_lib.l2 と同じ求め方）。「対象除外込み」は T_COLL（コレクション全体）の対象除外が付く規則も和集合に足した割合（r3_lib.l2 と同じ）。',
      f'注意: ir.jsonl は 1 レコードにつき規則 ID を 700 件までしか持たない。CRS 4.18.0 の規則は {CRS_N} 件なので打ち切りは起きない（n_rules>700 のレコード: {ntrunc} 件）。ENGINE の切替は和集合に入らない（規則の削除ではないため）。', '']
rowsC = []
for d, P in COMBOS:
    rows = sub(d, P)
    for nm, sel in (('全体', rows), ('ENGINE を除く', [r for r in rows if not r['engine']]), ('和集合 > 0 のファイル', [r for r in rows if r['usz'] > 0])):
        v = [r['loss'] for r in sel]
        rowsC.append([DSNAME[d], P, nm, len(sel), f'{spearman([r["usz"] for r in sel], v):.3f}', f'{spearman([r["ufr"] for r in sel], v):.3f}', f'{spearman([r["ufr2"] for r in sel], v):.3f}'])
L += ['### 4.1 損失との順位相関（Spearman、ファイル単位）', ''] + table(['集合・変種', 'P', 'ファイル集合', 'n', '和集合の大きさ（規則数）', '和集合の割合', '和集合の割合（対象除外込み）'], rowsC) + ['']
UB = [('0 (和集合なし)', lambda u: u == 0), ('(0, 1%)', lambda u: 0 < u < .01), ('[1%, 5%)', lambda u: .01 <= u < .05), ('[5%, 20%)', lambda u: .05 <= u < .2), ('[20%, 50%)', lambda u: .2 <= u < .5), ('[50%, 100%]', lambda u: u >= .5)]
for d, P in COMBOS:
    rows = sub(d, P); out = []
    for nm, f in UB:
        xs = [r for r in rows if f(r['ufr'])]
        if not xs: out.append([nm, 0, 0, '-', '-', '-', '-', '-']); continue
        v = [r['loss'] for r in xs]
        out.append([nm, len(xs), len({r['repo'] for r in xs}), pct(med(v)), pct(np.mean(v)), pct(np.mean([a >= .05 for a in v])), pct(max(v)), f'{sum(r["engine"] for r in xs)}'])
    L += [f'### 4.{COMBOS.index((d, P)) + 2} 和集合の割合の区間ごとの損失: {DSNAME[d]}、{P}（{POST}）', '', f'分母: n={len(rows)}。変種 {d[-1]}。「ENGINE あり」は、その区間のうち ENGINE 型を持つファイル数。', ''] + table(['和集合の割合', 'n', 'リポジトリ数', '損失の中央値', '損失の平均', '≥5% の割合', '損失の最大', 'ENGINE あり'], out) + ['']
rowsD = []
for d, P in COMBOS:
    rows = sub(d, P); g = [r for r in rows if r['loss'] >= .05]
    a = [r for r in g if r['ufr'] >= .05]; b = [r for r in g if r['ufr'] < .05]
    rowsD.append([DSNAME[d], P, len(g), len(a), len(b), sum(r['engine'] for r in b), sum(1 for r in b if not r['engine'] and any(x.get('target') for x in r['ir']['recs'])), sum(1 for r in b if not r['engine'] and not any(x.get('target') for x in r['ir']['recs']))])
L += ['### 4.8 5% 以上を失うファイルのうち、和集合の割合が 5% 未満のもの（和集合では説明できない分）', '', f'{POST}。「対象除外あり」は ENGINE を持たず、対象除外レコード（ut_*・ctl_target_*）を持つファイル。', '',
      ] + table(['集合・変種', 'P', '損失 ≥5% のファイル', 'うち和集合 ≥5%', 'うち和集合 <5%', 'その内 ENGINE あり', 'その内 ENGINE なし・対象除外あり', 'その内 ENGINE も対象除外もなし'], rowsD) + ['']

# ---------------- 5. R_BLOCKEVAL 99 対 112 ----------------
L += ['## 5. R_BLOCKEVAL の 99（r2_types）と 112（r2_loss）の違い', '',
      f'{POST}。同じ ir.jsonl・同じ labels（scripts/ir.py）を数えて、どこで食い違うかをコードで確かめる。']
ir_p0 = [r for r in IR if 'P0' in r['sets']]; ir_p1 = [r for r in IR if 'P1' in r['sets']]
def cnt(rows, f=lambda r: True): return sum(1 for r in rows if 'R_BLOCKEVAL' in r['labels'] and f(r))
def LSset(P): return {(x['repo'], x['path']) for x in LS if P in x['sets'] and x['status'] != 'no_records'}
def LDset(P): return {(x['repo'], x['path']) for x in LS if P in x['sets'] and x['status'] in OK and x.get('t') and x.get('w')}
rowsE = []
for P, irs in (('P0', ir_p0), ('P1', ir_p1)):
    s1 = LSset(P); s2 = LDset(P)
    rowsE.append([P, len(irs), cnt(irs, lambda r: bool(r['recs'])), sum(1 for r in irs if 'R_BLOCKEVAL' in r['labels'] and (r['repo'], r['path']) in s1), sum(1 for r in irs if 'R_BLOCKEVAL' in r['labels'] and (r['repo'], r['path']) in s2)])
L += ['', '### 5.1 ir.jsonl の現在の値で数えた R_BLOCKEVAL のファイル数', '', 'r2_types.py の分母は「recs が空でないファイル」（P0 1,002、P1 977）、r2_loss_report.py の「全体」は「status が no_records でなく、損失 t・w が両方ある」ファイル（P0 817）。', ''] + table(
    ['P', 'ir.jsonl のファイル数', 'R_BLOCKEVAL（recs あり。r2_types.py と同じ分母）', 'R_BLOCKEVAL（units あり = loss.jsonl が no_records でない）', 'R_BLOCKEVAL（読み込めて t・w あり。r2_loss_report.py の「全体」の分母）'], rowsE) + ['']
# 変種ラベルで 99 が再現するか
def label_variant(r, S):
    n = 0
    for x in r['recs']:
        if x['kind'] in ('remove_id', 'remove_tag', 'remove_msg', 'ctl_remove_id', 'ctl_remove_tag', 'ctl_remove_msg') and S & set(x.get('ids', [])): return True
    return False
rowsV = []
for nm, S in (('{949110, 949111, 959100}（現行 ir.py）', {949110, 949111, 959100}), ('{949110}', {949110}), ('{949111}', {949111}), ('{959100}', {959100}), ('{949110, 949111}', {949110, 949111}), ('{949110, 959100}', {949110, 959100})):
    rowsV.append([nm] + [sum(1 for r in irs if r['recs'] and label_variant(r, S)) for irs in (ir_p0, ir_p1)])
L += ['### 5.2 BLOCKEVAL の規則 ID の集合を変えたときのファイル数（recs あり）', '', 'results/r2_types.md の 99（P0）・115（P1）が、どの集合で出るかを確かめる。', ''] + table(['集合', 'P0', 'P1'], rowsV) + ['']
# 内訳: 112 のファイルが消している BLOCKEVAL の ID
rowsI = []
for P in ('P0', 'P1'):
    s2 = LDset(P); fs = collections.Counter()
    for r in IR:
        if P in r['sets'] and (r['repo'], r['path']) in s2 and 'R_BLOCKEVAL' in r['labels']:
            ids = set()
            for x in r['recs']:
                if x['kind'] in ('remove_id', 'remove_tag', 'remove_msg', 'ctl_remove_id', 'ctl_remove_tag', 'ctl_remove_msg'): ids |= set(x.get('ids', []))
            fs[tuple(sorted(ids & {949110, 949111, 959100}))] += 1
    rowsI += [[P, ', '.join(map(str, k)), v] for k, v in fs.most_common()]
L += ['### 5.3 R_BLOCKEVAL を持つファイル（読み込めて t・w あり）が消している BLOCKEVAL の規則 ID の組', ''] + table(['P', '消している BLOCKEVAL の ID', 'ファイル数'], rowsI) + ['']


# 5.4 r2_types.md の全ラベルの P0・P1 のファイル数と、現在の ir.jsonl・ir.py の値の比較
from r2_common import LABELS
tt = open(R + '/r2_types.md').read()
secs = {'P0': tt.split('## P0')[1].split('## P1')[0], 'P1': tt.split('## P1')[1]}
rowsT = []
for lab in LABELS:
    row = [lab]
    for P, irs in (('P0', ir_p0), ('P1', ir_p1)):
        m = re.search(r'\| %s \| (\d+) \|' % re.escape(lab), secs[P]); old_n = int(m.group(1)) if m else None
        new_n = sum(1 for r in irs if r['recs'] and lab in r['labels'])
        row += [old_n, new_n, '' if old_n == new_n else '差']
    rowsT.append(row)
L += ['### 5.4 results/r2_types.md の型別ファイル数と、現在の ir.jsonl・ir.py で数え直した値', '', '分母はどちらも recs が空でないファイル（P0 1,002、P1 977）。', ''] + table(['型', 'P0 r2_types.md', 'P0 数え直し', '', 'P1 r2_types.md', 'P1 数え直し', ''], rowsT) + ['']
KS = ('remove_id', 'remove_tag', 'remove_msg', 'ctl_remove_id', 'ctl_remove_tag', 'ctl_remove_msg')
def has_be(r, k, kinds, S=frozenset({949110, 949111, 959100})):
    for x in r['recs']:
        if x['kind'] in kinds and S & set(x.get('ids', [])[:k]): return True
    return False
rowsH = []
for kn, kinds in (('削除系 6 種（現行）', KS), ('ID 指定だけ（remove_id・ctl_remove_id）', ('remove_id', 'ctl_remove_id')), ('タグ・msg 指定だけ', ('remove_tag', 'remove_msg', 'ctl_remove_tag', 'ctl_remove_msg'))):
    for k in (20, 50, 100, 200, 300, 400, 500, 600, 700):
        rowsH.append([kn, k] + [sum(1 for r in irs if r['recs'] and has_be(r, k, kinds)) for irs in (ir_p0, ir_p1)])
L += ['### 5.5 規則 ID の列を先頭 k 件に打ち切ったときの R_BLOCKEVAL のファイル数（recs あり）', '', 'r2_types.md の P0 99・P1 115 に当たる行があるかを見る。', ''] + table(['対象の種別', 'k', 'P0', 'P1'], rowsH) + ['']


conc = []
for P, irs in (('P0', ir_p0), ('P1', ir_p1)):
    okk = [r for r in irs if r['recs']]; has = [int('R_BLOCKEVAL' in r['labels']) for r in okk]
    pp, lo, hi = boot_ratio([r['repo'] for r in okk], has, [1] * len(okk)); conc.append(f'{P}: {sum(has)} / {len(okk)} = {pct(pp)} [{pct(lo)}–{pct(hi)}]')
L += ['### 5.6 結論（コードと数え直しから）', '',
      '- 食い違いの原因は 2 つに分かれる。(a) 分母の違い: 99・115 は recs ありの全ファイル（P0 1,002・P1 977）を数えた r2_types.md の値、112・131 は読み込めて t・w の両方を測れたファイル（P0 817・P1 872）の中の数で、同じ型でも数える集合が違う。(b) 数え方の違い: 現在の ir.jsonl・ir.py で同じ分母（recs あり）を数え直すと R_BLOCKEVAL は P0 181・P1 138 で、r2_types.md の 99・115 と合わない。r2_types.md の 23 型のうち食い違うのは R_BLOCKEVAL だけ（5.4）。',
      '- 原因の特定（推定。コードの再現で支えられる）: 規則 ID の列を先頭 400 件に打ち切ると、P0 99・P1 115 がちょうど出る（5.5。ほかの k では出ない）。現在の scripts/ir.py は ids を 700 件まで持つ（sorted(real)[:700]）。r2_types.md は ir.jsonl・ir.py の最後の書き込み（16:45〜16:46）より前の 16:42 に出ており、そのとき ids が 400 件で打ち切られていたと読むと整合する。CRS 4.18.0 の規則は 607 件で、BLOCKEVAL の 949110・949111・959100 は ID の並びの終わりに近いため、タグ・msg 指定の広い削除で打ち切りに落ちる。5.5 のとおり、打ち切りで落ちるのは主にタグ・msg 指定（76 ファイル、P0）で、ID 指定は 8 ファイル。git には ir.py の版が 1 つ（cf29191）しか無く、古い版との差分は確かめられない。',
      '- 現在の ir.jsonl（ids は打ち切りなし）の値が正しい。r2_loss.md の 112・131 は現在の ir.jsonl と一致する（5.1）。本文の R_BLOCKEVAL の出現率（r2_types.md の 99、9.9%）は数え直した値に直す必要がある: ' + '。'.join(conc) + '（recs ありのファイルが分母、リポジトリ単位のクラスタ bootstrap）。',
      '- 損失の表 1（r2_loss.md）は現在の ir.jsonl で作られているので影響を受けない。5.4 のとおり、ほかの型の出現率は一致する。', '']

# ---------------- 6. ----------------
L += ['## 6. 割合のファイル単位・リポジトリ単位', '',
      f'{POST}。分母: 除外レコードを 1 つ以上抽出できたファイル（results/r2_types.md と同じ）。P0 は 1,002 ファイル / 586 リポジトリ、P1 は 977 / 640。レコード単位の値は results/r2_types.md の再現。', '',
      '「ファイル」列 = そのレコードを 1 つ以上持つファイルの割合 [クラスタ bootstrap 区間]。「リポジトリ」列 = 1 つ以上持つファイルがあるリポジトリの割合。「ファイル内平均」= ファイルごとの「そのレコードの割合」の平均（各ファイルを同じ重みにする）。「全レコードがそれ」= ファイルの全レコードがそれであるファイルの割合。', '']
for P in ('P0', 'P1'):
    ok = [r for r in IR if P in r['sets'] and r['recs']]; repos = {r['repo'] for r in ok}; allrec = [x for r in ok for x in r['recs']]
    L += [f'### 6.{1 if P == "P0" else 3} {P}: scope（{POST}、{P}、分母 {len(ok)} ファイル / {len(repos)} リポジトリ）', '']
    def block(keyf, vals):
        out = []
        for v in vals:
            has = [int(any(keyf(x) == v for x in r['recs'])) for r in ok]
            p, lo, hi = boot_ratio([r['repo'] for r in ok], has, [1] * len(ok))
            nrp = len({r['repo'] for r, h in zip(ok, has) if h})
            fm = [sum(1 for x in r['recs'] if keyf(x) == v) / len(r['recs']) for r in ok]
            mp, mlo, mhi = boot_ratio([r['repo'] for r in ok], fm, [1] * len(ok))
            allv = sum(1 for r in ok if all(keyf(x) == v for x in r['recs']))
            rec = sum(1 for x in allrec if keyf(x) == v)
            out.append([v, f'{rec} / {len(allrec)} ({pct(rec/len(allrec))})', f'{sum(has)} ({pct(p)}) [{pct(lo)}–{pct(hi)}]', f'{nrp} ({pct(nrp/len(repos))})', f'{pct(mp)} [{pct(mlo)}–{pct(mhi)}]', f'{allv} ({pct(allv/len(ok))})'])
        return out
    H = ['区分', 'レコード単位', 'ファイル（1 つ以上）', 'リポジトリ（1 つ以上）', 'ファイル内平均 [区間]', '全レコードがそれのファイル']
    L += table(H, block(lambda x: x['scope'], ['uri', 'none', 'other', 'loc'])) + ['']
    kinds = [k for k, _ in collections.Counter(x['kind'] for x in allrec).most_common()]
    L += [f'### 6.{2 if P == "P0" else 4} {P}: レコードの種別（{POST}、{P}）', ''] + table(H, block(lambda x: x['kind'], kinds)) + ['']
    nrec = np.array(sorted([len(r['recs']) for r in ok], reverse=True))
    L += [f'- {P}: レコード数の多い上位 1・5・10 ファイルがレコード全体に占める割合: {pct(nrec[:1].sum()/nrec.sum())}・{pct(nrec[:5].sum()/nrec.sum())}・{pct(nrec[:10].sum()/nrec.sum())}。ファイルあたりレコード数の中央値 {int(np.median(nrec))}、最大 {int(nrec.max())}。', '']


# ---------------- 7. 960 と 817 の差 ----------------
LSD = {(x['repo'], x['path']): x for x in LS}; ALD = {(x['repo'], x['path']): x for x in AL}
def r2_reason(k):
    x = LSD.get(k)
    if x is None: return 'loss.jsonl にない'
    st = x['status']
    if st in OK and not (x.get('t') and x.get('w')): return st + '（t か w の実行失敗）'
    return st
def dropc(x): return collections.Counter(x.get('dropped', {}) or {})
L += ['## 7. 全文構成の集合と計画どおりの集合の差', '',
      f'{POST}。照合はファイルの同一性（リポジトリ・パス・sha の組。表示しない）。計画どおりの集合 = 変種 t の 817（P0）、全文構成の集合 = R3 の 960（P0）。P1 も同じ定義で P1 の集合どうしを比べる。「R2 の t」は loss.jsonl の t、「R3 の t」は all.modsec.jsonl の t。損失は loss(t)。', '']
sumrows = []; typrows = []; r2rows = []; r3rows = []; cmprows = []; expl = []
for P in ('P0', 'P1'):
    F = {r['key']: r for r in sub('960t', P)}; A = {r['key']: r for r in sub('817t', P)}
    FA = [F[k] for k in F if k not in A]; AF = [A[k] for k in A if k not in F]; BO = [k for k in F if k in A]
    def g5(rs): return sum(1 for r in rs if r['loss'] >= .05)
    def g80(rs): return sum(1 for r in rs if r['loss'] >= .8)
    for nm, rs in (('全文構成にあり計画どおりにない (960 − 817)', FA), ('計画どおりにあり全文構成にない', AF), ('両方にある（R3 の t）', [F[k] for k in BO]), ('両方にある（R2 の t）', [A[k] for k in BO]), ('全文構成の集合（全体）', list(F.values())), ('計画どおりの集合（全体）', list(A.values()))):
        sumrows.append([P, nm, len(rs), len({r['repo'] for r in rs}), g5(rs), g80(rs)])
    for nm, f in (('広い削除（R_WIDE・R_TAG_WIDE・R_TAG_HUGE のどれか）', lambda r: bool(r['labels'] & WIDE)), ('R_TAG_WIDE', lambda r: 'R_TAG_WIDE' in r['labels']), ('ENGINE', lambda r: 'ENGINE' in r['labels']), ('R_BLOCKEVAL', lambda r: 'R_BLOCKEVAL' in r['labels'])):
        xs = [r for r in FA if f(r)]; typrows.append([P, nm, len(xs), g5(xs)])
    c = collections.Counter(r2_reason(r['key']) for r in FA)
    for k, v in c.most_common(): r2rows.append([P, '状態', k, v, ''])
    dc = collections.Counter(); df = collections.Counter()
    for r in FA:
        x = LSD.get(r['key'])
        if x:
            for kk, vv in dropc(x).items(): dc[kk] += vv; df[kk] += 1
    for kk, v in df.most_common(): r2rows.append([P, '除いた文の理由（R2）', kk, f'{v} ファイル', f'{dc[kk]} 文'])
    c3 = collections.Counter(ALD[r['key']]['status'] if r['key'] in ALD else 'all.modsec.jsonl にない' for r in AF)
    for k, v in c3.most_common(): r3rows.append([P, '状態（R3）', k, v])
    if not AF: r3rows.append([P, '-', '該当なし', 0])
    d3 = collections.Counter()
    for r in AF:
        x = ALD.get(r['key'])
        if x:
            for kk in dropc(x): d3[kk] += 1
    for kk, v in d3.most_common(): r3rows.append([P, '除いた文の理由（R3）', kk, f'{v} ファイル'])
    eps = 1e-9; up = [k for k in BO if F[k]['loss'] > A[k]['loss'] + eps]; dn = [k for k in BO if F[k]['loss'] < A[k]['loss'] - eps]
    upx = [k for k in up if A[k]['loss'] < .05 <= F[k]['loss']]; dnx = [k for k in dn if F[k]['loss'] < .05 <= A[k]['loss']]
    cmprows.append([P, len(BO), len(up) + len(dn), len(up), len(dn), len(upx), len(dnx), (f'{max(F[k]["loss"] - A[k]["loss"] for k in up)*100:.1f}' if up else '-'), (f'{max(A[k]["loss"] - F[k]["loss"] for k in dn)*100:.1f}' if dn else '-')])
    nrf = sum(1 for r in FA if r2_reason(r['key']) == 'unloadable'); nrun = sum(1 for r in FA if 'の実行失敗' in r2_reason(r['key']))
    expl.append(f'- {P}: |全文構成| − |計画どおり| = {len(F)} − {len(A)} = {len(F) - len(A)}。これは (全文構成にあり計画どおりにない {len(FA)}) − (計画どおりにあり全文構成にない {len(AF)}) と同じ。全文構成にあり計画どおりにない {len(FA)} 件の R2 での状態は、読めなかった（unloadable）{nrf} 件、t か w の実行失敗で損失が出なかった {nrun} 件、その他 {len(FA) - nrf - nrun} 件。')
L += ['### 7.1 集合の差の件数', ''] + table(['P', '集合', 'ファイル数', 'リポジトリ数', 'loss(t) ≥5%', 'loss(t) [80%, 100%]'], sumrows) + ['']
L += ['### 7.2 全文構成にあり計画どおりにないファイルの型（loss(t) は R3 の値）', '', '型は重なる。', ''] + table(['P', '型', 'ファイル数', 'うち loss(t) ≥5%'], typrows) + ['']
L += ['### 7.3 全文構成にあり計画どおりにないファイルの、R2 で読めなかった理由の区分', '', '「状態」は loss.jsonl の status（unloadable = 読み込みエラーの文を除いても読めなかった）。「除いた文の理由」は loss.jsonl の dropped の区分名で、ファイル数と除いた文の数（1 ファイルが複数の理由を持つことがある）。', ''] + table(['P', '区分の種類', '区分', '件数', '文数'], r2rows) + ['']
L += ['### 7.4 計画どおりにあり全文構成にないファイル', ''] + table(['P', '区分の種類', '区分', '件数'], r3rows) + ['']
L += ['### 7.5 両方の集合にあるファイルで R2 の t と R3 の t が違うもの', '', '違い = 損失の差が 1e-9 より大きい。「R3 が大きい」は R3 の t が R2 の t より大きい。「5% の線をまたぐ」は片方が 5% 未満でもう片方が 5% 以上。最大差は pt。', ''] + table(['P', '両方にあるファイル数', '値が違う', 'R3 が大きい', 'R3 が小さい', 'R3 が大きく 5% をまたぐ（R2<5%≤R3）', 'R3 が小さく 5% をまたぐ（R3<5%≤R2）', 'R3 − R2 の最大（pt）', 'R2 − R3 の最大（pt）'], cmprows) + ['']
L += ['### 7.6 960 − 817 の対応', ''] + expl + ['', '- 本文の「142 件＋1 件」は、P0 の 143 件（= 全文構成にあり計画どおりにない件数）を、R2 で読めなかった unloadable 件数と、R2 で読めたが t か w の実行に失敗した件数に分けたものに対応する。上の件数で P0 の内訳を確かめる（7.3）。', '']


# ---------------- 8. w > t のファイル ----------------
BEH = {'setvar','block','allow','deny','drop','redirect','skipafter','skip','exec','initcol','setenv','status','proxy','pause','multimatch','expirevar','deprecatevar','setuid','setsid','setrsc','append','prepend','sanitisearg','sanitisematched','sanitiserequestheader','sanitiseresponseheader','sanitisematchedbytes','xmlns'}
META_ACT = {'id', 'phase', 'pass', 'nolog', 'log', 'auditlog', 'noauditlog', 'msg', 'tag', 'severity', 'rev', 'ver', 'maturity', 'accuracy', 't', 'chain', 'capture', 'logdata', 'ctl'}
def beh_of(ir):
    beh = set(); nrt = 0; chain = False
    for u in ir['units']:
        if u['mode'] != 'runtime': continue
        lines = u['raw'].split('\n')
        if not lines[0].lstrip().lower().startswith('secrule'): continue
        nrt += 1; chain |= len(lines) > 1
        for ln in lines:
            tt = IRM.tokens(ln)
            if tt and tt[0].lower() == 'secrule' and len(tt) > 3:
                for a in IRM.split_actions(tt[3]):
                    nm = re.sub(r'^[\\"\' ]+', '', re.split(r'[:=]', a, 1)[0].strip().lower())
                    if nm in META_ACT: continue
                    beh.add(nm if nm in BEH else '(認識できない書式)')
    return beh, nrt, chain
L += ['## 8. 書かれたとおり（w）が上限（t）を上回るファイル', '',
      f'{POST}。集合: 計画どおりの集合（P0 817、P1 872。loss.jsonl で t・w の両方を測れたファイル）。同じファイルの w と t を比べる（同一性で照合。名前・パスは出さない）。変種: w と t の対。差 = loss(w) − loss(t)（pt）。「loss_949」は loss_block（基準で 949110 が発火する正例のうち、949110 が発火しなくなる割合）。違い = 差が 1e-9 より大きい。「5% の線をまたぐ」は t が 5% 未満かつ w が 5% 以上。', '']
W = {r['key']: r for r in DS['817w']}
rows8 = []; rows8b = []; rows8c = []; names = {}
for P in ('P0', 'P1'):
    T = sub('817t', P); n = len(T); eps = 1e-9
    for mname, tv, wv in (('loss', lambda r: r['loss'], lambda r: W[r['key']]['loss']), ('loss_949（loss_block）', lambda r: r['lb'], lambda r: W[r['key']]['lb'])):
        gt = [r for r in T if wv(r) > tv(r) + eps]; eq = [r for r in T if abs(wv(r) - tv(r)) <= eps]; lt = [r for r in T if wv(r) < tv(r) - eps]
        d = [100 * (wv(r) - tv(r)) for r in gt]
        cross = sum(1 for r in gt if tv(r) < .05 <= wv(r))
        rows8.append([P, mname, n, len(gt), len({r['repo'] for r in gt}), (f'{np.median(d):.2f}' if d else '-'), (f'{max(d):.2f}' if d else '-'), cross, len(eq), len(lt)])
        if mname == 'loss': G = gt
    # 3. w > t のファイルの動作
    cnt = collections.Counter(); nb = nrt = nch = nnone = 0
    for r in G:
        b, k, ch = beh_of(r['ir']); known = b - {'(認識できない書式)'}
        nrt += k > 0; nch += ch; nnone += (k == 0)
        if known: nb += 1
        for a in b: cnt[a] += 1
    rows8b.append([P, len(G), nrt, nnone, nch, nb, len(G) - nb - nnone if False else sum(1 for r in G if beh_of(r['ir'])[1] > 0 and not (beh_of(r['ir'])[0] - {'(認識できない書式)'}))])
    rows8c.append([P, ', '.join(f'{k} {v}' for k, v in cnt.most_common()) or '（なし）'])
L += ['### 8.1 w と t の比較（計画どおりの集合）', '', '列「w = t」「w < t」は参考（項目 4）。', ''] + table(['P', '指標', 'n', 'w > t のファイル数', 'うちリポジトリ数', '差（w − t）の中央値（pt）', '差の最大（pt）', '5% の線をまたぐ（t<5%≤w）', 'w = t', 'w < t'], rows8) + ['']
L += ['### 8.2 loss(w) > loss(t) のファイルが持つ、ctl 以外の動作', '',
      'ir.jsonl の runtime の SecRule の unit（ctl を持つもの）の動作名だけを数える（results/r4_engine.md 表 5c と同じ分類。動作名は id・phase・pass・nolog・log・msg・tag・severity・rev・ver・maturity・accuracy・t・chain・capture・logdata・ctl 以外）。t はこれらの SecRule を「id・phase・pass・nolog と ctl だけ」の SecAction に置き換えるので、条件（変数・演算子）・chain・ctl 以外の動作はすべて落ちる。ir.jsonl から言えるのは unit の書式までで、どの条件が w の損失を下げているかは言えない。', '',
      ] + table(['P', 'w > t のファイル数（loss）', 'runtime の SecRule の unit を持つ', '持たない', 'chain（複数行）の unit を持つ', 'ctl 以外の既知の動作を持つ', '動作なし（条件だけで落ちる）'], rows8b) + ['']
L += ['### 8.3 動作名ごとのファイル数（loss(w) > loss(t) のファイル。1 ファイルが複数に数えられる）', ''] + table(['P', '動作名: ファイル数'], rows8c) + ['']


# ---------------- 9. 遮断の量での主張の比較（v1.1） ----------------
from r2_common import boot_stat
POST2 = '事後（2026-11-30）'
def parse_out(path):
    out = []
    for l in open(path, 'rb').read().decode().split('\n'):
        if not l: continue
        a, _, b = l.partition('\t'); out.append({int(x) for x in b.split(',') if x})
    return out
BASE2 = parse_out(D + '/r2/base_pl4.tsv')
PP = [m['idx'] for m in meta if m['expect']]
D2 = [i for i in PP if set(meta[i]['expect']) <= BASE2[i]]
DB2 = [i for i in PP if 949110 in BASE2[i]]
bo3 = load_base(D + '/r3/base.modsec.tsv')
DB3 = [i for i in D2 if bo3[i]['int']]
def fam(i): return meta[i]['rule'] // 1000
fP = collections.Counter(fam(i) for i in PP); fD = collections.Counter(fam(i) for i in D2); fB = collections.Counter(fam(i) for i in DB2); fB3 = collections.Counter(fam(i) for i in DB3)
rows9 = []
for f in sorted(fP):
    rows9.append([f, fP[f], fD[f], pct(fD[f] / fP[f]), pct(fD[f] / len(D2)), fB[f], pct(fB[f] / len(DB2)), f'{fB[f] / fD[f]:.2f}' if fD[f] else '-', fB3[f], pct(fB3[f] / len(DB3))])
rows9.append(['計', len(PP), len(D2), pct(len(D2) / len(PP)), '100.0%', len(DB2), '100.0%', f'{len(DB2) / len(D2):.2f}', len(DB3), '100.0%'])
L += ['## 9. 主張の比較を遮断の量で（v1.1）', '',
      f'{POST2}。既存の出力の集計だけ（新しい測定なし）。試験の系統は、試験が属する CRS 回帰テストの規則 ID の上 3 桁（meta の rule の 9xx）。使うのは件数だけ。',
      '遮断の量の名前を分ける。loss_949 = results/r2_loss.md の loss_block（as-is の測定。基準 PL4 で 949110 が発火する正例のうち、除外の構成で 949110 が発火しなくなる割合。分母 DB は期待規則を持つ全正例の中で 949110 が発火したもの）。loss_int = results/r3_loss.md の全文構成の測定の loss_block（介入で測った量。分母は D のうち基準で介入（interruption）が起きたもの）。', '',
      '### 9.1 基準 D・DB の系統別の内訳', '',
      f'列: 正例 = 期待規則を持つ試験（{len(PP)}）。D = 基準で期待規則が全部発火する正例（{len(D2)}）。DB（949）= 基準で 949110 が発火する正例（{len(DB2)}、loss_949 の分母）。DB（介入）= D のうち基準で介入が起きたもの（{len(DB3)}、loss_int の分母。ModSecurity の全文構成の測定）。「D の割合（系統内）」= その系統の正例のうち D に入るもの。「DB/D」= DB の件数 ÷ D の件数（1 を超えれば、DB は D より外れた試験を多く含む）。', '',
      ] + table(['系統', '正例', 'D', 'D の割合（系統内）', 'D の中の割合', 'DB（949）', 'DB の中の割合', 'DB/D', 'DB（介入）', 'DB（介入）の中の割合'], rows9) + ['']
L += [f'- 942（SQLi）: D {fD[942]} 件（{pct(fD[942]/len(D2))}）、DB（949）{fB[942]} 件（{pct(fB[942]/len(DB2))}）、DB（介入）{fB3[942]} 件。941（XSS）: D {fD[941]} 件（{pct(fD[941]/len(D2))}）、DB（949）{fB[941]} 件（{pct(fB[941]/len(DB2))}）、DB（介入）{fB3[941]} 件。942 と 941 の合計: D {fD[942]+fD[941]}（{pct((fD[942]+fD[941])/len(D2))}）、DB（949）{fB[942]+fB[941]}（{pct((fB[942]+fB[941])/len(DB2))}）。', '']
HEF = lambda r: bool(r['labels'] & WIDE) or bool(r['labels'] & SWITCH)
BOTH = lambda r: bool(r['labels'] & WIDE) and bool(r['labels'] & SWITCH)
BE = lambda r: 'R_BLOCKEVAL' in r['labels']
def row9(nm, rows, allrows):
    if not rows: return [nm, '0', '-', '-', '-', '-', '-']
    v = [r['lb'] for r in rows]; m_, lo, hi = boot_stat([r['repo'] for r in rows], v, np.median)
    g = [r for r in rows if r['lb'] >= .05]
    both = cell(rows, lambda r: r['lb'] >= .05 and BOTH(r))
    bn, brep, bp, blo, bhi = (0, 0, float('nan'), float('nan'), float('nan'))
    if g and nm.startswith('広い削除かエンジンの切替を持つ'):
        pn, pr, pp_, plo, phi = share([r for r in rows], lambda r: BOTH(r))  # 参照用ではなく下で ≥5% の中の割合を求める
        both = c2(rows, BOTH, lambda r: r['lb'] >= .05)
    else: both = '-'
    cov = c2(allrows, HEF, lambda r: r['lb'] >= .05) if nm.startswith('広い削除かエンジンの切替を持つ') else '-'
    return [nm, f'{len(rows)} ({len({r["repo"] for r in rows})})', f'{pct(m_)} [{pct(lo)}–{pct(hi)}]', cell(rows, lambda r: r['lb'] >= .05), cell(rows, lambda r: r['lb'] >= .5), both, cov]
H9 = ['群', 'n（リポジトリ）', 'loss の中央値 [区間]', '≥5%（ファイル数（リポジトリ数）割合 [区間]）', '≥50%（同）', '≥5% のうち広い削除とエンジンの切替の両方を持つ割合', '≥5% の全ファイルのうち、この群が占める割合']
def tables9(dskey, label, qty, idx0):
    out = []
    for i, P in enumerate(('P0', 'P1')):
        rows = sub(dskey, P); nb = [r for r in rows if not BE(r)]
        t = []
        for sc, base in (('全体', rows), ('R_BLOCKEVAL を持つファイルを除く', nb)):
            t.append(row9(f'広い削除かエンジンの切替を持つ（{sc}）'.replace('（全体）', '（全体）'), [r for r in base if HEF(r)], base))
            t.append(row9(f'それ以外（{sc}）', [r for r in base if not HEF(r)], base))
        t.append(row9('参考: R_BLOCKEVAL を持つファイルだけ', [r for r in rows if BE(r)], rows))
        out += [f'### 9.{idx0 + i} {label}、{P}（{POST2}）', '', f'集合: {label}。分母: n={len(rows)} ファイル / {len({r["repo"] for r in rows})} リポジトリ、うち R_BLOCKEVAL を持つ {len(rows) - len(nb)}。量: {qty}。区間はリポジトリ単位のクラスタ bootstrap（中央値は percentile bootstrap で、点質量があるため区間が潰れうる）。', ''] + table(H9, t) + ['']
    return out
L += ['### 9.2〜9.7 主張の比較（遮断の量）', '',
      '群は results/r4_dist.md §3.1 と同じ定義: 広い削除 = R_WIDE・R_TAG_WIDE・R_TAG_HUGE のどれか、エンジンの切替 = ENGINE:off か ENGINE:bodyoff。「2 つの型」は、この広い削除とエンジンの切替の両方を持つこと（群「広い削除かエンジンの切替を持つ」の中の割合）。R_BLOCKEVAL は 3 つ目の型として扱い、遮断の量では 949110 を消す書き方が定義から大きく出るので、それを持つファイルを除いた版を並べる。', '']
L += tables9('817t', '計画どおりの集合・変種 t', 'loss_949（R2 の loss_block）', 2)
L += tables9('817w', '計画どおりの集合・変種 w', 'loss_949（R2 の loss_block）', 4)
nD = collections.Counter((x['t'].get('n_D'), x['t'].get('n_DB')) for x in AL if x['status'] in OK and x.get('t'))
L += [f'### 9.8 全文構成の集合・変種 t、loss_int（{POST2}）', '', f'分母の違い: loss_949 の分母は DB（949）= {len(DB2)}（外れた試験を含む）、loss_int の分母は DB（介入）= {len(DB3)}（D の中だけ）。all.modsec.jsonl の t の n_D・n_DB の値（ファイル数）: ' + '、'.join(f'n_D={a}, n_DB={b}: {c} ファイル' for (a, b), c in nD.most_common()) + '。', '']
_DO = lambda r: 'ENGINE:detectiononly' in r['labels']
_nt = []
for P in ('P0', 'P1'):
    f_ = [r for r in sub('960t', P) if not BE(r) and not HEF(r) and r['lb'] >= .05]
    _nt.append(f'{P}: {len(f_)} ファイルのうち ENGINE:detectiononly を持つ {sum(1 for r in f_ if _DO(r))}、ENGINE 型を持つ {sum(1 for r in f_ if r["engine"])}')
L += ['loss_int（介入で測る量）では、DetectionOnly は検知を残したまま介入（遮断）だけを失うので、loss_949（949110 の発火で測る量）と違って 100% に近い値になる。群の定義（エンジンの切替 = Off・bodyoff）には DetectionOnly を含めないため、9.9・9.10 の「それ以外（R_BLOCKEVAL を持つファイルを除く）」の ≥5% の大半は DetectionOnly のファイルである（loss_949 の表 9.2〜9.5 では同じファイルの値は 0 に近い）。内訳: ' + '；'.join(_nt) + '。', '']
_t = tables9('960t', '全文構成の集合・変種 t', 'loss_int（all.modsec.jsonl の t.loss_block）', 9)
# 見出し番号は 9.9 以降（9.8 は分母の説明）
L += [x.replace('### 9.9 ', '### 9.9 ').replace('### 9.10 ', '### 9.10 ') for x in _t]

head = ['# R4 追加の集計: 分布と型（自動生成: scripts/r4_dist.py）', '',
        f'{POST}。既存の測定の出力（ModSecurity v3 3.0.17 + CRS 4.18.0、検出 PL4）を集計し直しただけで、新しい測定はしていない。ModSecurity も Coraza も動かしていない。ファイル単位の記録（data/*.jsonl）は件数・数値・型の名前・CRS の規則 ID・状態の区分だけを使い、設定の原文・対象の鍵・リポジトリ名・パス・URL は読み出しても表示していない。', '',
        '- 使ったデータ: data/loss.jsonl（R2 の as-is 測定。変種 t・w）、data/r3/all.modsec.jsonl（R3 の全文構成の測定。変種 t）、data/ir.jsonl（型・規則 ID・scope・レコード種別）、data/r2/tests_meta.jsonl の idx と expect と data/r3/base_det.modsec.tsv の ids（項目 4 の D の試験件数だけ）。',
        '- 集合: 計画どおりの集合 = loss.jsonl のうち status が asis か after_drop で t・w の両方を測れたファイル（P0 で 817）。全文構成の集合 = all.modsec.jsonl のうち status が asis か after_drop で t を測れたファイル（P0 で 960）。P1 は P0 と別の定義の集合で、1,253 ファイルが重なる（sets に P1 を持つファイル。P0 だけ 140、P1 だけ 140）。変種 t = 条件付き ctl を条件なしで当てた上限、w = 原文のまま。',
        '- 型・only・区間・クラスタ bootstrap は results/r2_loss.md・r2_types.md と同じ定義（B=2000、シード 17）。', '',
        '## 0. 既存の results の値との照合', ''] + chk + ['']
open(R + '/r4_dist.md', 'w').write('\n'.join(head + L) + '\n')
print('\n'.join(chk)); print('lines', len(head + L))
