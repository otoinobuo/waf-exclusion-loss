#!/usr/bin/env python3.10
"""R4 追加の集計 (量・チェック器・誤検知・母集団) -> results/r4_measure.md。新しい測定・収集なし。
入力は既存の出力 (data/r2/tests_meta.jsonl, base 表, data/loss.jsonl, data/r3/*.jsonl, ir.jsonl) だけ。
表示するのは件数・数値・型の名前・CRS の規則 ID・状態の区分だけ。設定の原文・鍵・リポジトリ名・パス・URL・要求の中身は出さない。
鍵がプールに出るかの判定は fp_files.jsonl の n_keys_in_pool (件数) を使う。事後の集計 (2026-11-29)。"""
import sys, os, json, re, glob, collections
from r3_lib import *          # IR, IRD, truth, load, preds, l1/l2/l3, boot_ratio, boot_stat, spearman, qs, pct, meta, EXPD, DSET ...
import ir as IRM
from r2_common import LABELS
TODAY = '事後（2026-11-29）'
OUT = []
def w(*a):
    for x in a: OUT.append(x)
def table(head, rows):
    OUT.append('| ' + ' | '.join(head) + ' |'); OUT.append('|' + '---|' * len(head))
    for r in rows: OUT.append('| ' + ' | '.join(str(c) for c in r) + ' |')
    OUT.append('')
def P(x, d=1): return f'{100*x:.{d}f}%' if x == x else '-'
LS = [json.loads(l) for l in open(D + '/loss.jsonl')]
LSD = {(x['repo'], x['path']): x for x in LS}
POP = [json.loads(l) for l in open(D + '/pop_r2.jsonl')]
def okf(x): return x['status'] in OK_STATUS and bool(x.get('t')) and bool(x.get('w'))   # r2_linter.py:21 と同じ条件 (計画どおりの集合 817 = P0 のうち)

w('# R4 追加の集計: 量の性質・チェック器・誤検知・母集団 (自動生成: scripts/r4_measure.py)', '',
  f'すべて{TODAY}の集計。既存の出力 (data/r2、data/r3、loss.jsonl、ir.jsonl) だけを使い、新しい測定・収集はしていない (ModSecurity も Coraza も動かさず、ネットワークも使っていない)。表示は件数・数値・型の名前・CRS の規則 ID・状態の区分だけ。',
  '集合の記号: P0 = 母集団 1,393 ファイル (pop_r2.jsonl の sets に P0)、P1 = 感度集合 (同 P1)。「計画どおりの集合」= R2 の損失 (loss.jsonl) が読めた P0 の 817 ファイル。', '')

# ================= 1. =================
w('## 1. 基準の正例 D の内訳', '')
def parse_tsv(path):
    out = []
    for l in open(path, 'rb'):
        a, _, b = l.decode().rstrip('\n').partition('\t'); out.append({int(x) for x in b.split('\t')[0].split(',') if x})
    return out
BASE2 = parse_tsv(D + '/r2/base_pl4.tsv'); BASE3 = [set(x['ids']) for x in load_base(R3 + '/base_det.modsec.tsv')]
Pn = [m['idx'] for m in meta if m['expect']]
Dset = [i for i in Pn if set(meta[i]['expect']) <= BASE2[i]]
Dset3 = [i for i in Pn if set(meta[i]['expect']) <= BASE3[i]]
DB = [i for i in Pn if 949110 in BASE2[i]]
nP = len(Pn); nT = len(meta)
w(f'### 1.1 正例の総数と D・loss_block の分母 ({TODAY}。集合 = CRS 4.18.0 回帰テスト REQUEST-9* の全 {nT} 要求、基準は ModSecurity 検出 PL4・DetectionOnly。分母は要求数。P0・P1 に依らない)', '')
rules = IRM.crs_rules()                    # id -> (tags, msg)。使うのは id とタグだけ
RPL = {}; RATK = {}
for rid, (tags, _) in rules.items():
    pl = [int(m.group(1)) for t in tags for m in [re.match(r'paranoia-level/(\d)', t)] if m]
    RPL[rid] = max(pl) if pl else 0
    atk = [t for t in tags if t.startswith('attack-')]; RATK[rid] = atk[0] if atk else '(attack タグなし)'
RPH = {}
for f in sorted(glob.glob(IRM.CRSDIR + '/*.conf')):
    for d_, s_, _ in IRM.statements(open(f, encoding='utf-8', errors='replace').read()):
        if d_ != 'secrule': continue
        m1 = re.search(r'\bid:(\d+)', s_); m2 = re.search(r'\bphase:(\d)', s_)
        if m1 and m2: RPH[int(m1.group(1))] = int(m2.group(1))
inDB = set(DB); inD = set(Dset)
table(['項目', '件数', '説明'], [
    ['回帰テストの要求数', nT, 'tests_meta.jsonl の行数'],
    ['正例 P (期待規則が 1 つ以上ある要求)', nP, 'r2_loss.py:17'],
    ['D (基準で期待規則がすべて発火する正例)', len(Dset), 'r2_loss.py:18。損失 loss_rule の分母'],
    ['D (R3 の基準表 base_det.modsec.tsv で数え直し)', len(Dset3), 'r3_lib.py:61。R2 の表と一致するかの確認 (一致: ' + str(set(Dset) == set(Dset3)) + ')'],
    ['P のうち D から外れた正例', nP - len(Dset), '期待規則のどれかが基準で発火しない (下の 1.2)'],
    ['DB (基準で 949110 が発火する正例)', len(DB), 'r2_loss.py:19。loss_block の分母 (3,249)'],
    ['DB ∩ D', len(inDB & inD), ''],
    ['DB のうち D に入らない', len(inDB - inD), '949110 は発火するが、ほかの期待規則が発火しない正例'],
    ['D のうち DB に入らない', len(inD - inDB), '期待規則はすべて発火するが 949110 が出ない (期待規則が 949110 を含まない・閾値未満)'],
    ['P に入らない要求 (期待規則なし)', nT - nP, '負例 (期待規則がない要求。損失の分母に入らない)'],
])
# 1.2 P \ D の理由
w(f'### 1.2 D から外れた正例の理由 ({TODAY}。集合 = P \\ D の {nP-len(Dset)} 要求、分母 = 同数。基準の発火表 r2/base_pl4.tsv と期待規則の突き合わせ)', '')
cat = collections.Counter(); famm = collections.Counter(); phm = collections.Counter(); nmiss = collections.Counter(); has949 = 0
for i in Pn:
    if i in inD: continue
    e = set(meta[i]['expect']); miss = e - BASE2[i]
    cat['期待規則のどれも発火しない' if not (e & BASE2[i]) else '期待規則の一部だけ発火しない'] += 1
    nmiss[min(len(miss), 3)] += 1
    for r_ in miss: famm[str(r_)[:3]] += 1; phm[RPH.get(r_, '不明')] += 1
    if 949110 in BASE2[i]: has949 += 1
table(['区分', '要求数', '割合 (分母 = P \\ D)'], [[k, v, P(v/(nP-len(Dset)))] for k, v in cat.items()] + [['(うち 949110 は発火している)', has949, P(has949/(nP-len(Dset)))]])
table(['欠けた期待規則の数', '要求数'], [[('3 以上' if k == 3 else k), v] for k, v in sorted(nmiss.items())])
table(['欠けた期待規則のファミリ (上位 3 桁)', '欠けた規則のべ数'], [[k, v] for k, v in sorted(famm.items())])
table(['欠けた期待規則の phase', 'のべ数'], [[k, v] for k, v in sorted(phm.items(), key=lambda a: str(a[0]))])
w('原因の切り分け (ModSecurity v3 の実装差か、テストの前提 (別の設定・ヘッダ・本文の扱い) か) は既存の出力から判別できない。上の表は「何が欠けたか」だけである。', '')
# 1.3 D の内訳
w(f'### 1.3 D の系統別・PL 別の件数 ({TODAY}。集合 = D の {len(Dset)} 要求、分母 = 同数。系統 = 要求の試験が属する規則 ID の上位 3 桁 (loss.jsonl の fam と同じ定義、r2_loss.py:84)。PL = その規則の paranoia-level タグ、max = 期待規則のうち最大の PL)', '')
fam_all = collections.Counter(str(meta[i]['rule'])[:3] for i in Pn); fam_D = collections.Counter(str(meta[i]['rule'])[:3] for i in Dset)
fam_B = collections.Counter(str(meta[i]['rule'])[:3] for i in DB)
table(['系統', 'P', 'D', 'D / P', 'DB'], [[f, fam_all[f], fam_D[f], P(fam_D[f]/fam_all[f]), fam_B[f]] for f in sorted(fam_all)] + [['計', nP, len(Dset), P(len(Dset)/nP), len(DB)]])
pl_rule = collections.Counter(RPL.get(meta[i]['rule'], -1) for i in Dset); pl_max = collections.Counter(max(RPL.get(r_, 0) for r_ in meta[i]['expect']) for i in Dset)
pl_P = collections.Counter(max(RPL.get(r_, 0) for r_ in meta[i]['expect']) for i in Pn)
table(['PL', 'D (試験の規則の PL)', 'D (期待規則の最大 PL)', 'P (期待規則の最大 PL)', 'D / P (最大 PL)'], [[k if k > 0 else ('規則定義に無い (CRS 4.18.0 に該当の規則 ID なし)' if k < 0 else 'PL タグなし'), pl_rule.get(k, 0), pl_max.get(k, 0), pl_P.get(k, 0), P(pl_max.get(k, 0)/pl_P[k]) if pl_P.get(k) else '-'] for k in sorted(set(pl_rule) | set(pl_max) | set(pl_P))])
atk = collections.Counter(RATK.get(meta[i]['rule'], '(規則定義に無い)') for i in Dset)
table(['attack タグ (試験の規則)', 'D の要求数'], [[k, v] for k, v in atk.most_common()])
# 1.4 規則単位・入力単位の損失
w(f'### 1.4 規則単位の損失・入力単位の損失 ({TODAY}。出せなかった項目を含む)', '',
  '- **要求ごとの発火集合は、ファイルごとの出力に残っていない。** loss.jsonl と data/r3/all.modsec.jsonl が持つのは、ファイルごとの損失の率・失った要求の数 (lost)・失った要求の系統別の数 (fam) だけ (r2_loss.py:81-85)。基準 (除外なし) の発火表だけが要求ごとに残る (r2/base_pl4.tsv、r3/base_det.modsec.tsv)。',
  '- このため、(a) 規則単位の損失 (試験のある規則のうち、試験がすべて失われた規則の割合) と (b) 入力単位の損失 (攻撃の系統の規則がどれも発火しなくなった入力の割合) は、実測値としては出せない。出すには各ファイルの構成を ModSecurity で流し直す必要があり、新しい測定になる (R4 ではやらない)。',
  '- 代わりに、出力に残っている「系統別の失った要求数」から、系統単位の損失 (系統の D のうち失われた割合) をファイルごとに出す。規則単位ではなく、要求を試験の規則の系統で束ねた値である。', '')
def fam_loss_table(S, label):
    keys = [k for k in LSD if S in LSD[k]['sets'] and okf(LSD[k])]
    if label == 'plan': keys = [k for k in keys if 'P0' in LSD[k]['sets']] if S == 'P0' else keys
    rows = []
    for f in sorted(fam_D):
        sh = [LSD[k]['t']['fam'].get(f, 0) / fam_D[f] for k in keys]
        pos = [s for s in sh if s > 0]
        rows.append([f, fam_D[f], len(keys), sum(1 for s in sh if s >= .05), P(np.mean([s >= .05 for s in sh])), sum(1 for s in sh if s >= .5), P(np.mean([s >= .5 for s in sh])), P(float(np.median(pos))) if pos else '-'])
    return len(keys), rows
for S in ('P0', 'P1'):
    n, rows = fam_loss_table(S, 'plan')
    w(f'#### 1.4.{1 if S=="P0" else 2} 系統単位の損失の分布 ({TODAY}。集合 = {S} で loss.jsonl の変種 t が読めたファイル {n}、分母 = {n}。系統の D に対する失った要求の割合)', '')
    table(['系統', '系統の D', 'ファイル数', '≥5% のファイル', '割合', '≥50% のファイル', '割合', '損失>0 のファイルでの中央値'], rows)

# ================= 2. =================
w('## 2. P1 にだけあるファイル (P0 にない) でのチェック器 L3 の精度・再現率', '')
T = truth('modsec')
p1only_all = [k for k in IRD if 'P1' in IRD[k]['sets'] and 'P0' not in IRD[k]['sets']]
p1only = [k for k in p1only_all if k in T]
st = collections.Counter(('評価できた' if k in T else (LSD[k]['status'] if LSD[k]['status'] != 'asis' and LSD[k]['status'] != 'after_drop' else '読めたが全文構成・場所別が未了')) for k in p1only_all)
w(f'### 2.1 評価に入るファイル ({TODAY}。集合 = P1 にだけあるファイル {len(p1only_all)}、分母 = 同数。コード: r3_lib.py:44-56 (truth)、58-127 (予測器・評価))', '')
table(['状態', 'ファイル数'], [[k, v] for k, v in st.items()] + [['リポジトリ数 (評価できたもの)', len({k[0] for k in p1only})]])
def evalrows(keys, thr, ti):
    rp = [k[0] for k in keys]; Pm = {k: preds(IRD[k], 0.05) for k in keys}
    G = [T[k][ti] >= thr for k in keys]; rows = []
    for nm in Pm[keys[0]]:
        fl = [Pm[k][nm][0 if ti == 'det' else 1] for k in keys]
        tp = [int(f and g) for f, g in zip(fl, G)]; fp = [int(f and not g) for f, g in zip(fl, G)]; fn = [int((not f) and g) for f, g in zip(fl, G)]
        if sum(tp) + sum(fp) == 0 or sum(tp) + sum(fn) == 0:
            rows.append([nm, sum(fl), sum(tp), sum(fp), sum(fn), '-', '-']); continue
        p = boot_ratio(rp, tp, [a + b for a, b in zip(tp, fp)]); r = boot_ratio(rp, tp, [a + b for a, b in zip(tp, fn)])
        rows.append([nm, sum(fl), sum(tp), sum(fp), sum(fn), f'{P(p[0])} [{P(p[1])}–{P(p[2])}]', f'{P(r[0])} [{P(r[1])}–{P(r[2])}]'])
    return rows, sum(G)
def evalblock(title, keys):
    for thr in (0.05, 0.01, 0.20):
        for tn, ti in (('検知損失 G_det', 'det'), ('遮断損失 G_blk', 'blk')):
            rows, npos = evalrows(keys, thr, ti)
            w(f'#### {title} 正解 = {tn} ≥ {int(thr*100)}%{" (主)" if thr==.05 else " (感度)"}: 評価 {len(keys)} ファイル、正例 {npos} ファイル (正解率 {P(npos/len(keys))})', '')
            table(['チェック器', '危険判定', 'TP', 'FP', 'FN', '精度 [区間]', '再現率 [区間]'], rows)
w(f'### 2.2 P1 にだけある {len(p1only)} ファイルでの精度・再現率 ({TODAY}。集合 = P1 にだけあり評価できたファイル {len(p1only)}、リポジトリ単位のクラスタ bootstrap (B=2000、シード 17、95%) の区間。区間は正例が少ないと広い。判定基準は r3_lib.py:97-105 のとおり測る前に固定したもの)', '')
evalblock('2.2', p1only)
w(f'### 2.3 比較: 同じ指標を P0 の評価できたファイル全体で ({TODAY}。集合 = P0 で評価できたファイル、分母 = 同数)', '')
p0keys = [k for k in T if 'P0' in IRD[k]['sets']]
for tn, ti in (('検知損失 G_det', 'det'), ('遮断損失 G_blk', 'blk')):
    rows, npos = evalrows(p0keys, 0.05, ti)
    w(f'#### 2.3 P0 {len(p0keys)} ファイル、正解 = {tn} ≥ 5%: 正例 {npos} ファイル', '')
    table(['チェック器', '危険判定', 'TP', 'FP', 'FN', '精度 [区間]', '再現率 [区間]'], rows)
# ENGINE 有無
eng1 = sum(1 for k in p1only if any(x['kind'] == 'engine' for x in IRD[k]['recs']))
w(f'注: P1 にだけある評価できた {len(p1only)} ファイルのうち ENGINE レコードを持つのは {eng1} ファイル。', '')

# ================= 3. =================
w('## 3. 鍵が誤検知のプールに出るファイルに限った、損失と FP 削減', '')
FPF = [json.loads(l) for l in open(R3 + '/fp_files.jsonl')]
TG = load('modsec')[0]
def joint(S):
    J = []
    for x in FPF:
        if S not in x['sets'] or not x['n_get'] > 0: continue
        k = (x['repo'], x['path']); t = TG.get(k)
        if not t or t.get('status') not in OK_STATUS or not t.get('locs'): continue
        ls = [l['loss'] for l in t['locs'] if 'loss' in l and l['c'] in ('GET', 'POST', 'NAMES')]
        if not ls: continue
        J.append(dict(fp=x['fp_red'], loss=max(ls), pool=x['n_keys_in_pool'], nkeys=x['n_keys'], nr=x['n_rules_ids'], nrk=x['n_rules_known'], repo=k[0]))
    return J
def strata(nr): return '1' if nr <= 1 else '2–4' if nr <= 4 else '5–9' if nr <= 9 else '10–29' if nr <= 29 else '30 以上'
SO = ['1', '2–4', '5–9', '10–29', '30 以上']
w(f'### 3.1 損失 ≥5% のファイルのうち FP 削減 <0.1pp のもの ({TODAY}。集合 = ARGS・ARGS_GET の除外を持ち、場所別の損失が測れたファイル。「鍵がプールに出る」= fp_files.jsonl の n_keys_in_pool ≥ 1。損失 = 場所最大の loss_rule (ARGS 系の場所)。コード: r3_fp_tradeoff.py:142・170-189 と同じ定義)', '')
rows = []; jr = {}
for S in ('P0', 'P1'):
    J = joint(S); jr[S] = J
    for lab, sub in (('全体 (従来の定義)', J), ('鍵がプールに出るファイルだけ', [j for j in J if j['pool'] > 0]), ('鍵つき除外を持つが鍵がプールに出ないファイル', [j for j in J if j['pool'] == 0 and j['nkeys'] > 0]), ('鍵つき除外がないファイル (T_COLL など、n_keys=0)', [j for j in J if j['nkeys'] == 0])):
        big = [j for j in sub if j['loss'] >= .05]; bad = [j for j in big if j['fp'] < .001]
        rows.append([S, lab, len(sub), len(big), len(bad), P(len(bad)/len(big)) if big else '-', sum(1 for j in sub if j['loss'] < .05 and j['fp'] >= .001)])
table(['集合', '部分集合', 'ファイル数', '損失 ≥5%', 'うち FP 削減 <0.1pp', '割合 (分母 = 損失 ≥5%)', '損失 <5% で FP 削減 ≥0.1pp'], rows)
w('2〜4 行目は重ならず、合わせて 1 行目 (全体) になる。順位相関は規則 ID を数える Spearman (同順位は平均順位。r3_fp_tradeoff.py:177 の既存の値は同順位に連番を振るので 0.01 ほど違う)。', '')
w(f'### 3.2 損失と FP 削減の順位相関 ({TODAY}。Spearman。規則の数の層 = fp_files.jsonl の n_rules_ids (除外される規則 ID の数)。層内が 5 ファイル未満、または片方が定数の層は「-」)', '')
rows = []
for S in ('P0', 'P1'):
    J = jr[S]
    for lab, sub in (('全体', J), ('鍵がプールに出るファイルだけ', [j for j in J if j['pool'] > 0])):
        rows.append([S, lab, 'すべて', len(sub), f'{spearman([j["fp"] for j in sub], [j["loss"] for j in sub]):.2f}'])
        tot = 0; num = 0.0
        for s_ in SO:
            ss = [j for j in sub if strata(j['nr']) == s_]
            r_ = spearman([j['fp'] for j in ss], [j['loss'] for j in ss]) if len(ss) >= 5 else float('nan')
            rows.append([S, lab, f'規則数 {s_}', len(ss), f'{r_:.2f}' if r_ == r_ else '-'])
            if r_ == r_: tot += len(ss); num += len(ss) * r_
        rows.append([S, lab, '層の重み付き平均 (層内 5 以上かつ定義できる層)', tot, f'{num/tot:.2f}' if tot else '-'])
table(['集合', '部分集合', '層', 'ファイル数', 'Spearman'], rows)
w('読み方: 全体の相関が高いのは、規則を多く削るファイルほど損失も FP 削減も大きくなる (規則の数が両方を動かす) ためである可能性がある。層ごとの値が全体より小さければ、その分は規則の数の効果である。', '')

# ================= 4. =================
w('## 4. 再現の情報と母集団の点検', '')
w(f'### 4.1 再現の情報 ({TODAY}。コード: scripts/collect.py、scripts/fetch.py、data/query_log.jsonl、data/hits/*.done の更新日)', '')
src = open(HERE + '/collect.py').read()
Q = dict(re.findall(r"^\s*'(\w+)':\s*'(.*?)',?\s*$", src, re.M))
Qrows = []
qlog = [json.loads(l) for l in open(D + '/query_log.jsonl')]
def leaves(qid):
    L = [x for x in qlog if x['qid'] == qid and 'total' in x]
    out = []
    for i, x in enumerate(L):
        nxt = L[i + 1] if i + 1 < len(L) else None
        split = x['total'] > 1000 and x['hi'] is not None and x['hi'] > x['lo'] and nxt and nxt['lo'] == x['lo']
        if not split and x['total'] > 0: out.append((x['lo'], x['hi'], x['total']))
    return L, out
for qid, qs_ in Q.items():
    L, lv = leaves(qid)
    d = os.path.getmtime(D + f'/hits/{qid}.jsonl.done'); import datetime
    Qrows.append([qid, '`' + qs_ + '`', len(L), len(lv), sum(1 for x in qlog if x['qid'] == qid and x.get('saturated')), datetime.date.fromtimestamp(d).isoformat()])
table(['qid', 'クエリの文字列 (gh api search/code の q=。範囲指定 size:LO..HI を後ろに足す)', '検索の呼び出し数', 'ヒットを取った範囲数', '飽和した範囲', '完了日 (.done の更新日)'], Qrows)
w('- API: `gh api -X GET search/code -f q=<クエリ> size:<LO>..<HI> -f per_page=100 -f page=<n>` (collect.py:22-34)。1 呼び出しごとに 6.5 秒待つ。レート制限 (403・429) は 65 秒待って最大 8 回再試行、422 は件数 0 として扱う。',
  '- 範囲分割: 最初の範囲は size:0..1000000 (バイト)。ヒット数が 1,000 を超えると中点 (lo+hi)//2 で二分し、各範囲が 1,000 以下になるまで繰り返す (collect.py:37-47)。上限なしの範囲は 200000・2000000 で区切る。1,000 を超えたまま割れない範囲は saturated として記録する (collect.py:54)。',
  '- 取得: ヒットの (リポジトリ, パス, blob sha) のうち sha が一意なものを `gh api repos/<repo>/git/blobs/<sha>` で取得 (fetch.py:17-22)。メタ (fork・archived・owner・default_branch) は `gh api repos/<repo>` (fetch.py:26-30)。code search の既定で、フォークと default branch 以外は含まれない。', '')
dd = {datetime.date.fromtimestamp(os.path.getmtime(D + f'/hits/{q}.jsonl.done')).isoformat() for q in Q}
w(f'- 収集日: 検索の完了日は {", ".join(sorted(dd))} (.done ファイルの更新日。query_log.jsonl 自体は呼び出しごとの時刻を持たない)。blob と repos.json の更新日も同じ日付 (data/repos.json の更新日: {datetime.date.fromtimestamp(os.path.getmtime(D + "/repos.json")).isoformat()})。', '')
bounds = collections.defaultdict(list)
for qid in Q:
    L, lv = leaves(qid)
    if len(lv) > 1: bounds[qid] = lv
w(f'#### 範囲分割の境界 ({TODAY}。クエリごとの、実際にヒットを取った範囲 (バイト)。(lo, hi, 範囲内の total_count))', '')
for qid, lv in bounds.items(): w(f'- {qid} ({len(lv)} 範囲): ' + ', '.join(f'({a}, {b if b is not None else "∞"}, {c})' for a, b, c in lv))
w('', '範囲分割なしで 1 範囲 (size:0..1000000 のまま) で足りたクエリ: ' + ', '.join(q for q in Q if q not in bounds) + '。', '')
# 4.2 P1
w(f'### 4.2 P1 の作り方の段ごとの件数 ({TODAY}。集合 = pop_r2.jsonl。コード: scripts/pop_r2.py:14-26、results/r1_check.md、results/r1_population.md)', '')
p0 = [x for x in POP if 'P0' in x['sets']]; p1 = [x for x in POP if 'P1' in x['sets']]
dropped = [x for x in p0 if 'P1' not in x['sets']]; resc = [x for x in p1 if 'P0' not in x['sets']]
table(['段', 'ファイル数', 'リポジトリ数', '出どころ'], [
    ['P0 (R1 の最終母集団)', len(p0), len({x['repo'] for x in p0}), 'results/r1_population.md の S5・S6'],
    ['− P0 から除く: 除外ディレクティブ行がすべて公式 12 版の行集合にある', len(dropped), len({x['repo'] for x in dropped}), 'pop_r2.py:14-16 (ne>0 and oe==0)。r1_check.md の 140 (10.1%) と一致'],
    ['= P0 ∩ P1', len(p0) - len(dropped), len({x['repo'] for x in p0 if 'P1' in x['sets']}), ''],
    ['+ P1 に足す: S4a (本体・ベンダ配下) で除かれたもののうち、公式行集合への被覆率 <0.5 で非公式の除外行を持つ (P0 と同じハッシュは足さない)', len(resc), len({x['repo'] for x in resc}), 'pop_r2.py:18-26。S4a の元は 632 ファイル (r1_check.md)'],
    ['P1 (感度集合)', len(p1), len({x['repo'] for x in p1}), ''],
    ['参考: P1 にだけあるリポジトリ (P0 のリポジトリと重ならない)', '-', len({x['repo'] for x in resc} - {x['repo'] for x in p0}), ''],
])
w('r1_check.md の S4a の内訳 (632 ファイル): 公式にない除外行を持つ 365、すべて非公式 297、被覆率 <0.5 は 219。pop_r2.py の追加条件 (公式オーナー除外・同ハッシュ除外) を通ったものが上の足した数。段ごとの途中の件数 (オーナー除外・ハッシュ重複で落ちた数) は既存の出力に残っていない (pop_r2.py は最終の 1 行を出すだけ)。', '')
stt = collections.Counter((S, LSD[(x['repo'], x['path'])]['status']) for x in POP for S in x['sets'])
table(['集合', '母集団', 'ファイル数', 'no_records', 'unloadable', 'after_drop', 'asis'], [[S, 'P0' if S == 'P0' else 'P1', sum(1 for x in POP if S in x['sets']), stt[(S, 'no_records')], stt[(S, 'unloadable')], stt[(S, 'after_drop')], stt[(S, 'asis')]] for S in ('P0', 'P1')])
# 4.3 R_UNMATCHED
w(f'### 4.3 R_UNMATCHED: 名指した id・タグ・msg のうち CRS 4.18.0 で解決できる割合の層ごとの ≥5% の割合 ({TODAY}。単位 = 選択子のレコード (IR のレコード: remove_*、ctl_remove_*、ut_*、ctl_target_*。1 レコード = 1 つの id 指定 (範囲・複数 id を含む) または 1 つのタグ・msg の正規表現)。解決 = 4.18.0 の規則に 1 つ以上展開できる (n_rules > 0)。ファイル単位の層 = 解決できたレコードの割合。損失 = 変種 t の loss_rule、ファイル = loss.jsonl で読めたもの)', '')
SEL = ('remove_id', 'remove_tag', 'remove_msg', 'ctl_remove_id', 'ctl_remove_tag', 'ctl_remove_msg', 'ut_id', 'ut_tag', 'ut_msg', 'ctl_target_id', 'ctl_target_tag', 'ctl_target_msg')
def sel_share(r):
    rs = [x for x in r['recs'] if x['kind'] in SEL]
    return (sum(1 for x in rs if x['n_rules'] > 0) / len(rs), len(rs)) if rs else (None, 0)
def lay(s): return '解決 100%' if s == 1 else '解決 50% 以上 100% 未満' if s >= .5 else '解決 0% 超 50% 未満' if s > 0 else '解決 0% (すべて未解決)'
LAYS = ['解決 100%', '解決 50% 以上 100% 未満', '解決 0% 超 50% 未満', '解決 0% (すべて未解決)']
for S in ('P0', 'P1'):
    keys = [k for k in LSD if S in LSD[k]['sets'] and okf(LSD[k])]
    byl = collections.defaultdict(list); nosel = []
    for k in keys:
        s, n = sel_share(IRD[k])
        if s is None: nosel.append(k)
        else: byl[lay(s)].append(k)
    rows = []
    for l_ in LAYS:
        ks = byl.get(l_, [])
        if not ks: rows.append([l_, 0, '-', '-', '-']); continue
        ls_ = [LSD[k]['t']['loss'] for k in ks]
        rows.append([l_, len(ks), sum(1 for x in ls_ if x >= .05), P(np.mean([x >= .05 for x in ls_])), f'{100*np.median(ls_):.2f}%'])
    if nosel:
        ls_ = [LSD[k]['t']['loss'] for k in nosel]; rows.append(['選択子のレコードなし (ENGINE だけなど)', len(nosel), sum(1 for x in ls_ if x >= .05), P(np.mean([x >= .05 for x in ls_])), f'{100*np.median(ls_):.2f}%'])
    ls_all = [LSD[k]['t']['loss'] for k in keys]; rows.append(['計', len(keys), sum(1 for x in ls_all if x >= .05), P(np.mean([x >= .05 for x in ls_all])), f'{100*np.median(ls_all):.2f}%'])
    w(f'#### 4.3.{1 if S=="P0" else 2} {S} (集合 = {S} で t が読めたファイル {len(keys)}、分母 = 層ごとのファイル数)', '')
    table(['層', 'ファイル数', '損失 ≥5%', '割合', '損失の中央値'], rows)
# record-level and file-level shares
rows = []
for S, den in (('P0', None), ('P1', None)):
    rs = [(x, r) for r in IR if S in r['sets'] for x in r['recs'] if x['kind'] in SEL]
    files = [r for r in IR if S in r['sets'] and any(x['kind'] in SEL for x in r['recs'])]
    allf = [r for r in IR if S in r['sets'] and r['recs']]
    for kg, kinds in (('id 指定 (remove_id・ctl_remove_id・ut_id・ctl_target_id)', ('remove_id', 'ctl_remove_id', 'ut_id', 'ctl_target_id')), ('タグ指定', ('remove_tag', 'ctl_remove_tag', 'ut_tag', 'ctl_target_tag')), ('msg 指定', ('remove_msg', 'ctl_remove_msg', 'ut_msg', 'ctl_target_msg'))):
        sub = [x for x, r in rs if x['kind'] in kinds]
        rows.append([S, kg, len(sub), sum(1 for x in sub if x['n_rules'] == 0), P(np.mean([x['n_rules'] == 0 for x in sub])) if sub else '-'])
    rows.append([S, '(ファイル単位) R_UNMATCHED を 1 つ以上持つファイル / 除外レコードが 1 つ以上あるファイル', len(allf), sum(1 for r in allf if 'R_UNMATCHED' in r['labels']), P(np.mean(['R_UNMATCHED' in r['labels'] for r in allf]))])
table(['集合', '単位', '分母', '未解決 (n_rules = 0)', '割合'], rows)

# ================= 5. =================
w('## 5. 展開で予測した削除規則の集合と、実行で発火しなくなった規則の集合の一致', '')
w(f'### 5.1 出せる範囲 ({TODAY})', '',
  '- 要求ごとの発火集合 (ファイルの構成での) は出力に残っていないため、「実行で発火しなくなった規則の集合」そのものは取り出せない (1.4 と同じ理由)。集合の一致は検証できない。',
  '- 出せるのは件数での一致である。予測損失 = D のうち期待規則が、展開で予測した削除規則の集合 R(f) に入る要求の割合 (r3_lib.py:69-79 の rm_ids と同じ。タグ・msg は展開後の id)。実測損失 = 同じファイルを ModSecurity で流して失った要求の数 / |D| (loss.jsonl の t、r2_loss.py:81-85)。ファイルの除外が「削除」だけ (remove_*・ctl_remove_*。対象除外・ENGINE・ua を持たない) で、原文のまま読めた (asis) ものに限る。一致しなければ、予測が外れた (削除した規則が実行で別の規則に影響した・実行で別の規則が欠けた) ことの印である。', '')
DEL = ('remove_id', 'remove_tag', 'remove_msg', 'ctl_remove_id', 'ctl_remove_tag', 'ctl_remove_msg')
def predcount(r):
    R_ = rm_ids(r); return sum(1 for e in EXPD if e & R_)
for S in ('P0', 'P1'):
    rows = []
    cand = [k for k in LSD if S in LSD[k]['sets'] and LSD[k]['status'] == 'asis' and okf(LSD[k]) and IRD[k]['recs'] and all(x['kind'] in DEL for x in IRD[k]['recs'])]
    for lab, sub in (('すべて', cand), ('id 指定だけ', [k for k in cand if all('tag' not in x['kind'] and 'msg' not in x['kind'] for x in IRD[k]['recs'])]),
                     ('タグ・msg 指定を含む', [k for k in cand if any('tag' in x['kind'] or 'msg' in x['kind'] for x in IRD[k]['recs'])]),
                     ('R_UNMATCHED を含む', [k for k in cand if 'R_UNMATCHED' in IRD[k]['labels']])):
        eq = lt = gt = 0; dsum = []
        for k in sub:
            pr = predcount(IRD[k]); me = LSD[k]['t']['lost']
            if pr == me: eq += 1
            elif me < pr: lt += 1
            else: gt += 1
            dsum.append(me - pr)
        rows.append([lab, len(sub), eq, P(eq/len(sub)) if sub else '-', lt, gt, f'{min(dsum)}〜{max(dsum)}' if dsum else '-'])
    w(f'#### 5.2.{1 if S=="P0" else 2} {S} ({TODAY}。集合 = {S} で原文のまま読め (asis)、削除レコードだけを持つファイル {len(cand)}。分母 = 各行のファイル数。D = {len(DSET)} 要求。単位 = 失った要求の数)', '')
    table(['部分集合', 'ファイル数', '予測 = 実測', '割合', '実測 < 予測', '実測 > 予測', '実測 − 予測の範囲 (要求数)'], rows)
for S in ('P0', 'P1'):
    cand = [k for k in LSD if S in LSD[k]['sets'] and LSD[k]['status'] == 'asis' and okf(LSD[k]) and IRD[k]['recs'] and all(x['kind'] in DEL for x in IRD[k]['recs'])]
    gt = [k for k in cand if LSD[k]['t']['lost'] > predcount(IRD[k])]; dv = collections.Counter(LSD[k]['t']['lost'] - predcount(IRD[k]) for k in cand if LSD[k]['t']['lost'] != predcount(IRD[k]))
    fl = lambda ks, f: sum(1 for k in ks if any(f(i) for i in rm_ids(IRD[k])))
    w(f'#### 5.3.{1 if S=="P0" else 2} {S}: 予測と実測がずれたファイルの内訳 ({TODAY}。集合 = 5.2 の {S} のうち予測 ≠ 実測のファイル {sum(dv.values())}。分母 = 同数。原因の分析ではなく、ずれた要求数と、削除した規則 ID の位置による分類)', '')
    table(['実測 − 予測 (要求数)', 'ファイル数'], [[a, b] for a, b in sorted(dv.items())])
    ne = [k for k in cand if LSD[k]['t']['lost'] != predcount(IRD[k])]
    table(['分類', '予測 ≠ 実測のファイル', '予測 = 実測のファイル'], [
        ['削除した ID に 920000 未満 (初期化・900 番台) を含む', fl(ne, lambda i: i < 920000), fl([k for k in cand if k not in set(ne)], lambda i: i < 920000)],
        ['削除した ID に末尾 3 桁 011〜018 (パラノイアレベルの分岐用に並ぶ ID) を含む', fl(ne, lambda i: 10 < i % 1000 < 19), fl([k for k in cand if k not in set(ne)], lambda i: 10 < i % 1000 < 19)],
        ['削除した ID に 949・959 番台を含む', fl(ne, lambda i: 949000 <= i < 950000 or 959000 <= i < 960000), fl([k for k in cand if k not in set(ne)], lambda i: 949000 <= i < 950000 or 959000 <= i < 960000)],
    ])
mx = max((x['n_rules'] for r in IR for x in r['recs']), default=0)
w(f'注: ir.jsonl の ids は先頭 700 件で切ってある (ir.py:112)。レコードの n_rules の最大は {mx} で、切り捨ての影響はない (最大 ≤700 のとき)。', '')

open(os.path.join(RES, 'r4_measure.md'), 'w').write('\n'.join(OUT) + '\n')
print(len(OUT), 'lines')
