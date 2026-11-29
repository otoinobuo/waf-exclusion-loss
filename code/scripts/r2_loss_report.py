#!/usr/bin/env python3
"""results/r2_loss.md を生成 (集計のみ)。"""
import collections, json
from r2_common import *
ir = {(r['repo'], r['path']): r for r in load_ir()}
LS = [json.loads(l) for l in open(D + '/loss.jsonl')]
for x in LS: x['labels'] = ir[(x['repo'], x['path'])]['labels']
def pct(x): return f'{100*x:.1f}%'
MAIN = ['R_ID', 'R_WIDE', 'R_TAG_NARROW', 'R_TAG_WIDE', 'R_BLOCKEVAL', 'T_COLL', 'T_KEYRE', 'T_KEY', 'ENGINE']
def qs(v):
    a = np.array(v); return [np.percentile(a, q) for q in (0, 50, 75, 90, 100)]
L = ['# R2 実行で測った検知の損失 (自動生成: scripts/r2_loss_report.py。測り方は docs/plan.md R2 §3 に固定)\n',
     '検査器 ModSecurity v3 (libmodsecurity 3.0.17) + CRS v4.18.0、基準 = 検出 PL4、入力 = CRS 公式回帰テスト REQUEST-9* の全 3,967 要求。損失 loss = 基準で期待規則が発火する正例 (|D| = 2,261) のうち、除外の構成で期待規則が発火しなくなる割合。loss_block = 基準で 949110 が発火する正例 (3,249) のうち、949110 が発火しなくなる割合。',
     '変種 t = 条件付き ctl を条件なしで適用した損失 (主指標)、変種 w = 原文のまま。静的ディレクティブのみのファイルでは w = t。鍵指定の狭い対象除外は、回帰テストの入力にその引数名が出ない限り損失 0 になる (下限)。\n']
for S in ('P0', 'P1'):
    sub = [x for x in LS if S in x['sets'] and x['status'] != 'no_records']
    st = collections.Counter(x['status'] for x in sub)
    L += [f'## {S}', '', f'### 読み込み (除外レコードを抽出できた {len(sub)} ファイル)', '',
          '| 区分 | ファイル数 | 割合 |', '|---|---|---|'] + [f'| {k} | {st[k]} | {pct(st[k]/len(sub))} |' for k in ('asis', 'after_drop', 'unloadable')]
    dr = collections.Counter(); fr = collections.Counter()
    for x in sub:
        for k, v in x.get('dropped', {}).items(): dr[k] += v; fr[k] += 1
    L += ['', '除いた文 (読み込みエラー) の理由別 (文数 / 影響ファイル数): ' + ('、'.join(f'{k} {dr[k]} / {fr[k]}' for k in dr) or 'なし') + '。', '']
    ld = [x for x in sub if x['status'] in ('asis', 'after_drop') and x.get('t') and x.get('w')]
    fail = [x for x in sub if x['status'] in ('asis', 'after_drop') and not x.get('t') and x.get('w')]
    L += [f'損失を測れたファイル: {len(ld)} (検査器の実行失敗 {len(fail)})。', '']
    for nm, key in (('loss (t) 主指標', 't'), ('loss (w) 原文のまま', 'w')):
        v = [x[key]['loss'] for x in ld]; q = qs(v)
        L.append(f'- {nm}: 最小 {pct(q[0])} / 中央値 {pct(q[1])} / 75% {pct(q[2])} / 90% {pct(q[3])} / 最大 {pct(q[4])}。損失 ≥1%: {pct(np.mean([a>=.01 for a in v]))}、≥5%: {pct(np.mean([a>=.05 for a in v]))}、≥20%: {pct(np.mean([a>=.2 for a in v]))}、ちょうど 0: {pct(np.mean([a==0 for a in v]))}。')
    vb = [x['t']['loss_block'] for x in ld]
    L.append(f'- loss_block (t): 中央値 {pct(np.median(vb))}、≥50%: {pct(np.mean([a>=.5 for a in vb]))}、ちょうど 0: {pct(np.mean([a==0 for a in vb]))}。')
    for g in ('asis', 'after_drop'):
        v = [x['t']['loss'] for x in ld if x['status'] == g]
        if v: L.append(f'- 区分 {g} のみ: {len(v)} ファイル、loss (t) 中央値 {pct(np.median(v))}、≥5% {pct(np.mean([a>=.05 for a in v]))}。')
    L += ['', f'### {S}: 型ごとの損失 (t) の分布', '', '型は重なるため「その型を持つ全ファイル」と「主要型のうちその型だけを持つファイル (only)」を併記。中央値の区間はリポジトリ単位のクラスタ bootstrap。', '',
          '| 型 | 範囲 | n | 最小 | 中央値 [区間] | 75% | 90% | 最大 | ≥5% | ≥20% | loss_block≥50% |', '|---|---|---|---|---|---|---|---|---|---|---|']
    for lab in MAIN + ['T_AUTH', 'R_TAG_HUGE', 'G_BROAD', 'R_UNMATCHED']:
        for scope in ('全体', 'only'):
            if scope == 'only' and lab not in MAIN: continue
            xs = [x for x in ld if lab in x['labels'] and (scope == '全体' or (x['labels'] & set(MAIN)) == {lab})]
            if len(xs) < 3: L.append(f'| {lab} | {scope} | {len(xs)} | - | - | - | - | - | - | - | - |'); continue
            v = [x['t']['loss'] for x in xs]; q = qs(v); m, lo, hi = boot_stat([x['repo'] for x in xs], v, np.median)
            L.append(f'| {lab} | {scope} | {len(xs)} | {pct(q[0])} | {pct(m)} [{pct(lo)}–{pct(hi)}] | {pct(q[2])} | {pct(q[3])} | {pct(q[4])} | {pct(np.mean([a>=.05 for a in v]))} | {pct(np.mean([a>=.2 for a in v]))} | {pct(np.mean([x["t"]["loss_block"]>=.5 for x in xs]))} |')
    # 型の対比較: クラスタ bootstrap で中央値差
    L += ['', f'### {S}: 型の対比較 (中央値の差、リポジトリ単位のクラスタ bootstrap 95% 区間。only 集合)', '', '| 比較 | n_a | n_b | 中央値 a | 中央値 b | 差 a−b [区間] | 区間が 0 を含まない |', '|---|---|---|---|---|---|---|']
    rng = np.random.default_rng(17)
    for a, b in (('T_COLL', 'T_KEY'), ('R_WIDE', 'R_ID'), ('R_TAG_WIDE', 'R_ID'), ('ENGINE', 'R_ID'), ('R_BLOCKEVAL', 'R_ID')):
        A = [x for x in ld if (x['labels'] & set(MAIN)) == {a}]; B_ = [x for x in ld if (x['labels'] & set(MAIN)) == {b}]
        if len(A) < 3 or len(B_) < 3: L.append(f'| {a} − {b} | {len(A)} | {len(B_)} | - | - | - | - |'); continue
        repos = sorted({x['repo'] for x in A + B_}); ga = collections.defaultdict(list); gb = collections.defaultdict(list)
        for x in A: ga[x['repo']].append(x['t']['loss'])
        for x in B_: gb[x['repo']].append(x['t']['loss'])
        diffs = []
        for _ in range(2000):
            rs = [repos[i] for i in rng.integers(0, len(repos), len(repos))]
            va = [v for r in rs for v in ga[r]]; vb_ = [v for r in rs for v in gb[r]]
            if va and vb_: diffs.append(np.median(va) - np.median(vb_))
        ma = np.median([x['t']['loss'] for x in A]); mb = np.median([x['t']['loss'] for x in B_]); lo, hi = np.percentile(diffs, [2.5, 97.5])
        L.append(f'| {a} − {b} | {len(A)} | {len(B_)} | {pct(ma)} | {pct(mb)} | {pct(ma-mb)} [{pct(lo)}–{pct(hi)}] | {"はい" if lo > 0 or hi < 0 else "いいえ"} |')
    fam = collections.Counter()
    for x in ld:
        for f, n in x['t']['fam'].items(): fam[f] += n
    tot = sum(fam.values())
    L += ['', f'### {S}: 失われたテストの規則ファミリ内訳 (全ファイル合計の延べ件数)', '', '| ファミリ | 延べ件数 | 割合 |', '|---|---|---|'] + [f'| {f} | {n} | {pct(n/tot)} |' for f, n in fam.most_common(12)] + ['']
open(R + '/r2_loss.md', 'w').write('\n'.join(L) + '\n'); print('\n'.join(L))
