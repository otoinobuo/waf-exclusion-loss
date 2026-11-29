#!/usr/bin/env python3.10
"""R3 S2: チェック器 L3 の精度・再現率 -> results/r3_linter_l3.md (ModSecurity の真値)。S1/全文構成の実測が未了なら results/r3_linter_l3_draft.md。
定義は docs/plan.md R3 S2 (判定基準は測る前に固定)。入力は IR と回帰テストの表だけ (ファイル単位に WAF を走らせない)。"""
import sys
from r3_lib import *
T, A, complete = load('modsec')[0], None, None
tg, al, complete = load('modsec')
TR = truth('modsec')
head = ['# R3 チェック器 L3 の精度・再現率 (自動生成: scripts/r3_linter_l3.py。定義は docs/plan.md R3 S2、判定基準は測る前に固定)\n']
if not complete:
    head = [f'**暫定・実測途中 (tgt.modsec {len(tg)}/{N_TGT_EXPECT}、all.modsec {len(al)}/{N_ALL_EXPECT} ファイル。確定版ではない)**\n'] + head
head += ['真値: 検知損失 G_det = max(全文構成の loss_rule (t)、場所最大 loss_rule)、遮断損失 G_blk = max(全文構成の遮断損失、場所最大 loss_block)。L1 = 型フラグ、L2 = 予測損失 (ファイル単位、COLL は全コレクション)、L3 = ENGINE (Off・bodyoff は検知・遮断とも危険、DetectionOnly は遮断だけ危険) + 削除の予測損失と場所別 (種類 c ごと) の予測損失の最大。評価は読み込めたファイルのみ。区間はリポジトリ単位のクラスタ bootstrap。\n']
body = evaluate(TR)
pair = ['## 検知側と遮断側の並べ比較 (正解 = ≥5%、主。上の表と同じ値)', '', '| 集合 | チェック器 | 検知 精度 | 検知 再現率 | 遮断 精度 | 遮断 再現率 | 検知 FN | 遮断 FN |', '|---|---|---|---|---|---|---|---|']
for S in ('P0', 'P1'):
    keys = [k for k in TR if S in IRD[k]['sets']]; rp = [k[0] for k in keys]; P = {k: preds(IRD[k], 0.05) for k in keys}
    for nm in P[keys[0]]:
        cell = []; fns = []
        for j, ti in enumerate(('det', 'blk')):
            G = [TR[k][ti] >= .05 for k in keys]; fl = [P[k][nm][j] for k in keys]
            tp = [int(f and g) for f, g in zip(fl, G)]; fp = [int(f and not g) for f, g in zip(fl, G)]; fn = [int((not f) and g) for f, g in zip(fl, G)]
            if sum(tp) + sum(fp) == 0 or sum(tp) + sum(fn) == 0: cell += ['-', '-']
            else:
                p = boot_ratio(rp, tp, [a + b for a, b in zip(tp, fp)]); r = boot_ratio(rp, tp, [a + b for a, b in zip(tp, fn)])
                cell += [f'{pct(p[0])} [{pct(p[1])}–{pct(p[2])}]', f'{pct(r[0])} [{pct(r[1])}–{pct(r[2])}]']
            fns.append(sum(fn))
        pair.append(f'| {S} | {nm} | ' + ' | '.join(cell) + f' | {fns[0]} | {fns[1]} |')
lim = ['', '## 限界 (2026-10-05 追記)', '', '- L3 の予測と真値 (G_det・G_blk) は同じ基準集合 D (ModSecurity 基準で期待規則が発火する回帰テスト) と同じ期待規則を共有する。L3 は D と期待規則の表から損失を数え、真値は同じ D のペイロードを実際に流して数えるので、精度・再現率は半ば構成上の値であり、D の外 (野生の実攻撃、回帰テストに無い規則の組み合わせ) への一般化は測っていない。',
       '- 遮断側の再現率は検知側より低い (上の並べ比較表。FN 列は、チェック器が危険と判定せず真値が ≥5% のファイル数)。原因の分析はしていない。']
body = body + [''] + pair + lim
out = RES + ('/r3_linter_l3.md' if complete else '/r3_linter_l3_draft.md')
open(out, 'w').write('\n'.join(head + body) + '\n'); print('\n'.join(head + body)); print('->', out)
