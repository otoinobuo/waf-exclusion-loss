#!/usr/bin/env python3.10
"""R4: results/r3_coraza.md の「両エンジン一致」と「Coraza の真値での L3」の集合に、Coraza で 実行が失敗したファイル (status=crash) が
入っていないかを確かめ、入っていれば外して出し直す。既存の 1 ファイルごとの出力 (data/r3/*.jsonl) を読む集計だけ。WAF は動かさない。
-> results/r3_coraza_recheck_20261129.md。既存の scripts・results は書き換えない。出力は件数・割合・状態の区分だけ。"""
import sys
from r3_lib import *

t1, a1, _ = load('modsec'); t2, a2, _ = load('coraza')

def both_set(nm, S, fix):
    """r3_report.py s3() の 125〜126 行と同じ集合。fix=True なら Coraza 側が status=crash のファイルを外す。"""
    if nm == 'tgt':
        s_m = {k: tgt_summary(r) for k, r in t1.items() if S in r['sets']}; s_c = {k: tgt_summary(r) for k, r in t2.items() if S in r['sets']}
        ks = [k for k in s_m if s_m[k] and k in s_c and s_c[k]]    # tgt_summary は OK_STATUS 以外 (crash 含む) で None
        return ks, (lambda k: s_m[k]['max']), (lambda k: s_c[k]['max'])
    ks = [k for k in a1 if k in a2 and a1[k].get('t') and a2[k].get('t') and S in a1[k]['sets']]    # r3_report.py 126 行: status を見ていない
    if fix: ks = [k for k in ks if a2[k].get('status') in OK_STATUS]
    return ks, (lambda k: a1[k]['t']['loss']), (lambda k: a2[k]['t']['loss'])

def agree(ks, gm, gc):
    x = np.array([gm(k) for k in ks]); y = np.array([gc(k) for k in ks]); d = y - x
    hi, lo = x >= .05, x < .05; ag = (x >= .05) == (y >= .05)
    return dict(n=len(ks), agree=float(ag.mean()), sp=spearman(x, y), mean=float(100*d.mean()), nhi=int(hi.sum()), ahi=float(ag[hi].mean()), nlo=int(lo.sum()), alo=float(ag[lo].mean()),
                msx=int(hi.sum()), cx=int((y >= .05).sum()))

def l3_eval(keys, T):
    out = {}
    for ti in ('det', 'blk'):
        G = [T[k][ti] >= .05 for k in keys]; fl = [preds(IRD[k], 0.05)['L3'][0 if ti == 'det' else 1] for k in keys]
        tp = sum(f and g for f, g in zip(fl, G)); fp = sum(f and not g for f, g in zip(fl, G)); fn = sum((not f) and g for f, g in zip(fl, G))
        out[ti] = (tp, fp, fn, tp/(tp+fp) if tp+fp else float('nan'), tp/(tp+fn) if tp+fn else float('nan'))
    return out

L = ['# R4 Coraza 一致の集合から 実行が失敗したファイルを外して出し直す (2026-11-29。自動生成: scripts/r3_coraza_recheck.py)', '',
     '既存の 1 ファイルごとの出力 (data/r3/*.jsonl) を読む集計だけ。新しい測定なし。「前」は results/r3_coraza.md と同じ集合、「後」は Coraza で run-time failure (status=crash) したファイルを外した集合。', '']
TR = truth('coraza')
res = {}
for S in ('P0', 'P1'):
    for nm in ('tgt', 'all'):
        kb, gm, gc = both_set(nm, S, False); ka, gm2, gc2 = both_set(nm, S, True)
        dd = a2 if nm == 'all' else t2
        npan = sum(1 for k in kb if dd[k].get('status') == 'crash')
        res[(S, nm)] = (agree(kb, gm, gc), agree(ka, gm2, gc2), npan, len(ka))
L += ['## 1. 集合に 実行が失敗したファイルが入っているか', '', '| 集合 | 構成 | 前の n | うち run-time failure (status=crash) | 後の n | 判定 | 根拠 (scripts/r3_report.py の行) |', '|---|---|---|---|---|---|---|']
for S in ('P0', 'P1'):
    for nm in ('tgt', 'all'):
        b, a, npan, na = res[(S, nm)]
        L.append(f'| {S} | {nm} | {b["n"]} | {npan} | {na} | {"入っていた" if npan else "入っていない"} | ' + ('125 行: tgt_summary が OK_STATUS 以外 (crash 含む) を None にして外す (r3_lib.py 23 行)' if nm == 'tgt' else '126 行: a1・a2 の "t" 項目と sets だけを見ていて status を見ない。load() の tag() は status を crash に書き換えるが、行の "t" は残る (r3_lib.py 16〜19 行)') + ' |')
# L3
L += ['', '### L3 (Coraza の真値) の評価集合', '', '| 集合 | 評価 n | うち all が crash | うち tgt が crash | 判定 | 根拠 |', '|---|---|---|---|---|---|']
for S in ('P0', 'P1'):
    keys = [k for k in TR if S in IRD[k]['sets']]
    ca = sum(1 for k in keys if a2[k].get('status') == 'crash'); ct = sum(1 for k in keys if k in t2 and t2[k].get('status') == 'crash')
    L.append(f'| {S} | {len(keys)} | {ca} | {ct} | {"入っていた" if ca or ct else "入っていない"} | r3_lib.py 48 行 (all が OK_STATUS 以外は除外)・51〜53 行 (対象除外ありで tgt が評価不能なら除外) |')
# comparison tables
L += ['', '## 2. 直す前と直した後の一致 (all は run-time failure を外すと値が動く。tgt は変わらない)', '',
      '| 集合 | 構成 | 版 | n | ≥5% 一致率 | Spearman | 差の平均 (pt) | 層別 Mod≥5% n・一致率 | 層別 Mod<5% n・一致率 | Mod ≥5% | Coraza ≥5% |', '|---|---|---|---|---|---|---|---|---|---|---|']
for S in ('P0', 'P1'):
    for nm in ('tgt', 'all'):
        b, a, _, _ = res[(S, nm)]
        for lab, v in (('前', b), ('後', a)):
            L.append(f'| {S} | {nm} | {lab} | {v["n"]} | {pct(v["agree"])} | {v["sp"]:.3f} | {v["mean"]:.2f} | {v["nhi"]}・{pct(v["ahi"])} | {v["nlo"]}・{pct(v["alo"])} | {v["msx"]} | {v["cx"]} |')
# L3
L += ['', '## 3. Coraza の真値での L3 (主: ≥5%)。集合に run-time failure は入っていないので前後で同じ', '', '| 集合 | n | 正解 | TP | FP | FN | 精度 | 再現率 |', '|---|---|---|---|---|---|---|---|']
for S in ('P0', 'P1'):
    keys = [k for k in TR if S in IRD[k]['sets']]; ev = l3_eval(keys, TR)
    for ti, nmj in (('det', '検知 G_det'), ('blk', '遮断 G_blk')):
        tp, fp, fn, p, r = ev[ti]; L.append(f'| {S} | {len(keys)} | {nmj} ≥5% | {tp} | {fp} | {fn} | {pct(p)} | {pct(r)} |')
# explanation of 949 vs 895
b, a, npan, na = res[('P0', 'all')]
L += ['', '## 4. 949 と 895 の関係', '',
      f'- P0 all の「両方で読めた」{b["n"]} は 126 行の集合で、Coraza が 実行が失敗したファイル {npan} を含む。run-time failure を外した {na} が、偏りの表の「実行が失敗せず Coraza で読めたファイル」(895) に当たる。{b["n"]} = {na} + {npan}。',
      '- 原因は 126 行が `a2[k].get("t")` の有無だけを見ること。実行が失敗したファイルでも Coraza 側の行に全文構成の "t" (実行が失敗しなかった要求だけの損失) は残るため通る。tgt は 125 行で tgt_summary を通るので crash が外れ、184 は run-time failure を含まない。',
      '- 注記の「実行が失敗しなかったファイルだけの値」は、all の一致では誤り。results/r3_coraza.md の全文構成の一致は run-time failure 分を含む値 (上の「前」)、run-time failure を外した値は上の「後」。']
open(RES + '/r3_coraza_recheck_20261129.md', 'w').write('\n'.join(L) + '\n')
print('\n'.join(L))
