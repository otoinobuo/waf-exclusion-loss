#!/usr/bin/env python3
"""results/r2_linter.md を生成 (集計のみ)。判定基準は docs/plan.md R2 §4 に固定。"""
import collections, json
from r2_common import *
import r2_loss as RL
ir = {(r['repo'], r['path']): r for r in load_ir()}
LS = [json.loads(l) for l in open(D + '/loss.jsonl')]
def pct(x): return f'{100*x:.1f}%'
FLAG1 = {'R_WIDE', 'R_TAG_WIDE', 'R_BLOCKEVAL', 'ENGINE', 'T_COLL'}
EXP = [set(RL.meta[i]['expect']) for i in RL.DSET]
def l1(r): return bool(r['labels'] & FLAG1)
def l2pred(r):
    R_ = set()
    for x in r['recs']:
        if x['kind'].startswith(('remove', 'ctl_remove')): R_ |= set(x.get('ids', []))
        elif x.get('target') and x['target']['kind'] == 'COLL': R_ |= set(x.get('ids', []))
    return sum(1 for e in EXP if e & R_) / len(EXP)
L = ['# R2 静的チェック器 v1 の精度・再現率 (自動生成: scripts/r2_linter.py。判定基準は docs/plan.md R2 §4 に測る前に固定)\n',
     '入力は IR のみ (ファイル単位に WAF を走らせない)。L1 = 型フラグ (R_WIDE, R_TAG_WIDE, R_BLOCKEVAL, ENGINE, T_COLL のいずれか)。L2 = 予測損失 (CRS 基準の表: 各回帰テストの期待規則が、除外で削られる規則集合に入る割合) ≥ 5%。正解 = 実行で測った損失 (t) が閾値以上。区間はリポジトリ単位のクラスタ bootstrap。\n']
for S in ('P0', 'P1'):
    ld = [x for x in LS if S in x['sets'] and x['status'] in ('asis', 'after_drop') and x.get('t') and x.get('w')]
    nun = sum(1 for x in LS if S in x['sets'] and x['status'] == 'unloadable')
    for x in ld: x['r'] = ir[(x['repo'], x['path'])]
    L += [f'## {S} (評価 {len(ld)} ファイル。読み込めず評価から除いた {nun})', '']
    rp = [x['repo'] for x in ld]
    for name, truth in (('損失(t) ≥ 5% (主)', lambda x: x['t']['loss'] >= .05), ('損失(t) ≥ 1%', lambda x: x['t']['loss'] >= .01), ('損失(t) ≥ 20%', lambda x: x['t']['loss'] >= .2), ('loss_block(t) ≥ 50%', lambda x: x['t']['loss_block'] >= .5), ('損失(w) ≥ 5%', lambda x: x['w']['loss'] >= .05)):
        G = [truth(x) for x in ld]
        L += [f'### {S}: 正解 = {name} (正解率 {pct(np.mean(G))}, {sum(G)} ファイル)', '', '| チェック器 | 危険判定 | TP | FP | FN | 精度 [区間] | 再現率 [区間] |', '|---|---|---|---|---|---|---|']
        for nm, fl in (('L1', [l1(x['r']) for x in ld]), ('L2', [l2pred(x['r']) >= .05 for x in ld]), ('L1 or L2', [l1(x['r']) or l2pred(x['r']) >= .05 for x in ld]), ('L1 and L2', [l1(x['r']) and l2pred(x['r']) >= .05 for x in ld])):
            tp = [int(f and g) for f, g in zip(fl, G)]; fp = [int(f and not g) for f, g in zip(fl, G)]; fn = [int((not f) and g) for f, g in zip(fl, G)]
            p = boot_ratio(rp, tp, [a + b for a, b in zip(tp, fp)]); r = boot_ratio(rp, tp, [a + b for a, b in zip(tp, fn)])
            L.append(f'| {nm} | {sum(fl)} | {sum(tp)} | {sum(fp)} | {sum(fn)} | {pct(p[0])} [{pct(p[1])}–{pct(p[2])}] | {pct(r[0])} [{pct(r[1])}–{pct(r[2])}] |')
        L.append('')
    G = [x['t']['loss'] >= .05 for x in ld]
    L += [f'### {S}: 型フラグ単独の精度・再現率 (正解 = 損失(t) ≥ 5%)', '', '| 型 | 判定数 | 精度 [区間] | 再現率 [区間] |', '|---|---|---|---|']
    for lab in sorted(FLAG1) + ['R_ID', 'R_TAG_HUGE', 'T_KEY', 'T_KEYRE', 'T_AUTH', 'G_BROAD', 'R_UNMATCHED']:
        fl = [lab in x['r']['labels'] for x in ld]; tp = [int(f and g) for f, g in zip(fl, G)]
        if not any(fl): L.append(f'| {lab} | 0 | - | - |'); continue
        p = boot_ratio(rp, tp, [int(f) for f in fl]); r = boot_ratio(rp, tp, [int(g) for g in G])
        L.append(f'| {lab} | {sum(fl)} | {pct(p[0])} [{pct(p[1])}–{pct(p[2])}] | {pct(r[0])} [{pct(r[1])}–{pct(r[2])}] |')
    L.append('')
open(R + '/r2_linter.md', 'w').write('\n'.join(L) + '\n'); print('\n'.join(L))
