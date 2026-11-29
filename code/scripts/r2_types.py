#!/usr/bin/env python3
"""results/r2_types.md を生成 (集計のみ)。"""
import collections, json
from r2_common import *
rows = load_ir(); L = []
def pct(x): return f'{100*x:.1f}%'
L += ['# R2 型の出現率 (自動生成: scripts/r2_types.py。定義は docs/plan.md R2 §1-2 に測る前に固定)\n',
      '区間はリポジトリ単位のクラスタ bootstrap (B=2000, シード 17, 95%)。型は重なる (1 ファイルが複数の型を持つ)。\n']
for S in ('P0', 'P1'):
    sub = [r for r in rows if S in r['sets']]; ok = [r for r in sub if r['recs']]
    zr = collections.Counter(zero_reason(r) for r in sub if not r['recs'])
    L += [f'## {S}: 解析できたファイル', '', f'- 母集団 {len(sub)} ファイル / {len({r["repo"] for r in sub})} リポジトリ。除外レコードを 1 つ以上抽出できた: {len(ok)} ファイル / {len({r["repo"] for r in ok})} リポジトリ (分母)。',
          '- 抽出 0 件 (解析不能) の内訳: ' + '、'.join(f'{k} {v}' for k, v in zr.most_common()) + '。', '']
    L += ['| 型 | ファイル数 | 出現率 (ファイル) | 95% 区間 | リポジトリ数 | 出現率 (リポジトリ) |', '|---|---|---|---|---|---|']
    repos = {r['repo'] for r in ok}
    for lab in LABELS:
        has = [lab in r['labels'] for r in ok]
        if not any(has): L.append(f'| {lab} | 0 | 0.0% | - | 0 | 0.0% |'); continue
        p, lo, hi = boot_ratio([r['repo'] for r in ok], [int(h) for h in has], [1] * len(ok))
        nr = len({r['repo'] for r, h in zip(ok, has) if h})
        L.append(f'| {lab} | {sum(has)} | {pct(p)} | {pct(lo)}–{pct(hi)} | {nr} | {pct(nr/len(repos))} |')
    # ファミリ別
    fam = collections.Counter(); 
    for r in ok:
        fs = set()
        for x in r['recs']:
            if x['kind'] != 'engine' and (x['kind'].startswith(('remove', 'ctl_remove')) or x.get('target')): fs |= set(x.get('fam', []))
        for f in fs: fam[f] += 1
    L += ['', f'### {S}: 規則ファミリ別 (そのファミリの規則を 1 つ以上削る/対象除外するファイルの割合)', '', '| ファミリ | ファイル数 | 割合 |', '|---|---|---|'] + [f'| {f} | {n} | {pct(n/len(ok))} |' for f, n in sorted(fam.items(), key=lambda t: -t[1])[:20]]
    kinds = collections.Counter(x['kind'] for r in ok for x in r['recs']); sc = collections.Counter(x['scope'] for r in ok for x in r['recs'])
    L += ['', f'### {S}: レコード', '', f'- レコード総数 {sum(kinds.values())}。種別: ' + '、'.join(f'{k} {v}' for k, v in kinds.most_common()) + '。',
          '- scope: ' + '、'.join(f'{k} {v} ({pct(v/sum(sc.values()))})' for k, v in sc.most_common()) + '。', '']
    nrec = [len(r['recs']) for r in ok]; L.append(f'- ファイルあたりレコード数: 中央値 {int(np.median(nrec))}、最大 {max(nrec)}。\n')
    # 1ファイルが持つ型の数と、「広い」型を持たないファイルの割合
    wide = {'R_WIDE', 'R_TAG_WIDE', 'R_BLOCKEVAL', 'ENGINE', 'T_COLL'}
    nw = sum(1 for r in ok if not (r['labels'] & wide)); L.append(f'- 広い型 (R_WIDE, R_TAG_WIDE, R_BLOCKEVAL, ENGINE, T_COLL) を 1 つも持たないファイル: {nw} ({pct(nw/len(ok))})。\n')
open(R + '/r2_types.md', 'w').write('\n'.join(L) + '\n'); print('\n'.join(L))
