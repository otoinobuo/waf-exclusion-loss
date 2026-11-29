#!/usr/bin/env python3
"""R5: 再実行の集計。件数・状態・一致の数だけを markdown で出す (repo・path・設定・要求の中身は出さない)。
  python3 r5_summary.py [label ...]      (既定: v304rerun latest。data/r5/<段>.<label>.jsonl があるものだけ)
読むもの: data/r3/old_runfail/<段>.coraza.jsonl (対象のキー)、data/r3/<段>.coraza.jsonl (R3 の行)、data/r3/locbase.coraza.jsonl
(tgt の遮断側の run-time failure 数を出すため)、data/r5/<段>.<label>.jsonl。"""
import os, sys, json, glob, collections
HERE = os.path.dirname(os.path.abspath(__file__)); D = HERE + '/../data'; R3 = D + '/r3'; R5 = os.environ.get('R5DIR', D + '/r5')
LABELS = sys.argv[1:] or ['v304rerun', 'latest']
OK = ('asis', 'after_drop')
LB = {(r['c'], r['key']): r for r in map(json.loads, open(R3 + '/locbase.coraza.jsonl'))}
def rows(p): return {(r['repo'], r['path']): r for r in map(json.loads, open(p))} if os.path.exists(p) else None
def crash_counts(stage, r):
    """-> (検出側の run-time failure 要求数, 遮断側の run-time failure 要求数, 評価できた要求数)"""
    if r.get('status') not in OK: return 0, 0, 0
    if stage == 'all':
        t = r.get('t', {}); nd, nb = t.get('n_D', 0), t.get('n_DB', 0)
        return 3226 - nd, 3211 - nb, nd + nb      # |D|=3226・|DB|=3211 (base_det/base.coraza から)
    det = on = ev = 0
    for l in r.get('locs', []):
        if 'n_dp_eval' not in l: continue
        lb = LB[(l['c'], l['key'])]
        det += l['n_dp'] - l['n_dp_eval']; on += len(lb['blk']) - l['n_blk']; ev += l['n_dp_eval'] + l['n_blk']
    return det, on, ev
def state(stage, r):
    if r is None: return 'missing'
    st = r.get('status')
    if st in OK:
        d, o, _ = crash_counts(stage, r)
        return 'crash' if (d + o) or r.get('n_crash') else 'ok'
    return st
def sig(stage, r):
    """決定性の比較に使う、要求ごとの結果の要約 (件数だけ)"""
    if r is None or r.get('status') not in OK: return (r or {}).get('status')
    if stage == 'all':
        t = r['t']; return (r['status'], r.get('dropped_n'), t['n_D'], t['n_DB'], t['lost'], t['lost_block'])
    nz = lambda v: -1 if v is None else v      # 評価できない場所 (uncovered) は数が None なので、並べ替えのため -1 にする
    return (r['status'], r.get('dropped_n'), r.get('n_crash'), tuple(sorted((l['c'], l.get('kind', ''), l['key'], nz(l.get('n_dp_eval')), nz(l.get('lost')), nz(l.get('n_blk')), nz(l.get('lost_block'))) for l in r.get('locs', []))))
out = []
for stage in ('tgt', 'all'):
    keys = [(r['repo'], r['path']) for r in map(json.loads, open(R3 + f'/old_runfail/{stage}.coraza.jsonl'))]
    src = [('R3 (v3.0.4、2026-10-05、Go 1.19.13)', rows(R3 + f'/{stage}.coraza.jsonl'))]
    for lab in LABELS:
        rr = rows(R5 + f'/{stage}.{lab}.jsonl')
        if rr is not None: src.append((lab, rr))
    out += [f'### {stage} 段 (R3 で 実行が失敗したファイル {len(keys)} 件)', '',
            '| 実行 | 済み | ok | crash | unloadable | timeout | その他 | うち after_drop | 実行が失敗した要求 (検出側) | 実行が失敗した要求 (遮断側) | 評価できた要求 |', '|---|---|---|---|---|---|---|---|---|---|---|']
    for name, rr in src:
        sts = collections.Counter(state(stage, rr.get(k)) for k in keys)
        cd = co = ev = 0; ad = 0
        for k in keys:
            r = rr.get(k)
            if r is None: continue
            d, o, e = crash_counts(stage, r); cd += d; co += o; ev += e; ad += r.get('status') == 'after_drop'
        other = sum(n for s, n in sts.items() if s not in ('ok', 'crash', 'unloadable', 'timeout', 'missing'))
        out.append(f'| {name} | {len(keys) - sts.get("missing", 0)} | {sts.get("ok", 0)} | {sts.get("crash", 0)} | {sts.get("unloadable", 0)} | {sts.get("timeout", 0)} | {other} | {ad} | {cd:,} | {co:,} | {ev:,} |')
    out.append('')
    base = src[0][1]
    for name, rr in src[1:]:
        done = [k for k in keys if k in rr]
        same = sum(1 for k in done if sig(stage, rr[k]) == sig(stage, base[k]))
        same_st = sum(1 for k in done if state(stage, rr[k]) == state(stage, base[k]))
        same_cr = sum(1 for k in done if crash_counts(stage, rr[k])[:2] == crash_counts(stage, base[k])[:2])
        trans = collections.Counter((state(stage, base[k]), state(stage, rr[k])) for k in done)
        out.append(f'- {name} 対 R3: 済み {len(done)} 件。状態が同じ {same_st}、実行が失敗した要求の数 (検出側・遮断側) が同じ {same_cr}、'
                   f'場所ごとの評価数・損失の数まで同じ {same}。状態の移り変わり (R3 → {name}): ' + ', '.join(f'{a}→{b} {n}' for (a, b), n in sorted(trans.items())))
        if stage == 'tgt' or stage == 'all':
            dd = collections.Counter((base[k].get('dropped_n'), rr[k].get('dropped_n')) for k in done if base[k].get('dropped_n') != rr[k].get('dropped_n'))
            if dd: out.append(f'  - 読み込みで除いた文の数が R3 と違うファイル: ' + ', '.join(f'{a}→{b} が {n} 件' for (a, b), n in dd.items()))
    out.append('')
print('\n'.join(out))
