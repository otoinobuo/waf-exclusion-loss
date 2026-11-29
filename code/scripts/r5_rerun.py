#!/usr/bin/env python3
"""R5: R3 で Coraza v3.0.4 の実行が失敗したファイルだけを、指定のドライバで r3_run.py と同じ手順で流し直す。
  python3 r5_rerun.py tgt|all --bin <data/engine からの相対パス> --label <名前> [-w N] [--limit K]
対象 = data/r3/old_runfail/<段>.coraza.jsonl のキー (= R3 の data/r3/<段>.coraza.jsonl で n_crash > 0 のファイル。tgt 96・all 54)。
構成の組み立て・要求・基準集合 (locbase.coraza・base_det.coraza・base.coraza) は R3 と同じものを r3_run.py から使う。
出力 data/r5/<段>.<label>.jsonl (r3_run.py と同じ行の形に driver 欄を足す。repo・path は data/ の中だけに置く)。
標準出力には件数と状態だけを出す (repo・path・設定・要求の中身は出さない)。標準ライブラリのみ。nice 15 は r3_run.py が付ける。"""
import os, sys, json, argparse, time
from concurrent.futures import ThreadPoolExecutor
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
import r3_run as R
from r3_common import D, R3, ENG
R5 = D + '/r5'

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('stage', choices=['tgt', 'all']); ap.add_argument('--bin', required=True); ap.add_argument('--label', required=True)
    ap.add_argument('-w', type=int, default=3); ap.add_argument('--limit', type=int, default=0)
    a = ap.parse_args()
    if not os.path.exists(os.path.join(ENG, a.bin)): sys.exit('no driver: ' + a.bin)
    os.makedirs(R5, exist_ok=True)
    keys = [(r['repo'], r['path']) for r in map(json.loads, open(R3 + f'/old_runfail/{a.stage}.coraza.jsonl'))]
    if a.limit: keys = keys[:a.limit]
    ks = set(keys); irs = {}
    for l in open(D + '/ir.jsonl'):
        x = json.loads(l); k = (x['repo'], x['path'])
        if k in ks: irs[k] = x
    eng = 'coraza_' + a.label          # 一時ファイル名 (r3_run.py の tag) を版ごとに分けるため、エンジン名に label を付ける
    R.BIN[eng] = './' + a.bin
    outp = R5 + f'/{a.stage}.{a.label}.jsonl'; done = set()
    if os.path.exists(outp): done = {(r['repo'], r['path']) for r in map(json.loads, open(outp))}
    todo = [k for k in keys if k not in done]
    if a.stage == 'tgt':
        LB = {(r['c'], r['key']): r for r in map(json.loads, open(R3 + '/locbase.coraza.jsonl'))}
        args = [(eng, irs[k], LB) for k in todo]; fn = R.safe(R.do_tgt)
    else:
        Dset, DBset = R.engine_base('coraza'); print('|D|', len(Dset), '|DB|', len(DBset), flush=True)
        args = [(eng, irs[k], Dset, DBset) for k in todo]; fn = R.safe(R.do_all)
    print('stage', a.stage, 'label', a.label, 'bin', a.bin, 'targets', len(keys), 'todo', len(todo), flush=True)
    t0 = time.time()
    with open(outp, 'a') as f, ThreadPoolExecutor(a.w) as ex:
        for n, r in enumerate(ex.map(fn, args)):
            r['driver'] = a.label
            f.write(json.dumps(r) + '\n'); f.flush()
            print(n, r.get('status'), 'n_crash', r.get('n_crash'), '%.0fs' % (time.time() - t0), flush=True)
    print('DONE', a.stage, a.label, flush=True)

if __name__ == '__main__':
    main()
