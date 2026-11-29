#!/bin/bash
# R6 段 2〜4 (docs/plan.md R6 §8): PL1 → PL2 → PL4 (同じビルドでの測り直し) の順に、as-is → 全文構成。exp_run.py run から起動する。
# 並列は 8。段を始めるときに load1 が 8 を超えていたら 4。どこかで止まったら (r6_run.py の終了コードが 0 でない) そこで終わる。
# 同じコマンドで起動し直すと、済みの行を飛ばして続きから測る。止めるときは data/r6/STOP を置く (走っているファイルを終えて止まる)。
cd "$(dirname "$0")"
for p in ${PLS:-1 2 4}; do
  for st in asis all; do
    W=8; l=$(cut -d' ' -f1 /proc/loadavg)
    awk -v l="$l" 'BEGIN{exit !(l > 8)}' && W=4
    echo "$(date -Is) START pl$p $st W=$W load1=$l"
    python3 r6_run.py $st --pl $p --list ../data/r6/lists/$st.txt -w $W; rc=$?
    echo "$(date -Is) END pl$p $st rc=$rc"
    [ $rc = 0 ] || { echo "$(date -Is) R6_STOPPED pl$p $st rc=$rc"; exit $rc; }
  done
done
echo "$(date -Is) R6_ALL_OK"
