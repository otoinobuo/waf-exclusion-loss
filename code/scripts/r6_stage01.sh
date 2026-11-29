#!/bin/bash
# R6 段 0 の基準と段 1 の較正の測定 (docs/plan.md R6 §8)。exp_run.py run から起動する。照合は scripts/r6_calcheck.py。
cd "$(dirname "$0")"
for p in 1 2 4; do python3 r6_run.py base --pl $p || { echo "$(date -Is) R6_S01_FAILED base pl$p"; exit 2; }; done
python3 r6_run.py asis --pl 4 --list ../data/r6/lists/cal.txt --out ../data/r6/cal -w 8 || { echo "$(date -Is) R6_S01_FAILED asis"; exit 2; }
python3 r6_run.py all --pl 4 --list ../data/r6/lists/cal.txt --out ../data/r6/cal -w 8 || { echo "$(date -Is) R6_S01_FAILED all"; exit 2; }
echo "$(date -Is) R6_S01_OK"
