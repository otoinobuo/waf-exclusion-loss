#!/bin/bash
# R3 S1〜S3 の実測を通しで回す。段ごとに ModSecurity と Coraza を並走 (各 3 ワーカー)。
# 段の失敗は終了コードで拾う。再実行は済みをスキップ (再開可)。
cd "$(dirname "$0")"
STAGES=${STAGES:-"base tgt all"}
ENGINES=${ENGINES:-"modsec coraza"}
rc=0
for stage in $STAGES; do
  pids=()
  for e in $ENGINES; do
    python3 r3_run.py $stage --engine $e -w 3 >> ../data/r3/log.$stage.$e 2>&1 &
    pids+=($!)
  done
  for p in "${pids[@]}"; do wait $p || { echo STAGE_FAIL $stage pid=$p; rc=1; }; done
  echo STAGE_DONE $stage
done
[ $rc = 0 ] && echo R3_ALL_OK || echo R3_ALL_FAILED
exit $rc
