#!/bin/bash
# R3 基準 (詳細モード: 発火 id×変数、ARGS、遮断の有無)。
# DetectionOnly 実行 (base_pl4.conf) = 発火集合の真値、SecRuleEngine On 実行 (base_on.conf) = 遮断 (介入) の真値。
# On では 911100 等の早期遮断で 949110 が記録されないため、2 本で測る。
set -e
cd "$(dirname "$0")/../data/engine"
sed 's/^SecRuleEngine .*/SecRuleEngine On/' base_pl4.conf > base_on.conf
mkdir -p ../r3
for e in modsec coraza; do
  b=modsecr_i; [ $e = coraza ] && b=corazar_i
  nice -n 15 ./$b base_on.conf -v < ../r2/tests.tsv > ../r3/base.$e.tsv 2> ../r3/base.$e.err
  nice -n 15 ./$b base_pl4.conf -v < ../r2/tests.tsv > ../r3/base_det.$e.tsv 2> ../r3/base_det.$e.err
done
wc -l ../r3/base*.tsv; echo BASE_OK
