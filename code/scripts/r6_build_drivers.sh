#!/bin/bash
# R6 段 0 (docs/plan.md R6 §8): Linux x86_64 で ModSecurity のドライバ 2 本を組む。
# libmodsecurity 3.0.17 は $TOOLS/ms3 (別の手順で組んだもの) を読むだけで使い、組み直さない。
# リンクの指定は その手順のビルドと同じ。出力 data/engine/linux/{modsecr,modsecr_i}。版と sha256 と ldd を data/r6/build.txt に書く。
set -euo pipefail
T=${TOOLS:-$HOME/tools}; S=$T/sysroot; A=x86_64-linux-gnu
R="$(cd "$(dirname "$0")/.." && pwd)"; cd "$R"
RP="-Wl,--disable-new-dtags -Wl,-rpath,$S/usr/lib/$A -Wl,-rpath,$S/lib/$A -Wl,-rpath-link,$S/usr/lib/$A -Wl,-rpath-link,$S/lib/$A"
mkdir -p data/engine/linux data/r6
for d in modsecr:release/code/drivers/modsecr/main.cc modsecr_i:drivers/modsecr_i/main.cc; do
  n=${d%%:*}; src=${d#*:}
  nice -n 15 g++ -std=c++17 -O2 -I$T/ms3/include "$src" -o data/engine/linux/$n -L$T/ms3/lib -lmodsecurity -L$S/usr/lib/$A -Wl,-rpath,$T/ms3/lib $RP
done
h() { sha256sum "$1" | cut -c1-64; }
libs() { ldd "$1" | awk '/=>/{print $1}' | grep -E 'modsec|pcre|xml2|yajl|icu|lua|maxmind|curl|lmdb|fuzzy' | tr '\n' ' '; }
{
  echo "date=$(date -Is)"; echo "host=$(hostname) $(uname -m)"; echo "git=$(cat .exp_sha 2>/dev/null || echo none)"
  echo "gxx=$(g++ --version | head -1)"
  echo "modsecurity_header=$(grep -E 'define MODSECURITY_(MAJOR|MINOR|PATCHLEVEL) ' $T/ms3/include/modsecurity/modsecurity.h | awk '{gsub(/"/,"",$3); printf "%s.", $3}' | sed 's/\.$//')"
  echo "ms_tgz_sha256=$( [ -f $T/src/ms.tgz ] && h $T/src/ms.tgz || echo none)"
  echo "lib_sha256=$(h $T/ms3/lib/libmodsecurity.so.3.0.17)"
  echo "pcre=$(grep -A1 '+ PCRE ' $T/src/configure.log 2>/dev/null | tail -1 | sed 's/^ *//')"
  for n in modsecr modsecr_i; do echo "${n}_sha256=$(h data/engine/linux/$n)"; echo "ldd_${n}=$(libs data/engine/linux/$n)"; done
  echo "src_modsecr_sha256=$(h release/code/drivers/modsecr/main.cc)"; echo "src_modsecr_i_sha256=$(h drivers/modsecr_i/main.cc)"
} > data/r6/build.txt
cat data/r6/build.txt
echo BUILD_OK
