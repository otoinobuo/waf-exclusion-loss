#!/bin/bash
# R5: Coraza ドライバを Docker (golang:1.26-alpine) でビルドする。CGO なしの静的バイナリを linux/arm64 と darwin/arm64 に出す。
#   scripts/r5_build_drivers.sh latest                 drivers/corazar_i_latest (go.mod は v3.8.1、commit 済みのまま) -> data/engine/{linux,darwin}/corazar_i_latest
#   scripts/r5_build_drivers.sh plain <版 or commit>    drivers/corazar_i の写しの go.mod だけを <版> に上げる   -> data/engine/{linux,darwin}/corazar_i_<版>
# いまの R3 のドライバ (drivers/corazar_i・data/engine/corazar_i、v3.0.4) は書き換えない。写しは $C/src/ に置く。
# 解決した版とバイナリの sha256 を data/engine/r5_builds.tsv に 1 行ずつ足す。モジュールとビルドのキャッシュは $C (環境変数 CACHE、既定 $HOME/.cache/coraza-go)。
set -euo pipefail
export PATH=/opt/homebrew/bin:$PATH
R="$(cd "$(dirname "$0")/.." && pwd)"; C=${CACHE:-$HOME/.cache/coraza-go}; IMG=golang:1.26-alpine
mkdir -p $C/mod $C/build $C/src $R/data/engine/linux $R/data/engine/darwin
kind=$1; ver=${2:-}
case $kind in
  latest) src=$R/drivers/corazar_i_latest; name=corazar_i_latest; dir=$src ;;
  plain)  src=$R/drivers/corazar_i;        name=corazar_i_$ver;       dir=$C/src/plain_$ver ;;
  *) echo "usage: $0 latest | plain <ver>"; exit 1 ;;
esac
if [ "$kind" != latest ]; then rm -rf "$dir"; mkdir -p "$dir"; cp "$src"/main.go "$src"/go.mod "$src"/go.sum "$dir"/; fi
# docker は stdin を読むので </dev/null (ssh で流すときに残りの行が消えないように)
docker run --rm -v "$R":/w -v "$C":/c -v $C/mod:/go/pkg/mod -v $C/build:/root/.cache/go-build -e GOTOOLCHAIN=local -e GOFLAGS=-mod=mod -e CGO_ENABLED=0 \
  -e KIND="$kind" -e VER="$ver" -e NAME="$name" -e DIR="${dir/#$R//w}" -e DIRC="${dir/#$C//c}" $IMG sh -euc '
    d=$DIR; [ -d "$d" ] || d=$DIRC; cd "$d"
    if [ "$KIND" != latest ]; then go get github.com/corazawaf/coraza/v3@$VER 1>&2; go mod tidy 1>&2; fi
    res=$(go list -m -f "{{.Version}}" github.com/corazawaf/coraza/v3)
    for os in linux darwin; do GOOS=$os GOARCH=arm64 go build -trimpath -o /w/data/engine/$os/$NAME .; done
    echo "$NAME $res $(go version | cut -d" " -f3)"
  ' </dev/null | while read -r n res gov; do
    for os in linux darwin; do
      printf "%s\t%s\t%s\t%s\t%s\t%s\n" "$(date +%Y-%m-%dT%H:%M:%S%z)" "$n" "$res" "$gov" "$os/arm64" "$(shasum -a 256 $R/data/engine/$os/$n | cut -c1-16)" >> $R/data/engine/r5_builds.tsv
    done
    echo "BUILD_OK $n coraza=$res $gov"
  done
