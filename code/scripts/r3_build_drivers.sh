#!/bin/bash
# R3: 介入 (遮断) の有無も出すドライバをビルドする。出力 data/engine/{modsecr_i,corazar_i}。
# 依存 (ModSecurity v3.0.17・Go) は TOOLS (既定 $HOME/tools) に入れたものを使う。
set -e
T=${TOOLS:-$HOME/tools}; S=$T/sysroot; R="$(cd "$(dirname "$0")/.." && pwd)"; cd $R
export PATH=$T/go/bin:$PATH GOFLAGS=-mod=mod GOPATH=$T/gopath GOTOOLCHAIN=local
mkdir -p data/engine
(cd drivers/corazar_i && go build -o $R/data/engine/corazar_i . )
g++ -std=c++17 -O2 -I$T/ms3/include drivers/modsecr_i/main.cc -o data/engine/modsecr_i -L$T/ms3/lib -lmodsecurity \
  -L$S/usr/lib/aarch64-linux-gnu -Wl,-rpath,$T/ms3/lib -Wl,-rpath,$S/usr/lib/aarch64-linux-gnu
echo BUILD_OK
