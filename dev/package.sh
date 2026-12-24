#!/usr/bin/env bash
# 把建置好的 osv 打包成 osv-<版本>-<平台>.tar.gz。用法：package.sh osv <版本> <平台> <執行檔> <輸出目錄>
set -euo pipefail
[ $# -eq 5 ] && [ "$1" = osv ] || { echo "usage: $0 osv <version> <platform> <binary> <outdir>" >&2; exit 2; }
version=$2; platform=$3; bin=$4; out=$5
name="osv-${version}-${platform}"
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/$name" "$out"
install -m 755 "$bin" "$tmp/$name/osv"
cp "$(dirname "$0")/../LICENSE" "$(dirname "$0")/../README.md" "$tmp/$name/"
tar -C "$tmp" -czf "$out/$name.tar.gz" "$name"
echo "$out/$name.tar.gz"
