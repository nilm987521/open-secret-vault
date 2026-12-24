#!/bin/sh
# 安裝 osv：下載 GitHub Release 的執行檔，核對 SHA256SUMS 後放進 $OSV_INSTALL_DIR（預設 ~/.local/bin）。
# 用法：install.sh [版本，例如 v0.1.0；預設最新版]
# 注意：SHA256SUMS 與執行檔來自同一處，只能擋下損毀與下載不完整，擋不下發布者被入侵。
# 要驗證來源請用 `gh attestation verify <檔案> --repo nilm987521/open-secret-vault`。
set -eu
REPO=nilm987521/open-secret-vault
dir=${OSV_INSTALL_DIR:-$HOME/.local/bin}
version=${1:-latest}
base=${OSV_INSTALL_BASE_URL:-}   # 測試用：指向放著發布檔案的目錄（file:// 或 https://）

case "$(uname -s)" in Linux) ;; *) echo "osv currently supports Linux only (found $(uname -s))" >&2; exit 1 ;; esac
case "$(uname -m)" in
  x86_64|amd64) arch=x86_64 ;;
  aarch64|arm64) arch=aarch64 ;;
  *) echo "unsupported CPU: $(uname -m)" >&2; exit 1 ;;
esac

if [ -z "$base" ]; then
  if [ "$version" = latest ]; then
    version=$(curl -fsSL "https://api.github.com/repos/$REPO/releases/latest" | sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' | head -1)
    [ -n "$version" ] || { echo "cannot find the latest release" >&2; exit 1; }
  fi
  base="https://github.com/$REPO/releases/download/$version"
fi
[ "$version" != latest ] || { echo "give a version when OSV_INSTALL_BASE_URL is set" >&2; exit 1; }

file="osv-$version-linux-$arch.tar.gz"
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
echo "downloading $file"
curl -fsSL "$base/$file" -o "$tmp/$file"
curl -fsSL "$base/SHA256SUMS" -o "$tmp/SHA256SUMS"
want=$(awk -v f="$file" '$2 == f {print $1}' "$tmp/SHA256SUMS")
[ -n "$want" ] || { echo "$file is not listed in SHA256SUMS" >&2; exit 1; }
got=$(sha256sum "$tmp/$file" | awk '{print $1}')
[ "$want" = "$got" ] || { echo "checksum mismatch for $file" >&2; exit 1; }

tar -xzf "$tmp/$file" -C "$tmp"
mkdir -p "$dir"
install -m 755 "$tmp/osv-$version-linux-$arch/osv" "$dir/osv"
echo "installed $dir/osv ($("$dir/osv" --version))"
case ":$PATH:" in *":$dir:"*) ;; *) echo "note: $dir is not on your PATH" ;; esac
