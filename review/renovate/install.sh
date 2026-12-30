#!/usr/bin/env bash
set -euo pipefail
version=24.24.0
case "$(uname -m)" in
  x86_64) arch=x64 sum=dde10a3a9dc4b3a942ecd0aef322dd9ed3ad869eebe7988cfba8101efd6ea937 ;;
  aarch64 | arm64) arch=arm64 sum=b6f6681e3560e4d61ffbcd6686e25640624276f4b6b28015647bbeee0fb9a5a8 ;;
  *) echo "no Node.js build pinned for $(uname -m)" >&2; exit 1 ;;
esac
dest="$1"
curl -fsSL --retry 3 -o "$dest.tar.gz" "https://nodejs.org/dist/v$version/node-v$version-linux-$arch.tar.gz"
echo "$sum  $dest.tar.gz" | sha256sum -c --quiet -
mkdir -p "$dest"
tar -xzf "$dest.tar.gz" -C "$dest" --strip-components=1
rm "$dest.tar.gz"
cd "$(dirname "$0")"
PATH="$dest/bin:$PATH" npm ci --ignore-scripts --no-audit --no-fund --loglevel=error
echo "$dest/bin/node"
