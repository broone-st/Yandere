#!/usr/bin/env bash
# 构建发布用的二进制。
#
# 和普通 `go build` 的区别：先在临时目录里把中文提示串编码掉，再编译。
# 这样发出去的 exe 里搜不到「交付包损坏」这类可被搜索引擎命中的句子，
# 但仓库里的源码保持可读。
#
# 用法：bash scripts/build-release.sh [输出名]
set -euo pipefail

cd "$(dirname "$0")/.."
root="$(pwd)"
out="${1:-yd.exe}"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

echo "复制源码到临时目录 ..."
cp -r "$root"/. "$tmp"/
rm -rf "$tmp/build" "$tmp/dist" "$tmp/_"* 2>/dev/null || true
rm -f "$tmp/yd.exe" "$tmp/$out" 2>/dev/null || true

echo "抹掉中文提示串 ..."
python "$tmp/scripts/obfuscate.py" "$tmp"

# 默认不内嵌助手（省 3.1 MB）。要用 --memexec 才设 WITHHELPER=1。
TAGS=""
if [ "${WITHHELPER:-0}" = "1" ]; then
  echo "重编助手（也要用抹过的源码，否则它会把中文串带回来）..."
  ( cd "$tmp" && GOARCH=386 GOOS=windows go build -trimpath -ldflags "-s -w" \
      -o internal/deliver/assets/helper32.exe ./cmd/helper )
  ( cd "$tmp" && GOARCH=amd64 GOOS=windows go build -trimpath -ldflags "-s -w" \
      -o internal/deliver/assets/helper64.exe ./cmd/helper )
  TAGS="-tags withhelper"
else
  echo "跳过助手（普通交付用不到，省 3.1 MB）"
fi

echo "编译 ..."
( cd "$tmp" && go build $TAGS -trimpath -ldflags "-s -w" -o "$root/$out" . )

echo "完成: $out"
ls -la "$root/$out"
