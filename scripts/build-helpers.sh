#!/usr/bin/env bash
# 重新生成内存执行助手。
#
# assets/ 下的两个 exe 是 go:embed 的目标，缺了它们主程序编译不过。
# 平时不用跑这个脚本，除非你改了 internal/memexec 或 cmd/helper。
set -euo pipefail

cd "$(dirname "$0")/.."
root="$(pwd)"
out="$root/internal/deliver/assets"

mkdir -p "$out"

echo "编译 32 位助手 ..."
GOARCH=386 GOOS=windows go build -trimpath -ldflags "-s -w" -o "$out/helper32.exe" ./cmd/helper

echo "编译 64 位助手 ..."
GOARCH=amd64 GOOS=windows go build -trimpath -ldflags "-s -w" -o "$out/helper64.exe" ./cmd/helper

ls -la "$out"
echo "完成。"
