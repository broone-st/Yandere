#!/usr/bin/env bash
# 病娇 自检脚本
# 验证目标：加解密零损坏、边界分块、错误口令、篡改、截断、恢复码
# 用法: bash scripts/selftest.sh

set -u
cd "$(dirname "$0")/.." || exit 1

YD=${YD:-./dist/yd.exe}
[ -x "$YD" ] || YD=./yd.exe
T=_t
export YD_PASSWORD="selftest-pass-123"

PASS=0
FAIL=0

ok()   { printf '  \033[32mPASS\033[0m  %s\n' "$1"; PASS=$((PASS+1)); }
fail() { printf '  \033[31mFAIL\033[0m  %s\n' "$1"; FAIL=$((FAIL+1)); }

sha() { sha256sum "$1" | cut -d' ' -f1; }
fsize() { wc -c < "$1" | tr -d ' \n'; }

mkdir -p "$T"
rm -rf "$T"
mkdir -p "$T"

echo ""
echo "=== 1. 分块边界往返测试 ==="
for spec in "empty:0" "tiny:1" "small:1000" "chunk_minus1:1048575" "chunk_exact:1048576" \
            "chunk_plus1:1048577" "two_chunks:2097152" "odd:3567891"; do
  name="${spec%%:*}"
  size="${spec##*:}"

  head -c "$size" /dev/urandom > "$T/$name.bin"
  if ! $YD pack "$T/$name.bin" "$T/$name.yd" --note "selftest" >/dev/null 2>&1; then
    fail "$name pack 失败"; continue
  fi
  if ! $YD open "$T/$name.yd" "$T/$name.out" >/dev/null 2>&1; then
    fail "$name open 失败"; continue
  fi
  if [ "$(sha "$T/$name.bin")" = "$(sha "$T/$name.out")" ]; then
    ok "$name ($size 字节) 往返一致"
  else
    fail "$name ($size 字节) 内容不一致"
  fi
done

echo ""
echo "=== 2. 大文件流式测试 ==="
BIG=$((200*1024*1024))
head -c $BIG /dev/urandom > "$T/big.bin"
t0=$(date +%s)
if $YD pack "$T/big.bin" "$T/big.yd" >/dev/null 2>&1 && $YD open "$T/big.yd" "$T/big.out" >/dev/null 2>&1; then
  t1=$(date +%s)
  if [ "$(sha "$T/big.bin")" = "$(sha "$T/big.out")" ]; then
    ok "200 MiB 往返一致 (加密+解密 共 $((t1-t0)) 秒)"
  else
    fail "200 MiB 内容不一致"
  fi
else
  fail "200 MiB 加解密失败"
fi

echo ""
echo "=== 3. 错误口令必须失败且不留残文件 ==="
rm -f "$T/small.out"
YD_PASSWORD="wrong-password" $YD open "$T/small.yd" "$T/small.out" >/dev/null 2>&1
rc=$?
if [ $rc -ne 0 ] && [ ! -f "$T/small.out" ]; then
  ok "错误口令被拒绝，未生成输出文件"
else
  fail "错误口令未被正确拒绝 (rc=$rc)"
fi

echo ""
echo "=== 4. 篡改任意一字节必须被发现 ==="
cp "$T/small.yd" "$T/tamper.yd"
size=$(fsize "$T/tamper.yd")
pos=$((size / 2))
printf '\x00' | dd of="$T/tamper.yd" bs=1 seek=$pos count=1 conv=notrunc 2>/dev/null
if $YD open "$T/tamper.yd" "$T/tamper.out" >/dev/null 2>&1; then
  fail "篡改后仍能解开（严重问题）"
else
  ok "篡改被 AEAD 认证拦截"
fi
rm -f "$T/tamper.out"

echo ""
echo "=== 5. 截断必须被发现 ==="
sz=$(fsize "$T/two_chunks.yd")
head -c $((sz - 100)) "$T/two_chunks.yd" > "$T/trunc.yd"
if $YD open "$T/trunc.yd" "$T/trunc.out" >/dev/null 2>&1; then
  fail "截断后仍能解开（严重问题）"
else
  ok "截断被检测到"
fi
rm -f "$T/trunc.out"

echo ""
echo "=== 6. 恢复码必须能解开 ==="
CODE=$($YD pack "$T/small.bin" "$T/rec.yd" --force 2>/dev/null | grep -E '^      [A-Z2-7]{4}' | head -1 | sed 's/^ *//')
if [ -n "$CODE" ]; then
  echo "  恢复码: $CODE"
  if echo "$CODE" | $YD open --recovery "$T/rec.yd" "$T/rec.out" >/dev/null 2>&1; then
    if [ "$(sha "$T/small.bin")" = "$(sha "$T/rec.out")" ]; then
      ok "恢复码解出的内容与原文一致"
    else
      fail "恢复码解出的内容不一致"
    fi
  else
    fail "恢复码无法解开"
  fi
else
  fail "未能从输出中提取恢复码"
fi

echo ""
echo "=== 7. 状态查询 ==="
if $YD status "$T/small.yd" >/dev/null 2>&1 && $YD status "$T/small.yd" --meta >/dev/null 2>&1; then
  ok "status 明文模式与 --meta 模式均可用"
else
  fail "status 查询失败"
fi

echo ""
echo "=== 8. 容器内不得残留明文或备注 ==="
printf 'SECRETMARKER12345 confidential payload body\n' > "$T/leak.bin"
$YD pack "$T/leak.bin" "$T/leak.yd" --note "NOTEMARKER67890" --force >/dev/null 2>&1
if grep -qa "SECRETMARKER12345" "$T/leak.yd"; then
  fail "容器内出现明文内容"
else
  ok "明文内容未出现在容器中"
fi
if grep -qa "NOTEMARKER67890" "$T/leak.yd"; then
  fail "容器内出现明文备注"
else
  ok "备注已加密，未出现在容器中"
fi

echo ""
echo "=== 9. 心跳签名链路 ==="
HB="$T/hb"
mkdir -p "$HB"
$YD keygen --out "$HB/k1" --force >/dev/null 2>&1
$YD keygen --out "$HB/k2" --force >/dev/null 2>&1
cp templates/heartbeat.json "$HB/hb.json"

$YD sign "$HB/hb.json" --key "$HB/k1" --days 16 >/dev/null 2>&1
if $YD probe "$HB/hb.json" --key "$HB/k1" >/dev/null 2>&1; then
  ok "正常心跳文件验签通过，判定可用"
else
  fail "正常心跳文件未通过"
fi

if $YD probe "$HB/hb.json" --key "$HB/k2" >/dev/null 2>&1; then
  fail "换一把私钥竟然也验过了（严重问题）"
else
  ok "错的公钥被拒绝"
fi

sed -i 's/"seq": *[0-9]*/"seq": 999/' "$HB/hb.json"
if $YD probe "$HB/hb.json" --key "$HB/k1" >/dev/null 2>&1; then
  fail "篡改后仍验签通过（严重问题）"
else
  ok "篡改 seq 后验签失败"
fi

$YD sign "$HB/hb.json" --key "$HB/k1" --days 0 >/dev/null 2>&1
if $YD probe "$HB/hb.json" --key "$HB/k1" 2>/dev/null | grep -q "已过期"; then
  ok "--days 0 被判为已过期"
else
  fail "过期未生效"
fi

$YD sign "$HB/hb.json" --key "$HB/k1" --days 16 --state dead >/dev/null 2>&1
if $YD probe "$HB/hb.json" --key "$HB/k1" 2>/dev/null | grep -q "已撤销"; then
  ok "--state dead 被判为已撤销"
else
  fail "撤销未生效"
fi

echo ""
echo "=== 9b. 永不过期模式 ==="
$YD sign "$HB/hb.json" --key "$T/hb/k1" --forever >/dev/null 2>&1
if $YD probe "$HB/hb.json" --key "$T/hb/k1" 2>/dev/null | grep -q "无限期"; then
  ok "--forever 签发后剩余有效为无限期"
else
  fail "--forever 未生效"
fi
if grep -q '"until": "never"' "$HB/hb.json"; then
  ok "until 字段写入 never"
else
  fail "until 字段不正确"
fi

echo ""
echo "=== 10. seq 单调递增 ==="
$YD sign "$HB/hb.json" --key "$HB/k1" >/dev/null 2>&1
s1=$(grep -o '"seq": *[0-9]*' "$HB/hb.json" | grep -o '[0-9]*')
$YD sign "$HB/hb.json" --key "$HB/k1" >/dev/null 2>&1
s2=$(grep -o '"seq": *[0-9]*' "$HB/hb.json" | grep -o '[0-9]*')
if [ "$s2" -gt "$s1" ]; then
  ok "seq 自动递增 ($s1 -> $s2)"
else
  fail "seq 未递增 ($s1 -> $s2)"
fi

echo ""
echo "=== 11. 心跳绑定与失效拦截 ==="
BD="$T/bind"
mkdir -p "$BD"
cp templates/heartbeat.json "$BD/hb.json"
$YD sign "$BD/hb.json" --key "$T/hb/k1" --days 16 >/dev/null 2>&1
printf 'bound payload secret\n' > "$BD/data.txt"
$YD pack "$BD/data.txt" "$BD/data.yd" --heartbeat "$BD/hb.json" --pub "$T/hb/k1.pub" --note bind >/dev/null 2>&1
if [ ! -f "$BD/data.yd" ]; then
  fail "绑定心跳的容器创建失败"
else
  ok "心跳绑定容器创建成功"
fi

if $YD open "$BD/data.yd" "$BD/o1.txt" >/dev/null 2>&1 && [ -f "$BD/o1.txt" ]; then
  ok "心跳存活时可正常解密"
else
  fail "心跳存活时解密失败"
fi

$YD sign "$BD/hb.json" --key "$T/hb/k1" --state dead >/dev/null 2>&1
rm -f "$BD/o2.txt"
$YD open "$BD/data.yd" "$BD/o2.txt" >/dev/null 2>&1
if [ $? -ne 0 ] && [ ! -f "$BD/o2.txt" ]; then
  ok "state=dead 时拒绝解密，且不留输出文件"
else
  fail "state=dead 时竟然解出了内容（严重问题）"
fi

$YD sign "$BD/hb.json" --key "$T/hb/k1" --days 0 >/dev/null 2>&1
rm -f "$BD/o3.txt"
$YD open "$BD/data.yd" "$BD/o3.txt" >/dev/null 2>&1
if [ $? -ne 0 ] && [ ! -f "$BD/o3.txt" ]; then
  ok "心跳过期时拒绝解密"
else
  fail "心跳过期时仍能解密（严重问题）"
fi

$YD sign "$BD/hb.json" --key "$T/hb/k1" --days 16 >/dev/null 2>&1
mv "$BD/hb.json" "$BD/hb.bak"
if $YD open "$BD/data.yd" "$BD/o4.txt" >/dev/null 2>&1 && [ -f "$BD/o4.txt" ]; then
  ok "心跳源不可达时回退到本地凭证"
else
  fail "本地凭证回退失效"
fi

rm -f "$BD/data.yd.hbc" "$BD/o5.txt"
$YD open "$BD/data.yd" "$BD/o5.txt" >/dev/null 2>&1
if [ $? -ne 0 ] && [ ! -f "$BD/o5.txt" ]; then
  ok "无源且无凭证时拒绝解密"
else
  fail "无源无凭证仍能解密（严重问题）"
fi

mv "$BD/hb.bak" "$BD/hb.json"

echo ""
echo "==================================="
printf '  通过 %d 项，失败 %d 项\n' "$PASS" "$FAIL"
echo "==================================="

rm -rf "$T"
[ "$FAIL" -eq 0 ]
