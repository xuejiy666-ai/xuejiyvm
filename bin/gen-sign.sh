#!/usr/bin/env bash
# 生成一把专属签名密钥（首次部署跑一次），并写回 config.php
# 用法: bash bin/gen-sign.sh [别名] [密码]
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"

ALIAS="${1:-vmp}"
PASS="${2:-$(head -c 18 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 24)}"
KS="$HERE/sign.jks"

if [ -f "$KS" ]; then
  echo "已存在 $KS，未覆盖。要重建请先手动删除。" >&2
  exit 1
fi

keytool -genkeypair -v \
  -keystore "$KS" -storetype JKS \
  -alias "$ALIAS" -keyalg RSA -keysize 2048 -validity 10950 \
  -storepass "$PASS" -keypass "$PASS" \
  -dname "CN=xuejiyvm, OU=release, O=local, L=local, ST=local, C=CN" >/dev/null

chmod 600 "$KS"
sed -i.bak -e "s#^\$SIGN_ALIAS.*#\$SIGN_ALIAS    = '$ALIAS';#" \
           -e "s#^\$SIGN_PASS.*#\$SIGN_PASS     = '$PASS';#" "$ROOT/config.php" 2>/dev/null || \
  sed -i '' -e "s#^\$SIGN_ALIAS.*#\$SIGN_ALIAS    = '$ALIAS';#" \
            -e "s#^\$SIGN_PASS.*#\$SIGN_PASS     = '$PASS';#" "$ROOT/config.php"
rm -f "$ROOT/config.php.bak"

echo "已生成: $KS"
echo "  别名: $ALIAS"
echo "  密码: $PASS   （已写入 config.php，请一并备份）"
echo
echo "提醒：这把 key 决定产物证书。想让「处理前后证书一致」，请换成原包自己的 key。"
