#!/usr/bin/env bash
# 魔改nmmp 云端加固 —— 宝塔面板一键装依赖（Java / OLLVM / NDK / 7z）
# 用法: bash install-bt.sh
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ARCH="$(uname -m)"
echo "== 系统架构: $ARCH =="
case "$ARCH" in
  x86_64)  OLLVM_URL="https://github.com/Mandi-Sa/ollvm/releases/download/ollvm-23.1.4/ollvm-23.1.4-linux-amd64_lto+pgo+bolt.7z"
           NDK_ZIP="android-ndk-r27c-linux.zip" ;;
  aarch64) OLLVM_URL="https://github.com/Mandi-Sa/ollvm/releases/download/ollvm-23.1.4/ollvm-23.1.4-linux-arm64_lto+pgo.7z"
           NDK_ZIP="android-ndk-r27c-linux.zip" ;;
  *) echo "不支持的架构: $ARCH"; exit 1 ;;
esac

echo "== 1/5 装 jdk17 / p7zip / unzip =="
if command -v apt-get >/dev/null; then
  apt-get update -y >/dev/null 2>&1
  apt-get install -y openjdk-17-jre-headless p7zip-full unzip curl >/dev/null 2>&1 || \
  apt-get install -y openjdk-17-jre-headless p7zip unzip curl >/dev/null 2>&1
elif command -v dnf >/dev/null; then
  dnf install -y java-17-openjdk-headless p7zip p7zip-plugins unzip curl >/dev/null 2>&1
else
  echo "  未知包管理器，请手动装 java17 / p7zip / unzip"
fi
command -v java >/dev/null && echo "  java: $(java -version 2>&1 | head -1)"
command -v 7z >/dev/null || command -v 7za >/dev/null || echo "  ! 没有 7z，试试 apt install p7zip-full"

echo "== 2/5 下载 OLLVM（约 500MB，慢点正常）=="
if [ ! -x /opt/ollvm23/bin/clang ]; then
  curl -L --retry 3 -o /tmp/ollvm.7z "$OLLVM_URL" || { echo "  下载失败"; exit 1; }
  mkdir -p /opt/ollvm23
  (7z x -y -o/opt/ollvm23 /tmp/ollvm.7z || 7za x -y -o/opt/ollvm23 /tmp/ollvm.7z) >/dev/null
  rm -f /tmp/ollvm.7z
fi
echo "  clang: $(/opt/ollvm23/bin/clang --version 2>/dev/null | head -1)"

echo "== 3/5 下载 NDK r27c（约 700MB，含 riscv64）=="
if [ ! -d /opt/ndk ]; then
  curl -L --retry 3 -o /tmp/ndk.zip "https://dl.google.com/android/repository/$NDK_ZIP" || { echo "  NDK 下载失败（可选，不影响用预编译池）"; }
  if [ -f /tmp/ndk.zip ]; then
    mkdir -p /opt/ndk-tmp && unzip -q /tmp/ndk.zip -d /opt/ndk-tmp && mv /opt/ndk-tmp/android-ndk-* /opt/ndk && rm -rf /opt/ndk-tmp /tmp/ndk.zip
  fi
fi
[ -d /opt/ndk ] && echo "  NDK: /opt/ndk" || echo "  ! 没有 NDK，将回落到预编译池（唯一性 8 选 1）"

echo "== 4/5 生成 shell-src 需要的路径配置 =="
SYSROOT=""
RES=""
CLANG=""
if [ -d /opt/ndk ]; then
  SYSROOT="/opt/ndk/toolchains/llvm/prebuilt/linux-x86_64/sysroot"
fi
if [ -x /opt/ollvm23/bin/clang ]; then
  CLANG="/opt/ollvm23/bin/clang"
  # OLLVM 自带 resource dir
  RES="$(/opt/ollvm23/bin/clang -print-resource-dir 2>/dev/null || true)"
fi

echo "== 5/5 写进 config.php =="
php -r '
$cfg = __DIR__ . "/config.php";
$s = file_get_contents($cfg);
$set = function($k, $v) use (&$s) {
    $s = preg_replace("/\\$" . $k . "\\s*=\\s*[^;]+;/", "\\$" . $k . " = " . var_export($v, true) . ";", $s, 1);
};
$set("JAVA_BIN", trim(shell_exec("command -v java") ?: "/usr/bin/java"));
if (getenv("CLANG"))  $set("SHELL_CC", getenv("CLANG"));
if (getenv("SYSROOT")) $set("SHELL_SYSROOT", getenv("SYSROOT"));
file_put_contents($cfg, $s);
echo "  config.php 已更新\n";
' 
CLANG="$CLANG" SYSROOT="$SYSROOT" php -r '
$cfg = __DIR__ . "/config.php"; $s = file_get_contents($cfg);
$c = getenv("CLANG"); $y = getenv("SYSROOT");
if ($c) $s = preg_replace("/\\\$SHELL_CC\s*=\s*[^;]+;/", "\$SHELL_CC = " . var_export($c, true) . ";", $s, 1);
if ($y) $s = preg_replace("/\\\$SHELL_SYSROOT\s*=\s*[^;]+;/", "\$SHELL_SYSROOT = " . var_export($y, true) . ";", $s, 1);
file_put_contents($cfg, $s); echo "  SHELL_CC/SHELL_SYSROOT 已写入\n";
'
chmod -R 775 "$HERE/data" 2>/dev/null

# 首次部署生成签名密钥（仓库里不带私钥）
if [ ! -f "$HERE/bin/sign.jks" ]; then
  echo "== 生成产物签名密钥 =="
  bash "$HERE/bin/gen-sign.sh" || echo "  ! 生成失败，请手动跑 bash bin/gen-sign.sh"
fi

echo
echo "完成。接下来："
echo "  1) 宝塔建站，root 指向: $HERE/public"
echo "  2) PHP 设置里把 exec / shell_exec / proc_open 从「禁用函数」删掉"
echo "  3) Nginx: client_max_body_size 320m;"
echo "  4) 访问 http://你的IP/   →  后台 http://你的IP/admin.php"
echo "  5) 备份 bin/sign.jks，丢了就无法覆盖升级"
