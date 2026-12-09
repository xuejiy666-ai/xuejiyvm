#!/usr/bin/env bash
# 服务器专用: 只编译壳 stub (每包唯一), 产物放在 $NMMP_OUT/<abi>/stub_v0.so
# 需要: NMMP_CC(clang) / NMMP_SYSROOT / NMMP_RESOURCE_DIR
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
OUT="${NMMP_OUT:-$HERE/out}"; mkdir -p "$OUT"
CC="${NMMP_CC:-/opt/ollvm23/bin/clang}"
S="${NMMP_SYSROOT:-/opt/ndk-arm64/toolchains/llvm/prebuilt/linux-x86_64/sysroot}"
RES="${NMMP_RESOURCE_DIR:-/opt/cxx/usr/lib/llvm-18/lib/clang/18}"
LD="${NMMP_LD:-/opt/cxx/usr/bin/ld.lld-18}"
LDCC="${NMMP_LD_CC:-/opt/cxx/usr/bin/clang-18}"
OBJCOPY="${NMMP_OBJCOPY:-/opt/cxx/usr/bin/llvm-objcopy-18}"
STRIP="${NMMP_STRIP:-/opt/cxx/usr/bin/llvm-strip-18}"
OBF="${NMMP_OBF:-max}"
TAG="$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"

case "$OBF" in
  lite) SB="-mllvm -fla" ;;
  mid)  SB="-mllvm -fla -mllvm -sub -mllvm -split" ;;
  *)    SB="-mllvm -fla -mllvm -sub -mllvm -split -mllvm -sobf" ;;
esac

build() {
  local abi="$1" triple="$2"
  local W; W=$(mktemp -d)
  local TC="-target $triple --sysroot=$S -resource-dir $RES -O2 -fPIC -fvisibility=hidden -fno-unwind-tables -fno-asynchronous-unwind-tables -fno-exceptions -fno-rtti -I$HERE"
  "$CC" $TC $SB -DVMP_BUILD_TAG="\"$TAG\"" -c "$HERE/vmp_stub.c" -o "$W/stub.o"
  "$LDCC" -target "$triple" --sysroot=$S -resource-dir $RES -fuse-ld="$LD" -rtlib=compiler-rt \
          -shared -Wl,--build-id=none -Wl,--no-eh-frame-hdr \
          -Wl,-z,max-page-size=16384 -Wl,-z,common-page-size=16384 \
          -o "$OUT/$abi/stub_v0.so" "$W/stub.o" -llog -ldl -lz
  "$OBJCOPY" --remove-section=.eh_frame --remove-section=.eh_frame_hdr --remove-section=.comment \
             --remove-section=.note.android.ident --remove-section=.note.gnu.build-id \
             --remove-section=.ARM.exidx --remove-section=.ARM.extab "$OUT/$abi/stub_v0.so" 2>/dev/null || true
  "$STRIP" --strip-all "$OUT/$abi/stub_v0.so"
  rm -rf "$W"
  echo "  $abi: $(stat -c%s "$OUT/$abi/stub_v0.so") 字节"
}

mkdir -p "$OUT"/{arm64-v8a,armeabi-v7a,x86,x86_64}
build arm64-v8a   aarch64-linux-android21
build armeabi-v7a armv7a-linux-androideabi21
build x86         i686-linux-android21
build x86_64      x86_64-linux-android21
echo "壳 so 编译完成 $OUT"
