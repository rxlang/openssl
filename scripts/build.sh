#!/usr/bin/env bash
# 用法: bash scripts/build.sh [x86_64|aarch64|armv7|x86 ...]
# 不传参数时只构建当前主机架构。
set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
PKG_DIR=$(cd "$SCRIPT_DIR/.." && pwd)
NAME=$(python3 -c "import json;print(json.load(open('$PKG_DIR/x.mod.json'))['name'])")
SRC="$PKG_DIR/.c++/${NAME}.cpp"
OUTBASE="$PKG_DIR/.c++"

host_arch() {
  case "$(uname -m)" in
    x86_64|amd64) echo x86_64 ;;
    aarch64|arm64) echo aarch64 ;;
    armv7*|armhf) echo armv7 ;;
    i386|i686|x86) echo x86 ;;
    *) echo x86_64 ;;
  esac
}

ARCHES=("$@")
if [ ${#ARCHES[@]} -eq 0 ]; then
  ARCHES=("$(host_arch)")
fi

if [ -n "${X_LANG_SRC:-}" ] && [ -f "$X_LANG_SRC/src/abi.h" ]; then
  cp "$X_LANG_SRC/src/abi.h" "$PKG_DIR/.c++/abi.h"
fi

for arch in "${ARCHES[@]}"; do
  case "$arch" in
    x86_64)
      CXX=${CXX_X86_64:-g++}
      STRIP=strip
      OSSL_INC=${OSSL_INC_X86_64:-/usr/include}
      OSSL_LIBDIR=${OSSL_LIBDIR_X86_64:-/usr/lib/x86_64-linux-gnu}
      ;;
    aarch64)
      CXX=${CXX_AARCH64:-aarch64-linux-gnu-g++}
      STRIP=aarch64-linux-gnu-strip
      OSSL_INC=${OSSL_INC_AARCH64:-${OSSL_ROOT:-/tmp/ossl-cross}/aarch64/include}
      OSSL_LIBDIR=${OSSL_LIBDIR_AARCH64:-${OSSL_ROOT:-/tmp/ossl-cross}/aarch64/lib}
      if [ ! -f "$OSSL_LIBDIR/libssl.a" ] && [ -f /tmp/ossl-install-aarch64/lib/libssl.a ]; then
        OSSL_INC=/tmp/ossl-install-aarch64/include; OSSL_LIBDIR=/tmp/ossl-install-aarch64/lib
      fi
      ;;
    armv7)
      CXX=${CXX_ARMV7:-arm-linux-gnueabihf-g++}
      STRIP=arm-linux-gnueabihf-strip
      OSSL_INC=${OSSL_INC_ARMV7:-${OSSL_ROOT:-/tmp/ossl-cross}/armv7/include}
      OSSL_LIBDIR=${OSSL_LIBDIR_ARMV7:-${OSSL_ROOT:-/tmp/ossl-cross}/armv7/lib}
      if [ ! -f "$OSSL_LIBDIR/libssl.a" ] && [ -f /tmp/ossl-install-armv7/lib/libssl.a ]; then
        OSSL_INC=/tmp/ossl-install-armv7/include; OSSL_LIBDIR=/tmp/ossl-install-armv7/lib
      fi
      ;;
    x86)
      CXX=${CXX_X86:-i686-linux-gnu-g++}
      STRIP=i686-linux-gnu-strip
      OSSL_INC=${OSSL_INC_X86:-${OSSL_ROOT:-/tmp/ossl-cross}/x86/include}
      OSSL_LIBDIR=${OSSL_LIBDIR_X86:-${OSSL_ROOT:-/tmp/ossl-cross}/x86/lib}
      if [ ! -f "$OSSL_LIBDIR/libssl.a" ] && [ -f /tmp/ossl-install-x86/lib/libssl.a ]; then
        OSSL_INC=/tmp/ossl-install-x86/include; OSSL_LIBDIR=/tmp/ossl-install-x86/lib
      fi
      ;;
    *) echo "未知架构 $arch（支持 x86_64/aarch64/armv7/x86）" >&2; exit 1 ;;
  esac
  mkdir -p "$OUTBASE/$arch"
  echo "== building $NAME for $arch ($CXX) =="
  EXTRA_LIBS=()
  if [ -f "$PKG_DIR/.c++/USE_OPENSSL" ]; then
    EXTRA_LIBS=("$OSSL_LIBDIR/libssl.a" "$OSSL_LIBDIR/libcrypto.a")
  fi
  "$CXX" -shared -fPIC -O2 -std=c++17 -Wall \
    -Wno-unused-function -Wno-unused-variable -Wno-unused-result \
    -I"$PKG_DIR/.c++" -I"$OSSL_INC" \
    -Wl,--exclude-libs,ALL \
    "$SRC" "${EXTRA_LIBS[@]}" -ldl -lpthread \
    -o "$OUTBASE/$arch/$NAME.so"
  "$STRIP" --strip-debug "$OUTBASE/$arch/$NAME.so" 2>/dev/null || true
  ls -lh "$OUTBASE/$arch/$NAME.so"
done
