#!/usr/bin/env bash
# 构建交叉编译所需的 OpenSSL 3.0.x 静态库（PIC，仅编库不编 apps）。
# 用法: bash scripts/build_openssl_cross.sh [aarch64 armv7 x86 ...]
# 默认目标目录 ${OSSL_ROOT:-/tmp/ossl-cross}/<arch>/{include,lib}；若已存在 libssl.a 则跳过（CI 缓存友好）。
set -euo pipefail

VER=${OPENSSL_VERSION:-3.0.15}
ROOT_DIR=${OSSL_ROOT:-/tmp/ossl-cross}
ARCHES=("$@")
if [ ${#ARCHES[@]} -eq 0 ]; then
  ARCHES=(aarch64 armv7 x86)
fi

WORK=$(mktemp -d /tmp/ossl-build.XXXXXX)
trap 'rm -rf "$WORK"' EXIT

mkdir -p "$WORK/src"
TARBALL="$WORK/openssl-${VER}.tar.gz"
curl -fL --retry 3 -o "$TARBALL" "https://github.com/openssl/openssl/releases/download/openssl-${VER}/openssl-${VER}.tar.gz" || \
  curl -fL --retry 3 -o "$TARBALL" "https://www.openssl.org/source/openssl-${VER}.tar.gz"
tar -xzf "$TARBALL" -C "$WORK/src"
SRC_DIR="$WORK/src/openssl-${VER}"

for arch in "${ARCHES[@]}"; do
  DEST="$ROOT_DIR/$arch"
  if [ -f "$DEST/lib/libssl.a" ] && [ -f "$DEST/lib/libcrypto.a" ] && [ -f "$DEST/include/openssl/ssl.h" ]; then
    echo "OpenSSL for $arch already exists in $DEST, skipping."
    continue
  fi
  case "$arch" in
    aarch64) TARGET=linux-aarch64; CC_BIN=aarch64-linux-gnu-gcc ;;
    armv7)   TARGET=linux-armv4;   CC_BIN=arm-linux-gnueabihf-gcc ;;
    x86)     TARGET=linux-x86;     CC_BIN=i686-linux-gnu-gcc ;;
    *) echo "不支持的目标 $arch（可选 aarch64/armv7/x86）" >&2; exit 1 ;;
  esac
  mkdir -p "$WORK/build-$arch" "$DEST/include" "$DEST/lib"
  echo "== building OpenSSL $VER ($TARGET, CC=$CC_BIN) =="
  (
    cd "$WORK/build-$arch"
    export CC="$CC_BIN"
    "$SRC_DIR/Configure" "$TARGET" no-shared no-tests threads --prefix="$DEST" >/dev/null
    make -j"$(nproc)" build_libs >/dev/null
    cp libssl.a libcrypto.a "$DEST/lib/"
    cp -r "$SRC_DIR/include/openssl" "$DEST/include/"
    cp -r include/openssl/. "$DEST/include/openssl/"
  )
  ls -lh "$DEST/lib/libssl.a" "$DEST/lib/libcrypto.a"
done
