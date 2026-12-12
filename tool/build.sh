#!/bin/sh
# Reproducible build for the diting (5.10.246) CVE-2026-99491 temp-root tool.
# Fixed NDK: Android NDK r29 (API 24), layout verified in the profile report.
set -eu

ROOT=$(cd "$(dirname "$0")" && pwd)
NDK=${ANDROID_NDK:-$ROOT/../toolchain/android-ndk-r29}
CC="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android24-clang"
SRC="$ROOT/src"
OUT="$ROOT/build"

if [ ! -x "$CC" ]; then
    echo "[-] NDK compiler not found: $CC" >&2
    exit 1
fi

# Regenerate the patched source set from the pristine reference (asserted).
python3 -I "$ROOT/patch.py"

mkdir -p "$OUT"
CFLAGS="-O2 -g -Wall -Wextra -Wno-unused-parameter -fPIE -fstack-protector-strong"
LDFLAGS="-pie"

$CC $CFLAGS $LDFLAGS -DDITING_NO_KSU -o "$OUT/exp" \
    "$SRC/exp.c" "$SRC/ko_patch.c" "$SRC/ksu_boot.c"
# KSU late-load build: same chain, but the child runs the KernelSU stage.
$CC $CFLAGS $LDFLAGS -o "$OUT/exp-ksu" \
    "$SRC/exp.c" "$SRC/ko_patch.c" "$SRC/ksu_boot.c"
$CC $CFLAGS $LDFLAGS -o "$OUT/poc" "$SRC/poc.c"
$CC $CFLAGS $LDFLAGS -o "$OUT/leakgen" "$SRC/leakgen.c"

echo "[+] built:"
sha256sum "$OUT/exp" "$OUT/exp-ksu" "$OUT/poc" "$OUT/leakgen"
