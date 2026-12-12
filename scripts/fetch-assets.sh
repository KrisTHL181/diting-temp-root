#!/bin/sh
# Populate app/assets/ from source and the official KernelSU v3.3.1 release.
#
#   assets/exp, assets/exp-ksu        built by ../tool/build.sh
#   assets/ko-syms-...txt             copied from ../ksu/
#   assets/ksu-a12.ko                 official LKM (GPL-3.0, not vendored)
#   assets/libksud.so                 extracted from the official manager APK
#
# Nothing from KernelSU is committed to this repository.  The downloads are
# pinned by SHA-256 and cached outside the tree.
set -eu

ROOT=$(cd "$(dirname "$0")/.." && pwd)
TOOL=${TOOL:-$ROOT/tool}
KSU=${KSU_DIR:-$ROOT/ksu}
ASSETS="$ROOT/app/assets"
CACHE=${XDG_CACHE_HOME:-$HOME/.cache}/diting-temp-root

KSU_VERSION=3.3.1
KO_URL="https://github.com/tiann/KernelSU/releases/download/v$KSU_VERSION/lkm-aarch64-android12-5.10_kernelsu.ko"
APK_URL="https://github.com/tiann/KernelSU/releases/download/v$KSU_VERSION/KernelSU_v3.3.1_32680-release.apk"
KO_SHA=11373ebe84e2ff1848b0e075f6ad325b96f298f19c45db5c180a48119e476256
APK_SHA=b4a059ace71de2fa65cc7f12b1c58d55fc23ab25e057ee4230ce779742abe450
LIBKSUD_SHA=4f7d5fd65631915ea579ff406bd9cbe58217f2c91dac6527f5b2f28ad4508171

fail() {
    echo "[-] $*" >&2
    exit 1
}

sha256() {
    sha256sum "$1" | cut -d' ' -f1
}

need_sha() {
    file=$1
    want=$2
    [ -f "$file" ] || fail "missing $file"
    got=$(sha256 "$file")
    [ "$got" = "$want" ] || fail "sha256 mismatch for $file (got $got want $want)"
}

download() {
    url=$1
    out=$2
    want=$3
    if [ -f "$out" ] && [ "$(sha256 "$out")" = "$want" ]; then
        return 0
    fi
    echo "[*] downloading $(basename "$out")"
    mkdir -p "$(dirname "$out")"
    curl -fL --retry 3 -o "$out.tmp" "$url" || fail "download failed: $url"
    mv -f "$out.tmp" "$out"
}

mkdir -p "$ASSETS" "$KSU" "$CACHE"

# Exploit binaries: build from source (requires Android NDK r29).
if [ ! -x "$TOOL/build/exp" ] || [ ! -x "$TOOL/build/exp-ksu" ]; then
    echo "[*] building tool binaries"
    sh "$TOOL/build.sh"
fi
cp -f "$TOOL/build/exp" "$TOOL/build/exp-ksu" "$ASSETS/"
chmod 755 "$ASSETS/exp" "$ASSETS/exp-ksu"

# Symbol table produced for this exact kernel build.
[ -f "$KSU/ko_syms_5.10.246-diting.txt" ] \
    || fail "missing $KSU/ko_syms_5.10.246-diting.txt"
cp -f "$KSU/ko_syms_5.10.246-diting.txt" "$ASSETS/ko-syms-5.10.246-diting.txt"

# Official KernelSU LKM (kept in ksu/ for run.sh and in assets/ for the app).
download "$KO_URL" "$CACHE/$(basename "$KO_URL")" "$KO_SHA"
need_sha "$CACHE/$(basename "$KO_URL")" "$KO_SHA"
cp -f "$CACHE/$(basename "$KO_URL")" "$KSU/lkm-aarch64-android12-5.10_kernelsu.ko"
cp -f "$CACHE/$(basename "$KO_URL")" "$ASSETS/ksu-a12.ko"

# ksud is shipped inside the manager APK as lib/arm64-v8a/libksud.so.
download "$APK_URL" "$CACHE/$(basename "$APK_URL")" "$APK_SHA"
need_sha "$CACHE/$(basename "$APK_URL")" "$APK_SHA"
command -v unzip >/dev/null 2>&1 || fail "unzip is required"
rm -f "$ASSETS/libksud.so"
unzip -p "$CACHE/$(basename "$APK_URL")" lib/arm64-v8a/libksud.so \
    > "$ASSETS/libksud.so" || fail "libksud.so not found in manager APK"
need_sha "$ASSETS/libksud.so" "$LIBKSUD_SHA"
chmod 755 "$ASSETS/libksud.so"

echo "[+] assets ready:"
sha256sum "$ASSETS/exp" "$ASSETS/exp-ksu" "$ASSETS/ksu-a12.ko" \
    "$ASSETS/ko-syms-5.10.246-diting.txt" "$ASSETS/libksud.so"
