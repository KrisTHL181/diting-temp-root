#!/bin/sh
# Reproducible manual build for com.kris.cve99491 (no Gradle/Kotlin).
#
# Toolchain: Android SDK build-tools 34.0.0 + platforms/android-34 + JDK 21.
# Shizuku AARs are fetched from Maven Central and pinned by SHA-256.
# The exploit binaries in assets/ are built from tool/; KSU artifacts are
# fetched from the official KernelSU v3.3.1 release by fetch-assets.sh.
set -eu

ROOT=$(cd "$(dirname "$0")" && pwd)
SDK=${ANDROID_SDK:-$HOME/Android/Sdk}
BT="$SDK/build-tools/34.0.0"
ANDROID_JAR="$SDK/platforms/android-34/android.jar"
if [ -z "${JAVA_HOME:-}" ]; then
    JAVA_HOME=$(dirname "$(dirname "$(readlink -f "$(command -v javac)")")")
fi
export JAVA_HOME
PATH="$JAVA_HOME/bin:$PATH"
export PATH

DEPS="$ROOT/.deps"
BUILD="$ROOT/build"
OUT="$ROOT/DitingTempRoot.apk"

SHIZUKU_VERSION=13.1.5
SHIZUKU_BASE="https://repo1.maven.org/maven2/dev/rikka/shizuku"

# Pinned Shizuku API 13.1.5 artifacts.
AAR_API_SHA=4def9bde498ef8626614c2fc5db9af4749c86f16f6c33e3f5658d35e70bab59b
AAR_PROVIDER_SHA=b0f18cd9812464ec171c53cac93a819fe411718a3965c311f01eb4de265381b3
AAR_AIDL_SHA=33fe7191cdd69fcb66d649264f3b0c47acb2f3d6343afc05b98dbbff6f221963
AAR_SHARED_SHA=4659642c9339be0a26e9c65bb8648f7ad6d8f4a465f557993ccbc78802381635

# The d8 shipped in build-tools 34.0.0 crashes on javac 21 inner-class
# MethodParameters (NPE). Use pinned R8 9.6.1 from Google Maven instead.
R8_VERSION=9.6.1
R8_SHA=1067d4bb884a065f7a73119e8adbfecfe260d5c53018a4cb4f2592061cbf62a2
R8_JAR="$DEPS/r8-$R8_VERSION.jar"

# Pinned KernelSU artifacts (downloaded by fetch-assets.sh).
KO_SHA=11373ebe84e2ff1848b0e075f6ad325b96f298f19c45db5c180a48119e476256
SYMS_SHA=d0a376fd4f97cc1c375d46edc0112b57f37e115c63a14c272b1c9d93d833ec2c
LIBKSUD_SHA=4f7d5fd65631915ea579ff406bd9cbe58217f2c91dac6527f5b2f28ad4508171

fail() {
    echo "[-] $*" >&2
    exit 1
}

need() {
    [ -x "$1" ] || fail "missing tool: $1"
}

check_sha() {
    file=$1
    want=$2
    [ -f "$file" ] || fail "missing file: $file"
    got=$(sha256sum "$file" | cut -d' ' -f1)
    [ "$got" = "$want" ] || fail "sha256 mismatch for $file (got $got want $want)"
}

need "$BT/aapt2"
need "$BT/zipalign"
need "$BT/apksigner"
need "$JAVA_HOME/bin/javac"
need "$JAVA_HOME/bin/keytool"
[ -f "$ANDROID_JAR" ] || fail "missing $ANDROID_JAR"

if [ ! -x "$ROOT/assets/exp" ] || [ ! -x "$ROOT/assets/exp-ksu" ] \
        || [ ! -f "$ROOT/assets/ksu-a12.ko" ] \
        || [ ! -f "$ROOT/assets/ko-syms-5.10.246-diting.txt" ] \
        || [ ! -f "$ROOT/assets/libksud.so" ]; then
    echo "[*] assets incomplete; running fetch-assets.sh"
    sh "$ROOT/../scripts/fetch-assets.sh"
fi

echo "[*] verifying assets"
[ -x "$ROOT/assets/exp" ] || fail "missing assets/exp"
[ -x "$ROOT/assets/exp-ksu" ] || fail "missing assets/exp-ksu"
check_sha "$ROOT/assets/ksu-a12.ko" "$KO_SHA"
check_sha "$ROOT/assets/ko-syms-5.10.246-diting.txt" "$SYMS_SHA"
check_sha "$ROOT/assets/libksud.so" "$LIBKSUD_SHA"

mkdir -p "$DEPS" "$BUILD/gen" "$BUILD/classes" "$BUILD/dex" "$BUILD/res"

fetch_aar() {
    name=$1
    want=$2
    aar="$DEPS/$name-$SHIZUKU_VERSION.aar"
    dir="$DEPS/$name"
    if [ ! -f "$aar" ] || [ "$(sha256sum "$aar" | cut -d' ' -f1)" != "$want" ]; then
        echo "[*] downloading dev.rikka.shizuku:$name:$SHIZUKU_VERSION"
        curl -fsSL -o "$aar.tmp" "$SHIZUKU_BASE/$name/$SHIZUKU_VERSION/$name-$SHIZUKU_VERSION.aar" \
            || fail "download failed: $name"
        mv -f "$aar.tmp" "$aar"
    fi
    check_sha "$aar" "$want"
    rm -rf "$dir"
    mkdir -p "$dir"
    unzip -qo "$aar" -d "$dir"
    [ -f "$dir/classes.jar" ] || fail "no classes.jar in $aar"
    echo "[+] $name: $(sha256sum "$aar" | cut -d' ' -f1)"
}

fetch_r8() {
    if [ ! -f "$R8_JAR" ] || [ "$(sha256sum "$R8_JAR" | cut -d' ' -f1)" != "$R8_SHA" ]; then
        echo "[*] downloading R8 $R8_VERSION"
        curl -fsSL -o "$R8_JAR.tmp" \
            "https://dl.google.com/dl/android/maven2/com/android/tools/r8/$R8_VERSION/r8-$R8_VERSION.jar" \
            || fail "R8 download failed"
        mv -f "$R8_JAR.tmp" "$R8_JAR"
    fi
    check_sha "$R8_JAR" "$R8_SHA"
}

fetch_r8
fetch_aar api "$AAR_API_SHA"
fetch_aar provider "$AAR_PROVIDER_SHA"
fetch_aar aidl "$AAR_AIDL_SHA"
fetch_aar shared "$AAR_SHARED_SHA"

echo "[*] aapt2 compile/link"
rm -f "$BUILD/res.zip"
"$BT/aapt2" compile --dir "$ROOT/res" -o "$BUILD/res.zip"
"$BT/aapt2" link \
    -o "$BUILD/unsigned.apk" \
    -I "$ANDROID_JAR" \
    --manifest "$ROOT/AndroidManifest.xml" \
    --java "$BUILD/gen" \
    -A "$ROOT/assets" \
    --min-sdk-version 26 \
    --target-sdk-version 34 \
    --version-code 1 \
    --version-name 1.0 \
    "$BUILD/res.zip"

echo "[*] javac"
rm -rf "$BUILD/classes"
mkdir -p "$BUILD/classes"
# shellcheck disable=SC2046
"$JAVA_HOME/bin/javac" -source 8 -target 8 -encoding UTF-8 -Xlint:-options \
    -classpath "$ANDROID_JAR:$DEPS/api/classes.jar:$DEPS/aidl/classes.jar" \
    -d "$BUILD/classes" \
    $(find "$ROOT/src" "$BUILD/gen" -name '*.java')

echo "[*] d8"
rm -rf "$BUILD/dex"
mkdir -p "$BUILD/dex"
# shellcheck disable=SC2046
"$JAVA_HOME/bin/java" -cp "$R8_JAR" com.android.tools.r8.D8 \
    --lib "$ANDROID_JAR" --min-api 26 \
    --output "$BUILD/dex" \
    $(find "$BUILD/classes" -name '*.class') \
    "$DEPS/api/classes.jar" \
    "$DEPS/provider/classes.jar" \
    "$DEPS/aidl/classes.jar" \
    "$DEPS/shared/classes.jar"

echo "[*] package + align"
cp -f "$BUILD/unsigned.apk" "$BUILD/unaligned.apk"
(cd "$BUILD/dex" && zip -q -j "$BUILD/unaligned.apk" classes.dex)
"$BT/zipalign" -f 4 "$BUILD/unaligned.apk" "$BUILD/aligned.apk"

if [ ! -f "$ROOT/debug.keystore" ]; then
    echo "[*] generating debug keystore"
    "$JAVA_HOME/bin/keytool" -genkeypair -v \
        -keystore "$ROOT/debug.keystore" \
        -storepass android -keypass android \
        -alias androiddebugkey \
        -keyalg RSA -keysize 2048 -validity 10000 \
        -dname "CN=Android Debug,O=Android,C=US" >/dev/null 2>&1 \
        || fail "keytool failed"
fi

echo "[*] apksigner"
"$BT/apksigner" sign \
    --ks "$ROOT/debug.keystore" \
    --ks-key-alias androiddebugkey \
    --ks-pass pass:android \
    --key-pass pass:android \
    --out "$OUT" \
    "$BUILD/aligned.apk"

"$BT/apksigner" verify --print-certs "$OUT"
echo "[+] APK: $OUT"
sha256sum "$OUT"
