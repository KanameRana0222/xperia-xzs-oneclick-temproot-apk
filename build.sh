#!/bin/bash
# Build the Xperia XZs OneClick Root APK (static native binaries + Java UI).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
cd "$ROOT"

SDK="${ANDROID_HOME:-$HOME/Library/Android/sdk}"
BUILD_TOOLS="${BUILD_TOOLS:-$SDK/build-tools/35.0.0}"
ANDROID_JAR="${ANDROID_JAR:-$SDK/platforms/android-26/android.jar}"

# Kotlin compiler: env override, Android Studio's bundled kotlinc, or PATH.
if [ -z "${KOTLINC:-}" ]; then
    if [ -x "/Applications/Android Studio.app/Contents/plugins/Kotlin/kotlinc/bin/kotlinc" ]; then
        KOTLINC="/Applications/Android Studio.app/Contents/plugins/Kotlin/kotlinc/bin/kotlinc"
    else
        KOTLINC="$(command -v kotlinc || true)"
    fi
fi
if [ -z "$KOTLINC" ] || [ ! -x "$KOTLINC" ]; then
    echo "error: kotlinc not found (set KOTLINC=/path/to/kotlinc)" >&2
    exit 1
fi
KOTLIN_LIB="${KOTLIN_LIB:-$(cd "$(dirname "$KOTLINC")/../lib" && pwd)}"

if ! command -v zig >/dev/null 2>&1; then
    echo "error: zig is required (brew install zig)" >&2
    exit 1
fi

echo "[*] building static aarch64 native assets with zig (musl)"
zig cc -target aarch64-linux-musl -O2 -Wall -Wextra -static -s \
    native/xzs-temproot-3.18.31.c -o app/assets/xzs-temproot-3.18.31
zig cc -target aarch64-linux-musl -O2 -Wall -Wextra -static -s \
    native/xzs-rootd.c -o app/assets/xzs-rootd

rm -rf build
mkdir -p build/classes build/dex

echo "[*] compiling Kotlin"
"$KOTLINC" -jvm-target 1.8 -classpath "$ANDROID_JAR" \
    -d build/classes app/src/com/xzs/oneclick/MainActivity.kt

echo "[*] dexing with d8"
CLASS_FILES="$(find build/classes -name '*.class' -print)"
"$BUILD_TOOLS/d8" --lib "$ANDROID_JAR" --min-api 25 \
    --output build/dex $CLASS_FILES "$KOTLIN_LIB/kotlin-stdlib.jar"

echo "[*] linking resources/assets with aapt2"
"$BUILD_TOOLS/aapt2" link -o build/unsigned.apk \
    --manifest app/AndroidManifest.xml \
    -I "$ANDROID_JAR" \
    -A app/assets \
    --min-sdk-version 25 --target-sdk-version 25

(cd build/dex && zip -q -u ../unsigned.apk classes.dex)

echo "[*] zipalign + sign"
"$BUILD_TOOLS/zipalign" -f 4 build/unsigned.apk build/aligned.apk

if [ ! -f build/debug.keystore ]; then
    keytool -genkeypair -keystore build/debug.keystore -storepass android \
        -keypass android -alias debug -keyalg RSA -keysize 2048 \
        -validity 10000 -dname "CN=XZS Debug,O=Android,C=US" >/dev/null 2>&1
fi

"$BUILD_TOOLS/apksigner" sign \
    --ks build/debug.keystore --ks-pass pass:android --key-pass pass:android \
    --ks-key-alias debug --v1-signing-enabled true --v2-signing-enabled true \
    --v4-signing-enabled false --out XperiaXZs-OneClickRoot.apk build/aligned.apk

"$BUILD_TOOLS/apksigner" verify --verbose XperiaXZs-OneClickRoot.apk | head -5
ls -lh XperiaXZs-OneClickRoot.apk
