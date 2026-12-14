#!/bin/sh
# @comment -- "Builds one APK from source with the SDK's own tools (aapt2, javac, d8, zipalign, apksigner; no Gradle), signed with a key made here and thrown away, so no key or APK is ever committed"
# Usage: build-apk.sh <manifest> <src-dir> <out.apk> <target-sdk> [assets-dir]
# Needs ANDROID_HOME (or ANDROID_SDK_ROOT), javac, keytool and zip. Exit 3 means a tool is
# missing (callers skip on it). Prints the APK path, then its SHA-256, one per line.
set -eu

manifest=${1:?usage: build-apk.sh <manifest> <src-dir> <out.apk> <target-sdk> [assets-dir]}
src=${2:?src-dir}
out=${3:?out.apk}
target=${4:?target-sdk}
assets=${5:-}
sdk=${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}

missing() { echo "missing: $1" >&2; exit 3; }
[ -n "$sdk" ] && [ -d "$sdk" ] || missing "ANDROID_HOME"
bt=$(ls -d "$sdk"/build-tools/*/ 2>/dev/null | sort -V | tail -n 1)
[ -n "$bt" ] && [ -x "$bt/aapt2" ] && [ -x "$bt/d8" ] || missing "build-tools (aapt2, d8)"
jar=$(ls "$sdk"/platforms/android-*/android.jar 2>/dev/null | sort -V | tail -n 1)
[ -n "$jar" ] || missing "platforms;android-NN"
for t in javac keytool zip; do command -v "$t" >/dev/null 2>&1 || missing "$t"; done
if command -v shasum >/dev/null 2>&1; then sha() { shasum -a 256 "$1" | cut -d' ' -f1; }
elif command -v sha256sum >/dev/null 2>&1; then sha() { sha256sum "$1" | cut -d' ' -f1; }
else missing "shasum or sha256sum"; fi

mkdir -p "$(dirname "$out")"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

set -- link -o "$work/unsigned.apk" -I "$jar" --manifest "$manifest" \
  --min-sdk-version 24 --target-sdk-version "$target" --version-code 1 --version-name 1.0
[ -n "$assets" ] && set -- "$@" -A "$assets"
"$bt/aapt2" "$@"

mkdir -p "$work/classes" "$work/dex"
javac -nowarn --release 11 -classpath "$jar" -d "$work/classes" \
  $(find "$src" -name '*.java') 2>"$work/javac.log" || { cat "$work/javac.log" >&2; exit 1; }
"$bt/d8" --lib "$jar" --min-api 24 --output "$work/dex" $(find "$work/classes" -name '*.class')
(cd "$work/dex" && zip -q -X "$work/unsigned.apk" classes.dex)

"$bt/zipalign" -p -f 4 "$work/unsigned.apk" "$work/aligned.apk"
keytool -genkeypair -keystore "$work/debug.jks" -storepass android -keypass android \
  -alias debug -keyalg RSA -keysize 2048 -validity 2 -dname "CN=cxg test build" \
  >/dev/null 2>&1
"$bt/apksigner" sign --ks "$work/debug.jks" --ks-pass pass:android --key-pass pass:android \
  --out "$out" "$work/aligned.apk"
rm -f "$out.idsig"
echo "$out"
sha "$out"
