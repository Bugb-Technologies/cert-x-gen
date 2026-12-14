#!/bin/sh
# @comment -- "Builds the android-notes fixture APK from source with the SDK's own tools (no Gradle), signed with a debug key made here and thrown away"
# Usage: build.sh <out-dir>     needs ANDROID_HOME (or ANDROID_SDK_ROOT), javac, keytool and zip.
# Writes <out-dir>/android-notes.apk. Exit 3 means a tool is missing (the caller skips).
set -eu

here=$(cd "$(dirname "$0")" && pwd)
out=${1:?usage: build.sh <out-dir>}
sdk=${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}

missing() { echo "missing: $1" >&2; exit 3; }
[ -n "$sdk" ] && [ -d "$sdk" ] || missing "ANDROID_HOME"
bt=$(ls -d "$sdk"/build-tools/*/ 2>/dev/null | sort -V | tail -n 1)
[ -n "$bt" ] && [ -x "$bt/aapt2" ] && [ -x "$bt/d8" ] || missing "build-tools (aapt2, d8)"
jar=$(ls "$sdk"/platforms/android-*/android.jar 2>/dev/null | sort -V | tail -n 1)
[ -n "$jar" ] || missing "platforms;android-NN"
for t in javac keytool zip; do command -v "$t" >/dev/null 2>&1 || missing "$t"; done

mkdir -p "$out"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

"$bt/aapt2" link -o "$work/unsigned.apk" -I "$jar" \
  --manifest "$here/AndroidManifest.xml" -A "$here/assets" \
  --min-sdk-version 24 --target-sdk-version 35 --version-code 1 --version-name 1.0

mkdir -p "$work/classes" "$work/dex"
javac -nowarn --release 11 -classpath "$jar" -d "$work/classes" \
  "$here/src/io/bugb/notesandroid/MainActivity.java" 2>"$work/javac.log" || { cat "$work/javac.log" >&2; exit 1; }
"$bt/d8" --lib "$jar" --min-api 24 --output "$work/dex" $(find "$work/classes" -name '*.class')
(cd "$work/dex" && zip -q -X "$work/unsigned.apk" classes.dex)

"$bt/zipalign" -p -f 4 "$work/unsigned.apk" "$work/aligned.apk"
keytool -genkeypair -keystore "$work/debug.jks" -storepass android -keypass android \
  -alias debug -keyalg RSA -keysize 2048 -validity 2 -dname "CN=cxg android-notes fixture" \
  >/dev/null 2>&1
"$bt/apksigner" sign --ks "$work/debug.jks" --ks-pass pass:android --key-pass pass:android \
  --out "$out/android-notes.apk" "$work/aligned.apk"
rm -f "$out/android-notes.apk.idsig"
echo "$out/android-notes.apk"
