#!/bin/sh
# @comment -- "Builds the android-notes fixture APKs with packaging/android/build-apk.sh: the flawed app and its fixed twin, each signed with a key made here and thrown away"
# Usage: build.sh <out-dir>     needs ANDROID_HOME (or ANDROID_SDK_ROOT), javac, keytool and zip.
# Writes <out-dir>/android-notes.apk (io.bugb.notesandroid, flawed) and
# <out-dir>/android-notes-fixed.apk (io.bugb.notesandroid.fixed). Exit 3 means a tool is
# missing (the caller skips).
set -eu

here=$(cd "$(dirname "$0")" && pwd)
out=${1:?usage: build.sh <out-dir>}
build="$here/../../../packaging/android/build-apk.sh"

sh "$build" "$here/AndroidManifest.xml" "$here/src" "$out/android-notes.apk" 35 "$here/assets" >/dev/null
sh "$build" "$here/AndroidManifest-fixed.xml" "$here/src" "$out/android-notes-fixed.apk" 35 "$here/assets" >/dev/null
echo "$out/android-notes.apk"
echo "$out/android-notes-fixed.apk"
