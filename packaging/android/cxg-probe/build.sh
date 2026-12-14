#!/bin/sh
# @comment -- "Builds cxg-probe.apk, the permissionless attacker app cxg installs to reach another app's exported components, from the source beside this script; cxg installs only the APK whose SHA-256 it is given"
# Usage: build.sh <out-dir>     needs ANDROID_HOME (or ANDROID_SDK_ROOT), javac, keytool and zip.
# Writes <out-dir>/cxg-probe.apk and prints its path, then its SHA-256. Exit 3 means a tool is
# missing. Run cxg with CXG_ANDROID_PROBE=<path> and CXG_ANDROID_PROBE_SHA256=<sha-256>.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
out=${1:?usage: build.sh <out-dir>}
sh "$here/../build-apk.sh" "$here/AndroidManifest.xml" "$here/src" "$out/cxg-probe.apk" 29
