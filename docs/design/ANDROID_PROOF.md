# Design draft: mobile (Android) proof in bravos-cxg

Status: the WebView path is built (`src/kit_runtime/android.rs`, `cxg.app`; proven by
`tests/kit_runtime_android.rs`). Native channels 1 and 2 below are built as `cxg.app.storage`
and `cxg.app.probe`, with cxg-probe under `packaging/android/cxg-probe`; channels 3 and 4 (the
network canary and crash outcomes) are not. Where this draft and the code differ, the code and
`pentest/docs/TEMPLATES.md` § `cxg.app` win; the API names in the list below are the draft's.

## The rule this has to keep

A claim is proven only by what bravos-cxg itself sent, received or watched happen.
No special case per app: nothing in cxg may name a package, an activity or a JS
global of a particular app. A kit chooses the expression or the request; cxg chooses
the program, the identity's data and the channel.

## What was measured on this Mac (2026-12-14)

The emulator was `bravos-api35`, running `system-images;android-35;google_apis;arm64-v8a`
on an M4 Max:

- Booted headless (`-no-window -no-audio -no-snapshot-save`) to `sys.boot_completed=1` in 21 s.
- Android 15 (SDK 35), `ro.build.type=userdebug`, `ro.debuggable=1`, ABI arm64-v8a.
- `run-as` refuses an app that is not debuggable (`run-as: package not debuggable:
  com.android.chrome`). The image has no third-party or debuggable app, so `run-as` on a
  debuggable app is not measured yet. That needs the test app (see "What the test app needs").
- `/proc/net/unix` listed `@webview_devtools_remote_1601` for
  `com.google.android.googlequicksearchbox:search`, an app that is not debuggable. On this
  debuggable image, WebView exposes its devtools socket for every app.
  `adb forward tcp:0 localabstract:webview_devtools_remote_1601` gave a loopback port, and
  its `/json/version` answered with `Android-Package`, `Protocol-Version: 1.3` and a
  `webSocketDebuggerUrl`.
- After Chrome's first run was skipped, `@chrome_devtools_remote` appeared.
  `adb forward tcp:0 localabstract:chrome_devtools_remote` listed the page, and a CDP
  `Runtime.evaluate` over the forwarded socket returned `{"two":2,...}`. The request
  `cdp_evaluate` in `src/kit_runtime/app.rs` sends is the same, byte for byte.

So the WebView path needs no new protocol code. It needs a new way to launch the app,
seed it and reach its socket.

## Shape: an Android app is a `cxg.app` target

The kit API does not change: `cxg.app.evaluate` and `cxg.app.evaluateAs(idx, expr)`,
returning `{ok, reached, value, identity, via}`. `via` stays `'cdp'`. The new parts are
the target kind, the launch and the seeding.

### Target

```
android://<serial>/<package>          e.g. android://emulator-5554/io.example.notes
```

- `serial` is an `adb devices` serial the operator already has running. cxg never starts,
  wipes or stops an emulator or device. It talks to the adb server already running and
  needs `adb` on `PATH`, which `# @runtime: adb` already gates (`runtime-unavailable(adb)`).
- The launch activity is resolved, never configured:
  `cmd package resolve-activity --brief -a android.intent.action.MAIN -c android.intent.category.LAUNCHER <pkg>`.
- `Program` gains an Android variant: serial, package, and the operator's own
  `--target-env`, passed as launch extras only if we decide to (open question 3).

### Identity: the app's private data, signed in

```sh
bravos-cxg auth add --profile alice --target android://emulator-5554/io.example.notes --user-data-dir ~/notes-alice-android
```

The directory is a copy of the app's private data taken while signed in as that user:
everything in the app's data directory except `cache/`, `code_cache/` and `lib`. That
covers `files/`, `shared_prefs/`, `databases/` and `no_backup/`, and also `app_webview/`,
where a hybrid app's WebView keeps its cookies and local storage. A capture helper is a small follow-up:
`bravos-cxg auth capture --target android://… --profile alice` would run
`adb exec-out run-as <pkg> tar cf - files shared_prefs databases no_backup` and unpack the
result owner-only. As on desktop, the directory is the credential. A profile without one
runs a cleared app, and what it shows belongs to no identity.

### Launch, one identity at a time

Android runs one process per package per user. So two identities cannot both be live on
one device user the way two Electron instances can. `cxg.app` keeps one live identity
per device and switches when a call names another:

1. `am force-stop <pkg>`.
2. Restore the identity's copy as the app's own uid:
   `adb exec-in run-as <pkg> sh -c 'rm -rf files shared_prefs databases no_backup && tar xf -'`
   with the tar streamed from the host copy. Files the app's uid writes get its SELinux
   label (`app_data_file`), so the app can read them. The operator's saved copy is never
   written: the host side only reads it.
3. `am start -W -n <pkg>/<activity>`, then `pidof <pkg>`.
4. Wait, up to `LAUNCH_TIMEOUT`, for `@webview_devtools_remote_<pid>` in `/proc/net/unix`.
   The pid ties the socket to this launch, not to another app's WebView.
5. `adb -s <serial> forward tcp:0 localabstract:webview_devtools_remote_<pid>`. adb binds
   the port to 127.0.0.1, and `devtools_origin` already refuses anything else.
6. Use the existing `first_page`, `ready` and `cdp_evaluate`. Android lists one page per
   WebView. `first_page` should prefer the target whose `description` says
   `"attached":true,"visible":true`, which is a small, generic change.
7. On a switch or at kit end: `adb forward --remove tcp:<port>` and `am force-stop`.

Do not use `pm clear`. It also deletes the app's Android Keystore keys, so a session kept
in EncryptedSharedPreferences (or anything else keyed by the Keystore) can no longer be
read after a restore. The capture guidance follows from that: sign in as each identity on
the same install and capture each one, so all copies share the install's keys.

An upgrade path, not in the first cut, is one Android user per identity
(`pm create-user`, `pm install-existing --user N`, `run-as --user N`, `am start --user N`).
Each user has its own process and Keystore, so identities can be live at once. It depends
on the image allowing more users (`pm get-max-users`).

### Seeding needs `run-as` or root, and which one was used is recorded

- A debuggable app: `run-as`, as above. This works on any device.
- An app that is not debuggable, on a userdebug or emulator image such as `google_apis`:
  `adb root`, then the same restore through `su` with `chown` to the app's uid and
  `restorecon -R`. Only on an image where `ro.debuggable=1`; cxg never roots a device.
- A `user` build (Play Store images, most physical phones) with an app that is not
  debuggable: refused as `identity-unavailable(alice=…: app not debuggable and device not
  rootable)`. That means could not test, never an unauthenticated result.
- Repackaging an APK as debuggable is out. It changes the target and is a per-app step.

The `app_launch` audit row gains `"seed": "run-as" | "root"` and the serial.

## Native apps: what cxg can receive itself

Without a WebView there is no expression to evaluate, so the app's own code cannot answer
a cxg question. What cxg can see first-hand:

1. **What the app stored** (`cxg.file`, extended to Android): read back with
   `run-as <pkg> cat <path>` or as root. This proves a stored secret the way the desktop
   path does. A one-time marker cxg minted (`cxg.marker`) is entered as the identity, then
   found in clear in `shared_prefs/` or `databases/`. Being able to read the file with
   `run-as` is not the finding, because `run-as` is privileged. The proof is the marker in
   the clear, or a file another uid can read: world-readable mode bits on a file under
   `getExternalFilesDir`, or a legacy world-readable file.
2. **What another app can reach** (exported providers, activities, services and receivers,
   and intent redirection). The `shell` uid holds far more permissions than an app, so a
   `content query` from `adb shell` proves nothing about an attacker app. cxg needs its
   own vantage: **cxg-probe.apk**, a small, permissionless, debuggable app cxg ships and
   installs on the device. It does what the kit asks
   (`cxg.android.query(uri)`, `cxg.android.start(intent)`, `cxg.android.bind(...)`) and
   reports what it got back: rows, a returned intent, a `SecurityException`. Its answer
   comes from cxg's own code running as an ordinary app, so it is what cxg received. Leaked
   data counts for an identity when it matches what that identity's seeded copy holds and
   the attacker's does not, the same cross-identity rule as `cxg.app`.
3. **What the app did on the network**: start the emulator with `-http-proxy` pointed at
   cxg's scope route (operator-side) or set the global HTTP proxy
   (`settings put global http_proxy 10.0.2.2:<port>`). The existing `cxg.oast` TLS canary
   then proves "trusts any certificate": the app finished a handshake with cxg's
   self-signed canary and sent a request through it. The same bound as program targets
   applies: an app that ignores the system proxy is not held to the declared hosts.
4. **What it watched happen**: a crash or ANR after an intent from cxg-probe, read from
   `logcat -b crash` and from `pidof` changing. The crash record is the system's, keyed to
   the target's pid, not the app's own log text.

## Bounds, stated up front

- A WebView is driven only where its devtools socket is open: a debuggable app, an app
  that calls `setWebContentsDebuggingEnabled(true)`, or any app on a debuggable image (as
  measured). On a Play Store image, a release app's WebView is not reachable.
- React Native, Flutter and Compose UIs are native for this purpose: no CDP. They fall to
  the native channels above. A Hermes or V8 inspector is a possible later channel.
- One live identity per device user in the first cut. A kit that alternates identities
  pays a restart for each switch (a few seconds on this Mac).
- Certificate pinning is not bypassed. A pinned app refusing cxg's canary is the app
  holding, and is reported as not proven.
- iOS is out, for the same reason Tauri on macOS is: WKWebView has no inspector a program
  can drive outside Xcode.

## What the test app needs (not installed)

There are two debuggable APKs: a testbed with deliberate flaws (a WebView with a
`notesApi` bridge that skips an ownership check, an exported provider leaking another
user's rows, a token in plain `shared_prefs`) and cxg-probe.apk. Both are tiny, so they
can be built **without Gradle** from the SDK alone:
`aapt2 compile/link` → `javac --release 11 -cp android.jar` → `d8` → `zipalign` →
`apksigner` (debug key).

| Package | Download | On disk (approx.) |
|---|---|---|
| `platforms;android-35` | 64.3 MB | ~150 MB |
| `build-tools;35.0.0` | 76.9 MB | ~200 MB |
| **Total** | **~141 MB** | **~350 MB** |

JDK 26 is already installed; `javac --release 11` produces classes `d8` accepts. The
Gradle route would add a Gradle distribution (~140 MB) and an Android Gradle Plugin
dependency cache (roughly 0.5–1 GB). AGP may also refuse to run on JDK 26, which would
mean a JDK 21 (~200 MB). It only pays off for a bigger app.

## Decisions (2026-12-14)

1. The target is `android://<serial>/<package>`, and `android:///<package>` means the one
   device adb lists ready. If adb lists several, the target is refused.
2. Root seeding needs no flag. Use `run-as` for a debuggable app, and root only where
   `ro.debuggable=1`. Which one was used is recorded as `seeded_via`.
3. cxg-probe.apk is built from committed source and pinned by SHA-256. Built: its source is
   `packaging/android/cxg-probe` (it is a product artifact, not a test fixture), built by the
   same `packaging/android/build-apk.sh` as the fixtures, and cxg takes the APK and its pin
   from `CXG_ANDROID_PROBE` and `CXG_ANDROID_PROBE_SHA256`.
4. WebView first. The first PR covers the WebView and hybrid path only.
5. What the probe receives is credited by the engine to the run's anonymous identity: the
   probe holds no profile's credential, which is what the anonymous identity is. The kit
   cannot choose it, and a run with no anonymous identity credits it to none, so it can
   never be a side of a cross-identity proof there.
6. A marker found only under `app_webview/` does not prove cleartext storage: a page's
   script writes the WebView's store directly, so that copy may be the kit's own write.
7. Crash outcomes (channel 4) are left for later: they need a process-outcome record for
   Android beside the one program targets have, which is not small.
