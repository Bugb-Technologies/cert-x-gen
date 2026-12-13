# tauri-notes

A minimal Tauri 2 app for `tests/kit_runtime_tauri.rs`. On Linux it draws its window with
WebKitGTK, so `cxg.app` drives it over WebKit's remote inspector.

It keeps the signed-in user in `session.json` under its app data directory
(`$XDG_DATA_HOME/io.bugb.notestauri/`). Two commands read a note:

- `note` hands any signed-in user any note (the flaw the test proves);
- `safe_note` hands a note only to its owner (the control the test must not prove).

The manifest and lock file are named `cargo-manifest.toml` and `cargo-lock.toml`, not
`Cargo.toml` and `Cargo.lock`, so this directory is not a package inside cert-x-gen's own
package. The test copies them into a temporary directory under their real names and builds
there, with its target directory under cert-x-gen's `target/`.
