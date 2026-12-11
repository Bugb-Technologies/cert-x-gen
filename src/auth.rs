//! The identity store templates read their credentials from.
//!
//! A template names roles (`attacker`, `victim`, `anonymous`), never secrets.
//! `bravos-cxg auth` keeps the credentials, and a scan hands each role's credentials
//! to the template in `CERT_X_GEN_IDENTITIES`, the same way for all 12
//! languages.
//!
//! The on-disk format is the one `bravos-cxg pentest auth` already writes, so a
//! profile imported by either command works with both:
//!
//! * `<dir>/<name>.meta.json`: target, `extra_headers`, `kind` and the
//!   operator's labels. Always present, always a credential (it can hold
//!   header values).
//! * `<dir>/<name>.json`: a Playwright `storage_state` (cookies and
//!   localStorage origins). Absent for a headers-only identity.
//!
//! `<dir>` is `--auth-dir`, else `$CERT_X_GEN_HOME/.cert-x-gen/auth`, else
//! `~/.cert-x-gen/auth`. Reports carry profile names and fingerprints, never a
//! header, cookie or token value.

use crate::error::{Error, Result};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// The reserved role and profile name for "no credentials".
pub const ANONYMOUS: &str = "anonymous";

/// Where profiles live.
#[derive(Debug, Clone)]
pub struct AuthStore {
    dir: PathBuf,
}

/// One saved identity.
#[derive(Debug, Clone)]
pub struct Profile {
    /// Profile name
    pub name: String,
    /// Target the identity was captured for
    pub target: String,
    /// `storage_state` for a web identity; `user_data_dir` for a desktop one
    pub kind: String,
    /// Static request headers (API keys, bearer tokens)
    pub headers: BTreeMap<String, String>,
    /// Playwright storage_state, when the identity has cookies or origins
    pub state: Option<Value>,
    /// Authenticated liveness path saved with the profile, if any
    pub liveness_path: Option<String>,
    /// Status codes that mean the session is alive at that path
    pub liveness_expected_status: Option<Vec<u16>>,
}

impl AuthStore {
    /// The store at `dir`, or the default one.
    pub fn new(dir: Option<PathBuf>) -> Self {
        Self {
            dir: dir.unwrap_or_else(Self::default_dir),
        }
    }

    /// `$CERT_X_GEN_HOME/.cert-x-gen/auth`, else `~/.cert-x-gen/auth`; the
    /// same rule as the Python harness's `state_paths.state_dir`.
    pub fn default_dir() -> PathBuf {
        crate::template::PathResolver::user_config_dir().join("auth")
    }

    /// The directory this store reads and writes.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn meta_path(&self, name: &str) -> PathBuf {
        self.dir.join(format!("{name}.meta.json"))
    }

    fn state_path(&self, name: &str) -> PathBuf {
        self.dir.join(format!("{name}.json"))
    }

    /// Load one profile.
    // @comment -- "reads a credential file named by the operator; validate_name keeps the name inside the store directory"
    pub fn load(&self, name: &str) -> Result<Profile> {
        validate_name(name)?;
        let meta_path = self.meta_path(name);
        let state_path = self.state_path(name);
        let meta: Value = if meta_path.exists() {
            read_json(&meta_path)?
        } else {
            json!({})
        };
        let kind = meta
            .get("kind")
            .and_then(Value::as_str)
            .unwrap_or("storage_state")
            .to_string();
        let headers: BTreeMap<String, String> = meta
            .get("extra_headers")
            .and_then(Value::as_object)
            .map(|m| {
                m.iter()
                    .filter_map(|(k, v)| v.as_str().map(|v| (k.clone(), v.to_string())))
                    .collect()
            })
            .unwrap_or_default();
        let state = if state_path.exists() {
            Some(read_json(&state_path)?)
        } else {
            None
        };
        if !meta_path.exists() && state.is_none() {
            return Err(Error::config(format!(
                "no auth profile named '{name}' in {}",
                self.dir.display()
            )));
        }
        if kind == "storage_state" && state.is_none() && headers.is_empty() {
            return Err(Error::config(format!(
                "auth profile '{name}' has neither a saved session nor headers"
            )));
        }
        let liveness = meta.get("liveness_check");
        Ok(Profile {
            name: name.to_string(),
            target: meta
                .get("target")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
            kind,
            headers,
            state,
            liveness_path: liveness
                .and_then(|l| l.get("path"))
                .and_then(Value::as_str)
                .map(str::to_string),
            liveness_expected_status: meta
                .get("liveness_expected_status")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_u64().map(|n| n as u16))
                        .collect()
                }),
        })
    }

    /// Every profile name in the store, sorted.
    pub fn list(&self) -> Result<Vec<String>> {
        let mut names = std::collections::BTreeSet::new();
        let Ok(entries) = std::fs::read_dir(&self.dir) else {
            return Ok(Vec::new());
        };
        for entry in entries.flatten() {
            let file = entry.file_name().to_string_lossy().to_string();
            let name = if let Some(n) = file.strip_suffix(".meta.json") {
                n.to_string()
            } else if let Some(n) = file.strip_suffix(".json") {
                n.to_string()
            } else {
                continue;
            };
            if validate_name(&name).is_ok() {
                names.insert(name);
            }
        }
        Ok(names.into_iter().collect())
    }

    /// Write a web identity: headers, and a storage_state when there is one.
    /// Both files are created owner-only.
    // @comment -- "writes credential files; created 0600 before any secret is written, and a headers-only save removes a stale session file"
    pub fn save(
        &self,
        name: &str,
        target: &str,
        headers: &BTreeMap<String, String>,
        state: Option<&Value>,
    ) -> Result<()> {
        validate_name(name)?;
        if state.is_none() && headers.is_empty() {
            return Err(Error::config(
                "an identity needs at least one header, cookie or saved session",
            ));
        }
        std::fs::create_dir_all(&self.dir)?;
        let state_path = self.state_path(name);
        match state {
            Some(state) => write_private(&state_path, &serde_json::to_vec_pretty(state)?)?,
            None => {
                let _ = std::fs::remove_file(&state_path);
            }
        }
        let mut meta = match read_json(&self.meta_path(name)) {
            Ok(Value::Object(m)) => m,
            _ => Map::new(),
        };
        meta.insert("name".into(), json!(name));
        meta.insert("target".into(), json!(target));
        meta.insert("extra_headers".into(), json!(headers));
        meta.insert("kind".into(), json!("storage_state"));
        for key in ["label", "tier", "persona", "cohort", "user_data_dir"] {
            meta.entry(key).or_insert(Value::Null);
        }
        meta.entry("tags").or_insert_with(|| json!({}));
        write_private(
            &self.meta_path(name),
            &serde_json::to_vec_pretty(&Value::Object(meta))?,
        )
    }

    /// Set the operator's labels on a saved profile: its tier, label and liveness check,
    /// in the shape `bravos-cxg pentest auth` writes, so both engines read them. A value
    /// left `None` keeps what the profile already has.
    // @comment -- "auth add could not set tier, label or liveness, so a profile made with it had no tier for the refusal-control comparison and no liveness check, and every denial it took part in stayed inconclusive. Only labels are written here; the credential values are untouched."
    pub fn set_labels(
        &self,
        name: &str,
        label: Option<&str>,
        tier: Option<i64>,
        liveness_path: Option<&str>,
        liveness_status: Option<&[u16]>,
    ) -> Result<()> {
        validate_name(name)?;
        let path = self.meta_path(name);
        let mut meta = match read_json(&path)? {
            Value::Object(m) => m,
            _ => {
                return Err(Error::config(format!(
                    "{} is not a profile",
                    path.display()
                )))
            }
        };
        if let Some(label) = label {
            meta.insert("label".into(), json!(label));
        }
        if let Some(tier) = tier {
            meta.insert("tier".into(), json!(tier));
        }
        if liveness_path.is_some() || liveness_status.is_some() {
            let mut check = Map::new();
            check.insert("path".into(), json!(liveness_path.unwrap_or("/api/me")));
            // The shared replay reader takes a scalar expected_status; keep the list beside it.
            if let Some([one]) = liveness_status {
                if !matches!(one, 401 | 403 | 404) {
                    check.insert("expected_status".into(), json!(one));
                }
            }
            meta.insert("liveness_check".into(), Value::Object(check));
            meta.insert(
                "liveness_expected_status".into(),
                liveness_status.map_or(Value::Null, |s| json!(s)),
            );
        }
        write_private(&path, &serde_json::to_vec_pretty(&Value::Object(meta))?)
    }

    /// Delete a profile. Returns whether anything was there.
    pub fn remove(&self, name: &str) -> Result<bool> {
        validate_name(name)?;
        let mut removed = false;
        for path in [self.meta_path(name), self.state_path(name)] {
            if path.exists() {
                std::fs::remove_file(path)?;
                removed = true;
            }
        }
        Ok(removed)
    }
}

impl Profile {
    /// `sha256:<hex>` over the identity's credentials, in canonical JSON.
    ///
    /// With a saved session this is the same value `bravos-cxg pentest auth` records
    /// (a hash of the storage_state alone). A headers-only identity hashes its
    /// headers. One-way: it names a session without carrying any secret.
    pub fn fingerprint(&self) -> String {
        let canonical = match &self.state {
            Some(state) => serde_json::to_vec(state),
            None => serde_json::to_vec(&self.headers),
        }
        .unwrap_or_default();
        format!("sha256:{}", hex::encode(Sha256::digest(canonical)))
    }

    /// Cookies from the saved session that a request to `url` would carry:
    /// domain and path match, `Secure` only over https, not expired.
    pub fn cookies_for(&self, url: Option<&url::Url>) -> Vec<(String, String)> {
        let Some(cookies) = self
            .state
            .as_ref()
            .and_then(|s| s.get("cookies"))
            .and_then(Value::as_array)
        else {
            return Vec::new();
        };
        let now = chrono::Utc::now().timestamp() as f64;
        cookies
            .iter()
            .filter(|c| {
                let expires = c.get("expires").and_then(Value::as_f64).unwrap_or(-1.0);
                expires <= 0.0 || expires > now
            })
            .filter(|c| match url {
                None => true,
                Some(url) => cookie_matches(c, url),
            })
            .filter_map(|c| {
                Some((
                    c.get("name")?.as_str()?.to_string(),
                    c.get("value")?.as_str()?.to_string(),
                ))
            })
            .collect()
    }

    /// What a template receives for one role: the headers to send (a `Cookie`
    /// header included when the session has cookies for the target), the
    /// cookies themselves, and the profile's name and fingerprint.
    pub fn identity(&self, url: Option<&url::Url>) -> Value {
        let cookies = self.cookies_for(url);
        let mut headers = self.headers.clone();
        if !cookies.is_empty() {
            let jar = cookies
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join("; ");
            headers.insert("Cookie".into(), jar);
        }
        json!({
            "profile": self.name,
            "fingerprint": self.fingerprint(),
            "anonymous": false,
            "headers": headers,
            "cookies": cookies.into_iter().map(|(name, value)| json!({"name": name, "value": value})).collect::<Vec<_>>(),
        })
    }
}

/// The identity a template gets for the `anonymous` role: no credentials.
pub fn anonymous_identity() -> Value {
    json!({
        "profile": ANONYMOUS,
        "fingerprint": null,
        "anonymous": true,
        "headers": {},
        "cookies": [],
    })
}

/// Profile names are file names in the store: letters, digits, `.`, `_` and
/// `-`, not starting with a dot.
pub fn validate_name(name: &str) -> Result<()> {
    let ok = !name.is_empty()
        && name.len() <= 128
        && !name.starts_with('.')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
    if ok {
        Ok(())
    } else {
        Err(Error::config(format!(
            "invalid profile name '{name}': use letters, digits, '.', '_' or '-'"
        )))
    }
}

fn cookie_matches(cookie: &Value, url: &url::Url) -> bool {
    let host = url.host_str().unwrap_or_default().to_ascii_lowercase();
    let domain = cookie
        .get("domain")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_ascii_lowercase();
    let bare = domain.trim_start_matches('.');
    let domain_ok = bare.is_empty() || host == bare || host.ends_with(&format!(".{bare}"));
    let path = cookie.get("path").and_then(Value::as_str).unwrap_or("/");
    let path_ok = url.path().starts_with(path);
    let secure = cookie
        .get("secure")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    domain_ok && path_ok && (!secure || url.scheme() == "https")
}

fn read_json(path: &Path) -> Result<Value> {
    let text = std::fs::read_to_string(path)?;
    serde_json::from_str(&text).map_err(|e| {
        // Never echo the file: it holds credentials.
        Error::config(format!("{} is not valid JSON: {}", path.display(), e))
    })
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    file.write_all(bytes)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> (tempfile::TempDir, AuthStore) {
        let dir = tempfile::tempdir().unwrap();
        let store = AuthStore::new(Some(dir.path().to_path_buf()));
        (dir, store)
    }

    #[test]
    fn a_headers_only_identity_round_trips_and_lists() {
        let (_d, store) = store();
        let headers = BTreeMap::from([("Authorization".to_string(), "Bearer t".to_string())]);
        store
            .save("alice", "http://127.0.0.1:8080", &headers, None)
            .unwrap();
        let p = store.load("alice").unwrap();
        assert_eq!(p.headers, headers);
        assert!(p.state.is_none());
        assert_eq!(store.list().unwrap(), vec!["alice".to_string()]);
        assert!(store.remove("alice").unwrap());
        assert!(store.load("alice").is_err());
    }

    #[test]
    fn cookies_follow_domain_path_secure_and_expiry() {
        let (_d, store) = store();
        let state = json!({"cookies": [
            {"name": "sid", "value": "1", "domain": "app.test", "path": "/", "secure": false, "expires": -1},
            {"name": "sub", "value": "2", "domain": ".test", "path": "/api", "secure": false, "expires": -1},
            {"name": "sec", "value": "3", "domain": "app.test", "path": "/", "secure": true, "expires": -1},
            {"name": "old", "value": "4", "domain": "app.test", "path": "/", "secure": false, "expires": 1.0},
            {"name": "other", "value": "5", "domain": "elsewhere.test", "path": "/", "secure": false, "expires": -1}
        ], "origins": []});
        store
            .save("s", "http://app.test", &BTreeMap::new(), Some(&state))
            .unwrap();
        let p = store.load("s").unwrap();
        let url = url::Url::parse("http://app.test/api/me").unwrap();
        let names: Vec<_> = p.cookies_for(Some(&url)).into_iter().map(|c| c.0).collect();
        assert_eq!(names, vec!["sid", "sub"]);
        let id = p.identity(Some(&url));
        assert_eq!(id["headers"]["Cookie"], "sid=1; sub=2");
        assert!(id["fingerprint"].as_str().unwrap().starts_with("sha256:"));
    }

    #[test]
    fn names_cannot_leave_the_store() {
        for bad in ["../x", "a/b", ".hidden", "", "a b"] {
            assert!(validate_name(bad).is_err(), "{bad}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn credential_files_are_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let (d, store) = store();
        let state = json!({"cookies": [], "origins": [{"origin": "http://x", "localStorage": []}]});
        let headers = BTreeMap::from([("X-Api-Key".to_string(), "k".to_string())]);
        store.save("p", "http://x", &headers, Some(&state)).unwrap();
        for f in ["p.json", "p.meta.json"] {
            let mode = std::fs::metadata(d.path().join(f))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600, "{f}");
        }
    }

    #[test]
    fn labels_land_where_both_engines_read_them_and_keep_the_credentials() {
        let (_d, store) = store();
        let headers = BTreeMap::from([("Authorization".to_string(), "Bearer t".to_string())]);
        store.save("a", "http://x", &headers, None).unwrap();
        store
            .set_labels("a", Some("owner"), Some(50), Some("/api/me"), Some(&[200]))
            .unwrap();
        let p = store.load("a").unwrap();
        assert_eq!(p.headers, headers);
        assert_eq!(p.liveness_path.as_deref(), Some("/api/me"));
        assert_eq!(p.liveness_expected_status, Some(vec![200]));
        let meta: Value = read_json(&store.meta_path("a")).unwrap();
        assert_eq!(meta["tier"], 50);
        assert_eq!(meta["label"], "owner");
        assert_eq!(meta["liveness_check"]["expected_status"], 200);
        // A second call that names only the tier keeps the label and liveness.
        store.set_labels("a", None, Some(10), None, None).unwrap();
        let meta: Value = read_json(&store.meta_path("a")).unwrap();
        assert_eq!(
            (meta["tier"].clone(), meta["label"].clone()),
            (json!(10), json!("owner"))
        );
        assert_eq!(meta["liveness_check"]["path"], "/api/me");
    }
}
