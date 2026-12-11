//! `bravos-cxg auth`: add, import, list, verify and remove identities.
//!
//! The store itself is `cert_x_gen::auth`. Nothing here prints a header,
//! cookie or token value: output names profiles, header names, cookie counts
//! and fingerprints.

use crate::cli::{AuthAction, AuthCommand};
use cert_x_gen::auth::{AuthStore, Profile};
use cert_x_gen::error::{Error, Result};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::Read;

/// Run one `bravos-cxg auth` command and return the process exit code.
pub async fn run(cmd: AuthCommand) -> Result<i32> {
    let store = AuthStore::new(cmd.auth_dir);
    match cmd.action {
        AuthAction::Add(args) => {
            let crate::cli::AuthAddArgs {
                profile,
                target,
                headers,
                cookies,
                bearer,
                bearer_env,
                dns_key,
                dns_key_secret_env,
                dns_key_algorithm,
                user_data_dir,
                ssh_user,
                ssh_key,
                wallet_key,
                tier,
                label,
                liveness_path,
                liveness_status,
            } = *args;
            if let Some(dir) = user_data_dir {
                if !target.starts_with("cli://") && !target.starts_with("android://") {
                    return Err(Error::config(
                        "--user-data-dir is an app identity: its --target is the app, as cli:///path/to/app or android://<serial>/<package>",
                    ));
                }
                store.save_desktop(&profile, &target, &dir)?;
                let saved = store.load(&profile)?;
                eprintln!(
                    "saved desktop identity '{}' in {} ({})",
                    profile,
                    store.dir().display(),
                    saved.fingerprint()
                );
                return Ok(0);
            }
            let ssh_login = match (ssh_user, ssh_key) {
                (Some(user), Some(path)) => {
                    let key = std::fs::read_to_string(&path).map_err(|e| {
                        Error::config(format!("--ssh-key: {}: {e}", path.display()))
                    })?;
                    Some(cert_x_gen::auth::SshLogin::new(&user, &key)?)
                }
                _ => None,
            };
            let wallet_key = match wallet_key {
                Some(path) => {
                    let key = std::fs::read_to_string(&path).map_err(|e| {
                        Error::config(format!("--wallet-key: {}: {e}", path.display()))
                    })?;
                    Some(cert_x_gen::auth::WalletKey::new(&key)?)
                }
                None => None,
            };
            let dns_key = match (dns_key, dns_key_secret_env) {
                (Some(name), Some(var)) => {
                    let secret = std::env::var(&var).map_err(|_| {
                        Error::config(format!(
                            "--dns-key-secret-env: environment variable {var} is not set"
                        ))
                    })?;
                    Some(cert_x_gen::auth::DnsKey::new(
                        &name,
                        &dns_key_algorithm,
                        &secret,
                    )?)
                }
                _ => None,
            };
            let url = if ssh_login.is_some() {
                parse_ssh_or_web_target(&target)?
            } else if dns_key.is_some() {
                parse_dns_or_web_target(&target)?
            } else {
                parse_target(&target)?
            };
            let mut header_map = parse_headers(&headers)?;
            let token = match (bearer, bearer_env) {
                (Some(t), None) => Some(t),
                (None, Some(var)) => Some(std::env::var(&var).map_err(|_| {
                    Error::config(format!(
                        "--bearer-env: environment variable {var} is not set"
                    ))
                })?),
                (Some(_), Some(_)) => {
                    return Err(Error::config("use --bearer or --bearer-env, not both"))
                }
                (None, None) => None,
            };
            if let Some(token) = token {
                header_map.insert("Authorization".into(), format!("Bearer {}", token.trim()));
            }
            let state = if cookies.is_empty() {
                None
            } else {
                Some(cookie_state(&url, &cookies)?)
            };
            if let Some(key) = &dns_key {
                store.save_dns_key(&profile, &target, key)?;
            }
            if let Some(login) = &ssh_login {
                store.save_ssh_login(&profile, &target, login)?;
            }
            if let Some(wallet) = &wallet_key {
                store.save_wallet_key(&profile, &target, wallet)?;
            }
            if (dns_key.is_none() && ssh_login.is_none() && wallet_key.is_none())
                || !header_map.is_empty()
                || state.is_some()
            {
                store.save(&profile, &target, &header_map, state.as_ref())?;
            }
            store.set_labels(
                &profile,
                label.as_deref(),
                tier,
                liveness_path.as_deref(),
                liveness_status.as_deref(),
            )?;
            let saved = store.load(&profile)?;
            eprintln!(
                "saved '{}' in {} ({} header(s), {} cookie(s), {})",
                profile,
                store.dir().display(),
                saved.headers.len(),
                saved.cookies_for(None).len(),
                saved.fingerprint()
            );
            if let Some(wallet) = &saved.wallet_key {
                eprintln!("wallet address {}", wallet.address);
            }
            Ok(0)
        }
        AuthAction::Import {
            profile,
            target,
            storage_state,
            headers,
        } => {
            parse_target(&target)?;
            let raw = if storage_state == "-" {
                let mut buf = String::new();
                std::io::stdin().read_to_string(&mut buf)?;
                buf
            } else {
                std::fs::read_to_string(&storage_state)?
            };
            let state: Value = serde_json::from_str(&raw)
                .map_err(|e| Error::config(format!("storage_state is not valid JSON: {e}")))?;
            if !state.is_object()
                || (state.get("cookies").is_none() && state.get("origins").is_none())
            {
                return Err(Error::config(
                    "this does not look like a Playwright storage_state (no 'cookies' or 'origins')",
                ));
            }
            store.save(&profile, &target, &parse_headers(&headers)?, Some(&state))?;
            let saved = store.load(&profile)?;
            eprintln!(
                "imported '{}' ({} cookie(s), {})",
                profile,
                saved.cookies_for(None).len(),
                saved.fingerprint()
            );
            Ok(0)
        }
        AuthAction::List { json: as_json } => {
            let mut rows = Vec::new();
            for name in store.list()? {
                rows.push(match store.load(&name) {
                    Ok(p) => summary(&p),
                    Err(e) => json!({"profile": name, "error": e.to_string()}),
                });
            }
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({"dir": store.dir(), "profiles": rows}))?
                );
            } else if rows.is_empty() {
                println!("no identities in {}", store.dir().display());
            } else {
                for r in rows {
                    println!(
                        "{}  {}  {}  headers=[{}] cookies={}",
                        r["profile"].as_str().unwrap_or_default(),
                        r["target"].as_str().unwrap_or("-"),
                        r["fingerprint"].as_str().unwrap_or("-"),
                        r["header_names"]
                            .as_array()
                            .map(|a| a
                                .iter()
                                .filter_map(Value::as_str)
                                .collect::<Vec<_>>()
                                .join(","))
                            .unwrap_or_default(),
                        r["cookies"].as_u64().unwrap_or(0),
                    );
                }
            }
            Ok(0)
        }
        AuthAction::Verify {
            profile,
            target,
            path,
            expect_status,
        } => verify(&store, &profile, target, path, expect_status).await,
        AuthAction::Remove { profile } => {
            if store.remove(&profile)? {
                eprintln!("removed '{profile}'");
                Ok(0)
            } else {
                eprintln!("no identity named '{profile}' in {}", store.dir().display());
                Ok(1)
            }
        }
    }
}

fn summary(p: &Profile) -> Value {
    json!({
        "profile": p.name,
        "target": p.target,
        "kind": p.kind,
        "fingerprint": p.fingerprint(),
        "header_names": p.headers.keys().collect::<Vec<_>>(),
        "cookies": p.cookies_for(None).len(),
        "dns_key": p.dns_key.as_ref().map(|k| json!({"name": k.name, "algorithm": k.algorithm})),
        "ssh_user": p.ssh_login.as_ref().map(|l| l.user.clone()),
        "wallet_address": p.wallet_key.as_ref().map(|w| w.address.clone()),
        "user_data_dir": p.user_data_dir,
    })
}

// @comment -- "sends a saved credential to the profile's own target (or the one the operator names) to check it is still accepted; redirects are not followed so a credential is never carried to a second host"
async fn verify(
    store: &AuthStore,
    name: &str,
    target: Option<String>,
    path: Option<String>,
    expect: Vec<u16>,
) -> Result<i32> {
    let profile = match store.load(name) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("could not load '{name}': {e}");
            return Ok(2);
        }
    };
    if profile.kind != "storage_state" {
        eprintln!(
            "'{name}' is a desktop identity (kind={}); it cannot be checked over HTTP",
            profile.kind
        );
        return Ok(2);
    }
    let base = target.unwrap_or_else(|| profile.target.clone());
    let mut url = match parse_target(&base) {
        Ok(u) => u,
        Err(e) => {
            eprintln!("cannot verify '{name}': {e}");
            return Ok(2);
        }
    };
    if let Some(p) = path.or_else(|| profile.liveness_path.clone()) {
        url = match url.join(&p) {
            Ok(u) => u,
            Err(e) => {
                eprintln!("bad --path {p}: {e}");
                return Ok(2);
            }
        };
    }
    let expect = if expect.is_empty() {
        profile.liveness_expected_status.clone().unwrap_or_default()
    } else {
        expect
    };
    let identity = profile.identity(Some(&url));
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(15))
        .build()
        .map_err(|e| Error::config(e.to_string()))?;
    let mut request = client.get(url.clone());
    if let Some(headers) = identity["headers"].as_object() {
        for (k, v) in headers {
            if let Some(v) = v.as_str() {
                request = request.header(k.as_str(), v);
            }
        }
    }
    let status = match request.send().await {
        Ok(r) => r.status().as_u16(),
        Err(e) => {
            eprintln!("could not reach {url}: {e}");
            return Ok(2);
        }
    };
    let alive = if expect.is_empty() {
        (200..300).contains(&status)
    } else {
        expect.contains(&status)
    };
    if alive {
        eprintln!("'{name}' is alive at {url} (HTTP {status})");
        Ok(0)
    } else {
        eprintln!("'{name}' was refused at {url} (HTTP {status}); re-capture or re-add it");
        Ok(1)
    }
}

/// A DNS identity's target may be the server itself (`dns://ns1.example.com:53`).
fn parse_dns_or_web_target(target: &str) -> Result<url::Url> {
    match url::Url::parse(target) {
        Ok(url) if url.scheme() == "dns" && url.host_str().is_some() => Ok(url),
        _ => parse_target(target).map_err(|_| {
            Error::config(format!(
                "--target must be an http(s) or dns:// URL with a host: {target}"
            ))
        }),
    }
}

/// An SSH identity's target may be the server itself (`ssh://box.example.com:22`).
fn parse_ssh_or_web_target(target: &str) -> Result<url::Url> {
    match url::Url::parse(target) {
        Ok(url) if url.scheme() == "ssh" && url.host_str().is_some() => Ok(url),
        _ => parse_target(target).map_err(|_| {
            Error::config(format!(
                "--target must be an http(s) or ssh:// URL with a host: {target}"
            ))
        }),
    }
}

fn parse_target(target: &str) -> Result<url::Url> {
    let url = url::Url::parse(target)
        .map_err(|e| Error::config(format!("--target must be a URL ({target}): {e}")))?;
    if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
        return Err(Error::config(format!(
            "--target must be an http(s) URL with a host: {target}"
        )));
    }
    Ok(url)
}

fn parse_headers(raw: &[String]) -> Result<BTreeMap<String, String>> {
    raw.iter()
        .map(|h| {
            let (k, v) = h
                .split_once(':')
                .ok_or_else(|| Error::config("--header must look like 'Name: value'"))?;
            let k = k.trim();
            if k.is_empty() {
                return Err(Error::config("--header has an empty name"));
            }
            Ok((k.to_string(), v.trim().to_string()))
        })
        .collect()
}

/// A storage_state holding the given cookies for the target's host.
fn cookie_state(url: &url::Url, raw: &[String]) -> Result<Value> {
    let host = url.host_str().unwrap_or_default();
    let cookies = raw
        .iter()
        .map(|c| {
            let (k, v) = c
                .split_once('=')
                .ok_or_else(|| Error::config("--cookie must look like 'name=value'"))?;
            Ok(json!({
                "name": k.trim(), "value": v.trim(), "domain": host, "path": "/",
                "expires": -1, "httpOnly": false, "secure": url.scheme() == "https", "sameSite": "Lax"
            }))
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(json!({"cookies": cookies, "origins": []}))
}
