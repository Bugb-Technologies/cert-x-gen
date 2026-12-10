//! Conservative HTTP interference detection (`pentest/response_policy.py`).
//!
//! An `edge` classification means the application was not reliably exercised. It is
//! never evidence that an application authorization control held.

use regex::Regex;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::sync::LazyLock;

static IDENTIFIER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)^(?:\d+|[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}|[0-9a-f]{24}|[A-Za-z0-9_-]{32,})$",
    )
    .expect("identifier pattern")
});

/// Group whole opaque path segments; keep short, named routes distinct.
pub fn budget_path(value: &str) -> String {
    let Ok(url) = url::Url::parse(value) else {
        let path = value.split(['?', '#']).next().unwrap_or("");
        return group(if path.is_empty() { "/" } else { path });
    };
    if !matches!(url.scheme(), "http" | "https") {
        return value.split('?').next().unwrap_or("").to_string();
    }
    group(url.path())
}

fn group(path: &str) -> String {
    path.split('/')
        .map(|s| {
            let decoded = percent_encoding::percent_decode_str(s).decode_utf8_lossy();
            if IDENTIFIER.is_match(&decoded) {
                "{id}".to_string()
            } else {
                s.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("/")
}

const VENDOR_HEADERS: &[&str] = &[
    "cf-ray",
    "x-akamai-transformed",
    "akamai-grn",
    "x-sucuri-id",
    "x-sucuri-block",
    "x-iinfo",
    "x-cdn",
    "x-amz-cf-id",
    "x-datadome",
    "x-dd-b",
];
const VENDOR_SERVERS: &[&str] = &["cloudflare", "akamai", "sucuri", "imperva", "cloudfront"];
const CHALLENGES: &[&str] = &[
    "/cdn-cgi/challenge-platform/",
    "cf-chl-",
    "checking your browser",
    "verify you are human",
    "enable javascript and cookies to continue",
    "incapsula incident id",
    "request unsuccessful. incapsula",
    "sucuri website firewall",
    "errors.edgesuite.net",
    "akamai bot manager",
    "geo.captcha-delivery.com",
    "dd.captcha-delivery.com",
];

/// One response's classification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Classification {
    /// `edge` or `app`
    pub response_class: &'static str,
    /// Why it is edge, or empty
    pub response_reason: String,
    /// HTTP 429
    pub rate_limited: bool,
}

/// Keeps refusal fingerprints per origin and route, without retaining bodies.
#[derive(Debug, Default)]
pub struct ResponseClassifier {
    refusals: HashMap<(String, String, String), String>,
}

impl ResponseClassifier {
    /// Classify one response.
    pub fn classify(
        &mut self,
        status: u16,
        headers: &BTreeMap<String, String>,
        body: &str,
        url: &str,
    ) -> Classification {
        let headers: BTreeMap<String, String> = headers
            .iter()
            .map(|(k, v)| (k.to_lowercase(), v.to_lowercase()))
            .collect();
        let text: String = body.chars().take(131072).collect::<String>().to_lowercase();
        let mut reason = String::new();
        if headers.get("cf-mitigated").map(String::as_str) == Some("challenge") {
            reason = "Cloudflare challenge header".into();
        } else if CHALLENGES.iter().any(|m| text.contains(m)) {
            reason = "edge challenge body".into();
        } else if matches!(status, 403 | 406 | 429 | 503)
            && (VENDOR_HEADERS.iter().any(|h| headers.contains_key(*h))
                || headers
                    .get("server")
                    .is_some_and(|s| VENDOR_SERVERS.iter().any(|v| s.contains(v))))
        {
            reason = "edge vendor headers on a blocked response".into();
        }
        let key = match url::Url::parse(url) {
            Ok(u) => (u.scheme().to_lowercase(), authority(&u), budget_path(url)),
            Err(_) => (String::new(), String::new(), budget_path(url)),
        };
        if reason.is_empty() && matches!(status, 401 | 403) && !text.trim().is_empty() {
            let collapsed = text.split_whitespace().collect::<Vec<_>>().join(" ");
            let fingerprint = hex::encode(Sha256::digest(collapsed.as_bytes()));
            match self.refusals.get(&key) {
                Some(baseline) if status == 403 && *baseline != fingerprint => {
                    reason = "403 body differs from the route's application refusal baseline".into()
                }
                _ => {
                    self.refusals.entry(key).or_insert(fingerprint);
                }
            }
        }
        Classification {
            response_class: if reason.is_empty() { "app" } else { "edge" },
            response_reason: reason,
            rate_limited: status == 429,
        }
    }
}

fn authority(u: &url::Url) -> String {
    let host = u.host_str().unwrap_or("").to_lowercase();
    match u.port() {
        Some(p) => format!("{host}:{p}"),
        None => host,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opaque_segments_share_a_budget_and_named_ones_do_not() {
        assert_eq!(budget_path("http://h/api/users/42?x=1"), "/api/users/{id}");
        assert_eq!(budget_path("http://h/api/users/me"), "/api/users/me");
        assert_eq!(
            budget_path("http://h/o/0f8fad5b-d9cb-469f-a165-70867728950e"),
            "/o/{id}"
        );
    }

    #[test]
    fn a_second_different_403_on_a_route_is_interference() {
        let mut c = ResponseClassifier::default();
        let h = BTreeMap::new();
        assert_eq!(
            c.classify(403, &h, "denied", "http://h/a").response_class,
            "app"
        );
        assert_eq!(
            c.classify(403, &h, "denied", "http://h/a").response_class,
            "app"
        );
        assert_eq!(
            c.classify(403, &h, "blocked by waf", "http://h/a")
                .response_class,
            "edge"
        );
        let mut cf = BTreeMap::new();
        cf.insert("Server".into(), "cloudflare".into());
        assert_eq!(
            c.classify(503, &cf, "", "http://h/b").response_class,
            "edge"
        );
        assert!(c.classify(429, &h, "", "http://h/c").rate_limited);
    }
}
