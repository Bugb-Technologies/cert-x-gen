//! A JS kit's header contract, read the way `pentest/js_engine.py` reads it.
//!
//! `parse` mirrors `parse_template` (one `// @key: value` header per line, keys
//! lowercased, the last one wins), `identity_requirements` mirrors
//! `pentest/identity_requirements.py`, and `capabilities` mirrors
//! `validator.derive_namespace_capabilities` plus the explicit
//! `@requires_capability` list.

use regex::Regex;
use serde::de::{Deserialize, Deserializer, MapAccess, Visitor};
use serde_json::Value;
use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

/// The reserved role value that binds the clean guest.
pub const ANONYMOUS_IDENTITY: &str = "anonymous";

/// Where a template in any language other than JavaScript reaches cxg's primitives: the
/// address of the kit endpoint cxg runs for it (`kit_runtime::endpoint`).
pub const ENDPOINT_ENV: &str = "CERT_X_GEN_KIT_ENDPOINT";
/// The bearer token every request to the kit endpoint carries.
pub const ENDPOINT_TOKEN_ENV: &str = "CERT_X_GEN_KIT_TOKEN";

/// Whether `path` is a JavaScript kit, run in Node by the kit runner.
pub fn is_js_path(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| matches!(e, "js" | "mjs" | "cjs"))
}

/// Whether a template in another language is a kit: it names the kit endpoint, so what it
/// proves is what cxg did for it there. A template that does not is an ordinary scanner
/// template and reports for itself.
pub fn uses_endpoint(path: &Path, source: &str) -> bool {
    !is_js_path(path) && !is_yaml_path(path) && source.contains(ENDPOINT_ENV)
}

/// Whether the file at `path` is a kit in another language (see [`uses_endpoint`]). A file
/// that cannot be read is not one; the loader reports it as it does today.
pub fn is_endpoint_kit(path: &Path) -> bool {
    std::fs::read_to_string(path).is_ok_and(|source| uses_endpoint(path, &source))
}

/// A YAML template is data, not a program: it has nothing that could call the endpoint.
fn is_yaml_path(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| matches!(e, "yaml" | "yml"))
}

/// `source` with every `# @key: value` header line written `// @key: value`, so a kit in a
/// language whose comments start with `#` declares its headers the way a JS kit does.
pub fn header_view(source: &str) -> String {
    let mut out = String::with_capacity(source.len());
    for line in source.lines() {
        let trimmed = line.trim_start();
        match trimmed.strip_prefix('#') {
            Some(rest) if rest.trim_start().starts_with('@') => {
                out.push_str("// ");
                out.push_str(rest.trim_start());
            }
            _ => out.push_str(line),
        }
        out.push('\n');
    }
    out
}

static META: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^//\s*@(\w+):\s*(.*)").unwrap());
static ROLE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[a-z][a-z0-9_]*$").unwrap());

fn namespace(names: &[&str]) -> Regex {
    let alts = names
        .iter()
        .map(|n| regex::escape(n))
        .collect::<Vec<_>>()
        .join("|");
    Regex::new(&format!(
        r#"(?:\bcxg\s*\.\s*(?:{alts})\s*(?:\.\s*\w+\s*)?\(|\bcxg\s*\[\s*["']\s*(?:{alts})\s*["']\s*\]\s*(?:\.\s*\w+\s*)?\(|\{{\s*(?:{alts})\s*\}}\s*=\s*cxg)"#
    ))
    .unwrap()
}

static NAMESPACES: LazyLock<Vec<(Regex, &'static str)>> = LazyLock::new(|| {
    vec![
        (namespace(&["mail"]), "mail"),
        (namespace(&["totp"]), "totp"),
        (namespace(&["ask"]), "ask"),
        (namespace(&["raw", "rawAs"]), "http_raw"),
        (namespace(&["sqli"]), "http_raw"),
        (namespace(&["attacker"]), "attacker_origin"),
        (namespace(&["page", "pageAs"]), "dom"),
        (namespace(&["ws"]), "websocket"),
        (namespace(&["sse"]), "sse"),
        (namespace(&["frame"]), "dom_frame"),
        (namespace(&["grpc"]), "grpc"),
        (namespace(&["socket"]), SOCKET_CAPABILITY),
        (namespace(&["cli"]), CLI_CAPABILITY),
        (namespace(&["file"]), FILE_CAPABILITY),
        (namespace(&["sealed"]), SEALED_CAPABILITY),
        (namespace(&["marker"]), MARKER_CAPABILITY),
        (namespace(&["dns"]), DNS_CAPABILITY),
        (namespace(&["app"]), APP_CAPABILITY),
        (namespace(&["ssh"]), SSH_CAPABILITY),
        (namespace(&["chain"]), CHAIN_CAPABILITY),
    ]
});

static IPC: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?:\bcxg\s*\.\s*ipc\s*\.\s*\w+\s*\(|\bcxg\s*\[\s*["']\s*ipc\s*["']\s*\]\s*\.\s*\w+\s*\(|\{\s*ipc\s*\}\s*=\s*cxg)"#,
    )
    .unwrap()
});

/// Every `cxg.<namespace>` the Python bridge offers beyond `fetch`/`fetchAs`. The
/// runner stubs each so a kit that reaches one at runtime fails by name.
pub const BRIDGE_NAMESPACES: &[&str] = &[
    "mail",
    "totp",
    "ask",
    "raw",
    "rawAs",
    "sqli",
    "attacker",
    "page",
    "pageAs",
    "ws",
    "sse",
    "frame",
    "grpc",
    "ipc",
    "oast",
    "race",
    "oracle",
    "socket",
    "artifacts",
    "cli",
    "file",
    "sealed",
    "marker",
    "dns",
    "app",
    "ssh",
    "chain",
];

/// `cxg.cli`: run the program target.
pub const CLI_CAPABILITY: &str = "cli";
/// `cxg.file`: read back what the program target left in its home.
pub const FILE_CAPABILITY: &str = "file";

/// `cxg.sealed`: name a value cxg sealed out of a response without having been shown it.
pub const SEALED_CAPABILITY: &str = "sealed";

/// `cxg.socket`: raw bytes on a TCP, TLS or UDP socket cxg holds.
pub const SOCKET_CAPABILITY: &str = "raw_socket";

/// `cxg.marker`: plant a marker cxg minted and learn where it came back.
pub const MARKER_CAPABILITY: &str = "marker";

/// `cxg.dns`: a DNS question or zone transfer cxg asks itself.
pub const DNS_CAPABILITY: &str = "dns";

/// `cxg.app`: an expression evaluated inside a desktop app cxg launched, as the identity whose
/// data directory it was given.
pub const APP_CAPABILITY: &str = "app";

/// `cxg.ssh`: a command run on an SSH server, as the identity whose key logs in.
pub const SSH_CAPABILITY: &str = "ssh";

/// `cxg.chain`: an EVM chain over JSON-RPC, with transactions cxg signs as the identity whose
/// wallet key it holds.
pub const CHAIN_CAPABILITY: &str = "chain";

/// The capabilities the native runtime offers today.
pub const NATIVE_CAPABILITIES: &[&str] = &[
    "http",
    "http_raw",
    "websocket",
    "cli",
    "file",
    "sealed",
    "marker",
    "raw_socket",
    "grpc",
    "sse",
    "dns",
    "app",
    "ssh",
    "chain",
];

/// The bridge namespaces the native runner implements. Every other one in
/// `BRIDGE_NAMESPACES` is stubbed, and a kit that names one is skipped before it runs.
pub const NATIVE_NAMESPACES: &[&str] = &[
    "raw", "rawAs", "sqli", "oracle", "race", "oast", "ws", "cli", "file", "sealed", "marker",
    "socket", "grpc", "sse", "dns", "app", "ssh", "chain",
];

/// One matcher per bridge namespace, built the way the capability matchers are.
static BRIDGE_USES: LazyLock<Vec<(&'static str, Regex)>> = LazyLock::new(|| {
    BRIDGE_NAMESPACES
        .iter()
        .map(|ns| (*ns, namespace(&[ns])))
        .collect()
});

/// The bridge namespaces the native runner does not implement yet.
pub fn unported_namespaces() -> Vec<&'static str> {
    BRIDGE_NAMESPACES
        .iter()
        .copied()
        .filter(|ns| !NATIVE_NAMESPACES.contains(ns))
        .collect()
}

/// One kit file.
#[derive(Debug, Clone)]
pub struct Kit {
    /// Where it was staged.
    pub path: PathBuf,
    /// Its source.
    pub source: String,
    /// Its headers.
    pub meta: HashMap<String, String>,
    /// A kit in a language other than JavaScript, which reaches cxg through the kit endpoint
    /// rather than the Node runner.
    pub endpoint: bool,
}

/// `{role: profile}` in declaration order.
pub type Roles = Vec<(String, String)>;

struct Pairs(Vec<(String, Value)>);

impl<'de> Deserialize<'de> for Pairs {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Pairs;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an object")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Pairs, A::Error> {
                let mut out = Vec::new();
                while let Some((k, v)) = map.next_entry::<String, Value>()? {
                    out.push((k, v));
                }
                Ok(Pairs(out))
            }
        }
        d.deserialize_map(V)
    }
}

impl Kit {
    /// Read a kit's headers.
    pub fn parse(path: &Path) -> std::io::Result<Self> {
        let source = std::fs::read_to_string(path)?;
        let endpoint = !is_js_path(path);
        let headers = if endpoint {
            header_view(&source)
        } else {
            source.clone()
        };
        let mut meta = HashMap::new();
        for line in headers.lines() {
            if let Some(m) = META.captures(line.trim()) {
                meta.insert(m[1].to_lowercase(), m[2].trim().to_string());
            }
        }
        Ok(Self {
            path: path.to_path_buf(),
            source,
            meta,
            endpoint,
        })
    }

    /// `@id`, else the file stem.
    pub fn id(&self) -> String {
        self.meta.get("id").cloned().unwrap_or_else(|| {
            self.path
                .file_stem()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default()
        })
    }

    /// `@vuln_class`, else `unknown`.
    pub fn vuln_class(&self) -> String {
        self.meta
            .get("vuln_class")
            .cloned()
            .unwrap_or_else(|| "unknown".into())
    }

    /// `@severity`, else `medium`.
    pub fn severity(&self) -> String {
        self.meta
            .get("severity")
            .cloned()
            .unwrap_or_else(|| "medium".into())
    }

    /// Named identities, or `None` for the legacy count contract.
    pub fn identity_requirements(&self) -> Result<Option<Roles>, String> {
        let Some(raw) = self.meta.get("requires_identities") else {
            return Ok(None);
        };
        let pairs: Pairs = serde_json::from_str(raw).map_err(|e| {
            format!("requires_identities must be a JSON role-to-profile object: {e}")
        })?;
        let mut roles: Roles = Vec::new();
        for (role, profile) in pairs.0 {
            if roles.iter().any(|(r, _)| *r == role) {
                return Err(format!(
                    "requires_identities must be a JSON role-to-profile object: duplicate identity role: {role}"
                ));
            }
            if !ROLE.is_match(&role) {
                return Err(format!(
                    "invalid identity role '{role}'; use lowercase snake_case"
                ));
            }
            match profile.as_str() {
                Some(p) if !p.trim().is_empty() && p == p.trim() => {
                    roles.push((role, p.to_string()))
                }
                _ => {
                    return Err(format!(
                        "identity role '{role}' must name a nonempty captured profile"
                    ))
                }
            }
        }
        let distinct: BTreeSet<&String> = roles.iter().map(|(_, p)| p).collect();
        if distinct.len() != roles.len() {
            return Err("requires_identities roles must name distinct captured profiles".into());
        }
        if let Some(count) = self.meta.get("requires_auth_count") {
            let count: i64 = count
                .parse()
                .map_err(|_| "requires_auth_count must be an int".to_string())?;
            let named = roles
                .iter()
                .filter(|(_, p)| p != ANONYMOUS_IDENTITY)
                .count() as i64;
            if count != named {
                return Err("requires_auth_count must match the number of authenticated requires_identities roles".into());
            }
        }
        Ok(Some(roles))
    }

    /// How many authenticated identities the kit needs at once.
    pub fn requires_auth_count(&self) -> i64 {
        match self.identity_requirements() {
            Ok(Some(roles)) => roles
                .iter()
                .filter(|(_, p)| p != ANONYMOUS_IDENTITY)
                .count() as i64,
            Ok(None) => self
                .meta
                .get("requires_auth_count")
                .map_or(Ok(1), |c| c.parse::<i64>())
                .unwrap_or(1),
            Err(_) => 1,
        }
    }

    /// Whether the kit runs as, or names, the clean guest.
    pub fn requires_anonymous(&self) -> bool {
        match self.identity_requirements() {
            Ok(roles) => {
                self.requires_auth_count() == 0
                    || roles.is_some_and(|r| r.iter().any(|(_, p)| p == ANONYMOUS_IDENTITY))
            }
            Err(_) => false,
        }
    }

    /// Explicit `@requires_capability` names plus those its namespace use implies.
    pub fn capabilities(&self) -> BTreeSet<String> {
        let mut caps: BTreeSet<String> = self
            .meta
            .get("requires_capability")
            .map(|raw| {
                raw.split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        if IPC.is_match(&self.source) {
            caps.insert("ipc".into());
        }
        for (pattern, cap) in NAMESPACES.iter() {
            if pattern.is_match(&self.source) {
                caps.insert((*cap).to_string());
            }
        }
        caps
    }

    /// The unported bridge namespaces this kit calls, in `BRIDGE_NAMESPACES` order.
    pub fn unported_namespace_uses(&self) -> Vec<&'static str> {
        BRIDGE_USES
            .iter()
            .filter(|(ns, re)| !NATIVE_NAMESPACES.contains(ns) && re.is_match(&self.source))
            .map(|(ns, _)| *ns)
            .collect()
    }

    /// Whether this kit plants a canary: a JS kit that calls `cxg.oast`, or a kit in another
    /// language that asks the endpoint for an `oast_url`. Either way the run starts a
    /// listener for it.
    pub fn plants_canary(&self) -> bool {
        if self.endpoint {
            self.source.contains("oast_url") || self.capabilities().contains("oast")
        } else {
            self.uses_namespace("oast")
        }
    }

    /// Whether this kit calls the bridge namespace `ns` (`cxg.<ns>`), by the same matcher the
    /// unported-namespace check uses.
    pub fn uses_namespace(&self, ns: &str) -> bool {
        BRIDGE_USES
            .iter()
            .any(|(name, re)| *name == ns && re.is_match(&self.source))
    }

    /// `{file, line}` from the exposure headers, when both are present and the line is an int.
    pub fn exposure_annotation(&self) -> Value {
        match (
            self.meta.get("exposure_file"),
            self.meta.get("exposure_line"),
        ) {
            (Some(file), Some(line)) if !file.is_empty() => match line.parse::<i64>() {
                Ok(line) => serde_json::json!({"file": file.replace('\\', "/"), "line": line}),
                Err(_) => Value::Null,
            },
            _ => Value::Null,
        }
    }

    /// `{level, basis}` from `@route_access`, when declared.
    pub fn route_access(&self) -> Option<Value> {
        let level = self.meta.get("route_access")?.trim().to_lowercase();
        if level.is_empty() {
            return None;
        }
        let basis = self
            .meta
            .get("route_access_basis")
            .map(|b| b.trim().to_lowercase())
            .filter(|b| !b.is_empty());
        Some(serde_json::json!({"level": level, "basis": basis}))
    }

    /// Extra HTTP statuses the kit declares as its guard refusing (`@refusal_statuses`),
    /// beyond the 401/403 the engine already reads as a refusal. Only 4xx statuses are
    /// accepted: a success, a redirect or a server error is never the guard holding.
    ///
    /// @comment -- "Some guards refuse with 400 (input validation), 402 (plan gate) or 404 (resource hidden) rather than 401/403, so the engine could never verify them and every such kit ended inconclusive. The kit names those statuses itself, and the engine still demands an engine-observed entitled control before a refusal counts as refuted."
    pub fn refusal_statuses(&self) -> Result<Vec<u64>, String> {
        let Some(raw) = self.meta.get("refusal_statuses") else {
            return Ok(Vec::new());
        };
        let mut out = Vec::new();
        for part in raw.split(|c: char| c == ',' || c.is_whitespace()) {
            if part.is_empty() {
                continue;
            }
            let status: u64 = part.parse().map_err(|_| {
                format!("refusal_statuses must list HTTP statuses (e.g. 400,402,404): {part:?} is not one")
            })?;
            if !(400..500).contains(&status) {
                return Err(format!(
                    "refusal_statuses may only name 4xx statuses: {status} is not a refusal"
                ));
            }
            if !out.contains(&status) {
                out.push(status);
            }
        }
        if out.is_empty() {
            return Err("refusal_statuses is declared but names no status".into());
        }
        Ok(out)
    }

    /// A header value, or JSON null.
    pub fn header(&self, key: &str) -> Value {
        self.meta
            .get(key)
            .map_or(Value::Null, |v| Value::String(v.clone()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kit(src: &str) -> Kit {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("k.js");
        std::fs::write(&path, src).unwrap();
        Kit::parse(&path).unwrap()
    }

    #[test]
    fn headers_capabilities_and_identities_read_like_python() {
        let k = kit("// @id: a\n// @Vuln_Class: idor\n// @requires_identities: {\"attacker\": \"alice\", \"victim\": \"bob\"}\nasync function cxgProbe(cxg){ const {raw} = cxg; await cxg.page.goto('/'); }\n");
        assert_eq!(k.id(), "a");
        assert_eq!(k.vuln_class(), "idor");
        assert_eq!(k.requires_auth_count(), 2);
        assert!(!k.requires_anonymous());
        let caps: Vec<_> = k.capabilities().into_iter().collect();
        assert_eq!(caps, ["dom", "http_raw"]);
        let dup = kit("// @requires_identities: {\"a\": \"x\", \"a\": \"y\"}\n");
        assert!(dup
            .identity_requirements()
            .unwrap_err()
            .contains("duplicate"));
        let anon = kit("// @requires_auth_count: 0\n");
        assert!(anon.requires_anonymous());
        assert!(kit("").capabilities().is_empty());
        assert_eq!(kit("").requires_auth_count(), 1);
    }

    #[test]
    fn a_kit_in_another_language_declares_its_headers_in_its_own_comments() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("k.py");
        std::fs::write(
            &path,
            "#!/usr/bin/env python3\n# @id: py-idor\n#  @vuln_class: idor\n# @requires_identities: {\"owner\": \"alice\"}\nimport os\nurl = os.environ[\"CERT_X_GEN_KIT_ENDPOINT\"]\n# a note, not a header\n",
        )
        .unwrap();
        let k = Kit::parse(&path).unwrap();
        assert!(k.endpoint);
        assert_eq!(k.id(), "py-idor");
        assert_eq!(k.vuln_class(), "idor");
        assert_eq!(k.requires_auth_count(), 1);
        assert!(uses_endpoint(&path, &k.source));
        // The same name in a JS file does not make it an endpoint kit, and a file that never
        // names the endpoint is an ordinary template.
        assert!(!uses_endpoint(Path::new("k.js"), &k.source));
        assert!(!uses_endpoint(&path, "# @id: x\nprint('hi')\n"));
        assert!(!kit("// @id: a\n").endpoint);
    }

    #[test]
    fn refusal_statuses_accept_only_4xx() {
        let k = kit("// @refusal_statuses: 400, 402 404 402\n");
        assert_eq!(k.refusal_statuses().unwrap(), vec![400, 402, 404]);
        assert!(kit("// @id: a\n").refusal_statuses().unwrap().is_empty());
        assert!(kit("// @refusal_statuses: 200\n")
            .refusal_statuses()
            .is_err());
        assert!(kit("// @refusal_statuses: 500\n")
            .refusal_statuses()
            .is_err());
        assert!(kit("// @refusal_statuses: nope\n")
            .refusal_statuses()
            .is_err());
        assert!(kit("// @refusal_statuses: ,\n").refusal_statuses().is_err());
    }
}
