//! The gate a supplied kit passes before it may run (`pentest/scan_replay.py` `prepare`, with
//! `pentest/validator.py` `validate`, ported for the native runtime).
//!
//! A kit is refused, not run, when its source fails static validation, when it carries no
//! current `// @attach_scheme: path` review stamp, or when it needs more captured identities
//! than `--auth` supplied. A refusal is a row in `probe_refusals`, as in Python, so the
//! scan reports it as "probe refused" and never as a result. `--auth` is narrowed first to
//! the profiles that load as web identities, as 1.8.0 did.
//!
//! The validator is a conservative backstop, not a JavaScript sandbox: the runner's own
//! `vm` context and the RPC are what keep a kit off the network. Its error strings are
//! Python's, word for word, and `tests/kit_preflight_parity.rs` holds them to vectors
//! generated from `validator.py`.
//!
//! @comment -- "Python's regexes use lookahead and backreferences, which the regex crate does not have. Each of the three is rewritten as an explicit check after the match, and each rewrite is argued where it sits: the lookahead in the property-label mask is kept by re-emitting the consumed colon, the negative lookahead after a destructuring `=` is a check on the next character (no match can start inside the skipped text, because the braces exclude one), and the alias lookahead is the whitespace-run rule its backtracking amounts to."

use regex::Regex;
use serde_json::Value;
use std::path::Path;
use std::sync::LazyLock;

/// `ATTACH_SCHEME` in `js_generator.py`.
pub const ATTACH_SCHEME: &str = "path";

/// `REQUIRED_META`.
const REQUIRED_META: &[&str] = &["id", "vuln_class"];

/// `_ARTIFACT_NAME_RX`.
static ARTIFACT_NAME: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[a-z0-9_]{1,40}$").unwrap());

/// `_META_RX`, matched at the start of a stripped line.
static META: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^//\s*@(\w+):\s*(.*)").unwrap());

/// `_ATTACH_STAMP_RX` (`re.MULTILINE`).
static ATTACH_STAMP: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?m)^//\s*@attach_scheme:\s*(\S+)").unwrap());

/// `_RAW_IPC_PATTERN`.
static RAW_IPC: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bipcRenderer\s*\.\s*(?:invoke|send|sendSync)\s*\(").unwrap());

/// `_JS_TEXT`: comments and string literals.
static JS_TEXT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"//[^\n]*|/\*[\s\S]*?\*/|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`"#)
        .unwrap()
});

/// `_ENGINE_FETCH`.
static ENGINE_FETCH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"\b(?:cxg|window\s*\.\s*__cxg)\s*(?:\.\s*fetch(?:As)?\b|\[\s*["'`]fetch(?:As)?["'`]\s*\])"#)
        .unwrap()
});

/// `_SCRIPT_FACTORY`.
const SCRIPT_FACTORY: &str = r#"(?:\bcreateElement|\[\s*["'`]createElement["'`]\s*\])\s*\("#;

/// `_SCRIPT_FACTORY + r"\s*$"`, searched in the text before a literal.
static SCRIPT_FACTORY_TAIL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(&format!(r"{SCRIPT_FACTORY}\s*$")).unwrap());

/// `_NATIVE_NAMES`.
const NATIVE_NAMES: &str = "fetch|XMLHttpRequest|WebSocket|EventSource|sendBeacon";

/// `_NATIVE_PROPERTY_LABEL` without its `(?=\s*:)`: the whitespace and colon are captured
/// and put back, so the text they cover is unchanged and the next match starts after them,
/// where the lookahead form would also start it (no `[,{]` can sit inside `\s*:`).
static NATIVE_PROPERTY_LABEL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r#"([,{{]\s*)(\b(?:{NATIVE_NAMES})\b|\[\s*["'`](?:{NATIVE_NAMES})["'`]\s*\])(\s*:)"#
    ))
    .unwrap()
});

/// `const <alias> = cxg` up to the point `(?=[;,\n]|$)` is checked by [`alias_ends`].
static ENGINE_ALIAS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\bconst\s+([A-Za-z_$][\w$]*)\s*=\s*(?:cxg|window\s*\.\s*__cxg)").unwrap()
});

/// `\{([^{}]*)\}\s*=` with `(?!=)` checked on the next character.
static DESTRUCTURE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\{([^{}]*)\}\s*=").unwrap());

static NATIVE_NAME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(&format!(r"\b(?:{NATIVE_NAMES})\b")).unwrap());

static FETCH_DESTRUCTURE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\{\s*fetch(?:\s*:\s*[\w$]+)?\s*\}\s*=\s*cxg\b").unwrap());

/// `_NATIVE_NETWORK`.
static NATIVE_NETWORK: LazyLock<Vec<(Regex, &'static str)>> = LazyLock::new(|| {
    vec![
        (Regex::new(r"\bfetch\b").unwrap(), "cxg.fetch(path, opts) or cxg.fetchAs(idx, path, opts)"),
        (Regex::new(r"\bXMLHttpRequest\b").unwrap(), "cxg.fetch or cxg.raw"),
        (Regex::new(r"\bWebSocket\b").unwrap(), "cxg.ws.exchange"),
        (Regex::new(r"\bEventSource\b").unwrap(), "cxg.sse.collect"),
        (Regex::new(r"\bsendBeacon\b").unwrap(), "cxg.fetch"),
        (
            Regex::new(r"\bimport\s*\(").unwrap(),
            "cxg.fetch to read content; keep probe code in cxgProbe",
        ),
        (
            Regex::new(&format!(r#"(?i){SCRIPT_FACTORY}\s*["'`]script["'`]"#)).unwrap(),
            "cxg.page.probeXss or cxg.frame.probeXss",
        ),
        (
            Regex::new(r#"\bdocument\s*(?:\.\s*(?:write|writeln)\b|\[\s*["'`](?:write|writeln)["'`]\s*\])|\b(?:insertAdjacentHTML|createContextualFragment)\s*\(|\.\s*(?:innerHTML|outerHTML|srcdoc)\s*="#)
                .unwrap(),
            "cxg.page.probeXss or cxg.frame.probeXss",
        ),
    ]
});

/// `_DESTRUCTIVE_LITERAL_PATTERNS`, case-insensitive.
static DESTRUCTIVE: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    [
        r#"['"`][^'"`]*?/delete[-_]?all[^'"`]*['"`]"#,
        r#"['"`][^'"`]*?/wipe[^'"`]*['"`]"#,
        r#"['"`][^'"`]*?/purge[^'"`]*['"`]"#,
        r#"['"`][^'"`]*?/drop[-_]?(?:db|database|table|all)[^'"`]*['"`]"#,
        r#"['"`][^'"`]*?/reset[-_]?(?:all|db|database)[^'"`]*['"`]"#,
        r#"['"`][^'"`]*?/factory[-_]?reset[^'"`]*['"`]"#,
    ]
    .iter()
    .map(|p| Regex::new(&format!("(?i){p}")).unwrap())
    .collect()
});

static PROBE_ENTRY: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\basync\s+function\s+cxgProbe\s*\(").unwrap());

static HTTP_CALL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bcxg\s*\.\s*(fetchAs|fetch|rawAs|raw)\s*\(").unwrap());

static LITERAL_SCALAR: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:null|undefined|true|false|[-+]?[0-9]+(?:\.[0-9]+)?)$").unwrap()
});

static ROLE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[a-z][a-z0-9_]*$").unwrap());

/// `parse_meta`: every `// @key: value` line, keys lowercased, the last one winning.
pub fn parse_meta(source: &str) -> Vec<(String, String)> {
    let mut meta: Vec<(String, String)> = Vec::new();
    for line in py_lines(source) {
        if let Some(c) = META.captures(line.trim()) {
            let key = c[1].to_lowercase();
            let value = c[2].trim().to_string();
            match meta.iter_mut().find(|(k, _)| *k == key) {
                Some(slot) => slot.1 = value,
                None => meta.push((key, value)),
            }
        }
    }
    meta
}

/// `str.splitlines()` for the separators a kit can carry.
fn py_lines(source: &str) -> impl Iterator<Item = &str> {
    source.split([
        '\n', '\r', '\x0b', '\x0c', '\x1c', '\x1d', '\x1e', '\u{85}', '\u{2028}', '\u{2029}',
    ])
}

fn get<'a>(meta: &'a [(String, String)], key: &str) -> Option<&'a str> {
    meta.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
}

/// `parse_artifact_names`.
fn artifact_names(raw: &str) -> Vec<&str> {
    raw.split(',')
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .collect()
}

/// `int()` over a header value, for the forms a header carries.
fn py_int(raw: &str) -> Option<i64> {
    let t = raw.trim();
    let (sign, digits) = match t.strip_prefix('-') {
        Some(d) => (-1, d),
        None => (1, t.strip_prefix('+').unwrap_or(t)),
    };
    if digits.is_empty()
        || digits.starts_with('_')
        || digits.ends_with('_')
        || digits.contains("__")
        || !digits.chars().all(|c| c.is_ascii_digit() || c == '_')
    {
        return None;
    }
    digits
        .replace('_', "")
        .parse::<i64>()
        .ok()
        .map(|n| sign * n)
}

/// `identity_requirements(meta)`: `Ok(None)` for the legacy count contract.
fn identity_requirements(
    meta: &[(String, String)],
) -> Result<Option<Vec<(String, String)>>, String> {
    let Some(raw) = get(meta, "requires_identities") else {
        return Ok(None);
    };
    let prefix = "requires_identities must be a JSON role-to-profile object";
    let value: Value = serde_json::from_str(raw).map_err(|e| format!("{prefix}: {e}"))?;
    let Value::Object(_) = value else {
        return Err(prefix.into());
    };
    // Duplicate keys are an error in Python; serde keeps the last, so read the pairs again.
    let mut roles: Vec<(String, String)> = Vec::new();
    for (role, profile) in object_pairs(raw).unwrap_or_default() {
        if roles.iter().any(|(r, _)| *r == role) {
            return Err(format!("{prefix}: duplicate identity role: {role}"));
        }
        roles.push((role, profile.to_string()));
    }
    let mut out = Vec::new();
    for (role, profile) in &roles {
        if !ROLE.is_match(role) {
            return Err(format!(
                "invalid identity role {}; use lowercase snake_case",
                py_repr(role)
            ));
        }
        let profile: Value = serde_json::from_str(profile).unwrap_or(Value::Null);
        let Some(name) = profile
            .as_str()
            .filter(|s| !s.trim().is_empty() && *s == s.trim())
        else {
            return Err(format!(
                "identity role {} must name a nonempty captured profile",
                py_repr(role)
            ));
        };
        out.push((role.clone(), name.to_string()));
    }
    let distinct: std::collections::HashSet<&str> = out.iter().map(|(_, p)| p.as_str()).collect();
    if distinct.len() != out.len() {
        return Err("requires_identities roles must name distinct captured profiles".into());
    }
    if let Some(count) = get(meta, "requires_auth_count") {
        let count = py_int(count).ok_or("requires_auth_count must be an int")?;
        let authenticated = out.iter().filter(|(_, p)| p != "anonymous").count() as i64;
        if count != authenticated {
            return Err(
                "requires_auth_count must match the number of authenticated requires_identities roles"
                    .into(),
            );
        }
    }
    Ok(Some(out))
}

/// The top-level members of a JSON object in source order, each value as raw JSON text.
fn object_pairs(raw: &str) -> Option<Vec<(String, String)>> {
    let mut de = serde_json::Deserializer::from_str(raw);
    struct Pairs(Vec<(String, String)>);
    impl<'de> serde::Deserialize<'de> for Pairs {
        fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            struct V;
            impl<'de> serde::de::Visitor<'de> for V {
                type Value = Pairs;
                fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    f.write_str("an object")
                }
                fn visit_map<A: serde::de::MapAccess<'de>>(
                    self,
                    mut m: A,
                ) -> Result<Pairs, A::Error> {
                    let mut out = Vec::new();
                    while let Some((k, v)) = m.next_entry::<String, Value>()? {
                        out.push((k, v.to_string()));
                    }
                    Ok(Pairs(out))
                }
            }
            d.deserialize_map(V)
        }
    }
    serde::Deserialize::deserialize(&mut de)
        .ok()
        .map(|Pairs(p)| p)
}

/// `repr()` of a str.
fn py_repr(s: &str) -> String {
    let quote = if s.contains('\'') && !s.contains('"') {
        '"'
    } else {
        '\''
    };
    let mut out = String::from(quote);
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c == quote => {
                out.push('\\');
                out.push(c);
            }
            c if (c as u32) < 0x20 || c as u32 == 0x7f => {
                out.push_str(&format!("\\x{:02x}", c as u32))
            }
            c => out.push(c),
        }
    }
    out.push(quote);
    out
}

/// Whether the text after a `const a = cxg` match satisfies `\s*(?=[;,\n]|$)`. The greedy
/// `\s*` backtracks over the whitespace run, so the lookahead holds when the run contains a
/// newline, when the run reaches the end (`$` also allows one final newline), or when the
/// run is followed by `;` or `,`.
fn alias_ends(rest: &str) -> bool {
    let ws: String = rest.chars().take_while(|c| c.is_whitespace()).collect();
    let after = &rest[ws.len()..];
    ws.contains('\n') || after.is_empty() || after.starts_with([';', ','])
}

/// `_network_source`.
fn network_source(source: &str) -> String {
    let mut code = String::new();
    let mut end = 0;
    for m in JS_TEXT.find_iter(source) {
        code.push_str(&source[end..m.start()]);
        let value = m.as_str();
        let before = code.trim_end();
        let keep = !value.starts_with("//")
            && !value.starts_with("/*")
            && (before.ends_with('[') || SCRIPT_FACTORY_TAIL.is_match(before));
        if keep {
            code.push_str(value);
        } else {
            code.extend(std::iter::repeat_n(' ', value.chars().count()));
        }
        end = m.end();
    }
    code.push_str(&source[end..]);
    let aliases: Vec<String> = ENGINE_ALIAS
        .captures_iter(&code)
        .filter(|c| alias_ends(&code[c.get(0).unwrap().end()..]))
        .map(|c| c[1].to_string())
        .collect();
    for alias in aliases {
        let re = Regex::new(&format!(
            r#"\b{}\s*(?:\.\s*fetch(?:As)?\b|\[\s*["'`]fetch(?:As)?["'`]\s*\])"#,
            regex::escape(&alias)
        ))
        .unwrap();
        code = re.replace_all(&code, "").into_owned();
    }
    code = ENGINE_FETCH.replace_all(&code, "").into_owned();
    code = FETCH_DESTRUCTURE.replace_all(&code, "").into_owned();
    let mut bindings = Vec::new();
    for c in DESTRUCTURE.captures_iter(&code) {
        let next = code[c.get(0).unwrap().end()..].chars().next();
        if next == Some('=') {
            continue;
        }
        for name in NATIVE_NAME.find_iter(&c[1]) {
            bindings.push(name.as_str().to_string());
        }
    }
    let masked = NATIVE_PROPERTY_LABEL.replace_all(&code, |c: &regex::Captures<'_>| {
        format!("{}{}{}", &c[1], " ".repeat(c[2].chars().count()), &c[3])
    });
    format!("{masked} {}", bindings.join(" "))
}

/// The kind of a literal argument, or `None` for an expression the bridge checks at runtime.
fn literal_kind(value: &str) -> Option<&'static str> {
    let chars: Vec<char> = value.chars().collect();
    if chars.len() >= 2
        && matches!(chars[0], '"' | '\'' | '`')
        && chars[chars.len() - 1] == chars[0]
        && chars[1..chars.len() - 1].iter().all(|c| *c == ' ')
    {
        return Some("string");
    }
    if LITERAL_SCALAR.is_match(value) {
        return Some(match value {
            "null" => "null",
            "undefined" => "undefined",
            "true" => "true",
            "false" => "false",
            _ => "number",
        });
    }
    if value.starts_with(['{', '[']) {
        let mut depth = 0i32;
        for (i, c) in chars.iter().enumerate() {
            if matches!(c, '[' | '{' | '(') {
                depth += 1;
            } else if matches!(c, ']' | '}' | ')') {
                depth -= 1;
                if depth == 0 {
                    if chars[i + 1..].iter().collect::<String>().trim().is_empty() {
                        return Some(if chars[0] == '{' { "object" } else { "array" });
                    }
                    break;
                }
            }
        }
    }
    None
}

/// `_literal_http_argument_errors`.
fn literal_http_argument_errors(source: &str) -> Vec<String> {
    let code = JS_TEXT.replace_all(source, |c: &regex::Captures<'_>| {
        let text = c.get(0).unwrap().as_str();
        let n = text.chars().count();
        if text.starts_with("//") || text.starts_with("/*") {
            return " ".repeat(n);
        }
        let first = text.chars().next().unwrap();
        let last = text.chars().last().unwrap();
        if n == 1 {
            return format!("{first}{last}");
        }
        format!("{first}{}{last}", " ".repeat(n.saturating_sub(2)))
    });
    let chars: Vec<char> = code.chars().collect();
    let byte_to_char = |b: usize| code[..b].chars().count();
    let mut out = Vec::new();
    for call in HTTP_CALL.captures_iter(&code) {
        let name = call[1].to_string();
        let mut args: Vec<String> = Vec::new();
        let mut stack = Vec::new();
        let open = byte_to_char(call.get(0).unwrap().end());
        let mut start = open;
        let mut closed = false;
        for i in open..chars.len() {
            let c = chars[i];
            if matches!(c, '(' | '[' | '{') {
                stack.push(c);
            } else if c == ')' && stack.is_empty() {
                let tail: String = chars[start..i]
                    .iter()
                    .collect::<String>()
                    .trim()
                    .to_string();
                if !tail.is_empty() || !args.is_empty() {
                    args.push(tail);
                }
                closed = true;
                break;
            } else if matches!(c, ')' | ']' | '}') {
                stack.pop();
            } else if c == ',' && stack.is_empty() {
                args.push(
                    chars[start..i]
                        .iter()
                        .collect::<String>()
                        .trim()
                        .to_string(),
                );
                start = i + 1;
            }
        }
        if !closed {
            continue;
        }
        let as_call = name.ends_with("As");
        let path_idx = usize::from(as_call);
        let mut invalid = !(path_idx < args.len() && args.len() <= path_idx + 2);
        if args.len() > path_idx {
            let path = &args[path_idx];
            invalid |= path.is_empty() || !matches!(literal_kind(path), None | Some("string"));
        }
        if as_call && !args.is_empty() {
            let kind = literal_kind(&args[0]);
            invalid |= !matches!(kind, None | Some("number"));
            if kind == Some("number") {
                let n: f64 = args[0].parse().unwrap_or(f64::NAN);
                invalid |= n.fract() != 0.0 || n < 0.0;
            }
        }
        if args.len() > path_idx + 1 {
            invalid |= !matches!(
                literal_kind(&args[path_idx + 1]),
                None | Some("object") | Some("null") | Some("undefined")
            );
        }
        if invalid {
            let signature = if as_call {
                "idx, path, opts"
            } else {
                "path, opts"
            };
            out.push(format!(
                "cxg.{name}({signature}) requires a string path and an optional options object{}; pass {{method, body, headers}} as options, not as the path",
                if as_call { "; idx must be a non-negative integer" } else { "" }
            ));
        }
    }
    out
}

/// Python's `s[:n]` over characters.
fn chars_prefix(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

/// `validate(source, destructive_ok).errors`. The warnings never refuse a kit, so they are
/// not ported.
pub fn validate(source: &str, destructive_ok: bool) -> Vec<String> {
    let mut errors = Vec::new();
    let meta = parse_meta(source);
    for key in REQUIRED_META {
        if get(&meta, key).is_none() {
            errors.push(format!("missing required metadata: @{key}"));
        }
    }
    for key in ["provides", "requires_artifact"] {
        let Some(raw) = get(&meta, key) else { continue };
        let names = artifact_names(raw);
        if names.is_empty() {
            errors.push(format!(
                "@{key} is present but names no artifact. Either name at least one artifact (comma-separated) or remove the header — an empty declaration means the engine schedules nothing around this template while its cxg.chain calls are refused as undeclared."
            ));
            continue;
        }
        for name in names {
            if !ARTIFACT_NAME.is_match(name) {
                errors.push(format!(
                    "invalid artifact name '{}' in @{key}: artifact names must match [a-z0-9_]{{1,40}}. The name is matched verbatim against every cxg.chain.put/get, so a name that differs by a character is a chain that never forms.",
                    chars_prefix(name, 60)
                ));
            }
        }
    }
    if RAW_IPC.is_match(source) {
        errors.push("raw ipcRenderer call detected. Templates must use cxg.ipc.invoke(channel, ...) or cxg.ipc.invokeAs(idx, channel, ...) — raw ipcRenderer bypasses the scope budget and the audit log.".into());
    }
    if !PROBE_ENTRY.is_match(source) {
        errors.push("missing required `async function cxgProbe(cxg)` definition".into());
    }
    errors.extend(literal_http_argument_errors(source));
    let network = network_source(source);
    for (pattern, primitive) in NATIVE_NETWORK.iter() {
        if let Some(m) = pattern.find(&network) {
            errors.push(format!(
                "native network access ({}) is forbidden; use {primitive} instead",
                m.as_str()
            ));
        }
    }
    if !destructive_ok {
        for pattern in DESTRUCTIVE.iter() {
            if let Some(m) = pattern.find(source) {
                errors.push(format!(
                    "template contains destructive endpoint literal: {} — pass --destructive-ok to allow",
                    chars_prefix(m.as_str(), 80)
                ));
            }
        }
    }
    if let Err(e) = identity_requirements(&meta) {
        errors.push(e);
    }
    if let Some(raw) = get(&meta, "requires_auth_count") {
        match py_int(raw) {
            Some(n) if n < 0 => errors.push(format!("requires_auth_count must be >= 0, got: {n}")),
            Some(_) => {}
            None => errors.push(format!("requires_auth_count must be an int, got: {raw}")),
        }
    }
    errors
}

/// `_carries_current_stamp`.
pub fn carries_current_stamp(source: &str) -> bool {
    ATTACH_STAMP
        .captures(source)
        .is_some_and(|c| &c[1] == ATTACH_SCHEME)
}

/// `required_auth_count(meta)`, for a kit that passed validation.
fn required_auth_count(meta: &[(String, String)]) -> i64 {
    match identity_requirements(meta) {
        Ok(Some(roles)) => roles.iter().filter(|(_, p)| p != "anonymous").count() as i64,
        Ok(None) => get(meta, "requires_auth_count")
            .map_or(Some(1), py_int)
            .unwrap_or(1),
        Err(_) => 1,
    }
}

/// Why a supplied kit may not run, or `None` when it may (`scan_replay.prepare`'s loop body).
/// `usable` is the number of `--auth` profiles that load as web identities.
pub fn refusal(source: &str, destructive_ok: bool, usable: usize) -> Option<String> {
    let errors = validate(source, destructive_ok);
    if !errors.is_empty() {
        return Some(errors.join("; "));
    }
    if !carries_current_stamp(source) {
        return Some(
            "missing current // @attach_scheme: path header; review and stamp this supplied probe before replay"
                .into(),
        );
    }
    let need = required_auth_count(&parse_meta(source));
    if need > usable as i64 {
        return Some(format!(
            "requires {need} captured authenticated identities; {usable} usable identities were supplied with --auth"
        ));
    }
    None
}

// @comment -- "A kit in another language is held to the header contract a JS kit is (required headers, the review stamp, the identities it names, no destructive literal without --destructive-ok) but not to the JS-only rules: it reaches the target only through the kit endpoint, and what it does there is what cxg judges."
/// Why a supplied kit in a language other than JavaScript may not run, or `None` when it may.
/// Its headers may be written in `#` comments; the rules that read JavaScript (the
/// `cxgProbe` entry, the banned browser primitives) do not apply to it.
pub fn endpoint_refusal(source: &str, destructive_ok: bool, usable: usize) -> Option<String> {
    let headers = super::kit::header_view(source);
    let meta = parse_meta(&headers);
    let mut errors = Vec::new();
    for key in REQUIRED_META {
        if get(&meta, key).is_none() {
            errors.push(format!("missing required metadata: @{key}"));
        }
    }
    if !destructive_ok {
        for pattern in DESTRUCTIVE.iter() {
            if let Some(m) = pattern.find(source) {
                errors.push(format!(
                    "template contains destructive endpoint literal: {} — pass --destructive-ok to allow",
                    chars_prefix(m.as_str(), 80)
                ));
            }
        }
    }
    if let Err(e) = identity_requirements(&meta) {
        errors.push(e);
    }
    if let Some(raw) = get(&meta, "requires_auth_count") {
        match py_int(raw) {
            Some(n) if n < 0 => errors.push(format!("requires_auth_count must be >= 0, got: {n}")),
            Some(_) => {}
            None => errors.push(format!("requires_auth_count must be an int, got: {raw}")),
        }
    }
    if !errors.is_empty() {
        return Some(errors.join("; "));
    }
    if !carries_current_stamp(&headers) {
        return Some(
            "missing current @attach_scheme: path header; review and stamp this supplied kit before replay"
                .into(),
        );
    }
    let need = required_auth_count(&meta);
    if need > usable as i64 {
        return Some(format!(
            "requires {need} captured authenticated identities; {usable} usable identities were supplied with --auth"
        ));
    }
    None
}

/// The template id a refusal row names: `@id`, else the file stem.
pub fn template_id(source: &str, path: &Path) -> String {
    get(&parse_meta(&super::kit::header_view(source)), "id")
        .map(str::to_string)
        .unwrap_or_else(|| {
            path.file_stem()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default()
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    const OK: &str = "// @id: a\n// @vuln_class: idor\n// @attach_scheme: path\nasync function cxgProbe(cxg) { return []; }\n";

    #[test]
    fn a_kit_in_another_language_is_held_to_the_header_contract_only() {
        let py = "# @id: a\n# @vuln_class: idor\n# @attach_scheme: path\nimport os\nos.environ['CERT_X_GEN_KIT_ENDPOINT']\n";
        assert_eq!(endpoint_refusal(py, false, 1), None);
        assert_eq!(template_id(py, Path::new("x.py")), "a");
        assert!(
            endpoint_refusal(&py.replace("# @attach_scheme: path\n", ""), false, 1)
                .unwrap()
                .contains("@attach_scheme")
        );
        assert!(endpoint_refusal(&py.replace("# @id: a\n", ""), false, 1)
            .unwrap()
            .contains("@id"));
        let wipe = format!("{py}requests.post('/api/wipe')\n");
        assert!(endpoint_refusal(&wipe, false, 1)
            .unwrap()
            .contains("destructive"));
        assert_eq!(endpoint_refusal(&wipe, true, 1), None);
        assert!(endpoint_refusal(py, false, 0)
            .unwrap()
            .starts_with("requires 1 captured"));
    }

    #[test]
    fn a_reviewed_kit_passes_and_an_unstamped_one_is_refused() {
        assert_eq!(refusal(OK, false, 1), None);
        let unstamped = OK.replace("// @attach_scheme: path\n", "");
        assert!(refusal(&unstamped, false, 1)
            .unwrap()
            .contains("@attach_scheme"));
        let other = OK.replace("path", "basename");
        assert!(refusal(&other, false, 1).is_some());
        assert!(refusal(OK, false, 0)
            .unwrap()
            .starts_with("requires 1 captured"));
    }

    #[test]
    fn lookaround_rewrites_hold() {
        // A property label named after a native global is data, not a call.
        assert!(validate(&OK.replace("return []", "return [{fetch: 1}]"), false).is_empty());
        // An alias of the engine namespace may call its fetch; a later line counts as an end.
        let alias = OK.replace(
            "return []",
            "const c = cxg\n  await c.fetch('/x'); return []",
        );
        assert!(
            validate(&alias, false).is_empty(),
            "{:?}",
            validate(&alias, false)
        );
        // Destructuring a native global copies it and is caught, `==` is a comparison.
        let copied = OK.replace("return []", "const {fetch: f} = globalThis; return []");
        assert_eq!(validate(&copied, false).len(), 1);
        assert!(alias_ends("  \n x"));
        assert!(alias_ends(" ;"));
        assert!(!alias_ends("Foo;"));
        assert_eq!(literal_kind("'  '"), Some("string"));
        assert_eq!(literal_kind("'a'"), None);
        assert_eq!(literal_kind("{a: 1}"), Some("object"));
        assert_eq!(literal_kind("-2"), Some("number"));
    }
}
