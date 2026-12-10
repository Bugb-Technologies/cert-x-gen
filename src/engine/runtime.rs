//! What a template needs installed before it can run, and whether it is there.
//!
//! Every language engine runs its template through an interpreter or compiler
//! on `PATH`, and a template may also declare extra programs with `@runtime`
//! (an emulator bridge, a browser, a container CLI). A template whose runtime is
//! missing cannot reach a verdict, so the executor records it as skipped with
//! `runtime-unavailable(...)` before running it: a missing tool must read as
//! "could not test", never as "refuted" or as a scan error.
//!
//! The lookup is a `PATH` search, not an execution. A declared name is never
//! run here; only `bravos-cxg capabilities` asks a language runtime for its version.

use crate::types::TemplateLanguage;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

/// Every language, in the order `bravos-cxg capabilities` reports them.
pub const LANGUAGES: [TemplateLanguage; 12] = [
    TemplateLanguage::Yaml,
    TemplateLanguage::Python,
    TemplateLanguage::JavaScript,
    TemplateLanguage::Shell,
    TemplateLanguage::Go,
    TemplateLanguage::Rust,
    TemplateLanguage::Ruby,
    TemplateLanguage::Perl,
    TemplateLanguage::Php,
    TemplateLanguage::Java,
    TemplateLanguage::C,
    TemplateLanguage::Cpp,
];

/// The programs a language's engine needs. Every group is required; any one
/// program in a group satisfies it (the C engine takes gcc or clang).
///
/// Kept in step with the engines' own commands: `python3`, `node`, `/bin/bash`,
/// `go`, `rustc`, `javac` + `java`, `gcc`/`clang`, `g++`/`clang++`. YAML runs
/// inside cxg and needs nothing.
pub fn language_requirements(language: &TemplateLanguage) -> &'static [&'static [&'static str]] {
    match language {
        TemplateLanguage::Yaml => &[],
        TemplateLanguage::Python => &[&["python3"]],
        TemplateLanguage::JavaScript => &[&["node"]],
        TemplateLanguage::Shell => &[&["/bin/bash"]],
        TemplateLanguage::Go => &[&["go"]],
        TemplateLanguage::Rust => &[&["rustc"]],
        TemplateLanguage::Ruby => &[&["ruby"]],
        TemplateLanguage::Perl => &[&["perl"]],
        TemplateLanguage::Php => &[&["php"]],
        TemplateLanguage::Java => &[&["javac"], &["java"]],
        TemplateLanguage::C => &[&["gcc", "clang"]],
        TemplateLanguage::Cpp => &[&["g++", "clang++"]],
    }
}

/// File extensions each language's engine claims.
pub fn language_extensions(language: &TemplateLanguage) -> &'static [&'static str] {
    match language {
        TemplateLanguage::Yaml => &["yaml", "yml"],
        TemplateLanguage::Python => &["py"],
        TemplateLanguage::JavaScript => &["js"],
        TemplateLanguage::Shell => &["sh"],
        TemplateLanguage::Go => &["go"],
        TemplateLanguage::Rust => &["rs"],
        TemplateLanguage::Ruby => &["rb"],
        TemplateLanguage::Perl => &["pl"],
        TemplateLanguage::Php => &["php"],
        TemplateLanguage::Java => &["java"],
        TemplateLanguage::C => &["c"],
        TemplateLanguage::Cpp => &["cpp", "cc", "cxx"],
    }
}

fn path_cache() -> &'static Mutex<HashMap<String, Option<PathBuf>>> {
    static CACHE: OnceLock<Mutex<HashMap<String, Option<PathBuf>>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Find a program the way a shell would: a name containing a path separator
/// is taken as a path, anything else is searched for on `PATH` (with
/// `PATHEXT` on Windows). Cached for the life of the process.
// @comment -- "template-controlled @runtime names are only looked up on PATH, never executed"
pub fn find_program(name: &str) -> Option<PathBuf> {
    if let Ok(cache) = path_cache().lock() {
        if let Some(hit) = cache.get(name) {
            return hit.clone();
        }
    }
    let found = search(name);
    if let Ok(mut cache) = path_cache().lock() {
        cache.insert(name.to_string(), found.clone());
    }
    found
}

fn search(name: &str) -> Option<PathBuf> {
    if name.is_empty() {
        return None;
    }
    if name.contains('/') || name.contains(std::path::MAIN_SEPARATOR) {
        let path = Path::new(name);
        return is_executable(path).then(|| path.to_path_buf());
    }
    let dirs = std::env::var_os("PATH")?;
    let suffixes: Vec<String> = if cfg!(windows) {
        let mut exts: Vec<String> = std::env::var("PATHEXT")
            .unwrap_or_else(|_| ".EXE;.CMD;.BAT;.COM".to_string())
            .split(';')
            .filter(|e| !e.is_empty())
            .map(|e| e.to_string())
            .collect();
        exts.insert(0, String::new());
        exts
    } else {
        vec![String::new()]
    };
    for dir in std::env::split_paths(&dirs) {
        for suffix in &suffixes {
            let candidate = dir.join(format!("{name}{suffix}"));
            if is_executable(&candidate) {
                return Some(candidate);
            }
        }
    }
    None
}

#[cfg(unix)]
fn is_executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path)
        .map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        .unwrap_or(false)
}

#[cfg(not(unix))]
fn is_executable(path: &Path) -> bool {
    path.is_file()
}

/// The requirements a template cannot meet here: its language's runtime
/// groups first, then each `@runtime` program, in declaration order. A group
/// with alternatives is reported as `gcc|clang`. Empty means it can run.
pub fn missing_runtimes(language: &TemplateLanguage, declared: &[String]) -> Vec<String> {
    let mut missing = Vec::new();
    for group in language_requirements(language) {
        if !group.iter().any(|p| find_program(p).is_some()) {
            missing.push(group.join("|"));
        }
    }
    for program in declared {
        if find_program(program).is_none() {
            missing.push(program.clone());
        }
    }
    missing
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn yaml_needs_nothing_and_every_language_is_listed_once() {
        assert!(language_requirements(&TemplateLanguage::Yaml).is_empty());
        let names: std::collections::HashSet<String> =
            LANGUAGES.iter().map(|l| l.to_string()).collect();
        assert_eq!(names.len(), 12);
    }

    #[test]
    fn a_declared_program_that_does_not_exist_is_reported_missing() {
        let missing = missing_runtimes(
            &TemplateLanguage::Yaml,
            &["cxg-no-such-program-4f1e".to_string()],
        );
        assert_eq!(missing, vec!["cxg-no-such-program-4f1e".to_string()]);
    }

    #[cfg(unix)]
    #[test]
    fn a_program_on_path_and_an_absolute_path_are_both_found() {
        assert!(find_program("sh").is_some());
        assert!(find_program("/bin/sh").is_some());
        assert!(find_program("/definitely/not/here").is_none());
        assert!(missing_runtimes(&TemplateLanguage::Yaml, &["sh".to_string()]).is_empty());
    }
}
