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
/// Kept in step with the engines' own commands: `python3` (on Windows, `python.exe`
/// when there is no `python3.exe`; see [`python_program`]), `node`, `/bin/bash`
/// (on Windows, Git for Windows' `bash`; see [`shell_program`]), `go`, `rustc`,
/// `javac` + `java`, `gcc`/`clang`, `g++`/`clang++`. YAML runs inside cxg and
/// needs nothing.
pub fn language_requirements(language: &TemplateLanguage) -> &'static [&'static [&'static str]] {
    match language {
        TemplateLanguage::Yaml => &[],
        TemplateLanguage::Python => &[&[PYTHON]],
        TemplateLanguage::JavaScript => &[&["node"]],
        TemplateLanguage::Shell => &[&[SHELL]],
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

/// The shell a shell template is run with, as `language_requirements` names it.
#[cfg(not(windows))]
const SHELL: &str = "/bin/bash";
#[cfg(windows)]
const SHELL: &str = "bash";

/// The program the shell engine runs a template with: `/bin/bash`, and on Windows the
/// `bash.exe` of Git for Windows. When none is found the name is returned as it is, and the
/// executor has already skipped the template as `runtime-unavailable(bash)`.
pub fn shell_program() -> String {
    find_program(SHELL)
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|| SHELL.to_string())
}

/// The interpreter a Python template is run with, as `language_requirements` names it.
const PYTHON: &str = "python3";

/// The program the Python engine runs a template with: `python3`, and on Windows, where the
/// python.org installer provides `python.exe` and no `python3.exe`, whichever of the two is
/// installed (see `windows_python`).
pub fn python_program() -> String {
    find_program(PYTHON)
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|| PYTHON.to_string())
}

/// `python3.exe` or `python.exe` on `PATH`, preferring a real installation to the
/// `WindowsApps` aliases: with no Store Python those aliases only open the Store.
#[cfg(windows)]
fn windows_python() -> Option<PathBuf> {
    let dirs: Vec<PathBuf> = std::env::var_os("PATH")
        .map(|d| std::env::split_paths(&d).collect())
        .unwrap_or_default();
    let candidates = || {
        dirs.iter().flat_map(|d| {
            ["python3.exe", "python.exe"]
                .into_iter()
                .map(move |n| d.join(n))
        })
    };
    candidates()
        .find(|p| is_executable(p) && !is_store_alias(p))
        .or_else(|| candidates().find(|p| is_executable(p)))
}

/// Whether a program is one of the Microsoft Store's app aliases.
#[cfg_attr(not(windows), allow(dead_code))]
fn is_store_alias(path: &Path) -> bool {
    path.to_string_lossy()
        .to_ascii_lowercase()
        .replace('/', "\\")
        .contains("\\windowsapps\\")
}

/// Git for Windows' bash: a `bash` on `PATH` that is not the WSL launcher, else the places
/// the Git installer puts it. `C:\Windows\System32\bash.exe` (and the Store alias) start
/// WSL, which would run the template in a Linux distribution with none of this machine's
/// paths, so they never count.
#[cfg(windows)]
fn windows_bash() -> Option<PathBuf> {
    let on_path = std::env::var_os("PATH").and_then(|dirs| {
        std::env::split_paths(&dirs)
            .map(|d| d.join("bash.exe"))
            .find(|p| is_executable(p) && !is_wsl_launcher(p))
    });
    on_path.or_else(|| {
        let roots = ["ProgramFiles", "ProgramW6432", "ProgramFiles(x86)"]
            .iter()
            .filter_map(|v| std::env::var_os(v).map(PathBuf::from))
            .chain(std::env::var_os("LOCALAPPDATA").map(|d| PathBuf::from(d).join("Programs")));
        roots
            .map(|r| r.join("Git").join("bin").join("bash.exe"))
            .find(|p| is_executable(p))
    })
}

/// Whether a `bash.exe` is the WSL launcher rather than a bash.
#[cfg_attr(not(windows), allow(dead_code))]
fn is_wsl_launcher(path: &Path) -> bool {
    let lower = path
        .to_string_lossy()
        .to_ascii_lowercase()
        .replace('/', "\\");
    lower.contains("\\windows\\system32\\")
        || lower.contains("\\windows\\sysnative\\")
        || lower.contains("\\windowsapps\\")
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
    #[cfg(windows)]
    if name == SHELL {
        return windows_bash();
    }
    #[cfg(windows)]
    if name == PYTHON {
        return windows_python();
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

    #[test]
    fn the_wsl_launcher_is_not_a_shell() {
        assert!(is_wsl_launcher(Path::new(r"C:\Windows\System32\bash.exe")));
        assert!(is_wsl_launcher(Path::new(
            r"C:\Users\a\AppData\Local\Microsoft\WindowsApps\bash.exe"
        )));
        assert!(!is_wsl_launcher(Path::new(
            r"C:\Program Files\Git\bin\bash.exe"
        )));
        assert!(!is_wsl_launcher(Path::new("/bin/bash")));
    }

    #[test]
    fn a_store_alias_is_told_apart_from_an_installation() {
        assert!(is_store_alias(Path::new(
            r"C:\Users\a\AppData\Local\Microsoft\WindowsApps\python3.exe"
        )));
        assert!(!is_store_alias(Path::new(
            r"C:\Users\a\AppData\Local\Programs\Python\Python313\python.exe"
        )));
    }

    /// The interpreter a Python template runs with is the one the runtime check found.
    #[test]
    fn the_python_engine_runs_the_python_the_runtime_check_found() {
        match find_program(PYTHON) {
            Some(found) => {
                assert_eq!(python_program(), found.to_string_lossy());
                assert!(missing_runtimes(&TemplateLanguage::Python, &[]).is_empty());
            }
            None => assert_eq!(
                missing_runtimes(&TemplateLanguage::Python, &[]),
                vec![PYTHON.to_string()]
            ),
        }
    }

    /// The shell a shell template runs with is the one the runtime check found.
    #[test]
    fn the_shell_engine_runs_the_shell_the_runtime_check_found() {
        if let Some(found) = find_program(SHELL) {
            assert_eq!(shell_program(), found.to_string_lossy());
            assert!(missing_runtimes(&TemplateLanguage::Shell, &[]).is_empty());
            #[cfg(windows)]
            assert!(!is_wsl_launcher(&found), "{}", found.display());
        } else {
            assert_eq!(
                missing_runtimes(&TemplateLanguage::Shell, &[]),
                vec![SHELL.to_string()]
            );
        }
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
