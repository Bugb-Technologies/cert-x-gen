//! Per-language template skeletons and authoring notes, embedded at compile time.
//!
//! The engine never downloads templates, so `template create`, `template skeleton` and
//! the MCP authoring tools read these from the binary rather than from a fetched
//! library. The source files live in `templates/skeleton/`.

const SKELETONS: &[(&str, &str)] = &[
    (
        "c-template-skeleton.c",
        include_str!("../../templates/skeleton/c-template-skeleton.c"),
    ),
    (
        "cpp-template-skeleton.cpp",
        include_str!("../../templates/skeleton/cpp-template-skeleton.cpp"),
    ),
    (
        "go-template-skeleton.go",
        include_str!("../../templates/skeleton/go-template-skeleton.go"),
    ),
    (
        "java-template-skeleton.java",
        include_str!("../../templates/skeleton/java-template-skeleton.java"),
    ),
    (
        "javascript-template-skeleton.js",
        include_str!("../../templates/skeleton/javascript-template-skeleton.js"),
    ),
    (
        "perl-template-skeleton.pl",
        include_str!("../../templates/skeleton/perl-template-skeleton.pl"),
    ),
    (
        "php-template-skeleton.php",
        include_str!("../../templates/skeleton/php-template-skeleton.php"),
    ),
    (
        "python-template-skeleton.py",
        include_str!("../../templates/skeleton/python-template-skeleton.py"),
    ),
    (
        "ruby-template-skeleton.rb",
        include_str!("../../templates/skeleton/ruby-template-skeleton.rb"),
    ),
    (
        "rust-template-skeleton.rs",
        include_str!("../../templates/skeleton/rust-template-skeleton.rs"),
    ),
    (
        "shell-template-skeleton.sh",
        include_str!("../../templates/skeleton/shell-template-skeleton.sh"),
    ),
    (
        "yaml-template-skeleton.yaml",
        include_str!("../../templates/skeleton/yaml-template-skeleton.yaml"),
    ),
];

const NOTES: &[(&str, &str)] = &[
    (
        "c-template-ai-notes.md",
        include_str!("../../templates/skeleton/c-template-ai-notes.md"),
    ),
    (
        "cpp-template-ai-notes.md",
        include_str!("../../templates/skeleton/cpp-template-ai-notes.md"),
    ),
    (
        "go-template-ai-notes.md",
        include_str!("../../templates/skeleton/go-template-ai-notes.md"),
    ),
    (
        "java-template-ai-notes.md",
        include_str!("../../templates/skeleton/java-template-ai-notes.md"),
    ),
    (
        "javascript-template-ai-notes.md",
        include_str!("../../templates/skeleton/javascript-template-ai-notes.md"),
    ),
    (
        "perl-template-ai-notes.md",
        include_str!("../../templates/skeleton/perl-template-ai-notes.md"),
    ),
    (
        "php-template-ai-notes.md",
        include_str!("../../templates/skeleton/php-template-ai-notes.md"),
    ),
    (
        "python-template-ai-notes.md",
        include_str!("../../templates/skeleton/python-template-ai-notes.md"),
    ),
    (
        "ruby-template-ai-notes.md",
        include_str!("../../templates/skeleton/ruby-template-ai-notes.md"),
    ),
    (
        "rust-template-ai-notes.md",
        include_str!("../../templates/skeleton/rust-template-ai-notes.md"),
    ),
    (
        "shell-template-ai-notes.md",
        include_str!("../../templates/skeleton/shell-template-ai-notes.md"),
    ),
    (
        "yaml-template-ai-notes.md",
        include_str!("../../templates/skeleton/yaml-template-ai-notes.md"),
    ),
];

/// The skeleton with this file name, such as `python-template-skeleton.py`.
pub fn skeleton(file_name: &str) -> Option<&'static str> {
    SKELETONS
        .iter()
        .find(|(n, _)| *n == file_name)
        .map(|(_, c)| *c)
}

/// The authoring notes with this file name, such as `python-template-ai-notes.md`.
pub fn notes(file_name: &str) -> Option<&'static str> {
    NOTES.iter().find(|(n, _)| *n == file_name).map(|(_, c)| *c)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_language_has_a_skeleton_and_notes() {
        assert_eq!(SKELETONS.len(), 12);
        assert_eq!(NOTES.len(), 12);
        assert!(SKELETONS.iter().all(|(_, c)| !c.is_empty()));
        assert!(NOTES.iter().all(|(_, c)| !c.is_empty()));
        assert!(skeleton("python-template-skeleton.py").is_some());
        assert!(notes("yaml-template-ai-notes.md").is_some());
    }
}
