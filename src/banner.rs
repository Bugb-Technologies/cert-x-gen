//! Banner and branding for CERT-X-GEN CLI

use crate::template::TemplateStats;
use console::{style, Term};

/// Display the CERT-X-GEN banner with template stats
pub fn display_banner() {
    let term = Term::stdout();
    let version = env!("CARGO_PKG_VERSION");

    let banner = r#"
 ██████╗███████╗██████╗ ████████╗     ██╗  ██╗      ██████╗ ███████╗███╗   ██╗
██╔════╝██╔════╝██╔══██╗╚══██╔══╝     ╚██╗██╔╝     ██╔════╝ ██╔════╝████╗  ██║
██║     █████╗  ██████╔╝   ██║  █████╗ ╚███╔╝█████╗██║  ███╗█████╗  ██╔██╗ ██║
██║     ██╔══╝  ██╔══██╗   ██║  ╚════╝ ██╔██╗╚════╝██║   ██║██╔══╝  ██║╚██╗██║
╚██████╗███████╗██║  ██║   ██║        ██╔╝ ██╗     ╚██████╔╝███████╗██║ ╚████║
 ╚═════╝╚══════╝╚═╝  ╚═╝   ╚═╝        ╚═╝  ╚═╝      ╚═════╝ ╚══════╝╚═╝  ╚═══╝
"#
    .to_string();

    // Print banner in cyan
    let _ = term.write_line(&style(banner).cyan().to_string());

    // Print version and template info line
    let stats = TemplateStats::from_all_directories();
    let template_info = if stats.total > 0 {
        format_template_stats(&stats)
    } else {
        "No templates found. Pass --templates or --template-dir".to_string()
    };

    let info_line = format!(
        "                     {} v{} | {}",
        style("bravos-cxg").bold(),
        version,
        template_info
    );
    let _ = term.write_line(&style(info_line).dim().to_string());

    let _ = term.write_line(&style("=".repeat(80)).dim().to_string());
    let _ = term.write_line("");
}

/// Format template stats for display (compact)
fn format_template_stats(stats: &TemplateStats) -> String {
    let mut parts: Vec<String> = Vec::new();

    // Sort by count descending, take top 4
    let mut langs: Vec<_> = stats.by_language.iter().collect();
    langs.sort_by(|a, b| b.1.cmp(a.1));

    for (lang, count) in langs.iter().take(4) {
        let short_lang = match lang.as_str() {
            "javascript" => "js",
            "python" => "py",
            "shell" => "sh",
            _ => lang.as_str(),
        };
        parts.push(format!("{}: {}", short_lang, count));
    }

    format!("{} templates ({})", stats.total, parts.join(", "))
}

/// Display minimal banner (for quiet mode)
pub fn display_minimal_banner() {
    let version = env!("CARGO_PKG_VERSION");
    let stats = TemplateStats::from_all_directories();

    let template_info = if stats.total > 0 {
        format!(" | {} templates", stats.total)
    } else {
        String::new()
    };

    println!(
        "{}",
        style(format!("{} v{}{}", crate::BINARY, version, template_info))
            .cyan()
            .bold()
    );
}
