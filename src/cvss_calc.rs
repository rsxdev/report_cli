use anyhow::{Context, Result, bail};
use comfy_table::{Cell, Color, Table, presets::UTF8_FULL};
use cvss::v3::Base;
use dialoguer::{Select, theme::ColorfulTheme};
use std::str::FromStr;

use crate::finding::Severity;

struct OptionDef {
    code: &'static str,
    label: &'static str,
    hint: &'static str,
}

struct MetricDef {
    code: &'static str,
    name: &'static str,
    options: &'static [OptionDef],
}

// Order fixed by the spec. Index 0 is the default on Enter. Hand-aligned.
#[rustfmt::skip]
const METRICS: &[MetricDef] = &[
    MetricDef { code: "AV", name: "Attack Vector", options: &[
        OptionDef { code: "N", label: "Network",  hint: "reachable from the internet" },
        OptionDef { code: "A", label: "Adjacent", hint: "local segment or VPN only" },
        OptionDef { code: "L", label: "Local",    hint: "requires shell or session on host" },
        OptionDef { code: "P", label: "Physical", hint: "requires physical access" },
    ]},
    MetricDef { code: "AC", name: "Attack Complexity", options: &[
        OptionDef { code: "L", label: "Low",  hint: "reproduces reliably" },
        OptionDef { code: "H", label: "High", hint: "race, MITM position, secret guessing" },
    ]},
    MetricDef { code: "PR", name: "Privileges Required", options: &[
        OptionDef { code: "N", label: "None", hint: "unauthenticated" },
        OptionDef { code: "L", label: "Low",  hint: "regular user account" },
        OptionDef { code: "H", label: "High", hint: "admin or operator" },
    ]},
    MetricDef { code: "UI", name: "User Interaction", options: &[
        OptionDef { code: "N", label: "None",     hint: "no victim action needed" },
        OptionDef { code: "R", label: "Required", hint: "victim must click or open something" },
    ]},
    MetricDef { code: "S", name: "Scope", options: &[
        OptionDef { code: "U", label: "Unchanged", hint: "stays within the vulnerable component" },
        OptionDef { code: "C", label: "Changed",   hint: "SSRF inward, container escape, other origin" },
    ]},
    MetricDef { code: "C", name: "Confidentiality", options: &[
        OptionDef { code: "N", label: "None", hint: "no disclosure" },
        OptionDef { code: "L", label: "Low",  hint: "partial, limited data set" },
        OptionDef { code: "H", label: "High", hint: "all significant data of the component" },
    ]},
    MetricDef { code: "I", name: "Integrity", options: &[
        OptionDef { code: "N", label: "None", hint: "no modification possible" },
        OptionDef { code: "L", label: "Low",  hint: "limited modification" },
        OptionDef { code: "H", label: "High", hint: "full control over data" },
    ]},
    MetricDef { code: "A", name: "Availability", options: &[
        OptionDef { code: "N", label: "None", hint: "no impact on availability" },
        OptionDef { code: "L", label: "Low",  hint: "degradation or partial outage" },
        OptionDef { code: "H", label: "High", hint: "complete denial of service" },
    ]},
];

// The cvss crate defaults metrics that are absent, so check for all eight first.
fn base_metrics_complete(vector: &str) -> bool {
    METRICS.iter().all(|metric| {
        vector
            .split('/')
            .filter_map(|part| part.split_once(':'))
            .filter(|(code, _)| code.trim().eq_ignore_ascii_case(metric.code))
            .count()
            == 1
    })
}

// `None` for empty *and* for malformed.
pub fn calculate_base_score(vector: &str) -> Option<f64> {
    let vector = vector.trim();
    if vector.is_empty() || !base_metrics_complete(vector) {
        return None;
    }

    match Base::from_str(vector) {
        Ok(base) => Some(base.score().value()),
        Err(_) => None,
    }
}

// Thresholds per the spec; None maps to Info.
pub fn severity_from_score(score: f64) -> Severity {
    match score {
        s if s >= 9.0 => Severity::Critical,
        s if s >= 7.0 => Severity::High,
        s if s >= 4.0 => Severity::Medium,
        s if s > 0.0 => Severity::Low,
        _ => Severity::Info,
    }
}

fn lookup(code: &str, value: &str) -> Option<(&'static MetricDef, &'static OptionDef)> {
    let metric = METRICS
        .iter()
        .find(|metric| metric.code.eq_ignore_ascii_case(code))?;
    let option = metric
        .options
        .iter()
        .find(|option| option.code.eq_ignore_ascii_case(value))?;
    Some((metric, option))
}

pub fn build_vector_interactive() -> Result<String> {
    let theme = ColorfulTheme::default();
    let mut parts: Vec<String> = Vec::with_capacity(METRICS.len());

    for metric in METRICS {
        let items: Vec<String> = metric
            .options
            .iter()
            .map(|option| format!("{:<10} {}", option.label, option.hint))
            .collect();

        let idx = Select::with_theme(&theme)
            .with_prompt(format!("{} ({})", metric.name, metric.code))
            .items(&items)
            .default(0)
            .interact()
            .with_context(|| format!("failed to read {}", metric.name))?;

        parts.push(format!("{}:{}", metric.code, metric.options[idx].code));
    }

    let vector = format!("CVSS:3.1/{}", parts.join("/"));

    // METRICS is hand-written; check it against the real parser.
    if Base::from_str(&vector).is_err() {
        bail!("internal error: built a vector the CVSS parser rejects: {vector}");
    }

    // Banner joins dialoguer's prompts on stderr so stdout is just the vector.
    if let Some(score) = calculate_base_score(&vector) {
        eprintln!(
            "\n[+] {vector}\n[+] Base score: {score:.1} ({})\n",
            severity_from_score(score)
        );
    }

    Ok(vector)
}

pub fn explain_vector(vector: &str) -> Result<()> {
    let vector = vector.trim();

    let mut table = Table::new();
    table.load_style(UTF8_FULL);
    table.set_header(vec![
        Cell::new("Metric").fg(Color::Cyan),
        Cell::new("Value").fg(Color::Cyan),
        Cell::new("Meaning").fg(Color::Cyan),
    ]);

    for part in vector.split('/') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        if part.eq_ignore_ascii_case("CVSS:3.1") || part.eq_ignore_ascii_case("CVSS:3.0") {
            continue;
        }

        let Some((code, value)) = part.split_once(':') else {
            table.add_row(vec![
                Cell::new(part),
                Cell::new("").fg(Color::Red),
                Cell::new("malformed component, expected CODE:VALUE").fg(Color::Red),
            ]);
            continue;
        };

        match lookup(code, value) {
            Some((metric, option)) => table.add_row(vec![
                Cell::new(metric.name),
                Cell::new(format!("{} ({})", option.label, option.code)),
                Cell::new(option.hint),
            ]),
            None => table.add_row(vec![
                Cell::new(code),
                Cell::new(value).fg(Color::Red),
                Cell::new("unknown metric or value").fg(Color::Red),
            ]),
        };
    }

    println!("\n{table}");

    match calculate_base_score(vector) {
        Some(score) => {
            println!(
                "\n[+] Base score: {score:.1} ({})\n",
                severity_from_score(score)
            );
        }
        None => {
            eprintln!(
                "\n[-] Failed to parse vector. Expected CVSS:3.1/ prefix and all 8 base metrics."
            );
            eprintln!(
                "[-] Temporal/Environmental suffixes (E:, RL:, RC:) and CVSS 4.0 are not supported.\n"
            );
            bail!("invalid CVSS vector: {vector}");
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metric_table_matches_the_spec_parser() {
        for metric in METRICS {
            for option in metric.options {
                let vector: String = METRICS
                    .iter()
                    .map(|m| {
                        let code = if m.code == metric.code {
                            option.code
                        } else {
                            m.options[0].code
                        };
                        format!("{}:{}", m.code, code)
                    })
                    .collect::<Vec<String>>()
                    .join("/");
                let vector = format!("CVSS:3.1/{vector}");
                assert!(
                    calculate_base_score(&vector).is_some(),
                    "parser rejected {vector}"
                );
            }
        }
    }

    #[test]
    fn severity_thresholds_follow_the_spec() {
        assert_eq!(severity_from_score(0.0), Severity::Info);
        assert_eq!(severity_from_score(0.1), Severity::Low);
        assert_eq!(severity_from_score(3.9), Severity::Low);
        assert_eq!(severity_from_score(4.0), Severity::Medium);
        assert_eq!(severity_from_score(6.9), Severity::Medium);
        assert_eq!(severity_from_score(7.0), Severity::High);
        assert_eq!(severity_from_score(8.9), Severity::High);
        assert_eq!(severity_from_score(9.0), Severity::Critical);
        assert_eq!(severity_from_score(10.0), Severity::Critical);
    }

    #[test]
    fn known_vector_scores_correctly() {
        let vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H";
        let score = calculate_base_score(vector).expect("a spec example must parse");
        assert!((score - 9.8).abs() < 0.05, "expected 9.8, got {score}");
        assert_eq!(severity_from_score(score), Severity::Critical);
    }

    #[test]
    fn malformed_vectors_are_rejected() {
        assert_eq!(calculate_base_score(""), None);
        assert_eq!(calculate_base_score("   "), None);
        assert_eq!(calculate_base_score("not-a-vector"), None);
        assert_eq!(
            calculate_base_score("CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
            None
        );
        assert_eq!(
            calculate_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H"),
            None
        );
        assert_eq!(
            calculate_base_score("CVSS:3.1/AV:N/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
            None
        );
    }

    #[test]
    fn a_dropped_metric_does_not_quietly_lower_the_score() {
        let full = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H";
        let truncated = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H";
        assert!(calculate_base_score(full).is_some());
        assert_eq!(calculate_base_score(truncated), None);
        assert!(Base::from_str(truncated).is_ok());
    }

    #[test]
    fn lookup_is_case_insensitive_and_scoped_per_metric() {
        assert!(lookup("av", "n").is_some());
        assert!(lookup("AV", "N").is_some());
        assert!(lookup("UI", "R").is_some());
        assert!(lookup("AV", "R").is_none());
        assert!(lookup("ZZ", "N").is_none());
    }
}
