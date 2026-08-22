use anyhow::{Context, Result, bail};
use regex::Regex;
use serde::Serialize;
use std::collections::BTreeMap;
use std::path::Path;

use crate::cvss_calc::severity_from_score;
use crate::finding::{
    Finding, KNOWN_KEYS, KNOWN_STATUSES, LoadedFindings, load_findings, validate_id,
};
use crate::project::Project;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Error,
    Warning,
}

#[derive(Debug, Clone, Serialize)]
pub struct Issue {
    pub level: Level,
    pub file: String,
    pub message: String,
}

impl Issue {
    fn error(file: &str, message: impl Into<String>) -> Issue {
        Issue {
            level: Level::Error,
            file: file.to_string(),
            message: message.into(),
        }
    }

    fn warning(file: &str, message: impl Into<String>) -> Issue {
        Issue {
            level: Level::Warning,
            file: file.to_string(),
            message: message.into(),
        }
    }
}

// Text the scaffolding leaves behind.
const PLACEHOLDERS: &[&str] = &[
    "Describe the vulnerability here.",
    "Explain the business and technical impact.",
    "Provide actionable remediation steps.",
    "Provide a detailed description of the vulnerability here",
    "Explain the business and technical impact...",
    "Provide actionable remediation steps...",
    "TARGET_URL",
];

// `build` calls this too, so "valid" and "renders" cannot drift apart.
pub fn collect_issues(project: &Project, loaded: &LoadedFindings) -> Vec<Issue> {
    let mut issues: Vec<Issue> = Vec::new();

    for failure in &loaded.failures {
        issues.push(Issue::error(&failure.source, failure.message.clone()));
    }

    // A shared id collides in assets/ and breaks cross-references.
    let mut by_id: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for finding in &loaded.findings {
        by_id
            .entry(finding.frontmatter.id.as_str())
            .or_default()
            .push(finding.source.as_str());
    }
    for (id, sources) in &by_id {
        if sources.len() > 1 {
            for source in sources {
                issues.push(Issue::error(
                    source,
                    format!(
                        "duplicate finding id '{id}', also used by: {}",
                        sources.join(", ")
                    ),
                ));
            }
        }
    }

    let image_re = image_regex();

    for finding in &loaded.findings {
        check_finding(project, finding, &image_re, &mut issues);
    }

    issues
}

fn image_regex() -> Regex {
    Regex::new(r"!\[[^\]]*\]\(([^)]+)\)").expect("image link regex is valid")
}

fn check_finding(project: &Project, finding: &Finding, image_re: &Regex, issues: &mut Vec<Issue>) {
    let source = finding.source.as_str();
    let frontmatter = &finding.frontmatter;

    if let Err(err) = validate_id(&frontmatter.id) {
        issues.push(Issue::error(source, err.to_string()));
    }

    if frontmatter.title.trim().is_empty() {
        issues.push(Issue::error(source, "'title' is empty"));
    }

    if frontmatter
        .affected
        .as_deref()
        .unwrap_or("")
        .trim()
        .is_empty()
    {
        issues.push(Issue::error(
            source,
            "'affected' is empty - the report cannot say what the finding applies to",
        ));
    }

    match frontmatter.cvss_vector.as_deref().map(str::trim) {
        None | Some("") => {
            issues.push(Issue::warning(source, "'cvss_vector' is missing"));
        }
        Some(vector) => match finding.cvss_score {
            None => {
                issues.push(Issue::error(
                    source,
                    format!(
                        "'cvss_vector' is not a valid CVSS 3.x base vector: '{vector}' \
                         (run `debrief cvss --explain \"{vector}\"` to see which part is wrong)"
                    ),
                ));
            }
            Some(score) => {
                let calculated = severity_from_score(score);
                if calculated != frontmatter.severity {
                    issues.push(Issue::warning(
                        source,
                        format!(
                            "severity is '{}' but CVSS {score:.1} corresponds to '{}'",
                            frontmatter.severity, calculated
                        ),
                    ));
                }
            }
        },
    }

    match frontmatter.status.as_deref().map(str::trim) {
        None | Some("") => {
            issues.push(Issue::warning(source, "'status' is missing"));
        }
        Some(status) => {
            let known = KNOWN_STATUSES
                .iter()
                .any(|candidate| candidate.eq_ignore_ascii_case(status));
            if !known {
                issues.push(Issue::warning(
                    source,
                    format!(
                        "unrecognised status '{status}' (known: {})",
                        KNOWN_STATUSES.join(", ")
                    ),
                ));
            }
        }
    }

    for key in &finding.raw_keys {
        if !KNOWN_KEYS.contains(&key.as_str()) {
            issues.push(Issue::warning(
                source,
                format!("unknown frontmatter key '{key}' - typo?"),
            ));
        }
    }

    for placeholder in PLACEHOLDERS {
        if finding.body.contains(placeholder) {
            issues.push(Issue::warning(
                source,
                format!("body still contains scaffolding text: '{placeholder}'"),
            ));
        }
    }

    if finding.body.trim().is_empty() {
        issues.push(Issue::error(source, "body is empty"));
    }

    check_image_links(project, finding, image_re, issues);
}

fn check_image_links(
    project: &Project,
    finding: &Finding,
    image_re: &Regex,
    issues: &mut Vec<Issue>,
) {
    let parent = finding
        .path
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| project.root.clone());

    for captures in image_re.captures_iter(&finding.body) {
        let raw_target = captures[1].trim();

        // `![alt](path "title")` - keep only the path part.
        let target = raw_target
            .split_whitespace()
            .next()
            .unwrap_or(raw_target)
            .trim_matches(|c| c == '<' || c == '>');

        if target.is_empty() {
            issues.push(Issue::error(&finding.source, "empty image link"));
            continue;
        }

        let lowered = target.to_ascii_lowercase();
        if lowered.starts_with("http://")
            || lowered.starts_with("https://")
            || lowered.starts_with("data:")
        {
            continue;
        }

        // One canonical form: relative to the finding file.
        if !parent.join(target).exists() {
            issues.push(Issue::error(
                &finding.source,
                format!("broken image link: '{target}'"),
            ));
        }
    }
}

pub fn count(issues: &[Issue], level: Level) -> usize {
    issues.iter().filter(|issue| issue.level == level).count()
}

pub fn validate_findings(project: &Project, json: bool, strict: bool) -> Result<()> {
    let loaded = load_findings(project)?;
    let issues = collect_issues(project, &loaded);

    let errors = count(&issues, Level::Error);
    let warnings = count(&issues, Level::Warning);

    if json {
        let payload = serde_json::json!({
            "errors": errors,
            "warnings": warnings,
            "findings": loaded.findings.len(),
            "issues": issues,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&payload).context("failed to serialise the report")?
        );
    } else {
        for issue in &issues {
            match issue.level {
                Level::Error => println!("[ERROR] {}: {}", issue.file, issue.message),
                Level::Warning => println!("[WARN ] {}: {}", issue.file, issue.message),
            }
        }
        if issues.is_empty() {
            println!("[+] {} finding(s), no issues.", loaded.findings.len());
        } else {
            println!(
                "\n[+] {} finding(s): {errors} error(s), {warnings} warning(s).",
                loaded.findings.len()
            );
        }
    }

    if errors > 0 {
        bail!("validation failed: {errors} error(s)");
    }
    if strict && warnings > 0 {
        bail!("validation failed: {warnings} warning(s) with --strict");
    }

    Ok(())
}
