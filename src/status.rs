use anyhow::{Context, Result};
use comfy_table::{Cell, Color, Table, presets::UTF8_FULL};
use serde::Serialize;
use std::collections::BTreeSet;

use crate::finding::{KNOWN_STATUSES, Severity, Summary, load_findings};
use crate::project::Project;

#[derive(Debug, Clone, Serialize)]
struct StatusRow {
    id: String,
    severity: Severity,
    cvss_vector: Option<String>,
    cvss_score: Option<f64>,
    title: String,
    status: String,
    source: String,
}

pub struct StatusFilters {
    pub severity: Option<String>,
    pub status: Option<String>,
}

fn parse_severity_filter(raw: &str) -> Result<Vec<Severity>> {
    let mut wanted: Vec<Severity> = Vec::new();
    for part in raw.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        match Severity::parse(part) {
            Some(severity) => wanted.push(severity),
            None => anyhow::bail!(
                "unknown severity '{part}' (expected: critical, high, medium, low, info)"
            ),
        }
    }
    Ok(wanted)
}

fn parse_status_filter(raw: &str, present: &BTreeSet<String>) -> Result<Vec<String>> {
    let mut wanted: Vec<String> = Vec::new();

    for part in raw.split(',') {
        let part = part.trim().to_ascii_lowercase();
        if part.is_empty() {
            continue;
        }

        let known = KNOWN_STATUSES
            .iter()
            .any(|candidate| candidate.eq_ignore_ascii_case(&part));

        // validate only warns on unknown statuses, so accept any in actual use.
        if !known && !present.contains(&part) {
            let in_project = if present.is_empty() {
                "none".to_string()
            } else {
                present.iter().cloned().collect::<Vec<String>>().join(", ")
            };
            anyhow::bail!(
                "unknown status '{part}' (known: {}; used in this project: {in_project})",
                KNOWN_STATUSES.join(", ")
            );
        }

        wanted.push(part);
    }

    Ok(wanted)
}

pub fn show_status(project: &Project, filters: &StatusFilters, json: bool) -> Result<()> {
    let loaded = load_findings(project)?;

    let severity_filter: Option<Vec<Severity>> = match filters.severity.as_deref() {
        Some(raw) => Some(parse_severity_filter(raw)?),
        None => None,
    };
    let present: BTreeSet<String> = loaded
        .findings
        .iter()
        .map(|finding| {
            finding
                .frontmatter
                .status
                .as_deref()
                .unwrap_or("open")
                .trim()
                .to_ascii_lowercase()
        })
        .collect();

    let status_filter: Option<Vec<String>> = match filters.status.as_deref() {
        Some(raw) => Some(parse_status_filter(raw, &present)?),
        None => None,
    };

    let mut rows: Vec<StatusRow> = Vec::new();
    for finding in &loaded.findings {
        let status = finding
            .frontmatter
            .status
            .clone()
            .unwrap_or_else(|| "open".to_string());

        let severity_matches = match &severity_filter {
            Some(wanted) => wanted.contains(&finding.frontmatter.severity),
            None => true,
        };
        let status_matches = match &status_filter {
            Some(wanted) => wanted.contains(&status.to_ascii_lowercase()),
            None => true,
        };
        if !severity_matches || !status_matches {
            continue;
        }

        rows.push(StatusRow {
            id: finding.frontmatter.id.clone(),
            severity: finding.frontmatter.severity,
            cvss_vector: finding.frontmatter.cvss_vector.clone(),
            cvss_score: finding.cvss_score,
            title: finding.frontmatter.title.clone(),
            status,
            source: finding.source.clone(),
        });
    }

    if json {
        let payload = serde_json::json!({
            "findings": rows,
            "unparsed": loaded
                .failures
                .iter()
                .map(|failure| serde_json::json!({
                    "file": failure.source,
                    "message": failure.message,
                }))
                .collect::<Vec<serde_json::Value>>(),
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&payload).context("failed to serialise status")?
        );
        return Ok(());
    }

    if !loaded.failures.is_empty() {
        println!(
            "\n[!] {} file(s) could not be parsed and are not listed below \
             (run `debrief validate`):",
            loaded.failures.len()
        );
        for failure in &loaded.failures {
            println!("    {}: {}", failure.source, failure.message);
        }
    }

    let mut table = Table::new();
    table.load_style(UTF8_FULL);
    table.set_header(vec![
        Cell::new("ID").fg(Color::Cyan),
        Cell::new("Severity").fg(Color::Cyan),
        Cell::new("CVSS").fg(Color::Cyan),
        Cell::new("Title").fg(Color::Cyan),
        Cell::new("Status").fg(Color::Cyan),
    ]);

    for row in &rows {
        let severity_color = match row.severity {
            Severity::Critical => Color::DarkRed,
            Severity::High => Color::Red,
            Severity::Medium => Color::Yellow,
            Severity::Low => Color::Blue,
            Severity::Info => Color::Green,
        };

        let (cvss_text, cvss_color) = match (&row.cvss_vector, row.cvss_score) {
            (Some(vector), None) if !vector.trim().is_empty() => {
                ("invalid".to_string(), Color::Red)
            }
            (_, Some(score)) => {
                let color = match score {
                    s if s >= 9.0 => Color::DarkRed,
                    s if s >= 7.0 => Color::Red,
                    s if s >= 4.0 => Color::Yellow,
                    s if s > 0.0 => Color::Blue,
                    _ => Color::Green,
                };
                (format!("{score:.1}"), color)
            }
            _ => ("n/a".to_string(), Color::DarkGrey),
        };

        let status_color = match row.status.to_ascii_lowercase().as_str() {
            "closed" | "fixed" | "resolved" => Color::Green,
            "accepted" | "accepted-risk" | "wontfix" => Color::Yellow,
            _ => Color::White,
        };

        table.add_row(vec![
            Cell::new(&row.id),
            Cell::new(row.severity).fg(severity_color),
            Cell::new(&cvss_text).fg(cvss_color),
            Cell::new(&row.title),
            Cell::new(&row.status).fg(status_color),
        ]);
    }

    println!("\n{table}");

    let summary = Summary::of(rows.iter().map(|row| row.severity));

    println!(
        "    {} shown - {} critical, {} high, {} medium, {} low, {} info\n",
        summary.total, summary.critical, summary.high, summary.medium, summary.low, summary.info
    );

    Ok(())
}
