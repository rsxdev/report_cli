use anyhow::Result;
use comfy_table::{presets::UTF8_FULL, Cell, Color, Table};

use crate::finding::{parse_all_findings, Severity};
use crate::cvss_calc::calculate_base_score;

pub fn show_status() -> Result<()> {
    let findings = parse_all_findings()?;

    let mut table = Table::new();
    table.load_preset(UTF8_FULL);
    
    table.set_header(vec![
        Cell::new("ID").fg(Color::Cyan),
        Cell::new("Severity").fg(Color::Cyan),
        Cell::new("CVSS").fg(Color::Cyan),
        Cell::new("Title").fg(Color::Cyan),
        Cell::new("Status").fg(Color::Cyan),
    ]);

    for finding in findings {
        let fm = finding.frontmatter;

        // FIXED: Matched by reference to avoid moving fm.severity
        let severity_color = match &fm.severity {
            Severity::Critical => Color::DarkRed,
            Severity::High => Color::Red,
            Severity::Medium => Color::Yellow,
            Severity::Low => Color::Blue,
            Severity::Info => Color::Green,
        };

        let (cvss_str, cvss_color) = if let Some(vector) = &fm.cvss_vector {
            if let Some(score) = calculate_base_score(vector) {
                let color = match score {
                    s if s >= 9.0 => Color::DarkRed,
                    s if s >= 7.0 => Color::Red,
                    s if s >= 4.0 => Color::Yellow,
                    s if s > 0.0 => Color::Blue,
                    _ => Color::Green,
                };
                (format!("{:.1}", score), color)
            } else {
                ("Invalid".to_string(), Color::DarkGrey)
            }
        } else {
            ("N/A".to_string(), Color::DarkGrey)
        };

        let status_str = fm.status.unwrap_or_else(|| "open".to_string());
        let status_color = match status_str.to_lowercase().as_str() {
            "closed" | "fixed" | "resolved" => Color::Green,
            _ => Color::White,
        };

        table.add_row(vec![
            Cell::new(&fm.id),
            Cell::new(&fm.severity).fg(severity_color), // Now this works perfectly
            Cell::new(&cvss_str).fg(cvss_color),
            Cell::new(&fm.title),
            Cell::new(&status_str).fg(status_color),
        ]);
    }

    println!("\n{table}\n");

    Ok(())
}
