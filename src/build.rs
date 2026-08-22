use anyhow::{Context, Result, bail};
use chrono::Local;
use std::fs;
use tera::{Context as TeraContext, Tera};

use crate::finding::{Finding, Summary, load_findings};
use crate::project::Project;
use crate::validate::{Level, collect_issues, count};

fn demote_headings(body: &str, levels: usize) -> String {
    if levels == 0 {
        return body.to_string();
    }

    let mut out = String::with_capacity(body.len() + levels * 8);
    let mut in_fence = false;

    for line in body.split_inclusive('\n') {
        let indent_len = line.len() - line.trim_start().len();
        let (indent, rest) = line.split_at(indent_len);

        if rest.starts_with("```") || rest.starts_with("~~~") {
            in_fence = !in_fence;
            out.push_str(line);
            continue;
        }

        if !in_fence && rest.starts_with('#') {
            let depth = rest.chars().take_while(|c| *c == '#').count();
            let after = &rest[depth..];
            // ATX needs a space after the hashes, so `#tag` is not a heading.
            let is_heading = after.starts_with(' ')
                || after.starts_with('\t')
                || after.trim_end_matches(['\r', '\n']).is_empty();

            if is_heading && depth + levels <= 6 {
                out.push_str(indent);
                for _ in 0..depth + levels {
                    out.push('#');
                }
                out.push_str(after);
                continue;
            }
        }

        out.push_str(line);
    }

    out
}

pub fn build_report(project: &Project, no_verify: bool) -> Result<()> {
    let template_path = project.template_file();
    if !template_path.is_file() {
        bail!(
            "template '{}' is missing - restore it or copy one from another project",
            project.display_path(&template_path)
        );
    }

    let loaded = load_findings(project)?;

    if no_verify {
        if !loaded.failures.is_empty() {
            println!(
                "[!] --no-verify: {} file(s) could not be parsed and are NOT in the report:",
                loaded.failures.len()
            );
            for failure in &loaded.failures {
                println!("    {}: {}", failure.source, failure.message);
            }
        }
    } else {
        loaded.require_complete()?;

        let issues = collect_issues(project, &loaded);
        let errors = count(&issues, Level::Error);
        if errors > 0 {
            for issue in issues.iter().filter(|i| i.level == Level::Error) {
                println!("[ERROR] {}: {}", issue.file, issue.message);
            }
            bail!(
                "refusing to build with {errors} validation error(s) - \
                 fix them or pass --no-verify for a draft"
            );
        }
    }

    let output_dir = project.output_dir();
    fs::create_dir_all(&output_dir).context("failed to create the output directory")?;

    let mut tera = Tera::default();
    tera.add_template_file(&template_path, Some("report"))
        .with_context(|| {
            format!(
                "failed to load template {}",
                project.display_path(&template_path)
            )
        })?;

    let summary = Summary::of(
        loaded
            .findings
            .iter()
            .map(|finding| finding.frontmatter.severity),
    );

    let offset = project.config.report.heading_offset;
    let findings: Vec<Finding> = loaded
        .findings
        .iter()
        .map(|finding| {
            let mut rendered = finding.clone();
            rendered.body = demote_headings(&finding.body, offset);
            rendered
        })
        .collect();

    let mut context = TeraContext::new();
    context.insert("config", &project.config);
    context.insert("findings", &findings);
    context.insert("summary", &summary);
    context.insert("generated_at", &Local::now().format("%Y-%m-%d").to_string());

    let rendered = tera
        .render("report", &context)
        .context("failed to render the report template")?;

    let output_file = output_dir.join("report.md");
    fs::write(&output_file, rendered)
        .with_context(|| format!("failed to write {}", project.display_path(&output_file)))?;

    println!(
        "[+] Wrote {} ({} finding(s): {} critical, {} high, {} medium, {} low, {} info)",
        project.display_path(&output_file),
        summary.total,
        summary.critical,
        summary.high,
        summary.medium,
        summary.low,
        summary.info
    );

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn headings_are_pushed_down_by_the_offset() {
        let body = "## Description\n\ntext\n\n### Detail\n";
        assert_eq!(
            demote_headings(body, 2),
            "#### Description\n\ntext\n\n##### Detail\n"
        );
    }

    #[test]
    fn comments_inside_fenced_code_are_not_headings() {
        let body = "## Steps\n\n```bash\n# not a heading\ncurl /\n```\n\n## Impact\n";
        let out = demote_headings(body, 2);
        assert!(out.contains("#### Steps"));
        assert!(out.contains("\n# not a heading\n"));
        assert!(out.contains("#### Impact"));
    }

    #[test]
    fn headings_that_would_pass_h6_are_left_alone() {
        assert_eq!(demote_headings("##### Deep\n", 2), "##### Deep\n");
        assert_eq!(demote_headings("###### Deepest\n", 1), "###### Deepest\n");
    }

    #[test]
    fn hash_without_a_space_is_not_a_heading() {
        assert_eq!(demote_headings("#hashtag\n", 2), "#hashtag\n");
    }

    #[test]
    fn an_offset_of_zero_is_a_no_op() {
        let body = "## Description\n";
        assert_eq!(demote_headings(body, 0), body);
    }
}
