use anyhow::{Context, Result, bail};
use dialoguer::{Confirm, Input, Select, theme::ColorfulTheme};
use gray_matter::{Matter, engine::YAML};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;
use walkdir::WalkDir;

use crate::cvss_calc::{build_vector_interactive, calculate_base_score, severity_from_score};
use crate::project::Project;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
    Info,
}

impl Severity {
    pub const ALL: [Severity; 5] = [
        Severity::Critical,
        Severity::High,
        Severity::Medium,
        Severity::Low,
        Severity::Info,
    ];

    pub fn index(&self) -> usize {
        Severity::ALL
            .iter()
            .position(|candidate| candidate == self)
            .unwrap_or(0)
    }

    pub fn as_key(&self) -> String {
        self.to_string().to_ascii_lowercase()
    }

    pub fn parse(input: &str) -> Option<Severity> {
        match input.trim().to_ascii_lowercase().as_str() {
            "critical" | "crit" | "c" => Some(Severity::Critical),
            "high" | "h" => Some(Severity::High),
            "medium" | "med" | "m" => Some(Severity::Medium),
            "low" | "l" => Some(Severity::Low),
            "info" | "informational" | "i" => Some(Severity::Info),
            _ => None,
        }
    }
}

impl std::fmt::Display for Severity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            Severity::Critical => "Critical",
            Severity::High => "High",
            Severity::Medium => "Medium",
            Severity::Low => "Low",
            Severity::Info => "Info",
        };
        write!(f, "{s}")
    }
}

// Unknown keys are accepted; `validate` warns about them.
pub const KNOWN_KEYS: &[&str] = &[
    "id",
    "title",
    "severity",
    "cvss_vector",
    "status",
    "affected",
    "tags",
    "cwe",
    "references",
];

pub const KNOWN_STATUSES: &[&str] = &[
    "open",
    "fixed",
    "closed",
    "resolved",
    "accepted",
    "accepted-risk",
    "wontfix",
    "retest",
];

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Frontmatter {
    pub id: String,
    pub title: String,
    pub severity: Severity,
    #[serde(default)]
    pub cvss_vector: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub affected: Option<String>,
    #[serde(default)]
    pub tags: Option<Vec<String>>,
    #[serde(default)]
    pub cwe: Option<String>,
    #[serde(default)]
    pub references: Option<Vec<String>>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub frontmatter: Frontmatter,
    pub body: String,
    pub cvss_score: Option<f64>,
    // Relative to the project root.
    pub source: String,
    #[serde(skip)]
    pub path: PathBuf,
    // Top-level YAML keys, verbatim.
    #[serde(skip)]
    pub raw_keys: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct LoadFailure {
    pub source: String,
    pub message: String,
}

#[derive(Debug, Clone, Default)]
pub struct LoadedFindings {
    pub findings: Vec<Finding>,
    pub failures: Vec<LoadFailure>,
}

impl LoadedFindings {
    pub fn require_complete(&self) -> Result<()> {
        if self.failures.is_empty() {
            return Ok(());
        }

        let mut message = String::from(
            "some findings could not be parsed and would be silently missing from the report:",
        );
        for failure in &self.failures {
            message.push_str(&format!("\n  {}: {}", failure.source, failure.message));
        }
        message.push_str(
            "\n  hint: `debrief validate` explains each one; `debrief build --no-verify` renders anyway",
        );
        bail!(message)
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize)]
pub struct Summary {
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    pub info: usize,
    pub total: usize,
}

impl Summary {
    pub fn of<I: IntoIterator<Item = Severity>>(severities: I) -> Summary {
        let mut summary = Summary::default();
        for severity in severities {
            match severity {
                Severity::Critical => summary.critical += 1,
                Severity::High => summary.high += 1,
                Severity::Medium => summary.medium += 1,
                Severity::Low => summary.low += 1,
                Severity::Info => summary.info += 1,
            }
            summary.total += 1;
        }
        summary
    }
}

// Errors are collected, not thrown; call `require_complete` before rendering.
pub fn load_findings(project: &Project) -> Result<LoadedFindings> {
    let dir = project.findings_dir();
    if !dir.is_dir() {
        bail!(
            "'{}' does not exist - the project layout is incomplete",
            project.display_path(&dir)
        );
    }

    // Asset links resolve only while findings/ is exactly one level deep.
    let mut nested: Vec<String> = Vec::new();
    for entry in WalkDir::new(&dir)
        .min_depth(2)
        .into_iter()
        .filter_map(|e| e.ok())
    {
        let path = entry.path();
        if path.is_file() && path.extension().is_some_and(|ext| ext == "md") {
            nested.push(project.display_path(path));
        }
    }
    if !nested.is_empty() {
        bail!(
            "findings must sit directly in '{}'; these are nested and their asset \
             links would break in the rendered report:\n  {}",
            project.display_path(&dir),
            nested.join("\n  ")
        );
    }

    let mut paths: Vec<PathBuf> = Vec::new();
    for entry in WalkDir::new(&dir)
        .max_depth(1)
        .into_iter()
        .filter_map(|e| e.ok())
    {
        let path = entry.path();
        if path.is_file() && path.extension().is_some_and(|ext| ext == "md") {
            paths.push(path.to_path_buf());
        }
    }
    paths.sort();

    let matter = Matter::<YAML>::new();
    let mut loaded = LoadedFindings::default();

    for path in paths {
        let source = project.display_path(&path);

        let content = match fs::read_to_string(&path) {
            Ok(content) => content,
            Err(err) => {
                loaded.failures.push(LoadFailure {
                    source,
                    message: format!("cannot read file: {err}"),
                });
                continue;
            }
        };

        let parsed = match matter.parse::<Frontmatter>(&content) {
            Ok(parsed) => parsed,
            Err(err) => {
                loaded.failures.push(LoadFailure {
                    source,
                    message: format!("invalid frontmatter: {err}"),
                });
                continue;
            }
        };

        let Some(frontmatter) = parsed.data else {
            loaded.failures.push(LoadFailure {
                source,
                message: "no YAML frontmatter found, or the '---' block is malformed".to_string(),
            });
            continue;
        };

        let cvss_score = frontmatter
            .cvss_vector
            .as_deref()
            .and_then(calculate_base_score);

        loaded.findings.push(Finding {
            raw_keys: frontmatter_keys(&content),
            frontmatter,
            body: parsed.content,
            cvss_score,
            source,
            path,
        });
    }

    loaded.findings.sort_by(|a, b| {
        a.frontmatter
            .severity
            .cmp(&b.frontmatter.severity)
            .then_with(|| a.frontmatter.id.cmp(&b.frontmatter.id))
    });

    Ok(loaded)
}

// Byte range between the opening and closing `---`.
fn locate_frontmatter(raw: &str) -> Option<(usize, usize)> {
    let mut offset = 0usize;
    let mut start: Option<usize> = None;

    for line in raw.split_inclusive('\n') {
        let marker = line.trim_end_matches(['\n', '\r']).trim_end();
        match start {
            None => {
                if marker != "---" {
                    return None;
                }
                start = Some(offset + line.len());
            }
            Some(begin) => {
                if marker == "---" {
                    return Some((begin, offset));
                }
            }
        }
        offset += line.len();
    }

    None
}

fn frontmatter_keys(raw: &str) -> Vec<String> {
    let Some((start, end)) = locate_frontmatter(raw) else {
        return Vec::new();
    };

    let mut keys: Vec<String> = Vec::new();
    for line in raw[start..end].lines() {
        // Indented lines belong to a nested value.
        if line.starts_with(char::is_whitespace) || line.trim().is_empty() {
            continue;
        }
        if line.trim_start().starts_with('#') {
            continue;
        }
        if let Some((key, _)) = line.split_once(':') {
            let key = key.trim();
            if !key.is_empty() {
                keys.push(key.to_string());
            }
        }
    }
    keys
}

// Never touches the body.
pub fn set_frontmatter_field(raw: &str, key: &str, value: &str) -> Result<String> {
    let (start, end) =
        locate_frontmatter(raw).context("file has no YAML frontmatter block to update")?;

    let mut rebuilt = String::with_capacity(end - start + key.len() + value.len() + 2);
    let mut replaced = false;

    for line in raw[start..end].split_inclusive('\n') {
        let body = line.trim_end_matches(['\n', '\r']);
        let newline = &line[body.len()..];

        let is_target = !replaced
            && !body.starts_with(char::is_whitespace)
            && body
                .split_once(':')
                .is_some_and(|(candidate, _)| candidate.trim() == key);

        if is_target {
            rebuilt.push_str(key);
            rebuilt.push_str(": ");
            rebuilt.push_str(value);
            rebuilt.push_str(newline);
            replaced = true;
        } else {
            rebuilt.push_str(line);
        }
    }

    if !replaced {
        if !rebuilt.is_empty() && !rebuilt.ends_with('\n') {
            rebuilt.push('\n');
        }
        rebuilt.push_str(key);
        rebuilt.push_str(": ");
        rebuilt.push_str(value);
        rebuilt.push('\n');
    }

    Ok(format!("{}{}{}", &raw[..start], rebuilt, &raw[end..]))
}

// Ids become directory names under `assets/`, so `../../etc` must not pass.
pub fn validate_id(id: &str) -> Result<()> {
    if id.is_empty() {
        bail!("finding id must not be empty");
    }

    let valid = id.chars().enumerate().all(|(position, character)| {
        if position == 0 {
            character.is_ascii_alphanumeric()
        } else {
            character.is_ascii_alphanumeric() || character == '-' || character == '_'
        }
    });

    if !valid {
        bail!(
            "invalid finding id '{id}': use ASCII letters, digits, '-' and '_' only, \
             starting with a letter or digit (ids are used as directory names)"
        );
    }

    Ok(())
}

pub fn slugify(input: &str) -> String {
    let mut slug = String::new();
    let mut pending_dash = true;

    for character in input.chars() {
        if character.is_alphanumeric() {
            for lowered in character.to_lowercase() {
                slug.push(lowered);
            }
            pending_dash = false;
        } else if !pending_dash {
            slug.push('-');
            pending_dash = true;
        }
    }

    while slug.ends_with('-') {
        slug.pop();
    }

    if slug.chars().count() > 60 {
        slug = slug.chars().take(60).collect();
        while slug.ends_with('-') {
            slug.pop();
        }
    }

    if slug.is_empty() {
        slug.push_str("finding");
    }

    slug
}

pub fn find_finding_path(project: &Project, id: &str) -> Result<PathBuf> {
    validate_id(id)?;

    let loaded = load_findings(project)?;
    let mut matches: Vec<PathBuf> = loaded
        .findings
        .iter()
        .filter(|finding| finding.frontmatter.id == id)
        .map(|finding| finding.path.clone())
        .collect();

    // Broken frontmatter is exactly the case you want to open in an editor.
    if matches.is_empty() {
        for entry in WalkDir::new(project.findings_dir())
            .max_depth(1)
            .into_iter()
            .filter_map(|e| e.ok())
        {
            let path = entry.path();
            if !path.is_file() || path.extension().is_none_or(|ext| ext != "md") {
                continue;
            }
            let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
            if stem == id
                || stem
                    .strip_prefix(id)
                    .is_some_and(|rest| rest.starts_with('-'))
            {
                matches.push(path.to_path_buf());
            }
        }
    }

    match matches.len() {
        0 => bail!(
            "no finding with id '{id}' found in {}",
            project.display_path(&project.findings_dir())
        ),
        1 => Ok(matches.remove(0)),
        _ => {
            let listed: Vec<String> = matches
                .iter()
                .map(|path| project.display_path(path))
                .collect();
            bail!("id '{id}' matches several files: {}", listed.join(", "))
        }
    }
}

fn yaml_quote(value: &str) -> String {
    let escaped = value.replace('\\', "\\\\").replace('"', "\\\"");
    format!("\"{escaped}\"")
}

pub fn create_new_finding(project: &Project) -> Result<()> {
    let theme = ColorfulTheme::default();

    let id: String = Input::with_theme(&theme)
        .with_prompt("Finding ID (e.g. WEB-001)")
        .validate_with(|input: &String| -> Result<(), String> {
            validate_id(input.trim()).map_err(|err| err.to_string())
        })
        .interact_text()
        .context("failed to read finding id")?;
    let id = id.trim().to_string();

    let title: String = Input::with_theme(&theme)
        .with_prompt("Vulnerability title")
        .validate_with(|input: &String| -> Result<(), String> {
            if input.trim().is_empty() {
                Err("title must not be empty".to_string())
            } else {
                Ok(())
            }
        })
        .interact_text()
        .context("failed to read finding title")?;
    let title = title.trim().to_string();

    // validate errors on an empty `affected`, so ask instead of scaffolding it.
    let affected: String = Input::with_theme(&theme)
        .with_prompt("Affected component (URL, host, endpoint)")
        .validate_with(|input: &String| -> Result<(), String> {
            if input.trim().is_empty() {
                Err(
                    "'affected' is required - validate reports an empty one as an error"
                        .to_string(),
                )
            } else {
                Ok(())
            }
        })
        .interact_text()
        .context("failed to read the affected component")?;
    let affected = affected.trim().to_string();

    let build_vector = Confirm::with_theme(&theme)
        .with_prompt("Build a CVSS 3.1 vector now?")
        .default(true)
        .interact()
        .context("failed to read answer")?;

    let cvss_vector: Option<String> = if build_vector {
        Some(build_vector_interactive()?)
    } else {
        None
    };

    let calculated_score = cvss_vector.as_deref().and_then(calculate_base_score);
    let calculated_severity = calculated_score.map(severity_from_score);

    let items: Vec<String> = Severity::ALL
        .iter()
        .map(|severity| match (calculated_severity, calculated_score) {
            (Some(suggested), Some(score)) if suggested == *severity => {
                format!("{severity}  <- calculated from CVSS {score:.1}")
            }
            _ => severity.to_string(),
        })
        .collect();

    let default_idx = calculated_severity.map(|s| s.index()).unwrap_or(0);

    let idx = Select::with_theme(&theme)
        .with_prompt("Report severity (Enter to accept the calculated one)")
        .items(&items)
        .default(default_idx)
        .interact()
        .context("failed to read severity")?;
    let severity = Severity::ALL[idx];

    let findings_dir = project.findings_dir();
    fs::create_dir_all(&findings_dir).context("failed to create the findings directory")?;

    let assets_dir = project.assets_dir().join(&id);
    fs::create_dir_all(&assets_dir).context("failed to create the assets directory")?;

    let file_path = findings_dir.join(format!("{}-{}.md", id, slugify(&title)));
    if file_path.exists() {
        bail!(
            "{} already exists - refusing to overwrite it",
            project.display_path(&file_path)
        );
    }

    let template = format!(
        "---\n\
         id: {id}\n\
         title: {title}\n\
         severity: {severity_value}\n\
         cvss_vector: {vector}\n\
         status: open\n\
         affected: {affected}\n\
         tags: []\n\
         cwe: \"\"\n\
         ---\n\
         \n\
         ## Description\n\
         \n\
         Describe the vulnerability here.\n\
         \n\
         ## Impact\n\
         \n\
         Explain the business and technical impact.\n\
         \n\
         ## Steps to Reproduce\n\
         \n\
         1. Navigate to `TARGET_URL`\n\
         2. Send the payload\n\
         \n\
         ## Recommendations\n\
         \n\
         Provide actionable remediation steps.\n",
        id = id,
        title = yaml_quote(&title),
        severity_value = severity.as_key(),
        vector = yaml_quote(cvss_vector.as_deref().unwrap_or("")),
        affected = yaml_quote(&affected),
    );

    fs::write(&file_path, template).context("failed to write the finding file")?;

    println!("[+] Created  {}", project.display_path(&file_path));
    println!("[+] Assets   {}", project.display_path(&assets_dir));
    if let (Some(vector), Some(score)) = (cvss_vector.as_deref(), calculated_score) {
        println!("[+] CVSS     {vector}  ({score:.1})");
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "---\n\
                          id: WEB-001\n\
                          title: \"IDOR in order lookup\"\n\
                          severity: high\n\
                          ---\n\
                          \n\
                          ## Steps\n\
                          \n\
                          Change the body parameter `id: 1001` to `id: 1002`.\n";

    #[test]
    fn frontmatter_field_update_leaves_the_body_alone() {
        let updated = set_frontmatter_field(SAMPLE, "id", "WEB-002").unwrap();

        assert!(updated.contains("id: WEB-002\n"));
        assert!(updated.contains("`id: 1001`"));
        assert!(updated.contains("`id: 1002`"));
        assert!(updated.contains("title: \"IDOR in order lookup\""));
    }

    #[test]
    fn frontmatter_field_is_appended_when_absent() {
        let updated = set_frontmatter_field(SAMPLE, "cwe", "CWE-639").unwrap();
        let (start, end) = locate_frontmatter(&updated).unwrap();
        assert!(updated[start..end].contains("cwe: CWE-639"));
    }

    #[test]
    fn frontmatter_update_fails_without_a_yaml_block() {
        assert!(set_frontmatter_field("no frontmatter here\n", "id", "X").is_err());
    }

    #[test]
    fn frontmatter_keys_are_top_level_only() {
        let raw = "---\nid: A\ntags:\n  - one\n  - two\nseverity: low\n---\n\nbody\n";
        let keys = frontmatter_keys(raw);
        assert_eq!(keys, vec!["id", "tags", "severity"]);
    }

    #[test]
    fn ids_that_escape_the_project_are_rejected() {
        assert!(validate_id("WEB-001").is_ok());
        assert!(validate_id("web_001").is_ok());
        assert!(validate_id("").is_err());
        assert!(validate_id("../../etc").is_err());
        assert!(validate_id("WEB/001").is_err());
        assert!(validate_id("-leading-dash").is_err());
        assert!(validate_id("with space").is_err());
    }

    #[test]
    fn slugs_are_filename_safe() {
        assert_eq!(
            slugify("SQL Injection in /api/v1"),
            "sql-injection-in-api-v1"
        );
        assert_eq!(slugify("  Trailing --- dashes  "), "trailing-dashes");
        assert_eq!(slugify("!!!"), "finding");
        assert!(slugify(&"a".repeat(200)).chars().count() <= 60);
    }

    #[test]
    fn severities_sort_critical_first() {
        let mut severities = vec![
            Severity::Info,
            Severity::Critical,
            Severity::Medium,
            Severity::High,
            Severity::Low,
        ];
        severities.sort();
        assert_eq!(severities, Severity::ALL.to_vec());
    }
}
