use anyhow::{Context, Result, bail};
use chrono::Local;
use serde::{Deserialize, Serialize};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

pub const CONFIG_FILE: &str = "report.toml";

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ClientConfig {
    pub name: String,
    #[serde(default)]
    pub contact: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EngagementConfig {
    pub name: String,
    pub start_date: String,
    pub end_date: String,
    #[serde(default)]
    pub testers: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReportConfig {
    #[serde(default = "default_template")]
    pub template: String,
    #[serde(default)]
    pub classification: Option<String>,
    #[serde(default)]
    pub logo: Option<String>,
    #[serde(default)]
    pub version: Option<String>,
    // Keep in sync with the heading levels in `templates/report.md.tera`.
    #[serde(default = "default_heading_offset")]
    pub heading_offset: usize,
}

fn default_heading_offset() -> usize {
    2
}

fn default_template() -> String {
    "default".to_string()
}

impl Default for ReportConfig {
    fn default() -> Self {
        Self {
            template: default_template(),
            classification: None,
            logo: None,
            version: None,
            heading_offset: default_heading_offset(),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub client: ClientConfig,
    pub engagement: EngagementConfig,
    #[serde(default)]
    pub report: ReportConfig,
}

// Every command except `init` goes through this, so none depends on the cwd.
#[derive(Debug, Clone)]
pub struct Project {
    pub root: PathBuf,
    pub config: Config,
}

impl Project {
    // Walks up to the root the way git finds `.git`.
    pub fn discover(explicit: Option<&Path>) -> Result<Self> {
        let cwd = env::current_dir().context("failed to determine the current directory")?;
        let start: PathBuf = match explicit {
            Some(p) if p.is_absolute() => p.to_path_buf(),
            Some(p) => cwd.join(p),
            None => cwd,
        };

        let root = match find_root(&start) {
            Some(root) => root,
            None => bail!(
                "no {} found in '{}' or any parent directory\n  \
                 hint: run `debrief init <name>` to create a project, \
                 or pass --project-dir <path>",
                CONFIG_FILE,
                start.display()
            ),
        };

        let config = load_config(&root)?;
        Ok(Self { root, config })
    }

    pub fn findings_dir(&self) -> PathBuf {
        self.root.join("findings")
    }

    pub fn assets_dir(&self) -> PathBuf {
        self.root.join("assets")
    }

    pub fn output_dir(&self) -> PathBuf {
        self.root.join("output")
    }

    pub fn templates_dir(&self) -> PathBuf {
        self.root.join("templates")
    }

    pub fn library_dir(&self) -> PathBuf {
        self.root.join("library")
    }

    pub fn template_file(&self) -> PathBuf {
        self.templates_dir().join("report.md.tera")
    }

    pub fn display_path(&self, path: &Path) -> String {
        path.strip_prefix(&self.root)
            .unwrap_or(path)
            .display()
            .to_string()
    }
}

fn find_root(start: &Path) -> Option<PathBuf> {
    let mut current = start.to_path_buf();
    loop {
        if current.join(CONFIG_FILE).is_file() {
            return Some(current);
        }
        if !current.pop() {
            return None;
        }
    }
}

fn load_config(root: &Path) -> Result<Config> {
    let path = root.join(CONFIG_FILE);
    let raw =
        fs::read_to_string(&path).with_context(|| format!("failed to read {}", path.display()))?;

    toml::from_str::<Config>(&raw).with_context(|| format!("invalid {}", path.display()))
}

fn toml_string(value: &str) -> String {
    let escaped = value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
        .replace('\t', "\\t");
    format!("\"{escaped}\"")
}

pub fn init_project(parent: Option<&Path>, name: &str) -> Result<()> {
    let base_path: PathBuf = match parent {
        Some(dir) => dir.join(name),
        None => PathBuf::from(name),
    };
    let base_path = base_path.as_path();

    if base_path.join(CONFIG_FILE).exists() {
        bail!(
            "{} already exists in '{}' - refusing to overwrite an existing project",
            CONFIG_FILE,
            base_path.display()
        );
    }

    for dir in ["findings", "assets", "output", "templates", "library"] {
        fs::create_dir_all(base_path.join(dir))
            .with_context(|| format!("failed to create directory: {dir}"))?;
    }

    let today = Local::now().format("%Y-%m-%d").to_string();
    let client_name = toml_string(name);
    let toml_content = format!(
        r#"[client]
name = {client_name}

[engagement]
name = "External Web App Pentest"
start_date = "{today}"
end_date = "{today}"
testers = ["Tester Name"]

[report]
template = "default"
classification = "CONFIDENTIAL"
version = "1.0"
"#
    );

    fs::write(base_path.join(CONFIG_FILE), toml_content)
        .with_context(|| format!("failed to write {CONFIG_FILE}"))?;

    fs::write(
        base_path.join(".gitignore"),
        "/output\n\n# OS generated files\n.DS_Store\nThumbs.db\n",
    )
    .context("failed to write .gitignore")?;

    let template_path = base_path.join("templates").join("report.md.tera");
    fs::write(&template_path, DEFAULT_TEMPLATE).context("failed to write default template")?;

    println!("[+] Project '{name}' initialized.");
    println!("[+] cd {}", base_path.display());
    println!("[+] Template: {}", template_path.display());
    Ok(())
}

const DEFAULT_TEMPLATE: &str = r#"{# h1 report, h2 sections, h3 finding titles, h4+ inside a body.
   Change the finding title level and update [report] heading_offset to match. #}
# Penetration Testing Report: {{ config.engagement.name }}

**Client:** {{ config.client.name }}
**Dates:** {{ config.engagement.start_date }} to {{ config.engagement.end_date }}
{%- if config.report.version %}
**Report version:** {{ config.report.version }}
{%- endif %}
{%- if config.report.classification %}
**Classification:** {{ config.report.classification }}
{%- endif %}

**Testers:**
{% for tester in config.engagement.testers -%}
- {{ tester }}
{% endfor %}

---

## Executive Summary

This report documents the findings of the penetration test conducted for
{{ config.client.name }}. A total of {{ summary.total }} finding(s) were identified.

| Severity | Count |
| -------- | ----- |
| Critical | {{ summary.critical }} |
| High     | {{ summary.high }} |
| Medium   | {{ summary.medium }} |
| Low      | {{ summary.low }} |
| Info     | {{ summary.info }} |

## Vulnerability Overview

{% for finding in findings -%}
* **[{{ finding.frontmatter.severity | upper }}]** {{ finding.frontmatter.title }} ({{ finding.frontmatter.id }})
{% endfor %}

---

## Technical Details

{% for finding in findings %}
### {{ finding.frontmatter.title }}

**ID:** {{ finding.frontmatter.id }}
**Severity:** {{ finding.frontmatter.severity | capitalize }}
{% if finding.frontmatter.cvss_vector %}**CVSS:** `{{ finding.frontmatter.cvss_vector }}`{% if finding.cvss_score %} (Score: **{{ finding.cvss_score }}**){% endif %}
{% endif %}
{%- if finding.frontmatter.affected %}
**Affected:** `{{ finding.frontmatter.affected }}`
{%- endif %}

{{ finding.body }}

---
{% endfor %}
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_names_with_quotes_do_not_break_the_generated_config() {
        let name = r#"Acme "Holdings" \ Ltd"#;
        let generated = format!("[client]\nname = {}\n", toml_string(name));
        let parsed: toml::Value = toml::from_str(&generated).expect("generated TOML must parse");
        assert_eq!(parsed["client"]["name"].as_str(), Some(name));
    }

    #[test]
    fn newlines_in_a_client_name_are_escaped() {
        let generated = format!("[client]\nname = {}\n", toml_string("a\nb"));
        let parsed: toml::Value = toml::from_str(&generated).expect("generated TOML must parse");
        assert_eq!(parsed["client"]["name"].as_str(), Some("a\nb"));
    }
}
