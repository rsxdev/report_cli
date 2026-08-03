use anyhow::{Context, Result};
use dialoguer::{theme::ColorfulTheme, Input, Select};
use gray_matter::{engine::YAML, Matter};
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::fs;
use std::path::Path;
use walkdir::WalkDir;

use crate::cvss_calc::calculate_base_score;

#[derive(Debug, Deserialize, Serialize, PartialEq, Eq, Clone)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
    Info,
}

impl Severity {
    pub fn rank(&self) -> u8 {
        match self {
            Severity::Critical => 1,
            Severity::High => 2,
            Severity::Medium => 3,
            Severity::Low => 4,
            Severity::Info => 5,
        }
    }
}

impl Ord for Severity {
    fn cmp(&self, other: &Self) -> Ordering {
        self.rank().cmp(&other.rank())
    }
}

impl PartialOrd for Severity {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

// Fixed missing Display trait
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

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct Frontmatter {
    pub id: String,
    pub title: String,
    pub severity: Severity,
    pub cvss_vector: Option<String>,
    pub status: Option<String>,
    pub affected: Option<String>,
    pub tags: Option<Vec<String>>, // Added missing tags field
}

#[derive(Debug, Serialize, Clone)]
pub struct Finding {
    pub frontmatter: Frontmatter,
    pub body: String,
    pub cvss_score: Option<f64>, // Unified structure
}

// Helper function to parse all markdown findings in the directory
pub fn parse_all_findings() -> Result<Vec<Finding>> {
    let findings_dir = Path::new("findings");
    if !findings_dir.exists() {
        anyhow::bail!("Directory 'findings' does not exist. Run 'report init' first.");
    }

    let mut findings = Vec::new();
    let matter = Matter::<YAML>::new();

    for entry in WalkDir::new(findings_dir).into_iter().filter_map(|e| e.ok()) {
        if entry.path().extension().is_some_and(|ext| ext == "md") {
            let content = fs::read_to_string(entry.path())
                .with_context(|| format!("Failed to read file: {}", entry.path().display()))?;

            // Handled Result for newer gray_matter versions
            let parsed = matter.parse(&content);
            if let Some(data) = parsed.data {
                let frontmatter: Frontmatter = data.deserialize()
                    .with_context(|| format!("Failed to parse YAML frontmatter in: {}", entry.path().display()))?;

                let cvss_score = frontmatter.cvss_vector
                    .as_deref()
                    .and_then(calculate_base_score);
                
                findings.push(Finding {
                    frontmatter,
                    body: parsed.content, // No more ../../ to ../ path replace hacks
                    cvss_score, 
                });
            }
        }
    }

    // Sort findings logically
    findings.sort_by(|a, b| {
        a.frontmatter.severity.cmp(&b.frontmatter.severity)
            .then(a.frontmatter.id.cmp(&b.frontmatter.id))
    });

    Ok(findings)
}

pub fn create_new_finding() -> Result<()> {
    let theme = ColorfulTheme::default();

    // 1. Gather input interactively
    let id: String = Input::with_theme(&theme)
        .with_prompt("Finding ID (e.g., WEB-001)")
        .interact_text()
        .context("Failed to read finding ID")?;

    let title: String = Input::with_theme(&theme)
        .with_prompt("Vulnerability Title")
        .interact_text()
        .context("Failed to read finding title")?;

    let severities = &["Critical", "High", "Medium", "Low", "Info"];
    let severity_idx = Select::with_theme(&theme)
        .with_prompt("Select Severity")
        .items(severities)
        .default(0)
        .interact()
        .context("Failed to read severity")?;

    let severity = severities[severity_idx].to_lowercase();

    // 2. Ensure project directories exist
    let findings_dir = Path::new("findings");
    if !findings_dir.exists() {
        fs::create_dir_all(findings_dir).context("Failed to create 'findings' directory")?;
    }

    let assets_dir = Path::new("assets").join(&id);
    if !assets_dir.exists() {
        fs::create_dir_all(&assets_dir).context("Failed to create assets directory")?;
    }

    // 3. Generate a safe filename (e.g., WEB-001-sql-injection.md)
    let slugified_title = title.to_lowercase().replace(' ', "-");
    let file_name = format!("{}-{}.md", id, slugified_title);
    let file_path = findings_dir.join(&file_name);

    // 4. Prepare the Markdown template with YAML frontmatter
    let template = format!(
        "---\n\
        id: {id}\n\
        title: \"{title}\"\n\
        severity: {severity}\n\
        cvss_vector: \"\"\n\
        status: open\n\
        affected: \"\"\n\
        tags: []\n\
        ---\n\n\
        ## Description\n\n\
        Provide a detailed description of the vulnerability here...\n\n\
        ## Impact\n\n\
        Explain the business and technical impact...\n\n\
        ## Steps to Reproduce\n\n\
        1. Navigate to `TARGET_URL`\n\
        2. Inject the payload: `' OR 1=1--`\n\n\
        ## Recommendations\n\n\
        Provide actionable remediation steps...\n"
    );

    // 5. Write the file
    fs::write(&file_path, template).context("Failed to write finding file")?;

    println!("[+] Successfully created finding: {}", file_path.display());
    println!("[+] Assets directory prepared: {}", assets_dir.display());

    Ok(())
}
