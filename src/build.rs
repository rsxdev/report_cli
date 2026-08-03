use anyhow::{Context, Result};
use std::fs;
use std::path::Path;
use tera::{Context as TeraContext, Tera};

// Using the single source of truth for parsing
use crate::finding::parse_all_findings;

pub fn build_report() -> Result<()> {
    let output_dir = Path::new("output");
    let template_path = Path::new("templates/report.md.tera");
    let config_path = Path::new("report.toml");

    if !template_path.exists() {
        anyhow::bail!("Template 'templates/report.md.tera' is missing.");
    }
    if !output_dir.exists() {
        fs::create_dir_all(output_dir).context("Failed to create 'output' directory")?;
    }

    let config_content = fs::read_to_string(config_path).context("Failed to read report.toml")?;
    let config: toml::Value = toml::from_str(&config_content).context("Invalid report.toml format")?;

    // 1. Fetch data
    let findings = parse_all_findings()?;

    // 2. Initialize Tera
    let mut tera = Tera::default();
    tera.add_template_file(template_path, Some("report"))
        .context("Failed to load Tera template")?;

    // 3. Populate context
    let mut context = TeraContext::new();
    context.insert("config", &config);
    context.insert("findings", &findings);

    // 4. Render and write
    let rendered_markdown = tera.render("report", &context)
        .context("Failed to render markdown from template")?;

    let output_file = output_dir.join("report.md");
    fs::write(&output_file, rendered_markdown).context("Failed to write report.md")?;

    println!("[+] Final markdown report aggregated using template: {}", output_file.display());
    Ok(())
}
