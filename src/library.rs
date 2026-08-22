use anyhow::{Context, Result, bail};
use dialoguer::{Input, theme::ColorfulTheme};
use gray_matter::{Matter, engine::YAML};
use std::fs;

use crate::finding::{Frontmatter, set_frontmatter_field, slugify, validate_id};
use crate::project::Project;

fn available_templates(project: &Project) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    let Ok(entries) = fs::read_dir(project.library_dir()) else {
        return names;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() || path.extension().is_none_or(|ext| ext != "md") {
            continue;
        }
        if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
            names.push(stem.to_string());
        }
    }
    names.sort();
    names
}

pub fn use_template(project: &Project, lib_id: &str) -> Result<()> {
    let lib_dir = project.library_dir();
    if !lib_dir.is_dir() {
        fs::create_dir_all(&lib_dir).context("failed to create the library directory")?;
    }

    let template_path = lib_dir.join(format!("{lib_id}.md"));
    if !template_path.is_file() {
        let available = available_templates(project);
        if available.is_empty() {
            bail!(
                "no templates in '{}' yet - save reusable findings there as <name>.md",
                project.display_path(&lib_dir)
            );
        }
        bail!(
            "template '{lib_id}' not found; available: {}",
            available.join(", ")
        );
    }

    let content = fs::read_to_string(&template_path)
        .with_context(|| format!("failed to read {}", project.display_path(&template_path)))?;

    let theme = ColorfulTheme::default();
    let new_id: String = Input::with_theme(&theme)
        .with_prompt("New finding ID (e.g. WEB-002)")
        .validate_with(|input: &String| -> Result<(), String> {
            validate_id(input.trim()).map_err(|err| err.to_string())
        })
        .interact_text()
        .context("failed to read the new finding id")?;
    let new_id = new_id.trim().to_string();

    // Only the frontmatter `id:` line is touched, never the body.
    let updated = set_frontmatter_field(&content, "id", &new_id).with_context(|| {
        format!(
            "failed to update the id in {}",
            project.display_path(&template_path)
        )
    })?;

    let title = Matter::<YAML>::new()
        .parse::<Frontmatter>(&content)
        .ok()
        .and_then(|parsed| parsed.data)
        .map(|frontmatter| frontmatter.title)
        .unwrap_or_else(|| lib_id.to_string());

    let findings_dir = project.findings_dir();
    fs::create_dir_all(&findings_dir).context("failed to create the findings directory")?;

    let target = findings_dir.join(format!("{}-{}.md", new_id, slugify(&title)));
    if target.exists() {
        bail!(
            "{} already exists - refusing to overwrite it",
            project.display_path(&target)
        );
    }

    fs::write(&target, updated)
        .with_context(|| format!("failed to write {}", project.display_path(&target)))?;

    let assets_dir = project.assets_dir().join(&new_id);
    fs::create_dir_all(&assets_dir).context("failed to create the assets directory")?;

    println!("[+] Created  {}", project.display_path(&target));
    println!("[+] Assets   {}", project.display_path(&assets_dir));
    Ok(())
}
