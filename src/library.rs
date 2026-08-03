use anyhow::{Context, Result};
use dialoguer::{theme::ColorfulTheme, Input};
use std::fs;
use std::path::Path;
use gray_matter::{engine::YAML, Matter};
use crate::finding::Frontmatter; // Reuse existing struct

pub fn use_template(lib_id: &str) -> Result<()> {
    let lib_dir = Path::new("library");
    if !lib_dir.exists() {
        fs::create_dir_all(lib_dir).context("Failed to create 'library' directory")?;
        println!("[+]  Created 'library/' directory. Put your templates here.");
    }

    let template_path = lib_dir.join(format!("{}.md", lib_id));
    if !template_path.exists() {
        anyhow::bail!("Template '{}' not found in the library/ directory.", lib_id);
    }

    let content = fs::read_to_string(&template_path).context("Failed to read template")?;
    
    // Prompt for the new Finding ID
    let theme = ColorfulTheme::default();
    let new_id: String = Input::with_theme(&theme)
        .with_prompt("Enter the new Finding ID for this template (e.g., WEB-002)")
        .interact_text()?;

    // Parse the template to update the ID in the frontmatter
    let matter = Matter::<YAML>::new();
    let parsed = matter.parse(&content);
    
    let mut new_content = content.clone();
    
    if let Some(data) = parsed.data {
        if let Ok(mut fm) = data.deserialize::<Frontmatter>() {
            let old_id = fm.id.clone();
            fm.id = new_id.clone(); // Replace with user input
            
            // Simple string replacement for the ID inside the frontmatter block
            // In a production tool, you'd serialize the frontmatter back to YAML properly
            new_content = content.replace(&format!("id: {}", old_id), &format!("id: {}", new_id));
        }
    }

    let findings_dir = Path::new("findings");
    let file_name = format!("{}-{}.md", new_id, lib_id);
    let target_path = findings_dir.join(&file_name);

    fs::write(&target_path, new_content).context("Failed to write new finding")?;

    println!("[+] Created new finding from template: {}", target_path.display());
    
    Ok(())
}
