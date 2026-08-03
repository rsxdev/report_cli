use anyhow::{Context, Result};
use std::env;
use std::fs;
use std::path::Path;
use std::process::Command;

pub fn edit_finding(id: &str) -> Result<()> {
    let findings_dir = Path::new("findings");
    if !findings_dir.exists() {
        anyhow::bail!("Directory 'findings' does not exist.");
    }

    // 1. Search for the file starting with the ID
    let mut target_file = None;
    for entry in fs::read_dir(findings_dir)? {
        let entry = entry?;
        let path = entry.path();
        if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
            // Match files like "WEB-001.md" or "WEB-001-sqli.md"
            if name.starts_with(&format!("{}-", id)) || name == format!("{}.md", id) {
                target_file = Some(path);
                break;
            }
        }
    }

    let path = target_file.context(format!("Finding with ID '{}' not found", id))?;

    // 2. Get the user's preferred editor
    let editor = env::var("EDITOR").unwrap_or_else(|_| "vim".to_string());
    
    println!("[+]  Opening {} in {}...", path.display(), editor);
    
    // 3. Spawn the editor process and wait for the user to close it
    let mut child = Command::new(&editor)
        .arg(&path)
        .spawn()
        .with_context(|| format!("Failed to spawn editor process: {}", editor))?;
        
    child.wait().context("Editor process failed or was interrupted")?;
    
    println!("[+] Editing finished.");
    Ok(())
}
