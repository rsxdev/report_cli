use anyhow::{Context, Result};
use std::env;
use std::process::Command;

use crate::finding::find_finding_path;
use crate::project::Project;

fn default_editor() -> String {
    if cfg!(windows) {
        "notepad".to_string()
    } else {
        "vi".to_string()
    }
}

pub fn edit_finding(project: &Project, id: &str) -> Result<()> {
    let path = find_finding_path(project, id)?;

    let editor = env::var("VISUAL")
        .or_else(|_| env::var("EDITOR"))
        .unwrap_or_else(|_| default_editor());

    println!("[+] Opening {} in {editor}", project.display_path(&path));

    let status = Command::new(&editor)
        .arg(&path)
        .status()
        .with_context(|| format!("failed to start editor '{editor}' (set $EDITOR)"))?;

    if !status.success() {
        println!("[!] Editor exited with {status}");
    }

    Ok(())
}
