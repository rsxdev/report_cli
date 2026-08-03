use anyhow::{Context, Result};
use gray_matter::{engine::YAML, Matter};
use regex::Regex;
use std::fs;
use std::path::Path;
use walkdir::WalkDir;

use crate::finding::Frontmatter;

pub fn validate_findings() -> Result<()> {
    let findings_dir = Path::new("findings");

    if !findings_dir.exists() {
        anyhow::bail!("Directory 'findings' does not exist. Run 'report init' first.");
    }

    let matter = Matter::<YAML>::new();
    
    // Regex to capture markdown image links: ![alt text](image_url)
    let img_re = Regex::new(r"!\[[^\]]*\]\(([^)]+)\)").context("Failed to compile regex")?;

    let mut error_count = 0;
    let mut warning_count = 0;

    println!("[+] Starting validation...\n");

    for entry in WalkDir::new(findings_dir).into_iter().filter_map(|e| e.ok()) {
        if entry.path().extension().is_some_and(|ext| ext == "md") {
            let file_path = entry.path();
            let file_name = file_path.display().to_string();
            let content = fs::read_to_string(file_path)
                .with_context(|| format!("Failed to read file: {}", file_name))?;

            let parsed = matter.parse(&content);

            // 1. Validate YAML Frontmatter
            if let Some(data) = parsed.data {
                match data.deserialize::<Frontmatter>() {
                    Ok(fm) => {
                        // Check for empty required fields
                        if fm.affected.as_deref().unwrap_or("").trim().is_empty() {
                            println!("[*] [ERROR] {}: Missing or empty 'affected' field", file_name);
                            error_count += 1;
                        }
                        
                        // Check for empty recommended fields (Warnings)
                        if fm.cvss_vector.as_deref().unwrap_or("").trim().is_empty() {
                            println!("[*] [WARN]  {}: Missing 'cvss_vector'", file_name);
                            warning_count += 1;
                        }
                        if fm.status.as_deref().unwrap_or("").trim().is_empty() {
                            println!("[*] [WARN]  {}: Missing 'status'", file_name);
                            warning_count += 1;
                        }
                    }
                    Err(e) => {
                        println!("[-] [ERROR] {}: Invalid YAML frontmatter: {}", file_name, e);
                        error_count += 1;
                    }
                }
            } else {
                println!("[-] [ERROR] {}: No YAML frontmatter found", file_name);
                error_count += 1;
            }

            // 2. Validate Image Links in Markdown Body
            let parent_dir = file_path.parent().unwrap_or_else(|| Path::new(""));
            
            for cap in img_re.captures_iter(&parsed.content) {
                let img_url = &cap[1];
                
                // Ignore external web links
                if img_url.starts_with("http://") || img_url.starts_with("https://") {
                    continue;
                }

                // Resolve the image path relative to the markdown file's location
                let img_path = parent_dir.join(img_url);
                
                if !img_path.exists() {
                    println!("[-] [ERROR] {}: Broken image link: '{}'", file_name, img_url);
                    error_count += 1;
                }
            }
        }
    }

    // Print summary
    println!("\n[+] Validation Summary:");
    println!("    Errors:   {}", error_count);
    println!("    Warnings: {}", warning_count);

    if error_count > 0 {
        // Exiting with an error will result in a non-zero exit code (useful for CI/CD)
        anyhow::bail!("Validation failed. Please fix the {} errors above.", error_count);
    } else {
        println!("\n[+] All findings are perfectly valid!");
    }

    Ok(())
}
