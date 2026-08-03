use anyhow::{Context, Result};
use chrono::Local;
use std::fs;
use std::path::Path;

pub fn init_project(name: &str) -> Result<()> {
    let base_path = Path::new(name);
    
    // 1. Create the directory structure
    let dirs = ["findings", "assets", "output", "templates"];
    for dir in dirs {
        fs::create_dir_all(base_path.join(dir))
            .with_context(|| format!("Failed to create directory: {}", dir))?;
    }

    // 2. Generate the default report.toml
    let today = Local::now().format("%Y-%m-%d").to_string();
    let toml_content = format!(
r#"[client]
name = "{name}"

[engagement]
name = "External Web App Pentest"
start_date = "{today}"
end_date = "{today}"
testers = ["Tester Name"]

[report]
template = "default"
"#
    );

    fs::write(base_path.join("report.toml"), toml_content)
        .context("Failed to write report.toml")?;

    // 3. Generate a safe .gitignore
    fs::write(base_path.join(".gitignore"), "output/\n")
        .context("Failed to write .gitignore")?;

    // 4. Generate the default Tera template
    let template_content = r#"# Penetration Testing Report: {{ config.engagement.name }}

**Client:** {{ config.client.name }}
**Dates:** {{ config.engagement.start_date }} to {{ config.engagement.end_date }}
**Testers:** 
{% for tester in config.engagement.testers %}
- {{ tester }}
{% endfor %}

---

## Executive Summary
This report documents the findings of the penetration test conducted for {{ config.client.name }}.

## Vulnerability Overview
{% for finding in findings %}
* **[{{ finding.frontmatter.severity | upper }}]** {{ finding.frontmatter.title }} ({{ finding.frontmatter.id }})
{% endfor %}

---

## Technical Details

{% for finding in findings %}
### {{ finding.frontmatter.title }}

**ID:** {{ finding.frontmatter.id }}
**Severity:** {{ finding.frontmatter.severity | capitalize }}
{% if finding.frontmatter.cvss_vector %}**CVSS:** `{{ finding.frontmatter.cvss_vector }}` {% if finding.cvss_score %}(Score: **{{ finding.cvss_score }}**){% endif %}{% endif %}
{% if finding.frontmatter.affected %}**Affected:** `{{ finding.frontmatter.affected }}`{% endif %}

{{ finding.body }}

---
{% endfor %}
"#;

    let template_path = base_path.join("templates").join("report.md.tera");
    fs::write(&template_path, template_content)
        .context("Failed to write default template")?;

    println!("[+] Project '{}' successfully initialized.", name);
    println!("[+] Navigate to the directory: cd {}", name);
    println!("[+] Default template created at: {}", template_path.display());
    
    Ok(())
}
