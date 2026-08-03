mod assets;
mod build;
mod cli;
mod cvss_calc;
mod edit;
mod finding;
mod library;
mod project;
mod status;
mod validate;

use anyhow::Result;
use clap::Parser;
use cli::{Cli, Commands};

fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Init { name } => project::init_project(&name)?,
        Commands::NewFinding => finding::create_new_finding()?,
        Commands::UseTemplate { lib_id } => library::use_template(&lib_id)?,
        Commands::Edit { id } => edit::edit_finding(&id)?,
        Commands::Screenshot { action } => match action {
            cli::ScreenshotAction::Paste { id, name, redact_rect, edit } => {
                assets::paste_screenshot(&id, &name, redact_rect, edit)?;
            }
        },
        Commands::Build => build::build_report()?,
        Commands::Status => status::show_status()?,
        Commands::Validate => validate::validate_findings()?,
    }

    Ok(())
}
