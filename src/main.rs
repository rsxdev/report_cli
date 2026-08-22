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

use cli::{Cli, Commands, ScreenshotAction};
use project::Project;
use status::StatusFilters;

fn main() -> Result<()> {
    let cli = Cli::parse();
    let project_dir = cli.project_dir.as_deref();

    match cli.command {
        Commands::Init { name } => project::init_project(project_dir, &name),

        Commands::Cvss { explain } => match explain {
            Some(vector) => cvss_calc::explain_vector(&vector),
            None => {
                let vector = cvss_calc::build_vector_interactive()?;
                println!("{vector}");
                Ok(())
            }
        },

        Commands::NewFinding => {
            let project = Project::discover(project_dir)?;
            finding::create_new_finding(&project)
        }

        Commands::UseTemplate { lib_id } => {
            let project = Project::discover(project_dir)?;
            library::use_template(&project, &lib_id)
        }

        Commands::Edit { id } => {
            let project = Project::discover(project_dir)?;
            edit::edit_finding(&project, &id)
        }

        Commands::Screenshot { action } => {
            let project = Project::discover(project_dir)?;
            match action {
                ScreenshotAction::Paste {
                    id,
                    name,
                    redact_rect,
                    edit,
                    append,
                } => assets::paste_screenshot(&project, &id, &name, &redact_rect, edit, append),
            }
        }

        Commands::Build { no_verify } => {
            let project = Project::discover(project_dir)?;
            build::build_report(&project, no_verify)
        }

        Commands::Status {
            severity,
            status,
            json,
        } => {
            let project = Project::discover(project_dir)?;
            let filters = StatusFilters { severity, status };
            status::show_status(&project, &filters, json)
        }

        Commands::Validate { json, strict } => {
            let project = Project::discover(project_dir)?;
            validate::validate_findings(&project, json, strict)
        }
    }
}
