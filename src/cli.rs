use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "report", version, about = "CLI tool for pentest reporting", long_about = None)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand)]
pub enum Commands {
    Init { name: String },
    NewFinding,
    UseTemplate {
        lib_id: String,
    },
    // Open a finding in your $EDITOR
    Edit {
        id: String,
    },
    Screenshot {
        #[command(subcommand)]
        action: ScreenshotAction,
    },
    Build,
    Status,
    Validate,
}

#[derive(Subcommand)]
pub enum ScreenshotAction {
    Paste {
        id: String,
        name: String,
        // Programmatic redaction: draw a red rectangle (format: x,y,width,height)
        #[arg(long)]
        redact_rect: Option<String>,
        // Immediately open the saved screenshot in the default GUI image editor
        #[arg(long)]
        edit: bool,
    },
}
