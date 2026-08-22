use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "debrief",
    version,
    about = "CLI tool for pentest reporting",
    long_about = None
)]
pub struct Cli {
    /// Any path inside the report project; defaults to the current directory.
    /// The project root is the nearest directory containing report.toml.
    #[arg(long, global = true, value_name = "PATH")]
    pub project_dir: Option<PathBuf>,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand)]
pub enum Commands {
    /// Scaffold a new report project
    Init { name: String },

    /// Interactively create a new finding
    NewFinding,

    /// Create a finding from a template in library/
    UseTemplate { lib_id: String },

    /// Open a finding in $EDITOR
    Edit { id: String },

    /// Save a clipboard screenshot into a finding's assets folder
    Screenshot {
        #[command(subcommand)]
        action: ScreenshotAction,
    },

    /// Render all findings into output/report.md
    Build {
        /// Render even when findings fail to parse or validate
        #[arg(long)]
        no_verify: bool,
    },

    /// Print a table of all findings
    Status {
        /// Comma-separated list, e.g. critical,high
        #[arg(long)]
        severity: Option<String>,

        /// Comma-separated list, e.g. open,retest
        #[arg(long)]
        status: Option<String>,

        /// Machine-readable output
        #[arg(long)]
        json: bool,
    },

    /// Check findings for missing fields, bad CVSS vectors and broken links
    Validate {
        /// Machine-readable output
        #[arg(long)]
        json: bool,

        /// Treat warnings as errors
        #[arg(long)]
        strict: bool,
    },

    /// Build a CVSS vector interactively, or explain an existing one
    Cvss {
        #[arg(long, value_name = "VECTOR")]
        explain: Option<String>,
    },
}

#[derive(Subcommand)]
pub enum ScreenshotAction {
    /// Paste the image currently on the clipboard
    Paste {
        /// Finding ID the screenshot belongs to
        id: String,

        /// File name (without extension)
        name: String,

        /// Draw a filled box over a region: x,y,width,height. Repeatable.
        #[arg(long, value_name = "X,Y,W,H")]
        redact_rect: Vec<String>,

        /// Open the saved image in the system image editor
        #[arg(long)]
        edit: bool,

        /// Insert the markdown link into the finding instead of printing it
        #[arg(long)]
        append: bool,
    },
}
