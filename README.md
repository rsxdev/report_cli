# report_cli

![Rust](https://img.shields.io/badge/rust-edition%202024-orange) ![Status](https://img.shields.io/badge/status-MVP-blue) ![License](https://img.shields.io/badge/license-MIT-lightgrey)

A CLI tool for writing penetration test reports as plain markdown with structured findings, CVSS scoring, screenshot management, and a build step that compiles everything into a single polished report.

No web UI, no database, no vendor lock-in. Every finding is a `.md` file with YAML frontmatter that you can edit, diff, and version like any other piece of source. `report_cli build` assembles them into the final report.

## Why

Most pentest report tooling is either a heavyweight web app (Dradis, PwnDoc, Serpico) or a bare JSON aggregator. `report_cli` sits in between: a single static binary that treats your report the way a static site generator treats content — findings as files, a template that renders them, and a build command that produces the deliverable. That means your writeups live in git, get proper diffs, and can be reused across engagements.

## Features

- **Structured findings** — one Markdown file per vulnerability, with YAML frontmatter (severity, CVSS vector, affected component, status, tags)
- **Automatic CVSS scoring** — parses a CVSS 3.1 vector string and calculates the base score
- **Screenshot workflow** — paste directly from the clipboard, no manual save-then-drag-in-editor step
- **Redaction on the fly** — draw a solid box over sensitive data in a screenshot at paste time
- **Findings library** — save a boilerplate finding (e.g. "Missing HSTS header") once, reuse it across engagements
- **Validation** — lints findings for missing required fields and broken image links before you ship the report
- **Status overview** — colored terminal table of every finding, its severity, CVSS score, and status
- **Template-driven build** — Tera templates render all findings into one `output/report.md`, ready to commit, read on GitHub, or pipe into Pandoc for a PDF

## Installation

Requires a recent Rust toolchain (edition 2024 — Rust 1.85+).

```bash
git clone https://github.com/rsxdev/report_cli.git
cd report_cli
cargo build --release
```

The binary will be at `target/release/report_cli`. To use it from anywhere:

```bash
cargo install --path .
```

> **Note:** the compiled binary is named `report_cli`, matching the crate name. If you'd rather type `report`, add this to `Cargo.toml`:
> 
> ```toml
> [[bin]]
> name = "report"
> path = "src/main.rs"
> ```

## Quick start

```bash
report_cli init example
cd example

report_cli new-finding
# → walks you through ID, title, severity, writes findings/<id>-<slug>.md

report_cli screenshot paste example screenshot
# → grabs the image currently on your clipboard, saves it under assets/example/,
#   and prints a ready-to-paste Markdown snippet

report_cli status
# → colored table of all findings so far

report_cli validate
# → checks for missing fields and broken image links

report_cli build
# → renders everything into output/report.md
```

## Project structure
Running `report_cli init <name>` creates the following structure:

```
example/
├── report.toml            # client, engagement, testers metadata
├── .gitignore              # ignores output/
├── findings/                # one .md file per vulnerability
├── assets/                  # screenshots, grouped by finding ID
├── output/                  # generated report.md (git-ignored)
└── templates/
    └── report.md.tera       # controls how the final report is rendered
```

## Finding format

Each file in `findings/` looks like this:

```markdown
---
id: example
title: "example finding title"
severity: critical
cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
status: open
affected: "https://example.com"
tags: []
---

## Description
...

## Impact
...

## Steps to Reproduce
1. ...

![example screenshot](../assets/example/screenshot.png)

## Recommendations
...
```

Severity accepts `critical`, `high`, `medium`, `low`, or `info`.

## Command reference

| Command                                              | Description                                                         |
| ---------------------------------------------------- | ------------------------------------------------------------------- |
| `init <name>`                                        | Scaffold a new report project                                       |
| `new-finding`                                        | Interactively create a new finding                                  |
| `use-template <lib_id>`                              | Create a finding from a saved template in `library/`                |
| `edit <id>`                                          | Open a finding in `$EDITOR` (defaults to vim)                       |
| `screenshot paste <id> <name>`                       | Save a clipboard screenshot into the finding's assets folder        |
| `screenshot paste <id> <name> --redact-rect x,y,w,h` | Same, plus draw a red redaction box at the given coordinates        |
| `screenshot paste <id> <name> --edit`                | Same, plus open the saved image in your system's default editor     |
| `status`                                             | Print a table of all findings with severity, CVSS score, and status |
| `validate`                                           | Check findings for missing fields and broken image links            |
| `build`                                              | Render all findings into `output/report.md`                         |

## Findings library

Drop a reusable finding template into `library/<id>.md` (same frontmatter format as above), then:

```bash
report_cli use-template example
```

You'll be prompted for a new finding ID, and a copy of the template is written into `findings/` with that ID applied - handy for the vulnerabilities that show up in almost every engagement.

## Built with

[`clap`](https://crates.io/crates/clap) · [`tera`](https://crates.io/crates/tera) · [`gray_matter`](https://crates.io/crates/gray_matter) · [`comfy-table`](https://crates.io/crates/comfy-table) · [`image`](https://crates.io/crates/image) / [`imageproc`](https://crates.io/crates/imageproc) · [`arboard`](https://crates.io/crates/arboard) · [`cvss`](https://crates.io/crates/cvss) · [`dialoguer`](https://crates.io/crates/dialoguer)

## Roadmap

- [ ] PDF export (Pandoc shellout, or headless-Chrome print-to-PDF for a dependency-free path)
- [ ] Executive summary chart (findings by severity)
- [ ] CVSS environmental/temporal scoring
- [ ] `report_cli status` filtering by severity/status

## License

MIT
