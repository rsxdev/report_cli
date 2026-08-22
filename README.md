# debrief

[![CI](https://github.com/rsxdev/report_cli/actions/workflows/ci.yml/badge.svg)](https://github.com/rsxdev/report_cli/actions/workflows/ci.yml) ![Rust](https://img.shields.io/badge/rust-1.88%2B-orange) ![License](https://img.shields.io/badge/license-MIT-lightgrey)

A CLI tool for writing penetration test reports as plain markdown with structured findings, CVSS scoring, screenshot management, and a build step that compiles everything into a single polished report.

No web UI, no database, no vendor lock-in. Every finding is a `.md` file with YAML frontmatter that you can edit, diff, and version like any other piece of source. `debrief build` assembles them into the final report.

## Why

Most pentest report tooling is either a heavyweight web app (Dradis, PwnDoc, Serpico) or a bare JSON aggregator. `debrief` sits in between: a single static binary that treats your report the way a static site generator treats content — findings as files, a template that renders them, and a build command that produces the deliverable. That means your writeups live in git, get proper diffs, and can be reused across engagements.

It is built for one specific situation: a single tester, on an isolated machine, with no internet and no Docker.

## Features

- **Structured findings** — one Markdown file per vulnerability, with YAML frontmatter (severity, CVSS vector, affected component, status, tags, CWE)
- **CVSS 3.1 built in** — an interactive vector builder with plain-language hints for every metric, `--explain` to break an existing vector down, and automatic base scoring
- **Screenshot workflow** — paste directly from the clipboard, redact regions, and insert the markdown link into the finding in one step
- **Findings library** — keep boilerplate findings in the project's `library/` and stamp new ones out of them
- **Validation that means something** — missing fields, malformed CVSS vectors, duplicate ids, broken image links, leftover scaffolding text, and severities that disagree with their own score
- **Status overview** — colored terminal table, filterable by severity and status, with `--json` for piping into other tools
- **Works from anywhere in the project** — the project root is found by walking up to `report.toml`, the way git finds `.git`
- **Template-driven build** — Tera templates render all findings into one `output/report.md`

## Installation

Requires a recent Rust toolchain (Rust 1.88+).

```bash
git clone https://github.com/rsxdev/report_cli.git
cd report_cli
cargo install --path .
```

The installed binary is named `debrief`. (The repository is still called `report_cli`, from before the tool had a name.)

On Linux the clipboard integration needs the X11 development headers:

```bash
sudo apt-get install -y pkg-config libxcb1-dev libxcb-render0-dev libxcb-shape0-dev libxcb-xfixes0-dev
```

## Quick start

```bash
debrief init example
cd example

debrief new-finding
# → walks you through ID, title, CVSS vector, severity
#   and writes findings/<id>-<slug>.md

debrief screenshot paste WEB-001 login-bypass --append
# → grabs the image on the clipboard, saves it under assets/WEB-001/,
#   and inserts the markdown link into the finding

debrief status
# → colored table of all findings

debrief validate
# → missing fields, bad vectors, duplicate ids, broken links

debrief build
# → renders everything into output/report.md
```

## Project structure

Running `debrief init <name>` creates:

```
example/
├── report.toml             # client, engagement, report metadata
├── .gitignore              # ignores output/
├── findings/               # one .md file per vulnerability
├── assets/                 # screenshots, grouped by finding ID
├── library/                # reusable finding templates
├── output/                 # generated report.md (git-ignored)
└── templates/
    └── report.md.tera      # controls how the final report is rendered
```

`findings/` is flat: every finding sits directly in it. Image links inside a
finding body are relative to the finding file, and that only resolves correctly
in the rendered report while the directory is one level deep, so a nested
finding is rejected rather than silently producing broken images.

## Configuration

`report.toml` marks the project root — every command finds it by walking up from
the current directory, the way git finds `.git`.

```toml
[client]
name = "Acme Ltd"
contact = "security@acme.example"   # optional

[engagement]
name = "External Web App Pentest"
start_date = "2026-04-01"
end_date = "2026-04-12"
testers = ["Your Name"]

[report]
template = "default"
classification = "CONFIDENTIAL"     # optional, for headers/footers
logo = "assets/logo.png"            # optional, reserved for the PDF/DOCX cover
version = "1.0"                     # optional
heading_offset = 2                  # see below
```

Unknown keys are an error, not a shrug: a misspelled `tester` would otherwise
leave a blank space in the report instead of saying anything.

`heading_offset` is how far the headings of a finding body are pushed down when
rendering. The template gives each finding an `###` title while bodies are
written with `## Description`, so the default of `2` turns those into `####`.
Change it only if you change the heading levels in `templates/report.md.tera`.

## Finding format

```markdown
---
id: WEB-001
title: "Reflected XSS in the search parameter"
severity: high
cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"
status: open
affected: "https://example.com/search"
tags: ["xss", "input-validation"]
cwe: "CWE-79"
---

## Description
...

## Impact
...

## Steps to Reproduce
1. ...

![proof](../assets/WEB-001/payload.png)

## Recommendations
...
```

Severity accepts `critical`, `high`, `medium`, `low`, or `info`. IDs are restricted to ASCII letters, digits, `-` and `_`, and must start with a letter or digit, because they become directory names.

## Command reference

| Command | Description |
| --- | --- |
| `init <name>` | Scaffold a new report project |
| `new-finding` | Interactively create a new finding, CVSS vector included |
| `use-template <lib_id>` | Create a finding from a template in `library/` |
| `edit <id>` | Open a finding in `$VISUAL` / `$EDITOR` |
| `screenshot paste <id> <name>` | Save a clipboard screenshot into the finding's assets folder |
| `screenshot paste ... --redact-rect x,y,w,h` | Draw a filled box over a region (repeatable) |
| `screenshot paste ... --append` | Insert the markdown link into the finding |
| `screenshot paste ... --edit` | Open the saved image in the system image editor |
| `status` | Table of all findings |
| `status --severity critical,high` | Filter by severity |
| `status --status open` | Filter by status |
| `status --json` | Machine-readable output |
| `validate` | Check findings for problems; non-zero exit on errors |
| `validate --strict` | Treat warnings as errors |
| `validate --json` | Machine-readable output |
| `build` | Render all findings into `output/report.md` |
| `build --no-verify` | Render a draft even when validation fails |
| `cvss` | Build a CVSS 3.1 vector interactively |
| `cvss --explain <vector>` | Break a vector down into a table |

Every command accepts `--project-dir <path>`: for `init` it is where the new project is created, for the rest it is where the search for `report.toml` starts. Without it the search starts at the current directory. `cvss` is a standalone calculator and needs no project at all.

## Findings library

Drop a reusable finding into `library/<id>.md` (same frontmatter format), then:

```bash
debrief use-template missing-hsts
```

You are prompted for a new finding ID, and a copy is written into `findings/` with that ID applied. Only the frontmatter is rewritten — the body is copied verbatim.

## Built with

[`clap`](https://crates.io/crates/clap) · [`tera`](https://crates.io/crates/tera) · [`gray_matter`](https://crates.io/crates/gray_matter) · [`comfy-table`](https://crates.io/crates/comfy-table) · [`image`](https://crates.io/crates/image) · [`arboard`](https://crates.io/crates/arboard) · [`cvss`](https://crates.io/crates/cvss) · [`dialoguer`](https://crates.io/crates/dialoguer)

## Roadmap

- [ ] PDF and DOCX export (pandoc → typst for PDF, `--reference-doc` for DOCX; no TeX Live required)
- [ ] Cover page, headers/footers with a confidentiality marking, automatic table of contents
- [ ] Global findings library in `~/.config/debrief/library/`, shared across projects
- [ ] Shell completions for bash/zsh/fish
- [ ] Retest mode: diff findings against a previous tag and generate a remediation-status section

## Non-goals

Deliberate, permanent exclusions:

- **No web interface.** No editor, no dashboard, no preview server.
- **No multi-user mode.** Collaboration is git.
- **No scanning.** The tool writes reports; it does not find vulnerabilities.
- **No Temporal or Environmental CVSS.** Base score covers what a report needs.

## License

MIT
