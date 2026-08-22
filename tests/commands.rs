use assert_cmd::Command;
use predicates::prelude::*;
use std::fs;
use std::path::{Path, PathBuf};
use tempfile::TempDir;

fn report(dir: &Path) -> Command {
    let mut cmd = Command::cargo_bin("debrief").expect("the `debrief` binary is built");
    cmd.current_dir(dir);
    cmd
}

struct Fixture {
    _temp: TempDir,
    root: PathBuf,
}

impl Fixture {
    fn cmd(&self) -> Command {
        report(&self.root)
    }

    fn write_finding(&self, file: &str, content: &str) {
        fs::write(self.root.join("findings").join(file), content).expect("write finding");
    }
}

fn project() -> Fixture {
    let temp = TempDir::new().expect("tempdir");
    report(temp.path())
        .args(["init", "proj"])
        .assert()
        .success();
    let root = temp.path().join("proj");
    Fixture { _temp: temp, root }
}

fn valid_finding(id: &str) -> String {
    format!(
        "---\n\
         id: {id}\n\
         title: \"Example finding\"\n\
         severity: critical\n\
         cvss_vector: \"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H\"\n\
         status: open\n\
         affected: \"https://example.com\"\n\
         tags: []\n\
         ---\n\
         \n\
         ## Description\n\
         \n\
         A real description with no scaffolding text.\n"
    )
}

#[test]
fn init_creates_the_project_layout() {
    let temp = TempDir::new().unwrap();
    report(temp.path())
        .args(["init", "proj"])
        .assert()
        .success();

    let root = temp.path().join("proj");
    for entry in [
        "report.toml",
        ".gitignore",
        "findings",
        "assets",
        "output",
        "templates",
        "library",
        "templates/report.md.tera",
    ] {
        assert!(root.join(entry).exists(), "missing {entry}");
    }
}

#[test]
fn init_refuses_to_overwrite_an_existing_project() {
    let temp = TempDir::new().unwrap();
    report(temp.path())
        .args(["init", "proj"])
        .assert()
        .success();
    report(temp.path())
        .args(["init", "proj"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("already exists"));
}

#[test]
fn commands_work_from_a_subdirectory() {
    let fixture = project();
    fixture.write_finding("WEB-001-example.md", &valid_finding("WEB-001"));

    report(&fixture.root.join("findings"))
        .arg("status")
        .assert()
        .success()
        .stdout(predicate::str::contains("WEB-001"));
}

#[test]
fn a_helpful_error_is_shown_outside_a_project() {
    let temp = TempDir::new().unwrap();
    report(temp.path())
        .arg("status")
        .assert()
        .failure()
        .stderr(predicate::str::contains("report.toml"))
        .stderr(predicate::str::contains("debrief init"));
}

#[test]
fn build_refuses_to_silently_drop_unparseable_findings() {
    let fixture = project();
    fixture.write_finding("WEB-001-example.md", &valid_finding("WEB-001"));
    fixture.write_finding(
        "WEB-002-broken.md",
        "---\nid: WEB-002\ntitle: \"Broken\"\nseverity: [unclosed\n---\n\nBody\n",
    );

    fixture
        .cmd()
        .arg("build")
        .assert()
        .failure()
        .stderr(predicate::str::contains("WEB-002-broken.md"));

    assert!(
        !fixture.root.join("output/report.md").exists(),
        "no report should be produced when a finding cannot be parsed"
    );
}

#[test]
fn build_no_verify_renders_but_warns_about_dropped_findings() {
    let fixture = project();
    fixture.write_finding("WEB-001-example.md", &valid_finding("WEB-001"));
    fixture.write_finding("WEB-002-broken.md", "no frontmatter at all\n");

    fixture
        .cmd()
        .args(["build", "--no-verify"])
        .assert()
        .success()
        .stdout(predicate::str::contains("WEB-002-broken.md"));

    let rendered = fs::read_to_string(fixture.root.join("output/report.md")).unwrap();
    assert!(rendered.contains("Example finding"));
}

#[test]
fn build_renders_findings_and_the_severity_summary() {
    let fixture = project();
    fixture.write_finding("WEB-001-example.md", &valid_finding("WEB-001"));

    fixture.cmd().arg("build").assert().success();

    let rendered = fs::read_to_string(fixture.root.join("output/report.md")).unwrap();
    assert!(rendered.contains("Example finding"));
    assert!(rendered.contains("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"));
    assert!(rendered.contains("Vulnerability Overview"));
}

#[test]
fn validate_rejects_a_malformed_cvss_vector() {
    let fixture = project();
    fixture.write_finding(
        "WEB-001-example.md",
        &valid_finding("WEB-001").replace("AV:N", "AV:X"),
    );

    fixture
        .cmd()
        .arg("validate")
        .assert()
        .failure()
        .stdout(predicate::str::contains("not a valid CVSS"));
}

#[test]
fn validate_flags_duplicate_ids() {
    let fixture = project();
    fixture.write_finding("a.md", &valid_finding("WEB-001"));
    fixture.write_finding("b.md", &valid_finding("WEB-001"));

    fixture
        .cmd()
        .arg("validate")
        .assert()
        .failure()
        .stdout(predicate::str::contains("duplicate finding id"));
}

#[test]
fn validate_reports_broken_image_links() {
    let fixture = project();
    let mut finding = valid_finding("WEB-001");
    finding.push_str("\n![proof](../assets/WEB-001/missing.png)\n");
    fixture.write_finding("WEB-001-example.md", &finding);

    fixture
        .cmd()
        .arg("validate")
        .assert()
        .failure()
        .stdout(predicate::str::contains("broken image link"));
}

#[test]
fn validate_warns_when_severity_disagrees_with_cvss() {
    let fixture = project();
    fixture.write_finding(
        "WEB-001-example.md",
        &valid_finding("WEB-001").replace("severity: critical", "severity: low"),
    );

    fixture
        .cmd()
        .arg("validate")
        .assert()
        .success()
        .stdout(predicate::str::contains("corresponds to"));
}

#[test]
fn validate_strict_turns_warnings_into_failures() {
    let fixture = project();
    fixture.write_finding(
        "WEB-001-example.md",
        &valid_finding("WEB-001").replace("severity: critical", "severity: low"),
    );

    fixture.cmd().arg("validate").assert().success();
    fixture
        .cmd()
        .args(["validate", "--strict"])
        .assert()
        .failure();
}

#[test]
fn validate_json_is_machine_readable() {
    let fixture = project();
    fixture.write_finding("WEB-001-example.md", &valid_finding("WEB-001"));

    let output = fixture
        .cmd()
        .args(["validate", "--json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();

    let parsed: serde_json::Value =
        serde_json::from_slice(&output).expect("validate --json emits valid JSON");
    assert_eq!(parsed["errors"], 0);
    assert_eq!(parsed["findings"], 1);
}

#[test]
fn report_toml_typos_are_reported_with_the_offending_key() {
    let fixture = project();
    let config = fs::read_to_string(fixture.root.join("report.toml"))
        .unwrap()
        .replace("testers =", "tester =");
    fs::write(fixture.root.join("report.toml"), config).unwrap();

    fixture
        .cmd()
        .arg("status")
        .assert()
        .failure()
        .stderr(predicate::str::contains("tester"));
}

#[test]
fn status_filters_by_severity_and_status() {
    let fixture = project();
    fixture.write_finding("WEB-001-example.md", &valid_finding("WEB-001"));
    fixture.write_finding(
        "WEB-002-example.md",
        &valid_finding("WEB-002")
            .replace("severity: critical", "severity: info")
            .replace(
                "cvss_vector: \"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H\"",
                "cvss_vector: \"\"",
            ),
    );

    fixture
        .cmd()
        .args(["status", "--severity", "critical"])
        .assert()
        .success()
        .stdout(predicate::str::contains("WEB-001"))
        .stdout(predicate::str::contains("WEB-002").not());

    fixture
        .cmd()
        .args(["status", "--severity", "nonsense"])
        .assert()
        .failure();
}

#[test]
fn status_json_lists_unparsed_files_instead_of_hiding_them() {
    let fixture = project();
    fixture.write_finding("WEB-001-example.md", &valid_finding("WEB-001"));
    fixture.write_finding("broken.md", "not a finding\n");

    let output = fixture
        .cmd()
        .args(["status", "--json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();

    let parsed: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(parsed["findings"].as_array().unwrap().len(), 1);
    assert_eq!(parsed["unparsed"].as_array().unwrap().len(), 1);
}

#[test]
fn cvss_explain_breaks_a_vector_down() {
    let temp = TempDir::new().unwrap();
    report(temp.path())
        .args([
            "cvss",
            "--explain",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("Attack Vector"))
        .stdout(predicate::str::contains("9.8"));
}

#[test]
fn cvss_explain_points_at_the_broken_component_and_fails() {
    let temp = TempDir::new().unwrap();
    report(temp.path())
        .args([
            "cvss",
            "--explain",
            "CVSS:3.1/AV:Z/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        ])
        .assert()
        .failure()
        .stdout(predicate::str::contains("unknown metric or value"))
        .stderr(predicate::str::contains("Failed to parse vector"));
}

#[test]
fn build_pushes_body_headings_below_the_finding_title() {
    let fixture = project();
    fixture.write_finding("WEB-001-example.md", &valid_finding("WEB-001"));

    fixture.cmd().arg("build").assert().success();

    let rendered = fs::read_to_string(fixture.root.join("output/report.md")).unwrap();
    assert!(
        rendered.contains("#### Description"),
        "body headings were not demoted:\n{rendered}"
    );
    assert!(!rendered.contains("\n## Description"));
}

#[test]
fn nested_findings_are_rejected_with_the_offending_paths() {
    let fixture = project();
    fixture.write_finding("WEB-001-example.md", &valid_finding("WEB-001"));

    let nested = fixture.root.join("findings").join("web");
    fs::create_dir_all(&nested).unwrap();
    fs::write(nested.join("WEB-002-nested.md"), valid_finding("WEB-002")).unwrap();

    fixture
        .cmd()
        .arg("status")
        .assert()
        .failure()
        .stderr(predicate::str::contains("WEB-002-nested.md"));
}

#[test]
fn status_rejects_an_unknown_status_filter() {
    let fixture = project();
    fixture.write_finding("WEB-001-example.md", &valid_finding("WEB-001"));

    fixture
        .cmd()
        .args(["status", "--status", "opne"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("unknown status"));

    fixture
        .cmd()
        .args(["status", "--status", "open"])
        .assert()
        .success()
        .stdout(predicate::str::contains("WEB-001"));
}

#[test]
fn init_creates_the_project_where_project_dir_points() {
    let cwd = TempDir::new().unwrap();
    let elsewhere = TempDir::new().unwrap();

    report(cwd.path())
        .args([
            "--project-dir",
            elsewhere.path().to_str().unwrap(),
            "init",
            "proj",
        ])
        .assert()
        .success();

    assert!(elsewhere.path().join("proj").join("report.toml").is_file());
    assert!(!cwd.path().join("proj").exists());
}

#[cfg(not(windows))]
#[test]
fn a_client_name_containing_a_quote_produces_a_readable_config() {
    let temp = TempDir::new().unwrap();
    report(temp.path())
        .args(["init", r#"Acme "Holdings""#])
        .assert()
        .success();

    report(&temp.path().join(r#"Acme "Holdings""#))
        .arg("status")
        .assert()
        .success();
}
