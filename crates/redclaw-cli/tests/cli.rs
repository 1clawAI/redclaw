//! End-to-end CLI tests: run the built `redclaw` binary against a temp repo.
use std::fs;
use std::process::Command;

fn redclaw() -> Command {
    Command::new(env!("CARGO_BIN_EXE_redclaw"))
}

#[test]
fn version_prints() {
    let out = redclaw().arg("--version").output().unwrap();
    assert!(out.status.success());
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(s.contains("redclaw"), "version output: {s}");
}

#[test]
fn scan_finds_a_vulnerability_and_renders_json() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("app.js"), "const x = eval(userInput);\n").unwrap();
    fs::write(dir.path().join("clean.rs"), "fn ok() {}\n").unwrap();

    let out = redclaw()
        .arg("scan")
        .arg(dir.path())
        .args(["--format", "json"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let v: serde_json::Value = serde_json::from_slice(&out.stdout).expect("valid JSON report");
    let findings = v["findings"].as_array().unwrap();
    assert!(
        findings
            .iter()
            .any(|f| f["category"] == "command-injection"),
        "expected a command-injection finding, got: {}",
        v["findings"]
    );
}

#[test]
fn report_reads_scan_json_output_directly() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("a.py"), "import os\nos.system(user_cmd)\n").unwrap();
    let scan = redclaw()
        .arg("scan")
        .arg(dir.path())
        .args(["--format", "json"])
        .output()
        .unwrap();
    assert!(scan.status.success());
    let fpath = dir.path().join("findings.json");
    fs::write(&fpath, &scan.stdout).unwrap();

    let rep = redclaw()
        .arg("report")
        .arg(&fpath)
        .arg("--baseline")
        .arg(&fpath)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&rep.stderr);
    assert!(rep.status.success(), "stderr: {stderr}");
    assert!(stderr.contains("0 fixed, 0 new, 1 still present"));
    assert!(String::from_utf8_lossy(&rep.stdout).contains("1 finding(s)."));
}

#[test]
fn scan_then_report_roundtrips() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("a.py"), "import os\nos.system(user_cmd)\n").unwrap();

    // scan -> json file
    let scan = redclaw()
        .arg("scan")
        .arg(dir.path())
        .args(["--format", "json"])
        .output()
        .unwrap();
    assert!(scan.status.success());
    let report: serde_json::Value = serde_json::from_slice(&scan.stdout).unwrap();
    let findings_json = serde_json::to_string(&report["findings"]).unwrap();
    let fpath = dir.path().join("findings.json");
    fs::write(&fpath, findings_json).unwrap();

    // report (markdown) reads that file back
    let rep = redclaw().arg("report").arg(&fpath).output().unwrap();
    assert!(
        rep.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&rep.stderr)
    );
    let md = String::from_utf8_lossy(&rep.stdout);
    assert!(md.contains("# RedClaw report"));
    assert!(md.contains("## Findings"));
}

/// `scan` findings are capped at Medium, so a stricter default would never fail a build.
#[test]
fn action_default_gate_fails_on_a_finding() {
    let action = include_str!("../../../action.yml");
    let (_, input) = action.split_once("  fail-on:\n").unwrap();
    let default = input
        .lines()
        .find_map(|l| l.trim().strip_prefix("default: "))
        .unwrap()
        .trim_matches('"');

    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("app.js"), "const x = eval(userInput);\n").unwrap();

    let out = redclaw()
        .arg("scan")
        .arg(dir.path())
        .args(["--fail-on", default])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2), "fail-on {default} did not trip");
}
