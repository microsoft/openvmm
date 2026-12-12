// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! End-to-end validation of the portable existing-mount filesystem runner.

#![cfg(target_os = "linux")]

use std::path::Path;
use std::process::Command;

fn invoke(
    root: &Path,
    scratch: &Path,
    profile: &Path,
    output: &Path,
    case: &str,
) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_fsbench"))
        .arg("--root")
        .arg(root)
        .arg("--scratch")
        .arg(scratch)
        .arg("--profile")
        .arg(profile)
        .arg("--output")
        .arg(output)
        .args(["--case", case])
        .output()
        .unwrap()
}

#[test]
fn standalone_small_workload_reports_and_cleans_its_owned_sample() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("mount");
    std::fs::create_dir(&root).unwrap();
    let profile = tmp.path().join("profile.json");
    std::fs::write(&profile, r#"{"small_files": 3}"#).unwrap();
    let output = tmp.path().join("report.json");
    let result = invoke(&root, tmp.path(), &profile, &output, "small");
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let report: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&output).unwrap()).unwrap();
    assert_eq!(report["status"], "passed");
    assert_eq!(report["metrics_ms"].as_object().unwrap().len(), 4);
    assert!(
        report["environment"]["mountinfo"]
            .as_str()
            .unwrap()
            .contains(" / ")
    );
    assert!(std::fs::read_dir(&root).unwrap().next().is_none());
    assert!(
        output
            .with_extension("artifacts")
            .join("small_read.stdout")
            .is_file()
    );
    let second = invoke(&root, tmp.path(), &profile, &output, "small");
    assert!(!second.status.success());
}

#[test]
fn invalid_profile_and_nested_scratch_do_not_create_samples() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("mount");
    std::fs::create_dir(&root).unwrap();
    let profile = tmp.path().join("profile.json");
    std::fs::write(&profile, r#"{"small_files": 0}"#).unwrap();
    assert!(
        !invoke(
            &root,
            tmp.path(),
            &profile,
            &tmp.path().join("bad.json"),
            "small"
        )
        .status
        .success()
    );
    std::fs::write(&profile, r#"{"small_files": 3}"#).unwrap();
    assert!(
        !invoke(
            &root,
            &root,
            &profile,
            &tmp.path().join("nested.json"),
            "small"
        )
        .status
        .success()
    );
    assert!(std::fs::read_dir(&root).unwrap().next().is_none());
}

#[test]
fn search_validation_failure_is_reported_with_raw_output() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("mount");
    let repo = root.join("search/repo");
    std::fs::create_dir_all(&repo).unwrap();
    std::fs::write(repo.join("file.txt"), "needle\n").unwrap();
    for args in [
        vec!["init", "--quiet"],
        vec!["add", "file.txt"],
        vec![
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=fixture@example.invalid",
            "commit",
            "--quiet",
            "-m",
            "fixture",
        ],
    ] {
        assert!(
            Command::new("git")
                .current_dir(&repo)
                .args(args)
                .status()
                .unwrap()
                .success()
        );
    }
    let revision = Command::new("git")
        .current_dir(&repo)
        .args(["rev-parse", "HEAD"])
        .output()
        .unwrap();
    let profile = tmp.path().join("profile.json");
    std::fs::write(
        &profile,
        serde_json::to_vec(&serde_json::json!({
            "fixture_commit": String::from_utf8(revision.stdout).unwrap().trim().to_ascii_uppercase(),
            "search_pattern": "needle", "search_lines": 1, "search_digest": "0".repeat(64)
        }))
        .unwrap(),
    )
    .unwrap();
    let output = tmp.path().join("report.json");
    let result = Command::new(env!("CARGO_BIN_EXE_fsbench"))
        .arg("--root")
        .arg(&root)
        .arg("--scratch")
        .arg(tmp.path())
        .arg("--profile")
        .arg(&profile)
        .arg("--output")
        .arg(&output)
        .args(["--case", "search-first", "--prepared"])
        .output()
        .unwrap();
    assert!(!result.status.success());
    let report: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&output).unwrap()).unwrap();
    assert_eq!(report["status"], "failed");
    assert!(
        report["error"]
            .as_str()
            .unwrap()
            .contains("digest mismatch")
    );
    assert_eq!(
        std::fs::read(
            output
                .with_extension("artifacts")
                .join("search_first.stdout")
        )
        .unwrap(),
        b"./file.txt:needle\n"
    );

    // Both timed searches must finish before either capture is validated.
    let tools = tmp.path().join("tools");
    std::fs::create_dir(&tools).unwrap();
    let marker = tmp.path().join("first-search-ran");
    let fake_rg = tools.join("rg");
    std::fs::write(
        &fake_rg,
        r#"#!/bin/sh
if [ "$1" = "--version" ]; then echo test-rg; exit 0; fi
if [ ! -e "$FSBENCH_TEST_MARKER" ]; then
    : > "$FSBENCH_TEST_MARKER"
    printf './file.txt:wrong\n'
else
    printf './file.txt:needle\n'
fi
"#,
    )
    .unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&fake_rg, std::fs::Permissions::from_mode(0o755)).unwrap();

    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(b"./file.txt:needle\n")
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    std::fs::write(
        &profile,
        serde_json::to_vec(&serde_json::json!({
            "fixture_commit": Command::new("git").current_dir(&repo).args(["rev-parse", "HEAD"])
                .output().map(|o| String::from_utf8(o.stdout).unwrap().trim().to_ascii_uppercase()).unwrap(),
            "search_pattern": "needle", "search_lines": 1, "search_digest": digest, "small_files": 3
        }))
        .unwrap(),
    )
    .unwrap();
    let bad_first = tmp.path().join("bad-first.json");
    let result = Command::new(env!("CARGO_BIN_EXE_fsbench"))
        .arg("--root")
        .arg(&root)
        .arg("--scratch")
        .arg(tmp.path())
        .arg("--profile")
        .arg(&profile)
        .arg("--output")
        .arg(&bad_first)
        .args(["--case", "search", "--prepared"])
        .env("FSBENCH_TEST_MARKER", &marker)
        .env(
            "PATH",
            format!("{}:{}", tools.display(), std::env::var("PATH").unwrap()),
        )
        .output()
        .unwrap();
    assert!(!result.status.success());
    let report: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&bad_first).unwrap()).unwrap();
    assert_eq!(report["status"], "failed");
    assert!(
        report["error"]
            .as_str()
            .unwrap()
            .contains("search_first validation")
    );
    assert_eq!(report["phases"].as_array().unwrap().len(), 2);
    assert_eq!(
        std::fs::read(
            bad_first
                .with_extension("artifacts")
                .join("search_repeat.stdout")
        )
        .unwrap(),
        b"./file.txt:needle\n"
    );

    let fresh = tmp.path().join("fresh-mount");
    std::fs::create_dir(&fresh).unwrap();
    let output = tmp.path().join("all.json");
    let result = Command::new(env!("CARGO_BIN_EXE_fsbench"))
        .arg("--root")
        .arg(&fresh)
        .arg("--scratch")
        .arg(tmp.path())
        .arg("--profile")
        .arg(&profile)
        .arg("--output")
        .arg(&output)
        .arg("--fixture")
        .arg(&repo)
        .args(["--case", "all"])
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let report: serde_json::Value =
        serde_json::from_slice(&std::fs::read(output).unwrap()).unwrap();
    assert_eq!(report["status"], "passed");
    assert_eq!(report["metrics_ms"].as_object().unwrap().len(), 9);
    assert!(std::fs::read_dir(fresh).unwrap().next().is_none());
}
