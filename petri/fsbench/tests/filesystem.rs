// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Focused runner regressions; real repository workloads are validated by VM smoke tests.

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
fn directory_creation_failure_leaves_an_explicit_failed_report() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("mount");
    std::fs::create_dir(&root).unwrap();
    let scratch_file = tmp.path().join("not-a-directory");
    std::fs::write(&scratch_file, "").unwrap();
    let profile = tmp.path().join("profile.json");
    std::fs::write(&profile, r#"{"small_files":3}"#).unwrap();
    let output = tmp.path().join("report.json");
    assert!(
        !invoke(&root, &scratch_file, &profile, &output, "small")
            .status
            .success()
    );
    let report: serde_json::Value =
        serde_json::from_slice(&std::fs::read(output).unwrap()).unwrap();
    assert_eq!(report["status"], "failed");
    assert!(!report["error"].as_str().unwrap().is_empty());
    assert!(std::fs::read_dir(root).unwrap().next().is_none());
}
