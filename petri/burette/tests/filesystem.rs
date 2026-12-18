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

#[test]
#[ignore = "requires Git to build and validate the repository fixture"]
fn search_runner_validates_both_captures_and_distinguishes_empty_results_from_errors() {
    let tmp = tempfile::tempdir().unwrap();
    let tools = tmp.path().join("tools");
    std::fs::create_dir(&tools).unwrap();
    let fake_rg = tools.join("rg");
    let path = format!("{}:{}", tools.display(), std::env::var("PATH").unwrap());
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
    let revision = String::from_utf8(revision.stdout)
        .unwrap()
        .trim()
        .to_ascii_uppercase();
    let profile = tmp.path().join("profile.json");

    // Both timed searches must finish before either capture is validated.
    let marker = tmp.path().join("first-search-ran");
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
            "fixture_commit": revision,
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
            .contains("search_first validation"),
        "unexpected payload error: {}",
        report["error"]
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

    std::fs::write(
        &fake_rg,
        "#!/bin/sh\nif [ \"$1\" = '--version' ]; then echo test-rg; exit 0; fi\nexit 1\n",
    )
    .unwrap();
    let empty_digest = Sha256::digest(b"")
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    std::fs::write(
        &profile,
        serde_json::to_vec(&serde_json::json!({
            "fixture_commit": revision,
            "search_pattern": "no-such-pattern", "search_lines": 0, "search_digest": empty_digest
        }))
        .unwrap(),
    )
    .unwrap();
    let empty = tmp.path().join("empty.json");
    let result = Command::new(env!("CARGO_BIN_EXE_fsbench"))
        .arg("--root")
        .arg(&root)
        .arg("--scratch")
        .arg(tmp.path())
        .arg("--profile")
        .arg(&profile)
        .arg("--output")
        .arg(&empty)
        .args(["--case", "search", "--prepared"])
        .env("PATH", &path)
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let saved: serde_json::Value = serde_json::from_slice(&std::fs::read(empty).unwrap()).unwrap();
    assert_eq!(saved["status"], "passed");
    assert_eq!(saved["phases"].as_array().unwrap().len(), 2);

    std::fs::write(
        &fake_rg,
        "#!/bin/sh\nif [ \"$1\" = '--version' ]; then echo test-rg; exit 0; fi\nexit 2\n",
    )
    .unwrap();
    let output = tmp.path().join("search-error.json");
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
        .env(
            "PATH",
            format!("{}:{}", tools.display(), std::env::var("PATH").unwrap()),
        )
        .output()
        .unwrap();
    assert!(!result.status.success());
    let saved: serde_json::Value = serde_json::from_slice(&std::fs::read(output).unwrap()).unwrap();
    assert_eq!(saved["status"], "failed");
}
