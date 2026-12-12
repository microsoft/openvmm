// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Runs the same filesystem workloads as Burette against an existing Linux mount.

#[path = "../filesystem.rs"]
#[cfg(target_os = "linux")]
mod filesystem;

#[cfg(target_os = "linux")]
fn main() -> anyhow::Result<()> {
    use anyhow::Context as _;
    use clap::Parser;
    use std::path::PathBuf;
    use std::time::Duration;

    #[derive(Parser)]
    #[command(about = "Validated filesystem workloads on an existing Linux or WSL mount")]
    struct Args {
        /// Existing directory on the filesystem under test. A unique sample is created here.
        #[arg(long)]
        root: PathBuf,
        /// Local scratch/output directory, outside the filesystem under test.
        #[arg(long)]
        scratch: PathBuf,
        #[arg(long)]
        profile: PathBuf,
        #[arg(long, value_enum)]
        case: filesystem::Case,
        /// Local Git mirror for repository workloads; not downloaded automatically.
        #[arg(long)]
        fixture: Option<PathBuf>,
        /// Use an already prepared sample root (for the Burette adapter).
        #[arg(long)]
        prepared: bool,
        #[arg(long)]
        output: PathBuf,
        #[arg(long, default_value_t = 300, value_parser = clap::value_parser!(u64).range(1..))]
        timeout_secs: u64,
    }

    let args = Args::parse();
    let profile_hash = filesystem::hash_file(&args.profile)?;
    let profile = filesystem::Profile::read(&args.profile, args.case)?;
    #[expect(
        clippy::disallowed_methods,
        reason = "resolve symlinks before checking scratch exclusion"
    )]
    let root = args
        .root
        .canonicalize()
        .context("filesystem root must exist")?;
    #[expect(
        clippy::disallowed_methods,
        reason = "resolve symlinks before checking scratch exclusion"
    )]
    let scratch_parent = args
        .scratch
        .canonicalize()
        .context("scratch directory must exist")?;
    anyhow::ensure!(
        !scratch_parent.starts_with(&root),
        "scratch must be outside the benchmark root"
    );
    anyhow::ensure!(!args.output.exists(), "output already exists");
    let artifacts = args.output.with_extension("artifacts");
    anyhow::ensure!(!artifacts.exists(), "artifact directory already exists");
    let sample = if args.prepared {
        None
    } else {
        Some(
            tempfile::Builder::new()
                .prefix("fsbench-")
                .tempdir_in(&root)?,
        )
    };
    let sample_root = sample.as_ref().map_or(root.as_path(), |s| s.path());
    let scratch = tempfile::Builder::new()
        .prefix("fsbench-")
        .tempdir_in(scratch_parent)?;
    let timeout = Duration::from_secs(args.timeout_secs);
    let result = (|| {
        if !args.prepared && args.case != filesystem::Case::Small {
            filesystem::prepare(
                sample_root,
                args.fixture
                    .as_deref()
                    .context("repository workloads require --fixture")?,
                &profile,
                args.case,
                timeout,
            )?;
        }
        filesystem::payload::run(
            sample_root,
            scratch.path(),
            profile.clone(),
            args.case,
            timeout,
            &args.output,
        )?;
        anyhow::ensure!(
            filesystem::hash_file(&args.profile)? == profile_hash,
            "profile changed during execution"
        );
        Ok(())
    })();
    let mut report = if args.output.exists() {
        serde_json::from_slice::<filesystem::RunReport>(&fs_err::read(&args.output)?)?
    } else {
        filesystem::RunReport {
            schema_version: 1,
            status: "failed".into(),
            error: None,
            case: args.case,
            profile,
            environment: Default::default(),
            input_sha256: Default::default(),
            phases: Vec::new(),
            metrics_ms: Default::default(),
        }
    };
    report
        .input_sha256
        .insert(args.profile.display().to_string(), profile_hash);
    if let Err(error) = &result {
        report.status = "failed".into();
        report.error = Some(format!("{error:#}"));
    } else {
        report.status = "running".into();
    }
    fs_err::write(&args.output, serde_json::to_vec_pretty(&report)?)?;
    let scratch_path = scratch.path().to_owned();
    let copy_artifacts = || -> anyhow::Result<()> {
        fs_err::create_dir(&artifacts)?;
        for entry in fs_err::read_dir(&scratch_path)? {
            let entry = entry?;
            if entry.file_type()?.is_file() {
                fs_err::copy(entry.path(), artifacts.join(entry.file_name()))?;
            }
        }
        Ok(())
    };
    finish(&mut report, &args.output, result, copy_artifacts, || {
        if let Some(sample) = sample {
            sample.close().context("failed to clean benchmark sample")?;
        }
        scratch.close().context("failed to clean benchmark scratch")
    })
}

#[cfg(target_os = "linux")]
fn finish(
    report: &mut filesystem::RunReport,
    output: &std::path::Path,
    mut result: anyhow::Result<()>,
    copy_artifacts: impl FnOnce() -> anyhow::Result<()>,
    cleanup: impl FnOnce() -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    for finalization in [copy_artifacts(), cleanup()] {
        if let Err(error) = finalization {
            result = Err(match result {
                Ok(()) => error,
                Err(previous) => previous.context(format!("finalization also failed: {error:#}")),
            });
        }
    }
    match &result {
        Ok(()) => {
            report.status = "passed".into();
            report.error = None;
        }
        Err(error) => {
            report.status = "failed".into();
            report.error = Some(format!("{error:#}"));
        }
    }
    fs_err::write(output, serde_json::to_vec_pretty(report)?)?;
    result
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn finalization_failures_are_reported_and_do_not_skip_cleanup() {
        for fail_copy in [false, true] {
            let tmp = tempfile::tempdir().unwrap();
            let mut report: filesystem::RunReport = serde_json::from_value(serde_json::json!({
                "schema_version": 1, "status": "running", "error": null, "case": "small",
                "profile": {"small_files": 3}, "environment": {}, "input_sha256": {},
                "phases": [], "metrics_ms": {}
            }))
            .unwrap();
            let cleaned = std::cell::Cell::new(false);
            let output = tmp.path().join("report.json");
            let result = finish(
                &mut report,
                &output,
                Ok(()),
                || {
                    anyhow::ensure!(!fail_copy, "artifact copy failed");
                    Ok(())
                },
                || {
                    cleaned.set(true);
                    anyhow::ensure!(fail_copy, "sample cleanup failed");
                    Ok(())
                },
            );
            assert!(result.is_err());
            assert!(cleaned.get());
            let saved: filesystem::RunReport =
                serde_json::from_slice(&std::fs::read(output).unwrap()).unwrap();
            assert_eq!(saved.status, "failed");
            assert!(saved.error.unwrap().contains(if fail_copy {
                "artifact copy failed"
            } else {
                "sample cleanup failed"
            }));
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn main() -> anyhow::Result<()> {
    anyhow::bail!("fsbench runs on Linux, including inside WSL")
}
