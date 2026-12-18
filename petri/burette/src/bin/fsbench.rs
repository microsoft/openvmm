// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Runs the same filesystem workloads as Burette against an existing Linux mount.

#[path = "../filesystem.rs"]
#[cfg(target_os = "linux")]
mod filesystem;

#[path = "../process_tree.rs"]
#[cfg(target_os = "linux")]
mod process_tree;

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
    let artifacts = args.output.with_extension("artifacts");
    let _reservation = reserve_output(&args.output, &artifacts)?;
    let mut initial_report = filesystem::RunReport {
        schema_version: 1,
        status: "running".into(),
        error: None,
        case: args.case,
        profile: profile.clone(),
        environment: Default::default(),
        input_sha256: Default::default(),
        phases: Vec::new(),
        metrics_ms: Default::default(),
    };
    initial_report
        .input_sha256
        .insert(args.profile.display().to_string(), profile_hash.clone());
    fs_err::write(&args.output, serde_json::to_vec_pretty(&initial_report)?)?;
    let directories = (|| -> anyhow::Result<_> {
        let sample = if args.prepared {
            None
        } else {
            Some(
                tempfile::Builder::new()
                    .prefix("fsbench-")
                    .tempdir_in(&root)?,
            )
        };
        let scratch = tempfile::Builder::new()
            .prefix("fsbench-")
            .tempdir_in(scratch_parent)?;
        Ok((sample, scratch))
    })();
    let (sample, scratch) = match directories {
        Ok(directories) => directories,
        Err(error) => {
            initial_report.status = "failed".into();
            initial_report.error = Some(format!("{error:#}"));
            fs_err::write(&args.output, serde_json::to_vec_pretty(&initial_report)?)?;
            return Err(error);
        }
    };
    let sample_root = sample.as_ref().map_or(root.as_path(), |s| s.path());
    let timeout = Duration::from_secs(args.timeout_secs);
    let result = pal_async::DefaultPool::run_with(async |driver| {
        if !args.prepared && args.case != filesystem::Case::Small {
            filesystem::prepare(
                &driver,
                sample_root,
                args.fixture
                    .as_deref()
                    .context("repository workloads require --fixture")?,
                &profile,
                args.case,
                timeout,
            )
            .await?;
        }
        filesystem::payload::run(
            &driver,
            sample_root,
            scratch.path(),
            profile.clone(),
            args.case,
            timeout,
            &args.output,
        )
        .await?;
        anyhow::ensure!(
            filesystem::hash_file(&args.profile)? == profile_hash,
            "profile changed during execution"
        );
        Ok(())
    });
    let mut report = if fs_err::metadata(&args.output)?.len() != 0 {
        serde_json::from_slice::<filesystem::RunReport>(&fs_err::read(&args.output)?)?
    } else {
        initial_report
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
fn reserve_output(
    output: &std::path::Path,
    artifacts: &std::path::Path,
) -> anyhow::Result<fs_err::File> {
    use anyhow::Context as _;
    let report = fs_err::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(output)
        .context("cannot reserve report: output must not already exist")?;
    if let Err(error) = fs_err::create_dir(artifacts) {
        drop(report);
        fs_err::remove_file(output).context("failed to release owned report reservation")?;
        return Err(error).context("cannot reserve artifact directory");
    }
    Ok(report)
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
    fn concurrent_output_reservation_has_one_owner() {
        let tmp = tempfile::tempdir().unwrap();
        let report = tmp.path().join("report.json");
        let artifacts = report.with_extension("artifacts");
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let results = std::thread::scope(|scope| {
            let a = scope.spawn(|| {
                barrier.wait();
                reserve_output(&report, &artifacts)
            });
            let b = scope.spawn(|| {
                barrier.wait();
                reserve_output(&report, &artifacts)
            });
            [a.join().unwrap(), b.join().unwrap()]
        });
        assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
        fs_err::write(&report, "owner report").unwrap();
        fs_err::write(artifacts.join("output"), "owner output").unwrap();
        assert!(reserve_output(&report, &artifacts).is_err());
        assert_eq!(fs_err::read_to_string(&report).unwrap(), "owner report");
        assert_eq!(
            fs_err::read_to_string(artifacts.join("output")).unwrap(),
            "owner output"
        );
    }

    #[test]
    fn existing_artifacts_are_preserved_and_failed_reservation_is_released() {
        let tmp = tempfile::tempdir().unwrap();
        let report = tmp.path().join("report.json");
        let artifacts = report.with_extension("artifacts");
        fs_err::create_dir(&artifacts).unwrap();
        fs_err::write(artifacts.join("output"), "previous").unwrap();
        assert!(reserve_output(&report, &artifacts).is_err());
        assert!(!report.exists());
        assert_eq!(
            fs_err::read_to_string(artifacts.join("output")).unwrap(),
            "previous"
        );
    }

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
