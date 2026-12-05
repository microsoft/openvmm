// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Measurement and reporting for the manual Flowey dependency-cache experiment.

use crate::Xtask;
use crate::shell::XtaskShell;
use anyhow::Context as _;
use serde::Deserialize;
use serde::Serialize;
use std::collections::BTreeSet;
use std::io::Write;
use std::path::PathBuf;
use std::time::Instant;

/// Measure builds or report one manually dispatched dependency-cache experiment.
#[derive(clap::Parser)]
pub struct DependencyCacheBenchmark {
    #[clap(subcommand)]
    command: BenchmarkCommand,
}

#[derive(clap::Subcommand)]
enum BenchmarkCommand {
    /// Measure one phase using the target directory prepared by Flowey.
    Measure(Measure),
    /// Validate the measurements and publish timing and cache telemetry.
    Report(Report),
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum Phase {
    Seed,
    Cold,
    Warm,
}

#[derive(clap::Args)]
struct Measure {
    #[clap(long)]
    runner: String,
    #[clap(long, value_enum)]
    phase: Phase,
    #[clap(long)]
    toolchain: String,
    #[clap(long)]
    target_dir: PathBuf,
    #[clap(long)]
    report_dir: PathBuf,
    /// Cache action telemetry supplied by Flowey for seed and warm phases.
    #[clap(long)]
    cache_observation: Option<PathBuf>,
    #[clap(long)]
    verbose: bool,
}

#[derive(clap::Args)]
struct Report {
    #[clap(long)]
    seed: PathBuf,
    #[clap(long)]
    cold: PathBuf,
    #[clap(long)]
    warm: PathBuf,
    #[clap(long)]
    report_dir: PathBuf,
}

#[derive(Clone, Copy)]
enum Optimization {
    Release,
    InvalidationProbe,
}

// Wire format of the cache action telemetry supplied by Flowey.
#[derive(Clone, Serialize, Deserialize)]
struct Observation {
    mode: Mode,
    enabled: bool,
    shared_key: String,
    exact_hit: Option<bool>,
    elapsed_seconds: f64,
}

#[derive(Clone, Copy, Serialize, Deserialize)]
enum Mode {
    WarmOnly,
    BenchmarkSeed,
    BenchmarkRestore,
}

#[derive(Default, Serialize, Deserialize)]
struct BuildStats {
    elapsed_seconds: f64,
    external_fresh: Vec<String>,
    external_rebuilt: Vec<String>,
    workspace_rebuilt: Vec<String>,
}

#[derive(Serialize, Deserialize)]
struct BuildReport {
    runner: String,
    job: String,
    revision: String,
    rustc: String,
    cc: String,
    cpus: usize,
    cpu_model: String,
    os: String,
    cache: Option<Observation>,
    build: BuildStats,
    help_output: String,
    invalidation: Option<BuildStats>,
}

#[derive(Deserialize)]
#[serde(tag = "reason", rename_all = "kebab-case")]
enum CargoMessage {
    CompilerArtifact {
        package_id: String,
        target: CargoTarget,
        fresh: bool,
        executable: Option<PathBuf>,
    },
    BuildFinished {
        success: bool,
    },
    #[serde(other)]
    Other,
}

#[derive(Deserialize)]
struct CargoTarget {
    name: String,
    kind: Vec<String>,
}

impl Xtask for DependencyCacheBenchmark {
    /// Execute the measurement or reporting subcommand selected by Flowey.
    /// Write phase measurements or validate them and publish the final report.
    fn run(self, _ctx: crate::XtaskCtx) -> anyhow::Result<()> {
        match self.command {
            BenchmarkCommand::Measure(options) => {
                let report = measure_build(&options)?;
                fs_err::write(
                    options.report_dir.join("build.json"),
                    serde_json::to_vec_pretty(&report)?,
                )?;
                Ok(())
            }
            BenchmarkCommand::Report(options) => report(options),
        }
    }
}

/// Validate build reports and combine them with GitHub job and cache telemetry.
/// Write JSON and summary results, charging cache restore and one seed save.
fn report(options: Report) -> anyhow::Result<()> {
    let seed: BuildReport =
        serde_json::from_slice(&fs_err::read(options.seed.join("build.json"))?)?;
    let cold: BuildReport =
        serde_json::from_slice(&fs_err::read(options.cold.join("build.json"))?)?;
    let warm: BuildReport =
        serde_json::from_slice(&fs_err::read(options.warm.join("build.json"))?)?;
    validate_pair(&cold, &warm)?;
    validate_seed(&seed, &warm)?;
    if seed.os != warm.os {
        log::warn!(
            "Seed kernel ({}) differs from paired runner ({}); seed is not the timing baseline. This experiment does not establish production cache compatibility across runner images.",
            seed.os,
            warm.os,
        );
    }
    let sh = XtaskShell::new()?;
    let repo = sh.var("GITHUB_REPOSITORY")?;
    let run = sh.var("GITHUB_RUN_ID")?;
    let attempt = sh.var("GITHUB_RUN_ATTEMPT")?;
    let endpoint = format!("repos/{repo}/actions/runs/{run}/attempts/{attempt}/jobs?per_page=100");
    let jobs: Jobs = serde_json::from_str(&command_output(sh.cmd("gh").args(["api", &endpoint]))?)?;
    anyhow::ensure!(
        jobs.total_count <= 100,
        "benchmark jobs response was truncated"
    );
    let seed_job = completed_job(&jobs, "cache benchmark seed")?;
    let pair_job = completed_job(&jobs, "cache benchmark pair")?;
    let save = step_seconds(seed_job, "Post Rust dependency cache")?;
    let lookup = step_seconds(seed_job, "Rust dependency cache")?;
    let restore = step_seconds(pair_job, "Rust dependency cache")?;
    let prefix = format!(
        "v0-rust-openvmm-cache-benchmark-{}-{run}-{attempt}-",
        cold.runner
    );
    let endpoint = format!("repos/{repo}/actions/caches?per_page=100&key={prefix}");
    let caches: Caches =
        serde_json::from_str(&command_output(sh.cmd("gh").args(["api", &endpoint]))?)?;
    anyhow::ensure!(
        caches.total_count == 1 && caches.actions_caches.len() == 1,
        "expected exactly one saved benchmark cache, found {}",
        caches.total_count
    );
    let cache = &caches.actions_caches[0];
    anyhow::ensure!(
        cache.key.starts_with(&prefix),
        "unexpected benchmark cache key"
    );
    let net = net_seconds(
        cold.build.elapsed_seconds,
        warm.build.elapsed_seconds,
        restore,
        save,
    )?;
    let net_percent = 100.0 * net / cold.build.elapsed_seconds;
    let seed_job_seconds = duration_seconds(
        &seed_job.started_at,
        seed_job
            .completed_at
            .as_deref()
            .context("missing seed job completion")?,
    )?;
    let pair_job_seconds = duration_seconds(
        &pair_job.started_at,
        pair_job
            .completed_at
            .as_deref()
            .context("missing pair job completion")?,
    )?;
    let report = serde_json::json!({
        "scope": "openvmm GNU x64 release with TPM; not the full artifact job or VM qualification",
        "seed": seed,
        "cold": cold,
        "warm": warm,
        "seed_kernel_matches_warm": seed.os == warm.os,
        "cache_key": cache.key,
        "cache_size_bytes": cache.size_in_bytes,
        "lookup_seconds": lookup,
        "restore_seconds": restore,
        "seed_save_seconds": save,
        "seed_job_seconds": seed_job_seconds,
        "pair_job_seconds_including_cold_warm_and_invalidation_probe": pair_job_seconds,
        "build_unit_counts": {
            "cold_external_rebuilt": cold.build.external_rebuilt.len(),
            "warm_external_reused": warm.build.external_fresh.len(),
            "warm_external_rebuilt": warm.build.external_rebuilt.len(),
            "warm_workspace_rebuilt": warm.build.workspace_rebuilt.len(),
        },
        "net_seconds_saved_charging_one_seed_save": net,
        "net_savings_percent_charging_one_seed_save": net_percent,
        "seed_job": seed_job,
        "pair_job": pair_job,
        "correctness": "cold and warm builds measured on the same runner with isolated targets; all builds and help checks passed; optimization-input invalidation passed",
        "limitations": "component savings estimate excludes cache preparation/reporting glue, cold-target cleanup and full-job provisioning; post-action timing includes pruning/compression; pair job timing includes cold, warm and invalidation builds; OS filesystem caches are not reset between builds; repeat runs before enabling production restores",
    });
    fs_err::write(
        options.report_dir.join("report.json"),
        serde_json::to_vec_pretty(&report)?,
    )?;
    writeln!(
        fs_err::OpenOptions::new()
            .append(true)
            .open(sh.var("GITHUB_STEP_SUMMARY")?)?,
        "## Dependency cache benchmark ({})\n\n\
         Workload: OpenVMM GNU x64 release with TPM; not full artifact-job or VM qualification.\n\n\
         | Measurement | Result |\n|---|---:|\n\
         | Cold build | {:.1} s |\n| Warm build | {:.1} s |\n\
         | Cache restore | {restore:.1} s |\n| Seed cleanup and upload | {save:.1} s |\n\
         | Cache size | {:.1} MiB |\n\
         | Warm external units reused / rebuilt | {} / {} |\n\
         | Net component savings, charging one seed upload | {net:.1} s ({net_percent:.1}%) |\n\n\
         Cold and warm measured on the same runner with isolated targets. All builds and help checks passed; optimization-input invalidation passed.\n\n\
         Seed kernel: `{}`; paired-runner kernel: `{}`. Seed is not the timing baseline; cross-image production cache compatibility is not established.\n\n\
         Component estimate excludes cache glue and provisioning; the pair job includes cold, warm and invalidation builds.\n\
         OS filesystem caches are not reset between builds; repeat measurements before enabling production restores.\n\
         Download `dependency-cache-report/report.json` for inputs, unit lists and full job/step timings.\n",
        cold.runner,
        cold.build.elapsed_seconds,
        warm.build.elapsed_seconds,
        cache.size_in_bytes as f64 / (1024.0 * 1024.0),
        warm.build.external_fresh.len(),
        warm.build.external_rebuilt.len(),
        seed.os,
        warm.os,
    )?;
    Ok(())
}

/// Measure one seed, cold, or warm build and record its build environment.
/// Warm measurements also check dependency reuse and optimization invalidation.
fn measure_build(options: &Measure) -> anyhow::Result<BuildReport> {
    let cache: Option<Observation> = options
        .cache_observation
        .as_ref()
        .map(|path| -> anyhow::Result<_> { Ok(serde_json::from_slice(&fs_err::read(path)?)?) })
        .transpose()?;
    match options.phase {
        Phase::Cold => anyhow::ensure!(cache.is_none(), "cold measurement cannot use a cache"),
        Phase::Seed | Phase::Warm => {
            let cache = cache.as_ref().context("missing cache observation")?;
            anyhow::ensure!(cache.enabled, "benchmark caching was disabled");
            if matches!(options.phase, Phase::Warm) {
                anyhow::ensure!(
                    cache.exact_hit == Some(true),
                    "warm benchmark did not restore its seed cache; rerun all jobs"
                );
            }
        }
    }
    let sh = XtaskShell::new()?;
    let metadata = command_output(cargo(&sh, &options.toolchain).args([
        "metadata",
        "--locked",
        "--no-deps",
        "--format-version=1",
    ]))?;
    #[derive(Deserialize)]
    struct Metadata {
        workspace_members: BTreeSet<String>,
    }
    let workspace: Metadata = serde_json::from_str(&metadata)?;
    let (stats, executable) = build(
        &sh,
        options,
        &workspace.workspace_members,
        Optimization::Release,
    )?;
    let help_output = command_output(sh.cmd(executable).arg("--help"))?;
    anyhow::ensure!(!help_output.is_empty(), "OpenVMM help output was empty");
    let invalidation = if matches!(options.phase, Phase::Warm) {
        anyhow::ensure!(
            !stats.external_fresh.is_empty() && !stats.workspace_rebuilt.is_empty(),
            "warm build must reuse external artifacts and rebuild workspace code"
        );
        let (probe, executable) = build(
            &sh,
            options,
            &workspace.workspace_members,
            Optimization::InvalidationProbe,
        )?;
        anyhow::ensure!(
            !probe.external_rebuilt.is_empty(),
            "changing release optimization did not invalidate any external build artifacts"
        );
        anyhow::ensure!(
            command_output(sh.cmd(executable).arg("--help"))? == help_output,
            "invalidation probe changed OpenVMM help output"
        );
        Some(probe)
    } else {
        anyhow::ensure!(
            stats.external_fresh.is_empty(),
            "uncached benchmark unexpectedly reused external artifacts"
        );
        None
    };
    Ok(BuildReport {
        runner: options.runner.clone(),
        job: std::env::var("GITHUB_JOB")?,
        revision: command_output(sh.cmd("git").args(["rev-parse", "HEAD"]))?,
        rustc: command_output(
            sh.cmd("rustup")
                .args(["run", &options.toolchain, "rustc", "-vV"]),
        )?,
        cc: command_output(sh.cmd("cc").arg("--version"))?,
        cpus: std::thread::available_parallelism()?.get(),
        cpu_model: fs_err::read_to_string("/proc/cpuinfo")?
            .lines()
            .filter_map(|line| line.split_once(':'))
            .find(|(key, _)| key.trim() == "model name")
            .map(|(_, value)| value.trim().to_owned())
            .context("missing benchmark CPU model")?,
        os: command_output(sh.cmd("uname").arg("-sr"))?,
        cache,
        build: stats,
        help_output,
        invalidation,
    })
}

/// Reject timing comparisons with different execution or build inputs.
/// Require matching job, hardware, kernel, compilers, source, and help output.
fn validate_pair(cold: &BuildReport, warm: &BuildReport) -> anyhow::Result<()> {
    let differences: Vec<_> = [
        ("runner", cold.runner == warm.runner),
        ("job", cold.job == warm.job),
        ("revision", cold.revision == warm.revision),
        ("rustc", cold.rustc == warm.rustc),
        ("cc", cold.cc == warm.cc),
        ("cpus", cold.cpus == warm.cpus),
        ("cpu_model", cold.cpu_model == warm.cpu_model),
        ("os", cold.os == warm.os),
        ("help_output", cold.help_output == warm.help_output),
    ]
    .into_iter()
    .filter_map(|(field, matches)| (!matches).then_some(field))
    .collect();
    anyhow::ensure!(
        differences.is_empty(),
        "cold and warm inputs differ ({}); comparison is not valid",
        differences.join(", ")
    );
    Ok(())
}

/// Check the seed's runner kind, source, compilers, cache key, and help output.
/// Allow host differences because the seed supplies artifacts, not baseline timing.
fn validate_seed(seed: &BuildReport, warm: &BuildReport) -> anyhow::Result<()> {
    let seed_cache = seed
        .cache
        .as_ref()
        .context("missing seed cache observation")?;
    let warm_cache = warm
        .cache
        .as_ref()
        .context("missing warm cache observation")?;
    // The seed supplies artifacts, not timings; only the cold/warm pair must share a host kernel.
    let differences: Vec<_> = [
        ("runner", seed.runner == warm.runner),
        ("revision", seed.revision == warm.revision),
        ("rustc", seed.rustc == warm.rustc),
        ("cc", seed.cc == warm.cc),
        ("help_output", seed.help_output == warm.help_output),
        ("shared_key", seed_cache.shared_key == warm_cache.shared_key),
    ]
    .into_iter()
    .filter_map(|(field, matches)| (!matches).then_some(field))
    .collect();
    anyhow::ensure!(
        differences.is_empty(),
        "seed and warm inputs differ ({}); comparison is not valid",
        differences.join(", ")
    );
    Ok(())
}

/// Create a Cargo command using the Rust toolchain selected by Flowey.
/// Use rustup so metadata queries and builds share the explicit toolchain.
fn cargo<'a>(sh: &'a XtaskShell, toolchain: &str) -> xshell::Cmd<'a> {
    sh.cmd("rustup").args(["run", toolchain, "cargo"])
}

/// Run a command and return UTF-8 stdout without surrounding whitespace.
/// Propagate failures rather than accepting incomplete benchmark inputs.
fn command_output(command: xshell::Cmd<'_>) -> anyhow::Result<String> {
    Ok(command.read()?.trim().to_owned())
}

/// Time the fixed OpenVMM release workload in the selected target directory.
/// Collect Cargo freshness data, overriding optimization only for the probe.
fn build(
    sh: &XtaskShell,
    options: &Measure,
    workspace: &BTreeSet<String>,
    optimization: Optimization,
) -> anyhow::Result<(BuildStats, PathBuf)> {
    let mut command = cargo(sh, &options.toolchain)
        .args([
            "build",
            "--locked",
            "--profile",
            "release",
            "--target",
            "x86_64-unknown-linux-gnu",
            "-p",
            "openvmm",
            "--bin",
            "openvmm",
            "--features",
            "tpm",
            "--message-format=json-render-diagnostics",
        ])
        .env("CARGO_INCREMENTAL", "0");
    command = command.arg("--target-dir").arg(&options.target_dir);
    if options.verbose {
        command = command.arg("--verbose");
    }
    if matches!(optimization, Optimization::InvalidationProbe) {
        command = command.env("CARGO_PROFILE_RELEASE_OPT_LEVEL", "0");
    }
    let started = Instant::now();
    let output = command_output(command)?;
    let elapsed_seconds = started.elapsed().as_secs_f64();
    let (mut stats, executable) = parse_artifacts(&output, workspace)?;
    stats.elapsed_seconds = elapsed_seconds;
    Ok((stats, executable))
}

/// Extract dependency freshness, workspace rebuilds, and the OpenVMM executable.
/// Reject failed or incomplete Cargo output and a reused workspace executable.
fn parse_artifacts(
    output: &str,
    workspace: &BTreeSet<String>,
) -> anyhow::Result<(BuildStats, PathBuf)> {
    let mut stats = BuildStats::default();
    let mut executable = None;
    let mut finished = false;
    for message in serde_json::Deserializer::from_str(output).into_iter::<CargoMessage>() {
        match message.context("invalid Cargo benchmark JSON")? {
            CargoMessage::CompilerArtifact {
                package_id,
                target,
                fresh,
                executable: path,
            } => {
                let unit = format!(
                    "{package_id} :: {} ({})",
                    target.name,
                    target.kind.join(",")
                );
                if workspace.contains(&package_id) {
                    if !fresh {
                        stats.workspace_rebuilt.push(unit);
                    }
                } else if fresh {
                    stats.external_fresh.push(unit);
                } else {
                    stats.external_rebuilt.push(unit);
                }
                if target.name == "openvmm" && target.kind.iter().any(|kind| kind == "bin") {
                    anyhow::ensure!(
                        !fresh,
                        "benchmark unexpectedly reused the workspace executable"
                    );
                    executable = path;
                }
            }
            CargoMessage::BuildFinished { success } => {
                anyhow::ensure!(success, "Cargo reported an unsuccessful benchmark build");
                finished = true;
            }
            CargoMessage::Other => {}
        }
    }
    anyhow::ensure!(
        finished,
        "Cargo benchmark output has no successful build-finished message"
    );
    Ok((
        stats,
        executable.context("Cargo benchmark output has no OpenVMM executable")?,
    ))
}

#[derive(Deserialize)]
struct Jobs {
    total_count: usize,
    jobs: Vec<Job>,
}

#[derive(Serialize, Deserialize)]
struct Job {
    name: String,
    conclusion: Option<String>,
    started_at: String,
    completed_at: Option<String>,
    steps: Vec<Step>,
}

#[derive(Serialize, Deserialize)]
struct Step {
    name: String,
    conclusion: Option<String>,
    started_at: Option<String>,
    completed_at: Option<String>,
}

/// Find a named benchmark job and require a successful conclusion.
/// Missing or unsuccessful jobs cannot supply valid comparison telemetry.
fn completed_job<'a>(jobs: &'a Jobs, name: &str) -> anyhow::Result<&'a Job> {
    let job = jobs
        .jobs
        .iter()
        .find(|job| job.name == name)
        .with_context(|| format!("missing benchmark job {name}"))?;
    anyhow::ensure!(
        job.conclusion.as_deref() == Some("success"),
        "benchmark job {name} did not succeed"
    );
    Ok(job)
}

/// Read elapsed seconds for a named, successfully completed GitHub step.
/// Reject missing timestamps or unsuccessful steps instead of estimating costs.
fn step_seconds(job: &Job, name: &str) -> anyhow::Result<f64> {
    let step = job
        .steps
        .iter()
        .find(|step| step.name == name)
        .with_context(|| format!("missing timing for {name}"))?;
    anyhow::ensure!(
        step.conclusion.as_deref() == Some("success"),
        "benchmark step {name} did not succeed"
    );
    duration_seconds(
        step.started_at.as_deref().context("missing step start")?,
        step.completed_at.as_deref().context("missing step end")?,
    )
}

/// Convert GitHub timestamps to elapsed time at whole-second precision.
/// Reject reversed timestamps rather than reporting a negative duration.
fn duration_seconds(start: &str, end: &str) -> anyhow::Result<f64> {
    let start: jiff::Timestamp = start.parse()?;
    let end: jiff::Timestamp = end.parse()?;
    anyhow::ensure!(end >= start, "negative GitHub step duration");
    Ok((end.as_second() - start.as_second()) as f64)
}

#[derive(Deserialize)]
struct Caches {
    total_count: usize,
    actions_caches: Vec<CacheEntry>,
}

#[derive(Deserialize)]
struct CacheEntry {
    key: String,
    size_in_bytes: u64,
}

/// Compute cold-build savings after warm compilation, restore, and one seed save.
/// Reject invalid durations but retain negative savings when caching is slower.
fn net_seconds(cold: f64, warm: f64, restore: f64, save: f64) -> anyhow::Result<f64> {
    anyhow::ensure!(
        [cold, warm, restore, save]
            .iter()
            .all(|x| x.is_finite() && *x >= 0.0)
            && cold > 0.0,
        "invalid benchmark durations"
    );
    Ok(cold - warm - restore - save)
}

#[cfg(test)]
mod tests {
    use super::*;
    use test_with_tracing::test;

    /// Create matching baseline inputs for seed and timed-pair validation tests.
    /// Each test changes only the fields relevant to the mismatch it exercises.
    fn build_report() -> BuildReport {
        BuildReport {
            runner: "github".into(),
            job: "pair".into(),
            revision: "revision".into(),
            rustc: "rustc".into(),
            cc: "cc".into(),
            cpus: 4,
            cpu_model: "AMD EPYC 9V45 96-Core Processor".into(),
            os: "Linux".into(),
            cache: None,
            build: BuildStats::default(),
            help_output: "OpenVMM help".into(),
            invalidation: None,
        }
    }

    // Test: Cache seeding may use a different host kernel, but must preserve build inputs.
    // Expected: Azure/AWS seeds pass; paired kernel, compiler, source, or cache mismatches fail.
    #[test]
    fn dependency_cache_distinguishes_seed_from_timing_inputs() {
        let mut seed = build_report();
        seed.os = "Linux 7.0.0-1020-azure".into();
        seed.cache = Some(Observation {
            mode: Mode::BenchmarkSeed,
            enabled: true,
            shared_key: "experiment-key".into(),
            exact_hit: Some(false),
            elapsed_seconds: 1.0,
        });
        let mut warm = build_report();
        warm.os = "Linux 7.0.0-1018-aws".into();
        warm.cache = seed.cache.clone();
        validate_seed(&seed, &warm).unwrap();
        assert!(
            validate_pair(&seed, &warm)
                .unwrap_err()
                .to_string()
                .contains("os")
        );
        warm.cc = "different compiler".into();
        warm.revision = "different source".into();
        warm.cache.as_mut().unwrap().shared_key = "different experiment".into();
        assert!(
            validate_seed(&seed, &warm)
                .unwrap_err()
                .to_string()
                .contains("revision, cc, shared_key")
        );
        warm.cache = None;
        assert!(
            validate_seed(&seed, &warm)
                .unwrap_err()
                .to_string()
                .contains("missing warm cache observation")
        );
    }

    // Test: Timing comparisons require the same job, hardware, source, and help output.
    // Expected: Matching inputs pass; mismatches fail and name the differing fields.
    #[test]
    fn dependency_cache_requires_matched_pair_inputs() {
        let cold = build_report();
        let mut warm = build_report();
        validate_pair(&cold, &warm).unwrap();
        warm.job = "different-job".into();
        assert!(
            validate_pair(&cold, &warm)
                .unwrap_err()
                .to_string()
                .contains("job")
        );
        warm.job = cold.job.clone();
        warm.cpu_model = "AMD EPYC 7763 64-Core Processor".into();
        warm.help_output = "different help".into();
        assert!(
            validate_pair(&cold, &warm)
                .unwrap_err()
                .to_string()
                .contains("cpu_model, help_output")
        );
        warm.cpu_model = cold.cpu_model.clone();
        warm.help_output = cold.help_output.clone();
        warm.revision = "different-revision".into();
        assert!(
            validate_pair(&cold, &warm)
                .unwrap_err()
                .to_string()
                .contains("revision")
        );
    }

    // Test: Cargo freshness messages distinguish reused dependencies from rebuilt workspace code.
    // Expected: The report counts each category and rejects missing or failed build results.
    #[test]
    fn dependency_cache_reports_cargo_reuse() {
        let output = r#"
{"reason":"compiler-artifact","package_id":"registry+serde","target":{"name":"serde","kind":["lib"]},"fresh":true,"executable":null}
{"reason":"compiler-artifact","package_id":"registry+libc","target":{"name":"libc","kind":["lib"]},"fresh":false,"executable":null}
{"reason":"compiler-artifact","package_id":"path+openvmm","target":{"name":"openvmm","kind":["bin"]},"fresh":false,"executable":"openvmm"}
{"reason":"build-finished","success":true}
"#;
        let workspace = ["path+openvmm".into()].into();
        let (stats, _) = parse_artifacts(output, &workspace).unwrap();
        assert_eq!(stats.external_fresh.len(), 1);
        assert_eq!(stats.external_rebuilt.len(), 1);
        assert_eq!(stats.workspace_rebuilt.len(), 1);
        assert!(
            parse_artifacts(
                &output.replace("\"success\":true", "\"success\":false"),
                &workspace
            )
            .is_err()
        );
        assert!(parse_artifacts("{broken}", &workspace).is_err());
        assert!(parse_artifacts("", &workspace).is_err());
        assert!(
            parse_artifacts(
                &output.replace(
                    "\"kind\":[\"bin\"]},\"fresh\":false",
                    "\"kind\":[\"bin\"]},\"fresh\":true"
                ),
                &workspace,
            )
            .is_err()
        );
    }

    // Test: Reported savings include cache transfer costs, even when caching is slower.
    // Expected: Overhead reduces savings; regressions stay negative and invalid timings fail.
    #[test]
    fn dependency_cache_reports_net_savings() {
        assert_eq!(net_seconds(100.0, 40.0, 10.0, 5.0).unwrap(), 45.0);
        assert_eq!(net_seconds(100.0, 95.0, 10.0, 5.0).unwrap(), -10.0);
        assert!(net_seconds(0.0, 1.0, 0.0, 0.0).is_err());
        assert!(net_seconds(100.0, f64::NAN, 0.0, 0.0).is_err());
    }

    // Test: Cache step timings must describe completed, successful steps.
    // Expected: Valid timestamps give elapsed seconds; missing or reversed timings fail.
    #[test]
    fn dependency_cache_validates_step_timings() {
        let mut job = Job {
            name: "cold".into(),
            conclusion: Some("success".into()),
            started_at: "".into(),
            completed_at: None,
            steps: vec![Step {
                name: "cache".into(),
                conclusion: Some("success".into()),
                started_at: Some("2026-12-01T00:00:00Z".into()),
                completed_at: Some("2026-12-01T00:00:03Z".into()),
            }],
        };
        assert_eq!(step_seconds(&job, "cache").unwrap(), 3.0);
        assert!(step_seconds(&job, "missing").is_err());
        job.steps[0].completed_at = Some("2026-11-30T23:59:59Z".into());
        assert!(step_seconds(&job, "cache").is_err());
    }
}
