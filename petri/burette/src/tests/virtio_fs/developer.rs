// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Petri adapter for the standalone fsbench payload.

use crate::filesystem::{Case, Profile, RunReport, hash_file, prepare};
use crate::report::MetricResult;
use anyhow::Context as _;
use petri::pipette::cmd;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

pub async fn bounded<T>(
    driver: &pal_async::DefaultDriver,
    timeout: Duration,
    operation: impl Future<Output = anyhow::Result<T>>,
) -> anyhow::Result<T> {
    let mut timer = pal_async::timer::PolledTimer::new(driver);
    match futures::future::select(Box::pin(operation), Box::pin(timer.sleep(timeout))).await {
        futures::future::Either::Left((result, _)) => result,
        futures::future::Either::Right(_) => {
            anyhow::bail!("filesystem VM operation timed out after {timeout:?}")
        }
    }
}

fn iteration_timeout(case: Case, command_secs: u64) -> anyhow::Result<Duration> {
    // Include preparation, environment/revision probes, measured phases and validation.
    // Each phase has at most three commands; fixed probes/preparation need at most ten.
    Duration::from_secs(command_secs)
        .checked_mul(10 + 3 * case.metrics().len() as u32)
        .context("filesystem iteration timeout overflow")
}

pub fn output_directory(log_dir: &Path) -> anyhow::Result<PathBuf> {
    let parent = log_dir.join("filesystem");
    fs_err::create_dir_all(&parent)?;
    Ok(tempfile::Builder::new()
        .prefix("run-")
        .tempdir_in(parent)?
        .keep())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn long_commands_get_an_iteration_budget_not_a_shared_ten_minute_watchdog() {
        let timeout = iteration_timeout(Case::All, 900).unwrap();
        assert!(timeout > Duration::from_secs(900));
        assert!(iteration_timeout(Case::Small, 900).unwrap() < timeout);
    }

    #[test]
    fn controlled_timeout_returns_an_error_without_panicking() {
        pal_async::DefaultPool::run_with(async |driver| {
            let result =
                bounded::<()>(&driver, Duration::from_millis(5), std::future::pending()).await;
            assert!(result.unwrap_err().to_string().contains("timed out"));
        });
    }

    #[test]
    fn reusing_log_directory_preserves_paired_reports_and_artifacts() {
        let tmp = tempfile::tempdir().unwrap();
        let first = output_directory(tmp.path()).unwrap();
        fs_err::write(first.join("sample-000.json"), b"original report").unwrap();
        fs_err::create_dir(first.join("sample-000.artifacts")).unwrap();
        fs_err::write(
            first.join("sample-000.artifacts/output"),
            b"original output",
        )
        .unwrap();
        let second = output_directory(tmp.path()).unwrap();
        assert_ne!(first, second);
        assert!(fs_err::read_dir(second).unwrap().next().is_none());
        assert_eq!(
            fs_err::read(first.join("sample-000.json")).unwrap(),
            b"original report"
        );
        assert_eq!(
            fs_err::read(first.join("sample-000.artifacts/output")).unwrap(),
            b"original output"
        );
    }
}

#[derive(Clone)]
pub struct Config {
    pub profile: PathBuf,
    pub payload: PathBuf,
    pub tools: Option<PathBuf>,
    pub fixture: Option<PathBuf>,
    pub case: Case,
    pub timeout_secs: u64,
    pub output_dir: PathBuf,
}

impl Config {
    pub fn iteration_timeout(&self) -> anyhow::Result<Duration> {
        iteration_timeout(self.case, self.timeout_secs)
    }
    pub fn validate(&self) -> anyhow::Result<()> {
        Profile::read(&self.profile, self.case)?;
        anyhow::ensure!(self.payload.is_file(), "filesystem payload does not exist");
        anyhow::ensure!(
            self.case == Case::Small || self.fixture.as_ref().is_some_and(|p| p.is_dir()),
            "repository workloads require a local fixture mirror"
        );
        anyhow::ensure!(
            self.tools.as_ref().is_none_or(|p| p.is_file()),
            "tools archive does not exist"
        );
        anyhow::ensure!(self.timeout_secs > 0, "filesystem timeout must be positive");
        Ok(())
    }

    pub async fn setup(
        &self,
        agent: &petri::pipette::PipetteClient,
        root: &Path,
    ) -> anyhow::Result<()> {
        self.validate()?;
        fs_err::create_dir_all(&self.output_dir)?;
        let mut inputs = BTreeMap::new();
        for path in [
            Some(&self.profile),
            Some(&self.payload),
            self.tools.as_ref(),
        ]
        .into_iter()
        .flatten()
        {
            inputs.insert(path.display().to_string(), hash_file(path)?);
        }
        fs_err::write(
            self.output_dir.join("host-inputs.json"),
            serde_json::to_vec_pretty(&inputs)?,
        )?;
        let mut environment = BTreeMap::from([
            ("host_os", std::env::consts::OS.to_owned()),
            ("host_arch", std::env::consts::ARCH.to_owned()),
            ("host_cache", "unchanged".to_owned()),
            (
                "guest_cache",
                "fresh paths; no global cache drop".to_owned(),
            ),
        ]);
        if self.fixture.is_some() {
            let timeout = Duration::from_secs(self.timeout_secs.min(30));
            let (send, receive) = mesh::oneshot();
            std::thread::Builder::new()
                .name("fsbench-git-version".into())
                .spawn(move || {
                    let result = (|| {
                        let scratch = tempfile::tempdir()?;
                        crate::filesystem::git_version(scratch.path(), timeout)
                    })();
                    send.send(result);
                })?;
            environment.insert(
                "fixture_git",
                receive.await.context("host Git version worker stopped")??,
            );
        }
        fs_err::write(
            self.output_dir.join("host-environment.json"),
            serde_json::to_vec_pretty(&environment)?,
        )?;
        fs_err::copy(&self.payload, root.join("fsbench"))?;
        let shell = agent.unix_shell();
        if let Some(tools) = &self.tools {
            fs_err::copy(tools, root.join("tools.tar"))?;
            cmd!(shell, "mkdir -p /perf/tmp/runtime").run().await?;
            cmd!(shell, "tar xf /perf/tmp/vfs/tools.tar -C /perf/tmp/runtime")
                .run()
                .await?;
            agent.prepare_chroot("/perf/tmp/runtime").await?;
        }
        let runtime = self.runtime();
        let destination = format!("{runtime}/tmp/fsbench");
        cmd!(shell, "cp /perf/tmp/vfs/fsbench {destination}")
            .run()
            .await?;
        cmd!(shell, "chmod +x {destination}").run().await?;
        if self.tools.is_some() {
            agent
                .mount("/perf/tmp/vfs", "/perf/tmp/runtime/work", "", 0x1000, true)
                .await?;
        }
        let mut tools = agent.unix_shell();
        tools.chroot(runtime);
        let diagnostics = cmd!(tools, "/tmp/fsbench --help")
            .read()
            .await
            .context("filesystem payload is incompatible with the guest runtime")?;
        fs_err::write(self.output_dir.join("payload-help.txt"), diagnostics)?;
        Ok(())
    }

    fn runtime(&self) -> &'static str {
        if self.tools.is_some() {
            "/perf/tmp/runtime"
        } else {
            "/perf"
        }
    }

    fn verify_inputs(&self) -> anyhow::Result<()> {
        let inputs: BTreeMap<String, String> =
            serde_json::from_slice(&fs_err::read(self.output_dir.join("host-inputs.json"))?)?;
        for (path, digest) in inputs {
            anyhow::ensure!(
                hash_file(Path::new(&path))? == digest,
                "filesystem benchmark input changed: {path}"
            );
        }
        Ok(())
    }

    pub async fn run(
        &self,
        state: &mut super::VirtioFsTestState,
    ) -> anyhow::Result<Vec<MetricResult>> {
        self.verify_inputs()?;
        let profile = Profile::read(&self.profile, self.case)?;
        let sample = format!("sample-{:03}", state.developer_iteration);
        state.developer_iteration += 1;
        let root = state._vfs_root.path().join(&sample);
        fs_err::create_dir(&root)?;
        if self.case != Case::Small {
            prepare(
                &root,
                self.fixture.as_deref().context("missing fixture")?,
                &profile,
                self.case,
                Duration::from_secs(self.timeout_secs),
            )?;
        }
        fs_err::copy(&self.profile, root.join("profile.json"))?;
        let guest_root = if self.tools.is_some() {
            format!("/work/{sample}")
        } else {
            format!("/tmp/vfs/{sample}")
        };
        let guest_output = format!("{guest_root}/result.json");
        let case = serde_json::to_value(self.case)?
            .as_str()
            .context("invalid case")?
            .to_owned();
        let timeout = self.timeout_secs.to_string();
        let profile_path = format!("{guest_root}/profile.json");
        let mut shell = state.agent.unix_shell();
        shell.chroot(self.runtime());
        let result = cmd!(shell, "/tmp/fsbench --prepared --root {guest_root} --scratch /tmp --profile {profile_path} --case {case} --timeout-secs {timeout} --output {guest_output}")
            .env("PATH", "/usr/bin:/bin").read().await;
        let output = root.join("result.json");
        if output.exists() {
            fs_err::copy(&output, self.output_dir.join(format!("{sample}.json")))?;
        }
        let artifacts = root.join("result.artifacts");
        if artifacts.is_dir() {
            let destination = self.output_dir.join(format!("{sample}.artifacts"));
            fs_err::create_dir(&destination)?;
            for entry in fs_err::read_dir(artifacts)? {
                let entry = entry?;
                fs_err::copy(entry.path(), destination.join(entry.file_name()))?;
            }
        }
        result.with_context(|| {
            format!(
                "filesystem workload failed; inspect {}",
                self.output_dir.display()
            )
        })?;
        let report: RunReport = serde_json::from_slice(&fs_err::read(output)?)?;
        report.validate(self.case)?;
        anyhow::ensure!(
            report.profile == profile,
            "payload used a different filesystem profile"
        );
        self.verify_inputs()?;
        // Retain samples until VM teardown: Windows may still have open guest files.
        Ok(report
            .metrics_ms
            .into_iter()
            .map(|(name, value)| MetricResult {
                name: format!("filesystem_{name}"),
                unit: "ms".into(),
                value,
            })
            .collect())
    }
}
