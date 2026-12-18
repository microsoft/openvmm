// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::with_timeout;
use anyhow::Context as _;
use pal::windows::job::Job;
use pal::windows::process::Builder;
use pal::windows::process::Stdio;
use pal_async::DefaultDriver;
use pal_async::timer::PolledTimer;
use pal_async::wait::PolledWait;
use pal_async::windows::PolledProcess;
use std::io;
use std::os::windows::io::AsHandle;
use std::os::windows::io::OwnedHandle;
use std::os::windows::process::ExitStatusExt;
use std::process::Command;
use std::process::ExitStatus;
use std::time::Duration;

/// A command running in a job that also contains its descendants.
pub(crate) struct ProcessTree {
    leader: PolledProcess,
    job: Job,
}

impl ProcessTree {
    pub(crate) fn spawn(
        driver: &DefaultDriver,
        command: &mut Command,
        stdout: OwnedHandle,
        stderr: OwnedHandle,
    ) -> anyhow::Result<Self> {
        let job = Job::new()?;
        job.set_terminate_on_close()?;
        let program = which::which(command.get_program())
            .with_context(|| format!("failed to find {}", command.get_program().display()))?;
        let mut builder = Builder::from_args(&program, command.get_args());
        // Ensure descendants inherit the job assignment.
        builder
            .stdin(Stdio::Null)
            .stdout(Stdio::Handle(stdout.as_handle()))
            .stderr(Stdio::Handle(stderr.as_handle()))
            .job(job.as_handle());
        if let Some(directory) = command.get_current_dir() {
            builder.current_directory(directory);
        }
        for (key, value) in command.get_envs() {
            match value {
                Some(value) => builder.env(key, value),
                None => builder.env_remove(key),
            };
        }
        let process = builder.spawn()?;
        Ok(Self {
            leader: PolledProcess::new(driver, process)?,
            job,
        })
    }

    /// Waits for the leader to exit, without waiting for its descendants.
    pub(crate) async fn wait(&mut self) -> io::Result<()> {
        self.leader.wait().await?;
        Ok(())
    }

    /// Terminates the job and waits for termination to complete.
    pub(crate) async fn stop(&mut self, driver: &DefaultDriver) -> io::Result<ExitStatus> {
        let termination = self.job.terminate(1)?;
        let mut job_wait = PolledWait::new(driver, termination)?;
        let mut timer = PolledTimer::new(driver);
        with_timeout(&mut timer, Duration::from_secs(5), job_wait.wait())
            .await
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    "benchmark process tree did not terminate",
                )
            })??;
        Ok(ExitStatus::from_raw(self.leader.get().exit_code()))
    }
}
