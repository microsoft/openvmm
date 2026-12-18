// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Process-tree execution for filesystem workloads.

#[cfg(windows)]
use anyhow::Context as _;
use pal_async::DefaultDriver;
use pal_async::timer::PolledTimer;
use std::future::Future;
use std::io;
use std::process::Command;
use std::process::ExitStatus;
use std::time::Duration;

#[cfg(unix)]
pub(crate) type OutputHandle = std::os::fd::OwnedFd;
#[cfg(windows)]
pub(crate) type OutputHandle = std::os::windows::io::OwnedHandle;

/// Runs `future`, giving up after `timeout`.
pub(crate) async fn with_timeout<F: Future>(
    timer: &mut PolledTimer,
    timeout: Duration,
    future: F,
) -> Option<F::Output> {
    match futures::future::select(std::pin::pin!(future), std::pin::pin!(timer.sleep(timeout)))
        .await
    {
        futures::future::Either::Left((output, _)) => Some(output),
        futures::future::Either::Right(_) => None,
    }
}

/// A command and every process it starts: a process group on Linux, or a job
/// on Windows.
///
/// Call [`ProcessTree::stop`] before using files the command may have open.
/// Dropping the tree starts cleanup but does not wait for all descendants to exit.
pub(crate) struct ProcessTree {
    #[cfg(target_os = "linux")]
    leader: std::process::Child,
    #[cfg(target_os = "linux")]
    leader_wait: LeaderWait,
    #[cfg(target_os = "linux")]
    stopped: bool,
    #[cfg(windows)]
    leader: pal_async::windows::PolledProcess,
    #[cfg(windows)]
    job: pal::windows::job::Job,
    #[cfg(not(any(target_os = "linux", windows)))]
    never: std::convert::Infallible,
}

#[cfg(target_os = "linux")]
struct LeaderWait {
    readiness: pal_async::driver::PollImpl<dyn pal_async::fd::PollFdReady>,
    _pidfd: std::os::fd::OwnedFd,
}

#[cfg(target_os = "linux")]
impl LeaderWait {
    fn new(driver: &DefaultDriver, pid: u32) -> io::Result<Self> {
        use pal_async::driver::Driver;
        use std::os::fd::AsRawFd;

        let pidfd = pidfd_open(pid as i32)?;
        let readiness = driver.new_dyn_fd_ready(pidfd.as_raw_fd())?;
        Ok(Self {
            readiness,
            _pidfd: pidfd,
        })
    }

    async fn wait(&mut self) -> io::Result<()> {
        use pal_async::interest::InterestSlot;
        use pal_async::interest::PollEvents;
        use std::future::poll_fn;
        use std::task::Poll;

        poll_fn(|cx| {
            match self
                .readiness
                .poll_fd_ready(cx, InterestSlot::Read, PollEvents::IN)
            {
                Poll::Ready(events) if events.has_in() => Poll::Ready(Ok(())),
                Poll::Ready(events) => Poll::Ready(Err(io::Error::other(format!(
                    "pidfd became ready without read readiness: {events:?}"
                )))),
                Poll::Pending => Poll::Pending,
            }
        })
        .await
    }
}

#[cfg(target_os = "linux")]
fn pidfd_open(pid: i32) -> io::Result<std::os::fd::OwnedFd> {
    use std::os::fd::FromRawFd;
    use std::os::fd::RawFd;

    // UNSAFETY: pidfd_open requires a raw syscall because libc has no safe wrapper.
    // SAFETY: pidfd_open creates a new file descriptor for the given process.
    #[expect(unsafe_code)]
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0 as libc::c_int) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // UNSAFETY: Converting the raw pidfd into an owned descriptor.
    #[expect(unsafe_code)]
    // SAFETY: pidfd_open returned a valid file descriptor on success.
    Ok(unsafe { std::os::fd::OwnedFd::from_raw_fd(fd as RawFd) })
}

#[cfg(target_os = "linux")]
fn parse_process_stat(stat: &[u8]) -> io::Result<(u8, u32)> {
    let comm_end = stat
        .iter()
        .rposition(|byte| *byte == b')')
        .ok_or_else(|| io::Error::other("invalid /proc process stat name"))?;
    let stat = std::str::from_utf8(&stat[comm_end + 1..])
        .map_err(|error| io::Error::other(format!("invalid /proc process stat suffix: {error}")))?;
    let mut fields = stat.split_ascii_whitespace();
    let state = fields
        .next()
        .filter(|state| state.len() == 1)
        .and_then(|state| state.as_bytes().first().copied())
        .ok_or_else(|| io::Error::other("missing /proc process stat state"))?;
    let _parent = fields
        .next()
        .ok_or_else(|| io::Error::other("missing /proc process stat parent"))?;
    let process_group = fields
        .next()
        .ok_or_else(|| io::Error::other("missing /proc process stat process group"))?
        .parse::<u32>()
        .map_err(|error| io::Error::other(format!("invalid /proc process group: {error}")))?;
    Ok((state, process_group))
}

#[cfg(target_os = "linux")]
fn has_live_group_processes(group: u32, leader: u32) -> io::Result<bool> {
    for entry in std::fs::read_dir("/proc")? {
        let entry = entry?;
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<u32>().ok())
        else {
            continue;
        };
        if pid == leader {
            continue;
        }

        let stat = match std::fs::read(entry.path().join("stat")) {
            Ok(stat) => stat,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        };
        let (state, process_group) = parse_process_stat(&stat)?;
        if process_group == group && !matches!(state, b'Z' | b'X' | b'x') {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn process_stat_parser_accepts_non_utf8_names() {
        assert_eq!(
            parse_process_stat(b"123 (non-utf8-\xff) name) S 1 77").unwrap(),
            (b'S', 77)
        );
    }
}

impl ProcessTree {
    #[cfg(target_os = "linux")]
    pub(crate) fn spawn(
        driver: &DefaultDriver,
        command: &mut Command,
        stdout: OutputHandle,
        stderr: OutputHandle,
    ) -> anyhow::Result<Self> {
        use std::os::unix::process::CommandExt;

        let mut child = command
            .stdin(std::process::Stdio::null())
            .stdout(stdout)
            .stderr(stderr)
            .process_group(0)
            .spawn()?;
        let pid = child.id();
        let leader_wait = match LeaderWait::new(driver, pid) {
            Ok(wait) => wait,
            Err(error) => {
                kill_group(pid)?;
                child.wait()?;
                return Err(error.into());
            }
        };
        Ok(Self {
            leader: child,
            leader_wait,
            stopped: false,
        })
    }

    #[cfg(windows)]
    pub(crate) fn spawn(
        driver: &DefaultDriver,
        command: &mut Command,
        stdout: OutputHandle,
        stderr: OutputHandle,
    ) -> anyhow::Result<Self> {
        use pal::windows::process::Builder;
        use pal::windows::process::Stdio;
        use std::os::windows::io::AsHandle;

        let job = pal::windows::job::Job::new()?;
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
            leader: pal_async::windows::PolledProcess::new(driver, process)?,
            job,
        })
    }

    #[cfg(not(any(target_os = "linux", windows)))]
    pub(crate) fn spawn(
        _driver: &DefaultDriver,
        _command: &mut Command,
        _stdout: OutputHandle,
        _stderr: OutputHandle,
    ) -> anyhow::Result<Self> {
        anyhow::bail!("filesystem workloads support Linux and Windows hosts only")
    }

    /// Waits for the command's own process to exit without reaping it.
    pub(crate) async fn wait(&mut self) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        {
            self.leader_wait.wait().await
        }
        #[cfg(windows)]
        {
            self.leader.wait().await?;
            Ok(())
        }
        #[cfg(not(any(target_os = "linux", windows)))]
        match self.never {}
    }

    /// Kills any processes left in the tree and reaps the command.
    pub(crate) async fn stop(&mut self, _driver: &DefaultDriver) -> io::Result<ExitStatus> {
        #[cfg(target_os = "linux")]
        {
            let pid = self.leader.id();
            // Keep the leader unreaped until after signaling, so its process
            // group ID cannot be reused for an unrelated process group. Repeat
            // the signal while live members remain, since a process could fork
            // just before it receives the first signal.
            kill_group(pid)?;
            self.leader_wait.wait().await?;
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            let mut timer = PolledTimer::new(_driver);
            let mut empty_scans = 0;
            loop {
                if has_live_group_processes(pid, pid)? {
                    empty_scans = 0;
                    kill_group(pid)?;
                } else {
                    empty_scans += 1;
                    if empty_scans == 2 {
                        break;
                    }
                }
                if std::time::Instant::now() >= deadline {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "benchmark process group did not terminate",
                    ));
                }
                timer.sleep(Duration::from_millis(10)).await;
            }
            let status = self.leader.wait()?;
            self.stopped = true;
            Ok(status)
        }
        #[cfg(windows)]
        {
            use std::os::windows::process::ExitStatusExt;

            let termination = self.job.terminate(1)?;
            let mut job_wait = pal_async::wait::PolledWait::new(_driver, termination)?;
            let mut timer = PolledTimer::new(_driver);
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
        #[cfg(not(any(target_os = "linux", windows)))]
        match self.never {}
    }
}

#[cfg(target_os = "linux")]
impl Drop for ProcessTree {
    fn drop(&mut self) {
        if self.stopped {
            return;
        }
        if let Err(error) = kill_group(self.leader.id()) {
            eprintln!("filesystem benchmark process group cleanup failed: {error}");
        }
        if let Err(error) = self.leader.wait() {
            eprintln!("filesystem benchmark child cleanup failed: {error}");
        }
    }
}

#[cfg(target_os = "linux")]
fn kill_group(pid: u32) -> io::Result<()> {
    // UNSAFETY: Sending SIGKILL to a command's process group.
    // SAFETY: Sending a signal has no memory-safety requirements.
    #[expect(unsafe_code)]
    let result = unsafe { libc::kill(-(pid as i32), libc::SIGKILL) };
    if result != 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::ESRCH) {
            return Err(error);
        }
    }
    Ok(())
}
