// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use pal_async::DefaultDriver;
use pal_async::driver::Driver;
use pal_async::driver::PollImpl;
use pal_async::fd::PollFdReady;
use pal_async::interest::InterestSlot;
use pal_async::interest::PollEvents;
use std::future::poll_fn;
use std::io;
use std::os::fd::AsRawFd;
use std::os::fd::FromRawFd;
use std::os::fd::OwnedFd;
use std::os::fd::RawFd;
use std::os::unix::process::CommandExt;
use std::process::Child;
use std::process::Command;
use std::process::ExitStatus;
use std::process::Stdio;
use std::task::Poll;

/// A command running in its own process group.
pub(crate) struct ProcessTree {
    leader: Child,
    leader_wait: LeaderWait,
    stopped: bool,
}

impl ProcessTree {
    pub(crate) fn spawn(
        driver: &DefaultDriver,
        command: &mut Command,
        stdout: OwnedFd,
        stderr: OwnedFd,
    ) -> anyhow::Result<Self> {
        let mut child = command
            .stdin(Stdio::null())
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

    /// Waits for the leader to exit without reaping it.
    pub(crate) async fn wait(&mut self) -> io::Result<()> {
        self.leader_wait.wait().await
    }

    /// Signals the process group and reaps the leader.
    pub(crate) async fn stop(&mut self, _driver: &DefaultDriver) -> io::Result<ExitStatus> {
        let pid = self.leader.id();
        // Keep the leader unreaped until after signaling, so its process
        // group ID cannot be reused for an unrelated process group.
        kill_group(pid)?;
        self.leader_wait.wait().await?;
        let status = self.leader.wait()?;
        self.stopped = true;
        Ok(status)
    }
}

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

struct LeaderWait {
    readiness: PollImpl<dyn PollFdReady>,
    _pidfd: OwnedFd,
}

impl LeaderWait {
    fn new(driver: &DefaultDriver, pid: u32) -> io::Result<Self> {
        let pidfd = pidfd_open(pid as i32)?;
        let readiness = driver.new_dyn_fd_ready(pidfd.as_raw_fd())?;
        Ok(Self {
            readiness,
            _pidfd: pidfd,
        })
    }

    async fn wait(&mut self) -> io::Result<()> {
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

fn pidfd_open(pid: i32) -> io::Result<OwnedFd> {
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
    Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
}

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
