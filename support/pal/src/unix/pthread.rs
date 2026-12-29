// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Pthread, a handle to a Linux thread in the current process that can be
//! signalled safely, even after the thread has exited.

#![cfg(target_os = "linux")]

use std::io;

/// A thread in the current process, identified by its kernel thread ID.
///
/// Unlike a `pthread_t`, the kernel thread ID stays meaningful after the
/// thread exits, so signalling it cannot access freed thread state.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct Pthread(libc::pid_t);

impl Pthread {
    /// Gets a Pthread object initialized with the caller thread.
    pub fn current() -> Self {
        // SAFETY: gettid has no preconditions and always succeeds.
        Self(unsafe { libc::gettid() })
    }

    /// Sends a signal to Pthread's thread.
    ///
    /// The signal is directed with `tgkill` at this thread ID within the
    /// current process. If the thread has exited, this fails with `ESRCH`. If
    /// the kernel has since reused the thread ID, the signal is delivered to
    /// whichever thread in the current process now has that ID; threads in
    /// other processes are never signalled.
    ///
    /// Like `pthread_kill`, this rejects signals reserved for internal use by
    /// libc with `EINVAL`.
    pub fn signal(&self, signal: i32) -> io::Result<()> {
        // Raw tgkill would deliver libc-reserved signals (e.g. glibc's
        // SIGCANCEL and SIGSETXID), invoking libc's internal handlers without
        // the state they require.
        if (32..libc::SIGRTMIN()).contains(&signal) {
            return Err(io::Error::from_raw_os_error(libc::EINVAL));
        }
        // SAFETY: tgkill takes the process ID, thread ID and signal number by
        // value and does not access memory. Invalid arguments fail with an
        // error.
        let r = unsafe {
            libc::syscall(
                libc::SYS_tgkill,
                std::process::id() as libc::pid_t,
                self.0,
                signal,
            )
        };
        if r != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::Pthread;

    #[test]
    fn current_identifies_the_calling_thread() {
        let main = Pthread::current();
        assert_eq!(main, Pthread::current());
        let other = std::thread::spawn(Pthread::current).join().unwrap();
        assert_ne!(main, other);
    }

    #[test]
    #[cfg_attr(miri, ignore = "miri does not support tgkill")]
    fn signal_reports_errors() {
        let thread = Pthread::current();
        // Signal 0 only performs error checking.
        thread.signal(0).unwrap();
        let error = thread.signal(-1).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::EINVAL));
        // libc-reserved signals are rejected rather than delivered.
        let reserved = libc::SIGRTMIN() - 1;
        assert!(reserved >= 32, "libc reserves no realtime signals");
        let error = thread.signal(reserved).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::EINVAL));
    }

    #[test]
    #[cfg_attr(miri, ignore = "miri does not support tgkill")]
    fn signal_to_exited_thread_fails() {
        let exited = std::thread::spawn(Pthread::current).join().unwrap();
        // The join can complete before the kernel finishes tearing down the
        // thread, so it may remain signalable briefly.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        let error = loop {
            match exited.signal(0) {
                Ok(()) => {
                    assert!(
                        std::time::Instant::now() < deadline,
                        "exited thread is still signalable"
                    );
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
                Err(error) => break error,
            }
        };
        assert_eq!(error.raw_os_error(), Some(libc::ESRCH));
    }
}
