// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Support for Windows job objects.

use std::io;
use std::os::windows::io::AsHandle;
use std::os::windows::io::AsRawHandle;
use std::os::windows::io::BorrowedHandle;
use std::os::windows::io::FromRawHandle;
use std::os::windows::io::OwnedHandle;
use std::ptr::null;
use std::ptr::null_mut;

/// A Windows job object.
pub struct Job(OwnedHandle);

impl Job {
    /// Returns a new anonymous job object.
    pub fn new() -> io::Result<Self> {
        // SAFETY: `CreateJobObjectW` returns an owned handle or null.
        unsafe {
            let job = windows_sys::Win32::System::JobObjects::CreateJobObjectW(null_mut(), null());
            if job.is_null() {
                return Err(io::Error::last_os_error());
            }
            Ok(OwnedHandle::from_raw_handle(job).into())
        }
    }

    /// Sets the job to terminate all attached processes when the last handle to
    /// the job is closed.
    pub fn set_terminate_on_close(&self) -> io::Result<()> {
        let mut info = windows_sys::Win32::System::JobObjects::JOBOBJECT_EXTENDED_LIMIT_INFORMATION {
            BasicLimitInformation:
                windows_sys::Win32::System::JobObjects::JOBOBJECT_BASIC_LIMIT_INFORMATION {
                    LimitFlags:
                        windows_sys::Win32::System::JobObjects::JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
                    ..Default::default()
                },
            ..Default::default()
        };
        // SAFETY: the job handle is owned by `self` and stays open for the
        // call, and `info` is readable for the supplied size of this
        // information class.
        let r = unsafe {
            windows_sys::Win32::System::JobObjects::SetInformationJobObject(
                self.0.as_raw_handle(),
                windows_sys::Win32::System::JobObjects::JobObjectExtendedLimitInformation,
                std::ptr::from_mut(&mut info).cast(),
                size_of_val(&info) as u32,
            )
        };
        if r == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Terminates every process in the job with `exit_code`.
    ///
    /// Returns a waitable token that remains valid while this job is borrowed.
    /// Waiting on the token completes after the processes terminated by this
    /// request have exited. The job is not signaled merely because all
    /// processes exit normally. Its event is sticky, so an earlier termination
    /// request may leave it signaled.
    pub fn terminate(&self, exit_code: u32) -> io::Result<JobTermination<'_>> {
        // SAFETY: `TerminateJobObject` is safe to call with a valid handle.
        let r = unsafe {
            windows_sys::Win32::System::JobObjects::TerminateJobObject(
                self.0.as_raw_handle(),
                exit_code,
            )
        };
        if r == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(JobTermination(self))
    }
}

/// A waitable job event returned after requesting termination.
///
/// This can only be obtained from [`Job::terminate`], making the condition
/// required for the job's termination event explicit. The event may already
/// be signaled if an earlier termination request completed.
#[must_use = "wait on this token to observe job termination completion"]
pub struct JobTermination<'a>(&'a Job);

impl AsHandle for JobTermination<'_> {
    fn as_handle(&self) -> BorrowedHandle<'_> {
        self.0.as_handle()
    }
}

impl AsHandle for Job {
    fn as_handle(&self) -> BorrowedHandle<'_> {
        self.0.as_handle()
    }
}

impl From<OwnedHandle> for Job {
    fn from(handle: OwnedHandle) -> Self {
        Self(handle)
    }
}

impl From<Job> for OwnedHandle {
    fn from(job: Job) -> Self {
        job.0
    }
}

#[cfg(test)]
mod tests {
    use super::Job;
    use crate::windows::process::empty_process;
    use std::os::windows::io::AsHandle;
    use std::os::windows::io::AsRawHandle;
    use test_with_tracing::test;

    #[test]
    fn terminate_signals_job_after_process_exit() {
        let child = empty_process().unwrap();
        let termination = child.job.terminate(42).unwrap();
        let job_handle = termination.as_handle().as_raw_handle();
        // SAFETY: `job_handle` is valid and remains owned by `child.job`.
        let wait_result = unsafe {
            windows_sys::Win32::System::Threading::WaitForSingleObject(job_handle, 5_000)
        };
        child.process.wait();
        assert_eq!(child.process.exit_code(), 42);
        assert_eq!(
            wait_result,
            windows_sys::Win32::Foundation::WAIT_OBJECT_0,
            "job did not become signaled after termination"
        );
    }

    #[test]
    fn terminate_signals_empty_job() {
        let job = Job::new().unwrap();
        let job_handle = job.as_handle().as_raw_handle();
        // SAFETY: `job_handle` is valid and remains owned by `job`.
        let wait_result =
            unsafe { windows_sys::Win32::System::Threading::WaitForSingleObject(job_handle, 0) };
        assert_eq!(wait_result, windows_sys::Win32::Foundation::WAIT_TIMEOUT);

        let termination = job.terminate(42).unwrap();
        let job_handle = termination.as_handle().as_raw_handle();
        // SAFETY: `job_handle` is valid and remains owned by `job`.
        let wait_result = unsafe {
            windows_sys::Win32::System::Threading::WaitForSingleObject(job_handle, 5_000)
        };
        assert_eq!(
            wait_result,
            windows_sys::Win32::Foundation::WAIT_OBJECT_0,
            "empty job did not become signaled after termination"
        );
    }
}
