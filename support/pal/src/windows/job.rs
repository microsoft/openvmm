// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Support for Windows job objects.

use super::Process;
use std::io;
use std::mem::zeroed;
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
        // SAFETY: It is safe to initialize this C structure using `zeroed`.
        let mut info = unsafe {
            windows_sys::Win32::System::JobObjects::JOBOBJECT_EXTENDED_LIMIT_INFORMATION {
                BasicLimitInformation: windows_sys::Win32::System::JobObjects::JOBOBJECT_BASIC_LIMIT_INFORMATION {
                    LimitFlags: windows_sys::Win32::System::JobObjects::JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
                    ..zeroed()
                },
                ..zeroed()
            }
        };
        // SAFETY: `SetInformationJobObject` is safe to call with a valid handle.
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
    /// This does not wait for the processes to exit.
    pub fn terminate(&self, exit_code: u32) -> io::Result<()> {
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
        Ok(())
    }

    /// Opens the processes that are currently in the job.
    ///
    /// Processes that leave the job or exit while the list is being built are
    /// omitted.
    pub fn processes(&self) -> io::Result<Vec<Process>> {
        use windows_sys::Win32::Foundation::ERROR_INVALID_PARAMETER;
        use windows_sys::Win32::Foundation::ERROR_MORE_DATA;
        use windows_sys::Win32::System::JobObjects::IsProcessInJob;
        use windows_sys::Win32::System::JobObjects::JOBOBJECT_BASIC_PROCESS_ID_LIST;
        use windows_sys::Win32::System::JobObjects::JobObjectBasicProcessIdList;
        use windows_sys::Win32::System::JobObjects::QueryInformationJobObject;
        use windows_sys::Win32::System::Threading::OpenProcess;
        use windows_sys::Win32::System::Threading::PROCESS_QUERY_LIMITED_INFORMATION;
        use windows_sys::Win32::System::Threading::PROCESS_SYNCHRONIZE;

        let first_id = std::mem::offset_of!(JOBOBJECT_BASIC_PROCESS_ID_LIST, ProcessIdList)
            / size_of::<usize>();
        let mut buffer = vec![0usize; 64];
        let ids = loop {
            // SAFETY: The buffer is writable, suitably aligned, and its size
            // in bytes is passed.
            let r = unsafe {
                QueryInformationJobObject(
                    self.0.as_raw_handle(),
                    JobObjectBasicProcessIdList,
                    buffer.as_mut_ptr().cast(),
                    size_of_val(buffer.as_slice()) as u32,
                    null_mut(),
                )
            };
            // SAFETY: The buffer is large enough for the header and suitably
            // aligned.
            let list = unsafe { &*buffer.as_ptr().cast::<JOBOBJECT_BASIC_PROCESS_ID_LIST>() };
            if r != 0 {
                let count = list.NumberOfProcessIdsInList as usize;
                break buffer[first_id..][..count].to_vec();
            }
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(ERROR_MORE_DATA as i32) {
                return Err(error);
            }
            // Leave room for processes added before the next query.
            let assigned = list.NumberOfAssignedProcesses as usize;
            buffer.resize((buffer.len() * 2).max(assigned * 2 + 1), 0);
        };

        let mut processes = Vec::with_capacity(ids.len());
        for id in ids {
            // SAFETY: `OpenProcess` returns an owned handle or null.
            let handle = unsafe {
                OpenProcess(
                    PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION,
                    0,
                    id as u32,
                )
            };
            if handle.is_null() {
                let error = io::Error::last_os_error();
                // The process has already exited and been freed.
                if error.raw_os_error() == Some(ERROR_INVALID_PARAMETER as i32) {
                    continue;
                }
                return Err(error);
            }
            // SAFETY: `handle` is a valid handle that is not owned elsewhere.
            let process = Process::from(unsafe { OwnedHandle::from_raw_handle(handle) });
            // The ID may have been reused by a process outside the job.
            let mut member = 0;
            // SAFETY: Both handles are valid and `member` is writable.
            let r = unsafe {
                IsProcessInJob(
                    process.as_handle().as_raw_handle(),
                    self.0.as_raw_handle(),
                    &mut member,
                )
            };
            if r == 0 {
                return Err(io::Error::last_os_error());
            }
            if member != 0 {
                processes.push(process);
            }
        }
        Ok(processes)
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
    use crate::windows::process::empty_process;
    use test_with_tracing::test;

    #[test]
    fn lists_and_terminates_member() {
        let child = empty_process().unwrap();
        let members = child.job.processes().unwrap();
        assert_eq!(members.len(), 1);
        let member = &members[0];
        assert_eq!(member.id(), child.process.id());

        child.job.terminate(42).unwrap();
        member.wait();
        assert_eq!(member.exit_code(), 42);
    }
}
