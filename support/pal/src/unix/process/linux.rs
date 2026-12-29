// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Linux process spawning.

use super::Builder;
use super::Child;
use super::FdOp;
use crate::unix::SyscallResult;
use crate::unix::errno;
use seccompiler::BpfProgram;
use std::ffi::CStr;
use std::ffi::CString;
use std::io;
use std::os::unix::prelude::*;

struct IdMap {
    contents: String,
}

impl IdMap {
    fn new(outer_id: u32) -> Self {
        Self {
            contents: format!("0 {outer_id} 1\n"),
        }
    }
}

struct CloneContext<'a> {
    executable: &'a CStr,
    argv: &'a [*const libc::c_char],
    envp: &'a [*const libc::c_char],
    result: Option<i32>,
    // TODO: refactor this to contain BorrowedFds
    fd_ops: &'a mut [(i32, FdOp)],
    setsid: bool,
    controlling_terminal: Option<BorrowedFd<'a>>,
    user_namespace_maps: Option<(IdMap, IdMap)>,
    fd_close_ranges: &'a [(u32, u32)],
    uid: Option<libc::uid_t>,
    gid: Option<libc::uid_t>,
    trace_seccomp_program: Option<&'a BpfProgram>,
}

impl Builder<'_> {
    pub(super) fn spawn_internal(
        &self,
        envp: &[CString],
        fd_ops: &mut [(i32, FdOp)],
    ) -> io::Result<Child> {
        let sandbox = self.linux_builder.sandbox.as_ref();
        let clone_flags: libc::c_int = sandbox
            .map(|config| {
                config.linux.clone_flags.try_into().map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "sandbox clone flags do not fit in Linux clone flags",
                    )
                })
            })
            .transpose()?
            .unwrap_or_default();
        if clone_flags & !SANDBOX_NAMESPACE_CLONE_FLAGS != 0 {
            // Other clone flags (for example CLONE_VM without CLONE_VFORK,
            // CLONE_FILES, CLONE_SETTLS, or CLONE_CHILD_SETTID) would break the
            // memory and descriptor-ownership assumptions of the clone call
            // below.
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "sandbox clone flags may only request new namespaces",
            ));
        }
        let map_current_user = sandbox.is_some_and(|config| config.linux.map_current_user);
        if map_current_user && clone_flags & libc::CLONE_NEWUSER == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "user namespace self-mapping requires CLONE_NEWUSER",
            ));
        }
        if map_current_user && (self.uid.is_some() || self.gid.is_some()) {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "explicit UID/GID changes are not supported with user namespace self-mapping",
            ));
        }

        // Build the null-terminated arrays for exec.
        let argv = super::c_slice_to_pointers(&self.argv);
        let envp = super::c_slice_to_pointers(envp);
        let inherited_fds = sandbox.map(inherited_fds).transpose()?;
        let fd_close_ranges = inherited_fds
            .as_deref()
            .map(fd_close_ranges)
            .transpose()?
            .unwrap_or_default();

        // The clone callback must not compile or drop heap-owned filter state.
        let trace_seccomp_program = self
            .linux_builder
            .trace_seccomp_filter
            .as_ref()
            .map(|filter| {
                BpfProgram::try_from(filter.clone()).map_err(|error| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("failed to compile tracing seccomp filter: {error}"),
                    )
                })
            })
            .transpose()?;

        let mut context = CloneContext {
            executable: &self.executable,
            argv: &argv,
            envp: &envp,
            result: None,
            fd_ops: &mut *fd_ops,
            setsid: self.linux_builder.setsid,
            controlling_terminal: self.linux_builder.controlling_terminal,
            user_namespace_maps: map_current_user.then(|| {
                // SAFETY: geteuid and getegid have no safety requirements.
                let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
                (IdMap::new(uid), IdMap::new(gid))
            }),
            fd_close_ranges: &fd_close_ranges,
            uid: self.uid,
            gid: self.gid,
            trace_seccomp_program: trace_seccomp_program.as_ref(),
        };

        // Use CLONE_VM and CLONE_VFORK so that the new process will share the
        // current address space and will block this thread until it either
        // exits or calls exec.
        //
        // Use CLONE_PIDFD to get an fd back to use for polling.
        let mut flags = clone_flags | libc::CLONE_PIDFD | libc::SIGCHLD;

        // Tracing stops the child before exec so the parent can attach ptrace.
        // Using vfork would deadlock: the parent waits for exec while the child
        // waits for the parent to resume it.
        let using_vfork = self.linux_builder.vfork && trace_seccomp_program.is_none();
        if using_vfork {
            flags |= libc::CLONE_VM | libc::CLONE_VFORK;
        }

        // SAFETY: sysconf has no safety requirements.
        let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize;

        // Common page sizes are 4KiB, 16KiB, and 64KiB. The stack size must be a multiple
        // of the page size.
        let stack_len: usize = std::cmp::max(16 * 1024, page_size);
        assert!(stack_len.is_multiple_of(page_size));

        // Create a stack with one guard page.
        let stack_len = stack_len + page_size;
        // SAFETY: creating a new mapping, which has no safety requirements.
        let stack = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                stack_len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if stack == libc::MAP_FAILED {
            return Err(errno().into());
        }
        let mmap_guard = ChildStackGuard(stack, stack_len);
        // SAFETY: The stack has been checked to be valid, and its length is more than one page.
        unsafe { libc::mprotect(stack, page_size, libc::PROT_NONE) }.syscall_result()?;
        let mut pidfd: libc::pid_t = -1;

        // SAFETY:
        // - `stack.add(stack_len)` is the one-past-the-end address of the
        //   mapping, which is the initial stack pointer for a downward-growing
        //   stack; the guard page at its base turns an overflow into a fault.
        // - `flags` contains only namespace flags (validated above),
        //   CLONE_PIDFD, SIGCHLD, and optionally CLONE_VM | CLONE_VFORK. So
        //   the kernel writes only `pidfd` (passed as the parent TID pointer
        //   that CLONE_PIDFD uses), and does not use the omitted TLS and child
        //   TID arguments.
        // - The child either has a private copy of the address space, or
        //   (CLONE_VM | CLONE_VFORK) shares it while this thread is suspended
        //   until the child execs or exits. Either way, `context` and the data
        //   it borrows are valid and not concurrently accessed while
        //   `clone_cb` uses them, and the stack is not unmapped until the
        //   child no longer runs on it (see `ChildStackGuard`).
        // - Without CLONE_FILES, the child's descriptor operations affect only
        //   its own copy of the descriptor table.
        let pid = unsafe {
            libc::clone(
                clone_cb,
                stack.add(stack_len),
                flags,
                std::ptr::from_mut(&mut context).cast(),
                &mut pidfd,
            )
        }
        .syscall_result()?;
        drop(mmap_guard);

        // SAFETY: We set the PIDFD flag, and clone returned successfully, so pidfd is now valid.
        let pidfd = unsafe { OwnedFd::from_raw_fd(pidfd) };
        let mut child = Child {
            pid,
            pidfd,
            status: None,
        };

        // This can only be done if we are vforking, without sharing another
        // type of status object we can't determine if the execve failed or
        // the process failed during early initialization.
        if using_vfork && context.result != Some(0) {
            // The new process failed without successfully calling execve. Reap
            // it and return the associated error code (which may come from
            // context or from the exit code).
            let status = child.wait().unwrap();
            let ec = context.result.unwrap_or_else(|| {
                status
                    .code()
                    .expect("child should not have failed with a signal")
            });
            return Err(io::Error::from_raw_os_error(ec));
        }

        Ok(child)
    }
}

fn inherited_fds(config: &sandbox::SandboxProcessConfig) -> io::Result<Vec<i32>> {
    let mut fds = vec![0, 1, 2];
    for raw_handle in &config.inherit_handles {
        fds.push(raw_handle.0.try_into().map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "sandbox inherited handle does not fit in a Linux file descriptor",
            )
        })?);
    }
    fds.sort_unstable();
    fds.dedup();
    Ok(fds)
}

/// Unmaps the child stack mapping on drop.
///
/// Must only hold a mapping created by `spawn_internal`, and must be dropped
/// only after the child can no longer run on that mapping in this address
/// space: after a CLONE_VFORK clone returns (the child has exec'd or exited),
/// after a clone without CLONE_VM (the child has its own copy), or if clone
/// was never called.
struct ChildStackGuard(*mut libc::c_void, usize);

impl Drop for ChildStackGuard {
    fn drop(&mut self) {
        // SAFETY: `self.0` and `self.1` describe exactly the mapping created
        // by `spawn_internal`, nothing references it any longer, and no child
        // runs on it in this address space (see the type's documentation).
        unsafe { libc::munmap(self.0, self.1) }
            .syscall_result()
            .unwrap();
    }
}

/// Runs in the cloned process to set up the process environment and exec the
/// new binary.
///
/// With CLONE_VM | CLONE_VFORK, the child shares the parent's address space
/// while the spawning thread is suspended. This function and anything it calls
/// must not allocate, deallocate, acquire locks, trace, or unwind. Borrowing
/// parent-prepared heap data is allowed, but the child must not drop its owners.
/// Only a small amount of stack space is available. Use libc directly for OS
/// operations rather than std wrappers; libc calls must also satisfy these
/// restrictions. Rich sandbox setup belongs after exec, not in this callback.
///
/// Returns the exit code for the new process. If this function does not update
/// context's result, then the exit code will be the Linux errno value
/// associated with the error.
//
// libc::clone requires a safe callback signature. The caller must still pass
// a valid, aligned CloneContext pointer and ensure exclusive access to that
// context and its mutable borrows for the duration of this callback.
extern "C" fn clone_cb(context: *mut libc::c_void) -> libc::c_int {
    // SAFETY: `spawn_internal` passes a pointer to a live CloneContext that is
    // not accessed by anything else until this callback execs or exits (see
    // above).
    let context = unsafe { &mut *(context.cast::<CloneContext<'_>>()) };

    if let Some((uid_map, gid_map)) = &context.user_namespace_maps {
        if write_proc_file(c"/proc/self/setgroups", b"deny\n") < 0 {
            return errno().0;
        }
        if write_proc_file(c"/proc/self/uid_map", uid_map.contents.as_bytes()) < 0 {
            return errno().0;
        }
        if write_proc_file(c"/proc/self/gid_map", gid_map.contents.as_bytes()) < 0 {
            return errno().0;
        }
    }

    if context.setsid {
        // SAFETY: setsid has no safety requirements.
        if unsafe { libc::setsid() } < 0 {
            return errno().0;
        }
    }

    if let Some(fd) = context.controlling_terminal {
        // SAFETY: `fd` is borrowed from the builder, so it is open in the
        // parent and thus in the child's copy of the descriptor table.
        // TIOCSCTTY takes an integer argument, not a pointer.
        if unsafe { libc::ioctl(fd.as_raw_fd(), libc::TIOCSCTTY, 0) } < 0 {
            return errno().0;
        }
    }

    // Find the maximum newfd, needed below.
    let maxfd = context.fd_ops.iter().map(|(fd, _)| *fd).max();

    if let Some(maxfd) = maxfd {
        for (newfd, op) in &mut *context.fd_ops {
            match op {
                FdOp::Close => {}
                FdOp::Dup(oldfd) => {
                    // Ensure oldfd is above the maximum newfd. This is
                    // necessary to ensure that another operation does not close
                    // an oldfd targeted by this operation.
                    if oldfd != newfd && *oldfd < maxfd {
                        // SAFETY: fcntl takes only integer arguments here and
                        // affects only the child's descriptor table. An
                        // invalid descriptor fails with EBADF.
                        let new_oldfd =
                            unsafe { libc::fcntl(*oldfd, libc::F_DUPFD_CLOEXEC, maxfd) };
                        if new_oldfd < 0 {
                            return errno().0;
                        }
                        *oldfd = new_oldfd;
                    }
                }
            }
        }

        for (newfd, op) in &*context.fd_ops {
            match op {
                FdOp::Close => {
                    // SAFETY: closing a descriptor in the child affects only
                    // the child's private descriptor table, which is about to
                    // be replaced by exec; nothing in the child uses `newfd`.
                    if unsafe { libc::close(*newfd) } < 0 {
                        return errno().0;
                    }
                }
                FdOp::Dup(oldfd) => {
                    if *newfd == *oldfd {
                        // SAFETY: fcntl takes only integer arguments here and
                        // affects only the child's descriptor table.
                        if unsafe {
                            libc::fcntl(
                                *oldfd,
                                libc::F_SETFD,
                                libc::fcntl(*oldfd, libc::F_GETFD) & !libc::FD_CLOEXEC,
                            )
                        } < 0
                        {
                            return errno().0;
                        }
                    } else {
                        // SAFETY: dup2 takes only integer arguments, and
                        // replacing `newfd` affects only the child's private
                        // descriptor table.
                        if unsafe { libc::dup2(*oldfd, *newfd) } < 0 {
                            return errno().0;
                        }
                    }
                }
            }
        }
    }

    for &(first, last) in context.fd_close_ranges {
        // SAFETY: close_range takes integer bounds and affects only the
        // calling process's file descriptor table.
        if unsafe { libc::syscall(libc::SYS_close_range, first, last, 0) } < 0 {
            return errno().0;
        }
    }

    if let Some(gid) = context.gid {
        // SAFETY: setresgid has no safety requirements.
        if unsafe { libc::setresgid(gid, gid, gid) } < 0 {
            return errno().0;
        }
    }

    if let Some(uid) = context.uid {
        // SAFETY: setresuid has no safety requirements.
        if unsafe { libc::setresuid(uid, uid, uid) } < 0 {
            return errno().0;
        }
    }

    // Stop before installing the tracing filter and executing the worker so the
    // parent can attach ptrace and capture syscalls from the start of execution.
    if context.trace_seccomp_program.is_some() {
        // SAFETY: raise has no memory-safety requirements.
        if unsafe { libc::raise(libc::SIGSTOP) } < 0 {
            return errno().0;
        }
    }

    if let Some(bpf_program) = context.trace_seccomp_program {
        if seccompiler::apply_filter(bpf_program).is_err() {
            return libc::ENOTSUP;
        }
    }

    // Update the result indicating success in case execvpe does not return.
    context.result = Some(0);
    // N.B. This will only return on error.
    // SAFETY: Arguments in the context are valid CStrings, and the two arrays
    // are properly null terminated.
    unsafe {
        libc::execvpe(
            context.executable.as_ptr(),
            context.argv.as_ptr(),
            context.envp.as_ptr(),
        )
    };
    // Update the result with the failure code.
    context.result = Some(errno().0);
    255
}

/// The clone flags that sandbox launch configurations may request.
const SANDBOX_NAMESPACE_CLONE_FLAGS: libc::c_int = libc::CLONE_NEWCGROUP
    | libc::CLONE_NEWIPC
    | libc::CLONE_NEWNET
    | libc::CLONE_NEWNS
    | libc::CLONE_NEWPID
    | libc::CLONE_NEWUSER
    | libc::CLONE_NEWUTS;

fn fd_close_ranges(allowlist: &[i32]) -> io::Result<Vec<(u32, u32)>> {
    let mut allowlist = allowlist.to_vec();
    allowlist.sort_unstable();

    let mut ranges = Vec::new();
    let mut first = 0;
    let mut previous = None;
    for fd in allowlist {
        if fd < 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "inherited file descriptor allowlist contains a negative descriptor",
            ));
        }
        if previous == Some(fd) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "inherited file descriptor allowlist contains a duplicate descriptor",
            ));
        }

        let fd = fd as u32;
        if first < fd {
            ranges.push((first, fd - 1));
        }
        first = fd + 1;
        previous = Some(fd as i32);
    }
    ranges.push((first, u32::MAX));
    Ok(ranges)
}

fn write_proc_file(path: &CStr, value: &[u8]) -> libc::c_int {
    // SAFETY: path is NUL-terminated and points to a procfs control file.
    let fd = unsafe { libc::open(path.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC) };
    if fd < 0 {
        return -1;
    }

    let mut written = 0;
    while written < value.len() {
        // SAFETY: fd is open and the remaining slice is valid for reads.
        let result =
            unsafe { libc::write(fd, value[written..].as_ptr().cast(), value.len() - written) };
        if result <= 0 {
            let saved_errno = if result == 0 { libc::EIO } else { errno().0 };
            // SAFETY: fd is open and owned by this function.
            unsafe { libc::close(fd) };
            // SAFETY: assigning errno restores the write failure for the caller.
            unsafe { *libc::__errno_location() = saved_errno };
            return -1;
        }
        written += result as usize;
    }

    // SAFETY: fd is open and owned by this function.
    unsafe { libc::close(fd) }
}

impl AsFd for Child {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.pidfd.as_fd()
    }
}

#[cfg(test)]
mod tests {
    use super::Builder;
    use super::IdMap;
    use super::fd_close_ranges;
    use super::inherited_fds;
    use seccompiler::SeccompAction;
    use seccompiler::SeccompFilter;
    use seccompiler::TargetArch;

    #[test]
    fn rejects_uncompilable_trace_filter_before_spawning() {
        #[cfg(target_arch = "x86_64")]
        let arch = TargetArch::x86_64;
        #[cfg(target_arch = "aarch64")]
        let arch = TargetArch::aarch64;

        // The rules expand beyond seccomp's 4096-instruction limit.
        let filter = SeccompFilter::new(
            (0..4096).map(|nr| (nr, Vec::new())).collect(),
            SeccompAction::Allow,
            SeccompAction::Trace(0),
            arch,
        )
        .unwrap();
        let mut command = Builder::new("/usr/bin/true");
        command.set_trace_seccomp_filter(filter);
        let error = match command.spawn() {
            Err(error) => error,
            Ok(mut child) => {
                // SAFETY: child.id() names the process spawned above.
                assert_eq!(unsafe { libc::kill(child.id(), libc::SIGKILL) }, 0);
                child.wait().unwrap();
                panic!("uncompilable tracing filter spawned a child");
            }
        };
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    }

    #[test]
    fn computes_fd_close_ranges() {
        assert_eq!(fd_close_ranges(&[]).unwrap(), [(0, u32::MAX)]);
        assert_eq!(fd_close_ranges(&[0, 1, 2, 3]).unwrap(), [(4, u32::MAX)]);
        assert_eq!(
            fd_close_ranges(&[3, 0, 7]).unwrap(),
            [(1, 2), (4, 6), (8, u32::MAX)]
        );
    }

    #[test]
    fn rejects_invalid_fd_allowlists() {
        assert_eq!(
            fd_close_ranges(&[-1]).unwrap_err().kind(),
            std::io::ErrorKind::InvalidInput
        );
        assert_eq!(
            fd_close_ranges(&[3, 3]).unwrap_err().kind(),
            std::io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn sandbox_handles_become_inherited_fds() {
        let config = sandbox::SandboxProcessConfig {
            inherit_handles: vec![sandbox::RawHandle(7), sandbox::RawHandle(3)],
            ..Default::default()
        };
        assert_eq!(inherited_fds(&config).unwrap(), [0, 1, 2, 3, 7]);
    }

    #[test]
    fn formats_single_id_map() {
        for (id, expected) in [
            (0, "0 0 1\n"),
            (1000, "0 1000 1\n"),
            (u32::MAX, "0 4294967295 1\n"),
        ] {
            let map = IdMap::new(id);
            assert_eq!(map.contents, expected);
        }
    }
}
