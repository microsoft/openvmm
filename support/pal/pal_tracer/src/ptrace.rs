// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Linux ptrace collection for child processes.

// UNSAFETY: Linux process APIs and opening O_PATH descriptors require libc calls.
#![expect(unsafe_code)]

use crate::TraceConfig;
use pal::unix::SyscallResult;
use pal::unix::while_eintr;
use seccompiler::SeccompAction;
use seccompiler::SeccompFilter;
use seccompiler::TargetArch;
use serde_json::Value;
use serde_json::json;
use std::collections::BTreeMap;
use std::collections::HashMap;
use std::ffi::c_void;
use std::fs::File;
use std::io;
use std::io::BufWriter;
use std::io::Write;
use std::mem::MaybeUninit;
use std::mem::size_of;
use std::net::Ipv4Addr;
use std::net::Ipv6Addr;
use std::os::fd::AsRawFd;
use std::os::fd::FromRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::path::PathBuf;
use std::process::ExitStatus;

const MAX_STRING_LEN: usize = 16 * 1024;
const TRACE_BUFFER_CAPACITY: usize = 256 * 1024;

// Linux UAPI bindings from include/uapi/linux/ptrace.h:
// https://github.com/torvalds/linux/blob/v6.12/include/uapi/linux/ptrace.h
// libc 0.2.184 exposes these on GNU but not musl; the kernel ABI is the same.
const PTRACE_GET_SYSCALL_INFO: libc::c_uint = 0x420e;
const PTRACE_SYSCALL_INFO_EXIT: u8 = 2;
const PTRACE_SYSCALL_INFO_SECCOMP: u8 = 3;

#[repr(C)]
#[derive(Clone, Copy)]
struct PtraceSyscallInfo {
    op: u8,
    pad: [u8; 3],
    arch: u32,
    instruction_pointer: u64,
    stack_pointer: u64,
    u: PtraceSyscallInfoData,
}

#[repr(C)]
#[derive(Clone, Copy)]
union PtraceSyscallInfoData {
    entry: PtraceSyscallInfoEntry,
    exit: PtraceSyscallInfoExit,
    seccomp: PtraceSyscallInfoSeccomp,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct PtraceSyscallInfoEntry {
    nr: u64,
    syscall_args: [u64; 6],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct PtraceSyscallInfoExit {
    sval: i64,
    is_error: u8,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct PtraceSyscallInfoSeccomp {
    nr: u64,
    syscall_args: [u64; 6],
    ret_data: u32,
}

/// Build the seccomp filter that stops profile-relevant syscalls under ptrace.
pub fn build_seccomp_filter(config: &TraceConfig) -> io::Result<SeccompFilter> {
    // Matching syscalls stop under ptrace, while every other syscall continues normally.
    let rules = config
        .syscalls
        .keys()
        .copied()
        .map(|sys_nr| (sys_nr as libc::c_long, Vec::new()))
        .collect::<BTreeMap<_, _>>();
    SeccompFilter::new(
        rules,
        SeccompAction::Allow,
        SeccompAction::Trace(0),
        target_arch(),
    )
    .map_err(|error| io::Error::other(format!("seccomp filter creation failed: {error}")))
}

fn target_arch() -> TargetArch {
    #[cfg(target_arch = "x86_64")]
    {
        TargetArch::x86_64
    }
    #[cfg(target_arch = "aarch64")]
    {
        TargetArch::aarch64
    }
}

/// Represents a child running under ptrace-based syscall tracing.
///
/// [`TracedChild::start`] retains the child handle and starts a dedicated thread
/// to perform blocking ptrace work using its PID. [`TracedChild::wait`] receives
/// the status sent by that thread after tracing finishes.
pub struct TracedChild {
    _child: pal::unix::process::Child,
    completion: Option<async_channel::Receiver<io::Result<ExitStatus>>>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ChildState {
    Untraced,
    Traced,
    Reaped,
}

impl TracedChild {
    /// Starts a dedicated ptrace thread before the child begins executing.
    pub fn start(
        child: pal::unix::process::Child,
        process_name: &str,
        config: TraceConfig,
    ) -> io::Result<Self> {
        let child_pid = child.id();
        let process_name = process_name.to_owned();
        let (send, recv) = async_channel::bounded(1);

        // ptrace is driven by blocking waitpid calls. Keep that state machine
        // on a dedicated thread and expose only its completion asynchronously.
        let spawned = std::thread::Builder::new()
            .name(format!("ptrace-{process_name}-{child_pid}"))
            .spawn(move || {
                let mut child_state = ChildState::Untraced;
                let mut tracing_result =
                    trace_process(child_pid, &process_name, &config, &mut child_state);
                if let Err(error) = &tracing_result {
                    if let Err(worker_cleanup_error) =
                        reap_child_on_trace_failure(child_pid, child_state)
                    {
                        tracing_result = Err(io::Error::other(format!(
                            "{error}; worker cleanup also failed: {worker_cleanup_error}"
                        )));
                    }
                }
                let _ = send.send_blocking(tracing_result);
            });

        if let Err(tracing_thread_spawn_error) = spawned {
            if let Err(worker_cleanup_error) =
                reap_child_on_trace_failure(child_pid, ChildState::Untraced)
            {
                return Err(io::Error::other(format!(
                    "failed to create tracing thread: {tracing_thread_spawn_error}; \
                     worker cleanup also failed: {worker_cleanup_error}"
                )));
            }

            return Err(tracing_thread_spawn_error);
        }

        Ok(Self {
            _child: child,
            completion: Some(recv),
        })
    }

    /// Waits for the worker process and its tracer to finish.
    pub async fn wait(&mut self) -> io::Result<ExitStatus> {
        self.completion
            .take()
            .expect("traced child waited more than once")
            .recv()
            .await
            .map_err(|_| io::Error::other("process tracer exited without reporting status"))?
    }
}

// Seccomp stops a thread before the selected syscall runs, so its arguments
// are available but its result is not. Keep this entry information for that
// thread until ptrace stops it again after the syscall returns.
struct PendingSyscall {
    sys_nr: u64,
    name: String,
    syscall_args: [u64; 6],
    decoded_args: Value,
    path_metadata: Option<Value>,
}

// Runs the tracing loop for one child process tree: attaches before exec,
// follows new tasks, pairs selected syscall entries with exits, and serializes
// the resulting activity as JSONL.
fn trace_process(
    child_pid: i32,
    process_name: &str,
    config: &TraceConfig,
    child_state: &mut ChildState,
) -> io::Result<ExitStatus> {
    fs_err::create_dir_all(&config.output_dir)?;

    let trace_path = config.output_dir.join(format!(
        "{}-{}.{child_pid}.jsonl",
        sanitize_name(&config.file_prefix),
        sanitize_name(process_name)
    ));

    // Batch writes so a slow output filesystem cannot stall a traced task at
    // every syscall stop. The buffer is flushed when it fills and at exit.
    let mut output = BufWriter::with_capacity(TRACE_BUFFER_CAPACITY, File::create(&trace_path)?);

    wait_for_initial_stop(child_pid, child_state)?;
    ptrace_seize(child_pid, trace_options())?;
    *child_state = ChildState::Traced;

    let initial_cwd = fd_target(child_pid, libc::AT_FDCWD as u64);

    // Release the pre-exec group stop. PTRACE_O_TRACEEXEC guarantees another
    // stop before the child's new image executes user code.
    // SAFETY: kill accepts any PID and signal value; errors are reported via errno.
    syscall_result(unsafe { libc::kill(child_pid, libc::SIGCONT) })?;

    write_event(
        &mut output,
        json!({
            "event": "trace_started",
            "pid": child_pid,
            "cwd": initial_cwd,
        }),
    )?;

    // ptrace reports stops for all followed threads and children through
    // one wait queue. The optional value tracks whether that task is between a
    // selected syscall's entry and exit stops.
    let mut tasks = HashMap::<i32, Option<PendingSyscall>>::new();
    tasks.insert(child_pid, None);

    loop {
        let mut status = 0;
        // SAFETY: status points to writable memory, and the options are valid waitpid flags.
        let tid = syscall_result(unsafe {
            libc::waitpid(-1, &mut status, libc::__WALL | libc::__WNOTHREAD)
        })?;

        if libc::WIFEXITED(status) || libc::WIFSIGNALED(status) {
            if tid == child_pid {
                *child_state = ChildState::Reaped;
            }
            write_event(
                &mut output,
                json!({
                    "event": "task_exit",
                    "pid": child_pid,
                    "tid": tid,
                    "exit_code": libc::WIFEXITED(status).then(|| libc::WEXITSTATUS(status)),
                    "signal": libc::WIFSIGNALED(status).then(|| libc::WTERMSIG(status)),
                }),
            )?;
            tasks.remove(&tid);
            if tid == child_pid {
                output.flush()?;
                return Ok(ExitStatus::from_raw(status));
            }
            continue;
        }

        if !libc::WIFSTOPPED(status) {
            continue;
        }

        let signal = libc::WSTOPSIG(status);
        let event = status >> 16;
        // Only a seccomp-selected entry switches a task to PTRACE_SYSCALL.
        // All other tasks run with PTRACE_CONT so unrelated syscalls do not
        // generate entry/exit stops.
        if signal == (libc::SIGTRAP | 0x80) {
            handle_syscall_exit(&mut output, child_pid, tid, tasks.entry(tid).or_default())?;
            ptrace_cont(tid, 0)?;
        } else if signal == libc::SIGTRAP && event == libc::PTRACE_EVENT_SECCOMP {
            handle_seccomp_stop(tid, tasks.entry(tid).or_default(), &config.syscalls)?;
            ptrace_syscall(tid, 0)?;
        } else if signal == libc::SIGTRAP && event != 0 {
            handle_ptrace_event(&mut output, child_pid, tid, event)?;
            resume_task(tid, tasks.get(&tid).is_some_and(Option::is_some), 0)?;
        } else {
            // Synthetic SIGTRAP stops were handled above; deliver real traps.
            let deliver = if signal == libc::SIGSTOP { 0 } else { signal };
            resume_task(tid, tasks.get(&tid).is_some_and(Option::is_some), deliver)?;
        }
    }
}

fn wait_for_initial_stop(pid: i32, child_state: &mut ChildState) -> io::Result<()> {
    let status = loop {
        let mut status = 0;
        // SAFETY: status is writable.
        match syscall_result(unsafe { libc::waitpid(pid, &mut status, libc::WUNTRACED) }) {
            Ok(_) => break status,
            Err(error) if error.raw_os_error() == Some(libc::EINTR) => continue,
            Err(error) => return Err(error),
        }
    };

    if libc::WIFEXITED(status) || libc::WIFSIGNALED(status) {
        *child_state = ChildState::Reaped;
    }

    if !libc::WIFSTOPPED(status) || libc::WSTOPSIG(status) != libc::SIGSTOP {
        return Err(io::Error::other(format!(
            "child {pid} did not stop before exec: status {status:#x}"
        )));
    }

    Ok(())
}

fn reap_child_on_trace_failure(child_pid: i32, child_state: ChildState) -> io::Result<()> {
    if child_state == ChildState::Reaped {
        return Ok(());
    }

    if child_pid <= 0 {
        return Err(io::Error::other("invalid cleanup process id"));
    }

    // SAFETY: child_pid identifies the worker we spawned.
    let result = syscall_result(unsafe { libc::kill(child_pid, libc::SIGKILL) });
    if let Err(error) = result {
        // Ignore ESRCH ("No such process"): kill could not find the worker PID.
        if error.raw_os_error() != Some(libc::ESRCH) {
            return Err(error);
        }
    }

    let (wait_pid, options) = if child_state == ChildState::Traced {
        // The traced worker may have child threads or child processes.
        // Wait for them as well as the main worker thread (child_pid).
        (-1, libc::__WALL | libc::__WNOTHREAD)
    } else {
        // Attachment never succeeded, so only reap the worker we spawned.
        (child_pid, 0)
    };

    // Cleans up the process tree rooted at the worker's main thread (child_pid).
    // Send SIGKILL to terminate the main thread, then repeatedly call
    // waitpid() to collect its children's termination statuses. If a child
    // is reported stopped, send SIGKILL and attempt PTRACE_CONT so it
    // can finish terminating. Waiting exclusively for child_pid could hang:
    // a child may be paused at a ptrace exit stop, while Linux delays
    // reporting the main thread's final termination until the children
    // exit. Cleanup finishes when it collects the main thread's status.
    loop {
        let mut status = 0;
        // SAFETY: status is writable, and the wait scope contains only owned children.
        match syscall_result(unsafe { libc::waitpid(wait_pid, &mut status, options) }) {
            Ok(tid) if libc::WIFEXITED(status) || libc::WIFSIGNALED(status) => {
                // waitpid reports the worker's main thread (child_pid) as exited
                // only after its other threads exit. Keep waiting if we reaped
                // a different task.
                if tid == child_pid {
                    return Ok(());
                }
            }
            Ok(tid) if libc::WIFSTOPPED(status) => {
                // Send SIGKILL, then resume the stopped task so it can finish
                // terminating. If it has already died, ptrace_cont ignores ESRCH.
                // SAFETY: tid identifies a stopped task owned by this tracer.
                if let Err(error) = syscall_result(unsafe { libc::kill(tid, libc::SIGKILL) }) {
                    if error.raw_os_error() != Some(libc::ESRCH) {
                        return Err(error);
                    }
                }
                ptrace_cont(tid, 0)?;
            }
            Ok(_) => {}
            // A signal interrupted the wait; retry instead of abandoning cleanup.
            Err(error) if error.raw_os_error() == Some(libc::EINTR) => continue,
            // No child with this PID remains for our process to wait for.
            Err(error) if error.raw_os_error() == Some(libc::ECHILD) => return Ok(()),
            Err(error) => return Err(error),
        }
    }
}

// Records process-tree changes reported by ptrace.
fn handle_ptrace_event(
    output: &mut BufWriter<File>,
    root_pid: i32,
    tid: i32,
    event: i32,
) -> io::Result<()> {
    let event_name = match event {
        libc::PTRACE_EVENT_FORK => "fork",
        libc::PTRACE_EVENT_VFORK => "vfork",
        libc::PTRACE_EVENT_CLONE => "clone",
        libc::PTRACE_EVENT_EXEC => "exec",
        libc::PTRACE_EVENT_EXIT => "exit",
        _ => "other",
    };

    let mut new_tid = None;
    if matches!(
        event,
        libc::PTRACE_EVENT_FORK | libc::PTRACE_EVENT_VFORK | libc::PTRACE_EVENT_CLONE
    ) {
        let message = ptrace_get_event_msg(tid)?;
        let child_tid = i32::try_from(message)
            .map_err(|_| io::Error::other("ptrace returned an invalid child tid"))?;
        new_tid = Some(child_tid);
    }

    write_event(
        output,
        json!({
            "event": "ptrace_event",
            "pid": root_pid,
            "tid": tid,
            "kind": event_name,
            "new_tid": new_tid,
        }),
    )
}

// Captures a selected syscall at entry, including argument data that must be
// read from the tracee before its address space can change.
fn handle_seccomp_stop(
    tid: i32,
    pending: &mut Option<PendingSyscall>,
    traced_syscall_map: &BTreeMap<libc::c_long, String>,
) -> io::Result<()> {
    let info = ptrace_get_syscall_info(tid)?;

    if info.op != PTRACE_SYSCALL_INFO_SECCOMP {
        return Err(io::Error::other(format!(
            "unexpected syscall info operation {} at seccomp stop",
            info.op
        )));
    }

    // SAFETY: op identifies the active union member.
    let entry = unsafe { info.u.seccomp };
    let sys_nr = entry.nr;
    let name = traced_syscall_map
        .get(&(sys_nr as libc::c_long))
        .ok_or_else(|| {
            io::Error::other(format!(
                "seccomp reported non-allowlisted syscall number {sys_nr}"
            ))
        })?;
    // Decode pointer arguments while the task is stopped at entry. The child
    // may change or unmap the referenced memory before the syscall returns.
    let decoded_args = decode_args(tid, sys_nr, entry.syscall_args);
    // Unlink can remove the pathname before the exit stop.
    let path_metadata = (sys_nr == libc::SYS_unlinkat as u64)
        .then(|| snapshot_path_metadata(tid, sys_nr, entry.syscall_args, &decoded_args))
        .flatten();
    *pending = Some(PendingSyscall {
        sys_nr,
        name: name.clone(),
        syscall_args: entry.syscall_args,
        decoded_args,
        path_metadata,
    });
    Ok(())
}

// Completes the syscall record with its return value, error, and elapsed time,
// then clears the per-thread entry state.
fn handle_syscall_exit(
    output: &mut BufWriter<File>,
    root_pid: i32,
    tid: i32,
    pending: &mut Option<PendingSyscall>,
) -> io::Result<()> {
    let info = ptrace_get_syscall_info(tid)?;
    if info.op != PTRACE_SYSCALL_INFO_EXIT {
        return Err(io::Error::other(format!(
            "unexpected syscall info operation {} at syscall exit stop",
            info.op
        )));
    }

    // SAFETY: op identifies the active union member.
    let exit = unsafe { info.u.exit };
    let entry = pending
        .take()
        .ok_or_else(|| io::Error::other("syscall exit stop has no pending seccomp event"))?;
    let opens_file = is_open_syscall(entry.sys_nr)
        || entry.sys_nr == libc::SYS_openat as u64
        || entry.sys_nr == libc::SYS_openat2 as u64;
    let success = exit.is_error == 0 && exit.sval >= 0;
    let path_metadata = success
        .then(|| {
            if opens_file {
                Some(populate_path_metadata(
                    Path::new(&format!("/proc/{tid}/fd/{}", exit.sval)),
                    true,
                ))
            } else {
                entry.path_metadata.or_else(|| {
                    snapshot_path_metadata(
                        tid,
                        entry.sys_nr,
                        entry.syscall_args,
                        &entry.decoded_args,
                    )
                })
            }
        })
        .flatten();
    write_event(
        output,
        json!({
            "event": "syscall",
            "pid": root_pid,
            "tid": tid,
            "syscall": entry.name,
            "sys_nr": entry.sys_nr,
            "args": entry.syscall_args,
            "decoded_args": entry.decoded_args,
            "path_metadata": path_metadata,
            "result": exit.sval,
            "errno": (exit.is_error != 0).then(|| -exit.sval),
        }),
    )?;
    Ok(())
}

fn populate_path_metadata(source: &Path, follow_symlinks: bool) -> Value {
    let mut snapshot = json!({"type": "unknown", "is_exec": null, "path": null});
    let Ok(source) = std::ffi::CString::new(source.as_os_str().as_bytes()) else {
        return snapshot;
    };
    // OpenOptions masks out O_ACCMODE, which includes O_PATH on musl.
    let flags = libc::O_PATH | libc::O_CLOEXEC | if follow_symlinks { 0 } else { libc::O_NOFOLLOW };
    let Ok(fd) = while_eintr(|| {
        // SAFETY: source is NUL-terminated, and these flags do not require a mode argument.
        unsafe { libc::open(source.as_ptr(), flags) }.syscall_result()
    }) else {
        return snapshot;
    };
    // SAFETY: open returned a new descriptor owned by this function.
    let file = unsafe { File::from_raw_fd(fd) };
    if let Ok(metadata) = file.metadata() {
        let mode = metadata.mode();
        snapshot["type"] = json!(match mode & libc::S_IFMT {
            libc::S_IFREG => "regular_file",
            libc::S_IFDIR => "directory",
            libc::S_IFCHR => "character_device",
            libc::S_IFBLK => "block_device",
            libc::S_IFIFO => "fifo",
            libc::S_IFSOCK => "socket",
            libc::S_IFLNK => "symlink",
            _ => "other",
        });
        snapshot["is_exec"] = json!(mode & 0o111 != 0);
    }
    snapshot["path"] = json!(
        fs_err::read_link(format!("/proc/self/fd/{}", file.as_raw_fd()))
            .ok()
            .and_then(|path| path.into_os_string().into_string().ok())
    );
    snapshot
}

fn snapshot_path_metadata(
    tid: i32,
    sys_nr: u64,
    syscall_args: [u64; 6],
    decoded: &Value,
) -> Option<Value> {
    let path = decoded["path"].as_str()?;
    let dirfd = if is_open_syscall(sys_nr) {
        libc::AT_FDCWD
    } else {
        syscall_args[0] as libc::c_int
    };
    if path.is_empty() && dirfd != libc::AT_FDCWD {
        return Some(populate_path_metadata(
            Path::new(&format!("/proc/{tid}/fd/{dirfd}")),
            true,
        ));
    }
    let source: PathBuf = if Path::new(path).is_absolute() {
        Path::new(&format!("/proc/{tid}/root")).join(path.trim_start_matches('/'))
    } else {
        let base = if dirfd == libc::AT_FDCWD {
            format!("/proc/{tid}/cwd")
        } else {
            format!("/proc/{tid}/fd/{dirfd}")
        };
        Path::new(&base).join(path)
    };
    let nofollow = !path.is_empty()
        && (sys_nr == libc::SYS_readlinkat as u64
            || sys_nr == libc::SYS_unlinkat as u64
            || ((sys_nr == libc::SYS_faccessat2 as u64 || sys_nr == libc::SYS_newfstatat as u64)
                && syscall_args[3] & libc::AT_SYMLINK_NOFOLLOW as u64 != 0)
            || (sys_nr == libc::SYS_statx as u64
                && syscall_args[2] & libc::AT_SYMLINK_NOFOLLOW as u64 != 0));
    Some(populate_path_metadata(&source, !nofollow))
}

fn is_open_syscall(sys_nr: u64) -> bool {
    sandbox::nr_for_name("open").is_some_and(|nr| sys_nr == nr as u64)
}

// Converts policy-relevant pointer arguments into stable trace data. Keeping
// this decoding in the tracer lets the profile builder operate entirely on
// JSON without reading child memory.
fn decode_args(tid: i32, sys_nr: u64, syscall_args: [u64; 6]) -> Value {
    // Raw register arguments are always emitted. Decode only data needed for
    // filesystem and network policy generation; unreadable tracee memory is
    // represented by a null decoded value rather than aborting collection.
    let (path_address, dirfd) = if is_open_syscall(sys_nr) {
        (Some(syscall_args[0]), libc::AT_FDCWD as i64 as u64)
    } else if sys_nr == libc::SYS_openat as u64
        || sys_nr == libc::SYS_openat2 as u64
        || sys_nr == libc::SYS_newfstatat as u64
        || sys_nr == libc::SYS_statx as u64
        || sys_nr == libc::SYS_readlinkat as u64
        || sys_nr == libc::SYS_faccessat as u64
        || sys_nr == libc::SYS_faccessat2 as u64
        || sys_nr == libc::SYS_mkdirat as u64
        || sys_nr == libc::SYS_unlinkat as u64
    {
        (Some(syscall_args[1]), syscall_args[0])
    } else {
        (None, syscall_args[0])
    };

    if let Some(path) = path_address.and_then(|address| read_c_string(tid, address).ok()) {
        let uses_descriptor =
            if sys_nr == libc::SYS_newfstatat as u64 || sys_nr == libc::SYS_faccessat2 as u64 {
                syscall_args[3] & libc::AT_EMPTY_PATH as u64 != 0
            } else if sys_nr == libc::SYS_statx as u64 {
                syscall_args[2] & libc::AT_EMPTY_PATH as u64 != 0
            } else {
                sys_nr == libc::SYS_readlinkat as u64
            };
        let mut decoded = json!({
            "path_base": path_base(tid, dirfd, Some(&path), uses_descriptor),
            "path": path,
        });
        if sys_nr == libc::SYS_openat2 as u64 {
            decoded["flags"] = json!(read_openat2_flags(tid, syscall_args[2], syscall_args[3]));
        }
        return decoded;
    }

    let socket_address = if sys_nr == libc::SYS_bind as u64 || sys_nr == libc::SYS_connect as u64 {
        Some((syscall_args[1], syscall_args[2]))
    } else if sys_nr == libc::SYS_sendto as u64 {
        Some((syscall_args[4], syscall_args[5]))
    } else {
        None
    };
    if let Some((address, length)) = socket_address {
        return decode_socket_address(tid, address, length).unwrap_or(Value::Null);
    }

    Value::Null
}

// Capture the directory for a relative pathname, or the descriptor's object
// for an empty pathname when the syscall supports descriptor-based access.
fn path_base(tid: i32, dirfd: u64, path: Option<&str>, uses_descriptor: bool) -> Option<String> {
    let path = Path::new(path?);
    if path.as_os_str().is_empty() {
        return uses_descriptor.then(|| fd_target(tid, dirfd)).flatten();
    }
    if path.is_absolute() {
        return None;
    }

    let base = fd_target(tid, dirfd)?;
    if !Path::new(&base).is_absolute() || base.ends_with(" (deleted)") {
        return None;
    }
    Some(base)
}

fn fd_target(tid: i32, dirfd: u64) -> Option<String> {
    // dirfd is an int, even when the syscall register contains a sign-extended value.
    let dirfd = dirfd as libc::c_int;
    let link = if dirfd == libc::AT_FDCWD {
        format!("/proc/{tid}/cwd")
    } else {
        format!("/proc/{tid}/fd/{dirfd}")
    };
    fs_err::read_link(link)
        .ok()?
        .into_os_string()
        .into_string()
        .ok()
}

fn decode_socket_address(tid: i32, address: u64, length: u64) -> io::Result<Value> {
    // The length originates in the tracee. sockaddr_storage bounds the read
    // while still covering every socket address representation decoded here.
    let length = usize::try_from(length)
        .unwrap_or(usize::MAX)
        .min(size_of::<libc::sockaddr_storage>());
    let bytes = read_process_memory(tid, address, length)?;
    parse_socket_address(&bytes)
        .map(|(family, address, port)| {
            json!({
                "socket_address": {
                    "family": family,
                    "address": address,
                    "port": port,
                }
            })
        })
        .ok_or_else(|| io::Error::other("unsupported or truncated socket address"))
}

fn parse_socket_address(bytes: &[u8]) -> Option<(&'static str, String, u16)> {
    let family = u16::from_ne_bytes(bytes.get(..2)?.try_into().ok()?);
    if family == libc::AF_INET as u16 {
        let port = u16::from_be_bytes(bytes.get(2..4)?.try_into().ok()?);
        let address = Ipv4Addr::new(
            *bytes.get(4)?,
            *bytes.get(5)?,
            *bytes.get(6)?,
            *bytes.get(7)?,
        );
        Some(("AF_INET", address.to_string(), port))
    } else if family == libc::AF_INET6 as u16 {
        let port = u16::from_be_bytes(bytes.get(2..4)?.try_into().ok()?);
        let address = Ipv6Addr::from(<[u8; 16]>::try_from(bytes.get(8..24)?).ok()?);
        Some(("AF_INET6", address.to_string(), port))
    } else {
        None
    }
}

fn read_openat2_flags(tid: i32, address: u64, size: u64) -> Option<u64> {
    // Read only the original open_how layout, even if a future caller supplies more.
    const OPEN_HOW_SIZE: usize = size_of::<[u64; 3]>();
    if size < OPEN_HOW_SIZE as u64 {
        return None;
    }
    let how: [u8; OPEN_HOW_SIZE] = read_process_memory(tid, address, OPEN_HOW_SIZE)
        .ok()?
        .try_into()
        .ok()?;
    Some(u64::from_ne_bytes(how[..size_of::<u64>()].try_into().ok()?))
}

fn read_c_string(tid: i32, address: u64) -> io::Result<String> {
    // Trace inputs are not trusted to contain a terminator. Bound the snapshot
    // so malformed pointers cannot cause an unbounded allocation or read.
    let mut bytes = read_process_memory(tid, address, MAX_STRING_LEN)?;
    let end = bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(bytes.len());
    bytes.truncate(end);
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

// Copies argument data from a stopped tracee without changing its registers or
// injecting operations into the child.
fn read_process_memory(tid: i32, address: u64, length: usize) -> io::Result<Vec<u8>> {
    if address == 0 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "null address"));
    }
    if length == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "zero-length read",
        ));
    }

    let mut bytes = vec![0u8; length];
    let local = libc::iovec {
        iov_base: bytes.as_mut_ptr().cast(),
        iov_len: bytes.len(),
    };
    let remote = libc::iovec {
        iov_base: address as usize as *mut c_void,
        iov_len: bytes.len(),
    };
    // The tracee is stopped, so this captures a stable snapshot without
    // injecting helper code or changing the child's address space.
    // SAFETY: local describes the writable byte buffer, and remote is interpreted
    // by the kernel in the tracee's address space.
    let count = syscall_result(unsafe { libc::process_vm_readv(tid, &local, 1, &remote, 1, 0) })?;
    bytes.truncate(count as usize);
    Ok(bytes)
}

fn trace_options() -> libc::c_long {
    // Follow all process/thread creation so activity cannot escape the child
    // trace, and terminate tracees if the tracer itself unexpectedly exits.
    (libc::PTRACE_O_TRACESYSGOOD
        | libc::PTRACE_O_TRACEFORK
        | libc::PTRACE_O_TRACEVFORK
        | libc::PTRACE_O_TRACECLONE
        | libc::PTRACE_O_TRACEEXEC
        | libc::PTRACE_O_TRACEEXIT
        | libc::PTRACE_O_TRACESECCOMP
        | libc::PTRACE_O_EXITKILL) as libc::c_long
}

fn resume_task(tid: i32, awaiting_syscall_exit: bool, signal: i32) -> io::Result<()> {
    // PTRACE_SYSCALL is used only long enough to collect the return value for a
    // selected syscall; otherwise the task runs until its next real event.
    if awaiting_syscall_exit {
        ptrace_syscall(tid, signal)
    } else {
        ptrace_cont(tid, signal)
    }
}

fn ptrace_seize(pid: i32, options: libc::c_long) -> io::Result<()> {
    // SAFETY: PTRACE_SEIZE ignores the `addr` argument and reads only option bits
    // from the `data` argument, so the kernel does not access tracer memory at all.
    unsafe {
        ptrace(
            libc::PTRACE_SEIZE as _,
            pid,
            std::ptr::null_mut(),
            options as usize as *mut c_void,
        )
    }
}

fn ptrace_cont(tid: i32, signal: i32) -> io::Result<()> {
    ptrace_resume(PtraceResume::Cont, tid, signal)
}

fn ptrace_syscall(tid: i32, signal: i32) -> io::Result<()> {
    ptrace_resume(PtraceResume::Syscall, tid, signal)
}

enum PtraceResume {
    Cont,
    Syscall,
}

fn ptrace_resume(request: PtraceResume, tid: i32, signal: i32) -> io::Result<()> {
    let request = match request {
        PtraceResume::Cont => libc::PTRACE_CONT,
        PtraceResume::Syscall => libc::PTRACE_SYSCALL,
    };
    // SAFETY: PTRACE_CONT and PTRACE_SYSCALL ignore the `addr` argument and read
    // only a signal number from the `data` argument, so the kernel does not access
    // tracer memory at all.
    let result = unsafe {
        ptrace(
            request as _,
            tid,
            std::ptr::null_mut(),
            signal as usize as *mut c_void,
        )
    };
    // A task may exit between waitpid reporting its stop and this resume.
    // Treat that race as normal completion; all other ptrace errors are fatal.
    match result {
        Err(error) if error.raw_os_error() == Some(libc::ESRCH) => Ok(()),
        result => result,
    }
}

fn ptrace_get_event_msg(tid: i32) -> io::Result<libc::c_ulong> {
    let mut message: libc::c_ulong = 0;
    // SAFETY: PTRACE_GETEVENTMSG writes one `unsigned long` to the `data`
    // argument, which points to `message`, a writable `c_ulong`, so the kernel
    // writes only within `message`.
    unsafe {
        ptrace(
            libc::PTRACE_GETEVENTMSG as _,
            tid,
            std::ptr::null_mut(),
            std::ptr::from_mut(&mut message).cast(),
        )?;
    }
    Ok(message)
}

fn ptrace_get_syscall_info(tid: i32) -> io::Result<PtraceSyscallInfo> {
    let mut info = MaybeUninit::<PtraceSyscallInfo>::zeroed();
    let size = size_of::<PtraceSyscallInfo>();
    // SAFETY: the kernel writes at most `size` bytes (the `addr` argument) into
    // `info` (the `data` argument), which is `size` bytes long.
    unsafe {
        ptrace(
            PTRACE_GET_SYSCALL_INFO,
            tid,
            size as *mut c_void,
            info.as_mut_ptr().cast(),
        )?;
    }
    // SAFETY: the buffer is zero-initialized and the kernel fills in `info`.
    Ok(unsafe { info.assume_init() })
}

/// Issues a raw ptrace request.
///
/// # Safety
///
/// The `address` and `data` arguments must satisfy the requirements of
/// `request` as described in ptrace(2). When `request` makes the kernel write
/// to tracer memory, the pointer argument must be valid for writes of the size
/// that `request` requires.
unsafe fn ptrace(
    request: libc::c_uint,
    pid: i32,
    address: *mut c_void,
    data: *mut c_void,
) -> io::Result<()> {
    // GNU takes c_uint requests, musl takes c_int. All requests used here fit
    // both types; normalize to c_uint internally and cast at the libc boundary.
    // SAFETY: the caller guarantees that the `address` and `data` arguments are
    // valid for `request`; kernel errors are returned through errno.
    let result = unsafe { libc::ptrace(request as _, pid, address, data) };
    if result < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn syscall_result<T>(result: T) -> io::Result<T>
where
    T: Copy + PartialOrd + From<i8>,
{
    if result < T::from(0) {
        Err(io::Error::last_os_error())
    } else {
        Ok(result)
    }
}

fn write_event(output: &mut BufWriter<File>, event: Value) -> io::Result<()> {
    serde_json::to_writer(&mut *output, &event)?;
    output.write_all(b"\n")
}

fn sanitize_name(name: &str) -> String {
    name.chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() || matches!(character, '-' | '_') {
                character
            } else {
                '_'
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::BufRead;
    use std::mem::align_of;
    use std::mem::offset_of;
    use std::os::fd::AsFd;
    use std::os::fd::AsRawFd;
    use std::os::fd::BorrowedFd;
    use std::os::unix::fs::PermissionsExt;
    use test_with_tracing::test;

    #[test]
    fn ptrace_syscall_info_matches_linux_abi() {
        assert_eq!(size_of::<PtraceSyscallInfo>(), 88);
        assert_eq!(align_of::<PtraceSyscallInfo>(), 8);
        assert_eq!(offset_of!(PtraceSyscallInfo, op), 0);
        assert_eq!(offset_of!(PtraceSyscallInfo, arch), 4);
        assert_eq!(offset_of!(PtraceSyscallInfo, instruction_pointer), 8);
        assert_eq!(offset_of!(PtraceSyscallInfo, stack_pointer), 16);
        assert_eq!(offset_of!(PtraceSyscallInfo, u), 24);
        assert_eq!(offset_of!(PtraceSyscallInfo, u.entry.nr), 24);
        assert_eq!(offset_of!(PtraceSyscallInfo, u.entry.syscall_args), 32);
        assert_eq!(offset_of!(PtraceSyscallInfo, u.exit.sval), 24);
        assert_eq!(offset_of!(PtraceSyscallInfo, u.exit.is_error), 32);
        assert_eq!(offset_of!(PtraceSyscallInfo, u.seccomp.nr), 24);
        assert_eq!(offset_of!(PtraceSyscallInfo, u.seccomp.syscall_args), 32);
        assert_eq!(offset_of!(PtraceSyscallInfo, u.seccomp.ret_data), 80);
    }

    #[cfg(target_env = "gnu")]
    #[test]
    fn ptrace_syscall_info_matches_libc() {
        assert_eq!(PTRACE_GET_SYSCALL_INFO, libc::PTRACE_GET_SYSCALL_INFO);
        assert_eq!(PTRACE_SYSCALL_INFO_EXIT, libc::PTRACE_SYSCALL_INFO_EXIT);
        assert_eq!(
            PTRACE_SYSCALL_INFO_SECCOMP,
            libc::PTRACE_SYSCALL_INFO_SECCOMP
        );
        assert_eq!(
            size_of::<PtraceSyscallInfo>(),
            size_of::<libc::ptrace_syscall_info>()
        );
        assert_eq!(
            align_of::<PtraceSyscallInfo>(),
            align_of::<libc::ptrace_syscall_info>()
        );

        macro_rules! assert_field_offset {
            ($($field:ident).+) => {
                assert_eq!(
                    offset_of!(PtraceSyscallInfo, $($field).+),
                    offset_of!(libc::ptrace_syscall_info, $($field).+),
                    stringify!($($field).+),
                );
            };
        }

        assert_field_offset!(op);
        assert_field_offset!(arch);
        assert_field_offset!(instruction_pointer);
        assert_field_offset!(stack_pointer);
        assert_field_offset!(u);
        assert_field_offset!(u.entry.nr);
        assert_eq!(
            offset_of!(PtraceSyscallInfo, u.entry.syscall_args),
            offset_of!(libc::ptrace_syscall_info, u.entry.args),
        );
        assert_field_offset!(u.exit.sval);
        assert_field_offset!(u.exit.is_error);
        assert_field_offset!(u.seccomp.nr);
        assert_eq!(
            offset_of!(PtraceSyscallInfo, u.seccomp.syscall_args),
            offset_of!(libc::ptrace_syscall_info, u.seccomp.args),
        );
        assert_field_offset!(u.seccomp.ret_data);
    }

    #[test]
    fn process_names_are_safe_for_file_names() {
        assert_eq!(sanitize_name("vm"), "vm");
        assert_eq!(sanitize_name("worker/name"), "worker_name");
    }

    #[test]
    fn parses_ipv4_socket_address() {
        let mut bytes = [0u8; 8];
        bytes[..2].copy_from_slice(&(libc::AF_INET as u16).to_ne_bytes());
        bytes[2..4].copy_from_slice(&8080u16.to_be_bytes());
        bytes[4..].copy_from_slice(&[127, 0, 0, 1]);

        assert_eq!(
            parse_socket_address(&bytes),
            Some(("AF_INET", "127.0.0.1".to_string(), 8080))
        );
    }

    #[test]
    fn parses_ipv6_socket_address() {
        let mut bytes = [0u8; 24];
        bytes[..2].copy_from_slice(&(libc::AF_INET6 as u16).to_ne_bytes());
        bytes[2..4].copy_from_slice(&443u16.to_be_bytes());
        bytes[23] = 1;

        assert_eq!(
            parse_socket_address(&bytes),
            Some(("AF_INET6", "::1".to_string(), 443))
        );
    }

    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    #[test]
    fn decodes_open_path_and_cwd_base() {
        let tid = std::process::id() as i32;
        let cwd = std::env::current_dir().unwrap();
        for path in [c"relative/data", c"/etc/hosts", c""] {
            let decoded = decode_args(
                tid,
                libc::SYS_open as u64,
                [
                    path.as_ptr() as u64,
                    (libc::O_RDWR | libc::O_CREAT) as u64,
                    0o640,
                    0,
                    0,
                    0,
                ],
            );
            assert_eq!(decoded["path"], path.to_str().unwrap());
            if path == c"relative/data" {
                assert_eq!(decoded["path_base"], cwd.to_str().unwrap());
            } else {
                assert!(decoded["path_base"].is_null());
            }
            assert!(decoded.get("path_target").is_none());
        }
        assert!(decode_args(tid, libc::SYS_open as u64, [0; 6]).is_null());
    }

    #[test]
    fn decodes_relative_path_bases() {
        let dir = tempfile::tempdir().unwrap();
        let directory = File::open(dir.path()).unwrap();
        let tid = std::process::id() as i32;
        let cwd = std::env::current_dir().unwrap();
        let directory_path = fs_err::canonicalize(dir.path()).unwrap();
        let path = c"glibc-hwcaps/x86-64-v2/libgcc_s.so.1";

        for (dirfd, expected) in [
            (libc::AT_FDCWD as u32 as u64, &cwd),
            (libc::AT_FDCWD as i64 as u64, &cwd),
            (directory.as_raw_fd() as u64, &directory_path),
        ] {
            let decoded = decode_args(
                tid,
                libc::SYS_openat as u64,
                [dirfd, path.as_ptr() as u64, 0, 0, 0, 0],
            );
            assert_eq!(decoded["path"], path.to_str().unwrap());
            assert_eq!(decoded["path_base"], expected.to_str().unwrap());
            let serialized = serde_json::to_string(&decoded).unwrap();
            assert!(
                serialized.find("\"path_base\":").unwrap() < serialized.find("\"path\":").unwrap()
            );
        }

        for (dirfd, path) in [
            (directory.as_raw_fd() as u64, c"/absolute/library.so"),
            (directory.as_raw_fd() as u64, c""),
            (u32::MAX as u64, c"relative"),
        ] {
            let decoded = decode_args(
                tid,
                libc::SYS_openat as u64,
                [dirfd, path.as_ptr() as u64, 0, 0, 0, 0],
            );
            assert_eq!(decoded["path"], path.to_str().unwrap());
            assert!(decoded["path_base"].is_null());
        }
    }

    #[test]
    fn decodes_openat2_path_and_flags() {
        let dir = tempfile::tempdir().unwrap();
        let directory = File::open(dir.path()).unwrap();
        let tid = std::process::id() as i32;
        let path = c"relative/data";
        let how = [(libc::O_RDWR | libc::O_CREAT) as u64, 0o640, 0];
        for size in [size_of_val(&how) as u64, u64::MAX] {
            let decoded = decode_args(
                tid,
                libc::SYS_openat2 as u64,
                [
                    directory.as_raw_fd() as u64,
                    path.as_ptr() as u64,
                    how.as_ptr() as u64,
                    size,
                    0,
                    0,
                ],
            );
            assert_eq!(decoded["path"], "relative/data");
            assert_eq!(
                decoded["path_base"],
                fs_err::canonicalize(dir.path()).unwrap().to_str().unwrap()
            );
            assert_eq!(decoded["flags"], how[0]);
        }
    }

    #[test]
    fn openat2_invalid_how_preserves_path_without_flags() {
        let tid = std::process::id() as i32;
        let how = [libc::O_RDWR as u64, 0, 0];
        for (address, size) in [
            (how.as_ptr() as u64, 0),
            (how.as_ptr() as u64, 7),
            (how.as_ptr() as u64, 23),
            (0, 24),
            (1, 24),
        ] {
            let decoded = decode_args(
                tid,
                libc::SYS_openat2 as u64,
                [
                    libc::AT_FDCWD as i64 as u64,
                    c"/example".as_ptr() as u64,
                    address,
                    size,
                    0,
                    0,
                ],
            );
            assert_eq!(decoded["path"], "/example");
            assert!(decoded["flags"].is_null());
        }
    }

    #[test]
    fn openat2_partial_how_is_not_decoded() {
        // SAFETY: sysconf has no pointer arguments.
        let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize;
        // SAFETY: request a private anonymous allocation owned by this test.
        let mapping = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                page_size * 2,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert_ne!(mapping, libc::MAP_FAILED);
        // SAFETY: the second page is aligned and belongs to this allocation.
        let result =
            unsafe { libc::mprotect(mapping.byte_add(page_size), page_size, libc::PROT_NONE) };
        assert_eq!(result, 0);
        let flags = read_openat2_flags(
            std::process::id() as i32,
            mapping as u64 + page_size as u64 - 16,
            24,
        );
        // SAFETY: release exactly the allocation made above.
        assert_eq!(unsafe { libc::munmap(mapping, page_size * 2) }, 0);
        assert!(flags.is_none());
    }

    #[test]
    fn decodes_empty_path_descriptor_targets() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let directory = File::open(dir.path()).unwrap();
        let tid = std::process::id() as i32;
        let file_path = fs_err::canonicalize(file.path()).unwrap();
        let directory_path = fs_err::canonicalize(dir.path()).unwrap();
        let cwd = std::env::current_dir().unwrap();

        for (dirfd, expected) in [
            (file.as_raw_fd() as u64, &file_path),
            (directory.as_raw_fd() as u64, &directory_path),
            (libc::AT_FDCWD as u32 as u64, &cwd),
            (libc::AT_FDCWD as i64 as u64, &cwd),
        ] {
            for (sys_nr, flags_index) in [
                (libc::SYS_newfstatat, Some(3)),
                (libc::SYS_statx, Some(2)),
                (libc::SYS_faccessat2, Some(3)),
                (libc::SYS_readlinkat, None),
            ] {
                let mut syscall_args = [dirfd, c"".as_ptr() as u64, 0, 0, 0, 0];
                if let Some(index) = flags_index {
                    syscall_args[index] = libc::AT_EMPTY_PATH as u64;
                }
                let decoded = decode_args(tid, sys_nr as u64, syscall_args);
                assert_eq!(decoded["path"], "");
                assert_eq!(decoded["path_base"], expected.to_str().unwrap());
                assert!(decoded.get("path_target").is_none());
            }
        }
    }

    #[test]
    fn empty_path_targets_require_descriptor_semantics() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let tid = std::process::id() as i32;
        let dirfd = file.as_raw_fd() as u64;
        for sys_nr in [
            libc::SYS_newfstatat,
            libc::SYS_statx,
            libc::SYS_faccessat2,
            libc::SYS_openat,
        ] {
            let decoded = decode_args(tid, sys_nr as u64, [dirfd, c"".as_ptr() as u64, 0, 0, 0, 0]);
            assert_eq!(decoded["path"], "");
            assert!(decoded["path_base"].is_null());
            assert!(decoded.get("path_target").is_none());
        }
        for (sys_nr, dirfd, path) in [
            (libc::SYS_faccessat, dirfd, c""),
            (libc::SYS_newfstatat, u32::MAX as u64, c""),
            (libc::SYS_newfstatat, dirfd, c"relative"),
        ] {
            let decoded = decode_args(
                tid,
                sys_nr as u64,
                [
                    dirfd,
                    path.as_ptr() as u64,
                    0,
                    libc::AT_EMPTY_PATH as u64,
                    0,
                    0,
                ],
            );
            assert_eq!(decoded["path"], path.to_str().unwrap());
            if path == c"relative" {
                assert_eq!(
                    decoded["path_base"],
                    fs_err::canonicalize(file.path()).unwrap().to_str().unwrap()
                );
            } else {
                assert!(decoded["path_base"].is_null());
            }
            assert!(decoded.get("path_target").is_none());
        }
    }

    #[test]
    fn retains_non_path_and_deleted_descriptor_targets() {
        let tid = std::process::id() as i32;
        let (socket, _peer) = std::os::unix::net::UnixStream::pair().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("deleted");
        let file = File::create(&path).unwrap();
        let file_path = fs_err::canonicalize(&path).unwrap();
        fs_err::remove_file(&path).unwrap();
        for (dirfd, expected) in [
            (
                socket.as_raw_fd() as u64,
                fs_err::read_link(format!("/proc/{tid}/fd/{}", socket.as_raw_fd()))
                    .unwrap()
                    .into_os_string()
                    .into_string()
                    .unwrap(),
            ),
            (
                file.as_raw_fd() as u64,
                format!("{} (deleted)", file_path.display()),
            ),
        ] {
            let decoded = decode_args(
                tid,
                libc::SYS_newfstatat as u64,
                [
                    dirfd,
                    c"".as_ptr() as u64,
                    0,
                    libc::AT_EMPTY_PATH as u64,
                    0,
                    0,
                ],
            );
            assert_eq!(decoded["path"], "");
            assert_eq!(decoded["path_base"], expected);
            assert!(decoded.get("path_target").is_none());
        }
    }

    #[test]
    fn populates_metadata_through_descriptors() {
        let dir = tempfile::tempdir().unwrap();
        let file = tempfile::NamedTempFile::new_in(dir.path()).unwrap();
        let directory = File::open(dir.path()).unwrap();
        let tid = std::process::id();
        for (fd, expected_type, expected_path) in [
            (file.as_raw_fd(), "regular_file", file.path()),
            (directory.as_raw_fd(), "directory", dir.path()),
        ] {
            let snapshot = populate_path_metadata(Path::new(&format!("/proc/{tid}/fd/{fd}")), true);
            assert_eq!(snapshot["type"], expected_type);
            assert_eq!(
                snapshot["path"],
                fs_err::canonicalize(expected_path)
                    .unwrap()
                    .to_str()
                    .unwrap()
            );
            assert_eq!(snapshot.as_object().unwrap().len(), 3);
        }
        for mode in [0o644, 0o100, 0o010, 0o001] {
            file.as_file()
                .set_permissions(std::fs::Permissions::from_mode(mode))
                .unwrap();
            let snapshot = populate_path_metadata(
                Path::new(&format!("/proc/{tid}/fd/{}", file.as_raw_fd())),
                true,
            );
            assert_eq!(snapshot["is_exec"], mode & 0o111 != 0);
        }
        let original = fs_err::canonicalize(file.path()).unwrap();
        fs_err::remove_file(file.path()).unwrap();
        let snapshot = populate_path_metadata(
            Path::new(&format!("/proc/{tid}/fd/{}", file.as_raw_fd())),
            true,
        );
        assert_eq!(
            snapshot["path"],
            format!("{} (deleted)", original.display())
        );
        assert_eq!(
            populate_path_metadata(Path::new("/proc/self/fd/-1"), true),
            json!({"type": "unknown", "is_exec": null, "path": null})
        );
    }

    #[test]
    fn snapshots_paths_with_stat_and_symlink_semantics() {
        let dir = tempfile::tempdir().unwrap();
        let file = tempfile::NamedTempFile::new_in(dir.path()).unwrap();
        file.as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o640))
            .unwrap();
        let alias = dir.path().join("alias");
        std::os::unix::fs::symlink(file.path(), &alias).unwrap();
        let parent_alias = dir.path().join("parent-alias");
        std::os::unix::fs::symlink(dir.path(), &parent_alias).unwrap();
        let requested_child = parent_alias.join(file.path().file_name().unwrap());
        for follow_symlinks in [true, false] {
            let snapshot = populate_path_metadata(&requested_child, follow_symlinks);
            assert_eq!(snapshot["path"], file.path().to_str().unwrap());
            assert_eq!(snapshot["type"], "regular_file");
            assert_eq!(snapshot["is_exec"], false);
        }
        let directory = File::open(dir.path()).unwrap();
        let tid = std::process::id() as i32;
        for (sys_nr, flags_index, nofollow) in [
            (libc::SYS_newfstatat, 3, false),
            (libc::SYS_newfstatat, 3, true),
            (libc::SYS_statx, 2, false),
            (libc::SYS_statx, 2, true),
            (libc::SYS_faccessat2, 3, true),
            (libc::SYS_readlinkat, 3, true),
            (libc::SYS_unlinkat, 3, true),
        ] {
            for (dirfd, path) in [
                (libc::AT_FDCWD, alias.to_str().unwrap()),
                (directory.as_raw_fd(), "alias"),
            ] {
                let mut syscall_args = [dirfd as u64, 0, 0, 0, 0, 0];
                if nofollow && !matches!(sys_nr, libc::SYS_unlinkat | libc::SYS_readlinkat) {
                    syscall_args[flags_index] = libc::AT_SYMLINK_NOFOLLOW as u64;
                }
                let snapshot = snapshot_path_metadata(
                    tid,
                    sys_nr as u64,
                    syscall_args,
                    &json!({"path": path}),
                )
                .unwrap();
                assert_eq!(
                    snapshot["type"],
                    if nofollow { "symlink" } else { "regular_file" }
                );
                assert_eq!(snapshot["is_exec"], nofollow);
                let expected = if nofollow { &alias } else { file.path() };
                assert_eq!(snapshot["path"], expected.to_str().unwrap());
            }
        }
        for sys_nr in [libc::SYS_newfstatat, libc::SYS_statx] {
            let snapshot = snapshot_path_metadata(
                tid,
                sys_nr as u64,
                [file.as_raw_fd() as u64, 0, 0, 0, 0, 0],
                &json!({"path": ""}),
            )
            .unwrap();
            assert_eq!(snapshot["path"], file.path().to_str().unwrap());
            assert_eq!(snapshot["is_exec"], false);
        }
    }

    #[test]
    fn traces_unlink_metadata_before_removal() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("removed");
        fs_err::write(&path, "data").unwrap();
        let config = TraceConfig::new(
            dir.path().to_path_buf(),
            "worker",
            BTreeMap::from([(libc::SYS_unlinkat, "unlinkat".to_string())]),
        );
        let mut command = pal::unix::process::Builder::new("/bin/rm");
        command.args([path.to_str().unwrap()]);
        command.set_trace_seccomp_filter(build_seccomp_filter(&config).unwrap());
        let child = command.spawn().unwrap();
        let pid = child.id();
        let mut traced = TracedChild::start(child, "unlink", config).unwrap();
        assert!(
            futures::executor::block_on(traced.wait())
                .unwrap()
                .success()
        );
        let contents =
            fs_err::read_to_string(dir.path().join(format!("worker-unlink.{pid}.jsonl"))).unwrap();
        let event = contents
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .find(|event| event["syscall"] == "unlinkat")
            .unwrap();
        assert_eq!(event["path_metadata"]["path"], path.to_str().unwrap());
        assert_eq!(event["path_metadata"]["type"], "regular_file");
        assert!(!path.exists());
    }

    #[test]
    fn traces_device_metadata_queries() {
        for (program, args) in [
            ("/usr/bin/stat", vec!["--format=%F", "/dev/null"]),
            ("/bin/sh", vec!["-c", "test -c /dev/null"]),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let config = TraceConfig::new(
                dir.path().to_path_buf(),
                "worker",
                BTreeMap::from([
                    (libc::SYS_statx, "statx".to_string()),
                    (libc::SYS_newfstatat, "newfstatat".to_string()),
                ]),
            );
            let mut command = pal::unix::process::Builder::new(program);
            command.args(args);
            command.set_trace_seccomp_filter(build_seccomp_filter(&config).unwrap());
            let child = command.spawn().unwrap();
            let pid = child.id();
            let mut traced = TracedChild::start(child, "metadata", config).unwrap();
            assert!(
                futures::executor::block_on(traced.wait())
                    .unwrap()
                    .success()
            );
            let contents =
                fs_err::read_to_string(dir.path().join(format!("worker-metadata.{pid}.jsonl")))
                    .unwrap();
            let events = contents
                .lines()
                .map(|line| serde_json::from_str::<Value>(line).unwrap())
                .collect::<Vec<_>>();
            assert!(events.iter().all(|event| {
                [
                    "opened_file",
                    "path2_metadata",
                    "timestamp_ns",
                    "duration_ns",
                    "trace_file",
                ]
                .iter()
                .all(|field| event.get(*field).is_none())
            }));
            assert!(
                events.iter().any(|event| {
                    event["decoded_args"]["path"] == "/dev/null"
                        && event["result"] == 0
                        && event["path_metadata"]["type"] == "character_device"
                        && event["path_metadata"]["path"] == "/dev/null"
                }),
                "{program}: {events:?}"
            );
        }
    }

    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    #[test]
    fn traces_open_to_json_lines() {
        let dir = tempfile::tempdir().unwrap();
        let data_path = dir.path().join("data");
        let device_path = dir.path().join("device");
        let missing_path = dir.path().join("missing");
        fs_err::File::create(&data_path)
            .unwrap()
            .set_permissions(std::fs::Permissions::from_mode(0o640))
            .unwrap();
        std::os::unix::fs::symlink("/dev/null", &device_path).unwrap();
        let config = TraceConfig::new(
            dir.path().to_path_buf(),
            "worker",
            BTreeMap::from([(libc::SYS_open, "open".to_string())]),
        );
        let mut command = pal::unix::process::Builder::new(std::env::current_exe().unwrap());
        command
            .args([
                "--exact",
                "ptrace::tests::helper_open_syscall",
                "--ignored",
                "--nocapture",
            ])
            .env("PAL_TRACER_OPEN_PATH", &data_path)
            .env("PAL_TRACER_OPEN_DEVICE_PATH", &device_path)
            .env("PAL_TRACER_OPEN_MISSING_PATH", &missing_path);
        command.set_trace_seccomp_filter(build_seccomp_filter(&config).unwrap());
        let child = command.spawn().unwrap();
        let pid = child.id();
        let mut traced = TracedChild::start(child, "test-worker", config).unwrap();
        assert!(
            futures::executor::block_on(traced.wait())
                .unwrap()
                .success()
        );

        let file = File::open(dir.path().join(format!("worker-test-worker.{pid}.jsonl"))).unwrap();
        let events = io::BufReader::new(file)
            .lines()
            .map(|line| serde_json::from_str::<Value>(&line.unwrap()).unwrap())
            .filter(|event| event["event"] == "syscall")
            .collect::<Vec<_>>();
        assert!(
            events
                .iter()
                .all(|event| { event["syscall"] == "open" && event["sys_nr"] == libc::SYS_open })
        );
        // The test harness itself can issue SYS_open on musl.
        let open_event = |path: &Path| {
            let path = path.to_str().unwrap();
            let mut matching = events
                .iter()
                .filter(|event| event["decoded_args"]["path"] == path);
            let event = matching
                .next()
                .unwrap_or_else(|| panic!("no open event for {path}"));
            assert!(matching.next().is_none(), "multiple open events for {path}");
            event
        };
        let opened = open_event(&data_path);
        assert!(opened["result"].as_i64().unwrap() >= 0);
        assert_eq!(opened["path_metadata"]["type"], "regular_file");
        assert_eq!(opened["path_metadata"]["is_exec"], false);
        assert_eq!(opened["path_metadata"]["path"], data_path.to_str().unwrap());
        let device = open_event(&device_path);
        assert_eq!(device["path_metadata"]["type"], "character_device");
        let failed = open_event(&missing_path);
        assert!(failed["result"].as_i64().unwrap() < 0);
        assert_eq!(failed["errno"], libc::ENOENT);
        assert!(failed["path_metadata"].is_null());
    }

    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    #[test]
    #[ignore]
    fn helper_open_syscall() {
        use std::os::fd::FromRawFd;

        for (path_var, succeeds) in [
            ("PAL_TRACER_OPEN_PATH", true),
            ("PAL_TRACER_OPEN_DEVICE_PATH", true),
            ("PAL_TRACER_OPEN_MISSING_PATH", false),
        ] {
            let path = std::ffi::CString::new(std::env::var(path_var).unwrap()).unwrap();
            // SAFETY: path is a valid NUL-terminated string; O_RDONLY needs no mode.
            let fd = unsafe { libc::syscall(libc::SYS_open, path.as_ptr(), libc::O_RDONLY) };
            if succeeds {
                assert!(fd >= 0);
                // SAFETY: open returned a new descriptor owned by this test.
                drop(unsafe { File::from_raw_fd(fd as i32) });
            } else {
                assert_eq!(fd, -1);
                assert_eq!(
                    io::Error::last_os_error().raw_os_error(),
                    Some(libc::ENOENT)
                );
            }
        }
    }

    #[test]
    fn traces_openat2_to_json_lines() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target");
        fs_err::write(&target, b"data").unwrap();
        fs_err::set_permissions(&target, std::fs::Permissions::from_mode(0o640)).unwrap();
        std::os::unix::fs::symlink("target", dir.path().join("alias")).unwrap();
        let config = TraceConfig::new(
            dir.path().to_path_buf(),
            "worker",
            crate::get_syscalls_to_trace().unwrap(),
        );
        let mut command = pal::unix::process::Builder::new(std::env::current_exe().unwrap());
        command
            .args([
                "--exact",
                "ptrace::tests::helper_openat2_syscall",
                "--ignored",
                "--nocapture",
            ])
            .env("PAL_TRACER_OPENAT2_DIR", dir.path());
        command.set_trace_seccomp_filter(build_seccomp_filter(&config).unwrap());
        let child = command.spawn().unwrap();
        let pid = child.id();
        let mut traced = TracedChild::start(child, "test-worker", config).unwrap();
        assert!(
            futures::executor::block_on(traced.wait())
                .unwrap()
                .success()
        );
        let contents =
            fs_err::read_to_string(dir.path().join(format!("worker-test-worker.{pid}.jsonl")))
                .unwrap();
        let events = contents
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .filter(|event| event["syscall"] == "openat2")
            .collect::<Vec<_>>();
        assert_eq!(events.len(), 3);
        let base = fs_err::canonicalize(dir.path()).unwrap();
        for event in &events {
            assert_eq!(event["sys_nr"], libc::SYS_openat2);
            assert_eq!(event["decoded_args"]["path_base"], base.to_str().unwrap());
            assert_ne!(event["args"][2], event["decoded_args"]["flags"]);
        }
        let opened = events
            .iter()
            .find(|event| event["decoded_args"]["path"] == "alias")
            .unwrap();
        assert!(opened["result"].as_i64().unwrap() >= 0);
        assert_eq!(opened["decoded_args"]["flags"], libc::O_RDONLY);
        assert_eq!(
            opened["path_metadata"]["path"],
            base.join("target").to_str().unwrap()
        );
        assert_eq!(opened["path_metadata"]["type"], "regular_file");
        assert_eq!(opened["path_metadata"]["is_exec"], false);
        let created = events
            .iter()
            .find(|event| event["decoded_args"]["path"] == "created")
            .unwrap();
        assert!(created["result"].as_i64().unwrap() >= 0);
        assert_eq!(
            created["decoded_args"]["flags"],
            libc::O_RDWR | libc::O_CREAT
        );
        assert_eq!(
            created["path_metadata"]["path"],
            base.join("created").to_str().unwrap()
        );
        let failed = events
            .iter()
            .find(|event| event["decoded_args"]["path"] == "missing")
            .unwrap();
        assert_eq!(failed["result"], -(libc::ENOENT as i64));
        assert_eq!(failed["errno"], libc::ENOENT);
        assert_eq!(failed["decoded_args"]["flags"], libc::O_RDONLY);
        assert!(failed["path_metadata"].is_null());
    }

    #[test]
    #[ignore]
    fn helper_openat2_syscall() {
        use std::os::fd::FromRawFd;

        let directory = File::open(std::env::var("PAL_TRACER_OPENAT2_DIR").unwrap()).unwrap();
        for (path, flags, mode, succeeds) in [
            (c"alias", libc::O_RDONLY, 0, true),
            (c"created", libc::O_RDWR | libc::O_CREAT, 0o640, true),
            (c"missing", libc::O_RDONLY, 0, false),
        ] {
            let how = [flags as u64, mode, 0];
            // SAFETY: the directory FD, pathname, and open_how buffer are valid.
            let fd = unsafe {
                libc::syscall(
                    libc::SYS_openat2,
                    directory.as_raw_fd(),
                    path.as_ptr(),
                    how.as_ptr(),
                    size_of_val(&how),
                )
            };
            if succeeds {
                assert!(fd >= 0, "{}", io::Error::last_os_error());
                // SAFETY: openat2 returned a new descriptor owned by this test.
                drop(unsafe { File::from_raw_fd(fd as i32) });
            } else {
                assert_eq!(fd, -1);
                assert_eq!(
                    io::Error::last_os_error().raw_os_error(),
                    Some(libc::ENOENT)
                );
            }
        }
    }

    #[test]
    fn traces_process_to_json_lines() {
        let dir = tempfile::tempdir().unwrap();
        let data = tempfile::NamedTempFile::new_in(dir.path()).unwrap();
        data.as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o640))
            .unwrap();
        let config = TraceConfig::new(
            dir.path().to_path_buf(),
            "worker",
            BTreeMap::from([(libc::SYS_openat, "openat".to_string())]),
        );
        let mut command = pal::unix::process::Builder::new("/usr/bin/cat");
        command.args(["/dev/null", data.path().to_str().unwrap()]);
        command.set_trace_seccomp_filter(build_seccomp_filter(&config).unwrap());
        let child = command.spawn().unwrap();
        let pid = child.id();
        let mut traced = TracedChild::start(child, "test-worker", config).unwrap();

        let status = futures::executor::block_on(traced.wait()).unwrap();
        assert!(status.success());

        let file = File::open(dir.path().join(format!("worker-test-worker.{pid}.jsonl"))).unwrap();
        let events = io::BufReader::new(file)
            .lines()
            .map(|line| serde_json::from_str::<Value>(&line.unwrap()).unwrap())
            .collect::<Vec<_>>();
        assert!(events.iter().any(|event| {
            event["decoded_args"]["path"] == data.path().to_str().unwrap()
                && event["result"].as_i64().is_some_and(|fd| fd >= 0)
                && event["path_metadata"]["is_exec"] == false
        }));
        assert!(
            events
                .iter()
                .all(|event| event.get("version").is_none() && event.get("worker").is_none())
        );
        assert!(events.iter().any(|event| event["event"] == "trace_started"));
        assert!(events.iter().any(|event| {
            event["event"] == "syscall"
                && event["sys_nr"].is_number()
                && event.get("decoded_args").is_some()
                && event.get("number").is_none()
                && event.get("details").is_none()
        }));
        assert!(
            events
                .iter()
                .filter(|event| event["event"] == "syscall")
                .all(|event| {
                    let sys_nr = event["sys_nr"].as_u64().unwrap();
                    sys_nr == libc::SYS_openat as u64 && event["syscall"] == "openat"
                })
        );
        assert!(events.iter().any(|event| event["event"] == "task_exit"));
        assert!(events.iter().any(|event| {
            event["event"] == "syscall"
                && event["decoded_args"]["path"] == "/dev/null"
                && event["path_metadata"]["type"] == "character_device"
                && event["path_metadata"]["path"] == "/dev/null"
                && event["result"].as_i64().is_some_and(|result| result >= 0)
        }));
        assert!(
            events
                .iter()
                .filter(|event| {
                    event["event"] == "syscall"
                        && event["result"].as_i64().is_some_and(|result| result < 0)
                })
                .all(|event| event["path_metadata"].is_null())
        );
    }

    #[test]
    fn traces_created_child_to_json_lines() {
        let dir = tempfile::tempdir().unwrap();
        let config = TraceConfig::new(
            dir.path().to_path_buf(),
            "worker",
            BTreeMap::from([(libc::SYS_openat, "openat".to_string())]),
        );
        let mut command = pal::unix::process::Builder::new("/bin/sh");
        command.args(["-c", "/usr/bin/cat /dev/null & wait"]);
        command.set_trace_seccomp_filter(build_seccomp_filter(&config).unwrap());
        let child = command.spawn().unwrap();
        let pid = child.id();
        let mut traced = TracedChild::start(child, "test-worker", config).unwrap();
        assert!(
            futures::executor::block_on(traced.wait())
                .unwrap()
                .success()
        );

        let contents =
            fs_err::read_to_string(dir.path().join(format!("worker-test-worker.{pid}.jsonl")))
                .unwrap();
        let events = contents
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .collect::<Vec<_>>();
        let creation = events
            .iter()
            .find(|event| {
                event["event"] == "ptrace_event"
                    && matches!(event["kind"].as_str(), Some("fork" | "vfork" | "clone"))
            })
            .unwrap();
        let child_tid = creation["new_tid"].as_i64().unwrap();
        assert_eq!(creation["tid"], pid);
        assert!(events.iter().any(|event| {
            event["event"] == "syscall"
                && event["tid"] == child_tid
                && event["syscall"] == "openat"
                && event["decoded_args"]["path"] == "/dev/null"
                && event["result"].as_i64().is_some_and(|fd| fd >= 0)
        }));
    }

    #[test]
    fn tracing_output_failure_reaps_worker() {
        let mut unrelated = pal::unix::process::Builder::new("/usr/bin/true")
            .spawn()
            .unwrap();
        let mut pollfd = libc::pollfd {
            fd: unrelated.as_fd().as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // Keep another exited child waitable to detect cross-worker reaping.
        // SAFETY: pollfd contains this test's valid child pidfd.
        assert_eq!(unsafe { libc::poll(&mut pollfd, 1, 5000) }, 1);
        assert_ne!(pollfd.revents & libc::POLLIN, 0);

        let test_exe = std::env::current_exe().unwrap();
        let openat = BTreeMap::from([(libc::SYS_openat, "openat".to_string())]);
        for (program, args, syscalls) in [
            ("/usr/bin/true", Vec::new(), BTreeMap::new()),
            (
                "/bin/sh",
                vec!["-c", "/bin/sh -c 'while :; do : < /dev/null; done' & wait"],
                openat.clone(),
            ),
            (
                test_exe.to_str().unwrap(),
                vec![
                    "--ignored",
                    "--exact",
                    "ptrace::tests::helper_tracing_output_failure",
                ],
                openat,
            ),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let config = TraceConfig::new(dir.path().to_path_buf(), "worker", syscalls);
            let mut command = pal::unix::process::Builder::new(program);
            command
                .args(args)
                .set_trace_seccomp_filter(build_seccomp_filter(&config).unwrap());
            let child = command.spawn().unwrap();
            let child_pid = child.id();
            let pidfd = child.as_fd().try_clone_to_owned().unwrap();
            std::os::unix::fs::symlink(
                "/dev/full",
                dir.path()
                    .join(format!("worker-test-worker.{child_pid}.jsonl")),
            )
            .unwrap();

            let mut traced = TracedChild::start(child, "test-worker", config).unwrap();
            let result = futures::executor::block_on(traced.wait());

            assert_worker_reaped(child_pid, pidfd.as_fd());
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::StorageFull);
        }
        assert!(unrelated.wait().unwrap().success());
    }

    #[test]
    #[ignore]
    fn helper_tracing_output_failure() {
        std::thread::spawn(|| {
            // Generate openat events until a buffered write to /dev/full fails.
            loop {
                // SAFETY: The path is NUL-terminated and these flags do not require a mode.
                let fd = syscall_result(unsafe {
                    libc::openat(
                        libc::AT_FDCWD,
                        c"/dev/null".as_ptr(),
                        libc::O_RDONLY | libc::O_CLOEXEC,
                    )
                })
                .unwrap();
                // SAFETY: openat returned a new descriptor owned by this test.
                drop(unsafe { File::from_raw_fd(fd) });
            }
        })
        .join()
        .unwrap();
    }

    #[test]
    fn initialization_failure_reaps_worker() {
        for fail_file_creation in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let output_dir = if fail_file_creation {
                dir.path().to_path_buf()
            } else {
                let path = dir.path().join("output");
                File::create(&path).unwrap();
                path
            };

            let config = TraceConfig::new(
                output_dir,
                "worker",
                BTreeMap::from([(libc::SYS_openat, "openat".to_string())]),
            );

            let mut command = pal::unix::process::Builder::new("/usr/bin/true");
            command.set_trace_seccomp_filter(build_seccomp_filter(&config).unwrap());
            let child = command.spawn().unwrap();
            let child_pid = child.id();
            let pidfd = child.as_fd().try_clone_to_owned().unwrap();

            if fail_file_creation {
                fs_err::create_dir(
                    dir.path()
                        .join(format!("worker-test-worker.{child_pid}.jsonl")),
                )
                .unwrap();
            }

            let mut traced = TracedChild::start(child, "test-worker", config).unwrap();
            let result = futures::executor::block_on(traced.wait());

            assert_worker_reaped(child_pid, pidfd.as_fd());

            let error = result.unwrap_err();
            assert_eq!(
                error.kind(),
                if fail_file_creation {
                    io::ErrorKind::IsADirectory
                } else {
                    io::ErrorKind::AlreadyExists
                }
            );
        }
    }

    #[test]
    fn worker_exit_before_attachment_is_reaped() {
        let dir = tempfile::tempdir().unwrap();
        let config = TraceConfig::new(dir.path().to_path_buf(), "worker", BTreeMap::new());
        let mut command = pal::unix::process::Builder::new("/usr/bin/true");
        command.set_trace_seccomp_filter(build_seccomp_filter(&config).unwrap());
        let child = command.spawn().unwrap();
        let child_pid = child.id();
        let pidfd = child.as_fd().try_clone_to_owned().unwrap();
        // SAFETY: child_pid is this test's unreaped worker.
        syscall_result(unsafe { libc::kill(child_pid, libc::SIGKILL) }).unwrap();
        let mut pollfd = libc::pollfd {
            fd: pidfd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: pollfd contains this test's valid child pidfd.
        assert_eq!(unsafe { libc::poll(&mut pollfd, 1, 5000) }, 1);
        assert_ne!(pollfd.revents & libc::POLLIN, 0);

        let mut traced = TracedChild::start(child, "test-worker", config).unwrap();
        let result = futures::executor::block_on(traced.wait());

        assert_worker_reaped(child_pid, pidfd.as_fd());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("did not stop before exec")
        );
    }

    #[test]
    fn tracing_syscall_failure_reaps_worker() {
        for (syscall, argument, value) in [
            (libc::SYS_ptrace, 0, libc::PTRACE_SEIZE as u64),
            (libc::SYS_ptrace, 0, PTRACE_GET_SYSCALL_INFO as u64),
            (libc::SYS_ptrace, 0, libc::PTRACE_GETEVENTMSG as u64),
            (libc::SYS_ptrace, 0, libc::PTRACE_SYSCALL as u64),
            (libc::SYS_kill, 1, libc::SIGCONT as u64),
        ] {
            std::thread::spawn(move || {
                let rule = seccompiler::SeccompRule::new(vec![
                    seccompiler::SeccompCondition::new(
                        argument,
                        seccompiler::SeccompCmpArgLen::Dword,
                        seccompiler::SeccompCmpOp::Eq,
                        value,
                    )
                    .unwrap(),
                ])
                .unwrap();
                let filter: seccompiler::BpfProgram = SeccompFilter::new(
                    BTreeMap::from([(syscall, vec![rule])]),
                    SeccompAction::Allow,
                    SeccompAction::Errno(libc::EPERM as u32),
                    target_arch(),
                )
                .unwrap()
                .try_into()
                .unwrap();
                // The filter affects only this disposable thread and its children.
                seccompiler::apply_filter(&filter).unwrap();

                let dir = tempfile::tempdir().unwrap();
                let config = TraceConfig::new(
                    dir.path().to_path_buf(),
                    "worker",
                    BTreeMap::from([(libc::SYS_openat, "openat".to_string())]),
                );
                let mut command = pal::unix::process::Builder::new("/bin/sh");
                command
                    .args(["-c", "/usr/bin/true & wait"])
                    .set_trace_seccomp_filter(build_seccomp_filter(&config).unwrap());
                let child = command.spawn().unwrap();
                let child_pid = child.id();
                let pidfd = child.as_fd().try_clone_to_owned().unwrap();
                let mut traced = TracedChild::start(child, "test-worker", config).unwrap();
                let result = futures::executor::block_on(traced.wait());

                assert_worker_reaped(child_pid, pidfd.as_fd());
                assert_eq!(
                    result.unwrap_err().raw_os_error(),
                    Some(libc::EPERM),
                    "blocked syscall {syscall}, argument {argument} = {value}"
                );
            })
            .join()
            .unwrap();
        }
    }

    #[test]
    fn tracing_thread_creation_failure_reaps_worker() {
        std::thread::spawn(|| {
            let filter: seccompiler::BpfProgram = SeccompFilter::new(
                BTreeMap::from([
                    (libc::SYS_clone, Vec::new()),
                    (libc::SYS_clone3, Vec::new()),
                ]),
                SeccompAction::Allow,
                SeccompAction::Errno(libc::EAGAIN as u32),
                target_arch(),
            )
            .unwrap()
            .try_into()
            .unwrap();
            let dir = tempfile::tempdir().unwrap();
            let config = TraceConfig::new(dir.path().to_path_buf(), "worker", BTreeMap::new());
            let mut command = pal::unix::process::Builder::new("/usr/bin/true");
            command.set_trace_seccomp_filter(build_seccomp_filter(&config).unwrap());
            let child = command.spawn().unwrap();
            let child_pid = child.id();
            let pidfd = child.as_fd().try_clone_to_owned().unwrap();
            seccompiler::apply_filter(&filter).unwrap();

            let error = TracedChild::start(child, "test-worker", config)
                .err()
                .expect("tracing thread creation unexpectedly succeeded");

            assert_worker_reaped(child_pid, pidfd.as_fd());
            assert_eq!(error.raw_os_error(), Some(libc::EAGAIN));
        })
        .join()
        .unwrap();
    }

    #[test]
    fn cleanup_failure_preserves_tracing_error() {
        std::thread::spawn(|| {
            let rule = seccompiler::SeccompRule::new(vec![
                seccompiler::SeccompCondition::new(
                    1,
                    seccompiler::SeccompCmpArgLen::Dword,
                    seccompiler::SeccompCmpOp::Eq,
                    libc::SIGKILL as u64,
                )
                .unwrap(),
            ])
            .unwrap();
            let filter: seccompiler::BpfProgram = SeccompFilter::new(
                BTreeMap::from([(libc::SYS_kill, vec![rule])]),
                SeccompAction::Allow,
                SeccompAction::Errno(libc::EPERM as u32),
                target_arch(),
            )
            .unwrap()
            .try_into()
            .unwrap();
            seccompiler::apply_filter(&filter).unwrap();

            let dir = tempfile::tempdir().unwrap();
            let config = TraceConfig::new(
                dir.path().to_path_buf(),
                "worker",
                BTreeMap::from([(libc::SYS_openat, "openat".to_string())]),
            );
            let mut command = pal::unix::process::Builder::new("/bin/sh");
            command
                .args(["-c", "while :; do : < /dev/null; done"])
                .set_trace_seccomp_filter(build_seccomp_filter(&config).unwrap());
            let child = command.spawn().unwrap();
            let child_pid = child.id();
            let pidfd = child.as_fd().try_clone_to_owned().unwrap();
            std::os::unix::fs::symlink(
                "/dev/full",
                dir.path()
                    .join(format!("worker-test-worker.{child_pid}.jsonl")),
            )
            .unwrap();
            let mut traced = TracedChild::start(child, "test-worker", config).unwrap();
            let error = futures::executor::block_on(traced.wait()).unwrap_err();

            let mut pollfd = libc::pollfd {
                fd: pidfd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // EXITKILL terminates the worker after explicit cleanup was denied.
            // SAFETY: pollfd contains this test's valid child pidfd.
            assert_eq!(unsafe { libc::poll(&mut pollfd, 1, 5000) }, 1);
            assert_ne!(pollfd.revents & libc::POLLIN, 0);
            assert_eq!(traced._child.wait().unwrap().signal(), Some(libc::SIGKILL));

            let message = error.to_string();
            assert!(message.contains("worker cleanup also failed"));
            for errno in [libc::ENOSPC, libc::EPERM] {
                assert!(message.contains(&io::Error::from_raw_os_error(errno).to_string()));
            }
        })
        .join()
        .unwrap();
    }

    #[test]
    fn cleanup_before_tracer_start_reaps_worker() {
        let dir = tempfile::tempdir().unwrap();
        let config = TraceConfig::new(dir.path().to_path_buf(), "worker", BTreeMap::new());

        let mut command = pal::unix::process::Builder::new("/usr/bin/true");
        command.set_trace_seccomp_filter(build_seccomp_filter(&config).unwrap());
        let child = command.spawn().unwrap();
        let child_pid = child.id();

        reap_child_on_trace_failure(child_pid, ChildState::Untraced).unwrap();

        assert_worker_reaped(child_pid, child.as_fd());
    }

    fn assert_worker_reaped(child_pid: i32, pidfd: BorrowedFd<'_>) {
        let mut status = 0;
        // SAFETY: status is writable.
        let result =
            syscall_result(unsafe { libc::waitpid(child_pid, &mut status, libc::WNOHANG) });

        if matches!(&result, Ok(0)) {
            // Clean up before failing the assertion, using the original worker's pidfd.
            // SAFETY: pidfd identifies this test's worker.
            syscall_result(unsafe {
                libc::syscall(
                    libc::SYS_pidfd_send_signal,
                    pidfd.as_raw_fd(),
                    libc::SIGKILL,
                    std::ptr::null::<libc::siginfo_t>(),
                    0,
                )
            })
            .unwrap();

            loop {
                // SAFETY: status is writable.
                match syscall_result(unsafe { libc::waitpid(child_pid, &mut status, 0) }) {
                    Err(error) if error.raw_os_error() == Some(libc::EINTR) => continue,
                    _ => break,
                }
            }
        }

        assert!(
            matches!(result, Err(error) if error.raw_os_error() == Some(libc::ECHILD)),
            "worker {child_pid} was not reaped"
        );
    }

    #[test]
    fn delivers_sigtrap_to_handler() {
        let status = trace_shell("trap 'exit 42' TRAP; kill -TRAP $$; exit 0");
        assert_eq!(status.code(), Some(42), "{status}");
    }

    #[test]
    fn preserves_unhandled_sigtrap() {
        let status = trace_shell("ulimit -c 0; trap - TRAP; kill -TRAP $$; exit 0");
        assert_eq!(status.signal(), Some(libc::SIGTRAP), "{status}");
    }

    fn trace_shell(script: &str) -> ExitStatus {
        let dir = tempfile::tempdir().unwrap();
        let config = TraceConfig::new(
            dir.path().to_path_buf(),
            "worker",
            BTreeMap::from([(libc::SYS_openat, "openat".to_string())]),
        );
        let mut command = pal::unix::process::Builder::new("/bin/sh");
        command
            .args(["-c", script])
            .set_trace_seccomp_filter(build_seccomp_filter(&config).unwrap());
        let child = command.spawn().unwrap();
        let mut traced = TracedChild::start(child, "test-worker", config).unwrap();
        futures::executor::block_on(traced.wait()).unwrap()
    }
}
