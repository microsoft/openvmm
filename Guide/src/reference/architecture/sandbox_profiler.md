# Sandbox profiling

Worker tracing and profiling generate candidate profiles for
[worker sandboxing](sandbox.md) from recorded filesystem, network, and system
call activity. See the
[profiler README](https://github.com/microsoft/openvmm/tree/main/support/sandbox_profiler)
for build and usage instructions.

## Tracing

OpenVMM runs VM-related work in separate Mesh worker processes, with each worker
performing a specific function such as running a VM or emulating a device.
Run workers with tracing enabled to capture their resource usage.
The tracer uses seccomp filters with `ptrace` to selectively intercept the
system calls listed in
[`pal_tracer`](../../../../support/pal/pal_tracer/src/lib.rs)
and syscalls from the optional syscall
[denylist](../../../../support/sandbox/src/unix/syscall_denylist.rs),
while allowing other calls to proceed normally. It records
the traced system calls, including their arguments, results, and errors.

| Category | Runtime information captured |
| --- | --- |
| Worker context | The worker's initial working directory. |
| Process and thread lifecycle | Process and thread IDs, fork/clone events, executable-image changes, and exits with an exit code or terminating signal. |
| Filesystem paths | The requested path and the actual path accessed. These can differ when a symbolic link points to another location. |
| Relative path root | The path to the directory relative to which the file object is accessed. This is either the calling thread's current working directory or the directory referenced by a file descriptor supplied to the system call. |
| File metadata | The type of file being accessed, such as a regular file, directory, or device, and whether permission bits mark it as executable. |
| Network and descriptors | Network endpoints and file-descriptor activity. |
| Syscall invocations | Optional syscalls used by the workload. |

## Profiling

The profiler derives candidate sandbox policies from the recorded worker
activity.

| Policy | Derivation |
| --- | --- |
| Filesystem paths | Grant access to both requested and accessed paths when they differ. To minimize grants, fold nested paths into an existing parent grant when it already provides the required access, retaining separate grants for permission exceptions. |
| Filesystem permissions | Infer read, write, and execute access from captured metadata and syscall arguments. Exclude `/` and paths under `/proc` and `/tmp` from inferred grants. Grant read and execute access to the working directory by default. |
| Devices | Identify character and block devices from file-type metadata and generate device grants permitting read, write, and ioctl access. |
| Network | Select `Network::None` when no successful network communication is observed, or `Network::Unrestricted` otherwise. |
| System calls | Start with the optional system call denylist and remove calls recorded during the workload. |
