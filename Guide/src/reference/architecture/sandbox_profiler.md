# Sandbox profiling

Worker tracing and profiling generate candidate profiles for
[worker sandboxing](sandbox.md) from recorded filesystem, network, and system
call activity. See the
[profiler README](https://github.com/microsoft/openvmm/tree/main/support/sandbox_profiler)
for build and usage instructions.

## Tracing

OpenVMM runs VM-related work in separate Mesh worker processes,
with each worker performing a specific function such as running a VM or
emulating a device. Run workers with tracing enabled to capture their resource
usage. The tracer uses `ptrace` with seccomp filters to record selected
filesystem, network, and system calls for each worker,
including their arguments, results, and errors. For filesystem accesses, it
captures the path requested by the worker and, when available, the path of the
object actually accessed; these can differ when a symbolic link points to
another location. For relative paths, it records the directory from which the
lookup starts: either the calling thread's current working directory or the
directory referenced by a file descriptor supplied to the system call. It also
captures the object's type, such as a regular file, directory, or device, and
whether its permission bits mark it as executable. Together with the worker's
initial working directory, network endpoints, and file-descriptor activity,
these observations let the profiler generate candidate sandbox policies.

## Profiling

The profiler derives the sandbox profile's filesystem, network,
and system call policies from the worker activity recorded by the tracer.

**Generating filesystem policy:** The profiler generates filesystem grants from
paths and metadata captured by the tracer. It grants access to both requested
and accessed paths when they differ, such as through symlinks, and resolves
relative paths to absolute paths. Paths within the worker's working directory
are converted to relative paths so that the generated profile remains portable
across systems. The generated profile gives read and execute access to the
working directory by default. The profiler determines read, write, and execute
permissions from the captured metadata and syscall arguments. It identifies
character and block devices from the captured file-type metadata and generates
device grants permitting read/write/ioctl access.

**Generating network policy:** The profile builder generates the narrowest
network policy supported by the
sandbox that covers the successful network activity in the trace. It generates
`Network::None` when no network communication is observed and
`Network::Unrestricted` otherwise.

**Generating system call policy:** The profiler starts with the optional system
call denylist and removes calls recorded by the tracer during the workload.
