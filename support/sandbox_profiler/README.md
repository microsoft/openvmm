# Sandbox Profiler

Without this tool, developers must identify a worker's resource requirements
and write its sandbox profile manually, which is tedious and error-prone.
`sandbox_profiler` translates recorded worker behavior into a candidate
profile by converting observed filesystem, network, and system call activity
into the corresponding sandbox policy.

Automatic sandbox profile generation has two steps: tracing and profiling.
OpenVMM runs VM-related work in separate Mesh worker processes, each performing
a specific function such as running a VM or emulating a device. Tracing records
each worker's filesystem, network, and system call activity. Profiling converts
these traces into a candidate Rust sandbox profile for review.

See the [architecture overview](../../Guide/src/reference/architecture/sandbox_profiler.md)
for tracing strategy and filesystem, network, and system call policy generation.

## Platform support

| Platform | Worker tracing CLI | Profile generation |
| -------- | ------------------ | ------------------ |
| Linux | debug builds only | yes |
| Windows | unavailable | `Error::UnsupportedPlatform` |
| other | unavailable | `Error::UnsupportedPlatform` |


## Building the profiler

Build the profiler `target/debug/sandbox_profiler`
with:

```shell
cargo build -p sandbox_profiler
```

## Collecting worker traces

Tracing is a debug-only feature on Linux. It requires separate worker processes
and is unavailable in single-process mode. RPC servers require `--multi-process`
to launch separate workers.

```shell
target/debug/openvmm \
    --trace-dir <TRACE_DIR> \
    --processors 4 \
    --memory 2GB \
    --kernel /path/to/vmlinux \
    --initrd /path/to/initrd \
    --cmdline "console=ttyS0 single" \
    --com1 console
```

Tracing records unrestricted worker resource usage. Sandboxing is disabled by
default, and `--trace-dir` conflicts with `--sandbox` rather than silently
disabling an explicit request for confinement.

`--trace-dir <TRACE_DIR>` enables worker tracing and selects the output
directory. Each worker writes one trace file named
`worker-<worker-name>.<pid>.jsonl`.

## Generating sandbox profiles

Run the profiler against the traces collected in the
previous step:

```shell
target/debug/sandbox_profiler \
    --trace-dir <TRACE_DIR> \
    --worker <WORKER> \
    [--profile-dir <PROFILE_DIR>]
```

`--trace-dir <TRACE_DIR>` is required and selects the directory containing the
collected worker traces. The profile builder recursively searches this directory
for matching trace files.

`--worker <WORKER>` is required and selects the worker name from the JSONL
trace file `worker-<worker-name>.<pid>.jsonl`.

`--profile-dir <PROFILE_DIR>` is optional and defaults to `<TRACE_DIR>`. The
profiler writes `<WORKER>_worker.rs` containing the candidate sandbox profile and
`<WORKER>_worker.log` summarizing observed resource accesses, system calls, and
policy denials. **The generated profile is a starting point and must be
reviewed before it is integrated into the worker.**
