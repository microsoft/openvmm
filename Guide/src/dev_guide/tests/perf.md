# Performance Tests (burette)

`burette` is a standalone binary that runs performance benchmarks
against OpenVMM using the `petri` test framework, with QEMU/KVM available for
file-backed virtio-blk comparisons. It measures boot, storage, networking,
memory overhead, and concurrent VM scaling behavior, producing
JSON reports that can be compared across builds.

Use Burette for developer-controlled experiments, report comparison, and
self-contained remote runs.

## Prerequisites

- Linux host with `/dev/kvm` access (or Windows with Hyper-V)
- Built `openvmm` and `burette` built for the host target, and `pipette`
built for `<arch>-unknown-linux-musl`.
- Test kernel/initrd artifacts for the appropriate architecture installed
to their magic paths.
- `iperf3` package installed (for networking tests).

For example, to download and build everything on an x64 Ubuntu system:

```bash
cargo xflowey restore-packages
sudo apt update
sudo apt install iperf3
cargo build --release -p burette -p openvmm
cargo build --release --target x86_64-unknown-linux-musl -p pipette
```

## Architecture

Each benchmark controls an OpenVMM process through Petri:

```text
burette
  |- resolve host and guest artifacts
  |- launch OpenVMM
  |    `- boot Linux test guest
  |- connect to Pipette in the guest
  |- run or observe the workload
  |- collect host and guest measurements
  `- stop the VM and write JSON results
```

Some tests rebuild the VM for every sample, while throughput tests can retain a
warm VM and run repeated guest workloads. Read the benchmark description when
comparing first-run and steady-state results.

### Portable filesystem developer workloads

The `fsbench` Linux payload runs search, Git status/worktree, and small-file
create/stat/read/delete workloads against any existing filesystem. Burette
executes the same payload inside its virtio-fs guest; WSL runs it directly
against its Windows-drive mount. The payload has no Petri dependency at runtime,
privileged cache drop, or OpenVMM-specific marker operation.

Build the host runner and a Linux payload matching the guest architecture:

```bash
cargo build --release -p burette --bin burette
cargo build --release -p burette --bin fsbench
```

For a Windows host, cross-build `burette` using the usual Windows cross-build
setup and build `fsbench` on Linux for the guest architecture. A GNU payload
requires a tools rootfs compatible with its dynamic loader/glibc. A musl payload,
when built with the repository's target toolchain, avoids that runtime coupling.
This binary is separately supplied; the Windows executable is not a guest payload.

The tools runtime needs a shell, Git, ripgrep, find, stat, cat, sort, uname,
and their dependencies. If petritools contains the required tools, omit
`--filesystem-tools`. Otherwise supply a trusted distribution rootfs tar.
The optional `petri/burette/filesystem-runtime.Dockerfile` provides a standard
package-manager-based recipe; it does not collect host libraries with `ldd`.
Use a digest-pinned `BASE_IMAGE` matching the payload architecture/distribution:

```bash
docker build -f petri/burette/filesystem-runtime.Dockerfile \
    --build-arg BASE_IMAGE=ubuntu:24.04 -t fsbench-runtime .
container=$(docker create fsbench-runtime)
docker export --output filesystem-tools.tar "$container"
docker rm "$container"
```

The tag above is convenient for local development, not a pinned edition.
Use an image digest for reproducible comparisons. Burette records the supplied
payload, profile and runtime archive hashes; the payload records executable
hashes and Git/rg versions.

Run a small-file workload through Burette:

```bash
burette run --test virtio-fs --iterations 3 \
    --filesystem-case small \
    --filesystem-profile petri/burette/profiles/filesystem-small.json \
    --filesystem-payload target/release/fsbench \
    --filesystem-tools filesystem-tools.tar \
    --virtiofs-root /path/on/host/filesystem \
    --log-dir results/virtiofs --output virtiofs.json
```

On Windows use native Windows paths for these arguments. The host creates unique
sample directories beneath `--virtiofs-root`; it does not use or delete existing
user files. Samples remain until clean VM teardown so Windows handle lifetime
does not race per-iteration deletion. Workload failure still tears down the VM.
If backend teardown fails or times out, the export is retained rather than
deleted; the error reports its path for later cleanup after the VM has exited.
This also applies to failed VM setup.
Fio remains the default when `--filesystem-profile` is absent.

Run the identical payload in WSL (or directly on a native Linux filesystem):

```bash
mkdir -p /mnt/c/benchmarks/fsbench
target/release/fsbench --root /mnt/c/benchmarks/fsbench --scratch /tmp \
    --case small --profile petri/burette/profiles/filesystem-small.json \
    --output wsl-filesystem.json
```

`--root` and `--scratch` must already exist. Scratch must be outside the benchmark
root; keep it on a local Linux filesystem so output capture does not add traffic
to the filesystem under test. Each invocation creates and cleans a unique sample;
use a new output path for each repetition. Report and artifact paths are reserved
before work begins, so concurrent invocations cannot share the same output.
Existing reports and artifact directories are never overwritten.
`--prepared` is for adapters supplying an already prepared sample, not normal
existing-mount use.

Repository workloads additionally take `--fixture /path/to/local/mirror.git`
on the payload or `--filesystem-fixture` on Burette. Preparation clones/checks out
the pinned commit outside measured intervals, with matching Git conversion
settings. Checkouts use LF (`core.eol=lf`) and explicit case, symlink, and
file-mode policy. Status uses `core.checkStat=minimal` and `core.trustctime=false`
so a Git-for-Windows index does not force content rehashing merely because Linux
reports different inode/ctime details. Preparation waits one second after checkout,
then refreshes the status index on the preparing host outside measurement to
avoid racily-clean entries. `status_first` is the first measured status after
that preparation, not a cold checkout/index-conversion benchmark. Windows fixtures
use `core.longpaths=true` for every Git command, including that refresh. Fixtures
with symlinks require the normal Windows symlink permission or Developer Mode.
No fixture or application is downloaded automatically. The checked-in
`filesystem-posthog.json` identifies the PostHog commit and exact expected search
output used during development; obtain its mirror separately or supply your own
profile:

```json
{
  "fixture_commit": "FULL_40_HEX_COMMIT",
  "search_path": ".",
  "search_pattern": "literal text",
  "search_lines": 123,
  "search_digest": "SHA256_OF_LC_ALL_C_SORTED_OUTPUT",
  "search_threads": 2,
  "small_files": 10000
}
```

Search paths must be relative subtrees without traversal. Search requires an exact
line count and digest; all repository workloads require a full commit ID.
`search_threads` may be omitted for ripgrep's normal automatic policy.
Cases are `small`, `search-first`, `search`, `status`, `worktree`, and `all`.
The example strings must be replaced with actual hexadecimal identities.

Results include monotonic nanosecond phase durations, millisecond metrics,
validation status, profile, tool hashes/versions, CPU availability and Linux
mount information. Burette adds `filesystem_*` metrics to its ordinary report
and keeps payload reports/raw output in a unique
`<log-dir>/filesystem/run-*` directory per invocation, preserving previous
samples when the log directory is reused. The
standalone runner writes a report plus a sibling `.artifacts` directory containing
raw stdout/stderr; failure reports are explicit and commands have a bounded
`--timeout-secs` (Burette: `--filesystem-timeout-secs`). Linux timeout handling
terminates the owned command process group, including its subprocesses.

Developer runs replace Petri's shared ten-minute panic watchdog with controlled
deadlines: ten minutes each for boot and guest setup, a fresh iteration budget
derived from the selected phases and per-command timeout, and thirty seconds for
each teardown operation. An iteration timeout returns an error through the normal
VM teardown path rather than panicking; additional iterations do not consume a
shared VM-wide deadline. Command watchdog threads are created outside measured
phase intervals.

The payload also records guest `/proc/meminfo` and scratch-filesystem capacity.
A supplied tools rootfs is unpacked into guest tmpfs, so its resident size and
captured output compete with the guest page cache. Keep the same runtime and
guest memory when comparing warm-cache results; use the recorded capacity and
memory information when interpreting them. Host preparation/execution supports
Linux and Windows; other host platforms are explicitly rejected.

These are fresh-path measurements with unchanged host caches, not guaranteed
cold-cache results. WSL and Burette can differ in kernel, resources, mount options
and security policy; do not label their difference a protocol-only comparison.
The new developer adapter does not silently reuse fio's global guest cache drop.
Windows-mutation coherence tests, VMM CPU accounting, power/security-policy checks,
and native queue profiling remain separate optional investigations, not workload
dependencies.

Remote packaging can include the payload/runtime alongside ordinary artifacts:

```bash
burette package --filesystem-payload target/release/fsbench \
    --filesystem-tools filesystem-tools.tar -o filesystem-bundle.tar.gz
```

The bundle contains `filesystem/fsbench` and `filesystem/tools.tar`. Supply the
profile and local fixture mirror separately at the destination; the package
command does not silently fetch or embed third-party repositories.

## Running Tests

```admonish note
In all of the below commands, replace `burette` with the path to your built
burette executable, or `cargo run --release -p burette` to build and run
burette within a local clone.
```

### Boot time

Measures launch-to-pipette-connect time using Linux direct boot:

```bash
burette run --test boot-time -o report.json
```

Available profiles control the VM configuration:

| Profile | Description |
|---|---|
| `standard` | Full device set, serial agent, shared memory |
| `quiet-serial` | Like standard but suppresses kernel console |
| `minimal` | Pipette-as-init, minimal devices, shared memory |
| `minimal-serial` | Minimal devices with serial console output, shared memory |
| `minimal-private` | Same as minimal but with private memory (fastest) |

```bash
# Use a specific profile
burette run --test boot-time --profile minimal -o report.json

# Custom iteration count and guest RAM
burette run --test boot-time --iterations 20 --mem-mb 1024

# Boot a 32-vCPU guest, rather than 32 concurrent VMs
burette run --test boot-time --boot-vps 32 --profile minimal -o boot-32vp.json
```

`--boot-vps` defaults to one and applies only to `boot-time`. Keep it, the
profile, memory size, and guest artifacts fixed when comparing reports.
The standard profiles include Petri's startup save/restore verification when
supported. Minimal profiles do not; use `minimal-serial` to measure boot with
console output but without that verification.

### Memory overhead

Boots a single VM and measures host-side memory consumption for the
openvmm process tree:

```bash
burette run --test memory -o memory.json
```
On Windows, the available process accounting differs and VMM overhead follows
the private-memory measurement.

### Network throughput

Measures TCP throughput (Gbps) and UDP packet rate (pps) using iperf3
with a linux_direct VM, an erofs tool image, and Consomme networking:

```bash
burette run --test network -o network.json

# Test with virtio-net instead of VMBus
burette run --test network --nic virtio-net -o network.json
```

The report records TCP throughput and UDP packet-rate metrics. Keep the NIC,
network backend, host CPU placement, and MTU constant between compared runs.
Virtio-net benchmarks enable receive GSO with both Consomme and TAP backends.

Compare shared vs. private memory overhead:

```bash
burette run --test memory --profile minimal -o shared.json
burette run --test memory --profile minimal-private -o private.json
burette compare shared.json private.json
```

### Scale boot

Launches N VMs concurrently to measure boot time under contention
and per-VM memory overhead. Default sweep: N = 1, 2, 4, 8, 16, 32,
64.

```bash
# Full geometric sweep (auto-stops at 90% host memory)
burette run --test scale-boot --mem-mb 256 -o scale.json

# Single data point
burette run --test scale-boot --vms 16 --mem-mb 256

# Custom sweep
burette run --test scale-boot --vms 1,2,4,8 --max-vms 32
```

Per-N metrics include `scale_{N}_mean_boot_ms`,
`scale_{N}_p99_boot_ms`, `scale_{N}_last_ready_ms`,
`scale_{N}_per_vm_memory_mib`, and others.

### Disk I/O

Measures block I/O throughput (MiB/s) and IOPS using fio in a linux_direct
VM with an erofs tool image and a data disk. Supports virtio-blk and storvsc
(synthetic SCSI) backends:

```bash
# Virtio-blk with RAM-backed disk (measures virtio overhead)
burette run --test disk-io -o disk.json

# Storvsc backend
burette run --test disk-io --disk-backend storvsc -o disk.json

# File-backed disk for realistic host I/O latency
burette run --test disk-io --data-disk /tmp/test.raw --data-disk-size-gib 8

# Host direct I/O, 4 KiB random/sequential jobs at queue depth 1
burette run --test disk-io --data-disk /path/to/test.raw --disk-direct --disk-io-depth 1

# Create a dynamic VHDX and initialize all guest-visible sectors
burette run --test disk-io --data-disk /path/to/test.vhdx --data-disk-size-gib 4
```

The data file is created or truncated, and the entire data disk is written and
flushed before measurements to avoid benchmarking sparse holes. Guest fio always
uses direct I/O; `--disk-direct` additionally bypasses the host page cache on
Linux with the virtio-blk backend. By default host file I/O is cached.

VHDX is created dynamically when the path is new. `--disk-reuse` checks
virtual size and replays a dirty log if needed. VHDX does not support
`--disk-direct` on Linux. Guest fio still uses direct I/O. An existing VHDX
without a `.vhdx` extension is rejected instead of being treated as raw.

Use `--disk-block-size-kib` (default 4), `--disk-io-depth` (default 32),
`--disk-runtime-secs` (default 10), and `--disk-ramp-secs` (default 5) to
control the workload. Jobs are time-based. Raw fio JSON is retained in
`<LOG_DIR>/fio/`, including initialization, warmup, achieved queue depth, and
latency distributions. Reports also include p50, p99, and p99.9 total latency
in microseconds, including both submission and completion latency as measured
by fio. The summary averages each percentile across measured iterations; these
are means of per-run percentiles, not percentiles pooled across all I/Os.

Use `--disk-workloads randread` to isolate a workload, or pass a comma-separated
list of `read,write,randread,randwrite` to choose their order. Each workload may
appear only once. By default all four run in that order.

For controlled A/B comparisons, use `--disk-reuse` with an existing,
fully initialized file of the requested size. This skips truncation and
initialization, avoiding explicit recreation of the file. Selected write
workloads still overwrite data and can allocate new extents on copy-on-write
storage such as Btrfs. Placement-sensitive write comparisons require backing
storage configured for in-place writes; reuse alone does not guarantee fixed
physical placement. Use the same backing file for host fio reference
measurements: separate files on one filesystem can perform differently.
`--disk-cpu 0` pins guest fio to vCPU 0; without it the guest scheduler chooses
the CPU. Guest interrupt counters are retained beside the fio JSON so queue IRQ
locality can be checked. Keep host vCPU/device-thread placement fixed as well.

To compare binaries, initialize the VHDX once and pass `--disk-reuse` to
both runs. Change `--openvmm-path` and the output paths for each binary.
Set `--disk-num-jobs` for fio jobs.
For OpenVMM virtio-blk, `--disk-virtio-queues` and `--disk-virtio-io-depth`
control the queue count and per-queue in-flight limit.

```bash
burette run --test disk-io --openvmm-path /path/to/openvmm \
  --data-disk /path/to/test.vhdx --data-disk-size-gib 4 --disk-reuse \
  --disk-workloads randread --disk-io-depth 32 \
  --log-dir /path/to/vanilla-logs -o /path/to/vanilla.json

burette compare /path/to/vanilla.json /path/to/patched.json
```

Reported metrics per backend:

- `fio_{backend}_seq_read_bw` / `fio_{backend}_seq_write_bw` — sequential bandwidth (MiB/s)
- `fio_{backend}_rand_read_bw` / `fio_{backend}_rand_write_bw` — random bandwidth (MiB/s)
- `fio_{backend}_rand_read_iops` / `fio_{backend}_rand_write_iops` — random IOPS

By default a RAM-backed disk is used to isolate virtio/storvsc overhead
without host filesystem noise. Pass `--data-disk` with a path on fast
storage (e.g., NVMe) for end-to-end latency measurements.

#### QEMU comparison

On Linux, use the installed QEMU to run the same disk workload under KVM:

```bash
burette run --vmm qemu --test disk-io \
  --data-disk path/to/test.raw --data-disk-size-gib 4 \
  --disk-reuse --disk-cpu 1 --disk-workloads randread,write \
  --disk-runtime-secs 10 --disk-ramp-secs 2 -o qemu.json
```

Initialize the file with a run without `--disk-reuse` first. Use the same
file, workload options, and host CPU placement for the OpenVMM run, omitting
`--vmm qemu`, then compare the reports with `burette compare`.

QEMU mode requires `--test disk-io`, `--data-disk`, and the virtio-blk
backend. Other benchmarks, storvsc, and RAM-backed disks are not supported
in this mode. The executable defaults to `qemu-system-x86_64` or
`qemu-system-aarch64` on `PATH`; use `--qemu-path path/to/qemu-system-x86_64`
to select another installed binary. Burette does not download QEMU or use
the Flowey-managed emulator. Guest kernel, initrd, Pipette, and tool images
still use Petri artifact resolution. KVM is required; there is no fallback
to CPU emulation.

The QEMU guest has two vCPUs and 1 GiB RAM. Its data device uses a packed
virtqueue with 256 entries, one queue, and request merging disabled. Raw
file I/O uses io_uring with flushes enabled and host caching by default;
`--disk-direct` bypasses the host page cache. Neither backend configures guest
IRQ isolation; `--disk-cpu` pins fio but does not guarantee separation from
data IRQ handling. Check the retained interrupt snapshots when comparing results;
host thread affinity is not configured automatically. QEMU debug thread names
are enabled so external tools can identify threads such as `CPU 0/KVM`.

Reports identify the selected VMM executable and record the disk workload
settings. QEMU reports also include its version and exact launch command,
which is retained in `<LOG_DIR>/fio/qemu-command.json`. The report's
`git_revision` and `git_branch` describe the Burette build, not the measured
VMM binary. Older reports without the new metadata remain readable.

### virtio-fs

The virtio-fs benchmark boots a minimal Linux guest, mounts a host-exported
filesystem, and runs `fio` against a test file through the virtio-fs data path:

```bash
burette run --test virtio-fs -o virtio-fs.json
```

Use `--virtiofs-file-size-mib` to change the generated test-file size. Ensure
the host filesystem has enough free space and keep its storage medium constant
between runs.

## Test lifecycle and cleanup

Burette creates a Petri log source, resolves only the artifacts required by the
selected test, and then runs that benchmark's harness. VM teardown is part of
the measured test's cleanup path. A failed workload can therefore leave useful
OpenVMM and guest logs even when no JSON sample is recorded.

Use `--log-dir` to retain logs outside the default
`vmm_test_results/burette` location. On Linux, `--perf-dir` can retain host
performance traces for supported tests.

## Comparing Reports

```bash
burette compare baseline.json candidate.json
```

Prints a table of deltas and percentage changes for each metric.
Optionally write the comparison to JSON:

```bash
burette compare baseline.json candidate.json -o diff.json
```

The comparison displays absolute and percentage deltas. A positive percentage
is not universally better: higher throughput is desirable, while higher boot
latency or memory overhead is a regression. Interpret the metric's unit and
direction before drawing a conclusion.

## Remote Deployment

Package all binaries and artifacts into a self-contained tarball:

```bash
burette package -o burette_bundle.tar.gz
```

On the remote machine:

```bash
tar xzf burette_bundle.tar.gz
cd burette_bundle
VMM_TESTS_CONTENT_DIR=$PWD ./burette run -o report.json
```

The bundle includes `burette`, `openvmm`, `pipette`, the test kernel,
and initrd — no Rust toolchain or repo checkout needed.
Linux bundles also include the guest artifacts for QEMU disk comparisons,
but QEMU itself must be installed on the destination host.

The remote host still needs a supported virtualization interface and any host
facilities required by the selected network, storage, or filesystem backend.

## Running All Tests

Omit `--test` to run every test:

```bash
burette run -o full_report.json
```

## JSON Report Format

Reports are JSON files with git revision info, timestamps, and
per-metric statistics:

```json
{
  "git_revision": "abc123",
  "git_commit_date": "2026-03-18T00:00:00Z",
  "date": "2026-03-18T01:00:00Z",
  "results": [
    {
      "name": "boot_time_ms",
      "unit": "ms",
      "iterations": 10,
      "mean": 126.3,
      "std_dev": 1.5,
      "min": 124.4,
      "max": 128.1
    }
  ]
}
```

The report records source revision and time alongside per-metric summary
statistics. Preserve the complete report rather than extracting only the mean;
sample count, standard deviation, minimum, and maximum help distinguish a real
change from host noise.

## Measurement practice

For useful before/after comparisons:

1. Use the same host, power policy, kernel, firmware, OpenVMM features, and
   guest artifacts.
2. Stop unrelated CPU, disk, and network workloads.
3. Use release builds for representative performance.
4. Run enough iterations to expose variance.
5. Keep raw reports and logs for both revisions.
6. Repeat surprising results before attributing them to a code change.

The scale test deliberately applies host-memory limits. A truncated sweep is
not directly comparable with a sweep that reached larger VM counts.

## Troubleshooting

- A missing-artifact error names the Petri artifact that could not be resolved;
  build or restore that exact target rather than substituting a host binary.
- A launch-to-Pipette timeout usually means the guest failed to boot or the
  selected transport did not connect. Read the Petri and guest serial logs.
- Network failures can come from the helper process, host backend, guest tool
  image, or firewall. Verify a single warm-up run before collecting samples.
- File-backed disk and virtio-fs results are sensitive to host caching and free
  space. Use a dedicated fast filesystem when measuring end-to-end I/O.
- A report with large variance is not made reliable by `compare`; remove the
  source of noise or increase the iteration count.
