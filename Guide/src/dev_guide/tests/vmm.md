# VMM Tests

The OpenVMM repo contains a set of "heavyweight" VMM tests that fully boot a
virtual machine and run validation against it. Unlike Unit tests, these are all
centralized in a single top-level `vmm_tests` directory.

The OpenVMM PR and CI pipelines will run the full test suite on all supported
platforms; you'd typically run only the tests relevant to the changes you're
working on.

## Scheduled Pipelines

The **OpenVMM Burn In** workflow repeatedly runs Windows x64 VMM tests using
artifacts from a successful CI run on `main` to measure failure frequency.

The **OpenVMM Patina Nightly** workflow runs the release check-in gates using
the configured `mu_msvm` RELEASE ClangPDB Patina firmware for standalone
OpenVMM UEFI tests and newly built OpenHCL images. You can also start it
manually using GitHub Actions' **Run workflow**.

## Writing VMM Tests

To streamline the process of booting and interacting with VMs during VMM tests, the
OpenVMM project uses an in-house test framework/library called `petri`.

The library does not yet have a stable API, so at this time, the best way to
learn how to write new VMM tests is by reading through the existing corpus of
tests (start with vmm_tests/vmm_tests/tests/tests/multiarch.rs),
as well as reading through `petri`'s rustdoc-generated API docs.

The tests are currently generated using a macro (`#[vmm_test]`) that allows
the same test body to be run in a variety of scenarios, with different guest
operating systems, firmwares, and VMMs (including Hyper-V, which is useful
for testing certain OpenHCL features that aren't supported when using
OpenVMM as the host VMM).

### Backend contract tests (no guest)

The `virt_backend_tests` executable in the `vmm_tests` package tests the public
`virt` interfaces directly on native x86_64 KVM, MSHV, and WHP backends. These
are hardware-dependent integration tests, not ordinary unit tests. They use
Petri for registration, host eligibility, logs, and results, but do not use its
VM builders, launch OpenVMM, load guest artifacts, or execute a VP.

Each backend has independently reported cases for initially frozen clocks,
freeze/thaw transitions, reset values, and serialized restoration of clocks,
countdown timers, and TSC deadlines. Reference time is checked when the backend
advertises access to it. Initial clock values need not be zero; zero is expected
only after an explicit reset.
Countdown readback while paused describes the captured snapshot, not whether
the native timer is still running.

The contract functions operate on the public `virt` interfaces. Each function
has an adjacent `backend_test!` declaration that registers it with Petri for
each native backend and lists the capabilities it requires. For example:

```rust,ignore
backend_test!(clock_restore, requires: [time_control, reset]);
backend_test!(synic_timers_restore, hv1: true, requires: [time_control, hv1]);
```

Add the function and its declaration in the relevant test module; there is no
central case enum or registration table to update. Shared helpers construct
the partition and bind its single VP before invoking the function. Cases have
names such as `time::kvm::initial_frozen` and `time::whp::clock_restore`.
Fixtures default to unenlightened; `hv1: true` enables Hv1, using native
enlightenment offload on WHP.
The clock contracts also have separately named Hv1-enabled cases:
`initial_frozen_hv1`, `freeze_thaw_hv1`, `reset_clocks_hv1`, and
`clock_restore_hv1`. These reuse the unenlightened contracts to check reference
time as well as TSC, and require Hv1 in addition to each contract's other
capabilities.
Host requirements select the matching backend. Execution-host discovery probes
the selected fixture's capabilities so unsupported time control, reset, Hv1,
or TSC-deadline cases are reported as ignored, not passed. Probe errors fail the
selected tests rather than hiding them. Artifact-only discovery does not create
partitions.

CI packages this executable in the existing `vmm_tests` nextest archive and runs
it on the eligible hypervisor hosts, rather than in the ordinary unit-test jobs.

Use the existing VMM-test runner to select the executable:

```bash
cargo xflowey vmm-tests-run --filter 'binary(virt_backend_tests)'
```

Add `--build-only` to build without running the tests.

### "heavy" tests

The global [nextest.toml](https://github.com/microsoft/openvmm/blob/main/.config/nextest.toml)
configures how tests run in our test environments. The `default` and `ci` profiles
control things like timeouts, and how many resources we allocate to a given test. The number
of required threads is a fuzzy requirement relative to the number of VPs consumed by the VM under
test, the amount of memory your test needs, the host test framework (petri itself), and so on.

We have some pre-defined overrides that perform filterset matching on test name. These overrides
are curated to balance individual trial (test case) performance against overall concurrency on
engineers' local machines and in CI. Put these special words in your test to opt in to that override:

- `heavy` - if your test is heavier than the typical vmm_test. E.g., your test explicitly requests 16 virtual processors.
- `very_heavy` if your test is heavier than a `heavy` test. E.g., your test explicitly requests 32 virtual processors.

### Native AF_VSOCK workloads with vsock_perf

The opt-in `vsock_perf_pci` and `vsock_perf_mmio` tests run the upstream
Linux `vsock_perf` utility directly inside an x64 Linux guest. Guest traffic
uses AF_VSOCK, with native Unix-relay peers on the host: there is no guest
NIC, TCP bridge, host Python process, or modified benchmark implementation.
This tests the userspace vsock backend, not kernel `vhost-vsock`.

Set `PETRI_VSOCK_PERF_BIN` to a **statically linked Linux x86_64 executable**
to enable the tests. The binary is copied into the guest by Pipette.
For example, build the unmodified utility from Linux v6.18.33 with a Linux
C compiler, development headers, `make`, and `curl`:

```bash
revision=83657f4189612e5cbcabc3058acd36c0bd120729
source_url="https://raw.githubusercontent.com/gregkh/linux/$revision/tools/testing/vsock"
mkdir -p target/vsock-perf-tool
for source in vsock_perf.c msg_zerocopy_common.c msg_zerocopy_common.h Makefile; do
    curl --fail --location "$source_url/$source" -o "target/vsock-perf-tool/$source"
done
make -C target/vsock-perf-tool vsock_perf CC=cc LDFLAGS=-static
file target/vsock-perf-tool/vsock_perf
export PETRI_VSOCK_PERF_BIN="$(realpath target/vsock-perf-tool/vsock_perf)"
cargo xflowey vmm-tests-run --filter 'test(vsock_perf_)'
```

The source files and executable stay in the local build directory; they are
not vendored into OpenVMM. The utility has no version flag, so retain the
source revision when comparing results.

For Windows/WHP execution from WSL, also propagate the executable path:

```bash
. build_support/setup_windows_cross.sh
export WSLENV="${WSLENV:+$WSLENV:}PETRI_VSOCK_PERF_BIN/p:PETRI_VSOCK_PERF_MIB"
cargo xflowey vmm-tests-run --target windows-x64 \
  --dir /mnt/c/path/to/vsock-perf-results \
  --filter 'test(vsock_perf_)'
```

Each bus completes four transfers: guest TX and RX through ordinary
pause/resume, then fresh TX and RX connections after deliberately interrupting
each direction with in-place save/reset/restore. Both completed endpoints
must report **exactly 1 GiB** by default. `PETRI_VSOCK_PERF_MIB` accepts
16–4096; use 64 for a smoke run. The two interrupted transfers have a larger
budget and must end with connection failure, not successful completion.
The guest boot identity and RAM marker must survive, and fresh transfers
reuse the same service ports. Unset `PETRI_VSOCK_PERF_BIN` to disable these
VM tests.

The receiver uses the utility's standard 1 MiB read buffer and 256 KiB socket
buffer options so a final read can drain queued data when readability and
hangup are reported together. No sender headroom or drain-delay assumption
is used to relax byte-count validation.

Results include raw utility stdout/stderr and `vsock-perf-summary.json`
with both endpoint counts, utility throughput, host elapsed time, and restore
outcomes. Host elapsed time includes the deliberate pauses. The utility has
its own timing scope; for example, its sender rate measures time in `send()`
calls rather than host wall time. This is a functional load test with relay
overhead, not an isolated raw-vsock performance result.
`vsock_perf` does not provide end-to-end checksums; these counts do not
establish cryptographic payload integrity. The artifact-free
`vsock_perf_report_validation` test checks malformed, missing, duplicate,
non-finite, and incorrect-byte-count reports without booting a VM.
`vsock_perf_peer_validation` checks the native peer's payload validation,
byte counting, and stream shutdown using local Unix sockets.

### "unstable" tests

If a test is not yet reliable enough to gate PRs, mark it `unstable`. Every
`unstable` marker requires a `reason` string documenting why the test is
unstable (ideally referencing a tracking issue).

To mark a single variant unstable, wrap it in `unstable(reason = "...", <config>)`:

```rust,ignore
#[vmm_test(
    // unstable variant:
    unstable(reason = "flaky on aarch64 in CI (microsoft/openvmm#1234)", hyperv_openhcl_uefi_aarch64(vhd(windows_11_enterprise_aarch64))),
    // other reliable variants:
    hyperv_openhcl_uefi_aarch64(vhd(ubuntu_2404_server_aarch64))
    // ...
)]
async fn my_test<T: PetriVmmBackend>(config: PetriVmBuilder<T>) -> anyhow::Result<()> {
    // ...
}
```

To mark all variants of the test unstable, apply `unstable(reason = "...")` as a
test-wide attribute alongside `configs(...)`:

```rust,ignore
#[vmm_test_with(unstable(reason = "flaky in CI (microsoft/openvmm#1234)"), configs(
    hyperv_openhcl_uefi_aarch64(vhd(windows_11_enterprise_aarch64)),
    hyperv_openhcl_uefi_aarch64(vhd(ubuntu_2404_server_aarch64))
    // ...
))]
async fn my_test<T: PetriVmmBackend>(config: PetriVmBuilder<T>) -> anyhow::Result<()> {
    // ...
}
```

For OpenVMM tests, use a test-wide marker such as
`unstable(on = mshv, reason = "Backend-specific failures")` to limit instability
to one backend. The test still runs as stable on other backends.

Unstable tests run in the same CI job as stable tests. In CI the
`PETRI_IGNORE_UNSTABLE_FAILURES` environment variable is set, so when an unstable
test fails the CI run passes with a warning. Outside of CI that variable is not
set by default, so an unstable test failure is reported as a failure like any
other test.

To promote an unstable test to stable, remove the `unstable(...)` wrapper. This
is a single-place change — no CI or configuration updates are required.

To suppress failures from `unstable` tests when running locally (matching the CI
behavior), set the following environment variable: `PETRI_IGNORE_UNSTABLE_FAILURES=1`

### "ignore" tests

If a test (or a specific variant) should not run by default at all — for example
it depends on functionality that isn't ready yet — mark it `ignore`, analogous to
libtest's `#[ignore]`. Like `unstable`, every `ignore` marker requires a `reason`
string (ideally referencing a tracking issue). Ignored tests are skipped unless
explicitly requested.

To ignore a single variant, wrap it in `ignore(reason = "...", <config>)`:

```rust,ignore
#[vmm_test(
    ignore(reason = "OpenVMM VBS boot on Ubuntu is unreliable (microsoft/openvmm#2139)", openvmm_openhcl_uefi_x64[vbs](vhd(ubuntu_2504_server_x64))),
    hyperv_openhcl_uefi_aarch64(vhd(ubuntu_2404_server_aarch64))
    // ...
)]
async fn my_test<T: PetriVmmBackend>(config: PetriVmBuilder<T>) -> anyhow::Result<()> {
    // ...
}
```

To ignore all variants of the test, apply `ignore(reason = "...")` as a test-wide
attribute alongside `configs(...)`:

```rust,ignore
#[vmm_test_with(ignore(reason = "needs functionality not yet implemented (microsoft/openvmm#1234)"), configs(
    hyperv_openhcl_uefi_aarch64(vhd(windows_11_enterprise_aarch64)),
    hyperv_openhcl_uefi_aarch64(vhd(ubuntu_2404_server_aarch64))
    // ...
))]
async fn my_test<T: PetriVmmBackend>(config: PetriVmBuilder<T>) -> anyhow::Result<()> {
    // ...
}
```

### Nested Tests

On Linux hosts, OpenVMM and QEMU automatically share nested test artifacts and
results with Linux guests over 9p. OpenVMM also supports directory sharing with
Linux guests on Windows when the nested artifacts are provisioned, as in CI.
Other supported nesting configurations
continue staging artifacts on the agent disk and
copying results back through Pipette. Tests do not need to allocate PCIe ports
for the shares. OpenVMM skips its automatic startup save/restore verification
when shares are attached because 9p does not support saving device state.

Petri supports writing nested tests by defining a function to create the L1 VM host using Petri and annotating the L2 test definition as follows:

```rust,ignore
#[vmm_test(
    nested(
        (my_vm_host, l1_config),
        (NEXTEST_ARCHIVE_WITH_NESTED_TEST, "test_binary", "test::module::path", l2_config),
    ),
)]
async fn my_test<T: PetriVmmBackend>(config: PetriVmBuilder<T>) -> anyhow::Result<()> {
    // ...
}

async fn my_vm_host<T: PetriVmmBackend>(config: PetriVmBuilder<T>) -> anyhow::Result<()> {
    let (vm, agent) = config
        .with_nested_virt()
        // other l1 configuration
        .run().await?;

    // use the pipette agent to configure the l1 if necessary

    // run the nested test, optionally with custom environment variables.
    vm.run_nested_test(&agent, Default::default()).await?;

    // power off and clean up
    agent.power_off().await?;
    vm.wait_for_clean_teardown().await?;
    Ok(())
}

```

#### mshv root hosts

On x86-64 Linux with KVM or Windows with WHP and nested virtualization enabled,
`openvmm_uefi_x64(mshv)` describes an mshv root host. The host function applies
`with_mshv_platform`; ordinary native nesting runs the musl L2 test inside it.
Petri prepares the root's agent initrd, networking, clock, and CA setup without
invoking the standalone Incubator CLI. The root kernel, development EFI host
boot application, and licensed hypervisor payloads have distinct typed
artifacts.

Flowey resolves the published `mshv-test` kernel, builds `mshv_host_boot.efi`,
and provisions the compatible hypervisor payloads. Linux provisioning uses
`rpm2cpio` and `bsdtar`; RPM packages and their scripts are never installed
or executed. Run the native test from a Linux or WSL host with:

```bash
filter='test(=multiarch::openvmm_linux_x64_boot_on_openvmm_uefi_x64_mshv_vm_host_mshv)'
cargo xflowey vmm-tests-run --filter "$filter"
```

Use `--mshv-kernel path/to/mshv/bzImage` to override only the root kernel,
independently of child kernels and their release pins. Runtime inputs remain
offline; the shared Flowey nodes acquire payloads and build the EFI host boot
application during preparation. See
[Incubator's boot-artifact
requirements](incubator.md#mshv-boot-artifacts-and-kernel) for the compatible
kernel/payload contract and development-only trust model.

CI extracts the payloads in the x64 Linux build job and publishes them,
including licenses and source hashes, as `x64-mshv-boot-artifacts`.
The x64 KVM and standard Windows x64 test jobs consume that artifact and the
EFI host boot application. MSHV host jobs exclude the root test because that
backend does not support another level of nested virtualization.

Native Windows `vmm-tests-run` does not support discovering Linux child tests.
Selections that include them, including `all()`, are rejected before building
or querying the Linux test binary. Use a Linux or WSL host, or exclude those
nested tests with `--filter`. This restriction does not apply to CI's prebuilt
artifact path; Windows CI workers need no RPM tools.

Use `--mshv-boot-artifacts path/to/mshv-boot-artifacts` to supply extracted
payloads instead of preparing them from RPMs. Guest HTTPS access uses the
host's root certificates; `SSL_CERT_FILE` can select an explicit PEM bundle
instead.

## Running VMM Tests (Flowey)

The easiest way to run VMM tests locally is `cargo xflowey vmm-tests-run`. It
automatically discovers required artifacts, builds dependencies, and runs your
tests in a single command.

To run a **specific test** (or set of tests), use `--filter` with a
[nextest filter](https://nexte.st/docs/filtersets/) expression:

```bash
cargo xflowey vmm-tests-run --filter "test(my_test_name)" --dir /tmp/vmm-tests-run
```

### Targeting a Platform

By default, `vmm-tests-run` builds for the current host. Use `--target` to
build for a different platform. The supported targets are:

| Target | Description |
|--------|-------------|
| `windows-x64` | Windows x86_64 (Hyper-V / WHP) |
| `windows-aarch64` | Windows ARM64 (Hyper-V / WHP) |
| `linux-x64` | Linux x86_64 |
| `linux-musl-x64` | Linux x86_64 with statically linked musl binaries |

**Cross-compiling for Windows from WSL2** is fully supported, you can build
and run Windows VMM tests directly from your WSL2 shell. This requires the
cross-compilation environment to be set up first.

Then target Windows as usual:

```bash
cargo xflowey vmm-tests-run --target windows-x64
```

Most tests work with the default output directory (on the WSL filesystem),
because their disk images are either streamed on demand or opened as plain
files (fixed VHD1, VMGS, ISO), which work fine over the `\\wsl$` path. You only
need to override `--dir` to a Windows filesystem path (a DrvFs mount like
`/mnt/d/...`) when the selected tests use disk images that require a Windows
filesystem — namely **Hyper-V tests** (their VHDs are attached to a real
Hyper-V VM) or tests using **VHDX / dynamic VHD1** images (opened via the
Windows virtual-disk mount API):

```bash
cargo xflowey vmm-tests-run --target windows-x64 --dir /mnt/d/vmm_tests
```

`vmm-tests-run` detects this automatically and will tell you if `--dir` is
required for your selection.

For full cross-compilation setup instructions, see
[Cross Compiling for Windows](../getting_started/cross_compile.md).

When running Hyper-V tests, your user account must be a member of the
Hyper-V Administrators group.

To see all available options: `cargo xflowey vmm-tests-run --help`.

### Lazy Fetch (Default)

By default, VHD/ISO disk images are streamed on demand via HTTP and cached
locally in a SQLite database. This avoids multi-GB upfront downloads and
significantly speeds up the dev inner loop once the cache is warm.

Lazy fetch is automatically disabled for Hyper-V tests, which require local
files. To force all images to be downloaded upfront, pass `--no-lazy-fetch`:

```bash
cargo xflowey vmm-tests-run --filter "test(my_test)" --dir /tmp/vmm-tests-run --no-lazy-fetch
```

## Running VMM Tests (Manual)

```admonish tip
Note: We recommend using [cargo-nextest](https://nexte.st/) to run unit / VMM
tests. It is a significant improvement over the built-in `cargo test` runner,
and is the test runner we use in all our CI pipelines.

You can install it locally by running: `cargo install cargo-nextest --locked`

See the [cargo-nextest](https://nexte.st/) documentation for more info.
```

You can directly invoke `cargo test` or `cargo nextest` to run the vmm
tests manually.

Unlike Unit Tests, VMM tests may rely on additional external artifacts in order
to run. e.g: Virtual Disk Images, pre-built OpenHCL binaries, UEFI / PCAT
firmware blobs, etc.

As such, the first step in running a VMM test is to ensure you have acquired all
external test artifacts it may depend upon.

The VMM test infrastructure does not automatically fetch / rebuild
necessary artifacts unless you are using [flowey](#running-vmm-tests-flowey).
However, the test infrastructure is designed to report clear
and actionable error messages whenever a required test artifact cannot be found,
which provide detailed instructions on how to build / acquire the missing
artifact. Some dependencies can only be built on Linux (OpenHCL and Linux
pipette, for example). If you are building on Linux and want to run Windows
guest tests, pipette will need to be
[cross compiled for Windows](#linux-cross-compiling-pipetteexe).

```admonish warning
`cargo nextest run` won't rebuild any of your changes. Make sure you `cargo build`
or `cargo xflowey build-igvm [RECIPE]` first!
```

VMM tests are run using standard Rust test infrastructure, and are invoked via
`cargo test` / `cargo nextest`.

```bash
cargo nextest run -p vmm_tests [TEST_FILTERS]
```

For example, to run a simple VMM test that simply boots using UEFI:

```bash
cargo nextest run -p vmm_tests multiarch::openvmm_uefi_x64_frontpage
```

And, for further example, to rebuild everything* and run all* the tests
(see below for details on these steps):

*This will not work for Hyper-V tests. TMK tests need additional build steps.

```bash
# Install (most) of the dependencies; cargo nextest run may tell you
# about other deps.
rustup target add x86_64-unknown-none
rustup target add x86_64-unknown-uefi
rustup target add x86_64-pc-windows-msvc
sudo apt install clang-tools lld

cargo install cargo-nextest --locked

cargo xtask guest-test download-image
cargo xtask guest-test uefi --bootx64

# Rebuild all, and run all tests
cargo build --target x86_64-pc-windows-msvc -p pipette
cargo build --target x86_64-unknown-linux-musl -p pipette

cargo build --target x86_64-pc-windows-msvc -p openvmm

cargo xflowey build-igvm x64-test-linux-direct
cargo xflowey build-igvm x64-cvm
cargo xflowey build-igvm x64

cargo nextest run --target x86_64-pc-windows-msvc -p vmm_tests --filter-expr 'all() & !test(hyperv) & !test(tmk)'
```

### \[Linux] Cross-compiling `pipette.exe`

These commands might use the test agent (`pipette`) that is put inside the VM,
and if the host machine OS and the guest machine OS are different, a setup
is required for cross-building. The recommended approach is to use WSL2 and
cross-compile using the freely available Microsoft Visual Studio Build Tools
or Microsoft Visual Studio Community Edition as described in
[\[WSL2\] Cross Compiling from WSL2 to Windows](../getting_started/cross_compile.md)

If that is not possible, here is another option that relies on [MinGW-w64](https://www.mingw-w64.org/)
and doesn't require installing Windows:

```bash
# Do 1 once, do 2 as needed.
#
# 1. Setup the toolchain
rustup target add x86_64-pc-windows-gnu
sudo apt-get install mingw-w64-x86-64-dev
mingw-genlib -a x86_64 ./support/pal/api-ms-win-security-base-private-l1-1-1.def
sudo mv libapi-ms-win-security-base-private-l1-1-1.a /usr/x86_64-w64-mingw32/lib

# 2. Build Pipette (builds target/x86_64-pc-windows-gnu/debug/pipette.exe first)
cargo build --target x86_64-pc-windows-gnu -p pipette
```

```bash
# Run a test
cargo nextest run -p vmm_tests multiarch::openvmm_uefi_x64_windows_datacenter_core_2022_x64_boot
```

### Printing logs for VMM Tests

In order to see the OpenVMM logs while running a VMM test, do the following:
1. Add the `--no-capture` flag to your `cargo nextest` command.
2. Set `OPENVMM_LOG=trace`, replacing `trace` with the log level you want to view.
