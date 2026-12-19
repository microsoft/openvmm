# Repository Layout

## Workspace organization

OpenVMM and OpenHCL live in the same repository and share many Rust crates.
The root `Cargo.toml` defines the main Cargo workspace and centralizes
dependency declarations. Most top-level source directories group related
crates rather than representing a single crate.

For example, `openvmm/` contains the hosted VMM frontend, while
`openvmm/openvmm/` contains the `openvmm` executable crate. Shared device
implementations live under `vm/devices/`, not under either frontend.

You will also encounter the older names **HvLite** for OpenVMM and
**Underhill** for OpenHCL in crate and directory names. See
[Getting Started](getting_started.md#aside-what-is-hvlite-underhill) for
background.

## VMMs and shared libraries

All paths below are relative to the repository root.

| Directory | Contents |
| --- | --- |
| `openvmm/` | Hosted OpenVMM executable, command-line handling, configuration, and frontend-specific VM management. Start with `openvmm_entry` for the CLI and `openvmm_core` for frontend orchestration. |
| `openhcl/` | OpenHCL paravisor, boot code, diagnostics, and confidential-VM support. |
| `vmm_core/` | Shared VMM building blocks used by OpenVMM and OpenHCL, including VM lifecycle management, motherboard construction, and hypervisor backends such as `virt_kvm`, `virt_whp`, and `virt_mshv`. |
| `vm/` | VM-related libraries and infrastructure that are independent of a particular VMM frontend. |
| `support/` | General-purpose, VM-agnostic libraries, including `mesh`, `inspect`, platform abstractions under `pal/`, and async task utilities. |
| `workers/` | Worker process implementations and message definitions for components. |
| `openvmm_vhost/` | A vhost-user backend executable and supporting library for hosting OpenVMM virtio devices in a separate process. |

### Inside `vm/`

| Directory | Contents |
| --- | --- |
| `vm/devices/` | Device implementations, protocols, resources, and backends, grouped by function or bus. Examples include `storage/`, `net/`, `serial/`, `pci/`, `virtio/`, and `vmbus/`. |
| `vm/vmcore/` | Core VM abstractions and related crates, including guest memory, resource resolution, and VM topology. |
| `vm/loader/` | Guest image loading, IGVM tooling, and boot support. |
| `vm/vmgs/` | VM Guest State storage libraries and tools. |
| `vm/x86/`, `vm/aarch64/` | Guest-architecture definitions and support code. |
| `vm/hv1/`, `vm/kvm/`, `vm/whp/` | Hypervisor interfaces and low-level bindings. |

The shared-library boundary matters when adding code: crates in `vm/` must
not depend on frontend code. Their repository dependencies belong in `vm/`
or `support/`. Crates in `support/` are VM-agnostic and depend only on other
`support/` crates within the repository.

For how these pieces fit together at runtime, see
[Architecture](../reference/architecture.md) and the
[crate API documentation](../rustdoc.md).

## Tests, tooling, and guest payloads

| Directory | Contents |
| --- | --- |
| `vmm_tests/` | VMM integration tests, test macros, artifact definitions and resolution, image preparation, and performance tests. |
| `petri/` | VM test framework and supporting tools, including the `pipette` guest agent and `burette` performance harness. |
| `guest_test_uefi/` | Small pure-UEFI test application. |
| `tmk/` | Bare-metal Test Microkernel payloads, shared test runtime, and the `tmk_vmm` host executor. |
| `opentmk/` | UEFI-based Test Microkernel and its supporting crates and executor. |
| `hyperv/` | Utilities for working with Hyper-V hosts, including the `hypestv` interactive management tool. |

Unit tests usually live alongside their crates rather than in a central
directory. Fuzz targets also live near the code they exercise, typically in
`fuzz/` subdirectories. See [Testing](tests.md) for the available workflows.

## Build tooling, automation, and documentation

| Directory | Contents |
| --- | --- |
| `Guide/` | This mdBook guide. Pages live in `Guide/src/`, and `Guide/src/SUMMARY.md` defines navigation. |
| `flowey/` | Flowey automation framework, reusable nodes, and OpenVMM-specific pipelines. `flowey_hvlite` defines repository pipelines; `flowey_lib_hvlite` contains project-specific nodes. |
| `ci-flowey/` | Generated CI pipeline YAML. Change the Flowey definitions and run `cargo xflowey regen` rather than editing these files by hand. |
| `.github/`, `ci/` | GitHub workflows, contributor automation, and other CI configuration. |
| `xtask/` | Repository maintenance commands exposed through `cargo xtask`, including formatting and fuzzing support. |
| `repo_support/` | Repository automation and analysis scripts, including CI investigation and unit-test coverage tooling. |
| `build_support/` | Host setup and cross-compilation support. |
| `nix/` | Nix expressions for build dependencies and tools (WIP). |
| `scripts/` | Convenience scripts for host and guest setup. |
| `xsync/` | Tooling for synchronizing dependencies in overlay repositories with OpenVMM. |
| `.cargo/`, `.config/` | Cargo configuration and configuration for tools such as nextest. |

See [Developer Tools / Utilities](dev_tools.md) for
[`cargo xtask`](dev_tools/xtask.md) and
[`cargo xflowey`](dev_tools/xflowey.md), or
[Guide Updates](contrib/guide.md) to edit this book.

## Generated and local directories

These directories can appear after building or restoring dependencies. They
are ignored by Git and are not source-code locations.

| Directory | Contents |
| --- | --- |
| `target/` | Cargo build products and scratch data used by development workflows. |
| `.packages/` | Restored external build dependencies. |
| `flowey-out/` | Pipeline output, including requested artifacts. |
| `flowey-persist/` | Flowey caches, downloaded inputs, and persistent node state. |
| `vmm_test_results/` | Local VMM test output. |
