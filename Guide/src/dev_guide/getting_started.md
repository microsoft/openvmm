# Getting Started (for Developers)

This chapter covers setting up a development environment and building the
products in the OpenVMM repository.

By the end of this chapter, you will have:

- Cloned the OpenVMM git repo
- Installed all required pre-build dependencies (e.g: Rust)
- Built the OpenVMM or OpenHCL target for your work
- (optionally) Set up a suggested VSCode-based development environment

## Choose a starting point

The repository contains OpenVMM, the virtual machine monitor application,
and OpenHCL, a paravisor built using the same VMM libraries. The guide
covers both products:

- [Building OpenVMM](getting_started/build_openvmm.md) and
  [Running OpenVMM](../user_guide/openvmm/run.md) cover running a VM directly
  on Windows, Linux, or macOS.
- [Building OpenHCL](getting_started/build_openhcl.md) and
  [Running OpenHCL](../user_guide/openhcl/run.md) cover building and running
  the paravisor.

The [Repository Layout](repository_layout.md) separates product-specific
code from shared libraries, test tools, and guest payloads.

## Development environment

For OpenVMM development on Windows, we recommend WSL2, including when
building Windows binaries. The [Windows setup](getting_started/windows.md)
remains available for native Windows OpenVMM development.

For OpenHCL changes, WSL2 is currently the only recommended local
development loop: OpenHCL builds require Linux, while OpenHCL VM tests
currently require a Windows host. WSL2 combines the Linux build environment
with Windows-hosted testing. Native Linux can build OpenHCL images, but
does not currently provide that complete local build-and-test loop.

For Linux or WSL2, start with [Linux / WSL2 setup](getting_started/linux.md).
See
[Running from WSL2](getting_started/running_from_wsl.md) to distinguish
running a Linux VMM inside WSL from running a cross-compiled Windows VMM
on the host.

## Finding your way around

Once you can build and run a VM, use this reading path:

1. [Repository Layout](repository_layout.md) maps directories to frontends,
   shared libraries, and tooling.
2. [OpenVMM Architecture](../reference/architecture/openvmm.md) explains
   the management entry points and management/execution responsibilities.
3. [Async and Task Ownership](../reference/architecture/async.md) explains
   how to follow a component's event loop.
4. [State Units and VM Lifecycle](../reference/architecture/state-units.md)
   explains how components start, stop, and participate in save/restore.
5. [Testing](tests.md) helps you choose unit tests, Petri VM tests, or
   guest payloads for your change.

## Validation across products

Starting with one product does not limit the validation needed for a
change. Shared device and VMM libraries are used by both OpenVMM and
OpenHCL, so changes to them need build and test coverage for both affected
products. A successful OpenVMM build alone does not establish that a
shared-code change builds or works in OpenHCL.

The build guides above and [Testing](tests.md) describe local build and
test workflows. The relevant CI checks also provide cross-product
coverage; choose validation that covers the code and scenarios affected
by the change.

## _Aside:_ What is HvLite? Underhill?

As you explore the OpenVMM repo, you may find references to things called
**HvLite** and **Underhill**.

Simply put:

- **OpenVMM** is synonymous with **HvLite**
- **OpenHCL** is synonymous with **Underhill**

HvLite and Underhill were former Microsoft-internal codenames for OpenVMM and
OpenHCL.

Migrating all existing code and documentation away from these codewords is not
an overnight process, and it's quite likely these terms will linger in various
code comments, variable names, library names, etc... the forseeable future.
