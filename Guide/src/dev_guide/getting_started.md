# Getting Started (for Developers)

This chapter discusses all the basic steps required to begin building code in
the OpenVMM project.

By the end of this chapter, you will have:

- Cloned the OpenVMM git repo
- Installed all required pre-build dependencies (e.g: Rust)
- Built a local copy of OpenVMM and, optionally, OpenHCL
- (optionally) Set up a suggested VSCode-based development environment

## Finding your way around

You do not need to build OpenHCL to begin developing hosted OpenVMM.
Start with the setup instructions for your host and
[Building OpenVMM](getting_started/build_openvmm.md). WSL2 is a useful
development environment for both Linux and Windows targets; see
[Running from WSL2](getting_started/running_from_wsl.md) to distinguish
running a Linux VMM inside WSL from running a cross-compiled Windows VMM
on the host.

Once you can build and run a VM, use this reading path:

1. [Repository Layout](repository_layout.md) maps directories to frontends,
   shared libraries, and tooling.
2. [OpenVMM Architecture](../reference/architecture/openvmm.md) explains
   the management entry points and control/worker process split.
3. [Async and Task Ownership](../reference/architecture/async.md) explains
   how to follow a component's event loop.
4. [State Units and VM Lifecycle](../reference/architecture/state-units.md)
   explains how components start, stop, and participate in save/restore.
5. [Testing](tests.md) helps you choose unit tests, Petri VM tests, or
   guest payloads for your change.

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
