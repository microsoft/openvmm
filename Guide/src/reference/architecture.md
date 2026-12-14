# Architecture

This chapter discusses the architecture of various key parts of the OpenVMM
codebase.

Start with [OpenVMM Architecture](architecture/openvmm.md) for hosted VM
execution, or [OpenHCL Architecture](architecture/openhcl.md) for the
paravisor environment. Both use shared device and VMM libraries.

[Async and Task Ownership](architecture/async.md) explains the programming
model used by many of those components.
[State Units and VM Lifecycle](architecture/state-units.md) explains how
their lifecycle operations are ordered and awaited.

[Timekeeping](./architecture/timekeeping.md) covers the clock domains,
timers, and lifecycle behavior shared by OpenVMM and OpenHCL.
