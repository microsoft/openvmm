# OpenVMM Architecture

This section describes the architecture of OpenVMM when it runs as a hosted
VMM.

## Hosted OpenVMM and OpenHCL

Hosted OpenVMM runs on the host OS and provides a VM's virtual hardware.
OpenHCL uses many of the same VMM libraries inside a paravisor, running in
VTL2 within the guest partition and providing services to the primary guest
OS in VTL0. These are two uses of the same codebase, not two names for the
same executable.

Device implementations, async utilities, and much of the VMM infrastructure
are shared. Startup, management, and the environment in which that code runs
differ. When following code, first identify the frontend:

- `openvmm/` contains the hosted frontend described on this page.
- `openhcl/` contains the [OpenHCL frontend](openhcl/processes.md).
- `vmm_core/`, `vm/`, and `support/` contain shared building blocks. Their
  location alone does not tell you which process runs them.

See [Repository Layout](../../dev_guide/repository_layout.md) for the source
tree map.

## Management entry points

Hosted OpenVMM currently has three peer entry points into VM execution.
To follow one in the source, start here:

| Entry point | Source path and starting point |
| --- | --- |
| CLI and interactive console | `openvmm/openvmm_entry/src/lib.rs`: `run_control`; `repl.rs` in the same directory handles interactive commands. |
| RPC service | `openvmm/openvmm_entry/src/ttrpc/mod.rs`: `VmService` handles management requests for both gRPC and ttrpc. |
| [Petri](../../dev_guide/tests/vmm.md)'s OpenVMM backend (integration tests) | `petri/src/vm/openvmm/start.rs`: VM startup; `petri/src/worker.rs`: `Worker` sends internal VM requests. |

The CLI and Petri's OpenVMM backend use internal VM-worker messages; they
are not layers on top of the public RPC service. Petri also supports other
VM backends.

See
[Configuration and Management](../openvmm/management.md#choosing-an-interface)
for choosing an interface and understanding its compatibility expectations.

## Control process and VM worker

The control side configures and launches a VM worker. A worker is a logical
component, not necessarily a separate OS process:

- The interactive CLI normally launches the VM worker in a child process
  from the same executable, but also supports in-process execution.
- The RPC service currently runs its VM worker in process.
- Petri's OpenVMM backend launches a worker host in an OpenVMM process.

Process placement is an implementation choice, not a client API contract.

The following diagram shows the logical paths into a hosted VM worker;
the CLI, RPC service, and Petri are alternative entry points.

```text
 Interactive CLI       Management client       Petri test
                              |
                         gRPC / ttrpc
                              |
                         RPC service
       |                      |                    |
       +----------------------+--------------------+
                              |
                    internal mesh messages
                              |
                         VM worker
                              |
             +----------------+----------------+
             |                |                |
      VM lifecycle     Virtual processors    Devices
                              |                |
                    Virtualization backend   I/O backends
                              |
                   Host virtualization API
```

The worker owns VM execution, including the partition, virtual processors,
and device emulation. Start with `LoadedVm` in
`openvmm/openvmm_core/src/worker/dispatch.rs` to follow its construction and
request handling. The messages it receives are defined by `VmRpc` in
`openvmm/openvmm_defs/src/rpc.rs`.

The control side handles management requests and can open resources and
pass them to workers. `VmmMesh` in
`openvmm/openvmm_entry/src/meshworker.rs` selects local workers or child
worker hosts. The process split allows these roles to be isolated rather
than giving all guest-facing code the control process's authority.

```admonish note title="A separate process is not automatically a sandbox"
The process split is a foundation for confinement, not a guarantee that a
worker runs with reduced OS privileges. Existing hosted workers do not
automatically apply the sandbox infrastructure. See
[Worker Sandboxing](sandbox.md) for current integration status and limits.
```

### Public RPC versus internal mesh

The public RPC server accepts client connections on its configured socket.
The control-to-worker connection is different: it uses typed
[mesh](openvmm/mesh.md) channels established during worker launch.
Internal messages can carry channel endpoints and OS resources as well as
ordinary data.

A child worker is invited into the mesh using OS resources supplied by its
parent; its management channel is not another public gRPC listener. This
does not make messages from a compromised worker trustworthy. See
[Joining a mesh](openvmm/mesh/internals.md#joining-a-mesh) for transport and
authentication details, including the distinction between child launch and
external-process listeners.

## Inside the worker

[State units](state-units.md) organize participation in VM lifecycle
operations such as start, stop, reset, save, and restore. They are not just
devices: infrastructure such as VM time and the partition participates too.
State units handle lifecycle ordering; bus interfaces separately connect
devices to guest I/O and interrupts.

Much of this work is expressed as async tasks exchanging messages rather
than callbacks on arbitrary threads. Read
[Async and Task Ownership](async.md) for that programming model before
following a device's event loop.

## Further reading

- [Memory Layout](./openvmm/memory-layout.md) describes the guest physical
  address space.
- [Memory Backing](./openvmm/memory-backing.md) explains how guest RAM is
  allocated and shared.
- [NUMA Topology](./openvmm/numa.md) covers guest NUMA configuration and host
  memory placement.
- [Device Tree](./openvmm/device-tree.md) describes the device trees that
  OpenVMM builds for IGVM files and ARM64 Linux direct boot.
- [Timekeeping](./timekeeping.md) explains clocks, timers, and their
  behavior across VM lifecycle changes.
- [mesh](./openvmm/mesh.md) describes OpenVMM's inter-process communication
  framework.
