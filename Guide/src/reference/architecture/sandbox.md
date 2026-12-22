# Worker sandboxing

The [`sandbox`](https://openvmm.dev/rustdoc/linux/sandbox/index.html) crate
provides process-confinement mechanisms for worker hosts. It separates the
policy describing a worker's authority from the process-launch code that
establishes it.

**Integration status:** OpenVMM provides opt-in Linux confinement for separate VM
and TPM worker processes through `--sandbox`, PAL/Mesh launch support, and early
worker-side `sandbox::apply` calls. Sandboxing is disabled by default.
RPC servers run workers in-process by default and require `--multi-process`
alongside `--sandbox`. Single-process mode runs workers in the control process
and cannot be combined with sandboxing. Worker tracing also conflicts with
sandboxing.
Windows preparation data exists, but neither PAL's sandboxed Windows launch nor
the worker-side backend is implemented. Requesting those paths returns an error.

## Scope and trust boundary

The purpose is to limit what a compromised worker can reach, not to prevent
worker compromise or replace validation of guest input. The control process
retains ambient authority and supplies the worker's resources.

The unit of confinement is an OS process, not an individual Rust worker. A
[Mesh host](openvmm/mesh/usage.md#workers) can run multiple workers, but all
workers and the Mesh runtime in that process share its sandbox. Workers that
need different authority must use separate host processes.

Resources already held by the worker remain authority. An inherited descriptor
or a device handle delivered through Mesh is not made harmless by restricting
filesystem paths. Likewise, Mesh messages from a confined worker remain
untrusted and must be validated by their recipients.

## Policy and mechanism

- **`sandbox::Profile` and `Builder`** describe filesystem grants, network
  scope, and optional syscall denials.
- **The `sandbox` platform backend** translates that policy into OS
  restrictions on the current process.
- **`sandbox::profiles`** supplies concrete OpenVMM VM/TPM policy presets and
  shared bases. These are consumer policy, not requirements of every sandbox.
- **The PAL process builder** creates the child with the prepared namespace
  configuration, maps IDs, and enforces descriptor inheritance.
- **`mesh_process`** carries an optional profile through preparation and
  preserves the Mesh bootstrap transport, without selecting worker roles.
- **The consumer entry point** selects a matching policy for launch and worker
  startup, applies it before worker initialization, and terminates on failure.

Profiles are Rust values compiled into the program. Mesh does not transmit a
profile to the child: the worker applies its linked policy. Launch preparation
and worker-side policy must agree.

The VM and TPM presets are not a universal definition of safe worker
authority. For example, the VM preset retains the caller's network namespace
and grants selected device nodes; the TPM preset uses an isolated network
namespace. Their filesystem choices belong beside the
[profile definitions](https://github.com/microsoft/openvmm/tree/main/support/sandbox/src/profiles),
not in the generic process launcher.

## Launch lifecycle

There are three API stages and a small pre-exec step in the process builder:

1. **Prepare, in the control process.** `sandbox::prepare` returns inert
   `SandboxProcessConfig` data. It does not create a process, change handles,
   or apply confinement to the caller.
2. **Spawn, in PAL.** On Linux, PAL creates the requested namespaces, writes
   the child's UID/GID mappings, preserves explicitly selected descriptors,
   and executes the worker image.
3. **Apply, in the worker.** `sandbox::apply` assembles the filesystem view
   and applies process restrictions before joining Mesh, starting threads, or
   consuming untrusted input.
4. **Tighten, optionally after initialization.** `sandbox::tighten` stacks
   additional restrictions. Linux currently supports additional seccomp
   denials synchronized across all threads; path revocation is unsupported.

The Linux launch flow below shows the worker integration. Mesh prepares the
launch, and the OpenVMM entry point invokes `apply` in the child before worker
initialization.

```mermaid
flowchart TD
    subgraph Control ["Control process"]
        Select["Select worker profile"] --> Prepare["sandbox::prepare"]
        Prepare --> Launch["PAL: create child in requested namespaces"]
    end
    subgraph PreExec ["PAL pre-exec child"]
        Maps["Map UID/GID"] --> Handles["Filter inherited descriptors"]
    end
    subgraph Worker ["Worker image"]
        Boot["Trusted loader and runtime startup"]
        Apply["Consumer entry point: sandbox::apply<br/>Filesystem, capabilities, selected syscall policy"]
        Init["Start Mesh and worker initialization"]
        Stop["Terminate worker"]
        Tighten["Optional sandbox::tighten"]
        Boot --> Apply
        Apply -->|Success| Init
        Apply -->|Failure| Stop
        Init --> Tighten
    end
    Launch --> Maps
    Handles -->|Execute worker image| Boot
```

PAL's pre-exec setup is limited to the launch configuration prepared by the
control process. Policy construction and rich sandbox setup belong after
execution of the worker image, while the worker is still single-threaded.

The Linux sandbox is not fully established at process creation. The loader,
runtime startup, and code through successful `apply` are trusted bootstrap.
They must not start worker threads, join Mesh, or process attacker-controlled
input before confinement completes.

The bootstrap Mesh descriptor survives launch filtering. After `apply`,
normal working resources can arrive through Mesh's typed messages and
[OS-resource transport](openvmm/mesh/internals.md#joining-a-mesh).

## Linux confinement

The primary filesystem boundary is a new mount namespace containing a tmpfs
root populated by explicit bind mounts. The worker pivots into that root and
detaches the old root. Grant-specific mount attributes distinguish readable
data, executable code, writable data, and single-device access.

User, mount, and IPC namespaces are required. The user namespace allows setup
without requiring host root privileges, but does not allocate a distinct host
identity: namespace UID/GID 0 map to the spawning process's effective UID/GID.
A new network namespace is also required unless the profile selects
`Network::Unrestricted`.

Landlock supplements the mount boundary where available. Its rules degrade
according to the kernel ABI, and failure logs a warning rather than aborting
startup. It is not the primary filesystem boundary. The filesystem setup also
provides scratch storage and requires either a fresh proc mount or a restricted
bind of the host's proc mount. A profile with no explicit grants is not a
process with no filesystem objects.

After filesystem setup, the backend locks securebits, drops capabilities,
and sets `no_new_privs`. Seccomp, when selected by the profile, is installed
last so it can deny setup syscalls that are no longer needed. It is a
default-allow denylist, not a complete syscall allowlist.
On x86-64, filtered workers and their libraries must use the native 64-bit
syscall ABI; both i386 and x32 syscall ABIs are rejected. This restriction
applies to worker execution, not to the VM guest's syscall ABI.
Selecting no seccomp policy leaves that syscall surface unfiltered.

Required setup failures are returned to the caller; launch is not retried with
fewer namespaces. Worker-side setup can fail after irreversible restrictions
have been applied, so the caller must terminate rather than continue
initialization. The crate provides `EXIT_SANDBOX_FAILED` for that purpose.

## Availability and limits

Linux availability depends on both kernel support and host policy permitting
the requested namespace operations and UID/GID mappings. Unprivileged setup
does not bypass AppArmor or container restrictions. The crate does not install
host policy or change system security settings. See the
[platform prerequisites and test instructions](https://github.com/microsoft/openvmm/tree/main/support/sandbox#platform-support)
for the Ubuntu AppArmor requirement and opt-in namespace tests.

Linux workers currently retain their host UID/GID and PID visibility, and
cross-process signaling is not yet restricted. This is not a complete
isolation boundary against other processes running under the same host UID.
Passed device handles also retain their underlying kernel interface surface.

Windows launch-policy types describe an intended LPAC configuration, not an
implemented Windows isolation boundary. Future platform support or additional
restrictions must be validated independently; they are not guarantees of the
current backend.
