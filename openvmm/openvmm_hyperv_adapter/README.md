# `openvmm_hyperv_adapter`

A host process, such as the Hyper-V VM management service (`vmms.exe`), loads
`openvmm_hyperv_adapter.dll` to use OpenVMM as a VM backend. The host passes
the VM configuration as an HCS compute-system JSON, which the adapter
translates into an OpenVMM `CreateVmRequest`. The adapter launches
`openvmm.exe --rpc` as the VM's worker process, which runs the VM through the
Windows Hypervisor Platform (WHP). It also starts a thread for the VM that
runs the host's requests in order against the worker and reports each result
to the host through a callback. The adapter manages the VM's VMSwitch ports,
serial-console pipes, and ETW logging in the host process. This crate builds
both the DLL (`cdylib`) and an `rlib` for Rust tests.

## Boundaries and contracts

```text
Windows host repo                          OpenVMM repo (this workspace)
+-------------------------------+          +---------------------------------------+
| Host process, such as         |  C ABI   | openvmm_hyperv_adapter.dll            |
| vmms.exe or vmcompute.exe     |<========>| (loaded into the host)                |
+-------------------------------+   v1    |      | private AF_UNIX TTRPC           |
                                           |      v                                |
                                           | per-VM openvmm.exe --rpc              |
                                           |      | WHP -> guest VM                |
                                           +---------------------------------------+
```

Process and identity boundaries (per VM):

```text
+----------------- host process (host identity) -----------------+
| host service + openvmm_hyperv_adapter.dll                      |
|                         same process                           |
+------------------------------+---------------------------------+
                               | launches / private AF_UNIX TTRPC
                               v
+------------ openvmm.exe --rpc (worker process) ----------------+
| worker process token if supplied; otherwise host identity      |
+----------------------------------------------------------------+
```

- **Host-to-adapter contract:** The versioned C ABI (`OpenVmmHyperVGetApi`) is
  defined in [the ABI header](include/openvmm_hyperv_abi.h) and implemented in
  [src/abi.rs](src/abi.rs) and [src/abi/](src/abi). Keep the host-side
  declaration in sync with this header and deploy the DLL with a matching
  host.
- **Adapter-to-worker boundary:** The DLL and `openvmm.exe` are built from the
  same workspace. Their `mesh_rpc` / `openvmm_ttrpc_vmservice` protocol over
  Win32 `AF_UNIX` TTRPC is private and evolves in lockstep, not as a separate
  cross-repo contract.

## From creation to unload

In the steps below, `api.<name>` denotes a function pointer in the adapter's
v1 API table that the host invokes. `api.createContext`, `api.closeContext`,
and `api.createWorker` are global. The functions in `api.worker` act on one
worker handle returned by `api.createWorker`.

1. **Configure:** The host loads the DLL, calls `OpenVmmHyperVGetApi` to
   get the adapter's v1 API table (`api`), and invokes `api.createContext`
   with its ETW provider; see [Load](#load). It then invokes
   `api.createWorker` with the context, HCS
   `Schema::ComputeSystem` JSON plus host-controlled paths and an optional
   per-VM worker token. The adapter validates and translates these inputs
   into a worker configuration and a TTRPC `CreateVmRequest`.
2. **Launch:** The adapter's implementation of `api.createWorker` creates a
   protected per-VM `run\<nonce>\` directory for the RPC socket, starts
   `openvmm.exe --rpc` in a Job Object, and creates VMSwitch DirectIO ports
   for configured NICs in the host process. It returns a worker handle
   without waiting for the VM to start.
3. **Run:** The host invokes `api.worker.initialize`; the adapter connects to
   the worker over AF_UNIX TTRPC and creates the VM paused. The host then
   invokes `api.worker.start`, `api.worker.pause`, or `api.worker.resume` as
   needed. State-changing operations run in submission order.
   `api.worker.queryState` uses a separate connection so it does not queue
   behind the adapter's operations. `openvmm.exe` still handles requests one
   at a time, so a query can wait for a VM create, pause, resume, or teardown
   in progress. `api.worker.getProcessId`,
   `api.worker.duplicateProcessHandle`, and `api.worker.duplicateJobHandle`
   return immediately; the host owns each duplicated handle and closes it
   with `CloseHandle`. The job kills the worker when its last handle,
   including the adapter's own, closes.
4. **Stop and unload:** The host invokes `api.worker.shutdown` to request ACPI
   shutdown; the adapter waits for guest halt and tears down the VM. Forced
   shutdown skips the cooperative wait. The host can invoke
   `api.worker.guestShutdown` to ask the guest, through the Hyper-V Shutdown
   IC, to power off, reboot, or hibernate without tearing down the worker. It
   completes when the guest accepts the request, or with
   `HRESULT_FROM_WIN32(ERROR_NOT_READY)` when the guest cannot accept it yet.
   A guest that then powers off raises a guest-halt event. Stopping is
   terminal: after a shutdown or power-off, the worker rejects
   `api.worker.initialize` and the other state operations with
   `HRESULT_FROM_WIN32(ERROR_INVALID_STATE)`, while further stops succeed.
   Once `api.createWorker` succeeds, the host owns the worker even if
   `api.worker.initialize` fails: it must invoke `api.worker.destroy` and wait
   for its completion, which follows all other operations and event
   callbacks. After destroying all workers, the host invokes
   `api.closeContext` and may unload the DLL only when it returns `S_OK` for
   every context; see [Unload](#unload).

Accepted asynchronous operations invoke their completion callback exactly
once, possibly before the call returns; rejected calls invoke none. Callback
order can differ from operation order, so the host uses the supplied sequence
numbers. Guest-halt and worker-exit notifications arrive through a separate
event callback. If the VM fails inside a running `openvmm.exe`, the adapter
terminates `openvmm.exe` with exit code 1067 (`ERROR_PROCESS_ABORTED`), so
the host gets a worker-exit notification as for a crash.

## Load

The DLL has one entry point, `OpenVmmHyperVGetApi`, which returns a table of
all other adapter functions. The host loads the DLL by fully qualified path
or from a restricted search location, so that the DLL search order cannot
load a different copy. It then calls `OpenVmmHyperVGetApi` with the ABI
version and a table for the adapter to fill. The call fills the table only
if every argument is valid, and has no other effect.

The host then invokes `api.createContext` with its ETW provider. A context
holds the registered provider and the runtime threads of the workers created
from it. The adapter's code keeps no state outside its contexts, so contexts
are independent and may use different providers. `api.createContext` starts
no threads; each `api.createWorker` call starts the thread for its VM.

`vmms.exe` loads one adapter per process, creates one context, and shares it
among all VMs. It loads a bare file name only from System32 and otherwise
requires a fully qualified path. It fails the load if the returned table has
another ABI version or lacks a function that it requires. A changed path
takes effect only when `vmms.exe` next loads the adapter.

## Unload

The host must not unload the DLL while an adapter thread can still run its
code. To unload, the host:

1. Invokes `api.worker.destroy` for each worker and waits for its completion,
   which is the worker's last callback. The completion can run before the
   `api.worker.destroy` call returns, so the host also waits for that call to
   return.
2. Invokes `api.closeContext` for each context from a thread that is not
   running an adapter callback, because an adapter thread cannot wait for
   itself to exit.
3. Unloads the DLL only after `api.closeContext` succeeds for every context
   and every adapter call on every host thread has returned.
   `api.closeContext` tracks adapter threads, not host threads that are
   still returning from an adapter call.

A VM's IOCP thread (see [Queue model](#queue-model)) can still be running
after the `worker.destroy` completion returns. The context keeps each thread's
handle and joins the thread once it has exited; it never blocks to do so.
`api.closeContext` succeeds only when every worker of the context is
destroyed and every thread has exited and been joined, and then frees the
context. While a thread is still exiting, it returns `E_PENDING` with a
wait-only handle to that thread; the host waits on that handle, closes it,
and calls again. While a worker is not yet destroyed, or something else
still holds the context, it returns `HRESULT_FROM_WIN32(ERROR_BUSY)` with no
handle. Any failure leaves the context valid. While `api.closeContext` runs,
and after it succeeds, the host must not pass the context to any function.

`vmms.exe` can release its last adapter reference on an adapter callback
thread, so it schedules the unload on a timer. The timer holds a lock while
it calls `api.closeContext`, and a VM start takes the same lock before it
reuses the adapter, so no `api.createWorker` call overlaps the close. The
timer retries while the context is busy or pending and unloads the DLL once
the close succeeds. If a VM starts before the timer runs, `vmms.exe` reuses
the adapter and cancels the unload. If the timer cannot be created or
`api.closeContext` fails for another reason, the DLL stays loaded.

## Queue model

Inside the adapter DLL, each VM has its own actor, two inbound command queues,
and zero or one outbound event queue. These queues are not shared between VMs:

- **Operations:** `api.worker.initialize`, `api.worker.start`,
  `api.worker.pause`, `api.worker.resume`, `api.worker.shutdown`,
  `api.worker.guestShutdown`, and `api.worker.powerOff` enter this queue.
  The adapter assigns operation IDs under a per-VM submission lock, preserving
  the order of concurrent submissions.
- **Control:** `api.worker.cancel` and `api.worker.destroy` enter a separate
  queue so the actor can handle them while an operation is in flight.
- **Events (outbound, optional):** When the host supplies `onEvent`, one queue
  carries guest-halt and worker-exit notifications from the actor to its
  event callback task. Without `onEvent`, no event queue is created.

Each worker owns one `DefaultPool` with its own IOCP thread and driver. The
pool uses one runnable queue to schedule **all tasks for its VM**. The queue
holds ready tasks, not commands or results. Arrows show message flow, not
scheduling.

```text
adapter DLL (host process)                                      workers

  VM A                 +------- DefaultPool A --------+
                       | driver A / IOCP thread A     |
                       | [runnable queue A]           |
                       |   for scheduling all A tasks |
                       |                              |
  [ops A] --------+--->| actor task A <---------------+--TTRPC--> openvmm A
  [control A] ----+    |       | operation result     |
                       |       v                      |
  host callback A <----| completion task(s) A         |
                       +------------------------------+

  VM B                 +------- DefaultPool B --------+
                       | driver B / IOCP thread B     |
                       | [runnable queue B]           |
                       |   for scheduling all B tasks |
                       |                              |
  [ops B] --------+--->| actor task B <---------------+--TTRPC--> openvmm B
  [control B] ----+    |       | operation result     |
                       |       v                      |
  host callback B <----| completion task(s) B         |
                       +------------------------------+
```

The actor checks control messages first, then process-exit and guest-halt
notifications and the current operation. It removes the next operation from
its queue only when none is in flight. Cancellation can abort a queued or
in-flight operation; destruction aborts remaining operations and waits for
their callbacks before its own completion. `api.worker.queryState` bypasses
these queues, using a separate per-VM RPC connection; its result is not
ordered with state operations. `openvmm.exe` serves both connections one
request at a time, so a query can still wait for a state change it is
applying.

The actor, queries, and event and completion callbacks all run on that VM's
pool. A ready TTRPC call, process wait, or timer wakes the waiting task.
Scheduling within a VM is cooperative, so a blocking callback can stall that
VM. Other VMs run independently, and their callbacks can run concurrently.
A panic ends only the task that raised it. That task's pending callback
reports `E_UNEXPECTED` or `E_ABORT`. If a panic ends the VM's pool itself,
later calls for that VM cannot start a task, so they invoke their callback
with `E_ABORT` on the calling host thread before returning. A host must not
hold a lock across an adapter call when the callback takes the same lock.

The pool and its thread exit after the last driver and task are dropped;
[Unload](#unload) describes how the host waits for them.

There is no outbound completion queue: each accepted operation and each
`api.worker.queryState` call has its own callback-forwarding task. Callback
delivery can differ from operation order. Successful queued-operation
completions and events receive increasing numbers from the same per-VM
sequence; failed completions and the `api.worker.destroy` completion use
zero. `api.worker.queryState` callbacks have no sequence field.

## Locking and synchronization

The adapter holds no lock across a blocking call, an RPC, or a host
callback. It has no process-wide lock, and VMs share no IOCP or driver.

- **Per-VM submission lock:** A short lock assigns each queued operation its
  ID and posts it to the actor's queue, so IDs follow queue order. The actor
  relies on this order to discard a cancel that arrives after its operation
  finished.
- **Actor state:** Each VM's actor task owns its state, so the state needs
  no lock. Other code reaches the actor only through its queues.
- **Context state:** A short per-context lock guards the context's thread
  handles and live-worker count for `api.closeContext`. Worker log names use
  a random value for each launch, so no counter is shared.

The adapter invokes host callbacks on its IOCP threads with no adapter lock
held. Callbacks must be thread-safe and must not block, call
`api.closeContext`, or unload the DLL. Callbacks for different VMs can run
at the same time.

Libraries such as `mesh` and `pal_async`, and Windows, synchronize their
own internal state.

## Host-side I/O

- **Networking:** The adapter creates and holds each VMSwitch DirectIO port
  in the host process for the VM lifetime. It passes the port identifiers to the
  worker in `CreateVmRequest` so the guest's synthetic NICs use those ports;
  the adapter does not proxy guest network traffic.
- **Serial ports:** HCS `ComPorts["0"]` and `ComPorts["1"]` become COM1 and
  COM2 on their named pipes. Each pipe can connect to an existing named pipe
  server or have the worker create one; the host's `com1PipeMode` applies to
  both ports. Only local `\\.\pipe\` paths are accepted.

## Diagnostics

The adapter reports through ETW. Its only files are the worker stderr logs,
one for each launch.

- **Events:** The adapter writes TraceLogging events named `OpenVmmAdapter`,
  with `VmId` and `Message` fields, to the ETW provider and keyword that the
  host passes to `api.createContext`. To capture them, enable that
  provider at informational level or higher and filter on `VmId`.
  `vmms.exe` passes its `Microsoft.Windows.HyperV.Management` provider.
- **Failures:** The ABI returns only an `HRESULT`. Each failed
  `api.createWorker` call, operation, or query also writes an error event
  that gives the reason. Argument checks that fail before any work starts
  write no event. An event written where the VM ID is not known, such as
  for a panic caught in `api.createWorker`, has an empty `VmId`. A panic
  caught in `OpenVmmHyperVGetApi`, `api.createContext`, or
  `api.closeContext` writes no event.
- **Registration:** Each context registers the provider when it is created
  and releases it when `api.closeContext` succeeds. The DLL installs no
  `tracing` subscriber, so `tracing` output from the libraries it uses is
  discarded.
- **Log file:** The adapter writes `openvmm-<VmId>-<nonce>.log`, the
  worker's stderr output, to the log directory that the host passes to
  `api.createWorker`. `<nonce>` is the random value that also names the
  launch's `run\<nonce>\` directory, so a later launch does not overwrite
  the log.
- **Threads:** Each VM's IOCP thread is named `openvmm-hyperv-<VmId>`.

## Security and isolation

- **Host and adapter:** The DLL runs inside the host process under the host's
  identity. The C ABI is a repository boundary, not a process or privilege
  boundary; the adapter validates input but is not isolated from its host.
- **Worker image:** Before each launch the adapter opens `OpenVmmPath` with
  read-only sharing, so nobody can modify, replace, or rename it, and keeps it
  open until the worker process has been created. The image must carry a valid
  Authenticode signature, embedded or in an installed system catalog, whose
  chain ends at a Microsoft root (`CERT_CHAIN_POLICY_MICROSOFT_ROOT` with the
  application-root flag): a Windows root, or Microsoft Root Certificate
  Authority 2011, which Microsoft product (ESRP) signing uses. A Microsoft test
  root is accepted only while test signing is on. A rejected image fails
  `createWorker` with the WinTrust or certificate `HRESULT`, such as
  `TRUST_E_NOSIGNATURE` or `CERT_E_UNTRUSTEDROOT`. The worker also runs with the
  mitigation that blocks it from loading non-Microsoft images.
- **Worker process:** A host-supplied per-VM token (such as a `WpToken`) runs
  `openvmm.exe` under that identity when available; without one, the worker
  inherits the host's identity. Its kill-on-close Job Object governs
  lifetime, while process mitigations and a policy disallowing child
  processes constrain execution. None of these substitutes for a per-VM
  token's privilege separation.
- **VM files and IPC:** A randomly named, protected per-VM runtime directory
  holds the AF_UNIX RPC socket. The configured log directory holds the
  worker stderr logs; protecting that parent directory
  without a worker token is still a follow-up.

## Implementation map

- [include/openvmm_hyperv_abi.h](include/openvmm_hyperv_abi.h) and
  [src/abi.rs](src/abi.rs): the C ABI, its function tables, and the
  `OpenVmmHyperVGetApi` export. The Windows x64 check-in gate exercises it
  with [examples/abi_consumer.c](examples/abi_consumer.c). Its submodules:
  - [src/abi/types.rs](src/abi/types.rs): the `#[repr(C)]` types that mirror
    the header, and the conversions of its enums.
  - [src/abi/context_api.rs](src/abi/context_api.rs) and
    [src/abi/worker_api.rs](src/abi/worker_api.rs): the functions in the
    context and worker tables. Each checks its handle and arguments.
  - [src/abi/create.rs](src/abi/create.rs): `createWorker` parameter
    validation.
  - [src/abi/abi_worker.rs](src/abi/abi_worker.rs): the worker behind a
    handle, and operation submission.
  - [src/abi/callback.rs](src/abi/callback.rs): host callbacks that run
    exactly once, and event forwarding.
  - [src/abi/strings.rs](src/abi/strings.rs): bounded readers for
    host-supplied strings.
  - [src/abi/ffi.rs](src/abi/ffi.rs): panic containment for every entry
    point and host callback.
- [src/hcs_schema.rs](src/hcs_schema.rs) and [src/config.rs](src/config.rs):
  HCS JSON types, validation, and TTRPC request translation.
- [src/worker.rs](src/worker.rs): the per-VM worker handle, operation
  submission, and teardown. Its submodules:
  - [src/worker/types.rs](src/worker/types.rs): operations, VM states,
    events, and errors.
  - [src/worker/endpoint.rs](src/worker/endpoint.rs): the `AF_UNIX`
    endpoint `openvmm.exe` serves `vmservice` on, and the client for it.
  - [src/worker/launch.rs](src/worker/launch.rs): process launch, log and
    runtime directories, and VMSwitch port creation.
  - [src/worker/actor.rs](src/worker/actor.rs): the per-VM actor that runs
    operations in order.
  - [src/worker/rpc.rs](src/worker/rpc.rs): `vmservice` calls, state
    queries, and waiting for `openvmm.exe` to exit.
- [src/context.rs](src/context.rs): the context that `api.createContext`
  returns, which owns the registered ETW provider and tracks IOCP threads.
- [src/runtime.rs](src/runtime.rs), [src/trace.rs](src/trace.rs), and
  [src/win32.rs](src/win32.rs): per-VM async runtime, ETW diagnostics,
  process launch, and Windows security helpers.
  [Worker tests](src/worker/tests.rs) use a
  [mock VM service](src/worker/test_support.rs).

## Known follow-ups

Each is marked with a `TODO` in the source.

**Required before production use:**

- Launch workers with `DETACHED_PROCESS` once the PAL process builder supports
  it; otherwise a service host gives each worker a hidden console.
- Supply restricted security descriptors for the COM1 and COM2 named-pipe
  servers created by `openvmm.exe`; they currently use the default DACL.

**Security and isolation hardening:**

- Apply the protected log-directory DACL even without a worker token, and
  reject reparse points in path ancestors.
- Verify that an existing COM pipe server is trusted before connecting to it.
- Give the worker a minimal environment block and restore process-token
  privileges after launch.

**Compatibility and reliability:**

- Cap the worker stderr log size.
- Accept remote `\\server\pipe\...` COM pipe paths, which Hyper-V allows
  (GuestBVT's `/uefidebug:<server>` uses one for COM2), once connecting to
  another machine cannot expose the host's credentials.

## Improvements

- **Expose an opaque worker handle, not the worker object.** `createWorker`
  returns the address of the adapter's worker object, and each per-worker call
  dereferences it. A magic value rejects some stale or wrong handles, but a
  call after `destroy`, a second `destroy`, or a call racing `destroy` is still
  undefined behavior in the host process. Keep workers in a DLL-global table of
  reference-counted slots and return a handle that encodes a slot index and a
  generation count. Unknown, stale, or destroyed handles then fail with
  `E_HANDLE`, and calls already running finish on their own reference. The C
  type is already opaque, so callers need no change. Context handles, which
  are `Arc::into_raw` pointers, have the same exposure when `closeContext`
  races another call, and should use the same table.

## Build and test

From the repository root on Windows (with MSVC Build Tools on `PATH`):

```cmd
cargo xtask fmt --fix
cargo clippy -p openvmm_hyperv_adapter --no-deps --all-targets -- -D warnings
cargo doc --no-deps -p openvmm_hyperv_adapter
cargo test -p openvmm_hyperv_adapter
cargo build --profile hyperv-adapter-dev -p openvmm_hyperv_adapter
cargo build --profile hyperv-adapter-release -p openvmm_hyperv_adapter
```

Setting `OPENVMM_HYPERV_ADAPTER_ALLOW_UNSIGNED_WORKER=1` in the host process
lets the adapter launch an unsigned worker: it turns off the worker image
check and the non-Microsoft image mitigation. Only builds with debug
assertions read this variable. Builds without debug
assertions, including `hyperv-adapter-release`, always enforce the checks. To
run `openvmm.exe` under the adapter on a test machine, turn on test signing and
sign it with a Microsoft test certificate.

Build the DLL with the `hyperv-adapter-dev` or `hyperv-adapter-release`
profile. They set `panic = 'unwind'`, so a panic in the adapter becomes an
error `HRESULT` for the host. The workspace's `dev` and `release` profiles
abort the host process instead.

Key outputs, under the default `target` directory, each exporting
`OpenVmmHyperVGetApi`:

- `target\hyperv-adapter-dev\openvmm_hyperv_adapter.dll`
- `target\hyperv-adapter-release\openvmm_hyperv_adapter.dll`
