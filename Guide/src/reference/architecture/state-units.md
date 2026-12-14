# State Units and VM Lifecycle

State units let OpenVMM and OpenHCL coordinate lifecycle operations across
VM components while respecting their dependencies.

## What is a state unit?

A state unit is a component that participates in operations such as
starting, stopping, resetting, saving, or restoring a VM. Devices use state
units, but so do infrastructure components such as the partition and VM
time.

State units are lifecycle integration points, not a dynamically loaded
device plug-in interface. Device implementations are linked into the
selected VMM binary. A device also needs separate integration with its bus,
guest memory, and interrupt delivery; registering a state unit does not
connect it to guest I/O.

The
[`state_unit`](https://openvmm.dev/rustdoc/linux/state_unit/index.html)
crate, in `vmm_core/state_unit/src/lib.rs`, defines three complementary
pieces:

- **`StateRequest`:** Typed request/reply messages sent over mesh channels.
- **`StateUnits`:** The collection that initiates transitions, waits for
  responses, and applies dependency ordering.
- **`StateUnit`:** An optional trait for implementing request handlers.
  Components can instead handle the request messages directly.

A typical unit runs a task that receives requests and awaits each
handler. The request/reply channel, rather than a callback on an arbitrary
thread, connects it to the lifecycle coordinator. See
[Async and Task Ownership](async.md) for the task model.

## Ordering and completion

`StateUnits::add` returns a `UnitBuilder`. Its `depends_on` method declares
which other units must be ready before this unit starts, resets, or
restores.

The coordinator uses those dependencies differently for each operation:

| Operation | Ordering |
| --- | --- |
| Start, reset, restore | Dependencies before their dependents. |
| Stop | Dependents before their dependencies. |
| Save | No dependency ordering, since saving must not observably mutate state. |

### Example: a bus and its devices

VMBus device units depend on the VMBus server unit. Consider a bus with
storage and network devices; the arrows below point from prerequisite to
dependent:

```text
                  VMBus server
                  /          \
                 v            v
          Storage device   Network device
```

For start or restore, the server handles its request first. Once it
responds, the two device requests can run concurrently. For stop, the
coordinator waits for both devices before stopping the server. This keeps
the bus available while its devices finish stopping.

To see the registration, open `vmm_core/src/vmbus_unit.rs`.
`offer_channel_unit` uses this pattern:

```rust,ignore
let unit = state_units
    .add(name)
    .depends_on(vmbus.unit.handle())
    .spawn(driver, |recv| run_async_unit(ChannelUnit(handle), recv))?;
```

The dependency is explicit metadata, not an ordering inferred from the
order in which devices were registered.

### Waiting without blocking a thread

Unrelated units can make progress concurrently. Concurrency does not
promise CPU parallelism: the executor's thread placement still determines
where their futures run.

A transition is not complete just because its requests have been sent.
The coordinator awaits the replies, including the async work each handler
must finish. A dependent waits for its prerequisite's response before
performing its own transition. This provides synchronization without
blocking an OS thread while a unit waits for I/O.

Reset, save, and restore operate on stopped units. Restore additionally
requires a newly constructed or successfully reset destination; simply
stopping a previously running VM is not sufficient. See
[Save State](../../dev_guide/contrib/save-state.md#destination-lifecycle)
for the restore contract.

## Stopping and saving device work

Stopping a unit coordinates its background processing with VM pause and
save. It is not the same operation as a guest resetting a device. Do not
assume that every stop must drain all backend I/O, or that it can discard
accepted work.

For a task-based device, lifecycle handling commonly coordinates
[`TaskControl`](https://openvmm.dev/rustdoc/linux/task_control/index.html)
workers, defined in `support/task_control/src/lib.rs`. The state unit and
`TaskControl` operate at different levels:

- The state unit's handler decides what a lifecycle request means for the
  component, including which background workers must stop.
- A `TaskControl` worker is started with `start()` and stopped by awaiting
  `stop()`. A handler that needs the worker stopped awaits that completion
  before replying to the state-unit coordinator.
- The worker's run future cooperates with the stop request and leaves
  retained state available for resumption. The
  [NVMe walkthrough](async.md#stopping-is-cooperative) shows that boundary.

For a concrete lifecycle adapter, `ChannelUnit` in
`vmm_core/src/vmbus_unit.rs` implements `StateUnit` by forwarding start and
stop to the channel handle. Its stop handler awaits the channel's reply;
it does not acknowledge the VM transition as soon as the request is sent.

The device's save/restore implementation determines what can be serialized;
stopping alone does not make arbitrary in-flight work saveable.

Use the [save-state rules](../../dev_guide/contrib/save-state.md) when
changing persistent state. Unit names also identify entries during
save/restore, so they are not merely display labels. The
[snapshot format](../../dev_guide/snapshot_format.md#device-state-architecture)
describes matching saved entries to units.

## Failures and unresponsive units

Async does not make a VM lifecycle operation immune to hangs. A unit that
never responds can hold up the transition and any dependents waiting for
it. The coordinator does not automatically quarantine that unit and
continue as if its state change succeeded.

There is a distinction between an operation returning an error and losing
the request/reply channel. Fallible operations such as reset, save, and
restore can return errors to the coordinator. A channel failure for a unit
that remains registered is currently treated as an unrecoverable
programming error and can panic the process.

### Diagnosing a stalled transition

When developing with the
[interactive console](../openvmm/management/interactive_console.md), press
Ctrl-Q to enter command mode and explore the worker's inspection tree:

```text
inspect vm
inspect -r vm
```

Find the affected unit by name and look at `unit_state`, `dependencies`,
and `dependents`. For example, a device still waiting for its bus may be
held up by that prerequisite rather than by its own handler. Unit metadata
is exposed separately from component inspection so that lifecycle state
can still be examined during a transition; the component's own inspection
can itself be unresponsive.

For a reproduction with dependency-wait tracing, set this before launching
OpenVMM:

```bash
export OPENVMM_LOG=info,state_unit=debug
```

Look for `state_change` operations and `waiting on dependency` messages.
See [OpenVMM Logging](../openvmm/logging.md) for span logging and filters.
These are diagnostics, not a recovery or timeout policy.
