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
crate defines three complementary pieces:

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

When registering a unit, its builder declares which other units it depends
on. For example, a device may require its bus to be initialized before it
can restore state.

The coordinator uses those dependencies differently for each operation:

| Operation | Ordering |
| --- | --- |
| Start, reset, restore | Dependencies before their dependents. |
| Stop | Dependents before their dependencies. |
| Save | No dependency ordering, since saving must not observably mutate state. |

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
workers. Stopping must leave their retained state consistent for the next
operation. The device's save/restore implementation determines what can be
serialized; stopping alone does not make arbitrary in-flight work
saveable.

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

For diagnosis, the state-unit inspector exposes unit states, dependencies,
and dependents; tracing records state-change operations and dependency
waits. These are diagnostics, not a recovery or timeout policy.
