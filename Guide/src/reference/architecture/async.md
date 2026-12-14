# Async and Task Ownership

This page explains the async task model used throughout OpenVMM and OpenHCL
and how to read a device event loop.

## Tasks, not a thread per object

A common pattern is for a task to own mutable component state and process
events in an async loop. Other components send messages rather than
mutating that state from callbacks on arbitrary threads. The owner can
update its local state in straight-line code without taking a mutex for
each event.

A task is not an OS thread. Its future is polled by an executor. When a
wait cannot complete, the future returns `Pending` and arranges to be
woken when it can make progress. This allows many tasks to share a thread.
An `.await` may also complete immediately; it does not necessarily yield
to another task.

This separates what work a component performs from which thread runs it.
OpenVMM uses the project's
[`pal_async`](https://openvmm.dev/rustdoc/linux/pal_async/index.html)
infrastructure for async execution and platform I/O, rather than a
Tokio-based device runtime. Do not assume one thread per task or that
independent tasks necessarily execute on different CPUs.

The ownership pattern reduces synchronization within a component; it does
not eliminate synchronization throughout the VMM. Shared resources,
guest memory, and communication between tasks still need appropriate
coordination. A device can have multiple tasks, each owning different
parts of its state.

## Reading an event loop

When opening unfamiliar async code, identify:

1. **The owner:** Which task owns the mutable state?
2. **The inputs:** Which channels, guest queues, timers, or I/O completions
   can wake it?
3. **The wait:** Where does it choose the next ready event?
4. **The progress:** What state does it retain while an operation is
   outstanding?
5. **The lifecycle:** How does it stop, resume, or report failure?

[`mesh`](openvmm/mesh/usage.md) provides typed channels and request/reply
messages for many of these inputs. Not every event is a mesh message:
guest queue readiness and backend I/O futures can participate in the same
loop.

### Example: an NVMe I/O handler

The [NVMe emulator](../emulated/NVMe/overview.md) provides a concrete
example in `vm/devices/storage/nvme/src/workers/io.rs`. Each handler owns
one completion queue and the submission queues associated with it.
`IoHandler::process` waits for several kinds of event:

| Event | Work performed by the owner |
| --- | --- |
| A submission queue has a command | Consume the command and retain a future for the backend I/O. |
| Backend I/O completes | Construct a guest completion, or retain it if the completion queue is full. |
| The guest makes completion-queue space available | Publish a retained completion. |
| A submission queue finishes deletion | Remove it and notify the admin handler. |

The handler can have multiple backend operations in flight without
allowing each completion to mutate the completion queue on an arbitrary
thread. One event loop serializes those updates. Separate handlers can
still make progress independently.

The loop uses `poll_fn` to combine readiness checks. Other components use
async selection between futures or channel receives. In either form,
returning `Pending` must leave a way for a readiness change to wake the
task; it is not a request to busy-poll.

## Stopping is cooperative

An async task is not automatically interruptible. Blocking a thread or
running an unbounded loop can prevent other tasks on that executor from
progressing. Even a loop containing `.await` can keep running if every
awaited operation is immediately ready.

Device background work commonly uses
[`TaskControl`](https://openvmm.dev/rustdoc/linux/task_control/index.html)
to coordinate running, stopping, inspection, and updates. Its worker
cancellation guide describes interruptible waits and bounded,
cancellation-safe work boundaries. Read that contract before adding or
changing a worker loop.

In particular, retain accepted work and partial progress in state that
survives stopping the current run future. Dropping a future must not
silently lose a guest request or a completion that still needs to be
published. Returning for a control request is also different from
permanently finishing a task.

[State units](state-units.md) coordinate lifecycle transitions across VM
components. Awaiting all required responses synchronizes the transition
without requiring a thread to block on each component.
