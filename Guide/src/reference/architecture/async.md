# Async and Task Ownership

This page introduces Rust async through the task patterns used in the
OpenVMM repository and shows how to read a device event loop.

## Standard Rust async

Futures, `.await`, polling, and waking are standard Rust async concepts,
not mechanisms specific to OpenVMM. The
[Async Book](https://rust-lang.github.io/async-book/) provides a fuller
introduction to them.

A task is not an OS thread. Its future is polled by an executor. When a
wait cannot complete, the future returns `Pending` and arranges to be
woken when it can make progress. This allows many tasks to share a thread.
An `.await` may also complete immediately; it does not necessarily yield
to another task. An executor determines which threads poll ready tasks,
so concurrency does not by itself imply execution on multiple CPUs.

These concepts also apply to code such as Petri and test microkernel
payloads, whose runtime APIs can differ from the device examples below.

## Project conventions: ownership, runtime, and messaging

A common pattern in this repository is for a task to own mutable component
state and process events in an async loop. Other components send messages
rather than mutating that state from callbacks on arbitrary threads. The
owner can update its local state in straight-line code without taking a
mutex for each event.

For OpenVMM and OpenHCL, the project provides
[`pal_async`](https://openvmm.dev/rustdoc/linux/pal_async/index.html)
in `support/pal/pal_async/` for async execution and platform I/O, rather
than a Tokio-based device runtime. Components use a `Driver`
(`support/pal/pal_async/src/driver.rs`) to create I/O waits and a `Spawn`
implementation (`support/pal/pal_async/src/task.rs`) to schedule tasks.
Receiving these capabilities from the caller lets a component work with
the caller's execution environment instead of choosing a global runtime.
Do not assume one thread per task or that independent tasks necessarily
execute on different CPUs.

The project's usual building block for component-to-component coordination
is [`mesh`](openvmm/mesh/usage.md), which supplies typed channels and
request/reply messages. This ownership-and-messaging pattern reduces
synchronization within a component; shared resources and guest memory
still need appropriate coordination. A device can have multiple tasks,
each owning different parts of its state.

## Reading an event loop

When opening unfamiliar async code, identify:

1. **The owner:** Which task owns the mutable state?
2. **The inputs:** Which channels, guest queues, timers, or I/O completions
   can wake it?
3. **The wait:** Where does it choose the next ready event?
4. **The progress:** What state does it retain while an operation is
   outstanding?
5. **The lifecycle:** How does it stop, resume, or report failure?

An event loop can wait on mesh channel receives, guest queue readiness,
timers, and backend I/O futures together.

### Example: an NVMe I/O handler

The [NVMe emulator](../emulated/NVMe/overview.md) provides a concrete
example in `vm/devices/storage/nvme/src/workers/io.rs`. Open that file and
compare these two types:

- **`IoHandler`** implements `AsyncRun<IoState>`: it provides the code that
  runs and the resources used to perform that work.
- **`IoState`** holds the state retained between runs: the submission
  queues (`sqs`), completion queue (`cq`), backend I/O futures (`ios`),
  and completions waiting for guest queue space (`completions`).

Each handler owns one completion queue and the submission queues associated
with it. `IoHandler::process` waits for several kinds of event:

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

For lifecycle control, the project provides
[`TaskControl`](https://openvmm.dev/rustdoc/linux/task_control/index.html)
in `support/task_control/src/lib.rs` to coordinate running, stopping,
inspection, and updates.

In the NVMe example, `IoHandler::run` uses
`stop.until_stopped(self.process(state, &check))` to interrupt a blocked
wait. `process` also calls `check.check()?` between loop iterations so that
a stream of immediately ready events cannot indefinitely delay a stop.

Follow one request through a stop and restart:

1. The handler consumes a guest command and puts its backend I/O future in
   `IoState::ios`. After I/O completes, a result that cannot yet be
   published stays in `IoState::completions`.
2. A control request cancels the current run future. Returning
   `Err(Cancelled)` hands control back without declaring the worker
   permanently finished. The `IoState` borrowed by that future remains
   owned by `TaskControl`; cancellation does not empty its queues.
3. When processing resumes, `run` borrows that retained state again. It can
   continue polling accepted I/O and publish queued completions rather
   than losing them or consuming the same guest command again.

This separation of the run future from retained state is the key pattern
to look for in other devices. Accepted work must reach retained state
before a cancellation boundary. Returning `Ok(())` instead means the
worker has finished, not that it is temporarily stopped.

Read `task_control`'s
[worker cancellation guide](https://openvmm.dev/rustdoc/linux/task_control/index.html#worker-cancellation)
before changing these boundaries. It covers interruptible waits, bounded
work, and preserving partially completed operations.

[State units](state-units.md) coordinate lifecycle transitions across VM
components. Awaiting all required responses synchronizes the transition
without requiring a thread to block on each component.
