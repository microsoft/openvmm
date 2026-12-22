// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Implementation of an async multi-producer, single-consumer (MPSC) channel
//! that can be used to communicate between mesh nodes.
//!
//! The main design requirements of this channel are:
//! * It roughly follows the semantics of the Rust standard library's
//!   `std::sync::mpsc` channel, but with async support.
//! * It is efficient enough for single process use that it can be used as a
//!   general purpose channel.
//! * It leverages `mesh_node` ports and `mesh_protobuf` serialization to allow
//!   communication between mesh nodes, which can be on different processes or
//!   machines.
//! * Its contribution to binary size is minimal.
//!
//! To achieve the binary size goal, this implementation avoids generics where
//! practical. This has the tradeoff of requiring a fair amount of unsafe code,
//! but this makes it practical to use this channel in space-constrained
//! environments.

use crate::deque::ElementVtable;
use crate::deque::ErasedVecDeque;
use crate::error::ChannelError;
use crate::error::RecvError;
use crate::error::TryRecvError;
use crate::sync_unsafe_cell::SyncUnsafeCell;
use core::fmt::Debug;
use core::future::Future;
use core::marker::PhantomData;
use core::mem::ManuallyDrop;
use core::mem::MaybeUninit;
use core::task::Context;
use core::task::Poll;
use core::task::Waker;
use mesh_node::local_node::HandleMessageError;
use mesh_node::local_node::HandlePortEvent;
use mesh_node::local_node::Port;
use mesh_node::local_node::PortField;
use mesh_node::local_node::PortWithHandler;
use mesh_node::message::MeshField;
use mesh_node::message::Message;
use mesh_node::message::OwnedMessage;
use mesh_protobuf::DefaultEncoding;
use mesh_protobuf::Protobuf;
use parking_lot::Mutex;
use parking_lot::MutexGuard;
use std::marker::PhantomPinned;
use std::sync::Arc;
use std::sync::OnceLock;

/// Creates a new channel for sending messages of type `T`, returning the sender
/// and receiver ends.
pub fn channel<T>() -> (Sender<T>, Receiver<T>) {
    fn channel_core(vtable: &'static ElementVtable) -> (SenderCore, ReceiverCore) {
        // Count the initial sender up front to avoid the extra lock acquisition
        // in SenderCore::new.
        let receiver = ReceiverCore::new(vtable, 1);
        let sender = SenderCore(Some(receiver.queue.0.clone()));
        (sender, receiver)
    }
    let (sender, receiver) = channel_core(const { &ElementVtable::new::<T>() });
    (Sender(sender, PhantomData), Receiver(receiver, PhantomData))
}

/// The sending half of a channel returned by [`channel`].
///
/// The sender can be cloned to send messages from multiple threads or
/// processes.
//
// Note that the `PhantomData` here is necessary to ensure `Send/Sync` traits
// are only implemented when `T` is `Send`, since the `SenderCore` is always
// `Send+Sync`. This behavior is verified in the unit tests.
pub struct Sender<T>(SenderCore, PhantomData<Arc<Mutex<[T]>>>);

impl<T> Debug for Sender<T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        Debug::fmt(&self.0, f)
    }
}

impl<T> Clone for Sender<T> {
    fn clone(&self) -> Self {
        Self(self.0.clone(), PhantomData)
    }
}

impl<T> Sender<T> {
    /// Sends a message to the associated [`Receiver<T>`].
    ///
    /// Does not return a result, so messages can be silently dropped if the
    /// receiver has closed or failed. To detect such conditions, include
    /// another sender in the message you send so that the receiving thread can
    /// use it to send a response.
    ///
    /// ```rust
    /// # use mesh_channel_core::*;
    /// # futures::executor::block_on(async {
    /// let (send, mut recv) = channel();
    /// let (response_send, mut response_recv) = channel::<bool>();
    /// send.send((3, response_send));
    /// let (val, response_send) = recv.recv().await.unwrap();
    /// response_send.send(val == 3);
    /// assert_eq!(response_recv.recv().await.unwrap(), true);
    /// # });
    /// ```
    pub fn send(&self, message: T) {
        // SAFETY: the queue is for `T` and `message` is a valid owned `T`.
        // Additionally, the sender/receiver is only `Send`/`Sync` if `T` is
        // `Send`.
        unsafe { self.0.send(message) }
    }

    /// Returns whether the receiving side of the channel is known to be closed
    /// (or failed).
    ///
    /// This is useful to determine if there is any point in sending more data
    /// via this port. Note that even if this returns `false` messages may still
    /// fail to reach the destination, for example if the receiver is closed
    /// after this method is called but before the message is consumed.
    pub fn is_closed(&self) -> bool {
        self.0.is_closed()
    }
}

struct MessagePtr(*mut ());

impl MessagePtr {
    fn new<T>(message: &mut MaybeUninit<T>) -> Self {
        Self(message.as_mut_ptr().cast())
    }

    /// # Safety
    /// The pointer must be aligned and point to an initialized `T` owned by
    /// the caller. The storage must not be read or dropped again after the move.
    unsafe fn read<T>(self) -> T {
        // SAFETY: The caller guarantees `self` is a valid owned `T`.
        unsafe { self.0.cast::<T>().read() }
    }
}

/// Sends a `ChannelPayload::Message(message)` to a port.
///
/// # Safety
/// The caller must ensure that `message` is a valid owned `T`.
unsafe fn send_message<T: MeshField>(port: &Port, message: MessagePtr) {
    // SAFETY: The caller guarantees `message` is a valid owned `T`.
    let m = unsafe { ChannelPayload::Message(message.read::<T>()) };
    port.send_protobuf(m);
}

#[derive(Debug)]
struct SenderCore(Option<Arc<Queue>>);

impl Clone for SenderCore {
    fn clone(&self) -> Self {
        Self::new(self.queue().clone())
    }
}

impl SenderCore {
    fn new(queue: Arc<Queue>) -> Self {
        if let QueueAccess::Local(mut local) = queue.access() {
            local.senders += 1;
        }
        Self(Some(queue))
    }

    fn queue(&self) -> &Arc<Queue> {
        self.0.as_ref().unwrap()
    }

    /// Sends `message`.
    ///
    /// # Safety
    /// The caller must ensure that `T` is the element type the queue was
    /// created with. It also must ensure that the queue is not sent/shared
    /// across threads unless `T` is `Send`.
    unsafe fn send<T>(&self, message: T) {
        /// Moves the message out of `message` and returns true, unless the
        /// receiver is gone, in which case it returns false and leaves the
        /// message in place.
        ///
        /// # Safety
        /// `message` must be a valid owned value of the queue's element type,
        /// and the caller must uphold `SenderCore::send`'s threading
        /// requirement.
        unsafe fn send(queue: &Queue, message: MessagePtr) -> bool {
            match queue.access() {
                QueueAccess::Local(mut local) => {
                    if local.receiver_gone {
                        return false;
                    }
                    // SAFETY: The caller guarantees `message` is a valid owned
                    // value of the element type (on the caller's stack, so not
                    // in the queue), and that the queue will not be
                    // sent/shared across threads unless `T` is `Send`.
                    unsafe { local.messages.push_back(message.0) };
                    if let Some(waker) = local.waker.take() {
                        drop(local);
                        waker.wake();
                    }
                }
                QueueAccess::Remote(remote) => {
                    // SAFETY: The caller guarantees `message` is a valid owned
                    // value of the queue's element type, which is the type
                    // `remote.send` was instantiated with when the queue
                    // became remote.
                    unsafe { (remote.send)(&remote.port, message) };
                }
            }
            true
        }

        let mut message = MaybeUninit::new(message);
        // SAFETY: `message` is an initialized `T`, which the caller guarantees
        // is the queue's element type, and ownership passes to `send` if it
        // returns true.
        let sent = unsafe { send(self.queue(), MessagePtr::new(&mut message)) };
        if !sent {
            // SAFETY: `message` was not dropped.
            unsafe { message.assume_init_drop() };
        }
    }

    fn is_closed(&self) -> bool {
        match self.queue().access() {
            QueueAccess::Local(local) => local.receiver_gone,
            QueueAccess::Remote(remote) => remote.port.is_closed().unwrap_or(true),
        }
    }

    fn into_queue(mut self) -> Arc<Queue> {
        self.0.take().unwrap()
    }

    /// Creates a new queue with element type `T` for sending to `port`.
    fn from_port<T: MeshField>(port: Port) -> Self {
        fn from_port(port: Port, vtable: &'static ElementVtable, send: SendFn) -> SenderCore {
            SenderCore(Some(Arc::new(Queue {
                local: Mutex::new(LocalQueue {
                    remote: true,
                    ..LocalQueue::new(vtable, 0)
                }),
                remote: OnceLock::from(RemoteQueueState { port, send }),
                receiver: Default::default(),
            })))
        }

        from_port(
            port,
            const { &ElementVtable::new::<T>() },
            send_message::<T>,
        )
    }

    /// Converts this sender into a port.
    ///
    /// # Safety
    /// The caller must ensure that the queue has element type `T`.
    unsafe fn into_port<T: MeshField>(self) -> Port {
        fn into_port(this: SenderCore, new_handler: NewHandlerFn) -> Port {
            match Arc::try_unwrap(this.into_queue()) {
                Ok(mut queue) => {
                    if let Some(remote) = queue.remote.into_inner() {
                        // This is the unique owner of the port.
                        remote.port
                    } else {
                        assert!(queue.local.get_mut().receiver_gone);
                        let (send, _recv) = Port::new_pair();
                        send
                    }
                }
                Err(queue) => {
                    // There is a receiver or at least one other sender.
                    let (send, recv) = Port::new_pair();
                    match queue.access() {
                        QueueAccess::Local(mut local) => {
                            // Replace this sender with a port under the same lock
                            // used by the receiver to check for closure.
                            local.senders -= 1;
                            if !local.receiver_gone {
                                local.new_handler = new_handler;
                                local.ports.push(recv);
                                if let Some(waker) = local.waker.take() {
                                    drop(local);
                                    waker.wake();
                                }
                            }
                        }
                        QueueAccess::Remote(remote) => {
                            remote.port.send_protobuf(ChannelPayload::<()>::Port(recv));
                        }
                    }
                    send
                }
            }
        }
        into_port(self, RemotePortHandler::new::<T>)
    }
}

impl Drop for SenderCore {
    fn drop(&mut self) {
        let Some(queue) = self.0.take() else {
            // Transferred to into_port, which accounts for this sender.
            return;
        };
        let waker = match queue.access() {
            QueueAccess::Local(mut local) => {
                // Publish closure before releasing the lock, so the receiver cannot
                // register a new waker after the last sender has taken it.
                local.senders -= 1;
                if local.senders == 0 {
                    local.waker.take()
                } else {
                    None
                }
            }
            QueueAccess::Remote(_) => None,
        };
        drop(queue);
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

impl<T> DefaultEncoding for Sender<T> {
    type Encoding = PortField;
}

impl<T: MeshField> From<Port> for Sender<T> {
    fn from(port: Port) -> Self {
        Self(SenderCore::from_port::<T>(port), PhantomData)
    }
}

impl<T: MeshField> From<Sender<T>> for Port {
    fn from(sender: Sender<T>) -> Self {
        // SAFETY: the queue has element type `T`.
        unsafe { sender.0.into_port::<T>() }
    }
}

impl<T: MeshField> Sender<T> {
    /// Bridges this and `recv` together, consuming both `self` and `recv`. This
    /// makes it so that anything sent to `recv` will be directly sent to this
    /// channel's peer receiver, without a separate relay step. This includes
    /// any data that was previously sent but not yet consumed.
    ///
    /// ```rust
    /// # use mesh_channel_core::*;
    /// let (outer_send, inner_recv) = channel::<u32>();
    /// let (inner_send, mut outer_recv) = channel::<u32>();
    ///
    /// outer_send.send(2);
    /// inner_send.send(1);
    /// inner_send.bridge(inner_recv);
    /// assert_eq!(outer_recv.try_recv().unwrap(), 1);
    /// assert_eq!(outer_recv.try_recv().unwrap(), 2);
    /// ```
    pub fn bridge(self, receiver: Receiver<T>) {
        let sender = Port::from(self);
        let receiver = Port::from(receiver);
        sender.bridge(receiver);
    }
}

/// The receiving half of a channel returned by [`channel`].
//
// Note that the `PhantomData` here is necessary to ensure `Send/Sync` traits
// are only implemented when `T` is `Send`, since the `ReceiverCore` is always
// `Send+Sync`. This behavior is verified in the unit tests.
pub struct Receiver<T>(ReceiverCore, PhantomData<Arc<Mutex<[T]>>>);

impl<T> Debug for Receiver<T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        Debug::fmt(&self.0, f)
    }
}

impl<T> Default for Receiver<T> {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug)]
struct ReceiverCore {
    queue: ReceiverQueue,
}

impl<T> Receiver<T> {
    /// Creates a new receiver with no senders.
    ///
    /// Receives will fail with [`RecvError::Closed`] until [`Self::sender`] is
    /// called.
    pub fn new() -> Self {
        Self(
            ReceiverCore::new(const { &ElementVtable::new::<T>() }, 0),
            PhantomData,
        )
    }

    /// Consumes and returns the next message, waiting until one is available.
    ///
    /// Returns immediately when the channel is closed or failed.
    ///
    /// ```rust
    /// # use mesh_channel_core::*;
    /// # futures::executor::block_on(async {
    /// let (send, mut recv) = channel();
    /// send.send(5u32);
    /// drop(send);
    /// assert_eq!(recv.recv().await.unwrap(), 5);
    /// assert!(matches!(recv.recv().await.unwrap_err(), RecvError::Closed));
    /// # });
    /// ```
    pub fn recv(&mut self) -> Recv<'_, T> {
        Recv(self, PhantomPinned)
    }

    /// Consumes and returns the next message, if there is one.
    ///
    /// Otherwise, returns whether the channel is empty, closed, or failed.
    ///
    /// ```rust
    /// # use mesh_channel_core::*;
    /// let (send, mut recv) = channel();
    /// send.send(5u32);
    /// drop(send);
    /// assert_eq!(recv.try_recv().unwrap(), 5);
    /// assert!(matches!(recv.try_recv().unwrap_err(), TryRecvError::Closed));
    /// ```
    pub fn try_recv(&mut self) -> Result<T, TryRecvError> {
        // SAFETY: the queue type is `T`.
        let r = unsafe { self.0.try_poll_recv::<T>(None) };
        match r {
            Poll::Ready(Ok(v)) => Ok(v),
            Poll::Ready(Err(RecvError::Closed)) => Err(TryRecvError::Closed),
            Poll::Ready(Err(RecvError::Error(e))) => Err(TryRecvError::Error(e)),
            Poll::Pending => Err(TryRecvError::Empty),
        }
    }

    /// Polls for the next message.
    ///
    /// If one is available, consumes and returns it. If the
    /// channel is closed or failed, fails. Otherwise, registers the current task to wake
    /// when a message is available or the channel is closed or fails.
    pub fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<Result<T, RecvError>> {
        // SAFETY: the queue type is `T`.
        unsafe { self.0.try_poll_recv(Some(cx)) }
    }

    /// Creates a new sender for sending data to this receiver.
    ///
    /// Note that this may transition the channel from the closed to open state.
    pub fn sender(&mut self) -> Sender<T> {
        Sender(self.0.sender(), PhantomData)
    }
}

/// The future returned by [`Receiver::recv`].
//
// Force `!Unpin` to allow for future optimizations.
pub struct Recv<'a, T>(&'a mut Receiver<T>, PhantomPinned);

impl<T> Future for Recv<'_, T> {
    type Output = Result<T, RecvError>;

    fn poll(self: std::pin::Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        // SAFETY: polling only reborrows the receiver. Neither the pinned
        // future nor any of its fields are moved.
        let this = unsafe { self.get_unchecked_mut() };
        this.0.poll_recv(cx)
    }
}

#[derive(Default)]
struct ReceiverState {
    ports: PortHandlerList,
    terminated: bool,
}

#[derive(Debug)]
struct ReceiverQueue(Arc<Queue>);

impl Drop for ReceiverQueue {
    fn drop(&mut self) {
        // Drop the receiver state now to propagate the close signal and to
        // eliminate circular references.
        //
        // SAFETY: `receiver` is exclusively owned by this receiver and will never
        // be accessed again.
        unsafe { ManuallyDrop::drop(&mut *self.0.receiver.0.get()) };
        // Destructors may reenter this queue, so detach its contents under the
        // lock and drop them after unlocking.
        let detached = {
            let mut local = self.0.local.lock();
            local.receiver_gone = true;
            (
                local.messages.take(),
                std::mem::take(&mut local.ports),
                local.waker.take(),
            )
        };
        drop(detached);
    }
}

// The `receiver` state of a `Queue` is only ever accessed through the queue's
// single `ReceiverQueue` (one is created only alongside a new `Queue`, and it is
// not `Clone`); senders and port handlers only access `local` and `remote`. So
// borrows of the state follow borrows of the `ReceiverQueue`. The state is
// live until `ReceiverQueue::drop`.
impl ReceiverQueue {
    fn state(&self) -> &ReceiverState {
        // SAFETY: `receiver` is exclusively owned by this receiver.
        unsafe { &*self.0.receiver.0.get() }
    }

    fn state_mut(&mut self) -> &mut ReceiverState {
        self.split_mut().1
    }

    fn split_mut(&mut self) -> (&Arc<Queue>, &mut ReceiverState) {
        // SAFETY: `receiver` is exclusively owned by this receiver.
        let state = unsafe { &mut *self.0.receiver.0.get() };
        (&self.0, state)
    }
}

impl ReceiverCore {
    fn new(vtable: &'static ElementVtable, senders: usize) -> Self {
        Self {
            queue: ReceiverQueue(Arc::new(Queue {
                local: Mutex::new(LocalQueue::new(vtable, senders)),
                remote: OnceLock::new(),
                receiver: SyncUnsafeCell::new(ManuallyDrop::new(ReceiverState {
                    ports: PortHandlerList::default(),
                    terminated: senders == 0,
                })),
            })),
        }
    }

    /// Polls for a message.
    ///
    /// # Safety
    ///
    /// The queue must have element type `T`.
    unsafe fn try_poll_recv<T>(
        &mut self,
        cx: Option<&mut Context<'_>>,
    ) -> Poll<Result<T, RecvError>> {
        fn try_poll_recv<'a>(
            this: &'a mut ReceiverCore,
            cx: Option<&Context<'_>>,
        ) -> Poll<Result<MutexGuard<'a, LocalQueue>, RecvError>> {
            let mut deferred_waker = None;
            let (queue, state) = this.queue.split_mut();
            loop {
                debug_assert!(queue.remote.get().is_none());
                let mut local = queue.local.lock();
                if local.remove_closed {
                    local.remove_closed = false;
                    drop(local);
                    if let Err(err) = state.ports.remove_closed() {
                        // Propagate the error to the caller only if there
                        // are no more senders. Otherwise, the caller might
                        // stop receiving messages from the remaining
                        // senders.
                        let local = queue.local.lock();
                        if local.messages.is_empty()
                            && local.ports.is_empty()
                            && ReceiverCore::is_closed(&local, state)
                        {
                            drop(local);
                            drop(deferred_waker);
                            state.terminated = true;
                            return Poll::Ready(Err(RecvError::Error(err)));
                        } else {
                            trace_channel_error(&err);
                        }
                    }
                } else if !local.ports.is_empty() {
                    let new_handler = local.new_handler;
                    let ports = std::mem::take(&mut local.ports);
                    drop(local);
                    state.ports.0.extend(ports.into_iter().map(|port| {
                        // SAFETY: `new_handler` has been set to a function whose
                        // element type matches the queue's element type.
                        let handler = unsafe { new_handler(queue.clone()) };
                        port.set_handler(handler)
                    }));
                    continue;
                } else if local.messages.is_empty() {
                    if let Some(cx) = cx {
                        if !local
                            .waker
                            .as_ref()
                            .is_some_and(|waker| waker.will_wake(cx.waker()))
                            && !ReceiverCore::is_closed(&local, state)
                        {
                            let Some(waker) = deferred_waker.take() else {
                                drop(local);
                                deferred_waker = Some(cx.waker().clone());
                                // Cloning can reenter the channel. Recheck all
                                // queue state before registering the new waker.
                                continue;
                            };
                            deferred_waker = local.waker.replace(waker);
                        }
                    }
                    let closed = ReceiverCore::is_closed(&local, state);
                    drop(local);
                    drop(deferred_waker);
                    if closed {
                        state.terminated = true;
                        return Poll::Ready(Err(RecvError::Closed));
                    } else {
                        return Poll::Pending;
                    }
                } else {
                    if let Some(waker) = deferred_waker.take() {
                        drop(local);
                        // Dispose of an unused candidate before returning a
                        // live guard. Its destructor can reenter the queue too.
                        drop(waker);
                        continue;
                    }
                    return Poll::Ready(Ok(local));
                }
            }
        }

        std::task::ready!(try_poll_recv(self, cx.as_deref()))
            .map(|mut local| {
                let message = local.messages.pop_front_in_place().unwrap();
                // SAFETY: `message` is a valid owned `T`.
                unsafe { message.as_ptr().cast::<T>().read() }
            })
            .into()
    }

    fn is_closed(local: &LocalQueue, state: &ReceiverState) -> bool {
        local.senders == 0 && state.ports.0.is_empty()
    }

    fn sender(&mut self) -> SenderCore {
        self.queue.state_mut().terminated = false;
        SenderCore::new(self.queue.0.clone())
    }

    /// Converts this receiver into a port.
    ///
    /// # Safety
    /// The caller must ensure that the queue has element type `T`.
    unsafe fn into_port<T: MeshField>(self) -> Port {
        /// # Safety
        /// `send` must be `send_message::<T>` for the queue's element type
        /// `T`.
        unsafe fn into_port(mut this: ReceiverCore, send: SendFn) -> Port {
            let ports = std::mem::take(&mut this.queue.state_mut().ports).into_ports();
            if ports.len() == 1 {
                if let Some(queue) = Arc::get_mut(&mut this.queue.0) {
                    let local = queue.local.get_mut();
                    if local.messages.is_empty() && local.ports.is_empty() {
                        return ports.into_iter().next().unwrap();
                    }
                }
            }
            let (sender, recv) = Port::new_pair();
            for port in ports {
                sender.send_protobuf(ChannelPayload::<()>::Port(port));
            }
            let mut local = this.queue.0.local.lock();
            for port in local.ports.drain(..) {
                sender.send_protobuf(ChannelPayload::<()>::Port(port));
            }
            while let Some(message) = local.messages.pop_front_in_place() {
                // SAFETY: `message` was removed from the queue, so it is a
                // valid owned value of the queue's element type, which the
                // caller guarantees `send` is for.
                unsafe { send(&sender, MessagePtr(message.as_ptr())) };
            }
            local.remote = true;
            this.queue
                .0
                .remote
                .set(RemoteQueueState { port: sender, send })
                .ok()
                .unwrap();

            recv
        }
        // SAFETY: the caller guarantees `T` is the queue's element type.
        unsafe { into_port(self, send_message::<T>) }
    }

    /// Creates a new queue with element type `T` for receiving from `port`.
    fn from_port<T: MeshField>(port: Port) -> Self {
        fn from_port(
            port: Port,
            vtable: &'static ElementVtable,
            new_handler: NewHandlerFn,
        ) -> ReceiverCore {
            let queue = Arc::new(Queue {
                local: Mutex::new(LocalQueue {
                    ports: vec![port],
                    new_handler,
                    ..LocalQueue::new(vtable, 0)
                }),
                remote: OnceLock::new(),
                receiver: Default::default(),
            });
            ReceiverCore {
                queue: ReceiverQueue(queue),
            }
        }
        from_port(
            port,
            const { &ElementVtable::new::<T>() },
            RemotePortHandler::new::<T>,
        )
    }
}

fn trace_channel_error(err: &ChannelError) {
    tracing::error!(
        error = err as &dyn std::error::Error,
        "channel closed due to error"
    );
}

impl<T> futures::stream::Stream for Receiver<T> {
    type Item = T;

    fn poll_next(self: std::pin::Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        Poll::Ready(match std::task::ready!(self.get_mut().poll_recv(cx)) {
            Ok(t) => Some(t),
            Err(RecvError::Closed) => None,
            Err(RecvError::Error(err)) => {
                trace_channel_error(&err);
                None
            }
        })
    }
}

impl<T> futures::stream::FusedStream for Receiver<T> {
    fn is_terminated(&self) -> bool {
        self.0.queue.state().terminated
    }
}

#[derive(Debug, Default)]
struct PortHandlerList(Vec<PortWithHandler<RemotePortHandler>>);

impl PortHandlerList {
    fn remove_closed(&mut self) -> Result<(), ChannelError> {
        let mut r = Ok(());
        self.0.retain(|port| match port.is_closed() {
            Ok(true) => false,
            Ok(false) => true,
            Err(err) => {
                let err = ChannelError::from(err);
                if r.is_ok() {
                    r = Err(err);
                } else {
                    trace_channel_error(&err);
                }
                false
            }
        });
        r
    }

    fn into_ports(self) -> Vec<Port> {
        self.0
            .into_iter()
            .map(|port| port.remove_handler().0)
            .collect()
    }
}

impl<T: MeshField> DefaultEncoding for Receiver<T> {
    type Encoding = PortField;
}

impl<T: MeshField> From<Port> for Receiver<T> {
    fn from(port: Port) -> Self {
        Self(ReceiverCore::from_port::<T>(port), PhantomData)
    }
}

impl<T: MeshField> From<Receiver<T>> for Port {
    fn from(receiver: Receiver<T>) -> Self {
        // SAFETY: the queue has element type `T`.
        unsafe { receiver.0.into_port::<T>() }
    }
}

impl<T: MeshField> Receiver<T> {
    /// Bridges this and `sender` together, consuming both `self` and `sender`.
    ///
    /// See [`Sender::bridge`] for more details.
    pub fn bridge(self, sender: Sender<T>) {
        sender.bridge(self)
    }
}

#[derive(Debug)]
struct Queue {
    remote: OnceLock<RemoteQueueState>,
    local: Mutex<LocalQueue>,
    // Stored in this shared state but owned exclusively by the `ReceiverCore`.
    // This minimizes the size of the `ReceiverCore`.
    receiver: SyncUnsafeCell<ManuallyDrop<ReceiverState>>,
}

enum QueueAccess<'a> {
    Local(MutexGuard<'a, LocalQueue>),
    Remote(&'a RemoteQueueState),
}

impl Queue {
    fn access(&self) -> QueueAccess<'_> {
        loop {
            // Check if the queue is remote first to avoid taking the lock.
            if let Some(remote) = self.remote.get() {
                break QueueAccess::Remote(remote);
            } else {
                let local = self.local.lock();
                if local.remote {
                    // The queue was made remote between our check above and
                    // taking the lock.
                    continue;
                }
                break QueueAccess::Local(local);
            }
        }
    }
}

#[derive(Debug)]
struct LocalQueue {
    // Counts SenderCore instances until this queue becomes remote.
    senders: usize,
    messages: ErasedVecDeque,
    ports: Vec<Port>,
    waker: Option<Waker>,
    remote: bool,
    receiver_gone: bool,
    remove_closed: bool,
    /// Creates handlers for `ports`. Must be safe to call with this queue,
    /// i.e., `RemotePortHandler::new::<T>` for the queue's element type, by
    /// the time any port is added to `ports`.
    new_handler: NewHandlerFn,
}

type NewHandlerFn = unsafe fn(Arc<Queue>) -> RemotePortHandler;

impl LocalQueue {
    fn new(vtable: &'static ElementVtable, senders: usize) -> Self {
        Self {
            senders,
            messages: ErasedVecDeque::new(vtable),
            ports: Vec::new(),
            waker: None,
            remote: false,
            receiver_gone: false,
            remove_closed: false,
            new_handler: missing_handler,
        }
    }
}

fn missing_handler(_: Arc<Queue>) -> RemotePortHandler {
    unreachable!("handler function not set")
}

#[derive(Debug)]
struct RemoteQueueState {
    port: Port,
    /// `send_message::<T>` for the queue's element type `T`.
    send: SendFn,
}

type SendFn = unsafe fn(&Port, MessagePtr);

#[derive(Protobuf)]
#[mesh(bound = "T: MeshField", resource = "mesh_node::resource::Resource")]
enum ChannelPayload<T> {
    #[mesh(transparent)]
    Message(T),
    #[mesh(transparent)]
    Port(Port),
}

struct RemotePortHandler {
    queue: Arc<Queue>,
    /// `Self::parse::<T>` for the queue's element type `T`.
    parse: unsafe fn(Message<'_>, *mut ()) -> Result<Option<Port>, ChannelError>,
}

impl RemotePortHandler {
    /// Creates a new handler for a queue with element type `T`.
    ///
    /// # Safety
    /// The caller must ensure that `queue` has element type `T`.
    unsafe fn new<T: MeshField>(queue: Arc<Queue>) -> Self {
        Self {
            queue,
            parse: Self::parse::<T>,
        }
    }

    /// Parses a message into a `T` or a `Port`.
    ///
    /// # Safety
    /// `p` must be aligned and exclusively writable for a `T`. On `Ok(None)`
    /// ownership of the newly written value passes to the caller.
    unsafe fn parse<T: MeshField>(
        message: Message<'_>,
        p: *mut (),
    ) -> Result<Option<Port>, ChannelError> {
        match message.parse_non_static::<ChannelPayload<T>>() {
            Ok(ChannelPayload::Message(message)) => {
                // SAFETY: The caller guarantees `p` is valid for writing a `T`.
                unsafe { p.cast::<T>().write(message) };
                Ok(None)
            }
            Ok(ChannelPayload::Port(port)) => Ok(Some(port)),
            Err(err) => Err(err.into()),
        }
    }
}

impl HandlePortEvent for RemotePortHandler {
    fn message(
        &mut self,
        control: &mut mesh_node::local_node::PortControl<'_, '_>,
        message: Message<'_>,
    ) -> Result<(), HandleMessageError> {
        let mut local = self.queue.local.lock();
        assert!(!local.receiver_gone);
        assert!(!local.remote);
        // Decode directly into the queue.
        let p = local.messages.reserve_one();
        // SAFETY: `p` is valid for writing a `T`, the element type of the
        // queue.
        let r = unsafe { (self.parse)(message, p.as_ptr()) };
        let port = r.map_err(HandleMessageError::new)?;
        match port {
            None => {
                // SAFETY: `parse` returned `Ok(None)`, transferring the
                // initialized value of the queue's element type to the queue.
                unsafe { p.commit() };
            }
            Some(port) => {
                local.ports.push(port);
            }
        }
        let waker = local.waker.take();
        drop(local);
        if let Some(waker) = waker {
            control.wake(waker);
        }
        Ok(())
    }

    fn close(&mut self, control: &mut mesh_node::local_node::PortControl<'_, '_>) {
        let waker = {
            let mut local = self.queue.local.lock();
            local.remove_closed = true;
            local.waker.take()
        };
        if let Some(waker) = waker {
            control.wake(waker);
        }
    }

    fn fail(
        &mut self,
        control: &mut mesh_node::local_node::PortControl<'_, '_>,
        _err: mesh_node::local_node::NodeError,
    ) {
        self.close(control);
    }

    fn drain(&mut self) -> Vec<OwnedMessage> {
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use super::Receiver;
    use super::Sender;
    use super::channel;
    use crate::RecvError;
    use futures::StreamExt;
    use futures::executor::block_on;
    use futures::stream::FusedStream;
    use mesh_node::local_node::Port;
    use mesh_protobuf::Protobuf;
    use parking_lot::Mutex;
    use std::cell::Cell;
    use std::marker::PhantomData;
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;
    use std::sync::atomic::AtomicUsize;
    use std::sync::atomic::Ordering;
    use std::task::Context;
    use std::task::Poll;
    use std::task::RawWaker;
    use std::task::RawWakerVTable;
    use std::task::Wake;
    use std::task::Waker;
    use std::time::Duration;
    use test_with_tracing::test;

    // Ensure `Send` and `Sync` are implemented correctly.
    static_assertions::assert_impl_all!(Sender<i32>: Send, Sync);
    static_assertions::assert_impl_all!(Receiver<i32>: Send, Sync);
    static_assertions::assert_impl_all!(Sender<Cell<i32>>: Send, Sync);
    static_assertions::assert_impl_all!(Receiver<Cell<i32>>: Send, Sync);
    static_assertions::assert_not_impl_any!(Sender<*const ()>: Send, Sync);
    static_assertions::assert_not_impl_any!(Receiver<*const ()>: Send, Sync);

    fn assert_completes(f: impl FnOnce() + Send + 'static) {
        let (send, receive) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            f();
            send.send(()).unwrap();
        });
        receive
            .recv_timeout(Duration::from_secs(5))
            .expect("channel operation deadlocked during reentrant destruction");
        worker.join().unwrap();
    }

    struct WakeFlag(AtomicBool);

    impl Wake for WakeFlag {
        fn wake(self: Arc<Self>) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    struct SenderWake {
        _sender: Sender<()>,
    }

    #[expect(clippy::manual_noop_waker)]
    impl Wake for SenderWake {
        fn wake(self: Arc<Self>) {}
    }

    enum CloneAction {
        CloneSender,
        Send,
        Close,
    }

    struct ReentrantWaker {
        queue: Arc<super::Queue>,
        sender: Mutex<Option<Sender<u32>>>,
        action: CloneAction,
        clones: AtomicUsize,
        woken: AtomicBool,
    }

    // A `static` (rather than a `const`) so that every waker uses the same
    // vtable address, which `Waker::will_wake` compares.
    static REENTRANT_WAKER_VTABLE: RawWakerVTable = RawWakerVTable::new(
        ReentrantWaker::clone_waker,
        ReentrantWaker::wake_waker,
        ReentrantWaker::wake_by_ref,
        ReentrantWaker::drop_waker,
    );

    impl ReentrantWaker {
        fn make(
            receiver: &Receiver<u32>,
            sender: Sender<u32>,
            action: CloneAction,
        ) -> (Waker, Arc<Self>) {
            let state = Arc::new(Self {
                queue: receiver.0.queue.0.clone(),
                sender: Mutex::new(Some(sender)),
                action,
                clones: AtomicUsize::new(0),
                woken: AtomicBool::new(false),
            });
            let data = Arc::into_raw(state.clone()).cast();
            // SAFETY: the vtable manages the owned Arc and only accesses
            // thread-safe state.
            (unsafe { Waker::new(data, &REENTRANT_WAKER_VTABLE) }, state)
        }

        /// # Safety
        /// `data` must point to the live Arc allocation owned by the calling waker.
        unsafe fn clone_waker(data: *const ()) -> RawWaker {
            // SAFETY: the calling waker keeps this Arc allocation alive.
            let state = unsafe { &*data.cast::<Self>() };
            state.clones.fetch_add(1, Ordering::SeqCst);
            let mut sender = state.sender.lock();
            match state.action {
                CloneAction::CloneSender => drop(sender.as_ref().unwrap().clone()),
                CloneAction::Send => sender.as_ref().unwrap().send(7),
                CloneAction::Close => drop(sender.take()),
            }
            // SAFETY: the calling waker owns a strong reference, and the new
            // waker takes ownership of this additional reference.
            unsafe { Arc::increment_strong_count(data.cast::<Self>()) };
            RawWaker::new(data, &REENTRANT_WAKER_VTABLE)
        }

        /// # Safety
        /// `data` must transfer the consuming waker's owned strong Arc reference.
        unsafe fn wake_waker(data: *const ()) {
            // SAFETY: wake consumes the waker's owned strong reference.
            let state = unsafe { Arc::from_raw(data.cast::<Self>()) };
            state.woken.store(true, Ordering::SeqCst);
        }

        /// # Safety
        /// `data` must point to the live Arc allocation owned by the calling waker.
        unsafe fn wake_by_ref(data: *const ()) {
            // SAFETY: the borrowed waker keeps this Arc allocation alive.
            let state = unsafe { &*data.cast::<Self>() };
            state.woken.store(true, Ordering::SeqCst);
        }

        /// # Safety
        /// `data` must transfer the consuming waker's owned strong Arc reference.
        unsafe fn drop_waker(data: *const ()) {
            // SAFETY: drop consumes the waker's owned strong reference.
            let state = unsafe { Arc::from_raw(data.cast::<Self>()) };
            // Reenter even when another Arc keeps the sender alive.
            drop(state.queue.local.lock());
        }
    }

    #[test]
    fn test_waker_clone_reenters_sender_clone() {
        assert_completes(|| {
            let (sender, mut receiver) = channel();
            let (waker, state) = ReentrantWaker::make(&receiver, sender, CloneAction::CloneSender);
            let mut cx = Context::from_waker(&waker);
            assert!(receiver.poll_recv(&mut cx).is_pending());
            assert_eq!(state.clones.load(Ordering::SeqCst), 1);
            assert!(receiver.poll_recv(&mut cx).is_pending());
            state.sender.lock().as_ref().unwrap().send(7);
            assert!(state.woken.load(Ordering::SeqCst));
            assert!(matches!(receiver.poll_recv(&mut cx), Poll::Ready(Ok(7))));
            assert_eq!(state.clones.load(Ordering::SeqCst), 1);
        });
    }

    #[test]
    fn test_message_arrives_during_waker_clone() {
        assert_completes(|| {
            let (sender, mut receiver) = channel();
            let (waker, state) = ReentrantWaker::make(&receiver, sender, CloneAction::Send);
            assert!(matches!(
                receiver.poll_recv(&mut Context::from_waker(&waker)),
                Poll::Ready(Ok(7))
            ));
            assert_eq!(state.clones.load(Ordering::SeqCst), 1);
        });
    }

    #[test]
    fn test_sender_closes_during_waker_clone() {
        assert_completes(|| {
            let (sender, mut receiver) = channel();
            let (waker, state) = ReentrantWaker::make(&receiver, sender, CloneAction::Close);
            assert!(matches!(
                receiver.poll_recv(&mut Context::from_waker(&waker)),
                Poll::Ready(Err(RecvError::Closed))
            ));
            assert_eq!(state.clones.load(Ordering::SeqCst), 1);
        });
    }

    #[test]
    fn test_drop_receiver_with_sender_in_queued_message() {
        assert_completes(|| {
            struct Message {
                _sender: Sender<Message>,
                _held: Arc<()>,
            }

            let (sender, receiver) = channel();
            let held = Arc::new(());
            let weak = Arc::downgrade(&held);
            sender.send(Message {
                _sender: sender.clone(),
                _held: held,
            });
            drop(sender);
            drop(receiver);
            assert!(weak.upgrade().is_none());
        });
    }

    #[test]
    fn test_drop_receiver_with_sender_in_registered_waker() {
        assert_completes(|| {
            let (sender, mut receiver) = channel();
            let wake = Arc::new(SenderWake { _sender: sender });
            let weak = Arc::downgrade(&wake);
            let waker = Waker::from(wake);
            assert!(
                receiver
                    .poll_recv(&mut Context::from_waker(&waker))
                    .is_pending()
            );
            drop(waker);
            drop(receiver);
            assert!(weak.upgrade().is_none());
        });
    }

    #[test]
    fn test_replace_waker_owning_last_sender() {
        assert_completes(|| {
            let (sender, mut receiver) = channel();
            let wake = Arc::new(SenderWake { _sender: sender });
            let weak = Arc::downgrade(&wake);
            let waker = Waker::from(wake);
            assert!(
                receiver
                    .poll_recv(&mut Context::from_waker(&waker))
                    .is_pending()
            );
            drop(waker);
            let flag = Arc::new(WakeFlag(AtomicBool::new(false)));
            let new_waker = Waker::from(flag.clone());
            let mut cx = Context::from_waker(&new_waker);
            let result = receiver.poll_recv(&mut cx);
            assert!(weak.upgrade().is_none());
            if result.is_pending() {
                assert!(flag.0.load(Ordering::SeqCst));
            }
            assert!(matches!(
                receiver.poll_recv(&mut cx),
                Poll::Ready(Err(RecvError::Closed))
            ));
        });
    }

    // Test: Send zero-sized and heap messages with destructors, leaving some
    //       unreceived when the receiver is dropped and sending more
    //       afterwards.
    // Expected: Every message is dropped exactly once, whether it was
    //       received, left in the queue, or sent after the receiver was gone.
    #[test]
    fn test_unreceived_messages_dropped_once() {
        assert_completes(|| {
            thread_local! {
                static DROPS: Cell<usize> = const { Cell::new(0) };
            }
            struct ZstDrop;
            impl Drop for ZstDrop {
                fn drop(&mut self) {
                    DROPS.set(DROPS.get() + 1);
                }
            }

            let (sender, mut receiver) = channel();
            for _ in 0..3 {
                sender.send(ZstDrop);
            }
            drop(receiver.try_recv().unwrap());
            assert_eq!(DROPS.get(), 1);
            drop(receiver);
            assert_eq!(DROPS.get(), 3);
            sender.send(ZstDrop);
            assert_eq!(DROPS.get(), 4);

            let held = Arc::new(());
            let (sender, mut receiver) = channel();
            for _ in 0..5 {
                sender.send(held.clone());
            }
            assert_eq!(Arc::strong_count(&held), 6);
            drop(receiver.try_recv().unwrap());
            assert_eq!(Arc::strong_count(&held), 5);
            drop(receiver);
            assert_eq!(Arc::strong_count(&held), 1);
            sender.send(held.clone());
            assert_eq!(Arc::strong_count(&held), 1);
        });
    }

    const STRESS_THREADS: usize = 3;
    const STRESS_MESSAGES: u32 = if cfg!(miri) { 20 } else { 1000 };

    // Test: Send from several threads (each with its own cloned sender) while
    //       the receiver drains concurrently.
    // Expected: Each thread's messages arrive in order and exactly once, the
    //       receiver observes closure after the last sender is dropped, and
    //       every message is dropped exactly once.
    #[test]
    fn test_concurrent_senders() {
        let (sender, mut receiver) = channel::<(usize, u32, Arc<()>)>();
        let held = Arc::new(());
        let threads: Vec<_> = (0..STRESS_THREADS)
            .map(|thread| {
                let sender = sender.clone();
                let held = held.clone();
                std::thread::spawn(move || {
                    for i in 0..STRESS_MESSAGES {
                        sender.send((thread, i, held.clone()));
                    }
                })
            })
            .collect();
        drop(sender);
        let mut next = [0; STRESS_THREADS];
        block_on(async {
            loop {
                match receiver.recv().await {
                    Ok((thread, i, _)) => {
                        assert_eq!(next[thread], i);
                        next[thread] += 1;
                    }
                    Err(RecvError::Closed) => break,
                    Err(err) => panic!("{err}"),
                }
            }
        });
        for thread in threads {
            thread.join().unwrap();
        }
        assert_eq!(next, [STRESS_MESSAGES; STRESS_THREADS]);
        assert_eq!(Arc::strong_count(&held), 1);
    }

    // Test: Drop the receiver while other threads are sending.
    // Expected: Every message is dropped exactly once, whether it was queued
    //       before the receiver was dropped or sent afterwards.
    #[test]
    fn test_receiver_dropped_during_concurrent_sends() {
        let (sender, mut receiver) = channel::<Arc<()>>();
        let held = Arc::new(());
        let threads: Vec<_> = (0..STRESS_THREADS)
            .map(|_| {
                let sender = sender.clone();
                let held = held.clone();
                std::thread::spawn(move || {
                    for _ in 0..STRESS_MESSAGES {
                        sender.send(held.clone());
                    }
                })
            })
            .collect();
        drop(sender);
        drop(block_on(receiver.recv()));
        drop(receiver);
        for thread in threads {
            thread.join().unwrap();
        }
        assert_eq!(Arc::strong_count(&held), 1);
    }

    #[test]
    fn test_basic() {
        block_on(async {
            let (sender, mut receiver) = channel();
            sender.send(String::from("test"));
            assert_eq!(receiver.next().await.as_deref(), Some("test"));
            drop(sender);
            assert_eq!(receiver.next().await, None);
        })
    }

    #[test]
    fn test_last_sender_close_with_queue_reference() {
        let (sender, receiver) = channel::<()>();
        let sender2 = sender.clone();
        // Keep the allocation alive, as it is between publishing the last
        // sender's disappearance and dropping its queue reference.
        let _queue = receiver.0.queue.0.clone();
        let mut streams = futures::stream::select_all([receiver]);
        let flag = Arc::new(WakeFlag(AtomicBool::new(false)));
        let waker = Waker::from(flag.clone());
        let mut cx = Context::from_waker(&waker);

        assert!(streams.poll_next_unpin(&mut cx).is_pending());
        drop(sender);
        assert!(streams.poll_next_unpin(&mut cx).is_pending());
        flag.0.store(false, Ordering::SeqCst);
        drop(sender2);
        assert!(flag.0.load(Ordering::SeqCst));
        assert_eq!(streams.poll_next_unpin(&mut cx), Poll::Ready(None));
    }

    #[test]
    fn test_last_local_sender_with_remote_sender() {
        let (sender, mut receiver) = channel::<u32>();
        let remote_sender = Sender::<u32>::from(Port::from(sender.clone()));
        let mut cx = Context::from_waker(Waker::noop());

        assert!(receiver.poll_recv(&mut cx).is_pending());
        drop(sender);
        assert!(receiver.poll_recv(&mut cx).is_pending());
        remote_sender.send(5);
        assert!(matches!(receiver.poll_recv(&mut cx), Poll::Ready(Ok(5))));
        drop(remote_sender);
        assert!(matches!(
            receiver.poll_recv(&mut cx),
            Poll::Ready(Err(RecvError::Closed))
        ));

        let sender = receiver.sender();
        assert!(receiver.poll_recv(&mut cx).is_pending());
        drop(sender);
        assert!(matches!(
            receiver.poll_recv(&mut cx),
            Poll::Ready(Err(RecvError::Closed))
        ));
    }

    #[test]
    fn test_remote_sender_clone_and_conversion() {
        block_on(async {
            let (sender, mut receiver) = channel::<u32>();
            let sender = Sender::<u32>::from(Port::from(sender));
            let sender2 = sender.clone();
            let sender = Sender::<u32>::from(Port::from(sender));
            drop(sender2);
            sender.send(5);
            assert_eq!(receiver.recv().await.unwrap(), 5);
            drop(sender);
            assert!(matches!(receiver.recv().await, Err(RecvError::Closed)));
        });
    }

    #[test]
    fn test_sender_clone_after_receiver_becomes_remote() {
        block_on(async {
            let (sender, receiver) = channel::<u32>();
            let sender2 = sender.clone();
            let mut receiver = Receiver::<u32>::from(Port::from(receiver));
            let sender3 = sender2.clone();
            drop(sender);
            drop(sender2);
            sender3.send(5);
            assert_eq!(receiver.recv().await.unwrap(), 5);
            drop(sender3);
            assert!(matches!(receiver.recv().await, Err(RecvError::Closed)));
        });
    }

    #[test]
    fn test_convert_sender_port() {
        block_on(async {
            let (sender, mut receiver) = channel::<String>();
            let sender = Sender::<String>::from(Port::from(sender));
            sender.send(String::from("test"));
            assert_eq!(receiver.next().await.as_deref(), Some("test"));
            drop(sender);
            assert_eq!(receiver.next().await, None);
        })
    }

    #[test]
    fn test_convert_receiver_port() {
        block_on(async {
            let (sender, receiver) = channel();
            let mut receiver = Receiver::<String>::from(Port::from(receiver));
            sender.send(String::from("test"));
            assert_eq!(receiver.next().await.as_deref(), Some("test"));
            drop(sender);
            assert_eq!(receiver.next().await, None);
        })
    }

    #[test]
    fn test_non_port_and_port_sender() {
        block_on(async {
            let (sender, mut receiver) = channel();
            let sender2 = Sender::<String>::from(Port::from(sender.clone()));
            sender.send(String::from("test"));
            sender2.send(String::from("tset"));
            assert_eq!(receiver.next().await.as_deref(), Some("test"));
            assert_eq!(receiver.next().await.as_deref(), Some("tset"));
            drop(sender);
            drop(sender2);
            assert_eq!(receiver.next().await, None);
        })
    }

    #[test]
    fn test_port_receiver_with_senders_and_messages() {
        block_on(async {
            let (sender, receiver) = channel();
            let sender2 = Sender::<String>::from(Port::from(sender.clone()));
            sender.send(String::from("test"));
            sender2.send(String::from("tset"));
            let mut receiver = Receiver::<String>::from(Port::from(receiver));
            assert_eq!(receiver.next().await.as_deref(), Some("test"));
            assert_eq!(receiver.next().await.as_deref(), Some("tset"));
            drop(sender);
            drop(sender2);
            assert_eq!(receiver.next().await, None);
        })
    }

    #[test]
    fn test_message_corruption() {
        block_on(async {
            let (sender, receiver) = channel();
            let mut receiver = Receiver::<i32>::from(Port::from(receiver));
            sender.send("text".to_owned());
            let RecvError::Error(err) = receiver.recv().await.unwrap_err() else {
                panic!()
            };
            tracing::info!(error = &err as &dyn std::error::Error, "expected error");
            assert!(receiver.is_terminated());
        })
    }

    #[test]
    fn test_no_send() {
        block_on(async {
            #[derive(Protobuf)]
            struct NoSend(String, PhantomData<*mut ()>);

            let (sender, receiver) = channel::<NoSend>();
            let mut receiver = Receiver::<NoSend>::from(Port::from(receiver));
            sender.send(NoSend(String::from("test"), PhantomData));
            assert_eq!(
                receiver.next().await.as_ref().map(|v| v.0.as_str()),
                Some("test")
            );
        })
    }
}
