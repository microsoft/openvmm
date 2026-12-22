// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! The [`StableIoHandle`] marker trait.

/// Marker trait for I/O objects that keep the same fd, socket, or handle open
/// for the lifetime of the object.
///
/// Wrappers such as [`PolledSocket`](crate::socket::PolledSocket) and
/// [`PolledWait`](crate::wait::PolledWait) register the object's raw fd or
/// socket with the driver and rely on it remaining open until the wrapper
/// drops the registration. The I/O safety traits (`AsFd`, `AsSocket`,
/// `AsHandle`) only guarantee that a returned borrow is valid while it is
/// held, which is not enough: a type could return a different fd on each
/// call, or close its fd through a `&self` method once the borrow ends. With
/// the epoll backend, a registration whose fd is closed while its file stays
/// open elsewhere can later fire with a dangling pointer.
///
/// # Safety
///
/// Implementors must guarantee that, for as long as a value of the type has
/// not been dropped or consumed:
///
/// - Its I/O safety trait implementations always return the same OS resource.
///   For sockets, [`crate::socket::AsSockRef`] must refer to that same
///   resource.
/// - The exact fd, socket, or handle returned for registration is never closed
///   or replaced, including through `&self` methods or interior mutability.
///   Methods called by a polled wrapper through `&mut self` (such as
///   `Read::read` or `Write::write`) must not close or replace it either.
///   (Closing it in `Drop`, or transferring ownership of it by consuming the
///   value, is fine.)
/// - This holds even if the value is leaked (for example with
///   [`std::mem::forget`]): a leaked value must keep its handle open forever.
///   In practice this means the value must own the handle, alone or shared
///   (as with `Arc`). A borrow such as `&T` does not qualify, since the
///   referent can be dropped once the borrow's lifetime ends even though the
///   reference itself was never dropped.
pub unsafe trait StableIoHandle {}

// SAFETY: `Arc<T>` forwards standard OS-handle accessors to `T`, polled
// wrappers do not expose mutable access to the `Arc`, and a leaked `Arc` keeps
// `T` (and so its handle) alive.
unsafe impl<T: ?Sized + StableIoHandle> StableIoHandle for std::sync::Arc<T> {}

macro_rules! impl_stable_io_handle {
    ($($ty:ty),* $(,)?) => {
        $(
            // SAFETY: these types own a single OS resource, close it only
            // when dropped, and provide no way to replace it through `&self`.
            unsafe impl StableIoHandle for $ty {}
        )*
    };
}

impl_stable_io_handle!(
    std::fs::File,
    std::net::TcpListener,
    std::net::TcpStream,
    std::net::UdpSocket,
    socket2::Socket,
    pal_event::Event,
    unix_socket::UnixListener,
    unix_socket::UnixStream,
);

// Do not implement this for `&T` or other borrowing types, and do not
// blanket-implement it for `Box<T>`. A borrow cannot keep its referent alive if
// the polled wrapper is leaked, and `Box<T>`'s I/O trait implementations need
// not forward to `T`.

#[cfg(unix)]
impl_stable_io_handle!(std::os::fd::OwnedFd, std::os::unix::net::UnixDatagram);

#[cfg(windows)]
impl_stable_io_handle!(
    std::os::windows::io::OwnedHandle,
    std::os::windows::io::OwnedSocket,
    pal::windows::alpc::Port,
);
