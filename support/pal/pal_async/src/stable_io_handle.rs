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
/// Implementors must guarantee that, until a value of the type is dropped or
/// consumed:
///
/// - Its I/O safety trait implementations always return the same OS resource.
///   For sockets, [`crate::socket::AsSockRef`] must refer to that same
///   resource.
/// - The exact fd, socket, or handle returned for registration is never closed
///   or replaced while this value is alive, including through `&self` methods
///   or interior mutability. Methods called by a polled wrapper through
///   `&mut self` (such as `Read::read` or `Write::write`) must not close or
///   replace it either. (Closing it in `Drop`, or transferring ownership of it
///   by consuming the value, is fine.)
pub unsafe trait StableIoHandle {}

// SAFETY: `Arc<T>` forwards standard OS-handle accessors to `T`, and polled
// wrappers do not expose mutable access to the `Arc`.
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

// Do not blanket-implement this for `&T` or `Box<T>`: their I/O trait
// implementations need not forward to `T`.
// SAFETY: this reference forwards to the listener, whose socket cannot be
// closed or replaced through shared access.
unsafe impl StableIoHandle for &unix_socket::UnixListener {}

#[cfg(unix)]
impl_stable_io_handle!(std::os::fd::OwnedFd, std::os::unix::net::UnixDatagram);

#[cfg(windows)]
impl_stable_io_handle!(
    std::os::windows::io::OwnedHandle,
    std::os::windows::io::OwnedSocket,
    pal::windows::alpc::Port,
);
