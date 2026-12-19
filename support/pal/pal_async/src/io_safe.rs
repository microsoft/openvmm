// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! The [`IoSafe`] marker trait.

/// Marker trait for I/O objects whose underlying OS resource (fd, socket, or
/// handle) is stable for the lifetime of the object.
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
///   or interior mutability. (Closing it in `Drop`, or transferring ownership
///   of it by consuming the value, is fine.)
///
/// In addition, any `From`/`Into` conversion between this type and another
/// `IoSafe` type that is implemented by the implementor's crate must keep the
/// exact fd, socket, or handle open throughout the conversion, including if
/// the conversion panics and unwinds.
pub unsafe trait IoSafe {}

// SAFETY: a shared reference cannot outlive its referent, and only exposes
// `&self` access, so it inherits `T`'s guarantees.
unsafe impl<T: ?Sized + IoSafe> IoSafe for &T {}
// SAFETY: `Box<T>` owns `T`, and only exposes `T` through its own accessors.
unsafe impl<T: ?Sized + IoSafe> IoSafe for Box<T> {}
// SAFETY: `Arc<T>` only exposes `&T`, so it inherits `T`'s guarantees.
unsafe impl<T: ?Sized + IoSafe> IoSafe for std::sync::Arc<T> {}

macro_rules! impl_io_safe {
    ($($ty:ty),* $(,)?) => {
        $(
            // SAFETY: these types own a single OS resource, close it only
            // when dropped, and provide no way to replace it through `&self`.
            unsafe impl IoSafe for $ty {}
        )*
    };
}

impl_io_safe!(
    std::fs::File,
    std::net::TcpListener,
    std::net::TcpStream,
    std::net::UdpSocket,
    socket2::Socket,
    pal_event::Event,
    unix_socket::UnixListener,
    unix_socket::UnixStream,
);

#[cfg(unix)]
impl_io_safe!(std::os::fd::OwnedFd, std::os::unix::net::UnixDatagram);

#[cfg(windows)]
impl_io_safe!(
    std::os::windows::io::OwnedHandle,
    std::os::windows::io::OwnedSocket,
    pal::windows::alpc::Port,
);
