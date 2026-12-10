// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Async Unix domain socket I/O with SCM_RIGHTS fd passing for vhost-user.

use crate::protocol::VHOST_USER_MAX_FDS;
use crate::protocol::VhostUserMsgHeader;
use pal_async::interest::InterestSlot;
use pal_async::interest::PollEvents;
use pal_async::socket::PolledSocket;
use std::future::poll_fn;
use std::io;
use std::io::IoSlice;
use std::os::fd::AsFd;
use std::os::fd::OwnedFd;
use thiserror::Error;
use unix_socket::ScmReceiver;
use unix_socket::UnixStream;
use zerocopy::FromBytes;
use zerocopy::IntoBytes;

#[derive(Debug, Error)]
pub enum SocketError {
    #[error("i/o error")]
    Io(#[source] io::Error),
    #[error("connection closed")]
    Closed,
    #[error("payload too large: {0} bytes")]
    PayloadTooLarge(u32),
}

impl From<io::Error> for SocketError {
    fn from(e: io::Error) -> Self {
        SocketError::Io(e)
    }
}

/// Maximum payload size to accept (4 MB, generous upper bound).
const MAX_PAYLOAD_SIZE: u32 = 4 * 1024 * 1024;

/// Async vhost-user socket for sending and receiving protocol messages.
pub struct VhostUserSocket {
    socket: parking_lot::Mutex<PolledSocket<UnixStream>>,
}

/// A message whose first bytes and attached descriptors have been received.
///
/// Complete it before starting another receive on the same socket.
pub struct IncomingMessage {
    header: [u8; size_of::<VhostUserMsgHeader>()],
    header_bytes: usize,
    fds: Vec<OwnedFd>,
}

impl IncomingMessage {
    /// Finish receiving this message. Cancellation can discard a partial frame.
    pub async fn complete(
        mut self,
        socket: &VhostUserSocket,
        receiver: &mut ScmReceiver,
    ) -> Result<(VhostUserMsgHeader, Vec<u8>, Vec<OwnedFd>), SocketError> {
        socket
            .recv_exact_no_fds(receiver, &mut self.header[self.header_bytes..])
            .await?;
        let header = VhostUserMsgHeader::read_from_bytes(&self.header)
            .expect("header is exactly the right size");
        if header.size > MAX_PAYLOAD_SIZE {
            return Err(SocketError::PayloadTooLarge(header.size));
        }
        let mut payload = vec![0; header.size as usize];
        socket.recv_exact_no_fds(receiver, &mut payload).await?;
        Ok((header, payload, self.fds))
    }
}

impl VhostUserSocket {
    /// Wrap a connected `UnixStream` in an async vhost-user socket.
    pub fn new(socket: PolledSocket<UnixStream>) -> Self {
        Self {
            socket: parking_lot::Mutex::new(socket),
        }
    }

    /// Duplicate the socket for a separate hangup-only poll registration.
    /// The observer must not consume any protocol data.
    pub fn clone_for_hangup(&self) -> io::Result<UnixStream> {
        self.socket.lock().get().try_clone()
    }

    /// Receive a vhost-user message (header + payload + optional fds).
    ///
    /// The caller provides a [`ScmReceiver`] (typically reused across the
    /// connection) to hold the control buffer used for fd passing, avoiding a
    /// per-message allocation. Returns the parsed header, payload bytes, and
    /// any received file descriptors.
    pub async fn recv_message(
        &self,
        receiver: &mut ScmReceiver,
    ) -> Result<(VhostUserMsgHeader, Vec<u8>, Vec<OwnedFd>), SocketError> {
        self.recv_message_start(receiver)
            .await?
            .complete(self, receiver)
            .await
    }

    /// Receive the first bytes of a message with its attached descriptors.
    ///
    /// Unlike a complete message receive, cancelling this future while it is
    /// pending consumes no bytes or descriptors. After it completes, finish the
    /// returned message before servicing operations that require a frame boundary.
    pub async fn recv_message_start(
        &self,
        receiver: &mut ScmReceiver,
    ) -> Result<IncomingMessage, SocketError> {
        let mut header = [0; size_of::<VhostUserMsgHeader>()];
        let mut fds = Vec::new();
        let header_bytes = self.recv_raw(receiver, &mut header, Some(&mut fds)).await?;
        if header_bytes == 0 {
            return Err(SocketError::Closed);
        }
        Ok(IncomingMessage {
            header,
            header_bytes,
            fds,
        })
    }

    /// Try the first receive immediately, without waiting for readiness dispatch.
    ///
    /// `None` means there are no unread bytes. If a frame has started, its
    /// completion may still need to wait for more bytes.
    pub fn try_recv_message_start(
        &self,
        receiver: &mut ScmReceiver,
    ) -> Result<Option<IncomingMessage>, SocketError> {
        let mut header = [0; size_of::<VhostUserMsgHeader>()];
        let header_bytes = match receiver.recv(self.socket.lock().get().as_fd(), &mut header) {
            Ok(0) => return Err(SocketError::Closed),
            Ok(n) => n,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        Ok(Some(IncomingMessage {
            header,
            header_bytes,
            fds: receiver.drain().collect(),
        }))
    }

    /// Send a vhost-user message (header + payload + optional fds).
    pub async fn send_message(
        &self,
        header: &VhostUserMsgHeader,
        payload: &[u8],
        fds: &[impl AsFd],
    ) -> Result<(), SocketError> {
        let hdr_bytes = header.as_bytes();
        let mut iov = [IoSlice::new(hdr_bytes), IoSlice::new(payload)];
        self.send_with_fds(&mut iov, fds).await
    }

    /// Receive exactly `buf.len()` bytes, ignoring any ancillary data.
    async fn recv_exact_no_fds(
        &self,
        receiver: &mut ScmReceiver,
        buf: &mut [u8],
    ) -> Result<(), SocketError> {
        let mut read = 0;
        while read < buf.len() {
            let n = self.recv_raw(receiver, &mut buf[read..], None).await?;
            if n == 0 {
                return Err(SocketError::Closed);
            }
            read += n;
        }
        Ok(())
    }

    /// Low-level async recv with optional fd collection.
    ///
    /// Waits until the socket is readable, then performs the recv.
    /// On spurious readiness (WouldBlock), re-polls automatically.
    ///
    /// The `receiver` is drained (into `fds`) or cleared before returning, so
    /// it is always empty on exit and therefore empty on the next entry.
    async fn recv_raw(
        &self,
        receiver: &mut ScmReceiver,
        buf: &mut [u8],
        fds: Option<&mut Vec<OwnedFd>>,
    ) -> Result<usize, SocketError> {
        let result = poll_fn(|cx| {
            self.socket
                .lock()
                .poll_io(cx, InterestSlot::Read, PollEvents::IN, |socket| {
                    receiver.recv(socket.get().as_fd(), buf)
                })
        })
        .await;

        // Hand received fds to the caller, or drop them (closing any stray
        // descriptors a peer sent unexpectedly). Either way the receiver ends
        // up empty, ready for the next call.
        match fds {
            Some(fds) => fds.extend(receiver.drain()),
            None => receiver.clear(),
        }

        Ok(result?)
    }

    /// Low-level async send with optional fds.
    async fn send_with_fds(
        &self,
        mut iov: &mut [IoSlice<'_>],
        mut fds: &[impl AsFd],
    ) -> Result<(), SocketError> {
        assert!(
            fds.len() <= VHOST_USER_MAX_FDS,
            "too many fds: {} > {}",
            fds.len(),
            VHOST_USER_MAX_FDS
        );
        // Send all data. Fds are only attached to the first sendmsg, since
        // SCM_RIGHTS delivers them alongside the first byte of the message.
        while !iov.is_empty() {
            let n = poll_fn(|cx| {
                self.socket
                    .lock()
                    .poll_io(cx, InterestSlot::Write, PollEvents::OUT, |socket| {
                        unix_socket::send_with_fds(
                            socket.get().as_fd(),
                            iov,
                            fds.iter().map(|f| f.as_fd()),
                        )
                    })
            })
            .await?;
            IoSlice::advance_slices(&mut iov, n);
            fds = &[];
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::VHOST_USER_FLAG_VERSION;
    use crate::protocol::VhostUserRequestCode;
    use pal_async::DefaultDriver;
    use pal_async::async_test;
    use pal_async::task::Spawn;
    use std::future::Future;
    use std::io::Read;
    use std::io::Write;
    use std::pin::pin;
    use std::task::Poll;
    use test_with_tracing::test;

    #[async_test]
    async fn test_send_empty_payload(driver: DefaultDriver) {
        let (sender, receiver) = UnixStream::pair().unwrap();
        let sender = VhostUserSocket::new(PolledSocket::new(&driver, sender).unwrap());
        let receiver = VhostUserSocket::new(PolledSocket::new(&driver, receiver).unwrap());
        let header = VhostUserMsgHeader {
            request: VhostUserRequestCode::GET_FEATURES.0,
            flags: VHOST_USER_FLAG_VERSION,
            size: 0,
        };
        let fds: [OwnedFd; 0] = [];
        sender.send_message(&header, &[], &fds).await.unwrap();

        let mut control = ScmReceiver::new(VHOST_USER_MAX_FDS);
        let (received, payload, fds) = receiver.recv_message(&mut control).await.unwrap();
        assert_eq!(received.as_bytes(), header.as_bytes());
        assert!(payload.is_empty());
        assert!(fds.is_empty());
    }

    #[async_test]
    async fn test_send_partial_payload_with_fd(driver: DefaultDriver) {
        let (sender, receiver) = UnixStream::pair().unwrap();
        let socket = socket2::SockRef::from(&sender);
        socket.set_send_buffer_size(4096).unwrap();
        let payload: Vec<u8> = (0..socket.send_buffer_size().unwrap() * 4)
            .map(|i| i as u8)
            .collect();
        let sender = VhostUserSocket::new(PolledSocket::new(&driver, sender).unwrap());
        let mut receiver = PolledSocket::new(&driver, receiver).unwrap();
        let (fd, mut peer) = UnixStream::pair().unwrap();
        let fds = [fd];
        let header = VhostUserMsgHeader {
            request: VhostUserRequestCode::SET_CONFIG.0,
            flags: VHOST_USER_FLAG_VERSION,
            size: payload.len() as u32,
        };
        let mut send = pin!(sender.send_message(&header, &payload, &fds));
        assert!(
            poll_fn(|cx| Poll::Ready(send.as_mut().poll(cx)))
                .await
                .is_pending()
        );

        let len = header.as_bytes().len() + payload.len();
        let receive = driver.spawn("receive", async move {
            let mut data = vec![0; len];
            let mut control = ScmReceiver::new(VHOST_USER_MAX_FDS);
            let mut fds = Vec::new();
            let mut read = 0;
            while read < data.len() {
                let n = poll_fn(|cx| {
                    receiver.poll_io(cx, InterestSlot::Read, PollEvents::IN, |receiver| {
                        control.recv(receiver.get().as_fd(), &mut data[read..])
                    })
                })
                .await
                .unwrap();
                assert_ne!(n, 0);
                fds.extend(control.drain());
                read += n;
            }
            (data, fds)
        });

        send.await.unwrap();
        let (data, mut fds) = receive.await;
        assert_eq!(&data[..header.as_bytes().len()], header.as_bytes());
        assert_eq!(&data[header.as_bytes().len()..], payload);
        assert_eq!(fds.len(), 1);
        peer.write_all(b"fd").unwrap();
        let mut received = UnixStream::from(fds.pop().unwrap());
        let mut bytes = [0; 2];
        received.read_exact(&mut bytes).unwrap();
        assert_eq!(&bytes, b"fd");
    }
}
