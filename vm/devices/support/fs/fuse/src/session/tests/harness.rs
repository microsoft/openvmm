// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Test harness that sends requests to a session and reads its replies.
//!
//! [`initialized_session`] starts a session of a file system with
//! `FUSE_INIT`, [`make_request`] encodes a request, and [`dispatch_request`]
//! sends a request to a session, checks that the session sends one reply of
//! the right length, and returns the reply.

use crate::Fuse;
use crate::protocol::FUSE_ROOT_ID;
use crate::protocol::fuse_in_header;
use crate::protocol::fuse_out_header;
use crate::reply::ReplySender;
use crate::request::Request;
use crate::request::tests::FUSE_INIT_REQUEST;
use crate::session::Session;
use std::io;
use zerocopy::FromBytes;
use zerocopy::Immutable;
use zerocopy::IntoBytes;

/// Returns a session of `fs` that `FUSE_INIT` initialized.
pub(super) fn initialized_session(fs: impl 'static + Fuse + Send + Sync) -> Session {
    let session = Session::new(fs);
    dispatch_request(&session, FUSE_INIT_REQUEST);
    assert!(session.is_initialized());
    session
}

/// Encodes request `unique` of `opcode` on the root node, whose payload is
/// `arg` followed by `data`.
pub(super) fn make_request(
    opcode: u32,
    unique: u64,
    arg: &(impl IntoBytes + Immutable + ?Sized),
    data: &[u8],
) -> Vec<u8> {
    let header = fuse_in_header {
        len: (size_of::<fuse_in_header>() + size_of_val(arg) + data.len())
            .try_into()
            .unwrap(),
        opcode,
        unique,
        nodeid: FUSE_ROOT_ID,
        uid: 0,
        gid: 0,
        pid: 0,
        padding: 0,
    };
    [header.as_bytes(), arg.as_bytes(), data].concat()
}

/// A sender that keeps each reply that it sends.
#[derive(Default)]
struct RecordingSender {
    replies: Vec<Vec<u8>>,
}

impl ReplySender for RecordingSender {
    fn send(&mut self, bufs: &[io::IoSlice<'_>]) -> io::Result<()> {
        self.replies
            .push(bufs.iter().flat_map(|buf| buf.iter()).copied().collect());
        Ok(())
    }
}

/// Sends `request` to `session`, and returns the header of the reply and the
/// bytes that follow it. Checks that the session sends exactly one reply, as
/// a FUSE client expects for each request, and that the header's `len` is the
/// length of the whole reply, which is how FUSE clients learn the reply's
/// length.
pub(super) fn dispatch_request(session: &Session, request: &[u8]) -> (fuse_out_header, Vec<u8>) {
    let mut sender = RecordingSender::default();
    session.dispatch(Request::new(request).unwrap(), &mut sender, None);
    let [reply] = sender.replies.as_slice() else {
        panic!(
            "the session sent {} replies instead of one",
            sender.replies.len()
        );
    };
    let (header, body) = fuse_out_header::read_from_prefix(reply).unwrap();
    assert_eq!(
        header.len as usize,
        reply.len(),
        "the reply's len is not its length"
    );
    (header, body.to_vec())
}

/// Dispatches a request through a sender that fails, checking that the
/// session does not try to send a second reply.
pub(super) fn dispatch_request_failing_reply(
    session: &Session,
    request: &[u8],
    kind: io::ErrorKind,
) {
    struct FailingSender {
        kind: io::ErrorKind,
        attempts: usize,
    }

    impl ReplySender for FailingSender {
        fn send(&mut self, _bufs: &[io::IoSlice<'_>]) -> io::Result<()> {
            self.attempts += 1;
            Err(self.kind.into())
        }
    }

    let mut sender = FailingSender { kind, attempts: 0 };
    session.dispatch(Request::new(request).unwrap(), &mut sender, None);
    assert_eq!(sender.attempts, 1);
}
