// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Tests for saving, validating, and restoring the FUSE session state.

use super::*;
use crate::session::saved_state::SessionInfoState;
use crate::session::saved_state::SessionStateError;
use test_with_tracing::test;

#[test]
fn initialized_session_state_restores_without_a_second_init() {
    let mut init_sender = MockSender::default();
    let mut io_buf = IoBuffer::new();
    let source = Session::new(TestFs::default());
    source.dispatch(
        Request::new(FUSE_INIT_REQUEST, &mut IoBuffer::new()).unwrap(),
        &mut init_sender,
        None,
        &mut io_buf,
    );
    let saved = source.save_state();
    assert!(matches!(saved, SessionState::Initialized(_)));

    let fs = TestFs::default();
    let state = Arc::clone(&fs.state);
    let destination = Session::new(fs);
    destination.restore_state(saved).unwrap();
    assert!(destination.is_initialized());
    assert!(matches!(
        destination.restore_state(SessionState::Uninitialized),
        Err(SessionStateError::AlreadyInitialized)
    ));
    assert_eq!(destination.save_state(), saved);

    let mut sender = MockSender { state: 1 };
    destination.dispatch(
        Request::new(FUSE_GETATTR_REQUEST, &mut IoBuffer::new()).unwrap(),
        &mut sender,
        None,
        &mut io_buf,
    );
    assert_eq!(state.lock().called, GETATTR_CALLED);
}

#[test]
#[should_panic(expected = "filesystem returned zero max_write")]
fn invalid_filesystem_limit_is_a_host_bug() {
    struct InvalidLimit;
    impl Fuse for InvalidLimit {
        fn init(&self, info: &mut SessionInfo) {
            info.max_write = 0;
        }
    }

    Session::new(InvalidLimit).dispatch(
        Request::new(FUSE_INIT_REQUEST, &mut IoBuffer::new()).unwrap(),
        &mut CapturingSender::default(),
        None,
        &mut IoBuffer::new(),
    );
}

#[test]
fn failed_init_reply_rolls_back_before_retry() {
    struct FailReply(io::ErrorKind);
    impl ReplySender for FailReply {
        fn send(&mut self, _bufs: &[io::IoSlice<'_>]) -> io::Result<()> {
            Err(self.0.into())
        }
    }

    struct Mount(Arc<Mutex<bool>>);
    impl Fuse for Mount {
        fn init(&self, info: &mut SessionInfo) {
            assert!(!std::mem::replace(&mut *self.0.lock(), true));
            assert_eq!(info.max_background, 0);
            info.max_background = 42;
        }

        fn destroy(&self) {
            assert!(std::mem::replace(&mut *self.0.lock(), false));
        }
    }

    let mounted = Arc::new(Mutex::new(false));
    let session = Session::new(Mount(mounted.clone()));
    let mut io_buf = IoBuffer::new();
    let init = || Request::new(FUSE_INIT_REQUEST, &mut IoBuffer::new()).unwrap();
    for error in [io::ErrorKind::NotFound, io::ErrorKind::BrokenPipe] {
        session.dispatch(init(), &mut FailReply(error), None, &mut io_buf);
        assert_eq!(session.save_state(), SessionState::Uninitialized);
        assert!(!*mounted.lock());
    }

    session.dispatch(init(), &mut CapturingSender::default(), None, &mut io_buf);
    let saved = session.save_state();
    saved.validate().unwrap();
    let SessionState::Initialized(info) = saved else {
        panic!("retry did not initialize session");
    };
    assert_eq!(info.max_background, 42);
    assert!(*mounted.lock());
    session.destroy();
    session.destroy();
    assert_eq!(session.save_state(), SessionState::Uninitialized);
    assert!(!*mounted.lock());
}

#[test]
fn malformed_session_state_is_rejected() {
    let session = Session::new(TestFs::default());
    let info = SessionInfoState {
        major: FUSE_KERNEL_VERSION,
        minor: FUSE_KERNEL_MINOR_VERSION,
        capable: FUSE_ASYNC_READ,
        want: FUSE_ASYNC_READ,
        max_write: PAGE_SIZE,
        time_gran: 1,
        ..Default::default()
    };
    let restore = |info| session.restore_state(SessionState::Initialized(info));
    assert!(matches!(
        restore(SessionInfoState {
            want: FUSE_BIG_WRITES,
            ..info
        }),
        Err(SessionStateError::InvalidFlags)
    ));
    assert!(matches!(
        restore(SessionInfoState {
            max_write: 0,
            ..info
        }),
        Err(SessionStateError::InvalidLimits)
    ));
    assert!(matches!(
        restore(SessionInfoState {
            minor: FUSE_KERNEL_MINOR_VERSION + 1,
            ..info
        }),
        Err(SessionStateError::UnsupportedVersion)
    ));
    assert!(matches!(
        restore(SessionInfoState {
            capable2: FUSE_DIRECT_IO_ALLOW_MMAP_FLAG2,
            ..info
        }),
        Err(SessionStateError::InvalidExtendedFlags)
    ));
    assert_eq!(session.save_state(), SessionState::Uninitialized);
}

#[test]
fn init_newer_minor_is_capped_to_the_supported_version() {
    let request_data = make_init_request(
        FUSE_KERNEL_VERSION,
        FUSE_KERNEL_MINOR_VERSION + 1,
        131072,
        0,
        0,
    );
    let session = Session::new(InitCapturingFs::default());
    let mut sender = CapturingSender::default();

    session.dispatch(
        Request::new(request_data.as_slice(), &mut IoBuffer::new()).unwrap(),
        &mut sender,
        None,
        &mut IoBuffer::new(),
    );

    let SessionState::Initialized(info) = session.save_state() else {
        panic!("expected a negotiated session");
    };
    assert_eq!(info.minor, FUSE_KERNEL_MINOR_VERSION);
}
