// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Tests for saving, validating, and restoring the FUSE session state.

use super::*;
use crate::session::saved_state::SessionInfoState;
use crate::session::saved_state::SessionState;
use crate::session::saved_state::SessionStateError;
#[cfg(unix)]
use test_with_tracing::test;

#[test]
fn initialized_session_state_restores_without_a_second_init() {
    let mut init_sender = MockSender::default();
    let source = Session::new(TestFs::default());
    source.dispatch(
        Request::new(FUSE_INIT_REQUEST).unwrap(),
        &mut init_sender,
        None,
    );
    let saved = source.save_state();
    assert!(saved.initialized);

    let fs = TestFs::default();
    let state = Arc::clone(&fs.state);
    let destination = Session::new(fs);
    destination.restore_state(saved).unwrap();
    assert!(destination.is_initialized());
    assert!(matches!(
        destination.restore_state(SessionState::default()),
        Err(SessionStateError::AlreadyInitialized)
    ));
    assert_eq!(destination.save_state(), saved);

    let mut sender = MockSender { state: 1 };
    destination.dispatch(
        Request::new(FUSE_GETATTR_REQUEST).unwrap(),
        &mut sender,
        None,
    );
    assert_eq!(state.lock().called, GETATTR_CALLED);
}

#[test]
fn invalid_filesystem_negotiation_is_not_published() {
    struct InvalidLimit(Arc<Mutex<bool>>);
    impl Fuse for InvalidLimit {
        fn init(&self, info: &mut SessionInfo) {
            *self.0.lock() = true;
            info.max_write = 0;
        }

        fn destroy(&self) {
            assert!(std::mem::replace(&mut *self.0.lock(), false));
        }
    }

    let mounted = Arc::new(Mutex::new(false));
    let session = Session::new(InvalidLimit(mounted.clone()));
    let mut sender = ErrorCheckingSender::default();
    session.dispatch(Request::new(FUSE_INIT_REQUEST).unwrap(), &mut sender, None);
    assert_eq!(sender.last_error, Some(lx::Error::EIO.value()));
    assert!(!*mounted.lock());
    assert_eq!(session.save_state(), SessionState::default());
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
    let init = || Request::new(FUSE_INIT_REQUEST).unwrap();
    for error in [io::ErrorKind::NotFound, io::ErrorKind::BrokenPipe] {
        session.dispatch(init(), &mut FailReply(error), None);
        assert_eq!(session.save_state(), SessionState::default());
        assert!(!*mounted.lock());
    }

    session.dispatch(init(), &mut CapturingSender::default(), None);
    let saved = session.save_state();
    saved.validate().unwrap();
    assert!(saved.initialized);
    assert_eq!(saved.info.max_background, 42);
    assert!(*mounted.lock());
    session.destroy();
    session.destroy();
    assert_eq!(session.save_state(), SessionState::default());
    assert!(!*mounted.lock());
}

#[test]
fn malformed_session_state_is_rejected() {
    let state = SessionState {
        initialized: true,
        info: SessionInfoState {
            major: FUSE_KERNEL_VERSION,
            minor: 27,
            capable: FUSE_ASYNC_READ,
            want: FUSE_ASYNC_READ | FUSE_BIG_WRITES,
            max_write: PAGE_SIZE,
            time_gran: 1,
            ..Default::default()
        },
    };
    assert!(matches!(
        state.validate(),
        Err(SessionStateError::InvalidFlags)
    ));

    let state = SessionState {
        initialized: false,
        info: SessionInfoState {
            max_write: PAGE_SIZE,
            ..Default::default()
        },
    };
    assert!(matches!(
        state.validate(),
        Err(SessionStateError::UninitializedWithInfo)
    ));

    let state = SessionState {
        initialized: true,
        info: SessionInfoState {
            major: FUSE_KERNEL_VERSION,
            minor: FUSE_KERNEL_MINOR_VERSION + 1,
            max_write: PAGE_SIZE,
            time_gran: 1,
            ..Default::default()
        },
    };
    assert!(matches!(
        state.validate(),
        Err(SessionStateError::UnsupportedVersion)
    ));

    let session = Session::new(TestFs::default());
    let mut state = state;
    state.info.minor = FUSE_KERNEL_MINOR_VERSION;
    state.info.capable2 = FUSE_DIRECT_IO_ALLOW_MMAP_FLAG2;
    assert!(matches!(
        session.restore_state(state),
        Err(SessionStateError::InvalidExtendedFlags)
    ));
    assert_eq!(session.save_state(), SessionState::default());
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
        Request::new(request_data.as_slice()).unwrap(),
        &mut sender,
        None,
    );

    assert_eq!(session.save_state().info.minor, FUSE_KERNEL_MINOR_VERSION);
}
