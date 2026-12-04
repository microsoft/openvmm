// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::harness::dispatch_request;
use super::harness::dispatch_request_failing_reply;
use super::harness::initialized_session;
use super::harness::make_request;
use super::*;
use crate::CreateOut;
use test_with_tracing::test;

#[derive(Default)]
struct OpenFs {
    releases: Arc<Mutex<Vec<(u32, u64, u32)>>>,
}

impl Fuse for OpenFs {
    fn open(&self, _: &Request, _: u32) -> lx::Result<fuse_open_out> {
        Ok(fuse_open_out::new(1, 0))
    }

    fn open_dir(&self, _: &Request, _: u32) -> lx::Result<fuse_open_out> {
        Ok(fuse_open_out::new(2, 0))
    }

    fn create(&self, _: &Request, _: &lx::LxStr, _: &fuse_create_in) -> lx::Result<CreateOut> {
        Ok(CreateOut {
            entry: fuse_entry_out::new_zeroed(),
            open: fuse_open_out::new(3, 0),
        })
    }

    fn release(&self, _: &Request, arg: &fuse_release_in) -> lx::Result<()> {
        self.releases.lock().push((FUSE_RELEASE, arg.fh, arg.flags));
        // Even a cleanup failure must not trigger another reply.
        Err(lx::Error::EIO)
    }

    fn release_dir(&self, _: &Request, arg: &fuse_release_in) -> lx::Result<()> {
        self.releases
            .lock()
            .push((FUSE_RELEASEDIR, arg.fh, arg.flags));
        Ok(())
    }
}

#[test]
fn session_releases_only_undelivered_open_handles() {
    let fs = OpenFs::default();
    let releases = Arc::clone(&fs.releases);
    let session = initialized_session(fs);
    let flags = lx::O_NONBLOCK as u32;
    let open = fuse_open_in { flags, unused: 0 };
    let create = fuse_create_in {
        flags,
        ..fuse_create_in::new_zeroed()
    };
    for (request, release, fh) in [
        (make_request(FUSE_OPEN, 2, &open, &[]), FUSE_RELEASE, 1),
        (
            make_request(FUSE_OPENDIR, 3, &open, &[]),
            FUSE_RELEASEDIR,
            2,
        ),
        (
            make_request(FUSE_CREATE, 4, &create, b"file\0"),
            FUSE_RELEASE,
            3,
        ),
    ] {
        let (header, _) = dispatch_request(&session, &request);
        assert_eq!(header.error, 0);
        assert!(releases.lock().is_empty());

        for kind in [io::ErrorKind::BrokenPipe, io::ErrorKind::NotFound] {
            dispatch_request_failing_reply(&session, &request, kind);
            assert_eq!(
                std::mem::take(&mut *releases.lock()),
                [(release, fh, flags)]
            );
        }
    }
}
