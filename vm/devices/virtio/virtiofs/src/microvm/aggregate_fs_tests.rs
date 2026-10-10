// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Tests for microVM aggregates: the synthetic root and the children, each
//! with its own access policy.

use super::policy_tests::create;
use super::policy_tests::error;
use super::policy_tests::list;
use super::policy_tests::lookup;
use super::policy_tests::mkdir;
use super::policy_tests::name;
use super::policy_tests::open;
use super::policy_tests::owned;
use super::policy_tests::read_node;
use super::policy_tests::release;
use super::policy_tests::request;
use super::policy_tests::setattr;
use super::policy_tests::write;
use super::profile::MICROVM_ATTACHMENT_ID;
use super::profile::MicroVmAggregateChild;
use super::profile::MicroVmVirtioFsProfile;
use super::profile::microvm_file_identity;
use super::profile::microvm_root_identity;
use super::saved_state::AGGREGATE_SCHEMA_VERSION;
use super::saved_state::FILE_CHILD_SCHEMA_VERSION;
use super::saved_state::SAVED_DIRECTORY_CHILD;
use super::saved_state::SAVED_FILE_CHILD;
use super::saved_state::SavedHandle;
use super::saved_state::SavedObjectIdentity;
use super::state::encode_relative_path;
use super::state::validate_microvm_state;
use crate::MAX_GUEST_BUFFER_SIZE;
use crate::VirtioFs;
use crate::aggregate::SYNTHETIC_ROOT_FH;
use crate::test_helpers::decode_dir_entries;
use fuse::Fuse;
use fuse::Session;
use fuse::SessionState;
use fuse::protocol::FATTR_MODE;
use fuse::protocol::FATTR_SIZE;
use fuse::protocol::FUSE_ROOT_ID;
use fuse::protocol::fuse_read_in;
use std::path::Path;
use std::path::PathBuf;
use tempfile::TempDir;
use tempfile::tempdir;
use test_with_tracing::test;
use zerocopy::FromZeros;

/// A child of a test aggregate: its name, host root, mode, and policy.
struct Child<'a> {
    name: &'a str,
    root: &'a Path,
    read_only: bool,
    denied: &'a [&'a str],
    allowed: &'a [&'a str],
    writable: &'a [&'a str],
    /// Whether `root` is a regular file that the child exposes.
    file: bool,
}

impl<'a> Child<'a> {
    fn new(name: &'a str, root: &'a Path, read_only: bool) -> Self {
        Self {
            name,
            root,
            read_only,
            denied: &[],
            allowed: &[],
            writable: &[],
            file: false,
        }
    }

    fn file(name: &'a str, root: &'a Path, read_only: bool) -> Self {
        Self {
            file: true,
            ..Self::new(name, root, read_only)
        }
    }

    fn profile(&self) -> MicroVmAggregateChild {
        if self.file {
            return MicroVmAggregateChild::new_file(
                self.name.to_owned(),
                microvm_file_identity(self.root).unwrap(),
                self.read_only,
            )
            .unwrap();
        }
        MicroVmAggregateChild::new(
            self.name.to_owned(),
            microvm_root_identity(self.root).unwrap(),
            self.read_only,
            owned(self.denied),
            owned(self.allowed),
            owned(self.writable),
        )
        .unwrap()
    }
}

fn profile(children: &[Child<'_>]) -> MicroVmVirtioFsProfile {
    MicroVmVirtioFsProfile::from_aggregate(
        MICROVM_ATTACHMENT_ID.to_owned(),
        children.iter().map(Child::profile).collect(),
    )
    .unwrap()
}

fn aggregate(children: &[Child<'_>]) -> VirtioFs {
    let roots = children.iter().map(|child| child.root).collect::<Vec<_>>();
    VirtioFs::new_microvm_aggregate(&roots, profile(children)).unwrap()
}

/// Two host directories, `work` and `tools`, each holding the file `file`.
struct Roots {
    _directory: TempDir,
    work: PathBuf,
    tools: PathBuf,
}

impl Roots {
    fn new() -> Self {
        let directory = tempdir().unwrap();
        let work = directory.path().join("work");
        let tools = directory.path().join("tools");
        for root in [&work, &tools] {
            std::fs::create_dir(root).unwrap();
            std::fs::write(root.join("file"), b"host").unwrap();
        }
        Self {
            _directory: directory,
            work,
            tools,
        }
    }

    fn entries(root: &Path) -> Vec<String> {
        let mut names = std::fs::read_dir(root)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect::<Vec<_>>();
        names.sort();
        names
    }
}

#[test]
fn synthetic_root_lists_only_the_children_and_refuses_changes() {
    let roots = Roots::new();
    let fs = aggregate(&[
        Child::new("work", &roots.work, false),
        Child::new("tools", &roots.tools, true),
    ]);
    let root = FUSE_ROOT_ID;

    let attr = fs.get_attr(&request(root), 0, 0).unwrap().attr;
    assert_eq!(attr.mode, lx::S_IFDIR | 0o500);
    assert_eq!((attr.uid, attr.gid), (0, 0));
    assert_eq!(list(&fs, root), ["tools", "work"]);
    assert_eq!(error(lookup(&fs, "missing")), lx::Error::ENOENT);

    assert_eq!(error(create(&fs, root, "new")), lx::Error::EROFS);
    assert_eq!(error(mkdir(&fs, root, "new")), lx::Error::EROFS);
    assert_eq!(
        error(fs.symlink(&request(root), name("link"), name("work"))),
        lx::Error::EROFS
    );
    assert_eq!(
        error(fs.unlink(&request(root), name("work"))),
        lx::Error::EROFS
    );
    assert_eq!(
        error(fs.rmdir(&request(root), name("tools"))),
        lx::Error::EROFS
    );
    assert_eq!(
        error(fs.rename(&request(root), name("work"), root, name("moved"), 0)),
        lx::Error::EROFS
    );
    assert_eq!(
        error(fs.set_attr(&request(root), &setattr(FATTR_MODE, |arg| arg.mode = 0o777))),
        lx::Error::EROFS
    );
    assert_eq!(
        error(fs.set_xattr(&request(root), name("user.nvx"), b"x", 0)),
        lx::Error::EROFS
    );
    // A microVM aggregate's children are fixed.
    assert!(matches!(
        fs.add_child("more", &roots.work, None),
        Err(crate::CreateError::Filesystem(error)) if error == lx::Error::EINVAL
    ));
    assert_eq!(fs.remove_child("work").unwrap_err(), lx::Error::EINVAL);
    assert_eq!(list(&fs, root), ["tools", "work"]);
}

/// A read of the synthetic root serves a buffer of up to
/// `MAX_GUEST_BUFFER_SIZE` bytes, the session's limit of 256 pages per
/// request, and fails a larger one with `E2BIG`, as a read of any other
/// directory does, rather than reserving whatever the guest asks for, up to
/// 4 GiB (microsoft/nvx#1598).
#[test]
fn synthetic_root_refuses_reads_beyond_the_guest_buffer_limit() {
    let roots = Roots::new();
    let fs = aggregate(&[
        Child::new("work", &roots.work, false),
        Child::new("tools", &roots.tools, true),
    ]);
    let root = FUSE_ROOT_ID;
    let fh = fs.open_dir(&request(root), lx::O_RDONLY as u32).unwrap().fh;
    let read = |size: usize, plus: bool| {
        let mut arg = fuse_read_in::new_zeroed();
        arg.fh = fh;
        arg.size = size.try_into().unwrap();
        if plus {
            fs.read_dir_plus(&request(root), &arg)
        } else {
            fs.read_dir(&request(root), &arg)
        }
    };

    for plus in [false, true] {
        for size in [MAX_GUEST_BUFFER_SIZE + 1, u32::MAX as usize] {
            assert_eq!(
                read(size, plus).map(|reply| reply.len()),
                Err(lx::Error::E2BIG),
                "{size} bytes, plus: {plus}"
            );
        }
    }
    // The largest buffer still lists the whole root.
    assert_eq!(
        read(MAX_GUEST_BUFFER_SIZE, false).unwrap(),
        read(4096, false).unwrap()
    );
    let names = decode_dir_entries(&read(MAX_GUEST_BUFFER_SIZE, true).unwrap())
        .into_iter()
        .map(|entry| entry.name)
        .collect::<Vec<_>>();
    assert_eq!(names, [".", "..", "work", "tools"]);
}

#[test]
fn children_enforce_their_own_access_modes() {
    let roots = Roots::new();
    let fs = aggregate(&[
        Child::new("work", &roots.work, false),
        Child::new("tools", &roots.tools, true),
    ]);
    let work = lookup(&fs, "work").unwrap();
    let tools = lookup(&fs, "tools").unwrap();
    assert_eq!(list(&fs, work), ["file"]);
    assert_eq!(list(&fs, tools), ["file"]);
    assert_eq!(read_node(&fs, lookup(&fs, "tools/file").unwrap()), b"host");

    let (file, fh) = create(&fs, work, "new").unwrap();
    write(&fs, file, fh, b"guest").unwrap();
    release(&fs, file, fh);
    let existing = lookup(&fs, "work/file").unwrap();
    let fh = open(&fs, existing, lx::O_RDWR).unwrap();
    write(&fs, existing, fh, b"GUEST").unwrap();
    release(&fs, existing, fh);

    let tools_file = lookup(&fs, "tools/file").unwrap();
    assert_eq!(error(create(&fs, tools, "new")), lx::Error::EROFS);
    assert_eq!(error(mkdir(&fs, tools, "new")), lx::Error::EROFS);
    assert_eq!(error(open(&fs, tools_file, lx::O_RDWR)), lx::Error::EROFS);
    assert_eq!(
        error(fs.unlink(&request(tools), name("file"))),
        lx::Error::EROFS
    );

    assert_eq!(std::fs::read(roots.work.join("new")).unwrap(), b"guest");
    assert_eq!(std::fs::read(roots.work.join("file")).unwrap(), b"GUEST");
    assert_eq!(Roots::entries(&roots.tools), ["file"]);
    assert_eq!(std::fs::read(roots.tools.join("file")).unwrap(), b"host");
}

#[test]
fn children_enforce_their_own_policies() {
    let roots = Roots::new();
    std::fs::create_dir(roots.work.join("secret")).unwrap();
    std::fs::create_dir(roots.tools.join("out")).unwrap();
    std::fs::create_dir(roots.tools.join("secret")).unwrap();
    let fs = aggregate(&[
        Child {
            denied: &["secret"],
            ..Child::new("work", &roots.work, false)
        },
        Child {
            writable: &["out"],
            ..Child::new("tools", &roots.tools, false)
        },
    ]);

    assert_eq!(error(lookup(&fs, "work/secret")), lx::Error::EACCES);
    assert_eq!(list(&fs, lookup(&fs, "work").unwrap()), ["file"]);
    // Another child's denied path does not apply.
    lookup(&fs, "tools/secret").unwrap();

    let tools = lookup(&fs, "tools").unwrap();
    assert_eq!(error(create(&fs, tools, "new")), lx::Error::EROFS);
    let out = lookup(&fs, "tools/out").unwrap();
    let (file, fh) = create(&fs, out, "new").unwrap();
    release(&fs, file, fh);
    let (file, fh) = create(&fs, lookup(&fs, "work").unwrap(), "new").unwrap();
    release(&fs, file, fh);
    assert_eq!(Roots::entries(&roots.tools.join("out")), ["new"]);
    assert_eq!(Roots::entries(&roots.tools), ["file", "out", "secret"]);
}

/// Renames between children fail with EXDEV, as between Linux filesystems,
/// even into a read-only child. Like Linux's linkat, a link first checks that
/// its destination is writable, and only a link into a writable directory of
/// another child fails with EXDEV.
#[test]
fn renames_and_links_between_children_fail() {
    let roots = Roots::new();
    let directory = tempdir().unwrap();
    let cache = directory.path().join("cache");
    let narrow = directory.path().join("narrow");
    std::fs::create_dir(&cache).unwrap();
    std::fs::create_dir_all(narrow.join("out")).unwrap();
    let fs = aggregate(&[
        Child::new("work", &roots.work, false),
        Child::new("tools", &roots.tools, false),
        Child::new("cache", &cache, true),
        Child {
            writable: &["out"],
            ..Child::new("narrow", &narrow, false)
        },
    ]);
    let work = lookup(&fs, "work").unwrap();
    let tools = lookup(&fs, "tools").unwrap();
    let cache_node = lookup(&fs, "cache").unwrap();
    let narrow_node = lookup(&fs, "narrow").unwrap();
    let narrow_out = lookup(&fs, "narrow/out").unwrap();
    let work_file = lookup(&fs, "work/file").unwrap();

    assert_eq!(
        error(fs.rename(&request(work), name("file"), tools, name("moved"), 0)),
        lx::Error::EXDEV
    );
    assert_eq!(
        error(fs.rename(&request(work), name("file"), cache_node, name("moved"), 0)),
        lx::Error::EXDEV
    );
    assert_eq!(
        error(fs.link(&request(tools), name("link"), work_file)),
        lx::Error::EXDEV
    );
    assert_eq!(
        error(fs.link(&request(narrow_out), name("link"), work_file)),
        lx::Error::EXDEV
    );
    // A read-only child, and a directory that a child's policy keeps
    // read-only, refuse the link before it would cross children.
    assert_eq!(
        error(fs.link(&request(cache_node), name("link"), work_file)),
        lx::Error::EROFS
    );
    assert_eq!(
        error(fs.link(&request(narrow_node), name("link"), work_file)),
        lx::Error::EROFS
    );
    // Within a child, both still work.
    fs.link(&request(work), name("link"), work_file).unwrap();
    fs.rename(&request(work), name("link"), work, name("renamed"), 0)
        .unwrap();

    assert_eq!(Roots::entries(&roots.work), ["file", "renamed"]);
    assert_eq!(Roots::entries(&roots.tools), ["file"]);
    assert!(Roots::entries(&cache).is_empty());
    assert_eq!(Roots::entries(&narrow), ["out"]);
    assert!(Roots::entries(&narrow.join("out")).is_empty());
}

#[test]
fn children_report_distinct_inode_numbers() {
    let roots = Roots::new();
    let fs = aggregate(&[
        Child::new("work", &roots.work, true),
        Child::new("tools", &roots.tools, true),
    ]);
    let ino = |path: &str| {
        let node_id = lookup(&fs, path).unwrap();
        fs.get_attr(&request(node_id), 0, 0).unwrap().attr.ino
    };
    let inodes = [
        FUSE_ROOT_ID,
        ino("work"),
        ino("tools"),
        ino("work/file"),
        ino("tools/file"),
    ];
    for (index, inode) in inodes.iter().enumerate() {
        assert!(!inodes[..index].contains(inode), "{inodes:?}");
    }
    // Repeated lookups reach the same node.
    assert_eq!(lookup(&fs, "work").unwrap(), lookup(&fs, "work").unwrap());
}

#[test]
fn aggregate_rejects_a_root_that_is_not_its_child() {
    let roots = Roots::new();
    let profile = profile(&[
        Child::new("work", &roots.work, false),
        Child::new("tools", &roots.tools, true),
    ]);
    assert!(
        VirtioFs::new_microvm_aggregate(&[&roots.tools, &roots.work], profile.clone()).is_err()
    );
    assert!(VirtioFs::new_microvm_aggregate(&[&roots.work], profile.clone()).is_err());
    assert!(VirtioFs::new_microvm(&roots.work, profile).is_err());
}

/// Reads a directory from `offset` and returns each entry's name and the
/// cookie of the entry after it.
fn read_entries(fs: &VirtioFs, node_id: u64, fh: u64, offset: u64) -> Vec<(String, u64)> {
    let mut arg = fuse_read_in::new_zeroed();
    arg.fh = fh;
    arg.offset = offset;
    arg.size = 4096;
    let buffer = fs.read_dir(&request(node_id), &arg).unwrap();
    let mut entries = Vec::new();
    let mut position = 0;
    while position < buffer.len() {
        // A `fuse_dirent` header is the inode number, the next offset, the
        // name length, and the type, followed by the padded name.
        let header = &buffer[position..position + 24];
        let next = u64::from_le_bytes(header[8..16].try_into().unwrap());
        let length = u32::from_le_bytes(header[16..20].try_into().unwrap()) as usize;
        let name = &buffer[position + 24..position + 24 + length];
        entries.push((String::from_utf8(name.to_vec()).unwrap(), next));
        position += fuse::protocol::fuse_dirent_align(24 + length);
    }
    entries
}

#[test]
fn aggregate_state_restores_children_handles_and_cookies() {
    let roots = Roots::new();
    std::fs::write(roots.work.join("alpha"), b"alpha").unwrap();
    std::fs::write(roots.work.join("beta"), b"beta").unwrap();
    let directory = tempdir().unwrap();
    let cache = directory.path().join("cache");
    std::fs::create_dir(&cache).unwrap();
    let children = [
        Child::new("work", &roots.work, false),
        Child::new("tools", &roots.tools, true),
        Child::new("cache", &cache, true),
    ];
    let profile = profile(&children);
    let source = aggregate(&children);

    // An open file in a read-only child and an open directory, partly read,
    // in a read-write child.
    let tools_file = lookup(&source, "tools/file").unwrap();
    let tools_handle = open(&source, tools_file, lx::O_RDONLY).unwrap();
    let work = lookup(&source, "work").unwrap();
    let work_handle = source
        .open_dir(&request(work), lx::O_RDONLY as u32)
        .unwrap()
        .fh;
    let work_entries = read_entries(&source, work, work_handle, 0);
    let work_cookie = work_entries[0].1;
    let work_continuation = read_entries(&source, work, work_handle, work_cookie);
    // The synthetic root's directory handle and cookies.
    let root_handle = source
        .open_dir(&request(FUSE_ROOT_ID), lx::O_RDONLY as u32)
        .unwrap()
        .fh;
    let root_entries = read_entries(&source, FUSE_ROOT_ID, root_handle, 0);
    assert_eq!(
        root_entries
            .iter()
            .map(|(name, _)| name.as_str())
            .collect::<Vec<_>>(),
        [".", "..", "work", "tools", "cache"]
    );
    let root_cookie = root_entries[2].1;

    let state = source
        .save_microvm_state(&profile, SessionState::default())
        .unwrap();
    assert_eq!(state.schema_version, AGGREGATE_SCHEMA_VERSION);
    assert_eq!(
        state
            .aggregate_children
            .iter()
            .map(|child| child.name.as_str())
            .collect::<Vec<_>>(),
        ["work", "tools", "cache"]
    );
    assert!(
        state
            .inodes
            .iter()
            .all(|inode| inode.node_id != FUSE_ROOT_ID)
    );
    assert!(state.attachment_root_identity.is_empty());

    std::fs::rename(roots.work.join("beta"), roots.work.join("00-beta")).unwrap();
    std::fs::write(roots.work.join("later"), b"later").unwrap();

    let destination = aggregate(&children);
    let session = Session::new(destination.clone());
    destination
        .restore_microvm_state(&profile, state, &session)
        .unwrap();
    assert_eq!(read_node(&destination, tools_file), b"host");
    let mut arg = fuse_read_in::new_zeroed();
    arg.fh = tools_handle;
    arg.size = 64;
    assert_eq!(
        destination.read(&request(tools_file), &arg).unwrap(),
        b"host"
    );
    assert_eq!(
        read_entries(&destination, work, work_handle, work_cookie),
        work_continuation
    );
    assert_eq!(
        read_entries(&destination, FUSE_ROOT_ID, root_handle, root_cookie),
        root_entries[3..]
    );
    // The children keep their own policies after the restore.
    let tools = lookup(&destination, "tools").unwrap();
    assert_eq!(error(create(&destination, tools, "new")), lx::Error::EROFS);
    let (file, fh) = create(&destination, work, "new").unwrap();
    release(&destination, file, fh);
}

fn work_profile(root: &Path) -> MicroVmVirtioFsProfile {
    MicroVmVirtioFsProfile::from_attachment(
        MICROVM_ATTACHMENT_ID.to_owned(),
        microvm_root_identity(root).unwrap(),
        false,
        Vec::new(),
    )
    .unwrap()
}

#[test]
fn aggregate_state_rejects_changed_children() {
    let roots = Roots::new();
    let directory = tempdir().unwrap();
    let other = directory.path().join("other");
    std::fs::create_dir(&other).unwrap();
    std::fs::create_dir(roots.work.join("secret")).unwrap();
    let children = [
        Child::new("work", &roots.work, false),
        Child::new("tools", &roots.tools, true),
    ];
    let source = aggregate(&children);
    lookup(&source, "work/file").unwrap();
    lookup(&source, "tools/file").unwrap();
    let state = || {
        source
            .save_microvm_state(&profile(&children), SessionState::default())
            .unwrap()
    };

    for changed in [
        vec![
            Child::new("tools", &roots.tools, true),
            Child::new("work", &roots.work, false),
        ],
        vec![
            Child::new("workspace", &roots.work, false),
            Child::new("tools", &roots.tools, true),
        ],
        vec![
            Child::new("work", &roots.work, false),
            Child::new("tools", &roots.tools, false),
        ],
        vec![
            Child {
                denied: &["secret"],
                ..Child::new("work", &roots.work, false)
            },
            Child::new("tools", &roots.tools, true),
        ],
        vec![
            Child::new("work", &roots.work, false),
            Child::new("tools", &roots.tools, true),
            Child::new("other", &other, true),
        ],
        vec![
            Child::new("work", &other, false),
            Child::new("tools", &roots.tools, true),
        ],
    ] {
        let destination = aggregate(&changed);
        let session = Session::new(destination.clone());
        assert!(
            destination
                .restore_microvm_state(&profile(&changed), state(), &session)
                .is_err()
        );
    }

    // A single share cannot restore an aggregate's state, nor the reverse.
    let single = VirtioFs::new_microvm(&roots.work, work_profile(&roots.work)).unwrap();
    let session = Session::new(single.clone());
    assert!(
        single
            .restore_microvm_state(&work_profile(&roots.work), state(), &session)
            .is_err()
    );
    let single_state = single
        .save_microvm_state(&work_profile(&roots.work), SessionState::default())
        .unwrap();
    assert!(validate_microvm_state(&single_state, &profile(&children)).is_err());

    // A read-only child cannot restore a writable handle.
    let mut writable = state();
    let tools_file = writable
        .inodes
        .iter()
        .find(|inode| inode.volume_id == 2 && !inode.relative_aliases[0].is_empty())
        .unwrap();
    let handle = SavedHandle {
        handle_id: writable.next_handle_id,
        node_id: tools_file.node_id,
        open_flags: lx::O_RDWR as u32,
        kind: lx::S_IFREG,
        object_identity: SavedObjectIdentity {
            device_id: tools_file.object_identity.device_id,
            inode_id: tools_file.object_identity.inode_id,
            kind: lx::S_IFREG,
        },
        directory_entries: Vec::new(),
        directory_snapshot_built: false,
    };
    writable.handles.push(handle);
    writable.next_handle_id += 1;
    let error = validate_microvm_state(&writable, &profile(&children)).unwrap_err();
    assert!(error.to_string().contains("writable handle"), "{error:#}");
}

/// No child's handle is the synthetic root's directory handle, `u64::MAX`. A
/// restored state may hold that largest next handle ID, which no handle takes:
/// the handle table is then full, so opening a child's file or directory, or
/// creating a file, fails with `ENOSPC` and leaves the host unchanged, while
/// the root's handle still lists the root, and the state saves with the same
/// next handle ID, which a restore accepts.
#[test]
fn children_never_get_the_synthetic_root_handle() {
    let roots = Roots::new();
    let children = [
        Child::new("work", &roots.work, false),
        Child::new("tools", &roots.tools, true),
    ];
    let profile = profile(&children);
    let source = aggregate(&children);
    let work = lookup(&source, "work").unwrap();
    let file = lookup(&source, "work/file").unwrap();
    let mut state = source
        .save_microvm_state(&profile, SessionState::default())
        .unwrap();
    state.next_handle_id = u64::MAX;
    let fs = aggregate(&children);
    let session = Session::new(fs.clone());
    fs.restore_microvm_state(&profile, state, &session).unwrap();

    assert_eq!(open(&fs, file, lx::O_RDONLY), Err(lx::Error::ENOSPC));
    assert_eq!(
        fs.open_dir(&request(work), lx::O_RDONLY as u32)
            .map(|open| open.fh),
        Err(lx::Error::ENOSPC)
    );
    assert_eq!(create(&fs, work, "new"), Err(lx::Error::ENOSPC));
    assert_eq!(Roots::entries(&roots.work), ["file"]);
    let root = fs
        .open_dir(&request(FUSE_ROOT_ID), lx::O_RDONLY as u32)
        .unwrap();
    assert_eq!(root.fh, SYNTHETIC_ROOT_FH);
    assert_eq!(list(&fs, FUSE_ROOT_ID), ["tools", "work"]);

    let state = fs
        .save_microvm_state(&profile, SessionState::default())
        .unwrap();
    assert_eq!(state.next_handle_id, u64::MAX);
    let restored = aggregate(&children);
    let session = Session::new(restored.clone());
    restored
        .restore_microvm_state(&profile, state, &session)
        .unwrap();
}

/// No child's root gets node 1, the synthetic root's, for which an aggregate's
/// state saves no node. A restored state whose next node ID is 1 would give
/// that node to the first child that the guest looks up: the device would
/// route the child's requests to the synthetic root, and the next save would
/// record the child's root as node 1, which a restore refuses. A restore
/// therefore refuses that state, as it refuses a next node ID that a saved node
/// holds, and restores the state of a new aggregate, whose first node is 2.
#[test]
fn children_never_get_the_synthetic_root_node() {
    let roots = Roots::new();
    let children = [
        Child::new("work", &roots.work, false),
        Child::new("tools", &roots.tools, true),
    ];
    let profile = profile(&children);
    let source = aggregate(&children);
    let state = || {
        source
            .save_microvm_state(&profile, SessionState::default())
            .unwrap()
    };
    let new_state = state();
    assert!(new_state.inodes.is_empty());
    assert_eq!(new_state.next_node_id, FUSE_ROOT_ID + 1);

    let mut reserved = state();
    reserved.next_node_id = FUSE_ROOT_ID;
    let fs = aggregate(&children);
    let session = Session::new(fs.clone());
    let error = fs
        .restore_microvm_state(&profile, reserved, &session)
        .unwrap_err();
    assert!(error.to_string().contains("next inode ID"), "{error:#}");

    let fs = aggregate(&children);
    let session = Session::new(fs.clone());
    fs.restore_microvm_state(&profile, state(), &session)
        .unwrap();
    assert_eq!(lookup(&fs, "work"), Ok(FUSE_ROOT_ID + 1));
}

#[test]
fn a_hidden_child_root_exposes_only_its_allowed_paths() {
    let roots = Roots::new();
    std::fs::write(roots.tools.join("config.json"), b"config").unwrap();
    std::fs::write(roots.tools.join("notes.txt"), b"notes").unwrap();
    std::fs::create_dir_all(roots.tools.join("bin")).unwrap();
    std::fs::write(roots.tools.join("bin").join("tool"), b"tool").unwrap();
    std::fs::create_dir(roots.tools.join("private")).unwrap();
    let fs = aggregate(&[
        Child::new("work", &roots.work, false),
        Child {
            denied: &[""],
            allowed: &["bin/tool", "config.json", "notes.txt"],
            writable: &["notes.txt"],
            ..Child::new("tools", &roots.tools, false)
        },
    ]);

    let tools = lookup(&fs, "tools").unwrap();
    assert_eq!(list(&fs, FUSE_ROOT_ID), ["tools", "work"]);
    assert_eq!(list(&fs, tools), ["bin", "config.json", "notes.txt"]);
    assert_eq!(list(&fs, lookup(&fs, "tools/bin").unwrap()), ["tool"]);
    for hidden in [
        "tools/file",
        "tools/private",
        "tools/missing",
        "tools/bin/other",
    ] {
        assert_eq!(error(lookup(&fs, hidden)), lx::Error::EACCES, "{hidden}");
    }
    let config = lookup(&fs, "tools/config.json").unwrap();
    assert_eq!(read_node(&fs, config), b"config");
    assert_eq!(
        read_node(&fs, lookup(&fs, "tools/bin/tool").unwrap()),
        b"tool"
    );

    // Neither the traverse-only root nor its read-only entries can change.
    assert_eq!(error(create(&fs, tools, "new")), lx::Error::EROFS);
    assert_eq!(error(mkdir(&fs, tools, "new")), lx::Error::EROFS);
    assert_eq!(
        error(fs.unlink(&request(tools), name("config.json"))),
        lx::Error::EROFS
    );
    assert_eq!(
        error(fs.set_attr(
            &request(tools),
            &setattr(FATTR_MODE, |arg| arg.mode = 0o777)
        )),
        lx::Error::EROFS
    );
    assert_eq!(error(open(&fs, config, lx::O_RDWR)), lx::Error::EROFS);
    // A writable allowed path can.
    let notes = lookup(&fs, "tools/notes.txt").unwrap();
    let fh = open(&fs, notes, lx::O_RDWR).unwrap();
    write(&fs, notes, fh, b"guest").unwrap();
    release(&fs, notes, fh);

    assert_eq!(
        std::fs::read(roots.tools.join("notes.txt")).unwrap(),
        b"guest"
    );
    assert_eq!(
        Roots::entries(&roots.tools),
        ["bin", "config.json", "file", "notes.txt", "private"]
    );
    // The other child is unaffected.
    assert_eq!(list(&fs, lookup(&fs, "work").unwrap()), ["file"]);
}

/// Returns the names and types that a plain directory read reports, other
/// than `.` and `..`, sorted by name.
fn entry_types(fs: &VirtioFs, node_id: u64) -> Vec<(String, u32)> {
    let fh = fs
        .open_dir(&request(node_id), lx::O_RDONLY as u32)
        .unwrap()
        .fh;
    let mut arg = fuse_read_in::new_zeroed();
    arg.fh = fh;
    arg.size = 4096;
    let buffer = fs.read_dir(&request(node_id), &arg).unwrap();
    let mut entries = Vec::new();
    let mut position = 0;
    while position < buffer.len() {
        // A `fuse_dirent` header is the inode number, the next offset, the
        // name length, and the type, followed by the padded name.
        let header = &buffer[position..position + 24];
        let length = u32::from_le_bytes(header[16..20].try_into().unwrap()) as usize;
        let file_type = u32::from_le_bytes(header[20..24].try_into().unwrap());
        let name =
            String::from_utf8(buffer[position + 24..position + 24 + length].to_vec()).unwrap();
        if name != "." && name != ".." {
            entries.push((name, file_type));
        }
        position += fuse::protocol::fuse_dirent_align(24 + length);
    }
    entries.sort();
    entries
}

/// A read-only and a read-write host file, each with a sibling that is not
/// exposed, as microsoft/nvx#282 describes, beside the directory `work`.
struct Files {
    _directory: TempDir,
    config: PathBuf,
    results: PathBuf,
    work: PathBuf,
    settings: PathBuf,
    output: PathBuf,
}

impl Files {
    fn new() -> Self {
        let directory = tempdir().unwrap();
        let config = directory.path().join("config");
        let results = directory.path().join("results");
        let work = directory.path().join("work");
        for path in [&config, &results, &work] {
            std::fs::create_dir(path).unwrap();
        }
        let settings = config.join("settings.json");
        let output = results.join("output.txt");
        std::fs::write(&settings, b"settings").unwrap();
        std::fs::write(config.join("secret.json"), b"secret").unwrap();
        std::fs::write(&output, b"output").unwrap();
        std::fs::write(results.join("other.txt"), b"other").unwrap();
        Self {
            _directory: directory,
            config,
            results,
            work,
            settings,
            output,
        }
    }

    fn children(&self) -> [Child<'_>; 3] {
        [
            Child::file("settings", &self.settings, true),
            Child::file("output", &self.output, false),
            Child::new("work", &self.work, false),
        ]
    }
}

#[test]
fn file_children_expose_only_their_files() {
    let files = Files::new();
    let fs = aggregate(&files.children());

    // The synthetic root lists each file child as a regular file.
    assert_eq!(
        entry_types(&fs, FUSE_ROOT_ID),
        [
            ("output".to_owned(), lx::DT_REG as u32),
            ("settings".to_owned(), lx::DT_REG as u32),
            ("work".to_owned(), lx::DT_DIR as u32),
        ]
    );
    let settings = lookup(&fs, "settings").unwrap();
    let output = lookup(&fs, "output").unwrap();
    let attr = fs.get_attr(&request(settings), 0, 0).unwrap().attr;
    assert_eq!(attr.mode & lx::S_IFMT, lx::S_IFREG);
    assert_eq!(attr.size, 8);
    assert_eq!(read_node(&fs, settings), b"settings");
    assert_eq!(read_node(&fs, output), b"output");

    // The read-only file refuses every change.
    assert_eq!(error(open(&fs, settings, lx::O_RDWR)), lx::Error::EROFS);
    assert_eq!(
        error(open(&fs, settings, lx::O_RDONLY | lx::O_TRUNC)),
        lx::Error::EROFS
    );
    for update in [
        setattr(FATTR_SIZE, |arg| arg.size = 0),
        setattr(FATTR_MODE, |arg| arg.mode = 0o777),
    ] {
        assert_eq!(
            error(fs.set_attr(&request(settings), &update)),
            lx::Error::EROFS
        );
    }
    // The read-write file accepts writes and truncation.
    let fh = open(&fs, output, lx::O_RDWR).unwrap();
    write(&fs, output, fh, b"OUTPUT").unwrap();
    release(&fs, output, fh);
    fs.set_attr(&request(output), &setattr(FATTR_SIZE, |arg| arg.size = 3))
        .unwrap();

    // Nothing lies below a file, so no name of its directory is reachable
    // or can be created through it.
    for node in [settings, output] {
        for entry in ["secret.json", "other.txt", "settings.json", "output.txt"] {
            assert_eq!(
                error(fs.lookup(&request(node), name(entry))),
                lx::Error::ENOTDIR,
                "{entry}"
            );
        }
    }
    assert_eq!(error(create(&fs, settings, "new")), lx::Error::EROFS);
    assert_eq!(error(create(&fs, output, "new")), lx::Error::ENOTDIR);
    assert_eq!(error(mkdir(&fs, output, "new")), lx::Error::ENOTDIR);
    assert_eq!(
        error(fs.symlink(&request(output), name("link"), name("other.txt"))),
        lx::Error::ENOTDIR
    );
    // The children cannot be removed, renamed, or linked across children.
    assert_eq!(
        error(fs.unlink(&request(FUSE_ROOT_ID), name("output"))),
        lx::Error::EROFS
    );
    assert_eq!(
        error(fs.rename(
            &request(FUSE_ROOT_ID),
            name("output"),
            FUSE_ROOT_ID,
            name("moved"),
            0
        )),
        lx::Error::EROFS
    );
    let work = lookup(&fs, "work").unwrap();
    assert_eq!(
        error(fs.link(&request(work), name("link"), settings)),
        lx::Error::EXDEV
    );
    assert_eq!(
        error(fs.link(&request(output), name("link"), settings)),
        lx::Error::ENOTDIR
    );

    assert_eq!(std::fs::read(&files.settings).unwrap(), b"settings");
    assert_eq!(std::fs::read(&files.output).unwrap(), b"OUT");
    assert_eq!(
        Roots::entries(&files.config),
        ["secret.json", "settings.json"]
    );
    assert_eq!(Roots::entries(&files.results), ["other.txt", "output.txt"]);
    assert!(Roots::entries(&files.work).is_empty());
}

/// The synthetic root's link count is two, for its `.` and the entry that
/// names it, plus one for the `..` of each subdirectory, as for any
/// directory, so it counts only the children that a read of the root lists as
/// directories: a file child is a regular file, which adds no link
/// (microsoft/nvx#1632).
#[test]
fn synthetic_root_links_only_its_child_directories() {
    let files = Files::new();
    let roots = Roots::new();
    let cases: [(Vec<Child<'_>>, u32); 3] = [
        // Two file children and a directory child.
        (files.children().into(), 1),
        (
            vec![
                Child::file("settings", &files.settings, true),
                Child::file("output", &files.output, false),
            ],
            0,
        ),
        (
            vec![
                Child::new("work", &roots.work, false),
                Child::new("tools", &roots.tools, true),
            ],
            2,
        ),
    ];

    for (children, directories) in cases {
        let fs = aggregate(&children);
        let listed = entry_types(&fs, FUSE_ROOT_ID)
            .into_iter()
            .filter(|&(_, file_type)| file_type == lx::DT_DIR as u32)
            .count();
        assert_eq!(listed, directories as usize);
        let attr = fs.get_attr(&request(FUSE_ROOT_ID), 0, 0).unwrap().attr;
        assert_eq!(attr.nlink, 2 + directories, "{directories} directories");
        let statx = fs
            .get_statx(
                &request(FUSE_ROOT_ID),
                0,
                0,
                fuse::protocol::StatxFlags::new(),
                lx::StatExMask::new().with_nlink(true),
            )
            .unwrap()
            .statx;
        assert!(lx::StatExMask::from_bits(statx.mask).nlink());
        assert_eq!(statx.nlink, 2 + directories, "{directories} directories");
    }
}

#[test]
fn a_file_child_follows_its_name_but_stays_a_file() {
    let files = Files::new();
    let fs = aggregate(&files.children());
    let settings = lookup(&fs, "settings").unwrap();

    // A host editor that saves by renaming a new file over the old one
    // replaces what the guest reads, as inside a shared directory.
    let replacement = files.config.join("settings.json.new");
    std::fs::write(&replacement, b"replaced").unwrap();
    std::fs::rename(&replacement, &files.settings).unwrap();
    assert_eq!(read_node(&fs, settings), b"replaced");

    // A directory at the file's name is never exposed, through the node that
    // the guest holds or through a new lookup.
    std::fs::remove_file(&files.settings).unwrap();
    std::fs::create_dir(&files.settings).unwrap();
    std::fs::write(files.settings.join("inner"), b"inner").unwrap();
    assert_eq!(
        error(fs.get_attr(&request(settings), 0, 0)),
        lx::Error::EACCES
    );
    assert_eq!(error(open(&fs, settings, lx::O_RDONLY)), lx::Error::EACCES);
    assert_eq!(
        error(fs.lookup(&request(settings), name("inner"))),
        lx::Error::EACCES
    );
    assert_eq!(error(lookup(&fs, "settings")), lx::Error::EACCES);
    // The other children are unaffected.
    assert_eq!(read_node(&fs, lookup(&fs, "output").unwrap()), b"output");
}

/// Creates the host file `host_name` below `directory`, holding its own name,
/// and attaches it as the read-only file child `file` of an aggregate.
fn attach_file_named(directory: &Path, host_name: &str) -> anyhow::Result<VirtioFs> {
    let path = directory.join(host_name);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, host_name).unwrap();
    VirtioFs::new_microvm_aggregate(&[&path], profile(&[Child::file("file", &path, true)]))
}

/// The volume of a file child reaches the file by its host name, which, like
/// every path of a microVM share, must not contain `\` or `:`, so the guest
/// could never reach the child: attaching it fails instead
/// (microsoft/nvx#1614). On Windows, such a name selects a stream of a file.
#[test]
fn a_file_child_with_a_backslash_or_colon_in_its_name_is_refused() {
    let directory = tempdir().unwrap();
    let names: &[&str] = if cfg!(windows) {
        &["file:stream", "file::$DATA"]
    } else {
        &[":", "a:b", "\\", "a\\b"]
    };
    for host_name in names {
        assert!(
            attach_file_named(directory.path(), host_name).is_err(),
            "{host_name:?}"
        );
    }
}

/// Only the file's own name counts: a file with a name that a child's name
/// may not have, or in a directory whose name has a colon, attaches, and the
/// guest reads it through its child.
#[test]
fn a_file_child_with_any_other_name_is_reachable() {
    let directory = tempdir().unwrap();
    let mut names = vec!["a b", "a,b", "caf\u{e9}", ".hidden", "-x"];
    if cfg!(unix) {
        names.push("a:b/file");
    }
    for host_name in names {
        let fs = attach_file_named(directory.path(), host_name).unwrap();
        let file = lookup(&fs, "file").unwrap();
        assert_eq!(read_node(&fs, file), host_name.as_bytes(), "{host_name:?}");
    }
}

/// Attaches the host path `path` as the file child `file` of an aggregate,
/// read-only or not.
fn attach_file_at(path: &Path, read_only: bool) -> anyhow::Result<VirtioFs> {
    VirtioFs::new_microvm_aggregate(&[path], profile(&[Child::file("file", path, read_only)]))
}

/// Creates the host symbolic link `link` to the file `target`.
fn host_file_symlink(target: &Path, link: &Path) {
    #[cfg(unix)]
    std::os::unix::fs::symlink(target, link).unwrap();
    #[cfg(windows)]
    std::os::windows::fs::symlink_file(target, link).unwrap();
}

/// A file child's host path names the file that it resolves to, as the
/// child's identity does, so the bare name of a file in the current
/// directory attaches like the same name after `./`, and on Windows like the
/// name after the current directory's drive (microsoft/nvx#1618).
#[test]
fn a_file_child_may_be_named_relative_to_the_current_directory() {
    // Only a file of the current directory has a bare relative name.
    let current = std::env::current_dir().unwrap();
    let file = tempfile::Builder::new()
        .tempfile_in(&current)
        .unwrap()
        .into_temp_path();
    std::fs::write(&file, b"relative").unwrap();
    let bare = Path::new(file.file_name().unwrap());
    let mut paths = vec![bare.to_owned(), Path::new(".").join(bare)];
    // A Windows path may also be relative to the current directory of a
    // drive, as `C:name` is.
    if let Some(std::path::Component::Prefix(drive)) = current.components().next()
        && let std::path::Prefix::Disk(_) = drive.kind()
    {
        let mut path = drive.as_os_str().to_owned();
        path.push(bare);
        paths.push(PathBuf::from(path));
    }
    for path in paths {
        let fs = attach_file_at(&path, true).unwrap();
        let node = lookup(&fs, "file").unwrap();
        assert_eq!(read_node(&fs, node), b"relative", "{}", path.display());
    }
}

/// A file child's host path may be a symbolic link, which the child's
/// identity resolves to its final target, so the child exposes that file,
/// by its own name in its own directory, whatever names the links have
/// and wherever they lie (microsoft/nvx#1618).
#[test]
#[cfg_attr(
    windows,
    ignore = "requires permission to create native Windows symlinks"
)]
fn a_file_child_may_be_a_symbolic_link_to_its_file() {
    let directory = tempdir().unwrap();
    let files = directory.path().join("files");
    let links = directory.path().join("links");
    std::fs::create_dir(&files).unwrap();
    std::fs::create_dir(&links).unwrap();
    let target = files.join("target");
    std::fs::write(&target, b"target").unwrap();
    // An absolute link, a link relative to its own directory, and a link to
    // a link.
    let absolute = links.join("absolute");
    let relative = links.join("relative");
    let chained = directory.path().join("chained");
    host_file_symlink(&target, &absolute);
    host_file_symlink(&Path::new("..").join("files").join("target"), &relative);
    host_file_symlink(&absolute, &chained);
    for link in [&absolute, &relative, &chained] {
        let fs = attach_file_at(link, false).unwrap();
        let node = lookup(&fs, "file").unwrap();
        let attr = fs.get_attr(&request(node), 0, 0).unwrap().attr;
        assert_eq!(attr.mode & lx::S_IFMT, lx::S_IFREG, "{}", link.display());
        assert_eq!(read_node(&fs, node), b"target", "{}", link.display());
        // The guest writes the target, and the link stays a link.
        let fh = open(&fs, node, lx::O_RDWR).unwrap();
        write(&fs, node, fh, b"TARGET").unwrap();
        release(&fs, node, fh);
        assert_eq!(std::fs::read(&target).unwrap(), b"TARGET");
        assert!(std::fs::symlink_metadata(link).unwrap().is_symlink());
        std::fs::write(&target, b"target").unwrap();
    }
}

/// Only the name of the file that a file child's host path resolves to, which
/// the child's volume names, must be a valid path of the volume, not the name
/// of a link to the file (microsoft/nvx#1618). On Windows, where a name with a
/// colon selects a stream of a file, a link to a stream is refused like a path
/// to it, so the child never exposes another stream.
#[test]
#[cfg_attr(
    windows,
    ignore = "requires permission to create native Windows symlinks"
)]
fn a_file_child_link_needs_a_target_that_its_volume_can_name() {
    let directory = tempdir().unwrap();
    let target = directory.path().join("target");
    std::fs::write(&target, b"target").unwrap();
    let unnamable = directory.path().join(if cfg!(windows) {
        "target:stream"
    } else {
        "a:b"
    });
    std::fs::write(&unnamable, b"unnamable").unwrap();
    let link = directory.path().join("link");
    host_file_symlink(&unnamable, &link);
    assert!(attach_file_at(&link, true).is_err());
    if cfg!(unix) {
        let link = directory.path().join("link:target");
        host_file_symlink(&target, &link);
        let fs = attach_file_at(&link, true).unwrap();
        assert_eq!(read_node(&fs, lookup(&fs, "file").unwrap()), b"target");
    }
}

/// On Windows, a file child's host path may name its file in another case or
/// by its 8.3 short name, which Windows resolves to the file, as the child's
/// identity does. The guest reaches the file only through its child, by no
/// name of its own, so the child's volume reaches the file by the name that
/// the path gives, although it is not the one that Windows stores
/// (microsoft/nvx#1603).
#[cfg(windows)]
#[test]
fn a_file_child_may_name_its_file_by_another_of_its_names() {
    let directory = tempdir().unwrap();
    let file = directory.path().join("long-file-name.txt");
    std::fs::write(&file, b"long").unwrap();
    let mut paths = vec![directory.path().join("LONG-FILE-NAME.TXT")];
    let short = directory.path().join("LONG-F~1.TXT");
    if short.exists() {
        paths.push(short);
    } else {
        tracing::info!("the volume does not generate 8.3 short names");
    }
    for path in paths {
        let fs = attach_file_at(&path, false).unwrap();
        let node = lookup(&fs, "file").unwrap();
        assert_eq!(read_node(&fs, node), b"long", "{}", path.display());
        let fh = open(&fs, node, lx::O_RDWR).unwrap();
        write(&fs, node, fh, b"LONG").unwrap();
        release(&fs, node, fh);
        assert_eq!(std::fs::read(&file).unwrap(), b"LONG", "{}", path.display());
        std::fs::write(&file, b"long").unwrap();
    }
}

#[test]
fn file_child_state_restores_and_rejects_changes() {
    let files = Files::new();
    let children = files.children();
    let file_profile = profile(&children);
    let source = aggregate(&children);
    lookup(&source, "settings").unwrap();
    let output = lookup(&source, "output").unwrap();
    let handle = open(&source, output, lx::O_RDWR).unwrap();
    let state = || {
        source
            .save_microvm_state(&file_profile, SessionState::default())
            .unwrap()
    };
    let saved = state();
    assert_eq!(saved.schema_version, FILE_CHILD_SCHEMA_VERSION);
    assert_eq!(
        saved
            .aggregate_children
            .iter()
            .map(|child| child.kind)
            .collect::<Vec<_>>(),
        [SAVED_FILE_CHILD, SAVED_FILE_CHILD, SAVED_DIRECTORY_CHILD]
    );

    let destination = aggregate(&children);
    let session = Session::new(destination.clone());
    destination
        .restore_microvm_state(&file_profile, saved, &session)
        .unwrap();
    write(&destination, output, handle, b"OUT").unwrap();
    assert_eq!(std::fs::read(&files.output).unwrap(), b"OUTput");
    let settings = lookup(&destination, "settings").unwrap();
    assert_eq!(
        error(open(&destination, settings, lx::O_RDWR)),
        lx::Error::EROFS
    );

    // A state with file children records them under its own schema version,
    // and a profile with a directory in place of a file rejects it.
    let mut downgraded = state();
    downgraded.schema_version = AGGREGATE_SCHEMA_VERSION;
    assert!(validate_microvm_state(&downgraded, &file_profile).is_err());
    let as_directory = [
        Child::new("settings", &files.config, true),
        Child::file("output", &files.output, false),
        Child::new("work", &files.work, false),
    ];
    assert!(validate_microvm_state(&state(), &profile(&as_directory)).is_err());
    // A kind that this release does not know is rejected, not taken for one
    // that it knows.
    let mut unknown = state();
    unknown.aggregate_children[0].kind = SAVED_FILE_CHILD + 1;
    assert!(validate_microvm_state(&unknown, &file_profile).is_err());

    // The file's inode reopens only the file: not another name of it in its
    // directory, nor another entry, the directory, or a path below the file.
    std::fs::hard_link(&files.settings, files.config.join("settings-link.json")).unwrap();
    for alias in [
        PathBuf::from("settings-link.json"),
        PathBuf::from("secret.json"),
        PathBuf::new(),
        Path::new("settings.json").join("x"),
    ] {
        let mut tampered = state();
        let inode = tampered
            .inodes
            .iter_mut()
            .find(|inode| inode.volume_id == 1)
            .unwrap();
        inode.relative_aliases = vec![encode_relative_path(&alias).unwrap()];
        let destination = aggregate(&children);
        let session = Session::new(destination.clone());
        assert!(
            destination
                .restore_microvm_state(&file_profile, tampered, &session)
                .is_err(),
            "{}",
            alias.display()
        );
    }
}
