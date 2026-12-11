// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::path_keyed_volume;
use crate::InodeMap;
use crate::RENAME_EXCHANGE;
use crate::VirtioFs;
use crate::inode::AliasChange;
use crate::inode::VirtioFsInode;
use crate::inode::VirtioFsVolume;
#[cfg(windows)]
use crate::inode::path_index_key;
use crate::tests::request;
use fuse::Fuse;
use fuse::protocol::FUSE_GETATTR_FH;
use fuse::protocol::FUSE_ROOT_ID as ROOT;
use std::path::Path;
use std::path::PathBuf;
use test_with_tracing::test;

fn share(root: &Path, path_keyed: bool) -> VirtioFs {
    let fs = VirtioFs::new(root, None).unwrap();
    if path_keyed {
        let (root, _) = VirtioFsInode::new(path_keyed_volume(root, 0), PathBuf::new()).unwrap();
        let mut inodes = InodeMap::new(false);
        inodes.insert(root).unwrap();
        *fs.inner.inodes.write() = inodes;
    }
    fs
}

fn lookup(fs: &VirtioFs, parent: u64, name: &str) -> u64 {
    fs.lookup(&request(parent), name.as_ref()).unwrap().nodeid
}

fn size(fs: &VirtioFs, node: u64) -> u64 {
    fs.get_attr(&request(node), 0, 0).unwrap().attr.size
}

#[test]
fn link_survives_unlink_and_does_not_follow_reused_name() {
    for path_keyed in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        std::fs::write(root.join("original"), b"original").unwrap();
        let fs = share(root, path_keyed);
        let file = lookup(&fs, ROOT, "original");
        let handle = fs.open(&request(file), lx::O_RDONLY as u32).unwrap().fh;
        assert_eq!(
            fs.link(&request(ROOT), "alias".as_ref(), file)
                .unwrap()
                .nodeid,
            file
        );
        fs.unlink(&request(ROOT), "original".as_ref()).unwrap();
        // Do not repair the node by looking the surviving name up first.
        assert_eq!(size(&fs, file), 8);
        assert_eq!(lookup(&fs, ROOT, "alias"), file);

        fs.unlink(&request(ROOT), "alias".as_ref()).unwrap();
        std::fs::write(root.join("alias"), b"new").unwrap();
        assert_eq!(
            fs.get_attr(&request(file), 0, 0).unwrap_err(),
            lx::Error::ENOENT
        );
        assert_eq!(
            fs.get_attr(&request(file), FUSE_GETATTR_FH, handle)
                .unwrap()
                .attr
                .size,
            8
        );
        assert_ne!(lookup(&fs, ROOT, "alias"), file);
    }
}

#[cfg(windows)]
#[test]
fn path_keyed_lookup_matches_case_insensitive_names() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    std::fs::write(root.join("mixed"), b"file").unwrap();
    let fs = share(root, true);

    let lower = lookup(&fs, ROOT, "mixed");
    let upper = lookup(&fs, ROOT, "MIXED");

    assert_eq!(lower, upper);
}

#[cfg(windows)]
#[test]
fn case_only_rename_keeps_the_cached_inode() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    std::fs::write(root.join("mixed"), b"file").unwrap();
    let fs = share(root, true);
    let file = lookup(&fs, ROOT, "MIXED");
    assert_eq!(lookup(&fs, ROOT, "mixed"), file);

    fs.rename(&request(ROOT), "mixed".as_ref(), ROOT, "MIXED".as_ref(), 0)
        .unwrap();

    assert_eq!(size(&fs, file), 4);
    assert_eq!(lookup(&fs, ROOT, "mixed"), file);

    fs.unlink(&request(ROOT), "MIXED".as_ref()).unwrap();
    std::fs::write(root.join("mixed"), b"new").unwrap();

    assert_eq!(
        fs.get_attr(&request(file), 0, 0).unwrap_err(),
        lx::Error::ENOENT
    );
    assert_ne!(lookup(&fs, ROOT, "mixed"), file);
}

#[cfg(windows)]
#[test]
fn path_index_key_matches_windows_unicode_case_equivalence() {
    assert_eq!(
        path_index_key(Path::new("Σ")),
        path_index_key(Path::new("ς"))
    );
}

#[cfg(windows)]
#[test]
fn mixed_case_unlink_invalidates_the_cached_path_key() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    std::fs::write(root.join("file"), b"original").unwrap();
    let fs = share(root, true);
    let file = lookup(&fs, ROOT, "FILE");

    fs.unlink(&request(ROOT), "file".as_ref()).unwrap();
    std::fs::write(root.join("file"), b"replacement").unwrap();

    assert_eq!(
        fs.get_attr(&request(file), 0, 0).unwrap_err(),
        lx::Error::ENOENT
    );
    assert_ne!(lookup(&fs, ROOT, "file"), file);
}

#[cfg(windows)]
#[test]
fn mixed_case_ancestor_rename_updates_descendant_paths() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    std::fs::create_dir(root.join("dir")).unwrap();
    std::fs::write(root.join("dir/file"), b"contents").unwrap();
    let fs = share(root, true);
    let dir = lookup(&fs, ROOT, "dir");
    let file = lookup(&fs, dir, "file");

    fs.rename(&request(ROOT), "DIR".as_ref(), ROOT, "moved".as_ref(), 0)
        .unwrap();

    assert_eq!(size(&fs, file), 8);
    assert_eq!(lookup(&fs, ROOT, "moved"), dir);
    assert_eq!(lookup(&fs, dir, "file"), file);
}

#[cfg(windows)]
#[test]
fn path_keyed_lookup_respects_case_sensitive_directories() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    std::fs::create_dir(root.join("case")).unwrap();
    let mut volume = VirtioFsVolume::new(lxutil::LxVolume::new(root).unwrap(), 0, false);
    volume.stable_file_ids = false;
    let name: &lx::LxStr = "system.wsl_case_sensitive".as_ref();
    volume
        .set_xattr(Path::new("case"), name, b"1", 0)
        .expect("case-sensitive directories require WSL support");
    std::fs::write(root.join("case/foo"), b"lower").unwrap();
    std::fs::write(root.join("case/FOO"), b"upper").unwrap();

    let fs = VirtioFs::new(root, None).unwrap();
    let (root_inode, _) = VirtioFsInode::new(std::sync::Arc::new(volume), PathBuf::new()).unwrap();
    let mut inodes = InodeMap::new(false);
    inodes.insert(root_inode).unwrap();
    *fs.inner.inodes.write() = inodes;

    let case = lookup(&fs, ROOT, "case");
    let lower = lookup(&fs, case, "foo");
    let upper = lookup(&fs, case, "FOO");

    assert_ne!(lower, upper);
}

#[test]
fn unlink_does_not_select_a_host_replaced_alias() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    std::fs::write(root.join("file"), b"original").unwrap();
    std::fs::hard_link(root.join("file"), root.join("alias")).unwrap();
    std::fs::hard_link(root.join("file"), root.join("survivor")).unwrap();
    let fs = share(root, false);
    let alias = lookup(&fs, ROOT, "alias");
    assert_eq!(lookup(&fs, ROOT, "survivor"), alias);
    let file = lookup(&fs, ROOT, "file");
    assert_eq!(file, alias);
    std::fs::remove_file(root.join("alias")).unwrap();
    std::fs::write(root.join("alias"), b"replacement").unwrap();
    fs.unlink(&request(ROOT), "file".as_ref()).unwrap();
    assert_eq!(size(&fs, file), 8);
    assert_eq!(lookup(&fs, ROOT, "survivor"), file);
    assert_ne!(lookup(&fs, ROOT, "alias"), file);
}

#[test]
fn rename_of_host_replaced_primary_keeps_the_original_alias() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    std::fs::write(root.join("primary"), b"original").unwrap();
    let fs = share(root, false);
    let file = lookup(&fs, ROOT, "primary");
    fs.link(&request(ROOT), "survivor".as_ref(), file).unwrap();

    std::fs::remove_file(root.join("primary")).unwrap();
    std::fs::write(root.join("primary"), b"replacement").unwrap();
    fs.rename(
        &request(ROOT),
        "primary".as_ref(),
        ROOT,
        "moved".as_ref(),
        0,
    )
    .unwrap();

    assert_eq!(size(&fs, file), 8);
    assert_eq!(lookup(&fs, ROOT, "survivor"), file);
    assert_ne!(lookup(&fs, ROOT, "moved"), file);
}

#[test]
fn unverified_moved_path_is_not_used_for_a_different_inode() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    std::fs::write(root.join("original"), b"original").unwrap();
    std::fs::write(root.join("replacement"), b"replacement").unwrap();
    let volume = std::sync::Arc::new(VirtioFsVolume::new(
        lxutil::LxVolume::new(root).unwrap(),
        0,
        false,
    ));
    let (inode, _) = VirtioFsInode::new(volume, PathBuf::from("original")).unwrap();

    inode.update_paths(&|_| AliasChange::MoveUnverified(PathBuf::from("replacement")));

    assert_eq!(inode.get_attr().unwrap_err(), lx::Error::ENOENT);

    std::fs::hard_link(root.join("original"), root.join("alias")).unwrap();
    inode.update_paths(&|_| AliasChange::MoveUnverified(PathBuf::from("alias")));

    assert_eq!(inode.get_attr().unwrap().size, 8);
}

#[test]
fn rename_replaces_a_file_but_not_its_other_link() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    std::fs::write(root.join("src"), b"source").unwrap();
    std::fs::write(root.join("dst"), b"destination").unwrap();
    std::fs::hard_link(root.join("dst"), root.join("other")).unwrap();
    let fs = share(root, false);
    let src = lookup(&fs, ROOT, "src");
    let dst = lookup(&fs, ROOT, "other");
    assert_eq!(lookup(&fs, ROOT, "dst"), dst);
    fs.rename(&request(ROOT), "src".as_ref(), ROOT, "dst".as_ref(), 0)
        .unwrap();
    assert_eq!(size(&fs, src), 6);
    assert_eq!(size(&fs, dst), 11);
    assert_eq!(lookup(&fs, ROOT, "dst"), src);
    assert_eq!(lookup(&fs, ROOT, "other"), dst);
}

#[test]
fn directory_move_carries_descendants_and_their_live_keys() {
    for path_keyed in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        std::fs::create_dir_all(root.join("old/sub")).unwrap();
        std::fs::write(root.join("old/sub/file"), b"child").unwrap();
        std::fs::create_dir(root.join("new")).unwrap();
        let fs = share(root, path_keyed);
        let old = lookup(&fs, ROOT, "old");
        let sub = lookup(&fs, old, "sub");
        let file = lookup(&fs, sub, "file");
        let new = lookup(&fs, ROOT, "new");
        fs.rename(&request(ROOT), "old".as_ref(), ROOT, "old".as_ref(), 0)
            .unwrap();
        assert_eq!(size(&fs, file), 5);
        assert!(
            fs.rename(
                &request(ROOT),
                "missing".as_ref(),
                ROOT,
                "missing".as_ref(),
                0
            )
            .is_err()
        );
        fs.rename(&request(ROOT), "old".as_ref(), new, "moved".as_ref(), 0)
            .unwrap();
        assert_eq!(size(&fs, file), 5);
        assert_eq!(lookup(&fs, new, "moved"), old);
        assert_eq!(lookup(&fs, old, "sub"), sub);
        assert_eq!(lookup(&fs, sub, "file"), file);
        std::fs::create_dir(root.join("old")).unwrap();
        assert_ne!(lookup(&fs, ROOT, "old"), old);
    }
}

#[test]
fn rename_between_hard_links_tracks_host_names() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    std::fs::write(root.join("first"), b"file").unwrap();
    let fs = share(root, false);
    let node = lookup(&fs, ROOT, "first");
    fs.link(&request(ROOT), "second".as_ref(), node).unwrap();
    fs.rename(&request(ROOT), "first".as_ref(), ROOT, "second".as_ref(), 0)
        .unwrap();
    assert_eq!(size(&fs, node), 4);
    fs.unlink(&request(ROOT), "second".as_ref()).unwrap();
    if cfg!(unix) {
        assert_eq!(size(&fs, node), 4);
        assert_eq!(lookup(&fs, ROOT, "first"), node);
    } else {
        assert!(!root.join("first").exists());
        assert_eq!(
            fs.get_attr(&request(node), 0, 0).unwrap_err(),
            lx::Error::ENOENT
        );
    }
}

#[test]
fn exchange_keeps_both_nodes_their_descendants_and_unrelated_links() {
    for path_keyed in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        std::fs::create_dir_all(root.join("left/tree/nested")).unwrap();
        std::fs::create_dir(root.join("right")).unwrap();
        std::fs::write(root.join("right/file"), b"file").unwrap();
        std::fs::write(root.join("left/tree/nested/child"), b"child").unwrap();
        let fs = share(root, path_keyed);
        let left = lookup(&fs, ROOT, "left");
        let right = lookup(&fs, ROOT, "right");
        let tree = lookup(&fs, left, "tree");
        let nested = lookup(&fs, tree, "nested");
        let child = lookup(&fs, nested, "child");
        let file = lookup(&fs, right, "file");
        fs.link(&request(ROOT), "other".as_ref(), file).unwrap();
        let result = fs.rename(
            &request(left),
            "tree".as_ref(),
            right,
            "file".as_ref(),
            RENAME_EXCHANGE,
        );
        if cfg!(windows) {
            assert_eq!(result.unwrap_err(), lx::Error::EINVAL);
        } else {
            result.unwrap();
        }
        // Check the original node IDs before another lookup can update them.
        assert_eq!(size(&fs, file), 4);
        assert_eq!(size(&fs, child), 5);
        assert_eq!(lookup(&fs, tree, "nested"), nested);
        assert_eq!(lookup(&fs, nested, "child"), child);
        let (at_left, at_right) = if cfg!(windows) {
            (tree, file)
        } else {
            (file, tree)
        };
        assert_eq!(lookup(&fs, left, "tree"), at_left);
        assert_eq!(lookup(&fs, right, "file"), at_right);
        assert_eq!(lookup(&fs, ROOT, "other"), file);
    }
}
