// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use crate::inode::VirtioFsInode;
use crate::microvm::file::DirectorySnapshotBudget;
use crate::microvm::file::DirectorySnapshotCharge;
use crate::microvm::saved_state::SavedDirectoryEntry;
use crate::util;
use fuse::DirEntryWriter;
use fuse::protocol::fuse_attr;
use fuse::protocol::fuse_entry_out;
use fuse::protocol::fuse_setattr_in;
use fuse::protocol::fuse_statx;
use lxutil::LxFile;
use parking_lot::RwLock;
use std::sync::Arc;

#[derive(Default)]
pub(crate) struct DirectorySnapshot {
    pub(crate) built: bool,
    pub(crate) entries: Vec<SavedDirectoryEntry>,
    /// The share of the attachment's [`DirectorySnapshotBudget`] that
    /// `entries` takes, once built.
    pub(crate) _charge: Option<DirectorySnapshotCharge>,
}

/// Implements file callbacks for virtio-fs.
pub struct VirtioFsFile {
    pub(crate) file: RwLock<LxFile>,
    pub(crate) inode: Arc<VirtioFsInode>,
    /// The host open options of `file`, which a microVM snapshot saves and a
    /// restore reopens it with, so never the guest-only flags that
    /// `util::create_flags` consumes.
    open_flags: u32,
    pub(crate) directory_snapshot: RwLock<DirectorySnapshot>,
}

impl VirtioFsFile {
    /// Create a new file.
    pub fn new(file: LxFile, inode: Arc<VirtioFsInode>, open_flags: u32) -> Self {
        Self {
            file: RwLock::new(file),
            inode,
            open_flags,
            directory_snapshot: RwLock::new(DirectorySnapshot::default()),
        }
    }

    /// The inode backing this open file.
    pub fn inode(&self) -> &VirtioFsInode {
        &self.inode
    }

    pub(crate) fn open_flags(&self) -> u32 {
        self.open_flags
    }

    pub(crate) fn directory_entries(&self) -> Vec<SavedDirectoryEntry> {
        self.directory_snapshot.read().entries.clone()
    }

    pub(crate) fn directory_snapshot_built(&self) -> bool {
        self.directory_snapshot.read().built
    }

    pub(crate) fn object_stat(&self) -> lx::Result<lx::Stat> {
        self.file.read().fstat().map(Into::into)
    }

    /// Restores a directory snapshot that a saved state holds, charging it to
    /// `budget` when built.
    pub(crate) fn restore_directory_snapshot(
        &self,
        budget: &Arc<DirectorySnapshotBudget>,
        built: bool,
        entries: Vec<SavedDirectoryEntry>,
    ) -> lx::Result<()> {
        Self::validate_directory_entries(&entries)?;
        if !built && !entries.is_empty() {
            return Err(lx::Error::EINVAL);
        }
        let charge = if built {
            let stat = self.object_stat()?;
            if stat.mode & lx::S_IFMT != lx::S_IFDIR {
                return Err(lx::Error::ENOTDIR);
            }
            Some(budget.charge(&entries)?)
        } else {
            None
        };
        *self.directory_snapshot.write() = DirectorySnapshot {
            built,
            entries,
            _charge: charge,
        };
        Ok(())
    }

    /// Gets the attributes of the open file.
    pub fn get_attr(&self) -> lx::Result<fuse_attr> {
        let stat = self.file.read().fstat()?.into();
        Ok(self.inode.attr_from_stat(&stat))
    }

    /// Gets the statx details for the open file.
    pub fn get_statx(&self) -> lx::Result<fuse_statx> {
        let statx = self.file.read().fstat()?;
        Ok(self.inode.statx_from(&statx))
    }

    /// Sets the attributes of the open file.
    pub fn set_attr(&self, arg: &fuse_setattr_in, request_uid: lx::uid_t) -> lx::Result<()> {
        let attr = util::fuse_set_attr_to_lxutil(arg, request_uid)?;

        // Because FUSE_HANDLE_KILLPRIV is set, set-user-ID and set-group-ID must be cleared
        // depending on the attributes being set. Lxutil takes care of that on Windows (and Linux
        // does it naturally).
        let _guard = self.inode.lock_attr();
        self.file.read().set_attr(attr)
    }

    /// Read data from the file.
    pub fn read(&self, buffer: &mut [u8], offset: u64) -> lx::Result<usize> {
        self.file.read().pread(buffer, offset as lx::off_t)
    }

    /// Write data to the file.
    pub fn write(&self, buffer: &[u8], offset: u64, thread_uid: lx::uid_t) -> lx::Result<usize> {
        // Because FUSE_HANDLE_KILLPRIV is set, set-user-ID and set-group-ID must be cleared on
        // write. Lxutil takes care of that on Windows (and Linux does it naturally).
        let _guard = self.inode.lock_attr();
        self.file
            .read()
            .pwrite(buffer, offset as lx::off_t, thread_uid)
    }

    /// Read directory contents.
    pub fn read_dir(
        &self,
        fs: &super::VirtioFs,
        offset: u64,
        size: u32,
        plus: bool,
    ) -> lx::Result<Vec<u8>> {
        if fs.is_microvm() {
            return self.read_dir_microvm(fs, offset, size, plus);
        }
        self.read_dir_with(offset, size, plus, |name| {
            fs.lookup_helper(&self.inode, name)
        })
    }

    /// Reads directory contents, calling `lookup` to look up each child of a
    /// readdirplus reply. A successful `lookup` takes the lookup reference
    /// that the child's entry hands to the guest.
    fn read_dir_with(
        &self,
        offset: u64,
        size: u32,
        plus: bool,
        mut lookup: impl FnMut(&lx::LxStr) -> lx::Result<fuse_entry_out>,
    ) -> lx::Result<Vec<u8>> {
        if size as usize > crate::MAX_GUEST_BUFFER_SIZE {
            return Err(lx::Error::E2BIG);
        }
        let mut file = self.file.write();
        let check_sandbox = !plus && self.inode.volume.is_sandbox();
        let check_children = check_sandbox && !self.inode.volume.supports_stable_file_id();
        if check_sandbox && !check_children {
            // Revalidate the directory and its ancestors once per request.
            // Child filtering uses the host enumeration's metadata snapshot.
            self.inode.check_directory_handle(&file)?;
        }
        let mut buffer = Vec::new();
        buffer
            .try_reserve_exact(size as usize)
            .map_err(|_| lx::Error::ENOMEM)?;
        let mut entry_count: u32 = 0;
        // Report the directory's guest-visible inode number so `.`/`..` agree
        // with the number reported by lookup/getattr.
        let self_inode_nr = self.inode.guest_inode_nr();
        let result = file.read_dir(offset as lx::off_t, |entry| {
            entry_count += 1;
            // If readdirplus is being used, do a lookup on all items except the . and .. entries.
            if plus {
                let fuse_entry = if entry.name == "." || entry.name == ".." {
                    fuse_entry_out::new_dot(self_inode_nr, (entry.file_type as u32) << 12)
                } else {
                    if !buffer.check_dir_entry_plus(&entry.name) {
                        return Ok(false);
                    }

                    match lookup(&entry.name) {
                        Ok(e) => e,
                        Err(err) => {
                            // Ignore entries that are inaccessible to the
                            // user or deleted. ENOENT can occur if a file was
                            // deleted between enumeration and lookup.
                            if err.value() == lx::EACCES || err.value() == lx::ENOENT {
                                entry_count -= 1;
                                return Ok(true);
                            }
                            return Err(err);
                        }
                    }
                };

                let written = buffer.dir_entry_plus(&entry.name, entry.offset as u64, fuse_entry);
                Ok(written)
            } else {
                // Plain readdir does not take FUSE lookup references.
                //
                // Use the current file's inode number for . and .. entries.
                // On Windows inode_nr is 0 for these; on Linux it may be
                // non-zero, so check by name rather than relying on the
                // inode number to identify them.
                let inode_nr = if entry.name == "." || entry.name == ".." {
                    self_inode_nr
                } else {
                    // Without stable IDs, check policy through each child's pathname.
                    // This cannot establish that the parent path still names the
                    // open directory being enumerated.
                    if check_children {
                        match self.inode.lookup_child(&entry.name) {
                            Ok(_) => {}
                            Err(err) if err == lx::Error::EACCES || err == lx::Error::ENOENT => {
                                entry_count -= 1;
                                return Ok(true);
                            }
                            Err(err) => return Err(err),
                        }
                    }
                    // Children share this directory's volume, so apply its
                    // guest inode mapping to match lookup/readdirplus.
                    self.inode.guest_ino(entry.inode_nr)
                };

                let written = buffer.dir_entry(
                    &entry.name,
                    inode_nr,
                    entry.offset as u64,
                    entry.file_type as u32,
                );
                Ok(written)
            }
        });

        // Each readdirplus entry hands the guest a lookup reference, which the
        // guest can release only if it receives the entry. So after an error,
        // return the entries read so far, and report the error only if there
        // are none; the guest's next read starts at the failing entry.
        if let Err(err) = result {
            if buffer.is_empty() {
                return Err(err);
            }
        } else if entry_count > 0 && buffer.is_empty() {
            return Err(lx::Error::EINVAL);
        }

        Ok(buffer)
    }

    pub fn fsync(&self, data_only: bool) -> lx::Result<()> {
        self.file.read().fsync(data_only)
    }

    pub fn fsync_dir(&self, data_only: bool) -> lx::Result<()> {
        self.file.read().fsync_dir(data_only)
    }
}

#[cfg(test)]
mod tests {
    use crate::VirtioFs;
    use crate::test_helpers::decode_dir_entries;
    use fuse::Fuse;
    use fuse::protocol::FUSE_ROOT_ID;
    use std::sync::Arc;
    use test_with_tracing::test;

    #[test]
    fn failed_readdirplus_returns_entries_holding_references() {
        let root = tempfile::tempdir().unwrap();
        for name in ["a", "b"] {
            std::fs::write(root.path().join(name), b"data").unwrap();
        }
        let fs = VirtioFs::new(root.path(), None).unwrap();
        let root_inode = fs.get_inode(FUSE_ROOT_ID).unwrap();
        let dir = Arc::clone(&root_inode).open(lx::O_RDONLY).unwrap();

        // Look up the first child listed, and fail the other with a host error.
        let mut first = None;
        let mut lookup = |name: &lx::LxStr| {
            if first.get_or_insert_with(|| name.as_bytes().to_vec()) == name.as_bytes() {
                fs.lookup_helper(&root_inode, name)
            } else {
                Err(lx::Error::EIO)
            }
        };

        // The read stops at the failing child, but still returns the first
        // child, whose entry holds the reference its lookup took.
        let reply = dir.read_dir_with(0, 4096, true, &mut lookup).unwrap();
        let entries = decode_dir_entries(&reply);
        let children: Vec<_> = entries
            .iter()
            .filter(|entry| entry.name != "." && entry.name != "..")
            .collect();
        assert_eq!(children.len(), 1);
        let node_id = FUSE_ROOT_ID + 1;
        assert_eq!(children[0].node_id, node_id);

        // The next read starts at the failing child, so the guest gets the
        // error.
        let next_offset = entries.last().unwrap().offset;
        assert_eq!(
            dir.read_dir_with(next_offset, 4096, true, &mut lookup)
                .unwrap_err(),
            lx::Error::EIO
        );

        // The guest's forget for the entry it received releases the child.
        fs.forget(node_id, 1);
        assert!(fs.get_inode(node_id).is_err(), "inode leaked");
    }

    #[cfg(windows)]
    #[test]
    fn concurrent_write_and_set_attr_kill_priv() {
        use fuse::protocol::FATTR_MODE;
        use fuse::protocol::fuse_setattr_in;
        use zerocopy::FromZeros;

        let root = tempfile::tempdir().unwrap();
        let mut options = lxutil::LxVolumeOptions::new();
        options.metadata(true);
        let fs = VirtioFs::new(root.path(), Some(&options)).unwrap();
        let root_inode = fs.get_inode(FUSE_ROOT_ID).unwrap();
        let (inode, _, lx_file) = root_inode
            .create("suid".as_ref(), lx::O_RDWR, 0o644, 0, 0)
            .unwrap();
        let inode = Arc::new(inode);
        let file = crate::file::VirtioFsFile::new(lx_file, Arc::clone(&inode), lx::O_RDWR as u32);
        let file2 = Arc::clone(&inode).open(lx::O_RDWR).unwrap();

        let mode_attr = |mode: u32| {
            let mut arg = fuse_setattr_in::new_zeroed();
            arg.valid = FATTR_MODE;
            arg.mode = mode;
            arg
        };

        // write clearing S_ISUID must not clobber a concurrent node-based chmod.
        for _ in 0..100 {
            file.set_attr(&mode_attr(lx::S_IFREG | 0o4755), 0).unwrap();
            let barrier = std::sync::Barrier::new(2);
            std::thread::scope(|s| {
                s.spawn(|| {
                    barrier.wait();
                    file.write(b"x", 0, 1000).unwrap();
                });
                s.spawn(|| {
                    barrier.wait();
                    inode.set_attr(&mode_attr(lx::S_IFREG | 0o640), 0).unwrap();
                });
            });
            let mode = file.get_attr().unwrap().mode & 0o7777;
            assert_eq!(mode, 0o640);
        }

        // write clearing S_ISUID must not clobber a concurrent handle-based chmod
        // on the same handle or a separate open handle of the same inode.
        for other in [&file, &file2] {
            for _ in 0..100 {
                file.set_attr(&mode_attr(lx::S_IFREG | 0o4755), 0).unwrap();
                let barrier = std::sync::Barrier::new(2);
                std::thread::scope(|s| {
                    s.spawn(|| {
                        barrier.wait();
                        file.write(b"x", 0, 1000).unwrap();
                    });
                    s.spawn(|| {
                        barrier.wait();
                        other.set_attr(&mode_attr(lx::S_IFREG | 0o640), 0).unwrap();
                    });
                });
                let mode = file.get_attr().unwrap().mode & 0o7777;
                assert_eq!(mode, 0o640);
            }
        }

        // Concurrent non-root writes must not complete while S_ISUID is still set.
        for _ in 0..100 {
            file.set_attr(&mode_attr(lx::S_IFREG | 0o4755), 0).unwrap();
            let barrier = std::sync::Barrier::new(2);
            let (m1, m2) = std::thread::scope(|s| {
                let t1 = s.spawn(|| {
                    barrier.wait();
                    file.write(b"a", 0, 1000).unwrap();
                    file.get_attr().unwrap().mode & 0o7777
                });
                let t2 = s.spawn(|| {
                    barrier.wait();
                    file.write(b"b", 1, 1000).unwrap();
                    file.get_attr().unwrap().mode & 0o7777
                });
                (t1.join().unwrap(), t2.join().unwrap())
            });
            assert_eq!(m1 & lx::S_ISUID, 0);
            assert_eq!(m2 & lx::S_ISUID, 0);
        }
    }
}
