// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#![expect(missing_docs)]
#![cfg(any(windows, target_os = "linux"))]
// UNSAFETY: Calling Win32 section APIs and constructing owned handles.
#![cfg_attr(windows, expect(unsafe_code))]

mod aggregate;
mod file;
mod inode;
#[cfg(test)]
mod integration_tests;
mod microvm;
pub use microvm::profile;
pub mod resolver;
#[cfg(windows)]
mod section;
#[cfg(test)]
mod test_helpers;
mod util;
pub mod virtio;
mod virtio_util;

#[cfg(windows)]
pub use section::SectionFs;

use aggregate::AggregateState;
use aggregate::SYNTHETIC_ROOT_FH;
use file::VirtioFsFile;
use fuse::protocol::*;
use fuse::*;
use inode::DedupKey;
use inode::VirtioFsInode;
use inode::VirtioFsVolume;
pub use lxutil::LxVolumeOptions;
use microvm::file::DirectorySnapshotBudget;
use microvm::profile::MicroVmVirtioFsProfile;
use parking_lot::RwLock;
use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::path::Path;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

// FUSE likes to spam getattr a lot, so having a small timeout on the attributes avoids excessive
// calls. It also means that a lookup/stat sequence can use the attributes returned by lookup
// rather than having to call getattr.
const ATTRIBUTE_TIMEOUT: Duration = Duration::from_millis(1);

// Entry timeout must be zero, because on rename existing entries for the child being renamed do
// not get updated and would stop working. Having a zero timeout forces a new lookup which will
// update the path.
const ENTRY_TIMEOUT: Duration = Duration::from_secs(0);

const MAX_GUEST_BUFFER_SIZE: usize = 1024 * 1024;

/// Linux's `RENAME_EXCHANGE` flag for `renameat2`, which swaps two names.
const RENAME_EXCHANGE: u32 = 2;

#[derive(Clone, Copy, Default, Eq, PartialEq)]
struct FuseNegotiation {
    initialized: bool,
    major: u32,
    minor: u32,
    capable: u32,
    capable2: u32,
    want: u32,
    want2: u32,
    max_readahead: u32,
    max_write: u32,
    max_background: u16,
    congestion_threshold: u16,
    time_gran: u32,
}

/// Shared mutable state behind a [`VirtioFs`] handle.
struct VirtioFsInner {
    inodes: RwLock<InodeMap>,
    files: RwLock<HandleMap<Arc<VirtioFsFile>>>,
    /// The budget of the microVM directory snapshots of the handles in
    /// `files`, which a restore replaces with them.
    directory_snapshot_budget: RwLock<Arc<DirectorySnapshotBudget>>,
    mode: VirtioFsMode,
    microvm_profile: Option<MicroVmVirtioFsProfile>,
    /// Set when the microVM profile performs requests as their callers.
    caller_identity: Option<microvm::owner::CallerIdentity>,
    negotiation: RwLock<FuseNegotiation>,
}

/// Distinguishes a single-share device from a multi-share aggregate.
///
/// The read-only setting lives on each volume's inodes, not here, so aggregate
/// children can differ (see [`AggregateState`]).
enum VirtioFsMode {
    /// Single share: node 1 is a real inode at the volume root.
    Direct,
    /// Multi-share: node 1 is a synthetic directory whose children are
    /// independent host folders.
    Aggregate(AggregateState),
}

impl VirtioFsInner {
    /// The aggregate state, or `None` for a direct (single-share) device.
    fn aggregate(&self) -> Option<&AggregateState> {
        match &self.mode {
            VirtioFsMode::Aggregate(state) => Some(state),
            VirtioFsMode::Direct => None,
        }
    }
}

/// An error constructing or configuring a virtio-fs filesystem.
#[derive(Debug, thiserror::Error)]
pub enum CreateError {
    /// The host filesystem volume could not be initialized.
    #[error(transparent)]
    Volume(#[from] lxutil::VolumeError),
    /// Filesystem metadata or aggregate configuration was invalid or inaccessible.
    #[error(transparent)]
    Filesystem(#[from] lx::Error),
}

fn build_volume(
    root_path: impl AsRef<Path>,
    mount_options: Option<&LxVolumeOptions>,
) -> Result<(lxutil::LxVolume, bool), lxutil::VolumeError> {
    let readonly = mount_options.is_some_and(|options| options.is_readonly());
    let options = mount_options.cloned().unwrap_or_default();
    let volume = options.new_volume(root_path)?;
    Ok((volume, readonly))
}

/// Implementation of the virtio-fs file system.
///
/// Symlinks are exposed without host-side traversal.
/// Symbolic links are resolved by the guest, in both direct and aggregate mode.
#[derive(Clone)]
pub struct VirtioFs {
    inner: Arc<VirtioFsInner>,
}

impl Fuse for VirtioFs {
    fn init(&self, info: &mut SessionInfo) {
        microvm::fs::configure_session(self, info);

        // Indicate we support both readdir and readdirplus.
        if info.capable() & FUSE_DO_READDIRPLUS != 0 {
            info.want |= FUSE_DO_READDIRPLUS;
        }

        // Using "auto" lets FUSE pick whether to use readdir or readdirplus, which can be
        // beneficial since readdirplus needs to query every file and is therefore more expensive.
        if info.capable() & FUSE_READDIRPLUS_AUTO != 0 {
            info.want |= FUSE_READDIRPLUS_AUTO;
        }

        // Allow shared mmap on files opened with FOPEN_DIRECT_IO. This is
        // relevant for virtiofs where direct-I/O is used to avoid page-cache
        // coherency issues with the host, but applications still need mmap.
        if info.capable2() & FUSE_DIRECT_IO_ALLOW_MMAP_FLAG2 != 0 {
            info.want2 |= FUSE_DIRECT_IO_ALLOW_MMAP_FLAG2;
        }

        // The session owns the wire handshake. Keep the complete negotiated
        // contract here so device-private state can validate it before a
        // restore ever starts guest execution.
        *self.inner.negotiation.write() = FuseNegotiation {
            initialized: true,
            major: info.major(),
            minor: info.minor(),
            capable: info.capable(),
            capable2: info.capable2(),
            want: info.want,
            want2: info.want2,
            max_readahead: info.max_readahead,
            max_write: info.max_write,
            max_background: info.max_background,
            congestion_threshold: info.congestion_threshold,
            time_gran: info.time_gran,
        };
    }

    fn get_attr(&self, request: &Request, flags: u32, fh: u64) -> lx::Result<fuse_attr_out> {
        let node_id = request.node_id();
        // If a file handle is specified, get the attributes from the open file. This is faster on
        // Windows and works if the file was deleted. The synthetic root's directory handle has no
        // backing file, so fall through to the node-based branch for it.
        let attr = if flags & FUSE_GETATTR_FH != 0 && !self.is_synthetic_root_handle(node_id, fh) {
            let file = self.get_file(node_id, fh)?;
            file.get_attr()?
        } else if self.is_synthetic_root(node_id) {
            self.synthetic_root_attr()
        } else {
            let inode = self.get_inode(node_id)?;
            inode.get_attr()?
        };

        Ok(fuse_attr_out::new(self.attribute_timeout(), attr))
    }

    fn get_statx(
        &self,
        request: &Request,
        fh: u64,
        getattr_flags: u32,
        flags: StatxFlags,
        mask: lx::StatExMask,
    ) -> lx::Result<fuse_statx_out> {
        let node_id = request.node_id();
        // If a file handle is specified, get the attributes from the open file. This is faster on
        // Windows and works if the file was deleted. The synthetic root's directory handle has no
        // backing file, so fall through to the node-based branch for it.
        let statx = if getattr_flags & FUSE_GETATTR_FH != 0
            && !self.is_synthetic_root_handle(node_id, fh)
        {
            let file = self.get_file(node_id, fh)?;
            file.get_statx()?
        } else if self.is_synthetic_root(node_id) {
            self.synthetic_root_statx(mask)
        } else {
            let inode = self.get_inode(node_id)?;
            inode.get_statx()?
        };

        Ok(fuse_statx_out::new(self.attribute_timeout(), flags, statx))
    }

    fn set_attr(&self, request: &Request, arg: &fuse_setattr_in) -> lx::Result<fuse_attr_out> {
        let node_id = request.node_id();

        if self.is_synthetic_root(node_id) {
            return Err(lx::Error::EROFS);
        }

        // If a file handle is specified, set the attributes on the open file. This is faster on
        // Windows and works if the file was deleted.
        let attr = if arg.valid & FATTR_FH != 0 {
            let file = self.get_file(node_id, arg.fh)?;
            // Block truncation and other modifications on readonly filesystems
            if arg.valid & !(FATTR_FH | FATTR_LOCKOWNER) != 0 {
                self.check_writable(file.inode())?;
            }
            file.set_attr(arg, request.uid())?;
            file.get_attr()?
        } else {
            let inode = self.get_inode(node_id)?;
            // Block truncation and other modifications on readonly filesystems
            if arg.valid & !(FATTR_FH | FATTR_LOCKOWNER) != 0 {
                self.check_writable(&inode)?;
            }
            inode.set_attr(arg, request.uid())?
        };

        Ok(fuse_attr_out::new(self.attribute_timeout(), attr))
    }

    fn lookup(&self, request: &Request, name: &lx::LxStr) -> lx::Result<fuse_entry_out> {
        if self.is_synthetic_root(request.node_id()) {
            return self.lookup_synthetic_root(name);
        }
        let inode = self.get_inode(request.node_id())?;
        self.lookup_helper(&inode, name)
    }

    fn forget(&self, node_id: u64, lookup_count: u64) {
        if node_id == FUSE_ROOT_ID {
            return;
        }
        // This must be done under lock so an inode can't be resurrected between the lookup count
        // reaching zero and removing it from the list.
        self.inner.inodes.write().forget(node_id, lookup_count);
    }

    fn open(&self, request: &Request, flags: u32) -> lx::Result<fuse_open_out> {
        let options = util::open_flags(flags)?;
        let inode = self.get_inode(request.node_id())?;
        self.check_open_readonly(&inode, options)?;
        self.preflight_file_insert()?;
        let reservation = self.reserve_file()?;
        let file = inode.open(options)?;
        let fh = reservation.insert(file)?;

        // TODO: Optionally allow caching.
        Ok(fuse_open_out::new(fh, self.open_flags()))
    }

    fn create(
        &self,
        request: &Request,
        name: &lx::LxStr,
        arg: &fuse_create_in,
    ) -> lx::Result<CreateOut> {
        let options = util::create_flags(arg.flags)?;
        if self.is_synthetic_root(request.node_id()) {
            return Err(lx::Error::EROFS);
        }
        let inode = self.get_inode(request.node_id())?;
        self.check_writable(&inode)?;
        let path = inode.child_path(name)?;
        self.check_writable_entry(&inode, &path)?;
        self.preflight_create_inode(&inode, name, &path, options)?;
        self.preflight_file_insert()?;
        let inode_reservation = self.reserve_inode()?;
        let file_reservation = self.reserve_file()?;
        let (new_inode, attr, file) =
            inode.create(name, options, arg.mode, request.uid(), request.gid())?;

        // Insert the newly created inode; this can return an existing inode if it found a match
        // on the inode number (if this is a non-exclusive create), so make sure to associate the
        // file with the returned inode.
        let (new_inode, node_id) = inode_reservation.insert(new_inode)?;
        // As `open` does, record the host options rather than the guest's
        // flags, so that a microVM snapshot saves no guest-only flag.
        let file = VirtioFsFile::new(file, new_inode, options as u32);
        let fh = file_reservation.insert(file)?;
        Ok(CreateOut {
            entry: fuse_entry_out::new(
                node_id,
                self.entry_timeout(),
                self.attribute_timeout(),
                attr,
            ),
            open: fuse_open_out::new(fh, self.open_flags()),
        })
    }

    fn mkdir(
        &self,
        request: &Request,
        name: &lx::LxStr,
        arg: &fuse_mkdir_in,
    ) -> lx::Result<fuse_entry_out> {
        if self.is_synthetic_root(request.node_id()) {
            return Err(lx::Error::EROFS);
        }
        let inode = self.get_inode(request.node_id())?;
        self.check_writable(&inode)?;
        let path = inode.child_path(name)?;
        self.check_writable_entry(&inode, &path)?;
        self.preflight_new_inode_path(&path)?;
        let reservation = self.reserve_inode()?;
        let (new_inode, attr) = inode.mkdir(name, arg.mode, request.uid(), request.gid())?;
        let (_, node_id) = reservation.insert(new_inode)?;
        Ok(fuse_entry_out::new(
            node_id,
            self.entry_timeout(),
            self.attribute_timeout(),
            attr,
        ))
    }

    fn mknod(
        &self,
        request: &Request,
        name: &lx::LxStr,
        arg: &fuse_mknod_in,
    ) -> lx::Result<fuse_entry_out> {
        if self.is_synthetic_root(request.node_id()) {
            return Err(lx::Error::EROFS);
        }
        let inode = self.get_inode(request.node_id())?;
        self.check_writable(&inode)?;
        let path = inode.child_path(name)?;
        self.check_writable_entry(&inode, &path)?;
        microvm::fs::validate_mknod_type(self, arg.mode)?;
        self.preflight_new_inode_path(&path)?;
        let reservation = self.reserve_inode()?;
        let (new_inode, attr) =
            inode.mknod(name, arg.mode, request.uid(), request.gid(), arg.rdev)?;

        let (_, node_id) = reservation.insert(new_inode)?;
        Ok(fuse_entry_out::new(
            node_id,
            self.entry_timeout(),
            self.attribute_timeout(),
            attr,
        ))
    }

    fn symlink(
        &self,
        request: &Request,
        name: &lx::LxStr,
        target: &lx::LxStr,
    ) -> lx::Result<fuse_entry_out> {
        if self.is_synthetic_root(request.node_id()) {
            return Err(lx::Error::EROFS);
        }
        let inode = self.get_inode(request.node_id())?;
        self.check_writable(&inode)?;
        microvm::fs::validate_symlink_target(self, target)?;
        let path = inode.child_path(name)?;
        self.check_writable_entry(&inode, &path)?;
        self.preflight_new_inode_path(&path)?;
        let reservation = self.reserve_inode()?;
        let (new_inode, attr) = inode.symlink(name, target, request.uid(), request.gid())?;

        let (_, node_id) = reservation.insert(new_inode)?;
        Ok(fuse_entry_out::new(
            node_id,
            self.entry_timeout(),
            self.attribute_timeout(),
            attr,
        ))
    }

    fn link(&self, request: &Request, name: &lx::LxStr, target: u64) -> lx::Result<fuse_entry_out> {
        if self.is_synthetic_root(request.node_id()) {
            return Err(lx::Error::EROFS);
        }
        let inode = self.get_inode(request.node_id())?;
        // The reply hands the guest a lookup reference to the target node.
        // Take it now, while the inode map holds the node, so that a FORGET
        // on another queue cannot remove the node before the reply returns
        // it. A link that fails releases the reference.
        let target_reference = self.reference_inode(target)?;
        let target_inode = target_reference.inode();
        // Like Linux's linkat, which reports a read-only destination before a
        // link across filesystems, check where the link would go first.
        self.check_writable(&inode)?;
        let alias = inode.child_path(name)?;
        self.check_writable_entry(&inode, &alias)?;
        // A link cannot cross aggregated volume boundaries.
        if inode.volume_id() != target_inode.volume_id() {
            return Err(lx::Error::EXDEV);
        }
        // A new link to an object that the guest may not modify would make it
        // writable through the link, so refuse it as if the object were on
        // another filesystem.
        if target_inode.readonly() {
            return Err(lx::Error::EXDEV);
        }
        self.preflight_alias_add(target_inode, &alias)?;
        let attr = inode.link(name, target_inode)?;
        target_inode.add_alias(alias);
        // The kernel will send a forget for the reply's reference later.
        target_reference.keep();

        // Use the target inode as the reply, with refreshed attributes.
        Ok(fuse_entry_out::new(
            target,
            self.entry_timeout(),
            self.attribute_timeout(),
            attr,
        ))
    }

    fn read_link(&self, request: &Request) -> lx::Result<lx::LxString> {
        let inode = self.get_inode(request.node_id())?;
        inode.read_link()
    }

    fn read(&self, request: &Request, arg: &fuse_read_in) -> lx::Result<Vec<u8>> {
        let file = self.get_file(request.node_id(), arg.fh)?;
        let mut buffer = guest_buffer(arg.size)?;
        let size = file.read(&mut buffer, arg.offset)?;
        buffer.truncate(size);
        Ok(buffer)
    }

    fn write(&self, request: &Request, arg: &fuse_write_in, data: &[u8]) -> lx::Result<usize> {
        if data.len() > MAX_GUEST_BUFFER_SIZE {
            return Err(lx::Error::E2BIG);
        }
        let file = self.get_file(request.node_id(), arg.fh)?;
        // Like Linux's write(2), refuse a handle that the guest did not open
        // for writing, before refusing a file that it may not write.
        if !matches!(
            file.open_flags() as i32 & lx::O_ACCESS_MASK,
            lx::O_WRONLY | lx::O_RDWR
        ) {
            return Err(lx::Error::EBADF);
        }
        self.check_writable(file.inode())?;
        file.write(data, arg.offset, request.uid())
    }

    fn release(&self, _request: &Request, arg: &fuse_release_in) -> lx::Result<()> {
        // Unlike other requests through a handle, this accepts one whose node
        // the guest has forgotten (see `get_file`).
        self.remove_file(arg.fh);
        Ok(())
    }

    fn open_dir(&self, request: &Request, flags: u32) -> lx::Result<fuse_open_out> {
        if self.is_synthetic_root(request.node_id()) {
            util::open_flags(flags)?;
            // The synthetic root has no backing handle; hand out a sentinel that
            // read_dir/read_dir_plus/fsync_dir/release_dir recognize.
            return Ok(fuse_open_out::new(SYNTHETIC_ROOT_FH, 0));
        }
        // There is no special handling for directories, so just call open.
        self.open(request, flags)
    }

    fn read_dir(&self, request: &Request, arg: &fuse_read_in) -> lx::Result<Vec<u8>> {
        if self.is_synthetic_root_handle(request.node_id(), arg.fh) {
            return self.read_synthetic_root_dir(arg.offset, arg.size, false);
        }
        let file = self.get_file(request.node_id(), arg.fh)?;
        file.read_dir(self, arg.offset, arg.size, false)
    }

    fn read_dir_plus(&self, request: &Request, arg: &fuse_read_in) -> lx::Result<Vec<u8>> {
        if self.is_synthetic_root_handle(request.node_id(), arg.fh) {
            return self.read_synthetic_root_dir(arg.offset, arg.size, true);
        }
        let file = self.get_file(request.node_id(), arg.fh)?;
        file.read_dir(self, arg.offset, arg.size, true)
    }

    fn release_dir(&self, request: &Request, arg: &fuse_release_in) -> lx::Result<()> {
        if self.is_synthetic_root_handle(request.node_id(), arg.fh) {
            return Ok(());
        }
        self.release(request, arg)
    }

    fn unlink(&self, request: &Request, name: &lx::LxStr) -> lx::Result<()> {
        self.unlink_helper(request, name, 0)
    }

    fn rmdir(&self, request: &Request, name: &lx::LxStr) -> lx::Result<()> {
        self.unlink_helper(request, name, lx::AT_REMOVEDIR)
    }

    fn rename(
        &self,
        request: &Request,
        name: &lx::LxStr,
        new_dir: u64,
        new_name: &lx::LxStr,
        flags: u32,
    ) -> lx::Result<()> {
        if self.is_synthetic_root(request.node_id()) || self.is_synthetic_root(new_dir) {
            return Err(lx::Error::EROFS);
        }
        let inode = self.get_inode(request.node_id())?;
        let new_inode = self.get_inode(new_dir)?;
        // A rename cannot cross aggregated volume boundaries.
        if inode.volume_id() != new_inode.volume_id() {
            return Err(lx::Error::EXDEV);
        }
        self.check_writable(&inode)?;
        self.check_writable(&new_inode)?;
        let old_path = inode.child_path(name)?;
        let new_path = new_inode.child_path(new_name)?;
        // A rename moves everything below its source to its destination, or
        // for an exchange swaps everything below both, so the guest must be
        // able to modify the paths below them too. Otherwise a directory that
        // holds a denied path would move the hidden entries where the guest
        // can reach them, or the guest's entries into the denied path.
        self.check_writable_subtree(&inode, &old_path)?;
        self.check_writable_subtree(&new_inode, &new_path)?;
        microvm::fs::validate_rename_flags(self, flags)?;
        // Renaming a name onto itself changes nothing on the host, which still
        // fails it as it fails any other rename, such as with ENOENT for a
        // missing name. Every node keeps its names: the bookkeeping of a move
        // below would drop those at and below the name, since it first drops
        // the destination's.
        if old_path == new_path {
            return inode.rename(name, &new_inode, new_name, flags);
        }
        let exchange = flags & RENAME_EXCHANGE != 0;
        self.preflight_rename_aliases(inode.volume_id(), &old_path, &new_path, exchange)?;
        inode.rename(name, &new_inode, new_name, flags)?;
        // A POSIX host renames nothing between two hard links of one object,
        // so if the source still reaches the destination's object afterwards,
        // every node keeps its names. Windows moves the name instead: it
        // removes the source link, or changes only the case of a name, whose
        // old spelling may still reach the object.
        if cfg!(unix) && inode.volume.names_one_object(&old_path, &new_path) {
            return Ok(());
        }
        let mut inodes = self.inner.inodes.write();
        if exchange {
            inodes.exchange_alias_prefixes(inode.volume_id(), &old_path, &new_path);
        } else {
            inodes.remove_alias_prefix(inode.volume_id(), &new_path);
            inodes.rename_alias_prefix(inode.volume_id(), &old_path, &new_path);
        }
        Ok(())
    }

    fn statfs(&self, request: &Request) -> lx::Result<fuse_kstatfs> {
        if self.is_synthetic_root(request.node_id()) {
            return Ok(fuse_kstatfs::new(0, 0, 0, 0, 0, 512, 255, 512));
        }
        let inode = self.get_inode(request.node_id())?;
        inode.stat_fs()
    }

    fn fsync(&self, request: &Request, fh: u64, flags: u32) -> lx::Result<()> {
        let file = self.get_file(request.node_id(), fh)?;
        let data_only = flags & FUSE_FSYNC_FDATASYNC != 0;
        file.fsync(data_only)
    }

    fn fsync_dir(&self, request: &Request, fh: u64, flags: u32) -> lx::Result<()> {
        // The synthetic root keeps its entries only in memory, so it has
        // nothing to write back.
        if self.is_synthetic_root_handle(request.node_id(), fh) {
            return Ok(());
        }
        let file = self.get_file(request.node_id(), fh)?;
        let data_only = flags & FUSE_FSYNC_FDATASYNC != 0;
        file.fsync_dir(data_only)
    }

    fn get_xattr(&self, request: &Request, name: &lx::LxStr, size: u32) -> lx::Result<Vec<u8>> {
        if self.is_synthetic_root(request.node_id()) {
            return Err(lx::Error::ENODATA);
        }
        let inode = self.get_inode(request.node_id())?;
        let mut value = guest_buffer(size)?;
        let size = inode.get_xattr(name, Some(&mut value))?;
        value.truncate(size);
        Ok(value)
    }

    fn get_xattr_size(&self, request: &Request, name: &lx::LxStr) -> lx::Result<u32> {
        if self.is_synthetic_root(request.node_id()) {
            return Err(lx::Error::ENODATA);
        }
        let inode = self.get_inode(request.node_id())?;
        let size = inode.get_xattr(name, None)?;
        let size = size.try_into().map_err(|_| lx::Error::E2BIG)?;
        Ok(size)
    }

    fn set_xattr(
        &self,
        request: &Request,
        name: &lx::LxStr,
        value: &[u8],
        flags: u32,
    ) -> lx::Result<()> {
        if self.is_synthetic_root(request.node_id()) {
            return Err(lx::Error::EROFS);
        }
        if value.len() > MAX_GUEST_BUFFER_SIZE {
            return Err(lx::Error::E2BIG);
        }
        let inode = self.get_inode(request.node_id())?;
        self.check_writable(&inode)?;
        inode.set_xattr(name, value, flags)
    }

    fn list_xattr(&self, request: &Request, size: u32) -> lx::Result<Vec<u8>> {
        if self.is_synthetic_root(request.node_id()) {
            return Ok(Vec::new());
        }
        let inode = self.get_inode(request.node_id())?;
        let mut list = guest_buffer(size)?;
        let size = inode.list_xattr(Some(&mut list))?;
        list.truncate(size);
        Ok(list)
    }

    fn list_xattr_size(&self, request: &Request) -> lx::Result<u32> {
        if self.is_synthetic_root(request.node_id()) {
            return Ok(0);
        }
        let inode = self.get_inode(request.node_id())?;
        let size = inode.list_xattr(None)?;
        let size = size.try_into().map_err(|_| lx::Error::E2BIG)?;
        Ok(size)
    }

    fn remove_xattr(&self, request: &Request, name: &lx::LxStr) -> lx::Result<()> {
        if self.is_synthetic_root(request.node_id()) {
            return Err(lx::Error::EROFS);
        }
        let inode = self.get_inode(request.node_id())?;
        self.check_writable(&inode)?;
        inode.remove_xattr(name)
    }

    fn destroy(&self) {
        // To get the file system ready for re-mount, clean out any open files and leaked inodes.
        self.inner.files.write().clear();
        self.inner.inodes.write().clear();
        *self.inner.negotiation.write() = FuseNegotiation::default();
    }
}

impl VirtioFs {
    /// Check if the inode's volume is readonly and return EROFS if so.
    fn check_writable(&self, inode: &VirtioFsInode) -> lx::Result<()> {
        if inode.readonly() {
            Err(lx::Error::EROFS)
        } else {
            Ok(())
        }
    }

    /// Check that the guest may create, remove, or replace the entry at `path`
    /// in the directory `parent`, which [`Self::check_writable`] accepted, and
    /// return EROFS if not. A writable directory can hold an entry that the
    /// volume's access policy protects, such as a traverse-only directory.
    fn check_writable_entry(&self, parent: &VirtioFsInode, path: &Path) -> lx::Result<()> {
        if parent.volume.path_writable(path) {
            Ok(())
        } else {
            Err(lx::Error::EROFS)
        }
    }

    /// Check that the guest may modify the entry at `path` in the directory
    /// `parent`, which [`Self::check_writable`] accepted, and every path below
    /// it, as a rename of the entry does, and return EROFS if not. A writable
    /// directory can hold a path that the volume's access policy hides.
    fn check_writable_subtree(&self, parent: &VirtioFsInode, path: &Path) -> lx::Result<()> {
        if parent.volume.subtree_writable(path) {
            Ok(())
        } else {
            Err(lx::Error::EROFS)
        }
    }

    /// Check that a create with the open flags `options` may open `object`,
    /// the existing object that the name it creates links to, and return
    /// EROFS if not.
    ///
    /// Without `O_EXCL`, the create opens the object and hands the guest a
    /// handle on the node that the guest holds for the object, if any (see
    /// [`InodeMap::reused`]), so it follows the rule that
    /// [`Self::check_open_readonly`] applies to an open of that node: it may
    /// write or truncate the object only if that node is writable. Only the
    /// access policy of a microVM share makes a node read-only while the
    /// directory and the entry of a create are writable: when the guest knows
    /// another name for the object that is not writable.
    fn check_create_existing(&self, object: &VirtioFsInode, options: i32) -> lx::Result<()> {
        if options & lx::O_EXCL != 0 || !opens_for_writing(options) {
            return Ok(());
        }
        let node = self.inner.inodes.read().reused(object).cloned();
        if node.is_some_and(|node| node.readonly()) {
            return Err(lx::Error::EROFS);
        }
        Ok(())
    }

    /// Check whether the open flags are permitted on a read-only filesystem.
    fn check_open_readonly(&self, inode: &VirtioFsInode, options: i32) -> lx::Result<()> {
        if !inode.readonly() {
            return Ok(());
        }

        // This section exists to superceed error codes when various combination of flags
        // are passed to the open() call. This helps maintain POSIX compatibility
        // If O_CREAT | O_EXCL && file_exists => EEXIST
        // If O_CREAT && file_exists => fallthrough to check other checks
        // If O_CREAT && !file_exists => EROFS
        // Other errors that occur while checking file_exists should bubble up
        if options & lx::O_CREAT != 0 {
            match inode.get_attr() {
                Ok(_) if options & lx::O_EXCL != 0 => {
                    return Err(lx::Error::EEXIST);
                }
                Ok(_) => {}
                Err(e) if e == lx::Error::ENOENT => return Err(lx::Error::EROFS),
                Err(e) => return Err(e),
            }
        } else {
            inode.get_attr()?;
        }

        if opens_for_writing(options) {
            return Err(lx::Error::EROFS);
        }

        Ok(())
    }

    /// Create a new virtio-fs for the specified root path.
    pub fn new(
        root_path: impl AsRef<Path>,
        mount_options: Option<&LxVolumeOptions>,
    ) -> Result<Self, CreateError> {
        let (volume, readonly) = build_volume(root_path, mount_options)?;
        let mut inodes = InodeMap::new(false);
        let volume = Arc::new(VirtioFsVolume::new(volume, 0, readonly)?);
        let (root_inode, _) = VirtioFsInode::new(volume, PathBuf::new())?;
        if inodes.insert(root_inode)?.1 != FUSE_ROOT_ID {
            return Err(lx::Error::EINVAL.into());
        }
        Ok(Self {
            inner: Arc::new(VirtioFsInner {
                inodes: RwLock::new(inodes),
                files: RwLock::new(HandleMap::new()),
                directory_snapshot_budget: Default::default(),
                mode: VirtioFsMode::Direct,
                microvm_profile: None,
                caller_identity: None,
                negotiation: RwLock::new(FuseNegotiation::default()),
            }),
        })
    }

    /// Create a new, empty aggregate virtio-fs.
    ///
    /// Node 1 is a synthetic, read-only directory; use [`Self::add_child`] to
    /// expose host folders as named children, each with its own read-only
    /// setting. Children share one superblock, with inode numbers namespaced
    /// per volume to avoid cross-volume `st_ino` collisions.
    pub fn new_aggregate() -> Self {
        Self {
            inner: Arc::new(VirtioFsInner {
                // `true` enables aggregate mode: node 1 is synthetic (see `InodeMap`).
                inodes: RwLock::new(InodeMap::new(true)),
                files: RwLock::new(HandleMap::new()),
                directory_snapshot_budget: Default::default(),
                mode: VirtioFsMode::Aggregate(AggregateState::new()),
                microvm_profile: None,
                caller_identity: None,
                negotiation: RwLock::new(FuseNegotiation::default()),
            }),
        }
    }

    fn lookup_helper(&self, inode: &VirtioFsInode, name: &lx::LxStr) -> lx::Result<fuse_entry_out> {
        let (new_inode, attr) = inode.lookup_child(name)?;
        self.insert_lookup(new_inode, attr)
    }

    /// Inserts `new_inode`, which a lookup found with the attributes `attr`,
    /// taking the lookup reference that its entry hands to the guest, and
    /// returns the entry.
    fn insert_lookup(
        &self,
        new_inode: VirtioFsInode,
        attr: fuse_attr,
    ) -> lx::Result<fuse_entry_out> {
        self.preflight_inode_insert(&new_inode)?;
        let (_, new_inode_nr) = self.insert_inode(new_inode)?;
        Ok(fuse_entry_out::new(
            new_inode_nr,
            self.entry_timeout(),
            self.attribute_timeout(),
            attr,
        ))
    }

    fn attribute_timeout(&self) -> Duration {
        microvm::fs::attribute_timeout(self)
    }

    fn entry_timeout(&self) -> Duration {
        microvm::fs::entry_timeout(self)
    }

    fn open_flags(&self) -> u32 {
        microvm::fs::open_flags(self)
    }

    /// Removes a file or directory.
    fn unlink_helper(&self, request: &Request, name: &lx::LxStr, flags: i32) -> lx::Result<()> {
        if self.is_synthetic_root(request.node_id()) {
            return Err(lx::Error::EROFS);
        }
        let inode = self.get_inode(request.node_id())?;
        self.check_writable(&inode)?;
        let path = inode.child_path(name)?;
        self.check_writable_entry(&inode, &path)?;
        inode.unlink(name, flags)?;
        self.inner
            .inodes
            .write()
            .remove_alias_prefix(inode.volume_id(), &path);
        Ok(())
    }

    /// Retrieve the inode with the specified node ID.
    fn get_inode(&self, node_id: u64) -> lx::Result<Arc<VirtioFsInode>> {
        let inode = self.inner.inodes.read().get(node_id).ok_or_else(|| {
            tracelimit::warn_ratelimited!(node_id, "request for unknown inode");
            lx::Error::EINVAL
        })?;
        inode.validate_confined_object()?;
        Ok(inode)
    }

    /// Inserts `inode`, and returns the inode that the map holds for its host
    /// object, with that inode's node ID.
    ///
    /// An inode already in the map is a candidate for the object only if it
    /// belongs to the volume of `inode` (see [`DedupKey`]). On a volume with
    /// stable file IDs, the host device and inode numbers of `inode` identify
    /// a candidate within that volume; the pair is not a key across volumes,
    /// so a host object that two children of an aggregate reach gets a node
    /// in each. On a volume without stable file IDs, the path of `inode`
    /// identifies a candidate instead. A candidate of the same file type takes
    /// the new name and one more lookup, and is returned, not the passed in
    /// one; one of another file type held an object that the host has since
    /// replaced, so `inode` gets a node of its own.
    fn insert_inode(&self, inode: VirtioFsInode) -> lx::Result<(Arc<VirtioFsInode>, u64)> {
        let mut inodes = self.inner.inodes.write();
        microvm::fs::insert_inode(self, &mut inodes, inode)
    }

    /// Reserve an inode ID before performing an operation that creates a host object.
    fn reserve_inode(&self) -> lx::Result<InodeReservation<'_>> {
        let reservation = self
            .inner
            .inodes
            .write()
            .reserve()
            .ok_or(lx::Error::ENOSPC)?;
        Ok(InodeReservation {
            inodes: &self.inner.inodes,
            reservation,
            committed: false,
            microvm: self.is_microvm(),
        })
    }

    /// Takes a lookup reference to the node `node_id` for a reply that
    /// returns the node to the guest, as [`Self::insert_inode`] takes one when
    /// a lookup finds a node that the inode map holds.
    ///
    /// A FORGET removes a node under the inode map's lock once the guest holds
    /// no reference to it, so this takes the reference under that lock too:
    /// either the FORGET removed the node first, and this fails with `EINVAL`,
    /// as a request about any unknown node does, or the node stays in the map
    /// until the guest forgets this reference as well. Dropping the reference
    /// releases it, as a FORGET of it would, unless the request keeps it for
    /// its reply (see [`LookupReference::keep`]). Like a lookup's, the
    /// reference adds nothing to a count that stopped at `u64::MAX` (see
    /// [`VirtioFsInode::inc_lookup`]), so dropping it then releases nothing.
    fn reference_inode(&self, node_id: u64) -> lx::Result<LookupReference<'_>> {
        let reference = {
            let inodes = self.inner.inodes.read();
            let inode = inodes.get(node_id).ok_or_else(|| {
                tracelimit::warn_ratelimited!(node_id, "request for unknown inode");
                lx::Error::EINVAL
            })?;
            // A FORGET takes the write lock, so the read lock keeps it out
            // while the count, which changes atomically, goes up.
            let release = inode.inc_lookup();
            LookupReference {
                inodes: &self.inner.inodes,
                node_id,
                inode,
                release,
            }
        };
        reference.inode.validate_confined_object()?;
        Ok(reference)
    }

    /// Retrieves the open file `fh` of a request about the node `node_id`.
    ///
    /// The handle must have been opened on that node, and the guest must still
    /// hold the node. The inode table keeps the paths and aliases of the nodes
    /// that it holds current through renames and removals, and they decide
    /// what a request through one of a node's handles may do, such as whether
    /// it may write (see [`Self::check_writable`]) and where `READDIRPLUS`
    /// looks up the entries that it lists. The names of a forgotten node,
    /// which leaves the table, go stale, and another node's names are not the
    /// handle's. Unlike [`Self::get_inode`], this does not revalidate the
    /// node's paths, since the handle reaches its file without them, even once
    /// the file is unlinked. `RELEASE` does not call this: closing a handle
    /// uses neither the node nor its names, and refusing it would leak the
    /// handle.
    fn get_file(&self, node_id: u64, fh: u64) -> lx::Result<Arc<VirtioFsFile>> {
        let file = self.inner.files.read().get(fh).cloned().ok_or_else(|| {
            tracelimit::warn_ratelimited!(fh, "Request for unknown file");
            lx::Error::EBADF
        })?;
        let inode = self.inner.inodes.read().get(node_id).ok_or_else(|| {
            tracelimit::warn_ratelimited!(node_id, fh, "request for a file of an unknown inode");
            lx::Error::EINVAL
        })?;
        if !Arc::ptr_eq(&inode, &file.inode) {
            tracelimit::warn_ratelimited!(node_id, fh, "request for a file of another inode");
            return Err(lx::Error::EBADF);
        }
        Ok(file)
    }

    /// Reserve a file handle before opening or creating a host file.
    fn reserve_file(&self) -> lx::Result<FileReservation<'_>> {
        let reservation = self
            .inner
            .files
            .write()
            .reserve()
            .ok_or(lx::Error::ENOSPC)?;
        Ok(FileReservation {
            files: &self.inner.files,
            reservation,
            committed: false,
            max_handles: microvm::fs::max_handles(self),
        })
    }

    /// Inserts a file object outside a FUSE request, as tests do.
    #[cfg(test)]
    fn insert_file(&self, file: VirtioFsFile) -> lx::Result<u64> {
        self.reserve_file()?.insert(file)
    }

    /// Remove the file with the specified node ID.
    fn remove_file(&self, fh: u64) {
        self.inner.files.write().remove(fh);
    }
}

struct InodeReservation<'a> {
    inodes: &'a RwLock<InodeMap>,
    reservation: HandleReservation,
    committed: bool,
    /// Whether the microVM profile's inode and alias limits apply.
    microvm: bool,
}

impl InodeReservation<'_> {
    fn insert(mut self, inode: VirtioFsInode) -> lx::Result<(Arc<VirtioFsInode>, u64)> {
        let mut inodes = self.inodes.write();
        if self.microvm {
            inodes.preflight_microvm_reserved_insert(&inode)?;
        }
        let result = inodes.insert_reserved(&self.reservation, inode)?;
        self.committed = true;
        Ok(result)
    }
}

impl Drop for InodeReservation<'_> {
    fn drop(&mut self) {
        if !self.committed {
            self.inodes.write().release_reservation(&self.reservation);
        }
    }
}

/// A lookup reference to a node that a request takes for a reply that
/// returns the node to the guest (see [`VirtioFs::reference_inode`]).
struct LookupReference<'a> {
    inodes: &'a RwLock<InodeMap>,
    node_id: u64,
    inode: Arc<VirtioFsInode>,
    /// Whether dropping the reference releases it: taking it added to the
    /// node's lookup count, which stops at `u64::MAX`, and the request has
    /// not kept it.
    release: bool,
}

impl LookupReference<'_> {
    /// Returns the node's inode.
    fn inode(&self) -> &Arc<VirtioFsInode> {
        &self.inode
    }

    /// Keeps the reference for the reply, which hands it to the guest.
    fn keep(mut self) {
        self.release = false;
    }
}

impl Drop for LookupReference<'_> {
    fn drop(&mut self) {
        if !self.release {
            return;
        }
        let mut inodes = self.inodes.write();
        // Since the reference was taken, a FUSE_DESTROY may have emptied the
        // map, or a FORGET of more references than the guest held may have
        // removed the node.
        if inodes
            .get(self.node_id)
            .is_some_and(|inode| Arc::ptr_eq(&inode, &self.inode))
        {
            inodes.forget(self.node_id, 1);
        }
    }
}

struct FileReservation<'a> {
    files: &'a RwLock<HandleMap<Arc<VirtioFsFile>>>,
    reservation: HandleReservation,
    committed: bool,
    /// The most file handles that the map may hold, if bounded.
    max_handles: Option<usize>,
}

impl FileReservation<'_> {
    fn insert(mut self, file: VirtioFsFile) -> lx::Result<u64> {
        let mut files = self.files.write();
        if self
            .max_handles
            .is_some_and(|max_handles| files.values.len() >= max_handles)
        {
            return Err(lx::Error::ENOSPC);
        }
        files
            .insert_reserved(&self.reservation, Arc::new(file))
            .map_err(|_| lx::Error::ENOSPC)?;
        self.committed = true;
        Ok(self.reservation.handle)
    }
}

impl Drop for FileReservation<'_> {
    fn drop(&mut self) {
        if !self.committed {
            self.files.write().release_reservation(&self.reservation);
        }
    }
}

/// An ID reserved from a [`HandleMap`] in a particular allocation generation.
struct HandleReservation {
    handle: u64,
    generation: Arc<()>,
}

/// Returns whether an open with the flags `options` can change the file that
/// it opens: it opens the file for writing, or truncates it.
fn opens_for_writing(options: i32) -> bool {
    matches!(options & lx::O_ACCESS_MASK, lx::O_WRONLY | lx::O_RDWR) || options & lx::O_TRUNC != 0
}

fn guest_buffer(size: u32) -> lx::Result<Vec<u8>> {
    let size = size as usize;
    if size > MAX_GUEST_BUFFER_SIZE {
        return Err(lx::Error::E2BIG);
    }
    let mut buffer = Vec::new();
    buffer
        .try_reserve_exact(size)
        .map_err(|_| lx::Error::ENOMEM)?;
    buffer.resize(size, 0);
    Ok(buffer)
}

/// A key/value map where the keys are automatically incremented identifiers.
struct HandleMap<T> {
    values: HashMap<u64, T>,
    initial_handle: u64,
    next_handle: u64,
    generation: Arc<()>,
}

impl<T> HandleMap<T> {
    /// Create a new `HandleMap`.
    pub fn new() -> Self {
        Self::starting_at(1)
    }

    /// Create a new `HandleMap` starting with handle value `next_handle`.
    pub fn starting_at(next_handle: u64) -> Self {
        Self {
            values: HashMap::new(),
            initial_handle: next_handle,
            next_handle,
            generation: Arc::new(()),
        }
    }

    /// Inserts an item into the map, and returns the assigned handle.
    pub fn insert(&mut self, value: T) -> Option<u64> {
        if !self.can_insert() {
            return None;
        }
        let handle = self.next_handle;
        self.values.insert(handle, value);
        self.next_handle = handle.checked_add(1).unwrap_or(0);
        Some(handle)
    }

    /// Reserves and returns the next handle.
    pub fn reserve(&mut self) -> Option<HandleReservation> {
        if !self.can_insert() {
            return None;
        }
        let handle = self.next_handle;
        self.next_handle = handle.checked_add(1).unwrap_or(0);
        Some(HandleReservation {
            handle,
            generation: Arc::clone(&self.generation),
        })
    }

    /// Associates a value with a previously reserved handle.
    pub fn insert_reserved(&mut self, reservation: &HandleReservation, value: T) -> Result<(), T> {
        if !self.is_current(reservation) {
            return Err(value);
        }

        match self.values.entry(reservation.handle) {
            Entry::Vacant(entry) => {
                entry.insert(value);
                Ok(())
            }
            Entry::Occupied(_) => Err(value),
        }
    }

    /// Releases a handle reservation, reusing it if no newer handle was allocated.
    pub fn release_reservation(&mut self, reservation: &HandleReservation) {
        if self.is_current(reservation)
            && !self.values.contains_key(&reservation.handle)
            && self.next_handle == reservation.handle.checked_add(1).unwrap_or(0)
        {
            self.next_handle = reservation.handle;
        }
    }

    fn is_current(&self, reservation: &HandleReservation) -> bool {
        Arc::ptr_eq(&self.generation, &reservation.generation)
    }

    /// Whether the map can hand out its next handle.
    ///
    /// A map never hands out `u64::MAX`: it is the synthetic aggregate root's
    /// directory handle ([`SYNTHETIC_ROOT_FH`]), and a map that handed it out
    /// would wrap its next handle to 0, which a microVM restore rejects in a
    /// saved state. A map whose next handle reaches `u64::MAX` is full instead.
    pub fn can_insert(&self) -> bool {
        self.next_handle != 0
            && self.next_handle != u64::MAX
            && !self.values.contains_key(&self.next_handle)
    }

    /// Retrieves a value from the map.
    pub fn get(&self, handle: u64) -> Option<&T> {
        self.values.get(&handle)
    }

    /// Retrieves a value from the map.
    #[cfg_attr(not(windows), expect(dead_code))]
    pub fn get_mut(&mut self, handle: u64) -> Option<&mut T> {
        self.values.get_mut(&handle)
    }

    /// Removes a value from the map.
    pub fn remove(&mut self, handle: u64) -> Option<T> {
        self.values.remove(&handle)
    }

    /// Clears the map and resets the handle values.
    pub fn clear(&mut self) {
        self.values.clear();
        self.next_handle = self.initial_handle;
        self.generation = Arc::new(());
    }
}

/// Assigns node IDs to inodes, and indexes the inodes that insertions may reuse by [`DedupKey`].
///
/// We cannot use the real inode number as the FUSE node ID:
/// - FUSE node ID 1 is reserved for the root, so this would break if a file system used that inode
///   number.
/// - When we want to support multiple volumes in a single file system, node IDs still need to be
///   globally unique, whereas inode numbers are per-volume.
struct InodeMap {
    inodes_by_node_id: HandleMap<Arc<VirtioFsInode>>,
    /// Maps a [`DedupKey`] to the registered inode and its FUSE node id, so
    /// repeated lookups of one host file share a single node id.
    inodes_by_key: HashMap<DedupKey, (Arc<VirtioFsInode>, u64)>,
    /// When true, node 1 is synthetic and not stored in this map, so node IDs
    /// are allocated starting at 2 and `clear` does not preserve a real root.
    aggregate: bool,
}

impl InodeMap {
    /// Create a new `InodeMap`.
    pub fn new(aggregate: bool) -> Self {
        Self {
            inodes_by_node_id: if aggregate {
                HandleMap::starting_at(FUSE_ROOT_ID + 1)
            } else {
                HandleMap::new()
            },
            inodes_by_key: HashMap::new(),
            aggregate,
        }
    }

    /// Get an inode with the specified FUSE node ID.
    pub fn get(&self, node_id: u64) -> Option<Arc<VirtioFsInode>> {
        let inode = self.inodes_by_node_id.get(node_id)?;
        Some(Arc::clone(inode))
    }

    /// Reserve a node ID before creating a host object.
    pub fn reserve(&mut self) -> Option<HandleReservation> {
        self.inodes_by_node_id.reserve()
    }

    /// Release an unused node ID reservation.
    pub fn release_reservation(&mut self, reservation: &HandleReservation) {
        self.inodes_by_node_id.release_reservation(reservation);
    }

    /// Insert an inode into the map, returning its node ID.
    pub fn insert(&mut self, inode: VirtioFsInode) -> lx::Result<(Arc<VirtioFsInode>, u64)> {
        // Reuse an existing node id for the same host file; see `DedupKey`
        // for how each volume type is keyed.
        match Self::dedup_entry(&mut self.inodes_by_key, &inode) {
            Entry::Occupied(entry) => {
                // Inode found; increment its count and return the existing FUSE node ID.
                let new_path = inode.clone_path();
                let (existing, node_id) = entry.get();
                existing.lookup(new_path);
                Ok((Arc::clone(existing), *node_id))
            }
            Entry::Vacant(entry) => {
                // Inode not found, so insert it into both maps.
                let inode = Arc::new(inode);
                let node_id = self
                    .inodes_by_node_id
                    .insert(Arc::clone(&inode))
                    .ok_or(lx::Error::ENOSPC)?;
                entry.insert((Arc::clone(&inode), node_id));
                Ok((inode, node_id))
            }
        }
    }

    /// Insert an inode using a node ID reserved by [`Self::reserve`].
    pub fn insert_reserved(
        &mut self,
        reservation: &HandleReservation,
        inode: VirtioFsInode,
    ) -> lx::Result<(Arc<VirtioFsInode>, u64)> {
        if !self.inodes_by_node_id.is_current(reservation) {
            return Err(lx::Error::ENOSPC);
        }

        match Self::dedup_entry(&mut self.inodes_by_key, &inode) {
            Entry::Occupied(entry) => {
                self.inodes_by_node_id.release_reservation(reservation);
                let new_path = inode.clone_path();
                let (existing, existing_node_id) = entry.get();
                existing.lookup(new_path);
                Ok((Arc::clone(existing), *existing_node_id))
            }
            Entry::Vacant(entry) => {
                let inode = Arc::new(inode);
                self.inodes_by_node_id
                    .insert_reserved(reservation, Arc::clone(&inode))
                    .map_err(|_| lx::Error::ENOSPC)?;
                entry.insert((Arc::clone(&inode), reservation.handle));
                Ok((inode, reservation.handle))
            }
        }
    }

    /// Returns the dedup entry for `inode`, shared by every insertion path.
    ///
    /// An existing entry that `inode` does not reuse, one with a different
    /// file type (see [`Self::reuses`]), is evicted first, so a type-replaced
    /// host file gets a fresh node id instead of aliasing the stale inode.
    /// Only `inodes_by_key` is borrowed, so callers can still allocate from
    /// `inodes_by_node_id` while holding the entry.
    fn dedup_entry<'a>(
        inodes_by_key: &'a mut HashMap<DedupKey, (Arc<VirtioFsInode>, u64)>,
        inode: &VirtioFsInode,
    ) -> Entry<'a, DedupKey, (Arc<VirtioFsInode>, u64)> {
        let key = inode.dedup_key();
        if inodes_by_key
            .get(&key)
            .is_some_and(|(existing, _)| !Self::reuses(existing, inode))
        {
            inodes_by_key.remove(&key);
        }
        inodes_by_key.entry(key)
    }

    /// Returns whether inserting `inode` reuses `existing`, the inode under
    /// its dedup key, instead of giving `inode` a node of its own: only an
    /// object of the same file type does, since one of another type has
    /// replaced the host object of `existing`.
    fn reuses(existing: &VirtioFsInode, inode: &VirtioFsInode) -> bool {
        existing.file_type() == inode.file_type()
    }

    /// Returns the inode that inserting `inode` reuses, if any: the inode
    /// under its dedup key, if `inode` reuses it (see [`Self::reuses`]), which
    /// is the node that the guest holds for the host object of `inode`.
    fn reused(&self, inode: &VirtioFsInode) -> Option<&Arc<VirtioFsInode>> {
        self.inodes_by_key
            .get(&inode.dedup_key())
            .map(|(existing, _)| existing)
            .filter(|existing| Self::reuses(existing, inode))
    }

    /// Drops `lookup_count` of the guest's lookup references to the node
    /// `node_id`, and removes the node once it has none left.
    ///
    /// The caller holds the map's lock, so no request can take another
    /// reference to the node between its count reaching zero and its removal.
    pub fn forget(&mut self, node_id: u64, lookup_count: u64) {
        let Some(inode) = self.get(node_id) else {
            return;
        };
        if inode.forget(node_id, lookup_count) == 0 {
            tracing::trace!(node_id, "Removing inode");
            self.remove(node_id);
        }
    }

    /// Remove an inode with the specified FUSE node ID from the map.
    pub fn remove(&mut self, node_id: u64) {
        let Some(inode) = self.inodes_by_node_id.remove(node_id) else {
            return;
        };
        // Only drop the by-key entry if it still points at THIS node: on
        // path-keyed volumes the path may have been repointed to a newer inode
        // (via delete+recreate or a type-replacing insert), which must not be
        // lost.
        if let Entry::Occupied(entry) = self.inodes_by_key.entry(inode.dedup_key()) {
            if entry.get().1 == node_id {
                entry.remove();
            }
        }
    }

    /// Removes aliases at or below an unlinked path and refreshes path-keyed
    /// deduplication for any surviving inodes.
    pub fn remove_alias_prefix(&mut self, volume_id: u32, path: &Path) {
        for inode in self.inodes_by_node_id.values.values() {
            if inode.volume_id() == volume_id {
                inode.remove_alias_prefix(path);
            }
        }
        self.rebuild_dedup_keys();
    }

    /// Rewrites aliases at or below a renamed path and refreshes path-keyed
    /// deduplication for any surviving inodes.
    pub fn rename_alias_prefix(&mut self, volume_id: u32, old: &Path, new: &Path) {
        for inode in self.inodes_by_node_id.values.values() {
            if inode.volume_id() == volume_id {
                inode.rename_alias_prefix(old, new);
            }
        }
        self.rebuild_dedup_keys();
    }

    /// Swaps the aliases at or below two exchanged paths and refreshes
    /// path-keyed deduplication.
    pub fn exchange_alias_prefixes(&mut self, volume_id: u32, first: &Path, second: &Path) {
        for inode in self.inodes_by_node_id.values.values() {
            if inode.volume_id() == volume_id {
                inode.exchange_alias_prefixes(first, second);
            }
        }
        self.rebuild_dedup_keys();
    }

    fn rebuild_dedup_keys(&mut self) {
        self.inodes_by_key.clear();
        for (&node_id, inode) in &self.inodes_by_node_id.values {
            let key = inode.dedup_key();
            if matches!(key, DedupKey::Path(..)) && inode.aliases().is_empty() {
                continue;
            }
            // Node ids only grow, so the newest inode for a key keeps it, as
            // it would after an insert repointed the key to it.
            match self.inodes_by_key.entry(key) {
                Entry::Occupied(mut entry) => {
                    if entry.get().1 < node_id {
                        entry.insert((Arc::clone(inode), node_id));
                    }
                }
                Entry::Vacant(entry) => {
                    entry.insert((Arc::clone(inode), node_id));
                }
            }
        }
    }

    /// Clears the map, preserving the root inode.
    pub fn clear(&mut self) {
        if self.aggregate {
            // Node 1 is synthetic and not stored here; drop everything and resume
            // allocating node IDs after the reserved root id.
            self.inodes_by_node_id.clear();
            self.inodes_by_key.clear();
            return;
        }

        let Some(root_inode) = self.inodes_by_node_id.get(FUSE_ROOT_ID).cloned() else {
            self.inodes_by_node_id.clear();
            self.inodes_by_key.clear();
            return;
        };
        self.inodes_by_node_id.clear();

        // Re-insert the root inode.
        let inserted = self.inodes_by_node_id.insert(Arc::clone(&root_inode));
        assert_eq!(
            inserted,
            Some(FUSE_ROOT_ID),
            "root inode ID changed during clear"
        );

        // Rebuild the dedup map with just the root.
        self.inodes_by_key.clear();
        let key = root_inode.dedup_key();
        self.inodes_by_key.insert(key, (root_inode, FUSE_ROOT_ID));
    }
}

#[cfg(test)]
mod tests {
    use super::HandleMap;
    use super::VirtioFs;
    use super::profile::MICROVM_ATTACHMENT_ID;
    use super::profile::MicroVmVirtioFsProfile;
    use super::profile::microvm_root_identity;
    use fuse::Fuse;
    use fuse::Request;
    use fuse::protocol::*;
    use std::collections::BTreeMap;
    use std::collections::HashSet;
    use std::path::Path;
    use std::sync::Arc;
    use test_with_tracing::test;
    use zerocopy::FromBytes;
    use zerocopy::FromZeros;
    use zerocopy::IntoBytes;

    fn request(node_id: u64) -> Request {
        let header = fuse_in_header {
            len: (size_of::<fuse_in_header>() + 2) as u32,
            opcode: FUSE_LOOKUP,
            nodeid: node_id,
            ..fuse_in_header::new_zeroed()
        };
        let mut bytes = header.as_bytes().to_vec();
        bytes.extend_from_slice(b".\0");
        Request::new(bytes.as_slice()).unwrap()
    }

    pub(super) fn read_directory(
        fs: &VirtioFs,
        file: &super::VirtioFsFile,
        mut offset: u64,
        size: u32,
        plus: bool,
    ) -> BTreeMap<String, (u64, u32)> {
        let mut entries = BTreeMap::new();
        let mut offsets = HashSet::new();
        loop {
            let data = file.read_dir(fs, offset, size, plus).unwrap();
            assert!(data.len() <= size as usize);
            if data.is_empty() {
                return entries;
            }
            let mut remaining = data.as_slice();
            while !remaining.is_empty() {
                let (entry, rest) = if plus {
                    let (entry, rest) = fuse_direntplus::read_from_prefix(remaining).unwrap();
                    assert_eq!(entry.dirent.ino, entry.entry_out.attr.ino);
                    assert_eq!(entry.dirent.file_type, entry.entry_out.attr.mode >> 12);
                    if entry.entry_out.nodeid != 0 {
                        fs.forget(entry.entry_out.nodeid, 1);
                    }
                    (entry.dirent, rest)
                } else {
                    fuse_dirent::read_from_prefix(remaining).unwrap()
                };
                let name = std::str::from_utf8(&rest[..entry.namelen as usize])
                    .unwrap()
                    .to_owned();
                assert!(
                    entries
                        .insert(name.clone(), (entry.ino, entry.file_type))
                        .is_none(),
                    "duplicate entry {name}"
                );
                assert_ne!(entry.off, offset, "directory offset did not advance");
                assert!(offsets.insert(entry.off), "repeated directory offset");
                offset = entry.off;
                let header_size = if plus {
                    size_of::<fuse_direntplus>()
                } else {
                    size_of::<fuse_dirent>()
                };
                remaining = &remaining[fuse_dirent_align(header_size + entry.namelen as usize)..];
            }
        }
    }

    fn assert_directory_parity(
        root: &Path,
        options: Option<&super::LxVolumeOptions>,
        names: &BTreeMap<String, u32>,
    ) {
        for aggregate in [false, true] {
            let fs = if aggregate {
                let fs = VirtioFs::new_aggregate();
                fs.add_child("share", root, options).unwrap();
                fs
            } else {
                VirtioFs::new(root, options).unwrap()
            };
            let node_id = if aggregate {
                fs.lookup_synthetic_root("share".as_ref()).unwrap().nodeid
            } else {
                FUSE_ROOT_ID
            };
            let inode = fs.get_inode(node_id).unwrap();
            let mut expected = BTreeMap::from([
                (".".to_owned(), (inode.guest_inode_nr(), lx::DT_DIR as u32)),
                ("..".to_owned(), (inode.guest_inode_nr(), lx::DT_DIR as u32)),
            ]);
            for (name, file_type) in names {
                let attr = inode.lookup_child(name.as_str().as_ref()).unwrap().1;
                expected.insert(name.clone(), (attr.ino, *file_type));
            }
            for size in [256, 4096] {
                for plus in [false, true] {
                    let file = Arc::clone(&inode)
                        .open(lx::O_RDONLY | lx::O_DIRECTORY)
                        .unwrap();
                    let initial_inodes = fs.inner.inodes.read().inodes_by_node_id.values.len();
                    assert_eq!(
                        read_directory(&fs, &file, 0, size, plus),
                        expected,
                        "aggregate={aggregate}, size={size}, plus={plus}"
                    );
                    assert_eq!(
                        fs.inner.inodes.read().inodes_by_node_id.values.len(),
                        initial_inodes
                    );
                    assert_eq!(
                        file.read_dir(&fs, 0, 0, plus).unwrap_err(),
                        lx::Error::EINVAL
                    );
                }
            }
        }
    }

    #[test]
    fn readdir_and_readdirplus_match_through_eof() {
        for count in [0, 150] {
            let root = tempfile::tempdir().unwrap();
            let mut names = BTreeMap::new();
            for i in 0..count {
                let name = format!("entry{i:03}");
                let file_type = if i % 3 == 0 {
                    std::fs::create_dir(root.path().join(&name)).unwrap();
                    lx::DT_DIR
                } else {
                    std::fs::write(root.path().join(&name), b"data").unwrap();
                    lx::DT_REG
                };
                names.insert(name, file_type as u32);
            }
            assert_directory_parity(root.path(), None, &names);
        }
    }

    #[test]
    fn plain_readdir_does_not_increment_existing_lookup() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("file"), b"data").unwrap();
        let fs = VirtioFs::new(root.path(), None).unwrap();
        let inode = fs.get_inode(FUSE_ROOT_ID).unwrap();
        let entry = fs.lookup_helper(&inode, "file".as_ref()).unwrap();
        let file = inode.open(lx::O_RDONLY | lx::O_DIRECTORY).unwrap();
        for _ in 0..2 {
            assert!(!file.read_dir(&fs, 0, 4096, false).unwrap().is_empty());
        }
        fs.forget(entry.nodeid, 1);
        assert!(fs.inner.inodes.read().get(entry.nodeid).is_none());
    }

    #[test]
    fn readdirplus_retains_lookup_references() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("file"), b"data").unwrap();
        let fs = VirtioFs::new(root.path(), None).unwrap();
        let inode = fs.get_inode(FUSE_ROOT_ID).unwrap();
        let entry = fs.lookup_helper(&inode, "file".as_ref()).unwrap();
        let file = inode.open(lx::O_RDONLY | lx::O_DIRECTORY).unwrap();
        let data = file.read_dir(&fs, 0, 4096, true).unwrap();
        let mut remaining = data.as_slice();
        let mut found = false;
        while !remaining.is_empty() {
            let (dirent, rest) = fuse_direntplus::read_from_prefix(remaining).unwrap();
            if &rest[..dirent.dirent.namelen as usize] == b"file" {
                assert_eq!(dirent.entry_out.nodeid, entry.nodeid);
                assert_eq!(dirent.dirent.ino, entry.attr.ino);
                found = true;
            }
            remaining = &remaining[fuse_dirent_align(
                size_of::<fuse_direntplus>() + dirent.dirent.namelen as usize,
            )..];
        }
        assert!(found);
        fs.forget(entry.nodeid, 1);
        assert!(fs.inner.inodes.read().get(entry.nodeid).is_some());
        fs.forget(entry.nodeid, 1);
        assert!(fs.inner.inodes.read().get(entry.nodeid).is_none());
    }

    #[cfg(windows)]
    #[test]
    fn readdir_and_readdirplus_match_sandbox_filtering_through_eof() {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_HIDDEN;
        use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_SYSTEM;

        for include_visible in [false, true] {
            let root = tempfile::tempdir().unwrap();
            let mut all_names = BTreeMap::new();
            for i in 0..150 {
                let (name, file_type) = match i % 4 {
                    0 => {
                        let name = format!("blocked{i:03}.EXE");
                        std::fs::write(root.path().join(&name), b"data").unwrap();
                        (name, lx::DT_REG)
                    }
                    1 => {
                        let name = format!("directory{i:03}.ExE");
                        std::fs::create_dir(root.path().join(&name)).unwrap();
                        (name, lx::DT_DIR)
                    }
                    n => {
                        let name = format!("hidden{i:03}");
                        std::fs::OpenOptions::new()
                            .write(true)
                            .create_new(true)
                            .attributes(if n == 2 {
                                FILE_ATTRIBUTE_HIDDEN
                            } else {
                                FILE_ATTRIBUTE_SYSTEM
                            })
                            .open(root.path().join(&name))
                            .unwrap();
                        (name, lx::DT_REG)
                    }
                };
                all_names.insert(name, file_type as u32);
            }
            let mut visible_names = BTreeMap::new();
            if include_visible {
                std::fs::write(root.path().join("allowed"), b"data").unwrap();
                visible_names.insert("allowed".to_owned(), lx::DT_REG as u32);
                std::fs::create_dir(root.path().join("visible-directory")).unwrap();
                visible_names.insert("visible-directory".to_owned(), lx::DT_DIR as u32);
                all_names.extend(visible_names.clone());
            }
            for sandbox in [false, true] {
                let mut options = super::LxVolumeOptions::new();
                options
                    .sandbox(sandbox)
                    .sandbox_disallowed_extensions(vec!["exe"]);
                assert_directory_parity(
                    root.path(),
                    Some(&options),
                    if sandbox { &visible_names } else { &all_names },
                );
            }
        }
    }

    #[cfg(windows)]
    #[test]
    fn readdirplus_skips_cached_entries_that_no_longer_pass_lookup() {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_HIDDEN;

        for hide in [false, true] {
            let root = tempfile::tempdir().unwrap();
            for name in ["a", "b", "c"] {
                std::fs::write(root.path().join(name), b"data").unwrap();
            }
            let mut options = super::LxVolumeOptions::new();
            options.sandbox(true);
            let fs = VirtioFs::new(root.path(), Some(&options)).unwrap();
            let inode = fs.get_inode(FUSE_ROOT_ID).unwrap();
            let file = Arc::clone(&inode)
                .open(lx::O_RDONLY | lx::O_DIRECTORY)
                .unwrap();
            let mut expected = BTreeMap::new();
            for name in ["a", "b", "c"] {
                let attr = inode.lookup_child(name.as_ref()).unwrap().1;
                expected.insert(name.to_owned(), (attr.ino, lx::DT_REG as u32));
            }

            // Return the dots and one child, leaving the other children cached.
            let data = file.read_dir(&fs, 0, 96, false).unwrap();
            let mut remaining = data.as_slice();
            let mut offset = 0;
            let mut first_child = None;
            while !remaining.is_empty() {
                let (entry, rest) = fuse_dirent::read_from_prefix(remaining).unwrap();
                let name = std::str::from_utf8(&rest[..entry.namelen as usize]).unwrap();
                if name != "." && name != ".." {
                    assert!(first_child.replace(name.to_owned()).is_none());
                }
                offset = entry.off;
                remaining = &remaining
                    [fuse_dirent_align(size_of::<fuse_dirent>() + entry.namelen as usize)..];
            }
            expected.remove(&first_child.unwrap());
            let victim = expected.keys().next().unwrap().clone();
            std::fs::remove_file(root.path().join(&victim)).unwrap();
            if hide {
                std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .attributes(FILE_ATTRIBUTE_HIDDEN)
                    .open(root.path().join(&victim))
                    .unwrap();
            }
            assert_eq!(
                inode.lookup_child(victim.as_str().as_ref()).err().unwrap(),
                if hide {
                    lx::Error::EACCES
                } else {
                    lx::Error::ENOENT
                }
            );
            assert_eq!(read_directory(&fs, &file, offset, 256, false), expected);
            expected.remove(&victim);
            assert_eq!(read_directory(&fs, &file, offset, 256, true), expected);
        }
    }

    #[cfg(windows)]
    #[test]
    fn plain_readdir_rejects_renamed_and_replaced_directory() {
        for aggregate in [false, true] {
            for continuation in [false, true] {
                let root = tempfile::tempdir().unwrap();
                std::fs::create_dir(root.path().join("allowed")).unwrap();
                for name in ["a", "b", "c"] {
                    std::fs::write(root.path().join("allowed").join(name), b"data").unwrap();
                }
                let mut options = super::LxVolumeOptions::new();
                options
                    .sandbox(true)
                    .sandbox_disallowed_extensions(vec!["exe"]);
                let fs = if aggregate {
                    let fs = VirtioFs::new_aggregate();
                    fs.add_child("share", root.path(), Some(&options)).unwrap();
                    fs
                } else {
                    VirtioFs::new(root.path(), Some(&options)).unwrap()
                };
                let root_id = if aggregate {
                    fs.lookup_synthetic_root("share".as_ref()).unwrap().nodeid
                } else {
                    FUSE_ROOT_ID
                };
                let root_inode = fs.get_inode(root_id).unwrap();
                let entry = fs.lookup_helper(&root_inode, "allowed".as_ref()).unwrap();
                let inode = fs.get_inode(entry.nodeid).unwrap();
                let file = Arc::clone(&inode)
                    .open(lx::O_RDONLY | lx::O_DIRECTORY)
                    .unwrap();
                let mut offset = 0;
                let mut expected_names =
                    BTreeMap::from([".", "..", "a", "b", "c"].map(|name| (name.to_owned(), ())));
                if continuation {
                    let data = file.read_dir(&fs, 0, 96, false).unwrap();
                    let mut remaining = data.as_slice();
                    while !remaining.is_empty() {
                        let (entry, rest) = fuse_dirent::read_from_prefix(remaining).unwrap();
                        let name = std::str::from_utf8(&rest[..entry.namelen as usize]).unwrap();
                        assert!(expected_names.remove(name).is_some());
                        offset = entry.off;
                        remaining = &remaining[fuse_dirent_align(
                            size_of::<fuse_dirent>() + entry.namelen as usize,
                        )..];
                    }
                    assert!(offset > 2);
                }

                let host = lxutil::LxVolume::new(root.path()).unwrap();
                host.rename("allowed", "blocked.EXE", 0).unwrap();
                std::fs::create_dir(root.path().join("allowed")).unwrap();
                assert_ne!(host.lstat("allowed").unwrap().inode_nr, inode.inode_nr());
                // Both FUSE getters report the cached guest inode, hiding the mismatch.
                assert_eq!(inode.get_attr().unwrap().ino, file.get_attr().unwrap().ino);
                assert_eq!(
                    file.read_dir(&fs, offset, 4096, false).unwrap_err(),
                    lx::Error::EACCES,
                    "aggregate={aggregate}, continuation={continuation}"
                );

                std::fs::remove_dir(root.path().join("allowed")).unwrap();
                host.rename("blocked.EXE", "allowed", 0).unwrap();
                let entries = read_directory(&fs, &file, offset, 256, false);
                assert_eq!(
                    entries.keys().collect::<Vec<_>>(),
                    expected_names.keys().collect::<Vec<_>>()
                );
            }
        }
    }

    #[cfg(windows)]
    #[test]
    fn plain_readdir_revalidates_sandbox_ancestors() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("parent").join("child")).unwrap();
        std::fs::write(root.path().join("parent").join("child").join("file"), b"").unwrap();
        let mut options = super::LxVolumeOptions::new();
        options
            .sandbox(true)
            .sandbox_disallowed_extensions(vec!["exe"]);
        let fs = VirtioFs::new(root.path(), Some(&options)).unwrap();
        let parent = fs
            .get_inode(FUSE_ROOT_ID)
            .unwrap()
            .lookup_child("parent".as_ref())
            .unwrap()
            .0;
        let inode = Arc::new(parent.lookup_child("child".as_ref()).unwrap().0);
        let file = Arc::clone(&inode)
            .open(lx::O_RDONLY | lx::O_DIRECTORY)
            .unwrap();
        assert!(!file.read_dir(&fs, 0, 4096, false).unwrap().is_empty());

        // An open handle must not bypass policy after its inode path is refreshed.
        inode.lookup(std::path::PathBuf::from("blocked.EXE").join("child"));
        assert_eq!(
            file.read_dir(&fs, 0, 4096, false).unwrap_err(),
            lx::Error::EACCES
        );
    }

    #[test]
    fn unused_reservations_release_on_drop() {
        let root = tempfile::tempdir().unwrap();
        let fs = VirtioFs::new(root.path(), None).unwrap();
        fs.inner.files.write().next_handle = u64::MAX - 1;
        fs.inner.inodes.write().inodes_by_node_id.next_handle = u64::MAX - 1;

        let file = fs.reserve_file().unwrap();
        let inode = fs.reserve_inode().unwrap();
        assert!(matches!(fs.reserve_file(), Err(lx::Error::ENOSPC)));
        assert!(matches!(fs.reserve_inode(), Err(lx::Error::ENOSPC)));
        drop(file);
        drop(inode);

        assert_eq!(fs.reserve_file().unwrap().reservation.handle, u64::MAX - 1);
        assert_eq!(fs.reserve_inode().unwrap().reservation.handle, u64::MAX - 1);
    }

    #[test]
    fn stale_guard_drop_preserves_current_reservations() {
        let root = tempfile::tempdir().unwrap();
        let fs = VirtioFs::new(root.path(), None).unwrap();
        let stale_file = fs.reserve_file().unwrap();
        let stale_inode = fs.reserve_inode().unwrap();
        fs.destroy();

        let current_file = fs.reserve_file().unwrap();
        let current_inode = fs.reserve_inode().unwrap();
        assert_eq!(
            stale_file.reservation.handle,
            current_file.reservation.handle
        );
        assert_eq!(
            stale_inode.reservation.handle,
            current_inode.reservation.handle
        );
        drop(stale_file);
        drop(stale_inode);

        assert_eq!(
            fs.reserve_file().unwrap().reservation.handle,
            current_file.reservation.handle + 1
        );
        assert_eq!(
            fs.reserve_inode().unwrap().reservation.handle,
            current_inode.reservation.handle + 1
        );
    }

    #[test]
    fn older_guard_drop_preserves_newer_reservations() {
        let root = tempfile::tempdir().unwrap();
        let fs = VirtioFs::new(root.path(), None).unwrap();
        let older_file = fs.reserve_file().unwrap();
        let older_inode = fs.reserve_inode().unwrap();
        let newer_file = fs.reserve_file().unwrap();
        let newer_inode = fs.reserve_inode().unwrap();
        drop(older_file);
        drop(older_inode);

        assert_eq!(
            fs.reserve_file().unwrap().reservation.handle,
            newer_file.reservation.handle + 1
        );
        assert_eq!(
            fs.reserve_inode().unwrap().reservation.handle,
            newer_inode.reservation.handle + 1
        );
    }

    #[test]
    fn create_releases_inode_when_file_reservation_fails() {
        let root = tempfile::tempdir().unwrap();
        let fs = VirtioFs::new(root.path(), None).unwrap();
        fs.inner.files.write().next_handle = 0;
        fs.inner.inodes.write().inodes_by_node_id.next_handle = u64::MAX - 1;

        let result = fs.create(
            &request(FUSE_ROOT_ID),
            lx::LxStr::from_bytes(b"file"),
            &fuse_create_in::new_zeroed(),
        );

        assert!(matches!(result, Err(lx::Error::ENOSPC)));
        assert!(!root.path().join("file").exists());
        assert_eq!(fs.reserve_inode().unwrap().reservation.handle, u64::MAX - 1);
    }

    #[test]
    fn create_releases_both_reservations_on_host_failure() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("file"), b"original").unwrap();
        let fs = VirtioFs::new(root.path(), None).unwrap();
        fs.inner.files.write().next_handle = u64::MAX - 1;
        fs.inner.inodes.write().inodes_by_node_id.next_handle = u64::MAX - 1;

        let result = fs.create(
            &request(FUSE_ROOT_ID),
            lx::LxStr::from_bytes(b"file"),
            &fuse_create_in {
                flags: (lx::O_CREAT | lx::O_EXCL | lx::O_RDWR) as u32,
                mode: 0o600,
                ..fuse_create_in::new_zeroed()
            },
        );

        assert!(matches!(result, Err(lx::Error::EEXIST)));
        assert_eq!(
            std::fs::read(root.path().join("file")).unwrap(),
            b"original"
        );
        assert_eq!(fs.reserve_file().unwrap().reservation.handle, u64::MAX - 1);
        assert_eq!(fs.reserve_inode().unwrap().reservation.handle, u64::MAX - 1);
    }

    #[test]
    fn deduplicated_inode_releases_unused_reservation() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("file"), b"data").unwrap();
        let fs = VirtioFs::new(root.path(), None).unwrap();
        let root_inode = fs.get_inode(FUSE_ROOT_ID).unwrap();
        let (inode, _) = root_inode
            .lookup_child(lx::LxStr::from_bytes(b"file"))
            .unwrap();
        let (existing, node_id) = fs.insert_inode(inode).unwrap();
        fs.inner.inodes.write().inodes_by_node_id.next_handle = u64::MAX - 1;

        let reservation = fs.reserve_inode().unwrap();
        let (inode, _) = root_inode
            .lookup_child(lx::LxStr::from_bytes(b"file"))
            .unwrap();
        let (reused, reused_node_id) = reservation.insert(inode).unwrap();

        assert!(Arc::ptr_eq(&existing, &reused));
        assert_eq!(reused_node_id, node_id);
        assert_eq!(fs.reserve_inode().unwrap().reservation.handle, u64::MAX - 1);
    }

    /// Objects with one inode number on two devices are distinct, as `/proc`
    /// and `/sys` are, so lookups give them separate nodes, under which names
    /// resolve on each object's own device.
    #[cfg(target_os = "linux")]
    #[test]
    fn lookup_separates_one_inode_number_on_two_devices() {
        crate::test_helpers::assert_proc_and_sys_share_an_inode_number();
        let fs = VirtioFs::new("/", None).unwrap();
        let root = request(FUSE_ROOT_ID);
        let proc = fs.lookup(&root, "proc".as_ref()).unwrap();
        let sys = fs.lookup(&root, "sys".as_ref()).unwrap();
        assert_ne!(proc.nodeid, sys.nodeid);

        fs.lookup(&request(proc.nodeid), "self".as_ref()).unwrap();
        fs.lookup(&request(sys.nodeid), "kernel".as_ref()).unwrap();
    }

    #[test]
    fn fsync_dir_with_fdatasync() {
        let root = tempfile::tempdir().unwrap();
        let fs = VirtioFs::new(root.path(), None).unwrap();
        let request = request(FUSE_ROOT_ID);
        let open = fs
            .open_dir(&request, (lx::O_RDONLY | lx::O_DIRECTORY) as u32)
            .unwrap();

        for flags in [0, FUSE_FSYNC_FDATASYNC] {
            fs.fsync_dir(&request, open.fh, flags).unwrap();
        }

        fs.release_dir(
            &request,
            &fuse_release_in {
                fh: open.fh,
                ..fuse_release_in::new_zeroed()
            },
        )
        .unwrap();
    }

    /// A guest `SETATTR` that sets a time with nanoseconds of a second or
    /// more, which would carry its seconds past `u64::MAX`, fails with
    /// `EINVAL`, as `utimensat` does, on the node and on an open handle, and
    /// leaves the size that it also sets unchanged.
    #[test]
    fn set_attr_rejects_time_nanoseconds_of_a_second_or_more() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("file"), b"data").unwrap();
        let fs = VirtioFs::new(root.path(), None).unwrap();
        let node_id = fs
            .lookup(&request(FUSE_ROOT_ID), lx::LxStr::from_bytes(b"file"))
            .unwrap()
            .nodeid;
        let request = request(node_id);
        let fh = fs.open(&request, lx::O_RDWR as u32).unwrap().fh;

        for time in [FATTR_ATIME, FATTR_MTIME, FATTR_CTIME] {
            for handle in [0, FATTR_FH] {
                let arg = fuse_setattr_in {
                    valid: FATTR_SIZE | time | handle,
                    fh,
                    atime: u64::MAX,
                    mtime: u64::MAX,
                    ctime: u64::MAX,
                    atimensec: 1_000_000_000,
                    mtimensec: 1_000_000_000,
                    ctimensec: 1_000_000_000,
                    ..fuse_setattr_in::new_zeroed()
                };
                assert_eq!(
                    fs.set_attr(&request, &arg).err(),
                    Some(lx::Error::EINVAL),
                    "valid {:#x}",
                    arg.valid
                );
            }
        }
        assert_eq!(std::fs::read(root.path().join("file")).unwrap(), b"data");
    }

    #[test]
    fn direct_root_ignores_forget_across_destroy() {
        let root = tempfile::tempdir().unwrap();
        let fs = VirtioFs::new(root.path(), None).unwrap();

        fs.forget(FUSE_ROOT_ID, 1);
        fs.destroy();

        assert!(fs.get_inode(FUSE_ROOT_ID).is_ok());
    }

    /// A guest SYMLINK with an empty target fails with `ENOENT`, as Linux's
    /// `symlink(2)` does, and creates nothing on the host. A microVM share
    /// refuses it before it reaches the host (see `symlink_tests`); a direct
    /// share leaves it to the host volume.
    #[test]
    fn direct_symlink_rejects_an_empty_target() {
        let root = tempfile::tempdir().unwrap();
        let fs = VirtioFs::new(root.path(), None).unwrap();

        assert_eq!(
            fs.symlink(&request(FUSE_ROOT_ID), "link".as_ref(), "".as_ref())
                .unwrap_err(),
            lx::Error::ENOENT
        );
        assert!(std::fs::symlink_metadata(root.path().join("link")).is_err());
    }

    /// Returns a direct file system of `root`, or a writable microVM one if
    /// `microvm`, whose root holds the regular file `file`, which the guest
    /// has looked up once, with the file's node ID.
    fn fs_with_a_looked_up_file(root: &Path, microvm: bool) -> (VirtioFs, u64) {
        std::fs::write(root.join("file"), b"data").unwrap();
        let fs = if microvm {
            let profile = MicroVmVirtioFsProfile::from_attachment(
                MICROVM_ATTACHMENT_ID.to_owned(),
                microvm_root_identity(root).unwrap(),
                false,
                Vec::new(),
            )
            .unwrap();
            VirtioFs::new_microvm(root, profile).unwrap()
        } else {
            VirtioFs::new(root, None).unwrap()
        };
        let node_id = fs
            .lookup(&request(FUSE_ROOT_ID), "file".as_ref())
            .unwrap()
            .nodeid;
        (fs, node_id)
    }

    /// A successful LINK hands the guest a lookup reference to its target
    /// node, so the node must stay in the inode table until the guest forgets
    /// that reference too, even when a FORGET, which the guest sends on
    /// another queue, drops every other reference while the LINK runs.
    #[test]
    fn link_keeps_its_node_through_a_concurrent_forget() {
        for microvm in [false, true] {
            let root = tempfile::tempdir().unwrap();
            let (fs, node_id) = fs_with_a_looked_up_file(root.path(), microvm);
            let target = fs.get_inode(node_id).unwrap();
            // The FORGET below finds the node by its inode number, without
            // the path that the test holds.
            assert!(target.volume.supports_stable_file_id());

            // A LINK records the new name after its host link, under the
            // target's alias lock and then its path lock, so while the test
            // holds the path, the LINK stops there, before it replies.
            let path = target.path.read();
            std::thread::scope(|scope| {
                let link =
                    scope.spawn(|| fs.link(&request(FUSE_ROOT_ID), "link".as_ref(), node_id));
                while !target.aliases.is_locked_exclusive() && !link.is_finished() {
                    std::thread::yield_now();
                }
                fs.forget(node_id, 1);
                drop(path);
                assert_eq!(link.join().unwrap().unwrap().nodeid, node_id);
            });

            fs.get_attr(&request(node_id), 0, 0).unwrap();
            fs.forget(node_id, 1);
            assert_eq!(
                fs.get_attr(&request(node_id), 0, 0).unwrap_err(),
                lx::Error::EINVAL
            );
        }
    }

    /// A LINK that fails, whether before or at its host link, hands the guest
    /// no reference to its target node, so the node leaves the inode table
    /// once the guest forgets the references that it holds.
    #[test]
    fn failed_link_retains_no_reference() {
        for microvm in [false, true] {
            let root = tempfile::tempdir().unwrap();
            let (fs, node_id) = fs_with_a_looked_up_file(root.path(), microvm);
            std::fs::write(root.path().join("existing"), b"other").unwrap();

            assert_eq!(
                fs.link(&request(node_id), "link".as_ref(), node_id)
                    .unwrap_err(),
                lx::Error::ENOTDIR
            );
            assert_eq!(
                fs.link(&request(FUSE_ROOT_ID), "existing".as_ref(), node_id)
                    .unwrap_err(),
                lx::Error::EEXIST
            );

            fs.forget(node_id, 1);
            assert_eq!(
                fs.get_attr(&request(node_id), 0, 0).unwrap_err(),
                lx::Error::EINVAL
            );
        }
    }

    /// A LINK takes the reference that its reply hands the guest before it
    /// links on the host, so a FORGET of the guest's other references to the
    /// target node meanwhile leaves the node in the inode table. A LINK that
    /// then fails releases the reference as a FORGET of it would, which
    /// removes the node, since the guest holds no reference to it.
    #[test]
    fn released_link_reference_removes_a_forgotten_node() {
        let root = tempfile::tempdir().unwrap();
        let (fs, node_id) = fs_with_a_looked_up_file(root.path(), false);

        let reference = fs.reference_inode(node_id).unwrap();
        fs.forget(node_id, 1);
        fs.get_attr(&request(node_id), 0, 0).unwrap();
        drop(reference);
        assert_eq!(
            fs.get_attr(&request(node_id), 0, 0).unwrap_err(),
            lx::Error::EINVAL
        );
    }

    #[test]
    #[should_panic(expected = "root inode ID changed during clear")]
    fn clear_rejects_corrupt_root_allocator() {
        let root = tempfile::tempdir().unwrap();
        let fs = VirtioFs::new(root.path(), None).unwrap();
        fs.inner.inodes.write().inodes_by_node_id.initial_handle = FUSE_ROOT_ID + 1;

        fs.destroy();
    }

    #[test]
    fn file_reservation_does_not_survive_destroy() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("file"), b"data").unwrap();
        let fs = VirtioFs::new(root.path(), None).unwrap();
        let (inode, _) = fs
            .get_inode(FUSE_ROOT_ID)
            .unwrap()
            .lookup_child(lx::LxStr::from_bytes(b"file"))
            .unwrap();
        let (inode, node_id) = fs.insert_inode(inode).unwrap();
        assert_eq!(node_id, FUSE_ROOT_ID + 1);

        let stale = fs.reserve_file().unwrap();
        assert_eq!(stale.reservation.handle, 1);
        let file = inode.open(lx::O_RDONLY).unwrap();
        fs.destroy();

        assert_eq!(stale.insert(file).unwrap_err(), lx::Error::ENOSPC);

        let (inode, _) = fs
            .get_inode(FUSE_ROOT_ID)
            .unwrap()
            .lookup_child(lx::LxStr::from_bytes(b"file"))
            .unwrap();
        let (inode, node_id) = fs.insert_inode(inode).unwrap();
        assert_eq!(node_id, FUSE_ROOT_ID + 1);
        let current = fs.reserve_file().unwrap();
        assert_eq!(current.reservation.handle, 1);
        let file = inode.open(lx::O_RDONLY).unwrap();
        assert_eq!(current.insert(file).unwrap(), 1);
        let next = fs.reserve_file().unwrap();
        assert_eq!(next.reservation.handle, 2);
    }

    #[test]
    fn inode_reservation_does_not_survive_destroy() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("first"), b"first").unwrap();
        std::fs::write(root.path().join("second"), b"second").unwrap();
        let fs = VirtioFs::new(root.path(), None).unwrap();
        let root_inode = fs.get_inode(FUSE_ROOT_ID).unwrap();
        let stale = fs.reserve_inode().unwrap();
        assert_eq!(stale.reservation.handle, FUSE_ROOT_ID + 1);
        let (stale_inode, _) = root_inode
            .lookup_child(lx::LxStr::from_bytes(b"first"))
            .unwrap();
        fs.destroy();

        assert!(matches!(
            stale.insert(stale_inode),
            Err(err) if err == lx::Error::ENOSPC
        ));

        let root_inode = fs.get_inode(FUSE_ROOT_ID).unwrap();
        let (first, _) = root_inode
            .lookup_child(lx::LxStr::from_bytes(b"first"))
            .unwrap();
        let (_, first_node_id) = fs.insert_inode(first).unwrap();
        assert_eq!(first_node_id, FUSE_ROOT_ID + 1);
        let (second, _) = root_inode
            .lookup_child(lx::LxStr::from_bytes(b"second"))
            .unwrap();
        let (_, second_node_id) = fs.insert_inode(second).unwrap();
        assert_eq!(second_node_id, FUSE_ROOT_ID + 2);
    }

    /// A map hands out handles up to `u64::MAX - 1` and never `u64::MAX`, the
    /// synthetic aggregate root's directory handle: a map that reaches it,
    /// or starts there as a restored map can, is full.
    #[test]
    fn handle_map_stops_after_max_handle() {
        let mut handles = HandleMap::starting_at(u64::MAX - 1);

        assert_eq!(handles.insert("last"), Some(u64::MAX - 1));
        assert_eq!(handles.get(u64::MAX - 1), Some(&"last"));
        assert_eq!(handles.insert("overflow"), None);
        assert_eq!(
            handles.reserve().map(|reservation| reservation.handle),
            None
        );
        assert_eq!(handles.get(u64::MAX), None);

        let mut handles = HandleMap::starting_at(u64::MAX);
        assert_eq!(
            handles.reserve().map(|reservation| reservation.handle),
            None
        );
        assert_eq!(handles.insert("reserved"), None);
        assert_eq!(handles.get(u64::MAX), None);
    }

    #[test]
    fn handle_map_rejects_occupied_next_handle() {
        let mut handles = HandleMap::starting_at(7);

        assert_eq!(handles.insert("existing"), Some(7));
        handles.next_handle = 7;
        assert_eq!(handles.insert("collision"), None);
        assert_eq!(handles.get(7), Some(&"existing"));
    }

    #[test]
    fn handle_map_clear_resets_allocation() {
        let mut handles = HandleMap::starting_at(7);

        assert_eq!(handles.insert("old"), Some(7));
        handles.clear();
        assert_eq!(handles.get(7), None);
        assert_eq!(handles.insert("new"), Some(7));
    }

    #[test]
    fn handle_map_ignores_stale_reservation_release() {
        let mut handles = HandleMap::starting_at(7);
        let stale = handles.reserve().unwrap();
        assert_eq!(stale.handle, 7);
        handles.clear();

        let current = handles.reserve().unwrap();
        assert_eq!(current.handle, 7);
        handles.release_reservation(&stale);
        assert!(handles.insert_reserved(&current, "current").is_ok());
        assert_eq!(handles.insert("next"), Some(8));
    }

    #[test]
    fn handle_map_reuses_latest_released_reservation() {
        let mut handles = HandleMap::starting_at(u64::MAX - 1);

        let reservation = handles.reserve().unwrap();
        assert_eq!(reservation.handle, u64::MAX - 1);
        handles.release_reservation(&reservation);
        assert_eq!(handles.insert("last"), Some(u64::MAX - 1));
    }

    /// On Linux, `/` reaches mounts such as `/proc`, `/sys`, and `/dev`:
    /// separate host filesystems whose roots all have inode number 1. Each
    /// distinct host object that a lookup reaches must still get a guest
    /// inode number of its own, which GETATTR and STATX report too, and the
    /// objects of the share's own device keep their host numbers.
    #[cfg(target_os = "linux")]
    #[test]
    fn lookups_across_mounts_number_each_host_object_once() {
        use std::collections::HashMap;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::MetadataExt;

        crate::test_helpers::assert_proc_and_sys_share_an_inode_number();
        let mut options = super::LxVolumeOptions::new();
        options.readonly(true);
        let fs = VirtioFs::new("/", Some(&options)).unwrap();
        let root_device = std::fs::symlink_metadata("/").unwrap().dev();
        let mut objects = HashMap::new();
        for entry in std::fs::read_dir("/").unwrap() {
            let entry = entry.unwrap();
            let name = entry.file_name();
            let Ok(reply) = fs.lookup(
                &request(FUSE_ROOT_ID),
                lx::LxStr::from_bytes(name.as_bytes()),
            ) else {
                continue;
            };
            let inode = fs.get_inode(reply.nodeid).unwrap();
            assert_eq!(inode.get_attr().unwrap().ino, reply.attr.ino, "{name:?}");
            assert_eq!(inode.get_statx().unwrap().ino, reply.attr.ino, "{name:?}");
            let host = std::fs::symlink_metadata(entry.path()).unwrap();
            if host.dev() == root_device {
                assert_eq!(reply.attr.ino, host.ino(), "{name:?}");
            }
            let object = (host.dev(), host.ino());
            if let Some((other, other_name)) =
                objects.insert(reply.attr.ino, (object, name.clone()))
            {
                assert_eq!(
                    other, object,
                    "{other_name:?} and {name:?} share guest inode number {}",
                    reply.attr.ino
                );
            }
        }
    }
}
