// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! microVM filesystem construction and policy hooks.

use super::profile::MicroVmVirtioFsProfile;
use super::saved_state::MAX_HANDLES;
use crate::ATTRIBUTE_TIMEOUT;
use crate::ENTRY_TIMEOUT;
use crate::HandleMap;
use crate::InodeMap;
use crate::RENAME_EXCHANGE;
use crate::VirtioFs;
use crate::VirtioFsInner;
use crate::VirtioFsMode;
use crate::file::VirtioFsFile;
use crate::inode::VirtioFsInode;
use crate::inode::VirtioFsVolume;
use fuse::SessionInfo;
use fuse::protocol::FOPEN_DIRECT_IO;
use fuse::protocol::FUSE_ROOT_ID;
use lxutil::LxVolumeOptions;
use parking_lot::RwLock;
use std::path::Path;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

pub(crate) fn attribute_timeout(fs: &VirtioFs) -> Duration {
    fs.microvm_profile().map_or(
        ATTRIBUTE_TIMEOUT,
        MicroVmVirtioFsProfile::attribute_cache_timeout,
    )
}

pub(crate) fn entry_timeout(fs: &VirtioFs) -> Duration {
    fs.microvm_profile()
        .map_or(ENTRY_TIMEOUT, MicroVmVirtioFsProfile::entry_cache_timeout)
}

pub(crate) fn open_flags(fs: &VirtioFs) -> u32 {
    if fs
        .microvm_profile()
        .is_none_or(MicroVmVirtioFsProfile::direct_io)
    {
        FOPEN_DIRECT_IO
    } else {
        0
    }
}

pub(crate) fn configure_session(fs: &VirtioFs, info: &mut SessionInfo) {
    if let Some(profile) = fs.inner.microvm_profile.as_ref() {
        let policy = profile.fuse_negotiation();
        // Session has already selected its supported protocol version;
        // make the profile-controlled portion of the response explicit.
        info.max_write = policy.maximum_write();
    }
}

pub(crate) fn check_symlink_allowed(fs: &VirtioFs) -> lx::Result<()> {
    // The generic LxVolume API cannot pin every ancestor while resolving
    // a symlink. The microVM profile therefore does not create links that
    // could later turn a checked relative lookup into an escape.
    if fs.is_microvm() {
        return Err(lx::Error::ENOTSUP);
    }
    Ok(())
}

/// Linux's `RENAME_NOREPLACE` flag for `renameat2`, which refuses to replace
/// an existing name.
const RENAME_NOREPLACE: u32 = 1;

/// Validates the file type of a node that the guest makes with `mknod`.
///
/// A microVM guest makes only regular files, which a type of 0 also makes,
/// FIFOs, and sockets. Linux lets a caller without `CAP_MKNOD` make a
/// whiteout, character device 0:0, and a privileged OpenVMM could make any
/// device node, so character and block devices fail with `EPERM`, as Linux
/// fails a device that it denies, before the host is asked. The other types
/// fail as `mknod(2)` fails them, so that every host reports the same errors.
pub(crate) fn validate_mknod_type(fs: &VirtioFs, mode: u32) -> lx::Result<()> {
    if !fs.is_microvm() {
        return Ok(());
    }
    match mode & lx::S_IFMT {
        0 | lx::S_IFREG | lx::S_IFIFO | lx::S_IFSOCK => Ok(()),
        lx::S_IFCHR | lx::S_IFBLK | lx::S_IFDIR => Err(lx::Error::EPERM),
        _ => Err(lx::Error::EINVAL),
    }
}

/// Validates the flags of a guest rename.
///
/// `RENAME_WHITEOUT` leaves a whiteout, character device 0:0, at the old
/// name, which [`validate_mknod_type`] refuses to make, so a microVM rename
/// passes the host no flag, `RENAME_NOREPLACE`, or `RENAME_EXCHANGE`, and
/// fails with `EINVAL` otherwise, as Linux fails a flag that a filesystem
/// does not support, or those two flags together.
pub(crate) fn validate_rename_flags(fs: &VirtioFs, flags: u32) -> lx::Result<()> {
    if fs.is_microvm() && !matches!(flags, 0 | RENAME_NOREPLACE | RENAME_EXCHANGE) {
        return Err(lx::Error::EINVAL);
    }
    Ok(())
}

pub(crate) fn insert_inode(
    fs: &VirtioFs,
    inodes: &mut InodeMap,
    inode: VirtioFsInode,
) -> lx::Result<(Arc<VirtioFsInode>, u64)> {
    if fs.is_microvm() {
        inodes.insert_microvm(inode)
    } else {
        inodes.insert(inode)
    }
}

/// Returns the most file handles that `fs` may hold: the microVM profile
/// bounds them, so that their saved state stays bounded.
pub(crate) fn max_handles(fs: &VirtioFs) -> Option<usize> {
    fs.is_microvm().then_some(MAX_HANDLES)
}

pub(crate) fn validate_file_insert(
    fs: &VirtioFs,
    files: &HandleMap<Arc<VirtioFsFile>>,
) -> lx::Result<()> {
    if fs.is_microvm() && (files.values.len() >= MAX_HANDLES || !files.can_insert()) {
        return Err(lx::Error::ENOSPC);
    }
    Ok(())
}

impl VirtioFs {
    /// Creates a filesystem attachment for the fixed microVM profile.
    ///
    /// `root_path` is deliberately consumed only while opening the attachment;
    /// it is not retained in the filesystem state.
    pub fn new_microvm(
        root_path: impl AsRef<Path>,
        profile: MicroVmVirtioFsProfile,
    ) -> anyhow::Result<Self> {
        let root_path = root_path.as_ref();
        profile.validate_root_path(root_path)?;
        let mut mount_options = LxVolumeOptions::new();
        mount_options.readonly(profile.is_readonly()).sandbox(true);
        let volume = mount_options.new_volume(root_path)?;
        let mut inodes = InodeMap::new(false);
        let volume = Arc::new(VirtioFsVolume::new_with_strict_paths(
            volume,
            0,
            profile.is_readonly(),
            true,
        ));
        let (root_inode, root_stat) = VirtioFsInode::new(Arc::clone(&volume), PathBuf::new())?;
        profile.validate_opened_root(root_path, &root_stat)?;
        if inodes.insert(root_inode)?.1 != FUSE_ROOT_ID {
            anyhow::bail!("microVM virtio-fs root received an invalid node ID");
        }
        Ok(Self {
            inner: Arc::new(VirtioFsInner {
                inodes: RwLock::new(inodes),
                files: RwLock::new(HandleMap::new()),
                mode: VirtioFsMode::Direct,
                microvm_profile: Some(profile),
            }),
        })
    }

    pub(crate) fn microvm_profile(&self) -> Option<&MicroVmVirtioFsProfile> {
        self.inner.microvm_profile.as_ref()
    }

    pub(crate) fn is_microvm(&self) -> bool {
        self.inner.microvm_profile.is_some()
    }

    pub(crate) fn preflight_inode_insert(&self, inode: &VirtioFsInode) -> lx::Result<()> {
        if self.is_microvm() {
            self.inner.inodes.read().preflight_microvm_insert(inode)
        } else {
            Ok(())
        }
    }

    pub(crate) fn preflight_new_inode_path(&self, path: &Path) -> lx::Result<()> {
        if self.is_microvm() {
            self.inner.inodes.read().preflight_microvm_new_inode(path)
        } else {
            Ok(())
        }
    }

    /// Checks a create of `name` in `parent`, at `path`, with the open flags
    /// `options`, before the host creates or opens anything: when `name`
    /// already links to an object, that the create may open it (see
    /// [`Self::check_create_existing`]), and that the inode table has room
    /// for the node that the create returns.
    pub(crate) fn preflight_create_inode(
        &self,
        parent: &VirtioFsInode,
        name: &lx::LxStr,
        path: &Path,
    ) -> lx::Result<()> {
        if !self.is_microvm() {
            return Ok(());
        }
        match parent.lookup_child(name) {
            Ok((inode, _)) => self.preflight_inode_insert(&inode),
            Err(error) if error == lx::Error::ENOENT => self.preflight_new_inode_path(path),
            Err(error) => Err(error),
        }
    }

    pub(crate) fn preflight_alias_add(&self, inode: &VirtioFsInode, path: &Path) -> lx::Result<()> {
        if self.is_microvm() {
            self.inner
                .inodes
                .read()
                .preflight_microvm_alias_add(inode, path)
        } else {
            Ok(())
        }
    }

    pub(crate) fn preflight_rename_aliases(
        &self,
        volume_id: u32,
        old: &Path,
        new: &Path,
    ) -> lx::Result<()> {
        if self.is_microvm() {
            self.inner
                .inodes
                .read()
                .preflight_microvm_rename(volume_id, old, new)
        } else {
            Ok(())
        }
    }

    pub(crate) fn preflight_file_insert(&self) -> lx::Result<()> {
        let files = self.inner.files.read();
        validate_file_insert(self, &files)
    }
}
