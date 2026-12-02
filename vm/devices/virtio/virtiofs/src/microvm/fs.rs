// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! microVM filesystem construction, policy hooks, and attachment restore.

use super::MAX_FUSE_REQUEST_BYTES;
use super::file::DirectorySnapshotBudget;
use super::owner::CallerIdentity;
use super::policy::SubtreePolicy;
use super::profile::MicroVmOwnerMode;
use super::profile::MicroVmVirtioFsProfile;
use super::saved_state::MAX_ALIAS_BYTES;
use super::saved_state::MAX_ALIASES;
use super::saved_state::MAX_ALIASES_PER_INODE;
use super::saved_state::MAX_DIRECTORY_BYTES;
use super::saved_state::MAX_DIRECTORY_ENTRIES;
use super::saved_state::MAX_HANDLES;
use super::saved_state::MAX_INODES;
use super::saved_state::SCHEMA_VERSION;
use super::saved_state::SavedHandle;
use super::saved_state::SavedInode;
use super::saved_state::SavedState;
use super::state::encode_relative_path;
use super::state::fuse_negotiation_from_session;
use super::state::reopen_flags;
use super::state::saved_aggregate_children;
use super::state::saved_identity;
use super::state::saved_negotiation;
use super::state::saved_policy_paths;
use super::state::session_state_from_saved;
use super::state::validate_identity;
use super::state::validate_microvm_state;
use super::state::validate_relative_path;
use super::state::validate_reopenable_alias;
use crate::ATTRIBUTE_TIMEOUT;
use crate::ENTRY_TIMEOUT;
use crate::FuseNegotiation;
use crate::HandleMap;
use crate::InodeMap;
use crate::RENAME_EXCHANGE;
use crate::VirtioFs;
use crate::VirtioFsInner;
use crate::VirtioFsMode;
use crate::aggregate::AggregateState;
use crate::file::VirtioFsFile;
use crate::inode::VirtioFsInode;
use crate::inode::VirtioFsVolume;
use anyhow::Context;
use fuse::Session;
use fuse::SessionInfo;
use fuse::SessionState;
use fuse::protocol::FOPEN_DIRECT_IO;
use fuse::protocol::FUSE_ROOT_ID;
use lxutil::LxVolumeOptions;
use parking_lot::RwLock;
use std::collections::HashMap;
use std::collections::HashSet;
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

/// The longest symbolic link target, in bytes, that Linux accepts.
const MAX_SYMLINK_TARGET_BYTES: usize = 4095;

/// Linux's `RENAME_NOREPLACE` flag for `renameat2`, which refuses to replace
/// an existing name.
const RENAME_NOREPLACE: u32 = 1;

/// Validates a guest symbolic link target without rewriting it.
pub(crate) fn validate_symlink_target(fs: &VirtioFs, target: &lx::LxStr) -> lx::Result<()> {
    // The microVM volume never follows a symbolic link while resolving a host
    // path (see `LxVolumeOptions::confine_paths`), so the guest may store any
    // target verbatim. Only the bounds that Linux itself enforces are applied,
    // so that every host reports the same errors.
    if fs.is_microvm() {
        let target = target.as_bytes();
        if target.is_empty() {
            return Err(lx::Error::ENOENT);
        }
        if target.len() > MAX_SYMLINK_TARGET_BYTES {
            return Err(lx::Error::ENAMETOOLONG);
        }
    }
    Ok(())
}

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

/// Opens the strict, policy-enforcing volume of a microVM share or aggregate
/// child at `root_path`, as volume `volume_id`, and returns it with its root
/// inode and the root's attributes. The caller validates the root's identity.
///
/// With `file`, `root_path` names a regular file, which becomes the volume's
/// root object in place of `policy`'s directory: the volume opens the file's
/// directory, but the guest receives no node of that directory, and the
/// volume also hides the directory's root behind the file, so the guest
/// reaches nothing but the file. That file is the one whose identity the
/// child has: a relative path is relative to the current directory, and a
/// symbolic link at the path's end leads to its final target. The volume
/// reaches the file by its name, which must therefore be a valid path of the
/// volume, without `\` or `:`.
fn open_microvm_volume(
    root_path: &Path,
    read_only: bool,
    policy: &SubtreePolicy,
    volume_id: u32,
    file: bool,
) -> anyhow::Result<(Arc<VirtioFsVolume>, VirtioFsInode, lx::Stat)> {
    let resolved;
    let (directory, exposed_file, policy) = if file {
        anyhow::ensure!(
            *policy == SubtreePolicy::default(),
            "a microVM virtio-fs file child takes no denied, allowed, or writable paths"
        );
        let context = || {
            format!(
                "failed to resolve microVM virtio-fs file {}",
                root_path.display()
            )
        };
        // The volume must find the file whose identity the child has in that
        // file's directory, by its name: a bare name's parent is empty, and a
        // symbolic link at the path's end names the link, so such a link is
        // resolved to its final target. Any other path is only made
        // absolute, so that it keeps the name that it gives, which
        // canonicalization could change, as it turns a Windows path to the
        // default stream of a file, `file::$DATA`, into the file's.
        let link = std::fs::symlink_metadata(root_path)
            .with_context(context)?
            .is_symlink();
        #[expect(
            clippy::disallowed_methods,
            reason = "a link at the path's end must lead to its final target, which the child's identity names"
        )]
        let path = if link {
            std::fs::canonicalize(root_path)
        } else {
            std::path::absolute(root_path)
        };
        resolved = path.with_context(context)?;
        let (Some(directory), Some(name)) = (resolved.parent(), resolved.file_name()) else {
            anyhow::bail!(
                "microVM virtio-fs file {} has no host directory",
                root_path.display()
            );
        };
        anyhow::ensure!(
            validate_relative_path(Path::new(name), true).is_ok(),
            "microVM virtio-fs file {} has a name with `\\` or `:`, which no microVM path may contain",
            resolved.display()
        );
        let exposed_file = PathBuf::from(name);
        let policy = SubtreePolicy::new(
            vec![PathBuf::new()],
            vec![exposed_file.clone()],
            Vec::new(),
            read_only,
        )?;
        (directory, Some(exposed_file), policy)
    } else {
        (root_path, None, policy.clone())
    };
    let mut mount_options = LxVolumeOptions::new();
    mount_options
        .readonly(read_only)
        .sandbox(true)
        .confine_paths(true);
    #[cfg(windows)]
    mount_options.record_creation_owner();
    let volume = mount_options.new_volume(directory)?;
    let mut pinned_identities = HashMap::new();
    for (path, reachable_at) in policy.pinned_paths() {
        let stat = volume.lstat(&path)?;
        if reachable_at.is_some() && stat.mode & lx::S_IFMT != lx::S_IFDIR {
            anyhow::bail!(
                "microVM virtio-fs path {} leads to an allowed path but is not a directory",
                path.display()
            );
        }
        // An object pinned at two paths, such as through a bind mount, is
        // reachable at neither.
        pinned_identities
            .entry((stat.device_nr, stat.inode_nr))
            .and_modify(|pinned: &mut Option<PathBuf>| {
                if *pinned != reachable_at {
                    *pinned = None;
                }
            })
            .or_insert(reachable_at);
    }
    let volume = Arc::new(VirtioFsVolume::new_with_strict_paths(
        volume,
        volume_id,
        read_only,
        true,
        policy,
        pinned_identities,
        exposed_file,
    )?);
    let root_entry = volume.root_entry().to_owned();
    let (root_inode, root_stat) = VirtioFsInode::new(Arc::clone(&volume), root_entry)?;
    Ok((volume, root_inode, root_stat))
}

/// Returns the error of a save whose nodes `first` and `second` share a name or
/// the dedup key of one host object in one volume, which a restore cannot tell
/// apart, as after the host gave the inode number of an object that the guest
/// holds to an object of another type, and then to one of the held object's
/// type again, while the guest looked up each.
fn nodes_of_one_object(first: u64, second: u64) -> anyhow::Error {
    anyhow::anyhow!(
        "nodes {} and {} name one host object, as after the host replaced an object that \
         the guest holds by one with its inode number; the guest must release one of them \
         before a save",
        first.min(second),
        first.max(second)
    )
}

impl VirtioFs {
    /// Creates a filesystem attachment for the fixed microVM profile.
    ///
    /// `root_path` is deliberately consumed only while opening the attachment;
    /// it is not retained in the filesystem state or in a saved-state blob.
    pub fn new_microvm(
        root_path: impl AsRef<Path>,
        profile: MicroVmVirtioFsProfile,
    ) -> anyhow::Result<Self> {
        let root_path = root_path.as_ref();
        anyhow::ensure!(
            !profile.is_aggregate(),
            "microVM aggregate virtio-fs requires one host root per child"
        );
        profile.validate_root_path(root_path)?;
        let (_, root_inode, root_stat) = open_microvm_volume(
            root_path,
            profile.is_readonly(),
            profile.subtree_policy(),
            0,
            false,
        )?;
        profile.validate_opened_root(root_path, &root_stat)?;
        let caller_identity = match profile.owner_mode() {
            MicroVmOwnerMode::Vmm => None,
            MicroVmOwnerMode::Caller => Some(CallerIdentity::for_export_root_owner(
                root_stat.uid,
                root_stat.gid,
            )?),
        };
        let mut inodes = InodeMap::new(false);
        if inodes.insert(root_inode)?.1 != FUSE_ROOT_ID {
            anyhow::bail!("microVM virtio-fs root received an invalid node ID");
        }
        Ok(Self {
            inner: Arc::new(VirtioFsInner {
                inodes: RwLock::new(inodes),
                files: RwLock::new(HandleMap::new()),
                directory_snapshot_budget: Default::default(),
                mode: VirtioFsMode::Direct,
                microvm_profile: Some(profile),
                caller_identity,
                negotiation: RwLock::new(FuseNegotiation::default()),
            }),
        })
    }

    /// Creates an aggregate filesystem attachment for the fixed microVM
    /// profile. Node 1 is a synthetic, read-only directory that only the
    /// guest's root may enter, and each of `root_paths`, in the order of the
    /// profile's children, is the child of that name, with the child's own
    /// access policy: the host directory, or the regular file of a child that
    /// exposes a file, that the path resolves to, as the child's identity
    /// does, from the current directory and through symbolic links. The name
    /// of such a file must not contain `\` or `:`, which no microVM path may
    /// contain.
    ///
    /// Like [`Self::new_microvm`], the paths are consumed only while opening
    /// the attachment.
    pub fn new_microvm_aggregate(
        root_paths: &[impl AsRef<Path>],
        profile: MicroVmVirtioFsProfile,
    ) -> anyhow::Result<Self> {
        anyhow::ensure!(
            profile.is_aggregate(),
            "microVM virtio-fs with one host root is not an aggregate"
        );
        anyhow::ensure!(
            root_paths.len() == profile.children().len(),
            "microVM aggregate virtio-fs requires one host root per child"
        );
        let mut children = Vec::with_capacity(root_paths.len());
        let mut root_owner = None;
        for (index, (child, root_path)) in profile.children().iter().zip(root_paths).enumerate() {
            let root_path = root_path.as_ref();
            child
                .validate_root_path(root_path)
                .with_context(|| format!("microVM aggregate child '{}'", child.name()))?;
            let volume_id = u32::try_from(index + 1).context("too many aggregate children")?;
            let (volume, _, root_stat) = open_microvm_volume(
                root_path,
                child.is_readonly(),
                child.subtree_policy(),
                volume_id,
                child.is_file(),
            )?;
            child
                .validate_opened_root(root_path, &root_stat)
                .with_context(|| format!("microVM aggregate child '{}'", child.name()))?;
            // Caller ownership squashes guest root to one host identity, so
            // every child root must have the same owner.
            let owner = (root_stat.uid, root_stat.gid);
            anyhow::ensure!(
                profile.owner_mode() == MicroVmOwnerMode::Vmm
                    || root_owner.is_none_or(|root_owner| root_owner == owner),
                "microVM aggregate caller ownership requires every child root to have the same owner"
            );
            root_owner = Some(owner);
            children.push((child.name().to_owned(), volume));
        }
        let caller_identity = match (profile.owner_mode(), root_owner) {
            (MicroVmOwnerMode::Caller, Some((uid, gid))) => {
                Some(CallerIdentity::for_export_root_owner(uid, gid)?)
            }
            _ => None,
        };
        Ok(Self {
            inner: Arc::new(VirtioFsInner {
                inodes: RwLock::new(InodeMap::new(true)),
                files: RwLock::new(HandleMap::new()),
                directory_snapshot_budget: Default::default(),
                mode: VirtioFsMode::Aggregate(AggregateState::with_children(children)),
                microvm_profile: Some(profile),
                caller_identity,
                negotiation: RwLock::new(FuseNegotiation::default()),
            }),
        })
    }

    pub(crate) fn microvm_profile(&self) -> Option<&MicroVmVirtioFsProfile> {
        self.inner.microvm_profile.as_ref()
    }

    /// Returns the mapping of guest callers to host identities, if requests
    /// run as their callers.
    pub(crate) fn caller_identity(&self) -> Option<CallerIdentity> {
        self.inner.caller_identity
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
        options: i32,
    ) -> lx::Result<()> {
        if !self.is_microvm() {
            return Ok(());
        }
        match parent.lookup_child(name) {
            Ok((inode, _)) => {
                self.check_create_existing(&inode, options)?;
                self.preflight_inode_insert(&inode)
            }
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
        exchange: bool,
    ) -> lx::Result<()> {
        if self.is_microvm() {
            self.inner
                .inodes
                .read()
                .preflight_microvm_rename(volume_id, old, new, exchange)
        } else {
            Ok(())
        }
    }

    pub(crate) fn preflight_file_insert(&self) -> lx::Result<()> {
        let files = self.inner.files.read();
        validate_file_insert(self, &files)
    }

    pub(crate) fn save_microvm_state(
        &self,
        profile: &MicroVmVirtioFsProfile,
        session_state: SessionState,
    ) -> anyhow::Result<SavedState> {
        anyhow::ensure!(
            self.microvm_profile() == Some(profile),
            "virtio-fs attachment does not match the microVM profile"
        );
        anyhow::ensure!(
            self.inner.aggregate().is_some() == profile.is_aggregate(),
            "virtio-fs attachment layout does not match the microVM profile"
        );

        let (inodes, node_ids, next_node_id) = {
            let inodes = self.inner.inodes.read();
            anyhow::ensure!(inodes.inodes_by_node_id.values.len() <= MAX_INODES);
            let mut saved = Vec::with_capacity(inodes.inodes_by_node_id.values.len());
            let mut node_ids = HashMap::with_capacity(inodes.inodes_by_node_id.values.len());
            let mut alias_count = 0usize;
            let mut alias_bytes = 0usize;
            // A restore keys the nodes of each volume by their names and by
            // their dedup keys, so no two nodes of one volume may share either.
            let mut alias_nodes = HashMap::new();
            let mut object_nodes = HashMap::new();
            for (&node_id, inode) in &inodes.inodes_by_node_id.values {
                let aliases = inode.aliases();
                anyhow::ensure!(
                    !aliases.is_empty() && aliases.len() <= MAX_ALIASES_PER_INODE,
                    "inode has no bounded reopenable aliases"
                );
                alias_count = alias_count
                    .checked_add(aliases.len())
                    .context("saved alias count overflow")?;
                anyhow::ensure!(alias_count <= MAX_ALIASES, "saved alias table is too large");
                let volume = inode.volume();
                // A restore binds the node only to its own object, which the
                // node's guest inode number numbers, so every name must still
                // reach that object rather than one that the host has put in
                // its place.
                let object_identity = inode.object_identity();
                let mut relative_aliases = Vec::with_capacity(aliases.len());
                for alias in aliases {
                    validate_relative_path(&alias, true)
                        .map_err(anyhow::Error::from)
                        .context("inode has an unsafe relative alias")?;
                    let stat = validate_reopenable_alias(&volume, &alias)
                        .context("inode alias cannot be revalidated for save")?;
                    validate_identity(&stat, &object_identity).with_context(|| {
                        format!(
                            "node {node_id} (guest inode {}) has a name that reaches another \
                             host object, as after the host replaced an object that the \
                             guest holds; the guest must release the object before a save",
                            inode.guest_inode_nr()
                        )
                    })?;
                    if let Some(other) =
                        alias_nodes.insert((inode.volume_id(), alias.clone()), node_id)
                    {
                        return Err(nodes_of_one_object(other, node_id));
                    }
                    let alias = encode_relative_path(&alias)?;
                    alias_bytes = alias_bytes
                        .checked_add(alias.len())
                        .context("saved alias bytes overflow")?;
                    anyhow::ensure!(
                        alias_bytes <= MAX_ALIAS_BYTES,
                        "saved aliases exceed the aggregate byte bound"
                    );
                    relative_aliases.push(alias);
                }
                if let Some(other) = object_nodes.insert(inode.dedup_key(), node_id) {
                    return Err(nodes_of_one_object(other, node_id));
                }
                saved.push(SavedInode {
                    node_id,
                    volume_id: inode.volume_id(),
                    relative_aliases,
                    lookup_count: inode.lookup_count(),
                    guest_inode_id: inode.guest_inode_nr(),
                    object_identity,
                });
                anyhow::ensure!(
                    node_ids
                        .insert(Arc::as_ptr(inode) as usize, node_id)
                        .is_none(),
                    "duplicate inode identity in inode table"
                );
            }
            (saved, node_ids, inodes.inodes_by_node_id.next_handle)
        };

        let handles = {
            let files = self.inner.files.read();
            anyhow::ensure!(files.values.len() <= MAX_HANDLES);
            let mut saved = Vec::with_capacity(files.values.len());
            let mut directory_entry_count = 0usize;
            let mut directory_bytes = 0usize;
            for (&handle_id, file) in &files.values {
                let node_id = *node_ids
                    .get(&(std::ptr::from_ref(file.inode()) as usize))
                    .context("open handle refers to an untracked inode")?;
                let stat = file
                    .object_stat()
                    .map_err(anyhow::Error::from)
                    .context("open handle cannot be revalidated for save")?;
                // A restore reopens the handle by its node's names, which reach
                // the node's own object.
                validate_identity(&stat, &file.inode().object_identity()).with_context(|| {
                    format!(
                        "handle {handle_id} of node {node_id} reaches another host object than \
                         the node, as after the guest opened the node while the host had \
                         replaced its object; the guest must close the handle before a save"
                    )
                })?;
                let snapshot_entries = file.directory_entries();
                let directory_snapshot_built = file.directory_snapshot_built();
                anyhow::ensure!(
                    directory_snapshot_built || snapshot_entries.is_empty(),
                    "uninitialized directory snapshot retained entries"
                );
                VirtioFsFile::validate_directory_entries(&snapshot_entries)
                    .map_err(anyhow::Error::from)
                    .context("directory enumeration state is invalid")?;
                directory_entry_count = directory_entry_count
                    .checked_add(snapshot_entries.len())
                    .context("saved directory entry count overflow")?;
                anyhow::ensure!(
                    directory_entry_count <= MAX_DIRECTORY_ENTRIES,
                    "saved directory entries exceed the aggregate bound"
                );
                for entry in &snapshot_entries {
                    directory_bytes = directory_bytes
                        .checked_add(entry.name.len())
                        .context("saved directory bytes overflow")?;
                }
                anyhow::ensure!(
                    directory_bytes <= MAX_DIRECTORY_BYTES,
                    "saved directory entries exceed the aggregate byte bound"
                );
                saved.push(SavedHandle {
                    handle_id,
                    node_id,
                    open_flags: file.open_flags(),
                    kind: stat.mode & lx::S_IFMT,
                    object_identity: saved_identity(&stat),
                    directory_entries: snapshot_entries,
                    directory_snapshot_built,
                });
            }
            saved
        };

        let negotiation = fuse_negotiation_from_session(session_state);
        anyhow::ensure!(
            *self.inner.negotiation.read() == negotiation,
            "FUSE session and filesystem negotiation state disagree"
        );
        // An aggregate's children record their own policies.
        let policy = profile.subtree_policy();
        let (denied_paths, allowed_paths, writable_paths) = if profile.is_aggregate() {
            (Vec::new(), Vec::new(), Vec::new())
        } else {
            (
                saved_policy_paths(policy.denied_paths()),
                saved_policy_paths(policy.allowed_paths()),
                saved_policy_paths(policy.writable_paths()),
            )
        };
        Ok(SavedState {
            schema_version: SCHEMA_VERSION,
            attachment_id: profile.attachment_id().to_owned(),
            access_mode: match profile.access_mode() {
                super::profile::MicroVmAccessMode::ReadOnly => 1,
                super::profile::MicroVmAccessMode::ReadWrite => 2,
            },
            request_queues: profile.request_queues(),
            shared_memory_size: 0,
            packed_rings: false,
            direct_io: profile.direct_io(),
            entry_cache_timeout_ns: profile.entry_cache_timeout().as_nanos() as u64,
            attribute_cache_timeout_ns: profile.attribute_cache_timeout().as_nanos() as u64,
            negotiation: saved_negotiation(session_state),
            next_node_id,
            next_handle_id: self.inner.files.read().next_handle,
            inodes,
            handles,
            attachment_root_identity: profile.root_identity().to_vec(),
            maximum_request_size: MAX_FUSE_REQUEST_BYTES as u32,
            dormant: false,
            caller_identity: profile.owner_mode() == MicroVmOwnerMode::Caller,
            denied_paths,
            allowed_paths,
            writable_paths,
            aggregate_children: saved_aggregate_children(profile),
        })
    }

    pub(crate) fn restore_microvm_state(
        &self,
        profile: &MicroVmVirtioFsProfile,
        state: SavedState,
        session: &Session,
    ) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.microvm_profile() == Some(profile),
            "virtio-fs attachment does not match the microVM profile"
        );
        validate_microvm_state(&state, profile)?;
        let session_state = session_state_from_saved(&state.negotiation)?;

        // The volumes of the attachment, by ID. The root identity of each
        // aggregate child was checked against the profile, which the saved
        // state matches, when the attachment was opened.
        let volumes: HashMap<u32, Arc<VirtioFsVolume>> = match self.inner.aggregate() {
            Some(aggregate) => aggregate
                .child_volumes()
                .into_iter()
                .map(|volume| (volume.id(), volume))
                .collect(),
            None => {
                let current_root = self.get_inode(FUSE_ROOT_ID).map_err(anyhow::Error::from)?;
                let current_root_stat = current_root
                    .object_stat()
                    .map_err(anyhow::Error::from)
                    .context("restore attachment root cannot be inspected")?;
                let saved_root = state
                    .inodes
                    .iter()
                    .find(|inode| inode.node_id == FUSE_ROOT_ID)
                    .context("saved state does not contain a root inode")?;
                validate_identity(&current_root_stat, &saved_root.object_identity)
                    .context("restore attachment root identity does not match")?;
                HashMap::from([(0, current_root.volume())])
            }
        };

        let mut restored_inodes = InodeMap::new(profile.is_aggregate());
        let mut node_ids = HashSet::with_capacity(state.inodes.len());
        let mut alias_paths = HashSet::new();
        // Whether the saved nodes key the inode numbers of objects on other
        // host devices than their volumes' roots, if any node shows it.
        let mut device_keys = None;
        for saved in &state.inodes {
            anyhow::ensure!(node_ids.insert(saved.node_id), "duplicate saved inode ID");
            let volume = volumes
                .get(&saved.volume_id)
                .context("saved inode belongs to an unknown volume")?;
            let volume_root = if profile.is_aggregate() {
                saved.relative_aliases.first().is_some_and(Vec::is_empty)
            } else {
                saved.node_id == FUSE_ROOT_ID
            };
            let mut aliases = Vec::with_capacity(saved.relative_aliases.len());
            let mut first_stat = None;
            for saved_alias in &saved.relative_aliases {
                let path = super::state::decode_relative_path(saved_alias)?;
                validate_relative_path(&path, true).map_err(anyhow::Error::from)?;
                if volume_root {
                    anyhow::ensure!(
                        path.as_os_str().is_empty(),
                        "root inode has a non-root alias"
                    );
                } else {
                    anyhow::ensure!(
                        !path.as_os_str().is_empty(),
                        "non-root inode has a root alias"
                    );
                }
                anyhow::ensure!(
                    alias_paths.insert((saved.volume_id, path.clone())),
                    "saved aliases are duplicated or ambiguous"
                );
                let stat = validate_reopenable_alias(volume, &path)
                    .context("saved inode alias cannot be reopened")?;
                validate_identity(&stat, &saved.object_identity)
                    .context("saved inode identity does not match the attachment")?;
                if first_stat.is_none() {
                    first_stat = Some(stat);
                }
                aliases.push(path);
            }
            let stat = first_stat.context("saved inode has no reopenable aliases")?;
            // A release that numbered objects by inode number alone saved the
            // objects of other host devices than their volumes' roots without
            // their devices' keys. The attachment then keeps numbering every
            // object so, as the guest knows them, so all nodes must agree.
            let keyed_ino = volume.map_inode_keyed(stat.device_nr, stat.inode_nr, true);
            let unkeyed_ino = volume.map_inode_keyed(stat.device_nr, stat.inode_nr, false);
            anyhow::ensure!(
                saved.guest_inode_id == keyed_ino || saved.guest_inode_id == unkeyed_ino,
                "saved guest inode ID does not match the attachment"
            );
            if keyed_ino != unkeyed_ino {
                let keyed = saved.guest_inode_id == keyed_ino;
                anyhow::ensure!(
                    *device_keys.get_or_insert(keyed) == keyed,
                    "saved guest inode IDs number objects both with and without device keys"
                );
            }
            let mut inode =
                VirtioFsInode::from_saved(Arc::clone(volume), aliases, saved.lookup_count, &stat)
                    .map_err(anyhow::Error::from)?;
            inode.set_guest_inode_nr(saved.guest_inode_id);
            let key = inode.dedup_key();
            anyhow::ensure!(
                !restored_inodes.inodes_by_key.contains_key(&key),
                "saved inode aliases are ambiguous"
            );
            let inode = Arc::new(inode);
            restored_inodes
                .inodes_by_node_id
                .values
                .insert(saved.node_id, Arc::clone(&inode));
            restored_inodes
                .inodes_by_key
                .insert(key, (inode, saved.node_id));
        }
        restored_inodes.inodes_by_node_id.next_handle = state.next_node_id;

        // The restored handles replace the current ones, so their directory
        // snapshots take a budget of their own, which replaces the current
        // handles' budget with them.
        let directory_snapshot_budget = Arc::new(DirectorySnapshotBudget::default());
        // As the node table does, the handle table keeps a new table's first
        // handle, so that a reset or FUSE_DESTROY numbers handles from 1 again.
        let mut restored_files = HandleMap::new();
        restored_files.next_handle = state.next_handle_id;
        let mut handle_ids = HashSet::with_capacity(state.handles.len());
        for saved in &state.handles {
            anyhow::ensure!(
                handle_ids.insert(saved.handle_id),
                "duplicate saved handle ID"
            );
            let inode = restored_inodes
                .get(saved.node_id)
                .context("saved handle refers to an unknown inode")?;
            let reopen_flags = reopen_flags(saved.open_flags)?;
            // The host open applies O_NOFOLLOW and O_CLOEXEC itself, and
            // rejects them like the other guest-only flags.
            let host_options = reopen_flags as i32
                & !(lx::O_NOFOLLOW | lx::O_LARGEFILE | lx::O_CLOEXEC | lx::O_NOCTTY);
            let file = inode
                .open(host_options)
                .map_err(anyhow::Error::from)
                .context("saved handle cannot be reopened")?;
            let stat = file
                .object_stat()
                .map_err(anyhow::Error::from)
                .context("reopened handle cannot be inspected")?;
            validate_identity(&stat, &saved.object_identity)
                .context("reopened handle identity does not match")?;
            anyhow::ensure!(
                stat.mode & lx::S_IFMT == saved.kind,
                "reopened handle kind does not match"
            );
            file.restore_directory_snapshot(
                &directory_snapshot_budget,
                saved.directory_snapshot_built,
                saved.directory_entries.clone(),
            )
            .map_err(anyhow::Error::from)
            .context("saved directory snapshot is invalid")?;
            restored_files
                .values
                .insert(saved.handle_id, Arc::new(file));
        }

        session
            .restore_state(session_state)
            .map_err(anyhow::Error::from)
            .context("saved FUSE negotiation cannot be restored")?;
        // A snapshot that holds no object of another device than its volume's
        // root does not show how its release numbered them, so they get keys.
        let device_keys = device_keys.unwrap_or(true);
        for volume in volumes.values() {
            volume.set_device_keys(device_keys);
        }
        *self.inner.inodes.write() = restored_inodes;
        *self.inner.directory_snapshot_budget.write() = directory_snapshot_budget;
        *self.inner.files.write() = restored_files;
        *self.inner.negotiation.write() = fuse_negotiation_from_session(session_state);
        Ok(())
    }
}
