// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use crate::file::VirtioFsFile;
use crate::util;
use fuse::protocol::*;
use lx::LxStr;
use lx::LxString;
use lxutil::LxCreateOptions;
use lxutil::LxVolume;
use lxutil::PathBufExt;
use parking_lot::RwLock;
use std::collections::BTreeSet;
use std::ffi::OsStr;
#[cfg(windows)]
use std::ffi::OsString;
use std::ops::Deref;
use std::path::Path;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;

/// Multiplier used to spread a volume id across the 64-bit inode space when
/// namespacing inode numbers (see [`namespace_ino`]). It is the 64-bit
/// golden-ratio constant, chosen because it has good bit-mixing properties.
const INO_NAMESPACE_MULTIPLIER: u64 = 0x9E37_79B9_7F4A_7C15;

/// XORs a per-volume key into a raw host inode number to reduce the likelihood
/// of cross-volume `st_ino` collisions under the shared FUSE superblock.
///
/// `volume_id == 0` (direct/single-root mode) returns `raw` unchanged. For
/// aggregated volumes the transform is a bijection within each volume
/// (preserving hard-link identity) and uses the full 64-bit inode space, so it
/// never overflows and imposes no limit on the number of volumes. Cross-volume
/// collisions are still possible when two volumes happen to have inode numbers
/// whose XOR equals the difference of their volume keys.
pub(crate) fn namespace_ino(volume_id: u32, raw: lx::ino_t) -> lx::ino_t {
    if volume_id == 0 {
        return raw;
    }
    raw ^ u64::from(volume_id).wrapping_mul(INO_NAMESPACE_MULTIPLIER)
}

pub(crate) struct VirtioFsVolume {
    volume: Arc<LxVolume>,
    id: u32,
    readonly: bool,
    stable_file_ids: bool,
    // Lookups/creates publish the name they resolved before a concurrent
    // unlink or rename can remove it. Independent volumes do not serialize.
    pub(crate) namespace: RwLock<()>,
}

impl VirtioFsVolume {
    pub(crate) fn new(volume: LxVolume, id: u32, readonly: bool) -> Self {
        let stable_file_ids = volume.supports_stable_file_id();
        Self {
            volume: Arc::new(volume),
            id,
            readonly,
            stable_file_ids,
            namespace: RwLock::new(()),
        }
    }

    pub(crate) fn id(&self) -> u32 {
        self.id
    }

    pub(crate) fn readonly(&self) -> bool {
        self.readonly
    }

    pub(crate) fn supports_stable_file_id(&self) -> bool {
        self.stable_file_ids
    }

    pub(crate) fn path_case_sensitivity(&self, path: &Path) -> lx::Result<Vec<bool>> {
        let mut prefix = PathBuf::new();
        let mut case_sensitivity = Vec::new();
        for component in path.components() {
            if let std::path::Component::Normal(name) = component {
                case_sensitivity.push(self.directory_is_case_sensitive(&prefix)?);
                prefix.push(name);
            }
        }
        Ok(case_sensitivity)
    }

    fn directory_is_case_sensitive(&self, path: &Path) -> lx::Result<bool> {
        self.is_case_sensitive_dir(path)
    }

    pub(crate) fn paths_equal(
        &self,
        first: &Path,
        second: &Path,
        case_sensitivity: &[bool],
    ) -> bool {
        let first = first.components().collect::<Vec<_>>();
        let second = second.components().collect::<Vec<_>>();
        first.len() == second.len()
            && first.iter().zip(second).enumerate().all(|(index, (a, b))| {
                if case_sensitivity.get(index).copied().unwrap_or(true) {
                    a.as_os_str() == b.as_os_str()
                } else {
                    components_equal_case_insensitive(a.as_os_str(), b.as_os_str())
                }
            })
    }

    /// Returns whether `first` and `second` both name one host object, such as
    /// two hard links of a file. A volume without stable file IDs cannot tell.
    pub(crate) fn names_one_object(&self, first: &Path, second: &Path) -> bool {
        let identity = |path: &Path| {
            self.lstat(path)
                .ok()
                .map(|stat| (stat.device_nr, stat.inode_nr))
        };
        self.supports_stable_file_id()
            && identity(first).is_some_and(|first| identity(second) == Some(first))
    }

    pub(crate) fn map_inode(&self, raw: lx::ino_t) -> lx::ino_t {
        namespace_ino(self.id, raw)
    }
}

impl Deref for VirtioFsVolume {
    type Target = LxVolume;

    fn deref(&self) -> &Self::Target {
        &self.volume
    }
}

/// Key used to deduplicate inodes in the `InodeMap` so that repeated lookups of
/// the same host file return a single, stable FUSE node id.
///
/// Volumes that report stable inode numbers key by `(volume_id, inode_nr)`.
/// Volumes that recycle inode numbers (FAT/exFAT) cannot trust the inode
/// number as an identity, so they key by `(volume_id, path)` instead — a given
/// path then maps to one node id across lookups while its file type is unchanged,
/// even though the host inode number is not reliable.
#[derive(Clone, PartialEq, Eq, Hash)]
pub(crate) enum DedupKey {
    /// `(volume_id, host_inode_number)`, for stable-id volumes.
    Ino(u32, lx::ino_t),
    /// `(volume_id, host_path)`, for volumes that recycle inode numbers.
    Path(u32, PathBuf),
}

#[derive(Clone)]
pub(crate) enum AliasChange {
    Keep,
    Remove,
    Move(PathBuf),
    MoveUnverified(PathBuf),
}

impl AliasChange {
    pub fn remove_under(path: &Path, removed: &Path, case_sensitivity: &[bool]) -> Self {
        if strip_prefix_with_case(path, removed, case_sensitivity).is_some() {
            Self::Remove
        } else {
            Self::Keep
        }
    }

    pub fn rename(
        path: &Path,
        old: &Path,
        new: &Path,
        exchange: bool,
        old_case_sensitivity: &[bool],
        new_case_sensitivity: &[bool],
    ) -> Self {
        let (base, suffix) =
            if let Some(suffix) = strip_prefix_with_case(path, old, old_case_sensitivity) {
                (new, suffix)
            } else if let Some(suffix) = strip_prefix_with_case(path, new, new_case_sensitivity) {
                if !exchange {
                    return Self::Remove;
                }
                (old, suffix)
            } else {
                return Self::Keep;
            };
        // Joining an empty suffix adds a trailing separator and makes the
        // host resolve the renamed entry itself as a directory.
        Self::Move(if suffix.as_os_str().is_empty() {
            base.to_owned()
        } else {
            base.join(suffix)
        })
    }
}

fn strip_prefix_with_case(
    path: &Path,
    prefix: &Path,
    case_sensitivity: &[bool],
) -> Option<PathBuf> {
    let path_components = path.components().collect::<Vec<_>>();
    let prefix_components = prefix.components().collect::<Vec<_>>();
    if prefix_components.len() > path_components.len()
        || !prefix_components
            .iter()
            .zip(&path_components)
            .enumerate()
            .all(|(index, (prefix, path))| {
                if case_sensitivity.get(index).copied().unwrap_or(true) {
                    prefix.as_os_str() == path.as_os_str()
                } else {
                    components_equal_case_insensitive(prefix.as_os_str(), path.as_os_str())
                }
            })
    {
        return None;
    }

    let mut suffix = PathBuf::new();
    for component in path_components.iter().skip(prefix_components.len()) {
        suffix.push(component.as_os_str());
    }
    Some(suffix)
}

#[cfg(windows)]
// UNSAFETY: RtlUpcaseUnicodeChar maps one UTF-16 code unit and takes no pointers.
#[expect(unsafe_code)]
fn windows_upcase_code_unit(code_unit: u16) -> u16 {
    // SAFETY: This routine maps one UTF-16 code unit and takes no pointers.
    let upcased =
        unsafe { windows_sys::Wdk::System::SystemServices::RtlUpcaseUnicodeChar(code_unit) };
    if upcased != code_unit {
        return upcased;
    }

    // The OS upcase table can leave Unicode case equivalents such as final sigma unchanged.
    let Some(character) = char::from_u32(u32::from(code_unit)) else {
        return code_unit;
    };
    let mut mapped = character.to_uppercase();
    let Some(first) = mapped.next() else {
        return code_unit;
    };
    if mapped.next().is_some() {
        return code_unit;
    }
    u16::try_from(u32::from(first)).unwrap_or(code_unit)
}

#[cfg(windows)]
fn windows_case_key(name: &OsStr) -> OsString {
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::ffi::OsStringExt;

    let uppercase = name
        .encode_wide()
        .map(windows_upcase_code_unit)
        .collect::<Vec<_>>();
    OsString::from_wide(&uppercase)
}

fn components_equal_case_insensitive(first: &OsStr, second: &OsStr) -> bool {
    #[cfg(windows)]
    {
        windows_case_key(first) == windows_case_key(second)
    }
    #[cfg(not(windows))]
    {
        first == second
    }
}

pub(crate) fn path_index_key(path: &Path) -> PathBuf {
    let mut key = PathBuf::new();
    for component in path.components() {
        let name = component.as_os_str();
        #[cfg(windows)]
        {
            key.push(windows_case_key(name));
            continue;
        }
        #[cfg(not(windows))]
        {
            key.push(name);
        }
    }
    key
}

struct InodePaths {
    // Operations use the most recently looked-up name while it survives.
    primary: Option<PathBuf>,
    others: BTreeSet<PathBuf>,
    unverified: BTreeSet<PathBuf>,
}

/// Implements inode callbacks for virtio-fs.
pub struct VirtioFsInode {
    pub(crate) volume: Arc<VirtioFsVolume>,
    paths: RwLock<InodePaths>,
    lookup_count: AtomicU64,
    inode_nr: lx::ino_t,
    file_type: lx::mode_t,
    /// This inode's number as reported to the guest: its namespaced inode
    /// number under the shared superblock.
    guest_inode_nr: lx::ino_t,
}

impl VirtioFsInode {
    /// Create a new inode for the specified path.
    pub fn new(volume: Arc<VirtioFsVolume>, path: PathBuf) -> lx::Result<(Self, lx::Stat)> {
        let stat = volume.lstat(&path)?;
        let inode = Self::with_attr(volume, path, &stat);
        Ok((inode, stat))
    }

    /// Create a new inode for the specified path, with previously retrieved attributes.
    pub fn with_attr(volume: Arc<VirtioFsVolume>, path: PathBuf, stat: &lx::Stat) -> Self {
        let guest_inode_nr = volume.map_inode(stat.inode_nr);
        Self {
            volume,
            paths: RwLock::new(InodePaths {
                primary: Some(path),
                others: BTreeSet::new(),
                unverified: BTreeSet::new(),
            }),
            lookup_count: AtomicU64::new(1),
            inode_nr: stat.inode_nr,
            file_type: stat.mode & lx::S_IFMT,
            guest_inode_nr,
        }
    }

    /// Return the files inode number as reported by the underlying file system.
    ///
    /// N.B. This may be different from its FUSE node ID.
    pub fn inode_nr(&self) -> lx::ino_t {
        self.inode_nr
    }

    /// Returns this inode's file type, without permission bits.
    pub(crate) fn file_type(&self) -> lx::mode_t {
        self.file_type
    }

    /// Return the identifier of the aggregated volume this inode belongs to.
    pub fn volume_id(&self) -> u32 {
        self.volume.id()
    }

    /// Whether this inode's volume is read-only.
    pub fn readonly(&self) -> bool {
        self.volume.readonly()
    }

    /// This inode's own number as reported to the guest: its namespaced inode
    /// number under the shared superblock. Fixed for the inode's lifetime.
    pub(crate) fn guest_inode_nr(&self) -> lx::ino_t {
        self.guest_inode_nr
    }

    /// Maps a raw host inode number from this inode's volume for guest use. For
    /// numbers belonging to *other* inodes in the same volume (e.g. readdir
    /// child entries); for this inode's own number use [`Self::guest_inode_nr`].
    pub(crate) fn guest_ino(&self, raw: lx::ino_t) -> lx::ino_t {
        self.volume.map_inode(raw)
    }

    /// Builds a `fuse_attr` from a stat *of this inode*, reporting its cached
    /// guest-visible inode number.
    ///
    /// `stat` must describe this inode; to report a different inode's
    /// attributes (e.g. a hard-link target) call this on that inode.
    pub(crate) fn attr_from_stat(&self, stat: &lx::Stat) -> fuse_attr {
        let mut attr = util::stat_to_fuse_attr(stat);
        attr.ino = self.guest_inode_nr;
        attr
    }

    /// Builds a `fuse_statx` from a statx *of this inode*, reporting its cached
    /// guest-visible inode number.
    pub(crate) fn statx_from(&self, statx: &lx::StatEx) -> fuse_statx {
        let mut sx = util::statx_to_fuse_statx(statx);
        sx.ino = self.guest_inode_nr;
        sx
    }

    /// Increments the lookup count.
    pub fn lookup(&self, new_path: PathBuf) {
        self.lookup_count.fetch_add(1, Ordering::AcqRel);
        let mut paths = self.paths.write();
        paths.unverified.remove(&new_path);
        if paths.primary.as_ref() != Some(&new_path) {
            paths.others.remove(&new_path);
            if let Some(previous) = paths.primary.replace(new_path) {
                paths.others.insert(previous);
            }
        }
    }

    /// Increments the lookup count without updating the path.
    ///
    /// This is used when returning an existing inode in a FUSE reply (e.g., for hard links)
    /// where the kernel will track the reference and later send a forget.
    pub fn inc_lookup(&self) {
        self.lookup_count.fetch_add(1, Ordering::AcqRel);
    }

    /// Decrements the lookup count, and returns the new count.
    pub fn forget(&self, node_id: u64, lookup_count: u64) -> u64 {
        let old_count =
            self.lookup_count
                .update(Ordering::AcqRel, Ordering::Acquire, |old_count| {
                    if lookup_count > old_count {
                        tracing::warn!(node_id, "Too many forgets for inode");
                    }
                    old_count.saturating_sub(lookup_count)
                });
        old_count.saturating_sub(lookup_count)
    }

    /// Performs a lookup for a child of this inode.
    pub fn lookup_child(&self, name: &LxStr) -> lx::Result<(VirtioFsInode, fuse_attr)> {
        let path = self.child_path(name)?;
        let (inode, stat) = VirtioFsInode::new(Arc::clone(&self.volume), path)?;
        let attr = inode.attr_from_stat(&stat);
        Ok((inode, attr))
    }

    /// Retrieves the attributes of this inode.
    pub fn get_attr(&self) -> lx::Result<fuse_attr> {
        let stat = self.volume.lstat(&*self.get_path()?)?;
        Ok(self.attr_from_stat(&stat))
    }

    /// Validates directory policy against the object being enumerated.
    pub(crate) fn check_directory_handle(&self, file: &lxutil::LxFile) -> lx::Result<()> {
        let path = self.get_path()?;
        let stat = self.volume.lstat(&*path)?;
        // The share root is captured by the volume, not resolved by a mutable pathname.
        if path.as_os_str().is_empty() {
            return Ok(());
        }
        // Guest inode numbers are cached and cannot establish host object identity.
        // Fail closed when the volume cannot supply a reliable identity.
        if !self.volume.supports_stable_file_id()
            || stat.inode_nr == 0
            || stat.inode_nr != file.fstat()?.inode_id
        {
            return Err(lx::Error::EACCES);
        }
        Ok(())
    }

    /// Retrieves the extended attributes of this inode.
    pub fn get_statx(&self) -> lx::Result<fuse_statx> {
        let statx = self.volume.statx(&*self.get_path()?)?;
        Ok(self.statx_from(&statx))
    }

    /// Sets the attributes of this inode.
    pub fn set_attr(&self, arg: &fuse_setattr_in, request_uid: lx::uid_t) -> lx::Result<fuse_attr> {
        let attr = util::fuse_set_attr_to_lxutil(arg, request_uid);

        // Because FUSE_HANDLE_KILLPRIV is set, set-user-ID and set-group-ID must be cleared
        // depending on the attributes being set. Lxutil takes care of that on Windows (and Linux
        // does it naturally).
        let stat = self.volume.set_attr_stat(&*self.get_path()?, attr)?;
        Ok(self.attr_from_stat(&stat))
    }

    /// Opens the inode, creating a file object.
    pub fn open(self: Arc<VirtioFsInode>, options: i32) -> lx::Result<VirtioFsFile> {
        let file = self.volume.open(&*self.get_path()?, options, None)?;
        Ok(VirtioFsFile::new(file, self))
    }

    /// Creates a new file as a child of this inode, and opens it.
    pub fn create(
        &self,
        name: &LxStr,
        open_options: i32,
        mode: u32,
        uid: u32,
        gid: u32,
    ) -> lx::Result<(VirtioFsInode, fuse_attr, lxutil::LxFile)> {
        let path = self.child_path(name)?;
        let options = LxCreateOptions::new(mode, uid, gid);
        let open_options = open_options | lx::O_CREAT;
        let file = self.volume.open(&path, open_options, Some(options))?;
        let stat = file.fstat()?.into();
        let inode = Self::with_attr(Arc::clone(&self.volume), path, &stat);
        let attr = inode.attr_from_stat(&stat);
        Ok((inode, attr, file))
    }

    /// Creates a new directory as a child of this inode.
    pub fn mkdir(
        &self,
        name: &LxStr,
        mode: u32,
        uid: u32,
        gid: u32,
    ) -> lx::Result<(VirtioFsInode, fuse_attr)> {
        let path = self.child_path(name)?;
        let stat = self
            .volume
            .mkdir_stat(&path, LxCreateOptions::new(mode, uid, gid))?;

        let inode = Self::with_attr(Arc::clone(&self.volume), path, &stat);
        let attr = inode.attr_from_stat(&stat);
        Ok((inode, attr))
    }

    /// Creates a new regular, device, socket, or fifo file as a child of this inode.
    pub fn mknod(
        &self,
        name: &LxStr,
        mode: u32,
        uid: u32,
        gid: u32,
        device_id: u32,
    ) -> lx::Result<(VirtioFsInode, fuse_attr)> {
        let path = self.child_path(name)?;
        let stat = self.volume.mknod_stat(
            &path,
            LxCreateOptions::new(mode, uid, gid),
            device_id as usize,
        )?;

        let inode = Self::with_attr(Arc::clone(&self.volume), path, &stat);
        let attr = inode.attr_from_stat(&stat);
        Ok((inode, attr))
    }

    /// Creates a new symlink as a child of this inode.
    pub fn symlink(
        &self,
        name: &LxStr,
        target: &LxStr,
        uid: u32,
        gid: u32,
    ) -> lx::Result<(VirtioFsInode, fuse_attr)> {
        let path = self.child_path(name)?;
        let stat = self.volume.symlink_stat(
            &path,
            target,
            LxCreateOptions::new(lx::S_IFLNK | 0o777, uid, gid),
        )?;

        let inode = Self::with_attr(Arc::clone(&self.volume), path, &stat);
        let attr = inode.attr_from_stat(&stat);
        Ok((inode, attr))
    }

    /// Creates a new hard link as a child of this inode.
    pub fn link(&self, name: &LxStr, target: &VirtioFsInode) -> lx::Result<(fuse_attr, PathBuf)> {
        if self.volume.id() != target.volume.id() {
            return Err(lx::Error::EXDEV);
        }
        let path = self.child_path(name)?;
        let stat = self.volume.link_stat(&*target.get_path()?, &path)?;
        // The reply describes the shared (target) inode, so namespace via the
        // target rather than this directory inode.
        Ok((target.attr_from_stat(&stat), path))
    }

    /// Reads the target of the symbolic link, if this inode is a symbolic link.
    pub fn read_link(&self) -> lx::Result<LxString> {
        self.volume.read_link(&*self.get_path()?)
    }

    /// Removes a file or directory child of this inode.
    pub fn unlink(&self, name: &LxStr, flags: i32) -> lx::Result<PathBuf> {
        let path = self.child_path(name)?;
        self.volume.unlink(&path, flags)?;
        Ok(path)
    }

    /// Renames a child of this inode.
    pub fn rename(
        &self,
        name: &LxStr,
        new_dir: &VirtioFsInode,
        new_name: &LxStr,
        flags: u32,
    ) -> lx::Result<(PathBuf, PathBuf)> {
        let path = self.child_path(name)?;
        let new_path = new_dir.child_path(new_name)?;
        self.volume.rename(&path, &new_path, flags)?;
        Ok((path, new_path))
    }

    /// Gets the attributes of the file system that the inode resides on.
    pub fn stat_fs(&self) -> lx::Result<fuse_kstatfs> {
        let stat_fs = self.volume.stat_fs(&*self.get_path()?)?;
        Ok(fuse_kstatfs::new(
            stat_fs.block_count,
            stat_fs.free_block_count,
            stat_fs.available_block_count,
            stat_fs.file_count,
            stat_fs.available_file_count,
            stat_fs.block_size as u32,
            stat_fs.maximum_file_name_length as u32,
            stat_fs.file_record_size as u32,
        ))
    }

    /// Gets the value or the size of an extended attribute on this inode.
    pub fn get_xattr(&self, name: &LxStr, value: Option<&mut [u8]>) -> lx::Result<usize> {
        self.volume.get_xattr(&*self.get_path()?, name, value)
    }

    /// Sets an extended attribute on this inode.
    pub fn set_xattr(&self, name: &LxStr, value: &[u8], flags: u32) -> lx::Result<()> {
        self.volume
            .set_xattr(&*self.get_path()?, name, value, flags as i32)
    }

    /// Lists the extended attributes on this inode.
    pub fn list_xattr(&self, list: Option<&mut [u8]>) -> lx::Result<usize> {
        self.volume.list_xattr(&*self.get_path()?, list)
    }

    /// Removes an extended attribute from this inode.
    pub fn remove_xattr(&self, name: &LxStr) -> lx::Result<()> {
        self.volume.remove_xattr(&*self.get_path()?, name)
    }

    /// Gets a clone of the stored path.
    pub fn clone_path(&self) -> lx::Result<PathBuf> {
        Ok(self.get_path()?.clone())
    }

    /// Adds an alias after a successful hard link.
    pub(crate) fn add_alias(&self, path: PathBuf) {
        let mut paths = self.paths.write();
        paths.unverified.remove(&path);
        if paths.primary.as_ref() != Some(&path) {
            paths.others.insert(path);
        }
    }

    pub(crate) fn update_paths(&self, change: &impl Fn(&Path) -> AliasChange) {
        let mut paths = self.paths.write();
        let mut moved = Vec::new();
        for path in std::mem::take(&mut paths.others) {
            match change(&path) {
                AliasChange::Keep => {
                    paths.others.insert(path);
                }
                AliasChange::Remove => {
                    paths.unverified.remove(&path);
                }
                AliasChange::Move(to) => {
                    paths.unverified.remove(&path);
                    paths.unverified.remove(&to);
                    moved.push(to);
                }
                AliasChange::MoveUnverified(to) => {
                    paths.unverified.remove(&path);
                    paths.unverified.insert(to.clone());
                    moved.push(to);
                }
            }
        }
        paths.others.extend(moved);
        if let Some(primary) = paths.primary.take() {
            match change(&primary) {
                AliasChange::Keep => {
                    paths.primary = Some(primary);
                }
                AliasChange::Move(to) => {
                    paths.unverified.remove(&primary);
                    paths.unverified.remove(&to);
                    paths.primary = Some(to);
                }
                AliasChange::MoveUnverified(to) => {
                    paths.unverified.remove(&primary);
                    paths.unverified.insert(to.clone());
                    paths.primary = Some(to);
                }
                AliasChange::Remove => {
                    paths.unverified.remove(&primary);
                    paths.primary = self.take_valid_alias(&mut paths);
                }
            }
        }
        if let Some(primary) = paths.primary.clone() {
            paths.others.remove(&primary);
        }
    }

    fn take_valid_alias(&self, paths: &mut InodePaths) -> Option<PathBuf> {
        while let Some(path) = paths.others.pop_first() {
            match self.path_matches_identity(&path) {
                Ok(true) => {
                    paths.unverified.remove(&path);
                    return Some(path);
                }
                Ok(false) => {
                    paths.unverified.remove(&path);
                }
                Err(_) => {
                    paths.unverified.insert(path.clone());
                    return Some(path);
                }
            }
        }
        None
    }

    pub(crate) fn has_path(&self, path: &Path, case_sensitivity: &[bool]) -> bool {
        let paths = self.paths.read();
        paths
            .primary
            .iter()
            .chain(&paths.others)
            .any(|candidate| self.volume.paths_equal(candidate, path, case_sensitivity))
    }

    pub(crate) fn paths(&self) -> Vec<PathBuf> {
        let paths = self.paths.read();
        paths.primary.iter().chain(&paths.others).cloned().collect()
    }

    pub(crate) fn path_matches_identity(&self, path: &Path) -> lx::Result<bool> {
        if !self.volume.supports_stable_file_id() {
            return Ok(true);
        }

        match self.volume.lstat(path) {
            Ok(stat) => {
                Ok(stat.inode_nr == self.inode_nr && stat.mode & lx::S_IFMT == self.file_type)
            }
            Err(error) if error == lx::Error::ENOENT || error == lx::Error::ENOTDIR => Ok(false),
            Err(error) => Err(error),
        }
    }

    /// The key used to deduplicate this inode in the `InodeMap`, so that
    /// repeated lookups of the same host file return one stable FUSE node id.
    ///
    /// Stable-id volumes key by `(volume_id, inode_nr)`. Volumes that recycle
    /// inode numbers (FAT/exFAT) key by `(volume_id, path)` instead, so a given
    /// path maps to a stable FUSE node id while its file type is unchanged. This includes
    /// the empty path of a volume root, so an aggregate child root keeps one
    /// stable node id across repeated lookups rather than allocating a fresh one
    /// each time.
    pub(crate) fn dedup_key(&self, path: &Path) -> DedupKey {
        if self.volume.supports_stable_file_id() {
            return DedupKey::Ino(self.volume_id(), self.inode_nr());
        }
        DedupKey::Path(self.volume_id(), path.to_owned())
    }

    /// Appends a child name to this inode's path.
    pub(crate) fn child_path(&self, name: &LxStr) -> lx::Result<PathBuf> {
        if !lx::s_isdir(self.file_type) {
            return Err(lx::Error::ENOTDIR);
        }
        // Defense in depth: the FUSE request parser already validates names,
        // but assert here to catch any bypass.
        assert!(!name.is_empty(), "empty child name");
        assert!(!name.as_bytes().contains(&b'/'), "child name contains '/'");
        assert!(name != "." && name != "..", "child name is '.' or '..'");

        let mut path = self.clone_path()?;
        path.push_lx(name)?;
        Ok(path)
    }

    /// Locks the path and returns the value.
    fn get_path(&self) -> lx::Result<parking_lot::MappedRwLockReadGuard<'_, PathBuf>> {
        let mut path_error = None;
        parking_lot::RwLockReadGuard::try_map(self.paths.read(), |paths| {
            paths.primary.iter().find(|path| {
                if !paths.unverified.contains(*path) {
                    return true;
                }
                match self.path_matches_identity(path) {
                    Ok(true) => true,
                    Ok(false) => false,
                    Err(error) => {
                        path_error.get_or_insert(error);
                        false
                    }
                }
            })
        })
        .map_err(|_| path_error.unwrap_or(lx::Error::ENOENT))
    }
}

#[cfg(test)]
mod tests {
    mod aliases;

    use super::*;
    use crate::InodeMap;
    use test_with_tracing::test;

    #[test]
    fn forget_saturates_and_returns_updated_count() {
        let tmp = tempfile::tempdir().unwrap();
        let volume = Arc::new(VirtioFsVolume::new(
            LxVolume::new(tmp.path()).unwrap(),
            0,
            false,
        ));
        let (inode, _) = VirtioFsInode::new(volume, PathBuf::new()).unwrap();

        for (initial, forgotten, expected) in [
            (0, 0, 0),
            (0, 1, 0),
            (1, 0, 1),
            (1, 1, 0),
            (1, 2, 0),
            (5, 2, 3),
            (u64::MAX, 1, u64::MAX - 1),
            (u64::MAX, u64::MAX, 0),
        ] {
            inode.lookup_count.store(initial, Ordering::Release);
            assert_eq!(inode.forget(42, forgotten), expected);
            assert_eq!(inode.lookup_count.load(Ordering::Acquire), expected);
        }
    }

    #[test]
    fn directory_handle_checks_fail_closed_without_stable_ids() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir(tmp.path().join("allowed")).unwrap();
        let mut options = lxutil::LxVolumeOptions::new();
        options.sandbox(true);
        let mut volume = VirtioFsVolume::new(options.new_volume(tmp.path()).unwrap(), 0, false);
        volume.stable_file_ids = false;
        let volume = Arc::new(volume);
        let (root, _) = VirtioFsInode::new(Arc::clone(&volume), PathBuf::new()).unwrap();
        let file = volume
            .open("", lx::O_RDONLY | lx::O_DIRECTORY, None)
            .unwrap();
        root.check_directory_handle(&file).unwrap();

        let (child, _) = root.lookup_child("allowed".as_ref()).unwrap();
        let file = volume
            .open("allowed", lx::O_RDONLY | lx::O_DIRECTORY, None)
            .unwrap();
        assert_eq!(
            child.check_directory_handle(&file).unwrap_err(),
            lx::Error::EACCES
        );
    }

    #[cfg(windows)]
    #[test]
    fn path_keyed_sandbox_readdir_preserves_lookup_checks() {
        use crate::tests::read_directory;
        use fuse::Fuse;
        use fuse::protocol::fuse_dirent;
        use fuse::protocol::fuse_dirent_align;
        use std::collections::BTreeMap;
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_HIDDEN;
        use zerocopy::FromBytes;

        for hide in [false, true] {
            let root = tempfile::tempdir().unwrap();
            let allowed = root.path().join("allowed");
            std::fs::create_dir(&allowed).unwrap();
            for i in 0..16 {
                std::fs::write(allowed.join(format!("entry{i:02}")), b"data").unwrap();
            }
            std::fs::write(allowed.join("blocked.EXE"), b"blocked").unwrap();
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .attributes(FILE_ATTRIBUTE_HIDDEN)
                .open(allowed.join("hidden"))
                .unwrap();
            let mut options = lxutil::LxVolumeOptions::new();
            options
                .sandbox(true)
                .sandbox_disallowed_extensions(vec!["exe"]);
            let fs = crate::VirtioFs::new(root.path(), Some(&options)).unwrap();
            let mut volume =
                VirtioFsVolume::new(options.new_volume(root.path()).unwrap(), 0, false);
            // Model FAT/exFAT identity capabilities with native Windows sandbox checks.
            volume.stable_file_ids = false;
            let (root_inode, _) = VirtioFsInode::new(Arc::new(volume), PathBuf::new()).unwrap();
            let mut inodes = InodeMap::new(false);
            let (root_inode, _) = inodes.insert(root_inode).unwrap();
            *fs.inner.inodes.write() = inodes;
            let root_file = Arc::clone(&root_inode)
                .open(lx::O_RDONLY | lx::O_DIRECTORY)
                .unwrap();
            let entries = read_directory(&fs, &root_file, 0, 256, false);
            assert_eq!(
                entries.keys().map(String::as_str).collect::<Vec<_>>(),
                [".", "..", "allowed"]
            );
            assert_eq!(fs.inner.inodes.read().inodes_by_node_id.values.len(), 1);
            let entry = fs.lookup_helper(&root_inode, "allowed".as_ref()).unwrap();
            let inode = fs.get_inode(entry.nodeid).unwrap();
            let file = Arc::clone(&inode)
                .open(lx::O_RDONLY | lx::O_DIRECTORY)
                .unwrap();
            let existing = fs.lookup_helper(&inode, "entry00".as_ref()).unwrap();
            let mut expected = BTreeMap::from([
                (".".to_owned(), (inode.guest_inode_nr(), lx::DT_DIR as u32)),
                ("..".to_owned(), (inode.guest_inode_nr(), lx::DT_DIR as u32)),
            ]);
            for i in 0..16 {
                let name = format!("entry{i:02}");
                let attr = inode.lookup_child(name.as_str().as_ref()).unwrap().1;
                expected.insert(name, (attr.ino, lx::DT_REG as u32));
            }
            let initial_inodes = fs.inner.inodes.read().inodes_by_node_id.values.len();
            for size in [256, 4096] {
                for plus in [false, true] {
                    assert_eq!(read_directory(&fs, &file, 0, size, plus), expected);
                    assert_eq!(
                        fs.inner.inodes.read().inodes_by_node_id.values.len(),
                        initial_inodes
                    );
                }
            }
            fs.forget(existing.nodeid, 1);
            assert!(fs.inner.inodes.read().get(existing.nodeid).is_none());

            let data = file.read_dir(&fs, 0, 96, false).unwrap();
            let mut remaining = data.as_slice();
            let mut offset = 0;
            while !remaining.is_empty() {
                let (entry, rest) = fuse_dirent::read_from_prefix(remaining).unwrap();
                let name = std::str::from_utf8(&rest[..entry.namelen as usize]).unwrap();
                assert!(expected.remove(name).is_some());
                offset = entry.off;
                remaining = &remaining
                    [fuse_dirent_align(size_of::<fuse_dirent>() + entry.namelen as usize)..];
            }
            assert!(offset > 2);
            let victim = expected.keys().next().unwrap().clone();
            std::fs::remove_file(allowed.join(&victim)).unwrap();
            if hide {
                std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .attributes(FILE_ATTRIBUTE_HIDDEN)
                    .open(allowed.join(&victim))
                    .unwrap();
            }
            expected.remove(&victim);
            for plus in [false, true] {
                assert_eq!(read_directory(&fs, &file, offset, 256, plus), expected);
            }

            let host = LxVolume::new(root.path()).unwrap();
            host.rename("allowed", "blocked.EXE", 0).unwrap();
            std::fs::create_dir(&allowed).unwrap();
            for plus in [false, true] {
                assert!(file.read_dir(&fs, offset, 256, plus).unwrap().is_empty());
            }
        }
    }

    fn path_keyed_volume(root: &Path, id: u32) -> Arc<VirtioFsVolume> {
        let mut volume = VirtioFsVolume::new(LxVolume::new(root).unwrap(), id, false);
        volume.stable_file_ids = false;
        Arc::new(volume)
    }

    #[test]
    fn stable_inode_key_file_to_directory() {
        for aggregate in [false, true] {
            let tmp = tempfile::tempdir().unwrap();
            std::fs::write(tmp.path().join("entry"), b"file").unwrap();
            std::fs::create_dir(tmp.path().join("replacement")).unwrap();
            std::fs::write(tmp.path().join("replacement").join("child"), b"child").unwrap();
            let volume = Arc::new(VirtioFsVolume::new(
                LxVolume::new(tmp.path()).unwrap(),
                u32::from(aggregate),
                false,
            ));
            let mut inodes = InodeMap::new(aggregate);
            let (root, _) = VirtioFsInode::new(Arc::clone(&volume), PathBuf::new()).unwrap();
            let (root, _) = inodes.insert(root).unwrap();

            let (file, _) = root.lookup_child("entry".as_ref()).unwrap();
            assert!(matches!(
                file.dedup_key(Path::new("entry")),
                DedupKey::Ino(..)
            ));
            let (old, old_id) = inodes.insert(file).unwrap();

            let mut replacement_stat = volume.lstat(PathBuf::from("replacement")).unwrap();
            replacement_stat.inode_nr = old.inode_nr();
            assert!(lx::s_isdir(replacement_stat.mode));

            let replacement = VirtioFsInode::with_attr(
                Arc::clone(&volume),
                PathBuf::from("replacement"),
                &replacement_stat,
            );
            let (current, current_id) = inodes.insert(replacement).unwrap();

            assert_ne!(current_id, old_id);
            assert!(lx::s_isdir(current.file_type()));
            assert!(lx::s_isreg(
                current.lookup_child("child".as_ref()).unwrap().1.mode
            ));
            assert_eq!(
                old.lookup_child("child".as_ref()).err().unwrap(),
                lx::Error::ENOTDIR
            );

            assert_eq!(old.forget(old_id, 1), 0);
            inodes.remove(old_id);
            assert!(inodes.get(current_id).is_some());
        }
    }

    #[test]
    fn path_keyed_file_to_directory() {
        for aggregate in [false, true] {
            let tmp = tempfile::tempdir().unwrap();
            std::fs::write(tmp.path().join("entry"), b"file").unwrap();
            let volume = path_keyed_volume(tmp.path(), u32::from(aggregate));
            let mut inodes = InodeMap::new(aggregate);
            let (root, _) = VirtioFsInode::new(volume, PathBuf::new()).unwrap();
            let (root, _) = inodes.insert(root).unwrap();
            let (file, _) = root.lookup_child("entry".as_ref()).unwrap();
            assert!(matches!(
                file.dedup_key(Path::new("entry")),
                DedupKey::Path(..)
            ));
            let (old, old_id) = inodes.insert(file).unwrap();
            let (same, _) = root.lookup_child("entry".as_ref()).unwrap();
            assert_eq!(inodes.insert(same).unwrap().1, old_id);

            std::fs::remove_file(tmp.path().join("entry")).unwrap();
            std::fs::create_dir(tmp.path().join("entry")).unwrap();
            std::fs::write(tmp.path().join("entry").join("child"), b"child").unwrap();
            let (replacement, attr) = root.lookup_child("entry".as_ref()).unwrap();
            assert!(lx::s_isdir(attr.mode));
            let (current, current_id) = inodes.insert(replacement).unwrap();
            let (_, child_attr) = current.lookup_child("child".as_ref()).unwrap();
            assert!(lx::s_isreg(child_attr.mode));
            assert_ne!(current_id, old_id);
            assert_eq!(
                old.lookup_child("child".as_ref()).err().unwrap(),
                lx::Error::ENOTDIR
            );

            assert_eq!(old.forget(old_id, 2), 0);
            inodes.remove(old_id);
            assert!(inodes.get(current_id).is_some());
            let (same, _) = root.lookup_child("entry".as_ref()).unwrap();
            assert_eq!(inodes.insert(same).unwrap().1, current_id);
        }
    }

    #[test]
    fn path_keyed_directory_to_file() {
        for aggregate in [false, true] {
            let tmp = tempfile::tempdir().unwrap();
            std::fs::create_dir(tmp.path().join("entry")).unwrap();
            let volume = path_keyed_volume(tmp.path(), u32::from(aggregate));
            let mut inodes = InodeMap::new(aggregate);
            let (root, _) = VirtioFsInode::new(volume, PathBuf::new()).unwrap();
            let (root, _) = inodes.insert(root).unwrap();
            let (directory, _) = root.lookup_child("entry".as_ref()).unwrap();
            let (old, old_id) = inodes.insert(directory).unwrap();

            std::fs::remove_dir(tmp.path().join("entry")).unwrap();
            std::fs::write(tmp.path().join("entry"), b"file").unwrap();
            let (replacement, attr) = root.lookup_child("entry".as_ref()).unwrap();
            assert!(lx::s_isreg(attr.mode));
            let (current, current_id) = inodes.insert(replacement).unwrap();
            assert_ne!(current_id, old_id);
            assert_eq!(
                current.lookup_child("child".as_ref()).err().unwrap(),
                lx::Error::ENOTDIR
            );
            assert_eq!(old.forget(old_id, 1), 0);
            inodes.remove(old_id);
            assert!(inodes.get(current_id).is_some());
            let (same, _) = root.lookup_child("entry".as_ref()).unwrap();
            assert_eq!(inodes.insert(same).unwrap().1, current_id);
        }
    }

    #[test]
    fn path_keyed_reserved_insert_file_to_directory() {
        for aggregate in [false, true] {
            let tmp = tempfile::tempdir().unwrap();
            std::fs::write(tmp.path().join("entry"), b"file").unwrap();
            let volume = path_keyed_volume(tmp.path(), u32::from(aggregate));
            let mut inodes = InodeMap::new(aggregate);
            let (root, _) = VirtioFsInode::new(volume, PathBuf::new()).unwrap();
            let (root, _) = inodes.insert(root).unwrap();
            let (file, _) = root.lookup_child("entry".as_ref()).unwrap();
            let (old, old_id) = inodes.insert(file).unwrap();

            // The host removes the file without the guest noticing, and the
            // guest then creates a directory at the same path.
            std::fs::remove_file(tmp.path().join("entry")).unwrap();
            let reservation = inodes.reserve().unwrap();
            let (directory, attr) = root.mkdir("entry".as_ref(), 0o755, 0, 0).unwrap();
            assert!(lx::s_isdir(attr.mode));
            let (current, current_id) = inodes.insert_reserved(&reservation, directory).unwrap();
            assert_eq!(current_id, reservation.handle);
            assert_ne!(current_id, old_id);
            assert!(lx::s_isdir(current.file_type()));
            std::fs::write(tmp.path().join("entry").join("child"), b"child").unwrap();
            let (_, child_attr) = current.lookup_child("child".as_ref()).unwrap();
            assert!(lx::s_isreg(child_attr.mode));

            assert_eq!(old.forget(old_id, 1), 0);
            inodes.remove(old_id);
            assert!(inodes.get(current_id).is_some());
            let (same, _) = root.lookup_child("entry".as_ref()).unwrap();
            assert_eq!(inodes.insert(same).unwrap().1, current_id);
        }
    }
}
