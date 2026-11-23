// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use crate::file::VirtioFsFile;
use crate::microvm::policy::SubtreePolicy;
use crate::util;
use fuse::protocol::*;
use lx::LxStr;
use lx::LxString;
use lxutil::LxCreateOptions;
use lxutil::LxVolume;
use lxutil::PathBufExt;
use parking_lot::Mutex;
use parking_lot::MutexGuard;
use parking_lot::RwLock;
use std::collections::BTreeSet;
use std::collections::HashMap;
use std::ops::Deref;
use std::path::Path;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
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

/// Returns the key that [`VirtioFsVolume::map_inode`] XORs into the inode
/// number of an object on another host device than its volume's root, given
/// the XOR of the two device numbers.
///
/// This is MurmurHash3's 64-bit finalizer: a bijection that maps 0, the root's
/// own device, to 0, and every other device to a key of its own, spread across
/// all 64 bits. Devices that differ only in their low bits, such as the
/// anonymous devices of btrfs subvolumes, thereby get keys far apart from each
/// other and from the small inode numbers that each such device allocates.
fn device_ino_key(device_difference: u64) -> u64 {
    let mut key = device_difference;
    key ^= key >> 33;
    key = key.wrapping_mul(0xFF51_AFD7_ED55_8CCD);
    key ^= key >> 33;
    key = key.wrapping_mul(0xC4CE_B9FE_1A85_EC53);
    key ^ (key >> 33)
}

pub(crate) struct VirtioFsVolume {
    pub(crate) volume: Arc<LxVolume>,
    pub(crate) id: u32,
    pub(crate) readonly: bool,
    stable_file_ids: bool,
    /// The host device of the volume's root object, whose objects need no
    /// device key (see [`Self::map_inode`]).
    root_device_nr: u64,
    /// Whether the volume XORs device keys into inode numbers, which it stops
    /// doing when it restores a snapshot from a release that numbered objects
    /// by inode number alone.
    device_keys: AtomicBool,
    pub(crate) strict_paths: bool,
    pub(crate) policy: SubtreePolicy,
    /// Host objects of the policy's hidden paths, by device and inode number,
    /// with the only path at which the guest may reach each, if any.
    pub(crate) pinned_identities: HashMap<(u64, u64), Option<PathBuf>>,
    /// The name of the regular file of the volume's host directory that a
    /// microVM aggregate's file child exposes, which is then the volume's root
    /// object and the only object that the guest can reach, or `None` when the
    /// volume's root object is its directory.
    pub(crate) exposed_file: Option<PathBuf>,
}

impl VirtioFsVolume {
    /// Creates the volume `id` over `volume`, whose root object is its
    /// directory.
    pub(crate) fn new(volume: LxVolume, id: u32, readonly: bool) -> lx::Result<Self> {
        Self::with_exposed_file(volume, id, readonly, None)
    }

    /// Creates the volume `id` over `volume`, whose root object is
    /// `exposed_file` if any, and its directory otherwise. The root object
    /// must be inspectable, since its host device decides how the volume
    /// numbers objects for the guest (see [`Self::map_inode`]).
    pub(crate) fn with_exposed_file(
        volume: LxVolume,
        id: u32,
        readonly: bool,
        exposed_file: Option<PathBuf>,
    ) -> lx::Result<Self> {
        let stable_file_ids = volume.supports_stable_file_id();
        let root_entry = exposed_file.as_deref().unwrap_or(Path::new(""));
        let root_device_nr = volume.lstat(root_entry)?.device_nr;
        Ok(Self {
            volume: Arc::new(volume),
            id,
            readonly,
            stable_file_ids,
            root_device_nr,
            device_keys: AtomicBool::new(true),
            strict_paths: false,
            policy: SubtreePolicy::default(),
            pinned_identities: HashMap::new(),
            exposed_file,
        })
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

    /// Returns the name of the regular file that the volume exposes alone, if
    /// it exposes one rather than its directory.
    pub(crate) fn exposed_file(&self) -> Option<&Path> {
        self.exposed_file.as_deref()
    }

    /// Returns the path of the volume's root object relative to its host
    /// directory: the exposed file's name, or the empty path of the directory.
    pub(crate) fn root_entry(&self) -> &Path {
        self.exposed_file().unwrap_or(Path::new(""))
    }

    /// Returns the host device of the volume's root object.
    pub(crate) fn root_device_nr(&self) -> u64 {
        self.root_device_nr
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

    /// Maps the host device and inode number of one of the volume's objects to
    /// the inode number that the guest sees.
    ///
    /// The guest sees every object under the one device of its FUSE
    /// superblock, but a volume's objects can lie on several host devices, such
    /// as below a nested mount or in btrfs subvolumes, whose inode numbers
    /// repeat each other's. The number is therefore the object's namespaced
    /// inode number (see [`namespace_ino`]), with a key of its host device
    /// XORed in when that is another device than the root's. A share on one
    /// device keeps its namespaced numbers, and the mapping is a bijection
    /// within each device, so that hard links share a number. Objects of two
    /// devices still collide if their inode numbers differ by exactly the XOR
    /// of the devices' keys. A volume that restored a snapshot from a release
    /// that numbered objects by inode number alone keeps numbering them so
    /// (see [`Self::set_device_keys`]).
    pub(crate) fn map_inode(&self, device_nr: u64, raw: lx::ino_t) -> lx::ino_t {
        let keyed = self.device_keys.load(Ordering::Relaxed);
        self.map_inode_keyed(device_nr, raw, keyed)
    }

    /// Maps an object's host device and inode number as [`Self::map_inode`]
    /// does, but with the device's key only if `keyed`, whatever the volume
    /// does.
    pub(crate) fn map_inode_keyed(&self, device_nr: u64, raw: lx::ino_t, keyed: bool) -> lx::ino_t {
        let ino = namespace_ino(self.id, raw);
        if keyed {
            ino ^ device_ino_key(device_nr ^ self.root_device_nr)
        } else {
            ino
        }
    }

    /// Sets whether the volume XORs device keys into inode numbers, as the
    /// snapshot that a restore takes numbered its objects.
    pub(crate) fn set_device_keys(&self, keyed: bool) {
        self.device_keys.store(keyed, Ordering::Relaxed);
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
/// Volumes that report stable inode numbers key by `(volume_id, device_nr,
/// inode_nr)`, since a host object's identity is its device and inode numbers
/// together: a volume can span devices, such as through nested mounts or btrfs
/// subvolumes, whose objects may share inode numbers. Volumes that recycle
/// inode numbers (FAT/exFAT) cannot trust the inode number as an identity, so
/// they key by `(volume_id, path)` instead — a given path then maps to one node
/// id across lookups while its file type is unchanged, even though the host
/// inode number is not reliable.
#[derive(Clone, PartialEq, Eq, Hash)]
pub(crate) enum DedupKey {
    /// `(volume_id, host_device_number, host_inode_number)`, for stable-id
    /// volumes.
    Ino(u32, u64, lx::ino_t),
    /// `(volume_id, host_path)`, for volumes that recycle inode numbers.
    Path(u32, PathBuf),
}

/// Implements inode callbacks for virtio-fs.
pub struct VirtioFsInode {
    pub(crate) volume: Arc<VirtioFsVolume>,
    pub(crate) path: RwLock<PathBuf>,
    /// Serializes writes and attribute updates on this inode across open
    /// handles and hard-link aliases when the underlying volume emulates
    /// `FUSE_HANDLE_KILLPRIV` in multiple steps. `None` when the host OS
    /// handles privilege clearing atomically or metadata is disabled.
    attr_lock: Option<Mutex<()>>,
    pub(crate) aliases: RwLock<BTreeSet<PathBuf>>,
    pub(crate) lookup_count: AtomicU64,
    /// The number of the host device that holds the object, which Windows
    /// reports as 0.
    device_nr: u64,
    inode_nr: lx::ino_t,
    file_type: lx::mode_t,
    /// This inode's number as reported to the guest: its namespaced inode
    /// number under the shared superblock, keyed by its host device (see
    /// [`VirtioFsVolume::map_inode`]).
    guest_inode_nr: lx::ino_t,
}

impl VirtioFsInode {
    /// Create a new inode for the specified path.
    pub fn new(volume: Arc<VirtioFsVolume>, path: PathBuf) -> lx::Result<(Self, lx::Stat)> {
        let stat = volume.lstat(&path)?;
        volume.ensure_object_allowed(&path, &stat)?;
        let inode = Self::with_attr(volume, path, &stat);
        Ok((inode, stat))
    }

    /// Create a new inode for the specified path, with previously retrieved attributes.
    pub fn with_attr(volume: Arc<VirtioFsVolume>, path: PathBuf, stat: &lx::Stat) -> Self {
        let guest_inode_nr = volume.map_inode(stat.device_nr, stat.inode_nr);
        let attr_lock = volume.emulates_kill_priv().then(|| Mutex::new(()));
        let mut aliases = BTreeSet::new();
        aliases.insert(path.clone());
        Self {
            volume,
            path: RwLock::new(path),
            attr_lock,
            aliases: RwLock::new(aliases),
            lookup_count: AtomicU64::new(1),
            device_nr: stat.device_nr,
            inode_nr: stat.inode_nr,
            file_type: stat.mode & lx::S_IFMT,
            guest_inode_nr,
        }
    }

    /// Acquires the per-inode lock that serializes writes and attribute
    /// updates when the volume emulates privilege clearing in multiple steps.
    pub(crate) fn lock_attr(&self) -> Option<MutexGuard<'_, ()>> {
        self.attr_lock.as_ref().map(Mutex::lock)
    }

    /// Returns the number of the host device that holds the object, which
    /// Windows reports as 0.
    pub(crate) fn device_nr(&self) -> u64 {
        self.device_nr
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

    /// Whether this inode is read-only: its volume is, or the volume's access
    /// policy does not let the guest modify it through every path it knows.
    pub fn readonly(&self) -> bool {
        self.volume.readonly() || !self.policy_permits_writes()
    }

    /// This inode's own number as reported to the guest: its namespaced inode
    /// number under the shared superblock. Fixed for the inode's lifetime.
    pub(crate) fn guest_inode_nr(&self) -> lx::ino_t {
        self.guest_inode_nr
    }

    /// Numbers this inode, before anything shares it, as a restored snapshot
    /// recorded its object, which may lack the object's device key (see
    /// [`VirtioFsVolume::map_inode`]).
    pub(crate) fn set_guest_inode_nr(&mut self, guest_inode_nr: lx::ino_t) {
        self.guest_inode_nr = guest_inode_nr;
    }

    pub(crate) fn lookup_count(&self) -> u64 {
        self.lookup_count.load(Ordering::Acquire)
    }

    pub(crate) fn volume(&self) -> Arc<VirtioFsVolume> {
        Arc::clone(&self.volume)
    }

    pub(crate) fn object_stat(&self) -> lx::Result<lx::Stat> {
        self.validate_confined_object()?;
        self.volume.lstat(&*self.object_path()?)
    }

    /// Maps the raw host inode number of an entry of this directory, as an
    /// enumeration of the directory reports it, for guest use; for this
    /// inode's own number use [`Self::guest_inode_nr`].
    ///
    /// An enumeration reports no entry's device. An entry lies on the
    /// directory's host device unless it is a mount point or a btrfs
    /// subvolume, for which the host reports the number of another object
    /// than a lookup reaches anyway, such as the directory that a mount
    /// covers. So the number is mapped as one of the directory's device, which
    /// is what a lookup of any other entry reports.
    pub(crate) fn guest_ino(&self, raw: lx::ino_t) -> lx::ino_t {
        self.volume.map_inode(self.device_nr(), raw)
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

    /// Increments the lookup count, saturating at `u64::MAX`.
    pub fn lookup(&self, new_path: PathBuf) {
        self.inc_lookup();
        self.aliases.write().insert(new_path.clone());
        let mut path = self.path.write();
        *path = new_path;
    }

    /// Increments the lookup count without updating the path, saturating at `u64::MAX`, and
    /// returns whether the count changed.
    ///
    /// This is used when returning an existing inode in a FUSE reply (e.g., for hard links)
    /// where the kernel will track the reference and later send a forget.
    ///
    /// A count that wrapped to zero would let the next forget evict an inode that the guest
    /// still references, so the count stops at `u64::MAX` instead.
    pub fn inc_lookup(&self) -> bool {
        self.lookup_count
            .update(Ordering::AcqRel, Ordering::Acquire, |count| {
                count.saturating_add(1)
            })
            != u64::MAX
    }

    /// Decrements the lookup count, and returns the new count.
    pub fn forget(&self, node_id: u64, lookup_count: u64) -> u64 {
        let old_count =
            self.lookup_count
                .update(Ordering::AcqRel, Ordering::Acquire, |old_count| {
                    if lookup_count > old_count {
                        tracelimit::warn_ratelimited!(node_id, "Too many forgets for inode");
                    }
                    old_count.saturating_sub(lookup_count)
                });
        old_count.saturating_sub(lookup_count)
    }

    /// Performs a lookup for a child of this inode.
    pub fn lookup_child(&self, name: &LxStr) -> lx::Result<(VirtioFsInode, fuse_attr)> {
        self.validate_confined()?;
        let path = self.child_path(name)?;
        let stat = self.volume.lstat(&path)?;
        crate::microvm::inode::ensure_stored_names(&self.volume, &path, lx::Error::ENOENT)?;
        self.volume.ensure_object_allowed(&path, &stat)?;
        let inode = VirtioFsInode::with_attr(Arc::clone(&self.volume), path, &stat);
        let attr = inode.attr_from_stat(&stat);
        Ok((inode, attr))
    }

    /// Retrieves the attributes of this inode.
    pub fn get_attr(&self) -> lx::Result<fuse_attr> {
        self.validate_confined_object()?;
        let stat = self.volume.lstat(&*self.object_path()?)?;
        Ok(self.attr_from_stat(&stat))
    }

    /// Validates directory policy against the object being enumerated.
    pub(crate) fn check_directory_handle(&self, file: &lxutil::LxFile) -> lx::Result<()> {
        let path = self.object_path()?;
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
        self.validate_confined_object()?;
        let statx = self.volume.statx(&*self.object_path()?)?;
        Ok(self.statx_from(&statx))
    }

    /// Sets the attributes of this inode.
    pub fn set_attr(&self, arg: &fuse_setattr_in, request_uid: lx::uid_t) -> lx::Result<fuse_attr> {
        self.validate_confined_object()?;
        let attr = util::fuse_set_attr_to_lxutil(arg, request_uid)?;

        // Because FUSE_HANDLE_KILLPRIV is set, set-user-ID and set-group-ID must be cleared
        // depending on the attributes being set. Lxutil takes care of that on Windows (and Linux
        // does it naturally).
        let _guard = self.lock_attr();
        let stat = self.volume.set_attr_stat(&*self.object_path()?, attr)?;
        Ok(self.attr_from_stat(&stat))
    }

    /// Opens the inode, creating a file object.
    pub fn open(self: Arc<VirtioFsInode>, options: i32) -> lx::Result<VirtioFsFile> {
        self.validate_confined_object()?;
        let file = self.volume.open(&*self.object_path()?, options, None)?;
        crate::microvm::inode::reject_opened_symlink(&self.volume, &file)?;
        Ok(VirtioFsFile::new(file, self, options as u32))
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
        self.validate_confined()?;
        let path = self.child_path(name)?;
        // An exclusive create opens no existing entry.
        if open_options & lx::O_EXCL == 0 {
            crate::microvm::inode::ensure_stored_names(&self.volume, &path, lx::Error::EACCES)?;
        }
        let options = LxCreateOptions::new(mode, uid, gid);
        let open_options = open_options | lx::O_CREAT;
        let file = self.volume.open(&path, open_options, Some(options))?;
        let stat = file.fstat()?.into();
        crate::microvm::inode::reject_symlink_stat(&self.volume, &stat)?;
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
        self.validate_confined()?;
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
        self.validate_confined()?;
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
        self.validate_confined()?;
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

    /// Creates a new hard link to `target` as a child of this inode.
    ///
    /// Like Linux's `linkat`, which refuses to link an unlinked file, this
    /// fails with `ENOENT` once the guest has removed every name of `target`'s
    /// object, rather than link whatever object its former path now names (see
    /// [`Self::object_path`]).
    pub fn link(&self, name: &LxStr, target: &VirtioFsInode) -> lx::Result<fuse_attr> {
        self.validate_confined()?;
        target.validate_confined_object()?;
        if self.volume.id() != target.volume.id() {
            return Err(lx::Error::EXDEV);
        }
        let path = self.child_path(name)?;
        let stat = self.volume.link_stat(&*target.object_path()?, path)?;
        // The reply describes the shared (target) inode, so namespace via the
        // target rather than this directory inode.
        Ok(target.attr_from_stat(&stat))
    }

    /// Reads the target of the symbolic link, if this inode is a symbolic link.
    pub fn read_link(&self) -> lx::Result<LxString> {
        self.validate_confined_object()?;
        self.volume.read_link(&*self.object_path()?)
    }

    /// Removes a file or directory child of this inode.
    pub fn unlink(&self, name: &LxStr, flags: i32) -> lx::Result<()> {
        self.validate_confined()?;
        let path = self.child_path(name)?;
        crate::microvm::inode::ensure_stored_names(&self.volume, &path, lx::Error::ENOENT)?;
        self.volume.unlink(path, flags)
    }

    /// Renames a child of this inode.
    pub fn rename(
        &self,
        name: &LxStr,
        new_dir: &VirtioFsInode,
        new_name: &LxStr,
        flags: u32,
    ) -> lx::Result<()> {
        self.validate_confined()?;
        new_dir.validate_confined()?;
        let path = self.child_path(name)?;
        let new_path = new_dir.child_path(new_name)?;
        crate::microvm::inode::ensure_stored_rename_names(&self.volume, &path, &new_path)?;
        self.volume.rename(path, new_path, flags)
    }

    /// Gets the attributes of the file system that the inode resides on.
    pub fn stat_fs(&self) -> lx::Result<fuse_kstatfs> {
        self.validate_confined_object()?;
        let stat_fs = self.volume.stat_fs(&*self.object_path()?)?;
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
        self.validate_confined_object()?;
        self.volume.get_xattr(&*self.object_path()?, name, value)
    }

    /// Sets an extended attribute on this inode.
    pub fn set_xattr(&self, name: &LxStr, value: &[u8], flags: u32) -> lx::Result<()> {
        self.validate_confined_object()?;
        self.volume
            .set_xattr(&*self.object_path()?, name, value, flags as i32)
    }

    /// Lists the extended attributes on this inode.
    pub fn list_xattr(&self, list: Option<&mut [u8]>) -> lx::Result<usize> {
        self.validate_confined_object()?;
        self.volume.list_xattr(&*self.object_path()?, list)
    }

    /// Removes an extended attribute from this inode.
    pub fn remove_xattr(&self, name: &LxStr) -> lx::Result<()> {
        self.validate_confined_object()?;
        self.volume.remove_xattr(&*self.object_path()?, name)
    }

    /// Gets a clone of the stored path.
    pub fn clone_path(&self) -> PathBuf {
        self.get_path().clone()
    }

    /// Returns all host-relative aliases currently known to the guest.
    pub(crate) fn aliases(&self) -> Vec<PathBuf> {
        self.aliases.read().iter().cloned().collect()
    }

    /// Adds an alias after a successful hard link.
    ///
    /// A request on another queue may have removed the primary path's name
    /// since the link reached the object through it; the new name then
    /// becomes the primary path (see [`Self::object_path`]).
    pub(crate) fn add_alias(&self, path: PathBuf) {
        let mut aliases = self.aliases.write();
        aliases.insert(path.clone());
        let mut primary = self.path.write();
        if !aliases.contains(&*primary) {
            *primary = path;
        }
    }

    /// Removes all aliases at or below an unlinked directory path.
    pub(crate) fn remove_alias_prefix(&self, path: &Path) {
        let mut aliases = self.aliases.write();
        let removed_primary = self.path.read().starts_with(path);
        aliases.retain(|alias| !alias.starts_with(path));
        if removed_primary {
            if let Some(alias) = aliases.first() {
                *self.path.write() = alias.clone();
            }
        }
    }

    /// Replaces an alias prefix after a successful rename.
    pub(crate) fn rename_alias_prefix(&self, old: &Path, new: &Path) {
        let mut aliases = self.aliases.write();
        let replacements: Vec<_> = aliases
            .iter()
            .filter_map(|alias| {
                alias
                    .strip_prefix(old)
                    .ok()
                    .map(|suffix| (alias.clone(), renamed_path(new, suffix)))
            })
            .collect();
        for (old_alias, new_alias) in &replacements {
            aliases.remove(old_alias);
            aliases.insert(new_alias.clone());
        }
        drop(aliases);

        let mut path = self.path.write();
        let suffix = path.strip_prefix(old).ok().map(ToOwned::to_owned);
        if let Some(suffix) = suffix {
            *path = renamed_path(new, &suffix);
        }
    }

    /// Swaps two alias prefixes after a successful `RENAME_EXCHANGE`.
    pub(crate) fn exchange_alias_prefixes(&self, first: &Path, second: &Path) {
        let mut aliases = self.aliases.write();
        *aliases = aliases
            .iter()
            .map(|alias| exchanged_path(alias, first, second))
            .collect();
        drop(aliases);

        let mut path = self.path.write();
        *path = exchanged_path(&path, first, second);
    }

    /// The key used to deduplicate this inode in the `InodeMap`, so that
    /// repeated lookups of the same host file return one stable FUSE node id.
    ///
    /// Stable-id volumes key by `(volume_id, device_nr, inode_nr)`. Volumes that recycle
    /// inode numbers (FAT/exFAT) key by `(volume_id, path)` instead, so a given
    /// path maps to a stable FUSE node id while its file type is unchanged. This includes
    /// the empty path of a volume root, so an aggregate child root keeps one
    /// stable node id across repeated lookups rather than allocating a fresh one
    /// each time.
    pub(crate) fn dedup_key(&self) -> DedupKey {
        if self.volume.supports_stable_file_id() {
            return DedupKey::Ino(self.volume_id(), self.device_nr, self.inode_nr());
        }
        DedupKey::Path(self.volume_id(), self.get_path().clone())
    }

    /// Appends a child name to this inode's path.
    ///
    /// Like Linux, which refuses to look up or create an entry in a removed
    /// directory, this fails with `ENOENT` once the guest has removed every
    /// name of the directory (see [`Self::object_path`]).
    pub(crate) fn child_path(&self, name: &LxStr) -> lx::Result<PathBuf> {
        if !lx::s_isdir(self.file_type) {
            return Err(lx::Error::ENOTDIR);
        }
        let name = name.as_bytes();
        if name.is_empty()
            || name.contains(&b'/')
            || name.contains(&b'\0')
            || name == b"."
            || name == b".."
            || crate::microvm::inode::child_name_disallowed(&self.volume, name)
        {
            return Err(lx::Error::EINVAL);
        }

        let mut path = self.object_path()?.clone();
        path.push_lx(LxStr::from_bytes(name))?;
        crate::microvm::inode::validate_child_path(&self.volume, &path)?;
        Ok(path)
    }

    /// Locks the path and returns the value.
    pub(crate) fn get_path(&self) -> parking_lot::RwLockReadGuard<'_, PathBuf> {
        self.path.read()
    }

    /// Locks and returns the path through which an operation reaches this
    /// inode's object, or an entry of it (see [`Self::child_path`]), while the
    /// path still names the object.
    ///
    /// Renames and removals keep the path one of the names that the guest
    /// knows for the object, until the guest removes the last one, through an
    /// unlink, an rmdir, or a rename over it. The inode then keeps that former
    /// name, where the guest or the host may since have put another object. So
    /// once the path is not one of those names, this fails with `ENOENT`, as
    /// an operation through the former name of an unlinked file does, and only
    /// the object's open handles still reach it.
    pub(crate) fn object_path(&self) -> lx::Result<parking_lot::RwLockReadGuard<'_, PathBuf>> {
        let aliases = self.aliases.read();
        let path = self.get_path();
        if !aliases.contains(&*path) {
            return Err(lx::Error::ENOENT);
        }
        Ok(path)
    }
}

/// Returns `suffix` relocated under a renamed prefix `new`.
///
/// An empty suffix (the renamed object itself) must not be pushed, because
/// pushing an empty path appends a trailing separator, which makes the host
/// resolve the path as a directory (and follow a symbolic link).
pub(crate) fn renamed_path(new: &Path, suffix: &Path) -> PathBuf {
    let mut path = new.to_path_buf();
    if !suffix.as_os_str().is_empty() {
        path.push(suffix);
    }
    path
}

/// Returns `path` after a `RENAME_EXCHANGE` of `first` and `second`, which
/// swaps the objects at and below the two names.
pub(crate) fn exchanged_path(path: &Path, first: &Path, second: &Path) -> PathBuf {
    if let Ok(suffix) = path.strip_prefix(first) {
        renamed_path(second, suffix)
    } else if let Ok(suffix) = path.strip_prefix(second) {
        renamed_path(first, suffix)
    } else {
        path.to_path_buf()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::InodeMap;
    use test_with_tracing::test;

    #[test]
    fn forget_saturates_and_returns_updated_count() {
        let tmp = tempfile::tempdir().unwrap();
        let volume =
            Arc::new(VirtioFsVolume::new(LxVolume::new(tmp.path()).unwrap(), 0, false).unwrap());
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
    fn lookup_count_increments_saturate() {
        let tmp = tempfile::tempdir().unwrap();
        let volume =
            Arc::new(VirtioFsVolume::new(LxVolume::new(tmp.path()).unwrap(), 0, false).unwrap());
        let (inode, _) = VirtioFsInode::new(volume, PathBuf::new()).unwrap();

        for (initial, expected) in [(1, 2), (u64::MAX - 1, u64::MAX), (u64::MAX, u64::MAX)] {
            inode.lookup_count.store(initial, Ordering::Release);
            inode.lookup(PathBuf::new());
            assert_eq!(inode.lookup_count(), expected);

            inode.lookup_count.store(initial, Ordering::Release);
            inode.inc_lookup();
            assert_eq!(inode.lookup_count(), expected);
        }
    }

    /// `LINK` records its new name after the host link, so an `UNLINK` of the
    /// node's last other name on another queue can record its removal first.
    /// The node must then reach its object through the new name.
    #[test]
    fn a_link_that_an_unlink_of_the_other_name_overtakes_keeps_the_new_name() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("old"), b"data").unwrap();
        let volume =
            Arc::new(VirtioFsVolume::new(LxVolume::new(tmp.path()).unwrap(), 0, false).unwrap());
        let (root, _) = VirtioFsInode::new(volume, PathBuf::new()).unwrap();
        let (file, _) = root.lookup_child("old".as_ref()).unwrap();

        root.link("new".as_ref(), &file).unwrap();
        root.unlink("old".as_ref(), 0).unwrap();
        file.remove_alias_prefix(Path::new("old"));
        file.add_alias(PathBuf::from("new"));

        assert_eq!(&*file.object_path().unwrap(), Path::new("new"));
        assert_eq!(file.get_attr().unwrap().size, 4);
    }

    #[test]
    fn directory_handle_checks_fail_closed_without_stable_ids() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir(tmp.path().join("allowed")).unwrap();
        let mut options = lxutil::LxVolumeOptions::new();
        options.sandbox(true);
        let mut volume =
            VirtioFsVolume::new(options.new_volume(tmp.path()).unwrap(), 0, false).unwrap();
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
                VirtioFsVolume::new(options.new_volume(root.path()).unwrap(), 0, false).unwrap();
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
        let mut volume = VirtioFsVolume::new(LxVolume::new(root).unwrap(), id, false).unwrap();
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
            let volume = Arc::new(
                VirtioFsVolume::new(
                    LxVolume::new(tmp.path()).unwrap(),
                    u32::from(aggregate),
                    false,
                )
                .unwrap(),
            );
            let mut inodes = InodeMap::new(aggregate);
            let (root, _) = VirtioFsInode::new(Arc::clone(&volume), PathBuf::new()).unwrap();
            let (root, _) = inodes.insert(root).unwrap();

            let (file, _) = root.lookup_child("entry".as_ref()).unwrap();
            assert!(matches!(file.dedup_key(), DedupKey::Ino(..)));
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

    /// A host object's identity is its device and inode numbers together:
    /// nested mounts and btrfs subvolumes give objects of one share the same
    /// inode number on different devices, as every subvolume root has 256.
    #[test]
    fn stable_inode_key_separates_devices() {
        for aggregate in [false, true] {
            let tmp = tempfile::tempdir().unwrap();
            std::fs::create_dir(tmp.path().join("subvolume")).unwrap();
            std::fs::create_dir(tmp.path().join("bind")).unwrap();
            let volume = Arc::new(
                VirtioFsVolume::new(
                    LxVolume::new(tmp.path()).unwrap(),
                    u32::from(aggregate),
                    false,
                )
                .unwrap(),
            );
            let inode = |path: &str, device_nr, inode_nr| {
                let mut stat = volume.lstat(path).unwrap();
                stat.device_nr = device_nr;
                stat.inode_nr = inode_nr;
                VirtioFsInode::with_attr(Arc::clone(&volume), PathBuf::from(path), &stat)
            };
            let mut inodes = InodeMap::new(aggregate);
            let (root, root_id) = inodes.insert(inode("", 1, 256)).unwrap();
            assert!(matches!(root.dedup_key(), DedupKey::Ino(..)));

            let (subvolume, subvolume_id) = inodes.insert(inode("subvolume", 2, 256)).unwrap();
            assert_ne!(subvolume_id, root_id);
            assert_eq!(&*root.get_path(), Path::new(""));
            assert_eq!(&*subvolume.get_path(), Path::new("subvolume"));

            // The same object reached again, as through a second bind mount,
            // keeps its node.
            let (bind, bind_id) = inodes.insert(inode("bind", 2, 256)).unwrap();
            assert_eq!(bind_id, subvolume_id);
            assert!(Arc::ptr_eq(&bind, &subvolume));
            assert_eq!(&*root.get_path(), Path::new(""));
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
            assert!(matches!(file.dedup_key(), DedupKey::Path(..)));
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

    /// The guest sees all of a share's objects under one device, but nested
    /// mounts and btrfs subvolumes put them on several host devices, whose
    /// inode numbers repeat each other's: every btrfs subvolume numbers its
    /// root 256 and its files from 257. Distinct objects must get distinct
    /// guest inode numbers, hard links one, and the objects of the root's
    /// device keep their namespaced host numbers.
    #[test]
    fn guest_inode_numbers_tell_host_devices_apart() {
        let tmp = tempfile::tempdir().unwrap();
        for volume_id in [0, 1] {
            let volume = Arc::new(
                VirtioFsVolume::new(LxVolume::new(tmp.path()).unwrap(), volume_id, false).unwrap(),
            );
            let root_device = volume.root_device_nr();
            let mut stat = volume.lstat("").unwrap();
            let mut guest_number = |path: &str, device_nr, inode_nr| {
                stat.device_nr = device_nr;
                stat.inode_nr = inode_nr;
                VirtioFsInode::with_attr(Arc::clone(&volume), PathBuf::from(path), &stat)
                    .guest_inode_nr()
            };
            let mut objects = HashMap::new();
            for device_nr in [root_device, root_device ^ 1, root_device ^ 2] {
                for inode_nr in 256..1024 {
                    let number = guest_number("", device_nr, inode_nr);
                    if device_nr == root_device {
                        assert_eq!(number, namespace_ino(volume_id, inode_nr));
                    }
                    if let Some(other) = objects.insert(number, (device_nr, inode_nr)) {
                        panic!(
                            "objects {other:?} and {:?} share guest inode number {number}",
                            (device_nr, inode_nr)
                        );
                    }
                }
            }
            assert_eq!(
                guest_number("link", root_device ^ 1, 300),
                guest_number("", root_device ^ 1, 300)
            );
        }
    }

    /// A directory enumeration reports each entry's inode number but not its
    /// device. The entries of a directory on another host device than the
    /// root, such as below a nested mount, are objects of that device, so a
    /// plain directory read must number them as lookups of the entries do.
    #[test]
    fn directory_entries_are_numbered_on_their_directory_device() {
        let tmp = tempfile::tempdir().unwrap();
        let mount = Path::new("mount");
        let file = mount.join("file");
        std::fs::create_dir(tmp.path().join(mount)).unwrap();
        std::fs::write(tmp.path().join(&file), b"data").unwrap();
        let fs = crate::VirtioFs::new(tmp.path(), None).unwrap();
        let volume = fs.get_inode(FUSE_ROOT_ID).unwrap().volume();
        // Model a mount at `mount`, whose objects lie on another device.
        let mounted = |path: &Path| {
            let mut stat = volume.lstat(path).unwrap();
            stat.device_nr = volume.root_device_nr() ^ 1;
            VirtioFsInode::with_attr(Arc::clone(&volume), path.to_owned(), &stat)
        };
        let directory = Arc::new(mounted(mount));
        let handle = directory.open(lx::O_RDONLY | lx::O_DIRECTORY).unwrap();
        let entries = crate::tests::read_directory(&fs, &handle, 0, 4096, false);
        let number = entries["file"].0;
        assert_eq!(number, mounted(&file).guest_inode_nr());
        let (unmounted, _) = VirtioFsInode::new(Arc::clone(&volume), file).unwrap();
        assert_ne!(number, unmounted.guest_inode_nr());
    }
}
