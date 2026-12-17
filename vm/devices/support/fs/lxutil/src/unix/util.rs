// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use crate::SetAttributes;
use crate::SetTime;
use std::ffi;
use std::mem;
use std::os::unix::prelude::*;
use std::path::Path;
use std::path::PathBuf;
use std::ptr;
use zerocopy::FromZeros;

const SYS_FCHMODAT2: libc::c_long = cfg_select! {
    // libc does not yet expose the generic Linux syscall number on AArch64.
    // xtask-fmt allow-target-arch sys-crate
    target_arch = "aarch64" => 452,
    _ => libc::SYS_fchmodat2,
};

// Wrapper around a C DIR* used for Unix file enumeration.
pub struct DirectoryEnumerator {
    dir: ptr::NonNull<libc::DIR>,
}

// SAFETY: The DIR stream is exclusively owned by this object and is not tied
// to the thread that opened it.
unsafe impl Send for DirectoryEnumerator {}
// SAFETY: The only operation available through a shared reference is `dirfd`,
// which just reads the stream's immutable descriptor; everything else that
// uses the stream requires `&mut self`.
unsafe impl Sync for DirectoryEnumerator {}

impl DirectoryEnumerator {
    // Create a new enumerator by taking ownership of a file descriptor.
    pub fn new(fd: impl Into<OwnedFd>) -> lx::Result<Self> {
        let fd = fd.into();
        // SAFETY: fd is a valid, owned descriptor. fdopendir takes ownership only on success; on failure the
        // OwnedFd is dropped here and closes it, so a non-directory fd (ENOTDIR) does not leak.
        let dir = check_lx_ptr(unsafe { libc::fdopendir(fd.as_raw_fd()) })?;
        // fdopendir succeeded and now owns the descriptor; closedir in Drop will close it.
        let _ = fd.into_raw_fd();
        Ok(Self { dir })
    }

    // Seek to a specific offset.
    pub fn seek(&mut self, offset: lx::off_t) {
        // BUGBUG: offset can not be an arbitrary number, it must be a value returned from previous filesystem calls.
        // SAFETY: `self.dir` is an open DIR stream owned by `self`. glibc and
        // musl implement seekdir as an lseek on the directory descriptor that
        // discards buffered entries, so an offset that was not returned by
        // telldir yields wrong entries or a later readdir error, but does not
        // access invalid memory.
        unsafe {
            if offset == 0 {
                libc::rewinddir(self.dir.as_mut());
            } else {
                libc::seekdir(self.dir.as_mut(), offset);
            }
        }
    }
}

impl AsFd for DirectoryEnumerator {
    fn as_fd(&self) -> BorrowedFd<'_> {
        // SAFETY: Safe because we are returning a borrowed fd, the DIR structure still owns it.
        unsafe { BorrowedFd::borrow_raw(libc::dirfd(self.dir.as_ptr())) }
    }
}

impl Iterator for DirectoryEnumerator {
    type Item = lx::Result<lx::DirEntry>;

    fn next(&mut self) -> Option<Self::Item> {
        // SAFETY: Following the contract for readdir (setting errno to 0 before calling, validating return value).
        // We are only looking for our set errno value within this function, so thread-safety is not a concern.
        let entry = unsafe {
            // Errno must be reset so the end of enumeration can be detected.
            set_errno(0);
            let entry = libc::readdir(self.dir.as_mut());
            if entry.is_null() {
                // If errno is still zero, it's not an error but the end of the directory.
                let errno = lx::Error::last_os_error();
                if errno.value() == 0 {
                    return None;
                } else {
                    return Some(Err(errno));
                }
            }
            *entry
        };

        // Find the NULL terminator and convert into an LxString.
        let index = entry.d_name.iter().position(|c| *c == 0);
        let name = if let Some(index) = index {
            lx::LxString::from_vec(entry.d_name[..index].iter().map(|c| *c as _).collect())
        } else {
            // The name must have a NULL terminator.
            return Some(Err(lx::Error::EIO));
        };

        Some(Ok(lx::DirEntry {
            name,
            inode_nr: entry.d_ino,
            offset: entry.d_off,
            file_type: entry.d_type,
        }))
    }
}

impl Drop for DirectoryEnumerator {
    fn drop(&mut self) {
        // SAFETY: Calling C API as documented, with no special requirements.
        unsafe {
            libc::closedir(self.dir.as_mut());
        }
    }
}

// Helper to create a CString from a Path.
pub fn path_to_cstr(path: &Path) -> lx::Result<ffi::CString> {
    create_cstr(path.as_os_str().as_bytes())
}

// Helper to create a CString from a utf-8 vector and return an lx::Result if it fails.
pub fn create_cstr(value: impl Into<Vec<u8>>) -> lx::Result<ffi::CString> {
    ffi::CString::new(value).map_err(|_| lx::Error::EINVAL)
}

// Return an lx::Result if a libc return value is negative. Otherwise, return the value.
pub fn check_lx_errno<T: PartialOrd<T> + Default>(result: T) -> lx::Result<T> {
    if result < Default::default() {
        Err(lx::Error::last_os_error())
    } else {
        Ok(result)
    }
}

// Checks if a pointer returned from a libc function is NULL, and returns an lx::Result if it is.
pub fn check_lx_ptr<T>(result: *mut T) -> lx::Result<ptr::NonNull<T>> {
    ptr::NonNull::new(result).ok_or_else(lx::Error::last_os_error)
}

/// Change the value of errno for the current thread.
fn set_errno(error: i32) {
    // SAFETY: __errno_location returns a valid pointer to the calling thread's
    // errno.
    unsafe {
        *libc::__errno_location() = error;
    }
}

pub fn stat_fs(file: &std::fs::File) -> lx::Result<lx::StatFs> {
    // SAFETY: libc::statfs consists only of integers, so all-zero is valid.
    // The descriptor is owned by `file`, and `stat_fs` is a valid, writable
    // statfs buffer.
    let stat_fs = unsafe {
        let mut stat_fs = mem::zeroed();
        check_lx_errno(libc::fstatfs(file.as_raw_fd(), &mut stat_fs))?;
        stat_fs
    };

    // SAFETY: lx::StatFs is identical to libc's version, and padding bytes are not exposed, so just transmute it.
    // N.B. This call won't compile if the two aren't the same size.
    Ok(unsafe { mem::transmute::<libc::statfs, lx::StatFs>(stat_fs) })
}

#[repr(C)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

// An empty path denotes the already captured volume root.
pub fn openat(
    dirfd: &std::fs::File,
    path: &Path,
    flags: i32,
    options: Option<crate::LxCreateOptions>,
) -> lx::Result<std::fs::File> {
    crate::path::validate_relative_path(path)?;
    let path = if path.as_os_str().is_empty() {
        Path::new(".")
    } else {
        path
    };
    let path = path_to_cstr(path)?;
    let creating = flags & libc::O_CREAT != 0 || flags & libc::O_TMPFILE == libc::O_TMPFILE;
    // O_PATH opens reject data-open flags.
    let flags = if flags & libc::O_PATH == 0 {
        // Avoid waiting for a peer if the final component is a FIFO.
        // TODO: Retain O_PATH handles at lookup to reject special files before data opens.
        flags | libc::O_NOCTTY | libc::O_NONBLOCK
    } else {
        flags
    };
    let how = OpenHow {
        flags: (flags | libc::O_NOFOLLOW | libc::O_CLOEXEC) as u32 as u64,
        mode: if creating {
            u64::from(options.unwrap_or_default().mode & 0o7777)
        } else {
            0
        },
        // RESOLVE_NO_SYMLINKS | RESOLVE_BENEATH.
        resolve: 0x04 | 0x08,
    };

    // SAFETY: The pathname and open_how buffer remain valid throughout the syscall.
    unsafe {
        let fd = check_lx_errno(libc::syscall(
            libc::SYS_openat2,
            dirfd.as_raw_fd(),
            path.as_ptr(),
            &how,
            size_of::<OpenHow>(),
        ))? as libc::c_int;
        Ok(std::fs::File::from_raw_fd(fd))
    }
}

pub struct Parent<'a> {
    root: &'a std::fs::File,
    directory: Option<std::fs::File>,
    pub name: &'a Path,
}

impl<'a> Parent<'a> {
    pub fn new(root: &'a std::fs::File, path: &'a Path) -> lx::Result<Self> {
        crate::path::validate_relative_path(path)?;
        let parent = path.parent().unwrap_or(Path::new(""));
        let name = path.file_name().map(Path::new).unwrap_or(Path::new(""));
        let directory = if parent.as_os_str().is_empty() {
            None
        } else {
            Some(openat(
                root,
                parent,
                libc::O_PATH | libc::O_DIRECTORY,
                None,
            )?)
        };
        Ok(Self {
            root,
            directory,
            name,
        })
    }

    pub fn directory(&self) -> &std::fs::File {
        self.directory.as_ref().unwrap_or(self.root)
    }

    pub fn proc_path(&self) -> lx::Result<ffi::CString> {
        let name = if self.name.as_os_str().is_empty() {
            Path::new(".")
        } else {
            self.name
        };
        path_to_cstr(&get_proc_fd_path(self.directory()).join(name))
    }
}

// Get the path to a file descriptor in /proc/self/fd.
fn get_proc_fd_path(fd: &std::fs::File) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", fd.as_raw_fd()))
}

pub fn stat_at(fd: &std::fs::File, path: &Path) -> lx::Result<lx::StatEx> {
    let path = path_to_cstr(path)?;
    let mut stat = lx::StatEx::new_zeroed();
    // SAFETY: The output buffer has the Linux statx layout and remains valid throughout the call.
    unsafe {
        check_lx_errno(libc::syscall(
            libc::SYS_statx,
            fd.as_raw_fd(),
            path.as_ptr(),
            libc::AT_SYMLINK_NOFOLLOW | libc::AT_EMPTY_PATH,
            0x000007ff | 0x00000800, // STATX_BASIC_STATS | STATX_BTIME.
            &mut stat,
        ))?;
    }
    Ok(stat)
}

fn chmod_at(fd: &std::fs::File, path: &Path, mode: lx::mode_t) -> lx::Result<()> {
    let cpath = path_to_cstr(path)?;
    // SAFETY: Calling the no-follow chmod syscall with a valid pathname.
    let result = unsafe {
        libc::syscall(
            SYS_FCHMODAT2,
            fd.as_raw_fd(),
            cpath.as_ptr(),
            mode,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if result < 0 && lx::Error::last_os_error() == lx::Error::ENOSYS {
        return chmod_at_fallback(fd, path, mode);
    }
    check_lx_errno(result)?;
    Ok(())
}

fn chmod_at_fallback(fd: &std::fs::File, path: &Path, mode: lx::mode_t) -> lx::Result<()> {
    let file = openat(fd, path, libc::O_PATH, None)?;
    if lx::s_islnk(stat_at(&file, Path::new(""))?.mode.into()) {
        return Err(lx::Error::ENOTSUP);
    }
    // Follow only the trusted procfs link to the pinned, non-symlink object.
    let path = path_to_cstr(&get_proc_fd_path(&file))?;
    // SAFETY: The descriptor and pathname remain valid until chmod completes.
    unsafe { check_lx_errno(libc::chmod(path.as_ptr(), mode))? };
    Ok(())
}

/// Apply attributes either to the fd, or to a subpath of the fd.
///
/// Linux will remove the set-user-ID and set-group-ID bits as appropriate, so unlike the Windows
/// version this doesn't need to be done explicitly.
pub fn set_attr(fd: &std::fs::File, path: Option<&Path>, attr: &SetAttributes) -> lx::Result<()> {
    // Ctime is updated by most of the operations below, so don't explicitly
    // update it if not needed.
    let mut need_ctime_update = !attr.ctime.is_omit();

    if let Some(size) = attr.size {
        if let Some(path) = path {
            // We must open the file since truncate always follows symlinks.
            let file = openat(fd, path, libc::O_WRONLY | libc::O_NOFOLLOW, None)?;
            truncate(&file, size)?;
        } else {
            truncate(fd, size)?;
        }

        need_ctime_update = false;
    }

    let cpath = if let Some(path) = path {
        path_to_cstr(path)?
    } else {
        ffi::CString::default()
    };

    if let Some(mode) = attr.mode {
        if let Some(path) = path {
            chmod_at(fd, path, mode)?;
        } else {
            fd.set_permissions(std::fs::Permissions::from_mode(mode))
                .map_err(io_to_lx)?;
        }

        need_ctime_update = false;
    }

    if attr.uid.is_some() || attr.gid.is_some() {
        chown_at(fd, path.map(|_| cpath.as_c_str()), attr.uid, attr.gid)?;
        need_ctime_update = false;
    }

    if !attr.atime.is_omit() || !attr.mtime.is_omit() {
        let times = [
            set_time_to_timespec(&attr.atime),
            set_time_to_timespec(&attr.mtime),
        ];

        if path.is_none() {
            // SAFETY: The descriptor is owned by `fd`, and `times` is an array
            // of two timespecs, as required.
            unsafe {
                check_lx_errno(libc::futimens(fd.as_raw_fd(), times.as_ptr()))?;
            }
        } else {
            // SAFETY: The descriptor is owned by `fd`, the pathname is
            // NUL-terminated, and `times` is an array of two timespecs; all
            // outlive the call.
            unsafe {
                check_lx_errno(libc::utimensat(
                    fd.as_raw_fd(),
                    cpath.as_ptr(),
                    times.as_ptr(),
                    libc::AT_SYMLINK_NOFOLLOW,
                ))?;
            }
        }

        need_ctime_update = false;
    }

    // If a ctime update was requested and didn't already happen, perform a no-op operation that
    // has a ctime update as a side-effect.
    // N.B. There is no way to explicitly set ctime, so any SetTime::Some also sets the value to
    //      the current time.
    if need_ctime_update {
        chown_at(fd, path.map(|_| cpath.as_c_str()), None, None)?;
    }

    Ok(())
}

/// Truncates or extends `file` to `size` bytes.
fn truncate(file: &std::fs::File, size: lx::off_t) -> lx::Result<()> {
    // A negative size fails the conversion, as ftruncate would with EINVAL.
    let size = u64::try_from(size).map_err(|_| lx::Error::EINVAL)?;
    file.set_len(size).map_err(io_to_lx)
}

/// Changes the owner of `fd`, or of `path` relative to `fd` without following a final symlink.
/// `None` leaves the corresponding ID unchanged.
fn chown_at(
    fd: &std::fs::File,
    path: Option<&ffi::CStr>,
    uid: Option<lx::uid_t>,
    gid: Option<lx::gid_t>,
) -> lx::Result<()> {
    if let Some(path) = path {
        // SAFETY: The descriptor is owned by `fd`, and the pathname is
        // NUL-terminated and outlives the call.
        unsafe {
            check_lx_errno(libc::fchownat(
                fd.as_raw_fd(),
                path.as_ptr(),
                uid.unwrap_or(lx::UID_INVALID),
                gid.unwrap_or(lx::GID_INVALID),
                libc::AT_SYMLINK_NOFOLLOW,
            ))?;
        }
    } else {
        std::os::unix::fs::fchown(fd, uid, gid).map_err(io_to_lx)?;
    }
    Ok(())
}

/// Converts an error from a std I/O call, preserving the OS error code.
pub fn io_to_lx(error: std::io::Error) -> lx::Error {
    match error.raw_os_error() {
        Some(errno) => lx::Error::from_lx(errno),
        None => error.into(),
    }
}

/// Create a timespec with either omit, now or a value.
fn set_time_to_timespec(time: &SetTime) -> libc::timespec {
    match time {
        SetTime::Omit => libc::timespec {
            tv_sec: 0,
            tv_nsec: libc::UTIME_OMIT,
        },
        SetTime::Set(duration) => libc::timespec {
            tv_sec: duration.as_secs() as _,
            tv_nsec: duration.subsec_nanos() as _,
        },
        SetTime::Now => libc::timespec {
            tv_sec: 0,
            tv_nsec: libc::UTIME_NOW,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use test_with_tracing::test;

    #[test]
    fn chmod_fallback_preserves_no_follow_and_needs_no_read_access() {
        let root = tempfile::tempdir().unwrap();
        let file = root.path().join("file");
        std::fs::write(&file, b"unchanged").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o0)).unwrap();
        std::os::unix::fs::symlink("file", root.path().join("link")).unwrap();
        let directory = std::fs::File::open(root.path()).unwrap();
        chmod_at_fallback(&directory, Path::new("file"), 0o640).unwrap();
        assert_eq!(
            std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
            0o640
        );
        assert_eq!(
            chmod_at_fallback(&directory, Path::new("link"), 0o777).unwrap_err(),
            lx::Error::ENOTSUP
        );
        assert_eq!(
            std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
            0o640
        );
    }

    #[test]
    fn directory_enumerator_seek_and_fd() {
        let root = tempfile::tempdir().unwrap();
        for name in ["a", "b", "c"] {
            std::fs::write(root.path().join(name), b"").unwrap();
        }
        let directory = std::fs::File::open(root.path()).unwrap();
        let mut enumerator = DirectoryEnumerator::new(directory.try_clone().unwrap()).unwrap();
        assert_eq!(
            std::fs::File::from(enumerator.as_fd().try_clone_to_owned().unwrap())
                .metadata()
                .unwrap()
                .ino(),
            directory.metadata().unwrap().ino()
        );

        let entries = enumerator.by_ref().collect::<lx::Result<Vec<_>>>().unwrap();
        let mut names = entries
            .iter()
            .map(|e| e.name.as_bytes().to_vec())
            .collect::<Vec<_>>();
        names.sort();
        assert_eq!(names, [&b"."[..], b"..", b"a", b"b", b"c"]);
        assert!(enumerator.next().is_none());

        // Seeking to an entry's offset resumes after that entry.
        enumerator.seek(entries[1].offset);
        let rest = enumerator.by_ref().collect::<lx::Result<Vec<_>>>().unwrap();
        assert_eq!(
            rest.iter().map(|e| &e.name).collect::<Vec<_>>(),
            entries[2..].iter().map(|e| &e.name).collect::<Vec<_>>()
        );

        // Offset zero rewinds.
        enumerator.seek(0);
        assert_eq!(enumerator.count(), entries.len());
    }

    #[test]
    fn directory_enumerator_tolerates_arbitrary_offsets() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("file"), b"").unwrap();
        let directory = std::fs::File::open(root.path()).unwrap();
        let mut enumerator = DirectoryEnumerator::new(directory).unwrap();
        // Offsets come from the guest, so bogus values must not cause memory errors.
        for offset in [1, 12345, i64::MAX, -1, i64::MIN] {
            enumerator.seek(offset);
            for entry in enumerator.by_ref().take(10) {
                let _ = entry;
            }
        }
        enumerator.seek(0);
        assert_eq!(enumerator.count(), 3);
    }

    fn open_fds() -> usize {
        std::fs::read_dir("/proc/self/fd").unwrap().count()
    }

    #[test]
    fn directory_enumerator_on_non_directory_does_not_leak_fd() {
        let root = tempfile::tempdir().unwrap();
        let file = root.path().join("file");
        std::fs::write(&file, b"data").unwrap();
        let before = open_fds();
        for _ in 0..200 {
            let fd = std::fs::File::open(&file).unwrap();
            assert_eq!(
                DirectoryEnumerator::new(fd).err().unwrap(),
                lx::Error::ENOTDIR
            );
        }
        let after = open_fds();
        assert!(
            after < before + 100,
            "200 failed enumerations: {before} -> {after} descriptors open"
        );
    }
}
