// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Directory-relative operations on opened handles: opening, creating,
//! renaming, hard-linking, and enumerating entries relative to an opened
//! directory, and querying the identity of an opened file.

use crate::windows::ObjectAttributes;
use crate::windows::UnicodeString;
use crate::windows::UnicodeStringRef;
use crate::windows::chk_status;
use std::cell::UnsafeCell;
use std::fs;
use std::io;
use std::os::windows::io::AsHandle;
use std::os::windows::io::AsRawHandle;
use std::os::windows::io::FromRawHandle;
use std::ptr;
use std::ptr::null_mut;
use std::sync::atomic::AtomicI32;
use std::sync::atomic::Ordering;
use widestring::U16Str;
use widestring::U16String;
use widestring::u16str;
use windows_sys::Wdk::Storage::FileSystem as ntioapi;
use windows_sys::Win32::Foundation::OBJ_CASE_INSENSITIVE;
use windows_sys::Win32::Foundation::STATUS_NO_MORE_FILES;
use windows_sys::Win32::Foundation::STATUS_PENDING;
use windows_sys::Win32::Storage::FileSystem::DELETE;
use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_NORMAL;
use windows_sys::Win32::Storage::FileSystem::FILE_GENERIC_READ;
use windows_sys::Win32::Storage::FileSystem::FILE_GENERIC_WRITE;
use windows_sys::Win32::Storage::FileSystem::FILE_ID_INFO;
use windows_sys::Win32::Storage::FileSystem::FILE_LIST_DIRECTORY;
use windows_sys::Win32::Storage::FileSystem::FILE_READ_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_DELETE;
use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ;
use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_WRITE;
use windows_sys::Win32::Storage::FileSystem::FILE_STANDARD_INFO;
use windows_sys::Win32::Storage::FileSystem::FileIdInfo;
use windows_sys::Win32::Storage::FileSystem::FileStandardInfo;
use windows_sys::Win32::Storage::FileSystem::GetFileInformationByHandleEx;
use windows_sys::Win32::Storage::FileSystem::SYNCHRONIZE;
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;

/// Stable identity and EOF for one opened file generation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FileIdentity {
    pub volume_serial_number: u64,
    pub file_id: [u8; 16],
    pub end_of_file: u64,
}

struct PendingIoStatus(UnsafeCell<IO_STATUS_BLOCK>);

impl PendingIoStatus {
    fn new() -> Self {
        let mut io_status = IO_STATUS_BLOCK::default();
        io_status.Anonymous.Status = STATUS_PENDING;
        Self(UnsafeCell::new(io_status))
    }

    fn as_ptr(&self) -> *mut IO_STATUS_BLOCK {
        self.0.get()
    }

    fn completion_status(&self) -> Option<i32> {
        // SAFETY: IO_STATUS_BLOCK begins with its aligned NTSTATUS. The kernel
        // may update it until it changes from STATUS_PENDING.
        let status = unsafe { &*self.0.get().cast::<AtomicI32>() }.load(Ordering::Acquire);
        (status != STATUS_PENDING).then_some(status)
    }
}

fn ensure_synchronous(file: &fs::File) -> io::Result<()> {
    let mut mode = ntioapi::FILE_MODE_INFORMATION::default();
    let io_status = PendingIoStatus::new();
    let mut status = unsafe {
        ntioapi::NtQueryInformationFile(
            file.as_raw_handle(),
            io_status.as_ptr(),
            (&raw mut mode).cast(),
            size_of::<ntioapi::FILE_MODE_INFORMATION>() as u32,
            ntioapi::FileModeInformation,
        )
    };
    if status == STATUS_PENDING {
        loop {
            if let Some(completion_status) = io_status.completion_status() {
                status = completion_status;
                break;
            }
            // FILE_SKIP_SET_EVENT_ON_HANDLE can suppress file-object signaling.
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    }
    chk_status(status)?;
    if mode.Mode & (ntioapi::FILE_SYNCHRONOUS_IO_ALERT | ntioapi::FILE_SYNCHRONOUS_IO_NONALERT) == 0
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "relative file operation requires a synchronous handle",
        ));
    }
    Ok(())
}

fn validate_relative_component(name: &std::ffi::OsStr, description: &str) -> io::Result<U16String> {
    let name = U16String::from_os_str(name);
    // Native relative opens do not apply Win32 dot-component normalization,
    // but dot names still violate this API's single-component contract.
    if name.is_empty()
        || name.as_slice().contains(&0)
        || name == u16str!(".")
        || name == u16str!("..")
        || name.as_slice().iter().any(|character| {
            *character == b'/' as u16 || *character == b'\\' as u16 || *character == b':' as u16
        })
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{description} name must be one non-special path component"),
        ));
    }
    Ok(name)
}

/// Opens an existing regular file relative to an opened directory.
///
/// The resulting handle allows read sharing only. While it remains open,
/// writers are rejected through every name of the file, and the opened name
/// cannot be renamed or deleted. The file system tracks rename and delete
/// sharing per name, so other hard links to the file are not protected.
pub fn open_relative_read_only(
    directory: &fs::File,
    name: &std::ffi::OsStr,
) -> io::Result<fs::File> {
    open_relative(
        directory,
        name,
        FILE_GENERIC_READ,
        FILE_SHARE_READ,
        ntioapi::FILE_OPEN,
        ntioapi::FILE_NON_DIRECTORY_FILE,
    )
}

/// Opens an existing file relative to a directory without denying access to
/// other handles. This is intended for identity checks during publication,
/// not for retaining an immutable restore generation.
pub fn open_relative_for_identity(
    directory: &fs::File,
    name: &std::ffi::OsStr,
) -> io::Result<fs::File> {
    open_relative(
        directory,
        name,
        FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        ntioapi::FILE_OPEN,
        ntioapi::FILE_NON_DIRECTORY_FILE,
    )
}

/// Creates a new file relative to an opened directory.
///
/// The returned handle supports writing, identity queries, and hard-link
/// creation.
pub fn create_relative_new(directory: &fs::File, name: &std::ffi::OsStr) -> io::Result<fs::File> {
    open_relative(
        directory,
        name,
        FILE_GENERIC_WRITE | FILE_READ_ATTRIBUTES | DELETE,
        FILE_SHARE_READ,
        ntioapi::FILE_CREATE,
        ntioapi::FILE_NON_DIRECTORY_FILE,
    )
}

fn open_relative(
    directory: &fs::File,
    name: &std::ffi::OsStr,
    desired_access: u32,
    share_access: u32,
    create_disposition: u32,
    file_type: u32,
) -> io::Result<fs::File> {
    let name = validate_relative_component(name, "file")?;
    let name = UnicodeString::new(name.as_slice())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "file name is too long"))?;
    let mut attributes = ObjectAttributes::new();
    attributes
        .name(&name)
        .root(directory.as_handle())
        .attributes(OBJ_CASE_INSENSITIVE);
    let mut handle = null_mut();
    let mut io_status = IO_STATUS_BLOCK::default();
    let status = unsafe {
        ntioapi::NtCreateFile(
            &mut handle,
            desired_access | SYNCHRONIZE,
            attributes.as_ptr(),
            &mut io_status,
            ptr::null(),
            FILE_ATTRIBUTE_NORMAL,
            share_access,
            create_disposition,
            file_type | ntioapi::FILE_OPEN_REPARSE_POINT | ntioapi::FILE_SYNCHRONOUS_IO_NONALERT,
            ptr::null(),
            0,
        )
    };
    chk_status(status)?;
    Ok(unsafe { fs::File::from_raw_handle(handle) })
}

/// Creates a hard link to `source` relative to an exact opened directory.
///
/// `source` must have been opened for synchronous I/O and with delete access.
pub fn hard_link_relative(
    source: &fs::File,
    directory: &fs::File,
    name: &std::ffi::OsStr,
) -> io::Result<()> {
    ensure_synchronous(source)?;
    let name = validate_relative_component(name, "hard-link")?;
    set_relative_name(source, directory, &name, NameOperation::HardLink)
}

/// Renames a directory between two opened parents without replacing an
/// existing entry. Both names must be single, non-special components.
pub fn rename_directory_no_replace(
    from_directory: &fs::File,
    from: &std::ffi::OsStr,
    to_directory: &fs::File,
    to: &std::ffi::OsStr,
) -> io::Result<()> {
    let name = validate_relative_component(to, "rename")?;
    let source = open_relative(
        from_directory,
        from,
        DELETE,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        ntioapi::FILE_OPEN,
        ntioapi::FILE_DIRECTORY_FILE,
    )?;
    set_relative_name(&source, to_directory, &name, NameOperation::Rename)
}

enum NameOperation {
    HardLink,
    Rename,
}

// Both callers supply a synchronous source with DELETE access.
fn set_relative_name(
    source: &fs::File,
    directory: &fs::File,
    name: &U16Str,
    operation: NameOperation,
) -> io::Result<()> {
    let too_long = || io::Error::new(io::ErrorKind::InvalidInput, "destination name is too long");
    let name_bytes = name
        .len()
        .checked_mul(size_of::<u16>())
        .and_then(|length| u32::try_from(length).ok())
        .ok_or_else(too_long)?;

    // The link and rename requests have the same fields, each with a trailing
    // UTF-16 name. Use the kernel's layout for the selected information class.
    macro_rules! name_information {
        ($ty:ty) => {{
            let bytes = std::mem::offset_of!($ty, FileName)
                .checked_add(name_bytes as usize)
                .ok_or_else(too_long)?
                .max(size_of::<$ty>());
            let length = u32::try_from(bytes).map_err(|_| too_long())?;
            let mut buffer = vec![0_u64; bytes.div_ceil(size_of::<u64>())];
            let information = buffer.as_mut_ptr().cast::<$ty>();
            // SAFETY: the buffer is aligned and sized for the header and exact name.
            unsafe {
                (*information).Anonymous.ReplaceIfExists = false;
                (*information).RootDirectory = directory.as_raw_handle();
                (*information).FileNameLength = name_bytes;
                ptr::copy_nonoverlapping(
                    name.as_ptr(),
                    (&raw mut (*information).FileName).cast::<u16>(),
                    name.len(),
                );
            }
            (buffer, length)
        }};
    }
    let ((mut information, length), class) = match operation {
        NameOperation::HardLink => (
            name_information!(ntioapi::FILE_LINK_INFORMATION),
            ntioapi::FileLinkInformation,
        ),
        NameOperation::Rename => (
            name_information!(ntioapi::FILE_RENAME_INFORMATION),
            ntioapi::FileRenameInformation,
        ),
    };
    let mut io_status = IO_STATUS_BLOCK::default();
    // SAFETY: both handles and the corresponding information buffer remain
    // live for the synchronous call, which retains none of them.
    unsafe {
        chk_status(ntioapi::NtSetInformationFile(
            source.as_raw_handle(),
            &mut io_status,
            information.as_mut_ptr().cast(),
            length,
            class,
        ))?;
    }
    Ok(())
}

/// Opens a new synchronous file object for the directory that `directory`
/// refers to. The empty name relative to `directory` involves no path lookup,
/// so a rename cannot redirect it, and `FILE_OPEN_REPARSE_POINT` keeps a
/// directory reparse point from being followed.
fn reopen_directory_for_listing(directory: &fs::File) -> io::Result<fs::File> {
    let name = UnicodeStringRef::empty();
    let mut attributes = ObjectAttributes::new();
    attributes.name(&name).root(directory.as_handle());
    let mut handle = null_mut();
    let mut io_status = IO_STATUS_BLOCK::default();
    // SAFETY: the attributes, name, and output pointers are valid for this
    // synchronous call.
    let status = unsafe {
        ntioapi::NtOpenFile(
            &mut handle,
            FILE_LIST_DIRECTORY | SYNCHRONIZE,
            attributes.as_ptr(),
            &mut io_status,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            ntioapi::FILE_DIRECTORY_FILE
                | ntioapi::FILE_OPEN_REPARSE_POINT
                | ntioapi::FILE_SYNCHRONOUS_IO_NONALERT,
        )
    };
    chk_status(status)?;
    // SAFETY: the successful open returned a new handle owned by the caller.
    Ok(unsafe { fs::File::from_raw_handle(handle) })
}

/// Enumerates the entry names of an opened directory.
///
/// The names are read through a new synchronous file object opened relative
/// to `directory` with an empty name, which refers to the same directory
/// without following reparse points. The result therefore does not depend on
/// the I/O mode, search expression, or scan position of `directory`'s own file
/// object, and none of them change.
pub fn directory_entry_names(directory: &fs::File) -> io::Result<Vec<std::ffi::OsString>> {
    const BUFFER_SIZE: usize = 4096;
    const BUFFER_WORDS: usize = BUFFER_SIZE / size_of::<u64>();

    let directory = reopen_directory_for_listing(directory)?;
    let mut names = Vec::new();
    let mut restart_scan = true;
    loop {
        let mut buffer = [0_u64; BUFFER_WORDS];
        let mut io_status = IO_STATUS_BLOCK::default();
        let status = unsafe {
            ntioapi::NtQueryDirectoryFile(
                directory.as_raw_handle(),
                null_mut(),
                None,
                ptr::null(),
                &mut io_status,
                buffer.as_mut_ptr().cast(),
                BUFFER_SIZE as u32,
                ntioapi::FileNamesInformation,
                true,
                ptr::null(),
                restart_scan,
            )
        };
        restart_scan = false;
        if status == STATUS_NO_MORE_FILES {
            break;
        }
        chk_status(status)?;

        let returned = io_status.Information;
        let header_size = std::mem::offset_of!(ntioapi::FILE_NAMES_INFORMATION, FileName);
        if returned < header_size {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "directory query returned a truncated entry",
            ));
        }
        let entry = unsafe { &*buffer.as_ptr().cast::<ntioapi::FILE_NAMES_INFORMATION>() };
        let name_length = usize::try_from(entry.FileNameLength).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "directory entry name length exceeds usize",
            )
        })?;
        if !name_length.is_multiple_of(2) || header_size + name_length > returned {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "directory query returned an invalid entry name",
            ));
        }
        let name = unsafe {
            std::slice::from_raw_parts(entry.FileName.as_ptr(), name_length / size_of::<u16>())
        };
        let name = U16Str::from_slice(name).to_os_string();
        if name != "." && name != ".." {
            names.push(name);
        }
    }
    Ok(names)
}

/// Queries `FILE_ID_INFO` and the current EOF for an opened file.
pub fn file_identity(file: &fs::File) -> io::Result<FileIdentity> {
    let mut identity = FILE_ID_INFO::default();
    let result = unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            FileIdInfo,
            (&raw mut identity).cast(),
            size_of::<FILE_ID_INFO>() as u32,
        )
    };
    if result == 0 {
        return Err(io::Error::last_os_error());
    }

    let mut standard = FILE_STANDARD_INFO::default();
    let result = unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            FileStandardInfo,
            (&raw mut standard).cast(),
            size_of::<FILE_STANDARD_INFO>() as u32,
        )
    };
    if result == 0 {
        return Err(io::Error::last_os_error());
    }
    if standard.Directory || standard.DeletePending {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "handle is not an available regular file",
        ));
    }
    let end_of_file = u64::try_from(standard.EndOfFile)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "file has a negative EOF"))?;
    Ok(FileIdentity {
        volume_serial_number: identity.VolumeSerialNumber,
        file_id: identity.FileId.Identifier,
        end_of_file,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::OpenOptions;
    use std::io::Read;
    use std::io::Write;
    use std::os::windows::fs::OpenOptionsExt;
    use std::path::Path;
    use std::path::PathBuf;
    use test_with_tracing::test;
    use windows_sys::Win32::Foundation::ERROR_PRIVILEGE_NOT_HELD;
    use windows_sys::Win32::Foundation::ERROR_SHARING_VIOLATION;
    use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_BACKUP_SEMANTICS;
    use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
    use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OVERLAPPED;

    struct TestDirectory(PathBuf);

    impl TestDirectory {
        fn new() -> Self {
            loop {
                let mut id = [0; 16];
                getrandom::fill(&mut id).unwrap();
                let path = std::env::temp_dir()
                    .join(format!("pal-relative-{:032x}", u128::from_ne_bytes(id)));
                match fs::create_dir(&path) {
                    Ok(()) => return Self(path),
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                    Err(error) => panic!("failed to create test directory: {error}"),
                }
            }
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TestDirectory {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    fn open_directory(path: &Path, overlapped: bool) -> fs::File {
        let flags = FILE_FLAG_BACKUP_SEMANTICS | if overlapped { FILE_FLAG_OVERLAPPED } else { 0 };
        OpenOptions::new()
            .read(true)
            .custom_flags(flags)
            .open(path)
            .unwrap()
    }

    /// Creates a symbolic link, or returns `false` if this process lacks the
    /// privilege to do so.
    fn create_symbolic_link(original: &Path, link: &Path, directory: bool) -> bool {
        let result = if directory {
            std::os::windows::fs::symlink_dir(original, link)
        } else {
            std::os::windows::fs::symlink_file(original, link)
        };
        match result {
            Ok(()) => true,
            Err(error) if error.raw_os_error() == Some(ERROR_PRIVILEGE_NOT_HELD as i32) => {
                println!(
                    "Test case skipped (creating symbolic links requires \
                     SeCreateSymbolicLinkPrivilege or Developer Mode)"
                );
                false
            }
            Err(error) => panic!("failed to create symbolic link: {error}"),
        }
    }

    /// Returns the next name from a query issued directly on `directory`.
    fn query_next_name(
        directory: &fs::File,
        filter: Option<&str>,
        restart_scan: bool,
    ) -> Option<String> {
        let filter = filter.map(|filter| UnicodeString::try_from(filter).unwrap());
        let mut buffer = [0_u64; 512];
        let mut io_status = IO_STATUS_BLOCK::default();
        // SAFETY: `directory` was opened for synchronous I/O, so the query
        // completes before the buffers go out of scope.
        let status = unsafe {
            ntioapi::NtQueryDirectoryFile(
                directory.as_raw_handle(),
                null_mut(),
                None,
                ptr::null(),
                &mut io_status,
                buffer.as_mut_ptr().cast(),
                size_of_val(&buffer) as u32,
                ntioapi::FileNamesInformation,
                true,
                filter
                    .as_ref()
                    .map_or(ptr::null(), |filter| filter.as_ptr()),
                restart_scan,
            )
        };
        if status == STATUS_NO_MORE_FILES {
            return None;
        }
        chk_status(status).unwrap();
        let entry = buffer.as_ptr().cast::<ntioapi::FILE_NAMES_INFORMATION>();
        // SAFETY: the successful query stored one complete entry in `buffer`.
        let name = unsafe {
            std::slice::from_raw_parts(
                (&raw const (*entry).FileName).cast::<u16>(),
                (*entry).FileNameLength as usize / size_of::<u16>(),
            )
        };
        Some(U16Str::from_slice(name).to_string().unwrap())
    }

    #[test]
    fn relative_name_must_be_one_non_special_component() {
        for name in [
            "",
            ".",
            "..",
            "dir\\file",
            "dir/file",
            "file:stream",
            "nul\0name",
        ] {
            let error = validate_relative_component(name.as_ref(), "file").unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{name:?}");
        }

        for name in ["file", ".file", "..."] {
            assert!(
                validate_relative_component(name.as_ref(), "file").is_ok(),
                "{name:?}"
            );
        }
    }

    #[test]
    fn relative_name_preserves_unpaired_surrogates() {
        let name = U16String::from_vec([b'f' as u16, 0xd800]);
        let validated = validate_relative_component(&name.to_os_string(), "file").unwrap();
        assert_eq!(validated, name);
    }

    #[test]
    fn rename_directory_no_replace_leaves_existing_destinations_under_long_paths() {
        use std::os::windows::ffi::OsStrExt;

        let directory = tempfile::tempdir().unwrap();
        let mut root = directory.path().to_owned();
        while root.as_os_str().encode_wide().count() <= 320 {
            root.push("long-path-component");
        }
        let source = root.join("source");
        fs::create_dir_all(&source).unwrap();
        fs::write(source.join("file"), b"source").unwrap();
        fs::create_dir(root.join("empty")).unwrap();
        fs::write(root.join("file"), b"file").unwrap();
        let parent = crate::fs::open_directory(&root).unwrap();
        let rename = |from: &str, to: &str| {
            rename_directory_no_replace(&parent, from.as_ref(), &parent, to.as_ref())
        };

        for destination in ["empty", "file"] {
            let error = rename("source", destination).unwrap_err();
            assert_eq!(
                error.kind(),
                io::ErrorKind::AlreadyExists,
                "{destination}: {error}"
            );
        }
        for invalid in ["a\0b", "..", "nested\\renamed"] {
            assert_eq!(
                rename("source", invalid).unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
            assert_eq!(
                rename(invalid, "renamed").unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
        }
        assert!(rename("file", "renamed").is_err());
        assert!(fs::read_dir(root.join("empty")).unwrap().next().is_none());
        assert_eq!(fs::read(root.join("file")).unwrap(), b"file");
        assert_eq!(fs::read(source.join("file")).unwrap(), b"source");

        let nested = root.join("nested");
        fs::create_dir(&nested).unwrap();
        let target_parent = crate::fs::open_directory(&nested).unwrap();
        rename_directory_no_replace(
            &parent,
            "source".as_ref(),
            &target_parent,
            "renamed".as_ref(),
        )
        .unwrap();
        assert!(!source.exists());
        assert_eq!(
            fs::read(nested.join("renamed").join("file")).unwrap(),
            b"source"
        );
    }

    #[test]
    fn relative_file_lifecycle_uses_the_opened_directory() {
        let root = TestDirectory::new();
        let directory = open_directory(root.path(), false);
        let mut source = create_relative_new(&directory, "source".as_ref()).unwrap();
        source.write_all(b"contents").unwrap();
        let source_identity = file_identity(&source).unwrap();

        hard_link_relative(&source, &directory, "link".as_ref()).unwrap();
        drop(source);
        let mut link = open_relative_read_only(&directory, "link".as_ref()).unwrap();
        let mut contents = Vec::new();
        link.read_to_end(&mut contents).unwrap();
        assert_eq!(contents, b"contents");
        assert_eq!(file_identity(&link).unwrap(), source_identity);
        assert_eq!(
            file_identity(&open_relative_for_identity(&directory, "source".as_ref()).unwrap())
                .unwrap(),
            source_identity
        );

        let mut names: Vec<_> = directory_entry_names(&directory)
            .unwrap()
            .into_iter()
            .map(|name| name.to_string_lossy().into_owned())
            .collect();
        names.sort();
        assert_eq!(names, vec!["link".to_owned(), "source".to_owned()]);
        assert_eq!(
            create_relative_new(&directory, "source".as_ref())
                .unwrap_err()
                .kind(),
            io::ErrorKind::AlreadyExists
        );
    }

    #[track_caller]
    fn assert_sharing_violation<T: std::fmt::Debug>(result: io::Result<T>) {
        let error = result.unwrap_err();
        assert_eq!(
            error.raw_os_error(),
            Some(ERROR_SHARING_VIOLATION as i32),
            "{error}"
        );
    }

    #[test]
    fn read_only_open_denies_writers_renames_and_deletes() {
        let root = TestDirectory::new();
        let directory = open_directory(root.path(), false);
        let mut source = create_relative_new(&directory, "source".as_ref()).unwrap();
        source.write_all(b"contents").unwrap();
        hard_link_relative(&source, &directory, "alias".as_ref()).unwrap();
        drop(source);

        let source_path = root.path().join("source");
        let alias_path = root.path().join("alias");
        let renamed_path = root.path().join("renamed");
        let mut read_only = open_relative_read_only(&directory, "source".as_ref()).unwrap();

        // Writers are denied through every name of the file.
        for path in [&source_path, &alias_path] {
            assert_sharing_violation(OpenOptions::new().write(true).open(path));
            assert_sharing_violation(OpenOptions::new().append(true).open(path));
        }
        // The opened name can be neither renamed nor deleted. The file system
        // enforces this per name, so other hard links are not protected.
        assert_sharing_violation(fs::rename(&source_path, &renamed_path));
        assert_sharing_violation(fs::remove_file(&source_path));
        assert!(source_path.exists() && !renamed_path.exists());
        let mut contents = Vec::new();
        read_only.read_to_end(&mut contents).unwrap();
        assert_eq!(contents, b"contents");

        // Other readers are still allowed.
        drop(open_relative_for_identity(&directory, "alias".as_ref()).unwrap());
        drop(fs::File::open(&alias_path).unwrap());

        drop(read_only);
        OpenOptions::new()
            .write(true)
            .open(&alias_path)
            .unwrap()
            .write_all(b"changed")
            .unwrap();
        fs::rename(&source_path, &renamed_path).unwrap();
        fs::remove_file(&renamed_path).unwrap();
        fs::remove_file(&alias_path).unwrap();
    }

    #[test]
    fn relative_open_preserves_native_sharing_violation() {
        let root = TestDirectory::new();
        let directory = open_directory(root.path(), false);
        drop(create_relative_new(&directory, "file".as_ref()).unwrap());
        let _exclusive = OpenOptions::new()
            .write(true)
            .share_mode(0)
            .open(root.path().join("file"))
            .unwrap();

        assert_sharing_violation(open_relative_read_only(&directory, "file".as_ref()));
    }

    #[test]
    fn hard_link_does_not_replace_an_existing_name() {
        let root = TestDirectory::new();
        let directory = open_directory(root.path(), false);
        let mut source = create_relative_new(&directory, "source".as_ref()).unwrap();
        source.write_all(b"source").unwrap();
        let source_identity = file_identity(&source).unwrap();
        let mut existing = create_relative_new(&directory, "existing".as_ref()).unwrap();
        existing.write_all(b"existing").unwrap();
        let existing_identity = file_identity(&existing).unwrap();
        drop(existing);
        assert_ne!(existing_identity.file_id, source_identity.file_id);

        assert_eq!(
            hard_link_relative(&source, &directory, "existing".as_ref())
                .unwrap_err()
                .kind(),
            io::ErrorKind::AlreadyExists
        );
        drop(source);

        let mut existing = open_relative_read_only(&directory, "existing".as_ref()).unwrap();
        assert_eq!(file_identity(&existing).unwrap(), existing_identity);
        let mut contents = Vec::new();
        existing.read_to_end(&mut contents).unwrap();
        assert_eq!(contents, b"existing");
        drop(existing);
        let mut source = open_relative_read_only(&directory, "source".as_ref()).unwrap();
        assert_eq!(file_identity(&source).unwrap(), source_identity);
        contents.clear();
        source.read_to_end(&mut contents).unwrap();
        assert_eq!(contents, b"source");
    }

    #[test]
    fn pending_native_operations_are_rejected() {
        let root = TestDirectory::new();
        let directory = open_directory(root.path(), false);
        let asynchronous_source = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .custom_flags(FILE_FLAG_OVERLAPPED)
            .open(root.path().join("asynchronous"))
            .unwrap();

        assert_eq!(
            hard_link_relative(&asynchronous_source, &directory, "link".as_ref())
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn directory_entry_names_is_anchored_to_the_handle() {
        let root = TestDirectory::new();
        let original = root.path().join("original");
        fs::create_dir(&original).unwrap();
        // Listing issues no I/O on this handle, so it may be asynchronous.
        let directory = open_directory(&original, true);

        // Rename while empty: an open child, even a transient one from a
        // scanner, would make NTFS deny the rename.
        let renamed = root.path().join("renamed");
        fs::rename(&original, &renamed).unwrap();
        fs::create_dir(&original).unwrap();
        fs::write(original.join("decoy"), b"").unwrap();
        fs::write(renamed.join("file"), b"").unwrap();
        assert_eq!(directory_entry_names(&directory).unwrap(), ["file"]);
    }

    #[test]
    fn directory_entry_names_ignores_previous_query_filter() {
        let root = TestDirectory::new();
        for name in ["first.bin", "second.bin", "other.txt"] {
            fs::write(root.path().join(name), b"").unwrap();
        }
        let directory = open_directory(root.path(), false);

        // The first query on a file object captures its search expression.
        let first = query_next_name(&directory, Some("*.bin"), true).unwrap();
        assert!(first.ends_with(".bin"), "{first:?}");

        let mut names: Vec<_> = directory_entry_names(&directory)
            .unwrap()
            .into_iter()
            .map(|name| name.to_string_lossy().into_owned())
            .collect();
        names.sort();
        assert_eq!(names, ["first.bin", "other.txt", "second.bin"]);

        // The caller's filtered scan continues where it left off.
        let second = query_next_name(&directory, None, false).unwrap();
        assert!(second.ends_with(".bin") && second != first, "{second:?}");
        assert_eq!(query_next_name(&directory, None, false), None);
    }

    #[test]
    fn relative_access_does_not_follow_symbolic_links() {
        let root = TestDirectory::new();
        let outside = root.path().join("outside");
        fs::create_dir(&outside).unwrap();
        let sentinel = outside.join("sentinel");
        fs::write(&sentinel, b"sentinel").unwrap();
        let opened = root.path().join("opened");
        fs::create_dir(&opened).unwrap();
        let link = opened.join("link");
        let directory_link = root.path().join("directory-link");
        if !create_symbolic_link(&sentinel, &link, false)
            || !create_symbolic_link(&outside, &directory_link, true)
        {
            return;
        }

        let sentinel_identity = file_identity(&fs::File::open(&sentinel).unwrap()).unwrap();
        let link_identity = file_identity(
            &OpenOptions::new()
                .access_mode(FILE_READ_ATTRIBUTES)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                .open(&link)
                .unwrap(),
        )
        .unwrap();
        assert_ne!(link_identity.file_id, sentinel_identity.file_id);

        let directory = open_directory(&opened, false);
        let identity_file = open_relative_for_identity(&directory, "link".as_ref()).unwrap();
        assert_eq!(file_identity(&identity_file).unwrap(), link_identity);

        let mut read_only = open_relative_read_only(&directory, "link".as_ref()).unwrap();
        assert_eq!(file_identity(&read_only).unwrap(), link_identity);
        let mut contents = Vec::new();
        read_only.read_to_end(&mut contents).unwrap();
        assert!(contents.is_empty(), "{contents:?}");

        // Enumerating a directory link opened as itself must not list the
        // target's entries.
        let directory_link = OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&directory_link)
            .unwrap();
        assert_eq!(
            directory_entry_names(&directory_link).unwrap(),
            Vec::<std::ffi::OsString>::new()
        );
    }
}
