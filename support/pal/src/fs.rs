// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! File operations with platform-specific implementations.

use std::fs::File;
use std::io;
use std::path::Path;

/// Opens a regular file for reading without following a final symbolic link or
/// Windows reparse point. Opening a FIFO on Unix does not wait for a writer.
pub fn open_regular_file(path: &Path) -> io::Result<File> {
    let mut options = File::options();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = options.open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "file is a reparse point",
            ));
        }
    }
    Ok(file)
}

/// Opens a directory for relative operations, following links in `path`.
pub fn open_directory(path: &Path) -> io::Result<File> {
    let mut options = File::options();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .read(true)
            .custom_flags(libc::O_DIRECTORY)
            .open(path)
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_BACKUP_SEMANTICS;
        use windows_sys::Win32::Storage::FileSystem::FILE_READ_ATTRIBUTES;
        use windows_sys::Win32::Storage::FileSystem::FILE_TRAVERSE;

        let file = options
            .access_mode(FILE_TRAVERSE | FILE_READ_ATTRIBUTES)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(path)?;
        if !file.metadata()?.is_dir() {
            return Err(io::ErrorKind::NotADirectory.into());
        }
        Ok(file)
    }
}

/// Flushes changes to entries in the opened directory. On Windows this is a
/// no-op: there is no portable equivalent to flushing a Unix directory.
pub fn sync_directory(directory: &File) -> io::Result<()> {
    #[cfg(unix)]
    return directory.sync_all();
    #[cfg(windows)]
    {
        let _ = directory;
        Ok(())
    }
}

/// Flushes changes to the directory at `path`. Like [`sync_directory`], this
/// does nothing on Windows.
pub fn sync_directory_path(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    return sync_directory(&open_directory(path)?);
    #[cfg(windows)]
    {
        let _ = path;
        Ok(())
    }
}

/// Copies a stable regular file of `length` bytes into a separate, newly
/// created empty file. The two files can subsequently be written independently.
/// Returns the copy method for diagnostics; the caller is responsible for flushing.
pub fn clone_or_copy(source: &File, destination: &File, length: u64) -> io::Result<&'static str> {
    #[cfg(unix)]
    return crate::unix::fs::copy::clone_or_copy(source, destination, length);
    #[cfg(windows)]
    {
        use std::io::Read;
        use std::io::Seek;

        let mut source = source;
        let mut destination = destination;
        source.rewind()?;
        destination.rewind()?;
        let limit = length.checked_add(1).ok_or(io::ErrorKind::InvalidInput)?;
        let mut reader = io::BufReader::with_capacity(1024 * 1024, source.take(limit));
        if io::copy(&mut reader, &mut destination)? != length {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "source length changed during copy",
            ));
        }
        Ok("dense-copy")
    }
}

/// Returns the allocated bytes of a file of the given logical length.
pub fn allocated_file_bytes(file: &File, length: u64) -> io::Result<u64> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let _ = length;
        file.metadata()?.blocks().checked_mul(512).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "allocated byte count overflowed u64",
            )
        })
    }
    #[cfg(windows)]
    {
        use crate::windows::fs::sparse;
        match sparse::allocated_ranges(file, length) {
            Ok(ranges) => ranges.into_iter().try_fold(0_u64, |total, (_, size)| {
                total.checked_add(size).ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "allocated byte count overflowed u64",
                    )
                })
            }),
            Err(error) => {
                tracing::debug!(%error, "allocated-range accounting is unavailable");
                sparse::allocation_size(file)
            }
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use test_with_tracing::test;

    #[test]
    fn opening_a_fifo_refuses_it_without_waiting_for_a_writer() {
        let dir = tempfile::tempdir().unwrap();
        let fifo = dir.path().join("fifo");
        nix::unistd::mkfifo(&fifo, nix::sys::stat::Mode::S_IRWXU).unwrap();

        let (sender, receiver) = std::sync::mpsc::channel();
        let opener = std::thread::spawn({
            let fifo = fifo.clone();
            move || sender.send(open_regular_file(&fifo).map(drop)).unwrap()
        });
        let result = match receiver.recv_timeout(std::time::Duration::from_secs(10)) {
            Ok(result) => result,
            Err(_) => {
                // Give the waiting open a writer, so that the test fails rather
                // than hangs.
                let _writer = File::options().write(true).open(&fifo).unwrap();
                opener.join().unwrap();
                panic!("opening the FIFO waited for a writer");
            }
        };
        opener.join().unwrap();
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidInput);
    }
}
