// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use mesh::payload::DefaultEncoding;
use mesh::payload::encoding::ResourceField;
use std::sync::Arc;

/// A handle/fd to an OS object that can be mapped into memory.
///
/// This uses `Arc` to make `clone` cheap and reliable.
#[derive(Debug, Clone)]
pub struct Mappable(Arc<sparse_mmap::Mappable>);

impl From<sparse_mmap::Mappable> for Mappable {
    fn from(value: sparse_mmap::Mappable) -> Self {
        Self(Arc::new(value))
    }
}

impl From<Arc<sparse_mmap::Mappable>> for Mappable {
    fn from(value: Arc<sparse_mmap::Mappable>) -> Self {
        Self(value)
    }
}

impl From<Mappable> for sparse_mmap::Mappable {
    fn from(value: Mappable) -> Self {
        // Currently there is no way to avoid the unwrap here. Mesh improvements
        // to how resources are handled could make this unnecessary.
        Arc::try_unwrap(value.0).unwrap_or_else(|v| v.try_clone().expect("out of fds/handles"))
    }
}

#[cfg(unix)]
impl std::os::fd::AsFd for Mappable {
    fn as_fd(&self) -> std::os::fd::BorrowedFd<'_> {
        self.0.as_fd()
    }
}

#[cfg(windows)]
impl std::os::windows::io::AsHandle for Mappable {
    fn as_handle(&self) -> std::os::windows::io::BorrowedHandle<'_> {
        self.0.as_handle()
    }
}

impl Mappable {
    /// Releases shared backing while retaining mapped views.
    pub(crate) fn discard(&self, offset: u64, len: u64) -> std::io::Result<()> {
        #[cfg(target_os = "linux")]
        {
            sparse_mmap::discard_shared_memory(self, offset, len)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (offset, len);
            Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "shared backing discard",
            ))
        }
    }

    /// Returns a clone of the inner `Arc`, avoiding an OS-level `dup()`.
    pub fn inner_arc(&self) -> Arc<sparse_mmap::Mappable> {
        self.0.clone()
    }
}

impl DefaultEncoding for Mappable {
    type Encoding = ResourceField<sparse_mmap::Mappable>;
}
