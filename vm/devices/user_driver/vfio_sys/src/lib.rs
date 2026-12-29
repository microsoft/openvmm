// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#![expect(missing_docs)]
#![cfg(unix)]
// UNSAFETY: Manual memory management with mmap and vfio ioctls.
#![expect(unsafe_code)]

pub mod cdev;
pub mod iommufd;

use anyhow::Context;
use bitfield_struct::bitfield;
use headervec::HeaderSlice;
use headervec::HeaderVec;
use libc::c_void;
use memory_range::MemoryRange;
use pal_async::driver::Driver;
use pal_async::timer::PolledTimer;
use std::ffi::CString;
use std::fs;
use std::fs::File;
use std::io::BufRead;
use std::io::BufReader;
use std::os::unix::prelude::*;
use std::path::Path;
use std::time::Duration;
use vfio_bindings::bindings::vfio::VFIO_IRQ_SET_ACTION_TRIGGER;
use vfio_bindings::bindings::vfio::VFIO_IRQ_SET_DATA_EVENTFD;
use vfio_bindings::bindings::vfio::VFIO_IRQ_SET_DATA_NONE;
use vfio_bindings::bindings::vfio::VFIO_PCI_MSIX_IRQ_INDEX;
use vfio_bindings::bindings::vfio::VFIO_REGION_INFO_CAP_SPARSE_MMAP;
use vfio_bindings::bindings::vfio::vfio_device_info;
use vfio_bindings::bindings::vfio::vfio_group_status;
use vfio_bindings::bindings::vfio::vfio_irq_info;
use vfio_bindings::bindings::vfio::vfio_irq_set;
use vfio_bindings::bindings::vfio::vfio_region_info;
use zerocopy::FromBytes;

/// Returns the host page size.
pub fn host_page_size() -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
    static PAGE_SIZE: AtomicU64 = const { AtomicU64::new(0) };

    let page_size = PAGE_SIZE.load(Relaxed);
    if page_size == 0 {
        // SAFETY: sysconf(_SC_PAGESIZE) is always safe to call on Linux.
        let raw = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        assert!(raw > 0, "sysconf(_SC_PAGESIZE) failed: {raw}");
        let page_size = raw as u64;
        PAGE_SIZE.store(page_size, Relaxed);
        page_size
    } else {
        page_size
    }
}

mod ioctl {
    use nix::request_code_none;
    use std::os::raw::c_char;
    use std::os::raw::c_int;
    use vfio_bindings::bindings::vfio::VFIO_BASE;
    use vfio_bindings::bindings::vfio::VFIO_TYPE;
    use vfio_bindings::bindings::vfio::vfio_device_info;
    use vfio_bindings::bindings::vfio::vfio_group_status;
    use vfio_bindings::bindings::vfio::vfio_iommu_type1_dma_map;
    use vfio_bindings::bindings::vfio::vfio_iommu_type1_dma_unmap;
    use vfio_bindings::bindings::vfio::vfio_irq_info;
    use vfio_bindings::bindings::vfio::vfio_irq_set;
    use vfio_bindings::bindings::vfio::vfio_region_info;

    const VFIO_PRIVATE_BASE: u32 = 200;

    nix::ioctl_write_int_bad!(vfio_set_iommu, request_code_none!(VFIO_TYPE, VFIO_BASE + 2));
    nix::ioctl_read_bad!(
        vfio_group_get_status,
        request_code_none!(VFIO_TYPE, VFIO_BASE + 3),
        vfio_group_status
    );
    nix::ioctl_write_ptr_bad!(
        vfio_group_set_container,
        request_code_none!(VFIO_TYPE, VFIO_BASE + 4),
        c_int
    );
    nix::ioctl_write_ptr_bad!(
        vfio_group_get_device_fd,
        request_code_none!(VFIO_TYPE, VFIO_BASE + 6),
        c_char
    );
    nix::ioctl_read_bad!(
        vfio_device_get_info,
        request_code_none!(VFIO_TYPE, VFIO_BASE + 7),
        vfio_device_info
    );
    nix::ioctl_readwrite_bad!(
        vfio_device_get_region_info,
        request_code_none!(VFIO_TYPE, VFIO_BASE + 8),
        vfio_region_info
    );
    nix::ioctl_readwrite_bad!(
        vfio_device_get_irq_info,
        request_code_none!(VFIO_TYPE, VFIO_BASE + 9),
        vfio_irq_info
    );
    nix::ioctl_write_ptr_bad!(
        vfio_device_set_irqs,
        request_code_none!(VFIO_TYPE, VFIO_BASE + 10),
        vfio_irq_set
    );
    nix::ioctl_none_bad!(
        vfio_device_reset,
        request_code_none!(VFIO_TYPE, VFIO_BASE + 11)
    );
    nix::ioctl_write_ptr_bad!(
        vfio_group_set_keep_alive,
        request_code_none!(VFIO_TYPE, VFIO_PRIVATE_BASE),
        c_char
    );
    // VFIO_IOMMU_MAP_DMA
    nix::ioctl_write_ptr_bad!(
        vfio_iommu_map_dma,
        request_code_none!(VFIO_TYPE, VFIO_BASE + 13),
        vfio_iommu_type1_dma_map
    );
    // VFIO_IOMMU_UNMAP_DMA
    nix::ioctl_readwrite_bad!(
        vfio_iommu_unmap_dma,
        request_code_none!(VFIO_TYPE, VFIO_BASE + 14),
        vfio_iommu_type1_dma_unmap
    );
    // VFIO_DEVICE_FEATURE - _IO(VFIO_TYPE, VFIO_BASE + 17). The GET direction
    // for the dmabuf feature returns a new dmabuf fd as the ioctl return
    // value.
    nix::ioctl_write_ptr_bad!(
        vfio_device_feature_dma_buf,
        request_code_none!(VFIO_TYPE, VFIO_BASE + 17),
        super::VfioDeviceFeatureDmaBuf
    );
}

/// `VFIO_DEVICE_FEATURE` direction/probe flags (`include/uapi/linux/vfio.h`).
const VFIO_DEVICE_FEATURE_GET: u32 = 1 << 16;
const VFIO_DEVICE_FEATURE_PROBE: u32 = 1 << 18;
/// Feature index for exporting a device-region dmabuf for peer-to-peer DMA.
const VFIO_DEVICE_FEATURE_DMA_BUF: u32 = 11;

/// Combined `struct vfio_device_feature` header and
/// `struct vfio_device_feature_dma_buf` payload with a single
/// `struct vfio_region_dma_range`.
///
/// The kernel dmabuf-to-iommufd interconnect currently supports only
/// `nr_ranges == 1`, so a fixed single-range struct suffices (one dmabuf per
/// contiguous BAR area). Layout must match `include/uapi/linux/vfio.h`
/// exactly.
#[repr(C)]
struct VfioDeviceFeatureDmaBuf {
    // `struct vfio_device_feature`
    argsz: u32,
    flags: u32,
    // `struct vfio_device_feature_dma_buf`
    region_index: u32,
    open_flags: u32,
    dma_buf_flags: u32,
    nr_ranges: u32,
    // `struct vfio_region_dma_range dma_ranges[1]`
    range_offset: u64,
    range_length: u64,
}

/// Returns the `(st_dev, st_ino)` identity of a file descriptor.
///
/// Used to key device BAR areas by their intrinsic identity (the VFIO cdev
/// inode plus a BAR-region file offset) rather than by a guest-controlled
/// address.
pub fn fd_identity(fd: BorrowedFd<'_>) -> std::io::Result<(u64, u64)> {
    // SAFETY: `libc::stat` only contains integers, for which all-zero is a
    // valid value.
    let mut stat = unsafe { std::mem::zeroed::<libc::stat>() };
    // SAFETY: `fd` is a valid file descriptor and `stat` points to a valid,
    // correctly sized `libc::stat`.
    let ret = unsafe { libc::fstat(fd.as_raw_fd(), &mut stat) };
    if ret != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok((stat.st_dev as u64, stat.st_ino as u64))
}

pub struct Container {
    file: File,
}

impl Container {
    pub fn new() -> anyhow::Result<Self> {
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/vfio/vfio")
            .context("failed to open /dev/vfio/vfio")?;

        Ok(Self { file })
    }

    pub fn set_iommu(&self, iommu: IommuType) -> anyhow::Result<()> {
        // SAFETY: The file descriptor is valid.
        unsafe {
            ioctl::vfio_set_iommu(self.file.as_raw_fd(), iommu as i32)
                .context("failed to set iommu")?;
        }
        Ok(())
    }

    /// Map a host virtual address range into the IOMMU for device DMA access.
    ///
    /// `iova` is the IO virtual address the device will use (typically the
    /// guest physical address). `vaddr` is the host virtual address backing
    /// the memory. `size` is the length in bytes. All three must be
    /// page-aligned.
    ///
    /// Only valid when the container uses a Type1v2 IOMMU.
    ///
    /// # Safety
    /// `vaddr` must point to `size` bytes of backed memory that remains
    /// mapped until the corresponding `unmap_dma` succeeds. Throughout that
    /// time, the memory must permit concurrent device reads and, if
    /// `writable`, device writes without violating Rust's aliasing rules.
    pub unsafe fn map_dma(
        &self,
        iova: u64,
        vaddr: *const u8,
        size: u64,
        writable: bool,
    ) -> anyhow::Result<()> {
        use vfio_bindings::bindings::vfio::VFIO_DMA_MAP_FLAG_READ;
        use vfio_bindings::bindings::vfio::VFIO_DMA_MAP_FLAG_WRITE;

        let page_size = host_page_size();
        let page_mask = page_size - 1;
        let vaddr = vaddr as u64;
        anyhow::ensure!(
            iova & page_mask == 0 && vaddr & page_mask == 0 && size & page_mask == 0,
            "VFIO DMA mapping requires page-aligned iova ({iova:#x}), vaddr ({vaddr:#x}), and size ({size:#x}), page size {page_size:#x}"
        );

        let mut flags = VFIO_DMA_MAP_FLAG_READ;
        if writable {
            flags |= VFIO_DMA_MAP_FLAG_WRITE;
        }

        let dma_map = vfio_bindings::bindings::vfio::vfio_iommu_type1_dma_map {
            argsz: size_of::<vfio_bindings::bindings::vfio::vfio_iommu_type1_dma_map>() as u32,
            flags,
            vaddr,
            iova,
            size,
        };
        // SAFETY: `self.file` is an open VFIO container fd, and `dma_map` is an
        // initialized `vfio_iommu_type1_dma_map` whose `argsz` is its size. The
        // caller guarantees that `vaddr..vaddr + size` stays backed while the
        // resulting IOMMU mapping exists.
        unsafe {
            ioctl::vfio_iommu_map_dma(self.file.as_raw_fd(), &dma_map)
                .context("VFIO_IOMMU_MAP_DMA failed")?;
        }
        Ok(())
    }

    /// Unmap a previously mapped IOVA range from the IOMMU.
    ///
    /// For Type1v2, the unmap range must not bisect any previous mapping:
    /// if a mapping exists at `iova`, it must start exactly at `iova`, and
    /// if a mapping exists at `iova + size - 1`, it must end there.
    /// Multiple mappings may be unmapped in one call as long as these
    /// boundary conditions hold. Gaps within the range are fine.
    pub fn unmap_dma(&self, iova: u64, size: u64) -> anyhow::Result<()> {
        let mut dma_unmap = vfio_bindings::bindings::vfio::vfio_iommu_type1_dma_unmap {
            argsz: size_of::<vfio_bindings::bindings::vfio::vfio_iommu_type1_dma_unmap>() as u32,
            flags: 0,
            iova,
            size,
        };
        // SAFETY: The file descriptor is valid and a correctly constructed
        // struct is being passed.
        unsafe {
            ioctl::vfio_iommu_unmap_dma(self.file.as_raw_fd(), &mut dma_unmap)
                .context("VFIO_IOMMU_UNMAP_DMA failed")?;
        }
        Ok(())
    }
}

/// IOMMU type for VFIO container.
///
/// Only Type1v2 and NoIommu are supported. Type1 (v1) is a legacy interface
/// that does not support fine-grained DMA mapping and is intentionally excluded.
#[repr(u32)]
pub enum IommuType {
    Type1v2 = vfio_bindings::bindings::vfio::VFIO_TYPE1v2_IOMMU,
    NoIommu = vfio_bindings::bindings::vfio::VFIO_NOIOMMU_IOMMU,
}

pub struct Group {
    file: File,
}

impl Group {
    /// Construct a `Group` from a pre-opened VFIO group file descriptor.
    pub fn from_file(file: File) -> Self {
        Self { file }
    }

    pub fn open(group: u64) -> anyhow::Result<Self> {
        Self::open_path(format!("/dev/vfio/{group}").as_ref())
    }

    pub fn open_noiommu(group: u64) -> anyhow::Result<Self> {
        Self::open_path(format!("/dev/vfio/noiommu-{group}").as_ref())
    }

    fn open_path(group: &Path) -> anyhow::Result<Self> {
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(group)
            .with_context(|| format!("failed to open group {}", group.display()))?;

        Ok(Self { file })
    }

    pub fn find_group_for_device(device_sysfs_path: &Path) -> anyhow::Result<u64> {
        let group = device_sysfs_path.join("iommu_group");
        let group = fs::read_link(group).context("failed to read iommu group")?;
        let group: u64 = group
            .file_name()
            .and_then(|s| s.to_str())
            .context("invalid group link")?
            .parse()
            .context("failed to parse iommu group")?;

        Ok(group)
    }

    pub fn open_device(&self, device_id: &str) -> anyhow::Result<Device> {
        let id = CString::new(device_id)?;
        // SAFETY: The file descriptor is valid and the string is null-terminated.
        // On success the ioctl returns a newly opened device fd that is owned by
        // nothing else.
        let file = unsafe {
            let fd = ioctl::vfio_group_get_device_fd(self.file.as_raw_fd(), id.as_ptr())
                .with_context(|| format!("failed to get device fd for {device_id}"))?;
            File::from_raw_fd(fd)
        };

        Ok(Device { file })
    }

    pub fn set_container(&self, container: &Container) -> anyhow::Result<()> {
        // SAFETY: The file descriptors are valid.
        unsafe {
            ioctl::vfio_group_set_container(self.file.as_raw_fd(), &container.file.as_raw_fd())
                .context("failed to set container")?;
        }
        Ok(())
    }

    /// Try to attach this group to the given container.
    ///
    /// Returns `Ok(true)` if the group was successfully attached, `Ok(false)`
    /// if the kernel rejected the pairing (EINVAL — the IOMMU domains are
    /// incompatible), or `Err` on unexpected failures.
    pub fn try_set_container(&self, container: &Container) -> anyhow::Result<bool> {
        // SAFETY: The file descriptors are valid.
        let result = unsafe {
            ioctl::vfio_group_set_container(self.file.as_raw_fd(), &container.file.as_raw_fd())
        };
        match result {
            Ok(_) => Ok(true),
            Err(nix::errno::Errno::EINVAL) => Ok(false),
            Err(e) => Err(e).context("failed to set container"),
        }
    }

    pub fn status(&self) -> anyhow::Result<GroupStatus> {
        let mut status = vfio_group_status {
            argsz: size_of::<vfio_group_status>() as u32,
            flags: 0,
        };
        // SAFETY: The file descriptor is valid and a correctly constructed struct is being passed.
        unsafe {
            ioctl::vfio_group_get_status(self.file.as_raw_fd(), &mut status)
                .context("failed to get group status")?;
        };
        Ok(GroupStatus::from(status.flags))
    }

    /// Skip VFIO device reset when kernel is reloaded during servicing.
    /// This feature is non-upstream version of our kernel and will be
    /// eventually replaced with iommufd.
    pub fn set_keep_alive(&self, device_id: &str) -> anyhow::Result<()> {
        let id = CString::new(device_id)?;
        // SAFETY: The file descriptor is valid and a correctly constructed struct is being passed.
        unsafe {
            ioctl::vfio_group_set_keep_alive(self.file.as_raw_fd(), id.as_ptr())
                .with_context(|| format!("failed to set keep-alive for {device_id}"))?;
        }
        Ok(())
    }
}

/// Retry wrapper for VFIO operations that may transiently fail
pub struct VfioRetry<'a> {
    driver: &'a dyn Driver,
    device_id: &'a str,
    sleep_duration: Duration,
    max_retries: u32,
}

impl<'a> VfioRetry<'a> {
    const SLEEP_DURATION: Duration = Duration::from_millis(250);
    const MAX_RETRIES: u32 = 1;

    pub fn new(driver: &'a dyn Driver, device_id: &'a str) -> Self {
        Self {
            driver,
            device_id,
            sleep_duration: Self::SLEEP_DURATION,
            max_retries: Self::MAX_RETRIES,
        }
    }

    /// Retry `op` when `should_retry` returns true for the error, up to
    /// `max_retries` times with a sleep between attempts.
    pub async fn retry<T, E>(
        &self,
        mut op: impl FnMut() -> Result<T, E>,
        should_retry: impl Fn(&E) -> bool,
        context: &str,
    ) -> Result<T, E>
    where
        E: std::fmt::Display,
    {
        let mut attempt = 0;
        loop {
            match op() {
                Ok(val) => return Ok(val),
                Err(err) => {
                    if attempt >= self.max_retries || !should_retry(&err) {
                        return Err(err);
                    }
                    attempt += 1;
                    tracelimit::warn_ratelimited!(
                        device_id = self.device_id,
                        operation = context,
                        attempt,
                        "retrying after transient error: {err}"
                    );
                }
            }
            PolledTimer::new(self.driver)
                .sleep(self.sleep_duration)
                .await;
        }
    }
}

#[bitfield(u32)]
pub struct GroupStatus {
    pub viable: bool,
    pub container_set: bool,

    #[bits(30)]
    _reserved: u32,
}

pub struct Device {
    file: File,
}

#[derive(Debug)]
pub struct DeviceInfo {
    pub flags: DeviceFlags,
    pub num_regions: u32,
    pub num_irqs: u32,
}

#[bitfield(u32)]
pub struct DeviceFlags {
    pub reset: bool,
    pub pci: bool,
    pub platform: bool,
    pub amba: bool,
    pub ccw: bool,
    pub ap: bool,

    #[bits(26)]
    _reserved: u32,
}

#[derive(Debug)]
pub struct RegionInfo {
    pub flags: RegionFlags,
    pub size: u64,
    pub offset: u64,
}

#[bitfield(u32)]
pub struct RegionFlags {
    read: bool,
    write: bool,
    mmap: bool,
    caps: bool,

    #[bits(28)]
    _reserved: u32,
}

#[derive(Debug)]
pub struct IrqInfo {
    pub flags: IrqFlags,
    pub count: u32,
}

#[bitfield(u32)]
pub struct IrqFlags {
    eventfd: bool,
    maskable: bool,
    automasked: bool,
    pub noresize: bool,

    #[bits(28)]
    _reserved: u32,
}

impl Device {
    pub fn info(&self) -> anyhow::Result<DeviceInfo> {
        let mut info = vfio_device_info {
            argsz: size_of::<vfio_device_info>() as u32,
            flags: 0,
            num_regions: 0,
            num_irqs: 0,
        };
        // SAFETY: The file descriptor is valid and a correctly constructed struct is being passed.
        unsafe {
            ioctl::vfio_device_get_info(self.file.as_raw_fd(), &mut info)
                .context("failed to get device info")?;
        }
        Ok(DeviceInfo {
            flags: DeviceFlags::from(info.flags),
            num_regions: info.num_regions,
            num_irqs: info.num_irqs,
        })
    }

    pub fn region_info(&self, index: u32) -> anyhow::Result<RegionInfo> {
        let mut info = vfio_region_info {
            argsz: size_of::<vfio_region_info>() as u32,
            index,
            flags: 0,
            cap_offset: 0,
            size: 0,
            offset: 0,
        };
        // SAFETY: The file descriptor is valid and a correctly constructed struct is being passed.
        unsafe {
            ioctl::vfio_device_get_region_info(self.file.as_raw_fd(), &mut info)
                .context("failed to get region info")?;
        };
        Ok(RegionInfo {
            flags: RegionFlags::from(info.flags),
            size: info.size,
            offset: info.offset,
        })
    }

    /// Query the mmappable sub-regions for a VFIO region.
    ///
    /// If the region has a `VFIO_REGION_INFO_CAP_SPARSE_MMAP` capability,
    /// returns the list of mmappable areas from it. If the region supports
    /// mmap but has no sparse capability, returns a single area covering
    /// the entire region. Returns an empty list if the region does not
    /// support mmap.
    pub fn region_mmap_areas(&self, index: u32) -> anyhow::Result<Vec<MemoryRange>> {
        let mut info = vfio_region_info {
            argsz: size_of::<vfio_region_info>() as u32,
            index,
            flags: 0,
            cap_offset: 0,
            size: 0,
            offset: 0,
        };
        // SAFETY: The file descriptor is valid and a correctly constructed struct is being passed.
        unsafe {
            ioctl::vfio_device_get_region_info(self.file.as_raw_fd(), &mut info)
                .context("failed to get region info")?;
        };

        let flags = RegionFlags::from(info.flags);

        // If the kernel indicates capabilities are present and returned a
        // larger argsz, re-query with a sufficiently large buffer to
        // retrieve the capability chain.
        if flags.caps() && info.argsz > size_of::<vfio_region_info>() as u32 {
            let buf_size = info.argsz as usize;
            let tail_len = buf_size - size_of::<vfio_region_info>();
            let mut buf = HeaderVec::<vfio_region_info, u8, 0>::with_capacity(
                vfio_region_info {
                    argsz: buf_size as u32,
                    index,
                    flags: 0,
                    cap_offset: 0,
                    size: 0,
                    offset: 0,
                },
                tail_len,
            );
            // Zero the tail so that it is fully initialized even where the
            // kernel does not write it (e.g., if the capabilities changed size
            // since the first query).
            buf.extend(std::iter::repeat_n(0, tail_len));
            // SAFETY: The buffer is properly aligned and large enough per the
            // kernel's argsz, and the fd is valid.
            unsafe {
                ioctl::vfio_device_get_region_info(self.file.as_raw_fd(), buf.as_mut_ptr())
                    .context("failed to get region info with capabilities")?;
            }
            // Use the kernel's returned argsz rather than our pre-computed
            // value, in case it differs.
            let actual_tail =
                (buf.head.argsz as usize).saturating_sub(size_of::<vfio_region_info>());
            buf.truncate_tail(actual_tail);
            if let Some(areas) = parse_sparse_mmap_caps(&buf) {
                return Ok(areas);
            }
        }

        if flags.mmap() {
            // The kernel can report a mmappable region whose size is not a
            // multiple of the page size — e.g. a sub-page MMIO BAR that recent
            // vfio-pci exposes for direct mapping. `MemoryRange` requires
            // page-aligned bounds, and a sub-page region cannot be safely
            // direct-mapped into guest GPA at page granularity anyway, so align
            // the size down to the host page size and skip the region entirely
            // if nothing remains (it stays trap-and-emulate).
            let page_mask = host_page_size() - 1;
            let aligned_size = info.size & !page_mask;
            if aligned_size == 0 {
                Ok(Vec::new())
            } else {
                Ok(vec![MemoryRange::new(0..aligned_size)])
            }
        } else {
            Ok(Vec::new())
        }
    }

    pub fn irq_info(&self, index: u32) -> anyhow::Result<IrqInfo> {
        let mut info = vfio_irq_info {
            argsz: size_of::<vfio_irq_info>() as u32,
            index,
            flags: 0,
            count: 0,
        };
        // SAFETY: The file descriptor is valid and a correctly constructed struct is being passed.
        unsafe {
            ioctl::vfio_device_get_irq_info(self.file.as_raw_fd(), &mut info)
                .context("failed to get irq info")?;
        }
        Ok(IrqInfo {
            flags: IrqFlags::from(info.flags),
            count: info.count,
        })
    }

    pub fn map(&self, offset: u64, len: usize, write: bool) -> anyhow::Result<MappedRegion> {
        let mut prot = libc::PROT_READ;
        if write {
            prot |= libc::PROT_WRITE;
        }
        // SAFETY: The file descriptor is valid and no address is being passed.
        // The result is being validated.
        let addr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                prot,
                libc::MAP_SHARED,
                self.file.as_raw_fd(),
                offset as i64,
            )
        };
        if addr == libc::MAP_FAILED {
            return Err(std::io::Error::last_os_error()).context("failed to map region");
        }
        Ok(MappedRegion { addr, len })
    }

    /// Returns whether the device supports exporting a region as a dmabuf for
    /// peer-to-peer DMA (`VFIO_DEVICE_FEATURE_DMA_BUF`).
    ///
    /// `Ok(false)` means the feature is unavailable and the caller should fall
    /// back to host-VA mapping. An unexpected probe failure is returned as an
    /// error.
    pub fn supports_dma_buf(&self) -> anyhow::Result<bool> {
        let feature = VfioDeviceFeatureDmaBuf {
            argsz: size_of::<VfioDeviceFeatureDmaBuf>() as u32,
            flags: VFIO_DEVICE_FEATURE_PROBE
                | VFIO_DEVICE_FEATURE_GET
                | VFIO_DEVICE_FEATURE_DMA_BUF,
            region_index: 0,
            open_flags: 0,
            dma_buf_flags: 0,
            nr_ranges: 0,
            range_offset: 0,
            range_length: 0,
        };
        // SAFETY: the fd is valid and the struct is correctly sized. With the
        // PROBE flag the kernel only reports support and does not export.
        match unsafe { ioctl::vfio_device_feature_dma_buf(self.file.as_raw_fd(), &feature) } {
            Ok(_) => Ok(true),
            // The feature is not available on this kernel or device.
            Err(nix::errno::Errno::ENOTTY | nix::errno::Errno::EOPNOTSUPP) => Ok(false),
            Err(e) => Err(e).context("VFIO_DEVICE_FEATURE_DMA_BUF probe failed"),
        }
    }

    /// Exports a single page-aligned range of a device region (BAR) as a
    /// dmabuf for peer-to-peer DMA via iommufd (`VFIO_DEVICE_FEATURE_DMA_BUF`).
    ///
    /// `region_index` is the VFIO region (BAR) index. `offset` and `length`
    /// are BAR-relative and must be page-aligned. The kernel interconnect
    /// currently supports only a single range per dmabuf, so this exports
    /// exactly one range. Returns an owned dmabuf fd.
    pub fn export_dma_buf(
        &self,
        region_index: u32,
        offset: u64,
        length: u64,
    ) -> anyhow::Result<OwnedFd> {
        let feature = VfioDeviceFeatureDmaBuf {
            argsz: size_of::<VfioDeviceFeatureDmaBuf>() as u32,
            flags: VFIO_DEVICE_FEATURE_GET | VFIO_DEVICE_FEATURE_DMA_BUF,
            region_index,
            open_flags: (libc::O_RDWR | libc::O_CLOEXEC) as u32,
            dma_buf_flags: 0,
            nr_ranges: 1,
            range_offset: offset,
            range_length: length,
        };
        // SAFETY: the fd is valid and the struct is correctly sized and
        // constructed. On GET the kernel returns a freshly-opened dmabuf fd as
        // the ioctl return value.
        let fd = unsafe {
            ioctl::vfio_device_feature_dma_buf(self.file.as_raw_fd(), &feature)
                .context("VFIO_DEVICE_FEATURE_DMA_BUF export failed")?
        };
        // SAFETY: the kernel returned a new, owned dmabuf fd.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    pub fn map_msix<I>(&self, start: u32, eventfd: I) -> anyhow::Result<()>
    where
        I: IntoIterator,
        I::Item: AsFd,
    {
        // Collect the eventfds up front so we know how many MSI-X vectors to
        // bind; holding the borrowed fds keeps them open for the ioctl.
        let fds: Vec<_> = eventfd.into_iter().collect();

        // VFIO_DEVICE_SET_IRQS takes a vfio_irq_set header immediately followed
        // by a variable-length array of eventfd file descriptors (one per
        // vector). Build it with a HeaderVec so the header and the fd tail are
        // laid out contiguously and the vector count is bounded only by what
        // the device and kernel accept.
        // vfio_irq_set itself is not Copy (it ends in an incomplete-array
        // member), so it cannot be a HeaderVec head; VfioIrqSetHeader mirrors
        // its fixed 20-byte prefix and the i32 tail supplies the fd array.
        #[repr(C)]
        #[derive(Copy, Clone)]
        struct VfioIrqSetHeader {
            argsz: u32,
            flags: u32,
            index: u32,
            start: u32,
            count: u32,
        }
        const _: () = assert!(
            size_of::<VfioIrqSetHeader>() == size_of::<vfio_irq_set>(),
            "VfioIrqSetHeader must match the fixed prefix of vfio_irq_set"
        );

        let mut param = HeaderVec::<VfioIrqSetHeader, i32, 0>::with_capacity(
            VfioIrqSetHeader {
                argsz: 0, // set below, once the fd tail length is known
                flags: VFIO_IRQ_SET_ACTION_TRIGGER,
                index: VFIO_PCI_MSIX_IRQ_INDEX,
                start,
                count: 0,
            },
            fds.len(),
        );
        for fd in &fds {
            param.push_tail(fd.as_fd().as_raw_fd());
        }

        // argsz spans the header plus the contiguous fd tail.
        let argsz = param.total_byte_len() as u32;
        param.head.argsz = argsz;
        param.head.count = fds.len() as u32;
        if fds.is_empty() {
            param.head.flags |= VFIO_IRQ_SET_DATA_NONE;
        } else {
            param.head.flags |= VFIO_IRQ_SET_DATA_EVENTFD;
        }

        // SAFETY: The file descriptor is valid. HeaderVec lays out the header
        // and fd tail contiguously exactly as vfio_irq_set expects, and argsz
        // spans the whole buffer, so the pointer is valid for the ioctl read.
        unsafe {
            ioctl::vfio_device_set_irqs(self.file.as_raw_fd(), param.as_ptr().cast())
                .context("failed to set msi-x trigger")?;
        }
        Ok(())
    }

    /// Disable MSI-X for this device, tearing down all eventfd bindings.
    ///
    /// VFIO does not support disabling a subset of MSI-X vectors via DATA_NONE:
    /// per `vfio_pci_set_msi_trigger` in the kernel, the only teardown form is
    /// ACTION_TRIGGER | DATA_NONE with `count == 0`, which disables MSI-X
    /// entirely. (A non-zero count with DATA_NONE is instead interpreted as a
    /// loopback signal request that fires each vector's eventfd and unmaps
    /// nothing.) This therefore always disables all vectors, and the caller
    /// must only invoke it when MSI-X is currently enabled — otherwise the
    /// kernel returns EINVAL.
    pub fn unmap_msix(&self) -> anyhow::Result<()> {
        let header = vfio_irq_set {
            argsz: size_of::<vfio_irq_set>() as u32,
            flags: VFIO_IRQ_SET_ACTION_TRIGGER | VFIO_IRQ_SET_DATA_NONE,
            index: VFIO_PCI_MSIX_IRQ_INDEX,
            start: 0,
            count: 0,
            data: Default::default(),
        };

        // SAFETY: The file descriptor is valid; header constructed per VFIO spec.
        unsafe {
            ioctl::vfio_device_set_irqs(self.file.as_raw_fd(), &header)
                .context("failed to unmap msix vectors")?;
        }
        Ok(())
    }

    /// Reset the device via VFIO_DEVICE_RESET.
    ///
    /// Not all devices support reset — check `DeviceInfo::flags.reset()`
    /// first. Returns an error if the ioctl fails.
    pub fn reset(&self) -> anyhow::Result<()> {
        // SAFETY: The file descriptor is valid.
        unsafe {
            ioctl::vfio_device_reset(self.file.as_raw_fd()).context("VFIO_DEVICE_RESET failed")?;
        }
        Ok(())
    }

    /// Returns the underlying device file, for direct positional I/O on config
    /// space and BAR regions (`read_at`/`write_at`).
    ///
    /// Prefer this over `AsRef::<File>::as_ref` when the `Device` is held
    /// behind an `Arc`: `Arc<Device>` also implements `AsRef<Device>`, so a
    /// bare `.as_ref()` there would resolve to `&Device` rather than `&File`.
    pub fn file(&self) -> &File {
        &self.file
    }
}

/// Zerocopy mirrors of the VFIO region info capability structures from the
/// Linux UAPI header `include/uapi/linux/vfio.h`.
///
/// The `vfio-bindings` versions of these types are generated by bindgen and do
/// not implement the zerocopy traits, and
/// `vfio_region_info_cap_sparse_mmap::areas` is a flexible array member that
/// cannot be bounds-checked safely. These local definitions let
/// `parse_sparse_mmap_caps` parse the kernel-provided capability chain
/// without `unsafe`. The layouts are checked against the bindgen types at
/// compile time below.
mod caps {
    use std::mem::offset_of;
    use vfio_bindings::bindings::vfio::vfio_info_cap_header;
    use vfio_bindings::bindings::vfio::vfio_region_info_cap_sparse_mmap;
    use vfio_bindings::bindings::vfio::vfio_region_sparse_mmap_area;
    use zerocopy::FromBytes;
    use zerocopy::Immutable;
    use zerocopy::KnownLayout;
    use zerocopy::Unaligned;

    /// `struct vfio_info_cap_header`.
    #[repr(C)]
    #[derive(FromBytes, Immutable, KnownLayout)]
    pub struct CapHeader {
        pub id: u16,
        pub version: u16,
        pub next: u32,
    }

    /// The fixed part of `struct vfio_region_info_cap_sparse_mmap`, without
    /// the trailing `areas` flexible array.
    #[repr(C)]
    #[derive(FromBytes, Immutable, KnownLayout)]
    pub struct SparseMmapCap {
        pub header: CapHeader,
        pub nr_areas: u32,
        pub reserved: u32,
    }

    /// `struct vfio_region_sparse_mmap_area`.
    ///
    /// The fields are stored as native-endian byte arrays so that the type is
    /// [`Unaligned`]: the areas are borrowed in place from the capability
    /// buffer, and nothing guarantees the kernel-provided offsets are aligned.
    #[repr(C)]
    #[derive(FromBytes, Immutable, KnownLayout, Unaligned)]
    pub struct SparseMmapArea {
        pub offset: [u8; 8],
        pub size: [u8; 8],
    }

    const _: () = {
        assert!(size_of::<CapHeader>() == size_of::<vfio_info_cap_header>());
        assert!(offset_of!(CapHeader, id) == offset_of!(vfio_info_cap_header, id));
        assert!(offset_of!(CapHeader, version) == offset_of!(vfio_info_cap_header, version));
        assert!(offset_of!(CapHeader, next) == offset_of!(vfio_info_cap_header, next));

        assert!(size_of::<SparseMmapCap>() == size_of::<vfio_region_info_cap_sparse_mmap>());
        assert!(
            offset_of!(SparseMmapCap, nr_areas)
                == offset_of!(vfio_region_info_cap_sparse_mmap, nr_areas)
        );
        assert!(size_of::<SparseMmapCap>() == offset_of!(vfio_region_info_cap_sparse_mmap, areas));

        assert!(size_of::<SparseMmapArea>() == size_of::<vfio_region_sparse_mmap_area>());
        assert!(
            offset_of!(SparseMmapArea, offset) == offset_of!(vfio_region_sparse_mmap_area, offset)
        );
        assert!(offset_of!(SparseMmapArea, size) == offset_of!(vfio_region_sparse_mmap_area, size));
    };
}

/// Walk the VFIO capability chain in a region info buffer and extract sparse
/// mmap areas from any `VFIO_REGION_INFO_CAP_SPARSE_MMAP` capability.
///
/// Capability offsets are relative to the start of the `vfio_region_info`
/// header, and the chain lives in the tail bytes that immediately follow it.
///
/// Returns `Some(areas)` if the sparse mmap capability is present (even if
/// empty), or `None` if it is absent or the chain is malformed.
fn parse_sparse_mmap_caps(info: &HeaderSlice<vfio_region_info, [u8]>) -> Option<Vec<MemoryRange>> {
    let mut offset = info.head.cap_offset as usize;

    while offset != 0 {
        let Some(cap) = offset
            .checked_sub(size_of::<vfio_region_info>())
            .and_then(|tail_offset| info.tail.get(tail_offset..))
        else {
            tracing::warn!(offset, "VFIO cap offset outside the capability buffer");
            break;
        };
        let Ok((header, _)) = caps::CapHeader::read_from_prefix(cap) else {
            tracing::warn!(offset, "VFIO cap header extends beyond buffer");
            break;
        };

        if u32::from(header.id) == VFIO_REGION_INFO_CAP_SPARSE_MMAP {
            let Ok((sparse, areas)) = caps::SparseMmapCap::read_from_prefix(cap) else {
                tracing::warn!("VFIO sparse mmap cap truncated");
                break;
            };
            let n = sparse.nr_areas as usize;
            let Ok((areas, _)) = <[caps::SparseMmapArea]>::ref_from_prefix_with_elems(areas, n)
            else {
                tracing::warn!(n, "VFIO sparse mmap areas extend beyond buffer");
                break;
            };
            return Some(
                areas
                    .iter()
                    .map(|a| (u64::from_ne_bytes(a.offset), u64::from_ne_bytes(a.size)))
                    .filter(|&(_, size)| size > 0)
                    .map(|(offset, size)| MemoryRange::new(offset..offset + size))
                    .collect(),
            );
        }

        // The kernel appends capabilities, so the chain always moves forward;
        // anything else would loop forever.
        let next = header.next as usize;
        if next != 0 && next <= offset {
            tracing::warn!(offset, next, "VFIO cap chain does not advance");
            break;
        }
        offset = next;
    }

    // No sparse mmap cap found.
    None
}

impl AsRef<File> for Device {
    fn as_ref(&self) -> &File {
        &self.file
    }
}

impl AsFd for Device {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.file.as_fd()
    }
}

/// Find the Linux irq number for the MSI-X `index` of the PCI device `pci_id`.
pub fn find_msix_irq(pci_id: &str, index: u32) -> anyhow::Result<u32> {
    let buffered = BufReader::new(File::open("/proc/interrupts")?);

    let id = format!("vfio-msix[{}]({})", index, pci_id);
    let match_str = buffered
        .lines()
        .map_while(Result::ok)
        .find(|line| line.contains(&id))
        .with_context(|| format!("cannot find interrupt {id} in /proc/interrupts"))?;

    // irq format is: <irq#:> cpu# <irq name>
    let irq = match_str.trim_start().split(':').next().unwrap();
    let irq: u32 = irq
        .parse()
        .with_context(|| format!("unexpected irq format {}. Expecting 'irq#:'", irq))?;

    Ok(irq)
}

pub fn print_relevant_params() {
    #[derive(Debug)]
    struct Param {
        _name: &'static str,
        _value: Option<String>,
    }

    let vfio_params = [
        "/sys/module/vfio/parameters/enable_unsafe_noiommu_mode",
        "/sys/module/driver/parameters/async_probe",
    ]
    .iter()
    .map(|path| Param {
        _name: path,
        _value: fs::read_to_string(path).ok().map(|s| s.trim().to_string()),
    })
    .collect::<Vec<_>>();

    tracing::debug!(
        vfio_params = ?vfio_params,
        "Relevant VFIO module parameters"
    );
}

pub struct MappedRegion {
    addr: *mut c_void,
    len: usize,
}

// SAFETY: `MappedRegion` owns its mapping and only accesses it through
// volatile reads and writes of plain integers, which are valid from any
// thread; the mapping is only unmapped by `Drop`.
unsafe impl Send for MappedRegion {}
// SAFETY: See the `Send` impl above.
unsafe impl Sync for MappedRegion {}

impl MappedRegion {
    pub fn as_ptr(&self) -> *mut c_void {
        self.addr
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn read_u32(&self, offset: usize) -> u32 {
        assert_eq!(offset % 4, 0);
        assert!(offset.saturating_add(4) <= self.len);
        // SAFETY: We have validated that the offset is inside the region.
        unsafe { std::ptr::read_volatile(self.addr.byte_add(offset).cast()) }
    }

    pub fn read_u64(&self, offset: usize) -> u64 {
        assert_eq!(offset % 8, 0);
        assert!(offset.saturating_add(8) <= self.len);
        // SAFETY: We have validated that the offset is inside the region.
        unsafe { std::ptr::read_volatile(self.addr.byte_add(offset).cast()) }
    }

    pub fn write_u32(&self, offset: usize, data: u32) {
        assert_eq!(offset % 4, 0);
        assert!(offset.saturating_add(4) <= self.len);
        // SAFETY: We have validated that the offset is inside the region.
        unsafe {
            std::ptr::write_volatile(self.addr.byte_add(offset).cast(), data);
        }
    }

    pub fn write_u64(&self, offset: usize, data: u64) {
        assert_eq!(offset % 8, 0);
        assert!(offset.saturating_add(8) <= self.len);
        // SAFETY: We have validated that the offset is inside the region.
        unsafe {
            std::ptr::write_volatile(self.addr.byte_add(offset).cast(), data);
        }
    }
}

impl Drop for MappedRegion {
    fn drop(&mut self) {
        // SAFETY: The address and length are a valid mmap result.
        unsafe {
            libc::munmap(self.addr, self.len);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use test_with_tracing::test;
    use vfio_bindings::bindings::vfio::VFIO_REGION_INFO_CAP_TYPE;

    const CAPS_START: u32 = size_of::<vfio_region_info>() as u32;

    fn region_info(cap_offset: u32, tail: &[u8]) -> HeaderVec<vfio_region_info, u8, 0> {
        let mut buf = HeaderVec::new(vfio_region_info {
            argsz: (size_of::<vfio_region_info>() + tail.len()) as u32,
            index: 0,
            flags: 0,
            cap_offset,
            size: 0,
            offset: 0,
        });
        buf.extend_tail_from_slice(tail);
        buf
    }

    fn cap_header(id: u32, next: u32) -> Vec<u8> {
        [
            (id as u16).to_ne_bytes().as_slice(),
            &1u16.to_ne_bytes(),
            &next.to_ne_bytes(),
        ]
        .concat()
    }

    fn sparse_cap(next: u32, areas: &[(u64, u64)]) -> Vec<u8> {
        let mut cap = cap_header(VFIO_REGION_INFO_CAP_SPARSE_MMAP, next);
        cap.extend((areas.len() as u32).to_ne_bytes());
        cap.extend(0u32.to_ne_bytes());
        for (offset, size) in areas {
            cap.extend(offset.to_ne_bytes());
            cap.extend(size.to_ne_bytes());
        }
        cap
    }

    #[test]
    fn sparse_mmap_cap_found_after_other_cap() {
        // A 16-byte region type capability followed by the sparse mmap one.
        let mut tail = cap_header(VFIO_REGION_INFO_CAP_TYPE, CAPS_START + 16);
        tail.extend([0; 8]);
        tail.extend(sparse_cap(0, &[(0, 0x1000), (0x2000, 0), (0x3000, 0x2000)]));
        assert_eq!(
            parse_sparse_mmap_caps(&region_info(CAPS_START, &tail)),
            Some(vec![
                MemoryRange::new(0..0x1000),
                MemoryRange::new(0x3000..0x5000)
            ])
        );
    }

    #[test]
    fn sparse_mmap_cap_at_unaligned_offset() {
        let mut tail = vec![0xff];
        tail.extend(sparse_cap(0, &[(0x1000, 0x1000)]));
        assert_eq!(
            parse_sparse_mmap_caps(&region_info(CAPS_START + 1, &tail)),
            Some(vec![MemoryRange::new(0x1000..0x2000)])
        );
    }

    #[test]
    fn absent_sparse_mmap_cap() {
        assert_eq!(
            parse_sparse_mmap_caps(&region_info(0, &sparse_cap(0, &[]))),
            None
        );
        let mut tail = cap_header(VFIO_REGION_INFO_CAP_TYPE, 0);
        tail.extend([0; 8]);
        assert_eq!(
            parse_sparse_mmap_caps(&region_info(CAPS_START, &tail)),
            None
        );
        assert_eq!(
            parse_sparse_mmap_caps(&region_info(CAPS_START, &sparse_cap(0, &[]))),
            Some(Vec::new())
        );
    }

    #[test]
    fn malformed_cap_chains_are_rejected() {
        let cap = sparse_cap(0, &[(0, 0x1000), (0x1000, 0x1000)]);
        // Fewer areas present than `nr_areas` claims.
        assert_eq!(
            parse_sparse_mmap_caps(&region_info(CAPS_START, &cap[..cap.len() - 1])),
            None
        );
        // Truncated fixed fields and header.
        assert_eq!(
            parse_sparse_mmap_caps(&region_info(CAPS_START, &cap[..12])),
            None
        );
        assert_eq!(
            parse_sparse_mmap_caps(&region_info(CAPS_START, &cap[..4])),
            None
        );
        // Offsets pointing into the fixed header or past the buffer.
        assert_eq!(parse_sparse_mmap_caps(&region_info(8, &cap)), None);
        assert_eq!(
            parse_sparse_mmap_caps(&region_info(CAPS_START + 1000, &cap)),
            None
        );
        // A chain that loops back terminates instead of spinning.
        let mut tail = cap_header(VFIO_REGION_INFO_CAP_TYPE, CAPS_START + 16);
        tail.extend([0; 8]);
        tail.extend(cap_header(VFIO_REGION_INFO_CAP_TYPE, CAPS_START));
        tail.extend([0; 8]);
        assert_eq!(
            parse_sparse_mmap_caps(&region_info(CAPS_START, &tail)),
            None
        );
    }
}
