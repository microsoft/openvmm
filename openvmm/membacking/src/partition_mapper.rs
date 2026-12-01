// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Implements the partition mapper, which is responsible for mapping regions
//! into VM partitions.

// UNSAFETY: Calling unsafe partition memory mapping functions.
#![expect(unsafe_code)]

use crate::mapping_manager::MappingBacking;
use crate::mapping_manager::VaMapper;
use crate::region_manager::MapParams;
use crate::region_manager::MappingType;
use memory_range::MemoryRange;
use std::sync::Arc;
use std::sync::Weak;
use thiserror::Error;
use virt::PartitionMemoryMap;

/// The partition mapper.
#[derive(Debug)]
pub struct PartitionMapper {
    partition: Weak<dyn PartitionMemoryMap>,
    mapper: Arc<VaMapper>,
    offset: u64,
    pin_mappings: bool,
    supports_device_memory: bool,
}

/// Fixed partition mapping capabilities and behavior.
pub struct PartitionMapperOptions {
    pub pin_mappings: bool,
    pub supports_device_memory: bool,
}

/// Failure to map a region.
#[derive(Debug, Error)]
pub enum PartitionMapperError {
    #[error("partition does not support device memory mapping for GPA range {0:?}")]
    DeviceMemory(MemoryRange),
    #[error("failed to map range to partition")]
    Map(#[source] anyhow::Error),
    #[error("failed to pin range to partition")]
    Pin(#[source] anyhow::Error),
}

impl PartitionMapper {
    /// Returns a new partition mapper.
    ///
    /// If `options.pin_mappings`, call [`PartitionMemoryMap::pin_range`] on any mapped region.
    pub fn new(
        partition: &Arc<dyn PartitionMemoryMap>,
        mapper: Arc<VaMapper>,
        offset: u64,
        options: PartitionMapperOptions,
    ) -> Self {
        assert!(
            mapper.is_eager(),
            "partition mapper requires an eager VaMapper"
        );
        Self {
            partition: Arc::downgrade(partition),
            mapper,
            offset,
            pin_mappings: options.pin_mappings,
            supports_device_memory: options.supports_device_memory,
        }
    }

    /// Validates the backing source before changing any mappings.
    pub fn validate_region(
        &self,
        range: MemoryRange,
        mapping_type: MappingType,
    ) -> Result<(), PartitionMapperError> {
        if mapping_type == MappingType::Device && !self.supports_device_memory {
            return Err(PartitionMapperError::DeviceMemory(range));
        }
        Ok(())
    }

    /// Maps a region.
    pub async fn map_region(
        &self,
        range: MemoryRange,
        params: MapParams,
        mapping_type: MappingType,
    ) -> Result<(), PartitionMapperError> {
        self.validate_region(range, mapping_type)?;
        self.map(range, params, None)
    }

    /// Maps one backed span, passing backend-owned files to their allocator.
    pub async fn map_backing(
        &self,
        range: MemoryRange,
        backing: &MappingBacking,
        params: MapParams,
    ) -> Result<(), PartitionMapperError> {
        self.map(range, params, Some(backing))
    }

    fn map(
        &self,
        range: MemoryRange,
        params: MapParams,
        backing: Option<&MappingBacking>,
    ) -> Result<(), PartitionMapperError> {
        // Ensure this range does not exceed the mapper's reserved VA range.
        assert!(range.end() <= self.mapper.len() as u64);

        // If the partition is gone then there is nothing to do.
        let Some(partition) = self.partition.upgrade() else {
            return Ok(());
        };

        #[cfg(target_os = "linux")]
        let backing_mapper = partition.backing_mapper();
        #[cfg(target_os = "linux")]
        let maps_backing = backing_mapper.is_some();
        #[cfg(not(target_os = "linux"))]
        let maps_backing = false;
        if !maps_backing && matches!(backing, Some(MappingBacking::Hypervisor { .. })) {
            return Err(PartitionMapperError::Map(anyhow::anyhow!(
                "partition cannot map hypervisor-owned backing"
            )));
        }
        if maps_backing != backing.is_some() {
            return Ok(());
        }

        let addr = range.start().strict_add(self.offset);
        let size = range.len() as usize;
        let data = self.mapper.as_ptr().wrapping_add(range.start() as usize);

        match self.mapper.process() {
            None => {
                #[cfg(target_os = "linux")]
                if let (
                    Some(mapper),
                    Some(MappingBacking::Hypervisor {
                        mappable,
                        file_offset,
                    }),
                ) = (backing_mapper, backing)
                {
                    let file = mappable.inner_arc();
                    // SAFETY: The region manager establishes this backing before
                    // registration and unmaps the partition before removing it.
                    unsafe {
                        mapper.map_backing(virt::PartitionBackingMapping {
                            range: MemoryRange::new(addr..addr + size as u64),
                            data,
                            file: &file,
                            file_offset: *file_offset,
                            writable: params.writable,
                            executable: params.executable,
                        })
                    }
                } else {
                    // SAFETY: Mapper keeps the VA reserved for its lifetime.
                    unsafe {
                        partition.map_range(data, size, addr, params.writable, params.executable)
                    }
                }
                #[cfg(not(target_os = "linux"))]
                // SAFETY: Mapper keeps the VA reserved for its lifetime.
                unsafe {
                    partition.map_range(data, size, addr, params.writable, params.executable)
                }
            }
            Some(process) => {
                match process {
                    #[cfg(not(windows))]
                    _ => unreachable!(),
                    #[cfg(windows)]
                    process => {
                        // SAFETY: Mapper will ensure the VA range is reserved (but not
                        // necessarily mapped) for its lifetime.
                        unsafe {
                            partition.map_remote_range(
                                process.as_handle(),
                                data,
                                size,
                                addr,
                                params.writable,
                                params.executable,
                            )
                        }
                    }
                }
            }
        }
        .map_err(PartitionMapperError::Map)?;

        if params.prefetch {
            if let Err(err) = partition.prefetch_range(addr, size as u64) {
                tracing::warn!(
                    error = err.as_ref() as &dyn std::error::Error,
                    addr,
                    size,
                    "prefetch failed"
                );
            }
        }

        if self.pin_mappings {
            if let Err(err) = partition.pin_range(addr, size as u64) {
                // Unmap the range to ensure we stay in a consistent state.
                partition
                    .unmap_range(addr, size as u64)
                    .expect("unmap cannot fail");
                return Err(PartitionMapperError::Pin(err));
            }
        }

        Ok(())
    }

    /// Unmaps regions in `range`.
    ///
    /// `range` may overlap zero, one, or many regions that were mapped with
    /// `map_region`, but it must fully contain any regions it overlaps.
    ///
    /// This cannot fail, but on some hypervisors, it may panic on partial
    /// region unmap.
    pub fn unmap_region(&mut self, range: MemoryRange) {
        if let Some(partition) = self.partition.upgrade() {
            partition
                .unmap_range(range.start().strict_add(self.offset), range.len())
                .expect("unmap cannot fail");
        }
    }

    /// Removes a backed span before its host mapping is invalidated.
    pub fn unmap_backing(&mut self, range: MemoryRange) {
        #[cfg(target_os = "linux")]
        if let Some(partition) = self.partition.upgrade()
            && partition.backing_mapper().is_some()
        {
            partition
                .unmap_range(range.start().strict_add(self.offset), range.len())
                .expect("unmap cannot fail");
        }
        #[cfg(not(target_os = "linux"))]
        let _ = range;
    }
}

impl Drop for PartitionMapper {
    fn drop(&mut self) {
        // Ensure everything is unmapped from the partition since the underlying
        // VA is going away.
        self.unmap_region(MemoryRange::new(0..self.mapper.len() as u64));
    }
}
