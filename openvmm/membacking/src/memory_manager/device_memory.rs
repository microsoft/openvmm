// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! This implements the [`MemoryMapper`] trait and related functionality for
//! [`GuestMemoryManager`](super::GuestMemoryManager).

use super::DEVICE_PRIORITY;
use crate::mapping_manager::Mappable;
use crate::mapping_manager::MappingBacking;
use crate::mapping_manager::MemoryPolicy;
use crate::region_manager::MapParams;
use crate::region_manager::RegionHandle;
use crate::region_manager::RegionManagerClient;
use futures::executor::block_on;
use guestmem::MappableGuestMemory;
use guestmem::MappedMemoryRegion;
use guestmem::MemoryMapper;
use memory_range::MemoryRange;
use parking_lot::Mutex;
use std::io;
use std::sync::Arc;

/// A [`MemoryMapper`] implementation for
/// [`GuestMemoryManager`](super::GuestMemoryManager).
#[derive(Clone, Debug)]
pub struct DeviceMemoryMapper {
    region_manager: RegionManagerClient,
}

impl DeviceMemoryMapper {
    pub(super) fn new(region_manager: RegionManagerClient) -> Self {
        Self { region_manager }
    }
}

impl MemoryMapper for DeviceMemoryMapper {
    fn new_region(
        &self,
        len: usize,
        debug_name: String,
    ) -> io::Result<(Box<dyn MappableGuestMemory>, Arc<dyn MappedMemoryRegion>)> {
        let region = Arc::new(DeviceMemoryRegion {
            len,
            debug_name,
            region_manager: self.region_manager.clone(),
            state: Mutex::new(DeviceRegionState {
                handle: None,
                mappings: Vec::new(),
            }),
        });

        Ok((Box::new(DeviceMemoryControl(region.clone())), region))
    }
}

#[derive(Debug)]
struct DeviceMemoryRegion {
    debug_name: String,
    len: usize,
    region_manager: RegionManagerClient,
    state: Mutex<DeviceRegionState>,
}

#[derive(Debug)]
struct DeviceRegionState {
    handle: Option<RegionHandle>,
    mappings: Vec<DeviceMapping>,
}

#[derive(Debug)]
struct DeviceMapping {
    range: MemoryRange,
    file_offset: u64,
    mappable: Mappable,
    writable: bool,
}

impl DeviceMapping {
    fn slice_to(&self, sub: MemoryRange) -> io::Result<Self> {
        assert!(self.range.contains(&sub));
        let file_offset = self
            .file_offset
            .checked_add(sub.start() - self.range.start())
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "file offset overflow when splitting device mapping",
                )
            })?;
        Ok(Self {
            range: sub,
            file_offset,
            mappable: self.mappable.clone(),
            writable: self.writable,
        })
    }
}

impl DeviceRegionState {
    fn split_survivors(&self, cut: MemoryRange) -> io::Result<Vec<DeviceMapping>> {
        let mut survivors = Vec::new();
        for mapping in &self.mappings {
            if !mapping.range.overlaps(&cut) {
                continue;
            }
            if mapping.range.start() < cut.start() {
                survivors
                    .push(mapping.slice_to(MemoryRange::new(mapping.range.start()..cut.start()))?);
            }
            if mapping.range.end() > cut.end() {
                survivors.push(mapping.slice_to(MemoryRange::new(cut.end()..mapping.range.end()))?);
            }
        }
        Ok(survivors)
    }
}

impl DeviceMemoryRegion {
    fn validated_memory_range(&self, offset: usize, len: usize) -> io::Result<MemoryRange> {
        let end = offset
            .checked_add(len)
            .filter(|end| *end <= self.len)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "device memory region {:?}: offset {offset:#x}, len {len:#x} exceeds region len {:#x}",
                        self.debug_name, self.len
                    ),
                )
            })?;
        (offset..end)
            .try_into()
            .map_err(|err| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    anyhow::Error::new(err).context(format!(
                        "device memory region {:?}: invalid offset {offset:#x}, len {len:#x}, region len {:#x}",
                        self.debug_name, self.len
                    )),
                )
            })
    }
}

impl MappedMemoryRegion for DeviceMemoryRegion {
    fn map(
        &self,
        offset: usize,
        section: &dyn sparse_mmap::AsMappableRef,
        file_offset: u64,
        len: usize,
        writable: bool,
    ) -> io::Result<()> {
        let mappable = cfg_select! {
            unix => section.as_fd().try_clone_to_owned()?,
            windows => section.as_handle().try_clone_to_owned()?,
        };

        let range = self.validated_memory_range(offset, len)?;
        let new_mapping = DeviceMapping {
            range,
            file_offset,
            mappable: mappable.into(),
            writable,
        };

        let mut state = self.state.lock();
        let survivors = state.split_survivors(new_mapping.range)?;

        if let Some(handle) = &state.handle {
            if let Err(e) = block_on(handle.add_mapping(
                new_mapping.range,
                MappingBacking::File {
                    mappable: new_mapping.mappable.clone(),
                    file_offset: new_mapping.file_offset,
                },
                new_mapping.writable,
                MemoryPolicy::none(),
            )) {
                return Err(io::Error::other(e));
            }
        }
        state
            .mappings
            .retain(|mapping| !mapping.range.overlaps(&new_mapping.range));
        state.mappings.extend(survivors);
        state.mappings.push(new_mapping);
        Ok(())
    }

    fn unmap(&self, offset: usize, len: usize) -> io::Result<()> {
        let range = self.validated_memory_range(offset, len)?;
        let mut state = self.state.lock();
        let survivors = state.split_survivors(range)?;

        if let Some(handle) = &state.handle {
            if let Err(e) = block_on(handle.remove_mappings(range)) {
                return Err(io::Error::other(e));
            }
        }
        state
            .mappings
            .retain(|mapping| !mapping.range.overlaps(&range));
        state.mappings.extend(survivors);
        Ok(())
    }
}

#[derive(Debug)]
struct DeviceMemoryControl(Arc<DeviceMemoryRegion>);

impl MappableGuestMemory for DeviceMemoryControl {
    fn map_to_guest(&mut self, gpa: u64, writable: bool) -> io::Result<()> {
        #[expect(clippy::await_holding_lock)] // Treat all this as sync for now.
        block_on(async {
            let mut state = self.0.state.lock();
            if let Some(handle) = state.handle.take() {
                handle.teardown().await;
            }

            let handle = self
                .0
                .region_manager
                .new_region(
                    self.0.debug_name.clone(),
                    MemoryRange::try_from(gpa..gpa.wrapping_add(self.0.len as u64))
                        .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))?,
                    DEVICE_PRIORITY,
                    crate::region_manager::MappingType::Device,
                )
                .await
                .map_err(io::Error::other)?;

            for mapping in &state.mappings {
                handle
                    .add_mapping(
                        mapping.range,
                        MappingBacking::File {
                            mappable: mapping.mappable.clone(),
                            file_offset: mapping.file_offset,
                        },
                        mapping.writable,
                        MemoryPolicy::none(),
                    )
                    .await
                    .map_err(io::Error::other)?;
            }

            handle
                .map(MapParams {
                    writable,
                    executable: true,
                    prefetch: false,
                })
                .await
                .map_err(io::Error::other)?;

            state.handle = Some(handle);
            Ok(())
        })
    }

    fn unmap_from_guest(&mut self) {
        let mut state = self.0.state.lock();
        if let Some(handle) = state.handle.take() {
            block_on(handle.teardown());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mapping_manager::MappingManager;
    use crate::region_manager::RegionManager;
    use pal_async::async_test;
    use pal_async::task::Spawn;
    use test_with_tracing::test;

    #[async_test]
    async fn rejected_device_mapping_changes_preserve_existing_ranges(spawn: impl Spawn) {
        let mapping_manager = MappingManager::new_without_primary(&spawn, 0x10000, None);
        let region_manager = RegionManager::new(&spawn, mapping_manager.client().clone(), None);
        let region = DeviceMemoryRegion {
            len: 0x4000,
            debug_name: "test-device".into(),
            region_manager: region_manager.client().clone(),
            state: Mutex::new(DeviceRegionState {
                handle: None,
                mappings: Vec::new(),
            }),
        };
        let backing = sparse_mmap::alloc_shared_memory(0x4000, "test-device").unwrap();
        region.map(0, &backing, 0, 0x2000, true).unwrap();
        region.map(0x3000, &backing, 0x3000, 0x1000, true).unwrap();
        for (error, offset) in [
            (
                region.map(0x4000, &backing, 0, 0x1000, true).unwrap_err(),
                0x4000,
            ),
            (region.unmap(usize::MAX, 0x1000).unwrap_err(), usize::MAX),
        ] {
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
            let message = error.to_string();
            for detail in [
                "test-device".to_owned(),
                format!("offset {offset:#x}"),
                "len 0x1000".to_owned(),
                "region len 0x4000".to_owned(),
            ] {
                assert!(message.contains(&detail), "{message}");
            }
        }
        assert_eq!(
            region
                .state
                .lock()
                .mappings
                .iter()
                .map(|mapping| mapping.range)
                .collect::<Vec<_>>(),
            [
                MemoryRange::new(0..0x2000),
                MemoryRange::new(0x3000..0x4000),
            ]
        );
        region.unmap(0, 0x2000).unwrap();
        region.map(0, &backing, 0, 0x2000, true).unwrap();
        assert_eq!(
            region
                .state
                .lock()
                .mappings
                .iter()
                .map(|mapping| mapping.range)
                .collect::<Vec<_>>(),
            [
                MemoryRange::new(0x3000..0x4000),
                MemoryRange::new(0..0x2000),
            ]
        );
    }

    #[test]
    fn overlapping_map_and_partial_unmap_preserve_data_and_offsets() {
        use guestmem::GuestMemory;
        use sparse_mmap::SparseMapping;

        let (thread, driver) = pal_async::DefaultPool::spawn_on_thread("device-memory-overlap");
        let mapping_manager = MappingManager::new_without_primary(&driver, 0x20000, None);
        let region_manager = RegionManager::new(&driver, mapping_manager.client().clone(), None);
        let mapper = block_on(mapping_manager.client().new_mapper(true)).unwrap();
        let gm = GuestMemory::new("device-overlap", mapper.clone());

        let file_a = sparse_mmap::alloc_shared_memory(0x4000, "file-a").unwrap();
        let file_b = sparse_mmap::alloc_shared_memory(0x4000, "file-b").unwrap();
        let fill_pages = |mappable: &sparse_mmap::Mappable, base: u8| {
            let tmp = SparseMapping::new(0x4000).unwrap();
            tmp.map_file(0, 0x4000, mappable, 0, true).unwrap();
            for page in 0..4usize {
                tmp.write_at(page * 0x1000, &[base + page as u8; 8])
                    .unwrap();
            }
        };
        fill_pages(&file_a, 0xA0);
        fill_pages(&file_b, 0xB0);

        let device_mapper = DeviceMemoryMapper::new(region_manager.client().clone());
        let (mut control, region) = device_mapper
            .new_region(0x4000, "dax-window".into())
            .unwrap();

        // Test split/overwrite before mapping into the guest, then map to guest.
        region.map(0, &file_a, 0, 0x4000, true).unwrap();
        region.map(0x1000, &file_b, 0x2000, 0x1000, true).unwrap();
        region.unmap(0x2000, 0x1000).unwrap();
        control.map_to_guest(0x10000, true).unwrap();

        assert_eq!(gm.read_plain::<u8>(0x10000).unwrap(), 0xA0);
        assert_eq!(gm.read_plain::<u8>(0x11000).unwrap(), 0xB2);
        assert!(gm.read_plain::<u8>(0x12000).is_err());
        assert_eq!(gm.read_plain::<u8>(0x13000).unwrap(), 0xA3);

        // Live overwrite spanning existing mappings and a hole.
        region.map(0, &file_a, 0, 0x4000, true).unwrap();
        assert_eq!(gm.read_plain::<u8>(0x10000).unwrap(), 0xA0);
        assert_eq!(gm.read_plain::<u8>(0x11000).unwrap(), 0xA1);
        assert_eq!(gm.read_plain::<u8>(0x12000).unwrap(), 0xA2);
        assert_eq!(gm.read_plain::<u8>(0x13000).unwrap(), 0xA3);

        // Live interior split: verify left and right tails keep their file offsets.
        region.map(0x1000, &file_b, 0x1000, 0x1000, true).unwrap();
        assert_eq!(gm.read_plain::<u8>(0x10000).unwrap(), 0xA0);
        assert_eq!(gm.read_plain::<u8>(0x11000).unwrap(), 0xB1);
        assert_eq!(gm.read_plain::<u8>(0x12000).unwrap(), 0xA2);
        assert_eq!(gm.read_plain::<u8>(0x13000).unwrap(), 0xA3);

        // Live overwrite spanning middle mapping + prefix of right tail.
        region.map(0x1000, &file_b, 0, 0x2000, false).unwrap();
        assert_eq!(gm.read_plain::<u8>(0x10000).unwrap(), 0xA0);
        assert_eq!(gm.read_plain::<u8>(0x11000).unwrap(), 0xB0);
        assert_eq!(gm.read_plain::<u8>(0x12000).unwrap(), 0xB1);
        assert_eq!(gm.read_plain::<u8>(0x13000).unwrap(), 0xA3);
        assert!(gm.write_plain::<u8>(0x11000, &0xFF).is_err());

        // Live partial unmap trimming suffix of `0x1000..0x3000`.
        region.unmap(0x2000, 0x1000).unwrap();
        assert_eq!(gm.read_plain::<u8>(0x10000).unwrap(), 0xA0);
        assert_eq!(gm.read_plain::<u8>(0x11000).unwrap(), 0xB0);
        assert!(gm.read_plain::<u8>(0x12000).is_err());
        assert_eq!(gm.read_plain::<u8>(0x13000).unwrap(), 0xA3);

        control.unmap_from_guest();
        drop(control);
        drop(region);
        drop(device_mapper);
        drop(gm);
        drop(mapper);
        drop(region_manager);
        drop(mapping_manager);
        drop(driver);
        thread.join().unwrap();
    }
}
