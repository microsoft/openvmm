// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use chipset_device::io::IoResult;
use chipset_device::mmio::ExternallyManagedMmioIntercepts;
use chipset_device::mmio::MmioIntercept;
use chipset_device::pci::ByteEnabledDwordRead;
use chipset_device::pci::ByteEnabledDwordWrite;
use chipset_device::pci::PciConfigSpace;
use guestmem::MappableGuestMemory;
use guestmem::MappedMemoryRegion;
use guestmem::MemoryMapper;
use pal_async::DefaultDriver;
use pal_async::async_test;
use pci_core::PciInterruptPin;
use sparse_mmap::AsMappableRef;
use std::io;
use test_with_tracing::test;
use virtio::PciInterruptModel;
use virtio::VirtioPciDevice;
use virtio::spec::pci::VIRTIO_PCI_COMMON_CFG_SIZE;
use virtio::spec::pci::VirtioPciCapType;
use virtio::spec::pci::VirtioPciCommonCfg;
use vmcore::device_state::ChangeDeviceState;
use vmcore::line_interrupt::LineInterrupt;
use vmcore::save_restore::AsyncSaveRestore;
use vmcore::vm_task::SingleDriverBackend;

const BAR0: u64 = 0x1000_0000;
const CONFIG_OFFSET: u64 = VIRTIO_PCI_COMMON_CFG_SIZE as u64 + 8;
const PMEM_SIZE: u64 = 6 * 1024 * 1024;
const PMEM_ADDRESS: u64 = 0x12_3400_0000;

struct TestMemoryMapper;
struct TestMemoryRegion;

impl MappableGuestMemory for TestMemoryRegion {
    fn map_to_guest(&mut self, _gpa: u64, _writable: bool) -> io::Result<()> {
        Ok(())
    }

    fn unmap_from_guest(&mut self) {}
}

impl MappedMemoryRegion for TestMemoryRegion {
    fn map(
        &self,
        _offset: usize,
        _section: &dyn AsMappableRef,
        _file_offset: u64,
        _len: usize,
        _writable: bool,
    ) -> io::Result<()> {
        Ok(())
    }

    fn unmap(&self, _offset: usize, _len: usize) -> io::Result<()> {
        Ok(())
    }
}

impl MemoryMapper for TestMemoryMapper {
    fn new_region(
        &self,
        _len: usize,
        _debug_name: String,
    ) -> io::Result<(Box<dyn MappableGuestMemory>, Arc<dyn MappedMemoryRegion>)> {
        Ok((Box::new(TestMemoryRegion), Arc::new(TestMemoryRegion)))
    }
}

fn pci_read(device: &mut VirtioPciDevice, offset: u16) -> u32 {
    let mut value = 0;
    device
        .pci_cfg_read(
            offset,
            ByteEnabledDwordRead::with_all_bytes_enabled(&mut value),
        )
        .unwrap();
    value
}

fn pci_write(device: &mut VirtioPciDevice, offset: u16, value: u32) {
    device
        .pci_cfg_write(offset, ByteEnabledDwordWrite::with_all_bytes_enabled(value))
        .unwrap();
}

fn set_pmem_address(device: &mut VirtioPciDevice, address: u64) {
    let command = pci_read(device, 4) & 0xffff;
    pci_write(device, 4, command & !2);
    pci_write(device, 0x24, (address >> 32) as u32);
    pci_write(device, 0x20, address as u32);
    pci_write(device, 4, command);
}

fn new_device(driver: &DefaultDriver) -> VirtioPciDevice {
    let file = tempfile::tempfile().unwrap();
    file.set_len(PMEM_SIZE).unwrap();
    let source = VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone()));
    let device = Device::new(&source, file, true).unwrap();
    let mut device = VirtioPciDevice::new(
        Box::new(device),
        driver,
        GuestMemory::allocate(4096),
        PciInterruptModel::IntX(PciInterruptPin::IntA, LineInterrupt::detached()),
        None,
        &mut ExternallyManagedMmioIntercepts,
        Some(&TestMemoryMapper),
    )
    .unwrap();
    pci_write(&mut device, 0x10, BAR0 as u32);
    set_pmem_address(&mut device, PMEM_ADDRESS);
    pci_write(&mut device, 4, 2);
    device.start();
    device
}

fn write_common(device: &mut VirtioPciDevice, offset: VirtioPciCommonCfg, value: u32) {
    device
        .mmio_write(BAR0 + u64::from(offset.0), &value.to_le_bytes())
        .unwrap();
}

fn negotiate(device: &mut VirtioPciDevice, shared_memory: bool) {
    write_common(device, VirtioPciCommonCfg::DEVICE_STATUS, 1);
    write_common(device, VirtioPciCommonCfg::DEVICE_STATUS, 3);
    write_common(device, VirtioPciCommonCfg::DRIVER_FEATURE_SELECT, 0);
    write_common(
        device,
        VirtioPciCommonCfg::DRIVER_FEATURE,
        u32::from(shared_memory) << VIRTIO_PMEM_F_SHMEM_REGION,
    );
    write_common(device, VirtioPciCommonCfg::DRIVER_FEATURE_SELECT, 1);
    write_common(device, VirtioPciCommonCfg::DRIVER_FEATURE, 1);
    write_common(device, VirtioPciCommonCfg::DEVICE_STATUS, 11);
}

async fn read_config(device: &mut VirtioPciDevice) -> [u64; 2] {
    let mut config = [0; 2];
    for (index, value) in config.iter_mut().enumerate() {
        let mut bytes = [0; 8];
        match device.mmio_read(BAR0 + CONFIG_OFFSET + index as u64 * 8, &mut bytes) {
            IoResult::Defer(token) => token.read_future(&mut bytes).await.unwrap(),
            result => panic!("expected deferred config read, got {result:?}"),
        }
        *value = u64::from_le_bytes(bytes);
    }
    config
}

#[async_test]
async fn config_fallback_requires_memory_address(driver: DefaultDriver) {
    let file = tempfile::tempfile().unwrap();
    file.set_len(PMEM_SIZE).unwrap();
    let source = VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone()));
    let mut device = Device::new(&source, file, true).unwrap();

    for (offset, expected) in [(0x00, 0), (0x04, 0), (0x08, PMEM_SIZE as u32), (0x0c, 0)] {
        assert_eq!(device.read_registers_u32(offset).await, 0);
        for address in [None, Some(0)] {
            assert_eq!(
                device
                    .read_registers_u32_with_context(
                        offset,
                        DeviceConfigReadContext {
                            features: VirtioDeviceFeatures::new(),
                            shared_memory_address: address,
                        },
                    )
                    .await,
                if address.is_some() { expected } else { 0 },
            );
        }
    }
}

#[async_test]
async fn config_fallback_tracks_pci_memory_range(driver: DefaultDriver) {
    let mut device = new_device(&driver);
    negotiate(&mut device, false);
    assert_eq!(read_config(&mut device).await, [PMEM_ADDRESS, PMEM_SIZE]);

    let mut cap = (pci_read(&mut device, 0x34) & 0xff) as u16;
    loop {
        assert_ne!(cap, 0, "missing PCI config access capability");
        let header = pci_read(&mut device, cap);
        if header >> 24 == u32::from(VirtioPciCapType::PCI_CFG.0) {
            break;
        }
        cap = ((header >> 8) & 0xff) as u16;
    }
    pci_write(&mut device, cap + 4, 0);
    pci_write(&mut device, cap + 12, 4);
    for (offset, expected) in [
        (0x00, PMEM_ADDRESS as u32),
        (0x04, (PMEM_ADDRESS >> 32) as u32),
        (0x08, PMEM_SIZE as u32),
        (0x0c, 0),
    ] {
        pci_write(&mut device, cap + 8, CONFIG_OFFSET as u32 + offset);
        let mut bytes = [0; 4];
        let mut value = 0;
        match device.pci_cfg_read(
            cap + 16,
            ByteEnabledDwordRead::with_all_bytes_enabled(&mut value),
        ) {
            IoResult::Defer(token) => token.read_future(&mut bytes).await.unwrap(),
            result => panic!("expected deferred PCI config read, got {result:?}"),
        }
        assert_eq!(u32::from_le_bytes(bytes), expected);
    }

    let relocated = 0x56_7800_0000;
    set_pmem_address(&mut device, relocated);
    assert_eq!(read_config(&mut device).await, [relocated, PMEM_SIZE]);

    device.stop().await;
    let saved = device.save().await.unwrap();
    set_pmem_address(&mut device, PMEM_ADDRESS);
    device.restore(saved).await.unwrap();
    device.start();
    assert_eq!(read_config(&mut device).await, [relocated, PMEM_SIZE]);
}

#[async_test]
async fn shared_memory_negotiation_and_reset(driver: DefaultDriver) {
    let mut device = new_device(&driver);
    negotiate(&mut device, true);
    assert_eq!(read_config(&mut device).await, [0, 0]);

    write_common(&mut device, VirtioPciCommonCfg::DEVICE_STATUS, 0);
    negotiate(&mut device, false);
    assert_eq!(read_config(&mut device).await, [PMEM_ADDRESS, PMEM_SIZE]);
}
