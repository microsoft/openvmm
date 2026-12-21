// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use chipset_device::io::IoResult;
use chipset_device::mmio::ExternallyManagedMmioIntercepts;
use chipset_device::mmio::MmioIntercept;
use chipset_device::pci::ByteEnabledDwordRead;
use chipset_device::pci::ByteEnabledDwordWrite;
use chipset_device::pci::PciConfigSpace;
use chipset_device::poll_device::PollDevice;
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
use virtio::VirtioDeviceControl;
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

fn pci_cfg_cap(device: &mut VirtioPciDevice) -> u16 {
    let mut cap = (pci_read(device, 0x34) & 0xff) as u16;
    loop {
        assert_ne!(cap, 0, "missing PCI config access capability");
        let header = pci_read(device, cap);
        if header >> 24 == u32::from(VirtioPciCapType::PCI_CFG.0) {
            return cap;
        }
        cap = ((header >> 8) & 0xff) as u16;
    }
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
        VirtioDeviceControl::new(),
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

fn select_features(device: &mut VirtioPciDevice, shared_memory: bool) {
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
}

async fn write_status(device: &mut VirtioPciDevice, status: u8) {
    match device.mmio_write(
        BAR0 + u64::from(VirtioPciCommonCfg::DEVICE_STATUS.0),
        &[status],
    ) {
        IoResult::Ok => {}
        IoResult::Defer(mut token) => std::future::poll_fn(|cx| {
            device.poll_device(cx);
            token.poll_write(cx)
        })
        .await
        .unwrap(),
        result => panic!("unexpected status write result: {result:?}"),
    }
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

fn generation(device: &mut VirtioPciDevice) -> u8 {
    let mut bytes = [0; 4];
    device
        .mmio_read(
            BAR0 + u64::from(VirtioPciCommonCfg::DEVICE_STATUS.0),
            &mut bytes,
        )
        .unwrap();
    bytes[1]
}

#[async_test]
async fn config_fallback_requires_memory_address(driver: DefaultDriver) {
    let file = tempfile::tempfile().unwrap();
    file.set_len(PMEM_SIZE).unwrap();
    let source = VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone()));
    let mut device = Device::new(&source, file, true).unwrap();
    let unmapped = device.config_revision();

    for (offset, expected) in [(0x00, 0), (0x04, 0), (0x08, PMEM_SIZE as u32), (0x0c, 0)] {
        for address in [None, Some(0)] {
            device.set_shared_memory_address(address);
            let mut bytes = [0; 4];
            let revision = device.read_config(offset, &mut bytes).await;
            assert_eq!(revision, device.config_revision());
            assert!(!revision.is_fixed());
            assert_eq!(revision == unmapped, address.is_none());
            assert_eq!(
                u32::from_le_bytes(bytes),
                if address.is_some() { expected } else { 0 },
            );
        }
    }
}

#[async_test]
async fn config_fallback_tracks_pci_memory_range(driver: DefaultDriver) {
    let mut device = new_device(&driver);
    select_features(&mut device, false);
    write_status(&mut device, 11).await;
    assert_eq!(read_config(&mut device).await, [PMEM_ADDRESS, PMEM_SIZE]);

    let cap = pci_cfg_cap(&mut device);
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
    let before = generation(&mut device);
    let mut previous = [0; 8];
    let IoResult::Defer(previous_read) = device.mmio_read(BAR0 + CONFIG_OFFSET, &mut previous)
    else {
        panic!("expected deferred config read");
    };
    set_pmem_address(&mut device, relocated);
    assert_eq!(read_config(&mut device).await, [relocated, PMEM_SIZE]);
    previous_read.read_future(&mut previous).await.unwrap();
    assert_eq!(u64::from_le_bytes(previous), PMEM_ADDRESS);
    let after = generation(&mut device);
    assert_ne!(before, after);

    device.stop().await;
    let saved = device.save().await.unwrap();
    set_pmem_address(&mut device, PMEM_ADDRESS);
    device.restore(saved).await.unwrap();
    device.start();
    assert_eq!(generation(&mut device), after);
    assert_eq!(read_config(&mut device).await, [relocated, PMEM_SIZE]);
    assert_eq!(generation(&mut device), after.wrapping_add(1));
}

#[async_test]
async fn pci_cfg_window_orders_pending_status_accesses(driver: DefaultDriver) {
    let mut device = new_device(&driver);
    select_features(&mut device, true);
    let cap = pci_cfg_cap(&mut device);
    let status = VirtioPciCommonCfg::DEVICE_STATUS.0;
    pci_write(&mut device, cap + 4, 0);
    pci_write(&mut device, cap + 8, u32::from(status));
    pci_write(&mut device, cap + 12, 1);
    let write = |device: &mut VirtioPciDevice, status| {
        let IoResult::Defer(token) = device.pci_cfg_write(
            cap + 16,
            ByteEnabledDwordWrite::with_all_bytes_enabled(status),
        ) else {
            panic!("expected deferred status write")
        };
        token
    };
    let mut accept = write(&mut device, 11);
    let mut value = 0;
    let IoResult::Defer(read) = device.pci_cfg_read(
        cap + 16,
        ByteEnabledDwordRead::with_all_bytes_enabled(&mut value),
    ) else {
        panic!("expected deferred status read")
    };
    let mut enable = write(&mut device, 15);
    let mut status_byte = [0];
    let IoResult::Defer(final_read) = device.mmio_read(BAR0 + u64::from(status), &mut status_byte)
    else {
        panic!("expected stalled MMIO read")
    };

    // Reprogramming the window must not retarget its outstanding accesses.
    pci_write(&mut device, cap + 8, CONFIG_OFFSET as u32);
    pci_write(&mut device, cap + 12, 4);
    assert!(
        accept
            .poll_write(&mut std::task::Context::from_waker(std::task::Waker::noop()))
            .is_pending()
    );
    std::future::poll_fn(|cx| {
        device.poll_device(cx);
        enable.poll_write(cx)
    })
    .await
    .unwrap();
    accept.write_future().await.unwrap();
    let mut result = [0xff; 4];
    read.read_future(&mut result).await.unwrap();
    assert_eq!(result, [11, 0, 0, 0]);
    final_read.read_future(&mut status_byte).await.unwrap();
    assert_eq!(status_byte, [15]);
}

#[async_test]
async fn shared_memory_negotiation_and_reset(driver: DefaultDriver) {
    let mut device = new_device(&driver);
    select_features(&mut device, true);
    assert_eq!(read_config(&mut device).await, [PMEM_ADDRESS, PMEM_SIZE]);
    write_status(&mut device, 11).await;
    assert_eq!(read_config(&mut device).await, [0, 0]);
    let before = generation(&mut device);
    let relocated = PMEM_ADDRESS + PMEM_SIZE.next_power_of_two();
    set_pmem_address(&mut device, relocated);
    assert_eq!(read_config(&mut device).await, [0, 0]);
    assert_eq!(generation(&mut device), before);

    device.stop().await;
    let saved = device.save().await.unwrap();
    device.start();
    write_status(&mut device, 0).await;
    assert_eq!(read_config(&mut device).await, [relocated, PMEM_SIZE]);
    set_pmem_address(&mut device, PMEM_ADDRESS);
    device.stop().await;
    device.restore(saved).await.unwrap();
    assert_eq!(generation(&mut device), before);
    device.start();
    assert_eq!(read_config(&mut device).await, [0, 0]);
    assert_eq!(generation(&mut device), before.wrapping_add(1));
    write_status(&mut device, 0).await;
    assert_eq!(read_config(&mut device).await, [relocated, PMEM_SIZE]);
}
