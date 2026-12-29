// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

// UNSAFETY: test code implements a custom `GuestMemory` backing, which requires
// unsafe.
#![expect(unsafe_code)]
#![cfg(test)]

use crate::DeviceTraits;
use crate::DynVirtioDevice;
use crate::PciInterruptModel;
use crate::QueueResources;
use crate::VirtioDevice;
use crate::VirtioDeviceControl;
use crate::VirtioQueue;
use crate::VirtioQueueCallbackWork;
use crate::common::PeekResult;
use crate::queue::QueueError;
use crate::queue::QueueParams;
use crate::queue::QueueState;
use crate::spec::pci::*;
use crate::spec::queue::*;
use crate::spec::*;
use crate::transport::VirtioMmioDevice;
use crate::transport::VirtioPciDevice;
use chipset_device::io::IoError;
use chipset_device::io::IoResult;
use chipset_device::mmio::ExternallyManagedMmioIntercepts;
use chipset_device::mmio::MmioIntercept;
use chipset_device::pci::ByteEnabledDwordRead;
use chipset_device::pci::ByteEnabledDwordWrite;
use chipset_device::pci::PciConfigByteEnable;
use chipset_device::pci::PciConfigSpace;
use chipset_device::poll_device::PollDevice;
use futures::StreamExt;
use guestmem::DoorbellRegistration;
use guestmem::GuestMemory;
use guestmem::GuestMemoryAccess;
use guestmem::GuestMemoryBackingError;
use inspect::InspectMut;
use pal_async::DefaultDriver;
use pal_async::async_test;
use pal_async::timer::PolledTimer;
use pal_async::wait::PolledWait;
use pal_event::Event;
use parking_lot::Mutex;
use pci_core::msi::MsiConnection;
use pci_core::spec::caps::CapabilityId;
use pci_core::spec::cfg_space;
use pci_core::test_helpers::TestPciInterruptController;
use std::collections::BTreeMap;
use std::future::poll_fn;
use std::io;
use std::ptr::NonNull;
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;
use std::time::Duration;
use task_control::AsyncRun;
use task_control::Cancelled;
use task_control::StopTask;
use task_control::TaskControl;
use test_with_tracing::test;
use vmcore::device_state::ChangeDeviceState;
use vmcore::interrupt::Interrupt;
use vmcore::line_interrupt::LineInterrupt;
use vmcore::line_interrupt::test_helpers::TestLineInterruptTarget;
use vmcore::vm_task::SingleDriverBackend;
use vmcore::vm_task::VmTaskDriverSource;

// Device features - first bank
const VIRTIO_F_RING_INDIRECT_DESC: u32 = 0x10000000;
const VIRTIO_F_RING_EVENT_IDX: u32 = 0x20000000;
// Device features - second bank
const VIRTIO_F_VERSION_1: u32 = 1;
const VIRTIO_F_ACCESS_PLATFORM: u32 = 2;
const VIRTIO_F_RING_PACKED: u32 = 4;

// Device status
const VIRTIO_ACKNOWLEDGE: u32 = 1;
const VIRTIO_DRIVER: u32 = 2;
const VIRTIO_DRIVER_OK: u32 = 4;
const VIRTIO_FEATURES_OK: u32 = 8;
const VIRTIO_DEVICE_NEEDS_RESET: u32 = 0x40;
const _VIRTIO_FAILED: u32 = 0x80;

async fn must_recv_in_timeout<T: 'static + Send>(
    recv: &mut mesh::Receiver<T>,
    timeout: Duration,
) -> T {
    mesh::CancelContext::new()
        .with_timeout(timeout)
        .until_cancelled(recv.next())
        .await
        .unwrap()
        .unwrap()
}

/// Yield execution to the async executor, allowing spawned tasks to run.
async fn yield_now() {
    let mut yielded = false;
    poll_fn(|cx| {
        if !yielded {
            cx.waker().wake_by_ref();
            yielded = true;
            std::task::Poll::Pending
        } else {
            std::task::Poll::Ready(())
        }
    })
    .await
}

/// Yield to the executor then poll the device, allowing a spawned device
/// task to process commands and the transport to observe the result.
async fn yield_and_poll_device(dev: &mut impl PollDevice) {
    yield_now().await;
    let waker = std::task::Waker::noop();
    let mut cx = std::task::Context::from_waker(waker);
    dev.poll_device(&mut cx);
}

async fn complete_status_write(device: &mut impl PollDevice, result: IoResult) {
    let IoResult::Defer(mut token) = result else {
        panic!("expected deferred status write, got {result:?}");
    };
    poll_fn(|cx| {
        device.poll_device(cx);
        token.poll_write(cx)
    })
    .await
    .unwrap();
}

async fn write_status(device: &mut (impl MmioIntercept + PollDevice), address: u64, data: &[u8]) {
    let result = device.mmio_write(address, data);
    complete_status_write(device, result).await;
}

#[derive(Default)]
struct VirtioTestMemoryAccess {
    memory_map: Mutex<MemoryMap>,
    failed_write_range: Mutex<Option<std::ops::Range<u64>>>,
    doorbell_count: AtomicUsize,
    /// The doorbells that are currently INSTALLED, i.e. whose registration
    /// object is still alive.
    ///
    /// Kept alongside `doorbell_count` because a count of registration calls
    /// cannot answer the question a restore poses: it says a registration
    /// happened, not that a doorbell exists NOW at the address the guest kicks.
    /// Behind an `Arc` so each handed-out registration can remove its own entry
    /// when it is dropped.
    live_doorbells: Arc<Mutex<Vec<DoorbellSpec>>>,
}

/// A doorbell registration as the transport asked for it.
///
/// PCI queues have dedicated addresses; MMIO queues share an address and
/// are distinguished by a value match.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct DoorbellSpec {
    address: u64,
    value: Option<u64>,
    length: Option<u32>,
}

#[derive(Default)]
struct MemoryMap {
    map: BTreeMap<u64, (bool, Vec<u8>)>,
}

impl MemoryMap {
    fn get(&mut self, address: u64, len: usize) -> Option<(bool, &mut [u8])> {
        let (&base, &mut (writable, ref mut data)) = self.map.range_mut(..=address).last()?;
        let data = data
            .get_mut(usize::try_from(address - base).ok()?..)?
            .get_mut(..len)?;

        Some((writable, data))
    }

    fn insert(&mut self, address: u64, data: &[u8], writable: bool) {
        if let Some((is_writable, v)) = self.get(address, data.len()) {
            assert_eq!(writable, is_writable);
            v.copy_from_slice(data);
            return;
        }

        let end = address + data.len() as u64;
        let mut data = data.to_vec();
        if let Some((&next, &(next_writable, ref next_data))) = self.map.range(address..).next() {
            if end > next {
                let next_end = next + next_data.len() as u64;
                panic!(
                    "overlapping memory map: {address:#x}..{end:#x} > {next:#x}..={next_end:#x}"
                );
            }
            if end == next && next_writable == writable {
                data.extend(next_data.as_slice());
                self.map.remove(&next).unwrap();
            }
        }

        if let Some((&prev, &mut (prev_writable, ref mut prev_data))) =
            self.map.range_mut(..address).last()
        {
            let prev_end = prev + prev_data.len() as u64;
            if prev_end > address {
                panic!(
                    "overlapping memory map: {prev:#x}..{prev_end:#x} > {address:#x}..={end:#x}"
                );
            }
            if prev_end == address && prev_writable == writable {
                prev_data.extend_from_slice(&data);
                return;
            }
        }

        self.map.insert(address, (writable, data));
    }
}

impl VirtioTestMemoryAccess {
    fn new() -> Arc<Self> {
        Default::default()
    }

    /// The doorbells installed right now, in a stable order for comparison.
    fn installed_doorbells(&self) -> Vec<DoorbellSpec> {
        let mut specs = self.live_doorbells.lock().clone();
        specs.sort_unstable();
        specs
    }

    fn modify_memory_map(&self, address: u64, data: &[u8], writeable: bool) {
        self.memory_map.lock().insert(address, data, writeable);
    }

    fn memory_map_get_u16(&self, address: u64) -> u16 {
        let mut map = self.memory_map.lock();
        let (_, data) = map.get(address, 2).unwrap();
        u16::from_le_bytes(data.try_into().unwrap())
    }

    fn memory_map_get_u32(&self, address: u64) -> u32 {
        let mut map = self.memory_map.lock();
        let (_, data) = map.get(address, 4).unwrap();
        u32::from_le_bytes(data.try_into().unwrap())
    }
}

// SAFETY: `mapping` returns `None`, there is no access bitmap or cache, and
// `read_fallback` either initializes all of `dest[..len]` or panics.
unsafe impl GuestMemoryAccess for VirtioTestMemoryAccess {
    fn mapping(&self) -> Option<NonNull<u8>> {
        None
    }

    fn max_address(&self) -> u64 {
        // No real bound, so use the max physical address width on
        // AMD64/ARM64.
        1 << 52
    }

    unsafe fn read_fallback(
        &self,
        address: u64,
        dest: *mut u8,
        len: usize,
    ) -> Result<(), GuestMemoryBackingError> {
        match self.memory_map.lock().get(address, len) {
            Some((_, value)) => {
                // SAFETY: `value` is exactly `len` bytes long, and the caller
                // guarantees that `dest[..len]` is valid for writes.
                unsafe {
                    std::ptr::copy(value.as_ptr(), dest, len);
                }
            }
            None => panic!(
                "Unexpected read request for {} bytes at address {:x}",
                len, address
            ),
        }
        Ok(())
    }

    unsafe fn write_fallback(
        &self,
        address: u64,
        src: *const u8,
        len: usize,
    ) -> Result<(), GuestMemoryBackingError> {
        let end = address.saturating_add(len as u64);
        if self
            .failed_write_range
            .lock()
            .as_ref()
            .is_some_and(|range| address < range.end && range.start < end)
        {
            return Err(GuestMemoryBackingError::other(
                address,
                io::Error::other("injected guest-memory write failure"),
            ));
        }
        match self.memory_map.lock().get(address, len) {
            Some((true, value)) => {
                // SAFETY: `value` is exactly `len` bytes long and exclusively
                // borrowed, and the caller guarantees that `src[..len]` is
                // valid for reads.
                unsafe {
                    std::ptr::copy(src, value.as_mut_ptr(), len);
                }
            }
            _ => panic!(
                "Unexpected write request for {} bytes at address {:x}",
                len, address
            ),
        }
        Ok(())
    }

    fn fill_fallback(
        &self,
        address: u64,
        val: u8,
        len: usize,
    ) -> Result<(), GuestMemoryBackingError> {
        match self.memory_map.lock().get(address, len) {
            Some((true, value)) => value.fill(val),
            _ => panic!("Unexpected write request at address {:x}", address),
        };
        Ok(())
    }
}

/// The handle a doorbell registration hands back. Dropping it is what
/// UNINSTALLS the doorbell, so it de-registers itself from `live_doorbells`.
struct DoorbellEntry {
    live: Arc<Mutex<Vec<DoorbellSpec>>>,
    spec: DoorbellSpec,
}

impl Drop for DoorbellEntry {
    fn drop(&mut self) {
        let mut live = self.live.lock();
        if let Some(i) = live.iter().position(|s| *s == self.spec) {
            live.remove(i);
        }
    }
}

impl DoorbellRegistration for VirtioTestMemoryAccess {
    fn register_doorbell(
        &self,
        address: u64,
        value: Option<u64>,
        length: Option<u32>,
        _: &Event,
    ) -> io::Result<Box<dyn Send + Sync>> {
        self.doorbell_count.fetch_add(1, Ordering::Relaxed);
        let spec = DoorbellSpec {
            address,
            value,
            length,
        };
        self.live_doorbells.lock().push(spec);
        Ok(Box::new(DoorbellEntry {
            live: self.live_doorbells.clone(),
            spec,
        }))
    }
}

type VirtioTestWorkCallback = Box<dyn Fn(&mut VirtioQueue, VirtioQueueCallbackWork) + Sync + Send>;
struct CreateDirectQueueParams {
    process_work: VirtioTestWorkCallback,
    notify: Interrupt,
    event: Event,
}

struct SplitQueue {
    last_avail_index: Vec<u16>,
    last_used_index: Vec<u16>,
}

struct PackedQueue {
    next_ready_index: Vec<u16>,
    ready_wrapped_bit: Vec<bool>,
    next_completed_index: Vec<u16>,
    completed_wrapped_bit: Vec<bool>,
    buffer_and_count: Vec<BTreeMap<u16, u16>>,
}

enum VirtioQueueInfo {
    Split(SplitQueue),
    Packed(PackedQueue),
}

struct VirtioTestGuest {
    test_mem: Arc<VirtioTestMemoryAccess>,
    driver: DefaultDriver,
    num_queues: u16,
    queue_size: u16,
    allow_indirect_descriptors: bool,
    info: VirtioQueueInfo,
    use_ring_event_index: bool,
    avail_descriptors: Vec<Vec<bool>>,
    auto_arm_event: bool,
}

impl VirtioTestGuest {
    fn new_split(
        driver: &DefaultDriver,
        test_mem: &Arc<VirtioTestMemoryAccess>,
        num_queues: u16,
        queue_size: u16,
        use_ring_event_index: bool,
    ) -> Self {
        let last_avail_index: Vec<u16> = vec![0; num_queues as usize];
        let last_used_index: Vec<u16> = vec![0; num_queues as usize];
        let avail_descriptors: Vec<Vec<bool>> =
            vec![vec![true; queue_size as usize]; num_queues as usize];
        let test_guest = Self {
            test_mem: test_mem.clone(),
            driver: driver.clone(),
            num_queues,
            queue_size,
            allow_indirect_descriptors: true,
            info: VirtioQueueInfo::Split(SplitQueue {
                last_avail_index,
                last_used_index,
            }),
            use_ring_event_index,
            avail_descriptors,
            auto_arm_event: true,
        };
        for i in 0..num_queues {
            test_guest.add_queue_memory(i);
        }
        test_guest
    }

    fn new_packed(
        driver: &DefaultDriver,
        test_mem: &Arc<VirtioTestMemoryAccess>,
        num_queues: u16,
        queue_size: u16,
        use_ring_event_index: bool,
    ) -> Self {
        let avail_descriptors: Vec<Vec<bool>> =
            vec![vec![true; queue_size as usize]; num_queues as usize];
        let test_guest = Self {
            test_mem: test_mem.clone(),
            driver: driver.clone(),
            num_queues,
            queue_size,
            allow_indirect_descriptors: true,
            info: VirtioQueueInfo::Packed(PackedQueue {
                next_ready_index: vec![0; num_queues as usize],
                ready_wrapped_bit: vec![true; num_queues as usize],
                next_completed_index: vec![0; num_queues as usize],
                completed_wrapped_bit: vec![true; num_queues as usize],
                buffer_and_count: vec![BTreeMap::new(); num_queues as usize],
            }),
            use_ring_event_index,
            avail_descriptors,
            auto_arm_event: true,
        };
        for i in 0..num_queues {
            test_guest.add_queue_memory(i);
        }
        test_guest
    }

    fn driver(&self) -> DefaultDriver {
        self.driver.clone()
    }

    fn mem(&self) -> GuestMemory {
        GuestMemory::new("test", self.test_mem.clone())
    }

    fn create_direct_queues<F>(&self, f: F) -> Vec<TaskControl<TestQueueWorker, TestQueueState>>
    where
        F: Fn(u16) -> CreateDirectQueueParams,
    {
        (0..self.num_queues)
            .map(|i| {
                let params = f(i);
                let queue_event = PolledWait::new(&self.driver, params.event).unwrap();
                let queue = VirtioQueue::new(
                    self.queue_features(),
                    self.queue_params(i),
                    self.mem(),
                    params.notify,
                    queue_event,
                    None,
                )
                .expect("failed to create virtio queue");
                let mut tc = TaskControl::new(TestQueueWorker {
                    callback: params.process_work,
                });
                tc.insert(
                    self.driver.clone(),
                    "virtio-test-queue",
                    TestQueueState { queue },
                );
                tc.start();
                tc
            })
            .collect::<Vec<_>>()
    }

    fn queue_features(&self) -> VirtioDeviceFeatures {
        let flags0 = if self.use_ring_event_index {
            VIRTIO_F_RING_EVENT_IDX
        } else {
            0
        };
        let flags0 = if self.allow_indirect_descriptors {
            flags0 | VIRTIO_F_RING_INDIRECT_DESC
        } else {
            flags0
        };

        let flags1 = VIRTIO_F_VERSION_1;
        let flags1 = if matches!(self.info, VirtioQueueInfo::Packed(_)) {
            flags1 | VIRTIO_F_RING_PACKED
        } else {
            flags1
        };

        VirtioDeviceFeatures::new()
            .with_bank(0, flags0)
            .with_bank(1, flags1)
    }

    fn queue_params(&self, i: u16) -> QueueParams {
        QueueParams {
            size: self.queue_size,
            enable: true,
            desc_addr: self.get_queue_descriptor_base_address(i),
            avail_addr: self.get_queue_available_base_address(i),
            used_addr: self.get_queue_used_base_address(i),
        }
    }

    fn get_queue_base_address(&self, index: u16) -> u64 {
        0x10000000 * index as u64
    }

    fn get_queue_descriptor_base_address(&self, index: u16) -> u64 {
        self.get_queue_base_address(index) + 0x1000
    }

    fn get_queue_available_base_address(&self, index: u16) -> u64 {
        self.get_queue_base_address(index) + 0x2000
    }

    fn get_queue_used_base_address(&self, index: u16) -> u64 {
        self.get_queue_base_address(index) + 0x3000
    }

    fn get_queue_descriptor_backing_memory_address(&self, index: u16) -> u64 {
        self.get_queue_base_address(index) + 0x4000
    }

    async fn setup_chipset_device(
        &self,
        dev: &mut VirtioMmioDevice,
        driver_features: VirtioDeviceFeatures,
    ) {
        dev.write_u32(112, VIRTIO_ACKNOWLEDGE);
        dev.write_u32(112, VIRTIO_DRIVER);
        dev.write_u32(36, 0);
        dev.write_u32(32, driver_features.bank(0));
        dev.write_u32(36, 1);
        dev.write_u32(32, driver_features.bank(1));
        write_status(dev, 112, &VIRTIO_FEATURES_OK.to_le_bytes()).await;
        for i in 0..self.num_queues {
            let queue_index = i;
            dev.write_u32(48, i as u32);
            dev.write_u32(56, self.queue_size as u32);
            let desc_addr = self.get_queue_descriptor_base_address(queue_index);
            dev.write_u32(128, desc_addr as u32);
            dev.write_u32(132, (desc_addr >> 32) as u32);
            let avail_addr = self.get_queue_available_base_address(queue_index);
            dev.write_u32(144, avail_addr as u32);
            dev.write_u32(148, (avail_addr >> 32) as u32);
            let used_addr = self.get_queue_used_base_address(queue_index);
            dev.write_u32(160, used_addr as u32);
            dev.write_u32(164, (used_addr >> 32) as u32);
            // enable the queue
            dev.write_u32(68, 1);
        }
        write_status(dev, 112, &VIRTIO_DRIVER_OK.to_le_bytes()).await;
        assert_eq!(dev.read_u32(0xfc), 0);
        assert_eq!(
            dev.read_u32(96) & 0x2,
            0,
            "DRIVER_OK must not signal a config-change interrupt"
        );
    }

    async fn setup_pci_device(
        &self,
        dev: &mut VirtioPciTestDevice,
        driver_features: VirtioDeviceFeatures,
    ) {
        let bar_address1: u64 = 0x10000000000;
        dev.pci_device
            .pci_cfg_write(
                0x14,
                ByteEnabledDwordWrite::with_all_bytes_enabled((bar_address1 >> 32) as u32),
            )
            .unwrap();
        dev.pci_device
            .pci_cfg_write(
                0x10,
                ByteEnabledDwordWrite::with_all_bytes_enabled(bar_address1 as u32),
            )
            .unwrap();

        let bar_address2: u64 = 0x20000000000;
        dev.pci_device
            .pci_cfg_write(
                0x1c,
                ByteEnabledDwordWrite::with_all_bytes_enabled((bar_address2 >> 32) as u32),
            )
            .unwrap();
        dev.pci_device
            .pci_cfg_write(
                0x18,
                ByteEnabledDwordWrite::with_all_bytes_enabled(bar_address2 as u32),
            )
            .unwrap();

        dev.pci_device
            .pci_cfg_write(
                0x4,
                ByteEnabledDwordWrite::new(
                    cfg_space::Command::new()
                        .with_mmio_enabled(true)
                        .into_bits() as u32,
                    PciConfigByteEnable::LOW_WORD,
                ),
            )
            .unwrap();

        let mut device_status = VIRTIO_ACKNOWLEDGE as u8;
        dev.pci_device
            .mmio_write(bar_address1 + 20, &device_status.to_le_bytes())
            .unwrap();
        device_status = VIRTIO_DRIVER as u8;
        dev.pci_device
            .mmio_write(bar_address1 + 20, &device_status.to_le_bytes())
            .unwrap();
        dev.write_u32(bar_address1 + 8, 0);
        dev.write_u32(bar_address1 + 12, driver_features.bank(0));
        dev.write_u32(bar_address1 + 8, 1);
        dev.write_u32(bar_address1 + 12, driver_features.bank(1));
        write_status(
            &mut dev.pci_device,
            bar_address1 + 20,
            &[VIRTIO_FEATURES_OK as u8],
        )
        .await;
        // setup config interrupt
        dev.pci_device
            .mmio_write(bar_address1 + 16, &0u16.to_le_bytes())
            .unwrap();
        dev.pci_device
            .mmio_write(bar_address2, &0_u64.to_le_bytes())
            .unwrap(); // vector
        dev.pci_device
            .mmio_write(bar_address2 + 8, &0_u32.to_le_bytes())
            .unwrap(); // data
        dev.pci_device
            .mmio_write(bar_address2 + 12, &0_u32.to_le_bytes())
            .unwrap();
        for i in 0..self.num_queues {
            let queue_index = i;
            dev.pci_device
                .mmio_write(bar_address1 + 22, &queue_index.to_le_bytes())
                .unwrap();
            dev.pci_device
                .mmio_write(bar_address1 + 24, &self.queue_size.to_le_bytes())
                .unwrap();
            // setup MSI information for the queue
            let msix_vector = queue_index + 1;
            let address = bar_address2 + 0x10 * msix_vector as u64;
            dev.pci_device
                .mmio_write(address, &(msix_vector as u64).to_le_bytes())
                .unwrap();
            let address = bar_address2 + 0x10 * msix_vector as u64 + 8;
            dev.pci_device
                .mmio_write(address, &0_u32.to_le_bytes())
                .unwrap();
            let address = bar_address2 + 0x10 * msix_vector as u64 + 12;
            dev.pci_device
                .mmio_write(address, &0_u32.to_le_bytes())
                .unwrap();
            dev.pci_device
                .mmio_write(bar_address1 + 26, &msix_vector.to_le_bytes())
                .unwrap();
            // setup queue addresses
            let desc_addr = self.get_queue_descriptor_base_address(queue_index);
            dev.write_u32(bar_address1 + 32, desc_addr as u32);
            dev.write_u32(bar_address1 + 36, (desc_addr >> 32) as u32);
            let avail_addr = self.get_queue_available_base_address(queue_index);
            dev.write_u32(bar_address1 + 40, avail_addr as u32);
            dev.write_u32(bar_address1 + 44, (avail_addr >> 32) as u32);
            let used_addr = self.get_queue_used_base_address(queue_index);
            dev.write_u32(bar_address1 + 48, used_addr as u32);
            dev.write_u32(bar_address1 + 52, (used_addr >> 32) as u32);
            // enable the queue
            let enabled: u16 = 1;
            dev.pci_device
                .mmio_write(bar_address1 + 28, &enabled.to_le_bytes())
                .unwrap();
        }
        // enable all device MSI interrupts
        dev.pci_device
            .pci_cfg_write(
                0x40,
                ByteEnabledDwordWrite::with_all_bytes_enabled(0x80000000),
            )
            .unwrap();
        write_status(
            &mut dev.pci_device,
            bar_address1 + 20,
            &[VIRTIO_DRIVER_OK as u8],
        )
        .await;
        let config_generation = (dev.pci_device.read_u32(20) >> 8) & 0xff;
        assert_eq!(config_generation, 0);
        assert_eq!(
            dev.pci_device.read_u32(60) & 0x2,
            0,
            "DRIVER_OK must not signal a config-change interrupt"
        );
    }

    fn get_queue_descriptor(&self, queue_index: u16, descriptor_index: u16) -> u64 {
        self.get_queue_descriptor_base_address(queue_index) + 0x10 * descriptor_index as u64
    }

    fn add_queue_memory(&self, queue_index: u16) {
        let is_packed_descriptors = matches!(self.info, VirtioQueueInfo::Packed(_));
        // descriptors
        for i in 0..self.queue_size {
            let base = self.get_queue_descriptor(queue_index, i);
            // physical address
            self.test_mem.modify_memory_map(
                base,
                &(self.get_queue_descriptor_backing_memory_address(queue_index)
                    + 0x1000 * i as u64)
                    .to_le_bytes(),
                is_packed_descriptors,
            );
            // length
            self.test_mem.modify_memory_map(
                base + 8,
                &0x1000u32.to_le_bytes(),
                is_packed_descriptors,
            );
            // split: flags, packed: buffer_id
            self.test_mem
                .modify_memory_map(base + 12, &0u16.to_le_bytes(), is_packed_descriptors);
            // split: next index, packed: flags
            self.test_mem
                .modify_memory_map(base + 14, &0u16.to_le_bytes(), is_packed_descriptors);
        }

        if is_packed_descriptors {
            let base = self.get_queue_descriptor(queue_index, self.queue_size);
            // Device and driver event fields
            self.test_mem
                .modify_memory_map(base, &0_u32.to_le_bytes(), true);
            self.test_mem
                .modify_memory_map(base + 4, &0_u32.to_le_bytes(), false);
            self.test_mem.modify_memory_map(
                self.get_queue_available_base_address(queue_index),
                &0_u32.to_le_bytes(),
                false,
            );
            self.test_mem.modify_memory_map(
                self.get_queue_used_base_address(queue_index),
                &0_u32.to_le_bytes(),
                true,
            );
            return;
        }

        // available queue (flags, index)
        let base = self.get_queue_available_base_address(queue_index);
        self.test_mem
            .modify_memory_map(base, &0u16.to_le_bytes(), false);
        self.test_mem
            .modify_memory_map(base + 2, &0u16.to_le_bytes(), false);
        // available queue ring buffer
        for i in 0..self.queue_size {
            let base = base + 4 + 2 * i as u64;
            self.test_mem
                .modify_memory_map(base, &0u16.to_le_bytes(), false);
        }
        // used event
        if self.use_ring_event_index {
            self.test_mem.modify_memory_map(
                base + 4 + 2 * self.queue_size as u64,
                &0u16.to_le_bytes(),
                false,
            );
        }

        // used queue (flags, index)
        let base = self.get_queue_used_base_address(queue_index);
        self.test_mem
            .modify_memory_map(base, &0u16.to_le_bytes(), true);
        self.test_mem
            .modify_memory_map(base + 2, &0u16.to_le_bytes(), true);
        for i in 0..self.queue_size {
            let base = base + 4 + 8 * i as u64;
            // index
            self.test_mem
                .modify_memory_map(base, &0u32.to_le_bytes(), true);
            // length
            self.test_mem
                .modify_memory_map(base + 4, &0u32.to_le_bytes(), true);
        }
        // available event
        if self.use_ring_event_index {
            self.test_mem.modify_memory_map(
                base + 4 + 8 * self.queue_size as u64,
                &0u16.to_le_bytes(),
                true,
            );
        }
    }

    fn reserve_split_descriptor(&mut self, queue_index: u16) -> u16 {
        if let Some((desc_index, desc)) = self.avail_descriptors[queue_index as usize]
            .iter_mut()
            .enumerate()
            .find(|(_, desc)| **desc)
        {
            *desc = false;
            return desc_index as u16;
        }
        panic!("No descriptors are available!");
    }

    fn reserve_packed_descriptors(&mut self, queue_index: u16, count: u16) -> u16 {
        let queue_size = self.queue_size;
        let starting_descriptor = if let VirtioQueueInfo::Packed(packed) = &self.info {
            packed.next_ready_index[queue_index as usize]
        } else {
            panic!("Not a packed queue");
        };
        let avail_descriptors = &mut self.avail_descriptors[queue_index as usize];
        for i in 0..count {
            let desc_index = (starting_descriptor + i) % queue_size;
            if !avail_descriptors[desc_index as usize] {
                panic!("Not enough available descriptors!");
            }
            avail_descriptors[desc_index as usize] = false;
        }
        // Reset default descriptor values.
        for i in 0..count {
            let desc_index = (starting_descriptor + i) % queue_size;
            let base = self.get_queue_descriptor(queue_index, desc_index);
            // physical address
            self.test_mem.modify_memory_map(
                base,
                &(self.get_queue_descriptor_backing_memory_address(queue_index)
                    + 0x1000 * desc_index as u64)
                    .to_le_bytes(),
                true,
            );
            // length
            self.test_mem
                .modify_memory_map(base + 8, &0x1000u32.to_le_bytes(), true);
            // buffer_id
            self.test_mem
                .modify_memory_map(base + 12, &0u16.to_le_bytes(), true);
            // flags
            self.test_mem
                .modify_memory_map(base + 14, &0u16.to_le_bytes(), true);
        }
        starting_descriptor
    }

    fn free_descriptor(&mut self, queue_index: u16, desc_index: u16) {
        assert!(desc_index < self.queue_size);
        let desc_addr = self.get_queue_descriptor(queue_index, desc_index);
        if matches!(self.info, VirtioQueueInfo::Split(_)) {
            let flags: DescriptorFlags = self.test_mem.memory_map_get_u16(desc_addr + 12).into();
            if flags.next() {
                let next = self.test_mem.memory_map_get_u16(desc_addr + 14);
                self.free_descriptor(queue_index, next);
            }
        } else {
            // Linked packed descriptors are handled in get_next_packed_completed()
        }
        let avail_descriptors = &mut self.avail_descriptors[queue_index as usize];
        assert_eq!(avail_descriptors[desc_index as usize], false);
        avail_descriptors[desc_index as usize] = true;
    }

    fn queue_available_desc(&mut self, queue_index: u16, desc_index: u16) {
        let avail_base_addr = self.get_queue_available_base_address(queue_index);
        let (last_avail_index, next_index) = if let VirtioQueueInfo::Split(split) = &mut self.info {
            let last_avail_index = split.last_avail_index[queue_index as usize];
            let next_index = last_avail_index % self.queue_size;
            let last_avail_index = last_avail_index.wrapping_add(1);
            split.last_avail_index[queue_index as usize] = last_avail_index;
            (last_avail_index, next_index)
        } else {
            panic!("Not a split queue");
        };
        self.test_mem.modify_memory_map(
            avail_base_addr + 4 + 2 * next_index as u64,
            &desc_index.to_le_bytes(),
            false,
        );
        self.test_mem.modify_memory_map(
            avail_base_addr + 2,
            &last_avail_index.to_le_bytes(),
            false,
        );
    }

    fn add_to_avail_queue(&mut self, queue_index: u16) {
        if matches!(self.info, VirtioQueueInfo::Packed(_)) {
            self.make_packed_descriptors_available(queue_index, vec![DescriptorFlags::new()], None);
        } else {
            let next_descriptor = self.reserve_split_descriptor(queue_index);
            // flags
            self.test_mem.modify_memory_map(
                self.get_queue_descriptor(queue_index, next_descriptor) + 12,
                &0u16.to_le_bytes(),
                false,
            );
            self.queue_available_desc(queue_index, next_descriptor);
        }
    }

    fn make_packed_descriptors_available(
        &mut self,
        queue_index: u16,
        flags: Vec<DescriptorFlags>,
        indirect_count: Option<u32>,
    ) {
        let count = flags.len() as u16;
        let first_descriptor = self.reserve_packed_descriptors(queue_index, count);
        let wrapped_bit = if let VirtioQueueInfo::Packed(packed) = &self.info {
            packed.ready_wrapped_bit[queue_index as usize]
        } else {
            unreachable!("Not a packed queue");
        };
        let buffer_id = queue_index << 8 | first_descriptor;
        // The first descriptor needs to be the last marked available, as once
        // it is valid, all the descriptors can be examined at any time.
        for desc_index in (0..count).rev() {
            let descriptor_index = (first_descriptor + desc_index) % self.queue_size;
            let wrapped_bit = if descriptor_index >= first_descriptor {
                wrapped_bit
            } else {
                !wrapped_bit
            };
            let desc_addr = self.get_queue_descriptor(queue_index, descriptor_index);
            let flags = flags[desc_index as usize]
                .with_available(wrapped_bit)
                .with_used(!wrapped_bit)
                .with_next(desc_index < count - 1);
            self.test_mem
                .modify_memory_map(desc_addr + 14, &flags.into_bits().to_le_bytes(), true);
            if desc_index == count - 1 {
                // The buffer ID is assigned to the last descriptor.
                self.test_mem
                    .modify_memory_map(desc_addr + 12, &buffer_id.to_le_bytes(), true);
                // Indirect packed descriptors consume all of the indirect
                // buffer, so set the size accordingly.
                if let Some(indirect_count) = indirect_count {
                    let length = indirect_count * 0x10;
                    self.test_mem
                        .modify_memory_map(desc_addr + 8, &length.to_le_bytes(), true);
                }
            }
        }
        if let VirtioQueueInfo::Packed(packed) = &mut self.info {
            packed.buffer_and_count[queue_index as usize].insert(buffer_id, count);
            let next_ready_index = (first_descriptor + count) % self.queue_size;
            if next_ready_index < packed.next_ready_index[queue_index as usize] {
                packed.ready_wrapped_bit[queue_index as usize] =
                    !packed.ready_wrapped_bit[queue_index as usize];
            }
            packed.next_ready_index[queue_index as usize] = next_ready_index;
        } else {
            unreachable!("Not a packed queue");
        };
    }

    fn add_indirect_to_avail_queue(&mut self, queue_index: u16) {
        // create another (indirect) descriptor in the buffer
        let buffer_addr = self.get_queue_descriptor_backing_memory_address(queue_index);
        // physical address
        self.test_mem
            .modify_memory_map(buffer_addr, &0xffffffff00000000u64.to_le_bytes(), false);
        // length
        self.test_mem
            .modify_memory_map(buffer_addr + 8, &0x1000u32.to_le_bytes(), false);
        // split: flags, packed: buffer_id (ignored for indirect descriptors)
        self.test_mem
            .modify_memory_map(buffer_addr + 12, &0u16.to_le_bytes(), false);
        // split: next, packed: flags (wait bit ignored)
        self.test_mem
            .modify_memory_map(buffer_addr + 14, &0u16.to_le_bytes(), false);
        if matches!(self.info, VirtioQueueInfo::Packed(_)) {
            self.make_packed_descriptors_available(
                queue_index,
                vec![DescriptorFlags::new().with_indirect(true)],
                Some(1),
            );
        } else {
            let next_descriptor = self.reserve_split_descriptor(queue_index);
            // flags on primary descriptor
            self.test_mem.modify_memory_map(
                self.get_queue_descriptor(queue_index, next_descriptor) + 12,
                &u16::from(DescriptorFlags::new().with_indirect(true)).to_le_bytes(),
                false,
            );
            self.queue_available_desc(queue_index, next_descriptor);
        }
    }

    fn add_linked_to_avail_queue(&mut self, queue_index: u16, desc_count: u16) {
        if matches!(self.info, VirtioQueueInfo::Packed(_)) {
            let flags = vec![DescriptorFlags::new(); desc_count as usize];
            return self.make_packed_descriptors_available(queue_index, flags, None);
        }

        let mut descriptors = Vec::with_capacity(desc_count as usize);
        for _ in 0..desc_count {
            descriptors.push(self.reserve_split_descriptor(queue_index));
        }

        for i in 0..descriptors.len() {
            let base = self.get_queue_descriptor(queue_index, descriptors[i]);
            let flags = if i < descriptors.len() - 1 {
                u16::from(DescriptorFlags::new().with_next(true))
            } else {
                0
            };
            self.test_mem
                .modify_memory_map(base + 12, &flags.to_le_bytes(), false);
            let next = if i < descriptors.len() - 1 {
                descriptors[i + 1]
            } else {
                0
            };
            self.test_mem
                .modify_memory_map(base + 14, &next.to_le_bytes(), false);
        }
        self.queue_available_desc(queue_index, descriptors[0]);
    }

    fn add_indirect_linked_to_avail_queue(&mut self, queue_index: u16, desc_count: u16) {
        // create indirect descriptors in the buffer
        let buffer_addr = self.get_queue_descriptor_backing_memory_address(queue_index);
        for i in 0..desc_count {
            let base = buffer_addr + 0x10 * i as u64;
            let indirect_buffer_addr = 0xffffffff00000000u64 + 0x1000 * i as u64;
            // physical address
            self.test_mem
                .modify_memory_map(base, &indirect_buffer_addr.to_le_bytes(), false);
            // length
            self.test_mem
                .modify_memory_map(base + 8, &0x1000u32.to_le_bytes(), false);
            // The next field is ignored for packed indirect descriptors. It
            // will consume all descriptors in the buffer, so is dependent on
            // the size of the buffer.
            let flags = if matches!(self.info, VirtioQueueInfo::Split(_)) && i < desc_count - 1 {
                DescriptorFlags::new().with_next(true).into_bits()
            } else {
                0
            };
            if matches!(self.info, VirtioQueueInfo::Packed(_)) {
                // Buffer id (ignored for indirect descriptors); nonzero so a misread fails.
                self.test_mem
                    .modify_memory_map(base + 12, &(0xD1E0 + i).to_le_bytes(), false);
                // flags
                self.test_mem
                    .modify_memory_map(base + 14, &flags.to_le_bytes(), false);
            } else {
                // flags
                self.test_mem
                    .modify_memory_map(base + 12, &flags.to_le_bytes(), false);
                // next index
                let next = if i < desc_count - 1 { i + 1 } else { 0 };
                self.test_mem
                    .modify_memory_map(base + 14, &next.to_le_bytes(), false);
            }
        }

        if matches!(self.info, VirtioQueueInfo::Packed(_)) {
            self.make_packed_descriptors_available(
                queue_index,
                vec![DescriptorFlags::new().with_indirect(true)],
                Some(desc_count as u32),
            );
        } else {
            let next_descriptor = self.reserve_split_descriptor(queue_index);
            // flags on primary descriptor
            self.test_mem.modify_memory_map(
                self.get_queue_descriptor(queue_index, next_descriptor) + 12,
                &DescriptorFlags::new()
                    .with_indirect(true)
                    .into_bits()
                    .to_le_bytes(),
                false,
            );
            self.queue_available_desc(queue_index, next_descriptor);
        }
    }

    fn get_next_completed(&mut self, queue_index: u16) -> Option<(u16, u32)> {
        if matches!(self.info, VirtioQueueInfo::Split(_)) {
            self.get_next_split_completed(queue_index)
        } else {
            self.get_next_packed_completed(queue_index)
        }
    }

    fn get_next_split_completed(&mut self, queue_index: u16) -> Option<(u16, u32)> {
        let avail_base_addr = self.get_queue_available_base_address(queue_index);
        let used_base_addr = self.get_queue_used_base_address(queue_index);
        let cur_used_index = self.test_mem.memory_map_get_u16(used_base_addr + 2);
        let next_index = if let VirtioQueueInfo::Split(split) = &mut self.info {
            let last_used_index = split.last_used_index[queue_index as usize];
            if last_used_index == cur_used_index {
                return None;
            }
            split.last_used_index[queue_index as usize] = last_used_index.wrapping_add(1);
            last_used_index % self.queue_size
        } else {
            panic!("Not a split queue");
        };

        if self.auto_arm_event && self.use_ring_event_index {
            self.test_mem.modify_memory_map(
                avail_base_addr + 4 + 2 * self.queue_size as u64,
                &cur_used_index.to_le_bytes(),
                false,
            );
        }

        let desc_index = self
            .test_mem
            .memory_map_get_u32(used_base_addr + 4 + 8 * next_index as u64);
        let desc_index = desc_index as u16;
        let bytes_written = self
            .test_mem
            .memory_map_get_u32(used_base_addr + 8 + 8 * next_index as u64);
        self.free_descriptor(queue_index, desc_index);
        Some((desc_index, bytes_written))
    }

    fn get_next_packed_completed(&mut self, queue_index: u16) -> Option<(u16, u32)> {
        let queue_size = self.queue_size;
        let (descriptor_index, wrapped_bit) =
            if let VirtioQueueInfo::Packed(packed) = &mut self.info {
                (
                    packed.next_completed_index[queue_index as usize],
                    packed.completed_wrapped_bit[queue_index as usize],
                )
            } else {
                panic!("Not a packed queue");
            };
        let desc_addr = self.get_queue_descriptor(queue_index, descriptor_index);
        let flags: DescriptorFlags = self.test_mem.memory_map_get_u16(desc_addr + 14).into();
        if flags.available() != wrapped_bit || flags.used() != wrapped_bit {
            return None;
        }

        let bytes_written = self.test_mem.memory_map_get_u32(desc_addr + 8);
        let buffer_id = self.test_mem.memory_map_get_u16(desc_addr + 12);
        let count = if let VirtioQueueInfo::Packed(packed) = &mut self.info {
            let err_msg = format!("Buffer ID {} not found in queue {}", buffer_id, queue_index);
            let count = packed
                .buffer_and_count
                .get_mut(queue_index as usize)
                .expect("Invalid queue index")
                .remove(&buffer_id)
                .expect(err_msg.as_str());
            let next_completed_index = (descriptor_index + count) % queue_size;
            if next_completed_index < packed.next_completed_index[queue_index as usize] {
                packed.completed_wrapped_bit[queue_index as usize] =
                    !packed.completed_wrapped_bit[queue_index as usize];
            }
            packed.next_completed_index[queue_index as usize] = next_completed_index;
            count
        } else {
            unreachable!("Not a packed queue");
        };

        for desc_index in 0..count {
            let descriptor_index = (descriptor_index + desc_index) % queue_size;
            self.free_descriptor(queue_index, descriptor_index);
        }
        Some((descriptor_index, bytes_written))
    }

    fn enable_interrupt(&mut self, queue_index: u16, desc_index: Option<u16>) {
        assert!(desc_index.is_none() || self.use_ring_event_index);
        let base = self.get_queue_available_base_address(queue_index);
        if let VirtioQueueInfo::Packed(packed) = &mut self.info {
            if let Some(desc_index) = desc_index {
                let wrapped_bit = if packed.next_ready_index[queue_index as usize] > desc_index {
                    if packed.ready_wrapped_bit[queue_index as usize] {
                        0
                    } else {
                        1
                    }
                } else {
                    if packed.ready_wrapped_bit[queue_index as usize] {
                        1
                    } else {
                        0
                    }
                };
                let packed_event = desc_index as u32 | (wrapped_bit << 15) | (2_u32 << 16);
                self.test_mem
                    .modify_memory_map(base, &packed_event.to_le_bytes(), false);
                self.auto_arm_event = false;
            } else {
                self.test_mem
                    .modify_memory_map(base, &0_u32.to_le_bytes(), false);
                self.auto_arm_event = true;
            }
        } else {
            if let Some(desc_index) = desc_index {
                self.test_mem.modify_memory_map(
                    base + 4 + 2 * self.queue_size as u64,
                    &desc_index.to_le_bytes(),
                    false,
                );
                self.auto_arm_event = false;
            } else {
                if self.use_ring_event_index {
                    let next_index = if let VirtioQueueInfo::Split(split) = &self.info {
                        split.last_used_index[queue_index as usize]
                    } else {
                        panic!("Not a split queue");
                    };
                    self.test_mem.modify_memory_map(
                        base + 4 + 2 * self.queue_size as u64,
                        &next_index.to_le_bytes(),
                        false,
                    );
                } else {
                    self.test_mem
                        .modify_memory_map(base, &0_u16.to_le_bytes(), false);
                }
                self.auto_arm_event = true;
            }
        }
    }

    fn disable_interrupt(&mut self, queue_index: u16) {
        let base = self.get_queue_available_base_address(queue_index);
        if matches!(self.info, VirtioQueueInfo::Packed(_)) {
            self.test_mem
                .modify_memory_map(base, &(1_u32 << 16).to_le_bytes(), false);
        } else {
            if self.use_ring_event_index {
                // Can't really disable, but can set the next event to be far away.
                let last_index = if let VirtioQueueInfo::Split(split) = &self.info {
                    split.last_used_index[queue_index as usize] - 1
                } else {
                    panic!("Not a split queue");
                };
                self.test_mem.modify_memory_map(
                    base + 4 + 2 * self.queue_size as u64,
                    &last_index.to_le_bytes(),
                    false,
                );
            } else {
                self.test_mem
                    .modify_memory_map(base, &1_u16.to_le_bytes(), false);
            }
        }
        self.auto_arm_event = false;
    }
}

struct TestQueueWorker {
    callback: VirtioTestWorkCallback,
}

struct TestQueueState {
    queue: VirtioQueue,
}

impl AsyncRun<TestQueueState> for TestQueueWorker {
    async fn run(
        &mut self,
        stop: &mut StopTask<'_>,
        state: &mut TestQueueState,
    ) -> Result<(), Cancelled> {
        loop {
            let work = stop.until_stopped(state.queue.next()).await?;
            let Some(work) = work else { break };
            match work {
                Ok(work) => (self.callback)(&mut state.queue, work),
                Err(err) => panic!("queue error: {}", err),
            }
        }
        Ok(())
    }
}
struct VirtioPciTestDevice {
    pci_device: VirtioPciDevice,
    test_intc: Arc<TestPciInterruptController>,
    config: Arc<TestConfig>,
    msi_conn: MsiConnection,
}

type TestDeviceQueueWorkFn =
    Arc<dyn Fn(u16, &mut VirtioQueue, VirtioQueueCallbackWork) + Send + Sync>;

/// A minimal VirtioDevice whose start_queue() always returns an error.
/// Used to test that transports correctly handle enable failures.
#[derive(InspectMut)]
#[inspect(skip)]
struct FailingTestDevice {
    traits: DeviceTraits,
}

impl VirtioDevice for FailingTestDevice {
    fn traits(&self) -> DeviceTraits {
        self.traits.clone()
    }

    async fn write_registers_u32(&mut self, _offset: u16, _val: u32) {}

    async fn start_queue(
        &mut self,
        _idx: u16,
        _resources: QueueResources,
        _features: &VirtioDeviceFeatures,
        _initial_state: Option<QueueState>,
    ) -> anyhow::Result<()> {
        anyhow::bail!("intentional enable failure for testing")
    }

    async fn stop_queue(&mut self, _idx: u16) -> Option<QueueState> {
        None
    }
}

struct TestConfig {
    snapshot: Mutex<(u64, u64)>, // (value, revision)
    control: VirtioDeviceControl,
}

impl TestConfig {
    fn publish(&self, value: u64) {
        let mut snapshot = self.snapshot.lock();
        if snapshot.0 != value {
            *snapshot = (value, snapshot.1 + 1);
        }
    }
}

#[derive(InspectMut)]
#[inspect(skip)]
struct TestDevice {
    traits: DeviceTraits,
    queue_work: Option<TestDeviceQueueWorkFn>,
    driver: vmcore::vm_task::VmTaskDriver,
    workers: Vec<TaskControl<TestDeviceTask, TestDeviceQueue>>,
    config: Arc<TestConfig>,
    config_read_pause: Option<mesh::Sender<mesh::rpc::Rpc<(), ()>>>,
    fixed_config: bool,
    next_reset_fault: Option<ResetFault>,
}

#[derive(Clone, Copy)]
enum ResetFault {
    RequestReset,
    QueueShutdown,
}

impl TestDevice {
    fn new(
        driver_source: &VmTaskDriverSource,
        control: VirtioDeviceControl,
        traits: DeviceTraits,
        queue_work: Option<TestDeviceQueueWorkFn>,
    ) -> Self {
        Self {
            traits,
            queue_work,
            driver: driver_source.simple(),
            workers: Vec::new(),
            config: Arc::new(TestConfig {
                snapshot: Mutex::new((u64::from_le_bytes([0, 1, 2, 3, 4, 5, 6, 7]), 0)),
                control,
            }),
            config_read_pause: None,
            fixed_config: false,
            next_reset_fault: None,
        }
    }
}

impl VirtioDevice for TestDevice {
    fn config_revision(&self) -> crate::ConfigRevision {
        if self.fixed_config {
            crate::ConfigRevision::FIXED
        } else {
            crate::ConfigRevision::new(self.config.snapshot.lock().1)
        }
    }

    fn traits(&self) -> DeviceTraits {
        self.traits.clone()
    }

    async fn read_config(&mut self, offset: u16, dst: &mut [u8]) -> crate::ConfigRevision {
        assert!(
            !dst.is_empty(),
            "revision sampling must not invoke read_config"
        );
        let (value, revision) = *self.config.snapshot.lock();
        let bytes = value.to_le_bytes();
        for (i, dst) in dst.iter_mut().enumerate() {
            let pos = usize::from(offset) + i;
            *dst = bytes.get(pos).copied().unwrap_or(pos as u8);
        }
        if let Some(pause) = self.config_read_pause.take() {
            use mesh::rpc::RpcSend;
            pause.call(|rpc| rpc, ()).await.unwrap();
        }
        if self.fixed_config {
            crate::ConfigRevision::FIXED
        } else {
            crate::ConfigRevision::new(revision)
        }
    }

    async fn write_registers_u32(&mut self, offset: u16, val: u32) {
        let mut snapshot = self.config.snapshot.lock();
        let mut bytes = snapshot.0.to_le_bytes();
        let start = usize::from(offset);
        if let Some(word) = bytes.get_mut(start..start + 4) {
            word.copy_from_slice(&val.to_le_bytes());
            let value = u64::from_le_bytes(bytes);
            if value != snapshot.0 {
                *snapshot = (value, snapshot.1 + 1);
            }
        }
    }

    async fn start_queue(
        &mut self,
        idx: u16,
        resources: QueueResources,
        features: &VirtioDeviceFeatures,
        initial_state: Option<QueueState>,
    ) -> anyhow::Result<()> {
        let mut tc = TaskControl::new(TestDeviceTask {
            index: idx,
            queue_work: self.queue_work.clone(),
        });

        let queue_event = PolledWait::new(&self.driver, resources.event).unwrap();
        let queue = VirtioQueue::new(
            *features,
            resources.params,
            resources.guest_memory,
            resources.notify,
            queue_event,
            initial_state,
        )
        .expect("failed to create virtio queue");

        tc.insert(
            self.driver.clone(),
            "virtio-test-queue",
            TestDeviceQueue { queue },
        );
        tc.start();

        let idx = idx as usize;
        if idx >= self.workers.len() {
            self.workers.resize_with(idx + 1, || {
                TaskControl::new(TestDeviceTask {
                    index: 0,
                    queue_work: None,
                })
            });
        }
        self.workers[idx] = tc;
        Ok(())
    }

    async fn stop_queue(&mut self, idx: u16) -> Option<QueueState> {
        if matches!(self.next_reset_fault, Some(ResetFault::QueueShutdown)) {
            self.next_reset_fault = None;
            self.config.control.request_reset();
            return None;
        }
        let idx = idx as usize;
        if idx >= self.workers.len() || !self.workers[idx].has_state() {
            return None;
        }
        self.workers[idx].stop().await;
        let state = self.workers[idx].remove().queue.queue_state();
        Some(state)
    }

    async fn reset(&mut self) {
        self.workers.clear();
        match self.next_reset_fault.take() {
            Some(ResetFault::RequestReset) => self.config.control.request_reset(),
            Some(ResetFault::QueueShutdown) => panic!("queue shutdown was skipped"),
            None => (),
        }
    }

    async fn pause(&mut self) -> Option<Vec<Option<QueueState>>> {
        let mut states = vec![None; self.traits.max_queues as usize];
        for (idx, worker) in self.workers.iter_mut().enumerate() {
            worker.stop().await;
            states[idx] = worker.state_mut().map(|state| state.queue.queue_state());
        }
        Some(states)
    }

    async fn resume(&mut self) {
        for worker in &mut self.workers {
            worker.start();
        }
    }

    fn supports_save_restore(&self) -> bool {
        true
    }
}

struct TestDeviceTask {
    index: u16,
    queue_work: Option<TestDeviceQueueWorkFn>,
}

struct TestDeviceQueue {
    queue: VirtioQueue,
}

impl AsyncRun<TestDeviceQueue> for TestDeviceTask {
    async fn run(
        &mut self,
        stop: &mut StopTask<'_>,
        state: &mut TestDeviceQueue,
    ) -> Result<(), Cancelled> {
        loop {
            let work = stop.until_stopped(state.queue.next()).await?;
            let Some(work) = work else { break };
            match work {
                Ok(work) => {
                    if let Some(ref func) = self.queue_work {
                        (func)(self.index, &mut state.queue, work);
                    }
                }
                Err(err) => {
                    panic!(
                        "Invalid virtio queue state index {} error {}",
                        self.index, err
                    );
                }
            }
        }
        Ok(())
    }
}

#[async_test]
async fn pci_pmem_requires_mapper_before_backend_resolution(driver: DefaultDriver) {
    use crate::resolver::ResolveVirtioPciError;
    use crate::resolver::VirtioPciResolver;
    use pci_core::bus_range::AssignedBusRange;
    use pci_core::dma::DmaTarget;
    use pci_resources::ResolvePciDeviceHandleParams;
    use virtio_resources::VirtioPciDeviceHandle;
    use virtio_resources::pmem::VirtioPmemHandle;
    use vm_resource::AsyncResolveResource;
    use vm_resource::IntoResource;
    use vm_resource::ResourceResolver;

    let dma_target = DmaTarget::new(
        AssignedBusRange::new(),
        0,
        GuestMemory::empty(),
        &MsiConnection::new(),
    );
    let driver_source = VmTaskDriverSource::new(SingleDriverBackend::new(driver));
    let file = std::fs::File::open(std::env::current_exe().unwrap()).unwrap();
    let result = VirtioPciResolver
        .resolve(
            &ResourceResolver::new(),
            VirtioPciDeviceHandle(
                VirtioPmemHandle {
                    file,
                    read_only: true,
                }
                .into_resource(),
            ),
            ResolvePciDeviceHandleParams {
                dma_target: &dma_target,
                register_mmio: &mut ExternallyManagedMmioIntercepts,
                driver_source: &driver_source,
                doorbell_registration: None,
                shared_mem_mapper: None,
            },
        )
        .await;
    assert!(matches!(
        result,
        Err(ResolveVirtioPciError::PmemRequiresMapper)
    ));
}

#[async_test]
async fn pci_shared_memory_without_mapper_returns_error(driver: DefaultDriver) {
    let driver_source = VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone()));
    let msi = MsiConnection::new();
    let mut traits = DeviceTraits::default();
    traits.shared_memory.size = 0x1000;
    let control = VirtioDeviceControl::new();
    let result = VirtioPciDevice::new(
        Box::new(TestDevice::new(
            &driver_source,
            control.clone(),
            traits,
            None,
        )),
        control,
        &driver,
        GuestMemory::empty(),
        PciInterruptModel::Msix(&msi.target()),
        None,
        &mut ExternallyManagedMmioIntercepts,
        None,
    );
    assert!(matches!(result, Err(error) if error.kind() == io::ErrorKind::Unsupported));
}

impl VirtioPciTestDevice {
    fn new(
        driver: &DefaultDriver,
        num_queues: u16,
        test_mem: &Arc<VirtioTestMemoryAccess>,
        queue_work: Option<TestDeviceQueueWorkFn>,
    ) -> Self {
        Self::new_with_register_length(driver, num_queues, test_mem, queue_work, 12)
    }

    fn new_with_register_length(
        driver: &DefaultDriver,
        num_queues: u16,
        test_mem: &Arc<VirtioTestMemoryAccess>,
        queue_work: Option<TestDeviceQueueWorkFn>,
        device_register_length: u32,
    ) -> Self {
        let doorbell_registration: Arc<dyn DoorbellRegistration> = test_mem.clone();
        let mem = GuestMemory::new("test", test_mem.clone());
        let msi_conn = MsiConnection::new();
        let driver_source = VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone()));

        let control = VirtioDeviceControl::new();
        let backend = TestDevice::new(
            &driver_source,
            control.clone(),
            DeviceTraits {
                device_id: VirtioDeviceType::CONSOLE,
                device_features: VirtioDeviceFeatures::new()
                    .with_bank(0, 2 | VIRTIO_F_RING_INDIRECT_DESC | VIRTIO_F_RING_EVENT_IDX)
                    .with_bank(1, VIRTIO_F_RING_PACKED),
                max_queues: num_queues,
                device_register_length,
                ..Default::default()
            },
            queue_work,
        );
        let config = backend.config.clone();
        let mut dev = VirtioPciDevice::new(
            Box::new(backend),
            control,
            driver,
            mem.clone(),
            PciInterruptModel::Msix(&msi_conn.target()),
            Some(doorbell_registration),
            &mut ExternallyManagedMmioIntercepts,
            None,
        )
        .unwrap();

        let test_intc = Arc::new(TestPciInterruptController::new());
        msi_conn.connect(test_intc.signal_msi());
        ChangeDeviceState::start(&mut dev);

        Self {
            pci_device: dev,
            test_intc,
            config,
            msi_conn,
        }
    }

    fn read_u32(&mut self, address: u64) -> u32 {
        let mut value = [0; 4];
        self.pci_device.mmio_read(address, &mut value).unwrap();
        u32::from_ne_bytes(value)
    }

    fn write_u32(&mut self, address: u64, value: u32) {
        self.pci_device
            .mmio_write(address, &value.to_ne_bytes())
            .unwrap();
    }
}

async fn read_config_bytes<const N: usize>(
    device: &mut impl MmioIntercept,
    address: u64,
) -> [u8; N] {
    let mut bytes = [0; N];
    match device.mmio_read(address, &mut bytes) {
        IoResult::Defer(token) => token.read_future(&mut bytes).await.unwrap(),
        result => result.unwrap(),
    }
    bytes
}

async fn read_config_u32(device: &mut impl MmioIntercept, address: u64) -> u32 {
    u32::from_le_bytes(read_config_bytes(device, address).await)
}

fn mmio_config_test_device(
    driver: &DefaultDriver,
    configure: impl FnOnce(&mut TestDevice),
) -> (VirtioMmioDevice, VirtioDeviceControl) {
    let driver_source = VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone()));
    let control = VirtioDeviceControl::new();
    let mut backend = TestDevice::new(
        &driver_source,
        control.clone(),
        DeviceTraits {
            device_id: VirtioDeviceType::CONSOLE,
            max_queues: 0,
            device_register_length: 8,
            ..Default::default()
        },
        None,
    );
    configure(&mut backend);
    let mut device = VirtioMmioDevice::new(
        Box::new(backend),
        control.clone(),
        driver,
        GuestMemory::empty(),
        LineInterrupt::detached(),
        None,
        0,
        0x1000,
    )
    .unwrap();
    device.start();
    (device, control)
}

#[async_test]
#[should_panic(expected = "virtio device already running")]
async fn double_start_panics(driver: DefaultDriver) {
    let (mut device, _) = mmio_config_test_device(&driver, |_| {});
    device.start();
}

#[async_test]
async fn request_during_reset_survives_status_completion(driver: DefaultDriver) {
    for (fault, already_sticky) in [
        (ResetFault::RequestReset, false),
        (ResetFault::RequestReset, true),
        (ResetFault::QueueShutdown, true),
    ] {
        let (mut device, control) = mmio_config_test_device(&driver, |d| {
            d.traits.max_queues = 1;
            d.next_reset_fault = Some(fault);
        });
        let ready = VIRTIO_ACKNOWLEDGE | VIRTIO_DRIVER | VIRTIO_FEATURES_OK | VIRTIO_DRIVER_OK;
        write_status(&mut device, 112, &ready.to_le_bytes()).await;
        assert_eq!(device.read_u32(112), ready);
        if already_sticky {
            control.request_reset();
            yield_and_poll_device(&mut device).await;
            assert_eq!(device.read_u32(112), ready | VIRTIO_DEVICE_NEEDS_RESET);
            assert_eq!(device.read_u32(96), 2);
            device.write_u32(100, 2);
        }

        write_status(&mut device, 112, &0u32.to_le_bytes()).await;
        assert_eq!(device.read_u32(112), VIRTIO_DEVICE_NEEDS_RESET);
        yield_and_poll_device(&mut device).await;
        assert_eq!(device.read_u32(96), 0);

        write_status(&mut device, 112, &0u32.to_le_bytes()).await;
        assert_eq!(device.read_u32(112), 0);
        assert_eq!(device.read_u32(96), 0);
    }
}

#[async_test]
async fn config_read_spanning_restore_invalidates_versioned_config(driver: DefaultDriver) {
    use vmcore::save_restore::AsyncSaveRestore;

    let old = 0x0000_0001_ffff_ffffu64;
    let changed = 0x0000_0002_0000_0000u64;
    for (backing, fixed) in [(old, false), (changed, false), (old, true)] {
        let (mut source, _) = mmio_config_test_device(&driver, |d| {
            d.config.snapshot.lock().0 = old;
            d.fixed_config = fixed;
        });
        let ready = VIRTIO_ACKNOWLEDGE | VIRTIO_DRIVER | VIRTIO_FEATURES_OK | VIRTIO_DRIVER_OK;
        write_status(&mut source, 112, &ready.to_le_bytes()).await;
        let generation = source.read_u32(0xfc);
        assert_eq!(read_config_u32(&mut source, 0x100).await, u32::MAX);
        source.stop().await;
        let saved = source.save().await.unwrap();

        let (mut destination, _) = mmio_config_test_device(&driver, |d| {
            // Independent devices can have equal revisions but different bytes.
            d.config.snapshot.lock().0 = backing;
            d.fixed_config = fixed;
        });
        destination.stop().await;
        destination.restore(saved).await.unwrap();
        destination.start();
        assert_eq!(destination.read_u32(0xfc), generation);
        yield_and_poll_device(&mut destination).await;
        assert_eq!(destination.read_u32(0xfc), generation);
        assert_eq!(destination.read_u32(96), 0);

        // The guest resumes between the low and high halves of a config read.
        assert_eq!(
            read_config_u32(&mut destination, 0x104).await,
            (backing >> 32) as u32
        );
        let after = generation + u32::from(!fixed);
        assert_eq!(destination.read_u32(0xfc), after);
        assert_eq!(
            read_config_u32(&mut destination, 0x100).await,
            backing as u32
        );
        assert_eq!(destination.read_u32(0xfc), after);
        yield_and_poll_device(&mut destination).await;
        assert_eq!(destination.read_u32(96), 0);
        destination.stop().await;
    }
}

#[derive(InspectMut)]
#[inspect(skip)]
struct NegotiatingDevice {
    max_queues: u16,
    reject: bool,
    accepted: u32,
    started: Arc<AtomicUsize>,
}

impl VirtioDevice for NegotiatingDevice {
    fn traits(&self) -> DeviceTraits {
        DeviceTraits {
            device_id: VirtioDeviceType::CONSOLE,
            device_features: VirtioDeviceFeatures::new().with_bank(0, 2),
            max_queues: self.max_queues,
            device_register_length: 4,
            ..Default::default()
        }
    }

    async fn accept_features(&mut self, features: VirtioDeviceFeatures) -> anyhow::Result<()> {
        anyhow::ensure!(!self.reject, "rejected test features");
        self.accepted = features.bank(0);
        Ok(())
    }

    fn config_revision(&self) -> crate::ConfigRevision {
        crate::ConfigRevision::new(self.accepted.into())
    }

    async fn read_config(&mut self, offset: u16, dst: &mut [u8]) -> crate::ConfigRevision {
        crate::read_config_bytes(&self.accepted.to_le_bytes(), offset, dst);
        VirtioDevice::config_revision(self)
    }

    async fn write_registers_u32(&mut self, _: u16, _: u32) {}

    async fn start_queue(
        &mut self,
        _: u16,
        _: QueueResources,
        features: &VirtioDeviceFeatures,
        _: Option<QueueState>,
    ) -> anyhow::Result<()> {
        assert_eq!(self.accepted, features.bank(0));
        self.started.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    async fn stop_queue(&mut self, _: u16) -> Option<QueueState> {
        None
    }

    async fn reset(&mut self) {
        self.accepted = 0;
    }

    fn supports_save_restore(&self) -> bool {
        true
    }
}

fn negotiating_device(
    driver: &DefaultDriver,
    max_queues: u16,
    reject: bool,
) -> (VirtioMmioDevice, Arc<AtomicUsize>) {
    let started = Arc::new(AtomicUsize::new(0));
    let mut dev = VirtioMmioDevice::new(
        Box::new(NegotiatingDevice {
            max_queues,
            reject,
            accepted: 0,
            started: started.clone(),
        }),
        VirtioDeviceControl::new(),
        driver,
        GuestMemory::empty(),
        LineInterrupt::detached(),
        None,
        0,
        0x1000,
    )
    .unwrap();
    dev.start();
    (dev, started)
}

#[async_test]
async fn combined_status_starts_queues_only_after_feature_acceptance(driver: DefaultDriver) {
    for reject in [true, false] {
        let (mut dev, started) = negotiating_device(&driver, 1, reject);
        dev.write_u32(32, 2);
        dev.write_u32(68, 1);
        let ready = VIRTIO_FEATURES_OK | VIRTIO_DRIVER_OK;
        write_status(&mut dev, 112, &(VIRTIO_DRIVER | ready).to_le_bytes()).await;
        assert_eq!(
            dev.read_u32(112),
            VIRTIO_DRIVER | if reject { 0 } else { ready }
        );
        assert_eq!(started.load(Ordering::Relaxed), usize::from(!reject));
        assert_eq!(
            read_config_u32(&mut dev, 0x100).await,
            if reject { 0 } else { 2 }
        );
    }
}

#[async_test]
async fn config_reads_ordered_with_negotiation_and_reset_without_queues(driver: DefaultDriver) {
    let (mut dev, _) = negotiating_device(&driver, 0, false);
    dev.write_u32(32, 2);
    for (status, before, after) in [(VIRTIO_FEATURES_OK, 0, 2), (0, 2, 0)] {
        let mut old = [0; 4];
        let mut new = [0; 4];
        let IoResult::Defer(old_read) = dev.mmio_read(0x100, &mut old) else {
            panic!("expected deferred config read")
        };
        let write = dev.mmio_write(112, &status.to_le_bytes());
        let IoResult::Defer(new_read) = dev.mmio_read(0x100, &mut new) else {
            panic!("expected deferred config read")
        };
        complete_status_write(&mut dev, write).await;
        old_read.read_future(&mut old).await.unwrap();
        new_read.read_future(&mut new).await.unwrap();
        assert_eq!(u32::from_le_bytes(old), before);
        assert_eq!(u32::from_le_bytes(new), after);
        assert_eq!(dev.read_u32(112), status);
    }
}

#[async_test]
async fn restore_replays_only_accepted_features_before_config_reads(driver: DefaultDriver) {
    use vmcore::save_restore::AsyncSaveRestore;

    for accepted in [false, true] {
        let (mut source, _) = negotiating_device(&driver, 0, false);
        source.write_u32(32, 2);
        if accepted {
            write_status(&mut source, 112, &VIRTIO_FEATURES_OK.to_le_bytes()).await;
        }
        let config = read_config_u32(&mut source, 0x100).await;
        source.stop().await;
        for reject in [false, true] {
            let saved = source.save().await.unwrap();
            let generation = saved.common.config_generation;
            let (mut destination, _) = negotiating_device(&driver, 0, reject);
            destination.stop().await;
            let result = destination.restore(saved).await;
            if accepted && reject {
                assert!(
                    result.is_err(),
                    "restore must fail when accepted features cannot be restored"
                );
            } else {
                result.unwrap();
                destination.start();
                assert_eq!(read_config_u32(&mut destination, 0x100).await, config);
                assert_eq!(destination.read_u32(0xfc), generation + 1);
                destination.reset().await;
                destination.start();
                assert_eq!(read_config_u32(&mut destination, 0x100).await, 0);
            }
        }
    }
}

#[async_test]
async fn config_generation_tracks_updates_during_async_reads(driver: DefaultDriver) {
    let test_mem = VirtioTestMemoryAccess::new();
    let source = VmTaskDriverSource::new(SingleDriverBackend::new(driver));
    let control = VirtioDeviceControl::new();
    let mut backend = TestDevice::new(
        &source,
        control.clone(),
        DeviceTraits {
            device_id: VirtioDeviceType::CONSOLE,
            max_queues: 1,
            device_register_length: 8,
            ..Default::default()
        },
        None,
    );
    let (pause, mut paused) = mesh::channel();
    backend.config_read_pause = Some(pause);
    let config = backend.config.clone();
    config.snapshot.lock().0 = 0x0000_0001_ffff_ffff;
    let mut device = VirtioMmioDevice::new(
        Box::new(backend),
        control,
        &source.simple(),
        GuestMemory::new("config-read-race", test_mem),
        LineInterrupt::detached(),
        None,
        0,
        1,
    )
    .unwrap();
    let before = device.read_u32(0xfc);
    device.start();
    let (old, ()) = futures::future::join(read_config_bytes(&mut device, 0x100), async {
        let completion = must_recv_in_timeout(&mut paused, Duration::from_secs(5)).await;
        config.publish(0x0000_0002_0000_0000);
        completion.complete(());
    })
    .await;
    assert_eq!(u64::from_le_bytes(old), 0x0000_0001_ffff_ffff);
    assert_eq!(
        device.read_u32(0xfc),
        before,
        "the completed read returned the old snapshot, despite the newer publication"
    );
    assert_eq!(read_config_u32(&mut device, 0x104).await, 2);
    assert_ne!(
        device.read_u32(0xfc),
        before,
        "an update after sampling a deferred read must invalidate the snapshot"
    );
    let before = device.read_u32(0xfc);
    assert_eq!(read_config_u32(&mut device, 0x100).await, 0);
    assert_eq!(read_config_u32(&mut device, 0x104).await, 2);
    assert_eq!(device.read_u32(0xfc), before);
    assert_eq!(device.read_u32(96), 0);
}

#[async_test]
async fn mmio_device_config_revisions_and_notifications(driver: DefaultDriver) {
    let test_mem = VirtioTestMemoryAccess::new();
    let memory = GuestMemory::new("config-notify", test_mem.clone());
    let source = VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone()));
    let control = VirtioDeviceControl::new();
    let backend = TestDevice::new(
        &source,
        control.clone(),
        DeviceTraits {
            device_id: VirtioDeviceType::CONSOLE,
            max_queues: 1,
            device_register_length: 8,
            ..Default::default()
        },
        None,
    );
    let config = backend.config.clone();
    config.snapshot.lock().0 = 0x0000_0001_ffff_ffff;
    let mut device = VirtioMmioDevice::new(
        Box::new(backend),
        control,
        &source.simple(),
        memory,
        LineInterrupt::detached(),
        None,
        0,
        1,
    )
    .unwrap();
    device.start();
    assert_eq!(device.read_u32(0xfc), 0);
    yield_and_poll_device(&mut device).await;
    assert_eq!(device.read_u32(0xfc), 0);
    assert_eq!(device.read_u32(96), 0);
    config.control.request_reset();
    assert_eq!(device.read_u32(112), VIRTIO_DEVICE_NEEDS_RESET);
    yield_and_poll_device(&mut device).await;
    assert_eq!(device.read_u32(112), VIRTIO_DEVICE_NEEDS_RESET);
    assert_eq!(device.read_u32(96), 0);
    assert_eq!(device.read_u32(0xfc), 0);
    let result = device.mmio_write(112, &0u32.to_le_bytes());
    // A pre-ready failure is device state, not just a transport status bit.
    assert!(matches!(result, IoResult::Defer(_)));
    complete_status_write(&mut device, result).await;
    assert_eq!(device.read_u32(112), 0);
    let guest = VirtioTestGuest::new_split(&driver, &test_mem, 1, 4, false);
    guest
        .setup_chipset_device(&mut device, guest.queue_features())
        .await;
    let before = device.read_u32(0xfc);
    assert_eq!(read_config_u32(&mut device, 0x100).await, u32::MAX);
    for low in 0..256 {
        config.publish(0x0000_0002_0000_0000 | low);
    }
    assert_eq!(read_config_u32(&mut device, 0x104).await, 2);
    assert_eq!(device.read_u32(0xfc), before + 1);
    assert_eq!(device.read_u32(96), 0);
    let before = device.read_u32(0xfc);
    assert_eq!(read_config_u32(&mut device, 0x100).await, 255);
    assert_eq!(read_config_u32(&mut device, 0x104).await, 2);
    assert_eq!(device.read_u32(0xfc), before);
    yield_and_poll_device(&mut device).await;
    assert_eq!(device.read_u32(96), 0, "silent changes must not interrupt");
    config.control.notify_config();
    yield_and_poll_device(&mut device).await;
    assert_eq!(device.read_u32(96) & 2, 2);
    assert_eq!(read_config_u32(&mut device, 0x104).await, 2);
    assert_eq!(device.read_u32(0xfc), before);
    device.write_u32(100, 2);
    device.stop().await;
    config.publish(0x0000_0003_0000_0000);
    config.control.notify_config();
    device.start();
    assert_eq!(read_config_u32(&mut device, 0x104).await, 3);
    assert_eq!(device.read_u32(0xfc), before + 1);
    yield_and_poll_device(&mut device).await;
    assert_eq!(device.read_u32(96) & 2, 2);
    device.reset().await;
    assert_eq!(device.read_u32(0xfc), before + 1);
    assert_eq!(device.read_u32(96), 0);

    // A request made before DRIVER_OK is held until the driver is ready.
    config.control.notify_config();
    device.start();
    yield_and_poll_device(&mut device).await;
    assert_eq!(device.read_u32(96), 0);
    write_status(
        &mut device,
        112,
        &(VIRTIO_ACKNOWLEDGE | VIRTIO_DRIVER | VIRTIO_FEATURES_OK | VIRTIO_DRIVER_OK).to_le_bytes(),
    )
    .await;
    yield_and_poll_device(&mut device).await;
    assert_eq!(device.read_u32(96) & 2, 2);
    device.write_u32(100, 2);
    yield_and_poll_device(&mut device).await;
    assert_eq!(device.read_u32(96), 0);
}

#[async_test]
async fn pci_device_config_revisions_and_notifications(driver: DefaultDriver) {
    const CONFIG_BASE: u64 = 0x10000000000 + 64;
    let test_mem = VirtioTestMemoryAccess::new();
    let mut device = VirtioPciTestDevice::new(&driver, 1, &test_mem, None);
    let guest = VirtioTestGuest::new_split(&driver, &test_mem, 1, 4, false);
    guest
        .setup_pci_device(&mut device, guest.queue_features())
        .await;
    device.config.publish(0x0000_0001_ffff_ffff);
    assert_eq!(
        read_config_u32(&mut device.pci_device, CONFIG_BASE).await,
        u32::MAX
    );
    let before = (device.pci_device.read_u32(20) >> 8) & 0xff;
    for low in 0..256 {
        device.config.publish(0x0000_0002_0000_0000 | low);
    }
    assert_eq!(
        read_config_u32(&mut device.pci_device, CONFIG_BASE + 4).await,
        2
    );
    assert_eq!((device.pci_device.read_u32(20) >> 8) & 0xff, before + 1);
    assert_eq!(device.pci_device.read_u32(60) & 2, 0);
    let before = (device.pci_device.read_u32(20) >> 8) & 0xff;
    assert_eq!(
        read_config_u32(&mut device.pci_device, CONFIG_BASE).await,
        255
    );
    assert_eq!(
        read_config_u32(&mut device.pci_device, CONFIG_BASE + 4).await,
        2
    );
    assert_eq!((device.pci_device.read_u32(20) >> 8) & 0xff, before);
    yield_and_poll_device(&mut device.pci_device).await;
    assert_eq!(device.pci_device.read_u32(60) & 2, 0);
    device.config.control.notify_config();
    yield_and_poll_device(&mut device.pci_device).await;
    assert_eq!(device.pci_device.read_u32(60) & 2, 2);
    assert_eq!(
        read_config_u32(&mut device.pci_device, CONFIG_BASE + 4).await,
        2
    );
    assert_eq!((device.pci_device.read_u32(20) >> 8) & 0xff, before);
    device.config.control.request_reset();
    assert_ne!(
        device.pci_device.read_u32(20) & VIRTIO_DEVICE_NEEDS_RESET,
        0
    );
    yield_and_poll_device(&mut device.pci_device).await;
    assert_ne!(
        device.pci_device.read_u32(20) & VIRTIO_DEVICE_NEEDS_RESET,
        0
    );
    assert_eq!(device.pci_device.read_u32(60) & 2, 2);
    yield_and_poll_device(&mut device.pci_device).await;
    assert_eq!(device.pci_device.read_u32(60) & 2, 0);
    assert_ne!(
        device.pci_device.read_u32(20) & VIRTIO_DEVICE_NEEDS_RESET,
        0
    );
    device.pci_device.reset().await;
    assert_eq!(
        device.pci_device.read_u32(20) & VIRTIO_DEVICE_NEEDS_RESET,
        0
    );
    assert_eq!((device.pci_device.read_u32(20) >> 8) & 0xff, before);
}

#[async_test]
async fn unaligned_config_write_preserves_neighbors_without_observing_revision(
    driver: DefaultDriver,
) {
    const CONFIG_BASE: u64 = 0x10000000000 + 64;
    let test_mem = VirtioTestMemoryAccess::new();
    let mut device = VirtioPciTestDevice::new(&driver, 1, &test_mem, None);
    let guest = VirtioTestGuest::new_split(&driver, &test_mem, 1, 4, false);
    guest
        .setup_pci_device(&mut device, guest.queue_features())
        .await;
    let dev = &mut device.pci_device;
    assert_eq!(
        read_config_bytes(dev, CONFIG_BASE).await,
        [0, 1, 2, 3, 4, 5, 6, 7]
    );
    let generation = (dev.read_u32(20) >> 8) & 0xff;
    device
        .config
        .publish(u64::from_le_bytes([8, 9, 10, 11, 12, 13, 14, 15]));

    let IoResult::Defer(write) = dev.mmio_write(CONFIG_BASE + 3, &[0xaa, 0xbb]) else {
        panic!("expected deferred config write")
    };
    write.write_future().await.unwrap();
    assert_eq!((dev.read_u32(20) >> 8) & 0xff, generation);
    assert_eq!(
        read_config_bytes(dev, CONFIG_BASE).await,
        [8, 9, 10, 0xaa, 0xbb, 13, 14, 15]
    );
    assert_eq!((dev.read_u32(20) >> 8) & 0xff, generation + 1);
}

#[async_test]
async fn pci_config_generation_wrap_preserves_adjacent_fields(driver: DefaultDriver) {
    let test_mem = VirtioTestMemoryAccess::new();
    let mut device = VirtioPciTestDevice::new(&driver, 4, &test_mem, None);
    let guest = VirtioTestGuest::new_split(&driver, &test_mem, 4, 4, false);
    guest
        .setup_pci_device(&mut device, guest.queue_features())
        .await;
    let status = device.pci_device.read_u32(20) & 0xff;
    device.pci_device.write_u32(20, 2 << 16 | status);
    for generation in 1..=256 {
        device.config.publish(u64::from(generation));
        assert_eq!(
            read_config_u32(&mut device.pci_device, 0x10000000000 + 64).await,
            generation
        );
        let value = device.pci_device.read_u32(20);
        assert_eq!(value >> 16, 2, "generation spilled into queue_select");
        assert_eq!(value & 0xff, status);
        assert_eq!((value >> 8) & 0xff, generation & 0xff);
    }
    device.pci_device.reset().await;
}

#[async_test]
async fn verify_chipset_config(driver: DefaultDriver) {
    let test_mem = VirtioTestMemoryAccess::new();
    let doorbell_registration: Arc<dyn DoorbellRegistration> = test_mem.clone();
    let mem = GuestMemory::new("test", test_mem);
    let interrupt = LineInterrupt::detached();
    let driver_source = VmTaskDriverSource::new(SingleDriverBackend::new(driver));

    let control = VirtioDeviceControl::new();
    let mut dev = VirtioMmioDevice::new(
        Box::new(TestDevice::new(
            &driver_source,
            control.clone(),
            DeviceTraits {
                device_id: VirtioDeviceType::CONSOLE,
                device_features: VirtioDeviceFeatures::new()
                    .with_bank(0, 2 | VIRTIO_F_RING_INDIRECT_DESC | VIRTIO_F_RING_EVENT_IDX)
                    .with_bank(1, VIRTIO_F_RING_PACKED),
                max_queues: 1,
                device_register_length: 0,
                ..Default::default()
            },
            None,
        )),
        control,
        &driver_source.simple(),
        mem.clone(),
        interrupt,
        Some(doorbell_registration),
        0,
        1,
    )
    .unwrap();
    // magic value
    assert_eq!(dev.read_u32(0), u32::from_le_bytes(*b"virt"));
    // version
    assert_eq!(dev.read_u32(4), 2);
    // device ID
    assert_eq!(dev.read_u32(8), 3);
    // vendor ID
    assert_eq!(dev.read_u32(12), 0x1af4);
    // device feature (bank 0)
    assert_eq!(
        dev.read_u32(16),
        VIRTIO_F_RING_INDIRECT_DESC | VIRTIO_F_RING_EVENT_IDX | 2
    );
    // device feature bank index
    assert_eq!(dev.read_u32(20), 0);
    // device feature (bank 1)
    dev.write_u32(20, 1);
    assert_eq!(dev.read_u32(20), 1);
    assert_eq!(
        dev.read_u32(16),
        VIRTIO_F_VERSION_1 | VIRTIO_F_ACCESS_PLATFORM | VIRTIO_F_RING_PACKED
    );
    // device feature (bank 2)
    dev.write_u32(20, 2);
    assert_eq!(dev.read_u32(16), 0);
    // driver feature (bank 0)
    assert_eq!(dev.read_u32(32), 0);
    dev.write_u32(32, 2);
    assert_eq!(dev.read_u32(32), 2);
    dev.write_u32(32, 0xffffffff);
    assert_eq!(
        dev.read_u32(32),
        VIRTIO_F_RING_INDIRECT_DESC | VIRTIO_F_RING_EVENT_IDX | 2
    );
    // driver feature bank index
    assert_eq!(dev.read_u32(36), 0);
    dev.write_u32(36, 1);
    assert_eq!(dev.read_u32(36), 1);
    // driver feature (bank 1)
    assert_eq!(dev.read_u32(32), 0);
    dev.write_u32(32, 0xffffffff);
    assert_eq!(
        dev.read_u32(32),
        VIRTIO_F_VERSION_1 | VIRTIO_F_ACCESS_PLATFORM | VIRTIO_F_RING_PACKED
    );
    // driver feature (bank 2)
    dev.write_u32(36, 2);
    assert_eq!(dev.read_u32(32), 0);
    dev.write_u32(32, 0xffffffff);
    assert_eq!(dev.read_u32(32), 0);
    // host notify
    assert_eq!(dev.read_u32(80), 0);
    // interrupt status
    assert_eq!(dev.read_u32(96), 0);
    // interrupt ACK (queue 0)
    assert_eq!(dev.read_u32(100), 0);
    // device status
    assert_eq!(dev.read_u32(112), 0);
    // config generation
    assert_eq!(dev.read_u32(0xfc), 0);

    // queue index
    assert_eq!(dev.read_u32(48), 0);
    // queue max size (queue 0)
    assert_eq!(dev.read_u32(52), 0x100);
    // queue size (queue 0)
    assert_eq!(dev.read_u32(56), 0x100);
    dev.write_u32(56, 0x20);
    assert_eq!(dev.read_u32(56), 0x20);
    // queue enable (queue 0)
    assert_eq!(dev.read_u32(68), 0);
    dev.write_u32(68, 1);
    assert_eq!(dev.read_u32(68), 1);
    dev.write_u32(68, 0xffffffff);
    assert_eq!(dev.read_u32(68), 1);
    dev.write_u32(68, 0);
    assert_eq!(dev.read_u32(68), 0);
    // queue descriptor address low (queue 0)
    assert_eq!(dev.read_u32(128), 0);
    dev.write_u32(128, 0xffff);
    assert_eq!(dev.read_u32(128), 0xffff);
    // queue descriptor address high (queue 0)
    assert_eq!(dev.read_u32(132), 0);
    dev.write_u32(132, 1);
    assert_eq!(dev.read_u32(132), 1);
    // queue available address low (queue 0)
    assert_eq!(dev.read_u32(144), 0);
    dev.write_u32(144, 0xeeee);
    assert_eq!(dev.read_u32(144), 0xeeee);
    // queue available address high (queue 0)
    assert_eq!(dev.read_u32(148), 0);
    dev.write_u32(148, 2);
    assert_eq!(dev.read_u32(148), 2);
    // queue used address low (queue 0)
    assert_eq!(dev.read_u32(160), 0);
    dev.write_u32(160, 0xdddd);
    assert_eq!(dev.read_u32(160), 0xdddd);
    // queue used address high (queue 0)
    assert_eq!(dev.read_u32(164), 0);
    dev.write_u32(164, 3);
    assert_eq!(dev.read_u32(164), 3);

    // switch to queue #1
    dev.write_u32(48, 1);
    assert_eq!(dev.read_u32(48), 1);
    // queue max size (queue 1)
    assert_eq!(dev.read_u32(52), 0);
    // queue size (queue 1)
    assert_eq!(dev.read_u32(56), 0);
    dev.write_u32(56, 2);
    assert_eq!(dev.read_u32(56), 0);
    // queue enable (queue 1)
    assert_eq!(dev.read_u32(68), 0);
    dev.write_u32(68, 1);
    assert_eq!(dev.read_u32(68), 0);
    // queue descriptor address low (queue 1)
    assert_eq!(dev.read_u32(128), 0);
    dev.write_u32(128, 1);
    assert_eq!(dev.read_u32(128), 0);
    // queue descriptor address high (queue 1)
    assert_eq!(dev.read_u32(132), 0);
    dev.write_u32(132, 1);
    assert_eq!(dev.read_u32(132), 0);
    // queue available address low (queue 1)
    assert_eq!(dev.read_u32(144), 0);
    dev.write_u32(144, 1);
    assert_eq!(dev.read_u32(144), 0);
    // queue available address high (queue 1)
    assert_eq!(dev.read_u32(148), 0);
    dev.write_u32(148, 1);
    assert_eq!(dev.read_u32(148), 0);
    // queue used address low (queue 1)
    assert_eq!(dev.read_u32(160), 0);
    dev.write_u32(160, 1);
    assert_eq!(dev.read_u32(160), 0);
    // queue used address high (queue 1)
    assert_eq!(dev.read_u32(164), 0);
    dev.write_u32(164, 1);
    assert_eq!(dev.read_u32(164), 0);
}

#[async_test]
async fn verify_pci_config(driver: DefaultDriver) {
    let mut pci_test_device =
        VirtioPciTestDevice::new(&driver, 1, &VirtioTestMemoryAccess::new(), None);
    let mut capabilities = 0;
    pci_test_device
        .pci_device
        .pci_cfg_read(
            4,
            ByteEnabledDwordRead::with_all_bytes_enabled(&mut capabilities),
        )
        .unwrap();
    assert_eq!(
        capabilities,
        (cfg_space::Status::new()
            .with_capabilities_list(true)
            .into_bits() as u32)
            << 16
    );
    let mut next_cap_offset = 0;
    pci_test_device
        .pci_device
        .pci_cfg_read(
            0x34,
            ByteEnabledDwordRead::with_all_bytes_enabled(&mut next_cap_offset),
        )
        .unwrap();
    assert_ne!(next_cap_offset, 0);

    let mut header = 0;
    pci_test_device
        .pci_device
        .pci_cfg_read(
            next_cap_offset as u16,
            ByteEnabledDwordRead::with_all_bytes_enabled(&mut header),
        )
        .unwrap();
    let header = header.to_le_bytes();
    assert_eq!(header[0], CapabilityId::MSIX.0);
    next_cap_offset = header[1] as u32;
    assert_ne!(next_cap_offset, 0);

    let mut header = 0;
    pci_test_device
        .pci_device
        .pci_cfg_read(
            next_cap_offset as u16,
            ByteEnabledDwordRead::with_all_bytes_enabled(&mut header),
        )
        .unwrap();
    let header = header.to_le_bytes();
    assert_eq!(header[0], CapabilityId::VENDOR_SPECIFIC.0);
    assert_eq!(header[3], VirtioPciCapType::COMMON_CFG.0);
    assert_eq!(header[2], 16);
    let mut buf = 0;

    pci_test_device
        .pci_device
        .pci_cfg_read(
            next_cap_offset as u16 + 4,
            ByteEnabledDwordRead::with_all_bytes_enabled(&mut buf),
        )
        .unwrap();
    assert_eq!(buf, 0);
    pci_test_device
        .pci_device
        .pci_cfg_read(
            next_cap_offset as u16 + 8,
            ByteEnabledDwordRead::with_all_bytes_enabled(&mut buf),
        )
        .unwrap();
    assert_eq!(buf, 0);
    pci_test_device
        .pci_device
        .pci_cfg_read(
            next_cap_offset as u16 + 12,
            ByteEnabledDwordRead::with_all_bytes_enabled(&mut buf),
        )
        .unwrap();
    assert_eq!(buf, 0x38);
    next_cap_offset = header[1] as u32;
    assert_ne!(next_cap_offset, 0);

    let mut header = 0;
    pci_test_device
        .pci_device
        .pci_cfg_read(
            next_cap_offset as u16,
            ByteEnabledDwordRead::with_all_bytes_enabled(&mut header),
        )
        .unwrap();
    let header = header.to_le_bytes();
    assert_eq!(header[0], CapabilityId::VENDOR_SPECIFIC.0);
    assert_eq!(header[3], VirtioPciCapType::NOTIFY_CFG.0);
    assert_eq!(header[2], 20);
    pci_test_device
        .pci_device
        .pci_cfg_read(
            next_cap_offset as u16 + 4,
            ByteEnabledDwordRead::with_all_bytes_enabled(&mut buf),
        )
        .unwrap();
    assert_eq!(buf, 0);
    pci_test_device
        .pci_device
        .pci_cfg_read(
            next_cap_offset as u16 + 8,
            ByteEnabledDwordRead::with_all_bytes_enabled(&mut buf),
        )
        .unwrap();
    assert_eq!(buf, 0x4c);
    pci_test_device
        .pci_device
        .pci_cfg_read(
            next_cap_offset as u16 + 12,
            ByteEnabledDwordRead::with_all_bytes_enabled(&mut buf),
        )
        .unwrap();
    assert_eq!(buf, 4);
    pci_test_device
        .pci_device
        .pci_cfg_read(
            next_cap_offset as u16 + 16,
            ByteEnabledDwordRead::with_all_bytes_enabled(&mut buf),
        )
        .unwrap();
    assert_eq!(buf, 4);
    next_cap_offset = header[1] as u32;
    assert_ne!(next_cap_offset, 0);

    let mut header = 0;
    pci_test_device
        .pci_device
        .pci_cfg_read(
            next_cap_offset as u16,
            ByteEnabledDwordRead::with_all_bytes_enabled(&mut header),
        )
        .unwrap();
    let header = header.to_le_bytes();
    assert_eq!(header[0], CapabilityId::VENDOR_SPECIFIC.0);
    assert_eq!(header[3], VirtioPciCapType::ISR_CFG.0);
    assert_eq!(header[2], 16);
    pci_test_device
        .pci_device
        .pci_cfg_read(
            next_cap_offset as u16 + 4,
            ByteEnabledDwordRead::with_all_bytes_enabled(&mut buf),
        )
        .unwrap();
    assert_eq!(buf, 0);
    pci_test_device
        .pci_device
        .pci_cfg_read(
            next_cap_offset as u16 + 8,
            ByteEnabledDwordRead::with_all_bytes_enabled(&mut buf),
        )
        .unwrap();
    assert_eq!(buf, 0x3c);
    pci_test_device
        .pci_device
        .pci_cfg_read(
            next_cap_offset as u16 + 12,
            ByteEnabledDwordRead::with_all_bytes_enabled(&mut buf),
        )
        .unwrap();
    assert_eq!(buf, 4);
    next_cap_offset = header[1] as u32;
    assert_ne!(next_cap_offset, 0);

    let mut header = 0;
    pci_test_device
        .pci_device
        .pci_cfg_read(
            next_cap_offset as u16,
            ByteEnabledDwordRead::with_all_bytes_enabled(&mut header),
        )
        .unwrap();
    let header = header.to_le_bytes();
    assert_eq!(header[0], CapabilityId::VENDOR_SPECIFIC.0);
    assert_eq!(header[3], VirtioPciCapType::DEVICE_CFG.0);
    assert_eq!(header[2], 16);
    pci_test_device
        .pci_device
        .pci_cfg_read(
            next_cap_offset as u16 + 4,
            ByteEnabledDwordRead::with_all_bytes_enabled(&mut buf),
        )
        .unwrap();
    assert_eq!(buf, 0);
    pci_test_device
        .pci_device
        .pci_cfg_read(
            next_cap_offset as u16 + 8,
            ByteEnabledDwordRead::with_all_bytes_enabled(&mut buf),
        )
        .unwrap();
    assert_eq!(buf, 0x40);
    pci_test_device
        .pci_device
        .pci_cfg_read(
            next_cap_offset as u16 + 12,
            ByteEnabledDwordRead::with_all_bytes_enabled(&mut buf),
        )
        .unwrap();
    assert_eq!(buf, 12);
    next_cap_offset = header[1] as u32;
    assert_ne!(next_cap_offset, 0);

    // The final capability is VIRTIO_PCI_CAP_PCI_CFG (the PCI configuration
    // access capability). Its length is 20 bytes: the 16-byte virtio_pci_cap
    // header plus the trailing 4-byte pci_cfg_data window.
    let mut header = 0;
    pci_test_device
        .pci_device
        .pci_cfg_read(
            next_cap_offset as u16,
            ByteEnabledDwordRead::with_all_bytes_enabled(&mut header),
        )
        .unwrap();
    let header = header.to_le_bytes();
    assert_eq!(header[0], CapabilityId::VENDOR_SPECIFIC.0);
    assert_eq!(header[3], VirtioPciCapType::PCI_CFG.0);
    assert_eq!(header[2], 20);
    // bar/id/offset/length are all zero until the driver programs them.
    pci_test_device
        .pci_device
        .pci_cfg_read(
            next_cap_offset as u16 + 4,
            ByteEnabledDwordRead::with_all_bytes_enabled(&mut buf),
        )
        .unwrap();
    assert_eq!(buf, 0);
    pci_test_device
        .pci_device
        .pci_cfg_read(
            next_cap_offset as u16 + 8,
            ByteEnabledDwordRead::with_all_bytes_enabled(&mut buf),
        )
        .unwrap();
    assert_eq!(buf, 0);
    pci_test_device
        .pci_device
        .pci_cfg_read(
            next_cap_offset as u16 + 12,
            ByteEnabledDwordRead::with_all_bytes_enabled(&mut buf),
        )
        .unwrap();
    assert_eq!(buf, 0);
    next_cap_offset = header[1] as u32;
    assert_eq!(next_cap_offset, 0);
}

/// Walk the capability list and return the config-space offset of the
/// VIRTIO_PCI_CAP_PCI_CFG capability (identified by cfg_type == PCI_CFG).
fn find_pci_cfg_cap_offset(dev: &mut VirtioPciDevice) -> u16 {
    find_virtio_pci_cap_offset(dev, VirtioPciCapType::PCI_CFG)
}

fn find_virtio_pci_cap_offset(dev: &mut VirtioPciDevice, typ: VirtioPciCapType) -> u16 {
    let mut next = 0;
    dev.pci_cfg_read(
        0x34,
        ByteEnabledDwordRead::with_all_bytes_enabled(&mut next),
    )
    .unwrap();
    while next != 0 {
        let mut header = 0;
        dev.pci_cfg_read(
            next as u16,
            ByteEnabledDwordRead::with_all_bytes_enabled(&mut header),
        )
        .unwrap();
        let header = header.to_le_bytes();
        if header[0] == CapabilityId::VENDOR_SPECIFIC.0 && header[3] == typ.0 {
            return next as u16;
        }
        next = header[1] as u32;
    }
    panic!("virtio PCI capability {typ:?} not found");
}

fn pci_notification_address(dev: &mut VirtioPciTestDevice, queue: u16) -> u64 {
    let cap = find_virtio_pci_cap_offset(&mut dev.pci_device, VirtioPciCapType::NOTIFY_CFG);
    let mut offset = 0;
    let mut multiplier = 0;
    dev.pci_device
        .pci_cfg_read(
            cap + 8,
            ByteEnabledDwordRead::with_all_bytes_enabled(&mut offset),
        )
        .unwrap();
    dev.pci_device
        .pci_cfg_read(
            cap + 16,
            ByteEnabledDwordRead::with_all_bytes_enabled(&mut multiplier),
        )
        .unwrap();
    assert_eq!(multiplier, 4);
    let status = dev.read_u32(0x10000000000 + 20) & 0xffff;
    dev.write_u32(0x10000000000 + 20, u32::from(queue) << 16 | status);
    let queue_notify_off = dev.read_u32(0x10000000000 + 28) >> 16;
    assert_eq!(queue_notify_off, u32::from(queue));
    0x10000000000 + u64::from(offset) + u64::from(multiplier) * u64::from(queue_notify_off)
}

/// Exercise the VIRTIO_PCI_CAP_PCI_CFG `pci_cfg_data` window: program the
/// bar/offset/length fields via config space, then read/write BAR regions
/// through the window and confirm the accesses reach the same registers as
/// direct MMIO.
#[async_test]
async fn verify_pci_cfg_access_window(driver: DefaultDriver) {
    let mut pci_test_device =
        VirtioPciTestDevice::new(&driver, 1, &VirtioTestMemoryAccess::new(), None);
    let dev = &mut pci_test_device.pci_device;

    let cap = find_pci_cfg_cap_offset(dev);
    let data_off = cap + 16;

    // Program the window to point at BAR0 offset 0 (device_feature_select), a
    // 4-byte access.
    dev.pci_cfg_write(cap + 4, ByteEnabledDwordWrite::with_all_bytes_enabled(0))
        .unwrap(); // bar = 0, id = 0
    dev.pci_cfg_write(cap + 8, ByteEnabledDwordWrite::with_all_bytes_enabled(0))
        .unwrap(); // offset = 0
    dev.pci_cfg_write(cap + 12, ByteEnabledDwordWrite::with_all_bytes_enabled(4))
        .unwrap(); // length = 4

    // Reading the window returns the current device_feature_select (0).
    let mut val = 0xdead_beef;
    dev.pci_cfg_read(
        data_off,
        ByteEnabledDwordRead::with_all_bytes_enabled(&mut val),
    )
    .unwrap();
    assert_eq!(val, 0);

    // Writing the window updates device_feature_select; a direct MMIO read of
    // the same register must observe the change.
    dev.pci_cfg_write(data_off, ByteEnabledDwordWrite::with_all_bytes_enabled(2))
        .unwrap();
    let mut val = 0;
    dev.pci_cfg_read(
        data_off,
        ByteEnabledDwordRead::with_all_bytes_enabled(&mut val),
    )
    .unwrap();
    assert_eq!(val, 2);

    // Verify the write went to the real register by mapping BAR0 and reading
    // device_feature_select directly.
    let bar_address1: u64 = 0x2000000000;
    dev.pci_cfg_write(
        0x14,
        ByteEnabledDwordWrite::with_all_bytes_enabled((bar_address1 >> 32) as u32),
    )
    .unwrap();
    dev.pci_cfg_write(
        0x10,
        ByteEnabledDwordWrite::with_all_bytes_enabled(bar_address1 as u32),
    )
    .unwrap();
    dev.pci_cfg_write(
        0x4,
        ByteEnabledDwordWrite::new(
            cfg_space::Command::new()
                .with_mmio_enabled(true)
                .into_bits() as u32,
            PciConfigByteEnable::LOW_WORD,
        ),
    )
    .unwrap();
    let mut mmio = [0u8; 4];
    dev.mmio_read(bar_address1, &mut mmio).unwrap();
    assert_eq!(u32::from_le_bytes(mmio), 2);

    // An invalid length (per spec must be 1, 2, or 4) is rejected with an
    // access-size error; a non-multiple offset is rejected as unaligned. Both
    // paths return an error without panicking.
    dev.pci_cfg_write(cap + 8, ByteEnabledDwordWrite::with_all_bytes_enabled(0))
        .unwrap(); // offset = 0
    dev.pci_cfg_write(cap + 12, ByteEnabledDwordWrite::with_all_bytes_enabled(3))
        .unwrap(); // length = 3 (invalid)
    let mut val = 0;
    assert!(matches!(
        dev.pci_cfg_read(
            data_off,
            ByteEnabledDwordRead::with_all_bytes_enabled(&mut val)
        )
        .now_or_never(),
        Err(IoError::InvalidAccessSize)
    ));
    assert!(matches!(
        dev.pci_cfg_write(data_off, ByteEnabledDwordWrite::with_all_bytes_enabled(0))
            .now_or_never(),
        Err(IoError::InvalidAccessSize)
    ));

    // A valid length with a misaligned offset is rejected as unaligned.
    dev.pci_cfg_write(cap + 8, ByteEnabledDwordWrite::with_all_bytes_enabled(2))
        .unwrap(); // offset = 2
    dev.pci_cfg_write(cap + 12, ByteEnabledDwordWrite::with_all_bytes_enabled(4))
        .unwrap(); // length = 4
    assert!(matches!(
        dev.pci_cfg_read(
            data_off,
            ByteEnabledDwordRead::with_all_bytes_enabled(&mut val)
        )
        .now_or_never(),
        Err(IoError::UnalignedAccess)
    ));
}

/// A `pci_cfg_data` access whose `cap.offset`/`cap.length` falls outside the
/// selected BAR must be rejected as `InvalidRegister`, rather than truncating
/// the offset to `u16` or routing past the end of the BAR.
#[async_test]
async fn verify_pci_cfg_access_window_bounds(driver: DefaultDriver) {
    let mut pci_test_device =
        VirtioPciTestDevice::new(&driver, 1, &VirtioTestMemoryAccess::new(), None);
    let dev = &mut pci_test_device.pci_device;

    let cap = find_pci_cfg_cap_offset(dev);
    let data_off = cap + 16;

    // A BAR0 offset far past the end of the transport + device-config region.
    // This value fits in a u16, so it exercises the BAR-size check rather than
    // the u16 bound.
    dev.pci_cfg_write(cap + 4, ByteEnabledDwordWrite::with_all_bytes_enabled(0))
        .unwrap(); // bar = 0
    dev.pci_cfg_write(
        cap + 8,
        ByteEnabledDwordWrite::with_all_bytes_enabled(0xf000),
    )
    .unwrap(); // offset = 0xf000
    dev.pci_cfg_write(cap + 12, ByteEnabledDwordWrite::with_all_bytes_enabled(4))
        .unwrap(); // length = 4
    let mut val = 0;
    assert!(matches!(
        dev.pci_cfg_read(
            data_off,
            ByteEnabledDwordRead::with_all_bytes_enabled(&mut val)
        )
        .now_or_never(),
        Err(IoError::InvalidRegister)
    ));
    assert!(matches!(
        dev.pci_cfg_write(data_off, ByteEnabledDwordWrite::with_all_bytes_enabled(0))
            .now_or_never(),
        Err(IoError::InvalidRegister)
    ));

    // A BAR that the window cannot reach is rejected as well.
    dev.pci_cfg_write(cap + 4, ByteEnabledDwordWrite::with_all_bytes_enabled(1))
        .unwrap(); // bar = 1
    dev.pci_cfg_write(cap + 8, ByteEnabledDwordWrite::with_all_bytes_enabled(0))
        .unwrap(); // offset = 0
    assert!(matches!(
        dev.pci_cfg_read(
            data_off,
            ByteEnabledDwordRead::with_all_bytes_enabled(&mut val)
        )
        .now_or_never(),
        Err(IoError::InvalidRegister)
    ));
}

/// Regression test for sub-dword (`cap.length` < 4) accesses through the
/// `VIRTIO_PCI_CAP_PCI_CFG` `pci_cfg_data` window.
///
/// Per the virtio spec (4.1.4.9.1) the device stores/uses the *first*
/// `cap.length` bytes of `pci_cfg_data`, regardless of how `cap.offset` is
/// aligned within its containing DWORD. So a 2-byte access at a BAR offset
/// whose low bits are `2` must still land in the low two bytes of
/// `pci_cfg_data` — not bytes 2..4.
#[async_test]
async fn verify_pci_cfg_access_window_subdword(driver: DefaultDriver) {
    let mut pci_test_device =
        VirtioPciTestDevice::new(&driver, 1, &VirtioTestMemoryAccess::new(), None);
    let dev = &mut pci_test_device.pci_device;

    let cap = find_pci_cfg_cap_offset(dev);
    let data_off = cap + 16;

    // Seed device_feature_select (a 4-byte BAR0 register at offset 0) so its
    // upper 16 bits hold a recognizable value.
    dev.write_u32(0, 0xbbbb_aaaa);

    // Program the window for a 2-byte access at BAR0 offset 2 (the upper half
    // of device_feature_select); `offset & 3 == 2`.
    dev.pci_cfg_write(cap + 4, ByteEnabledDwordWrite::with_all_bytes_enabled(0))
        .unwrap(); // bar = 0, id = 0
    dev.pci_cfg_write(cap + 8, ByteEnabledDwordWrite::with_all_bytes_enabled(2))
        .unwrap(); // offset = 2
    dev.pci_cfg_write(cap + 12, ByteEnabledDwordWrite::with_all_bytes_enabled(2))
        .unwrap(); // length = 2

    // A read through the window must return the accessed bytes in the low two
    // bytes of pci_cfg_data.
    let mut val = 0;
    dev.pci_cfg_read(
        data_off,
        ByteEnabledDwordRead::with_all_bytes_enabled(&mut val),
    )
    .unwrap();
    assert_eq!(
        val & 0xffff,
        0xbbbb,
        "read data must occupy the first cap.length bytes of pci_cfg_data (got {val:#010x})",
    );

    // A write through the window must take its value from the low two bytes of
    // pci_cfg_data and store it at BAR0 offset 2.
    dev.pci_cfg_write(
        data_off,
        ByteEnabledDwordWrite::with_all_bytes_enabled(0x0000_cccc),
    )
    .unwrap();
    assert_eq!(
        dev.read_u32(0) >> 16,
        0xcccc,
        "written data must be taken from the first cap.length bytes of pci_cfg_data",
    );
}

/// Exercise the *deferred* device-config path of the `pci_cfg_data` window.
///
/// Device-specific config registers are owned by the async device task, so an
/// access through the window at `cap.offset >= BAR0_DEVICE_CFG_OFFSET` is
/// deferred. The PCI config bus polls the deferred read with a 4-byte dword
/// buffer, so the completion must be a full dword with the accessed
/// `cap.length` bytes left-aligned into the low bytes of `pci_cfg_data`.
///
/// The test device reports byte `N` at device-config offset `N`.
#[async_test]
async fn verify_pci_cfg_access_window_deferred(driver: DefaultDriver) {
    let mut pci_test_device =
        VirtioPciTestDevice::new(&driver, 1, &VirtioTestMemoryAccess::new(), None);
    let dev = &mut pci_test_device.pci_device;

    let cap = find_pci_cfg_cap_offset(dev);
    let data_off = cap + 16;

    // Device config starts after the common (56), notify (4), and ISR (4)
    // regions in BAR0.
    const DEVICE_CFG_BAR0_OFFSET: u32 = 56 + 4 + 4;

    // Point the window at BAR0 (bar = 0, id = 0).
    dev.pci_cfg_write(cap + 4, ByteEnabledDwordWrite::with_all_bytes_enabled(0))
        .unwrap();

    // Aligned 4-byte read at device-config offset 0 => bytes [0, 1, 2, 3].
    dev.pci_cfg_write(
        cap + 8,
        ByteEnabledDwordWrite::with_all_bytes_enabled(DEVICE_CFG_BAR0_OFFSET),
    )
    .unwrap(); // offset = device cfg + 0
    dev.pci_cfg_write(cap + 12, ByteEnabledDwordWrite::with_all_bytes_enabled(4))
        .unwrap(); // length = 4

    let mut val = 0;
    let mut buf = [0u8; 4];
    match dev.pci_cfg_read(
        data_off,
        ByteEnabledDwordRead::with_all_bytes_enabled(&mut val),
    ) {
        IoResult::Defer(token) => token.read_future(&mut buf).await.unwrap(),
        other => panic!("expected a deferred read, got {other:?}"),
    }
    assert_eq!(buf, [0, 1, 2, 3]);

    // Sub-dword 2-byte read at device-config offset 2 (`offset & 3 == 2`). The
    // accessed bytes [2, 3] must land in the low two bytes of pci_cfg_data.
    dev.pci_cfg_write(
        cap + 8,
        ByteEnabledDwordWrite::with_all_bytes_enabled(DEVICE_CFG_BAR0_OFFSET + 2),
    )
    .unwrap(); // offset = device cfg + 2
    dev.pci_cfg_write(cap + 12, ByteEnabledDwordWrite::with_all_bytes_enabled(2))
        .unwrap(); // length = 2

    let mut val = 0;
    let mut buf = [0u8; 4];
    match dev.pci_cfg_read(
        data_off,
        ByteEnabledDwordRead::with_all_bytes_enabled(&mut val),
    ) {
        IoResult::Defer(token) => token.read_future(&mut buf).await.unwrap(),
        other => panic!("expected a deferred read, got {other:?}"),
    }
    assert_eq!(
        u32::from_le_bytes(buf) & 0xffff,
        0x0302,
        "deferred device-config bytes must be left-aligned in pci_cfg_data",
    );
}

#[async_test]
async fn verify_pci_config_no_device_cfg(driver: DefaultDriver) {
    // A virtio device with no device-specific config (device_register_length == 0)
    // must not emit a DEVICE_CFG capability, since a zero-length virtio capability
    // is rejected by drivers (e.g. Linux: "virtio_pci: bad capability len 0").
    let mut pci_test_device = VirtioPciTestDevice::new_with_register_length(
        &driver,
        1,
        &VirtioTestMemoryAccess::new(),
        None,
        0,
    );

    // Walk the PCI capability list and ensure no DEVICE_CFG virtio capability
    // is present.
    let mut next_cap_offset = 0;
    pci_test_device
        .pci_device
        .pci_cfg_read(
            0x34,
            ByteEnabledDwordRead::with_all_bytes_enabled(&mut next_cap_offset),
        )
        .unwrap();
    assert_ne!(next_cap_offset, 0);

    while next_cap_offset != 0 {
        let mut header = 0;
        pci_test_device
            .pci_device
            .pci_cfg_read(
                next_cap_offset as u16,
                ByteEnabledDwordRead::with_all_bytes_enabled(&mut header),
            )
            .unwrap();
        let header = header.to_le_bytes();
        if header[0] == CapabilityId::VENDOR_SPECIFIC.0 {
            assert_ne!(
                header[3],
                VirtioPciCapType::DEVICE_CFG.0,
                "DEVICE_CFG capability must not be emitted when device_register_length is 0"
            );
        }
        next_cap_offset = header[1] as u32;
    }
}

#[async_test]
async fn verify_pci_registers(driver: DefaultDriver) {
    let mut pci_test_device =
        VirtioPciTestDevice::new(&driver, 1, &VirtioTestMemoryAccess::new(), None);
    let bar_address1: u64 = 0x2000000000;
    pci_test_device
        .pci_device
        .pci_cfg_write(
            0x14,
            ByteEnabledDwordWrite::with_all_bytes_enabled((bar_address1 >> 32) as u32),
        )
        .unwrap();
    pci_test_device
        .pci_device
        .pci_cfg_write(
            0x10,
            ByteEnabledDwordWrite::with_all_bytes_enabled(bar_address1 as u32),
        )
        .unwrap();

    let bar_address2: u64 = 0x4000;
    pci_test_device
        .pci_device
        .pci_cfg_write(
            0x1c,
            ByteEnabledDwordWrite::with_all_bytes_enabled((bar_address2 >> 32) as u32),
        )
        .unwrap();
    pci_test_device
        .pci_device
        .pci_cfg_write(
            0x18,
            ByteEnabledDwordWrite::with_all_bytes_enabled(bar_address2 as u32),
        )
        .unwrap();

    pci_test_device
        .pci_device
        .pci_cfg_write(
            0x4,
            ByteEnabledDwordWrite::new(
                cfg_space::Command::new()
                    .with_mmio_enabled(true)
                    .into_bits() as u32,
                PciConfigByteEnable::LOW_WORD,
            ),
        )
        .unwrap();

    // device feature bank index
    assert_eq!(pci_test_device.read_u32(bar_address1), 0);
    // device feature (bank 0)
    assert_eq!(
        pci_test_device.read_u32(bar_address1 + 4),
        VIRTIO_F_RING_INDIRECT_DESC | VIRTIO_F_RING_EVENT_IDX | 2
    );
    // device feature (bank 1)
    pci_test_device.write_u32(bar_address1, 1);
    assert_eq!(pci_test_device.read_u32(bar_address1), 1);
    assert_eq!(
        pci_test_device.read_u32(bar_address1 + 4),
        VIRTIO_F_VERSION_1 | VIRTIO_F_ACCESS_PLATFORM | VIRTIO_F_RING_PACKED
    );
    // device feature (bank 2)
    pci_test_device.write_u32(bar_address1, 2);
    assert_eq!(pci_test_device.read_u32(bar_address1), 2);
    assert_eq!(pci_test_device.read_u32(bar_address1 + 4), 0);
    // driver feature bank index
    assert_eq!(pci_test_device.read_u32(bar_address1 + 8), 0);
    // driver feature (bank 0)
    assert_eq!(pci_test_device.read_u32(bar_address1 + 12), 0);
    pci_test_device.write_u32(bar_address1 + 12, 2);
    assert_eq!(pci_test_device.read_u32(bar_address1 + 12), 2);
    pci_test_device.write_u32(bar_address1 + 12, 0xffffffff);
    assert_eq!(
        pci_test_device.read_u32(bar_address1 + 12),
        VIRTIO_F_RING_INDIRECT_DESC | VIRTIO_F_RING_EVENT_IDX | 2
    );
    // driver feature (bank 1)
    pci_test_device.write_u32(bar_address1 + 8, 1);
    assert_eq!(pci_test_device.read_u32(bar_address1 + 8), 1);
    assert_eq!(pci_test_device.read_u32(bar_address1 + 12), 0);
    pci_test_device.write_u32(bar_address1 + 12, 0xffffffff);
    assert_eq!(
        pci_test_device.read_u32(bar_address1 + 12),
        VIRTIO_F_VERSION_1 | VIRTIO_F_ACCESS_PLATFORM | VIRTIO_F_RING_PACKED
    );
    // driver feature (bank 2)
    pci_test_device.write_u32(bar_address1 + 8, 2);
    assert_eq!(pci_test_device.read_u32(bar_address1 + 8), 2);
    assert_eq!(pci_test_device.read_u32(bar_address1 + 12), 0);
    pci_test_device.write_u32(bar_address1 + 12, 0xffffffff);
    assert_eq!(pci_test_device.read_u32(bar_address1 + 12), 0);
    // max queues and the msix vector for config changes
    assert_eq!(pci_test_device.read_u32(bar_address1 + 16), 0x1ffff);
    // queue index, config generation and device status
    assert_eq!(pci_test_device.read_u32(bar_address1 + 20), 0);
    // current queue size and msix vector
    assert_eq!(pci_test_device.read_u32(bar_address1 + 24), 0xffff0100);
    pci_test_device.write_u32(bar_address1 + 24, 0x20);
    assert_eq!(pci_test_device.read_u32(bar_address1 + 24), 0x20);
    // current queue enabled and notify offset
    assert_eq!(pci_test_device.read_u32(bar_address1 + 28), 0);
    pci_test_device.write_u32(bar_address1 + 28, 1);
    assert_eq!(pci_test_device.read_u32(bar_address1 + 28), 1);
    pci_test_device.write_u32(bar_address1 + 28, 0xffff);
    assert_eq!(pci_test_device.read_u32(bar_address1 + 28), 1);
    pci_test_device.write_u32(bar_address1 + 28, 0);
    assert_eq!(pci_test_device.read_u32(bar_address1 + 28), 0);
    // current queue descriptor table address (low)
    assert_eq!(pci_test_device.read_u32(bar_address1 + 32), 0);
    pci_test_device.write_u32(bar_address1 + 32, 0xffff);
    assert_eq!(pci_test_device.read_u32(bar_address1 + 32), 0xffff);
    // current queue descriptor table address (high)
    assert_eq!(pci_test_device.read_u32(bar_address1 + 36), 0);
    pci_test_device.write_u32(bar_address1 + 36, 1);
    assert_eq!(pci_test_device.read_u32(bar_address1 + 36), 1);
    // current queue available ring address (low)
    assert_eq!(pci_test_device.read_u32(bar_address1 + 40), 0);
    pci_test_device.write_u32(bar_address1 + 40, 0xeeee);
    assert_eq!(pci_test_device.read_u32(bar_address1 + 40), 0xeeee);
    // current queue available ring address (high)
    assert_eq!(pci_test_device.read_u32(bar_address1 + 44), 0);
    pci_test_device.write_u32(bar_address1 + 44, 2);
    assert_eq!(pci_test_device.read_u32(bar_address1 + 44), 2);
    // current queue used ring address (low)
    assert_eq!(pci_test_device.read_u32(bar_address1 + 48), 0);
    pci_test_device.write_u32(bar_address1 + 48, 0xdddd);
    assert_eq!(pci_test_device.read_u32(bar_address1 + 48), 0xdddd);
    // current queue used ring address (high)
    assert_eq!(pci_test_device.read_u32(bar_address1 + 52), 0);
    pci_test_device.write_u32(bar_address1 + 52, 3);
    assert_eq!(pci_test_device.read_u32(bar_address1 + 52), 3);
    // VIRTIO_PCI_CAP_NOTIFY_CFG notification register
    assert_eq!(pci_test_device.read_u32(bar_address1 + 56), 0);
    // VIRTIO_PCI_CAP_ISR_CFG register
    assert_eq!(pci_test_device.read_u32(bar_address1 + 60), 0);

    // switch to queue #1 (disabled, only one queue on this device)
    let queue_index: u16 = 1;
    pci_test_device
        .pci_device
        .mmio_write(bar_address1 + 22, &queue_index.to_le_bytes())
        .unwrap();
    assert_eq!(pci_test_device.read_u32(bar_address1 + 20), 1 << 16);
    // current queue size and msix vector
    assert_eq!(pci_test_device.read_u32(bar_address1 + 24), 0);
    pci_test_device.write_u32(bar_address1 + 24, 2);
    assert_eq!(pci_test_device.read_u32(bar_address1 + 24), 0);
    // current queue enabled and notify offset
    assert_eq!(pci_test_device.read_u32(bar_address1 + 28), 0);
    pci_test_device.write_u32(bar_address1 + 28, 1);
    assert_eq!(pci_test_device.read_u32(bar_address1 + 28), 0);
    // current queue descriptor table address (low)
    assert_eq!(pci_test_device.read_u32(bar_address1 + 32), 0);
    pci_test_device.write_u32(bar_address1 + 32, 0x10);
    assert_eq!(pci_test_device.read_u32(bar_address1 + 32), 0);
    // current queue descriptor table address (high)
    assert_eq!(pci_test_device.read_u32(bar_address1 + 36), 0);
    pci_test_device.write_u32(bar_address1 + 36, 0x10);
    assert_eq!(pci_test_device.read_u32(bar_address1 + 36), 0);
    // current queue available ring address (low)
    assert_eq!(pci_test_device.read_u32(bar_address1 + 40), 0);
    pci_test_device.write_u32(bar_address1 + 40, 0x10);
    assert_eq!(pci_test_device.read_u32(bar_address1 + 40), 0);
    // current queue available ring address (high)
    assert_eq!(pci_test_device.read_u32(bar_address1 + 44), 0);
    pci_test_device.write_u32(bar_address1 + 44, 0x10);
    assert_eq!(pci_test_device.read_u32(bar_address1 + 44), 0);
    // current queue used ring address (low)
    assert_eq!(pci_test_device.read_u32(bar_address1 + 48), 0);
    pci_test_device.write_u32(bar_address1 + 48, 0x10);
    assert_eq!(pci_test_device.read_u32(bar_address1 + 48), 0);
    // current queue used ring address (high)
    assert_eq!(pci_test_device.read_u32(bar_address1 + 52), 0);
    pci_test_device.write_u32(bar_address1 + 52, 0x10);
    assert_eq!(pci_test_device.read_u32(bar_address1 + 52), 0);
}

async fn verify_queue_simple_inner(mut guest: VirtioTestGuest) {
    let base_addr = guest.get_queue_descriptor_backing_memory_address(0);
    let (tx, mut rx) = mesh::mpsc_channel();
    let event = Event::new();
    let mut queues = guest.create_direct_queues(|i| {
        let tx = tx.clone();
        CreateDirectQueueParams {
            process_work: Box::new(
                move |queue: &mut VirtioQueue, work: VirtioQueueCallbackWork| {
                    assert_eq!(work.payload.len(), 1);
                    assert_eq!(work.payload[0].length, 0x1000);
                    match work.payload[0].address {
                        addr if addr == base_addr => queue.complete(work, 123),
                        addr if addr == base_addr + 0x1000 => queue.complete(work, 456),
                        _ => panic!("Unexpected address {}", work.payload[0].address),
                    }
                },
            ),
            notify: Interrupt::from_fn(move || {
                tx.send(i as usize);
            }),
            event: event.clone(),
        }
    });

    guest.add_to_avail_queue(0);
    guest.add_to_avail_queue(0);
    event.signal();
    must_recv_in_timeout(&mut rx, Duration::from_millis(100)).await;
    let (desc, len) = guest.get_next_completed(0).unwrap();
    assert_eq!(desc, 0u16);
    assert_eq!(len, 123);
    let (desc, len) = match guest.get_next_completed(0) {
        Some(v) => v,
        None => {
            must_recv_in_timeout(&mut rx, Duration::from_millis(100)).await;
            guest.get_next_completed(0).unwrap()
        }
    };
    assert_eq!(desc, 1u16);
    assert_eq!(len, 456);
    assert_eq!(guest.get_next_completed(0).is_none(), true);
    queues[0].stop().await;
}

#[async_test]
async fn verify_split_queue_simple(driver: DefaultDriver) {
    let test_mem = VirtioTestMemoryAccess::new();
    verify_queue_simple_inner(VirtioTestGuest::new_split(&driver, &test_mem, 1, 2, true)).await;
}
#[async_test]
async fn verify_packed_queue_simple(driver: DefaultDriver) {
    let test_mem = VirtioTestMemoryAccess::new();
    verify_queue_simple_inner(VirtioTestGuest::new_packed(&driver, &test_mem, 1, 2, true)).await;
}

async fn verify_queue_simple_interrupt_control_inner(mut guest: VirtioTestGuest, with_index: bool) {
    const COMPLETION_TIMEOUT: Duration = Duration::from_secs(5);

    let (tx, mut rx) = mesh::mpsc_channel();
    let (completed, mut completions) = mesh::mpsc_channel();
    let event = Event::new();
    let mut queues = guest.create_direct_queues(|i| {
        let tx = tx.clone();
        let completed = completed.clone();
        CreateDirectQueueParams {
            process_work: Box::new(
                move |queue: &mut VirtioQueue, work: VirtioQueueCallbackWork| {
                    assert_eq!(work.payload.len(), 1);
                    assert_eq!(work.payload[0].length, 0x1000);
                    queue.complete(work, 123);
                    completed.send(());
                },
            ),
            notify: Interrupt::from_fn(move || {
                tx.send(i as usize);
            }),
            event: event.clone(),
        }
    });

    // interrupt on a specific descriptor
    if with_index {
        guest.enable_interrupt(0, Some(1));
        guest.add_to_avail_queue(0);
        event.signal();
        must_recv_in_timeout(&mut completions, COMPLETION_TIMEOUT).await;
        assert!(matches!(rx.try_recv(), Err(mesh::TryRecvError::Empty)));
        guest.add_to_avail_queue(0);
        event.signal();
        must_recv_in_timeout(&mut completions, COMPLETION_TIMEOUT).await;
        assert_eq!(rx.try_recv().unwrap(), 0);
        assert!(matches!(rx.try_recv(), Err(mesh::TryRecvError::Empty)));

        let (_, len) = guest.get_next_completed(0).unwrap();
        assert_eq!(len, 123);
        let (_, len) = guest.get_next_completed(0).unwrap();
        assert_eq!(len, 123);
        assert_eq!(guest.get_next_completed(0).is_none(), true);
    }
    // always interrupt
    guest.enable_interrupt(0, None);
    guest.add_to_avail_queue(0);
    event.signal();
    must_recv_in_timeout(&mut completions, COMPLETION_TIMEOUT).await;
    assert_eq!(rx.try_recv().unwrap(), 0);
    assert!(matches!(rx.try_recv(), Err(mesh::TryRecvError::Empty)));
    let (_, len) = guest.get_next_completed(0).unwrap();
    assert_eq!(len, 123);
    assert_eq!(guest.get_next_completed(0).is_none(), true);

    // never interrupt
    guest.disable_interrupt(0);
    guest.add_to_avail_queue(0);
    guest.add_to_avail_queue(0);
    event.signal();
    must_recv_in_timeout(&mut completions, COMPLETION_TIMEOUT).await;
    must_recv_in_timeout(&mut completions, COMPLETION_TIMEOUT).await;
    assert!(matches!(rx.try_recv(), Err(mesh::TryRecvError::Empty)));
    let (_, len) = guest.get_next_completed(0).unwrap();
    assert_eq!(len, 123);
    let (_, len) = guest.get_next_completed(0).unwrap();
    assert_eq!(len, 123);

    queues[0].stop().await;
}

#[async_test]
async fn verify_split_queue_simple_interrupt_control(driver: DefaultDriver) {
    let test_mem = VirtioTestMemoryAccess::new();
    verify_queue_simple_interrupt_control_inner(
        VirtioTestGuest::new_split(&driver, &test_mem, 1, 4, false),
        false,
    )
    .await;
}
#[async_test]
async fn verify_split_queue_simple_interrupt_control_with_index(driver: DefaultDriver) {
    let test_mem = VirtioTestMemoryAccess::new();
    verify_queue_simple_interrupt_control_inner(
        VirtioTestGuest::new_split(&driver, &test_mem, 1, 4, true),
        true,
    )
    .await;
}
#[async_test]
async fn verify_packed_queue_simple_interrupt_control(driver: DefaultDriver) {
    let test_mem = VirtioTestMemoryAccess::new();
    verify_queue_simple_interrupt_control_inner(
        VirtioTestGuest::new_packed(&driver, &test_mem, 1, 4, false),
        false,
    )
    .await;
}
#[async_test]
async fn verify_packed_queue_simple_interrupt_control_with_index(driver: DefaultDriver) {
    let test_mem = VirtioTestMemoryAccess::new();
    verify_queue_simple_interrupt_control_inner(
        VirtioTestGuest::new_packed(&driver, &test_mem, 1, 4, true),
        true,
    )
    .await;
}

async fn verify_queue_indirect_inner(mut guest: VirtioTestGuest) {
    let base_addr = guest.get_queue_descriptor_backing_memory_address(0);
    let (tx, mut rx) = mesh::mpsc_channel();
    let event = Event::new();
    let mut queues = guest.create_direct_queues(|i| {
        let tx = tx.clone();
        CreateDirectQueueParams {
            process_work: Box::new(
                move |queue: &mut VirtioQueue, work: VirtioQueueCallbackWork| {
                    assert_eq!(work.payload.len(), 1);
                    assert_eq!(work.payload[0].length, 0x1000);
                    match work.payload[0].address {
                        0xffffffff00000000u64 => queue.complete(work, 123),
                        addr if addr == base_addr + 0x1000 => queue.complete(work, 456),
                        _ => panic!("Unexpected address {}", work.payload[0].address),
                    }
                },
            ),
            notify: Interrupt::from_fn(move || {
                tx.send(i as usize);
            }),
            event: event.clone(),
        }
    });

    guest.add_indirect_to_avail_queue(0);
    guest.add_to_avail_queue(0);
    event.signal();
    must_recv_in_timeout(&mut rx, Duration::from_millis(100)).await;
    let (desc, len) = guest.get_next_completed(0).unwrap();
    assert_eq!(desc, 0u16);
    assert_eq!(len, 123);
    let (desc, len) = match guest.get_next_completed(0) {
        Some(v) => v,
        None => {
            must_recv_in_timeout(&mut rx, Duration::from_millis(100)).await;
            guest.get_next_completed(0).unwrap()
        }
    };
    assert_eq!(desc, 1u16);
    assert_eq!(len, 456);
    assert_eq!(guest.get_next_completed(0).is_none(), true);
    queues[0].stop().await;
}

#[async_test]
async fn verify_split_queue_indirect(driver: DefaultDriver) {
    let test_mem = VirtioTestMemoryAccess::new();
    verify_queue_indirect_inner(VirtioTestGuest::new_split(&driver, &test_mem, 1, 2, true)).await;
}
#[async_test]
async fn verify_packed_queue_indirect(driver: DefaultDriver) {
    let test_mem = VirtioTestMemoryAccess::new();
    verify_queue_indirect_inner(VirtioTestGuest::new_packed(&driver, &test_mem, 1, 2, true)).await;
}

async fn verify_queue_linked_inner(mut guest: VirtioTestGuest) {
    let (tx, mut rx) = mesh::mpsc_channel();
    let base_address = guest.get_queue_descriptor_backing_memory_address(0);
    let event = Event::new();
    let mut queues = guest.create_direct_queues(|i| {
        let tx = tx.clone();
        CreateDirectQueueParams {
            process_work: Box::new(
                move |queue: &mut VirtioQueue, work: VirtioQueueCallbackWork| {
                    if work.payload.len() == 3 {
                        for i in 0..work.payload.len() {
                            assert_eq!(work.payload[i].address, base_address + 0x1000 * i as u64);
                            assert_eq!(work.payload[i].length, 0x1000);
                        }
                        queue.complete(work, 123);
                    } else {
                        assert_eq!(work.payload.len(), 1);
                        queue.complete(work, 456);
                    }
                },
            ),
            notify: Interrupt::from_fn(move || {
                tx.send(i as usize);
            }),
            event: event.clone(),
        }
    });

    guest.add_linked_to_avail_queue(0, 3);
    guest.add_to_avail_queue(0);
    event.signal();
    must_recv_in_timeout(&mut rx, Duration::from_millis(100)).await;
    let (desc, len) = guest.get_next_completed(0).unwrap();
    assert_eq!(desc, 0u16);
    assert_eq!(len, 123);
    let (desc, len) = match guest.get_next_completed(0) {
        Some(v) => v,
        None => {
            must_recv_in_timeout(&mut rx, Duration::from_millis(100)).await;
            guest.get_next_completed(0).unwrap()
        }
    };
    assert_eq!(desc, 3u16);
    assert_eq!(len, 456);
    assert_eq!(guest.get_next_completed(0).is_none(), true);
    queues[0].stop().await;
}

#[async_test]
async fn verify_split_queue_linked(driver: DefaultDriver) {
    let test_mem = VirtioTestMemoryAccess::new();
    verify_queue_linked_inner(VirtioTestGuest::new_split(&driver, &test_mem, 1, 8, true)).await;
}
#[async_test]
async fn verify_packed_queue_linked(driver: DefaultDriver) {
    let test_mem = VirtioTestMemoryAccess::new();
    verify_queue_linked_inner(VirtioTestGuest::new_packed(&driver, &test_mem, 1, 8, true)).await;
}
/// A packed linked chain that starts near the end of the ring and wraps to
/// the beginning (indices 2 → 3 → 0 in a queue_size=4 ring). Without
/// correct index wrapping in `descriptor()`, the NEXT index after 3 would
/// be 4 (out of bounds) instead of 0.
#[async_test]
async fn verify_packed_queue_linked_wrapping(driver: DefaultDriver) {
    let test_mem = VirtioTestMemoryAccess::new();
    let queue_size = 4u16;
    let mut guest = VirtioTestGuest::new_packed(&driver, &test_mem, 1, queue_size, true);

    let (tx, mut rx) = mesh::mpsc_channel();
    let event = Event::new();
    let mut queues = guest.create_direct_queues(|i| {
        let tx = tx.clone();
        CreateDirectQueueParams {
            process_work: Box::new(
                move |queue: &mut VirtioQueue, work: VirtioQueueCallbackWork| {
                    let len = work.payload.len() as u32;
                    queue.complete(work, len);
                },
            ),
            notify: Interrupt::from_fn(move || {
                tx.send(i as usize);
            }),
            event: event.clone(),
        }
    });

    // Submit and complete 2 single descriptors to advance the packed ring
    // cursor to index 2.
    for _ in 0..2 {
        guest.add_to_avail_queue(0);
        event.signal();
        must_recv_in_timeout(&mut rx, Duration::from_millis(100)).await;
        guest.get_next_completed(0).unwrap();
    }

    // Submit a 3-descriptor linked chain starting at index 2.
    // The chain wraps: 2 → 3 → 0.
    guest.add_linked_to_avail_queue(0, 3);
    event.signal();
    must_recv_in_timeout(&mut rx, Duration::from_millis(100)).await;
    let (desc, len) = guest.get_next_completed(0).unwrap();
    assert_eq!(desc, 2);
    assert_eq!(len, 3);

    queues[0].stop().await;
}

/// Verify that packed indirect descriptors ignore the NEXT flag. Per the
/// virtio spec, packed indirect descriptors consume all entries based on
/// the buffer length, not the NEXT flag. If the device checks NEXT before
/// checking `active_indirect_len`, a stale or malicious NEXT flag on the
/// last indirect descriptor could cause out-of-bounds access or incorrect
/// chaining using the primary ring size instead of the indirect table size.
#[async_test]
async fn verify_packed_indirect_ignores_next_flag(driver: DefaultDriver) {
    let test_mem = VirtioTestMemoryAccess::new();
    let queue_size = 8u16;
    let mut guest = VirtioTestGuest::new_packed(&driver, &test_mem, 1, queue_size, true);

    let (tx, mut rx) = mesh::mpsc_channel();
    let event = Event::new();
    let mut queues = guest.create_direct_queues(|i| {
        let tx = tx.clone();
        CreateDirectQueueParams {
            process_work: Box::new(
                move |queue: &mut VirtioQueue, work: VirtioQueueCallbackWork| {
                    let len = work.payload.len() as u32;
                    queue.complete(work, len);
                },
            ),
            notify: Interrupt::from_fn(move || {
                tx.send(i as usize);
            }),
            event: event.clone(),
        }
    });

    // Submit an indirect descriptor chain of 3 entries, but set the NEXT
    // flag on the last indirect descriptor. The device should still see
    // exactly 3 payload entries, because packed indirect tables are sized
    // by buffer length, not the NEXT flag.
    let buffer_addr = guest.get_queue_descriptor_backing_memory_address(0);
    let indirect_count: u16 = 3;
    for i in 0..indirect_count {
        let base = buffer_addr + 0x10 * i as u64;
        let indirect_buffer_addr = 0xffffffff00000000u64 + 0x1000 * i as u64;
        // physical address
        test_mem.modify_memory_map(base, &indirect_buffer_addr.to_le_bytes(), false);
        // length
        test_mem.modify_memory_map(base + 8, &0x1000u32.to_le_bytes(), false);
        // buffer_id (ignored for indirect)
        test_mem.modify_memory_map(base + 12, &0u16.to_le_bytes(), false);
        // Set the NEXT flag on ALL indirect descriptors, including the last.
        // The device must ignore this flag for packed indirect descriptors.
        let flags = DescriptorFlags::new().with_next(true);
        test_mem.modify_memory_map(base + 14, &flags.into_bits().to_le_bytes(), false);
    }

    guest.make_packed_descriptors_available(
        0,
        vec![DescriptorFlags::new().with_indirect(true)],
        Some(indirect_count as u32),
    );
    event.signal();
    must_recv_in_timeout(&mut rx, Duration::from_millis(100)).await;
    let (desc, len) = guest.get_next_completed(0).unwrap();
    assert_eq!(desc, 0);
    // Must be exactly 3 payload entries (not more from following NEXT).
    assert_eq!(len, 3);

    queues[0].stop().await;
}

/// Verify that packed queues work with a non-power-of-two queue size.
/// The virtio spec (§2.8.10.1) does not require packed queue sizes to be
/// powers of two, unlike split queues (§2.7.1).
#[async_test]
async fn verify_packed_queue_non_power_of_two(driver: DefaultDriver) {
    let test_mem = VirtioTestMemoryAccess::new();
    let queue_size = 6u16;
    let mut guest = VirtioTestGuest::new_packed(&driver, &test_mem, 1, queue_size, true);

    let (tx, mut rx) = mesh::mpsc_channel();
    let event = Event::new();
    let mut queues = guest.create_direct_queues(|i| {
        let tx = tx.clone();
        CreateDirectQueueParams {
            process_work: Box::new(
                move |queue: &mut VirtioQueue, work: VirtioQueueCallbackWork| {
                    let len = work.payload.len() as u32;
                    queue.complete(work, len);
                },
            ),
            notify: Interrupt::from_fn(move || {
                tx.send(i as usize);
            }),
            event: event.clone(),
        }
    });

    // Submit and complete 4 single descriptors to advance the cursor to
    // index 4.
    for _ in 0..4 {
        guest.add_to_avail_queue(0);
        event.signal();
        must_recv_in_timeout(&mut rx, Duration::from_millis(100)).await;
        guest.get_next_completed(0).unwrap();
    }

    // Submit a 3-descriptor linked chain starting at index 4.
    // The chain wraps: 4 → 5 → 0.
    guest.add_linked_to_avail_queue(0, 3);
    event.signal();
    must_recv_in_timeout(&mut rx, Duration::from_millis(100)).await;
    let (desc, len) = guest.get_next_completed(0).unwrap();
    assert_eq!(desc, 4);
    assert_eq!(len, 3);

    queues[0].stop().await;
}

async fn verify_queue_indirect_linked_inner(mut guest: VirtioTestGuest) {
    let (tx, mut rx) = mesh::mpsc_channel();
    let event = Event::new();
    let mut queues = guest.create_direct_queues(|i| {
        let tx = tx.clone();
        CreateDirectQueueParams {
            process_work: Box::new(
                move |queue: &mut VirtioQueue, work: VirtioQueueCallbackWork| {
                    if work.payload.len() == 3 {
                        for i in 0..work.payload.len() {
                            assert_eq!(
                                work.payload[i].address,
                                0xffffffff00000000u64 + 0x1000 * i as u64
                            );
                            assert_eq!(work.payload[i].length, 0x1000);
                        }
                        queue.complete(work, 123);
                    } else {
                        assert_eq!(work.payload.len(), 1);
                        queue.complete(work, 456);
                    }
                },
            ),
            notify: Interrupt::from_fn(move || {
                tx.send(i as usize);
            }),
            event: event.clone(),
        }
    });

    guest.add_indirect_linked_to_avail_queue(0, 3);
    guest.add_to_avail_queue(0);
    event.signal();
    must_recv_in_timeout(&mut rx, Duration::from_millis(100)).await;
    let (desc, len) = guest.get_next_completed(0).unwrap();
    assert_eq!(desc, 0u16);
    assert_eq!(len, 123);
    let (desc, len) = match guest.get_next_completed(0) {
        Some(v) => v,
        None => {
            must_recv_in_timeout(&mut rx, Duration::from_millis(100)).await;
            guest.get_next_completed(0).unwrap()
        }
    };
    assert_eq!(desc, 1u16);
    assert_eq!(len, 456);
    assert_eq!(guest.get_next_completed(0).is_none(), true);
    queues[0].stop().await;
}

#[async_test]
async fn verify_split_queue_indirect_linked(driver: DefaultDriver) {
    let test_mem = VirtioTestMemoryAccess::new();
    verify_queue_indirect_linked_inner(VirtioTestGuest::new_split(&driver, &test_mem, 1, 8, true))
        .await;
}
#[async_test]
async fn verify_packed_queue_indirect_linked(driver: DefaultDriver) {
    let test_mem = VirtioTestMemoryAccess::new();
    verify_queue_indirect_linked_inner(VirtioTestGuest::new_packed(&driver, &test_mem, 1, 8, true))
        .await;
}

async fn verify_queue_avail_rollover_inner(mut guest: VirtioTestGuest) {
    let base_addr = guest.get_queue_descriptor_backing_memory_address(0);
    let (tx, mut rx) = mesh::mpsc_channel();
    let event = Event::new();
    let mut queues = guest.create_direct_queues(|i| {
        let tx = tx.clone();
        CreateDirectQueueParams {
            process_work: Box::new(
                move |queue: &mut VirtioQueue, work: VirtioQueueCallbackWork| {
                    assert_eq!(work.payload.len(), 1);
                    assert_eq!(work.payload[0].length, 0x1000);
                    if work.payload[0].address == base_addr {
                        queue.complete(work, 123);
                    } else if work.payload[0].address == base_addr + 0x1000 {
                        queue.complete(work, 456);
                    } else {
                        panic!(
                            "Unexpected descriptor address {:x}",
                            work.payload[0].address
                        );
                    }
                },
            ),
            notify: Interrupt::from_fn(move || {
                tx.send(i as usize);
            }),
            event: event.clone(),
        }
    });

    for _ in 0..3 {
        guest.add_to_avail_queue(0);
        event.signal();
        must_recv_in_timeout(&mut rx, Duration::from_millis(100)).await;
        let (desc, len) = guest.get_next_completed(0).unwrap();
        if desc == 0 {
            assert_eq!(len, 123);
        } else if desc == 1 {
            assert_eq!(len, 456);
        } else {
            panic!("Unexpected descriptor index");
        }
        assert_eq!(guest.get_next_completed(0).is_none(), true);
    }

    queues[0].stop().await;
}

#[async_test]
async fn verify_split_queue_avail_rollover(driver: DefaultDriver) {
    let test_mem = VirtioTestMemoryAccess::new();
    verify_queue_avail_rollover_inner(VirtioTestGuest::new_split(&driver, &test_mem, 1, 2, true))
        .await;
}
#[async_test]
async fn verify_packed_queue_avail_rollover(driver: DefaultDriver) {
    let test_mem = VirtioTestMemoryAccess::new();
    verify_queue_avail_rollover_inner(VirtioTestGuest::new_packed(&driver, &test_mem, 1, 2, true))
        .await;
}

async fn verify_multi_queue_inner(mut guest: VirtioTestGuest) {
    let (tx, mut rx) = mesh::mpsc_channel();
    let events = (0..guest.num_queues)
        .map(|_| Event::new())
        .collect::<Vec<_>>();
    let mut queues = guest.create_direct_queues(|queue_index| {
        let tx = tx.clone();
        let base_addr = guest.get_queue_descriptor_backing_memory_address(queue_index);
        CreateDirectQueueParams {
            process_work: Box::new(
                move |queue: &mut VirtioQueue, work: VirtioQueueCallbackWork| {
                    assert_eq!(work.payload.len(), 1);
                    assert_eq!(work.payload[0].address, base_addr);
                    assert_eq!(work.payload[0].length, 0x1000);
                    queue.complete(work, 123 * queue_index as u32);
                },
            ),
            notify: Interrupt::from_fn(move || {
                tx.send(queue_index as usize);
            }),
            event: events[queue_index as usize].clone(),
        }
    });

    for (i, event) in events.iter().enumerate() {
        let queue_index = i as u16;
        guest.add_to_avail_queue(queue_index);
        event.signal();
    }
    // wait for all queue processing to finish
    for _ in 0..guest.num_queues {
        must_recv_in_timeout(&mut rx, Duration::from_millis(100)).await;
    }
    // check results
    for queue_index in 0..guest.num_queues {
        let (desc, len) = guest.get_next_completed(queue_index).unwrap();
        assert_eq!(desc, 0u16);
        assert_eq!(len, 123 * queue_index as u32);
    }
    // verify no extraneous completions
    for (i, queue) in queues.iter_mut().enumerate() {
        let queue_index = i as u16;
        assert_eq!(guest.get_next_completed(queue_index).is_none(), true);
        queue.stop().await;
    }
}

#[async_test]
async fn verify_split_multi_queue(driver: DefaultDriver) {
    let test_mem = VirtioTestMemoryAccess::new();
    let guest = VirtioTestGuest::new_split(&driver, &test_mem, 5, 2, true);
    verify_multi_queue_inner(guest).await;
}
#[async_test]
async fn verify_packed_multi_queue(driver: DefaultDriver) {
    let test_mem = VirtioTestMemoryAccess::new();
    let guest = VirtioTestGuest::new_packed(&driver, &test_mem, 5, 2, true);
    verify_multi_queue_inner(guest).await;
}

fn take_mmio_interrupt_status(dev: &mut VirtioMmioDevice, mask: u32) -> u32 {
    let mut v = [0; 4];
    dev.mmio_read(96, &mut v).unwrap();
    dev.mmio_write(100, &mask.to_ne_bytes()).unwrap();
    u32::from_ne_bytes(v)
}

async fn expect_mmio_interrupt(
    dev: &mut VirtioMmioDevice,
    target: &TestLineInterruptTarget,
    mask: u32,
    multiple_expected: bool,
) {
    poll_fn(|cx| target.poll_high(cx, 0)).await;
    let v = take_mmio_interrupt_status(dev, mask);
    assert_eq!(v & mask, mask);
    assert!(multiple_expected || !target.is_high(0));
}

async fn verify_device_queue_simple_inner(
    test_mem: Arc<VirtioTestMemoryAccess>,
    mut guest: VirtioTestGuest,
    features: VirtioDeviceFeatures,
) {
    let doorbell_registration: Arc<dyn DoorbellRegistration> = test_mem.clone();
    let mem = guest.mem();
    let target = TestLineInterruptTarget::new_arc();
    let interrupt = LineInterrupt::new_with_target("test", target.clone(), 0);
    let base_addr = guest.get_queue_descriptor_backing_memory_address(0);
    let queue_work = Arc::new(
        move |_: u16, queue: &mut VirtioQueue, work: VirtioQueueCallbackWork| {
            assert_eq!(work.payload.len(), 1);
            assert_eq!(work.payload[0].address, base_addr);
            assert_eq!(work.payload[0].length, 0x1000);
            queue.complete(work, 123);
        },
    );
    let driver_source = VmTaskDriverSource::new(SingleDriverBackend::new(guest.driver()));
    let control = VirtioDeviceControl::new();
    let mut dev = VirtioMmioDevice::new(
        Box::new(TestDevice::new(
            &driver_source,
            control.clone(),
            DeviceTraits {
                device_id: VirtioDeviceType::CONSOLE,
                device_features: features,
                max_queues: 1,
                device_register_length: 0,
                ..Default::default()
            },
            Some(queue_work),
        )),
        control,
        &driver_source.simple(),
        mem.clone(),
        interrupt,
        Some(doorbell_registration),
        0,
        1,
    )
    .unwrap();

    dev.start();
    guest.setup_chipset_device(&mut dev, features).await;

    guest.add_to_avail_queue(0);
    // notify device
    dev.write_u32(80, 0);
    expect_mmio_interrupt(
        &mut dev,
        &target,
        VIRTIO_MMIO_INTERRUPT_STATUS_USED_BUFFER,
        false,
    )
    .await;
    let (desc, len) = guest.get_next_completed(0).unwrap();
    assert_eq!(desc, 0u16);
    assert_eq!(len, 123);
    assert_eq!(guest.get_next_completed(0).is_none(), true);
    // reset the device
    dev.write_u32(112, 0);
    drop(dev);
}

#[async_test]
async fn verify_device_split_queue_simple(driver: DefaultDriver) {
    let test_mem = VirtioTestMemoryAccess::new();
    let guest = VirtioTestGuest::new_split(&driver, &test_mem, 1, 2, true);
    let features = VirtioDeviceFeatures::new()
        .with_bank(0, VIRTIO_F_RING_EVENT_IDX | 2)
        .with_bank(1, VIRTIO_F_VERSION_1);
    verify_device_queue_simple_inner(test_mem, guest, features).await;
}
#[async_test]
async fn verify_device_packed_queue_simple(driver: DefaultDriver) {
    let test_mem = VirtioTestMemoryAccess::new();
    let guest = VirtioTestGuest::new_packed(&driver, &test_mem, 1, 2, true);
    let features = VirtioDeviceFeatures::new()
        .with_bank(0, VIRTIO_F_RING_EVENT_IDX | 2)
        .with_bank(1, VIRTIO_F_VERSION_1 | VIRTIO_F_RING_PACKED);
    verify_device_queue_simple_inner(test_mem, guest, features).await;
}

async fn verify_device_multi_queue_inner(
    test_mem: Arc<VirtioTestMemoryAccess>,
    mut guest: VirtioTestGuest,
    num_queues: u16,
    features: VirtioDeviceFeatures,
) {
    let doorbell_registration: Arc<dyn DoorbellRegistration> = test_mem.clone();
    let mem = guest.mem();
    let target = TestLineInterruptTarget::new_arc();
    let interrupt = LineInterrupt::new_with_target("test", target.clone(), 0);
    let base_addr: Vec<_> = (0..num_queues)
        .map(|i| guest.get_queue_descriptor_backing_memory_address(i))
        .collect();
    let queue_work = Arc::new(
        move |i: u16, queue: &mut VirtioQueue, work: VirtioQueueCallbackWork| {
            assert_eq!(work.payload.len(), 1);
            assert_eq!(work.payload[0].address, base_addr[i as usize]);
            assert_eq!(work.payload[0].length, 0x1000);
            queue.complete(work, 123 * i as u32);
        },
    );
    let driver_source = VmTaskDriverSource::new(SingleDriverBackend::new(guest.driver()));
    let control = VirtioDeviceControl::new();
    let mut dev = VirtioMmioDevice::new(
        Box::new(TestDevice::new(
            &driver_source,
            control.clone(),
            DeviceTraits {
                device_id: VirtioDeviceType::CONSOLE,
                device_features: features,
                max_queues: num_queues + 1,
                device_register_length: 0,
                ..Default::default()
            },
            Some(queue_work),
        )),
        control,
        &driver_source.simple(),
        mem.clone(),
        interrupt,
        Some(doorbell_registration),
        0,
        1,
    )
    .unwrap();
    dev.start();
    guest.setup_chipset_device(&mut dev, features).await;

    for i in 0..num_queues {
        guest.add_to_avail_queue(i);
        // notify device
        dev.write_u32(80, i as u32);
    }
    // check results
    for i in 0..num_queues {
        let (desc, len) = loop {
            if let Some(x) = guest.get_next_completed(i) {
                break x;
            }
            expect_mmio_interrupt(
                &mut dev,
                &target,
                VIRTIO_MMIO_INTERRUPT_STATUS_USED_BUFFER,
                i < (num_queues - 1),
            )
            .await;
        };
        assert_eq!(desc, 0u16);
        assert_eq!(len, 123 * i as u32);
    }
    // verify no extraneous completions
    for i in 0..num_queues {
        assert_eq!(guest.get_next_completed(i).is_none(), true);
    }
    // reset the device
    dev.write_u32(112, 0);
    drop(dev);
}

#[async_test]
async fn verify_device_split_multi_queue(driver: DefaultDriver) {
    let num_queues = 5;
    let test_mem = VirtioTestMemoryAccess::new();
    let guest = VirtioTestGuest::new_split(&driver, &test_mem, num_queues, 2, true);
    let features = VirtioDeviceFeatures::new()
        .with_bank(0, VIRTIO_F_RING_EVENT_IDX | 2)
        .with_bank(1, VIRTIO_F_VERSION_1);
    verify_device_multi_queue_inner(test_mem, guest, num_queues, features).await;
}
#[async_test]
async fn verify_device_packed_multi_queue(driver: DefaultDriver) {
    let num_queues = 5;
    let test_mem = VirtioTestMemoryAccess::new();
    let guest = VirtioTestGuest::new_packed(&driver, &test_mem, num_queues, 2, true);
    let features = VirtioDeviceFeatures::new()
        .with_bank(0, VIRTIO_F_RING_EVENT_IDX | 2)
        .with_bank(1, VIRTIO_F_VERSION_1 | VIRTIO_F_RING_PACKED);
    verify_device_multi_queue_inner(test_mem, guest, num_queues, features).await;
}

async fn verify_device_multi_queue_pci_inner(
    test_mem: Arc<VirtioTestMemoryAccess>,
    mut guest: VirtioTestGuest,
    num_queues: u16,
    features: VirtioDeviceFeatures,
) {
    let driver = guest.driver();
    let base_addr: Vec<_> = (0..num_queues)
        .map(|i| guest.get_queue_descriptor_backing_memory_address(i))
        .collect();
    let mut dev = VirtioPciTestDevice::new(
        &driver,
        num_queues + 1,
        &test_mem,
        Some(Arc::new(move |i, queue: &mut VirtioQueue, work| {
            assert_eq!(work.payload.len(), 1);
            assert_eq!(work.payload[0].address, base_addr[i as usize]);
            assert_eq!(work.payload[0].length, 0x1000);
            queue.complete(work, 123 * i as u32);
        })),
    );

    guest.setup_pci_device(&mut dev, features).await;

    let mut timer = PolledTimer::new(&driver);

    // verify no spurious interrupts were delivered during setup
    assert!(dev.test_intc.get_next_interrupt().is_none());

    for i in 0..num_queues {
        guest.add_to_avail_queue(i);
        let address = pci_notification_address(&mut dev, i);
        if i.is_multiple_of(3) {
            dev.pci_device
                .mmio_write(address, &0u16.to_le_bytes())
                .unwrap();
        } else if i % 3 == 1 {
            dev.write_u32(address, 0);
        } else {
            let cap = find_pci_cfg_cap_offset(&mut dev.pci_device);
            for (offset, value) in [
                (4, 0),
                (8, (address - 0x10000000000) as u32),
                (12, 2),
                (16, 0),
            ] {
                dev.pci_device
                    .pci_cfg_write(
                        cap + offset,
                        ByteEnabledDwordWrite::with_all_bytes_enabled(value),
                    )
                    .unwrap();
            }
            let mut value = !0;
            dev.pci_device
                .pci_cfg_read(
                    cap + 16,
                    ByteEnabledDwordRead::with_all_bytes_enabled(&mut value),
                )
                .unwrap();
            assert_eq!(value, 0);
        }
    }
    // verify all queue processing finished
    timer.sleep(Duration::from_millis(100)).await;
    for _ in 0..num_queues {
        let delivered = dev.test_intc.get_next_interrupt();
        assert!(delivered.is_some());
    }
    // check results
    for i in 0..num_queues {
        let (desc, len) = guest.get_next_completed(i).unwrap();
        assert_eq!(desc, 0u16);
        assert_eq!(len, 123 * i as u32);
    }
    // verify no extraneous completions
    for i in 0..num_queues {
        assert_eq!(guest.get_next_completed(i).is_none(), true);
    }
    // reset the device (use write_u32 to bypass deferred IO)
    let current = dev.pci_device.read_u32(20);
    dev.pci_device.write_u32(20, current & !0xff);
    drop(dev);
}

#[async_test]
async fn verify_device_split_multi_queue_pci(driver: DefaultDriver) {
    let num_queues = 5;
    let test_mem = VirtioTestMemoryAccess::new();
    let guest = VirtioTestGuest::new_split(&driver, &test_mem, num_queues, 2, true);
    let features = VirtioDeviceFeatures::new()
        .with_bank(0, VIRTIO_F_RING_EVENT_IDX | 2)
        .with_bank(1, VIRTIO_F_VERSION_1);
    verify_device_multi_queue_pci_inner(test_mem, guest, num_queues, features).await;
}

async fn complete_pci_msix_request(
    guest: &mut VirtioTestGuest,
    dev: &mut VirtioPciTestDevice,
    completed: &mut mesh::Receiver<()>,
) {
    guest.add_to_avail_queue(0);
    let address = pci_notification_address(dev, 0);
    dev.write_u32(address, 0);
    must_recv_in_timeout(completed, Duration::from_secs(2)).await;
    assert_eq!(guest.get_next_completed(0).unwrap().1, 123);
    assert!(guest.get_next_completed(0).is_none());
}

#[async_test]
async fn pci_msix_vectors_unmapped_on_reset(driver: DefaultDriver) {
    fn assert_unmapped(dev: &mut VirtioPciDevice) {
        let config = dev.read_u32(16);
        assert_eq!(config as u16, 0xffff);
        for idx in 0..config >> 16 {
            dev.write_u32(20, idx << 16);
            assert_eq!(dev.read_u32(24) >> 16, 0xffff);
        }
    }

    let test_mem = VirtioTestMemoryAccess::new();
    let guest = VirtioTestGuest::new_split(&driver, &test_mem, 3, 4, true);
    let mut dev = VirtioPciTestDevice::new(&driver, 3, &test_mem, None);
    assert_unmapped(&mut dev.pci_device);

    dev.pci_device.write_u32(16, 0);
    for idx in 0..3 {
        dev.pci_device
            .write_u32(20, (idx << 16) | VIRTIO_ACKNOWLEDGE);
        dev.pci_device.write_u32(24, (idx << 16) | 4);
    }
    dev.pci_device.write_u32(20, 0);
    assert_unmapped(&mut dev.pci_device);

    guest
        .setup_pci_device(&mut dev, guest.queue_features())
        .await;
    dev.pci_device.write_u32(20, 0);
    dev.pci_device.stop().await;
    assert_unmapped(&mut dev.pci_device);

    dev.pci_device.start();
    guest
        .setup_pci_device(&mut dev, guest.queue_features())
        .await;
    dev.pci_device.reset().await;
    assert_unmapped(&mut dev.pci_device);
}

#[async_test]
async fn pci_live_queue_msix_mapping(driver: DefaultDriver) {
    const COMMON: u64 = 0x10000000000;
    const MSIX: u64 = 0x20000000000;
    const PBA: u64 = MSIX + 64 * 16;

    let test_mem = VirtioTestMemoryAccess::new();
    let mut guest = VirtioTestGuest::new_split(&driver, &test_mem, 1, 4, true);
    let (send, mut completed) = mesh::channel();
    let mut dev = VirtioPciTestDevice::new(
        &driver,
        1,
        &test_mem,
        Some(Arc::new(move |_, queue, work| {
            queue.complete(work, 123);
            send.send(());
        })),
    );
    guest
        .setup_pci_device(&mut dev, guest.queue_features())
        .await;

    complete_pci_msix_request(&mut guest, &mut dev, &mut completed).await;
    assert_eq!(dev.test_intc.get_next_interrupt(), Some((1, 0)));

    dev.write_u32(MSIX + 16 + 12, 1);
    dev.write_u32(MSIX + 63 * 16, 63);
    dev.write_u32(MSIX + 63 * 16 + 8, 63);
    dev.write_u32(MSIX + 63 * 16 + 12, 1);

    dev.pci_device
        .mmio_write(COMMON + 26, &0xffffu16.to_le_bytes())
        .unwrap();
    assert_eq!(dev.read_u32(COMMON + 24), 0xffff0004);
    complete_pci_msix_request(&mut guest, &mut dev, &mut completed).await;
    assert_eq!(dev.read_u32(PBA), 0);
    assert_eq!(dev.read_u32(PBA + 4), 0);

    dev.write_u32(COMMON + 24, (63 << 16) | 1);
    assert_eq!(dev.read_u32(COMMON + 24), (63 << 16) | 4);
    complete_pci_msix_request(&mut guest, &mut dev, &mut completed).await;
    assert_eq!(dev.read_u32(PBA), 0);
    assert_eq!(dev.read_u32(PBA + 4), 1 << 31);
    assert!(dev.test_intc.get_next_interrupt().is_none());
    dev.write_u32(MSIX + 63 * 16 + 12, 0);
    assert_eq!(dev.test_intc.get_next_interrupt(), Some((63, 63)));

    for vector in [64u16, 0xfffe, 0xffff] {
        dev.pci_device
            .mmio_write(COMMON + 26, &vector.to_le_bytes())
            .unwrap();
        assert_eq!(dev.read_u32(COMMON + 24), 0xffff0004);
        complete_pci_msix_request(&mut guest, &mut dev, &mut completed).await;
        assert_eq!(dev.read_u32(PBA), 0);
        assert_eq!(dev.read_u32(PBA + 4), 0);
        assert!(dev.test_intc.get_next_interrupt().is_none());
    }

    dev.pci_device
        .mmio_write(COMMON + 26, &0u16.to_le_bytes())
        .unwrap();
    assert_eq!(dev.read_u32(COMMON + 24), 4);
    complete_pci_msix_request(&mut guest, &mut dev, &mut completed).await;
    assert_eq!(dev.test_intc.get_next_interrupt(), Some((0, 0)));
    dev.pci_device.stop().await;
}

async fn verify_pci_queue_msix_lifecycle(driver: DefaultDriver, vector: u16) {
    use vmcore::save_restore::AsyncSaveRestore;

    const COMMON: u64 = 0x10000000000;
    const MSIX: u64 = 0x20000000000;

    let test_mem = VirtioTestMemoryAccess::new();
    let mut guest = VirtioTestGuest::new_split(&driver, &test_mem, 1, 4, true);
    let (send, mut completed) = mesh::channel();
    let work: TestDeviceQueueWorkFn = Arc::new(move |_, queue, work| {
        queue.complete(work, 123);
        send.send(());
    });
    let mut dev = VirtioPciTestDevice::new(&driver, 1, &test_mem, Some(work.clone()));
    guest
        .setup_pci_device(&mut dev, guest.queue_features())
        .await;
    dev.write_u32(MSIX + 63 * 16, 63);
    dev.write_u32(MSIX + 63 * 16 + 12, 0);
    dev.pci_device
        .mmio_write(COMMON + 26, &vector.to_le_bytes())
        .unwrap();

    dev.pci_device.stop().await;
    dev.pci_device.start();
    complete_pci_msix_request(&mut guest, &mut dev, &mut completed).await;
    let expected = (vector != 0xffff).then_some((63, 0));
    assert_eq!(dev.test_intc.get_next_interrupt(), expected);
    dev.pci_device.stop().await;
    let saved = dev.pci_device.save().await.unwrap();
    assert_eq!(saved.queues[0].msix_vector, vector);
    drop(dev);

    let mut dev = VirtioPciTestDevice::new(&driver, 1, &test_mem, Some(work));
    dev.pci_device.stop().await;
    dev.pci_device.restore(saved).await.unwrap();
    assert_eq!(dev.read_u32(COMMON + 24), (u32::from(vector) << 16) | 4);
    dev.write_u32(MSIX + 63 * 16, 63);
    dev.write_u32(MSIX + 63 * 16 + 12, 0);
    dev.pci_device.start();
    complete_pci_msix_request(&mut guest, &mut dev, &mut completed).await;
    assert_eq!(dev.test_intc.get_next_interrupt(), expected);

    dev.pci_device.reset().await;
    assert_eq!(dev.pci_device.read_u32(24) >> 16, 0xffff);
    assert_eq!(dev.pci_device.read_u32(16) as u16, 0xffff);
    let mut guest = VirtioTestGuest::new_split(&driver, &test_mem, 1, 4, true);
    dev.pci_device.start();
    guest
        .setup_pci_device(&mut dev, guest.queue_features())
        .await;
    complete_pci_msix_request(&mut guest, &mut dev, &mut completed).await;
    assert_eq!(dev.test_intc.get_next_interrupt(), Some((1, 0)));
    dev.pci_device.stop().await;
}

#[async_test]
async fn pci_queue_msix_unmapped_lifecycle(driver: DefaultDriver) {
    verify_pci_queue_msix_lifecycle(driver, 0xffff).await;
}

#[async_test]
async fn pci_queue_msix_remapped_lifecycle(driver: DefaultDriver) {
    verify_pci_queue_msix_lifecycle(driver, 63).await;
}

#[async_test]
async fn pci_queue_msix_stable_event(driver: DefaultDriver) {
    use vmcore::irqfd::IrqFd;
    use vmcore::irqfd::IrqFdRoute;
    use vmcore::save_restore::AsyncSaveRestore;

    struct Route {
        event: Event,
        mapping: Arc<Mutex<Option<(u64, u32)>>>,
    }

    impl IrqFdRoute for Route {
        fn event(&self) -> &Event {
            &self.event
        }

        fn enable(&self, address: u64, data: u32, _devid: Option<u32>) {
            *self.mapping.lock() = Some((address, data));
        }

        fn disable(&self) {
            *self.mapping.lock() = None;
        }
    }

    #[derive(Default)]
    struct Backend {
        mapping: Arc<Mutex<Option<(u64, u32)>>>,
        allocations: AtomicUsize,
    }

    impl IrqFd for Backend {
        fn new_irqfd_route(&self) -> anyhow::Result<Box<dyn IrqFdRoute>> {
            self.allocations.fetch_add(1, Ordering::Relaxed);
            Ok(Box::new(Route {
                event: Event::new(),
                mapping: self.mapping.clone(),
            }))
        }
    }

    const COMMON: u64 = 0x10000000000;
    const MSIX: u64 = 0x20000000000;
    const PBA: u64 = MSIX + 64 * 16;

    let backend = Arc::new(Backend::default());
    let test_mem = VirtioTestMemoryAccess::new();
    let guest = VirtioTestGuest::new_split(&driver, &test_mem, 1, 4, true);
    let mut dev = VirtioPciTestDevice::new(&driver, 1, &test_mem, None);
    dev.msi_conn.connect_irqfd(backend.clone());
    let interrupt = dev.pci_device.queue_interrupt(0);
    let (event, proxy) = interrupt.event_or_proxy(&driver).unwrap();
    assert!(proxy.is_none());
    assert_eq!(*backend.mapping.lock(), None);

    guest
        .setup_pci_device(&mut dev, guest.queue_features())
        .await;
    assert_eq!(*backend.mapping.lock(), Some((1, 0)));
    event.signal();
    assert!(
        dev.pci_device
            .queue_interrupt(0)
            .event()
            .unwrap()
            .try_wait()
    );

    dev.pci_device
        .mmio_write(COMMON + 26, &0xffffu16.to_le_bytes())
        .unwrap();
    assert_eq!(*backend.mapping.lock(), None);
    event.signal();
    assert_eq!(dev.read_u32(PBA), 0);
    assert_eq!(dev.read_u32(PBA + 4), 0);
    dev.write_u32(MSIX + 63 * 16, 63);
    dev.write_u32(MSIX + 63 * 16 + 8, 63);
    dev.write_u32(MSIX + 63 * 16 + 12, 0);
    dev.pci_device
        .mmio_write(COMMON + 26, &63u16.to_le_bytes())
        .unwrap();
    assert_eq!(*backend.mapping.lock(), Some((63, 63)));
    assert!(!event.try_wait());

    dev.write_u32(MSIX + 63 * 16 + 12, 1);
    assert_eq!(*backend.mapping.lock(), None);
    event.signal();
    assert_eq!(dev.read_u32(PBA + 4), 1 << 31);
    dev.write_u32(MSIX + 63 * 16 + 12, 0);
    assert_eq!(*backend.mapping.lock(), Some((63, 63)));
    assert_eq!(dev.test_intc.get_next_interrupt(), Some((63, 63)));
    dev.write_u32(MSIX + 63 * 16, 64);
    dev.write_u32(MSIX + 63 * 16 + 8, 64);
    assert_eq!(*backend.mapping.lock(), Some((64, 64)));

    dev.pci_device
        .pci_cfg_write(0x40, ByteEnabledDwordWrite::with_all_bytes_enabled(0))
        .unwrap();
    assert_eq!(*backend.mapping.lock(), None);
    dev.pci_device
        .pci_cfg_write(
            0x40,
            ByteEnabledDwordWrite::with_all_bytes_enabled(0x80000000),
        )
        .unwrap();
    assert_eq!(*backend.mapping.lock(), Some((64, 64)));

    dev.pci_device.stop().await;
    let saved = dev.pci_device.save().await.unwrap();
    dev.pci_device.start();
    dev.pci_device
        .mmio_write(COMMON + 26, &1u16.to_le_bytes())
        .unwrap();
    assert_eq!(*backend.mapping.lock(), Some((1, 0)));
    dev.pci_device.stop().await;
    dev.pci_device.restore(saved).await.unwrap();
    assert_eq!(*backend.mapping.lock(), Some((64, 64)));
    dev.pci_device.start();
    yield_now().await;
    let resumed = dev.pci_device.queue_interrupt(0);
    let (resumed_event, proxy) = resumed.event_or_proxy(&driver).unwrap();
    assert!(proxy.is_none());
    event.signal();
    assert!(resumed_event.try_wait());
    assert_eq!(backend.allocations.load(Ordering::Relaxed), 1);

    dev.pci_device.reset().await;
    assert_eq!(*backend.mapping.lock(), None);
    event.signal();
    dev.pci_device.start();
    guest
        .setup_pci_device(&mut dev, guest.queue_features())
        .await;
    assert_eq!(*backend.mapping.lock(), Some((1, 0)));
    assert!(!event.try_wait());
    assert!(dev.test_intc.get_next_interrupt().is_none());
    dev.pci_device.stop().await;
}

#[async_test]
async fn pci_queue_msix_software_event(driver: DefaultDriver) {
    use vmcore::save_restore::AsyncSaveRestore;

    async fn finish(dev: &mut VirtioPciTestDevice, result: IoResult) {
        match result {
            IoResult::Defer(mut token) => poll_fn(|cx| {
                dev.pci_device.poll_device(cx);
                token.poll_write(cx)
            })
            .await
            .unwrap(),
            result => result.unwrap(),
        }
    }

    const COMMON: u64 = 0x10000000000;
    const MSIX: u64 = 0x20000000000;
    const PBA: u64 = MSIX + 64 * 16;

    for host_reset in [false, true] {
        let mem = VirtioTestMemoryAccess::new();
        let guest = VirtioTestGuest::new_split(&driver, &mem, 1, 4, true);
        let mut dev = VirtioPciTestDevice::new(&driver, 1, &mem, None);
        guest
            .setup_pci_device(&mut dev, guest.queue_features())
            .await;
        let cap = find_pci_cfg_cap_offset(&mut dev.pci_device);
        dev.pci_device
            .pci_cfg_write(cap + 8, ByteEnabledDwordWrite::with_all_bytes_enabled(24))
            .unwrap();
        dev.pci_device
            .pci_cfg_write(cap + 12, ByteEnabledDwordWrite::with_all_bytes_enabled(4))
            .unwrap();
        dev.write_u32(MSIX + 16 + 12, 1);
        dev.write_u32(MSIX + 63 * 16, 63);
        dev.write_u32(MSIX + 63 * 16 + 8, 63);
        let interrupt = dev.pci_device.queue_interrupt(0);
        let (event, proxy) = interrupt.event_or_proxy(&driver).unwrap();
        assert!(proxy.is_none());
        PolledTimer::new(&driver)
            .sleep(Duration::from_millis(1))
            .await;

        event.signal();
        let result = dev
            .pci_device
            .mmio_write(COMMON + 24, &0xffff0001u32.to_le_bytes());
        finish(&mut dev, result).await;
        assert_eq!(dev.read_u32(COMMON + 24), 0xffff0004);
        assert_eq!(dev.read_u32(PBA), 2);
        assert!(!event.try_wait());

        yield_now().await;
        event.signal();
        let result = dev.pci_device.pci_cfg_write(
            cap + 16,
            ByteEnabledDwordWrite::with_all_bytes_enabled((63 << 16) | 1),
        );
        finish(&mut dev, result).await;
        assert_eq!(dev.read_u32(COMMON + 24), (63 << 16) | 4);
        assert_eq!(dev.read_u32(PBA + 4), 0);
        assert!(!event.try_wait());

        event.signal();
        for _ in 0..100 {
            if dev.read_u32(PBA + 4) != 0 {
                break;
            }
            PolledTimer::new(&driver)
                .sleep(Duration::from_millis(1))
                .await;
        }
        assert_eq!(dev.read_u32(PBA + 4), 1 << 31);
        dev.write_u32(MSIX + 63 * 16 + 12, 0);
        assert_eq!(dev.test_intc.get_next_interrupt(), Some((63, 63)));

        dev.pci_device.stop().await;
        let saved = dev.pci_device.save().await.unwrap();
        dev.pci_device.start();
        let result = dev.pci_device.mmio_write(COMMON + 26, &1u16.to_le_bytes());
        finish(&mut dev, result).await;
        dev.pci_device.stop().await;
        dev.pci_device.restore(saved).await.unwrap();
        assert_eq!(dev.read_u32(COMMON + 24), (63 << 16) | 4);
        dev.pci_device.start();
        yield_now().await;

        event.signal();
        let mut data = [0; 8];
        data[4..].copy_from_slice(&0xffff0001u32.to_le_bytes());
        let mut result = if host_reset {
            dev.pci_device.mmio_write(COMMON + 24, &data[4..])
        } else {
            dev.pci_device.mmio_write(COMMON + 20, &data)
        };
        if host_reset {
            dev.pci_device.reset().await;
        } else if let IoResult::Defer(token) = &mut result {
            let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
            dev.pci_device.poll_device(&mut cx);
            if dev.pci_device.read_u32(20) & VIRTIO_DRIVER_OK != 0 {
                assert!(token.poll_write(&mut cx).is_pending());
            }
        }
        finish(&mut dev, result).await;
        assert_eq!(dev.pci_device.read_u32(24) >> 16, 0xffff);
        assert_eq!(dev.pci_device.read_u32(20) & 0xff, 0);
        assert_eq!(dev.test_intc.get_next_interrupt(), Some((63, 63)));
        assert!(dev.test_intc.get_next_interrupt().is_none());
    }
}

#[async_test]
async fn verify_device_packed_multi_queue_pci(driver: DefaultDriver) {
    let num_queues = 5;
    let test_mem = VirtioTestMemoryAccess::new();
    let guest = VirtioTestGuest::new_packed(&driver, &test_mem, num_queues, 2, true);
    let features = VirtioDeviceFeatures::new()
        .with_bank(0, VIRTIO_F_RING_INDIRECT_DESC | VIRTIO_F_RING_EVENT_IDX | 2)
        .with_bank(1, VIRTIO_F_VERSION_1 | VIRTIO_F_RING_PACKED);
    verify_device_multi_queue_pci_inner(test_mem, guest, num_queues, features).await;
}

#[async_test]
async fn pci_notification_rejects_invalid_accesses(driver: DefaultDriver) {
    let test_mem = VirtioTestMemoryAccess::new();
    let guest = VirtioTestGuest::new_split(&driver, &test_mem, 2, 4, true);
    let mut dev = VirtioPciTestDevice::new(&driver, 2, &test_mem, None);
    guest
        .setup_pci_device(&mut dev, guest.queue_features())
        .await;
    let address = pci_notification_address(&mut dev, 1);
    assert!(matches!(
        dev.pci_device.mmio_write(address + 2, &[0; 2]),
        IoResult::Err(IoError::UnalignedAccess)
    ));
    for data in [&[0; 1][..], &[0; 8][..]] {
        assert!(matches!(
            dev.pci_device.mmio_write(address, data),
            IoResult::Err(IoError::InvalidAccessSize)
        ));
    }
    assert!(matches!(
        dev.pci_device.mmio_write(address + 4, &[0; 2]),
        IoResult::Err(IoError::InvalidRegister)
    ));
    dev.pci_device.stop().await;
}

#[async_test]
async fn verify_enable_failure_mmio_does_not_set_driver_ok(_driver: DefaultDriver) {
    let test_mem = VirtioTestMemoryAccess::new();
    let doorbell_registration: Arc<dyn DoorbellRegistration> = test_mem.clone();
    let interrupt = LineInterrupt::detached();

    let mut dev = VirtioMmioDevice::new(
        Box::new(FailingTestDevice {
            traits: DeviceTraits {
                device_id: VirtioDeviceType::CONSOLE,
                device_features: VirtioDeviceFeatures::new()
                    .with_bank(0, 2 | VIRTIO_F_RING_INDIRECT_DESC | VIRTIO_F_RING_EVENT_IDX),
                max_queues: 1,
                device_register_length: 0,
                ..Default::default()
            },
        }),
        VirtioDeviceControl::new(),
        &_driver,
        GuestMemory::empty(),
        interrupt,
        Some(doorbell_registration),
        0,
        1,
    )
    .unwrap();

    // Drive through ACKNOWLEDGE -> DRIVER -> FEATURES_OK -> DRIVER_OK
    ChangeDeviceState::start(&mut dev);
    dev.write_u32(112, VIRTIO_ACKNOWLEDGE);
    dev.write_u32(112, VIRTIO_DRIVER);
    dev.write_u32(36, 0);
    dev.write_u32(32, 2); // select matching features
    dev.write_u32(36, 1);
    dev.write_u32(32, VIRTIO_F_VERSION_1);
    write_status(&mut dev, 112, &VIRTIO_FEATURES_OK.to_le_bytes()).await;

    // Set up one queue
    dev.write_u32(48, 0); // queue select
    dev.write_u32(56, 16); // queue size
    dev.write_u32(68, 1); // queue enable

    // Attempt DRIVER_OK — enable() will fail
    dev.write_u32(112, VIRTIO_DRIVER_OK);
    yield_and_poll_device(&mut dev).await;

    // Device status should NOT have DRIVER_OK set
    let status = dev.read_u32(112);
    assert_eq!(
        status & VIRTIO_DRIVER_OK,
        0,
        "DRIVER_OK must not be set when enable() fails"
    );
}

#[async_test]
async fn verify_enable_failure_pci_does_not_set_driver_ok(_driver: DefaultDriver) {
    let test_mem = VirtioTestMemoryAccess::new();
    let doorbell_registration: Arc<dyn DoorbellRegistration> = test_mem.clone();
    let msi_conn = MsiConnection::new();

    let mut dev = VirtioPciDevice::new(
        Box::new(FailingTestDevice {
            traits: DeviceTraits {
                device_id: VirtioDeviceType::CONSOLE,
                device_features: VirtioDeviceFeatures::new()
                    .with_bank(0, 2 | VIRTIO_F_RING_INDIRECT_DESC | VIRTIO_F_RING_EVENT_IDX),
                max_queues: 1,
                device_register_length: 12,
                ..Default::default()
            },
        }),
        VirtioDeviceControl::new(),
        &_driver,
        GuestMemory::empty(),
        PciInterruptModel::Msix(&msi_conn.target()),
        Some(doorbell_registration),
        &mut ExternallyManagedMmioIntercepts,
        None,
    )
    .unwrap();

    let bar_address1: u64 = 0x10000000000;
    dev.pci_cfg_write(
        0x14,
        ByteEnabledDwordWrite::with_all_bytes_enabled((bar_address1 >> 32) as u32),
    )
    .unwrap();
    dev.pci_cfg_write(
        0x10,
        ByteEnabledDwordWrite::with_all_bytes_enabled(bar_address1 as u32),
    )
    .unwrap();

    let bar_address2: u64 = 0x20000000000;
    dev.pci_cfg_write(
        0x1c,
        ByteEnabledDwordWrite::with_all_bytes_enabled((bar_address2 >> 32) as u32),
    )
    .unwrap();
    dev.pci_cfg_write(
        0x18,
        ByteEnabledDwordWrite::with_all_bytes_enabled(bar_address2 as u32),
    )
    .unwrap();

    dev.pci_cfg_write(
        0x4,
        ByteEnabledDwordWrite::new(
            cfg_space::Command::new()
                .with_mmio_enabled(true)
                .into_bits() as u32,
            PciConfigByteEnable::LOW_WORD,
        ),
    )
    .unwrap();

    // Drive through ACKNOWLEDGE -> DRIVER -> FEATURES_OK
    ChangeDeviceState::start(&mut dev);
    let mut buf = [0u8; 1];
    buf[0] = VIRTIO_ACKNOWLEDGE as u8;
    dev.mmio_write(bar_address1 + 20, &buf).unwrap();
    buf[0] = VIRTIO_DRIVER as u8;
    dev.mmio_write(bar_address1 + 20, &buf).unwrap();
    // Select features
    let mut val;
    val = 0u32.to_le_bytes();
    dev.mmio_write(bar_address1 + 8, &val).unwrap();
    val = 2u32.to_le_bytes();
    dev.mmio_write(bar_address1 + 12, &val).unwrap();
    val = 1u32.to_le_bytes();
    dev.mmio_write(bar_address1 + 8, &val).unwrap();
    val = VIRTIO_F_VERSION_1.to_le_bytes();
    dev.mmio_write(bar_address1 + 12, &val).unwrap();
    buf[0] = VIRTIO_FEATURES_OK as u8;
    write_status(&mut dev, bar_address1 + 20, &buf).await;

    // Set up queue 0
    dev.mmio_write(bar_address1 + 22, &0u16.to_le_bytes())
        .unwrap(); // queue select
    dev.mmio_write(bar_address1 + 24, &16u16.to_le_bytes())
        .unwrap(); // queue size
    // Set up MSI for the queue
    dev.mmio_write(bar_address2, &0u64.to_le_bytes()).unwrap();
    dev.mmio_write(bar_address2 + 8, &0u32.to_le_bytes())
        .unwrap();
    dev.mmio_write(bar_address2 + 12, &0u32.to_le_bytes())
        .unwrap();
    let msix_vector: u16 = 1;
    let msix_addr = bar_address2 + 0x10 * msix_vector as u64;
    dev.mmio_write(msix_addr, &(msix_vector as u64).to_le_bytes())
        .unwrap();
    dev.mmio_write(msix_addr + 8, &0u32.to_le_bytes()).unwrap();
    dev.mmio_write(msix_addr + 12, &0u32.to_le_bytes()).unwrap();
    dev.mmio_write(bar_address1 + 26, &msix_vector.to_le_bytes())
        .unwrap();
    // Enable queue
    dev.mmio_write(bar_address1 + 28, &1u16.to_le_bytes())
        .unwrap();
    // Enable all MSI interrupts
    dev.pci_cfg_write(
        0x40,
        ByteEnabledDwordWrite::with_all_bytes_enabled(0x80000000),
    )
    .unwrap();

    // Attempt DRIVER_OK — enable() will fail (use write_u32 to bypass deferred IO)
    let current = dev.read_u32(20);
    dev.write_u32(20, (current & !0xff) | VIRTIO_DRIVER_OK);
    yield_and_poll_device(&mut dev).await;

    // Read back device status
    let status = dev.read_u32(20) & 0xff;
    assert_eq!(
        status & VIRTIO_DRIVER_OK,
        0,
        "DRIVER_OK must not be set when enable() fails"
    );
}

/// A linked chain using all queue_size descriptors (last has no NEXT flag)
/// must succeed — this is the maximum valid chain length per spec §2.7.5.3.1.
#[async_test]
async fn verify_chain_at_queue_size_succeeds(driver: DefaultDriver) {
    let queue_size: u16 = 4;
    let test_mem = VirtioTestMemoryAccess::new();
    let mut guest = VirtioTestGuest::new_split(&driver, &test_mem, 1, queue_size, true);
    let (tx, mut rx) = mesh::mpsc_channel();
    let event = Event::new();
    let mut queues = guest.create_direct_queues(|i| {
        let tx = tx.clone();
        CreateDirectQueueParams {
            process_work: Box::new(
                move |queue: &mut VirtioQueue, work: VirtioQueueCallbackWork| {
                    assert_eq!(work.payload.len(), queue_size as usize);
                    queue.complete(work, 42);
                },
            ),
            notify: Interrupt::from_fn(move || {
                tx.send(i as usize);
            }),
            event: event.clone(),
        }
    });

    guest.add_linked_to_avail_queue(0, queue_size);
    event.signal();
    must_recv_in_timeout(&mut rx, Duration::from_millis(100)).await;
    let (desc, len) = guest.get_next_completed(0).unwrap();
    assert_eq!(desc, 0u16);
    assert_eq!(len, 42);
    queues[0].stop().await;
}

/// A descriptor chain that forms a cycle (all queue_size descriptors point to
/// the next, with the last wrapping back to the first) must be rejected.
#[async_test]
async fn verify_chain_cycle_rejected(driver: DefaultDriver) {
    let queue_size: u16 = 4;
    let test_mem = VirtioTestMemoryAccess::new();
    let mut guest = VirtioTestGuest::new_split(&driver, &test_mem, 1, queue_size, true);
    let event = Event::new();
    let queue_event = PolledWait::new(&driver, event.clone()).unwrap();
    let mut queue = VirtioQueue::new(
        guest.queue_features(),
        guest.queue_params(0),
        guest.mem(),
        Interrupt::from_fn(|| {}),
        queue_event,
        None,
    )
    .unwrap();

    // Manually build a cycle: desc 0 → 1 → 2 → 3 → 0 (all with NEXT flag).
    for i in 0..queue_size {
        let base = guest.get_queue_descriptor(0, i);
        let flags = u16::from(DescriptorFlags::new().with_next(true));
        test_mem.modify_memory_map(base + 12, &flags.to_le_bytes(), false);
        let next = (i + 1) % queue_size;
        test_mem.modify_memory_map(base + 14, &next.to_le_bytes(), false);
    }
    guest.queue_available_desc(0, 0);

    let result = queue.try_next();
    assert!(result.is_err(), "Cyclic chain must produce an error");
}

/// An indirect descriptor table with more entries than queue_size must be
/// clamped to queue_size (spec §2.7.5.3.1: "A driver MUST NOT create a
/// descriptor chain longer than the Queue Size of the device").
#[async_test]
async fn verify_indirect_chain_clamped_to_queue_size(driver: DefaultDriver) {
    let queue_size: u16 = 4;
    let test_mem = VirtioTestMemoryAccess::new();
    let mut guest = VirtioTestGuest::new_split(&driver, &test_mem, 1, queue_size, true);
    let event = Event::new();
    let queue_event = PolledWait::new(&driver, event.clone()).unwrap();
    let mut queue = VirtioQueue::new(
        guest.queue_features(),
        guest.queue_params(0),
        guest.mem(),
        Interrupt::from_fn(|| {}),
        queue_event,
        None,
    )
    .unwrap();

    // Build an indirect descriptor pointing to an 8-entry table (> queue_size).
    let indirect_entries: u16 = 8;
    let next_descriptor = 0u16;
    let desc_base = guest.get_queue_descriptor(0, next_descriptor);
    // Set INDIRECT flag on the ring descriptor.
    test_mem.modify_memory_map(
        desc_base + 12,
        &u16::from(DescriptorFlags::new().with_indirect(true)).to_le_bytes(),
        false,
    );
    // Point addr/len to our indirect table in the backing buffer area.
    let buffer_addr = guest.get_queue_descriptor_backing_memory_address(0);
    test_mem.modify_memory_map(desc_base, &buffer_addr.to_le_bytes(), false);
    test_mem.modify_memory_map(
        desc_base + 8,
        &(indirect_entries as u32 * 16).to_le_bytes(),
        false,
    );
    // Fill out the indirect table: 8 linked entries.
    for i in 0..indirect_entries {
        let base = buffer_addr + 0x10 * i as u64;
        let indirect_buffer_addr = 0xffffffff00000000u64 + 0x1000 * i as u64;
        test_mem.modify_memory_map(base, &indirect_buffer_addr.to_le_bytes(), false);
        test_mem.modify_memory_map(base + 8, &0x1000u32.to_le_bytes(), false);
        let flags = if i < indirect_entries - 1 {
            u16::from(DescriptorFlags::new().with_next(true))
        } else {
            0
        };
        test_mem.modify_memory_map(base + 12, &flags.to_le_bytes(), false);
        let next = if i < indirect_entries - 1 { i + 1 } else { 0 };
        test_mem.modify_memory_map(base + 14, &next.to_le_bytes(), false);
    }
    guest.queue_available_desc(0, next_descriptor);

    let result = queue.try_next();
    assert!(
        result.is_err(),
        "Indirect chain exceeding queue_size must be rejected"
    );
}

/// An indirect table with exactly queue_size entries (last has no NEXT)
/// must succeed — this is the maximum valid indirect chain.
#[async_test]
async fn verify_indirect_chain_at_queue_size_succeeds(driver: DefaultDriver) {
    let queue_size: u16 = 4;
    let test_mem = VirtioTestMemoryAccess::new();
    let mut guest = VirtioTestGuest::new_split(&driver, &test_mem, 1, queue_size, true);
    let (tx, mut rx) = mesh::mpsc_channel();
    let event = Event::new();
    let mut queues = guest.create_direct_queues(|i| {
        let tx = tx.clone();
        CreateDirectQueueParams {
            process_work: Box::new(
                move |queue: &mut VirtioQueue, work: VirtioQueueCallbackWork| {
                    assert_eq!(work.payload.len(), queue_size as usize);
                    queue.complete(work, 99);
                },
            ),
            notify: Interrupt::from_fn(move || {
                tx.send(i as usize);
            }),
            event: event.clone(),
        }
    });

    guest.add_indirect_linked_to_avail_queue(0, queue_size);
    event.signal();
    must_recv_in_timeout(&mut rx, Duration::from_millis(100)).await;
    let (desc, len) = guest.get_next_completed(0).unwrap();
    assert_eq!(desc, 0u16);
    assert_eq!(len, 99);
    queues[0].stop().await;
}

/// A chain of normal descriptors followed by an indirect descriptor must work
/// (spec §2.7.5.3.2: "The device MUST handle the case of zero or more normal
/// chained descriptors followed by a single descriptor with
/// flags&VIRTQ_DESC_F_INDIRECT").
#[async_test]
async fn verify_normal_then_indirect_succeeds(driver: DefaultDriver) {
    let queue_size: u16 = 8;
    let test_mem = VirtioTestMemoryAccess::new();
    let mut guest = VirtioTestGuest::new_split(&driver, &test_mem, 1, queue_size, true);
    let (tx, mut rx) = mesh::mpsc_channel();
    let event = Event::new();
    let mut queues = guest.create_direct_queues(|i| {
        let tx = tx.clone();
        CreateDirectQueueParams {
            process_work: Box::new(
                move |queue: &mut VirtioQueue, work: VirtioQueueCallbackWork| {
                    // 1 normal descriptor + 3 indirect entries = 4 payload entries.
                    // (The indirect head descriptor is not itself a payload entry.)
                    assert_eq!(work.payload.len(), 4);
                    queue.complete(work, 77);
                },
            ),
            notify: Interrupt::from_fn(move || {
                tx.send(i as usize);
            }),
            event: event.clone(),
        }
    });

    // Build: desc 0 (normal, NEXT→1) → desc 1 (INDIRECT, points to 3-entry table).
    // Reserve the two ring descriptors we're using manually.
    let d0 = guest.reserve_split_descriptor(0);
    let d1 = guest.reserve_split_descriptor(0);
    assert_eq!(d0, 0);
    assert_eq!(d1, 1);

    // Desc 0: normal descriptor with NEXT flag.
    let desc0_base = guest.get_queue_descriptor(0, 0);
    test_mem.modify_memory_map(
        desc0_base + 12,
        &u16::from(DescriptorFlags::new().with_next(true)).to_le_bytes(),
        false,
    );
    test_mem.modify_memory_map(desc0_base + 14, &1u16.to_le_bytes(), false);

    // Desc 1: INDIRECT descriptor pointing to a 3-entry indirect table.
    let desc1_base = guest.get_queue_descriptor(0, 1);
    let indirect_table_addr = 0xAABB00000000u64;
    let indirect_entries: u16 = 3;
    test_mem.modify_memory_map(desc1_base, &indirect_table_addr.to_le_bytes(), false);
    test_mem.modify_memory_map(
        desc1_base + 8,
        &(indirect_entries as u32 * 16).to_le_bytes(),
        false,
    );
    test_mem.modify_memory_map(
        desc1_base + 12,
        &u16::from(DescriptorFlags::new().with_indirect(true)).to_le_bytes(),
        false,
    );

    // Create the indirect table in memory at indirect_table_addr.
    for i in 0..indirect_entries {
        let entry_base = indirect_table_addr + 0x10 * i as u64;
        let entry_buf_addr = 0xDDEE00000000u64 + 0x1000 * i as u64;
        test_mem.modify_memory_map(entry_base, &entry_buf_addr.to_le_bytes(), false);
        test_mem.modify_memory_map(entry_base + 8, &0x1000u32.to_le_bytes(), false);
        let flags = if i < indirect_entries - 1 {
            u16::from(DescriptorFlags::new().with_next(true))
        } else {
            0
        };
        test_mem.modify_memory_map(entry_base + 12, &flags.to_le_bytes(), false);
        let next = if i < indirect_entries - 1 { i + 1 } else { 0 };
        test_mem.modify_memory_map(entry_base + 14, &next.to_le_bytes(), false);
    }

    guest.queue_available_desc(0, 0);
    event.signal();
    must_recv_in_timeout(&mut rx, Duration::from_millis(100)).await;
    let (desc, len) = guest.get_next_completed(0).unwrap();
    assert_eq!(desc, 0u16);
    assert_eq!(len, 77);
    queues[0].stop().await;
}

// ---------------------------------------------------------------------------
// Peek tests
// ---------------------------------------------------------------------------

async fn verify_peek_does_not_advance(mut guest: VirtioTestGuest) {
    let event = Event::new();
    let queue_event = PolledWait::new(&guest.driver(), event.clone()).unwrap();
    let notify = Interrupt::from_fn(|| {});
    let mut queue = VirtioQueue::new(
        guest.queue_features(),
        guest.queue_params(0),
        guest.mem(),
        notify,
        queue_event,
        None,
    )
    .expect("failed to create virtio queue");

    // Make one descriptor available.
    guest.add_to_avail_queue(0);
    event.signal();

    // Peek should return Some.
    let peeked = queue.try_peek().unwrap();
    assert!(peeked.is_some(), "expected a peeked descriptor");
    let peeked = peeked.unwrap();
    let first_payload_addr = peeked.payload()[0].address;

    // Drop without consuming.
    drop(peeked);

    // Peek again — should return the *same* descriptor since we didn't advance.
    let peeked2 = queue
        .try_peek()
        .unwrap()
        .expect("same descriptor available");
    assert_eq!(
        peeked2.payload()[0].address,
        first_payload_addr,
        "peeking again must return the same descriptor"
    );

    // The used ring should be empty — nothing was completed.
    assert!(
        guest.get_next_completed(0).is_none(),
        "no completions expected after drop"
    );

    // Consume the peeked work and complete it.
    let work = peeked2.consume();
    queue.complete(work, 42);

    // Now the used ring should have the completion.
    let (_, len) = guest.get_next_completed(0).expect("completion expected");
    assert_eq!(len, 42);

    // And a subsequent peek should return None (queue drained).
    assert!(
        queue.try_peek().unwrap().is_none(),
        "queue should be empty after consume"
    );
}

#[async_test]
async fn split_queue_state_initial_zero(driver: DefaultDriver) {
    let test_mem = VirtioTestMemoryAccess::new();
    let guest = VirtioTestGuest::new_split(&driver, &test_mem, 1, 4, false);
    let event = Event::new();
    let queue_event = PolledWait::new(&driver, event.clone()).unwrap();
    let queue = VirtioQueue::new(
        guest.queue_features(),
        guest.queue_params(0),
        guest.mem(),
        Interrupt::from_fn(|| {}),
        queue_event,
        None,
    )
    .unwrap();
    let state = queue.queue_state();
    assert_eq!(
        state,
        QueueState {
            avail_index: 0,
            used_index: 0
        }
    );
}

#[async_test]
async fn verify_split_peek_does_not_advance(driver: DefaultDriver) {
    let test_mem = VirtioTestMemoryAccess::new();
    verify_peek_does_not_advance(VirtioTestGuest::new_split(&driver, &test_mem, 1, 2, true)).await;
}

#[async_test]
async fn verify_packed_peek_does_not_advance(driver: DefaultDriver) {
    let test_mem = VirtioTestMemoryAccess::new();
    verify_peek_does_not_advance(VirtioTestGuest::new_packed(&driver, &test_mem, 1, 2, true)).await;
}

async fn verify_peek_then_next(mut guest: VirtioTestGuest) {
    let event = Event::new();
    let queue_event = PolledWait::new(&guest.driver(), event.clone()).unwrap();
    let notify = Interrupt::from_fn(|| {});
    let mut queue = VirtioQueue::new(
        guest.queue_features(),
        guest.queue_params(0),
        guest.mem(),
        notify,
        queue_event,
        None,
    )
    .expect("failed to create virtio queue");

    // Make two descriptors available.
    guest.add_to_avail_queue(0);
    guest.add_to_avail_queue(0);
    event.signal();

    // Peek at the first — don't consume.
    {
        let peeked = queue.try_peek().unwrap().expect("first descriptor");
        // Drop it without consuming.
        drop(peeked);
    }

    // try_next should return the same first descriptor (peek didn't advance).
    let work = queue
        .try_next()
        .unwrap()
        .expect("first descriptor via next");
    let first_desc = work.descriptor_index();
    queue.complete(work, 10);

    // Now the next descriptor should be different.
    let work2 = queue.try_next().unwrap().expect("second descriptor");
    assert_ne!(
        work2.descriptor_index(),
        first_desc,
        "second descriptor should differ"
    );
    queue.complete(work2, 20);

    let (_, len) = guest.get_next_completed(0).expect("first completion");
    assert_eq!(len, 10);
    let (_, len) = guest.get_next_completed(0).expect("second completion");
    assert_eq!(len, 20);
    assert!(guest.get_next_completed(0).is_none());
}

#[async_test]
async fn verify_split_peek_then_next(driver: DefaultDriver) {
    let test_mem = VirtioTestMemoryAccess::new();
    verify_peek_then_next(VirtioTestGuest::new_split(&driver, &test_mem, 1, 2, true)).await;
}

#[async_test]
async fn verify_packed_peek_then_next(driver: DefaultDriver) {
    let test_mem = VirtioTestMemoryAccess::new();
    verify_peek_then_next(VirtioTestGuest::new_packed(&driver, &test_mem, 1, 2, true)).await;
}

/// Peek a linked buffer that spans multiple packed descriptors, then consume it.
/// Exercises the `descriptor_count` / `advance(count)` path for packed queues.
async fn verify_packed_peek_linked(mut guest: VirtioTestGuest) {
    let base_address = guest.get_queue_descriptor_backing_memory_address(0);
    let event = Event::new();
    let queue_event = PolledWait::new(&guest.driver(), event.clone()).unwrap();
    let notify = Interrupt::from_fn(|| {});
    let mut queue = VirtioQueue::new(
        guest.queue_features(),
        guest.queue_params(0),
        guest.mem(),
        notify,
        queue_event,
        None,
    )
    .expect("failed to create virtio queue");

    let desc_count = 3;
    guest.add_linked_to_avail_queue(0, desc_count);
    event.signal();

    // Peek should return a work item spanning all linked descriptors.
    let peeked = queue
        .try_peek()
        .unwrap()
        .expect("linked descriptor available");
    assert_eq!(
        peeked.payload().len(),
        desc_count as usize,
        "peek should return all linked descriptors"
    );
    for i in 0..desc_count as usize {
        assert_eq!(
            peeked.payload()[i].address,
            base_address + 0x1000 * i as u64
        );
        assert_eq!(peeked.payload()[i].length, 0x1000);
    }

    // Drop without consuming — descriptor should remain available.
    drop(peeked);

    // Peek again — same linked descriptor chain.
    let peeked2 = queue
        .try_peek()
        .unwrap()
        .expect("same linked descriptor still available");
    assert_eq!(peeked2.payload().len(), desc_count as usize);

    // Consume and complete.
    let work = peeked2.consume();
    assert_eq!(work.payload.len(), desc_count as usize);
    queue.complete(work, 99);

    let (_, len) = guest.get_next_completed(0).expect("completion expected");
    assert_eq!(len, 99);

    // Queue should be empty now.
    assert!(
        queue.try_peek().unwrap().is_none(),
        "queue should be empty after consuming linked descriptors"
    );
}

#[async_test]
async fn verify_packed_peek_linked_multi_descriptor(driver: DefaultDriver) {
    let test_mem = VirtioTestMemoryAccess::new();
    // Need enough queue size to hold the linked descriptors.
    verify_packed_peek_linked(VirtioTestGuest::new_packed(&driver, &test_mem, 1, 8, true)).await;
}

#[async_test]
async fn split_queue_state_advances_on_pop(driver: DefaultDriver) {
    let test_mem = VirtioTestMemoryAccess::new();
    let mut guest = VirtioTestGuest::new_split(&driver, &test_mem, 1, 4, false);
    let event = Event::new();
    let queue_event = PolledWait::new(&driver, event.clone()).unwrap();
    let mut queue = VirtioQueue::new(
        guest.queue_features(),
        guest.queue_params(0),
        guest.mem(),
        Interrupt::from_fn(|| {}),
        queue_event,
        None,
    )
    .unwrap();

    guest.queue_available_desc(0, 0);
    let work = queue.try_next().unwrap().unwrap();
    let state = queue.queue_state();
    assert_eq!(state.avail_index, 1);
    // Complete the descriptor → used_index advances
    queue.complete(work, 0);
    let state = queue.queue_state();
    assert_eq!(state.used_index, 1);
}

#[async_test]
async fn split_queue_new_with_state_roundtrip(driver: DefaultDriver) {
    let test_mem = VirtioTestMemoryAccess::new();
    let guest = VirtioTestGuest::new_split(&driver, &test_mem, 1, 4, false);
    let event = Event::new();
    let queue_event = PolledWait::new(&driver, event.clone()).unwrap();
    let initial = QueueState {
        avail_index: 5,
        used_index: 3,
    };
    let queue = VirtioQueue::new(
        guest.queue_features(),
        guest.queue_params(0),
        guest.mem(),
        Interrupt::from_fn(|| {}),
        queue_event,
        Some(initial),
    )
    .unwrap();
    assert_eq!(queue.queue_state(), initial);
}

#[async_test]
async fn packed_queue_state_initial(driver: DefaultDriver) {
    let test_mem = VirtioTestMemoryAccess::new();
    let guest = VirtioTestGuest::new_packed(&driver, &test_mem, 1, 4, false);
    let event = Event::new();
    let queue_event = PolledWait::new(&driver, event.clone()).unwrap();
    let queue = VirtioQueue::new(
        guest.queue_features(),
        guest.queue_params(0),
        guest.mem(),
        Interrupt::from_fn(|| {}),
        queue_event,
        None,
    )
    .unwrap();
    let state = queue.queue_state();
    // Initial packed state: index=0, wrap=true → avail = 0 | (1 << 15) = 0x8000
    assert_eq!(state.avail_index, 0x8000);
    assert_eq!(state.used_index, 0x8000);
}

#[async_test]
async fn packed_queue_new_with_state_roundtrip(driver: DefaultDriver) {
    let test_mem = VirtioTestMemoryAccess::new();
    let guest = VirtioTestGuest::new_packed(&driver, &test_mem, 1, 4, false);
    let event = Event::new();
    let queue_event = PolledWait::new(&driver, event.clone()).unwrap();
    // index=3, wrap=true → 3 | 0x8000 = 0x8003
    let initial = QueueState {
        avail_index: 0x8003,
        used_index: 0x8001,
    };
    let queue = VirtioQueue::new(
        guest.queue_features(),
        guest.queue_params(0),
        guest.mem(),
        Interrupt::from_fn(|| {}),
        queue_event,
        Some(initial),
    )
    .unwrap();
    assert_eq!(queue.queue_state(), initial);
}

// ---------------------------------------------------------------------------
// Queue failure / disable tests
// ---------------------------------------------------------------------------

/// A device where `start_queue` succeeds for indices < `fail_at` and
/// fails at `fail_at`. Tracks start/stop calls for assertions.
#[derive(InspectMut)]
#[inspect(skip)]
struct PartialFailTestDevice {
    traits: DeviceTraits,
    fail_at: u16,
    started: Vec<u16>,
    stopped: Arc<Mutex<Vec<u16>>>,
    reset_count: usize,
}

impl PartialFailTestDevice {
    fn new(max_queues: u16, fail_at: u16) -> Self {
        Self {
            traits: DeviceTraits {
                device_id: VirtioDeviceType::CONSOLE,
                device_features: VirtioDeviceFeatures::new()
                    .with_bank(0, 2 | VIRTIO_F_RING_INDIRECT_DESC | VIRTIO_F_RING_EVENT_IDX),
                max_queues,
                device_register_length: 0,
                ..Default::default()
            },
            fail_at,
            started: Vec::new(),
            stopped: Default::default(),
            reset_count: 0,
        }
    }
}

impl VirtioDevice for PartialFailTestDevice {
    fn traits(&self) -> DeviceTraits {
        self.traits.clone()
    }
    async fn write_registers_u32(&mut self, _offset: u16, _val: u32) {}
    async fn start_queue(
        &mut self,
        idx: u16,
        _resources: QueueResources,
        _features: &VirtioDeviceFeatures,
        _initial_state: Option<QueueState>,
    ) -> anyhow::Result<()> {
        if idx == self.fail_at {
            anyhow::bail!("intentional failure on queue {idx}");
        }
        self.started.push(idx);
        Ok(())
    }
    async fn stop_queue(&mut self, idx: u16) -> Option<QueueState> {
        let pos = self.started.iter().position(|&i| i == idx)?;
        self.started.swap_remove(pos);
        self.stopped.lock().push(idx);
        Some(QueueState::default())
    }
    async fn reset(&mut self) {
        self.reset_count += 1;
    }
    fn supports_save_restore(&self) -> bool {
        true
    }
}

/// Transport-agnostic test harness. Wraps either MMIO or PCI device behind
/// a uniform interface so tests can be written once.
trait TestTransport {
    /// Write DRIVER_OK after setup (queues already configured + enabled).
    fn write_driver_ok(&mut self);
    /// Write STATUS=0 (guest reset).
    fn write_status_zero(&mut self);
    /// Read the device status register.
    fn read_status(&mut self) -> u32;
    /// Read the config generation counter.
    fn read_config_generation(&mut self) -> u32;
    /// Drive poll_device once with a noop waker.
    fn poll_once(&mut self);
    /// Drive ChangeDeviceState::stop().
    fn stop(&mut self) -> impl Future<Output = ()>;
    /// Drive ChangeDeviceState::start().
    fn start(&mut self);
    fn teardown(self) -> impl Future<Output = ()>;
}

/// Yield to the executor and poll the transport once. This ensures the device
/// task has a chance to process any commands and the transport picks up the
/// result.
async fn yield_and_poll(transport: &mut impl TestTransport) {
    yield_now().await;
    transport.poll_once();
}

struct MmioTestTransport {
    dev: VirtioMmioDevice,
}

impl MmioTestTransport {
    async fn new(
        device: Box<dyn DynVirtioDevice>,
        driver: &DefaultDriver,
        num_queues: u16,
    ) -> Self {
        let test_mem = VirtioTestMemoryAccess::new();
        let doorbell_registration: Arc<dyn DoorbellRegistration> = test_mem;
        let interrupt = LineInterrupt::detached();
        let mut dev = VirtioMmioDevice::new(
            device,
            VirtioDeviceControl::new(),
            driver,
            GuestMemory::empty(),
            interrupt,
            Some(doorbell_registration),
            0,
            0x1000,
        )
        .unwrap();

        // Drive through ACKNOWLEDGE -> DRIVER -> features -> FEATURES_OK
        ChangeDeviceState::start(&mut dev);
        dev.write_u32(112, VIRTIO_ACKNOWLEDGE);
        dev.write_u32(112, VIRTIO_DRIVER);
        dev.write_u32(36, 0);
        dev.write_u32(32, 2);
        dev.write_u32(36, 1);
        dev.write_u32(32, VIRTIO_F_VERSION_1);
        write_status(&mut dev, 112, &VIRTIO_FEATURES_OK.to_le_bytes()).await;

        // Set up and enable all queues
        for i in 0..num_queues {
            dev.write_u32(48, i as u32); // queue select
            dev.write_u32(56, 16); // queue size
            dev.write_u32(68, 1); // queue enable
        }

        Self { dev }
    }
}

impl TestTransport for MmioTestTransport {
    fn write_driver_ok(&mut self) {
        self.dev.write_u32(112, VIRTIO_DRIVER_OK);
    }
    fn write_status_zero(&mut self) {
        self.dev.write_u32(112, 0);
    }
    fn read_status(&mut self) -> u32 {
        self.dev.read_u32(112)
    }
    fn read_config_generation(&mut self) -> u32 {
        self.dev.read_u32(0xfc)
    }
    fn poll_once(&mut self) {
        let waker = std::task::Waker::noop();
        let mut cx = std::task::Context::from_waker(waker);
        self.dev.poll_device(&mut cx);
    }
    async fn stop(&mut self) {
        ChangeDeviceState::stop(&mut self.dev).await;
    }
    fn start(&mut self) {
        ChangeDeviceState::start(&mut self.dev);
    }
    async fn teardown(self) {
        self.dev.teardown().await;
    }
}

struct PciTestTransport {
    dev: VirtioPciDevice,
}

impl PciTestTransport {
    async fn new(
        device: Box<dyn DynVirtioDevice>,
        driver: &DefaultDriver,
        num_queues: u16,
    ) -> Self {
        let test_mem = VirtioTestMemoryAccess::new();
        let doorbell_registration: Arc<dyn DoorbellRegistration> = test_mem;
        let msi_conn = MsiConnection::new();

        let mut dev = VirtioPciDevice::new(
            device,
            VirtioDeviceControl::new(),
            driver,
            GuestMemory::empty(),
            PciInterruptModel::Msix(&msi_conn.target()),
            Some(doorbell_registration),
            &mut ExternallyManagedMmioIntercepts,
            None,
        )
        .unwrap();

        let bar_address: u64 = 0x10000000000;
        dev.pci_cfg_write(
            0x14,
            ByteEnabledDwordWrite::with_all_bytes_enabled((bar_address >> 32) as u32),
        )
        .unwrap();
        dev.pci_cfg_write(
            0x10,
            ByteEnabledDwordWrite::with_all_bytes_enabled(bar_address as u32),
        )
        .unwrap();

        let bar_address2: u64 = 0x20000000000;
        dev.pci_cfg_write(
            0x1c,
            ByteEnabledDwordWrite::with_all_bytes_enabled((bar_address2 >> 32) as u32),
        )
        .unwrap();
        dev.pci_cfg_write(
            0x18,
            ByteEnabledDwordWrite::with_all_bytes_enabled(bar_address2 as u32),
        )
        .unwrap();

        dev.pci_cfg_write(
            0x4,
            ByteEnabledDwordWrite::new(
                cfg_space::Command::new()
                    .with_mmio_enabled(true)
                    .into_bits() as u32,
                PciConfigByteEnable::LOW_WORD,
            ),
        )
        .unwrap();

        // Status: ACKNOWLEDGE -> DRIVER
        ChangeDeviceState::start(&mut dev);
        let mut buf = [0u8; 1];
        buf[0] = VIRTIO_ACKNOWLEDGE as u8;
        dev.mmio_write(bar_address + 20, &buf).unwrap();
        buf[0] = VIRTIO_DRIVER as u8;
        dev.mmio_write(bar_address + 20, &buf).unwrap();

        // Features
        dev.mmio_write(bar_address + 8, &0u32.to_le_bytes())
            .unwrap();
        dev.mmio_write(bar_address + 12, &2u32.to_le_bytes())
            .unwrap();
        dev.mmio_write(bar_address + 8, &1u32.to_le_bytes())
            .unwrap();
        dev.mmio_write(bar_address + 12, &VIRTIO_F_VERSION_1.to_le_bytes())
            .unwrap();

        buf[0] = VIRTIO_FEATURES_OK as u8;
        write_status(&mut dev, bar_address + 20, &buf).await;

        // MSI config vector
        dev.mmio_write(bar_address2, &0u64.to_le_bytes()).unwrap();
        dev.mmio_write(bar_address2 + 8, &0u32.to_le_bytes())
            .unwrap();
        dev.mmio_write(bar_address2 + 12, &0u32.to_le_bytes())
            .unwrap();

        // Set up queues
        for i in 0..num_queues {
            dev.mmio_write(bar_address + 22, &i.to_le_bytes()).unwrap();
            dev.mmio_write(bar_address + 24, &16u16.to_le_bytes())
                .unwrap();
            let msix_vector = i + 1;
            let msix_addr = bar_address2 + 0x10 * msix_vector as u64;
            dev.mmio_write(msix_addr, &(msix_vector as u64).to_le_bytes())
                .unwrap();
            dev.mmio_write(msix_addr + 8, &0u32.to_le_bytes()).unwrap();
            dev.mmio_write(msix_addr + 12, &0u32.to_le_bytes()).unwrap();
            dev.mmio_write(bar_address + 26, &msix_vector.to_le_bytes())
                .unwrap();
            dev.mmio_write(bar_address + 28, &1u16.to_le_bytes())
                .unwrap();
        }
        dev.pci_cfg_write(
            0x40,
            ByteEnabledDwordWrite::with_all_bytes_enabled(0x80000000),
        )
        .unwrap();

        Self { dev }
    }
}

impl TestTransport for PciTestTransport {
    fn write_driver_ok(&mut self) {
        // Use the test helper to bypass MmioIntercept stall/deferred logic.
        let current = self.dev.read_u32(20);
        self.dev.write_u32(20, (current & !0xff) | VIRTIO_DRIVER_OK);
    }
    fn write_status_zero(&mut self) {
        let current = self.dev.read_u32(20);
        self.dev.write_u32(20, current & !0xff);
    }
    fn read_status(&mut self) -> u32 {
        self.dev.read_u32(20) & 0xff
    }
    fn read_config_generation(&mut self) -> u32 {
        (self.dev.read_u32(20) >> 8) & 0xff
    }
    fn poll_once(&mut self) {
        let waker = std::task::Waker::noop();
        let mut cx = std::task::Context::from_waker(waker);
        self.dev.poll_device(&mut cx);
    }
    async fn stop(&mut self) {
        ChangeDeviceState::stop(&mut self.dev).await;
    }
    fn start(&mut self) {
        ChangeDeviceState::start(&mut self.dev);
    }
    async fn teardown(self) {
        self.dev.teardown().await;
    }
}

// -- Shared test logic, parameterized over transport --

async fn verify_partial_failure_enters_disabling(transport: &mut impl TestTransport) {
    // Attempt DRIVER_OK — queue 1 will fail, queue 0 succeeded.
    transport.write_driver_ok();

    // Yield to let device task process the Enable command.
    yield_and_poll(transport).await;

    // DRIVER_OK must NOT be set.
    let status = transport.read_status();
    assert_eq!(
        status & VIRTIO_DRIVER_OK,
        0,
        "DRIVER_OK must not be set when a queue fails to start"
    );

    // After poll_device completes the enable failure, status should be fully reset.
    let status = transport.read_status();
    assert_eq!(status, 0, "status should be reset after disable completes");
}

async fn verify_stop_completes_pending_disable(transport: &mut impl TestTransport) {
    // Trigger failure → enters disabling state.
    transport.write_driver_ok();
    yield_and_poll(transport).await;
    assert_eq!(transport.read_status() & VIRTIO_DRIVER_OK, 0);

    // Call stop() — should be a no-op since enable failure already cleaned up.
    transport.stop().await;

    // Status should be fully reset.
    let status = transport.read_status();
    assert_eq!(status, 0, "stop() should complete the pending disable");
}

// -- MMIO tests --

#[async_test]
async fn partial_queue_failure_enters_disabling_mmio(_driver: DefaultDriver) {
    let mut transport =
        MmioTestTransport::new(Box::new(PartialFailTestDevice::new(2, 1)), &_driver, 2).await;
    verify_partial_failure_enters_disabling(&mut transport).await;
}

#[async_test]
async fn restored_queue_start_failure_stops_siblings_and_requests_reset(driver: DefaultDriver) {
    use vmcore::save_restore::AsyncSaveRestore;

    let mut source =
        MmioTestTransport::new(Box::new(PartialFailTestDevice::new(2, 2)), &driver, 2).await;
    source.write_driver_ok();
    source.stop().await;
    let saved = source.dev.save().await.unwrap();
    source.teardown().await;

    let backend = PartialFailTestDevice::new(2, 1);
    let stopped = backend.stopped.clone();
    let mut destination = MmioTestTransport::new(Box::new(backend), &driver, 2).await;
    destination.dev.reset().await;
    destination.dev.restore(saved).await.unwrap();
    destination.start();
    yield_and_poll(&mut destination).await;

    assert_ne!(destination.read_status() & VIRTIO_DEVICE_NEEDS_RESET, 0);
    assert_eq!(destination.dev.read_u32(96), 2, "missing config interrupt");
    assert_eq!(*stopped.lock(), [0]);

    // A VM pause/resume before the guest resets must not retry the queues
    // without their original cursors.
    destination.stop().await;
    destination.start();
    yield_and_poll(&mut destination).await;
    assert_eq!(*stopped.lock(), [0], "retried queue 0 before guest reset");

    destination.write_status_zero();
    yield_and_poll(&mut destination).await;
    assert_eq!(destination.read_status(), 0);
    assert_eq!(destination.dev.read_u32(96), 0);
    destination.teardown().await;
}

#[async_test]
async fn stop_completes_pending_disable_mmio(_driver: DefaultDriver) {
    let mut transport =
        MmioTestTransport::new(Box::new(PartialFailTestDevice::new(2, 1)), &_driver, 2).await;
    verify_stop_completes_pending_disable(&mut transport).await;
}

// -- PCI tests --

#[async_test]
async fn partial_queue_failure_enters_disabling_pci(_driver: DefaultDriver) {
    let mut transport =
        PciTestTransport::new(Box::new(PartialFailTestDevice::new(2, 1)), &_driver, 2).await;
    verify_partial_failure_enters_disabling(&mut transport).await;
}

#[async_test]
async fn stop_completes_pending_disable_pci(_driver: DefaultDriver) {
    let mut transport =
        PciTestTransport::new(Box::new(PartialFailTestDevice::new(2, 1)), &_driver, 2).await;
    verify_stop_completes_pending_disable(&mut transport).await;
}

async fn verify_reset_during_enable_disables_queues(transport: &mut impl TestTransport) {
    // Write DRIVER_OK — starts an async Enable.
    transport.write_driver_ok();

    // Yield so the device task processes the Enable (which succeeds).
    yield_now().await;

    // Poll once — enable completes, DRIVER_OK is set.
    transport.poll_once();

    assert_ne!(
        transport.read_status() & VIRTIO_DRIVER_OK,
        0,
        "DRIVER_OK must be set after successful enable"
    );

    // Now write STATUS=0 to trigger a disable.
    transport.write_status_zero();

    // Yield so the device task processes the Disable (stops queues).
    yield_now().await;

    // Poll to observe DisableComplete.
    transport.poll_once();

    // Status must be fully reset.
    assert_eq!(
        transport.read_status(),
        0,
        "status must be 0 after enable-then-reset completes"
    );
}

#[async_test]
async fn reset_during_enable_disables_queues_mmio(_driver: DefaultDriver) {
    // Use PartialFailTestDevice with fail_at > max_queues so all queues succeed.
    let mut transport =
        MmioTestTransport::new(Box::new(PartialFailTestDevice::new(1, 99)), &_driver, 1).await;
    verify_reset_during_enable_disables_queues(&mut transport).await;
}

#[async_test]
async fn reset_during_enable_disables_queues_pci(_driver: DefaultDriver) {
    let mut transport =
        PciTestTransport::new(Box::new(PartialFailTestDevice::new(1, 99)), &_driver, 1).await;
    verify_reset_during_enable_disables_queues(&mut transport).await;
}

/// Verify that resetting a PCI device using IntX interrupts deasserts the IRQ line.
///
/// If poll_disable_all only clears interrupt_status without calling
/// line.set_level(false), the IntX line stays asserted after reset.
#[async_test]
async fn pci_intx_line_deasserted_on_reset(driver: DefaultDriver) {
    let test_mem = VirtioTestMemoryAccess::new();
    let doorbell_registration: Arc<dyn DoorbellRegistration> = test_mem.clone();
    let mem = GuestMemory::new("test", test_mem.clone());
    let driver_source = VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone()));

    let intc = TestLineInterruptTarget::new_arc();
    let vector = 0;
    let line = LineInterrupt::new_with_target("pci-intx-test", intc.clone(), vector);

    let mut guest = VirtioTestGuest::new_split(&driver, &test_mem, 1, 2, false);

    let control = VirtioDeviceControl::new();
    let mut dev = VirtioPciDevice::new(
        Box::new(TestDevice::new(
            &driver_source,
            control.clone(),
            DeviceTraits {
                device_id: VirtioDeviceType::CONSOLE,
                device_features: VirtioDeviceFeatures::new()
                    .with_bank(0, 2 | VIRTIO_F_RING_INDIRECT_DESC | VIRTIO_F_RING_EVENT_IDX),
                max_queues: 1,
                device_register_length: 12,
                ..Default::default()
            },
            Some(Arc::new(
                |_i, queue: &mut VirtioQueue, work: VirtioQueueCallbackWork| {
                    queue.complete(work, 42);
                },
            )),
        )),
        control,
        &driver,
        mem,
        PciInterruptModel::IntX(pci_core::PciInterruptPin::IntA, line),
        Some(doorbell_registration),
        &mut ExternallyManagedMmioIntercepts,
        None,
    )
    .unwrap();

    let bar_address: u64 = 0x10000000000;
    dev.pci_cfg_write(
        0x14,
        ByteEnabledDwordWrite::with_all_bytes_enabled((bar_address >> 32) as u32),
    )
    .unwrap();
    dev.pci_cfg_write(
        0x10,
        ByteEnabledDwordWrite::with_all_bytes_enabled(bar_address as u32),
    )
    .unwrap();
    dev.pci_cfg_write(
        0x4,
        ByteEnabledDwordWrite::new(
            cfg_space::Command::new()
                .with_mmio_enabled(true)
                .into_bits() as u32,
            PciConfigByteEnable::LOW_WORD,
        ),
    )
    .unwrap();

    // ACKNOWLEDGE -> DRIVER
    ChangeDeviceState::start(&mut dev);
    dev.mmio_write(bar_address + 20, &[VIRTIO_ACKNOWLEDGE as u8])
        .unwrap();
    dev.mmio_write(bar_address + 20, &[VIRTIO_DRIVER as u8])
        .unwrap();

    // Accept features
    dev.mmio_write(bar_address + 8, &0u32.to_le_bytes())
        .unwrap();
    dev.mmio_write(bar_address + 12, &2u32.to_le_bytes())
        .unwrap();
    dev.mmio_write(bar_address + 8, &1u32.to_le_bytes())
        .unwrap();
    dev.mmio_write(bar_address + 12, &VIRTIO_F_VERSION_1.to_le_bytes())
        .unwrap();
    write_status(&mut dev, bar_address + 20, &[VIRTIO_FEATURES_OK as u8]).await;

    // Set up queue 0 with addresses from test guest memory layout.
    // queue_select = 0 (write to high half of DEVICE_STATUS register)
    dev.mmio_write(bar_address + 22, &0u16.to_le_bytes())
        .unwrap();
    // queue_size = 2 (low half of QUEUE_SIZE register)
    dev.mmio_write(bar_address + 24, &2u16.to_le_bytes())
        .unwrap();
    // queue descriptor address
    let desc_addr = guest.get_queue_descriptor_base_address(0);
    dev.mmio_write(bar_address + 32, &(desc_addr as u32).to_le_bytes())
        .unwrap();
    dev.mmio_write(bar_address + 36, &((desc_addr >> 32) as u32).to_le_bytes())
        .unwrap();
    // queue available address
    let avail_addr = guest.get_queue_available_base_address(0);
    dev.mmio_write(bar_address + 40, &(avail_addr as u32).to_le_bytes())
        .unwrap();
    dev.mmio_write(bar_address + 44, &((avail_addr >> 32) as u32).to_le_bytes())
        .unwrap();
    // queue used address
    let used_addr = guest.get_queue_used_base_address(0);
    dev.mmio_write(bar_address + 48, &(used_addr as u32).to_le_bytes())
        .unwrap();
    dev.mmio_write(bar_address + 52, &((used_addr >> 32) as u32).to_le_bytes())
        .unwrap();
    // enable queue
    dev.mmio_write(bar_address + 28, &1u16.to_le_bytes())
        .unwrap();

    // DRIVER_OK — starts the queue worker (use write_u32 to bypass deferred IO)
    let current = dev.read_u32(20);
    dev.write_u32(20, (current & !0xff) | VIRTIO_DRIVER_OK);

    yield_and_poll_device(&mut dev).await;

    // Add a buffer to the avail ring and notify the device to process it.
    guest.add_to_avail_queue(0);
    dev.mmio_write(bar_address + 0x38, &0u32.to_le_bytes())
        .unwrap();

    // Wait for the queue worker to process the buffer and fire the IntX interrupt.
    poll_fn(|cx| intc.poll_high(cx, vector)).await;

    // Reset the device (write 0 to status) — use write_u32 to bypass deferred IO.
    let current = dev.read_u32(20);
    dev.write_u32(20, current & !0xff);

    // Poll until the async disable completes and status resets to 0.
    let mut timer = PolledTimer::new(&driver);
    loop {
        let waker = std::task::Waker::noop();
        let mut cx = std::task::Context::from_waker(waker);
        dev.poll_device(&mut cx);
        if dev.read_u32(20) & 0xff == 0 {
            break;
        }
        timer.sleep(Duration::from_millis(10)).await;
    }

    // After the fix, poll_disable_all deasserts the IntX line.
    assert!(
        !intc.is_high(vector),
        "IntX line must be low after device reset"
    );
}

// ==================== Save/Restore Tests ====================

#[async_test]
async fn pci_save_restore_round_trip(driver: DefaultDriver) {
    use vmcore::device_state::ChangeDeviceState;
    use vmcore::save_restore::AsyncSaveRestore;

    let test_mem = VirtioTestMemoryAccess::new();

    let guest = VirtioTestGuest::new_split(&driver, &test_mem, 1, 4, true);

    let mut dev = VirtioPciTestDevice::new(&driver, 1, &test_mem, None);
    guest
        .setup_pci_device(&mut dev, guest.queue_features())
        .await;
    const CONFIG_BASE: u64 = 0x10000000000 + 64;
    dev.config.publish(0x0000_0001_ffff_ffff);
    assert_eq!(
        read_config_u32(&mut dev.pci_device, CONFIG_BASE).await,
        u32::MAX
    );
    let generation = (dev.pci_device.read_u32(20) >> 8) & 0xff;

    // Neither the guest nor poll_device sees this publication before stop.
    dev.config.publish(0x0000_0002_0000_0000);
    dev.config.control.notify_config();
    dev.config.control.notify_config();

    // Stop the device (save path).
    dev.pci_device.stop().await;

    // Save state.
    let saved = dev.pci_device.save().await.expect("save should succeed");

    // Verify saved state has expected values.
    assert_eq!(
        saved.common.device_status,
        u8::from(
            VirtioDeviceStatus::new()
                .with_acknowledge(true)
                .with_driver(true)
                .with_driver_ok(true)
                .with_features_ok(true)
        )
    );
    assert_eq!(saved.queues.len(), 1);
    assert!(saved.queues[0].common.enable);
    assert_eq!(saved.common.config_generation, generation);
    assert!(saved.common.config_notify_pending);
    assert_eq!(saved.interrupt_status & 2, 0);

    // Create a new device and restore into it.
    let mut dev2 = VirtioPciTestDevice::new(&driver, 1, &test_mem, None);
    dev2.pci_device.stop().await;
    // Same device bytes, in the destination backend's own revision space.
    dev2.config.snapshot.lock().0 = 0x0000_0002_0000_0000;
    dev2.pci_device
        .restore(saved)
        .await
        .expect("restore should succeed");
    assert_eq!((dev2.pci_device.read_u32(20) >> 8) & 0xff, generation);
    assert_eq!(dev2.pci_device.read_u32(60) & 2, 0);
    dev2.pci_device.start();
    yield_and_poll_device(&mut dev2.pci_device).await;
    assert_eq!(dev2.pci_device.read_u32(60) & 2, 2);
    yield_and_poll_device(&mut dev2.pci_device).await;
    assert_eq!(dev2.pci_device.read_u32(60) & 2, 0);
    assert_eq!(
        read_config_u32(&mut dev2.pci_device, CONFIG_BASE + 4).await,
        2
    );
    assert_eq!((dev2.pci_device.read_u32(20) >> 8) & 0xff, generation + 1);
    assert_eq!(read_config_u32(&mut dev2.pci_device, CONFIG_BASE).await, 0);
    assert_eq!((dev2.pci_device.read_u32(20) >> 8) & 0xff, generation + 1);

    // Stop after exercising the resumed device.
    dev2.pci_device.stop().await;
}

#[async_test]
async fn mmio_save_restore_round_trip(driver: DefaultDriver) {
    use crate::spec::mmio::VirtioMmioRegister;
    use vmcore::device_state::ChangeDeviceState;
    use vmcore::save_restore::AsyncSaveRestore;

    let test_mem = VirtioTestMemoryAccess::new();
    let doorbell_registration: Arc<dyn DoorbellRegistration> = test_mem.clone();
    let mem = GuestMemory::new("test", test_mem.clone());
    let driver_source = VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone()));

    let guest = VirtioTestGuest::new_split(&driver, &test_mem, 1, 4, true);

    let make_device = || {
        let control = VirtioDeviceControl::new();
        let backend = TestDevice::new(
            &driver_source,
            control.clone(),
            DeviceTraits {
                device_id: VirtioDeviceType::CONSOLE,
                device_features: VirtioDeviceFeatures::new()
                    .with_bank(0, 2 | VIRTIO_F_RING_INDIRECT_DESC | VIRTIO_F_RING_EVENT_IDX),
                max_queues: 1,
                device_register_length: 8,
                ..Default::default()
            },
            None,
        );
        let config = backend.config.clone();
        let device = VirtioMmioDevice::new(
            Box::new(backend),
            control,
            &driver_source.simple(),
            mem.clone(),
            LineInterrupt::detached(),
            Some(doorbell_registration.clone()),
            0,
            1,
        )
        .unwrap();
        (device, config)
    };

    let (mut dev, config) = make_device();
    dev.start();
    guest
        .setup_chipset_device(&mut dev, guest.queue_features())
        .await;
    config.publish(42);
    assert_eq!(read_config_u32(&mut dev, 0x100).await, 42);
    let generation = dev.read_u32(0xfc);

    // Acknowledging the interrupt must not clear the reset request or rearm it on restore.
    config.control.request_reset();
    assert_ne!(dev.read_u32(112) & VIRTIO_DEVICE_NEEDS_RESET, 0);
    yield_and_poll_device(&mut dev).await;
    assert_eq!(dev.read_u32(96) & 2, 2);
    dev.write_u32(100, 2);

    // Stop the device (save path).
    dev.stop().await;

    // Save state.
    let saved = dev.save().await.expect("save should succeed");
    assert_eq!(saved.queues.len(), 1);
    assert!(saved.queues[0].common.enable);
    assert!(!saved.common.config_notify_pending);

    let (mut dev2, config2) = make_device();
    config2.snapshot.lock().0 = 42;
    dev2.restore(saved).await.expect("restore should succeed");
    dev2.start();
    assert_ne!(dev2.read_u32(112) & VIRTIO_DEVICE_NEEDS_RESET, 0);
    yield_and_poll_device(&mut dev2).await;
    assert_eq!(dev2.read_u32(96) & 2, 0);
    // A restore invalidates versioned config even when the bytes are unchanged.
    assert_eq!(read_config_u32(&mut dev2, 0x100).await, 42);
    assert_eq!(dev2.read_u32(0xfc), generation + 1);
    config2.publish(43);
    assert_eq!(read_config_u32(&mut dev2, 0x100).await, 43);
    assert_eq!(dev2.read_u32(0xfc), generation + 2);
    // Verify device is active after restore — read STATUS register.
    assert_ne!(
        dev2.read_u32(VirtioMmioRegister::STATUS.0 as u64) & VIRTIO_DRIVER_OK,
        0
    );

    // Stop and clean up.
    dev2.stop().await;
}

#[async_test]
async fn pci_save_restore_incompatible_features(driver: DefaultDriver) {
    use vmcore::device_state::ChangeDeviceState;
    use vmcore::save_restore::AsyncSaveRestore;

    let test_mem = VirtioTestMemoryAccess::new();
    let mem = GuestMemory::new("test", test_mem.clone());
    let driver_source = VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone()));

    let guest = VirtioTestGuest::new_split(&driver, &test_mem, 1, 4, true);

    let mut dev = VirtioPciTestDevice::new(&driver, 1, &test_mem, None);
    // Negotiate features including the device-specific bit (bank 0, bit 1).
    let mut driver_features = guest.queue_features();
    driver_features.set_bank(0, driver_features.bank(0) | 2);
    guest.setup_pci_device(&mut dev, driver_features).await;

    dev.pci_device.stop().await;
    let saved = dev.pci_device.save().await.expect("save should succeed");
    // Confirm saved state includes the device-specific feature bit.
    assert_ne!(saved.common.driver_feature_banks[0] & 2, 0);

    // Create a new device that does NOT support that device-specific feature.
    let msi_conn = MsiConnection::new();
    let control = VirtioDeviceControl::new();
    let mut dev2 = VirtioPciDevice::new(
        Box::new(TestDevice::new(
            &driver_source,
            control.clone(),
            DeviceTraits {
                device_id: VirtioDeviceType::CONSOLE,
                device_features: VirtioDeviceFeatures::new()
                    .with_bank(0, VIRTIO_F_RING_INDIRECT_DESC | VIRTIO_F_RING_EVENT_IDX), // no device-specific features
                max_queues: 1,
                device_register_length: 12,
                ..Default::default()
            },
            None,
        )),
        control,
        &driver,
        mem,
        PciInterruptModel::Msix(&msi_conn.target()),
        None,
        &mut ExternallyManagedMmioIntercepts,
        None,
    )
    .unwrap();

    let result = dev2.restore(saved).await;
    assert!(
        result.is_err(),
        "restore should fail with incompatible features"
    );
    dev2.start();
    // Both direct BAR0 access and the PCI config-data window reach the
    // same device registers. Ordinary PCI config space remains available.
    const BAR0: u64 = 0x10000000000;
    const DEVICE_CONFIG: u32 = 64;
    let config_window = |dev: &mut VirtioPciDevice| {
        let cap = find_pci_cfg_cap_offset(dev);
        dev.pci_cfg_write(
            cap + 8,
            ByteEnabledDwordWrite::with_all_bytes_enabled(DEVICE_CONFIG),
        )
        .unwrap();
        dev.pci_cfg_write(cap + 12, ByteEnabledDwordWrite::with_all_bytes_enabled(4))
            .unwrap();
        cap + 16
    };
    let window = config_window(&mut dev2);
    let mut value = 0;
    for result in [
        dev2.mmio_read(BAR0 + u64::from(DEVICE_CONFIG), &mut [0; 4]),
        dev2.mmio_write(BAR0 + u64::from(DEVICE_CONFIG), &[0; 4]),
        dev2.mmio_write(BAR0 + 20, &[0]),
        dev2.pci_cfg_read(
            window,
            ByteEnabledDwordRead::with_all_bytes_enabled(&mut value),
        ),
        dev2.pci_cfg_write(window, ByteEnabledDwordWrite::with_all_bytes_enabled(0)),
    ] {
        assert!(
            matches!(result, IoResult::Err(IoError::NoResponse)),
            "{result:?}"
        );
    }
    dev2.stop().await;
    dev2.reset().await;
    dev2.start();
    let window = config_window(&mut dev2);
    let IoResult::Defer(read) = dev2.pci_cfg_read(
        window,
        ByteEnabledDwordRead::with_all_bytes_enabled(&mut value),
    ) else {
        panic!("host reset must re-enable device config access");
    };
    let mut bytes = [0; 4];
    read.read_future(&mut bytes).await.unwrap();
    assert_eq!(bytes, [0, 1, 2, 3]);
    dev2.stop().await;
}

#[async_test]
async fn pci_incomplete_restore_blocks_msix_reenable(driver: DefaultDriver) {
    use vmcore::save_restore::AsyncSaveRestore;

    let memory = VirtioTestMemoryAccess::new();
    let guest = VirtioTestGuest::new_split(&driver, &memory, 1, 4, true);
    let mut dev = VirtioPciTestDevice::new(&driver, 1, &memory, None);
    guest
        .setup_pci_device(&mut dev, guest.queue_features())
        .await;

    // Leave vector 1 unmasked but globally disabled, with a pending interrupt.
    let msix = pci_core::spec::caps::COMMON_HEADER_END;
    let enable = ByteEnabledDwordWrite::new(1 << 31, PciConfigByteEnable::BYTE3);
    dev.pci_device
        .pci_cfg_write(msix, ByteEnabledDwordWrite::with_all_bytes_enabled(0))
        .unwrap();
    dev.pci_device.queue_interrupt(0).deliver();
    dev.pci_device.stop().await;
    let good = dev.pci_device.save().await.unwrap();
    let mut bad = dev.pci_device.save().await.unwrap();
    bad.queues[0].common.queue_state = None;

    dev.pci_device.reset().await;
    assert!(dev.pci_device.restore(bad).await.is_err());
    dev.pci_device.start();
    let mut header = 0;
    dev.pci_device
        .pci_cfg_read(
            msix,
            ByteEnabledDwordRead::with_all_bytes_enabled(&mut header),
        )
        .unwrap();
    assert_eq!(header as u8, CapabilityId::MSIX.0);
    let result = dev.pci_device.pci_cfg_write(msix, enable);
    assert_eq!(dev.test_intc.get_next_interrupt(), None);
    assert!(matches!(result, IoResult::Err(IoError::NoResponse)));

    dev.pci_device.reset().await;
    dev.pci_device.restore(good).await.unwrap();
    dev.pci_device.start();
    dev.pci_device.pci_cfg_write(msix, enable).unwrap();
    assert_eq!(dev.test_intc.get_next_interrupt(), Some((1, 0)));
    assert_eq!(dev.test_intc.get_next_interrupt(), None);
    dev.pci_device.stop().await;
}

#[async_test]
async fn pci_config_restore_failure_blocks_save_until_reset(driver: DefaultDriver) {
    use vmcore::save_restore::{AsyncSaveRestore, SavedStateBlob};

    for invalid_command in [false, true] {
        let memory = VirtioTestMemoryAccess::new();
        let mut dev = VirtioPciTestDevice::new(&driver, 1, &memory, None);
        dev.pci_device.stop().await;
        let good = SavedStateBlob::new(dev.pci_device.save().await.unwrap());
        let mut bad = dev.pci_device.save().await.unwrap();
        if invalid_command {
            bad.cfg_space.command = u16::MAX;
        } else {
            bad.cfg_space.capabilities[0].0 = "unknown-capability".into();
        }
        assert!(dev.pci_device.restore(bad).await.is_err());
        assert!(dev.pci_device.save().await.is_err());
        dev.pci_device.start();
        dev.pci_device.stop().await;
        assert!(dev.pci_device.save().await.is_err());

        dev.pci_device.reset().await;
        dev.pci_device.save().await.unwrap();
        dev.pci_device.restore(good.parse().unwrap()).await.unwrap();
        dev.pci_device.save().await.unwrap();
    }
}

#[async_test]
async fn pci_running_restore_does_not_change_config(driver: DefaultDriver) {
    use vmcore::save_restore::AsyncSaveRestore;

    let memory = VirtioTestMemoryAccess::new();
    let mut dev = VirtioPciTestDevice::new(&driver, 1, &memory, None);
    dev.pci_device.stop().await;
    let mut saved = dev.pci_device.save().await.unwrap();
    let interrupt_line = saved.cfg_space.interrupt_line;
    saved.cfg_space.interrupt_line ^= 1;
    dev.pci_device.start();
    assert!(dev.pci_device.save().await.is_err());
    assert!(dev.pci_device.restore(saved).await.is_err());
    dev.pci_device.stop().await;
    assert_eq!(
        dev.pci_device
            .save()
            .await
            .unwrap()
            .cfg_space
            .interrupt_line,
        interrupt_line
    );
}

#[async_test]
async fn pci_save_not_supported_device(_driver: DefaultDriver) {
    use vmcore::save_restore::AsyncSaveRestore;

    let msi_conn = MsiConnection::new();

    // FailingTestDevice does not override supports_save_restore (default false).
    let mut dev = VirtioPciDevice::new(
        Box::new(FailingTestDevice {
            traits: DeviceTraits {
                device_id: VirtioDeviceType::CONSOLE,
                device_features: VirtioDeviceFeatures::new(),
                max_queues: 1,
                device_register_length: 0,
                ..Default::default()
            },
        }),
        VirtioDeviceControl::new(),
        &_driver,
        GuestMemory::empty(),
        PciInterruptModel::Msix(&msi_conn.target()),
        None,
        &mut ExternallyManagedMmioIntercepts,
        None,
    )
    .unwrap();

    let result = dev.save().await;
    assert!(result.is_err(), "save should fail for unsupported device");

    let memory = VirtioTestMemoryAccess::new();
    let mut source = VirtioPciTestDevice::new(&_driver, 1, &memory, None);
    source.pci_device.stop().await;
    let mut saved = source.pci_device.save().await.unwrap();
    saved.cfg_space.interrupt_line = 42;
    assert!(matches!(
        dev.restore(saved).await.unwrap_err(),
        vmcore::save_restore::RestoreError::SavedStateNotSupported
    ));
    let mut value = 0;
    dev.pci_cfg_read(
        0x3c,
        ByteEnabledDwordRead::with_all_bytes_enabled(&mut value),
    )
    .unwrap();
    assert_eq!(value as u8, 0);
}

#[async_test]
async fn mmio_save_not_supported_device(_driver: DefaultDriver) {
    use vmcore::save_restore::AsyncSaveRestore;

    let interrupt = LineInterrupt::detached();

    let mut dev = VirtioMmioDevice::new(
        Box::new(FailingTestDevice {
            traits: DeviceTraits {
                device_id: VirtioDeviceType::CONSOLE,
                device_features: VirtioDeviceFeatures::new(),
                max_queues: 1,
                device_register_length: 0,
                ..Default::default()
            },
        }),
        VirtioDeviceControl::new(),
        &_driver,
        GuestMemory::empty(),
        interrupt,
        None,
        0,
        1,
    )
    .unwrap();

    let result = dev.save().await;
    assert!(result.is_err(), "save should fail for unsupported device");
}

#[async_test]
async fn pci_restore_reinstalls_doorbells(driver: DefaultDriver) {
    use vmcore::save_restore::AsyncSaveRestore;

    const QUEUE_COUNT: u16 = 2;
    // What `setup_pci_device` programs BAR0 to.
    const BAR0_BASE: u64 = 0x10000000000;
    // The test device has 12 bytes of device config after the first 64 bytes.
    let notify_address: u64 = BAR0_BASE + 76;

    let test_mem = VirtioTestMemoryAccess::new();

    let guest = VirtioTestGuest::new_split(&driver, &test_mem, QUEUE_COUNT, 4, true);

    let mut dev = VirtioPciTestDevice::new(&driver, QUEUE_COUNT, &test_mem, None);
    guest
        .setup_pci_device(&mut dev, guest.queue_features())
        .await;

    // What the running device serves, and what the restore has to come back
    // with. Spelled out rather than just counted so a doorbell installed at the
    // wrong address, or one queue short, cannot pass.
    let expected: Vec<DoorbellSpec> = (0..QUEUE_COUNT)
        .map(|i| DoorbellSpec {
            address: notify_address + u64::from(i) * 4,
            value: None,
            length: None,
        })
        .collect();
    assert_eq!(
        test_mem.installed_doorbells(),
        expected,
        "the live device should serve one address-only doorbell per queue"
    );

    dev.pci_device.stop().await;
    let saved = dev.pci_device.save().await.expect("save should succeed");

    // Drop the saved device before restoring, so what the assertions below see
    // can only be the RESTORED device's doorbells and not the original's.
    drop(dev);
    assert!(
        test_mem.installed_doorbells().is_empty(),
        "dropping the saved device should uninstall its doorbells"
    );

    // Restore into a device that is FRESH, with nothing having programmed its
    // BARs - which is the real restore: the guest is resumed mid-flight and never
    // writes its BARs or DRIVER_OK again, so the config space can only come back
    // from the saved state. This test used to program the BARs here by hand
    // before restoring, and that is precisely what hid #159: the doorbells were
    // installed from an address the production path does not have yet at that
    // point, so the assertion held while every restored VM ran without a single
    // doorbell.
    let mut dev2 = VirtioPciTestDevice::new(&driver, QUEUE_COUNT, &test_mem, None);
    dev2.pci_device.stop().await;
    dev2.pci_device
        .restore(saved)
        .await
        .expect("restore should succeed");

    assert_eq!(
        test_mem.installed_doorbells(),
        expected,
        "restore must reinstall every queue's dedicated doorbell; \
         without them each kick is an MMIO exit to userspace instead of the ioeventfd"
    );

    dev2.pci_device.stop().await;
}

#[async_test]
async fn mmio_restore_reinstalls_doorbells(driver: DefaultDriver) {
    use vmcore::save_restore::AsyncSaveRestore;

    let test_mem = VirtioTestMemoryAccess::new();
    let doorbell_registration: Arc<dyn DoorbellRegistration> = test_mem.clone();
    let mem = GuestMemory::new("test", test_mem.clone());
    let driver_source = VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone()));

    let guest = VirtioTestGuest::new_split(&driver, &test_mem, 1, 4, true);

    let interrupt = LineInterrupt::detached();
    let control = VirtioDeviceControl::new();
    let mut dev = VirtioMmioDevice::new(
        Box::new(TestDevice::new(
            &driver_source,
            control.clone(),
            DeviceTraits {
                device_id: VirtioDeviceType::CONSOLE,
                device_features: VirtioDeviceFeatures::new()
                    .with_bank(0, 2 | VIRTIO_F_RING_INDIRECT_DESC | VIRTIO_F_RING_EVENT_IDX),
                max_queues: 1,
                device_register_length: 0,
                ..Default::default()
            },
            None,
        )),
        control,
        &driver,
        mem.clone(),
        interrupt,
        Some(doorbell_registration.clone()),
        0,
        1,
    )
    .unwrap();

    dev.start();
    guest
        .setup_chipset_device(&mut dev, guest.queue_features())
        .await;

    // After setup, doorbells should be registered.
    let doorbells_after_setup = test_mem.doorbell_count.load(Ordering::Relaxed);
    assert!(
        doorbells_after_setup > 0,
        "doorbells should be registered after setup"
    );

    // Stop, save, restore into a new device.
    dev.stop().await;
    let saved = dev.save().await.expect("save should succeed");

    let interrupt2 = LineInterrupt::detached();
    let control = VirtioDeviceControl::new();
    let mut dev2 = VirtioMmioDevice::new(
        Box::new(TestDevice::new(
            &driver_source,
            control.clone(),
            DeviceTraits {
                device_id: VirtioDeviceType::CONSOLE,
                device_features: VirtioDeviceFeatures::new()
                    .with_bank(0, 2 | VIRTIO_F_RING_INDIRECT_DESC | VIRTIO_F_RING_EVENT_IDX),
                max_queues: 1,
                device_register_length: 0,
                ..Default::default()
            },
            None,
        )),
        control,
        &driver,
        mem.clone(),
        interrupt2,
        Some(doorbell_registration),
        0,
        1,
    )
    .unwrap();

    // Reset counter to isolate restore behavior.
    test_mem.doorbell_count.store(0, Ordering::Relaxed);
    dev2.restore(saved).await.expect("restore should succeed");

    // Doorbells must be reinstalled during restore.
    let doorbells_after_restore = test_mem.doorbell_count.load(Ordering::Relaxed);
    assert!(
        doorbells_after_restore > 0,
        "doorbells should be reinstalled after restore, got {doorbells_after_restore}"
    );

    dev2.stop().await;
}

// -- Tests for drain / stop / reset side-effects --

/// Verify that stop() during an in-flight enable applies the enable result
/// so that start() correctly re-enables queues afterward. Without applying
/// the EnableComplete side-effects in stop(), device_status would lack
/// DRIVER_OK and start() would skip queue re-activation.
async fn verify_stop_during_enable_preserves_driver_ok(transport: &mut impl TestTransport) {
    // Write DRIVER_OK — starts an async Enable.
    transport.write_driver_ok();

    // Don't yield — the enable is still in flight. Call stop() which
    // must drain the in-flight enable and apply the EnableComplete result.
    transport.stop().await;

    // device_status must have DRIVER_OK set now.
    assert_ne!(
        transport.read_status() & VIRTIO_DRIVER_OK,
        0,
        "stop() must apply EnableComplete so DRIVER_OK is set"
    );

    // start() should re-enable queues (only happens when driver_ok is set).
    transport.start();
    yield_now().await;
}

#[async_test]
async fn stop_during_enable_preserves_driver_ok_mmio(_driver: DefaultDriver) {
    let mut transport =
        MmioTestTransport::new(Box::new(PartialFailTestDevice::new(1, 99)), &_driver, 1).await;
    verify_stop_during_enable_preserves_driver_ok(&mut transport).await;
}

#[async_test]
async fn stop_during_enable_preserves_driver_ok_pci(_driver: DefaultDriver) {
    let mut transport =
        PciTestTransport::new(Box::new(PartialFailTestDevice::new(1, 99)), &_driver, 1).await;
    verify_stop_during_enable_preserves_driver_ok(&mut transport).await;
}

/// Verify that stop() during an in-flight disable drains the disable
/// and fully resets status without manufacturing a configuration notification.
async fn verify_stop_drains_in_flight_disable(transport: &mut impl TestTransport) {
    // Write DRIVER_OK — starts an async Enable.
    transport.write_driver_ok();

    // Complete the enable.
    yield_now().await;
    transport.poll_once();

    // Write STATUS=0 — starts an async Disable.
    transport.write_status_zero();

    // stop() must drain the in-flight disable and apply
    // DisableComplete which calls reset_status().
    transport.stop().await;

    assert_eq!(
        transport.read_status(),
        0,
        "status must be fully reset after stop() drains an in-flight disable"
    );
    assert_eq!(
        transport.read_config_generation(),
        0,
        "status transitions must not advance config_generation"
    );
}

#[async_test]
async fn stop_drains_pending_reset_mmio(_driver: DefaultDriver) {
    let mut transport =
        MmioTestTransport::new(Box::new(PartialFailTestDevice::new(1, 99)), &_driver, 1).await;
    verify_stop_drains_in_flight_disable(&mut transport).await;
}

#[async_test]
async fn stop_drains_pending_reset_pci(_driver: DefaultDriver) {
    let mut transport =
        PciTestTransport::new(Box::new(PartialFailTestDevice::new(1, 99)), &_driver, 1).await;
    verify_stop_drains_in_flight_disable(&mut transport).await;
}

/// Verify that stop() during an in-flight failed enable resets
/// status without manufacturing a configuration notification.
async fn verify_stop_during_failed_enable_resets_config(transport: &mut impl TestTransport) {
    // Write DRIVER_OK — starts an async Enable that will fail.
    transport.write_driver_ok();

    // stop() drains the failed enable and must call reset_status().
    transport.stop().await;

    assert_eq!(
        transport.read_status(),
        0,
        "status must be 0 after stop() completes a failed enable"
    );
    assert_eq!(
        transport.read_config_generation(),
        0,
        "failed enable must not advance config_generation"
    );
}

#[async_test]
async fn stop_during_failed_enable_resets_config_mmio(_driver: DefaultDriver) {
    let mut transport =
        MmioTestTransport::new(Box::new(PartialFailTestDevice::new(1, 0)), &_driver, 1).await;
    verify_stop_during_failed_enable_resets_config(&mut transport).await;
}

#[async_test]
async fn stop_during_failed_enable_resets_config_pci(_driver: DefaultDriver) {
    let mut transport =
        PciTestTransport::new(Box::new(PartialFailTestDevice::new(1, 0)), &_driver, 1).await;
    verify_stop_during_failed_enable_resets_config(&mut transport).await;
}

/// Test for the `write_at_offset` address-overflow hardening gap.
///
/// The readable-payload reader (`read_from_payload_at_offset`) uses
/// `saturating_add` so a guest-supplied descriptor address that overflows when
/// the device's write offset is added lands out of range instead of wrapping
/// to a low GPA. The writable path (`write_at_offset`) uses a plain `+`, so a
/// descriptor whose `address + offset` overflows `u64` either panics (debug)
/// or wraps into an unrelated low guest page (release), corrupting memory the
/// request never described.
///
/// Here a writable descriptor sits at `u64::MAX - 0x800` and the device writes
/// at offset `0x900`, so `address + offset` wraps to GPA `0xFF`. A correct
/// implementation must fail the write (its real target is out of range) and
/// MUST NOT touch `0xFF`.
#[async_test]
async fn write_at_offset_overflow_does_not_wrap_to_low_gpa(driver: DefaultDriver) {
    use crate::test_helpers::init_avail_ring;
    use crate::test_helpers::init_used_ring;
    use crate::test_helpers::make_available;
    use crate::test_helpers::write_descriptor;

    let mem = GuestMemory::allocate(0x10000);
    let desc_addr = 0x1000;
    let avail_addr = 0x2000;
    let used_addr = 0x3000;
    let size: u16 = 4;

    init_avail_ring(&mem, avail_addr);
    init_used_ring(&mem, used_addr);

    // Sentinel in the low page that the wrapped address (0xFF) would land on.
    mem.write_at(0xFF, &[0x11]).unwrap();

    // Writable descriptor whose address plus the write offset overflows u64:
    //   (u64::MAX - 0x800) + 0x900 == 0xFF  (mod 2^64)
    let overflow_addr = u64::MAX - 0x800;
    write_descriptor(
        &mem,
        desc_addr,
        0,
        overflow_addr,
        0x1000,
        DescriptorFlags::new().with_write(true),
        0,
    );
    let mut avail_idx = 0;
    make_available(&mem, avail_addr, size, 0, &mut avail_idx);

    let params = QueueParams {
        size,
        enable: true,
        desc_addr,
        avail_addr,
        used_addr,
    };
    let queue_event = PolledWait::new(&driver, Event::new()).unwrap();
    let mut queue = VirtioQueue::new(
        VirtioDeviceFeatures::new(),
        params,
        mem.clone(),
        Interrupt::null(),
        queue_event,
        None,
    )
    .unwrap();

    let work = queue.try_next().unwrap().expect("descriptor available");

    // Writing one byte at offset 0x900 targets `overflow_addr + 0x900`, which
    // overflows u64. A correct implementation rejects it as out of range; the
    // buggy one panics (debug) or wraps to GPA 0xFF (release).
    let result = work.write_at_offset(0x900, &mem, &[0xAB]);
    assert!(
        result.is_err(),
        "write to an address that overflows u64 must fail, not wrap around"
    );

    let mut byte = [0u8; 1];
    mem.read_at(0xFF, &mut byte).unwrap();
    assert_eq!(
        byte[0], 0x11,
        "overflowing write must not corrupt the wrapped-to low GPA"
    );
}

/// Test for the packed-ring full-ring wrap-counter bug.
///
/// A single descriptor chain may legally span the entire ring (the maximum
/// length the spec permits). Consuming and completing such a buffer advances
/// both the avail and used cursors by `queue_size` — a full lap — which MUST
/// toggle the respective wrap counters. The device's `(next + count) % size` /
/// `next < old` check misses the exact-wrap case (`next == old`), leaving both
/// wrap counters stale; after that, a conformant driver's next (correctly
/// wrapped) descriptor is invisible to the device.
///
/// This drives a real packed `VirtioQueue` through the public API: a
/// conformant driver makes a full-ring 4-descriptor chain available, the
/// device consumes and completes it, and the saved queue state must show both
/// wrap counters flipped.
#[async_test]
async fn packed_full_ring_chain_toggles_wrap_counters(driver: DefaultDriver) {
    // Packed descriptor: address(u64)@0, length(u32)@8, buffer_id(u16)@12,
    // flags(u16)@14.
    fn write_packed_desc(
        mem: &GuestMemory,
        desc_addr: u64,
        index: u16,
        addr: u64,
        len: u32,
        buffer_id: u16,
        flags: DescriptorFlags,
    ) {
        let base = desc_addr + index as u64 * 16;
        mem.write_at(base, &addr.to_le_bytes()).unwrap();
        mem.write_at(base + 8, &len.to_le_bytes()).unwrap();
        mem.write_at(base + 12, &buffer_id.to_le_bytes()).unwrap();
        mem.write_at(base + 14, &flags.into_bits().to_le_bytes())
            .unwrap();
    }

    let mem = GuestMemory::allocate(0x10000);
    let desc_addr = 0x1000;
    let avail_addr = 0x2000;
    let used_addr = 0x3000;
    let data_addr = 0x4000;
    let size: u16 = 4;

    // Conformant driver, wrap counter = 1: make a chain spanning all `size`
    // descriptors available (AVAIL=1, USED=0). The buffer id lives on the last
    // descriptor; every descriptor but the last sets NEXT.
    for i in 0..size {
        let last = i == size - 1;
        let flags = DescriptorFlags::new().with_available(true).with_next(!last);
        let buffer_id = if last { 42 } else { 0 };
        write_packed_desc(
            &mem,
            desc_addr,
            i,
            data_addr + i as u64 * 0x1000,
            0x1000,
            buffer_id,
            flags,
        );
    }

    let params = QueueParams {
        size,
        enable: true,
        desc_addr,
        avail_addr,
        used_addr,
    };
    let queue_event = PolledWait::new(&driver, Event::new()).unwrap();
    let mut queue = VirtioQueue::new(
        VirtioDeviceFeatures::new().with_bank(1, VIRTIO_F_VERSION_1 | VIRTIO_F_RING_PACKED),
        params,
        mem.clone(),
        Interrupt::null(),
        queue_event,
        None,
    )
    .unwrap();

    // The device consumes the full-ring buffer (all four descriptors) and
    // completes it.
    let work = queue
        .try_next()
        .unwrap()
        .expect("full-ring buffer available");
    assert_eq!(
        work.payload.len(),
        4,
        "chain should span all four descriptors"
    );
    queue.complete(work, 4);

    // After one full lap a spec-conformant device must have toggled both wrap
    // counters. The packed queue state encodes the wrap bit at bit 15, so a
    // correct device reports 0 for both; the buggy device leaves them at
    // 0x8000.
    let state = queue.queue_state();
    assert_eq!(
        state.avail_index, 0,
        "avail wrap counter must toggle after a full-ring lap"
    );
    assert_eq!(
        state.used_index, 0,
        "used wrap counter must toggle after a full-ring lap"
    );
}

/// Directly exercises the in-order completion helper: with it in front of the
/// queue, descriptors completed out of order are published to the used ring
/// strictly in avail (consumption) order.
#[async_test]
async fn in_order_completion_publishes_in_avail_order(driver: DefaultDriver) {
    use crate::in_order::InOrderCompletion;
    use crate::test_helpers::init_avail_ring;
    use crate::test_helpers::init_used_ring;
    use crate::test_helpers::make_available;
    use crate::test_helpers::read_used;
    use crate::test_helpers::write_descriptor;

    let mem = GuestMemory::allocate(0x10000);
    let desc_addr = 0x1000;
    let avail_addr = 0x2000;
    let used_addr = 0x3000;
    let data_addr = 0x4000;
    let size: u16 = 8;

    init_avail_ring(&mem, avail_addr);
    init_used_ring(&mem, used_addr);

    let params = QueueParams {
        size,
        enable: true,
        desc_addr,
        avail_addr,
        used_addr,
    };
    let event = Event::new();
    let interrupt_event = Event::new();
    let notify = Interrupt::from_event(interrupt_event);
    let queue_event = PolledWait::new(&driver, event).unwrap();
    let mut queue = VirtioQueue::new(
        VirtioDeviceFeatures::new(),
        params,
        mem.clone(),
        notify,
        queue_event,
        None,
    )
    .unwrap();
    let mut in_order = InOrderCompletion::new(size);

    // Make three writeable descriptors available.
    let mut avail_idx = 0;
    for i in 0..3u16 {
        write_descriptor(
            &mem,
            desc_addr,
            i,
            data_addr + i as u64 * 0x100,
            0x100,
            DescriptorFlags::new().with_write(true),
            0,
        );
        make_available(&mem, avail_addr, size, i, &mut avail_idx);
    }

    let w0 = in_order.try_next(&mut queue).unwrap().unwrap();
    let w1 = in_order.try_next(&mut queue).unwrap().unwrap();
    let w2 = in_order.try_next(&mut queue).unwrap().unwrap();

    let mut used_idx = 0;

    // Complete the last descriptor first: nothing may be published yet.
    in_order.complete(&mut queue, w2.into_completion(), 22);
    assert!(read_used(&mem, used_addr, size, &mut used_idx).is_none());

    // Complete descriptor 0: it publishes, but descriptor 2 must wait for 1.
    in_order.complete(&mut queue, w0.into_completion(), 10);
    assert_eq!(
        read_used(&mem, used_addr, size, &mut used_idx),
        Some((0, 10))
    );
    assert!(read_used(&mem, used_addr, size, &mut used_idx).is_none());

    // Complete descriptor 1: now 1 and the already-filled 2 flush in order.
    in_order.complete(&mut queue, w1.into_completion(), 11);
    assert_eq!(
        read_used(&mem, used_addr, size, &mut used_idx),
        Some((1, 11))
    );
    assert_eq!(
        read_used(&mem, used_addr, size, &mut used_idx),
        Some((2, 22))
    );
}

#[async_test]
async fn in_order_defers_reuse_until_published(driver: DefaultDriver) {
    use crate::in_order::InOrderCompletion;
    use crate::test_helpers::make_available;
    use crate::test_helpers::read_used;

    for (buffered, initial_index) in [
        (false, 0),
        (true, 0),
        (false, u16::MAX - 1),
        (true, u16::MAX - 1),
    ] {
        let (mem, mut queue) = new_bound_test_queue(
            &driver,
            false,
            Some(QueueState {
                avail_index: initial_index,
                used_index: initial_index,
            }),
        );
        mem.write_plain(BOUND_TEST_AVAIL_ADDR + AVAIL_OFFSET_IDX, &initial_index)
            .unwrap();
        mem.write_plain(BOUND_TEST_USED_ADDR + USED_OFFSET_IDX, &initial_index)
            .unwrap();
        let mut in_order = InOrderCompletion::new(BOUND_TEST_QUEUE_SIZE);
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(in_order.poll_kick(&mut queue, &mut cx).is_pending());
        let mut avail = initial_index;
        for id in [3, 0, 0, 2] {
            make_available(
                &mem,
                BOUND_TEST_AVAIL_ADDR,
                BOUND_TEST_QUEUE_SIZE,
                id,
                &mut avail,
            );
        }
        let first = in_order.try_next(&mut queue).unwrap().unwrap();
        let mut second = Some(in_order.try_next(&mut queue).unwrap().unwrap());

        // The reused head is left unconsumed, holding back the descriptors
        // behind it, until its earlier use is published.
        let state = queue.queue_state();
        assert!(in_order.try_next(&mut queue).unwrap().is_none());
        assert!(in_order.try_next(&mut queue).unwrap().is_none());
        assert!(queue.poll_kick(&mut cx).is_ready());
        assert!(in_order.poll_kick(&mut queue, &mut cx).is_pending());
        assert_eq!(
            queue.queue_state(),
            state,
            "reused head must not be consumed"
        );
        assert_eq!(in_order.outstanding(), 2);

        if buffered {
            in_order.complete(&mut queue, second.take().unwrap().into_completion(), 20);
            assert!(in_order.poll_kick(&mut queue, &mut cx).is_pending());
            assert!(in_order.try_next(&mut queue).unwrap().is_none());
        }

        in_order.complete(&mut queue, first.into_completion(), 30);
        let mut used = initial_index;
        assert_eq!(
            read_used(&mem, BOUND_TEST_USED_ADDR, BOUND_TEST_QUEUE_SIZE, &mut used),
            Some((3, 30))
        );
        if let Some(second) = second {
            // Publication allows a retry even if the reused head is still
            // outstanding. The retry parks again at the new outstanding count.
            assert!(in_order.poll_kick(&mut queue, &mut cx).is_ready());
            assert!(in_order.try_next(&mut queue).unwrap().is_none());
            assert!(in_order.poll_kick(&mut queue, &mut cx).is_pending());
            assert!(in_order.poll_kick(&mut queue, &mut cx).is_pending());
            in_order.complete(&mut queue, second.into_completion(), 20);
        }
        assert_eq!(
            read_used(&mem, BOUND_TEST_USED_ADDR, BOUND_TEST_QUEUE_SIZE, &mut used),
            Some((0, 20))
        );
        assert!(in_order.poll_kick(&mut queue, &mut cx).is_ready());

        // Once published, the reused head and the work behind it proceed
        // normally.
        let third = in_order.try_next(&mut queue).unwrap().unwrap();
        assert_eq!(third.descriptor_index(), 0);
        let fourth = in_order.try_next(&mut queue).unwrap().unwrap();
        assert_eq!(fourth.descriptor_index(), 2);
        in_order.complete(&mut queue, fourth.into_completion(), 50);
        in_order.complete(&mut queue, third.into_completion(), 40);
        for expected in [(0, 40), (2, 50)] {
            assert_eq!(
                read_used(&mem, BOUND_TEST_USED_ADDR, BOUND_TEST_QUEUE_SIZE, &mut used),
                Some(expected)
            );
        }
        assert_eq!(in_order.outstanding(), 0);
        assert!(in_order.poll_kick(&mut queue, &mut cx).is_pending());
    }
}

#[async_test]
async fn in_order_successful_fetch_clears_deferral(driver: DefaultDriver) {
    use crate::in_order::InOrderCompletion;
    use crate::test_helpers::make_available;

    let (mem, mut queue) = new_bound_test_queue(&driver, false, None);
    let mut in_order = InOrderCompletion::new(BOUND_TEST_QUEUE_SIZE);
    let mut avail = 0;
    for id in [0, 0, 2] {
        make_available(
            &mem,
            BOUND_TEST_AVAIL_ADDR,
            BOUND_TEST_QUEUE_SIZE,
            id,
            &mut avail,
        );
    }
    let first = in_order.try_next(&mut queue).unwrap().unwrap();
    assert!(in_order.try_next(&mut queue).unwrap().is_none());
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    assert!(in_order.poll_kick(&mut queue, &mut cx).is_pending());

    // The guest replaces the unconsumed entry rather than waiting for its
    // earlier use. After completing that use, a successful fetch brings the
    // outstanding count back to the snapshot and must clear the old deferral.
    mem.write_plain(
        BOUND_TEST_AVAIL_ADDR + AVAIL_OFFSET_RING + AVAIL_ELEMENT_SIZE,
        &1u16,
    )
    .unwrap();
    in_order.complete(&mut queue, first.into_completion(), 0);
    let second = in_order.try_next(&mut queue).unwrap().unwrap();
    assert_eq!(second.descriptor_index(), 1);
    assert!(in_order.poll_kick(&mut queue, &mut cx).is_ready());
    let third = in_order.try_next(&mut queue).unwrap().unwrap();
    assert_eq!(third.descriptor_index(), 2);
    for work in [second, third] {
        in_order.complete(&mut queue, work.into_completion(), 0);
    }
    assert!(in_order.try_next(&mut queue).unwrap().is_none());
    assert!(in_order.poll_kick(&mut queue, &mut cx).is_pending());
}

#[async_test]
async fn in_order_rechecks_deferred_descriptor(driver: DefaultDriver) {
    use crate::in_order::InOrderCompletion;
    use crate::test_helpers::make_available;
    use crate::test_helpers::write_descriptor;

    let (mem, mut queue) = new_bound_test_queue(&driver, false, None);
    let mut in_order = InOrderCompletion::new(BOUND_TEST_QUEUE_SIZE);
    let mut avail = 0;
    for _ in 0..2 {
        make_available(
            &mem,
            BOUND_TEST_AVAIL_ADDR,
            BOUND_TEST_QUEUE_SIZE,
            0,
            &mut avail,
        );
    }
    let _work = in_order.try_next(&mut queue).unwrap().unwrap();
    assert!(in_order.try_next(&mut queue).unwrap().is_none());
    let state = queue.queue_state();

    // A blocked retry must still validate descriptor metadata.
    write_descriptor(
        &mem,
        BOUND_TEST_DESC_ADDR,
        0,
        BOUND_TEST_DATA_ADDR,
        0x100,
        DescriptorFlags::new().with_next(true),
        0,
    );
    let error = in_order
        .try_next(&mut queue)
        .err()
        .expect("a deferred head must not hide a malformed chain");
    assert!(matches!(queue_error(&error), Some(QueueError::TooLong)));
    assert_eq!(queue.queue_state(), state);
    assert!(in_order.try_next(&mut queue).unwrap().is_none());
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    assert!(in_order.poll_kick(&mut queue, &mut cx).is_pending());
}

/// With every head outstanding, a reused head would oversubscribe the ring.
/// It must be deferred rather than failing the queue.
#[async_test]
async fn in_order_defers_reuse_on_full_ring(driver: DefaultDriver) {
    use crate::in_order::InOrderCompletion;
    use crate::test_helpers::make_available;
    use crate::test_helpers::read_used;

    let (mem, mut queue) = new_bound_test_queue(&driver, false, None);
    let mut in_order = InOrderCompletion::new(BOUND_TEST_QUEUE_SIZE);
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    let mut avail = 0;
    for id in [0, 1, 2, 3, 0] {
        make_available(
            &mem,
            BOUND_TEST_AVAIL_ADDR,
            BOUND_TEST_QUEUE_SIZE,
            id,
            &mut avail,
        );
    }
    let mut work: Vec<_> = (0..BOUND_TEST_QUEUE_SIZE)
        .map(|_| Some(in_order.try_next(&mut queue).unwrap().unwrap()))
        .collect();

    // Capacity alone does not block waiting: first try the available work.
    assert!(in_order.poll_kick(&mut queue, &mut cx).is_ready());
    let state = queue.queue_state();
    assert!(in_order.try_next(&mut queue).unwrap().is_none());
    assert!(in_order.poll_kick(&mut queue, &mut cx).is_pending());
    assert_eq!(
        queue.queue_state(),
        state,
        "reused head must not be consumed"
    );

    // An out-of-order completion frees no head, so the reuse stays deferred.
    in_order.complete(&mut queue, work[1].take().unwrap().into_completion(), 10);
    assert!(in_order.try_next(&mut queue).unwrap().is_none());
    assert!(in_order.poll_kick(&mut queue, &mut cx).is_pending());

    in_order.complete(&mut queue, work[0].take().unwrap().into_completion(), 0);
    assert!(in_order.poll_kick(&mut queue, &mut cx).is_ready());
    let mut used = 0;
    for expected in [(0, 0), (1, 10)] {
        assert_eq!(
            read_used(&mem, BOUND_TEST_USED_ADDR, BOUND_TEST_QUEUE_SIZE, &mut used),
            Some(expected)
        );
    }

    let reused = in_order.try_next(&mut queue).unwrap().unwrap();
    assert_eq!(reused.descriptor_index(), 0);
    assert_eq!(in_order.outstanding(), 3);
}

#[async_test]
async fn in_order_rejects_reposted_packed_chain_filling_ring(driver: DefaultDriver) {
    use crate::in_order::InOrderCompletion;

    for wrap in [true, false] {
        let initial_index = u16::from(wrap) << 15;
        let (mem, mut queue) = new_bound_test_queue(
            &driver,
            true,
            Some(QueueState {
                avail_index: initial_index,
                used_index: initial_index,
            }),
        );
        let mut in_order = InOrderCompletion::new(BOUND_TEST_QUEUE_SIZE);
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        let post_chain = |wrap| {
            for index in 0..BOUND_TEST_QUEUE_SIZE {
                write_packed_descriptor(
                    &mem,
                    index,
                    BOUND_TEST_DATA_ADDR + u64::from(index) * 0x100,
                    index,
                    DescriptorFlags::new()
                        .with_write(true)
                        .with_next(index + 1 < BOUND_TEST_QUEUE_SIZE)
                        .with_available(wrap)
                        .with_used(!wrap),
                );
            }
        };
        post_chain(wrap);
        assert!(in_order.poll_kick(&mut queue, &mut cx).is_ready());
        let work = in_order.try_next(&mut queue).unwrap().unwrap();
        assert_eq!(work.payload.len(), usize::from(BOUND_TEST_QUEUE_SIZE));
        assert_eq!(in_order.outstanding(), 1);
        assert!(in_order.try_next(&mut queue).unwrap().is_none());
        assert!(in_order.poll_kick(&mut queue, &mut cx).is_pending());

        // Publication overwrites the reposted head, so packed overlap cannot
        // be deferred even though only one head is outstanding.
        post_chain(!wrap);
        let state = queue.queue_state();
        let error = in_order
            .try_next(&mut queue)
            .err()
            .expect("a reposted packed chain must fail the queue");
        assert_in_flight_error(error, BOUND_TEST_QUEUE_SIZE, BOUND_TEST_QUEUE_SIZE);
        assert!(in_order.poll_kick(&mut queue, &mut cx).is_pending());
        assert_eq!(queue.queue_state(), state);

        in_order.complete(&mut queue, work.into_completion(), 0);
        assert_eq!(in_order.outstanding(), 0);
        assert_eq!(queue.queue_state().used_index, state.avail_index);
        // Retry immediately, without reposting the overwritten descriptors.
        assert!(in_order.try_next(&mut queue).unwrap().is_none());
        assert!(in_order.poll_kick(&mut queue, &mut cx).is_pending());
    }
}

#[async_test]
async fn in_order_packed_reuse_after_publication_and_wrap(driver: DefaultDriver) {
    use crate::in_order::InOrderCompletion;

    for buffered in [false, true] {
        let (mem, mut queue) = new_bound_test_queue(&driver, true, None);
        let mut in_order = InOrderCompletion::new(BOUND_TEST_QUEUE_SIZE);

        for wrap in [true, false, true] {
            let mut work = Vec::new();
            for index in 0..BOUND_TEST_QUEUE_SIZE {
                write_packed_descriptor(
                    &mem,
                    index,
                    BOUND_TEST_DATA_ADDR + u64::from(index) * 0x100,
                    BOUND_TEST_QUEUE_SIZE - 1 - index,
                    DescriptorFlags::new()
                        .with_write(true)
                        .with_available(wrap)
                        .with_used(!wrap),
                );
                work.push(in_order.try_next(&mut queue).unwrap().unwrap());
            }
            assert_eq!(in_order.outstanding(), usize::from(BOUND_TEST_QUEUE_SIZE));
            assert_eq!(queue.queue_state().avail_index, u16::from(!wrap) << 15);

            if buffered {
                work.reverse();
            }
            for work in work {
                let index = work.descriptor_index();
                in_order.complete(&mut queue, work.into_completion(), u32::from(index) + 1);
                if buffered && index != 0 {
                    assert_eq!(queue.queue_state().used_index, u16::from(wrap) << 15);
                    assert_eq!(in_order.outstanding(), usize::from(BOUND_TEST_QUEUE_SIZE));
                }
            }
            assert_eq!(in_order.outstanding(), 0);
            assert_eq!(queue.queue_state().used_index, u16::from(!wrap) << 15);

            for index in 0..BOUND_TEST_QUEUE_SIZE {
                let descriptor = mem
                    .read_plain::<PackedDescriptor>(
                        BOUND_TEST_DESC_ADDR
                            + u64::from(index) * size_of::<PackedDescriptor>() as u64,
                    )
                    .unwrap();
                assert_eq!(
                    descriptor.buffer_id.get(),
                    BOUND_TEST_QUEUE_SIZE - 1 - index
                );
                assert_eq!(descriptor.length.get(), u32::from(index) + 1);
                assert_eq!(descriptor.flags().available(), wrap);
                assert_eq!(descriptor.flags().used(), wrap);
            }
            assert!(in_order.try_next(&mut queue).unwrap().is_none());
        }
    }
}

/// Completing the same descriptor twice while it is still outstanding is an
/// internal invariant violation (`try_next` defers guest-induced duplicates),
/// so the in-order helper must fail fast rather than silently
/// stalling the used ring.
#[async_test]
#[should_panic(expected = "completed more than once")]
async fn in_order_double_complete_panics(driver: DefaultDriver) {
    use crate::in_order::InOrderCompletion;
    use crate::test_helpers::init_avail_ring;
    use crate::test_helpers::init_used_ring;
    use crate::test_helpers::make_available;
    use crate::test_helpers::write_descriptor;

    let mem = GuestMemory::allocate(0x10000);
    let desc_addr = 0x1000;
    let avail_addr = 0x2000;
    let used_addr = 0x3000;
    let data_addr = 0x4000;
    let size: u16 = 8;

    init_avail_ring(&mem, avail_addr);
    init_used_ring(&mem, used_addr);

    let params = QueueParams {
        size,
        enable: true,
        desc_addr,
        avail_addr,
        used_addr,
    };
    let event = Event::new();
    let notify = Interrupt::from_event(Event::new());
    let queue_event = PolledWait::new(&driver, event).unwrap();
    let mut queue = VirtioQueue::new(
        VirtioDeviceFeatures::new(),
        params,
        mem.clone(),
        notify,
        queue_event,
        None,
    )
    .unwrap();
    let mut in_order = InOrderCompletion::new(size);

    // Descriptors 0 and 1, with 1 made available twice so two works share
    // descriptor index 1.
    let mut avail_idx = 0;
    for i in 0..2u16 {
        write_descriptor(
            &mem,
            desc_addr,
            i,
            data_addr + i as u64 * 0x100,
            0x100,
            DescriptorFlags::new().with_write(true),
            0,
        );
        make_available(&mem, avail_addr, size, i, &mut avail_idx);
    }
    make_available(&mem, avail_addr, size, 1, &mut avail_idx);

    let _w0 = in_order.try_next(&mut queue).unwrap().unwrap();
    let w1a = in_order.try_next(&mut queue).unwrap().unwrap();
    // Bypass the tracker to model an internal caller violating the completion
    // contract; its normal consume path defers this guest descriptor reuse.
    let w1b = queue.try_next().unwrap().unwrap();

    // w0 (descriptor 0) is never completed, so descriptor 1 stays buffered
    // behind it; completing index 1 twice while buffered must panic.
    in_order.complete(&mut queue, w1a.into_completion(), 1);
    in_order.complete(&mut queue, w1b.into_completion(), 1);
}

#[async_test]
async fn completion_write_failure_releases_queue_capacity(driver: DefaultDriver) {
    use crate::test_helpers::read_used_idx;

    for prepared in [false, true] {
        for offset in [USED_OFFSET_RING, USED_OFFSET_IDX] {
            let access = VirtioTestMemoryAccess::new();
            access.modify_memory_map(BOUND_TEST_DESC_ADDR, &vec![0; 0x4000], true);
            let mem = GuestMemory::new("completion-write-failure", access.clone());
            let (mem, mut queue) =
                new_bound_test_queue_with_memory(&driver, false, None, mem).unwrap();
            make_split_bound_test_work(&mem, BOUND_TEST_QUEUE_SIZE, 0);
            let work: Vec<_> = (0..BOUND_TEST_QUEUE_SIZE)
                .map(|_| queue.try_next().unwrap().unwrap())
                .collect();
            let failed_address = BOUND_TEST_USED_ADDR + offset;
            *access.failed_write_range.lock() = Some(failed_address..failed_address + 2);

            for work in work {
                if prepared {
                    queue.complete_prepared(work.into_completion(), 0);
                } else {
                    queue.complete(work, 0);
                }
            }
            assert_eq!(read_used_idx(&mem, BOUND_TEST_USED_ADDR), 0);

            make_split_bound_test_work(&mem, BOUND_TEST_QUEUE_SIZE, BOUND_TEST_QUEUE_SIZE);
            for _ in 0..BOUND_TEST_QUEUE_SIZE {
                assert!(
                    queue.try_next().unwrap().is_some(),
                    "failed publication must not strand host queue capacity"
                );
            }
        }
    }
}

#[async_test]
async fn in_order_write_failure_releases_ownership_and_capacity(driver: DefaultDriver) {
    use crate::in_order::InOrderCompletion;
    use crate::test_helpers::read_used_idx;

    for buffered in [false, true] {
        for offset in [USED_OFFSET_RING, USED_OFFSET_IDX] {
            for outstanding in [1, BOUND_TEST_QUEUE_SIZE] {
                let access = VirtioTestMemoryAccess::new();
                access.modify_memory_map(BOUND_TEST_DESC_ADDR, &vec![0; 0x4000], true);
                let mem = GuestMemory::new("in-order-write-failure", access.clone());
                let (mem, mut queue) =
                    new_bound_test_queue_with_memory(&driver, false, None, mem).unwrap();
                let mut in_order = InOrderCompletion::new(BOUND_TEST_QUEUE_SIZE);
                make_split_bound_test_work(&mem, outstanding, 0);
                let mut work: Vec<_> = (0..outstanding)
                    .map(|_| in_order.try_next(&mut queue).unwrap().unwrap())
                    .collect();
                make_split_bound_test_work(&mem, BOUND_TEST_QUEUE_SIZE, outstanding);
                let state = queue.queue_state();
                let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
                assert!(in_order.try_next(&mut queue).unwrap().is_none());
                assert_eq!(queue.queue_state(), state);
                assert!(in_order.poll_kick(&mut queue, &mut cx).is_pending());
                let failed_address = BOUND_TEST_USED_ADDR + offset;
                *access.failed_write_range.lock() = Some(failed_address..failed_address + 2);

                if buffered {
                    work.reverse();
                }
                for work in work {
                    in_order.complete(&mut queue, work.into_completion(), 0);
                    if buffered && in_order.outstanding() != 0 {
                        assert!(in_order.poll_kick(&mut queue, &mut cx).is_pending());
                    }
                }
                assert_eq!(read_used_idx(&mem, BOUND_TEST_USED_ADDR), 0);
                assert_eq!(in_order.outstanding(), 0);
                if offset == USED_OFFSET_RING {
                    assert_eq!(queue.queue_state().used_index, state.used_index);
                }
                assert!(
                    in_order.poll_kick(&mut queue, &mut cx).is_ready(),
                    "failed publication must not strand deferred work"
                );

                for index in 0..BOUND_TEST_QUEUE_SIZE {
                    assert_eq!(
                        in_order
                            .try_next(&mut queue)
                            .unwrap()
                            .unwrap()
                            .descriptor_index(),
                        index,
                        "failed publication must not strand host descriptor ownership or capacity",
                    );
                }
            }
        }
    }
}

const BOUND_TEST_QUEUE_SIZE: u16 = 4;
const BOUND_TEST_DESC_ADDR: u64 = 0x1000;
const BOUND_TEST_AVAIL_ADDR: u64 = 0x2000;
const BOUND_TEST_USED_ADDR: u64 = 0x3000;
const BOUND_TEST_DATA_ADDR: u64 = 0x4000;

fn bound_test_params(size: u16) -> QueueParams {
    QueueParams {
        size,
        enable: true,
        desc_addr: BOUND_TEST_DESC_ADDR,
        avail_addr: BOUND_TEST_AVAIL_ADDR,
        used_addr: BOUND_TEST_USED_ADDR,
    }
}

fn new_bound_test_queue(
    driver: &DefaultDriver,
    packed: bool,
    initial_state: Option<QueueState>,
) -> (GuestMemory, VirtioQueue) {
    new_bound_test_queue_result(driver, packed, initial_state).unwrap()
}

fn new_bound_test_queue_result(
    driver: &DefaultDriver,
    packed: bool,
    initial_state: Option<QueueState>,
) -> Result<(GuestMemory, VirtioQueue), QueueError> {
    new_bound_test_queue_with_memory(
        driver,
        packed,
        initial_state,
        GuestMemory::allocate(0x10000),
    )
}

fn new_bound_test_queue_with_memory(
    driver: &DefaultDriver,
    packed: bool,
    initial_state: Option<QueueState>,
    mem: GuestMemory,
) -> Result<(GuestMemory, VirtioQueue), QueueError> {
    use crate::test_helpers::init_avail_ring;
    use crate::test_helpers::init_used_ring;
    use crate::test_helpers::write_descriptor;

    init_avail_ring(&mem, BOUND_TEST_AVAIL_ADDR);
    init_used_ring(&mem, BOUND_TEST_USED_ADDR);
    if !packed {
        for index in 0..BOUND_TEST_QUEUE_SIZE {
            write_descriptor(
                &mem,
                BOUND_TEST_DESC_ADDR,
                index,
                BOUND_TEST_DATA_ADDR + u64::from(index) * 0x100,
                0x100,
                DescriptorFlags::new().with_write(true),
                0,
            );
        }
    }
    let features = if packed {
        VirtioDeviceFeatures::new().with_bank(1, VIRTIO_F_VERSION_1 | VIRTIO_F_RING_PACKED)
    } else {
        VirtioDeviceFeatures::new()
    };
    let queue = VirtioQueue::new(
        features,
        bound_test_params(BOUND_TEST_QUEUE_SIZE),
        mem.clone(),
        Interrupt::from_event(Event::new()),
        PolledWait::new(driver, Event::new()).unwrap(),
        initial_state,
    )?;
    Ok((mem, queue))
}

fn queue_error(error: &io::Error) -> Option<&QueueError> {
    error
        .get_ref()
        .and_then(|error| error.downcast_ref::<QueueError>())
}

fn assert_in_flight_error(error: io::Error, in_flight: u16, requested: u16) {
    assert!(matches!(
        queue_error(&error),
        Some(QueueError::TooManyInFlightDescriptors {
            in_flight: actual_in_flight,
            requested: actual_requested,
            queue_size: BOUND_TEST_QUEUE_SIZE,
        }) if *actual_in_flight == in_flight && *actual_requested == requested
    ));
}

/// Points descriptor 0 at itself and makes it available. The chain never
/// terminates, so the queue rejects it with [`QueueError::TooLong`].
fn make_split_cyclic_chain(mem: &GuestMemory) {
    use crate::test_helpers::make_available;
    use crate::test_helpers::write_descriptor;

    write_descriptor(
        mem,
        BOUND_TEST_DESC_ADDR,
        0,
        BOUND_TEST_DATA_ADDR,
        0x100,
        DescriptorFlags::new().with_write(true).with_next(true),
        0,
    );
    let mut avail_idx = 0;
    make_available(
        mem,
        BOUND_TEST_AVAIL_ADDR,
        BOUND_TEST_QUEUE_SIZE,
        0,
        &mut avail_idx,
    );
}

fn next_error(queue: &mut VirtioQueue) -> io::Error {
    match queue.try_next() {
        Err(error) => error,
        Ok(_) => panic!("queue accepted too many in-flight descriptors"),
    }
}

fn make_split_bound_test_work(mem: &GuestMemory, count: u16, initial_avail: u16) {
    use crate::test_helpers::make_available;

    let mut avail = initial_avail;
    for index in 0..count {
        make_available(
            mem,
            BOUND_TEST_AVAIL_ADDR,
            BOUND_TEST_QUEUE_SIZE,
            index % BOUND_TEST_QUEUE_SIZE,
            &mut avail,
        );
    }
}

#[async_test]
async fn recover_split_outstanding_across_cursor_wrap(driver: DefaultDriver) {
    for complete in [false, true] {
        let (mem, mut queue) = new_bound_test_queue(
            &driver,
            false,
            Some(QueueState {
                avail_index: 1,
                used_index: u16::MAX,
            }),
        );
        make_split_bound_test_work(&mem, 3, u16::MAX);
        if complete {
            queue.complete_uncompleted().unwrap();
            assert_eq!(
                queue.queue_state(),
                QueueState {
                    avail_index: 1,
                    used_index: 1
                }
            );
            assert_eq!(
                mem.read_plain::<u16_le>(BOUND_TEST_USED_ADDR + USED_OFFSET_IDX)
                    .unwrap()
                    .get(),
                1
            );
            assert_eq!(queue.try_next().unwrap().unwrap().descriptor_index(), 2);
        } else {
            queue.rewind_uncompleted();
            for expected in 0..3 {
                let work = queue.try_next().unwrap().unwrap();
                assert_eq!(work.descriptor_index(), expected);
                queue.complete(work, 0);
            }
        }
        assert!(queue.try_next().unwrap().is_none());
    }
}

#[async_test]
async fn recover_packed_outstanding_chain_across_wrap(driver: DefaultDriver) {
    let (mem, mut queue) = new_bound_test_queue(
        &driver,
        true,
        Some(QueueState {
            avail_index: 1,
            used_index: 0x8003,
        }),
    );
    write_packed_descriptor(
        &mem,
        3,
        BOUND_TEST_DATA_ADDR,
        3,
        DescriptorFlags::new().with_available(true).with_next(true),
    );
    write_packed_descriptor(
        &mem,
        0,
        BOUND_TEST_DATA_ADDR + 0x100,
        3,
        DescriptorFlags::new().with_used(true),
    );
    write_packed_descriptor(
        &mem,
        1,
        BOUND_TEST_DATA_ADDR + 0x200,
        1,
        DescriptorFlags::new().with_used(true),
    );
    queue.complete_uncompleted().unwrap();
    assert_eq!(
        queue.queue_state(),
        QueueState {
            avail_index: 1,
            used_index: 1
        }
    );
    let work = queue.try_next().unwrap().unwrap();
    assert_eq!(work.descriptor_index(), 1);
    queue.complete(work, 0);
    assert!(queue.try_next().unwrap().is_none());
}

#[async_test]
async fn recovery_rejects_cursor_inside_packed_chain(driver: DefaultDriver) {
    let (mem, mut queue) = new_bound_test_queue(
        &driver,
        true,
        Some(QueueState {
            avail_index: 0,
            used_index: 0x8003,
        }),
    );
    write_packed_descriptor(
        &mem,
        3,
        BOUND_TEST_DATA_ADDR,
        3,
        DescriptorFlags::new().with_available(true).with_next(true),
    );
    write_packed_descriptor(
        &mem,
        0,
        BOUND_TEST_DATA_ADDR + 0x100,
        3,
        DescriptorFlags::new().with_used(true),
    );
    assert!(
        queue
            .complete_uncompleted()
            .unwrap_err()
            .to_string()
            .contains("inside a descriptor chain")
    );
    assert_eq!(queue.queue_state().used_index, 0x8003);
}

fn write_packed_descriptor(
    mem: &GuestMemory,
    index: u16,
    addr: u64,
    buffer_id: u16,
    flags: DescriptorFlags,
) {
    let base = BOUND_TEST_DESC_ADDR + size_of::<PackedDescriptor>() as u64 * u64::from(index);
    for (offset, bytes) in [
        (
            std::mem::offset_of!(PackedDescriptor, address),
            addr.to_le_bytes().as_slice(),
        ),
        (
            std::mem::offset_of!(PackedDescriptor, buffer_id),
            buffer_id.to_le_bytes().as_slice(),
        ),
        (
            std::mem::offset_of!(PackedDescriptor, flags_raw),
            u16::from(flags).to_le_bytes().as_slice(),
        ),
    ] {
        mem.write_at(base + offset as u64, bytes).unwrap();
    }
    mem.write_at(
        base + std::mem::offset_of!(PackedDescriptor, length) as u64,
        &0x100u32.to_le_bytes(),
    )
    .unwrap();
}

#[async_test]
async fn peek_with_backpressure_preserves_queue_errors(driver: DefaultDriver) {
    let (mem, mut queue) = new_bound_test_queue(&driver, false, None);
    make_split_cyclic_chain(&mem);

    let error = queue
        .try_peek_with_backpressure()
        .err()
        .expect("a malformed chain must still fail the queue");
    assert!(matches!(queue_error(&error), Some(QueueError::TooLong)));
    assert!(matches!(
        queue.try_peek_with_backpressure().unwrap(),
        PeekResult::Empty
    ));
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    assert!(queue.poll_kick(&mut cx).is_pending());
}

#[async_test]
async fn peek_with_backpressure_checks_full_ring_descriptors(driver: DefaultDriver) {
    use crate::test_helpers::make_available;
    use crate::test_helpers::write_descriptor;

    let (mem, mut queue) = new_bound_test_queue(&driver, false, None);
    make_split_bound_test_work(&mem, BOUND_TEST_QUEUE_SIZE, 0);
    let mut work: Vec<_> = (0..BOUND_TEST_QUEUE_SIZE)
        .map(|_| queue.try_next().unwrap().unwrap())
        .collect();
    write_descriptor(
        &mem,
        BOUND_TEST_DESC_ADDR,
        0,
        BOUND_TEST_DATA_ADDR,
        0x100,
        DescriptorFlags::new().with_next(true),
        0,
    );
    let mut avail = BOUND_TEST_QUEUE_SIZE;
    make_available(
        &mem,
        BOUND_TEST_AVAIL_ADDR,
        BOUND_TEST_QUEUE_SIZE,
        0,
        &mut avail,
    );

    let state = queue.queue_state();
    let error = queue
        .try_peek_with_backpressure()
        .err()
        .expect("a full ring must not hide a malformed chain");
    assert!(matches!(queue_error(&error), Some(QueueError::TooLong)));
    assert_eq!(queue.queue_state(), state);
    queue.complete(work.remove(0), 0);
    assert!(matches!(
        queue.try_peek_with_backpressure().unwrap(),
        PeekResult::Empty
    ));
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    assert!(queue.poll_kick(&mut cx).is_pending());
}

#[async_test]
async fn split_queue_rejects_out_of_range_descriptor_head(driver: DefaultDriver) {
    use crate::test_helpers::make_available;

    for head in [BOUND_TEST_QUEUE_SIZE, u16::MAX] {
        for peek in [false, true] {
            let (mem, mut queue) = new_bound_test_queue(&driver, false, None);
            let mut avail = 0;
            make_available(
                &mem,
                BOUND_TEST_AVAIL_ADDR,
                BOUND_TEST_QUEUE_SIZE,
                head,
                &mut avail,
            );

            let result = if peek {
                queue.try_peek().map(|_| ())
            } else {
                queue.try_next().map(|_| ())
            };
            let error = result.expect_err("an out-of-range descriptor head must be rejected");
            assert!(matches!(
                queue_error(&error),
                Some(QueueError::InvalidDescriptorIndex(index)) if *index == head
            ));
            assert!(matches!(queue.try_next(), Ok(None)));
            assert!(matches!(queue.try_peek(), Ok(None)));
        }
    }
}

#[async_test]
async fn split_queue_accepts_descriptor_head_boundaries(driver: DefaultDriver) {
    use crate::test_helpers::make_available;

    for head in [0, BOUND_TEST_QUEUE_SIZE - 1] {
        let (mem, mut queue) = new_bound_test_queue(&driver, false, None);
        let mut avail = 0;
        make_available(
            &mem,
            BOUND_TEST_AVAIL_ADDR,
            BOUND_TEST_QUEUE_SIZE,
            head,
            &mut avail,
        );

        assert!(queue.try_peek().unwrap().is_some());
        let work = queue.try_next().unwrap().unwrap();
        assert_eq!(work.descriptor_index(), head);
        queue.complete(work, 0);
        assert!(queue.try_next().unwrap().is_none());
    }
}

#[async_test]
async fn split_queue_rejects_too_many_in_flight(driver: DefaultDriver) {
    let (mem, mut queue) = new_bound_test_queue(&driver, false, None);
    make_split_bound_test_work(&mem, BOUND_TEST_QUEUE_SIZE + 1, 0);

    for _ in 0..BOUND_TEST_QUEUE_SIZE {
        let _ = queue.try_next().unwrap().unwrap();
    }
    assert_in_flight_error(next_error(&mut queue), BOUND_TEST_QUEUE_SIZE, 1);
}

#[async_test]
async fn packed_queue_rejects_restamped_slots(driver: DefaultDriver) {
    let (mem, mut queue) = new_bound_test_queue(&driver, true, None);
    let available = DescriptorFlags::new().with_write(true).with_available(true);
    for index in 0..BOUND_TEST_QUEUE_SIZE {
        write_packed_descriptor(
            &mem,
            index,
            BOUND_TEST_DATA_ADDR + u64::from(index) * 0x100,
            index,
            available,
        );
        let _ = queue.try_next().unwrap().unwrap();
    }

    write_packed_descriptor(
        &mem,
        0,
        BOUND_TEST_DATA_ADDR,
        0,
        DescriptorFlags::new().with_write(true).with_used(true),
    );
    assert_in_flight_error(next_error(&mut queue), BOUND_TEST_QUEUE_SIZE, 1);
}

#[async_test]
async fn packed_queue_rejects_chain_exceeding_free_space(driver: DefaultDriver) {
    for backpressure in [false, true] {
        let (mem, mut queue) = new_bound_test_queue(&driver, true, None);
        let available = DescriptorFlags::new().with_write(true).with_available(true);
        let write = |index, flags| {
            write_packed_descriptor(
                &mem,
                index,
                BOUND_TEST_DATA_ADDR + u64::from(index) * 0x100,
                index,
                flags,
            );
        };
        write(0, available.with_next(true));
        write(1, available);
        let first = queue.try_next().unwrap().unwrap();

        write(2, available.with_next(true));
        write(3, available.with_next(true));
        write(0, available);
        let state = queue.queue_state();
        let error = if backpressure {
            queue
                .try_peek_with_backpressure()
                .err()
                .expect("backpressure must not allow packed overlap")
        } else {
            next_error(&mut queue)
        };
        assert_in_flight_error(error, 2, 3);
        assert_eq!(queue.queue_state(), state);
        queue.complete(first, 0);
        assert!(matches!(
            queue.try_peek_with_backpressure().unwrap(),
            PeekResult::Empty
        ));
    }
}

#[async_test]
async fn in_order_rejects_packed_chain_exceeding_free_space(driver: DefaultDriver) {
    use crate::in_order::InOrderCompletion;

    let (mem, mut queue) = new_bound_test_queue(&driver, true, None);
    let mut in_order = InOrderCompletion::new(BOUND_TEST_QUEUE_SIZE);
    let available = DescriptorFlags::new().with_write(true).with_available(true);
    let write = |index, flags| {
        write_packed_descriptor(
            &mem,
            index,
            BOUND_TEST_DATA_ADDR + u64::from(index) * 0x100,
            index,
            flags,
        );
    };
    let mut work = Vec::new();
    for index in 0..3 {
        write(index, available);
        work.push(in_order.try_next(&mut queue).unwrap().unwrap());
    }
    write(3, available.with_next(true));
    write(0, available.with_next(true));
    write(1, available);
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    let state = queue.queue_state();
    let error = in_order
        .try_next(&mut queue)
        .err()
        .expect("a packed chain exceeding free space must fail the queue");
    assert_in_flight_error(error, 3, 3);
    assert_eq!(queue.queue_state(), state);
    assert!(in_order.poll_kick(&mut queue, &mut cx).is_pending());

    for work in work {
        in_order.complete(&mut queue, work.into_completion(), 0);
    }
    assert_eq!(in_order.outstanding(), 0);
    assert!(in_order.try_next(&mut queue).unwrap().is_none());
    assert!(in_order.poll_kick(&mut queue, &mut cx).is_pending());
}

/// Oversubscribing the ring retires the queue like any other protocol
/// violation. Completing outstanding work frees ring capacity but does not
/// revive it: the rejected chain was never consumed, so the queue would hand
/// out a descriptor the guest had already oversubscribed.
#[async_test]
async fn split_queue_stays_retired_after_capacity_error(driver: DefaultDriver) {
    let (mem, mut queue) = new_bound_test_queue(&driver, false, None);
    make_split_bound_test_work(&mem, BOUND_TEST_QUEUE_SIZE + 1, 0);

    let mut works = Vec::new();
    for _ in 0..BOUND_TEST_QUEUE_SIZE {
        works.push(queue.try_next().unwrap().expect("within queue size"));
    }
    assert_in_flight_error(next_error(&mut queue), BOUND_TEST_QUEUE_SIZE, 1);

    // Completions still publish to the used ring, so a device can drain its
    // in-flight work after the failure.
    queue.complete(works.remove(0), 1);
    assert!(
        matches!(queue.try_next(), Ok(None)),
        "freeing capacity must not revive a retired queue"
    );
}

#[async_test]
async fn split_queue_restore_seeds_in_flight(driver: DefaultDriver) {
    let (mem, mut queue) = new_bound_test_queue(
        &driver,
        false,
        Some(QueueState {
            avail_index: 3,
            used_index: 1,
        }),
    );
    make_split_bound_test_work(&mem, 3, 3);

    for _ in 0..2 {
        let _ = queue.try_next().unwrap().unwrap();
    }
    assert_in_flight_error(next_error(&mut queue), 4, 1);
}

#[async_test]
async fn packed_queue_new_rejects_oversized_size(driver: DefaultDriver) {
    let mem = GuestMemory::allocate(0x110000);
    let params = QueueParams {
        size: (1 << 15) + 1,
        enable: true,
        desc_addr: 0x1000,
        avail_addr: 0x100000,
        used_addr: 0x101000,
    };
    let features =
        VirtioDeviceFeatures::new().with_bank(1, VIRTIO_F_VERSION_1 | VIRTIO_F_RING_PACKED);
    let queue_event = PolledWait::new(&driver, Event::new()).unwrap();
    assert!(matches!(
        VirtioQueue::new(
            features,
            params,
            mem,
            Interrupt::from_event(Event::new()),
            queue_event,
            None,
        ),
        Err(QueueError::InvalidQueueSize(size)) if size == (1 << 15) + 1
    ));
}

#[async_test]
async fn queue_new_rejects_corrupt_saved_state(driver: DefaultDriver) {
    let cases = [
        (false, 10, 0),
        (true, 1, 6),
        (true, BOUND_TEST_QUEUE_SIZE, 0),
        (true, 0, BOUND_TEST_QUEUE_SIZE),
    ];
    for (packed, avail_index, used_index) in cases {
        assert!(matches!(
            new_bound_test_queue_result(
                &driver,
                packed,
                Some(QueueState {
                    avail_index,
                    used_index,
                }),
            ),
            Err(QueueError::InvalidSavedState {
                avail_index: actual_avail,
                used_index: actual_used,
                queue_size: BOUND_TEST_QUEUE_SIZE,
            }) if actual_avail == avail_index && actual_used == used_index
        ));
    }
}

/// A rejected descriptor chain is never consumed, so the available index does
/// not move and the same chain would be re-read on the next call. Report the
/// failure once and then report the queue as empty, so that a device worker
/// which logs the error and keeps polling makes no further progress instead of
/// spinning on the same bad chain forever.
#[async_test]
async fn queue_reports_failure_only_once(driver: DefaultDriver) {
    let (mem, mut queue) = new_bound_test_queue(&driver, false, None);
    make_split_cyclic_chain(&mem);

    let Err(error) = queue.try_next() else {
        panic!("a cyclic descriptor chain must be rejected");
    };
    assert!(matches!(queue_error(&error), Some(QueueError::TooLong)));

    assert!(
        matches!(queue.try_next(), Ok(None)),
        "failed queue must report no work rather than repeat the error"
    );
    assert!(
        matches!(queue.try_peek(), Ok(None)),
        "failed queue must report no work rather than repeat the error"
    );
}

/// Driven as a stream, a failed queue must park rather than yield the same
/// error on every poll. It must not end the stream either: `None` would be
/// ready synchronously on every poll, so a caller looping over the stream
/// would spin on it exactly as it would on the repeated error.
#[async_test]
async fn queue_stream_parks_after_failure(driver: DefaultDriver) {
    let (mem, mut queue) = new_bound_test_queue(&driver, false, None);
    make_split_cyclic_chain(&mem);

    let Some(Err(error)) = queue.next().await else {
        panic!("the stream must yield the failure");
    };
    assert!(matches!(queue_error(&error), Some(QueueError::TooLong)));

    assert!(
        poll_fn(|cx| std::task::Poll::Ready(queue.poll_next_unpin(cx)))
            .await
            .is_pending(),
        "failed queue must park rather than repeat the error or end the stream"
    );
}

#[derive(InspectMut)]
#[inspect(skip)]
struct DropTrackingDevice(Arc<BackendLifetime>);

#[derive(Default)]
struct BackendLifetime {
    dropped: std::sync::atomic::AtomicBool,
    retained: std::sync::atomic::AtomicBool,
}

impl Drop for DropTrackingDevice {
    fn drop(&mut self) {
        self.0.dropped.store(true, Ordering::SeqCst);
    }
}

impl VirtioDevice for DropTrackingDevice {
    fn traits(&self) -> DeviceTraits {
        DeviceTraits {
            device_id: VirtioDeviceType::BLK,
            max_queues: 1,
            ..Default::default()
        }
    }

    async fn write_registers_u32(&mut self, _: u16, _: u32) {}

    async fn start_queue(
        &mut self,
        _: u16,
        _: QueueResources,
        _: &VirtioDeviceFeatures,
        _: Option<QueueState>,
    ) -> anyhow::Result<()> {
        Ok(())
    }

    async fn stop_queue(&mut self, _: u16) -> Option<QueueState> {
        assert!(!self.0.retained.load(Ordering::SeqCst));
        None
    }

    async fn pause(&mut self) -> Option<Vec<Option<QueueState>>> {
        self.0.retained.store(true, Ordering::SeqCst);
        Some(vec![None])
    }

    async fn reset(&mut self) {
        self.0.retained.store(false, Ordering::SeqCst);
    }
}

async fn verify_teardown_drops_backend(
    mut transport: impl TestTransport,
    lifetime: Arc<BackendLifetime>,
    started: bool,
) {
    if started {
        transport.write_driver_ok();
        transport.stop().await;
        assert!(lifetime.retained.load(Ordering::SeqCst));
    }
    assert!(!lifetime.dropped.load(Ordering::SeqCst));
    transport.teardown().await;
    assert!(
        !lifetime.retained.load(Ordering::SeqCst),
        "parked work was not released"
    );
    assert!(
        lifetime.dropped.load(Ordering::SeqCst),
        "teardown returned before the backend was destroyed"
    );
}

#[async_test]
async fn teardown_drops_backend_pci(driver: DefaultDriver) {
    for started in [false, true] {
        let lifetime = Arc::new(BackendLifetime::default());
        let transport =
            PciTestTransport::new(Box::new(DropTrackingDevice(lifetime.clone())), &driver, 1).await;
        verify_teardown_drops_backend(transport, lifetime, started).await;
    }
}

#[async_test]
async fn teardown_drops_backend_mmio(driver: DefaultDriver) {
    for started in [false, true] {
        let lifetime = Arc::new(BackendLifetime::default());
        let transport =
            MmioTestTransport::new(Box::new(DropTrackingDevice(lifetime.clone())), &driver, 1)
                .await;
        verify_teardown_drops_backend(transport, lifetime, started).await;
    }
}
