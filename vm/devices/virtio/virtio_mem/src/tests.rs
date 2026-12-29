// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#![cfg(target_os = "linux")]

use super::*;
use membacking::GuestMemoryBuilder;
use membacking::GuestMemoryManager;
use membacking::RamBackingRequest;
use memory_range::MemoryRange;
use pal_async::DefaultDriver;
use pal_async::async_test;
use pal_event::Event;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;
use virtio::queue::QueueParams;
use virtio::spec::queue::DescriptorFlags;
use virtio::test_helpers::*;
use vmcore::interrupt::Interrupt;
use vmcore::vm_task::SingleDriverBackend;

const BLOCK: u64 = 2 * 1024 * 1024;
const BASE: u64 = 0x1000_0000;
const CAPACITY: u64 = 3 * BLOCK;

fn ram_range(base: u64) -> MemoryRange {
    MemoryRange::new(base..base + CAPACITY)
}

fn ram_control(manager: &GuestMemoryManager, base: u64) -> Arc<dyn RamControl> {
    Arc::new(
        manager
            .dynamic_ram()
            .unwrap()
            .window_control(ram_range(base), BLOCK)
            .unwrap(),
    )
}

async fn build(driver: &DefaultDriver, target: u64) -> (GuestMemoryManager, GuestMemory, Device) {
    build_with_limit(driver, CAPACITY, target).await
}

async fn build_with_limit(
    driver: &DefaultDriver,
    max_plugged_size: u64,
    target: u64,
) -> (GuestMemoryManager, GuestMemory, Device) {
    let manager = GuestMemoryBuilder::new()
        .ram_reclaim(BLOCK, vec![ram_range(BASE)])
        .add_backing(RamBackingRequest::new(vec![MemoryRange::new(0..BLOCK)]))
        .add_backing(RamBackingRequest::new(vec![ram_range(BASE)]))
        .build(BASE + CAPACITY)
        .await
        .unwrap();
    let memory = manager.client().guest_memory().await.unwrap();
    let source = VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone()));
    let mut device = Device::new(
        &source,
        VirtioDeviceControl::new(),
        ResolvedRamControl {
            control: ram_control(&manager, BASE),
            max_plugged_size,
            proximity_domain: None,
        },
    )
    .await
    .unwrap();
    device.set_requested_size(target).unwrap();
    (manager, memory, device)
}

fn request(kind: u16, address: u64, blocks: u16) -> Request {
    Request {
        kind: kind.into(),
        address: address.into(),
        blocks: blocks.into(),
        ..Default::default()
    }
}

async fn handle(device: &Device, request: &Request) -> Response {
    let worker = Worker {
        memory: device.memory.clone(),
        config: device.config.clone(),
    };
    worker.response(worker.handle(request).await)
}

async fn config_u64(device: &mut Device, offset: u16) -> u64 {
    let mut bytes = [0; 8];
    device.read_config(offset, &mut bytes).await;
    u64::from_le_bytes(bytes)
}

#[async_test]
async fn padded_window_does_not_raise_plug_limit(driver: DefaultDriver) {
    let limit = 2 * BLOCK;
    let (_manager, _memory, mut device) = build_with_limit(&driver, limit, 0).await;
    assert_eq!(config_u64(&mut device, 24).await, CAPACITY);
    assert_eq!(config_u64(&mut device, 32).await, CAPACITY);
    device.set_requested_size(limit).unwrap();
    assert!(device.set_requested_size(CAPACITY).is_err());
    assert_eq!(config_u64(&mut device, 48).await, limit);

    assert_eq!(
        handle(&device, &request(0, BASE + BLOCK, 2))
            .await
            .status
            .get(),
        ACK
    );
    assert_eq!(
        handle(&device, &request(0, BASE, 1)).await.status.get(),
        NACK
    );
    assert_eq!(config_u64(&mut device, 40).await, limit);
}

fn control_request(
    control: &virtio::RemoteDeviceControl,
) -> std::task::Poll<virtio::DeviceControlRequest> {
    control.poll_request(&mut std::task::Context::from_waker(std::task::Waker::noop()))
}

const SIZE_BOUNDARY: u64 = 1 << 32;

struct ConfigRam {
    size: AtomicU64,
    samples: AtomicU64,
    delay_next_change: Mutex<Option<mesh::OneshotReceiver<()>>>,
}

impl inspect::Inspect for ConfigRam {
    fn inspect(&self, req: inspect::Request<'_>) {
        req.respond()
            .field("plugged_size", self.size.load(Ordering::Relaxed));
    }
}

#[async_trait::async_trait]
impl RamControl for ConfigRam {
    fn base(&self) -> u64 {
        BASE
    }
    fn size(&self) -> u64 {
        2 * SIZE_BOUNDARY
    }
    fn block_size(&self) -> u64 {
        BLOCK
    }
    async fn plug(&self, _address: u64, len: u64) -> Result<(), RamError> {
        let delay = self.delay_next_change.lock().take();
        if let Some(delay) = delay {
            delay.await.unwrap();
        }
        self.size.fetch_add(len, Ordering::Relaxed);
        Ok(())
    }
    async fn unplug(&self, _address: u64, len: u64) -> Result<(), RamError> {
        self.size.fetch_sub(len, Ordering::Relaxed);
        Ok(())
    }
    async fn unplug_all(&self) -> Result<(), RamError> {
        self.size.store(0, Ordering::Relaxed);
        Ok(())
    }
    async fn state(&self, address: u64, len: u64) -> Result<RamState, RamError> {
        let end = BASE + self.size.load(Ordering::Relaxed);
        Ok(if address >= end {
            RamState::Unplugged
        } else if address + len <= end {
            RamState::Plugged
        } else {
            RamState::Mixed
        })
    }
    async fn plugged_size(&self) -> Result<u64, RamError> {
        self.samples.fetch_add(1, Ordering::Relaxed);
        Ok(self.size.load(Ordering::Relaxed))
    }
}

async fn config_device(driver: &DefaultDriver) -> (Device, Arc<ConfigRam>, Worker) {
    let memory = Arc::new(ConfigRam {
        size: AtomicU64::new(SIZE_BOUNDARY - BLOCK),
        samples: AtomicU64::new(0),
        delay_next_change: Mutex::new(None),
    });
    let source = VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone()));
    let mut device = Device::new(
        &source,
        VirtioDeviceControl::new(),
        ResolvedRamControl {
            control: memory.clone(),
            max_plugged_size: memory.size(),
            proximity_domain: None,
        },
    )
    .await
    .unwrap();
    device.set_requested_size(memory.size()).unwrap();
    let control = virtio::RemoteDeviceControl::new(device.config.policy.lock().control.clone());
    assert!(matches!(
        control_request(&control),
        std::task::Poll::Ready(virtio::DeviceControlRequest::NotifyConfig)
    ));
    let worker = Worker {
        memory: device.memory.clone(),
        config: device.config.clone(),
    };
    (device, memory, worker)
}

#[async_test]
async fn required_features_are_checked_before_queue_start(driver: DefaultDriver) {
    let (_manager, _memory, mut device) = build(&driver, 0).await;
    assert!(!device.config_revision().is_fixed());
    assert!(
        device
            .accept_features(VirtioDeviceFeatures::new())
            .await
            .is_err()
    );
    device
        .accept_features(
            VirtioDeviceFeatures::new().with_device_specific_low(UNPLUGGED_INACCESSIBLE),
        )
        .await
        .unwrap();
    assert!(!device.worker.has_state());
    let mut image = [0; size_of::<Config>()];
    let revision = device.read_config(0, &mut image).await;
    assert_eq!(revision, device.config_revision());
    assert_eq!(revision, ConfigRevision::new(0));
}

#[async_test]
async fn reads_and_management_queries_do_not_resample_the_owner(driver: DefaultDriver) {
    use mesh::rpc::RpcSend;
    let (mut device, memory, worker) = config_device(&driver).await;
    let (target, receiver) = mesh::channel();
    device.start_target_control(receiver);
    for (request, expected) in [
        (request(0, BASE + SIZE_BOUNDARY - BLOCK, 1), SIZE_BOUNDARY),
        (
            request(1, BASE + SIZE_BOUNDARY - BLOCK, 1),
            SIZE_BOUNDARY - BLOCK,
        ),
        (request(2, 0, 0), 0),
    ] {
        worker.handle(&request).await.unwrap();
        assert_eq!(config_u64(&mut device, 40).await, expected);
        let state = target
            .call_failable(RamTargetRequest::Query, ())
            .await
            .unwrap();
        assert_eq!(state.plugged_size, expected);
        assert_eq!(memory.size.load(Ordering::Relaxed), expected);
    }
    assert_eq!(memory.samples.load(Ordering::Relaxed), 1);
}

#[async_test]
async fn owner_failure_invalidates_idle_device_state(driver: DefaultDriver) {
    use mesh::rpc::RpcSend;
    let (mut device, memory, _) = config_device(&driver).await;
    let control = virtio::RemoteDeviceControl::new(device.config.policy.lock().control.clone());
    let (target, receiver) = mesh::channel();
    device.start_target_control(receiver);
    target.send(RamTargetRequest::Failed("another RAM window failed".into()));
    let error = target
        .call_failable(RamTargetRequest::Query, ())
        .await
        .err()
        .unwrap();
    assert!(format!("{:#}", anyhow::Error::new(error)).contains("another RAM window failed"));
    assert_eq!(config_u64(&mut device, 40).await, SIZE_BOUNDARY - BLOCK);
    assert!(
        target
            .call_failable(RamTargetRequest::Reset, 0)
            .await
            .is_err()
    );
    assert!(
        target
            .call_failable(RamTargetRequest::Set, 0)
            .await
            .is_err()
    );
    assert!(matches!(
        control_request(&control),
        std::task::Poll::Ready(virtio::DeviceControlRequest::NeedsReset)
    ));
    assert_eq!(memory.samples.load(Ordering::Relaxed), 1);
}

#[async_test]
async fn pending_transition_does_not_block_config_or_status_reads(driver: DefaultDriver) {
    use mesh::rpc::RpcSend;
    let (mut device, memory, worker) = config_device(&driver).await;
    let (target, receiver) = mesh::channel();
    device.start_target_control(receiver);
    let (release, delay) = mesh::oneshot();
    *memory.delay_next_change.lock() = Some(delay);
    let plug = request(0, BASE + SIZE_BOUNDARY - BLOCK, 1);
    let mut worker = std::pin::pin!(worker.handle(&plug));
    assert!(futures::poll!(&mut worker).is_pending());
    let mut bytes = [0; 8];
    assert!(futures::poll!(std::pin::pin!(device.read_config(40, &mut bytes))).is_ready());
    assert_eq!(u64::from_le_bytes(bytes), SIZE_BOUNDARY - BLOCK);
    assert_eq!(
        target
            .call_failable(RamTargetRequest::Query, ())
            .await
            .unwrap()
            .plugged_size,
        SIZE_BOUNDARY - BLOCK
    );
    release.send(());
    worker.await.unwrap();
    assert_eq!(config_u64(&mut device, 40).await, SIZE_BOUNDARY);
    assert_eq!(memory.samples.load(Ordering::Relaxed), 1);
}

async fn transport_u32(
    transport: &mut impl chipset_device::mmio::MmioIntercept,
    address: u64,
) -> u32 {
    use chipset_device::io::IoResult;
    let mut bytes = [0; 4];
    match transport.mmio_read(address, &mut bytes) {
        IoResult::Ok => {}
        IoResult::Defer(token) => token.read_future(&mut bytes).await.unwrap(),
        result => panic!("configuration read failed: {result:?}"),
    }
    u32::from_le_bytes(bytes)
}

async fn enable_config_notifications(
    transport: &mut (impl chipset_device::mmio::MmioIntercept + chipset_device::poll_device::PollDevice),
    (status, feature_select, features): (u64, u64, u64),
) {
    use chipset_device::io::IoResult;
    use std::future::{Future, poll_fn};

    transport.mmio_write(status, &3u32.to_le_bytes()).unwrap();
    for (bank, bits) in [(0u32, UNPLUGGED_INACCESSIBLE), (1, 3)] {
        transport
            .mmio_write(feature_select, &bank.to_le_bytes())
            .unwrap();
        transport.mmio_write(features, &bits.to_le_bytes()).unwrap();
    }
    let token = match transport.mmio_write(status, &0x0fu32.to_le_bytes()) {
        IoResult::Defer(token) => token,
        result => panic!("expected deferred DRIVER_OK, got {result:?}"),
    };
    let mut completion = std::pin::pin!(token.write_future());
    poll_fn(|cx| {
        transport.poll_device(cx);
        completion.as_mut().poll(cx)
    })
    .await
    .unwrap();
    assert_eq!(transport_u32(transport, status).await & 0x0f, 0x0f);
}

async fn verify_plugged_size_generation(
    transport: &mut (impl chipset_device::mmio::MmioIntercept + chipset_device::poll_device::PollDevice),
    config: u64,
    (generation, shift): (u64, u32),
    memory: &ConfigRam,
    worker: &Worker,
) {
    let before = transport_u32(transport, generation).await >> shift & 0xff;
    assert_eq!(
        transport_u32(transport, config + 40).await,
        (SIZE_BOUNDARY - BLOCK) as u32
    );
    worker
        .handle(&request(0, BASE + SIZE_BOUNDARY - BLOCK, 1))
        .await
        .unwrap();
    assert_eq!(transport_u32(transport, config + 44).await, 1);
    assert_ne!(
        transport_u32(transport, generation).await >> shift & 0xff,
        before,
        "a completed transition must invalidate a torn read without transport polling"
    );

    for (request, expected) in [
        (None, SIZE_BOUNDARY),
        (
            Some(request(0, BASE + SIZE_BOUNDARY, 1)),
            SIZE_BOUNDARY + BLOCK,
        ),
        (Some(request(1, BASE + SIZE_BOUNDARY, 1)), SIZE_BOUNDARY),
        (Some(request(2, 0, 0)), 0),
    ] {
        let before = transport_u32(transport, generation).await >> shift & 0xff;
        if let Some(request) = &request {
            worker.handle(request).await.unwrap();
        }
        let low = transport_u32(transport, config + 40).await;
        let high = transport_u32(transport, config + 44).await;
        assert_eq!(u64::from(low) | u64::from(high) << 32, expected);
        assert_eq!(
            transport_u32(transport, generation).await >> shift & 0xff,
            (before + u32::from(request.is_some())) & 0xff
        );
    }
    transport.poll_device(&mut std::task::Context::from_waker(std::task::Waker::noop()));
    assert_eq!(memory.samples.load(Ordering::Relaxed), 1);
}

#[async_test]
async fn plugged_size_versions_mmio_reads_and_requests_without_interrupts(driver: DefaultDriver) {
    use vmcore::{device_state::ChangeDeviceState, line_interrupt::LineInterrupt};
    let (device, memory, worker) = config_device(&driver).await;
    let control = device.config.policy.lock().control.clone();
    let mut transport = virtio::transport::VirtioMmioDevice::new(
        Box::new(device),
        control,
        &driver,
        GuestMemory::empty(),
        LineInterrupt::detached(),
        None,
        0,
        0x1000,
    )
    .unwrap();
    enable_config_notifications(&mut transport, (112, 36, 32)).await;
    verify_plugged_size_generation(&mut transport, 0x100, (0xfc, 0), &memory, &worker).await;
    assert_eq!(transport_u32(&mut transport, 96).await, 0);
    transport.teardown().await;
}

#[async_test]
async fn plugged_size_versions_pci_reads_and_requests_without_interrupts(driver: DefaultDriver) {
    use chipset_device::{
        mmio::ExternallyManagedMmioIntercepts,
        pci::{ByteEnabledDwordWrite, PciConfigSpace},
    };
    use vmcore::{device_state::ChangeDeviceState, line_interrupt::LineInterrupt};
    const BAR: u64 = 0x10000;
    let (device, memory, worker) = config_device(&driver).await;
    let control = device.config.policy.lock().control.clone();
    let mut transport = virtio::transport::VirtioPciDevice::new(
        Box::new(device),
        control,
        &driver,
        GuestMemory::empty(),
        virtio::PciInterruptModel::IntX(pci_core::PciInterruptPin::IntA, LineInterrupt::detached()),
        None,
        &mut ExternallyManagedMmioIntercepts,
        None,
    )
    .unwrap();
    transport
        .pci_cfg_write(
            0x10,
            ByteEnabledDwordWrite::with_all_bytes_enabled(BAR as u32),
        )
        .unwrap();
    transport
        .pci_cfg_write(4, ByteEnabledDwordWrite::with_all_bytes_enabled(2))
        .unwrap();
    enable_config_notifications(&mut transport, (BAR + 20, BAR + 8, BAR + 12)).await;
    verify_plugged_size_generation(&mut transport, BAR + 64, (BAR + 20, 8), &memory, &worker).await;
    assert_eq!(transport_u32(&mut transport, BAR + 60).await, 0);
    transport.teardown().await;
}

#[async_test]
async fn resource_uses_runtime_ram_resolver(driver: DefaultDriver) {
    use virtio::resolve::VirtioResolveInput;
    use virtio_resources::mem::VirtioMemHandle;
    use vm_resource::kind::RamControlHandleKind;
    use vm_resource::{IntoResource, PlatformResource, ResolveResource, ResourceResolver};
    struct TestRamResolver {
        memory: Arc<dyn RamControl>,
        target: Arc<Mutex<Option<mesh::Sender<RamTargetRequest>>>>,
    }

    impl ResolveResource<RamControlHandleKind, PlatformResource> for TestRamResolver {
        type Output = ResolvedRamControl;
        type Error = std::convert::Infallible;

        fn resolve(
            &self,
            _: PlatformResource,
            input: vmcore::ram_control::RamControlInput,
        ) -> Result<Self::Output, Self::Error> {
            *self.target.lock() = Some(input.target);
            Ok(ResolvedRamControl {
                control: self.memory.clone(),
                max_plugged_size: 2 * BLOCK,
                proximity_domain: Some(3),
            })
        }
    }

    let (manager, _memory, _device) = build(&driver, BLOCK).await;
    let source = VmTaskDriverSource::new(SingleDriverBackend::new(driver));
    let control = VirtioDeviceControl::new();
    let resource = || {
        VirtioMemHandle {
            memory: PlatformResource.into_resource(),
        }
        .into_resource()
    };
    let mut resolver = ResourceResolver::new();
    resolver.add_async_resolver(resolver::VirtioMemResolver);
    let error = resolver
        .resolve(
            resource(),
            VirtioResolveInput {
                driver_source: &source,
                control: &control,
            },
        )
        .await
        .err()
        .unwrap();
    let message = format!("{:#}", anyhow::Error::new(error));
    assert!(message.contains("failed to resolve virtio-mem RAM control"));
    assert!(message.contains("no resolver for ram_control:platform"));
    let target = Arc::new(Mutex::new(None));
    resolver.add_resolver(TestRamResolver {
        memory: ram_control(&manager, BASE),
        target: target.clone(),
    });
    let mut device = resolver
        .resolve(
            resource(),
            VirtioResolveInput {
                driver_source: &source,
                control: &control,
            },
        )
        .await
        .unwrap();
    for (offset, expected) in [(0, BLOCK as u32), (24, CAPACITY as u32), (48, 0), (8, 3)] {
        let mut bytes = [0; 4];
        device.0.read_config(offset, &mut bytes).await;
        assert_eq!(u32::from_le_bytes(bytes), expected);
    }
    assert_ne!(
        device.0.traits().device_features.device_specific_low() & ACPI_PXM,
        0
    );
    use mesh::rpc::RpcSend;
    let target = target.lock().clone().unwrap();
    target
        .call_failable(RamTargetRequest::Set, BLOCK)
        .await
        .unwrap();
    let state = target
        .call_failable(RamTargetRequest::Query, ())
        .await
        .unwrap();
    assert_eq!(state.requested_size, BLOCK);
    assert_eq!(state.plugged_size, 0);
    assert!(
        target
            .call_failable(RamTargetRequest::Set, 1)
            .await
            .is_err()
    );
    assert_eq!(
        target
            .call_failable(RamTargetRequest::Query, ())
            .await
            .unwrap()
            .requested_size,
        BLOCK
    );
    inspect::update(
        "worker/requested_size",
        &(2 * BLOCK).to_string(),
        &mut *device.0,
    )
    .await
    .unwrap();
    assert!(
        inspect::update(
            "worker/requested_size",
            &CAPACITY.to_string(),
            &mut *device.0
        )
        .await
        .is_err()
    );
}

#[async_test]
async fn invalid_resolved_ram_metadata_is_rejected(driver: DefaultDriver) {
    let (manager, _memory, _device) = build(&driver, 0).await;
    let source = VmTaskDriverSource::new(SingleDriverBackend::new(driver));
    for (max_plugged_size, proximity_domain) in [
        (CAPACITY + BLOCK, None),
        (BLOCK + 1, None),
        (BLOCK, Some(u32::from(u16::MAX) + 1)),
    ] {
        assert!(
            Device::new(
                &source,
                VirtioDeviceControl::new(),
                ResolvedRamControl {
                    control: ram_control(&manager, BASE),
                    max_plugged_size,
                    proximity_domain,
                },
            )
            .await
            .is_err()
        );
    }
}

#[async_test]
async fn plug_unplug_state_and_target_admission(driver: DefaultDriver) {
    let (_manager, _memory, mut device) = build(&driver, 2 * BLOCK).await;
    assert_eq!(
        device.traits().device_features.device_specific_low() & ACPI_PXM,
        0
    );
    assert_eq!(config_u64(&mut device, 0).await, BLOCK);
    assert_eq!(config_u64(&mut device, 16).await, BASE);
    assert_eq!(config_u64(&mut device, 24).await, CAPACITY);
    assert_eq!(config_u64(&mut device, 32).await, CAPACITY);
    assert_eq!(
        handle(&device, &request(0, BASE, 2)).await.status.get(),
        ACK
    );
    assert_eq!(config_u64(&mut device, 40).await, 2 * BLOCK);
    assert_eq!(
        handle(&device, &request(0, BASE + 2 * BLOCK, 1))
            .await
            .status
            .get(),
        NACK
    );
    assert_eq!(
        handle(&device, &request(0, BASE, 1)).await.status.get(),
        ERROR
    );
    let mixed = handle(&device, &request(3, BASE, 3)).await;
    assert_eq!(mixed.status.get(), ACK);
    assert_eq!(mixed.state.get(), 2);
    assert_eq!(
        handle(&device, &request(1, BASE, 1)).await.status.get(),
        ACK
    );
    assert_eq!(handle(&device, &request(3, BASE, 1)).await.state.get(), 1);
    assert_eq!(
        handle(&device, &request(3, BASE + BLOCK, 1))
            .await
            .state
            .get(),
        0
    );
    assert_eq!(
        handle(&device, &request(2, u64::MAX, 0)).await.status.get(),
        ACK
    );
    assert_eq!(config_u64(&mut device, 40).await, 0);
}

#[async_test]
async fn locked_unplug_returns_busy_without_changing_contents(driver: DefaultDriver) {
    let (_manager, memory, device) = build(&driver, BLOCK).await;
    assert_eq!(
        handle(&device, &request(0, BASE, 1)).await.status.get(),
        ACK
    );
    memory.write_plain(BASE, &123u64).unwrap();
    let held = memory
        .lock_kernel_gpns(guestmem::AccessType::Read, &[BASE / 4096])
        .unwrap();
    assert_eq!(
        handle(&device, &request(1, BASE, 1)).await.status.get(),
        BUSY
    );
    assert_eq!(handle(&device, &request(2, 0, 0)).await.status.get(), BUSY);
    assert_eq!(memory.read_plain::<u64>(BASE).unwrap(), 123);
    assert_eq!(device.memory.plugged_size().await.unwrap(), BLOCK);
    drop(held);
    assert_eq!(
        handle(&device, &request(1, BASE, 1)).await.status.get(),
        ACK
    );
}

#[async_test]
async fn independent_windows_do_not_share_plug_state_or_reset_effects(driver: DefaultDriver) {
    use mesh::rpc::RpcSend;
    let other_base = BASE + 8 * BLOCK;
    let manager = GuestMemoryBuilder::new()
        .ram_reclaim(BLOCK, vec![ram_range(BASE), ram_range(other_base)])
        .add_backing(RamBackingRequest::new(vec![MemoryRange::new(0..BLOCK)]))
        .add_backing(RamBackingRequest::new(vec![ram_range(BASE)]))
        .add_backing(RamBackingRequest::new(vec![ram_range(other_base)]))
        .build(other_base + CAPACITY)
        .await
        .unwrap();
    let memory = manager.client().guest_memory().await.unwrap();
    let source = VmTaskDriverSource::new(SingleDriverBackend::new(driver));
    let mut first = Device::new(
        &source,
        VirtioDeviceControl::new(),
        ResolvedRamControl {
            control: ram_control(&manager, BASE),
            max_plugged_size: CAPACITY,
            proximity_domain: Some(0),
        },
    )
    .await
    .unwrap();
    let mut second = Device::new(
        &source,
        VirtioDeviceControl::new(),
        ResolvedRamControl {
            control: ram_control(&manager, other_base),
            max_plugged_size: CAPACITY,
            proximity_domain: Some(1),
        },
    )
    .await
    .unwrap();
    let (target, receiver) = mesh::channel();
    second.start_target_control(receiver);
    first.set_requested_size(BLOCK).unwrap();
    second.set_requested_size(BLOCK).unwrap();
    assert_eq!(handle(&first, &request(0, BASE, 1)).await.status.get(), ACK);
    assert_eq!(
        handle(&second, &request(0, other_base, 1))
            .await
            .status
            .get(),
        ACK
    );
    memory.write_plain(BASE, &11u64).unwrap();
    memory.write_plain(other_base, &22u64).unwrap();
    VirtioDevice::reset(&mut first).await;
    assert_eq!(config_u64(&mut first, 40).await, BLOCK);
    assert_eq!(config_u64(&mut second, 40).await, BLOCK);
    assert_eq!(memory.read_plain::<u64>(BASE).unwrap(), 11);
    let held = memory
        .lock_user_gpns(guestmem::AccessType::Read, &[other_base / 4096])
        .unwrap();
    assert_eq!(handle(&first, &request(2, 0, 0)).await.status.get(), ACK);
    assert_eq!(config_u64(&mut first, 40).await, 0);
    assert_eq!(config_u64(&mut second, 40).await, BLOCK);
    assert_eq!(memory.read_plain::<u64>(other_base).unwrap(), 22);
    assert_eq!(
        handle(&first, &request(1, other_base, 1))
            .await
            .status
            .get(),
        ERROR
    );
    assert_eq!(handle(&second, &request(2, 0, 0)).await.status.get(), BUSY);
    drop(held);
    manager.reset_dynamic_ram().await.unwrap();
    target
        .call_failable(RamTargetRequest::Reset, 0)
        .await
        .unwrap();
    assert_eq!(config_u64(&mut second, 40).await, 0);
}

#[async_test]
async fn device_reset_preserves_ram_and_owner_reset_clears_it(driver: DefaultDriver) {
    use mesh::rpc::RpcSend;
    let (manager, memory, mut device) = build(&driver, BLOCK).await;
    let (target, receiver) = mesh::channel();
    device.start_target_control(receiver);
    let control = virtio::RemoteDeviceControl::new(device.config.policy.lock().control.clone());
    assert!(matches!(
        control_request(&control),
        std::task::Poll::Ready(virtio::DeviceControlRequest::NotifyConfig)
    ));
    async fn sizes(device: &mut Device) -> (ConfigRevision, u64, u64) {
        let mut bytes = [0; 16];
        let revision = device.read_config(40, &mut bytes).await;
        let (plugged, requested) = bytes.split_at(8);
        (
            revision,
            u64::from_le_bytes(plugged.try_into().unwrap()),
            u64::from_le_bytes(requested.try_into().unwrap()),
        )
    }

    assert_eq!(sizes(&mut device).await, (ConfigRevision::new(1), 0, BLOCK));
    assert_eq!(
        handle(&device, &request(0, BASE, 1)).await.status.get(),
        ACK
    );
    memory.write_plain(BASE, &123u64).unwrap();
    VirtioDevice::reset(&mut device).await;
    assert_eq!(
        sizes(&mut device).await,
        (ConfigRevision::new(2), BLOCK, BLOCK)
    );
    assert!(control_request(&control).is_pending());
    assert_eq!(memory.read_plain::<u64>(BASE).unwrap(), 123);

    device.set_requested_size(CAPACITY).unwrap();
    assert_eq!(
        sizes(&mut device).await,
        (ConfigRevision::new(3), BLOCK, CAPACITY)
    );
    assert!(matches!(
        control_request(&control),
        std::task::Poll::Ready(virtio::DeviceControlRequest::NotifyConfig)
    ));
    device.set_requested_size(CAPACITY).unwrap();
    assert!(device.set_requested_size(1).is_err());
    assert_eq!(
        sizes(&mut device).await,
        (ConfigRevision::new(3), BLOCK, CAPACITY)
    );
    assert!(control_request(&control).is_pending());

    manager.reset_dynamic_ram().await.unwrap();
    target
        .call_failable(RamTargetRequest::Reset, 0)
        .await
        .unwrap();
    assert_eq!(
        sizes(&mut device).await,
        (ConfigRevision::new(4), 0, CAPACITY)
    );
    assert!(control_request(&control).is_pending());
}

#[async_test]
async fn malformed_ranges_and_unknown_commands_have_no_side_effects(driver: DefaultDriver) {
    let (_manager, _memory, device) = build(&driver, CAPACITY).await;
    for (kind, address, blocks) in [
        (99, BASE, 1),
        (0, BASE + 1, 1),
        (0, BASE, 0),
        (0, BASE - BLOCK, 1),
        (1, BASE + CAPACITY, 1),
        (3, u64::MAX, 1),
        (0, BASE, u16::MAX),
    ] {
        assert_eq!(
            handle(&device, &request(kind, address, blocks))
                .await
                .status
                .get(),
            ERROR
        );
        assert_eq!(device.memory.plugged_size().await.unwrap(), 0);
    }
    let mut padded = request(0, BASE, 1);
    padded.padding.fill(0xff);
    padded.padding2.fill(0xff);
    assert_eq!(handle(&device, &padded).await.status.get(), ACK);
}

#[async_test]
async fn lower_target_blocks_regrowth_without_forcing_unplug(driver: DefaultDriver) {
    let (_manager, _memory, mut device) = build(&driver, 2 * BLOCK).await;
    assert_eq!(
        handle(&device, &request(0, BASE, 2)).await.status.get(),
        ACK
    );
    device.set_requested_size(BLOCK).unwrap();
    assert_eq!(config_u64(&mut device, 40).await, 2 * BLOCK);
    assert_eq!(config_u64(&mut device, 48).await, BLOCK);
    assert_eq!(
        handle(&device, &request(0, BASE + 2 * BLOCK, 1))
            .await
            .status
            .get(),
        NACK
    );
    assert_eq!(
        handle(&device, &request(1, BASE, 1)).await.status.get(),
        ACK
    );
    assert_eq!(
        handle(&device, &request(0, BASE, 1)).await.status.get(),
        NACK
    );
    device.set_requested_size(0).unwrap();
    VirtioDevice::write_registers_u32(&mut device, 48, CAPACITY as u32).await;
    assert!(device.set_requested_size(1).is_err());
    assert!(device.set_requested_size(CAPACITY + BLOCK).is_err());
    assert_eq!(config_u64(&mut device, 48).await, 0);
    assert_eq!(handle(&device, &request(2, 0, 0)).await.status.get(), ACK);
}

#[async_test]
async fn inspect_control_resizes_a_running_queue_and_reports_owner_state(driver: DefaultDriver) {
    use mesh::rpc::RpcSend;
    let (manager, memory, mut device) = build(&driver, 0).await;
    let (target, receiver) = mesh::channel();
    device.start_target_control(receiver);
    inspect::update(
        "worker/requested_size",
        &(2 * BLOCK).to_string(),
        &mut device,
    )
    .await
    .unwrap();
    let mut guest = QueueGuest::new(memory);
    device
        .configure_queue(0, guest.resources(), &split_features(&device), None)
        .await
        .unwrap();
    device.start_queue(0).await;
    guest.submit(&request(0, BASE, 2), 24, 10);
    assert_eq!(guest.completion(&driver).await, (ACK, 10));
    inspect::update("worker/requested_size", &BLOCK.to_string(), &mut device)
        .await
        .unwrap();
    assert_eq!(device.memory.plugged_size().await.unwrap(), 2 * BLOCK);
    guest.submit(&request(0, BASE + 2 * BLOCK, 1), 24, 10);
    assert_eq!(guest.completion(&driver).await, (NACK, 10));
    assert!(
        inspect::update("worker/requested_size", "1", &mut device)
            .await
            .is_err()
    );
    assert!(
        inspect::update("worker/requested_size", "invalid", &mut device)
            .await
            .is_err()
    );
    let mut actual = inspect::inspect("memory/plugged_size", &mut device);
    actual.resolve().await;
    assert_eq!(actual.results().to_string(), (2 * BLOCK).to_string());
    device.stop_queue(0).await;
    manager.reset_dynamic_ram().await.unwrap();
    target
        .call_failable(RamTargetRequest::Reset, 0)
        .await
        .unwrap();
    assert_eq!(config_u64(&mut device, 40).await, 0);
    assert_eq!(
        target
            .call_failable(RamTargetRequest::Query, ())
            .await
            .unwrap()
            .plugged_size,
        0
    );
    let mut actual = inspect::inspect("memory/plugged_size", &mut device);
    actual.resolve().await;
    assert_eq!(actual.results().to_string(), "0");
    assert_eq!(device.config.policy.lock().requested_size, BLOCK);
}

#[async_test]
async fn inspect_control_notifies_the_transport_without_active_queues(driver: DefaultDriver) {
    use chipset_device::{mmio::MmioIntercept, poll_device::PollDevice};
    use virtio::transport::VirtioMmioDevice;
    use vmcore::line_interrupt::LineInterrupt;

    fn read(device: &mut VirtioMmioDevice, offset: u64) -> u32 {
        let mut bytes = [0; 4];
        device.mmio_read(offset, &mut bytes).unwrap();
        u32::from_le_bytes(bytes)
    }

    fn poll(device: &mut VirtioMmioDevice) {
        device.poll_device(&mut std::task::Context::from_waker(std::task::Waker::noop()));
    }

    let (_manager, memory, device) = build(&driver, 0).await;
    let config = device.config.clone();
    let control = config.policy.lock().control.clone();
    let source = VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone()));
    let mut transport = VirtioMmioDevice::new(
        Box::new(device),
        control,
        &source.simple(),
        memory,
        LineInterrupt::detached(),
        None,
        0,
        0x1000,
    )
    .unwrap();
    inspect::update(
        "device/worker/requested_size",
        &BLOCK.to_string(),
        &mut transport,
    )
    .await
    .unwrap();
    poll(&mut transport);
    assert_eq!(read(&mut transport, 0xfc), 0);
    assert_eq!(read(&mut transport, 96), 0);
    assert_eq!(config.policy.lock().requested_size, BLOCK);
    enable_config_notifications(&mut transport, (112, 36, 32)).await;
    poll(&mut transport);
    assert_eq!(read(&mut transport, 96), 2);
    transport.mmio_write(100, &2u32.to_le_bytes()).unwrap();
    inspect::update(
        "device/worker/requested_size",
        &BLOCK.to_string(),
        &mut transport,
    )
    .await
    .unwrap();
    assert!(
        inspect::update("device/worker/requested_size", "1", &mut transport)
            .await
            .is_err()
    );
    poll(&mut transport);
    assert_eq!(read(&mut transport, 0xfc), 0);
    assert_eq!(read(&mut transport, 96), 0);
    assert_eq!(transport_u32(&mut transport, 0x130).await, BLOCK as u32);
    assert_eq!(read(&mut transport, 0xfc), 1);
    inspect::update("device/worker/requested_size", "0", &mut transport)
        .await
        .unwrap();
    assert_eq!(read(&mut transport, 0xfc), 1);
    poll(&mut transport);
    assert_eq!(read(&mut transport, 96), 2);
    vmcore::device_state::ChangeDeviceState::reset(&mut transport).await;
    assert_eq!(read(&mut transport, 0xfc), 1);
    assert_eq!(config.policy.lock().requested_size, 0);
    assert_eq!(transport_u32(&mut transport, 0x130).await, 0);
    inspect::update(
        "device/worker/requested_size",
        &BLOCK.to_string(),
        &mut transport,
    )
    .await
    .unwrap();
    poll(&mut transport);
    assert_eq!(read(&mut transport, 0xfc), 2);
    assert_eq!(read(&mut transport, 96), 0);
    assert_eq!(config.policy.lock().requested_size, BLOCK);
}

struct QueueGuest {
    memory: GuestMemory,
    kick: Event,
    interrupt: Event,
    avail: u16,
    used: u16,
}

impl QueueGuest {
    fn new(memory: GuestMemory) -> Self {
        init_avail_ring(&memory, 0x2000);
        init_used_ring(&memory, 0x3000);
        Self {
            memory,
            kick: Event::new(),
            interrupt: Event::new(),
            avail: 0,
            used: 0,
        }
    }

    fn resources(&self) -> QueueResources {
        QueueResources {
            params: QueueParams {
                size: 8,
                enable: true,
                desc_addr: 0x1000,
                avail_addr: 0x2000,
                used_addr: 0x3000,
            },
            notify: Interrupt::from_event(self.interrupt.clone()),
            event: self.kick.clone(),
            guest_memory: self.memory.clone(),
        }
    }

    fn submit(&mut self, request: &Request, request_len: u32, response_len: u32) {
        self.memory.write_at(0x4000, request.as_bytes()).unwrap();
        self.memory.write_at(0x5000, &[0xff; 10]).unwrap();
        write_descriptor(
            &self.memory,
            0x1000,
            0,
            0x4000,
            request_len,
            DescriptorFlags::new().with_next(true),
            1,
        );
        write_descriptor(
            &self.memory,
            0x1000,
            1,
            0x5000,
            response_len,
            DescriptorFlags::new().with_write(true),
            0,
        );
        make_available(&self.memory, 0x2000, 8, 0, &mut self.avail);
        self.kick.signal();
    }

    async fn completion(&mut self, driver: &DefaultDriver) -> (u16, u32) {
        let (_, len) = wait_for_used(
            driver,
            &self.interrupt,
            &self.memory,
            0x3000,
            8,
            &mut self.used,
        )
        .await;
        (self.memory.read_plain::<u16>(0x5000).unwrap(), len)
    }
}

fn split_features(device: &Device) -> VirtioDeviceFeatures {
    device
        .traits()
        .device_features
        .with_version_1(true)
        .with_ring_packed(false)
        .with_ring_event_idx(false)
}

#[async_test]
async fn descriptor_validation_and_queue_restart(driver: DefaultDriver) {
    let (_manager, memory, mut device) = build(&driver, BLOCK).await;
    let mut guest = QueueGuest::new(memory);
    let features = split_features(&device);
    assert!(
        device
            .configure_queue(0, guest.resources(), &VirtioDeviceFeatures::new(), None)
            .await
            .is_err()
    );
    device
        .configure_queue(0, guest.resources(), &features, None)
        .await
        .unwrap();
    device.start_queue(0).await;
    guest.submit(&request(0, BASE, 1), 8, 10);
    assert_eq!(guest.completion(&driver).await, (ERROR, 10));
    assert_eq!(device.memory.plugged_size().await.unwrap(), 0);
    guest.submit(&request(0, BASE, 1), 24, 0);
    assert_eq!(guest.completion(&driver).await.1, 0);
    assert_eq!(device.memory.plugged_size().await.unwrap(), 0);
    let state = device.stop_queue(0).await;
    device
        .configure_queue(0, guest.resources(), &features, state)
        .await
        .unwrap();
    device.start_queue(0).await;
    guest.submit(&request(0, BASE, 1), 24, 10);
    assert_eq!(guest.completion(&driver).await, (ACK, 10));
    assert_eq!(device.memory.plugged_size().await.unwrap(), BLOCK);
    device.pause_queues().await;
    guest.submit(&request(1, BASE, 1), 24, 10);
    device.start_queue(0).await;
    assert_eq!(guest.completion(&driver).await, (ACK, 10));
    assert_eq!(device.memory.plugged_size().await.unwrap(), 0);
    device.stop_queue(0).await;
}

#[async_test]
async fn queue_stop_finishes_an_accepted_unplug(driver: DefaultDriver) {
    use guestmem::cached::with_access;
    use pal_async::timer::PolledTimer;
    use std::{sync::mpsc, time::Duration};
    let (_manager, memory, mut device) = build(&driver, BLOCK).await;
    assert_eq!(
        handle(&device, &request(0, BASE, 1)).await.status.get(),
        ACK
    );
    memory.write_plain(BASE, &123u64).unwrap();
    let mut cache = memory.cache_range(BASE, 8);
    let (entered_send, entered_recv) = mpsc::channel();
    let (release_send, release_recv) = mpsc::channel();
    let reader = std::thread::spawn(move || {
        with_access(|scope| {
            let access = cache.access(scope);
            assert_eq!(access.read_plain::<u64>(0).unwrap(), 123);
            entered_send.send(()).unwrap();
            release_recv.recv_timeout(Duration::from_secs(5)).unwrap();
            assert_eq!(access.read_plain::<u64>(0).unwrap(), 123);
        });
    });
    entered_recv.recv_timeout(Duration::from_secs(5)).unwrap();
    let mut guest = QueueGuest::new(memory.clone());
    device
        .configure_queue(0, guest.resources(), &split_features(&device), None)
        .await
        .unwrap();
    device.start_queue(0).await;
    guest.submit(&request(1, BASE, 1), 24, 10);
    let mut timer = PolledTimer::new(&driver);
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        match memory.lock_user_gpns(guestmem::AccessType::Read, &[BASE / 4096]) {
            Ok(lock) => drop(lock),
            Err(_) => break,
        }
        assert!(
            std::time::Instant::now() < deadline,
            "unplug was not admitted"
        );
        timer.sleep(Duration::from_millis(1)).await;
    }
    let (_, ()) = futures::join!(device.stop_queue(0), async {
        timer.sleep(Duration::from_millis(10)).await;
        assert_eq!(read_used_idx(&memory, 0x3000), 0);
        release_send.send(()).unwrap();
    });
    reader.join().unwrap();
    assert_eq!(guest.completion(&driver).await, (ACK, 10));
    assert_eq!(device.memory.plugged_size().await.unwrap(), 0);
}

#[async_test]
async fn backing_failure_reports_error_and_preserves_last_config_snapshot(driver: DefaultDriver) {
    struct FailingRam(std::sync::atomic::AtomicBool);
    impl inspect::Inspect for FailingRam {
        fn inspect(&self, req: inspect::Request<'_>) {
            req.respond().field("failed", "test backing failure");
        }
    }
    #[async_trait::async_trait]
    impl RamControl for FailingRam {
        fn base(&self) -> u64 {
            BASE
        }
        fn size(&self) -> u64 {
            CAPACITY
        }
        fn block_size(&self) -> u64 {
            BLOCK
        }
        async fn plug(&self, _address: u64, _len: u64) -> Result<(), RamError> {
            Err(RamError::Failed(mesh::error::RemoteError::new(
                "test backing failure",
            )))
        }
        async fn unplug(&self, _address: u64, _len: u64) -> Result<(), RamError> {
            Err(RamError::Failed(mesh::error::RemoteError::new(
                "test backing failure",
            )))
        }
        async fn unplug_all(&self) -> Result<(), RamError> {
            Err(RamError::Failed(mesh::error::RemoteError::new(
                "test backing failure",
            )))
        }
        async fn state(&self, _address: u64, _len: u64) -> Result<RamState, RamError> {
            Err(RamError::Failed(mesh::error::RemoteError::new(
                "test backing failure",
            )))
        }
        async fn plugged_size(&self) -> Result<u64, RamError> {
            if self.0.swap(false, Ordering::Relaxed) {
                Ok(BLOCK)
            } else {
                Err(RamError::Failed(mesh::error::RemoteError::new(
                    "test backing failure",
                )))
            }
        }
    }
    let source = VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone()));
    let mut device = Device::new(
        &source,
        VirtioDeviceControl::new(),
        ResolvedRamControl {
            control: Arc::new(FailingRam(std::sync::atomic::AtomicBool::new(true))),
            max_plugged_size: CAPACITY,
            proximity_domain: None,
        },
    )
    .await
    .unwrap();
    let control = virtio::RemoteDeviceControl::new(device.config.policy.lock().control.clone());
    let (target, receiver) = mesh::channel();
    device.start_target_control(receiver);
    assert_eq!(
        handle(&device, &request(3, BASE, 1)).await.status.get(),
        ERROR
    );
    assert_eq!(config_u64(&mut device, 40).await, BLOCK);
    let error = device.set_requested_size(0).unwrap_err().to_string();
    assert!(error.contains("recreate the VM"));
    assert!(error.contains("test backing failure"));
    use mesh::rpc::RpcSend;
    let error = target
        .call_failable(RamTargetRequest::Query, ())
        .await
        .err()
        .unwrap();
    assert!(format!("{:#}", anyhow::Error::new(error)).contains("test backing failure"));
    assert!(
        target
            .call_failable(RamTargetRequest::Reset, 0)
            .await
            .is_err()
    );
    assert!(
        target
            .call_failable(RamTargetRequest::Set, 0)
            .await
            .is_err()
    );
    assert!(matches!(
        control_request(&control),
        std::task::Poll::Ready(virtio::DeviceControlRequest::NeedsReset)
    ));
    control.reset();
    assert_eq!(
        handle(&device, &request(3, BASE, 1)).await.status.get(),
        ERROR
    );
    assert!(matches!(
        control_request(&control),
        std::task::Poll::Ready(virtio::DeviceControlRequest::NeedsReset)
    ));
}
