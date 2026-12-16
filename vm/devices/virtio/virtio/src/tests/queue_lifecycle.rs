// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Configuration precedes activation; resume retains existing queue resources.

use super::*;
use test_with_tracing::test;
use vmcore::save_restore::AsyncSaveRestore;

#[derive(Clone, Default)]
struct Probe {
    configurations: Arc<AtomicUsize>,
    starts: Arc<AtomicUsize>,
    progress: Arc<Mutex<[u16; 2]>>,
    fail_at: Arc<Mutex<Option<u16>>>,
    reset_on_start: Arc<Mutex<Option<VirtioDeviceControl>>>,
}

#[derive(InspectMut)]
#[inspect(skip)]
struct Device {
    probe: Probe,
    configured: [bool; 2],
    running: [bool; 2],
}

impl VirtioDevice for Device {
    fn traits(&self) -> DeviceTraits {
        DeviceTraits {
            device_id: VirtioDeviceType::CONSOLE,
            device_features: VirtioDeviceFeatures::new(),
            max_queues: 2,
            device_register_length: 0,
            ..Default::default()
        }
    }

    async fn write_registers_u32(&mut self, _: u16, _: u32) {}

    async fn configure_queue(
        &mut self,
        idx: u16,
        _: QueueResources,
        _: &VirtioDeviceFeatures,
        state: Option<QueueState>,
    ) -> anyhow::Result<()> {
        anyhow::ensure!(
            *self.probe.fail_at.lock() != Some(idx),
            "queue configuration failure"
        );
        self.configured[usize::from(idx)] = true;
        self.probe.progress.lock()[usize::from(idx)] = state.unwrap_or_default().used_index;
        self.probe.configurations.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    async fn start_queue(&mut self, idx: u16) {
        let idx = usize::from(idx);
        assert!(self.configured[idx]);
        assert!(!self.running[idx]);
        self.running[idx] = true;
        self.probe.progress.lock()[idx] += 1;
        self.probe.starts.fetch_add(1, Ordering::Relaxed);
        if let Some(control) = self.probe.reset_on_start.lock().as_ref() {
            control.request_reset();
        }
    }

    async fn stop_queue(&mut self, idx: u16) -> Option<QueueState> {
        let idx = usize::from(idx);
        self.running[idx] = false;
        let state = self.configured[idx].then(|| {
            let progress = self.probe.progress.lock()[idx];
            QueueState {
                avail_index: progress,
                used_index: progress,
            }
        });
        self.configured[idx] = false;
        state
    }

    async fn pause_queues(&mut self) -> Vec<Option<QueueState>> {
        self.running.fill(false);
        (0..2)
            .map(|idx| {
                self.configured[idx].then(|| {
                    let progress = self.probe.progress.lock()[idx];
                    QueueState {
                        avail_index: progress,
                        used_index: progress,
                    }
                })
            })
            .collect()
    }

    async fn reset(&mut self) {
        self.configured = [false; 2];
        self.running = [false; 2];
    }

    fn supports_save_restore(&self) -> bool {
        true
    }
}

fn device() -> (Box<dyn DynVirtioDevice>, Probe) {
    let probe = Probe::default();
    (
        Box::new(Device {
            probe: probe.clone(),
            configured: [false; 2],
            running: [false; 2],
        }),
        probe,
    )
}

async fn pause_resume(transport: &mut impl TestTransport, probe: &Probe) {
    transport.start();
    transport.stop().await;
    assert_eq!(probe.configurations.load(Ordering::Relaxed), 0);
    transport.write_driver_ok();
    yield_and_poll(transport).await;
    transport.stop().await;
    assert_eq!(probe.configurations.load(Ordering::Relaxed), 2);
    assert_eq!(*probe.progress.lock(), [1, 1]);
    *probe.fail_at.lock() = Some(0);
    for progress in 2..=3 {
        transport.start();
        transport.stop().await;
        assert_eq!(*probe.progress.lock(), [progress; 2]);
    }
    assert_eq!(probe.configurations.load(Ordering::Relaxed), 2);
    assert_eq!(probe.starts.load(Ordering::Relaxed), 6);
    assert_eq!(transport.read_status() & VIRTIO_DEVICE_NEEDS_RESET, 0);
}

#[async_test]
async fn activation_reset_notifies_after_driver_ok_mmio(driver: DefaultDriver) {
    let control = VirtioDeviceControl::new();
    let (device, probe) = device();
    *probe.reset_on_start.lock() = Some(control.clone());
    let mut transport = MmioTestTransport::new_with_control(device, &driver, 2, control).await;
    assert_eq!(transport.dev.read_u32(96), 0);
    transport.write_driver_ok();
    yield_and_poll(&mut transport).await;
    assert_ne!(transport.read_status() & VIRTIO_DEVICE_NEEDS_RESET, 0);
    assert_eq!(transport.dev.read_u32(96) & 2, 2);
    transport.dev.write_u32(100, 2);
    yield_and_poll(&mut transport).await;
    assert_eq!(transport.dev.read_u32(96) & 2, 0);
    transport.teardown().await;
}

#[async_test]
async fn activation_reset_notifies_after_driver_ok_pci(driver: DefaultDriver) {
    let control = VirtioDeviceControl::new();
    let (device, probe) = device();
    *probe.reset_on_start.lock() = Some(control.clone());
    let mut transport = PciTestTransport::new_with_control(device, &driver, 2, control).await;
    assert_eq!(transport.dev.read_u32(60) & 2, 0);
    transport.write_driver_ok();
    yield_and_poll(&mut transport).await;
    assert_ne!(transport.read_status() & VIRTIO_DEVICE_NEEDS_RESET, 0);
    assert_eq!(transport.dev.read_u32(60) & 2, 2);
    yield_and_poll(&mut transport).await;
    assert_eq!(transport.dev.read_u32(60) & 2, 0);
    transport.teardown().await;
}

#[async_test]
async fn pause_resume_retains_queues_mmio(driver: DefaultDriver) {
    let (device, probe) = device();
    let mut transport = MmioTestTransport::new(device, &driver, 2).await;
    pause_resume(&mut transport, &probe).await;
}

#[async_test]
async fn pause_resume_retains_queues_pci(driver: DefaultDriver) {
    let (device, probe) = device();
    let mut transport = PciTestTransport::new(device, &driver, 2).await;
    pause_resume(&mut transport, &probe).await;
}

async fn failed_guest_configuration(transport: &mut impl TestTransport, probe: &Probe) {
    *probe.fail_at.lock() = Some(1);
    transport.write_driver_ok();
    yield_and_poll(transport).await;
    assert_eq!(probe.configurations.load(Ordering::Relaxed), 1);
    assert_eq!(probe.starts.load(Ordering::Relaxed), 0);
    assert_eq!(transport.read_status(), 0);
}

#[async_test]
async fn guest_configuration_failure_starts_nothing_mmio(driver: DefaultDriver) {
    let (device, probe) = device();
    let mut transport = MmioTestTransport::new(device, &driver, 2).await;
    failed_guest_configuration(&mut transport, &probe).await;
}

#[async_test]
async fn guest_configuration_failure_starts_nothing_pci(driver: DefaultDriver) {
    let (device, probe) = device();
    let mut transport = PciTestTransport::new(device, &driver, 2).await;
    failed_guest_configuration(&mut transport, &probe).await;
}

#[async_test]
async fn restore_prepares_queues_and_reports_failure_mmio(driver: DefaultDriver) {
    let (source, _) = device();
    let mut source = MmioTestTransport::new(source, &driver, 2).await;
    source.write_driver_ok();
    yield_and_poll(&mut source).await;
    source.stop().await;
    let (destination, probe) = device();
    let mut destination = MmioTestTransport::new(destination, &driver, 2).await;
    destination
        .dev
        .restore(source.dev.save().await.unwrap())
        .await
        .unwrap();
    assert_eq!(probe.configurations.load(Ordering::Relaxed), 2);
    assert_eq!(probe.starts.load(Ordering::Relaxed), 0);
    assert_eq!(*probe.progress.lock(), [1, 1]);
    destination.stop().await;
    let resaved = destination.dev.save().await.unwrap();
    assert_eq!(resaved.queues[0].common.queue_state.unwrap().used_index, 1);
    destination.start();
    destination.stop().await;
    assert_eq!(*probe.progress.lock(), [2, 2]);
    assert_eq!(probe.configurations.load(Ordering::Relaxed), 2);

    let (failed, probe) = device();
    *probe.fail_at.lock() = Some(1);
    let mut failed = MmioTestTransport::new(failed, &driver, 2).await;
    let error = failed
        .dev
        .restore(source.dev.save().await.unwrap())
        .await
        .unwrap_err();
    assert!(format!("{:#}", anyhow::Error::from(error)).contains("queue configuration failure"));
    assert_eq!(probe.starts.load(Ordering::Relaxed), 0);
    failed.teardown().await;
}

#[async_test]
async fn restore_prepares_queues_and_reports_failure_pci(driver: DefaultDriver) {
    let (source, _) = device();
    let mut source = PciTestTransport::new(source, &driver, 2).await;
    source.write_driver_ok();
    yield_and_poll(&mut source).await;
    source.stop().await;
    let (destination, probe) = device();
    let mut destination = PciTestTransport::new(destination, &driver, 2).await;
    destination
        .dev
        .restore(source.dev.save().await.unwrap())
        .await
        .unwrap();
    assert_eq!(probe.configurations.load(Ordering::Relaxed), 2);
    assert_eq!(probe.starts.load(Ordering::Relaxed), 0);
    assert_eq!(*probe.progress.lock(), [1, 1]);
    destination.stop().await;
    let resaved = destination.dev.save().await.unwrap();
    assert_eq!(resaved.queues[0].common.queue_state.unwrap().used_index, 1);
    destination.start();
    destination.stop().await;
    assert_eq!(*probe.progress.lock(), [2, 2]);
    assert_eq!(probe.configurations.load(Ordering::Relaxed), 2);

    let (failed, probe) = device();
    *probe.fail_at.lock() = Some(1);
    let mut failed = PciTestTransport::new(failed, &driver, 2).await;
    let error = failed
        .dev
        .restore(source.dev.save().await.unwrap())
        .await
        .unwrap_err();
    assert!(format!("{:#}", anyhow::Error::from(error)).contains("queue configuration failure"));
    assert_eq!(probe.starts.load(Ordering::Relaxed), 0);
    failed.teardown().await;
}
