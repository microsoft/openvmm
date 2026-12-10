// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Queue configuration happens once; VM resume only activates retained state.

use super::*;
use test_with_tracing::test;

#[derive(Clone, Default)]
struct ProgressProbe {
    configured: Arc<AtomicUsize>,
    starts: Arc<AtomicUsize>,
    progress: Arc<Mutex<[u16; 2]>>,
    fail: Arc<Mutex<bool>>,
}

#[derive(InspectMut)]
#[inspect(skip)]
struct ProgressDevice {
    probe: ProgressProbe,
    configured: [bool; 2],
    running: [bool; 2],
}

impl VirtioDevice for ProgressDevice {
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
            !*self.probe.fail.lock(),
            "injected queue configuration failure"
        );
        self.configured[usize::from(idx)] = true;
        self.probe.progress.lock()[usize::from(idx)] = state.unwrap_or_default().used_index;
        self.probe.configured.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    async fn start_queue(&mut self, idx: u16) {
        let idx = usize::from(idx);
        assert!(self.configured[idx]);
        assert!(!self.running[idx]);
        self.running[idx] = true;
        self.probe.progress.lock()[idx] += 1;
        self.probe.starts.fetch_add(1, Ordering::Relaxed);
    }

    async fn stop_queue(&mut self, idx: u16) -> Option<QueueState> {
        let idx = usize::from(idx);
        self.running[idx] = false;
        self.configured[idx].then(|| {
            let progress = self.probe.progress.lock()[idx];
            QueueState {
                avail_index: progress,
                used_index: progress,
            }
        })
    }

    async fn reset(&mut self) {
        self.configured = [false; 2];
        self.running = [false; 2];
    }
}

fn device() -> (Box<dyn DynVirtioDevice>, ProgressProbe) {
    let probe = ProgressProbe::default();
    (
        Box::new(ProgressDevice {
            probe: probe.clone(),
            configured: [false; 2],
            running: [false; 2],
        }),
        probe,
    )
}

async fn retained_progress(transport: &mut impl TestTransport, probe: &ProgressProbe) {
    transport.start();
    transport.stop().await;
    assert_eq!(probe.configured.load(Ordering::Relaxed), 0);

    transport.write_driver_ok();
    yield_and_poll(transport).await;
    transport.stop().await;
    assert_eq!(probe.configured.load(Ordering::Relaxed), 2);
    assert_eq!(*probe.progress.lock(), [1, 1]);

    // Future setup failure cannot affect resume, which does not configure.
    *probe.fail.lock() = true;
    for progress in 2..=3 {
        transport.start();
        transport.stop().await;
        assert_eq!(*probe.progress.lock(), [progress; 2]);
    }
    assert_eq!(probe.configured.load(Ordering::Relaxed), 2);
    assert_eq!(probe.starts.load(Ordering::Relaxed), 6);
    assert_eq!(transport.read_status() & VIRTIO_DEVICE_NEEDS_RESET, 0);
}

#[async_test]
async fn resume_retains_queues_mmio(driver: DefaultDriver) {
    let (device, probe) = device();
    let mut transport = MmioTestTransport::new(device, &driver, 2).await;
    retained_progress(&mut transport, &probe).await;
}

#[async_test]
async fn resume_retains_queues_pci(driver: DefaultDriver) {
    let (device, probe) = device();
    let mut transport = PciTestTransport::new(device, &driver, 2).await;
    retained_progress(&mut transport, &probe).await;
}

async fn configuration_failure(transport: &mut impl TestTransport, probe: &ProgressProbe) {
    *probe.fail.lock() = true;
    transport.write_driver_ok();
    yield_and_poll(transport).await;
    assert_eq!(probe.starts.load(Ordering::Relaxed), 0);
    assert_eq!(transport.read_status(), 0);
}

#[async_test]
async fn guest_configuration_failure_starts_nothing_mmio(driver: DefaultDriver) {
    let (device, probe) = device();
    let mut transport = MmioTestTransport::new(device, &driver, 2).await;
    configuration_failure(&mut transport, &probe).await;
}

#[async_test]
async fn guest_configuration_failure_starts_nothing_pci(driver: DefaultDriver) {
    let (device, probe) = device();
    let mut transport = PciTestTransport::new(device, &driver, 2).await;
    configuration_failure(&mut transport, &probe).await;
}
