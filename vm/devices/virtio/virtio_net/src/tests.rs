// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use async_trait::async_trait;
use guestmem::AlignedHeapMemory;
use guestmem::GuestMemory;
use guestmem::NonLockable;
use inspect::InspectMut;
use net_backend::ETHERNET_HEADER_LEN;
use net_backend::Endpoint;
use net_backend::EndpointAction;
use net_backend::MultiQueueSupport;
use net_backend::QueueConfig;
use net_backend::RssConfig;
use net_backend::RxChecksumState;
use net_backend::RxGsoProtocol;
use net_backend::RxId;
use net_backend::RxMetadata;
use net_backend::RxOffload;
use net_backend::RxOffloadSupport;
use net_backend::TxError;
use net_backend::TxId;
use net_backend::TxOffloadSupport;
use net_backend::TxSegment;
use net_backend::TxSegmentType;
use net_backend_resources::mac_address::MacAddress;
use pal_async::DefaultDriver;
use pal_async::async_test;
use pal_event::Event;
use parking_lot::Mutex;
use std::collections::VecDeque;
use std::future::pending;
use std::future::poll_fn;
use std::sync::Arc;
use std::task::Context;
use std::task::Poll;
use std::task::Waker;
use std::time::Duration;
use test_with_tracing::test;
use virtio::QueueResources;
use virtio::VirtioDevice;
use virtio::queue::QueueParams;
use virtio::queue::QueueState;
use virtio::spec::VirtioDeviceFeatures;
use virtio::spec::queue::DescriptorFlags;
use virtio::test_helpers::ConfigInterrupt;
use virtio::test_helpers::init_avail_ring;
use virtio::test_helpers::init_used_ring;
use virtio::test_helpers::make_available;
use virtio::test_helpers::read_used;
use virtio::test_helpers::wait_for_used;
use virtio::test_helpers::write_descriptor;
use virtio::transport::DeviceControlRequest;
use virtio::transport::RemoteDeviceControl;
use vmcore::interrupt::Interrupt;
use vmcore::vm_task::SingleDriverBackend;
use vmcore::vm_task::VmTaskDriverSource;

use crate::Device;

use crate::BITS_PER_MEGABIT;
use crate::NetworkFeaturesBank0;
use crate::NetworkFeaturesBank1;
use crate::VirtioNetHeader;
use crate::VirtioNetHeaderFlags;
use crate::VirtioNetHeaderGso;
use crate::VirtioNetHeaderGsoProtocol;
use crate::Worker;
use crate::header_size;
use crate::negotiated_rx_offload_support;

// --- Constants ---

const QUEUE_SIZE: u16 = 16;

// Memory layout for queue 0 (RX)
const RX_DESC_ADDR: u64 = 0x0000;
const RX_AVAIL_ADDR: u64 = 0x1000;
const RX_USED_ADDR: u64 = 0x2000;

// Memory layout for queue 1 (TX)
const TX_DESC_ADDR: u64 = 0x10000;
const TX_AVAIL_ADDR: u64 = 0x11000;
const TX_USED_ADDR: u64 = 0x12000;

// Data area for TX packet headers and payloads
const DATA_BASE: u64 = 0x20000;
const TOTAL_MEM_SIZE: usize = 0x30000;

// Virtio-net header size, derived from the actual layout.
const NET_HEADER_SIZE: u32 = header_size() as u32;

// --- Simplified segment info for assertions ---

#[derive(Debug, Clone)]
struct TxSegmentInfo {
    is_head: bool,
    tx_id: Option<u32>,
    gpa: u64,
    len: u32,
    metadata: Option<net_backend::TxMetadata>,
    data: Vec<u8>,
}

// --- TxAvailBehavior ---

struct TxAvailBehavior {
    sync: bool,
    consume_all: bool,
    consume_count: Option<usize>,
}

impl Default for TxAvailBehavior {
    fn default() -> Self {
        Self {
            sync: true,
            consume_all: true,
            consume_count: None,
        }
    }
}

// --- MockQueue ---

#[derive(InspectMut)]
#[inspect(skip)]
struct MockQueue {
    tx_avail_behavior: Arc<Mutex<TxAvailBehavior>>,
    tx_avail_log: Arc<Mutex<Vec<Vec<TxSegmentInfo>>>>,
    tx_completions: Arc<Mutex<VecDeque<Vec<TxId>>>>,
    rx_pending: Arc<Mutex<VecDeque<RxId>>>,
    rx_ready: Arc<Mutex<VecDeque<(RxId, Vec<u8>, RxMetadata, bool)>>>,
    ready_waker: Arc<Mutex<Option<Waker>>>,
    rx_avail_notify: mesh::Sender<()>,
    tx_avail_notify: mesh::Sender<()>,
}

#[async_trait]
impl net_backend::Queue for MockQueue {
    fn poll_ready(
        &mut self,
        cx: &mut Context<'_>,
        _pool: &mut dyn net_backend::BufferAccess,
    ) -> Poll<()> {
        let completions = self.tx_completions.lock();
        if !completions.is_empty() {
            return Poll::Ready(());
        }
        drop(completions);
        let rx_ready = self.rx_ready.lock();
        if !rx_ready.is_empty() {
            return Poll::Ready(());
        }
        drop(rx_ready);
        *self.ready_waker.lock() = Some(cx.waker().clone());
        Poll::Pending
    }

    fn rx_avail(&mut self, _pool: &mut dyn net_backend::BufferAccess, done: &[RxId]) {
        self.rx_pending.lock().extend(done.iter().copied());
        for _ in done {
            self.rx_avail_notify.send(());
        }
    }

    fn rx_poll(
        &mut self,
        pool: &mut dyn net_backend::BufferAccess,
        packets: &mut [RxId],
    ) -> anyhow::Result<usize> {
        let mut ready = self.rx_ready.lock();
        let n = ready.len().min(packets.len());
        for packet in packets.iter_mut().take(n) {
            let (rx_id, data, metadata, header_first) = ready.pop_front().unwrap();
            if header_first {
                pool.write_header(rx_id, &metadata);
                pool.write_data(rx_id, &data);
            } else {
                pool.write_packet(rx_id, &metadata, &data);
            }
            *packet = rx_id;
        }
        Ok(n)
    }

    fn tx_avail(
        &mut self,
        pool: &mut dyn net_backend::BufferAccess,
        segments: &[TxSegment],
    ) -> anyhow::Result<(bool, usize)> {
        // Log the segments
        let infos: Vec<TxSegmentInfo> = segments
            .iter()
            .map(|seg| {
                let (is_head, tx_id, metadata) = match &seg.ty {
                    TxSegmentType::Head(meta) => (true, Some(meta.id.0), Some(meta.clone())),
                    TxSegmentType::Tail => (false, None, None),
                };
                let mut data = vec![0; seg.len as usize];
                pool.guest_memory().read_at(seg.gpa, &mut data).unwrap();
                TxSegmentInfo {
                    is_head,
                    tx_id,
                    gpa: seg.gpa,
                    len: seg.len,
                    metadata,
                    data,
                }
            })
            .collect();
        self.tx_avail_log.lock().push(infos);
        self.tx_avail_notify.send(());

        let behavior = self.tx_avail_behavior.lock();
        let consumed = if behavior.consume_all {
            segments.len()
        } else if let Some(count) = behavior.consume_count {
            count.min(segments.len())
        } else {
            segments.len()
        };
        Ok((behavior.sync, consumed))
    }

    fn tx_poll(
        &mut self,
        _pool: &mut dyn net_backend::BufferAccess,
        done: &mut [TxId],
    ) -> Result<usize, TxError> {
        let mut completions = self.tx_completions.lock();
        if let Some(batch) = completions.pop_front() {
            let n = batch.len().min(done.len());
            done[..n].copy_from_slice(&batch[..n]);
            Ok(n)
        } else {
            Ok(0)
        }
    }
}

// --- MockQueueHandle ---

struct MockQueueHandle {
    tx_avail_behavior: Arc<Mutex<TxAvailBehavior>>,
    tx_avail_log: Arc<Mutex<Vec<Vec<TxSegmentInfo>>>>,
    tx_completions: Arc<Mutex<VecDeque<Vec<TxId>>>>,
    rx_pending: Arc<Mutex<VecDeque<RxId>>>,
    rx_ready: Arc<Mutex<VecDeque<(RxId, Vec<u8>, RxMetadata, bool)>>>,
    ready_waker: Arc<Mutex<Option<Waker>>>,
    rx_avail_notify: mesh::Receiver<()>,
    tx_avail_notify: mesh::Receiver<()>,
}

impl MockQueueHandle {
    fn complete_tx(&self, ids: Vec<TxId>) {
        self.tx_completions.lock().push_back(ids);
        if let Some(waker) = self.ready_waker.lock().take() {
            waker.wake();
        }
    }

    fn take_tx_avail_log(&self) -> Vec<Vec<TxSegmentInfo>> {
        std::mem::take(&mut *self.tx_avail_log.lock())
    }

    /// Inject an RX packet into a pending RX buffer.
    ///
    /// Takes a buffer from the pending queue (posted by the guest via
    /// `rx_avail`), writes the packet data into it via `BufferAccess`,
    /// and makes it available for `rx_poll`. Wakes the backend so the
    /// device processes the completion.
    fn inject_rx_packet(&self, data: &[u8]) {
        self.inject_rx_packet_with_metadata(
            data,
            &RxMetadata {
                offset: 0,
                len: data.len(),
                ..Default::default()
            },
        );
    }

    /// Inject an RX packet with explicit metadata (checksum state, etc.).
    fn inject_rx_packet_with_metadata(&self, data: &[u8], metadata: &RxMetadata) {
        let rx_id = self
            .rx_pending
            .lock()
            .pop_front()
            .expect("no pending RX buffer available");
        self.rx_ready
            .lock()
            .push_back((rx_id, data.to_vec(), *metadata, false));
        if let Some(waker) = self.ready_waker.lock().take() {
            waker.wake();
        }
    }

    fn inject_rx_packet_header_first(&self, data: &[u8]) {
        let rx_id = self
            .rx_pending
            .lock()
            .pop_front()
            .expect("no pending RX buffer available");
        self.rx_ready.lock().push_back((
            rx_id,
            data.to_vec(),
            RxMetadata {
                offset: 0,
                len: data.len(),
                ..Default::default()
            },
            true,
        ));
        if let Some(waker) = self.ready_waker.lock().take() {
            waker.wake();
        }
    }

    /// Inject an RX packet into a *specific* pending RX buffer, identified by
    /// its `RxId`. Unlike [`inject_rx_packet`], which uses the oldest pending
    /// buffer, this lets tests complete buffers out of order.
    fn inject_rx_packet_for(&self, rx_id: RxId, data: &[u8]) {
        let mut pending = self.rx_pending.lock();
        let pos = pending
            .iter()
            .position(|id| id.0 == rx_id.0)
            .expect("rx_id not pending");
        pending.remove(pos);
        drop(pending);
        self.rx_ready.lock().push_back((
            rx_id,
            data.to_vec(),
            RxMetadata {
                offset: 0,
                len: data.len(),
                ..Default::default()
            },
            false,
        ));
        if let Some(waker) = self.ready_waker.lock().take() {
            waker.wake();
        }
    }

    /// Wait until the device has called `rx_avail` for at least one buffer.
    async fn wait_for_rx_pending(&mut self) {
        mesh::CancelContext::new()
            .with_timeout(Duration::from_secs(5))
            .until_cancelled(self.rx_avail_notify.next())
            .await
            .expect("timed out waiting for rx_avail")
            .expect("channel closed");
    }

    /// Wait until the device has called `tx_avail` at least once.
    async fn wait_for_tx_avail(&mut self) {
        mesh::CancelContext::new()
            .with_timeout(Duration::from_secs(5))
            .until_cancelled(self.tx_avail_notify.next())
            .await
            .expect("timed out waiting for tx_avail")
            .expect("channel closed");
    }
}

fn new_mock_queue() -> (MockQueue, MockQueueHandle) {
    let tx_avail_behavior = Arc::new(Mutex::new(TxAvailBehavior::default()));
    let tx_avail_log = Arc::new(Mutex::new(Vec::new()));
    let tx_completions = Arc::new(Mutex::new(VecDeque::new()));
    let rx_pending = Arc::new(Mutex::new(VecDeque::new()));
    let rx_ready = Arc::new(Mutex::new(VecDeque::new()));
    let ready_waker = Arc::new(Mutex::new(None));
    let (rx_avail_tx, rx_avail_rx) = mesh::channel();
    let (tx_avail_tx, tx_avail_rx) = mesh::channel();

    let queue = MockQueue {
        tx_avail_behavior: tx_avail_behavior.clone(),
        tx_avail_log: tx_avail_log.clone(),
        tx_completions: tx_completions.clone(),
        rx_pending: rx_pending.clone(),
        rx_ready: rx_ready.clone(),
        ready_waker: ready_waker.clone(),
        rx_avail_notify: rx_avail_tx,
        tx_avail_notify: tx_avail_tx,
    };
    let handle = MockQueueHandle {
        tx_avail_behavior,
        tx_avail_log,
        tx_completions,
        rx_pending,
        rx_ready,
        ready_waker,
        rx_avail_notify: rx_avail_rx,
        tx_avail_notify: tx_avail_rx,
    };
    (queue, handle)
}

// --- MockEndpoint ---

#[derive(InspectMut)]
#[inspect(skip)]
struct MockEndpoint {
    queue_tx: mesh::Sender<MockQueueHandle>,
    queue_config_tx: mesh::Sender<RxOffloadSupport>,
    endpoint_action_rx: mesh::Receiver<EndpointAction>,
    fail_queue_creation: Event,
    is_ordered: bool,
}

#[async_trait]
impl Endpoint for MockEndpoint {
    fn endpoint_type(&self) -> &'static str {
        "mock"
    }

    async fn get_queues(
        &mut self,
        config: Vec<QueueConfig>,
        _rss: Option<&RssConfig<'_>>,
        queues: &mut Vec<Box<dyn net_backend::Queue>>,
    ) -> anyhow::Result<()> {
        assert_eq!(config.len(), 1);
        anyhow::ensure!(
            !self.fail_queue_creation.try_wait(),
            "queue creation failed"
        );
        self.queue_config_tx.send(config[0].enabled_rx_offloads);
        let (queue, handle) = new_mock_queue();
        self.queue_tx.send(handle);
        queues.push(Box::new(queue));
        Ok(())
    }

    async fn stop(&mut self) {}

    fn is_ordered(&self) -> bool {
        self.is_ordered
    }

    fn tx_offload_support(&self) -> TxOffloadSupport {
        TxOffloadSupport::default()
    }

    fn multiqueue_support(&self) -> MultiQueueSupport {
        MultiQueueSupport {
            max_queues: 1,
            indirection_table_size: 0,
        }
    }

    fn tx_fast_completions(&self) -> bool {
        true
    }

    async fn wait_for_endpoint_action(&mut self) -> EndpointAction {
        self.endpoint_action_rx
            .next()
            .await
            .expect("endpoint action channel closed")
    }
}

// --- Guest memory helpers ---

/// Post a TX packet as a descriptor chain.
///
/// The first descriptor covers the virtio-net header. Subsequent descriptors
/// cover data segments. All descriptors are chained via the `next` field.
fn post_tx_packet(
    mem: &GuestMemory,
    head_desc_index: u16,
    header_gpa: u64,
    header_len: u32,
    data_segments: &[(u64, u32)],
) {
    // Write header descriptor
    let has_next = !data_segments.is_empty();
    let header_flags = DescriptorFlags::new().with_next(has_next);
    let next_idx = if has_next { head_desc_index + 1 } else { 0 };
    write_descriptor(
        mem,
        TX_DESC_ADDR,
        head_desc_index,
        header_gpa,
        header_len,
        header_flags,
        next_idx,
    );

    // Write data descriptors
    for (i, &(gpa, len)) in data_segments.iter().enumerate() {
        let desc_idx = head_desc_index + 1 + i as u16;
        let is_last = i == data_segments.len() - 1;
        let flags = DescriptorFlags::new().with_next(!is_last);
        let next = if is_last { 0 } else { desc_idx + 1 };
        write_descriptor(mem, TX_DESC_ADDR, desc_idx, gpa, len, flags, next);
    }
}

// --- Test Harness ---

struct TestHarness {
    device: Device,
    control: virtio::VirtioDeviceControl,
    mem: GuestMemory,
    driver: DefaultDriver,
    queue_handle_rx: mesh::Receiver<MockQueueHandle>,
    queue_config_rx: mesh::Receiver<RxOffloadSupport>,
    endpoint_action_tx: mesh::Sender<EndpointAction>,
    fail_queue_creation: Event,
    rx_event: Event,
    rx_interrupt_event: Event,
    tx_event: Event,
    tx_interrupt_event: Event,
    rx_avail_idx: u16,
    rx_used_idx: u16,
    tx_avail_idx: u16,
    tx_used_idx: u16,
    next_data_offset: u64,
}

impl TestHarness {
    fn resources(&self, idx: u16) -> QueueResources {
        let (desc_addr, avail_addr, used_addr, event, interrupt) = if idx == 0 {
            (
                RX_DESC_ADDR,
                RX_AVAIL_ADDR,
                RX_USED_ADDR,
                &self.rx_event,
                &self.rx_interrupt_event,
            )
        } else {
            (
                TX_DESC_ADDR,
                TX_AVAIL_ADDR,
                TX_USED_ADDR,
                &self.tx_event,
                &self.tx_interrupt_event,
            )
        };
        QueueResources {
            params: QueueParams {
                size: QUEUE_SIZE,
                enable: true,
                desc_addr,
                avail_addr,
                used_addr,
            },
            guest_memory: self.mem.clone(),
            event: event.clone(),
            notify: Interrupt::from_event(interrupt.clone()),
        }
    }

    async fn restore_queues(&mut self, states: &[Option<QueueState>]) -> MockQueueHandle {
        for idx in 0..2 {
            let state = self
                .device
                .restore_queue(
                    idx,
                    self.resources(idx),
                    &VirtioDeviceFeatures::new(),
                    states[idx as usize].unwrap(),
                )
                .unwrap();
            self.device
                .start_queue(
                    idx,
                    self.resources(idx),
                    &VirtioDeviceFeatures::new(),
                    Some(state),
                )
                .await
                .unwrap();
        }
        mesh::CancelContext::new()
            .with_timeout(Duration::from_secs(5))
            .until_cancelled(self.queue_handle_rx.next())
            .await
            .unwrap()
            .unwrap()
    }

    fn new(driver: &DefaultDriver) -> Self {
        Self::with_memory(driver, GuestMemory::allocate(TOTAL_MEM_SIZE))
    }

    fn with_memory(driver: &DefaultDriver, mem: GuestMemory) -> Self {
        // Initialize RX queue rings
        init_avail_ring(&mem, RX_AVAIL_ADDR);
        init_used_ring(&mem, RX_USED_ADDR);

        // Initialize TX queue rings
        init_avail_ring(&mem, TX_AVAIL_ADDR);
        init_used_ring(&mem, TX_USED_ADDR);

        // Create mock endpoint with channel
        let (queue_tx, queue_handle_rx) = mesh::channel();
        let (queue_config_tx, queue_config_rx) = mesh::channel();
        let (endpoint_action_tx, endpoint_action_rx) = mesh::channel();
        let fail_queue_creation = Event::new();
        let endpoint = MockEndpoint {
            queue_tx,
            queue_config_tx,
            endpoint_action_rx,
            fail_queue_creation: fail_queue_creation.clone(),
            is_ordered: true,
        };

        let driver_source = VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone()));
        let mac = MacAddress::new([0x00, 0x15, 0x5d, 0xaa, 0xbb, 0xcc]);
        let control = virtio::VirtioDeviceControl::new();
        let device = Device::builder(control.clone())
            .enable_rx_gso(true)
            .build(&driver_source, Box::new(endpoint), mac)
            .unwrap();

        let rx_event = Event::new();
        let rx_interrupt_event = Event::new();
        let tx_event = Event::new();
        let tx_interrupt_event = Event::new();

        Self {
            device,
            control,
            mem,
            driver: driver.clone(),
            queue_handle_rx,
            queue_config_rx,
            endpoint_action_tx,
            fail_queue_creation,
            rx_event,
            rx_interrupt_event,
            tx_event,
            tx_interrupt_event,
            rx_avail_idx: 0,
            rx_used_idx: 0,
            tx_avail_idx: 0,
            tx_used_idx: 0,
            next_data_offset: DATA_BASE,
        }
    }
}

#[async_test]
async fn pause_resumes_same_backend_and_pending_work(driver: DefaultDriver) {
    let mut harness = TestHarness::new(&driver);
    let mut backend = harness.enable_and_get_handle().await;
    backend.tx_avail_behavior.lock().sync = false;
    harness.post_rx_buffer_and_signal(6, 256);
    backend.wait_for_rx_pending().await;
    harness.post_rx_buffer_and_signal(3, NET_HEADER_SIZE - 1);
    harness.post_rx_buffer_and_signal(8, 256);
    backend.wait_for_rx_pending().await;
    harness.post_tx_and_signal(0, 64);
    backend.wait_for_tx_avail().await;

    for _ in 0..2 {
        let states = harness.device.pause().await.unwrap();
        assert_eq!(
            states[0],
            Some(QueueState {
                avail_index: 3,
                used_index: 0
            })
        );
        assert_eq!(
            states[1],
            Some(QueueState {
                avail_index: 1,
                used_index: 0
            })
        );
        harness.device.resume().await;
    }
    harness.device.pause().await.unwrap();
    backend.inject_rx_packet(b"after pause");
    backend.complete_tx(vec![TxId(0)]);
    assert_eq!(harness.mem.read_plain::<u16>(RX_USED_ADDR + 2).unwrap(), 0);
    assert_eq!(harness.mem.read_plain::<u16>(TX_USED_ADDR + 2).unwrap(), 0);
    harness.device.resume().await;
    assert_eq!(harness.wait_for_rx_used().await.0, 6);
    assert_eq!(harness.wait_for_rx_used().await, (3, 0));
    assert_eq!(harness.wait_for_used().await.0, 0);
    harness.device.reset().await;
}

#[async_test]
async fn cursor_restore_reposts_rx_and_drops_only_consumed_tx(driver: DefaultDriver) {
    let mut source = TestHarness::new(&driver);
    let mut old_backend = source.enable_and_get_handle().await;
    old_backend.tx_avail_behavior.lock().sync = false;
    for idx in [6, 2] {
        source.post_rx_buffer_and_signal(idx, 256);
        old_backend.wait_for_rx_pending().await;
    }
    source.post_tx_and_signal(0, 64);
    old_backend.wait_for_tx_avail().await;
    let states = source.device.pause().await.unwrap();
    source.post_tx_and_signal(2, 64);
    let mut snapshot = vec![0; TOTAL_MEM_SIZE];
    source.mem.read_at(0, &mut snapshot).unwrap();
    source.device.reset().await;
    assert_eq!(source.mem.read_plain::<u16>(TX_USED_ADDR + 2).unwrap(), 0);
    assert_eq!(source.mem.read_plain::<u16>(RX_USED_ADDR + 2).unwrap(), 0);

    let mut restored = TestHarness::new(&driver);
    restored.mem.write_at(0, &snapshot).unwrap();
    let mut backend = restored.restore_queues(&states).await;
    backend.wait_for_rx_pending().await;
    backend.wait_for_rx_pending().await;
    backend.wait_for_tx_avail().await;
    assert_eq!(
        backend
            .rx_pending
            .lock()
            .iter()
            .map(|id| id.0)
            .collect::<Vec<_>>(),
        [6, 2]
    );
    let sent = backend.take_tx_avail_log();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0][0].tx_id, Some(2));
    assert_eq!(restored.wait_for_used().await, (0, 0));
    assert_eq!(restored.wait_for_used().await.0, 2);
    backend.inject_rx_packet(b"restored");
    assert_eq!(restored.wait_for_rx_used().await.0, 6);
    restored.device.reset().await;
}

async fn restore_transport(
    transport: &mut virtio::transport::VirtioMmioDevice,
    features: VirtioDeviceFeatures,
    states: &[Option<QueueState>],
) -> Result<(), vmcore::save_restore::RestoreError> {
    use vmcore::save_restore::AsyncSaveRestore;
    let mut saved = transport.save().await.unwrap();
    saved.common.device_status = virtio::spec::VirtioDeviceStatus::new()
        .with_acknowledge(true)
        .with_driver(true)
        .with_features_ok(true)
        .with_driver_ok(true)
        .into();
    saved.common.driver_feature_banks = vec![features.bank(0), features.bank(1)];
    for (i, (desc, avail, used)) in [
        (RX_DESC_ADDR, RX_AVAIL_ADDR, RX_USED_ADDR),
        (TX_DESC_ADDR, TX_AVAIL_ADDR, TX_USED_ADDR),
    ]
    .into_iter()
    .enumerate()
    {
        let q = &mut saved.queues[i].common;
        q.size = QUEUE_SIZE;
        q.enable = true;
        q.desc_addr = desc;
        q.avail_addr = avail;
        q.used_addr = used;
        q.queue_state = states[i];
    }
    transport.restore(saved).await
}

#[async_test]
async fn packed_transport_restore_completes_tx_before_start_and_preserves_rx(
    driver: DefaultDriver,
) {
    use chipset_device::mmio::MmioIntercept;
    use virtio::spec::queue::PackedDescriptor;
    use vmcore::device_state::ChangeDeviceState;
    use vmcore::line_interrupt::LineInterrupt;
    use vmcore::line_interrupt::test_helpers::TestLineInterruptTarget;
    use vmcore::save_restore::AsyncSaveRestore;

    fn descriptor(
        mem: &GuestMemory,
        base: u64,
        idx: u16,
        addr: u64,
        len: u32,
        flags: DescriptorFlags,
    ) {
        mem.write_plain(
            base + u64::from(idx) * 16,
            &PackedDescriptor {
                address: addr.into(),
                length: len.into(),
                buffer_id: idx.into(),
                flags_raw: u16::from(flags).into(),
            },
        )
        .unwrap();
    }
    let features = VirtioDeviceFeatures::new().with_ring_packed(true);
    let mut source = TestHarness::new(&driver);
    let mut old_backend = source.enable_and_get_handle_with_features(features).await;
    old_backend.tx_avail_behavior.lock().sync = false;
    for i in 0..2 {
        descriptor(
            &source.mem,
            RX_DESC_ADDR,
            i,
            0x22000 + u64::from(i) * 256,
            256,
            DescriptorFlags::new().with_available(true).with_write(true),
        );
    }
    source.rx_event.signal();
    old_backend.wait_for_rx_pending().await;
    old_backend.wait_for_rx_pending().await;
    source.mem.write_at(0x24000, &[0; 12]).unwrap();
    source.mem.write_at(0x24100, &[0xab; 64]).unwrap();
    descriptor(
        &source.mem,
        TX_DESC_ADDR,
        0,
        0x24000,
        12,
        DescriptorFlags::new().with_available(true).with_next(true),
    );
    descriptor(
        &source.mem,
        TX_DESC_ADDR,
        1,
        0x24100,
        64,
        DescriptorFlags::new().with_available(true),
    );
    source.tx_event.signal();
    old_backend.wait_for_tx_avail().await;
    let states = source.device.pause().await.unwrap();
    assert_eq!(
        states[1],
        Some(QueueState {
            avail_index: 0x8002,
            used_index: 0x8000
        })
    );
    let mut memory = vec![0; TOTAL_MEM_SIZE];
    source.mem.read_at(0, &mut memory).unwrap();
    source.device.reset().await;
    drop(source);

    let mut restored = TestHarness::new(&driver);
    restored.mem.write_at(0, &memory).unwrap();
    let target = TestLineInterruptTarget::new_arc();
    let interrupt = LineInterrupt::new_with_target("restore", target.clone(), 0);
    let mut transport = virtio::transport::VirtioMmioDevice::new(
        Box::new(restored.device),
        restored.control,
        &driver,
        restored.mem.clone(),
        interrupt,
        None,
        0,
        0x1000,
    )
    .unwrap();
    restore_transport(&mut transport, features, &states)
        .await
        .unwrap();
    assert!(
        restored.queue_handle_rx.try_recv().is_err(),
        "restore must not create backend queues"
    );
    let saved = transport.save().await.unwrap();
    assert_eq!(
        saved.queues[1].common.queue_state,
        Some(QueueState {
            avail_index: 0x8002,
            used_index: 0x8002
        })
    );
    assert!(saved.queues[1].common.pending_interrupt);
    assert_eq!(saved.interrupt_status, 0);
    assert!(!target.is_high(0));
    // A second save/restore before start must retain the deferred notification.
    transport.reset().await;
    transport.restore(saved).await.unwrap();
    transport.start();
    assert!(target.is_high(0));
    transport.mmio_write(0x64, &1u32.to_le_bytes()).unwrap();
    assert!(!target.is_high(0));
    let mut backend = mesh::CancelContext::new()
        .with_timeout(Duration::from_secs(5))
        .until_cancelled(restored.queue_handle_rx.next())
        .await
        .unwrap()
        .unwrap();
    backend.wait_for_rx_pending().await;
    backend.wait_for_rx_pending().await;
    assert!(
        backend.take_tx_avail_log().is_empty(),
        "restored TX must not be resent"
    );
    backend.inject_rx_packet(b"after restore");
    mesh::CancelContext::new()
        .with_timeout(Duration::from_secs(5))
        .until_cancelled(poll_fn(|cx| target.poll_high(cx, 0)))
        .await
        .unwrap();
    let completed: PackedDescriptor = restored.mem.read_plain(RX_DESC_ADDR).unwrap();
    assert!(DescriptorFlags::from(completed.flags_raw.get()).used());
    assert_eq!(completed.length.get(), 12 + b"after restore".len() as u32);
    let mut packet = [0; 13];
    restored.mem.read_at(0x22000 + 12, &mut packet).unwrap();
    assert_eq!(&packet, b"after restore");
    transport.mmio_write(0x64, &1u32.to_le_bytes()).unwrap();
    descriptor(
        &restored.mem,
        TX_DESC_ADDR,
        2,
        0x24000,
        12,
        DescriptorFlags::new().with_available(true).with_next(true),
    );
    descriptor(
        &restored.mem,
        TX_DESC_ADDR,
        3,
        0x24100,
        64,
        DescriptorFlags::new().with_available(true),
    );
    // The transport owns its own event, so send the guest's queue notify.
    transport.mmio_write(0x50, &1u32.to_le_bytes()).unwrap();
    backend.wait_for_tx_avail().await;
    mesh::CancelContext::new()
        .with_timeout(Duration::from_secs(5))
        .until_cancelled(poll_fn(|cx| target.poll_high(cx, 0)))
        .await
        .unwrap();
    let completed: PackedDescriptor = restored.mem.read_plain(TX_DESC_ADDR + 2 * 16).unwrap();
    assert!(DescriptorFlags::from(completed.flags_raw.get()).used());
    transport.stop().await;
    transport.reset().await;
}

#[async_test]
async fn pci_restore_tx_notification_survives_resave_and_vector_mask(driver: DefaultDriver) {
    use chipset_device::mmio::{ExternallyManagedMmioIntercepts, MmioIntercept};
    use chipset_device::pci::{
        ByteEnabledDwordRead, ByteEnabledDwordWrite, PciConfigByteEnable, PciConfigSpace,
    };
    use pci_core::msi::MsiConnection;
    use pci_core::spec::cfg_space;
    use pci_core::test_helpers::TestPciInterruptController;
    use virtio::PciInterruptModel;
    use virtio::transport::VirtioPciDevice;
    use vmcore::device_state::ChangeDeviceState;
    use vmcore::save_restore::{AsyncSaveRestore, SavedStateBlob};

    const BAR0: u64 = 0x1000_0000;
    const BAR2: u64 = 0x2000_0000;
    const VECTOR: u16 = 3;
    const MSI_ADDRESS: u64 = 0xfee0_0000;
    const MSI_DATA: u32 = 0x41;
    let mut source = TestHarness::new(&driver);
    let mut backend = source.enable_and_get_handle().await;
    backend.tx_avail_behavior.lock().sync = false;
    source.post_tx_and_signal(0, 64);
    backend.wait_for_tx_avail().await;
    let states = source.device.pause().await.unwrap();
    let mut memory = vec![0; TOTAL_MEM_SIZE];
    source.mem.read_at(0, &mut memory).unwrap();
    source.device.reset().await;
    drop(source);

    for masked in [false, true] {
        let harness = TestHarness::new(&driver);
        harness.mem.write_at(0, &memory).unwrap();
        let connection = MsiConnection::new();
        let interrupts = TestPciInterruptController::new();
        connection.connect(interrupts.signal_msi());
        let mut transport = VirtioPciDevice::new(
            Box::new(harness.device),
            harness.control,
            &driver,
            harness.mem.clone(),
            PciInterruptModel::Msix(&connection.target()),
            None,
            &mut ExternallyManagedMmioIntercepts,
            None,
        )
        .unwrap();
        for (offset, value) in [
            (0x10, BAR0 as u32),
            (0x14, 0),
            (0x18, BAR2 as u32),
            (0x1c, 0),
        ] {
            transport
                .pci_cfg_write(offset, ByteEnabledDwordWrite::with_all_bytes_enabled(value))
                .unwrap();
        }
        transport
            .pci_cfg_write(
                4,
                ByteEnabledDwordWrite::new(
                    cfg_space::Command::new()
                        .with_mmio_enabled(true)
                        .into_bits()
                        .into(),
                    PciConfigByteEnable::LOW_WORD,
                ),
            )
            .unwrap();
        let entry = BAR2 + u64::from(VECTOR) * 16;
        transport
            .mmio_write(entry, &MSI_ADDRESS.to_le_bytes())
            .unwrap();
        transport
            .mmio_write(entry + 8, &MSI_DATA.to_le_bytes())
            .unwrap();
        transport
            .mmio_write(entry + 12, &u32::from(masked).to_le_bytes())
            .unwrap();
        transport
            .pci_cfg_write(
                0x40,
                ByteEnabledDwordWrite::with_all_bytes_enabled(0x8000_0000),
            )
            .unwrap();
        let mut pba = 0;
        transport
            .pci_cfg_read(0x48, ByteEnabledDwordRead::with_all_bytes_enabled(&mut pba))
            .unwrap();
        let pba_addr = BAR2 + u64::from(pba & !7);
        let read_pba = |dev: &mut VirtioPciDevice| {
            let mut bytes = [0; 4];
            dev.mmio_read(pba_addr, &mut bytes).unwrap();
            u32::from_le_bytes(bytes)
        };

        let mut saved = transport.save().await.unwrap();
        saved.common.device_status = virtio::spec::VirtioDeviceStatus::new()
            .with_acknowledge(true)
            .with_driver(true)
            .with_features_ok(true)
            .with_driver_ok(true)
            .into();
        for (i, (desc, avail, used)) in [
            (RX_DESC_ADDR, RX_AVAIL_ADDR, RX_USED_ADDR),
            (TX_DESC_ADDR, TX_AVAIL_ADDR, TX_USED_ADDR),
        ]
        .into_iter()
        .enumerate()
        {
            let q = &mut saved.queues[i];
            q.common.size = QUEUE_SIZE;
            q.common.enable = true;
            q.common.desc_addr = desc;
            q.common.avail_addr = avail;
            q.common.used_addr = used;
            q.common.queue_state = states[i];
            q.msix_vector = if i == 1 { VECTOR } else { 1 };
        }
        drop(transport);
        let fresh = TestHarness::new(&driver);
        let mut transport = VirtioPciDevice::new(
            Box::new(fresh.device),
            fresh.control,
            &driver,
            harness.mem.clone(),
            PciInterruptModel::Msix(&connection.target()),
            None,
            &mut ExternallyManagedMmioIntercepts,
            None,
        )
        .unwrap();
        transport.restore(saved).await.unwrap();
        assert_eq!(harness.mem.read_plain::<u16>(TX_USED_ADDR + 2).unwrap(), 1);
        assert!(
            transport.save().await.unwrap().queues[1]
                .common
                .pending_interrupt
        );
        assert!(interrupts.get_next_interrupt().is_none());
        assert_eq!(read_pba(&mut transport), 0);
        // Exercise the serialized state, not just an in-memory field copy.
        let resaved = SavedStateBlob::new(transport.save().await.unwrap());
        transport.reset().await;
        transport.restore(resaved.parse().unwrap()).await.unwrap();
        assert!(interrupts.get_next_interrupt().is_none());
        assert_eq!(read_pba(&mut transport), 0);
        transport.start();
        if masked {
            assert!(interrupts.get_next_interrupt().is_none());
            assert_eq!(read_pba(&mut transport), 1 << VECTOR);
            transport
                .mmio_write(entry + 12, &0u32.to_le_bytes())
                .unwrap();
        }
        assert_eq!(
            interrupts.get_next_interrupt(),
            Some((MSI_ADDRESS, MSI_DATA))
        );
        assert!(interrupts.get_next_interrupt().is_none());
        assert_eq!(read_pba(&mut transport), 0);
        // Neither another mask transition nor pause/resume may replay it.
        transport
            .mmio_write(entry + 12, &1u32.to_le_bytes())
            .unwrap();
        transport
            .mmio_write(entry + 12, &0u32.to_le_bytes())
            .unwrap();
        transport.stop().await;
        transport.start();
        assert!(interrupts.get_next_interrupt().is_none());
        transport.stop().await;
        transport.reset().await;
    }
}

#[async_test]
async fn transport_restore_rejects_missing_cursors_and_bad_tx_synchronously(driver: DefaultDriver) {
    use vmcore::line_interrupt::LineInterrupt;
    use vmcore::save_restore::AsyncSaveRestore;
    let mut harness = TestHarness::new(&driver);
    let mut transport = virtio::transport::VirtioMmioDevice::new(
        Box::new(harness.device),
        harness.control,
        &driver,
        harness.mem.clone(),
        LineInterrupt::detached(),
        None,
        0,
        0x1000,
    )
    .unwrap();
    let mut inactive = transport.save().await.unwrap();
    let err = restore_transport(
        &mut transport,
        VirtioDeviceFeatures::new(),
        &[Some(QueueState::default()), None],
    )
    .await
    .unwrap_err();
    assert!(format!("{:#}", anyhow::Error::new(err)).contains("no saved progress"));
    assert!(transport.save().await.is_err());
    // Inactive, configured queues may legitimately have no saved progress.
    inactive.common.device_status = 0;
    inactive.queues[1].common.enable = true;
    inactive.queues[1].common.queue_state = None;
    transport.restore(inactive).await.unwrap();

    // The cursor claims one outstanding TX, but no descriptor is available.
    let err = restore_transport(
        &mut transport,
        VirtioDeviceFeatures::new(),
        &[
            Some(QueueState::default()),
            Some(QueueState {
                avail_index: 1,
                used_index: 0,
            }),
        ],
    )
    .await
    .unwrap_err();
    assert!(format!("{:#}", anyhow::Error::new(err)).contains("no longer available"));
    assert!(harness.queue_handle_rx.try_recv().is_err());
}

#[async_test]
async fn failed_tx_restore_blocks_save_and_activation(driver: DefaultDriver) {
    use chipset_device::io::{IoError, IoResult};
    use chipset_device::mmio::MmioIntercept;
    use virtio::spec::mmio::VirtioMmioRegister as Register;
    use vmcore::device_state::ChangeDeviceState;
    use vmcore::line_interrupt::LineInterrupt;
    use vmcore::save_restore::{AsyncSaveRestore, SavedStateBlob};

    let mut harness = TestHarness::new(&driver);
    let mut transport = virtio::transport::VirtioMmioDevice::new(
        Box::new(harness.device),
        harness.control,
        &driver,
        harness.mem.clone(),
        LineInterrupt::detached(),
        None,
        0,
        0x1000,
    )
    .unwrap();
    restore_transport(
        &mut transport,
        VirtioDeviceFeatures::new(),
        &[Some(QueueState::default()); 2],
    )
    .await
    .unwrap();
    let good = SavedStateBlob::new(transport.save().await.unwrap());
    let error = restore_transport(
        &mut transport,
        VirtioDeviceFeatures::new(),
        &[
            Some(QueueState::default()),
            Some(QueueState {
                avail_index: 1,
                used_index: 0,
            }),
        ],
    )
    .await
    .unwrap_err();
    assert!(format!("{:#}", anyhow::Error::new(error)).contains("no longer available"));
    assert!(transport.save().await.is_err());
    transport.start();
    let config = u64::from(Register::CONFIG.0);
    for result in [
        transport.mmio_read(config, &mut [0; 4]),
        transport.mmio_write(config, &[0; 4]),
        transport.mmio_write(u64::from(Register::STATUS.0), &0u32.to_le_bytes()),
    ] {
        assert!(
            matches!(result, IoResult::Err(IoError::NoResponse)),
            "{result:?}"
        );
    }
    transport.stop().await;
    assert!(harness.queue_handle_rx.try_recv().is_err());
    assert!(transport.save().await.is_err());

    transport.restore(good.parse().unwrap()).await.unwrap();
    transport.save().await.unwrap();
    transport.start();
    mesh::CancelContext::new()
        .with_timeout(Duration::from_secs(5))
        .until_cancelled(harness.queue_handle_rx.next())
        .await
        .unwrap()
        .unwrap();
    let mut mac_prefix = [0; 4];
    let IoResult::Defer(read) = transport.mmio_read(config, &mut mac_prefix) else {
        panic!("successful restore must re-enable device config access");
    };
    read.read_future(&mut mac_prefix).await.unwrap();
    assert_eq!(mac_prefix, [0x00, 0x15, 0x5d, 0xaa]);
    assert!(transport.save().await.is_err());
    transport.stop().await;
    transport.reset().await;
    transport.save().await.unwrap();
}

#[async_test]
async fn in_place_reset_does_not_publish_pre_snapshot_tx(driver: DefaultDriver) {
    use chipset_device::mmio::MmioIntercept;
    use vmcore::device_state::ChangeDeviceState;
    use vmcore::line_interrupt::LineInterrupt;
    use vmcore::save_restore::AsyncSaveRestore;
    let mut harness = TestHarness::new(&driver);
    let mut transport = virtio::transport::VirtioMmioDevice::new(
        Box::new(harness.device),
        harness.control,
        &driver,
        harness.mem.clone(),
        LineInterrupt::detached(),
        None,
        0,
        0x1000,
    )
    .unwrap();
    restore_transport(
        &mut transport,
        VirtioDeviceFeatures::new(),
        &[Some(QueueState::default()); 2],
    )
    .await
    .unwrap();
    transport.start();
    let mut backend = mesh::CancelContext::new()
        .with_timeout(Duration::from_secs(5))
        .until_cancelled(harness.queue_handle_rx.next())
        .await
        .unwrap()
        .unwrap();
    backend.tx_avail_behavior.lock().sync = false;
    harness.mem.write_at(DATA_BASE, &[0; 12]).unwrap();
    post_tx_packet(&harness.mem, 0, DATA_BASE, 12, &[(DATA_BASE + 0x100, 64)]);
    make_available(&harness.mem, TX_AVAIL_ADDR, QUEUE_SIZE, 0, &mut 0);
    transport.mmio_write(0x50, &1u32.to_le_bytes()).unwrap();
    backend.wait_for_tx_avail().await;
    transport.stop().await;
    let saved = transport.save().await.unwrap();
    assert_eq!(
        saved.queues[1].common.queue_state,
        Some(QueueState {
            avail_index: 1,
            used_index: 0
        })
    );
    transport.reset().await;
    assert_eq!(harness.mem.read_plain::<u16>(TX_USED_ADDR + 2).unwrap(), 0);
    transport.restore(saved).await.unwrap();
    assert_eq!(harness.mem.read_plain::<u16>(TX_USED_ADDR + 2).unwrap(), 1);
    assert!(
        transport.save().await.unwrap().queues[1]
            .common
            .pending_interrupt
    );
    transport.reset().await;
}

#[async_test]
async fn strong_stop_rewinds_rx_and_completes_tx_in_either_order(driver: DefaultDriver) {
    for order in [[0, 1], [1, 0]] {
        let mut harness = TestHarness::new(&driver);
        let mut backend = harness.enable_and_get_handle().await;
        backend.tx_avail_behavior.lock().sync = false;
        harness.post_rx_buffer_and_signal(4, 256);
        backend.wait_for_rx_pending().await;
        harness.post_tx_and_signal(0, 64);
        backend.wait_for_tx_avail().await;
        harness.device.pause().await.unwrap();
        {
            let mut behavior = backend.tx_avail_behavior.lock();
            behavior.consume_all = false;
            behavior.consume_count = Some(0);
        }
        harness.post_tx_and_signal(2, 64);
        harness.device.resume().await;
        backend.wait_for_tx_avail().await;
        // Keep the sibling parked while stopping the pair.
        harness.device.pause().await.unwrap();
        let mut states = [None; 2];
        for idx in order {
            states[idx as usize] = harness.device.stop_queue(idx).await;
            assert_eq!(harness.device.stop_queue(idx).await, None);
        }
        assert_eq!(
            states[0],
            Some(QueueState {
                avail_index: 0,
                used_index: 0
            })
        );
        assert_eq!(
            states[1],
            Some(QueueState {
                avail_index: 2,
                used_index: 2
            })
        );
        assert_eq!(harness.wait_for_used().await, (0, 0));
        assert_eq!(harness.wait_for_used().await, (2, 0));
        let mut backend = harness.restore_queues(&states).await;
        backend.wait_for_rx_pending().await;
        backend.inject_rx_packet(b"restarted");
        assert_eq!(harness.wait_for_rx_used().await.0, 4);
        harness.device.reset().await;
    }
}

#[async_test]
async fn ring_restart_reports_endpoint_failure_and_allows_retry(driver: DefaultDriver) {
    let mut harness = TestHarness::new(&driver);
    let features = VirtioDeviceFeatures::new();
    harness
        .device
        .start_queue(1, harness.resources(1), &features, None)
        .await
        .unwrap();
    let _initial_queue = harness.wait_for_recreated_queue().await;
    let state = harness.device.stop_queue(1).await.unwrap();

    harness.fail_queue_creation.signal();
    let err = harness
        .device
        .start_queue(1, harness.resources(1), &features, Some(state))
        .await
        .unwrap_err();
    assert!(format!("{err:#}").contains("queue creation failed"));
    assert_eq!(harness.device.stop_queue(1).await, None);

    harness
        .device
        .start_queue(1, harness.resources(1), &features, Some(state))
        .await
        .unwrap();
    let mut backend = harness.wait_for_recreated_queue().await;
    harness.post_tx_and_signal(0, 64);
    backend.wait_for_tx_avail().await;
    assert_eq!(harness.wait_for_used().await, (0, 0));
    harness.device.reset().await;
}

#[async_test]
async fn disabling_unstarted_rx_keeps_tx_backend(driver: DefaultDriver) {
    let mut harness = TestHarness::new(&driver);
    harness
        .device
        .start_queue(1, harness.resources(1), &VirtioDeviceFeatures::new(), None)
        .await
        .unwrap();
    let mut backend = harness.wait_for_recreated_queue().await;
    {
        let mut behavior = backend.tx_avail_behavior.lock();
        behavior.consume_all = false;
        behavior.consume_count = Some(0);
    }
    harness.post_tx_and_signal(4, 64);
    backend.wait_for_tx_avail().await;
    harness.device.set_queue_enabled(0, false).await.unwrap();
    assert_eq!(harness.try_read_tx_used(), None);

    backend.tx_avail_behavior.lock().consume_all = true;
    backend.complete_tx(vec![]);
    assert_eq!(harness.wait_for_used().await, (4, 0));
    assert!(harness.queue_handle_rx.try_recv().is_err());
    // A subsequently rejected RX start must also leave TX running.
    let bad_rx = QueueState {
        avail_index: 1,
        used_index: 0,
    };
    assert!(
        harness
            .device
            .start_queue(
                0,
                harness.resources(0),
                &VirtioDeviceFeatures::new(),
                Some(bad_rx)
            )
            .await
            .is_err()
    );
    harness.post_tx_and_signal(0, 64);
    assert_eq!(harness.wait_for_used().await, (0, 0));
    harness.device.reset().await;
}

#[async_test]
async fn rx_shutdown_requests_reset_when_tx_backend_recreation_fails(driver: DefaultDriver) {
    for stop_rx in [false, true] {
        let mut harness = TestHarness::new(&driver);
        let control = RemoteDeviceControl::new(harness.control.clone());
        let _backend = harness.enable_and_get_handle().await;
        harness.fail_queue_creation.signal();
        if stop_rx {
            assert!(harness.device.stop_queue(0).await.is_some());
        } else {
            harness.device.set_queue_enabled(0, false).await.unwrap();
        }
        let request = mesh::CancelContext::new()
            .with_timeout(Duration::from_secs(2))
            .until_cancelled(poll_fn(|cx| control.poll_request(cx)))
            .await
            .expect("backend recreation failed without requesting reset");
        assert!(matches!(request, DeviceControlRequest::NeedsReset));
        harness.device.reset().await;
    }
}

#[async_test]
async fn rx_shutdown_retries_only_unaccepted_tx(driver: DefaultDriver) {
    for stop_rx in [false, true] {
        let mut harness = TestHarness::new(&driver);
        let mut backend = harness.enable_and_get_handle().await;
        backend.tx_avail_behavior.lock().sync = false;
        harness.post_tx_and_signal(4, 64);
        backend.wait_for_tx_avail().await;
        harness.device.pause().await.unwrap();
        {
            let mut behavior = backend.tx_avail_behavior.lock();
            behavior.consume_all = false;
            behavior.consume_count = Some(0);
        }
        harness.post_tx_and_signal(0, 64);
        harness.device.resume().await;
        backend.wait_for_tx_avail().await;
        assert_eq!(harness.try_read_tx_used(), None);

        if stop_rx {
            assert_eq!(
                harness.device.stop_queue(0).await,
                Some(QueueState::default())
            );
        } else {
            harness.device.set_queue_enabled(0, false).await.unwrap();
        }
        let backend = harness.wait_for_recreated_queue().await;
        assert_eq!(harness.wait_for_used().await, (4, 0));
        assert_eq!(harness.wait_for_used().await, (0, 0));
        let retried: Vec<_> = backend
            .take_tx_avail_log()
            .into_iter()
            .flatten()
            .filter_map(|s| s.tx_id)
            .collect();
        assert_eq!(retried, [0], "only the unaccepted packet should be sent");
        harness.device.reset().await;
    }
}

#[async_test]
async fn disabled_tx_without_rx_consumes_without_sending(driver: DefaultDriver) {
    let mut harness = TestHarness::new(&driver);
    harness.device.set_queue_enabled(1, false).await.unwrap();
    harness
        .device
        .start_queue(1, harness.resources(1), &VirtioDeviceFeatures::new(), None)
        .await
        .unwrap();
    let mut backend = mesh::CancelContext::new()
        .with_timeout(Duration::from_secs(5))
        .until_cancelled(harness.queue_handle_rx.next())
        .await
        .unwrap()
        .unwrap();
    harness.post_tx_and_signal(0, 64);
    assert_eq!(harness.wait_for_used().await, (0, 0));
    assert!(backend.take_tx_avail_log().is_empty());
    harness.device.set_queue_enabled(1, true).await.unwrap();
    harness.post_tx_and_signal(2, 64);
    backend.wait_for_tx_avail().await;
    assert_eq!(harness.wait_for_used().await.0, 2);
    harness.device.reset().await;
}

#[async_test]
async fn disabled_rx_retains_available_buffers_until_enabled(driver: DefaultDriver) {
    let mut harness = TestHarness::new(&driver);
    let mut backend = harness.enable_and_get_handle().await;
    harness.post_rx_buffer_and_signal(4, 256);
    backend.wait_for_rx_pending().await;
    harness.device.set_queue_enabled(0, false).await.unwrap();
    let mut backend = mesh::CancelContext::new()
        .with_timeout(Duration::from_secs(5))
        .until_cancelled(harness.queue_handle_rx.next())
        .await
        .unwrap()
        .unwrap();
    harness.post_tx_and_signal(0, 64);
    harness.wait_for_used().await;
    assert!(backend.rx_pending.lock().is_empty());
    assert_eq!(harness.mem.read_plain::<u16>(RX_USED_ADDR + 2).unwrap(), 0);
    harness.device.set_queue_enabled(0, true).await.unwrap();
    backend.wait_for_rx_pending().await;
    backend.inject_rx_packet(b"enabled again");
    assert_eq!(harness.wait_for_rx_used().await.0, 4);
    harness.device.reset().await;
}

impl TestHarness {
    /// Enable the device and retrieve the MockQueueHandle.
    async fn enable_and_get_handle(&mut self) -> MockQueueHandle {
        self.enable_and_get_handle_with_features(VirtioDeviceFeatures::new())
            .await
    }

    /// Enable the device with specific negotiated features.
    async fn enable_and_get_handle_with_features(
        &mut self,
        features: VirtioDeviceFeatures,
    ) -> MockQueueHandle {
        let rx_interrupt = Interrupt::from_event(self.rx_interrupt_event.clone());
        let tx_interrupt = Interrupt::from_event(self.tx_interrupt_event.clone());

        // Queue 0: RX
        self.device
            .start_queue(
                0,
                QueueResources {
                    params: QueueParams {
                        size: QUEUE_SIZE,
                        enable: true,
                        desc_addr: RX_DESC_ADDR,
                        avail_addr: RX_AVAIL_ADDR,
                        used_addr: RX_USED_ADDR,
                    },
                    notify: rx_interrupt,
                    event: self.rx_event.clone(),
                    guest_memory: self.mem.clone(),
                },
                &features,
                None,
            )
            .await
            .unwrap();

        // Queue 1: TX
        self.device
            .start_queue(
                1,
                QueueResources {
                    params: QueueParams {
                        size: QUEUE_SIZE,
                        enable: true,
                        desc_addr: TX_DESC_ADDR,
                        avail_addr: TX_AVAIL_ADDR,
                        used_addr: TX_USED_ADDR,
                    },
                    notify: tx_interrupt,
                    event: self.tx_event.clone(),
                    guest_memory: self.mem.clone(),
                },
                &features,
                None,
            )
            .await
            .unwrap();

        // Wait for the mock endpoint to provide a queue handle
        mesh::CancelContext::new()
            .with_timeout(Duration::from_secs(5))
            .until_cancelled(self.queue_handle_rx.next())
            .await
            .expect("timed out waiting for mock queue handle")
            .expect("channel closed")
    }

    async fn wait_for_queue_config(&mut self) -> RxOffloadSupport {
        mesh::CancelContext::new()
            .with_timeout(Duration::from_secs(5))
            .until_cancelled(self.queue_config_rx.next())
            .await
            .expect("timed out waiting for queue config")
            .expect("channel closed")
    }

    fn request_endpoint_restart(&self) {
        self.endpoint_action_tx
            .send(EndpointAction::RestartRequired);
    }

    async fn wait_for_recreated_queue(&mut self) -> MockQueueHandle {
        mesh::CancelContext::new()
            .with_timeout(Duration::from_secs(5))
            .until_cancelled(self.queue_handle_rx.next())
            .await
            .expect("timed out waiting for recreated mock queue handle")
            .expect("channel closed")
    }

    /// Allocate a data region in guest memory and return its GPA.
    fn alloc_data(&mut self, size: u32) -> u64 {
        let gpa = self.next_data_offset;
        self.next_data_offset += size as u64;
        assert!(
            self.next_data_offset <= TOTAL_MEM_SIZE as u64,
            "ran out of test memory"
        );
        gpa
    }

    /// Post a TX packet with a header + one data segment, make it available, and signal.
    fn post_tx_and_signal(&mut self, desc_index: u16, data_len: u32) {
        let header_gpa = self.alloc_data(NET_HEADER_SIZE);
        let data_gpa = self.alloc_data(data_len);

        // Write a zero virtio-net header
        let header_bytes = vec![0u8; NET_HEADER_SIZE as usize];
        self.mem.write_at(header_gpa, &header_bytes).unwrap();

        // Write some data
        let data_bytes = vec![0xABu8; data_len as usize];
        self.mem.write_at(data_gpa, &data_bytes).unwrap();

        post_tx_packet(
            &self.mem,
            desc_index,
            header_gpa,
            NET_HEADER_SIZE,
            &[(data_gpa, data_len)],
        );

        make_available(
            &self.mem,
            TX_AVAIL_ADDR,
            QUEUE_SIZE,
            desc_index,
            &mut self.tx_avail_idx,
        );
        self.tx_event.signal();
    }

    /// Wait for the next TX used ring entry with a timeout.
    async fn wait_for_used(&mut self) -> (u16, u32) {
        wait_for_used(
            &self.driver,
            &self.tx_interrupt_event,
            &self.mem,
            TX_USED_ADDR,
            QUEUE_SIZE,
            &mut self.tx_used_idx,
        )
        .await
    }

    // --- RX helpers ---

    /// Post a single writeable RX buffer descriptor, make it available, and
    /// signal the RX queue so the device picks it up.
    fn post_rx_buffer_and_signal(&mut self, desc_index: u16, buffer_size: u32) -> u64 {
        let gpa = self.alloc_data(buffer_size);
        // Zero the buffer so we can detect writes
        let zeroes = vec![0u8; buffer_size as usize];
        self.mem.write_at(gpa, &zeroes).unwrap();

        // Write a single writeable descriptor (WRITE flag set)
        let flags = DescriptorFlags::new().with_write(true);
        write_descriptor(
            &self.mem,
            RX_DESC_ADDR,
            desc_index,
            gpa,
            buffer_size,
            flags,
            0,
        );
        make_available(
            &self.mem,
            RX_AVAIL_ADDR,
            QUEUE_SIZE,
            desc_index,
            &mut self.rx_avail_idx,
        );
        self.rx_event.signal();
        gpa
    }

    /// Wait for the next RX used ring entry with a timeout.
    async fn wait_for_rx_used(&mut self) -> (u16, u32) {
        wait_for_used(
            &self.driver,
            &self.rx_interrupt_event,
            &self.mem,
            RX_USED_ADDR,
            QUEUE_SIZE,
            &mut self.rx_used_idx,
        )
        .await
    }

    /// Non-blocking read of the next RX used ring entry, if any.
    fn try_read_rx_used(&mut self) -> Option<(u16, u32)> {
        read_used(&self.mem, RX_USED_ADDR, QUEUE_SIZE, &mut self.rx_used_idx)
    }

    /// Non-blocking read of the next TX used ring entry, if any.
    fn try_read_tx_used(&mut self) -> Option<(u16, u32)> {
        read_used(&self.mem, TX_USED_ADDR, QUEUE_SIZE, &mut self.tx_used_idx)
    }

    /// Sleep for a bounded duration to let the worker make progress. Used by
    /// tests that assert a completion has *not* been published yet.
    async fn settle(&self) {
        let _ = mesh::CancelContext::new()
            .with_timeout(Duration::from_millis(250))
            .until_cancelled(pending::<()>())
            .await;
    }

    /// Disable the device (stops all queues).
    async fn disable(&mut self) {
        self.device.stop_device().await;
        self.device.stop_queue(1).await;
        self.device.stop_queue(0).await;
        self.device.reset().await;
    }

    /// Reset memory layout tracking for a fresh enable cycle.
    fn reset_rings(&mut self) {
        init_avail_ring(&self.mem, RX_AVAIL_ADDR);
        init_used_ring(&self.mem, RX_USED_ADDR);
        init_avail_ring(&self.mem, TX_AVAIL_ADDR);
        init_used_ring(&self.mem, TX_USED_ADDR);
        self.rx_avail_idx = 0;
        self.rx_used_idx = 0;
        self.tx_avail_idx = 0;
        self.tx_used_idx = 0;
        self.next_data_offset = DATA_BASE;
    }
}

// --- Tests ---

use futures::StreamExt;

#[async_test]
async fn nonlockable_software_tx_rx(driver: DefaultDriver) {
    for sync in [true, false] {
        let mut harness = TestHarness::with_memory(
            &driver,
            GuestMemory::new(
                "nonlockable net test",
                NonLockable(AlignedHeapMemory::new(TOTAL_MEM_SIZE)),
            ),
        );
        assert!(harness.mem.full_mapping().is_none());
        assert!(harness.device.supports_save_restore());
        let mut handle = harness.enable_and_get_handle().await;
        handle.tx_avail_behavior.lock().sync = sync;

        harness.post_tx_and_signal(0, 100);
        handle.wait_for_tx_avail().await;
        let log = handle.take_tx_avail_log();
        assert_eq!(log.len(), 1);
        assert_eq!(log[0].len(), 1);
        assert_eq!(log[0][0].gpa, DATA_BASE + NET_HEADER_SIZE as u64);
        assert_eq!(log[0][0].data, [0xAB; 100]);
        assert_eq!(log[0][0].tx_id, Some(0));
        if !sync {
            assert_eq!(harness.try_read_tx_used(), None);
            handle.complete_tx(vec![TxId(0)]);
        }
        assert_eq!(harness.wait_for_used().await, (0, 0));

        let gpa = harness.post_rx_buffer_and_signal(0, 1500);
        handle.wait_for_rx_pending().await;
        let payload = b"nonlocked software RX";
        handle.inject_rx_packet(payload);
        assert_eq!(
            harness.wait_for_rx_used().await,
            (0, NET_HEADER_SIZE + payload.len() as u32)
        );
        let mut readback = [0; 21];
        harness
            .mem
            .read_at(gpa + NET_HEADER_SIZE as u64, &mut readback)
            .unwrap();
        assert_eq!(&readback, payload);
        harness.disable().await;
    }
}

#[async_test]
async fn short_rx_buffers_drop_packets_without_panicking(driver: DefaultDriver) {
    for nonlockable in [false, true] {
        for capacity in [ETHERNET_HEADER_LEN, ETHERNET_HEADER_LEN + 1] {
            let mem = if nonlockable {
                GuestMemory::new(
                    "nonlockable net test",
                    NonLockable(AlignedHeapMemory::new(TOTAL_MEM_SIZE)),
                )
            } else {
                GuestMemory::allocate(TOTAL_MEM_SIZE)
            };
            let mut harness = TestHarness::with_memory(&driver, mem);
            let mut handle = harness.enable_and_get_handle().await;
            harness.post_rx_buffer_and_signal(0, NET_HEADER_SIZE + capacity);
            handle.wait_for_rx_pending().await;
            handle.inject_rx_packet(b"larger than the posted RX buffer");
            assert_eq!(harness.wait_for_rx_used().await, (0, 0));
            harness.post_rx_buffer_and_signal(1, NET_HEADER_SIZE + 64);
            handle.wait_for_rx_pending().await;
            handle.inject_rx_packet(b"next packet");
            assert_eq!(harness.wait_for_rx_used().await, (1, NET_HEADER_SIZE + 11));
            harness.disable().await;
        }
    }
}

/// Post 1 TX packet. tx_avail returns (sync: true, all segments consumed).
/// Verify segments logged and used ring updated.
#[async_test]
async fn sync_single_packet(driver: DefaultDriver) {
    let mut harness = TestHarness::new(&driver);
    let handle = harness.enable_and_get_handle().await;

    // Default behavior: sync=true, consume_all=true
    let desc_index: u16 = 0;
    let data_len: u32 = 100;
    harness.post_tx_and_signal(desc_index, data_len);

    // Wait for the packet to appear in the used ring
    let (used_id, used_len) = harness.wait_for_used().await;
    assert_eq!(used_id, desc_index);
    assert_eq!(used_len, 0); // complete(0) writes 0 bytes

    // Verify tx_avail_log
    let log = handle.take_tx_avail_log();
    assert_eq!(log.len(), 1, "expected exactly 1 tx_avail call");
    let segments = &log[0];
    // Should have 1 segment: Head with the data (header bytes stripped)
    assert_eq!(segments.len(), 1, "expected 1 segment (data after header)");
    assert!(segments[0].is_head, "first segment should be Head");
    assert_eq!(segments[0].tx_id, Some(desc_index as u32));
    assert_eq!(segments[0].len, data_len);
}

/// Post 1 TX packet. tx_avail returns (sync: false, all segments consumed).
/// Then inject completion via handle.complete_tx(). Verify used ring updated.
#[async_test]
async fn async_completion_single_packet(driver: DefaultDriver) {
    let mut harness = TestHarness::new(&driver);
    let mut handle = harness.enable_and_get_handle().await;

    // Configure async behavior
    {
        let mut behavior = handle.tx_avail_behavior.lock();
        behavior.sync = false;
    }

    let desc_index: u16 = 0;
    let data_len: u32 = 64;
    harness.post_tx_and_signal(desc_index, data_len);

    // Wait for the device to process the TX and call tx_avail
    handle.wait_for_tx_avail().await;

    // Verify tx_avail was called
    let log = handle.take_tx_avail_log();
    assert_eq!(log.len(), 1, "expected exactly 1 tx_avail call");
    let segments = &log[0];
    assert_eq!(segments.len(), 1);
    assert!(segments[0].is_head);
    assert_eq!(segments[0].tx_id, Some(desc_index as u32));

    // Used ring should be empty since it's async
    assert!(
        read_used(
            &harness.mem,
            TX_USED_ADDR,
            QUEUE_SIZE,
            &mut harness.tx_used_idx
        )
        .is_none(),
        "used ring should be empty before async completion"
    );

    // Inject the completion
    handle.complete_tx(vec![TxId(desc_index as u32)]);

    // Now wait for it to appear in used ring
    let (used_id, used_len) = harness.wait_for_used().await;
    assert_eq!(used_id, desc_index);
    assert_eq!(used_len, 0);
}

/// Submit a descriptor index that is already in-flight (async completion
/// pending). The guest reuse violates the spec, but stalling the queue would
/// hang drivers that wait for every submitted buffer, so the reused head is
/// deferred until the original is published and then transmitted normally.
#[async_test]
async fn duplicate_tx_descriptor_is_deferred(driver: DefaultDriver) {
    let mut harness = TestHarness::new(&driver);
    let mut handle = harness.enable_and_get_handle().await;

    // Use async completion so the first packet stays in-flight.
    {
        let mut behavior = handle.tx_avail_behavior.lock();
        behavior.sync = false;
    }

    let desc_index: u16 = 0;
    let data_len: u32 = 64;
    harness.post_tx_and_signal(desc_index, data_len);

    // Wait for the backend to receive the first packet.
    handle.wait_for_tx_avail().await;
    assert_eq!(handle.take_tx_avail_log().len(), 1);

    // Post the same descriptor index again while the first is outstanding.
    harness.post_tx_and_signal(desc_index, data_len);
    harness.settle().await;
    assert!(
        handle.take_tx_avail_log().is_empty(),
        "reused descriptor must wait for the original to be published"
    );
    assert_eq!(harness.try_read_tx_used(), None);

    // Completing the original publishes it, after which the reused descriptor
    // is transmitted without another guest kick.
    handle.complete_tx(vec![TxId(desc_index as u32)]);
    assert_eq!(harness.wait_for_used().await, (desc_index, 0));
    handle.wait_for_tx_avail().await;
    assert_eq!(handle.take_tx_avail_log().len(), 1);
    handle.complete_tx(vec![TxId(desc_index as u32)]);
    assert_eq!(harness.wait_for_used().await, (desc_index, 0));
}

#[async_test]
async fn duplicate_tx_descriptor_in_sync_batch_is_deferred(driver: DefaultDriver) {
    let mut harness = TestHarness::new(&driver);
    // Prepost all entries so reuse is encountered while forming a batch,
    // before even a synchronous backend can complete the first packet.
    for id in [0, 0, 2] {
        harness.post_tx_and_signal(id, 64);
    }
    let handle = harness.enable_and_get_handle().await;

    for id in [0, 0, 2] {
        assert_eq!(harness.wait_for_used().await, (id, 0));
    }
    assert_eq!(harness.try_read_tx_used(), None);
    let batches: Vec<Vec<_>> = handle
        .take_tx_avail_log()
        .iter()
        .map(|segments| segments.iter().filter_map(|s| s.tx_id).collect())
        .collect();
    assert_eq!(batches, [vec![0], vec![0, 2]]);
}

/// An unordered network backend is rejected at device creation with a clear
/// error, rather than the device coming up and wedging when the guest activates
/// it.
#[async_test]
async fn unordered_backend_rejected(driver: DefaultDriver) {
    let driver_source = VmTaskDriverSource::new(SingleDriverBackend::new(driver));
    let mac = MacAddress::new([0x00, 0x15, 0x5d, 0xaa, 0xbb, 0xcc]);
    let (queue_tx, _queue_handle_rx) = mesh::channel();
    let (queue_config_tx, _queue_config_rx) = mesh::channel();
    let (_endpoint_action_tx, endpoint_action_rx) = mesh::channel();
    let endpoint = MockEndpoint {
        queue_tx,
        queue_config_tx,
        endpoint_action_rx,
        fail_queue_creation: Event::new(),
        is_ordered: false,
    };

    let err = Device::builder(Default::default())
        .build(&driver_source, Box::new(endpoint), mac)
        .err()
        .expect("build must fail on an unordered backend");
    assert!(
        err.to_string().contains("ordered backend"),
        "unexpected error: {err}"
    );
}

/// A backend that completes RX buffers out of order must still result in the
/// used ring being published strictly in avail (consumption) order.
#[async_test]
async fn rx_out_of_order_completion_published_in_order(driver: DefaultDriver) {
    let mut harness = TestHarness::new(&driver);
    let mut handle = harness.enable_and_get_handle().await;

    let buffer_size: u32 = 512;
    let mut gpas = Vec::new();
    for i in 0u16..3 {
        gpas.push(harness.post_rx_buffer_and_signal(i, buffer_size));
    }
    for _ in 0..3 {
        handle.wait_for_rx_pending().await;
    }

    let payloads: [&[u8]; 3] = [b"packet-zero", b"packet-one!!", b"pkt-two"];

    // Complete the last buffer first. Because descriptor 0 (and 1) are still
    // outstanding, nothing may be published yet.
    handle.inject_rx_packet_for(RxId(2), payloads[2]);
    harness.settle().await;
    assert_eq!(
        harness.try_read_rx_used(),
        None,
        "descriptor 2 must not be published ahead of earlier outstanding buffers"
    );

    // Complete descriptor 0: it publishes, but descriptor 1 is still
    // outstanding so descriptor 2 must not follow yet.
    handle.inject_rx_packet_for(RxId(0), payloads[0]);
    let (id0, len0) = harness.wait_for_rx_used().await;
    assert_eq!(id0, 0);
    assert_eq!(len0, NET_HEADER_SIZE + payloads[0].len() as u32);
    assert_eq!(
        harness.try_read_rx_used(),
        None,
        "descriptor 2 must not be published while descriptor 1 is outstanding"
    );

    // Complete descriptor 1: now 1 and the already-filled 2 both flush in order.
    handle.inject_rx_packet_for(RxId(1), payloads[1]);
    let (id1, len1) = harness.wait_for_rx_used().await;
    assert_eq!(id1, 1);
    assert_eq!(len1, NET_HEADER_SIZE + payloads[1].len() as u32);
    let (id2, len2) = harness.wait_for_rx_used().await;
    assert_eq!(id2, 2);
    assert_eq!(len2, NET_HEADER_SIZE + payloads[2].len() as u32);

    // Verify data integrity for each buffer.
    for (i, payload) in payloads.iter().enumerate() {
        let mut readback = vec![0u8; payload.len()];
        harness
            .mem
            .read_at(gpas[i] + NET_HEADER_SIZE as u64, &mut readback)
            .unwrap();
        assert_eq!(&readback, payload, "buffer {i} data mismatch");
    }
}

/// RX buffers without room for an Ethernet header are dropped, but their
/// completions are published in their avail-order positions — never ahead of
/// an earlier still-outstanding buffer.
#[async_test]
async fn rx_malformed_completed_in_order(driver: DefaultDriver) {
    let mut harness = TestHarness::new(&driver);
    let mut handle = harness.enable_and_get_handle().await;

    // Descriptor 0: normal. Descriptors 1 through 3 have zero, one, and one
    // less than the Ethernet header length, respectively, and will be dropped.
    // Descriptor 4 has exactly the minimum valid capacity.
    harness.post_rx_buffer_and_signal(0, 512);
    harness.post_rx_buffer_and_signal(1, NET_HEADER_SIZE);
    harness.post_rx_buffer_and_signal(2, NET_HEADER_SIZE + 1);
    harness.post_rx_buffer_and_signal(3, NET_HEADER_SIZE + ETHERNET_HEADER_LEN - 1);
    harness.post_rx_buffer_and_signal(4, NET_HEADER_SIZE + ETHERNET_HEADER_LEN);

    // Descriptors 0 and 4 are posted to the backend (descriptors 1 through 3
    // are dropped).
    handle.wait_for_rx_pending().await;
    handle.wait_for_rx_pending().await;
    harness.settle().await;

    // The malformed descriptors have been completed internally but are held
    // behind the still-outstanding descriptor 0, so nothing is published yet.
    assert_eq!(
        harness.try_read_rx_used(),
        None,
        "malformed descriptor must not be published ahead of descriptor 0"
    );

    // Complete descriptor 4 out of order — still nothing publishes.
    let minimum_frame = [0u8; ETHERNET_HEADER_LEN as usize];
    handle.inject_rx_packet_for(RxId(4), &minimum_frame);
    harness.settle().await;
    assert_eq!(
        harness.try_read_rx_used(),
        None,
        "descriptor 4 must not be published ahead of descriptors 0/1/2/3"
    );

    // Complete descriptor 0: now 0, the dropped 1 through 3 (len 0), and 4
    // flush in order.
    handle.inject_rx_packet_for(RxId(0), b"packet-zero");

    let (id0, len0) = harness.wait_for_rx_used().await;
    assert_eq!(id0, 0);
    assert_eq!(len0, NET_HEADER_SIZE + b"packet-zero".len() as u32);

    let (id1, len1) = harness.wait_for_rx_used().await;
    assert_eq!(
        id1, 1,
        "malformed descriptor completes in avail-order position"
    );
    assert_eq!(len1, 0, "malformed descriptor is dropped with len 0");

    let (id2, len2) = harness.wait_for_rx_used().await;
    assert_eq!(
        id2, 2,
        "malformed descriptor completes in avail-order position"
    );
    assert_eq!(len2, 0, "malformed descriptor is dropped with len 0");

    let (id3, len3) = harness.wait_for_rx_used().await;
    assert_eq!(
        id3, 3,
        "malformed descriptor completes in avail-order position"
    );
    assert_eq!(len3, 0, "malformed descriptor is dropped with len 0");

    let (id4, len4) = harness.wait_for_rx_used().await;
    assert_eq!(id4, 4);
    assert_eq!(len4, NET_HEADER_SIZE + ETHERNET_HEADER_LEN);
}

/// A malformed descriptor completed behind earlier work remains owned until
/// its used entry is published, so reusing its head is deferred (without
/// reaching a duplicate-completion assertion) and processed after publication.
#[async_test]
async fn duplicate_malformed_rx_descriptor_is_deferred(driver: DefaultDriver) {
    let mut harness = TestHarness::new(&driver);
    let mut handle = harness.enable_and_get_handle().await;

    harness.post_rx_buffer_and_signal(0, 1500);
    harness.post_rx_buffer_and_signal(1, NET_HEADER_SIZE + ETHERNET_HEADER_LEN - 1);
    handle.wait_for_rx_pending().await;
    harness.settle().await;

    assert_eq!(harness.try_read_rx_used(), None);

    harness.post_rx_buffer_and_signal(1, NET_HEADER_SIZE + ETHERNET_HEADER_LEN - 1);
    harness.settle().await;
    assert_eq!(
        harness.try_read_rx_used(),
        None,
        "reused malformed descriptor must not be published ahead of descriptor 0"
    );

    handle.inject_rx_packet_for(RxId(0), b"packet-zero");
    assert_eq!(
        harness.wait_for_rx_used().await,
        (0, NET_HEADER_SIZE + b"packet-zero".len() as u32)
    );
    assert_eq!(harness.wait_for_rx_used().await, (1, 0));
    assert_eq!(harness.wait_for_rx_used().await, (1, 0));
}

/// Backend completion does not release a descriptor head while its used entry
/// is still waiting behind earlier work, so reusing it is deferred until the
/// original is published and then posted to the backend normally.
#[async_test]
async fn duplicate_backend_completed_rx_descriptor_is_deferred(driver: DefaultDriver) {
    let mut harness = TestHarness::new(&driver);
    let mut handle = harness.enable_and_get_handle().await;

    harness.post_rx_buffer_and_signal(0, 1500);
    harness.post_rx_buffer_and_signal(1, 1500);
    handle.wait_for_rx_pending().await;
    handle.wait_for_rx_pending().await;

    handle.inject_rx_packet_for(RxId(1), b"packet-one");
    harness.settle().await;
    assert_eq!(harness.try_read_rx_used(), None);

    harness.post_rx_buffer_and_signal(1, 1500);
    harness.settle().await;
    assert_eq!(
        harness.try_read_rx_used(),
        None,
        "reused descriptor must not be published ahead of descriptor 0"
    );

    handle.inject_rx_packet_for(RxId(0), b"packet-zero");
    assert_eq!(
        harness.wait_for_rx_used().await,
        (0, NET_HEADER_SIZE + b"packet-zero".len() as u32)
    );
    assert_eq!(
        harness.wait_for_rx_used().await,
        (1, NET_HEADER_SIZE + b"packet-one".len() as u32)
    );

    // The reused buffer reaches the backend and receives normally.
    handle.wait_for_rx_pending().await;
    handle.inject_rx_packet_for(RxId(1), b"packet-two");
    assert_eq!(
        harness.wait_for_rx_used().await,
        (1, NET_HEADER_SIZE + b"packet-two".len() as u32)
    );
}

/// Publishing the used entry releases ownership and permits normal descriptor
/// head reuse.
#[async_test]
async fn rx_descriptor_can_be_reused_after_publication(driver: DefaultDriver) {
    let mut harness = TestHarness::new(&driver);
    let mut handle = harness.enable_and_get_handle().await;

    for payload in [b"first".as_slice(), b"second".as_slice()] {
        harness.post_rx_buffer_and_signal(0, 1500);
        handle.wait_for_rx_pending().await;
        handle.inject_rx_packet(payload);

        let (used_id, used_len) = harness.wait_for_rx_used().await;
        assert_eq!(used_id, 0);
        assert_eq!(used_len, NET_HEADER_SIZE + payload.len() as u32);
    }
}

/// Queue teardown discards buffered completions and outstanding ownership; a
/// recreated queue accepts the same head without publishing stale work.
#[async_test]
async fn rx_reset_discards_buffered_completion_ownership(driver: DefaultDriver) {
    let mut harness = TestHarness::new(&driver);
    let mut handle = harness.enable_and_get_handle().await;

    harness.post_rx_buffer_and_signal(0, 1500);
    harness.post_rx_buffer_and_signal(1, NET_HEADER_SIZE + ETHERNET_HEADER_LEN - 1);
    handle.wait_for_rx_pending().await;
    harness.settle().await;
    assert_eq!(harness.try_read_rx_used(), None);

    drop(handle);
    harness.disable().await;
    harness.reset_rings();
    handle = harness.enable_and_get_handle().await;
    assert_eq!(
        harness.try_read_rx_used(),
        None,
        "recreated queue must not publish the old buffered completion"
    );

    harness.post_rx_buffer_and_signal(1, 1500);
    handle.wait_for_rx_pending().await;
    handle.inject_rx_packet(b"after-reset");

    let (used_id, used_len) = harness.wait_for_rx_used().await;
    assert_eq!(used_id, 1);
    assert_eq!(used_len, NET_HEADER_SIZE + b"after-reset".len() as u32);
}

/// A backend packet larger than the posted receive buffer is dropped without
/// publishing a partially written packet to the guest.
#[async_test]
async fn rx_oversized_packet_is_dropped(driver: DefaultDriver) {
    let mut harness = TestHarness::new(&driver);
    let mut handle = harness.enable_and_get_handle().await;

    harness.post_rx_buffer_and_signal(0, NET_HEADER_SIZE + 64);
    handle.wait_for_rx_pending().await;
    handle.inject_rx_packet(&[0xaa; 128]);

    let (id, len) = harness.wait_for_rx_used().await;
    assert_eq!(id, 0);
    assert_eq!(len, 0, "oversized packet must not be published");
}

/// A backend that writes the header before a failing payload write must not
/// publish the header's packet length as a successful receive.
#[async_test]
async fn rx_header_first_payload_failure_is_dropped(driver: DefaultDriver) {
    let mut harness = TestHarness::new(&driver);
    let mut handle = harness.enable_and_get_handle().await;

    let header_gpa = harness.alloc_data(NET_HEADER_SIZE);
    harness
        .mem
        .write_at(header_gpa, &vec![0u8; NET_HEADER_SIZE as usize])
        .unwrap();
    let flags = DescriptorFlags::new().with_write(true).with_next(true);
    write_descriptor(
        &harness.mem,
        RX_DESC_ADDR,
        0,
        header_gpa,
        NET_HEADER_SIZE,
        flags,
        1,
    );
    write_descriptor(
        &harness.mem,
        RX_DESC_ADDR,
        1,
        TOTAL_MEM_SIZE as u64,
        128,
        DescriptorFlags::new().with_write(true),
        0,
    );
    make_available(
        &harness.mem,
        RX_AVAIL_ADDR,
        QUEUE_SIZE,
        0,
        &mut harness.rx_avail_idx,
    );
    harness.rx_event.signal();

    handle.wait_for_rx_pending().await;
    handle.inject_rx_packet_header_first(&[0xaa; 128]);

    let (id, len) = harness.wait_for_rx_used().await;
    assert_eq!(id, 0);
    assert_eq!(len, 0, "failed payload write must not be published");
    assert_eq!(
        read_virtio_header(&harness.mem, header_gpa).num_buffers,
        1,
        "header write should succeed before the payload write fails"
    );
}

/// Post 3 TX packets one at a time, each completing synchronously.
/// Verify all 3 appear in used ring in order.
#[async_test]
async fn three_sequential_sync_packets(driver: DefaultDriver) {
    let mut harness = TestHarness::new(&driver);
    let handle = harness.enable_and_get_handle().await;

    // Default behavior: sync=true, consume_all=true
    // Each packet uses 2 descriptors (header + 1 data), so space them out:
    // Packet 0: desc 0,1
    // Packet 1: desc 2,3
    // Packet 2: desc 4,5
    for i in 0u16..3 {
        let desc_index = i * 2;
        let data_len = 50 + i as u32 * 10;
        harness.post_tx_and_signal(desc_index, data_len);

        let (used_id, used_len) = harness.wait_for_used().await;
        assert_eq!(used_id, desc_index, "packet {} used id mismatch", i);
        assert_eq!(used_len, 0);
    }

    // Verify tx_avail_log has 3 calls
    let log = handle.take_tx_avail_log();
    assert_eq!(log.len(), 3, "expected 3 tx_avail calls");
    for (i, segments) in log.iter().enumerate() {
        assert_eq!(segments.len(), 1, "packet {} should have 1 segment", i);
        let expected_id = (i as u16 * 2) as u32;
        assert!(segments[0].is_head);
        assert_eq!(segments[0].tx_id, Some(expected_id));
    }
}

/// Partial submit with multiple packets — Phase 2 contract test.
#[ignore = "requires partial-consume backend support not yet implemented"]
#[async_test]
async fn partial_submit_multi_packet(driver: DefaultDriver) {
    let mut harness = TestHarness::new(&driver);
    let handle = harness.enable_and_get_handle().await;

    // Configure: consume only 1 segment (first packet has 1 data segment)
    {
        let mut behavior = handle.tx_avail_behavior.lock();
        behavior.sync = true;
        behavior.consume_all = false;
        behavior.consume_count = Some(1); // consume first packet's segments only
    }

    // Post 3 packets to avail ring simultaneously before signaling
    // Packet 0: desc 0,1
    // Packet 1: desc 2,3
    // Packet 2: desc 4,5
    for i in 0u16..3 {
        let desc_index = i * 2;
        let header_gpa = harness.alloc_data(NET_HEADER_SIZE);
        let data_gpa = harness.alloc_data(64);
        let header_bytes = vec![0u8; NET_HEADER_SIZE as usize];
        harness.mem.write_at(header_gpa, &header_bytes).unwrap();
        let data_bytes = vec![0xABu8; 64];
        harness.mem.write_at(data_gpa, &data_bytes).unwrap();

        post_tx_packet(
            &harness.mem,
            desc_index,
            header_gpa,
            NET_HEADER_SIZE,
            &[(data_gpa, 64)],
        );
        make_available(
            &harness.mem,
            TX_AVAIL_ADDR,
            QUEUE_SIZE,
            desc_index,
            &mut harness.tx_avail_idx,
        );
    }
    // Signal once for all 3
    harness.tx_event.signal();

    // First 2 packets should complete, third should not
    let (id0, _) = harness.wait_for_used().await;
    assert_eq!(id0, 0);

    let (id1, _) = harness.wait_for_used().await;
    assert_eq!(id1, 2);

    // Third should not be in used ring yet — we know the device has
    // processed through the second packet (we got it from the used ring),
    // so any further processing would be synchronous. Just check the ring.
    assert!(
        read_used(
            &harness.mem,
            TX_USED_ADDR,
            QUEUE_SIZE,
            &mut harness.tx_used_idx
        )
        .is_none(),
        "third packet should not be completed yet"
    );

    // Reconfigure to accept all, then wake
    {
        let mut behavior = handle.tx_avail_behavior.lock();
        behavior.consume_all = true;
        behavior.consume_count = None;
    }
    // Wake the backend so it retries
    handle.complete_tx(vec![]);

    let (id2, _) = harness.wait_for_used().await;
    assert_eq!(id2, 4);
}

// --- RX Tests ---

/// Post 1 RX buffer, inject 1 packet, verify the used ring entry and that
/// the packet data was written to guest memory.
#[async_test]
async fn rx_single_packet(driver: DefaultDriver) {
    let mut harness = TestHarness::new(&driver);
    let mut handle = harness.enable_and_get_handle().await;

    // Post a 1500-byte RX buffer (enough for header + data)
    let buffer_size: u32 = 1500;
    let desc_index: u16 = 0;
    let gpa = harness.post_rx_buffer_and_signal(desc_index, buffer_size);

    // Wait for the device to pick up the buffer and call rx_avail
    handle.wait_for_rx_pending().await;

    // Inject a packet
    let payload = b"Hello, virtio-net RX!";
    handle.inject_rx_packet(payload);

    // Wait for the buffer to appear in the RX used ring
    let (used_id, used_len) = harness.wait_for_rx_used().await;
    assert_eq!(used_id, desc_index);
    // used_len should be header_size + payload length
    assert_eq!(used_len, NET_HEADER_SIZE + payload.len() as u32);

    // Verify the payload was written after the virtio-net header
    let mut readback = vec![0u8; payload.len()];
    harness
        .mem
        .read_at(gpa + NET_HEADER_SIZE as u64, &mut readback)
        .unwrap();
    assert_eq!(&readback, payload, "RX payload mismatch in guest memory");
}

/// Post 3 RX buffers, inject 3 packets sequentially, verify each completes in
/// order and the correct data is written.
#[async_test]
async fn rx_multiple_sequential_packets(driver: DefaultDriver) {
    let mut harness = TestHarness::new(&driver);
    let mut handle = harness.enable_and_get_handle().await;

    let buffer_size: u32 = 512;
    let mut gpas = Vec::new();

    // Post 3 RX buffers
    for i in 0u16..3 {
        let gpa = harness.post_rx_buffer_and_signal(i, buffer_size);
        gpas.push(gpa);
    }

    // Wait for the device to pick up all buffers
    for _ in 0..3 {
        handle.wait_for_rx_pending().await;
    }

    // Inject 3 packets with different data
    let payloads: [&[u8]; 3] = [b"packet-zero", b"packet-one!!", b"pkt-two"];
    for payload in &payloads {
        handle.inject_rx_packet(payload);
    }

    // Verify each used ring entry and guest memory content
    for (i, payload) in payloads.iter().enumerate() {
        let (used_id, used_len) = harness.wait_for_rx_used().await;
        assert_eq!(used_id, i as u16, "packet {} used id mismatch", i);
        assert_eq!(
            used_len,
            NET_HEADER_SIZE + payload.len() as u32,
            "packet {} used len mismatch",
            i
        );

        let mut readback = vec![0u8; payload.len()];
        harness
            .mem
            .read_at(gpas[i] + NET_HEADER_SIZE as u64, &mut readback)
            .unwrap();
        assert_eq!(&readback, payload, "packet {} data mismatch", i);
    }
}

/// Post an RX buffer, inject a large packet that fills most of the buffer.
/// Verify header and data integrity.
#[async_test]
async fn rx_large_payload(driver: DefaultDriver) {
    let mut harness = TestHarness::new(&driver);
    let mut handle = harness.enable_and_get_handle().await;

    let data_len: u32 = 1400;
    let buffer_size: u32 = NET_HEADER_SIZE + data_len;
    let desc_index: u16 = 0;
    let gpa = harness.post_rx_buffer_and_signal(desc_index, buffer_size);

    // Wait for the device to pick up the buffer
    handle.wait_for_rx_pending().await;

    // Create a payload with a recognizable byte pattern
    let payload: Vec<u8> = (0..data_len).map(|i| (i % 256) as u8).collect();
    handle.inject_rx_packet(&payload);

    let (used_id, used_len) = harness.wait_for_rx_used().await;
    assert_eq!(used_id, desc_index);
    assert_eq!(used_len, NET_HEADER_SIZE + data_len);

    let mut readback = vec![0u8; data_len as usize];
    harness
        .mem
        .read_at(gpa + NET_HEADER_SIZE as u64, &mut readback)
        .unwrap();
    assert_eq!(readback, payload, "large payload data mismatch");
}

/// Disable and re-enable the device, then send a packet.
/// This tests that poll_disable properly cleans up coordinator state so that
/// a subsequent enable() can re-insert it without panicking.
#[async_test]
async fn disable_and_reenable(driver: DefaultDriver) {
    let mut harness = TestHarness::new(&driver);

    // First enable cycle: enable, send a packet, verify it works.
    let handle = harness.enable_and_get_handle().await;
    harness.post_tx_and_signal(0, 64);
    let (used_id, _) = harness.wait_for_used().await;
    assert_eq!(used_id, 0);
    drop(handle);

    // Disable the device.
    harness.disable().await;

    // Re-enable: this would panic ("attempt to insert already-present state")
    // if poll_disable didn't remove the coordinator state.
    harness.reset_rings();
    let handle = harness.enable_and_get_handle().await;

    // Verify the device works after re-enable by sending another packet.
    harness.post_tx_and_signal(0, 64);
    let (used_id, _) = harness.wait_for_used().await;
    assert_eq!(used_id, 0);
    drop(handle);
}

/// Queue recreation must reuse the receive-offload policy negotiated when the
/// virtio queues were activated rather than falling back to the default.
#[async_test]
async fn rx_offload_policy_survives_queue_recreation(driver: DefaultDriver) {
    let mut harness = TestHarness::new(&driver);
    let features = VirtioDeviceFeatures::new().with_bank(
        0,
        NetworkFeaturesBank0::new()
            .with_guest_csum(true)
            .with_guest_tso4(true)
            .into_bits(),
    );

    let _initial_queue = harness.enable_and_get_handle_with_features(features).await;
    let initial = harness.wait_for_queue_config().await;
    assert!(initial.checksum);
    assert!(initial.tcpv4_gso);
    assert!(!initial.tcpv6_gso);

    harness.request_endpoint_restart();

    let recreated = harness.wait_for_queue_config().await;
    let _recreated_queue = harness.wait_for_recreated_queue().await;
    assert!(recreated.checksum);
    assert!(recreated.tcpv4_gso);
    assert!(!recreated.tcpv6_gso);
}

#[async_test]
async fn endpoint_link_status_updates_config(driver: DefaultDriver) {
    for active_pair in [false, true] {
        let mut harness = TestHarness::new(&driver);
        let _queue = if active_pair {
            Some(harness.enable_and_get_handle().await)
        } else {
            harness
                .endpoint_action_tx
                .send(EndpointAction::RestartRequired);
            None
        };
        let mut config = ConfigInterrupt::new(&driver, harness.device, harness.control).await;
        harness
            .endpoint_action_tx
            .send(EndpointAction::LinkStatusNotify(false));
        assert_eq!(config.next(4).await >> 16, 0);
        config.pause_resume().await;
        harness
            .endpoint_action_tx
            .send(EndpointAction::LinkStatusNotify(true));
        assert_eq!(config.next(4).await >> 16, 1);
    }
}

#[async_test]
async fn endpoint_link_status_updates_after_queue_disable(driver: DefaultDriver) {
    let mut harness = TestHarness::new(&driver);
    let control = RemoteDeviceControl::new(harness.control.clone());
    harness.device.start_device();
    let _queue = harness.enable_and_get_handle().await;
    let up = harness.device.config_revision();

    harness.device.stop_queue(1).await;
    harness.device.stop_queue(0).await;
    harness
        .endpoint_action_tx
        .send(EndpointAction::LinkStatusNotify(false));

    let request = mesh::CancelContext::new()
        .with_timeout(Duration::from_secs(2))
        .until_cancelled(poll_fn(|cx| control.poll_request(cx)))
        .await
        .expect("timed out waiting for a link config notification");
    assert!(matches!(request, DeviceControlRequest::NotifyConfig));
    let mut status = [0; 2];
    assert_ne!(harness.device.read_config(6, &mut status).await, up);
    assert_eq!(u16::from_le_bytes(status), 0);
    harness.device.stop_device().await;
}

// --- TX Offload Parsing Tests ---

use net_backend::TxFlags;
use zerocopy::FromBytes;
use zerocopy::FromZeros;
use zerocopy::IntoBytes;

/// Features with CSUM enabled (for checksum offload tests).
fn features_csum() -> NetworkFeaturesBank0 {
    NetworkFeaturesBank0::new().with_csum(true)
}

/// Features with CSUM + HOST_TSO4 + HOST_TSO6 enabled (for TSO tests).
fn features_tso() -> NetworkFeaturesBank0 {
    NetworkFeaturesBank0::new()
        .with_csum(true)
        .with_host_tso4(true)
        .with_host_tso6(true)
}

/// Features with HOST_USO enabled in bank 1 (for USO tests).
fn features_uso_bank1() -> NetworkFeaturesBank1 {
    NetworkFeaturesBank1::new().with_host_uso(true)
}

/// Default (empty) bank 1 features for non-USO tests.
fn no_bank1() -> NetworkFeaturesBank1 {
    NetworkFeaturesBank1::new()
}

/// Build a minimal Ethernet header (14 bytes) with the given EtherType.
fn make_eth_header(ethertype: u16) -> [u8; 14] {
    let mut h = [0u8; 14];
    h[12..14].copy_from_slice(&ethertype.to_be_bytes());
    h
}

const ETHERTYPE_IPV4: u16 = 0x0800;
const ETHERTYPE_IPV6: u16 = 0x86DD;

/// Helper to build a VirtioNetHeader with specific offload fields.
fn make_virtio_header(
    needs_csum: bool,
    gso_protocol: VirtioNetHeaderGsoProtocol,
    hdr_len: u16,
    gso_size: u16,
    csum_start: u16,
    csum_offset: u16,
) -> VirtioNetHeader {
    let flags = VirtioNetHeaderFlags::new().with_needs_csum(needs_csum);
    let gso = VirtioNetHeaderGso::new().with_protocol(gso_protocol);
    VirtioNetHeader {
        flags: flags.into(),
        gso_type: gso.into(),
        hdr_len,
        gso_size,
        csum_start,
        csum_offset,
        num_buffers: 0,
        hash_value: 0,
        hash_report: 0,
        padding_reserved: 0,
    }
}

/// No offloads: zero header → default TxMetadata (no flags set).
#[test]
fn tx_offload_no_offloads() {
    let header = VirtioNetHeader::new_zeroed();
    let meta = Worker::parse_tx_offloads(Some(&header), &[], 1000, features_csum(), no_bank1());
    assert_eq!(
        meta.flags.into_bits(),
        TxFlags::new().into_bits(),
        "no flags should be set"
    );
    assert_eq!(meta.l2_len, 0);
    assert_eq!(meta.l3_len, 0);
    assert_eq!(meta.max_segment_size, 0);
}

/// No header at all → default TxMetadata.
#[test]
fn tx_offload_none_header() {
    let meta = Worker::parse_tx_offloads(None, &[], 500, features_csum(), no_bank1());
    assert_eq!(meta.flags.into_bits(), TxFlags::new().into_bits());
}

/// TCP checksum offload: needs_csum + csum_offset=16 (TCP).
#[test]
fn tx_offload_tcp_checksum() {
    // IPv4 (20-byte header) + TCP. L2=14, L3=20, so csum_start=34.
    let header = make_virtio_header(
        true,                             // needs_csum
        VirtioNetHeaderGsoProtocol::NONE, // no GSO
        0,                                // hdr_len unused for non-GSO
        0,                                // gso_size
        34,                               // csum_start (14 + 20)
        16,                               // csum_offset (TCP checksum field)
    );
    let meta = Worker::parse_tx_offloads(
        Some(&header),
        &make_eth_header(ETHERTYPE_IPV4),
        1000,
        features_csum(),
        no_bank1(),
    );
    assert!(meta.flags.offload_tcp_checksum(), "TCP csum should be set");
    assert!(
        !meta.flags.offload_udp_checksum(),
        "UDP csum should not be set"
    );
    assert!(
        !meta.flags.offload_ip_header_checksum(),
        "IPv4 header csum should not be set (virtio guests compute it themselves)"
    );
    assert!(meta.flags.is_ipv4(), "should be IPv4");
    assert!(!meta.flags.is_ipv6(), "should not be IPv6");
    assert_eq!(meta.l2_len, 14);
    assert_eq!(meta.l3_len, 20);
}

/// UDP checksum offload: needs_csum + csum_offset=6 (UDP).
#[test]
fn tx_offload_udp_checksum() {
    // IPv4 (20-byte header) + UDP. csum_start=34.
    let header = make_virtio_header(
        true,
        VirtioNetHeaderGsoProtocol::NONE,
        0,
        0,
        34, // csum_start
        6,  // csum_offset (UDP checksum field)
    );
    let meta = Worker::parse_tx_offloads(
        Some(&header),
        &make_eth_header(ETHERTYPE_IPV4),
        800,
        features_csum(),
        no_bank1(),
    );
    assert!(!meta.flags.offload_tcp_checksum());
    assert!(meta.flags.offload_udp_checksum(), "UDP csum should be set");
    assert!(meta.flags.is_ipv4());
    assert_eq!(meta.l2_len, 14);
    assert_eq!(meta.l3_len, 20);
}

/// IPv6 TCP checksum: needs_csum with IPv6-sized L3 header (40 bytes).
#[test]
fn tx_offload_ipv6_tcp_checksum() {
    // IPv6 (40-byte header) + TCP. csum_start=54.
    let header = make_virtio_header(
        true,
        VirtioNetHeaderGsoProtocol::NONE,
        0,
        0,
        54, // csum_start (14 + 40)
        16, // TCP checksum offset
    );
    let meta = Worker::parse_tx_offloads(
        Some(&header),
        &make_eth_header(ETHERTYPE_IPV6),
        1000,
        features_csum(),
        no_bank1(),
    );
    assert!(meta.flags.offload_tcp_checksum());
    // EtherType tells us this is IPv6.
    assert!(meta.flags.is_ipv6(), "should be IPv6");
    assert!(!meta.flags.is_ipv4());
    assert_eq!(meta.l3_len, 40);
}

/// TSO4: gso_type=TCPV4 with needs_csum.
#[test]
fn tx_offload_tso4() {
    // IPv4 TSO: 14 (L2) + 20 (L3) + 32 (TCP w/ options) = 66 byte header
    let header = make_virtio_header(
        true,
        VirtioNetHeaderGsoProtocol::TCPV4,
        66,   // hdr_len
        1460, // gso_size (MSS)
        34,   // csum_start (14 + 20)
        16,   // TCP csum offset
    );
    let meta = Worker::parse_tx_offloads(
        Some(&header),
        &make_eth_header(ETHERTYPE_IPV4),
        64000,
        features_tso(),
        no_bank1(),
    );
    assert!(meta.flags.offload_tcp_segmentation(), "TSO should be set");
    assert!(
        meta.flags.offload_tcp_checksum(),
        "TCP csum should be set for TSO"
    );
    assert!(
        meta.flags.offload_ip_header_checksum(),
        "IPv4 header csum should be set"
    );
    assert!(meta.flags.is_ipv4());
    assert!(!meta.flags.is_ipv6());
    assert_eq!(meta.l2_len, 14);
    assert_eq!(meta.l3_len, 20);
    assert_eq!(meta.l4_len, 32); // 66 - 14 - 20 = 32
    assert_eq!(meta.max_segment_size, 1460);
}

/// TSO6: gso_type=TCPV6 with needs_csum.
#[test]
fn tx_offload_tso6() {
    // IPv6 TSO: 14 (L2) + 40 (L3) + 20 (TCP) = 74 byte header
    let header = make_virtio_header(
        true,
        VirtioNetHeaderGsoProtocol::TCPV6,
        74,   // hdr_len
        1440, // gso_size
        54,   // csum_start (14 + 40)
        16,   // TCP csum offset
    );
    let meta = Worker::parse_tx_offloads(
        Some(&header),
        &make_eth_header(ETHERTYPE_IPV6),
        64000,
        features_tso(),
        no_bank1(),
    );
    assert!(meta.flags.offload_tcp_segmentation());
    assert!(meta.flags.offload_tcp_checksum());
    assert!(
        !meta.flags.offload_ip_header_checksum(),
        "no IPv4 header csum for IPv6"
    );
    assert!(!meta.flags.is_ipv4());
    assert!(meta.flags.is_ipv6());
    assert_eq!(meta.l2_len, 14);
    assert_eq!(meta.l3_len, 40);
    assert_eq!(meta.l4_len, 20); // 74 - 14 - 40 = 20
    assert_eq!(meta.max_segment_size, 1440);
}

/// TSO without needs_csum: per the virtio spec, all GSO features require
/// VIRTIO_NET_F_CSUM and packets must set NEEDS_CSUM. When needs_csum is
/// false, segmentation offload must not be enabled.
#[test]
fn tx_offload_tso_without_needs_csum_ignored() {
    let header = make_virtio_header(
        false, // no needs_csum
        VirtioNetHeaderGsoProtocol::TCPV4,
        66,
        1460,
        34,
        16,
    );
    let meta = Worker::parse_tx_offloads(
        Some(&header),
        &make_eth_header(ETHERTYPE_IPV4),
        64000,
        features_tso(),
        no_bank1(),
    );
    assert!(
        !meta.flags.offload_tcp_segmentation(),
        "TSO must not be set without NEEDS_CSUM"
    );
    assert_eq!(
        meta.max_segment_size, 0,
        "no segmentation without NEEDS_CSUM"
    );
}

/// USO4: gso_type=UDP_L4 with IPv4 EtherType.
#[test]
fn tx_offload_uso4() {
    // IPv4 USO: 14 (L2) + 20 (L3) + 8 (UDP) = 42 byte header
    let header = make_virtio_header(
        true,
        VirtioNetHeaderGsoProtocol::UDP_L4,
        42,   // hdr_len
        1472, // gso_size (UDP payload per segment)
        34,   // csum_start (14 + 20)
        6,    // UDP csum offset
    );
    let meta = Worker::parse_tx_offloads(
        Some(&header),
        &make_eth_header(ETHERTYPE_IPV4),
        65000,
        features_csum(),
        features_uso_bank1(),
    );
    assert!(meta.flags.offload_udp_segmentation(), "USO should be set");
    assert!(
        meta.flags.offload_udp_checksum(),
        "UDP csum should be set for USO"
    );
    assert!(
        meta.flags.offload_ip_header_checksum(),
        "IPv4 header csum should be set"
    );
    assert!(meta.flags.is_ipv4());
    assert!(!meta.flags.is_ipv6());
    assert_eq!(meta.l2_len, 14);
    assert_eq!(meta.l3_len, 20);
    assert_eq!(meta.max_segment_size, 1472);
    assert!(!meta.flags.offload_tcp_segmentation());
}

/// USO6: gso_type=UDP_L4 with IPv6 EtherType.
#[test]
fn tx_offload_uso6() {
    // IPv6 USO: 14 (L2) + 40 (L3) + 8 (UDP) = 62 byte header
    let header = make_virtio_header(
        true,
        VirtioNetHeaderGsoProtocol::UDP_L4,
        62,   // hdr_len
        1452, // gso_size
        54,   // csum_start (14 + 40)
        6,    // UDP csum offset
    );
    let meta = Worker::parse_tx_offloads(
        Some(&header),
        &make_eth_header(ETHERTYPE_IPV6),
        65000,
        features_csum(),
        features_uso_bank1(),
    );
    assert!(meta.flags.offload_udp_segmentation(), "USO should be set");
    assert!(meta.flags.offload_udp_checksum());
    assert!(
        !meta.flags.offload_ip_header_checksum(),
        "no IPv4 header csum for IPv6"
    );
    assert!(!meta.flags.is_ipv4());
    assert!(meta.flags.is_ipv6());
    assert_eq!(meta.l2_len, 14);
    assert_eq!(meta.l3_len, 40);
    assert_eq!(meta.max_segment_size, 1452);
    assert!(!meta.flags.offload_tcp_segmentation());
}

/// VLAN-tagged frame: 802.1Q tag (EtherType 0x8100) wrapping IPv4.
#[test]
fn tx_offload_vlan_ipv4() {
    // Build a VLAN-tagged Ethernet header: dst(6) + src(6) + 0x8100(2) + TCI(2) + 0x0800(2) = 18 bytes
    let mut vlan_header = [0u8; 18];
    vlan_header[12..14].copy_from_slice(&0x8100u16.to_be_bytes()); // VLAN EtherType
    vlan_header[14..16].copy_from_slice(&0x0001u16.to_be_bytes()); // TCI (VLAN ID 1)
    vlan_header[16..18].copy_from_slice(&ETHERTYPE_IPV4.to_be_bytes()); // Inner EtherType

    // needs_csum, TCP checksum. L2=18 (VLAN), L3=20 (IPv4), so csum_start=38.
    let header = make_virtio_header(
        true,
        VirtioNetHeaderGsoProtocol::NONE,
        0,
        0,
        38, // csum_start (18 + 20)
        16, // TCP checksum offset
    );
    let meta = Worker::parse_tx_offloads(
        Some(&header),
        &vlan_header,
        1000,
        features_csum(),
        no_bank1(),
    );
    assert!(meta.flags.offload_tcp_checksum(), "TCP csum should be set");
    assert!(meta.flags.is_ipv4(), "should detect IPv4 through VLAN tag");
    assert!(!meta.flags.is_ipv6());
    assert_eq!(meta.l2_len, 18, "VLAN-tagged L2 header is 18 bytes");
    assert_eq!(meta.l3_len, 20);
}

/// VLAN-tagged frame wrapping IPv6.
#[test]
fn tx_offload_vlan_ipv6() {
    let mut vlan_header = [0u8; 18];
    vlan_header[12..14].copy_from_slice(&0x8100u16.to_be_bytes());
    vlan_header[14..16].copy_from_slice(&0x0001u16.to_be_bytes());
    vlan_header[16..18].copy_from_slice(&ETHERTYPE_IPV6.to_be_bytes());

    // needs_csum, UDP checksum. L2=18 (VLAN), L3=40 (IPv6), so csum_start=58.
    let header = make_virtio_header(
        true,
        VirtioNetHeaderGsoProtocol::NONE,
        0,
        0,
        58, // csum_start (18 + 40)
        6,  // UDP checksum offset
    );
    let meta = Worker::parse_tx_offloads(
        Some(&header),
        &vlan_header,
        1000,
        features_csum(),
        no_bank1(),
    );
    assert!(meta.flags.offload_udp_checksum(), "UDP csum should be set");
    assert!(meta.flags.is_ipv6(), "should detect IPv6 through VLAN tag");
    assert!(!meta.flags.is_ipv4());
    assert_eq!(meta.l2_len, 18);
    assert_eq!(meta.l3_len, 40);
}

// --- End-to-end TX Offload Test ---

/// Post a TX packet with a virtio-net header containing TCP checksum offload
/// flags. Verify the packet is processed and completed successfully.
#[async_test]
async fn tx_offload_end_to_end_tcp_csum(driver: DefaultDriver) {
    let mut harness = TestHarness::new(&driver);
    // Negotiate CSUM so the worker honors needs_csum in the virtio-net header.
    let features = VirtioDeviceFeatures::new().with_bank(0, features_csum().into_bits());
    let handle = harness.enable_and_get_handle_with_features(features).await;

    let desc_index: u16 = 0;
    let data_len: u32 = 100;

    // Build a virtio-net header with TCP checksum offload
    let virtio_hdr = make_virtio_header(
        true,
        VirtioNetHeaderGsoProtocol::NONE,
        0,
        0,
        34, // csum_start: 14 (eth) + 20 (ip)
        16, // TCP checksum offset
    );
    let header_bytes = &virtio_hdr.as_bytes()[..NET_HEADER_SIZE as usize];

    let header_gpa = harness.alloc_data(NET_HEADER_SIZE);
    let data_gpa = harness.alloc_data(data_len);
    harness.mem.write_at(header_gpa, header_bytes).unwrap();
    // Write an Ethernet header with IPv4 EtherType followed by filler data.
    let mut data_bytes = vec![0x00u8; data_len as usize];
    let eth = make_eth_header(ETHERTYPE_IPV4);
    data_bytes[..eth.len()].copy_from_slice(&eth);
    harness.mem.write_at(data_gpa, &data_bytes).unwrap();

    post_tx_packet(
        &harness.mem,
        desc_index,
        header_gpa,
        NET_HEADER_SIZE,
        &[(data_gpa, data_len)],
    );
    make_available(
        &harness.mem,
        TX_AVAIL_ADDR,
        QUEUE_SIZE,
        desc_index,
        &mut harness.tx_avail_idx,
    );
    harness.tx_event.signal();

    let (used_id, _) = harness.wait_for_used().await;
    assert_eq!(used_id, desc_index);

    // Verify the logged segments carry the expected offload metadata.
    let log = handle.take_tx_avail_log();
    assert_eq!(log.len(), 1);
    assert_eq!(log[0].len(), 1);
    let seg = &log[0][0];
    assert!(seg.is_head);
    let meta = seg
        .metadata
        .as_ref()
        .expect("head segment should have metadata");
    assert!(
        meta.flags.offload_tcp_checksum(),
        "TCP csum flag should be set"
    );
    assert!(meta.flags.is_ipv4(), "should be IPv4");
    assert_eq!(meta.l2_len, 14);
    assert_eq!(meta.l3_len, 20);
    assert_eq!(meta.len, data_len);
}

// --- RX Offload Tests ---

/// Read the virtio-net header from guest memory at the given GPA.
fn read_virtio_header(mem: &GuestMemory, gpa: u64) -> VirtioNetHeader {
    let mut buf = [0u8; size_of::<VirtioNetHeader>()];
    mem.read_at(gpa, &mut buf[..header_size()]).unwrap();
    let (h, _) = VirtioNetHeader::read_from_prefix(&buf).unwrap();
    h
}

fn assert_rx_payload(mem: &GuestMemory, gpa: u64, expected: &[u8]) {
    let mut payload = vec![0; expected.len()];
    mem.read_at(gpa + NET_HEADER_SIZE as u64, &mut payload)
        .unwrap();
    assert_eq!(payload, expected);
}

#[async_test]
async fn rx_offload_checksum_header(driver: DefaultDriver) {
    let mut harness = TestHarness::new(&driver);
    let mut handle = harness.enable_and_get_handle().await;

    let payload = b"checksum-offload";
    let gpa = harness.post_rx_buffer_and_signal(0, 1500);
    handle.wait_for_rx_pending().await;
    handle.inject_rx_packet_with_metadata(
        payload,
        &RxMetadata {
            offset: 0,
            len: payload.len(),
            ip_checksum: RxChecksumState::Good,
            l4_checksum: RxChecksumState::Good,
            offload: RxOffload::checksum(34, 16),
            ..Default::default()
        },
    );

    let (used_id, used_len) = harness.wait_for_rx_used().await;
    assert_eq!(used_id, 0);
    assert_eq!(used_len, NET_HEADER_SIZE + payload.len() as u32);

    let hdr = read_virtio_header(&harness.mem, gpa);
    let flags = VirtioNetHeaderFlags::from(hdr.flags);
    assert!(flags.needs_csum());
    assert!(!flags.data_valid());
    assert_eq!(
        VirtioNetHeaderGso::from(hdr.gso_type).protocol(),
        VirtioNetHeaderGsoProtocol::NONE
    );
    assert_eq!(hdr.hdr_len, 0);
    assert_eq!(hdr.gso_size, 0);
    assert_eq!(hdr.csum_start, 34);
    assert_eq!(hdr.csum_offset, 16);
    assert_rx_payload(&harness.mem, gpa, payload);
}

#[async_test]
async fn rx_offload_tcpv4_gso_header(driver: DefaultDriver) {
    let mut harness = TestHarness::new(&driver);
    let mut handle = harness.enable_and_get_handle().await;

    let payload = b"tcpv4-gso";
    let gpa = harness.post_rx_buffer_and_signal(0, 65535);
    handle.wait_for_rx_pending().await;
    handle.inject_rx_packet_with_metadata(
        payload,
        &RxMetadata {
            offset: 0,
            len: payload.len(),
            offload: RxOffload::tcp_gso(RxGsoProtocol::TcpV4, 54, 1460, Some(34)),
            ..Default::default()
        },
    );

    let (used_id, used_len) = harness.wait_for_rx_used().await;
    assert_eq!(used_id, 0);
    assert_eq!(used_len, NET_HEADER_SIZE + payload.len() as u32);

    let hdr = read_virtio_header(&harness.mem, gpa);
    let flags = VirtioNetHeaderFlags::from(hdr.flags);
    assert!(flags.needs_csum());
    assert!(!flags.data_valid());
    assert_eq!(
        VirtioNetHeaderGso::from(hdr.gso_type).protocol(),
        VirtioNetHeaderGsoProtocol::TCPV4
    );
    assert_eq!(hdr.hdr_len, 54);
    assert_eq!(hdr.gso_size, 1460);
    assert_eq!(hdr.csum_start, 34);
    assert_eq!(hdr.csum_offset, 16);
    assert_rx_payload(&harness.mem, gpa, payload);
}

#[async_test]
async fn rx_offload_tcpv6_data_valid_gso_header(driver: DefaultDriver) {
    let mut harness = TestHarness::new(&driver);
    let mut handle = harness.enable_and_get_handle().await;

    let payload = b"tcpv6-data-valid-gso";
    let gpa = harness.post_rx_buffer_and_signal(0, 65535);
    handle.wait_for_rx_pending().await;
    handle.inject_rx_packet_with_metadata(
        payload,
        &RxMetadata {
            offset: 0,
            len: payload.len(),
            ip_checksum: RxChecksumState::Good,
            l4_checksum: RxChecksumState::Good,
            offload: RxOffload::tcp_gso(RxGsoProtocol::TcpV6, 74, 1440, None),
            ..Default::default()
        },
    );

    let (used_id, used_len) = harness.wait_for_rx_used().await;
    assert_eq!(used_id, 0);
    assert_eq!(used_len, NET_HEADER_SIZE + payload.len() as u32);

    let hdr = read_virtio_header(&harness.mem, gpa);
    let flags = VirtioNetHeaderFlags::from(hdr.flags);
    assert!(!flags.needs_csum());
    assert!(flags.data_valid());
    assert_eq!(
        VirtioNetHeaderGso::from(hdr.gso_type).protocol(),
        VirtioNetHeaderGsoProtocol::TCPV6
    );
    assert_eq!(hdr.hdr_len, 74);
    assert_eq!(hdr.gso_size, 1440);
    assert_eq!(hdr.csum_start, 0);
    assert_eq!(hdr.csum_offset, 0);
    assert_rx_payload(&harness.mem, gpa, payload);
}

/// RX packet with both IP and L4 checksums Good → data_valid should be set.
#[async_test]
async fn rx_offload_data_valid_set(driver: DefaultDriver) {
    let mut harness = TestHarness::new(&driver);
    let mut handle = harness.enable_and_get_handle().await;

    let buffer_size: u32 = 1500;
    let desc_index: u16 = 0;
    let gpa = harness.post_rx_buffer_and_signal(desc_index, buffer_size);
    handle.wait_for_rx_pending().await;

    let payload = b"checksum-good-test";
    let metadata = RxMetadata {
        offset: 0,
        len: payload.len(),
        ip_checksum: RxChecksumState::Good,
        l4_checksum: RxChecksumState::Good,
        ..Default::default()
    };
    handle.inject_rx_packet_with_metadata(payload, &metadata);

    let (used_id, used_len) = harness.wait_for_rx_used().await;
    assert_eq!(used_id, desc_index);
    assert_eq!(used_len, NET_HEADER_SIZE + payload.len() as u32);

    let hdr = read_virtio_header(&harness.mem, gpa);
    let flags = VirtioNetHeaderFlags::from(hdr.flags);
    assert!(
        flags.data_valid(),
        "data_valid should be set when both checksums are good"
    );
}

/// RX packet with unknown checksum → data_valid should NOT be set.
#[async_test]
async fn rx_offload_data_valid_not_set_unknown(driver: DefaultDriver) {
    let mut harness = TestHarness::new(&driver);
    let mut handle = harness.enable_and_get_handle().await;

    let buffer_size: u32 = 1500;
    let desc_index: u16 = 0;
    let gpa = harness.post_rx_buffer_and_signal(desc_index, buffer_size);
    handle.wait_for_rx_pending().await;

    let payload = b"checksum-unknown";
    let metadata = RxMetadata {
        offset: 0,
        len: payload.len(),
        ip_checksum: RxChecksumState::Unknown,
        l4_checksum: RxChecksumState::Unknown,
        ..Default::default()
    };
    handle.inject_rx_packet_with_metadata(payload, &metadata);

    let (used_id, _) = harness.wait_for_rx_used().await;
    assert_eq!(used_id, desc_index);

    let hdr = read_virtio_header(&harness.mem, gpa);
    let flags = VirtioNetHeaderFlags::from(hdr.flags);
    assert!(
        !flags.data_valid(),
        "data_valid should not be set for unknown checksums"
    );
}

/// RX packet with bad L4 checksum → data_valid should NOT be set.
#[async_test]
async fn rx_offload_data_valid_not_set_bad(driver: DefaultDriver) {
    let mut harness = TestHarness::new(&driver);
    let mut handle = harness.enable_and_get_handle().await;

    let buffer_size: u32 = 1500;
    let desc_index: u16 = 0;
    let gpa = harness.post_rx_buffer_and_signal(desc_index, buffer_size);
    handle.wait_for_rx_pending().await;

    let payload = b"checksum-bad";
    let metadata = RxMetadata {
        offset: 0,
        len: payload.len(),
        ip_checksum: RxChecksumState::Good,
        l4_checksum: RxChecksumState::Bad,
        ..Default::default()
    };
    handle.inject_rx_packet_with_metadata(payload, &metadata);

    let (used_id, _) = harness.wait_for_rx_used().await;
    assert_eq!(used_id, desc_index);

    let hdr = read_virtio_header(&harness.mem, gpa);
    let flags = VirtioNetHeaderFlags::from(hdr.flags);
    assert!(
        !flags.data_valid(),
        "data_valid should not be set when L4 checksum is bad"
    );
}

/// RX packet with ValidatedButWrong (RSC/LRO) → data_valid should be set
/// since is_valid() returns true for ValidatedButWrong.
#[async_test]
async fn rx_offload_data_valid_validated_but_wrong(driver: DefaultDriver) {
    let mut harness = TestHarness::new(&driver);
    let mut handle = harness.enable_and_get_handle().await;

    let buffer_size: u32 = 1500;
    let desc_index: u16 = 0;
    let gpa = harness.post_rx_buffer_and_signal(desc_index, buffer_size);
    handle.wait_for_rx_pending().await;

    let payload = b"rsc-coalesced";
    let metadata = RxMetadata {
        offset: 0,
        len: payload.len(),
        ip_checksum: RxChecksumState::Good,
        l4_checksum: RxChecksumState::ValidatedButWrong,
        ..Default::default()
    };
    handle.inject_rx_packet_with_metadata(payload, &metadata);

    let (used_id, _) = harness.wait_for_rx_used().await;
    assert_eq!(used_id, desc_index);

    let hdr = read_virtio_header(&harness.mem, gpa);
    let flags = VirtioNetHeaderFlags::from(hdr.flags);
    assert!(
        flags.data_valid(),
        "data_valid should be set for ValidatedButWrong (RSC)"
    );
}

// --- Feature Negotiation Tests ---

#[test]
fn guest_tso_requires_guest_csum() {
    let without_checksum = negotiated_rx_offload_support(
        NetworkFeaturesBank0::new()
            .with_guest_tso4(true)
            .with_guest_tso6(true),
    );
    assert!(!without_checksum.checksum);
    assert!(!without_checksum.tcpv4_gso);
    assert!(!without_checksum.tcpv6_gso);

    let with_checksum = negotiated_rx_offload_support(
        NetworkFeaturesBank0::new()
            .with_guest_csum(true)
            .with_guest_tso4(true)
            .with_guest_tso6(true),
    );
    assert!(with_checksum.checksum);
    assert!(with_checksum.tcpv4_gso);
    assert!(with_checksum.tcpv6_gso);
}

/// Verify that the device advertises CSUM, HOST_TSO, and HOST_USO features
/// when the endpoint supports TCP/UDP/TSO/USO offloads.
#[async_test]
async fn feature_negotiation_with_offloads_and_rx_gso(driver: DefaultDriver) {
    let driver_source = VmTaskDriverSource::new(SingleDriverBackend::new(driver));
    let mac = MacAddress::new([0x00, 0x15, 0x5d, 0x01, 0x02, 0x03]);

    let endpoint = MockEndpointWithTxOffloads {
        offloads: TxOffloadSupport {
            ipv4_header: true,
            tcp: true,
            udp: true,
            tso: true,
            uso: true,
        },
        link_speed: 10_000 * BITS_PER_MEGABIT,
    };

    let mut device = Device::builder(Default::default())
        .enable_rx_gso(true)
        .build(&driver_source, Box::new(endpoint), mac)
        .unwrap();
    let traits = device.traits();

    let bank0 = NetworkFeaturesBank0::from(traits.device_features.bank(0));
    assert!(bank0.mac(), "MAC feature should always be set");
    assert!(bank0.mtu(), "MTU feature should always be set");
    assert!(
        bank0.csum(),
        "CSUM should be set when tcp+udp offloads supported"
    );
    assert!(bank0.guest_csum(), "GUEST_CSUM should always be set");
    assert!(bank0.guest_tso4(), "GUEST_TSO4 should always be set");
    assert!(bank0.guest_tso6(), "GUEST_TSO6 should always be set");
    assert!(
        bank0.host_tso4(),
        "HOST_TSO4 should be set when tso+tcp+ipv4_header supported"
    );
    assert!(
        bank0.host_tso6(),
        "HOST_TSO6 should be set when tso+tcp supported"
    );

    let bank1 = NetworkFeaturesBank1::from(traits.device_features.bank(1));
    assert!(
        bank1.speed_duplex(),
        "SPEED_DUPLEX feature should always be set"
    );
    assert!(
        bank1.guest_hdrlen(),
        "GUEST_HDRLEN feature should always be set"
    );
    assert!(
        bank1.host_uso(),
        "HOST_USO should be set when uso+udp offloads supported"
    );
    // Read MTU, speed, and duplex together, starting inside a dword.
    let mut bytes = [0; 7];
    device.read_config(10, &mut bytes).await;
    assert_eq!(bytes[..2], 1500u16.to_le_bytes());
    assert_eq!(bytes[2..6], 10_000u32.to_le_bytes());
    assert_eq!(bytes[6], 0xff);
}

/// Receive GSO is opt-in until virtio-net supports mergeable receive buffers.
#[async_test]
async fn receive_gso_is_disabled_by_default(driver: DefaultDriver) {
    let driver_source = VmTaskDriverSource::new(SingleDriverBackend::new(driver));
    let mac = MacAddress::new([0x00, 0x15, 0x5d, 0x01, 0x02, 0x03]);

    let endpoint = MockEndpointWithTxOffloads {
        offloads: TxOffloadSupport::default(),
        link_speed: 10_000 * BITS_PER_MEGABIT,
    };

    let device = Device::builder(Default::default())
        .build(&driver_source, Box::new(endpoint), mac)
        .unwrap();
    let bank0 = NetworkFeaturesBank0::from(device.traits().device_features.bank(0));

    assert!(
        bank0.guest_csum(),
        "checksum receive offload remains available"
    );
    assert!(!bank0.guest_tso4(), "GUEST_TSO4 must be opt-in");
    assert!(!bank0.guest_tso6(), "GUEST_TSO6 must be opt-in");
}

/// The device advertises VIRTIO_F_IN_ORDER, since it guarantees in-order
/// descriptor completion per queue.
#[async_test]
async fn advertises_in_order(driver: DefaultDriver) {
    let driver_source = VmTaskDriverSource::new(SingleDriverBackend::new(driver));
    let mac = MacAddress::new([0x00, 0x15, 0x5d, 0x01, 0x02, 0x03]);
    let endpoint = MockEndpointWithTxOffloads {
        offloads: TxOffloadSupport::default(),
        link_speed: 10_000 * BITS_PER_MEGABIT,
    };
    let device = Device::builder(Default::default())
        .build(&driver_source, Box::new(endpoint), mac)
        .unwrap();
    assert!(
        device.traits().device_features.in_order(),
        "VIRTIO_F_IN_ORDER must be advertised"
    );
}

/// With VIRTIO_F_IN_ORDER negotiated, the RX path still round-trips a packet
/// (negotiating the feature must not break queue setup or completion).
#[async_test]
async fn in_order_negotiated_rx_roundtrip(driver: DefaultDriver) {
    let mut harness = TestHarness::new(&driver);
    let mut handle = harness
        .enable_and_get_handle_with_features(VirtioDeviceFeatures::new().with_in_order(true))
        .await;

    let _gpa = harness.post_rx_buffer_and_signal(0, 1500);
    handle.wait_for_rx_pending().await;
    let payload = b"in-order rx";
    handle.inject_rx_packet(payload);

    let (used_id, used_len) = harness.wait_for_rx_used().await;
    assert_eq!(used_id, 0);
    assert_eq!(used_len, NET_HEADER_SIZE + payload.len() as u32);
}

/// Verify that the device does not advertise transmit offloads without
/// backend support, while receive GSO remains disabled by default.
#[async_test]
async fn feature_negotiation_no_offloads(driver: DefaultDriver) {
    let driver_source = VmTaskDriverSource::new(SingleDriverBackend::new(driver));
    let mac = MacAddress::new([0x00, 0x15, 0x5d, 0x01, 0x02, 0x03]);

    let endpoint = MockEndpointWithTxOffloads {
        offloads: TxOffloadSupport::default(),
        link_speed: 10_000 * BITS_PER_MEGABIT,
    };

    let device = Device::builder(Default::default())
        .build(&driver_source, Box::new(endpoint), mac)
        .unwrap();
    let traits = device.traits();

    let bank0 = NetworkFeaturesBank0::from(traits.device_features.bank(0));
    assert!(bank0.mac());
    assert!(bank0.mtu(), "MTU feature should always be set");
    assert!(bank0.guest_csum(), "GUEST_CSUM should always be set");
    assert!(!bank0.guest_tso4(), "GUEST_TSO4 requires explicit opt-in");
    assert!(!bank0.guest_tso6(), "GUEST_TSO6 requires explicit opt-in");
    assert!(!bank0.csum(), "CSUM should not be set without offloads");
    assert!(
        !bank0.host_tso4(),
        "HOST_TSO4 should not be set without TSO"
    );
    assert!(
        !bank0.host_tso6(),
        "HOST_TSO6 should not be set without TSO"
    );

    let bank1 = NetworkFeaturesBank1::from(traits.device_features.bank(1));
    assert!(
        bank1.speed_duplex(),
        "SPEED_DUPLEX feature should always be set"
    );
    assert!(
        bank1.guest_hdrlen(),
        "GUEST_HDRLEN feature should always be set"
    );
    assert!(
        !bank1.host_uso(),
        "HOST_USO should not be set without USO offloads"
    );
}

#[async_test]
async fn link_speed_boundaries(driver: DefaultDriver) {
    let driver_source = VmTaskDriverSource::new(SingleDriverBackend::new(driver));
    let mac = MacAddress::new([0x00, 0x15, 0x5d, 0x01, 0x02, 0x03]);
    let build_device = |link_speed| {
        Device::builder(Default::default())
            .build(
                &driver_source,
                Box::new(MockEndpointWithTxOffloads {
                    offloads: TxOffloadSupport::default(),
                    link_speed,
                }),
                mac,
            )
            .unwrap()
    };

    let max_valid_speed = i32::MAX as u64;
    assert_eq!(
        build_device(max_valid_speed * BITS_PER_MEGABIT)
            .registers
            .lock()
            .speed
            .get(),
        max_valid_speed as u32
    );
    assert_eq!(
        build_device((max_valid_speed + 1) * BITS_PER_MEGABIT)
            .registers
            .lock()
            .speed
            .get(),
        u32::MAX
    );
}

// Mock endpoint that reports specific transmit offload support.
#[derive(InspectMut)]
#[inspect(skip)]
struct MockEndpointWithTxOffloads {
    offloads: TxOffloadSupport,
    link_speed: u64,
}

#[async_trait]
impl Endpoint for MockEndpointWithTxOffloads {
    fn endpoint_type(&self) -> &'static str {
        "mock-offloads"
    }

    async fn get_queues(
        &mut self,
        _config: Vec<QueueConfig>,
        _rss: Option<&RssConfig<'_>>,
        _queues: &mut Vec<Box<dyn net_backend::Queue>>,
    ) -> anyhow::Result<()> {
        Ok(())
    }

    async fn stop(&mut self) {}

    fn is_ordered(&self) -> bool {
        true
    }

    fn tx_offload_support(&self) -> TxOffloadSupport {
        self.offloads
    }

    fn link_speed(&self) -> u64 {
        self.link_speed
    }

    async fn wait_for_endpoint_action(&mut self) -> EndpointAction {
        pending().await
    }
}
