// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#![cfg(test)]

use super::*;
use crate::Arc;
use crate::GuestMemory;
use crate::Guid;
use crate::InspectMut;
use crate::protocol::Version;
use crate::rndisprot;
use async_trait::async_trait;
use buffers::sub_allocation_size_for_mtu;
use futures::Future;
use futures::FutureExt;
use futures::StreamExt;
use futures::TryFutureExt;
use futures_concurrency::future::Race;
use guestmem::MemoryRead;
use guestmem::MemoryWrite;
use guestmem::ranges::PagedRanges;
use hvdef::hypercall::HvGuestOsId;
use hvdef::hypercall::HvGuestOsMicrosoft;
use hvdef::hypercall::HvGuestOsMicrosoftIds;
use mesh::rpc::Rpc;
use mesh::rpc::RpcError;
use mesh::rpc::RpcSend;
use net_backend::BufferAccess;
use net_backend::DisconnectableEndpoint;
use net_backend::Endpoint;
use net_backend::EndpointAction;
use net_backend::L4Protocol;
use net_backend::MultiQueueSupport;
use net_backend::Queue as NetQueue;
use net_backend::QueueConfig;
use net_backend::RxChecksumState;
use net_backend::RxMetadata;
use net_backend::TxError;
use net_backend::TxOffloadSupport;
use net_backend::null::NullEndpoint;
use pal_async::DefaultDriver;
use pal_async::async_test;
use std::collections::HashMap;
use std::collections::VecDeque;
use std::sync::atomic::AtomicBool;
use std::task::Context;
use std::task::Poll;
use std::task::Waker;
use std::time::Duration;
use test_with_tracing::test;
use vmbus_async::queue::IncomingPacket;
use vmbus_async::queue::OutgoingPacket;
use vmbus_async::queue::Queue;
use vmbus_channel::ChannelClosed;
use vmbus_channel::RawAsyncChannel;
use vmbus_channel::SignalVmbusChannel;
use vmbus_channel::bus::ChannelRequest;
use vmbus_channel::bus::GpadlRequest;
use vmbus_channel::bus::ModifyRequest;
use vmbus_channel::bus::OfferInput;
use vmbus_channel::bus::OfferResources;
use vmbus_channel::bus::OpenData;
use vmbus_channel::bus::OpenRequest;
use vmbus_channel::bus::ParentBus;
use vmbus_channel::channel::ChannelHandle;
use vmbus_channel::channel::VmbusDevice;
use vmbus_channel::channel::offer_channel;
use vmbus_channel::gpadl::GpadlId;
use vmbus_channel::gpadl::GpadlMap;
use vmbus_channel::gpadl::GpadlMapView;
use vmbus_channel::gpadl_ring::AlignedGpadlView;
use vmbus_channel::gpadl_ring::GpadlRingMem;
use vmbus_core::protocol::UserDefinedData;
use vmbus_ring::IncomingRing;
use vmbus_ring::OutgoingRing;
use vmbus_ring::PAGE_SIZE;
use vmbus_ring::gparange::MultiPagedRangeBuf;
use vmcore::interrupt::Interrupt;
use vmcore::save_restore::SavedStateBlob;
use vmcore::slim_event::SlimEvent;
use vmcore::vm_task::SingleDriverBackend;
use vmcore::vm_task::VmTaskDriverSource;
use vmcore::vm_task::thread::ThreadDriverBackend;
use zerocopy::FromBytes;
use zerocopy::FromZeros;
use zerocopy::Immutable;
use zerocopy::IntoBytes;
use zerocopy::KnownLayout;
use zerocopy::byteorder::network_endian::U16;
use zerocopy::byteorder::network_endian::U32;

const VMNIC_CHANNEL_TYPE_GUID: Guid = guid::guid!("f8615163-df3e-46c5-913f-f2d2f965ed0e");

// Legacy NVSP replies use 28 bytes, padded to 32 for VMBus alignment.
// NVSP 6.1 replies use 40 bytes without extra padding. Keep these expectations
// independent of production constants so layout regressions cannot change both.
const EXPECTED_LEGACY_NVSP_WIRE_SIZE: usize = 32;
const EXPECTED_V61_NVSP_WIRE_SIZE: usize = 40;

enum ChannelResponse {
    Open(bool),
    Close,
    Gpadl(bool),
    // TeardownGpadl(GpadlId),
    Modify(i32),
}

#[derive(Clone)]
struct MockVmbus {
    pub memory: GuestMemory,
    pub child_info: Arc<futures::lock::Mutex<Vec<OfferInput>>>,
    available_guest_pages: usize,
}

impl MockVmbus {
    const MAX_SUPPORTED_CHANNELS: usize = 6;
    // The receive buffer will always need to be at least
    // RX_RESERVED_CONTROL_BUFFERS packets big (eight pages). Then each channel
    // needs four pages for the vmbus send/receive rings, plus at least
    // one packet of receive buffer (rounded up to another page), which is five
    // pages per channel.
    pub const AVAILABLE_GUEST_PAGES: usize = 8 + 5 * Self::MAX_SUPPORTED_CHANNELS;

    pub fn new() -> Self {
        Self::new_with_guest_pages(Self::AVAILABLE_GUEST_PAGES)
    }

    /// Helper: create a mock bus with an explicit guest-page budget.
    /// Allow ring-pressure tests to allocate beyond the default memory size.
    pub fn new_with_guest_pages(page_count: usize) -> Self {
        Self {
            memory: GuestMemory::allocate(page_count * PAGE_SIZE),
            child_info: Arc::new(futures::lock::Mutex::new(Vec::with_capacity(1))),
            available_guest_pages: page_count,
        }
    }
}

#[async_trait]
impl ParentBus for MockVmbus {
    async fn add_child(&self, request: OfferInput) -> anyhow::Result<OfferResources> {
        self.child_info.lock().await.push(request);
        Ok(OfferResources::new(self.memory.clone(), None))
    }
    fn clone_bus(&self) -> Box<dyn ParentBus> {
        Box::new(self.clone())
    }
    fn use_event(&self) -> bool {
        false
    }
}

struct TestNicEndpointState {
    pub switch_gate: Option<mesh::OneshotReceiver<()>>,
    pub switch_started: Arc<event_listener::Event>,
    pub stopped: Arc<event_listener::Event>,
    // Used to check the last set operation
    pub use_vf: Option<bool>,
    // Used for any queries since use_vf is often reset after check.
    pub last_use_vf: Option<bool>,
    pub vf_state: Option<TestVirtualFunctionState>,
    pub stop_endpoint_counter: usize,
    pub link_status_updater: Option<mesh::Sender<VecDeque<bool>>>,
    pub queues: Vec<mesh::Sender<(Vec<u8>, RxMetadata)>>,
    /// When true (default), `TestNicQueue::tx_avail` returns `(true, N)` so
    /// TX packets are completed synchronously.  When false it returns
    /// `(false, N)`, leaving packets in-flight.
    pub sync_tx: bool,
    pub complete_async_tx: bool,
    pub tx_metadata: Vec<net_backend::TxMetadata>,
    pub tx_packets: Vec<Vec<u8>>,
    pub tx_submitted: Arc<event_listener::Event>,
    pub tx_completed: usize,
    pub tx_completed_event: Arc<event_listener::Event>,
    pub tx_ready_wakers: Vec<Option<Waker>>,
    pub fail_next_data_path: Option<protocol::DataPath>,
    /// Per-queue one-shot trigger: when `tx_restart_triggers[idx]` is true,
    /// the next `tx_poll` call on queue `idx` returns `TxError::TryRestart(_)`.
    pub tx_restart_triggers: Vec<bool>,
    /// Sender for injecting arbitrary `EndpointAction`s into the endpoint's
    /// `wait_for_endpoint_action` path. Populated by `TestNicEndpoint::new`.
    pub endpoint_action_updater: Option<mesh::Sender<EndpointAction>>,
    /// The receive offloads each queue was started with.
    pub rx_offloads: Vec<net_backend::RxOffloadSupport>,
}

impl TestNicEndpointState {
    pub fn new() -> Arc<parking_lot::Mutex<Self>> {
        Arc::new(parking_lot::Mutex::new(Self {
            switch_gate: None,
            switch_started: Arc::new(event_listener::Event::new()),
            stopped: Arc::new(event_listener::Event::new()),
            use_vf: None,
            last_use_vf: None,
            vf_state: None,
            stop_endpoint_counter: 0,
            link_status_updater: None,
            queues: Vec::new(),
            sync_tx: true,
            complete_async_tx: false,
            tx_metadata: Vec::new(),
            tx_packets: Vec::new(),
            tx_submitted: Arc::new(event_listener::Event::new()),
            tx_completed: 0,
            tx_completed_event: Arc::new(event_listener::Event::new()),
            tx_ready_wakers: Vec::new(),
            fail_next_data_path: None,
            tx_restart_triggers: Vec::new(),
            endpoint_action_updater: None,
            rx_offloads: Vec::new(),
        }))
    }

    /// Helper: allow the backend to complete accepted asynchronous transmits.
    /// Wake waiting queues outside the state lock so completion polling can proceed.
    pub fn release_async_transmits(this: &Arc<parking_lot::Mutex<Self>>) {
        let wakers = {
            let mut state = this.lock();
            state.complete_async_tx = true;
            state
                .tx_ready_wakers
                .iter_mut()
                .filter_map(Option::take)
                .collect::<Vec<_>>()
        };
        for waker in wakers {
            waker.wake();
        }
    }

    pub fn update_link_status(this: &Arc<parking_lot::Mutex<Self>>, link_status: &[bool]) {
        let locked_self = this.lock();
        let link_status_updater = locked_self.link_status_updater.as_ref().unwrap();
        let status_vec = link_status.iter().copied().collect::<VecDeque<bool>>();
        link_status_updater.send(status_vec);
    }

    /// Send an RX packet on the given queue with default (no offload) metadata.
    pub fn send_rx(&self, queue_idx: usize, data: Vec<u8>) {
        let metadata = RxMetadata {
            len: data.len(),
            ..Default::default()
        };
        self.queues[queue_idx].send((data, metadata));
    }

    /// Send an RX packet on the given queue with explicit metadata.
    pub fn send_rx_with_metadata(&self, queue_idx: usize, data: Vec<u8>, metadata: RxMetadata) {
        self.queues[queue_idx].send((data, metadata));
    }

    /// Arm a one-shot trigger so the next `tx_poll` on `queue_idx` returns TryRestart.
    pub fn trigger_tx_restart(&mut self, queue_idx: usize) {
        assert!(
            queue_idx < self.tx_restart_triggers.len(),
            "trigger_tx_restart called before get_queues populated triggers"
        );
        self.tx_restart_triggers[queue_idx] = true;
    }
}

/// Helper: gate the next backend data-path switch so the test can hold it pending.
/// Return its release signal and a listener reporting when the switch starts.
fn pause_switch(
    state: &Arc<parking_lot::Mutex<TestNicEndpointState>>,
) -> (mesh::OneshotSender<()>, event_listener::EventListener) {
    let (release, gate) = mesh::oneshot();
    let mut state = state.lock();
    assert!(state.switch_gate.replace(gate).is_none());
    (release, state.switch_started.listen())
}

/// Helper: wait for a gated switch and verify that it has no early acknowledgement.
/// Release the backend only after the pending guest request is confirmed.
async fn resume_switch(
    channel: &mut TestNicChannel<'_>,
    release: mesh::OneshotSender<()>,
    started: event_listener::EventListener,
) {
    mesh::CancelContext::new()
        .with_timeout(Duration::from_millis(333))
        .until_cancelled(started)
        .await
        .expect("endpoint must accept the switch");
    assert!(
        channel.read_with(|_| ()).now_or_never().is_none(),
        "a pending backend switch must not be acknowledged"
    );
    release.send(());
}

struct TestNicEndpointInner {
    pub endpoint_state: Option<Arc<parking_lot::Mutex<TestNicEndpointState>>>,
}

impl TestNicEndpointInner {
    pub fn new(endpoint_state: Option<Arc<parking_lot::Mutex<TestNicEndpointState>>>) -> Self {
        Self { endpoint_state }
    }
}

struct TestNicEndpoint {
    inner: Arc<futures::lock::Mutex<TestNicEndpointInner>>,
    is_ordered: bool,
    tx_offload_support: TxOffloadSupport,
    multiqueue_support: MultiQueueSupport,
    link_status_rx: mesh::Receiver<VecDeque<bool>>,
    pending_link_status_updates: VecDeque<bool>,
    endpoint_action_rx: mesh::Receiver<EndpointAction>,
}

impl TestNicEndpoint {
    pub fn new(endpoint_state: Option<Arc<parking_lot::Mutex<TestNicEndpointState>>>) -> Self {
        let (link_status_tx, link_status_rx) = mesh::channel();
        let (endpoint_action_tx, endpoint_action_rx) = mesh::channel();
        if let Some(endpoint_state) = endpoint_state.as_ref() {
            let mut locked_state = endpoint_state.lock();
            locked_state.link_status_updater = Some(link_status_tx);
            locked_state.endpoint_action_updater = Some(endpoint_action_tx);
        }
        let inner = TestNicEndpointInner::new(endpoint_state);
        let tx_offload_support = TxOffloadSupport {
            ipv4_header: true,
            tcp: true,
            udp: true,
            tso: true,
            uso: false,
        };
        let multiqueue_support = MultiQueueSupport {
            max_queues: u16::MAX,
            indirection_table_size: 128,
        };
        Self {
            inner: Arc::new(futures::lock::Mutex::new(inner)),
            is_ordered: true,
            tx_offload_support,
            multiqueue_support,
            link_status_rx,
            pending_link_status_updates: VecDeque::new(),
            endpoint_action_rx,
        }
    }
}

impl InspectMut for TestNicEndpoint {
    fn inspect_mut(&mut self, _req: inspect::Request<'_>) {}
}

#[async_trait]
impl net_backend::Endpoint for TestNicEndpoint {
    fn endpoint_type(&self) -> &'static str {
        "TestNicEndpoint"
    }

    async fn get_queues(
        &mut self,
        config: Vec<QueueConfig>,
        _rss: Option<&net_backend::RssConfig<'_>>,
        queues: &mut Vec<Box<dyn net_backend::Queue>>,
    ) -> anyhow::Result<()> {
        queues.clear();
        let inner = self.inner.lock().await;
        let sync_tx = inner
            .endpoint_state
            .as_ref()
            .is_none_or(|s| s.lock().sync_tx);
        if let Some(endpoint_state) = &inner.endpoint_state {
            endpoint_state
                .lock()
                .rx_offloads
                .extend(config.iter().map(|config| config.enabled_rx_offloads));
        }
        let senders = config
            .into_iter()
            .enumerate()
            .map(|(queue_idx, config)| {
                let (tx, rx) = mesh::channel();
                queues.push(Box::new(TestNicQueue::new(
                    config,
                    rx,
                    sync_tx,
                    inner.endpoint_state.clone(),
                    queue_idx,
                )));
                tx
            })
            .collect::<Vec<_>>();

        if let Some(endpoint_state) = &inner.endpoint_state {
            let mut locked_data = endpoint_state.lock();
            locked_data.tx_restart_triggers = vec![false; senders.len()];
            locked_data.tx_ready_wakers = vec![None; senders.len()];
            locked_data.queues = senders;
        }
        Ok(())
    }

    async fn stop(&mut self) {
        let inner = self.inner.lock().await;
        if let Some(endpoint_state) = &inner.endpoint_state {
            let mut locked_data = endpoint_state.lock();
            locked_data.stop_endpoint_counter += 1;
            locked_data.stopped.notify(usize::MAX);
        }
    }

    fn is_ordered(&self) -> bool {
        self.is_ordered
    }

    fn tx_offload_support(&self) -> TxOffloadSupport {
        self.tx_offload_support
    }

    fn multiqueue_support(&self) -> MultiQueueSupport {
        self.multiqueue_support
    }

    async fn get_data_path_to_guest_vf(&self) -> anyhow::Result<bool> {
        let locked_inner = self.inner.lock().await;
        let endpoint_state = locked_inner.endpoint_state.as_ref().unwrap();
        let locked_data = endpoint_state.lock();
        match locked_data.last_use_vf {
            Some(to_guest) => Ok(to_guest),
            None => Err(anyhow::anyhow!("Last data path state not set")),
        }
    }

    async fn set_data_path_to_guest_vf(&self, use_vf: bool) -> anyhow::Result<()> {
        tracing::info!(use_vf, "set_data_path_to_guest_vf");
        let inner = self.inner.clone();
        let (gate, fail) = {
            let locked_inner = inner.lock().await;
            let endpoint_state = locked_inner.endpoint_state.as_ref().unwrap();
            let mut locked_data = endpoint_state.lock();
            if locked_data
                .vf_state
                .as_ref()
                .is_none_or(|vf_state| vf_state.is_ready())
            {
                let target = if use_vf {
                    protocol::DataPath::VF
                } else {
                    protocol::DataPath::SYNTHETIC
                };
                let fail = locked_data.fail_next_data_path == Some(target);
                if fail {
                    locked_data.fail_next_data_path = None;
                } else {
                    locked_data.use_vf = Some(use_vf);
                    locked_data.last_use_vf = Some(use_vf);
                }
                let gate = locked_data.switch_gate.take();
                locked_data.switch_started.notify(usize::MAX);
                (gate, fail)
            } else {
                if use_vf {
                    anyhow::bail!("VF not ready");
                } else {
                    // VF not available, but switching away from using it.
                    return Ok(());
                }
            }
        };
        if let Some(gate) = gate {
            gate.await.unwrap();
        }
        if fail {
            anyhow::bail!("injected data path switch failure");
        }
        Ok(())
    }

    async fn wait_for_endpoint_action(&mut self) -> EndpointAction {
        let pending = &mut self.pending_link_status_updates;
        let link_rx = &mut self.link_status_rx;
        let action_rx = &mut self.endpoint_action_rx;
        let link = async {
            if pending.is_empty() {
                pending.append(&mut link_rx.select_next_some().await);
            }
            EndpointAction::LinkStatusNotify(pending.pop_front().unwrap())
        };
        let action = action_rx.select_next_some();
        (link, action).race().await
    }
}

#[derive(InspectMut)]
struct TestNicQueue {
    #[inspect(skip)]
    rx_ids: VecDeque<RxId>,
    #[inspect(skip)]
    rx: mesh::Receiver<(Vec<u8>, RxMetadata)>,
    #[inspect(skip)]
    endpoint_state: Option<Arc<parking_lot::Mutex<TestNicEndpointState>>>,
    #[inspect(skip)]
    next_rx_packet: Option<(Vec<u8>, RxMetadata)>,
    sync_tx: bool,
    #[inspect(skip)]
    pending_tx: VecDeque<TxId>,
    queue_idx: usize,
}

impl TestNicQueue {
    pub fn new(
        _config: QueueConfig,
        rx: mesh::Receiver<(Vec<u8>, RxMetadata)>,
        sync_tx: bool,
        endpoint_state: Option<Arc<parking_lot::Mutex<TestNicEndpointState>>>,
        queue_idx: usize,
    ) -> Self {
        Self {
            rx_ids: VecDeque::new(),
            rx,
            endpoint_state,
            next_rx_packet: None,
            sync_tx,
            pending_tx: VecDeque::new(),
            queue_idx,
        }
    }
}

impl NetQueue for TestNicQueue {
    fn poll_ready(&mut self, cx: &mut Context<'_>, _pool: &mut dyn BufferAccess) -> Poll<()> {
        if let Some(state) = &self.endpoint_state {
            let mut state = state.lock();
            state.tx_ready_wakers[self.queue_idx] = Some(cx.waker().clone());
            if state.complete_async_tx && !self.pending_tx.is_empty() {
                return Poll::Ready(());
            }
        }
        if self.rx_ids.is_empty() {
            return Poll::Pending;
        }
        if self.next_rx_packet.is_none() {
            let recv = std::pin::pin!(self.rx.recv());
            match std::task::ready!(recv.poll(cx)) {
                Ok(packet) => {
                    self.next_rx_packet = Some(packet);
                }
                Err(err) => {
                    tracing::error!(?err, "Error receiving packet");
                    return Poll::Pending;
                }
            }
        }
        Poll::Ready(())
    }

    fn rx_avail(&mut self, _pool: &mut dyn BufferAccess, done: &[RxId]) {
        self.rx_ids.extend(done);
    }

    fn rx_poll(
        &mut self,
        pool: &mut dyn BufferAccess,
        packets: &mut [RxId],
    ) -> anyhow::Result<usize> {
        if packets.is_empty() || self.rx_ids.is_empty() {
            return Ok(0);
        }

        if self.next_rx_packet.is_none() {
            self.next_rx_packet = self.rx.try_recv().ok();
        }

        if let Some((packet, metadata)) = self.next_rx_packet.take() {
            assert!(!packet.is_empty(), "test RX packets must not be empty");
            assert_eq!(
                metadata.len,
                packet.len(),
                "RxMetadata.len must match actual packet length"
            );
            let rx_id = self.rx_ids.pop_front().unwrap();
            assert!(
                packet.len() <= pool.capacity(rx_id) as usize,
                "test RX packet exceeds buffer capacity"
            );
            tracing::info!(
                rx_id = rx_id.0,
                len = packet.len(),
                "returning packet on receive path"
            );
            pool.write_packet(rx_id, &metadata, &packet);
            packets[0] = rx_id;
            Ok(1)
        } else {
            Ok(0)
        }
    }

    fn tx_avail(
        &mut self,
        pool: &mut dyn BufferAccess,
        packets: &[TxSegment],
    ) -> anyhow::Result<(bool, usize)> {
        if let Some(endpoint_state) = &self.endpoint_state {
            let mut endpoint_state = endpoint_state.lock();
            endpoint_state
                .tx_metadata
                .extend(packets.iter().filter_map(|packet| {
                    if let net_backend::TxSegmentType::Head(metadata) = &packet.ty {
                        Some(metadata.clone())
                    } else {
                        None
                    }
                }));
            let mut remaining = packets;
            while !remaining.is_empty() {
                let (metadata, segments, rest) = net_backend::next_packet(remaining);
                let mut bytes = Vec::new();
                for segment in segments {
                    let start = bytes.len();
                    bytes.resize(start + segment.len as usize, 0);
                    pool.guest_memory()
                        .read_at(segment.gpa, &mut bytes[start..])
                        .unwrap();
                }
                assert_eq!(bytes.len(), metadata.len as usize);
                endpoint_state.tx_packets.push(bytes);
                remaining = rest;
            }
            endpoint_state.tx_submitted.notify(usize::MAX);
        }
        if !self.sync_tx {
            self.pending_tx.extend(packets.iter().filter_map(|packet| {
                if let net_backend::TxSegmentType::Head(metadata) = &packet.ty {
                    Some(metadata.id)
                } else {
                    None
                }
            }));
        }
        Ok((self.sync_tx, packets.len()))
    }

    fn tx_poll(
        &mut self,
        _pool: &mut dyn BufferAccess,
        done: &mut [TxId],
    ) -> Result<usize, TxError> {
        if let Some(endpoint_state) = &self.endpoint_state {
            let mut locked = endpoint_state.lock();
            if locked
                .tx_restart_triggers
                .get(self.queue_idx)
                .copied()
                .unwrap_or(false)
            {
                locked.tx_restart_triggers[self.queue_idx] = false;
                return Err(TxError::TryRestart(anyhow::anyhow!(
                    "test-injected tx_poll restart on queue {}",
                    self.queue_idx
                )));
            }
            if locked.complete_async_tx {
                let count = self.pending_tx.len().min(done.len());
                for (destination, id) in done.iter_mut().zip(self.pending_tx.drain(..count)) {
                    *destination = id;
                }
                locked.tx_completed += count;
                locked.tx_completed_event.notify(usize::MAX);
                return Ok(count);
            }
        }
        Ok(0)
    }
}

struct TestNicDevice {
    pub driver: DefaultDriver,
    pub mock_vmbus: MockVmbus,
    pub offer_input: OfferInput,
    pub next_avail_guest_page: usize,
    pub next_avail_gpadl_id: u32,
    channel: ChannelHandle<Nic>,
}

impl TestNicDevice {
    pub async fn new(driver: &DefaultDriver) -> Self {
        let mock_vmbus = MockVmbus::new();
        Self::new_with_vmbus(driver, mock_vmbus).await
    }

    pub async fn new_with_vmbus(driver: &DefaultDriver, mock_vmbus: MockVmbus) -> Self {
        let builder = Nic::builder();
        let nic = builder.build(
            &VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone())),
            Guid::new_random(),
            Box::new(NullEndpoint::new()),
            [1, 2, 3, 4, 5, 6].into(),
            0,
        );
        Self::new_with_nic_and_vmbus(driver, mock_vmbus, nic).await
    }

    pub async fn new_with_nic(driver: &DefaultDriver, nic: Nic) -> Self {
        let mock_vmbus = MockVmbus::new();
        Self::new_with_nic_and_vmbus(driver, mock_vmbus, nic).await
    }

    pub async fn new_with_nic_and_vmbus(
        driver: &DefaultDriver,
        mock_vmbus: MockVmbus,
        nic: Nic,
    ) -> Self {
        let channel = offer_channel(driver, &mock_vmbus, nic)
            .await
            .expect("successful init");

        let offer_input = mock_vmbus.child_info.lock().await.pop().unwrap();

        Self {
            driver: driver.clone(),
            mock_vmbus,
            offer_input,
            next_avail_guest_page: 0,
            next_avail_gpadl_id: 1,
            channel,
        }
    }

    pub async fn revoke_and_new(self) -> Self {
        let mut subchannels = self.mock_vmbus.child_info.lock().await;
        for idx in 1..subchannels.len() + 1 {
            self.send_to_channel(idx as u32, ChannelRequest::Close, (), |_| {
                ChannelResponse::Close
            })
            .await
            .expect("Close request successful");
        }
        subchannels.clear();
        drop(subchannels);

        self.send_to_channel(0, ChannelRequest::Close, (), |_| ChannelResponse::Close)
            .await
            .expect("Close request successful");

        drop(self.offer_input);
        let nic = mesh::CancelContext::new()
            .with_timeout(Duration::from_millis(333))
            .until_cancelled(self.channel.revoke())
            .await
            .unwrap()
            .unwrap();

        Self::new_with_nic_and_vmbus(&self.driver, self.mock_vmbus, nic).await
    }

    pub fn reserve_guest_pages(&mut self, page_count: usize) -> (GpadlId, Vec<u64>) {
        if page_count > self.mock_vmbus.available_guest_pages - self.next_avail_guest_page {
            panic!(
                "Not enough guest pages available -- need to increase the count to at least {}",
                self.next_avail_guest_page + page_count
            );
        }

        let page_array: Vec<u64> = (self.next_avail_guest_page
            ..self.next_avail_guest_page + page_count + 1)
            .map(|e| {
                if e == self.next_avail_guest_page {
                    (page_count * PAGE_SIZE) as u64
                } else {
                    e as u64 - 1
                }
            })
            .collect();

        let result = (GpadlId(self.next_avail_gpadl_id), page_array);
        self.next_avail_guest_page += page_count;
        self.next_avail_gpadl_id += 1;
        result
    }

    pub async fn add_guest_pages(&mut self, page_count: usize) -> (GpadlId, Vec<u64>) {
        let (id, page_array) = self.reserve_guest_pages(page_count);
        let gpadl_response = self
            .send_to_channel(
                0,
                ChannelRequest::Gpadl,
                GpadlRequest {
                    id,
                    count: 1,
                    buf: page_array.clone(),
                },
                ChannelResponse::Gpadl,
            )
            .await
            .expect("Gpadl request successful");

        if let ChannelResponse::Gpadl(response) = gpadl_response {
            assert_eq!(response, true);
        } else {
            panic!("Unexpected return value");
        }

        (id, page_array)
    }

    async fn send_to_channel<I: 'static + Send, R: 'static + Send>(
        &self,
        idx: u32,
        req: impl FnOnce(Rpc<I, R>) -> ChannelRequest,
        input: I,
        f: impl 'static + Send + FnOnce(R) -> ChannelResponse,
    ) -> Result<ChannelResponse, RpcError> {
        if idx == 0 {
            self.offer_input.request_send.call(req, input).await.map(f)
        } else {
            let idx = idx as usize - 1;
            let child_info = self.mock_vmbus.child_info.lock().await;
            (*child_info)[idx]
                .request_send
                .call(req, input)
                .await
                .map(f)
        }
    }

    /// Helper: allocate GPADL-backed ring pages for a fresh channel open.
    /// Clear mapped pages so unread packets do not leak across channel opens.
    async fn add_ring_pages(&mut self, page_count: usize) -> (GpadlId, Vec<u64>) {
        let (id, pages) = self.add_guest_pages(page_count).await;
        // A fresh open must not inherit unread packets from reused guest pages.
        for &page in &pages[1..] {
            self.mock_vmbus
                .memory
                .fill_at(page * PAGE_SIZE as u64, 0, PAGE_SIZE)
                .unwrap();
        }
        (id, pages)
    }

    async fn connect_vmbus_channel(&mut self) -> TestNicChannel<'_> {
        self.connect_vmbus_channel_with_tx_ring_pages(2).await
    }

    /// Helper: open the primary VMBus channel with a caller-sized guest transmit ring.
    /// Keep the guest receive ring at its normal size while varying transmit capacity.
    async fn connect_vmbus_channel_with_tx_ring_pages(
        &mut self,
        tx_ring_pages: u32,
    ) -> TestNicChannel<'_> {
        let gpadl_map = GpadlMap::new();
        let (ring_gpadl_id, page_array) = self.add_ring_pages(tx_ring_pages as usize + 2).await;
        gpadl_map.add(
            ring_gpadl_id,
            MultiPagedRangeBuf::from_range_buffer(1, page_array).unwrap(),
        );

        let host_to_guest_event = Arc::new(SlimEvent::new());
        let host_to_guest_interrupt = {
            let event = host_to_guest_event.clone();
            Interrupt::from_fn(move || event.signal())
        };

        let open_request = OpenRequest {
            // Channel open-specific data.
            open_data: OpenData {
                target_vp: Some(0),
                ring_offset: tx_ring_pages,
                ring_gpadl_id,
                event_flag: 1,
                connection_id: 1,
                user_data: UserDefinedData::new_zeroed(),
            },
            // The interrupt used to signal the guest.
            interrupt: host_to_guest_interrupt,
            use_confidential_ring: false,
            use_confidential_external_memory: false,
            is_external_memory_pinned: false,
        };

        let mem = self.mock_vmbus.memory.clone();
        let guest_to_host_interrupt = self.offer_input.event.clone();
        // Advertise guest ring features before the host handles the open.
        let channel = TestNicChannel::new(
            self,
            &mem,
            gpadl_map,
            open_request.open_data,
            host_to_guest_event,
            guest_to_host_interrupt,
        );
        let open_response = channel
            .nic
            .send_to_channel(0, ChannelRequest::Open, open_request, ChannelResponse::Open)
            .await
            .expect("open successful");

        let ChannelResponse::Open(true) = open_response else {
            panic!("Unexpected return value");
        };

        channel
    }

    async fn connect_vmbus_subchannel(&mut self, idx: u32) -> TestNicSubchannel {
        let gpadl_map = GpadlMap::new();
        let (ring_gpadl_id, page_array) = self.add_ring_pages(4).await;
        gpadl_map.add(
            ring_gpadl_id,
            MultiPagedRangeBuf::from_range_buffer(1, page_array).unwrap(),
        );

        let host_to_guest_event = Arc::new(SlimEvent::new());
        let host_to_guest_interrupt = {
            let event = host_to_guest_event.clone();
            Interrupt::from_fn(move || event.signal())
        };

        let open_request = OpenRequest {
            // Channel open-specific data.
            open_data: OpenData {
                target_vp: Some(idx),
                ring_offset: 2,
                ring_gpadl_id,
                event_flag: 1,
                connection_id: 1,
                user_data: UserDefinedData::new_zeroed(),
            },
            // The interrupt used to signal the guest.
            interrupt: host_to_guest_interrupt,
            use_confidential_ring: false,
            use_confidential_external_memory: false,
            is_external_memory_pinned: false,
        };

        let open_response = self
            .send_to_channel(
                idx,
                ChannelRequest::Open,
                open_request,
                ChannelResponse::Open,
            )
            .await
            .expect("open successful");

        let ChannelResponse::Open(true) = open_response else {
            panic!("Unexpected return value");
        };

        let guest_to_host_interrupt = self.mock_vmbus.child_info.lock().await[idx as usize - 1]
            .event
            .clone();
        TestNicSubchannel::new(
            &self.mock_vmbus.memory,
            gpadl_map,
            ring_gpadl_id,
            host_to_guest_event,
            guest_to_host_interrupt,
        )
    }

    pub fn start_vmbus_channel(&mut self) {
        self.channel.start();
    }

    pub async fn stop_vmbus_channel(&mut self) {
        mesh::CancelContext::new()
            .with_timeout(Duration::from_millis(333))
            .until_cancelled(self.channel.stop())
            .await
            .unwrap();
    }

    pub async fn retarget_vp(&self, vp: u32) {
        let modify_request = ModifyRequest::TargetVp { target_vp: vp };
        let send_request = self.send_to_channel(
            0,
            ChannelRequest::Modify,
            modify_request,
            ChannelResponse::Modify,
        );
        let modify_response = mesh::CancelContext::new()
            .with_timeout(Duration::from_millis(333))
            .until_cancelled(send_request)
            .await
            .expect("response received")
            .expect("modify successful");

        assert!(matches!(modify_response, ChannelResponse::Modify(0)));
    }

    pub async fn save(&mut self) -> anyhow::Result<Option<SavedStateBlob>> {
        mesh::CancelContext::new()
            .with_timeout(Duration::from_millis(333))
            .until_cancelled(self.channel.save())
            .await
            .unwrap()
    }

    pub async fn restore(
        &mut self,
        buffer: SavedStateBlob,
        gpadl_map: Arc<GpadlMap>,
        open_data: OpenData,
        next_avail_guest_page: usize,
        next_avail_gpadl_id: u32,
        host_to_guest_interrupt: Interrupt,
    ) -> anyhow::Result<()> {
        // Restore the previous memory settings
        assert_eq!(self.next_avail_gpadl_id, 1);
        self.next_avail_gpadl_id = next_avail_gpadl_id;
        assert_eq!(self.next_avail_guest_page, 0);
        self.next_avail_guest_page = next_avail_guest_page;

        let gpadl_map_view = gpadl_map.view();
        let gpadl_map_contents = (1..next_avail_gpadl_id)
            .filter_map(|i| {
                let gpadl_id = GpadlId(i);
                if let Ok(gpadl_view) = gpadl_map_view.map(gpadl_id) {
                    Some((gpadl_id, (*gpadl_view).clone()))
                } else {
                    None
                }
            })
            .collect::<Vec<(GpadlId, MultiPagedRangeBuf)>>();

        mesh::CancelContext::new()
            .with_timeout(Duration::from_millis(1000))
            .until_cancelled(async {
                let restore = std::pin::pin!(self.channel.restore(buffer));
                let mut restore = restore.fuse();
                loop {
                    futures::select! {
                        result = restore => break result,
                        request = self.offer_input.server_request_recv.select_next_some() => {
                            match request {
                                vmbus_channel::bus::ChannelServerRequest::Restore(rpc) => {
                                    let gpadls = gpadl_map_contents.iter().map(|(gpadl_id, pages)| {
                                        vmbus_channel::bus::RestoredGpadl {
                                            request: GpadlRequest {
                                                id: *gpadl_id,
                                                count: 1,
                                                buf: pages.range_buffer().to_vec(),
                                            },
                                            accepted: true,
                                        }
                                    }).collect::<Vec<vmbus_channel::bus::RestoredGpadl>>();
                                    rpc.handle_sync(|_open| {
                                        Ok(vmbus_channel::bus::RestoreResult {
                                            open_request: Some(OpenRequest {
                                                open_data,
                                                interrupt: host_to_guest_interrupt.clone(),
                                                use_confidential_external_memory: false,
                                                use_confidential_ring: false,
                                                is_external_memory_pinned: false,
                                            }),
                                            gpadls,
                                        })
                                    })
                                }
                                vmbus_channel::bus::ChannelServerRequest::Revoke(_) => (),
                            }
                        }
                    }
                }
            })
            .await
            .unwrap()?;

        Ok(())
    }
}

struct TestNicSubchannel {
    queue: Queue<GpadlRingMem>,
    _transaction_id: u64,
    _gpadl_map: Arc<GpadlMap>,
    _channel_id: GpadlId,
    _host_to_guest_event: Arc<SlimEvent>,
    _guest_done: Arc<AtomicBool>,
}

impl TestNicSubchannel {
    pub fn new(
        mem: &GuestMemory,
        gpadl_map: Arc<GpadlMap>,
        channel_id: GpadlId,
        host_to_guest_event: Arc<SlimEvent>,
        guest_to_host_interrupt: Interrupt,
    ) -> Self {
        let guest_done = Arc::new(AtomicBool::new(false));
        let channel = gpadl_test_guest_channel(
            mem,
            &gpadl_map.clone().view(),
            channel_id,
            2,
            host_to_guest_event.clone(),
            guest_to_host_interrupt,
            guest_done.clone(),
        );
        let queue = Queue::new(channel).unwrap();
        Self {
            queue,
            _transaction_id: 1,
            _gpadl_map: gpadl_map,
            _channel_id: channel_id,
            _host_to_guest_event: host_to_guest_event,
            _guest_done: guest_done,
        }
    }
}

struct NvspMessage<T> {
    header: protocol::MessageHeader,
    data: T,
    padding: &'static [u8],
}

/// Helper: compare a complete NVSP reply with its expected type, payload and size.
/// Check padding bytes so layout regressions cannot hide behind field parsing.
fn assert_wire_message(
    mut reader: impl MemoryRead,
    message_type: u32,
    payload: &[u8],
    size: usize,
) {
    let mut expected = message_type.to_le_bytes().to_vec();
    expected.extend_from_slice(payload);
    expected.resize(size, 0);
    assert_eq!(reader.len(), size);
    let mut received = vec![0; size];
    reader.read(&mut received).unwrap();
    assert_eq!(received, expected);
}

impl<T: IntoBytes + Immutable + KnownLayout> NvspMessage<T> {
    fn payload(&self) -> [&[u8]; 3] {
        [self.header.as_bytes(), self.data.as_bytes(), self.padding]
    }
}

/// Helper: validate a typed NVSP transmit completion for a specific transaction.
/// Check its requested status and the complete padded wire layout.
fn assert_transmit_status(
    packet: &IncomingPacket<'_, GpadlRingMem>,
    transaction_id: u64,
    status: protocol::Status,
) {
    let IncomingPacket::Completion(completion) = packet else {
        panic!("expected transmit completion");
    };
    assert_eq!(completion.transaction_id(), transaction_id);
    assert_wire_message(
        completion.reader(),
        protocol::MESSAGE1_TYPE_SEND_RNDIS_PACKET_COMPLETE,
        protocol::Message1SendRndisPacketComplete { status }.as_bytes(),
        EXPECTED_LEGACY_NVSP_WIRE_SIZE,
    );
}

struct TestNicChannel<'a> {
    pub mtu: u32,
    nic: &'a mut TestNicDevice,
    queue: Queue<GpadlRingMem>,
    transaction_id: u64,
    gpadl_map: Arc<GpadlMap>,
    recv_buf_id: GpadlId,
    send_buf_id: GpadlId,
    send_offset: usize,
    open_data: OpenData,
    host_to_guest_event: Arc<SlimEvent>,
    subchannels: HashMap<u32, TestNicSubchannel>,
    _guest_done: Arc<AtomicBool>,
}

impl<'a> TestNicChannel<'a> {
    pub fn new(
        nic: &'a mut TestNicDevice,
        mem: &GuestMemory,
        gpadl_map: Arc<GpadlMap>,
        open_data: OpenData,
        host_to_guest_event: Arc<SlimEvent>,
        guest_to_host_interrupt: Interrupt,
    ) -> Self {
        let guest_done = Arc::new(AtomicBool::new(false));
        let channel = gpadl_test_guest_channel(
            mem,
            &gpadl_map.clone().view(),
            open_data.ring_gpadl_id,
            open_data.ring_offset,
            host_to_guest_event.clone(),
            guest_to_host_interrupt,
            guest_done.clone(),
        );
        let queue = Queue::new(channel).unwrap();
        Self {
            mtu: DEFAULT_MTU,
            nic,
            queue,
            transaction_id: 1,
            gpadl_map,
            recv_buf_id: GpadlId(0),
            send_buf_id: GpadlId(0),
            send_offset: 0,
            open_data,
            host_to_guest_event,
            subchannels: HashMap::new(),
            _guest_done: guest_done,
        }
    }

    pub async fn read_with_timeout<F, R>(&mut self, timeout: Duration, f: F) -> Result<R, ()>
    where
        F: FnOnce(&IncomingPacket<'_, GpadlRingMem>) -> R,
    {
        let (mut reader, _) = self.queue.split();
        let packet = mesh::CancelContext::new()
            .with_timeout(timeout)
            .until_cancelled(reader.read())
            .await
            .map_err(drop)?
            .unwrap();
        Ok(f(&packet))
    }

    pub async fn read_subchannel_with_timeout<F, R>(
        &mut self,
        idx: u32,
        timeout: Duration,
        f: F,
    ) -> Result<R, ()>
    where
        F: FnOnce(&IncomingPacket<'_, GpadlRingMem>) -> R,
    {
        if idx == 0 {
            return self.read_with_timeout(timeout, f).await;
        }

        let (mut reader, _) = self.subchannels.get_mut(&idx).unwrap().queue.split();
        let packet = mesh::CancelContext::new()
            .with_timeout(timeout)
            .until_cancelled(reader.read())
            .await
            .map_err(drop)?
            .unwrap();
        Ok(f(&packet))
    }

    pub async fn read_with<F, R>(&mut self, f: F) -> Result<R, ()>
    where
        F: FnOnce(&IncomingPacket<'_, GpadlRingMem>) -> R,
    {
        self.read_with_timeout(Duration::from_millis(333), f).await
    }

    pub async fn read_subchannel_with<F, R>(&mut self, idx: u32, f: F) -> Result<R, ()>
    where
        F: FnOnce(&IncomingPacket<'_, GpadlRingMem>) -> R,
    {
        self.read_subchannel_with_timeout(idx, Duration::from_millis(333), f)
            .await
    }

    pub fn rndis_message_parser(&self) -> RndisMessageParser {
        RndisMessageParser::new(
            self.nic.mock_vmbus.memory.clone(),
            self.gpadl_map.clone(),
            self.recv_buf_id,
        )
    }

    pub async fn read_rndis_control_message_with_timeout<T>(
        &mut self,
        message_type: u32,
        timeout: Duration,
    ) -> Option<T>
    where
        T: IntoBytes + FromBytes + Immutable + KnownLayout,
    {
        let parser = self.rndis_message_parser();
        let mut transaction_id = None;
        let message = self
            .read_with_timeout(timeout, |packet| {
                match packet {
                    IncomingPacket::Data(data) => {
                        let (rndis_header, external_ranges) = parser.parse_control_message(data);
                        // Verify message_type matches caller expectations
                        assert_eq!(rndis_header.message_type, message_type);

                        transaction_id = data.transaction_id();
                        Some(parser.get(&external_ranges))
                    }
                    _ => panic!("Unexpected packet!"),
                }
            })
            .await
            .or_else(|_| Ok::<Option<T>, ()>(None))
            .unwrap();

        if let Some(transaction_id) = transaction_id {
            // Complete message
            let message = NvspMessage {
                header: protocol::MessageHeader {
                    message_type: protocol::MESSAGE1_TYPE_SEND_RNDIS_PACKET_COMPLETE,
                },
                data: protocol::Message1SendRndisPacketComplete {
                    status: protocol::Status::SUCCESS,
                },
                padding: &[],
            };
            self.queue
                .split()
                .1
                .try_write(&OutgoingPacket {
                    transaction_id,
                    packet_type: OutgoingPacketType::Completion,
                    payload: &message.payload(),
                })
                .unwrap();
        }

        message
    }

    pub async fn read_rndis_control_message<T>(&mut self, message_type: u32) -> Option<T>
    where
        T: IntoBytes + FromBytes + Immutable + KnownLayout,
    {
        self.read_rndis_control_message_with_timeout(message_type, Duration::from_millis(333))
            .await
    }

    pub async fn read_rndis_packet_complete_message_with_timeout(
        &mut self,
        timeout: Duration,
    ) -> Option<protocol::Message1SendRndisPacketComplete> {
        self.read_with_timeout(timeout, |packet| match packet {
            IncomingPacket::Completion(completion) => {
                let mut reader = completion.reader();
                let header: protocol::MessageHeader = reader.read_plain().unwrap();
                assert_eq!(
                    header.message_type,
                    protocol::MESSAGE1_TYPE_SEND_RNDIS_PACKET_COMPLETE
                );
                let completion_data: protocol::Message1SendRndisPacketComplete =
                    reader.read_plain().unwrap();
                Some(completion_data)
            }
            _ => panic!("Unexpected packet!"),
        })
        .await
        .unwrap_or(None)
    }

    pub async fn read_rndis_packet_complete_message(
        &mut self,
    ) -> Option<protocol::Message1SendRndisPacketComplete> {
        self.read_rndis_packet_complete_message_with_timeout(Duration::from_millis(333))
            .await
    }

    pub async fn write(&mut self, packet: OutgoingPacket<'_, '_>) {
        let (_, mut writer) = self.queue.split();
        writer.write(packet).await.unwrap();
    }

    pub async fn write_subchannel(&mut self, idx: u32, packet: OutgoingPacket<'_, '_>) {
        if idx == 0 {
            return self.write(packet).await;
        }

        let (_, mut writer) = self.subchannels.get_mut(&idx).unwrap().queue.split();
        writer.write(packet).await.unwrap();
    }

    pub async fn send_initialize_message_with_version(&mut self, version: Version) {
        let message = NvspMessage {
            header: protocol::MessageHeader {
                message_type: protocol::MESSAGE_TYPE_INIT,
            },
            data: protocol::MessageInit {
                protocol_version: version as u32,
                protocol_version2: version as u32,
            },
            padding: &[],
        };
        self.write(OutgoingPacket {
            transaction_id: self.transaction_id,
            packet_type: OutgoingPacketType::InBandWithCompletion,
            payload: &message.payload(),
        })
        .await;
        self.transaction_id += 1;
        let transaction_id = self.transaction_id - 1;
        self.read_with(|packet| match packet {
            IncomingPacket::Completion(completion) => {
                assert_eq!(completion.transaction_id(), transaction_id);
                assert_wire_message(
                    completion.reader(),
                    protocol::MESSAGE_TYPE_INIT_COMPLETE,
                    protocol::MessageInitComplete {
                        deprecated: if version == Version::V1 { 2 } else { u32::MAX },
                        maximum_mdl_chain_length: 34,
                        status: protocol::Status::SUCCESS,
                    }
                    .as_bytes(),
                    EXPECTED_LEGACY_NVSP_WIRE_SIZE,
                );
            }
            _ => panic!("Unexpected packet"),
        })
        .await
        .expect("completion message");
    }

    pub async fn send_initialize_message(&mut self) {
        self.send_initialize_message_with_version(Version::V5).await;
    }

    pub async fn send_ndis_config_message(
        &mut self,
        capabilities: protocol::NdisConfigCapabilities,
    ) {
        let message = NvspMessage {
            header: protocol::MessageHeader {
                message_type: protocol::MESSAGE2_TYPE_SEND_NDIS_CONFIG,
            },
            data: protocol::Message2SendNdisConfig {
                mtu: self.mtu,
                reserved: 0,
                capabilities,
            },
            padding: &[],
        };
        self.write(OutgoingPacket {
            transaction_id: self.transaction_id,
            packet_type: OutgoingPacketType::InBandWithCompletion,
            payload: &message.payload(),
        })
        .await;
        self.transaction_id += 1;
        self.read_with(|packet| match packet {
            IncomingPacket::Completion(_) => (),
            _ => panic!("Unexpected packet"),
        })
        .await
        .expect("completion message");
    }

    pub async fn send_ndis_version_message(&mut self) {
        let message = NvspMessage {
            header: protocol::MessageHeader {
                message_type: protocol::MESSAGE1_TYPE_SEND_NDIS_VERSION,
            },
            data: protocol::Message1SendNdisVersion {
                ndis_major_version: 6,
                ndis_minor_version: 30,
            },
            padding: &[],
        };
        self.write(OutgoingPacket {
            transaction_id: self.transaction_id,
            packet_type: OutgoingPacketType::InBandWithCompletion,
            payload: &message.payload(),
        })
        .await;
        self.transaction_id += 1;
        self.read_with(|packet| match packet {
            IncomingPacket::Completion(_) => (),
            _ => panic!("Unexpected packet"),
        })
        .await
        .expect("completion message");
    }

    /// Helper: register a receive GPADL sized for the configured MTU and channels.
    /// Prepare valid shared memory without sending the receive-buffer request.
    async fn prepare_receive_buffer_gpadl(&mut self, max_subchannels: usize) -> GpadlId {
        // Need room for reserved control channel packets and at least one
        // additional packet per channel.
        let mtu = if (MIN_MTU..=MAX_MTU).contains(&self.mtu) {
            self.mtu
        } else {
            DEFAULT_MTU
        };
        let min_buffer_pages = ((RX_RESERVED_CONTROL_BUFFERS as usize + 1 + max_subchannels)
            * sub_allocation_size_for_mtu(mtu) as usize)
            .div_ceil(PAGE_SIZE);
        let (gpadl_handle, page_array) = self.nic.add_guest_pages(min_buffer_pages).await;
        let recv_range = MultiPagedRangeBuf::from_range_buffer(1, page_array).unwrap();
        self.gpadl_map.add(gpadl_handle, recv_range);
        self.recv_buf_id = gpadl_handle;
        gpadl_handle
    }

    pub async fn send_receive_buffer_message(&mut self, max_subchannels: usize) {
        let gpadl_handle = self.prepare_receive_buffer_gpadl(max_subchannels).await;
        let message = NvspMessage {
            header: protocol::MessageHeader {
                message_type: protocol::MESSAGE1_TYPE_SEND_RECEIVE_BUFFER,
            },
            data: protocol::Message1SendReceiveBuffer {
                gpadl_handle,
                id: 0,
                reserved: 0,
            },
            padding: &[],
        };
        self.write(OutgoingPacket {
            transaction_id: self.transaction_id,
            packet_type: OutgoingPacketType::InBandWithCompletion,
            payload: &message.payload(),
        })
        .await;
        self.transaction_id += 1;
        self.read_with(|packet| match packet {
            IncomingPacket::Completion(completion) => {
                let mut reader = completion.reader();
                let header: protocol::MessageHeader = reader.read_plain().unwrap();
                assert_eq!(
                    header.message_type,
                    protocol::MESSAGE1_TYPE_SEND_RECEIVE_BUFFER_COMPLETE
                );
                let completion_data: protocol::Message1SendReceiveBufferComplete =
                    reader.read_plain().unwrap();
                assert_eq!(completion_data.status, protocol::Status::SUCCESS);
            }
            _ => panic!("Unexpected packet"),
        })
        .await
        .expect("completion message");
    }

    pub async fn send_send_buffer_message(&mut self) {
        let (gpadl_handle, page_array) = self.nic.add_guest_pages(1).await;
        let send_range = MultiPagedRangeBuf::from_range_buffer(1, page_array).unwrap();
        self.gpadl_map.add(gpadl_handle, send_range);
        self.send_buf_id = gpadl_handle;

        let message = NvspMessage {
            header: protocol::MessageHeader {
                message_type: protocol::MESSAGE1_TYPE_SEND_SEND_BUFFER,
            },
            data: protocol::Message1SendSendBuffer {
                gpadl_handle,
                id: 0,
                reserved: 0,
            },
            padding: &[],
        };
        self.write(OutgoingPacket {
            transaction_id: self.transaction_id,
            packet_type: OutgoingPacketType::InBandWithCompletion,
            payload: &message.payload(),
        })
        .await;
        self.transaction_id += 1;

        self.read_with(|packet| match packet {
            IncomingPacket::Completion(completion) => {
                let mut reader = completion.reader();
                let header: protocol::MessageHeader = reader.read_plain().unwrap();
                assert_eq!(
                    header.message_type,
                    protocol::MESSAGE1_TYPE_SEND_SEND_BUFFER_COMPLETE
                );
                let completion_data: protocol::Message1SendSendBufferComplete =
                    reader.read_plain().unwrap();
                assert_eq!(completion_data.status, protocol::Status::SUCCESS);
            }
            _ => panic!("Unexpected packet"),
        })
        .await
        .expect("completion message");
    }

    pub async fn initialize(
        &mut self,
        max_subchannels: usize,
        capabilities: protocol::NdisConfigCapabilities,
    ) {
        self.initialize_with_version(max_subchannels, capabilities, Version::V5)
            .await;
    }

    pub async fn initialize_with_version(
        &mut self,
        max_subchannels: usize,
        capabilities: protocol::NdisConfigCapabilities,
        version: Version,
    ) {
        self.send_initialize_message_with_version(version).await;
        self.send_ndis_config_message(capabilities).await;
        self.send_ndis_version_message().await;
        self.send_receive_buffer_message(max_subchannels).await;
        self.send_send_buffer_message().await;
    }

    pub async fn send_rndis_control_message_no_completion<
        T: IntoBytes + Immutable + KnownLayout,
    >(
        &mut self,
        message_type: u32,
        message: T,
        extra: &[u8],
    ) {
        let message_length = size_of::<rndisprot::MessageHeader>() + size_of::<T>() + extra.len();
        let mem = self.nic.mock_vmbus.memory.clone();
        let gpadl_view = self.gpadl_map.clone().view().map(self.send_buf_id).unwrap();
        let mut range = PagedRanges::new(&*gpadl_view);
        range.skip(self.send_offset);
        let mut buf_writer = range.writer(&mem);
        buf_writer
            .write(
                rndisprot::MessageHeader {
                    message_type,
                    message_length: message_length as u32,
                }
                .as_bytes(),
            )
            .unwrap();

        buf_writer.write(message.as_bytes()).unwrap();

        if !extra.is_empty() {
            buf_writer.write(extra).unwrap();
        }

        let message = NvspMessage {
            header: protocol::MessageHeader {
                message_type: protocol::MESSAGE1_TYPE_SEND_RNDIS_PACKET,
            },
            data: protocol::Message1SendRndisPacket {
                channel_type: protocol::CONTROL_CHANNEL_TYPE,
                send_buffer_section_index: 0xffffffff,
                send_buffer_section_size: 0,
            },
            padding: &[],
        };
        let gpadl_map_view = self.gpadl_map.clone().view().map(self.send_buf_id).unwrap();
        let gpa_range = gpadl_map_view
            .first()
            .unwrap()
            .subrange(self.send_offset, message_length);
        self.write(OutgoingPacket {
            transaction_id: self.transaction_id,
            packet_type: OutgoingPacketType::GpaDirect(&[gpa_range]),
            payload: &message.payload(),
        })
        .await;
        self.send_offset += message_length;
        self.transaction_id += 1;
    }

    pub async fn send_rndis_control_message<T: IntoBytes + Immutable + KnownLayout>(
        &mut self,
        message_type: u32,
        message: T,
        extra: &[u8],
    ) {
        self.send_rndis_control_message_no_completion(message_type, message, extra)
            .await;
        let transaction_id = self.transaction_id - 1;
        self.read_with(|packet| match packet {
            IncomingPacket::Completion(completion) => {
                assert_eq!(completion.transaction_id(), transaction_id);
                let mut reader = completion.reader();
                let header: protocol::MessageHeader = reader.read_plain().unwrap();
                assert_eq!(
                    header.message_type,
                    protocol::MESSAGE1_TYPE_SEND_RNDIS_PACKET_COMPLETE
                );
                let reply: protocol::Message1SendRndisPacketComplete = reader.read_plain().unwrap();
                assert_eq!(reply.status, protocol::Status::SUCCESS);
            }
            IncomingPacket::Data(data) => {
                let mut reader = data.reader();
                let header: protocol::MessageHeader = reader.read_plain().unwrap();
                panic!("Unexpected data packet {}", header.message_type);
            }
        })
        .await
        .expect("completion message");
    }

    pub async fn send_rndis_multiplepacket_no_completion<T: IntoBytes + Immutable + KnownLayout>(
        &mut self,
        messages: Vec<T>,
        extras: Vec<Vec<u8>>,
    ) {
        let mem = self.nic.mock_vmbus.memory.clone();
        let gpadl_view = self.gpadl_map.clone().view().map(self.send_buf_id).unwrap();
        let mut buf_writer = PagedRanges::new(&*gpadl_view).writer(&mem);
        let mut total_message_length = 0;

        for (message, extra) in messages.iter().zip(extras.iter()) {
            let message_length = size_of::<rndisprot::MessageHeader>()
                + size_of::<rndisprot::Packet>()
                + extra.len();
            total_message_length += message_length;

            buf_writer
                .write(
                    rndisprot::MessageHeader {
                        message_type: rndisprot::MESSAGE_TYPE_PACKET_MSG,
                        message_length: message_length as u32,
                    }
                    .as_bytes(),
                )
                .unwrap();

            buf_writer.write(message.as_bytes()).unwrap();
            buf_writer.write(extra.as_bytes()).unwrap();
        }

        let message = NvspMessage {
            header: protocol::MessageHeader {
                message_type: protocol::MESSAGE1_TYPE_SEND_RNDIS_PACKET,
            },
            data: protocol::Message1SendRndisPacket {
                channel_type: protocol::CONTROL_CHANNEL_TYPE,
                send_buffer_section_index: 0xffffffff,
                send_buffer_section_size: 0,
            },
            padding: &[],
        };
        let gpadl_map_view = self.gpadl_map.clone().view().map(self.send_buf_id).unwrap();
        let gpa_range = gpadl_map_view
            .first()
            .unwrap()
            .subrange(0, total_message_length);
        self.write(OutgoingPacket {
            transaction_id: self.transaction_id,
            packet_type: OutgoingPacketType::GpaDirect(&[gpa_range]),
            payload: &message.payload(),
        })
        .await;
        self.transaction_id += 1;
    }

    pub async fn send_rndis_packet_offload(
        &mut self,
        data: &[u8],
        tcp_checksum: bool,
        udp_checksum: bool,
        lso: bool,
    ) {
        assert!(lso || tcp_checksum || udp_checksum);
        assert!(!(lso && (tcp_checksum || udp_checksum)));

        if lso {
            const NORMAL_MTU: u32 = 1460; // 1500 MTU - 40 bytes (IP + TCP Headers). 8960 would be jumbo frames.
            self.send_rndis_lso_packet_with_mss(data, NORMAL_MTU).await;
        } else {
            const TCP_HEADER_OFFSET: u16 = 34; // Ethernet (14) + IPv4 (20)
            let checksum_info = rndisprot::TxTcpIpChecksumInfo::new_zeroed()
                .set_is_ipv4(true)
                .set_tcp_checksum(tcp_checksum)
                .set_udp_checksum(udp_checksum)
                .set_ip_header_checksum(true)
                .set_tcp_header_offset(TCP_HEADER_OFFSET);

            self.send_rndis_packet_with_info(
                data,
                rndisprot::PPI_TCP_IP_CHECKSUM,
                checksum_info.as_bytes(),
            )
            .await;
        }
    }

    pub async fn send_rndis_lso_packet_with_mss(&mut self, data: &[u8], maximum_segment_size: u32) {
        const TCP_HEADER_OFFSET: u32 = 34; // Ethernet (14) + IPv4 (20)
        let lso_info = rndisprot::TcpLsoInfo(
            maximum_segment_size | (TCP_HEADER_OFFSET << 20), // MSS in low 20 bits, TCP header offset in bits 20-29
        );
        self.send_rndis_packet_with_info(data, rndisprot::PPI_LSO, lso_info.as_bytes())
            .await;
    }

    async fn send_rndis_packet_with_info(&mut self, data: &[u8], info_type: u32, info: &[u8]) {
        let mem = self.nic.mock_vmbus.memory.clone();
        let gpadl_view = self.gpadl_map.clone().view().map(self.send_buf_id).unwrap();
        let mut buf_writer = PagedRanges::new(&*gpadl_view).writer(&mem);

        let per_packet_info_offset = size_of::<rndisprot::Packet>() as u32;
        let per_packet_info_length = (size_of::<rndisprot::PerPacketInfo>() + info.len()) as u32;

        let message_length = size_of::<rndisprot::MessageHeader>()
            + size_of::<rndisprot::Packet>()
            + per_packet_info_length as usize
            + data.len();

        // Write RNDIS packet message header
        buf_writer
            .write(
                rndisprot::MessageHeader {
                    message_type: rndisprot::MESSAGE_TYPE_PACKET_MSG,
                    message_length: message_length as u32,
                }
                .as_bytes(),
            )
            .unwrap();

        let packet = rndisprot::Packet {
            data_offset: per_packet_info_offset + per_packet_info_length,
            data_length: data.len() as u32,
            oob_data_offset: 0,
            oob_data_length: 0,
            num_oob_data_elements: 0,
            per_packet_info_offset,
            per_packet_info_length,
            vc_handle: 0,
            reserved: 0,
        };

        // Write RNDIS packet
        buf_writer.write(packet.as_bytes()).unwrap();

        buf_writer
            .write(
                rndisprot::PerPacketInfo {
                    size: per_packet_info_length,
                    typ: info_type,
                    per_packet_information_offset: size_of::<rndisprot::PerPacketInfo>() as u32,
                }
                .as_bytes(),
            )
            .unwrap();
        buf_writer.write(info).unwrap();

        // Write the packet data
        buf_writer.write(data).unwrap();

        let message = NvspMessage {
            header: protocol::MessageHeader {
                message_type: protocol::MESSAGE1_TYPE_SEND_RNDIS_PACKET,
            },
            data: protocol::Message1SendRndisPacket {
                channel_type: protocol::DATA_CHANNEL_TYPE,
                send_buffer_section_index: 0xffffffff,
                send_buffer_section_size: 0,
            },
            padding: &[],
        };

        let gpadl_map_view = self.gpadl_map.clone().view().map(self.send_buf_id).unwrap();
        let gpa_range = gpadl_map_view.first().unwrap().subrange(0, message_length);
        self.write(OutgoingPacket {
            transaction_id: self.transaction_id,
            packet_type: OutgoingPacketType::GpaDirect(&[gpa_range]),
            payload: &message.payload(),
        })
        .await;
        self.transaction_id += 1;
    }

    pub async fn send_rndis_packet_offload_with_vlan(
        &mut self,
        data: &[u8],
        tcp_checksum: bool,
        udp_checksum: bool,
        lso: bool,
        vlan_info: rndisprot::EthVlanInfo,
    ) {
        let mem = self.nic.mock_vmbus.memory.clone();
        let gpadl_view = self.gpadl_map.clone().view().map(self.send_buf_id).unwrap();
        let mut buf_writer = PagedRanges::new(&*gpadl_view).writer(&mem);

        assert!(lso || tcp_checksum || udp_checksum);
        let per_packet_info_offset = size_of::<rndisprot::Packet>() as u32;
        let mut per_packet_info_length = 0u32;
        if tcp_checksum || udp_checksum {
            per_packet_info_length += size_of::<rndisprot::PerPacketInfo>() as u32
                + size_of::<rndisprot::TxTcpIpChecksumInfo>() as u32;
            assert!(!lso);
        }
        if lso {
            per_packet_info_length += size_of::<rndisprot::PerPacketInfo>() as u32
                + size_of::<rndisprot::TcpLsoInfo>() as u32;
            assert!(!(tcp_checksum || udp_checksum));
        }
        per_packet_info_length += size_of::<rndisprot::PerPacketInfo>() as u32
            + size_of::<rndisprot::EthVlanInfo>() as u32;

        let message_length = size_of::<rndisprot::MessageHeader>()
            + size_of::<rndisprot::Packet>()
            + per_packet_info_length as usize
            + data.len();

        buf_writer
            .write(
                rndisprot::MessageHeader {
                    message_type: rndisprot::MESSAGE_TYPE_PACKET_MSG,
                    message_length: message_length as u32,
                }
                .as_bytes(),
            )
            .unwrap();

        let packet = rndisprot::Packet {
            data_offset: per_packet_info_offset + per_packet_info_length,
            data_length: data.len() as u32,
            oob_data_offset: 0,
            oob_data_length: 0,
            num_oob_data_elements: 0,
            per_packet_info_offset,
            per_packet_info_length,
            vc_handle: 0,
            reserved: 0,
        };

        buf_writer.write(packet.as_bytes()).unwrap();

        const VLAN_TCP_HEADER_OFFSET: u16 = 34; // Ethernet (14) + IPv4 (20); tag is in PPI only
        if tcp_checksum || udp_checksum {
            let checksum_info = rndisprot::TxTcpIpChecksumInfo::new_zeroed()
                .set_is_ipv4(true)
                .set_tcp_checksum(tcp_checksum)
                .set_udp_checksum(udp_checksum)
                .set_ip_header_checksum(true)
                .set_tcp_header_offset(VLAN_TCP_HEADER_OFFSET);

            buf_writer
                .write(
                    rndisprot::PerPacketInfo {
                        size: size_of::<rndisprot::PerPacketInfo>() as u32
                            + size_of::<rndisprot::TxTcpIpChecksumInfo>() as u32,
                        typ: rndisprot::PPI_TCP_IP_CHECKSUM,
                        per_packet_information_offset: size_of::<rndisprot::PerPacketInfo>() as u32,
                    }
                    .as_bytes(),
                )
                .unwrap();
            buf_writer.write(checksum_info.as_bytes()).unwrap();
        }

        if lso {
            const NORMAL_MTU: u32 = 1460;
            let lso_info =
                rndisprot::TcpLsoInfo(NORMAL_MTU | ((VLAN_TCP_HEADER_OFFSET as u32) << 20));

            buf_writer
                .write(
                    rndisprot::PerPacketInfo {
                        size: size_of::<rndisprot::PerPacketInfo>() as u32
                            + size_of::<rndisprot::TcpLsoInfo>() as u32,
                        typ: rndisprot::PPI_LSO,
                        per_packet_information_offset: size_of::<rndisprot::PerPacketInfo>() as u32,
                    }
                    .as_bytes(),
                )
                .unwrap();
            buf_writer.write(lso_info.as_bytes()).unwrap();
        }

        buf_writer
            .write(
                rndisprot::PerPacketInfo {
                    size: size_of::<rndisprot::PerPacketInfo>() as u32
                        + size_of::<rndisprot::EthVlanInfo>() as u32,
                    typ: rndisprot::PPI_VLAN,
                    per_packet_information_offset: size_of::<rndisprot::PerPacketInfo>() as u32,
                }
                .as_bytes(),
            )
            .unwrap();
        buf_writer.write(vlan_info.as_bytes()).unwrap();

        buf_writer.write(data).unwrap();

        let message = NvspMessage {
            header: protocol::MessageHeader {
                message_type: protocol::MESSAGE1_TYPE_SEND_RNDIS_PACKET,
            },
            data: protocol::Message1SendRndisPacket {
                channel_type: protocol::DATA_CHANNEL_TYPE,
                send_buffer_section_index: 0xffffffff,
                send_buffer_section_size: 0,
            },
            padding: &[],
        };

        let gpadl_map_view = self.gpadl_map.clone().view().map(self.send_buf_id).unwrap();
        let gpa_range = gpadl_map_view.first().unwrap().subrange(0, message_length);
        self.write(OutgoingPacket {
            transaction_id: self.transaction_id,
            packet_type: OutgoingPacketType::GpaDirect(&[gpa_range]),
            payload: &message.payload(),
        })
        .await;
        self.transaction_id += 1;
    }

    pub async fn allocate_subchannels(&mut self, count: u32) {
        let message = NvspMessage {
            header: protocol::MessageHeader {
                message_type: protocol::MESSAGE5_TYPE_SUB_CHANNEL,
            },
            data: protocol::Message5SubchannelRequest {
                operation: protocol::SubchannelOperation::ALLOCATE,
                num_sub_channels: count,
            },
            padding: &[],
        };
        self.write(OutgoingPacket {
            transaction_id: self.transaction_id,
            packet_type: OutgoingPacketType::InBandWithCompletion,
            payload: &message.payload(),
        })
        .await;
        self.transaction_id += 1;
        self.read_with(|packet| match packet {
            IncomingPacket::Completion(completion) => {
                let mut reader = completion.reader();
                let header: protocol::MessageHeader = reader.read_plain().unwrap();
                assert_eq!(header.message_type, protocol::MESSAGE5_TYPE_SUB_CHANNEL);
                let completion_data: protocol::Message5SubchannelComplete =
                    reader.read_plain().unwrap();
                assert_eq!(completion_data.status, protocol::Status::SUCCESS);
                assert_eq!(completion_data.num_sub_channels, count);
            }
            _ => panic!("Unexpected packet"),
        })
        .await
        .expect("subchannel allocation completion");
    }

    pub async fn connect_subchannel(&mut self, idx: u32) {
        self.subchannels
            .insert(idx, self.nic.connect_vmbus_subchannel(idx).await);
    }

    pub fn start(&mut self) {
        self.nic.start_vmbus_channel();
    }

    pub async fn stop(&mut self) {
        self.nic.stop_vmbus_channel().await;
    }

    pub async fn retarget_vp(&self, vp: u32) {
        self.nic.retarget_vp(vp).await;
    }

    pub async fn save(&mut self) -> anyhow::Result<Option<SavedStateBlob>> {
        self.nic.save().await
    }

    pub async fn restore(
        self,
        nic: &'_ mut TestNicDevice,
        buffer: SavedStateBlob,
    ) -> anyhow::Result<TestNicChannel<'_>> {
        let mem = self.nic.mock_vmbus.memory.clone();
        let guest_to_host_interrupt = nic.offer_input.event.clone();
        let host_to_guest_interrupt = {
            let event = self.host_to_guest_event.clone();
            Interrupt::from_fn(move || event.signal())
        };

        let gpadl_map = self.gpadl_map.clone();
        let open_data = self.open_data;
        let next_avail_guest_page = self.nic.next_avail_guest_page;
        let next_avail_gpadl_id = self.nic.next_avail_gpadl_id;

        nic.restore(
            buffer,
            gpadl_map.clone(),
            open_data,
            next_avail_guest_page,
            next_avail_gpadl_id,
            host_to_guest_interrupt,
        )
        .await?;

        Ok(TestNicChannel::new(
            nic,
            &mem,
            gpadl_map,
            open_data,
            self.host_to_guest_event,
            guest_to_host_interrupt,
        ))
    }
}

struct RndisMessageParser {
    mem: GuestMemory,
    buf: GpadlView,
}

impl RndisMessageParser {
    pub fn new(mem: GuestMemory, gpadl_map: Arc<GpadlMap>, buf_id: GpadlId) -> Self {
        Self {
            mem,
            buf: gpadl_map.clone().view().map(buf_id).unwrap(),
        }
    }

    pub fn parse_message(
        &self,
        data: &queue::DataPacket<'_, GpadlRingMem>,
        channel_type: u32,
    ) -> (rndisprot::MessageHeader, MultiPagedRangeBuf) {
        // Check for RNDIS packet
        let mut reader = data.reader();
        let header: protocol::MessageHeader = reader.read_plain().unwrap();
        assert_eq!(
            header.message_type,
            protocol::MESSAGE1_TYPE_SEND_RNDIS_PACKET
        );
        let rndis_data: protocol::Message1SendRndisPacket = reader.read_plain().unwrap();
        assert_eq!(rndis_data.channel_type, channel_type);

        // Fetch RNDIS packet from external memory
        let mut external_ranges = MultiPagedRangeBuf::new();
        if let Some(id) = data.transfer_buffer_id() {
            assert_eq!(id, 0);

            data.read_transfer_ranges(self.buf.first().unwrap(), &mut external_ranges)
                .unwrap()
        } else {
            data.read_external_ranges(&mut external_ranges).unwrap()
        };
        let mut direct_reader = PagedRanges::new(external_ranges.iter()).reader(&self.mem);

        let rndis_header: rndisprot::MessageHeader = direct_reader.read_plain().unwrap();
        (rndis_header, external_ranges)
    }

    pub fn parse_data_message(
        &self,
        data: &queue::DataPacket<'_, GpadlRingMem>,
    ) -> (rndisprot::MessageHeader, MultiPagedRangeBuf) {
        self.parse_message(data, protocol::DATA_CHANNEL_TYPE)
    }

    pub fn parse_control_message(
        &self,
        data: &queue::DataPacket<'_, GpadlRingMem>,
    ) -> (rndisprot::MessageHeader, MultiPagedRangeBuf) {
        self.parse_message(data, protocol::CONTROL_CHANNEL_TYPE)
    }

    pub fn get<T>(&self, external_ranges: &MultiPagedRangeBuf) -> T
    where
        T: IntoBytes + FromBytes + Immutable + KnownLayout,
    {
        let mut reader = PagedRanges::new(external_ranges.iter()).reader(&self.mem);
        assert!(reader.skip(size_of::<rndisprot::MessageHeader>()).is_ok());
        tracing::info!(
            bytes_read = size_of::<T>(),
            bytes_available = reader.len(),
            "parsing packet content"
        );
        reader.read_plain::<T>().unwrap()
    }

    pub fn get_data_packet_content<T>(&self, external_ranges: &MultiPagedRangeBuf) -> T
    where
        T: IntoBytes + FromBytes + Immutable + KnownLayout,
    {
        const RX_HEADER_LEN: usize = 256;
        let mut reader = PagedRanges::new(external_ranges.iter()).reader(&self.mem);
        // Skip RNDIS packet header to get to the data.
        assert!(reader.skip(RX_HEADER_LEN).is_ok());
        reader.read_plain::<T>().unwrap()
    }

    /// Parse the per-packet info (PPI) entries from an RX data message.
    /// Walks the PPI chain using the Packet header's offset/length fields,
    /// matching each entry by type.
    pub fn parse_rx_ppi(&self, external_ranges: &MultiPagedRangeBuf) -> RxPpiInfo {
        let mut reader = PagedRanges::new(external_ranges.iter()).reader(&self.mem);
        // Skip the MessageHeader to read the Packet struct.
        assert!(reader.skip(size_of::<rndisprot::MessageHeader>()).is_ok());
        let packet: rndisprot::Packet = reader.read_plain().unwrap();

        let ppi_offset = packet.per_packet_info_offset as usize;
        let ppi_length = packet.per_packet_info_length as usize;

        if ppi_length == 0 {
            return RxPpiInfo::default();
        }

        // Seek to the PPI area (relative to after MessageHeader).
        let mut reader = PagedRanges::new(external_ranges.iter()).reader(&self.mem);
        let ppi_start = size_of::<rndisprot::MessageHeader>() + ppi_offset;
        assert!(reader.skip(ppi_start).is_ok());

        let mut ppi_bytes = vec![0u8; ppi_length];
        reader.read(&mut ppi_bytes).unwrap();

        let mut result = RxPpiInfo::default();
        let mut offset = 0usize;
        while offset < ppi_length {
            assert!(
                offset + size_of::<rndisprot::PerPacketInfo>() <= ppi_length,
                "PPI header extends past PPI region"
            );
            let header = rndisprot::PerPacketInfo::read_from_prefix(&ppi_bytes[offset..])
                .unwrap()
                .0;
            assert!(
                header.size as usize >= size_of::<rndisprot::PerPacketInfo>(),
                "PPI entry size too small"
            );
            assert!(
                offset + header.size as usize <= ppi_length,
                "PPI entry extends past PPI region"
            );

            let payload_start = offset + header.per_packet_information_offset as usize;
            assert!(
                payload_start + 4 <= offset + header.size as usize,
                "PPI offset results in invalid reads"
            );
            match header.typ {
                rndisprot::PPI_TCP_IP_CHECKSUM => {
                    let value = u32::read_from_prefix(&ppi_bytes[payload_start..])
                        .unwrap()
                        .0;
                    result.checksum = Some(rndisprot::RxTcpIpChecksumInfo(value));
                }
                rndisprot::PPI_VLAN => {
                    let value = u32::read_from_prefix(&ppi_bytes[payload_start..])
                        .unwrap()
                        .0;
                    result.vlan = Some(
                        rndisprot::EthVlanInfo::read_from_bytes(&value.to_le_bytes()).unwrap(),
                    );
                }
                _ => {
                    // Unknown PPI type — skip.
                }
            }
            offset += header.size as usize;
        }
        result
    }
}

/// Parsed per-packet info from an RX RNDIS message.
#[derive(Default, Debug)]
struct RxPpiInfo {
    pub checksum: Option<rndisprot::RxTcpIpChecksumInfo>,
    pub vlan: Option<rndisprot::EthVlanInfo>,
}

enum TestVirtualFunctionStateChange {
    Update(Rpc<(), ()>),
}

#[derive(Clone)]
struct TestVirtualFunctionState {
    id: Arc<parking_lot::Mutex<Option<u32>>>,
    send_runtime_update: Arc<parking_lot::Mutex<mesh::Sender<TestVirtualFunctionStateChange>>>,
    is_ready: Arc<parking_lot::Mutex<bool>>,
    is_ready_update: Arc<(parking_lot::Mutex<Option<bool>>, event_listener::Event)>,
    oneshot_ready_callback: Arc<parking_lot::Mutex<Option<mesh::OneshotSender<Rpc<bool, ()>>>>>,
    ready_callback_polled: Arc<event_listener::Event>,
}

impl TestVirtualFunctionState {
    pub fn new(
        id: Option<u32>,
        send_runtime_update: mesh::Sender<TestVirtualFunctionStateChange>,
    ) -> Self {
        Self {
            id: Arc::new(parking_lot::Mutex::new(id)),
            send_runtime_update: Arc::new(parking_lot::Mutex::new(send_runtime_update)),
            is_ready: Arc::new(parking_lot::Mutex::new(false)),
            is_ready_update: Default::default(),
            oneshot_ready_callback: Arc::new(parking_lot::Mutex::new(None)),
            ready_callback_polled: Arc::new(event_listener::Event::new()),
        }
    }

    pub fn id(&self) -> Option<u32> {
        *self.id.lock()
    }

    pub async fn update_id(
        &self,
        new_id: Option<u32>,
        timeout: Option<Duration>,
    ) -> anyhow::Result<()> {
        *self.id.lock() = new_id;
        if new_id.is_none() && self.is_ready() {
            self.set_ready(false).await;
        }
        let send_update = self
            .send_runtime_update
            .lock()
            .call(TestVirtualFunctionStateChange::Update, ())
            .map_err(anyhow::Error::from);

        match timeout {
            Some(timeout) => {
                let mut ctx = mesh::CancelContext::new().with_timeout(timeout);
                ctx.until_cancelled(send_update)
                    .map_err(anyhow::Error::from)
                    .await?
            }
            None => send_update.await,
        }
    }

    pub async fn await_ready(&self, is_ready: bool, timeout: Duration) -> Result<(), ()> {
        let mut ctx = mesh::CancelContext::new().with_timeout(timeout);

        loop {
            let listener = self.is_ready_update.1.listen();
            {
                let mut val = self.is_ready_update.0.lock();
                if *val == Some(is_ready) {
                    val.take();
                    return Ok(());
                }
            }
            ctx.until_cancelled(listener).await.map_err(drop)?;
        }
    }

    pub fn is_ready_unchanged(&self) -> bool {
        self.is_ready_update.0.lock().is_none()
    }

    pub fn is_ready(&self) -> bool {
        *self.is_ready.lock()
    }

    pub async fn set_ready(&self, is_ready: bool) {
        tracing::info!(is_ready, "set_ready");
        *self.is_ready.lock() = is_ready;
        let ready_callback = self.oneshot_ready_callback.lock().take();
        if let Some(ready_callback) = ready_callback {
            let mut ready = std::pin::pin!(ready_callback.call(|x| x, is_ready));
            std::future::poll_fn(|cx| {
                self.ready_callback_polled.notify(usize::MAX);
                ready.as_mut().poll(cx)
            })
            .await
            .unwrap();
        }
        *self.is_ready_update.0.lock() = Some(is_ready);
        self.is_ready_update.1.notify(usize::MAX);
    }
}

struct TestVirtualFunction {
    state: TestVirtualFunctionState,
    recv_update: mesh::Receiver<TestVirtualFunctionStateChange>,
}

impl TestVirtualFunction {
    pub fn new(id: Option<u32>) -> Self {
        let (tx, rx) = mesh::channel();
        Self {
            state: TestVirtualFunctionState::new(id, tx),
            recv_update: rx,
        }
    }

    pub fn state(&self) -> TestVirtualFunctionState {
        self.state.clone()
    }
}

#[async_trait]
impl VirtualFunction for TestVirtualFunction {
    async fn id(&self) -> Option<u32> {
        self.state.id()
    }
    async fn guest_ready_for_device(&mut self) {
        if self.state.is_ready() {
            return;
        }
        self.state.set_ready(true).await;
    }
    async fn wait_for_state_change(&mut self) -> Rpc<(), ()> {
        match self.recv_update.select_next_some().await {
            TestVirtualFunctionStateChange::Update(rpc) => rpc,
        }
    }
}

fn make_test_guest_rings(
    mem: &GuestMemory,
    gpadl_map: &GpadlMapView,
    gpadl_id: GpadlId,
    ring_offset: u32,
) -> (IncomingRing<GpadlRingMem>, OutgoingRing<GpadlRingMem>) {
    let gpadl = AlignedGpadlView::new(gpadl_map.map(gpadl_id).unwrap()).unwrap();
    let (out_gpadl, in_gpadl) = match gpadl.split(ring_offset) {
        Ok(gpadls) => gpadls,
        Err(_) => panic!("Failed gpadl.split"),
    };
    (
        IncomingRing::new(GpadlRingMem::new(in_gpadl, mem).unwrap()).unwrap(),
        OutgoingRing::new(GpadlRingMem::new(out_gpadl, mem).unwrap()).unwrap(),
    )
}

pub fn gpadl_test_guest_channel(
    mem: &GuestMemory,
    gpadl_map: &GpadlMapView,
    gpadl_id: GpadlId,
    ring_offset: u32,
    host_to_guest_event: Arc<SlimEvent>,
    guest_to_host_interrupt: Interrupt,
    done: Arc<AtomicBool>,
) -> RawAsyncChannel<GpadlRingMem> {
    let (in_ring, out_ring) = make_test_guest_rings(mem, gpadl_map, gpadl_id, ring_offset);
    RawAsyncChannel {
        in_ring,
        out_ring,
        signal: Box::new(EventWithDone {
            local_event: host_to_guest_event,
            remote_interrupt: guest_to_host_interrupt,
            done,
        }),
    }
}

struct EventWithDone {
    remote_interrupt: Interrupt,
    local_event: Arc<SlimEvent>,
    done: Arc<AtomicBool>,
}

impl SignalVmbusChannel for EventWithDone {
    fn signal_remote(&self) {
        self.remote_interrupt.deliver();
    }

    fn poll_for_signal(&self, cx: &mut Context<'_>) -> Poll<Result<(), ChannelClosed>> {
        if self.done.load(Ordering::Relaxed) {
            return Err(ChannelClosed).into();
        }
        self.local_event.poll_wait(cx).map(Ok)
    }
}

// Test: Build a NIC with a caller-supplied instance ID.
// Expected: Its public offer identifies the network interface and that instance.
#[async_test]
async fn build_nic(driver: DefaultDriver) {
    let builder = Nic::builder();
    let unique_id = Guid::new_random();
    let nic = builder.build(
        &VmTaskDriverSource::new(SingleDriverBackend::new(driver)),
        unique_id,
        Box::new(NullEndpoint::new()),
        [1, 2, 3, 4, 5, 6].into(),
        0,
    );
    let offer_params = nic.offer();
    assert_eq!(offer_params.interface_id, VMNIC_CHANNEL_TYPE_GUID);
    assert_eq!(offer_params.instance_id, unique_id);
    assert_eq!(offer_params.offer_order, None);
}

// Test: Supply an explicit network offer order.
// Expected: The public VMBus offer retains the caller's ordering hint.
#[async_test]
async fn build_nic_with_offer_order(driver: DefaultDriver) {
    let offer_order = 7;
    let builder = Nic::builder().offer_order(offer_order);
    let unique_id = Guid::new_random();
    let nic = builder.build(
        &VmTaskDriverSource::new(SingleDriverBackend::new(driver)),
        unique_id,
        Box::new(NullEndpoint::new()),
        [1, 2, 3, 4, 5, 6].into(),
        0,
    );
    let offer_params = nic.offer();
    assert_eq!(offer_params.offer_order, Some(offer_order));
}

// Test: Offer a NIC through the public parent-bus interface.
// Expected: The bus receives an offer with the original interface and instance.
#[async_test]
async fn connect_nic_vmbus(driver: DefaultDriver) {
    let builder = Nic::builder();
    let unique_id = Guid::new_random();
    let nic = builder.build(
        &VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone())),
        unique_id,
        Box::new(NullEndpoint::new()),
        [1, 2, 3, 4, 5, 6].into(),
        0,
    );
    let mock_vmbus = MockVmbus::new();
    let _channel = offer_channel(&driver, &mock_vmbus, nic)
        .await
        .expect("successful init");
    let offers = mock_vmbus.child_info.lock().await;
    assert_eq!(offers.len(), 1);
    assert_eq!(offers[0].params.interface_id, VMNIC_CHANNEL_TYPE_GUID);
    assert_eq!(offers[0].params.instance_id, unique_id);
}

// Test: Send the first guest negotiation request on an opened channel.
// Expected: A correlated, fully padded legacy INIT_COMPLETE is returned.
#[async_test]
async fn send_initial_handshake(driver: DefaultDriver) {
    let mut nic = TestNicDevice::new(&driver).await;
    nic.start_vmbus_channel();
    let mut channel = nic.connect_vmbus_channel().await;
    channel.send_initialize_message().await;
}

async fn reject_completion_during_initialization(
    driver: DefaultDriver,
    transaction_id: u64,
    payload: &[&[u8]],
) {
    let nic = Nic::builder().build(
        &VmTaskDriverSource::new(SingleDriverBackend::new(driver)),
        Guid::new_random(),
        Box::new(NullEndpoint::new()),
        [1, 2, 3, 4, 5, 6].into(),
        0,
    );

    for negotiate_version in [false, true] {
        let (host_queue, mut guest_queue) = queue::connected_queues(PAGE_SIZE);
        let mut channel = NetChannel {
            adapter: nic.adapter.clone(),
            queue: host_queue,
            gpadl_map: GpadlMap::new().view(),
            packet_size: PacketSize::V1,
            pending_send_size: 0,
            restart: None,
            can_use_ring_size_opt: false,
            packet_filter: rndisprot::NdisPacketFilter::new(),
        };
        if negotiate_version {
            let message = NvspMessage {
                header: protocol::MessageHeader {
                    message_type: protocol::MESSAGE_TYPE_INIT,
                },
                data: protocol::MessageInit {
                    protocol_version: Version::V5 as u32,
                    protocol_version2: Version::V5 as u32,
                },
                padding: &[],
            };
            guest_queue
                .split()
                .1
                .try_write(&OutgoingPacket {
                    transaction_id: 1,
                    packet_type: OutgoingPacketType::InBandWithCompletion,
                    payload: &message.payload(),
                })
                .unwrap();
        }
        guest_queue
            .split()
            .1
            .try_write(&OutgoingPacket {
                transaction_id,
                packet_type: OutgoingPacketType::Completion,
                payload,
            })
            .unwrap();

        let mut initializing = None;
        let result = StopTask::run_unstoppable(async |stop| {
            let check = stop.check_handle().unwrap();
            channel
                .initialize(&mut initializing, GuestMemory::allocate(PAGE_SIZE), &check)
                .await
        })
        .now_or_never()
        .expect("queued completion must be rejected without waiting")
        .map(|_| ());
        assert!(
            matches!(
                result,
                Err(WorkerError::UnexpectedPacketOrder(
                    PacketOrderError::InvalidPacketData
                ))
            ),
            "expected InvalidPacketData, got {result:?}"
        );
        assert_eq!(initializing.is_some(), negotiate_version);
    }
}

// Test: Send a VF-association completion before and after version negotiation.
// Expected: Both initialization states reject the out-of-order completion.
#[async_test]
async fn reject_vf_association_completion_during_initialization(driver: DefaultDriver) {
    reject_completion_during_initialization(driver, VF_ASSOCIATION_TRANSACTION_ID, &[]).await;
}

// Test: Send a data-path completion before and after version negotiation.
// Expected: Both initialization states reject the out-of-order completion.
#[async_test]
async fn reject_switch_data_path_completion_during_initialization(driver: DefaultDriver) {
    reject_completion_during_initialization(driver, SWITCH_DATA_PATH_TRANSACTION_ID, &[]).await;
}

// Test: Send a framed RNDIS completion while negotiation is incomplete.
// Expected: Both initial states return InvalidPacketData without waiting.
#[async_test]
async fn reject_rndis_completion_during_initialization(driver: DefaultDriver) {
    let message = NvspMessage {
        header: protocol::MessageHeader {
            message_type: protocol::MESSAGE1_TYPE_SEND_RNDIS_PACKET_COMPLETE,
        },
        data: protocol::Message1SendRndisPacketComplete {
            status: protocol::Status::SUCCESS,
        },
        padding: &[],
    };
    reject_completion_during_initialization(driver, 2, &message.payload()).await;
}

/// Check actual subchannel completion bytes, not a diagnostic packet-size field.
async fn test_new_subchannel_packet_size(
    driver: DefaultDriver,
    version: Version,
    expected_packet_size: usize,
) {
    let mut nic = TestNicDevice::new(&driver).await;
    nic.start_vmbus_channel();
    let mut channel = nic.connect_vmbus_channel().await;
    channel
        .initialize_with_version(1, protocol::NdisConfigCapabilities::new(), version)
        .await;
    channel.allocate_subchannels(1).await;
    channel.connect_subchannel(1).await;

    let message = NvspMessage {
        header: protocol::MessageHeader {
            message_type: protocol::MESSAGE1_TYPE_SEND_RNDIS_PACKET,
        },
        data: protocol::Message1SendRndisPacket {
            channel_type: protocol::DATA_CHANNEL_TYPE,
            send_buffer_section_index: u32::MAX,
            send_buffer_section_size: 0,
        },
        padding: &[],
    };
    channel
        .write_subchannel(
            1,
            OutgoingPacket {
                transaction_id: 0xabc,
                packet_type: OutgoingPacketType::InBandWithCompletion,
                payload: &message.payload(),
            },
        )
        .await;
    channel
        .read_subchannel_with(1, |packet| {
            let IncomingPacket::Completion(completion) = packet else {
                panic!("expected malformed-packet completion")
            };
            assert_eq!(completion.transaction_id(), 0xabc);
            assert_wire_message(
                completion.reader(),
                protocol::MESSAGE1_TYPE_SEND_RNDIS_PACKET_COMPLETE,
                &protocol::Status::FAILURE.0.to_le_bytes(),
                expected_packet_size,
            );
        })
        .await
        .unwrap();
}

// Test: Read the first response before any protocol version has taken effect.
// Expected: INIT_COMPLETE uses legacy NVSP framing with zero padding.
#[async_test]
async fn new_worker_without_negotiated_version_uses_v1_packet_size(driver: DefaultDriver) {
    let mut nic = TestNicDevice::new(&driver).await;
    nic.start_vmbus_channel();
    let mut channel = nic.connect_vmbus_channel().await;
    // The first reply must use legacy framing before negotiation takes effect.
    channel.send_initialize_message().await;
}

// Test: Negotiate version 5 and send an empty packet on a fresh subchannel.
// Expected: Its correlated failure completion has legacy framing and zero padding.
#[async_test]
async fn new_worker_with_v5_uses_v1_packet_size(driver: DefaultDriver) {
    test_new_subchannel_packet_size(driver, Version::V5, EXPECTED_LEGACY_NVSP_WIRE_SIZE).await;
}

// Test: Negotiate version 6.1 and send an empty packet on a fresh subchannel.
// Expected: Its correlated failure completion uses NVSP 6.1 framing and zero padding.
#[async_test]
async fn new_worker_with_v61_uses_v61_packet_size(driver: DefaultDriver) {
    test_new_subchannel_packet_size(driver, Version::V61, EXPECTED_V61_NVSP_WIRE_SIZE).await;
}

// Test: Negotiate the guest version, NDIS configuration and shared buffers.
// Expected: All negotiation stages complete and the initialized adapter answers.
#[async_test]
async fn initialize_nic(driver: DefaultDriver) {
    let mut nic = TestNicDevice::new(&driver).await;
    nic.start_vmbus_channel();
    let mut channel = nic.connect_vmbus_channel().await;
    channel
        .initialize(0, protocol::NdisConfigCapabilities::new())
        .await;
    initialize_rndis_control(&mut channel).await;
}

// Test: Initialize RNDIS without a VF.
// Expected: The reply preserves request/version fields and no VF is advertised.
#[async_test]
async fn initialize_rndis(driver: DefaultDriver) {
    let endpoint_state = TestNicEndpointState::new();
    let endpoint = TestNicEndpoint::new(Some(endpoint_state.clone()));
    let builder = Nic::builder();
    let nic = builder.build(
        &VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone())),
        Guid::new_random(),
        Box::new(endpoint),
        [1, 2, 3, 4, 5, 6].into(),
        0,
    );

    let mut nic = TestNicDevice::new_with_nic(&driver, nic).await;
    nic.start_vmbus_channel();
    let mut channel = nic.connect_vmbus_channel().await;
    channel
        .initialize(0, protocol::NdisConfigCapabilities::new())
        .await;
    channel
        .send_rndis_control_message(
            rndisprot::MESSAGE_TYPE_INITIALIZE_MSG,
            rndisprot::InitializeRequest {
                request_id: 123,
                major_version: rndisprot::MAJOR_VERSION,
                minor_version: rndisprot::MINOR_VERSION,
                max_transfer_size: 0,
            },
            &[],
        )
        .await;

    let initialize_complete: rndisprot::InitializeComplete = channel
        .read_rndis_control_message(rndisprot::MESSAGE_TYPE_INITIALIZE_CMPLT)
        .await
        .unwrap();
    assert_eq!(initialize_complete.request_id, 123);
    assert_eq!(initialize_complete.status, rndisprot::STATUS_SUCCESS);
    assert_eq!(initialize_complete.major_version, rndisprot::MAJOR_VERSION);
    assert_eq!(initialize_complete.minor_version, rndisprot::MINOR_VERSION);

    // Not expecting an association packet because virtual function is not present
    assert!(
        channel
            .read_with(|_| panic!("No packet expected"))
            .await
            .is_err()
    );

    assert_eq!(endpoint_state.lock().stop_endpoint_counter, 1);
}

// Test: Initialize RNDIS using GPA-direct data without registering a send buffer.
// Expected: Initialization succeeds with the original request and version fields.
#[async_test]
async fn initialize_rndis_no_sendbuffer(driver: DefaultDriver) {
    let endpoint_state = TestNicEndpointState::new();
    let endpoint = TestNicEndpoint::new(Some(endpoint_state.clone()));
    let builder = Nic::builder();
    let nic = builder.build(
        &VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone())),
        Guid::new_random(),
        Box::new(endpoint),
        [1, 2, 3, 4, 5, 6].into(),
        0,
    );

    let mut nic = TestNicDevice::new_with_nic(&driver, nic).await;
    nic.start_vmbus_channel();
    let mut channel = nic.connect_vmbus_channel().await;

    channel.send_initialize_message().await;
    channel
        .send_ndis_config_message(protocol::NdisConfigCapabilities::new())
        .await;
    channel.send_ndis_version_message().await;
    channel.send_receive_buffer_message(1).await;
    // Note: send_send_buffer_message() not called
    // Creating a Gpadl for the Rndis Init Message
    let (gpadl_handle, page_array) = channel.nic.add_guest_pages(1).await;
    let send_range = MultiPagedRangeBuf::from_range_buffer(1, page_array).unwrap();
    channel.gpadl_map.add(gpadl_handle, send_range);
    channel.send_buf_id = gpadl_handle;
    channel
        .send_rndis_control_message(
            rndisprot::MESSAGE_TYPE_INITIALIZE_MSG,
            rndisprot::InitializeRequest {
                request_id: 123,
                major_version: rndisprot::MAJOR_VERSION,
                minor_version: rndisprot::MINOR_VERSION,
                max_transfer_size: 0,
            },
            &[],
        )
        .await;

    let initialize_complete: rndisprot::InitializeComplete = channel
        .read_rndis_control_message(rndisprot::MESSAGE_TYPE_INITIALIZE_CMPLT)
        .await
        .unwrap();
    assert_eq!(initialize_complete.request_id, 123);
    assert_eq!(initialize_complete.status, rndisprot::STATUS_SUCCESS);
    assert_eq!(initialize_complete.major_version, rndisprot::MAJOR_VERSION);
    assert_eq!(initialize_complete.minor_version, rndisprot::MINOR_VERSION);

    // Not expecting an association packet because virtual function is not present
    assert!(
        channel
            .read_with(|_| panic!("No packet expected"))
            .await
            .is_err()
    );

    assert_eq!(endpoint_state.lock().stop_endpoint_counter, 1);
}

// Test: Send GPA-direct RNDIS initialization without registering a receive buffer.
// Expected: No successful completion is sent and the public stop operation works.
#[async_test]
async fn initialize_rndis_no_sendbuffer_no_recvbuffer(driver: DefaultDriver) {
    let endpoint_state = TestNicEndpointState::new();
    let endpoint = TestNicEndpoint::new(Some(endpoint_state.clone()));
    let builder = Nic::builder();
    let nic = builder.build(
        &VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone())),
        Guid::new_random(),
        Box::new(endpoint),
        [1, 2, 3, 4, 5, 6].into(),
        0,
    );

    let mut nic = TestNicDevice::new_with_nic(&driver, nic).await;
    nic.start_vmbus_channel();
    let mut channel = nic.connect_vmbus_channel().await;

    channel.send_initialize_message().await;
    channel
        .send_ndis_config_message(protocol::NdisConfigCapabilities::new())
        .await;
    channel.send_ndis_version_message().await;
    // Note: send_receive_buffer_message() not called
    // Note: send_send_buffer_message() not called
    // Creating a Gpadl for the Rndis Init Message
    let (gpadl_handle, page_array) = channel.nic.add_guest_pages(1).await;
    let send_range = MultiPagedRangeBuf::from_range_buffer(1, page_array).unwrap();
    channel.gpadl_map.add(gpadl_handle, send_range);
    channel.send_buf_id = gpadl_handle;
    channel
        .send_rndis_control_message_no_completion(
            rndisprot::MESSAGE_TYPE_INITIALIZE_MSG,
            rndisprot::InitializeRequest {
                request_id: 123,
                major_version: rndisprot::MAJOR_VERSION,
                minor_version: rndisprot::MINOR_VERSION,
                max_transfer_size: 0,
            },
            &[],
        )
        .await;
    assert!(
        channel.read_with(|_| ()).await.is_err(),
        "RNDIS cannot be accepted before a receive buffer is supplied"
    );
    channel.stop().await;
}

// Test: Advertise a VF, acknowledge it and switch both network data paths.
// Expected: Backend calls match the paths and pending switches wake guest replies.
#[async_test]
async fn initialize_rndis_with_vf(driver: DefaultDriver) {
    test_initialize_rndis_with_vf_common(driver, true).await;
}

// Test: Omit the guest VF-association acknowledgement before switching paths.
// Expected: The VF becomes ready and both pending path changes still complete.
#[async_test]
async fn initialize_rndis_with_vf_without_completion(driver: DefaultDriver) {
    test_initialize_rndis_with_vf_common(driver, false).await;
}

async fn test_initialize_rndis_with_vf_common(driver: DefaultDriver, with_vf_completion: bool) {
    let endpoint_state = TestNicEndpointState::new();
    let endpoint = TestNicEndpoint::new(Some(endpoint_state.clone()));
    let test_vf = Box::new(TestVirtualFunction::new(Some(123)));
    let test_vf_state = test_vf.state();
    let builder = Nic::builder();
    let nic = builder.virtual_function(test_vf).build(
        &VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone())),
        Guid::new_random(),
        Box::new(endpoint),
        [1, 2, 3, 4, 5, 6].into(),
        0,
    );

    let mut nic = TestNicDevice::new_with_nic(&driver, nic).await;
    nic.start_vmbus_channel();
    let mut channel = nic.connect_vmbus_channel().await;
    channel
        .initialize(0, protocol::NdisConfigCapabilities::new().with_sriov(true))
        .await;
    channel
        .send_rndis_control_message(
            rndisprot::MESSAGE_TYPE_INITIALIZE_MSG,
            rndisprot::InitializeRequest {
                request_id: 123,
                major_version: rndisprot::MAJOR_VERSION,
                minor_version: rndisprot::MINOR_VERSION,
                max_transfer_size: 0,
            },
            &[],
        )
        .await;

    let initialize_complete: rndisprot::InitializeComplete = channel
        .read_rndis_control_message(rndisprot::MESSAGE_TYPE_INITIALIZE_CMPLT)
        .await
        .unwrap();
    assert_eq!(initialize_complete.request_id, 123);
    assert_eq!(initialize_complete.status, rndisprot::STATUS_SUCCESS);
    assert_eq!(initialize_complete.major_version, rndisprot::MAJOR_VERSION);
    assert_eq!(initialize_complete.minor_version, rndisprot::MINOR_VERSION);

    let transaction_id = channel
        .read_with(|packet| match packet {
            IncomingPacket::Data(data) => {
                let mut reader = data.reader();
                let header: protocol::MessageHeader = reader.read_plain().unwrap();
                assert_eq!(
                    header.message_type,
                    protocol::MESSAGE4_TYPE_SEND_VF_ASSOCIATION,
                );
                let association_data: protocol::Message4SendVfAssociation =
                    reader.read_plain().unwrap();
                assert_eq!(association_data.vf_allocated, 1);
                assert_eq!(association_data.serial_number, test_vf_state.id().unwrap());
                data.transaction_id().expect("should request completion")
            }
            _ => panic!("Unexpected packet"),
        })
        .await
        .expect("association packet");

    // Device will be made ready after packet is sent because Linux netvsc does not send completion packet.
    assert!(
        test_vf_state
            .await_ready(true, Duration::from_millis(333))
            .await
            .is_ok()
    );

    if with_vf_completion {
        channel
            .write(OutgoingPacket {
                transaction_id,
                packet_type: OutgoingPacketType::Completion,
                payload: &[],
            })
            .await;
    }

    assert!(test_vf_state.is_ready_unchanged());

    // send switch data path message
    let message = NvspMessage {
        header: protocol::MessageHeader {
            message_type: protocol::MESSAGE4_TYPE_SWITCH_DATA_PATH,
        },
        data: protocol::Message4SwitchDataPath {
            active_data_path: protocol::DataPath::VF.0,
        },
        padding: &[],
    };
    channel
        .write(OutgoingPacket {
            transaction_id: 123,
            packet_type: OutgoingPacketType::InBandWithCompletion,
            payload: &message.payload(),
        })
        .await;
    channel
        .read_with(|packet| match packet {
            IncomingPacket::Completion(_) => (),
            _ => panic!("Unexpected packet"),
        })
        .await
        .expect("completion message");

    assert_eq!(endpoint_state.lock().use_vf.take().unwrap(), true);

    // Hold the backend operation pending until the guest reader is armed.
    let (switch_release, switch_started) = pause_switch(&endpoint_state);
    let message = NvspMessage {
        header: protocol::MessageHeader {
            message_type: protocol::MESSAGE4_TYPE_SWITCH_DATA_PATH,
        },
        data: protocol::Message4SwitchDataPath {
            active_data_path: protocol::DataPath::SYNTHETIC.0,
        },
        padding: &[],
    };
    channel
        .write(OutgoingPacket {
            transaction_id: 123,
            packet_type: OutgoingPacketType::InBandWithCompletion,
            payload: &message.payload(),
        })
        .await;
    resume_switch(&mut channel, switch_release, switch_started).await;
    channel
        .read_with(|packet| match packet {
            IncomingPacket::Completion(_) => (),
            _ => panic!("Unexpected packet"),
        })
        .await
        .expect("completion message");

    assert_eq!(endpoint_state.lock().use_vf.take().unwrap(), false);
    assert_eq!(endpoint_state.lock().stop_endpoint_counter, 1);
}

// Test: Advertise a VF with a Microsoft guest ID and a distinct adapter index.
// Expected: The association uses the adapter index and switching reaches the VF.
#[async_test]
async fn initialize_rndis_with_vf_alternate_id(driver: DefaultDriver) {
    let endpoint_state = TestNicEndpointState::new();
    let endpoint = TestNicEndpoint::new(Some(endpoint_state.clone()));
    let test_vf = Box::new(TestVirtualFunction::new(Some(123)));
    let test_vf_state = test_vf.state();
    let builder = Nic::builder();
    let nic = builder
        .virtual_function(test_vf)
        .get_guest_os_id(windows_guest_os_id_provider())
        .build(
            &VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone())),
            Guid::new_random(),
            Box::new(endpoint),
            [1, 2, 3, 4, 5, 6].into(),
            99,
        );

    let mut nic = TestNicDevice::new_with_nic(&driver, nic).await;
    nic.start_vmbus_channel();
    let mut channel = nic.connect_vmbus_channel().await;
    channel
        .initialize(0, protocol::NdisConfigCapabilities::new().with_sriov(true))
        .await;
    channel
        .send_rndis_control_message(
            rndisprot::MESSAGE_TYPE_INITIALIZE_MSG,
            rndisprot::InitializeRequest {
                request_id: 123,
                major_version: rndisprot::MAJOR_VERSION,
                minor_version: rndisprot::MINOR_VERSION,
                max_transfer_size: 0,
            },
            &[],
        )
        .await;

    let initialize_complete: rndisprot::InitializeComplete = channel
        .read_rndis_control_message(rndisprot::MESSAGE_TYPE_INITIALIZE_CMPLT)
        .await
        .unwrap();
    assert_eq!(initialize_complete.request_id, 123);
    assert_eq!(initialize_complete.status, rndisprot::STATUS_SUCCESS);
    assert_eq!(initialize_complete.major_version, rndisprot::MAJOR_VERSION);
    assert_eq!(initialize_complete.minor_version, rndisprot::MINOR_VERSION);

    let transaction_id = channel
        .read_with(|packet| match packet {
            IncomingPacket::Data(data) => {
                let mut reader = data.reader();
                let header: protocol::MessageHeader = reader.read_plain().unwrap();
                assert_eq!(
                    header.message_type,
                    protocol::MESSAGE4_TYPE_SEND_VF_ASSOCIATION,
                );
                let association_data: protocol::Message4SendVfAssociation =
                    reader.read_plain().unwrap();
                assert_eq!(association_data.vf_allocated, 1);
                assert_eq!(association_data.serial_number, 99);
                data.transaction_id().expect("should request completion")
            }
            _ => panic!("Unexpected packet"),
        })
        .await
        .expect("association packet");

    // Device will be made ready after packet is sent because Linux netvsc does
    // not send completion packet.
    assert!(
        test_vf_state
            .await_ready(true, Duration::from_millis(333))
            .await
            .is_ok()
    );

    channel
        .write(OutgoingPacket {
            transaction_id,
            packet_type: OutgoingPacketType::Completion,
            payload: &[],
        })
        .await;

    assert!(test_vf_state.is_ready_unchanged());

    // send switch data path message
    let message = NvspMessage {
        header: protocol::MessageHeader {
            message_type: protocol::MESSAGE4_TYPE_SWITCH_DATA_PATH,
        },
        data: protocol::Message4SwitchDataPath {
            active_data_path: protocol::DataPath::VF.0,
        },
        padding: &[],
    };
    channel
        .write(OutgoingPacket {
            transaction_id: 123,
            packet_type: OutgoingPacketType::InBandWithCompletion,
            payload: &message.payload(),
        })
        .await;
    channel
        .read_with(|packet| match packet {
            IncomingPacket::Completion(_) => (),
            _ => panic!("Unexpected packet"),
        })
        .await
        .expect("completion message");

    assert_eq!(endpoint_state.lock().use_vf.take().unwrap(), true);
}

// Test: Reopen the VMBus NIC after advertising a VF and switch both paths.
// Expected: VF readiness survives reopening and delayed backend replies progress.
#[async_test]
async fn initialize_rndis_with_vf_multi_open(driver: DefaultDriver) {
    let endpoint_state = TestNicEndpointState::new();
    let endpoint = TestNicEndpoint::new(Some(endpoint_state.clone()));
    let test_vf = Box::new(TestVirtualFunction::new(Some(123)));
    let test_vf_state = test_vf.state();
    let builder = Nic::builder();
    let nic = builder.virtual_function(test_vf).build(
        &VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone())),
        Guid::new_random(),
        Box::new(endpoint),
        [1, 2, 3, 4, 5, 6].into(),
        0,
    );

    let mut nic = TestNicDevice::new_with_nic(&driver, nic).await;
    nic.start_vmbus_channel();
    let mut channel = nic.connect_vmbus_channel().await;
    channel
        .initialize(0, protocol::NdisConfigCapabilities::new().with_sriov(true))
        .await;
    channel
        .send_rndis_control_message(
            rndisprot::MESSAGE_TYPE_INITIALIZE_MSG,
            rndisprot::InitializeRequest {
                request_id: 123,
                major_version: rndisprot::MAJOR_VERSION,
                minor_version: rndisprot::MINOR_VERSION,
                max_transfer_size: 0,
            },
            &[],
        )
        .await;

    let _: rndisprot::InitializeComplete = channel
        .read_rndis_control_message(rndisprot::MESSAGE_TYPE_INITIALIZE_CMPLT)
        .await
        .unwrap();

    channel
        .read_with(|packet| match packet {
            IncomingPacket::Data(data) => {
                let mut reader = data.reader();
                let _: protocol::MessageHeader = reader.read_plain().unwrap();
                let _: protocol::Message4SendVfAssociation = reader.read_plain().unwrap();
            }
            _ => panic!("Unexpected packet"),
        })
        .await
        .expect("association packet");

    assert!(
        test_vf_state
            .await_ready(true, Duration::from_millis(333))
            .await
            .is_ok()
    );

    //
    // Revoke and open a new vmbus channel. This happens from a normal
    // guest when transitioning from UEFI to the OS, or when the OS does a
    // soft restart. It will also happen when configuring parameters like
    // MTU, which is negotiated early.
    //

    let mut nic = nic.revoke_and_new().await;
    // VF should not be revoked when the vmbus channel is closed
    assert!(test_vf_state.is_ready_unchanged());
    nic.start_vmbus_channel();
    let mut channel = nic.connect_vmbus_channel().await;

    channel
        .initialize(0, protocol::NdisConfigCapabilities::new().with_sriov(true))
        .await;
    channel
        .send_rndis_control_message(
            rndisprot::MESSAGE_TYPE_INITIALIZE_MSG,
            rndisprot::InitializeRequest {
                request_id: 123,
                major_version: rndisprot::MAJOR_VERSION,
                minor_version: rndisprot::MINOR_VERSION,
                max_transfer_size: 0,
            },
            &[],
        )
        .await;

    let initialize_complete: rndisprot::InitializeComplete = channel
        .read_rndis_control_message(rndisprot::MESSAGE_TYPE_INITIALIZE_CMPLT)
        .await
        .unwrap();
    assert_eq!(initialize_complete.request_id, 123);
    assert_eq!(initialize_complete.status, rndisprot::STATUS_SUCCESS);
    assert_eq!(initialize_complete.major_version, rndisprot::MAJOR_VERSION);
    assert_eq!(initialize_complete.minor_version, rndisprot::MINOR_VERSION);

    let transaction_id = channel
        .read_with(|packet| match packet {
            IncomingPacket::Data(data) => {
                let mut reader = data.reader();
                let header: protocol::MessageHeader = reader.read_plain().unwrap();
                assert_eq!(
                    header.message_type,
                    protocol::MESSAGE4_TYPE_SEND_VF_ASSOCIATION,
                );
                let association_data: protocol::Message4SendVfAssociation =
                    reader.read_plain().unwrap();
                assert_eq!(association_data.vf_allocated, 1);
                assert_eq!(association_data.serial_number, test_vf_state.id().unwrap());
                data.transaction_id().expect("should request completion")
            }
            _ => panic!("Unexpected packet"),
        })
        .await
        .expect("association packet");

    channel
        .write(OutgoingPacket {
            transaction_id,
            packet_type: OutgoingPacketType::Completion,
            payload: &[],
        })
        .await;

    // send switch data path message
    let message = NvspMessage {
        header: protocol::MessageHeader {
            message_type: protocol::MESSAGE4_TYPE_SWITCH_DATA_PATH,
        },
        data: protocol::Message4SwitchDataPath {
            active_data_path: protocol::DataPath::VF.0,
        },
        padding: &[],
    };
    channel
        .write(OutgoingPacket {
            transaction_id: 123,
            packet_type: OutgoingPacketType::InBandWithCompletion,
            payload: &message.payload(),
        })
        .await;
    channel
        .read_with(|packet| match packet {
            IncomingPacket::Completion(_) => (),
            _ => panic!("Unexpected packet"),
        })
        .await
        .expect("completion message");

    assert_eq!(endpoint_state.lock().use_vf.take().unwrap(), true);

    // Hold the backend operation pending until the guest reader is armed.
    let (switch_release, switch_started) = pause_switch(&endpoint_state);
    let message = NvspMessage {
        header: protocol::MessageHeader {
            message_type: protocol::MESSAGE4_TYPE_SWITCH_DATA_PATH,
        },
        data: protocol::Message4SwitchDataPath {
            active_data_path: protocol::DataPath::SYNTHETIC.0,
        },
        padding: &[],
    };
    channel
        .write(OutgoingPacket {
            transaction_id: 123,
            packet_type: OutgoingPacketType::InBandWithCompletion,
            payload: &message.payload(),
        })
        .await;
    resume_switch(&mut channel, switch_release, switch_started).await;
    channel
        .read_with(|packet| match packet {
            IncomingPacket::Completion(_) => (),
            _ => panic!("Unexpected packet"),
        })
        .await
        .expect("completion message");

    assert_eq!(endpoint_state.lock().use_vf.take().unwrap(), false);
}

// Test: Initialize while the backend already uses the VF path.
// Expected: No redundant VF-ready notification occurs and synthetic switching works.
#[async_test]
async fn initialize_rndis_with_prev_vf_switch_data_path(driver: DefaultDriver) {
    let endpoint_state = TestNicEndpointState::new();
    let endpoint = TestNicEndpoint::new(Some(endpoint_state.clone()));
    let test_vf = Box::new(TestVirtualFunction::new(Some(123)));
    let test_vf_state = test_vf.state();
    let builder = Nic::builder();
    let nic = builder.virtual_function(test_vf).build(
        &VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone())),
        Guid::new_random(),
        Box::new(endpoint),
        [1, 2, 3, 4, 5, 6].into(),
        0,
    );

    let mut nic = TestNicDevice::new_with_nic(&driver, nic).await;
    // Starting device with the data path already switched.
    endpoint_state.lock().last_use_vf = Some(true);
    nic.start_vmbus_channel();
    let mut channel = nic.connect_vmbus_channel().await;
    channel
        .initialize(0, protocol::NdisConfigCapabilities::new().with_sriov(true))
        .await;
    channel
        .send_rndis_control_message(
            rndisprot::MESSAGE_TYPE_INITIALIZE_MSG,
            rndisprot::InitializeRequest {
                request_id: 123,
                major_version: rndisprot::MAJOR_VERSION,
                minor_version: rndisprot::MINOR_VERSION,
                max_transfer_size: 0,
            },
            &[],
        )
        .await;

    let _: rndisprot::InitializeComplete = channel
        .read_rndis_control_message(rndisprot::MESSAGE_TYPE_INITIALIZE_CMPLT)
        .await
        .unwrap();

    channel
        .read_with(|packet| match packet {
            IncomingPacket::Data(data) => {
                let mut reader = data.reader();
                let _: protocol::MessageHeader = reader.read_plain().unwrap();
                let _: protocol::Message4SendVfAssociation = reader.read_plain().unwrap();
            }
            _ => panic!("Unexpected packet"),
        })
        .await
        .expect("association packet");

    // The data path was already switched before the device started, so not
    // expecting any VF state change.
    assert!(
        test_vf_state
            .await_ready(true, Duration::from_millis(333))
            .await
            .is_err()
    );

    // send switch data path message
    let message = NvspMessage {
        header: protocol::MessageHeader {
            message_type: protocol::MESSAGE4_TYPE_SWITCH_DATA_PATH,
        },
        data: protocol::Message4SwitchDataPath {
            active_data_path: protocol::DataPath::SYNTHETIC.0,
        },
        padding: &[],
    };
    channel
        .write(OutgoingPacket {
            transaction_id: 123,
            packet_type: OutgoingPacketType::InBandWithCompletion,
            payload: &message.payload(),
        })
        .await;
    channel
        .read_with(|packet| match packet {
            IncomingPacket::Completion(_) => (),
            _ => panic!("Unexpected packet"),
        })
        .await
        .expect("completion message");

    assert_eq!(endpoint_state.lock().use_vf.take().unwrap(), false);
}

// Test: Submit successive RNDIS packets with inaccessible payload offsets.
// Expected: Each fails explicitly without preventing subsequent control requests.
#[async_test]
async fn rndis_handle_packet_errors(driver: DefaultDriver) {
    let endpoint_state = TestNicEndpointState::new();
    let endpoint = TestNicEndpoint::new(Some(endpoint_state.clone()));
    let builder = Nic::builder();
    let nic = builder.build(
        &VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone())),
        Guid::new_random(),
        Box::new(endpoint),
        [1, 2, 3, 4, 5, 6].into(),
        0,
    );

    let mut nic = TestNicDevice::new_with_nic(&driver, nic).await;
    nic.start_vmbus_channel();
    let mut channel = nic.connect_vmbus_channel().await;
    channel
        .initialize(0, protocol::NdisConfigCapabilities::new())
        .await;
    channel
        .send_rndis_control_message(
            rndisprot::MESSAGE_TYPE_INITIALIZE_MSG,
            rndisprot::InitializeRequest {
                request_id: 123,
                major_version: rndisprot::MAJOR_VERSION,
                minor_version: rndisprot::MINOR_VERSION,
                max_transfer_size: 0,
            },
            &[],
        )
        .await;

    let initialize_complete: rndisprot::InitializeComplete = channel
        .read_rndis_control_message(rndisprot::MESSAGE_TYPE_INITIALIZE_CMPLT)
        .await
        .unwrap();
    assert_eq!(initialize_complete.request_id, 123);
    assert_eq!(initialize_complete.status, rndisprot::STATUS_SUCCESS);
    assert_eq!(initialize_complete.major_version, rndisprot::MAJOR_VERSION);
    assert_eq!(initialize_complete.minor_version, rndisprot::MINOR_VERSION);

    // Not expecting an association packet because virtual function is not present
    assert!(
        channel
            .read_with(|_| panic!("No packet expected"))
            .await
            .is_err()
    );

    assert_eq!(endpoint_state.lock().stop_endpoint_counter, 1);

    // Send a packet with an invalid data offset.
    // Expecting the channel to handle WorkerError::RndisMessageTooSmall
    channel
        .send_rndis_control_message_no_completion(
            rndisprot::MESSAGE_TYPE_PACKET_MSG,
            rndisprot::Packet {
                data_offset: 7777,
                data_length: 0,
                oob_data_offset: 0,
                oob_data_length: 0,
                num_oob_data_elements: 0,
                per_packet_info_offset: 0,
                per_packet_info_length: 0,
                vc_handle: 0,
                reserved: 0,
            },
            &[],
        )
        .await;

    let completion = channel.read_rndis_packet_complete_message().await.unwrap();
    assert_eq!(completion.status, protocol::Status::FAILURE);

    // Verify the channel is still processing packets by sending another (also invalid).
    channel
        .send_rndis_control_message_no_completion(
            rndisprot::MESSAGE_TYPE_PACKET_MSG,
            rndisprot::Packet {
                data_offset: 8888,
                data_length: 0,
                oob_data_offset: 0,
                oob_data_length: 0,
                num_oob_data_elements: 0,
                per_packet_info_offset: 0,
                per_packet_info_length: 0,
                vc_handle: 0,
                reserved: 0,
            },
            &[],
        )
        .await;

    let completion = channel.read_rndis_packet_complete_message().await.unwrap();
    assert_eq!(completion.status, protocol::Status::FAILURE);
}

// Test: Stop/start before and after a pending backend switch to the VF.
// Expected: Readiness and the established data path survive without redundant calls.
#[async_test]
async fn stop_start_with_vf(driver: DefaultDriver) {
    let endpoint_state = TestNicEndpointState::new();
    let endpoint = TestNicEndpoint::new(Some(endpoint_state.clone()));
    let test_vf = Box::new(TestVirtualFunction::new(Some(123)));
    let test_vf_state = test_vf.state();
    let builder = Nic::builder();
    let nic = builder.virtual_function(test_vf).build(
        &VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone())),
        Guid::new_random(),
        Box::new(endpoint),
        [1, 2, 3, 4, 5, 6].into(),
        0,
    );

    let mut nic = TestNicDevice::new_with_nic(&driver, nic).await;
    nic.start_vmbus_channel();
    let mut channel = nic.connect_vmbus_channel().await;
    channel
        .initialize(0, protocol::NdisConfigCapabilities::new().with_sriov(true))
        .await;
    channel
        .send_rndis_control_message(
            rndisprot::MESSAGE_TYPE_INITIALIZE_MSG,
            rndisprot::InitializeRequest {
                request_id: 123,
                major_version: rndisprot::MAJOR_VERSION,
                minor_version: rndisprot::MINOR_VERSION,
                max_transfer_size: 0,
            },
            &[],
        )
        .await;

    let _initialize_complete: rndisprot::InitializeComplete = channel
        .read_rndis_control_message(rndisprot::MESSAGE_TYPE_INITIALIZE_CMPLT)
        .await
        .unwrap();
    let transaction_id = channel
        .read_with(|packet| match packet {
            IncomingPacket::Data(data) => {
                let mut reader = data.reader();
                let header: protocol::MessageHeader = reader.read_plain().unwrap();
                assert_eq!(
                    header.message_type,
                    protocol::MESSAGE4_TYPE_SEND_VF_ASSOCIATION,
                );
                let _association_data: protocol::Message4SendVfAssociation =
                    reader.read_plain().unwrap();
                data.transaction_id().expect("should request completion")
            }
            _ => panic!("Unexpected packet"),
        })
        .await
        .expect("association packet");

    //
    // Test start/stop after VF is added
    //
    channel
        .write(OutgoingPacket {
            transaction_id,
            packet_type: OutgoingPacketType::Completion,
            payload: &[],
        })
        .await;

    assert!(
        test_vf_state
            .await_ready(true, Duration::from_millis(333))
            .await
            .is_ok()
    );

    // VF should remain visible through start/stop
    channel.stop().await;
    assert!(test_vf_state.is_ready_unchanged());
    channel.start();
    assert!(test_vf_state.is_ready_unchanged());

    //
    // Test start/stop with VF and data path switched.
    //
    let (switch_release, switch_started) = pause_switch(&endpoint_state);
    let message = NvspMessage {
        header: protocol::MessageHeader {
            message_type: protocol::MESSAGE4_TYPE_SWITCH_DATA_PATH,
        },
        data: protocol::Message4SwitchDataPath {
            active_data_path: protocol::DataPath::VF.0,
        },
        padding: &[],
    };
    channel
        .write(OutgoingPacket {
            transaction_id: 123,
            packet_type: OutgoingPacketType::InBandWithCompletion,
            payload: &message.payload(),
        })
        .await;
    resume_switch(&mut channel, switch_release, switch_started).await;
    channel
        .read_with(|packet| match packet {
            IncomingPacket::Completion(_) => (),
            _ => panic!("Unexpected packet"),
        })
        .await
        .expect("completion message");

    assert_eq!(endpoint_state.lock().use_vf.take().unwrap(), true);
    assert!(test_vf_state.is_ready_unchanged());

    // VF should remain visible through start/stop
    channel.stop().await;
    assert!(test_vf_state.is_ready_unchanged());
    channel.start();
    assert!(test_vf_state.is_ready_unchanged());
    // Data path should not be updated.
    assert!(endpoint_state.lock().use_vf.is_none());
}

// Test: Restore VF association and switched-path states into fresh NICs.
// Expected: Readiness is not spuriously revoked and the restored path is preserved.
#[async_test]
async fn save_restore_with_vf(driver: DefaultDriver) {
    let endpoint_state = TestNicEndpointState::new();
    let endpoint = TestNicEndpoint::new(Some(endpoint_state.clone()));
    let test_vf = Box::new(TestVirtualFunction::new(Some(123)));
    let test_vf_state = test_vf.state();
    let builder = Nic::builder();
    let nic = builder.virtual_function(test_vf).build(
        &VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone())),
        Guid::new_random(),
        Box::new(endpoint),
        [1, 2, 3, 4, 5, 6].into(),
        0,
    );

    let mut nic = TestNicDevice::new_with_nic(&driver, nic).await;
    let mock_vmbus = nic.mock_vmbus.clone();
    nic.start_vmbus_channel();
    let mut channel = nic.connect_vmbus_channel().await;
    channel
        .initialize(0, protocol::NdisConfigCapabilities::new().with_sriov(true))
        .await;
    channel
        .send_rndis_control_message(
            rndisprot::MESSAGE_TYPE_INITIALIZE_MSG,
            rndisprot::InitializeRequest {
                request_id: 123,
                major_version: rndisprot::MAJOR_VERSION,
                minor_version: rndisprot::MINOR_VERSION,
                max_transfer_size: 0,
            },
            &[],
        )
        .await;

    let _initialize_complete: rndisprot::InitializeComplete = channel
        .read_rndis_control_message(rndisprot::MESSAGE_TYPE_INITIALIZE_CMPLT)
        .await
        .unwrap();
    let transaction_id = channel
        .read_with(|packet| match packet {
            IncomingPacket::Data(data) => {
                let mut reader = data.reader();
                let header: protocol::MessageHeader = reader.read_plain().unwrap();
                assert_eq!(
                    header.message_type,
                    protocol::MESSAGE4_TYPE_SEND_VF_ASSOCIATION,
                );
                let _association_data: protocol::Message4SendVfAssociation =
                    reader.read_plain().unwrap();
                data.transaction_id().expect("should request completion")
            }
            _ => panic!("Unexpected packet"),
        })
        .await
        .expect("association packet");

    assert!(
        test_vf_state
            .await_ready(true, Duration::from_millis(333))
            .await
            .is_ok()
    );

    //
    // Save/restore.
    //
    channel.stop().await;
    let restore_state = channel.save().await.unwrap().unwrap();

    let endpoint_state = TestNicEndpointState::new();
    let endpoint = TestNicEndpoint::new(Some(endpoint_state.clone()));
    let test_vf = Box::new(TestVirtualFunction::new(Some(123)));
    let old_test_vf_state = test_vf_state;
    let test_vf_state = test_vf.state();
    let builder = Nic::builder();
    let nic = builder.virtual_function(test_vf).build(
        &VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone())),
        Guid::new_random(),
        Box::new(endpoint),
        [1, 2, 3, 4, 5, 6].into(),
        0,
    );
    let mut nic = TestNicDevice::new_with_nic_and_vmbus(&driver, mock_vmbus.clone(), nic).await;
    let mut channel = channel.restore(&mut nic, restore_state).await.unwrap();
    channel.start();
    // VF should remain unchanged
    assert!(old_test_vf_state.is_ready_unchanged());
    assert!(test_vf_state.is_ready_unchanged());

    //
    // Test save/restore after completion message is sent for VF_ASSOCIATION.
    //
    channel
        .write(OutgoingPacket {
            transaction_id,
            packet_type: OutgoingPacketType::Completion,
            payload: &[],
        })
        .await;

    assert!(
        test_vf_state
            .await_ready(true, Duration::from_millis(333))
            .await
            .is_ok()
    );

    channel.stop().await;
    let restore_state = channel.save().await.unwrap().unwrap();

    let endpoint_state = TestNicEndpointState::new();
    let endpoint = TestNicEndpoint::new(Some(endpoint_state.clone()));
    let test_vf = Box::new(TestVirtualFunction::new(Some(123)));
    let old_test_vf_state = test_vf_state;
    let test_vf_state = test_vf.state();
    let builder = Nic::builder();
    let nic = builder.virtual_function(test_vf).build(
        &VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone())),
        Guid::new_random(),
        Box::new(endpoint),
        [1, 2, 3, 4, 5, 6].into(),
        0,
    );
    let mut nic = TestNicDevice::new_with_nic_and_vmbus(&driver, mock_vmbus.clone(), nic).await;
    let mut channel = channel.restore(&mut nic, restore_state).await.unwrap();
    channel.start();
    // VF should remain unchanged
    assert!(old_test_vf_state.is_ready_unchanged());
    assert!(test_vf_state.is_ready_unchanged());

    //
    // Test save/restore after VF is added and data path is switched.
    //
    channel
        .write(OutgoingPacket {
            transaction_id,
            packet_type: OutgoingPacketType::Completion,
            payload: &[],
        })
        .await;
    assert!(
        test_vf_state
            .await_ready(true, Duration::from_millis(333))
            .await
            .is_ok()
    );

    let (switch_release, switch_started) = pause_switch(&endpoint_state);
    let message = NvspMessage {
        header: protocol::MessageHeader {
            message_type: protocol::MESSAGE4_TYPE_SWITCH_DATA_PATH,
        },
        data: protocol::Message4SwitchDataPath {
            active_data_path: protocol::DataPath::VF.0,
        },
        padding: &[],
    };
    channel
        .write(OutgoingPacket {
            transaction_id: 123,
            packet_type: OutgoingPacketType::InBandWithCompletion,
            payload: &message.payload(),
        })
        .await;
    resume_switch(&mut channel, switch_release, switch_started).await;
    channel
        .read_with(|packet| match packet {
            IncomingPacket::Completion(_) => (),
            _ => panic!("Unexpected packet"),
        })
        .await
        .expect("completion message");

    assert_eq!(endpoint_state.lock().use_vf.take().unwrap(), true);
    channel.stop().await;
    let restore_state = channel.save().await.unwrap().unwrap();

    let endpoint_state = TestNicEndpointState::new();
    let endpoint = TestNicEndpoint::new(Some(endpoint_state.clone()));
    let test_vf = Box::new(TestVirtualFunction::new(Some(123)));
    let test_vf_state = test_vf.state();
    let builder = Nic::builder();
    let nic = builder.virtual_function(test_vf).build(
        &VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone())),
        Guid::new_random(),
        Box::new(endpoint),
        [1, 2, 3, 4, 5, 6].into(),
        0,
    );
    let mut nic = TestNicDevice::new_with_nic_and_vmbus(&driver, mock_vmbus, nic).await;
    let mut channel = channel.restore(&mut nic, restore_state).await.unwrap();
    channel.start();
    assert!(test_vf_state.is_ready_unchanged());
    // Data path should be unchanged.
    assert!(endpoint_state.lock().use_vf.is_none());
}

// Test: Reopen and migrate a NIC repeatedly while a VF is advertised or active.
// Expected: Each fresh adapter preserves the saved association and path state.
#[async_test]
async fn save_restore_with_vf_multi_open(driver: DefaultDriver) {
    let endpoint_state = TestNicEndpointState::new();
    let endpoint = TestNicEndpoint::new(Some(endpoint_state));
    let test_vf = Box::new(TestVirtualFunction::new(Some(123)));
    let test_vf_state = test_vf.state();
    let builder = Nic::builder();
    let nic = builder.virtual_function(test_vf).build(
        &VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone())),
        Guid::new_random(),
        Box::new(endpoint),
        [1, 2, 3, 4, 5, 6].into(),
        0,
    );

    let mut nic = TestNicDevice::new_with_nic(&driver, nic).await;
    let mock_vmbus = nic.mock_vmbus.clone();
    nic.start_vmbus_channel();
    let mut channel = nic.connect_vmbus_channel().await;
    channel
        .initialize(0, protocol::NdisConfigCapabilities::new().with_sriov(true))
        .await;
    channel
        .send_rndis_control_message(
            rndisprot::MESSAGE_TYPE_INITIALIZE_MSG,
            rndisprot::InitializeRequest {
                request_id: 123,
                major_version: rndisprot::MAJOR_VERSION,
                minor_version: rndisprot::MINOR_VERSION,
                max_transfer_size: 0,
            },
            &[],
        )
        .await;

    //
    // Add VF
    //
    let _: rndisprot::InitializeComplete = channel
        .read_rndis_control_message(rndisprot::MESSAGE_TYPE_INITIALIZE_CMPLT)
        .await
        .unwrap();
    let transaction_id = channel
        .read_with(|packet| match packet {
            IncomingPacket::Data(data) => {
                let mut reader = data.reader();
                let _: protocol::MessageHeader = reader.read_plain().unwrap();
                let _: protocol::Message4SendVfAssociation = reader.read_plain().unwrap();
                data.transaction_id().expect("should request completion")
            }
            _ => panic!("Unexpected packet"),
        })
        .await
        .expect("association packet");

    channel
        .write(OutgoingPacket {
            transaction_id,
            packet_type: OutgoingPacketType::Completion,
            payload: &[],
        })
        .await;

    assert!(
        test_vf_state
            .await_ready(true, Duration::from_millis(333))
            .await
            .is_ok()
    );

    //
    // Disconnect/reconnect vmbus a couple of times, re-establishing connection on the second.
    //
    let mut nic = nic.revoke_and_new().await;
    // VF should not be revoked when the vmbus channel is closed
    assert!(test_vf_state.is_ready_unchanged());
    test_vf_state.set_ready(false).await;
    nic.start_vmbus_channel();
    let _ = nic.connect_vmbus_channel().await;
    let mut nic = nic.revoke_and_new().await;
    nic.start_vmbus_channel();
    let mut channel = nic.connect_vmbus_channel().await;

    // No network init has been done on newer channels, so VF should not be present.
    assert!(
        test_vf_state
            .await_ready(false, Duration::from_millis(333))
            .await
            .is_ok()
    );

    channel
        .initialize(0, protocol::NdisConfigCapabilities::new().with_sriov(true))
        .await;
    channel
        .send_rndis_control_message(
            rndisprot::MESSAGE_TYPE_INITIALIZE_MSG,
            rndisprot::InitializeRequest {
                request_id: 123,
                major_version: rndisprot::MAJOR_VERSION,
                minor_version: rndisprot::MINOR_VERSION,
                max_transfer_size: 0,
            },
            &[],
        )
        .await;

    //
    // Respond to the last VF association message.
    //
    let _: rndisprot::InitializeComplete = channel
        .read_rndis_control_message(rndisprot::MESSAGE_TYPE_INITIALIZE_CMPLT)
        .await
        .unwrap();
    channel
        .read_with(|packet| match packet {
            IncomingPacket::Data(data) => {
                let mut reader = data.reader();
                let _: protocol::MessageHeader = reader.read_plain().unwrap();
                let _: protocol::Message4SendVfAssociation = reader.read_plain().unwrap();
                data.transaction_id().expect("should request completion")
            }
            _ => panic!("Unexpected packet"),
        })
        .await
        .expect("association packet");

    channel
        .write(OutgoingPacket {
            transaction_id,
            packet_type: OutgoingPacketType::Completion,
            payload: &[],
        })
        .await;

    assert!(
        test_vf_state
            .await_ready(true, Duration::from_millis(333))
            .await
            .is_ok()
    );

    //
    // Invoke save/restore
    //
    channel.stop().await;
    let restore_state = channel.save().await.unwrap().unwrap();

    let endpoint_state = TestNicEndpointState::new();
    let endpoint = TestNicEndpoint::new(Some(endpoint_state.clone()));
    let test_vf = Box::new(TestVirtualFunction::new(Some(123)));
    let old_test_vf_state = test_vf_state;
    let test_vf_state = test_vf.state();
    let builder = Nic::builder();
    let nic = builder.virtual_function(test_vf).build(
        &VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone())),
        Guid::new_random(),
        Box::new(endpoint),
        [1, 2, 3, 4, 5, 6].into(),
        0,
    );
    let mut nic = TestNicDevice::new_with_nic_and_vmbus(&driver, mock_vmbus.clone(), nic).await;
    let mut channel = channel.restore(&mut nic, restore_state).await.unwrap();
    channel.start();
    assert!(old_test_vf_state.is_ready_unchanged());
    assert!(test_vf_state.is_ready_unchanged());

    //
    // Switch data path.
    //
    channel
        .write(OutgoingPacket {
            transaction_id,
            packet_type: OutgoingPacketType::Completion,
            payload: &[],
        })
        .await;

    let (switch_release, switch_started) = pause_switch(&endpoint_state);
    let message = NvspMessage {
        header: protocol::MessageHeader {
            message_type: protocol::MESSAGE4_TYPE_SWITCH_DATA_PATH,
        },
        data: protocol::Message4SwitchDataPath {
            active_data_path: protocol::DataPath::VF.0,
        },
        padding: &[],
    };
    channel
        .write(OutgoingPacket {
            transaction_id: 123,
            packet_type: OutgoingPacketType::InBandWithCompletion,
            payload: &message.payload(),
        })
        .await;
    resume_switch(&mut channel, switch_release, switch_started).await;
    channel
        .read_with(|packet| match packet {
            IncomingPacket::Completion(_) => (),
            _ => panic!("Unexpected packet"),
        })
        .await
        .expect("completion message");

    assert_eq!(endpoint_state.lock().use_vf.take().unwrap(), true);

    //
    // Disconnect/reconnect vmbus a couple of times, re-establishing connection on the second.
    //
    let mut nic = nic.revoke_and_new().await;
    nic.start_vmbus_channel();
    let _ = nic.connect_vmbus_channel().await;
    let mut nic = nic.revoke_and_new().await;
    nic.start_vmbus_channel();
    let mut channel = nic.connect_vmbus_channel().await;
    channel
        .initialize(0, protocol::NdisConfigCapabilities::new().with_sriov(true))
        .await;
    channel
        .send_rndis_control_message(
            rndisprot::MESSAGE_TYPE_INITIALIZE_MSG,
            rndisprot::InitializeRequest {
                request_id: 123,
                major_version: rndisprot::MAJOR_VERSION,
                minor_version: rndisprot::MINOR_VERSION,
                max_transfer_size: 0,
            },
            &[],
        )
        .await;

    let _: rndisprot::InitializeComplete = channel
        .read_rndis_control_message(rndisprot::MESSAGE_TYPE_INITIALIZE_CMPLT)
        .await
        .unwrap();

    //
    // Invoke save/restore.
    //
    channel.stop().await;
    let restore_state = channel.save().await.unwrap().unwrap();

    let endpoint_state = TestNicEndpointState::new();
    let endpoint = TestNicEndpoint::new(Some(endpoint_state.clone()));
    let test_vf = Box::new(TestVirtualFunction::new(Some(123)));
    let test_vf_state = test_vf.state();
    let builder = Nic::builder();
    let nic = builder.virtual_function(test_vf).build(
        &VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone())),
        Guid::new_random(),
        Box::new(endpoint),
        [1, 2, 3, 4, 5, 6].into(),
        0,
    );
    let mut nic = TestNicDevice::new_with_nic_and_vmbus(&driver, mock_vmbus, nic).await;
    let mut channel = channel.restore(&mut nic, restore_state).await.unwrap();
    channel.start();
    assert!(test_vf_state.is_ready_unchanged());
    assert_eq!(endpoint_state.lock().use_vf.take().unwrap_or(false), false);
}

async fn test_save_restore_with_rss_table(
    driver: DefaultDriver,
    restore_indirection_table_size: u16,
) -> anyhow::Result<()> {
    let endpoint_state = TestNicEndpointState::new();
    let endpoint = TestNicEndpoint::new(Some(endpoint_state.clone()));
    let test_vf = Box::new(TestVirtualFunction::new(Some(123)));
    let builder = Nic::builder();
    let nic = builder.virtual_function(test_vf).build(
        &VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone())),
        Guid::new_random(),
        Box::new(endpoint),
        [1, 2, 3, 4, 5, 6].into(),
        0,
    );

    // Initialize channel
    let mut nic = TestNicDevice::new_with_nic(&driver, nic).await;
    let mock_vmbus = nic.mock_vmbus.clone();
    nic.start_vmbus_channel();
    let mut channel = nic.connect_vmbus_channel().await;
    channel
        .initialize(0, protocol::NdisConfigCapabilities::new().with_sriov(true))
        .await;

    // RSS parameters
    #[repr(C)]
    #[derive(FromBytes, Immutable, IntoBytes, KnownLayout)]
    struct RssParams {
        params: rndisprot::NdisReceiveScaleParameters,
        hash_secret_key: [u8; 40],
        indirection_table: [u32; 4],
    }

    let rss_params = RssParams {
        params: rndisprot::NdisReceiveScaleParameters {
            header: rndisprot::NdisObjectHeader {
                object_type: rndisprot::NdisObjectType::RSS_PARAMETERS,
                revision: 1,
                size: size_of::<RssParams>() as u16,
            },
            flags: rndisprot::NdisRssParamFlags::new(),
            base_cpu_number: 0,
            hash_information: rndisprot::NdisHashInformation::new()
                .with_hash_function(rndisprot::NDIS_HASH_FUNCTION_TOEPLITZ),
            indirection_table_size: 4 * size_of::<u32>() as u16,
            pad0: 0,
            indirection_table_offset: offset_of!(RssParams, indirection_table) as u32,
            hash_secret_key_size: 40,
            pad1: 0,
            hash_secret_key_offset: offset_of!(RssParams, hash_secret_key) as u32,
            processor_masks_offset: 0,
            number_of_processor_masks: 0,
            processor_masks_entry_size: 0,
            default_processor_number: 0,
        },
        hash_secret_key: [0; 40],
        indirection_table: [0, 1, 2, 3],
    };
    channel
        .send_rndis_control_message(
            rndisprot::MESSAGE_TYPE_SET_MSG,
            rndisprot::SetRequest {
                request_id: 0,
                oid: rndisprot::Oid::OID_GEN_RECEIVE_SCALE_PARAMETERS,
                information_buffer_length: size_of::<RssParams>() as u32,
                information_buffer_offset: size_of::<rndisprot::SetRequest>() as u32,
                device_vc_handle: 0,
            },
            rss_params.as_bytes(),
        )
        .await;
    let rndis_parser = channel.rndis_message_parser();

    // Send MESSAGE_TYPE_SET_CMPLT packet
    let transaction_id = channel
        .read_with(|packet| match packet {
            IncomingPacket::Data(packet) => {
                let (header, external_ranges) = rndis_parser.parse_control_message(packet);
                assert_eq!(header.message_type, rndisprot::MESSAGE_TYPE_SET_CMPLT);
                let set_complete: rndisprot::SetComplete = rndis_parser.get(&external_ranges);
                assert_eq!(set_complete.status, rndisprot::STATUS_SUCCESS);
                packet.transaction_id().unwrap()
            }
            _ => panic!("Unexpected packet"),
        })
        .await
        .expect("RSS completion message");

    // Complete the MESSAGE_TYPE_SET_CMPLT packet
    channel
        .write(OutgoingPacket {
            transaction_id,
            packet_type: OutgoingPacketType::Completion,
            payload: &NvspMessage {
                header: protocol::MessageHeader {
                    message_type: protocol::MESSAGE1_TYPE_SEND_RNDIS_PACKET_COMPLETE,
                },
                data: protocol::Message1SendRndisPacketComplete {
                    status: protocol::Status::SUCCESS,
                },
                padding: &[],
            }
            .payload(),
        })
        .await;

    // Invoke save/restore
    channel.stop().await;
    let restore_state = channel.save().await.unwrap().unwrap();
    let endpoint_state = TestNicEndpointState::new();
    let mut endpoint = TestNicEndpoint::new(Some(endpoint_state.clone()));
    // Change the indirection table size on the endpoint
    endpoint.multiqueue_support.indirection_table_size = restore_indirection_table_size;
    let test_vf = Box::new(TestVirtualFunction::new(Some(123)));
    let builder = Nic::builder();
    let nic = builder.virtual_function(test_vf).build(
        &VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone())),
        Guid::new_random(),
        Box::new(endpoint),
        [1, 2, 3, 4, 5, 6].into(),
        0,
    );
    let mut nic = TestNicDevice::new_with_nic_and_vmbus(&driver, mock_vmbus.clone(), nic).await;
    let mut channel = channel.restore(&mut nic, restore_state).await?;
    channel.start();
    // Restore must be useful, not merely accepted.
    channel.recv_buf_id = GpadlId(2);
    channel.send_buf_id = GpadlId(3);
    let request_id = 0xa55a;
    channel
        .send_rndis_control_message(
            rndisprot::MESSAGE_TYPE_KEEPALIVE_MSG,
            rndisprot::KeepaliveRequest { request_id },
            &[],
        )
        .await;
    let reply: rndisprot::KeepaliveComplete = channel
        .read_rndis_control_message(rndisprot::MESSAGE_TYPE_KEEPALIVE_CMPLT)
        .await
        .unwrap();
    assert_eq!(reply.request_id, request_id);
    assert_eq!(reply.status, rndisprot::STATUS_SUCCESS);
    Ok(())
}

// Test: Restore RSS state to a backend with a smaller indirection table.
// Expected: Public restoration rejects incompatible saved state.
#[async_test]
async fn save_restore_reduced_rss_table_size(driver: DefaultDriver) {
    // Reduce the RSS table size from 128 to 16.
    let result = test_save_restore_with_rss_table(driver, 16).await;
    assert!(result.is_err());
    let err = result.unwrap_err();
    assert_eq!(err.to_string(), "saved state is invalid");
    if let Some(cause) = err.source() {
        assert_eq!(cause.to_string(), "reduced indirection table size");
    }
}

// Test: Restore RSS state to a fresh backend with the same table capacity.
// Expected: Restoration succeeds and guest control requests still work.
#[async_test]
async fn save_restore_same_rss_table_size(driver: DefaultDriver) {
    // Supply the same RSS table size of 128.
    let result = test_save_restore_with_rss_table(driver, 128).await;
    assert!(result.is_ok());
}

// Test: Restore RSS state to a fresh backend with greater table capacity.
// Expected: Restoration succeeds and guest control requests still work.
#[async_test]
async fn save_restore_increased_rss_table_size(driver: DefaultDriver) {
    // Increase the RSS table size from 128 to 256.
    let result = test_save_restore_with_rss_table(driver, 256).await;
    assert!(result.is_ok());
}

async fn remove_vf_with_async_messages(
    channel: &mut TestNicChannel<'_>,
    test_vf_state: &TestVirtualFunctionState,
) -> anyhow::Result<()> {
    let eject_vf = async {
        let transaction_id = channel
            .read_with(|packet| match packet {
                IncomingPacket::Data(data) => {
                    let mut reader = data.reader();
                    let header: protocol::MessageHeader = reader.read_plain().unwrap();
                    assert_eq!(
                        header.message_type,
                        protocol::MESSAGE4_TYPE_SWITCH_DATA_PATH,
                    );
                    let switch_data: protocol::Message4SwitchDataPath =
                        reader.read_plain().unwrap();
                    assert_eq!(
                        switch_data.active_data_path,
                        protocol::DataPath::SYNTHETIC.0
                    );
                    data.transaction_id().expect("should request completion")
                }
                _ => panic!("Unexpected packet"),
            })
            .await
            .expect("association packet");

        channel
            .write(OutgoingPacket {
                transaction_id,
                packet_type: OutgoingPacketType::Completion,
                payload: &[],
            })
            .await;

        let transaction_id = channel
            .read_with(|packet| match packet {
                IncomingPacket::Data(data) => {
                    let mut reader = data.reader();
                    let header: protocol::MessageHeader = reader.read_plain().unwrap();
                    assert_eq!(
                        header.message_type,
                        protocol::MESSAGE4_TYPE_SEND_VF_ASSOCIATION,
                    );
                    let association_data: protocol::Message4SendVfAssociation =
                        reader.read_plain().unwrap();
                    assert_eq!(association_data.vf_allocated, 0);
                    data.transaction_id().expect("should request completion")
                }
                _ => panic!("Unexpected packet"),
            })
            .await
            .expect("association packet");

        channel
            .write(OutgoingPacket {
                transaction_id,
                packet_type: OutgoingPacketType::Completion,
                payload: &[],
            })
            .await;

        // Linux guests will switch data path as part of VF ejection.
        let message = NvspMessage {
            header: protocol::MessageHeader {
                message_type: protocol::MESSAGE4_TYPE_SWITCH_DATA_PATH,
            },
            data: protocol::Message4SwitchDataPath {
                active_data_path: protocol::DataPath::SYNTHETIC.0,
            },
            padding: &[],
        };
        channel
            .write(OutgoingPacket {
                transaction_id: 123,
                packet_type: OutgoingPacketType::InBandWithCompletion,
                payload: &message.payload(),
            })
            .await;
        channel
            .read_with(|packet| match packet {
                IncomingPacket::Completion(_) => (),
                _ => panic!("Unexpected packet"),
            })
            .await
            .expect("completion message");
    };

    let eject_vf = std::pin::pin!(eject_vf);
    let mut fused_eject_vf = eject_vf.fuse();
    // Remove VF
    let update_id = std::pin::pin!(test_vf_state.update_id(None, None));
    let mut fused_update_id = update_id.fuse();
    // futures_concurrency::future::try_join seems promising, but unable to get it to work here
    loop {
        futures::select! {
            _ = fused_eject_vf => {}
            result = fused_update_id => result?,
            complete => break,
        }
    }
    Ok(())
}

async fn test_dynamic_vf_support_common(
    driver: DefaultDriver,
    initial_vfid: u32,
    adapter_index: u32,
    get_guest_os_id: Option<Box<dyn Fn() -> HvGuestOsId + Send + Sync>>,
    serial_for_vfid: impl Fn(u32, u32) -> u32,
) {
    let endpoint_state = TestNicEndpointState::new();
    let endpoint = TestNicEndpoint::new(Some(endpoint_state.clone()));
    let (mut proxy_endpoint, mut proxy_endpoint_control) = DisconnectableEndpoint::new();
    proxy_endpoint_control.connect(Box::new(endpoint)).unwrap();
    proxy_endpoint.wait_for_endpoint_action().await;

    let test_vf = Box::new(TestVirtualFunction::new(Some(initial_vfid)));
    let test_vf_state = test_vf.state();
    let mut builder = Nic::builder().virtual_function(test_vf);
    if let Some(get_guest_os_id) = get_guest_os_id {
        builder = builder.get_guest_os_id(get_guest_os_id);
    }
    let nic = builder.build(
        &VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone())),
        Guid::new_random(),
        Box::new(proxy_endpoint),
        [1, 2, 3, 4, 5, 6].into(),
        adapter_index,
    );

    let mut nic = TestNicDevice::new_with_nic(&driver, nic).await;
    nic.start_vmbus_channel();
    let mut channel = nic.connect_vmbus_channel().await;
    channel
        .initialize(0, protocol::NdisConfigCapabilities::new().with_sriov(true))
        .await;
    channel
        .send_rndis_control_message(
            rndisprot::MESSAGE_TYPE_INITIALIZE_MSG,
            rndisprot::InitializeRequest {
                request_id: 123,
                major_version: rndisprot::MAJOR_VERSION,
                minor_version: rndisprot::MINOR_VERSION,
                max_transfer_size: 0,
            },
            &[],
        )
        .await;

    //
    // Add VF, but don't switch the data path
    //
    let _: rndisprot::InitializeComplete = channel
        .read_rndis_control_message(rndisprot::MESSAGE_TYPE_INITIALIZE_CMPLT)
        .await
        .unwrap();
    let (transaction_id, associated_serial_number) = channel
        .read_with(|packet| match packet {
            IncomingPacket::Data(data) => {
                let mut reader = data.reader();
                let header: protocol::MessageHeader = reader.read_plain().unwrap();
                assert_eq!(
                    header.message_type,
                    protocol::MESSAGE4_TYPE_SEND_VF_ASSOCIATION,
                );
                let association_data: protocol::Message4SendVfAssociation =
                    reader.read_plain().unwrap();
                assert_eq!(association_data.vf_allocated, 1);
                assert_eq!(
                    association_data.serial_number,
                    serial_for_vfid(test_vf_state.id().unwrap(), adapter_index)
                );
                (
                    data.transaction_id().expect("should request completion"),
                    association_data.serial_number,
                )
            }
            _ => panic!("Unexpected packet"),
        })
        .await
        .expect("association packet");

    channel
        .write(OutgoingPacket {
            transaction_id,
            packet_type: OutgoingPacketType::Completion,
            payload: &[],
        })
        .await;

    assert!(
        test_vf_state
            .await_ready(true, Duration::from_millis(333))
            .await
            .is_ok()
    );

    //
    // Remove VF ID.
    //
    test_vf_state
        .update_id(None, Some(Duration::from_millis(100)))
        .await
        .unwrap();
    let transaction_id = channel
        .read_with(|packet| match packet {
            IncomingPacket::Data(data) => {
                let mut reader = data.reader();
                let header: protocol::MessageHeader = reader.read_plain().unwrap();
                assert_eq!(
                    header.message_type,
                    protocol::MESSAGE4_TYPE_SEND_VF_ASSOCIATION,
                );
                let association_data: protocol::Message4SendVfAssociation =
                    reader.read_plain().unwrap();
                assert_eq!(association_data.vf_allocated, 0);
                assert_eq!(association_data.serial_number, associated_serial_number);
                data.transaction_id().expect("should request completion")
            }
            _ => panic!("Unexpected packet"),
        })
        .await
        .expect("association packet");

    channel
        .write(OutgoingPacket {
            transaction_id,
            packet_type: OutgoingPacketType::Completion,
            payload: &[],
        })
        .await;

    test_vf_state
        .await_ready(false, Duration::ZERO)
        .await
        .unwrap();

    //
    // Add back VF capability and switch data path
    //
    test_vf_state
        .update_id(Some(initial_vfid + 1), Some(Duration::from_millis(100)))
        .await
        .unwrap();
    let transaction_id = channel
        .read_with(|packet| match packet {
            IncomingPacket::Data(data) => {
                let mut reader = data.reader();
                let header: protocol::MessageHeader = reader.read_plain().unwrap();
                assert_eq!(
                    header.message_type,
                    protocol::MESSAGE4_TYPE_SEND_VF_ASSOCIATION,
                );
                let association_data: protocol::Message4SendVfAssociation =
                    reader.read_plain().unwrap();
                assert_eq!(association_data.vf_allocated, 1);
                assert_eq!(
                    association_data.serial_number,
                    serial_for_vfid(test_vf_state.id().unwrap(), adapter_index)
                );
                data.transaction_id().expect("should request completion")
            }
            _ => panic!("Unexpected packet"),
        })
        .await
        .expect("association packet");

    channel
        .write(OutgoingPacket {
            transaction_id,
            packet_type: OutgoingPacketType::Completion,
            payload: &[],
        })
        .await;

    assert!(
        test_vf_state
            .await_ready(true, Duration::from_millis(333))
            .await
            .is_ok()
    );

    let message = NvspMessage {
        header: protocol::MessageHeader {
            message_type: protocol::MESSAGE4_TYPE_SWITCH_DATA_PATH,
        },
        data: protocol::Message4SwitchDataPath {
            active_data_path: protocol::DataPath::VF.0,
        },
        padding: &[],
    };
    channel
        .write(OutgoingPacket {
            transaction_id: 123,
            packet_type: OutgoingPacketType::InBandWithCompletion,
            payload: &message.payload(),
        })
        .await;
    channel
        .read_with(|packet| match packet {
            IncomingPacket::Completion(_) => (),
            _ => panic!("Unexpected packet"),
        })
        .await
        .expect("completion message");

    assert_eq!(endpoint_state.lock().use_vf.take().unwrap(), true);
    assert!(test_vf_state.is_ready_unchanged());

    //
    // Remove VF ID. The VF state that tracks whether the VF can be offered
    // to the guest should not change when the VF is removed. Since here
    // the VF was in a `can be offered` state, it should stay that way after
    // removing VF.
    //
    let mut ctx = mesh::CancelContext::new().with_timeout(Duration::from_millis(333));
    ctx.until_cancelled(remove_vf_with_async_messages(&mut channel, &test_vf_state))
        .map_err(anyhow::Error::from)
        .await
        .unwrap()
        .unwrap();

    assert_eq!(endpoint_state.lock().use_vf.take().unwrap(), false);
    test_vf_state
        .await_ready(false, Duration::ZERO)
        .await
        .unwrap();

    //
    // Disconnect and reconnect endpoint
    //
    let mut stop_endpoint_counter = 0;
    let endpoint = proxy_endpoint_control.disconnect().await.unwrap().unwrap();
    proxy_endpoint_control.connect(endpoint).unwrap();
    assert_eq!(
        endpoint_state.lock().stop_endpoint_counter,
        stop_endpoint_counter + 1
    );
    stop_endpoint_counter += 1;
    assert!(test_vf_state.is_ready_unchanged());

    //
    // Add back guest VF and switch data path
    //
    test_vf_state
        .update_id(Some(initial_vfid + 2), Some(Duration::from_millis(100)))
        .await
        .unwrap();
    let transaction_id = channel
        .read_with(|packet| match packet {
            IncomingPacket::Data(data) => {
                let mut reader = data.reader();
                let header: protocol::MessageHeader = reader.read_plain().unwrap();
                assert_eq!(
                    header.message_type,
                    protocol::MESSAGE4_TYPE_SEND_VF_ASSOCIATION,
                );
                let association_data: protocol::Message4SendVfAssociation =
                    reader.read_plain().unwrap();
                assert_eq!(association_data.vf_allocated, 1);
                assert_eq!(
                    association_data.serial_number,
                    serial_for_vfid(test_vf_state.id().unwrap(), adapter_index)
                );
                data.transaction_id().expect("should request completion")
            }
            _ => panic!("Unexpected packet"),
        })
        .await
        .expect("association packet");

    channel
        .write(OutgoingPacket {
            transaction_id,
            packet_type: OutgoingPacketType::Completion,
            payload: &[],
        })
        .await;

    assert!(
        test_vf_state
            .await_ready(true, Duration::from_millis(333))
            .await
            .is_ok()
    );

    let message = NvspMessage {
        header: protocol::MessageHeader {
            message_type: protocol::MESSAGE4_TYPE_SWITCH_DATA_PATH,
        },
        data: protocol::Message4SwitchDataPath {
            active_data_path: protocol::DataPath::VF.0,
        },
        padding: &[],
    };
    channel
        .write(OutgoingPacket {
            transaction_id: 123,
            packet_type: OutgoingPacketType::InBandWithCompletion,
            payload: &message.payload(),
        })
        .await;
    channel
        .read_with(|packet| match packet {
            IncomingPacket::Completion(_) => (),
            _ => panic!("Unexpected packet"),
        })
        .await
        .expect("completion message");

    assert_eq!(endpoint_state.lock().use_vf.take().unwrap(), true);

    //
    // Disconnect endpoint with guest VF still active
    //
    let endpoint = proxy_endpoint_control.disconnect().await.unwrap().unwrap();
    proxy_endpoint_control.connect(endpoint).unwrap();
    assert_eq!(
        endpoint_state.lock().stop_endpoint_counter,
        stop_endpoint_counter + 1
    );
    assert!(
        channel
            .read_with(|_| panic!("No packet expected"))
            .await
            .is_err()
    );
    assert!(test_vf_state.is_ready_unchanged());
    assert!(endpoint_state.lock().use_vf.is_none());
}

// Test: Remove a VF after migrating an advertised association to a fresh NIC.
// Expected: The disassociation reuses the original guest-visible serial number.
#[async_test]
async fn save_restore_vf_disassociate_reuses_association_serial(driver: DefaultDriver) {
    let endpoint_state = TestNicEndpointState::new();
    let endpoint = TestNicEndpoint::new(Some(endpoint_state));
    let test_vf = Box::new(TestVirtualFunction::new(Some(123)));
    let test_vf_state = test_vf.state();
    let builder = Nic::builder();
    let nic = builder.virtual_function(test_vf).build(
        &VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone())),
        Guid::new_random(),
        Box::new(endpoint),
        [1, 2, 3, 4, 5, 6].into(),
        0,
    );

    let mut nic = TestNicDevice::new_with_nic(&driver, nic).await;
    let mock_vmbus = nic.mock_vmbus.clone();
    nic.start_vmbus_channel();
    let mut channel = nic.connect_vmbus_channel().await;
    channel
        .initialize(0, protocol::NdisConfigCapabilities::new().with_sriov(true))
        .await;
    channel
        .send_rndis_control_message(
            rndisprot::MESSAGE_TYPE_INITIALIZE_MSG,
            rndisprot::InitializeRequest {
                request_id: 123,
                major_version: rndisprot::MAJOR_VERSION,
                minor_version: rndisprot::MINOR_VERSION,
                max_transfer_size: 0,
            },
            &[],
        )
        .await;

    let _: rndisprot::InitializeComplete = channel
        .read_rndis_control_message(rndisprot::MESSAGE_TYPE_INITIALIZE_CMPLT)
        .await
        .unwrap();

    let (transaction_id, associated_serial_number) = channel
        .read_with(|packet| match packet {
            IncomingPacket::Data(data) => {
                let mut reader = data.reader();
                let header: protocol::MessageHeader = reader.read_plain().unwrap();
                assert_eq!(
                    header.message_type,
                    protocol::MESSAGE4_TYPE_SEND_VF_ASSOCIATION,
                );
                let association_data: protocol::Message4SendVfAssociation =
                    reader.read_plain().unwrap();
                assert_eq!(association_data.vf_allocated, 1);
                assert_eq!(association_data.serial_number, test_vf_state.id().unwrap());
                (
                    data.transaction_id().expect("should request completion"),
                    association_data.serial_number,
                )
            }
            _ => panic!("Unexpected packet"),
        })
        .await
        .expect("association packet");

    channel
        .write(OutgoingPacket {
            transaction_id,
            packet_type: OutgoingPacketType::Completion,
            payload: &[],
        })
        .await;

    assert!(
        test_vf_state
            .await_ready(true, Duration::from_millis(333))
            .await
            .is_ok()
    );

    channel.stop().await;
    let restore_state = channel.save().await.unwrap().unwrap();

    let endpoint_state = TestNicEndpointState::new();
    let endpoint = TestNicEndpoint::new(Some(endpoint_state));
    let test_vf = Box::new(TestVirtualFunction::new(Some(123)));
    let test_vf_state = test_vf.state();
    let builder = Nic::builder();
    let nic = builder.virtual_function(test_vf).build(
        &VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone())),
        Guid::new_random(),
        Box::new(endpoint),
        [1, 2, 3, 4, 5, 6].into(),
        0,
    );
    let mut nic = TestNicDevice::new_with_nic_and_vmbus(&driver, mock_vmbus, nic).await;
    let mut channel = channel.restore(&mut nic, restore_state).await.unwrap();
    channel.start();

    test_vf_state
        .update_id(None, Some(Duration::from_millis(100)))
        .await
        .unwrap();

    let transaction_id = channel
        .read_with(|packet| match packet {
            IncomingPacket::Data(data) => {
                let mut reader = data.reader();
                let header: protocol::MessageHeader = reader.read_plain().unwrap();
                assert_eq!(
                    header.message_type,
                    protocol::MESSAGE4_TYPE_SEND_VF_ASSOCIATION,
                );
                let association_data: protocol::Message4SendVfAssociation =
                    reader.read_plain().unwrap();
                assert_eq!(association_data.vf_allocated, 0);
                assert_eq!(association_data.serial_number, associated_serial_number);
                data.transaction_id().expect("should request completion")
            }
            _ => panic!("Unexpected packet"),
        })
        .await
        .expect("disassociation packet");

    channel
        .write(OutgoingPacket {
            transaction_id,
            packet_type: OutgoingPacketType::Completion,
            payload: &[],
        })
        .await;
}

// Test: Add, remove and reconnect VFs for two distinct backend identifiers.
// Expected: Associations use VF identifiers and guest/backend paths remain aligned.
#[async_test]
async fn dynamic_vf_support(driver: DefaultDriver) {
    let mut initial_vf_id = 123;
    let mut adapter_index = 99;
    test_dynamic_vf_support_common(
        driver.clone(),
        initial_vf_id,
        adapter_index,
        None,
        |vfid, _adapter_index| vfid,
    )
    .await;
    initial_vf_id = 223;
    adapter_index = 7;
    test_dynamic_vf_support_common(
        driver,
        initial_vf_id,
        adapter_index,
        None,
        |vfid, _adapter_index| vfid,
    )
    .await;
}

fn windows_guest_os_id_provider() -> Box<dyn Fn() -> HvGuestOsId + Send + Sync> {
    Box::new(move || -> HvGuestOsId {
        let id: u64 = HvGuestOsMicrosoft::new()
            .with_os_id(HvGuestOsMicrosoftIds::WINDOWS_NT.0)
            .into();
        HvGuestOsId::from(id)
    })
}

// Test: Exercise dynamic VF changes with two synthetic Microsoft guest IDs.
// Expected: Associations use adapter indices rather than backend VF identifiers.
#[async_test]
async fn dynamic_vf_support_windows_guest_os_id(driver: DefaultDriver) {
    let mut initial_vf_id = 123;
    let mut adapter_index = 99;
    test_dynamic_vf_support_common(
        driver.clone(),
        initial_vf_id,
        adapter_index,
        Some(windows_guest_os_id_provider()),
        |_vfid, adapter_index| adapter_index,
    )
    .await;
    initial_vf_id = 223;
    adapter_index = 7;
    test_dynamic_vf_support_common(
        driver,
        initial_vf_id,
        adapter_index,
        Some(windows_guest_os_id_provider()),
        |_vfid, adapter_index| adapter_index,
    )
    .await;
}

// Test: Toggle link state, repeat states and exhaust control receive buffers.
// Expected: Ordered indications respect the product delay and resume after release.
#[async_test]
async fn link_status_update(driver: DefaultDriver) {
    let endpoint_state = TestNicEndpointState::new();
    let endpoint = TestNicEndpoint::new(Some(endpoint_state.clone()));
    let (mut proxy_endpoint, mut proxy_endpoint_control) = DisconnectableEndpoint::new();
    proxy_endpoint_control.connect(Box::new(endpoint)).unwrap();
    proxy_endpoint.wait_for_endpoint_action().await;

    let test_vf = Box::new(TestVirtualFunction::new(Some(123)));
    let builder = Nic::builder();
    let nic = builder.virtual_function(test_vf).build(
        &VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone())),
        Guid::new_random(),
        Box::new(proxy_endpoint),
        [1, 2, 3, 4, 5, 6].into(),
        0,
    );

    let mut nic = TestNicDevice::new_with_nic(&driver, nic).await;
    nic.start_vmbus_channel();
    let mut channel = nic.connect_vmbus_channel().await;
    channel
        .initialize(0, protocol::NdisConfigCapabilities::new().with_sriov(true))
        .await;
    channel
        .send_rndis_control_message(
            rndisprot::MESSAGE_TYPE_INITIALIZE_MSG,
            rndisprot::InitializeRequest {
                request_id: 123,
                major_version: rndisprot::MAJOR_VERSION,
                minor_version: rndisprot::MINOR_VERSION,
                max_transfer_size: 0,
            },
            &[],
        )
        .await;
    let _: rndisprot::InitializeComplete = channel
        .read_rndis_control_message(rndisprot::MESSAGE_TYPE_INITIALIZE_CMPLT)
        .await
        .unwrap();

    let transaction_id = channel
        .read_with(|packet| match packet {
            IncomingPacket::Data(data) => {
                let mut reader = data.reader();
                let _: protocol::MessageHeader = reader.read_plain().unwrap();
                let _: protocol::Message4SendVfAssociation = reader.read_plain().unwrap();
                data.transaction_id().expect("should request completion")
            }
            _ => panic!("Unexpected packet"),
        })
        .await
        .expect("association packet");
    channel
        .write(OutgoingPacket {
            transaction_id,
            packet_type: OutgoingPacketType::Completion,
            payload: &[],
        })
        .await;

    // Send link down
    TestNicEndpointState::update_link_status(&endpoint_state, [false].as_slice());
    // Verify message.
    let link_status_msg: rndisprot::IndicateStatus = channel
        .read_rndis_control_message(rndisprot::MESSAGE_TYPE_INDICATE_STATUS_MSG)
        .await
        .unwrap();
    assert_eq!(link_status_msg.status, rndisprot::STATUS_MEDIA_DISCONNECT);

    // Sending the same state as the current is considered a toggle.
    // For example, if the link is down, sending a down is a toggle down->up->down and vice versa.
    // And, there is a time delay in between the transition.
    TestNicEndpointState::update_link_status(&endpoint_state, [false].as_slice());
    let link_status_msg: rndisprot::IndicateStatus = channel
        .read_rndis_control_message(rndisprot::MESSAGE_TYPE_INDICATE_STATUS_MSG)
        .await
        .unwrap();
    assert_eq!(link_status_msg.status, rndisprot::STATUS_MEDIA_CONNECT);
    let link_status_msg: rndisprot::IndicateStatus = channel
        .read_rndis_control_message_with_timeout(
            rndisprot::MESSAGE_TYPE_INDICATE_STATUS_MSG,
            LINK_DELAY_DURATION * 2,
        )
        .await
        .unwrap();
    assert_eq!(link_status_msg.status, rndisprot::STATUS_MEDIA_DISCONNECT);

    // Wait for a little bit and make sure the state has not changed.
    let link_status_msg: Option<rndisprot::IndicateStatus> = channel
        .read_rndis_control_message(rndisprot::MESSAGE_TYPE_INDICATE_STATUS_MSG)
        .await;
    assert!(link_status_msg.is_none());

    // Send link up
    TestNicEndpointState::update_link_status(&endpoint_state, [true].as_slice());
    // Verify message.
    let link_status_msg: rndisprot::IndicateStatus = channel
        .read_rndis_control_message(rndisprot::MESSAGE_TYPE_INDICATE_STATUS_MSG)
        .await
        .unwrap();
    assert_eq!(link_status_msg.status, rndisprot::STATUS_MEDIA_CONNECT);

    // Send quick down/up.
    TestNicEndpointState::update_link_status(&endpoint_state, [false, true].as_slice());
    // Verify message.
    let link_status_msg: rndisprot::IndicateStatus = channel
        .read_rndis_control_message(rndisprot::MESSAGE_TYPE_INDICATE_STATUS_MSG)
        .await
        .unwrap();
    assert_eq!(link_status_msg.status, rndisprot::STATUS_MEDIA_DISCONNECT);
    let link_status_msg: rndisprot::IndicateStatus = channel
        .read_rndis_control_message_with_timeout(
            rndisprot::MESSAGE_TYPE_INDICATE_STATUS_MSG,
            LINK_DELAY_DURATION * 2,
        )
        .await
        .unwrap();
    assert_eq!(link_status_msg.status, rndisprot::STATUS_MEDIA_CONNECT);

    // Sending the same state as the current is considered a toggle.
    // For example, if the link is up, sending an up is a toggle up->down->up and vice versa.
    // And, there is a time delay in between the transition.
    TestNicEndpointState::update_link_status(&endpoint_state, [true].as_slice());
    let link_status_msg: rndisprot::IndicateStatus = channel
        .read_rndis_control_message(rndisprot::MESSAGE_TYPE_INDICATE_STATUS_MSG)
        .await
        .unwrap();
    assert_eq!(link_status_msg.status, rndisprot::STATUS_MEDIA_DISCONNECT);
    let link_status_msg: rndisprot::IndicateStatus = channel
        .read_rndis_control_message_with_timeout(
            rndisprot::MESSAGE_TYPE_INDICATE_STATUS_MSG,
            LINK_DELAY_DURATION * 2,
        )
        .await
        .unwrap();
    assert_eq!(link_status_msg.status, rndisprot::STATUS_MEDIA_CONNECT);

    // Wait for a little bit and make sure the state has not changed.
    let link_status_msg: Option<rndisprot::IndicateStatus> = channel
        .read_rndis_control_message(rndisprot::MESSAGE_TYPE_INDICATE_STATUS_MSG)
        .await;
    assert!(link_status_msg.is_none());

    // Request keep alive status but don't process results in order to exhaust buffer IDs.
    const FILL_BUFFER_COUNT: u32 = 16;
    for i in 0..FILL_BUFFER_COUNT {
        channel
            .send_rndis_control_message_no_completion(
                rndisprot::MESSAGE_TYPE_KEEPALIVE_MSG,
                rndisprot::KeepaliveRequest { request_id: i },
                &[],
            )
            .await;
    }

    // Send quick down/up. The link status message will be blocked behind no free buffer IDs.
    TestNicEndpointState::update_link_status(&endpoint_state, [false, true].as_slice());

    // Clear ring buffer to free up buffer IDs and ring buffer space.
    for _ in 0..FILL_BUFFER_COUNT {
        channel
            .read_with(|packet| match packet {
                IncomingPacket::Completion(_) => (),
                _ => panic!("Unexpected data packet"),
            })
            .await
            .expect("completion message");
    }
    for _ in 0..FILL_BUFFER_COUNT {
        let _: rndisprot::KeepaliveComplete = channel
            .read_rndis_control_message(rndisprot::MESSAGE_TYPE_KEEPALIVE_CMPLT)
            .await
            .unwrap();
    }

    // The initial message could not be sent because it was blocked. Wait for it.
    let link_status_msg: rndisprot::IndicateStatus = channel
        .read_rndis_control_message_with_timeout(
            rndisprot::MESSAGE_TYPE_INDICATE_STATUS_MSG,
            LINK_DELAY_DURATION * 2,
        )
        .await
        .unwrap();
    assert_eq!(link_status_msg.status, rndisprot::STATUS_MEDIA_DISCONNECT);

    // There should also be a delay before the status returns to up.
    let link_status_msg: Option<rndisprot::IndicateStatus> = channel
        .read_rndis_control_message_with_timeout(
            rndisprot::MESSAGE_TYPE_INDICATE_STATUS_MSG,
            LINK_DELAY_DURATION / 10,
        )
        .await;
    assert!(link_status_msg.is_none());
    // Wait for delayed message
    let link_status_msg: rndisprot::IndicateStatus = channel
        .read_rndis_control_message_with_timeout(
            rndisprot::MESSAGE_TYPE_INDICATE_STATUS_MSG,
            LINK_DELAY_DURATION * 2,
        )
        .await
        .unwrap();
    assert_eq!(link_status_msg.status, rndisprot::STATUS_MEDIA_CONNECT);
}

// Test: Submit an unsupported RNDIS reset request.
// Expected: The transport is acknowledged, no RNDIS reply is sent and stop works.
#[async_test]
async fn send_rndis_reset_message(driver: DefaultDriver) {
    let endpoint_state = TestNicEndpointState::new();
    let endpoint = TestNicEndpoint::new(Some(endpoint_state.clone()));
    let test_vf = Box::new(TestVirtualFunction::new(Some(123)));
    let builder = Nic::builder();
    let nic = builder.virtual_function(test_vf).build(
        &VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone())),
        Guid::new_random(),
        Box::new(endpoint),
        [1, 2, 3, 4, 5, 6].into(),
        0,
    );

    let mut nic = TestNicDevice::new_with_nic(&driver, nic).await;
    nic.start_vmbus_channel();
    let mut channel = nic.connect_vmbus_channel().await;
    channel
        .initialize(0, protocol::NdisConfigCapabilities::new().with_sriov(true))
        .await;

    // Test Reset message. Will result in RndisMessageTypeNotImplemented, but not panic due to unimplemented!().
    // Note: Attempted to use tracing-test crate to check for Error in the trace, but there already exists a global trace dispatcher.
    channel
        .send_rndis_control_message(
            rndisprot::MESSAGE_TYPE_RESET_MSG,
            rndisprot::ResetRequest { reserved: 0 },
            &[],
        )
        .await;
    assert!(channel.read_with(|_| ()).await.is_err());
    channel.stop().await;
}

// Test: Submit an unsupported guest-originated RNDIS status indication.
// Expected: The transport is acknowledged, no RNDIS reply is sent and stop works.
#[async_test]
async fn send_rndis_indicate_status_message(driver: DefaultDriver) {
    let endpoint_state = TestNicEndpointState::new();
    let endpoint = TestNicEndpoint::new(Some(endpoint_state.clone()));
    let test_vf = Box::new(TestVirtualFunction::new(Some(123)));
    let builder = Nic::builder();
    let nic = builder.virtual_function(test_vf).build(
        &VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone())),
        Guid::new_random(),
        Box::new(endpoint),
        [1, 2, 3, 4, 5, 6].into(),
        0,
    );

    let mut nic = TestNicDevice::new_with_nic(&driver, nic).await;
    nic.start_vmbus_channel();
    let mut channel = nic.connect_vmbus_channel().await;
    channel
        .initialize(0, protocol::NdisConfigCapabilities::new().with_sriov(true))
        .await;

    // Test Indicate Status message. Will result in RndisMessageTypeNotImplemented, but not panic due to unimplemented!().
    channel
        .send_rndis_control_message(
            rndisprot::MESSAGE_TYPE_INDICATE_STATUS_MSG,
            rndisprot::IndicateStatus {
                status: 0,
                status_buffer_length: 0,
                status_buffer_offset: 0,
            },
            &[],
        )
        .await;
    assert!(channel.read_with(|_| ()).await.is_err());
    channel.stop().await;
}

// Test: Disable and enable receive delivery across four network queues.
// Expected: Disabled queues retain packets and reenabling delivers addressed data.
#[async_test]
async fn send_rndis_set_packet_filter(driver: DefaultDriver) {
    const TOTAL_QUEUES: u32 = 4;
    let endpoint_state = TestNicEndpointState::new();
    let endpoint = TestNicEndpoint::new(Some(endpoint_state.clone()));
    let test_vf = Box::new(TestVirtualFunction::new(Some(123)));
    let builder = Nic::builder();
    let nic = builder.virtual_function(test_vf).build(
        &VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone())),
        Guid::new_random(),
        Box::new(endpoint),
        [1, 2, 3, 4, 5, 6].into(),
        0,
    );

    let mut nic = TestNicDevice::new_with_nic(&driver, nic).await;
    nic.start_vmbus_channel();
    let mut channel = nic.connect_vmbus_channel().await;
    channel
        .initialize(
            TOTAL_QUEUES as usize - 1,
            protocol::NdisConfigCapabilities::new().with_sriov(true),
        )
        .await;

    let rndis_parser = channel.rndis_message_parser();

    // Send and verify Initialization
    channel
        .send_rndis_control_message(
            rndisprot::MESSAGE_TYPE_INITIALIZE_MSG,
            rndisprot::InitializeRequest {
                request_id: 123,
                major_version: rndisprot::MAJOR_VERSION,
                minor_version: rndisprot::MINOR_VERSION,
                max_transfer_size: 0,
            },
            &[],
        )
        .await;

    let _: rndisprot::InitializeComplete = channel
        .read_rndis_control_message(rndisprot::MESSAGE_TYPE_INITIALIZE_CMPLT)
        .await
        .unwrap();

    channel
        .read_with(|packet| match packet {
            IncomingPacket::Data(_) => (),
            _ => panic!("Unexpected packet"),
        })
        .await
        .expect("association packet");

    // Allocate subchannels
    let message = NvspMessage {
        header: protocol::MessageHeader {
            message_type: protocol::MESSAGE5_TYPE_SUB_CHANNEL,
        },
        data: protocol::Message5SubchannelRequest {
            operation: protocol::SubchannelOperation::ALLOCATE,
            num_sub_channels: TOTAL_QUEUES - 1,
        },
        padding: &[],
    };
    channel
        .write(OutgoingPacket {
            transaction_id: 123,
            packet_type: OutgoingPacketType::InBandWithCompletion,
            payload: &message.payload(),
        })
        .await;
    channel
        .read_with(|packet| match packet {
            IncomingPacket::Completion(completion) => {
                let mut reader = completion.reader();
                let header: protocol::MessageHeader = reader.read_plain().unwrap();
                assert_eq!(header.message_type, protocol::MESSAGE5_TYPE_SUB_CHANNEL);
                let completion_data: protocol::Message5SubchannelComplete =
                    reader.read_plain().unwrap();
                assert_eq!(completion_data.status, protocol::Status::SUCCESS);
                assert_eq!(completion_data.num_sub_channels, TOTAL_QUEUES - 1);
            }
            _ => panic!("Unexpected packet"),
        })
        .await
        .expect("completion message");

    for idx in 1..TOTAL_QUEUES {
        channel.connect_subchannel(idx).await;
    }

    // Send Indirection Table
    let transaction_id = channel
        .read_with(|packet| match packet {
            IncomingPacket::Data(packet) => {
                let mut reader = packet.reader();
                let header: protocol::MessageHeader = reader.read_plain().unwrap();
                assert_eq!(
                    header.message_type,
                    protocol::MESSAGE5_TYPE_SEND_INDIRECTION_TABLE
                );
                packet.transaction_id()
            }
            _ => panic!("Unexpected packet"),
        })
        .await
        .expect("indirection table message after all channels connected");
    if let Some(transaction_id) = transaction_id {
        channel
            .write(OutgoingPacket {
                transaction_id,
                packet_type: OutgoingPacketType::Completion,
                payload: &NvspMessage {
                    header: protocol::MessageHeader {
                        message_type: protocol::MESSAGE1_TYPE_SEND_RNDIS_PACKET_COMPLETE,
                    },
                    data: protocol::Message1SendRndisPacketComplete {
                        status: protocol::Status::SUCCESS,
                    },
                    padding: &[],
                }
                .payload(),
            })
            .await;
    }

    // Send a packet on every queue.
    {
        let locked_state = endpoint_state.lock();
        for idx in 0..locked_state.queues.len() {
            locked_state.send_rx(idx, vec![idx as u8]);
        }
    }

    // Expect no packets
    for idx in 0..TOTAL_QUEUES {
        channel
            .read_subchannel_with(idx, |_| panic!("Unexpected packet on subchannel {}", idx))
            .await
            .expect_err("Packet should have been filtered");
    }

    // Set packet filter
    let request_id = 456;
    channel
        .send_rndis_control_message(
            rndisprot::MESSAGE_TYPE_SET_MSG,
            rndisprot::SetRequest {
                request_id,
                oid: rndisprot::Oid::OID_GEN_CURRENT_PACKET_FILTER,
                information_buffer_length: size_of::<u32>() as u32,
                information_buffer_offset: size_of::<rndisprot::SetRequest>() as u32,
                device_vc_handle: 0,
            },
            &rndisprot::NPROTO_PACKET_FILTER.into_bits().to_le_bytes(),
        )
        .await;

    let set_complete: rndisprot::SetComplete = channel
        .read_rndis_control_message(rndisprot::MESSAGE_TYPE_SET_CMPLT)
        .await
        .unwrap();

    assert_eq!(set_complete.request_id, request_id);
    assert_eq!(set_complete.status, rndisprot::STATUS_SUCCESS);

    // Send a packet on every queue.
    {
        let locked_state = endpoint_state.lock();
        for idx in 0..locked_state.queues.len() {
            locked_state.send_rx(idx, vec![idx as u8]);
        }
    }

    // Receive and complete the data packets.
    for idx in 0..TOTAL_QUEUES {
        let txid = channel
            .read_subchannel_with(idx, |packet| match packet {
                IncomingPacket::Data(packet) => {
                    let (_, external_ranges) = rndis_parser.parse_data_message(packet);
                    let data: u8 = rndis_parser.get_data_packet_content(&external_ranges);
                    assert_eq!(idx, data as u32);
                    packet
                        .transaction_id()
                        .expect("data packets should have txid")
                }
                _ => panic!("Unexpected packet on subchannel {}", idx),
            })
            .await
            .expect("Data packet");
        channel
            .write_subchannel(
                idx,
                OutgoingPacket {
                    transaction_id: txid,
                    packet_type: OutgoingPacketType::Completion,
                    payload: &NvspMessage {
                        header: protocol::MessageHeader {
                            message_type: protocol::MESSAGE1_TYPE_SEND_RNDIS_PACKET_COMPLETE,
                        },
                        data: protocol::Message1SendRndisPacketComplete {
                            status: protocol::Status::SUCCESS,
                        },
                        padding: &[],
                    }
                    .payload(),
                },
            )
            .await;
    }

    // Set packet filter to None
    let request_id = 789;
    channel
        .send_rndis_control_message(
            rndisprot::MESSAGE_TYPE_SET_MSG,
            rndisprot::SetRequest {
                request_id,
                oid: rndisprot::Oid::OID_GEN_CURRENT_PACKET_FILTER,
                information_buffer_length: size_of::<u32>() as u32,
                information_buffer_offset: size_of::<rndisprot::SetRequest>() as u32,
                device_vc_handle: 0,
            },
            &rndisprot::NdisPacketFilter::new().into_bits().to_le_bytes(),
        )
        .await;

    let set_complete: rndisprot::SetComplete = channel
        .read_rndis_control_message(rndisprot::MESSAGE_TYPE_SET_CMPLT)
        .await
        .unwrap();

    assert_eq!(set_complete.request_id, request_id);
    assert_eq!(set_complete.status, rndisprot::STATUS_SUCCESS);

    // Test sending packets with the filter set to None.
    for _ in 0..2 {
        let locked_state = endpoint_state.lock();
        for idx in 0..locked_state.queues.len() {
            locked_state.send_rx(idx, vec![idx as u8]);
        }
    }

    // Expect no packets
    for idx in 0..TOTAL_QUEUES {
        channel
            .read_subchannel_with(idx, |_| panic!("Unexpected packet on subchannel {}", idx))
            .await
            .expect_err("Packet should have been filtered");
    }

    // Set packet filter to receive new packets.
    let request_id = 456;
    channel
        .send_rndis_control_message(
            rndisprot::MESSAGE_TYPE_SET_MSG,
            rndisprot::SetRequest {
                request_id,
                oid: rndisprot::Oid::OID_GEN_CURRENT_PACKET_FILTER,
                information_buffer_length: size_of::<u32>() as u32,
                information_buffer_offset: size_of::<rndisprot::SetRequest>() as u32,
                device_vc_handle: 0,
            },
            &rndisprot::NPROTO_PACKET_FILTER.into_bits().to_le_bytes(),
        )
        .await;

    let _: rndisprot::SetComplete = channel
        .read_rndis_control_message(rndisprot::MESSAGE_TYPE_SET_CMPLT)
        .await
        .unwrap();

    // Expect processing of rx packets to have stopped because of the filter
    // state. For the test queues, this means they should still have pending
    // data, so rx packets should be available.
    for idx in 0..TOTAL_QUEUES {
        channel
            .read_subchannel_with(idx, |_| ())
            .await
            .expect("Data packet");
    }
}

// Test: Submit an unsupported extended RNDIS SET request.
// Expected: The transport is acknowledged, no RNDIS reply is sent and stop works.
#[async_test]
async fn send_rndis_set_ex_message(driver: DefaultDriver) {
    let endpoint_state = TestNicEndpointState::new();
    let endpoint = TestNicEndpoint::new(Some(endpoint_state.clone()));
    let test_vf = Box::new(TestVirtualFunction::new(Some(123)));
    let builder = Nic::builder();
    let nic = builder.virtual_function(test_vf).build(
        &VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone())),
        Guid::new_random(),
        Box::new(endpoint),
        [1, 2, 3, 4, 5, 6].into(),
        0,
    );

    let mut nic = TestNicDevice::new_with_nic(&driver, nic).await;
    nic.start_vmbus_channel();
    let mut channel = nic.connect_vmbus_channel().await;
    channel
        .initialize(0, protocol::NdisConfigCapabilities::new().with_sriov(true))
        .await;

    // Test Set Ex message. Will result in RndisMessageTypeNotImplemented, but not panic due to unimplemented!().
    channel
        .send_rndis_control_message(
            rndisprot::MESSAGE_TYPE_SET_EX_MSG,
            rndisprot::SetExRequest {
                request_id: 0,
                oid: rndisprot::Oid(0x00010102),
                information_buffer_length: 0,
                information_buffer_offset: 0,
                device_vc_handle: 0,
            },
            &[],
        )
        .await;
    assert!(channel.read_with(|_| ()).await.is_err());
    channel.stop().await;
}

// Test: Configure an RSS table selecting the primary queue.
// Expected: The guest receives a successful SET completion with its request ID.
#[async_test]
async fn set_rss_parameter(driver: DefaultDriver) {
    let endpoint_state = TestNicEndpointState::new();
    let endpoint = TestNicEndpoint::new(Some(endpoint_state.clone()));
    let test_vf = Box::new(TestVirtualFunction::new(Some(123)));
    let builder = Nic::builder();
    let nic = builder.virtual_function(test_vf).build(
        &VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone())),
        Guid::new_random(),
        Box::new(endpoint),
        [1, 2, 3, 4, 5, 6].into(),
        0,
    );

    let mut nic = TestNicDevice::new_with_nic(&driver, nic).await;
    nic.start_vmbus_channel();
    let mut channel = nic.connect_vmbus_channel().await;
    channel
        .initialize(0, protocol::NdisConfigCapabilities::new().with_sriov(true))
        .await;

    #[repr(C)]
    #[derive(FromBytes, Immutable, IntoBytes, KnownLayout)]
    struct RssParams {
        params: rndisprot::NdisReceiveScaleParameters,
        hash_secret_key: [u8; 40],
        indirection_table: [u32; 1],
    }

    let rss_params = RssParams {
        params: rndisprot::NdisReceiveScaleParameters {
            header: rndisprot::NdisObjectHeader {
                object_type: rndisprot::NdisObjectType::RSS_PARAMETERS,
                revision: 1,
                size: size_of::<RssParams>() as u16,
            },
            flags: rndisprot::NdisRssParamFlags::new(),
            base_cpu_number: 0,
            hash_information: rndisprot::NdisHashInformation::new()
                .with_hash_function(rndisprot::NDIS_HASH_FUNCTION_TOEPLITZ),
            indirection_table_size: 4,
            pad0: 0,
            indirection_table_offset: offset_of!(RssParams, indirection_table) as u32,
            hash_secret_key_size: 40,
            pad1: 0,
            hash_secret_key_offset: offset_of!(RssParams, hash_secret_key) as u32,
            processor_masks_offset: 0,
            number_of_processor_masks: 0,
            processor_masks_entry_size: 0,
            default_processor_number: 0,
        },
        hash_secret_key: [0; 40],
        indirection_table: [0],
    };
    channel
        .send_rndis_control_message(
            rndisprot::MESSAGE_TYPE_SET_MSG,
            rndisprot::SetRequest {
                request_id: 0,
                oid: rndisprot::Oid::OID_GEN_RECEIVE_SCALE_PARAMETERS,
                information_buffer_length: size_of::<RssParams>() as u32,
                information_buffer_offset: size_of::<rndisprot::SetRequest>() as u32,
                device_vc_handle: 0,
            },
            rss_params.as_bytes(),
        )
        .await;
    let rndis_parser = channel.rndis_message_parser();
    let transaction_id = channel
        .read_with(|packet| match packet {
            IncomingPacket::Data(packet) => {
                let (header, external_ranges) = rndis_parser.parse_control_message(packet);
                assert_eq!(header.message_type, rndisprot::MESSAGE_TYPE_SET_CMPLT);
                let set_complete: rndisprot::SetComplete = rndis_parser.get(&external_ranges);
                assert_eq!(set_complete.status, rndisprot::STATUS_SUCCESS);
                packet.transaction_id().unwrap()
            }
            _ => panic!("Unexpected packet"),
        })
        .await
        .expect("RSS completion message");
    channel
        .write(OutgoingPacket {
            transaction_id,
            packet_type: OutgoingPacketType::Completion,
            payload: &NvspMessage {
                header: protocol::MessageHeader {
                    message_type: protocol::MESSAGE1_TYPE_SEND_RNDIS_PACKET_COMPLETE,
                },
                data: protocol::Message1SendRndisPacketComplete {
                    status: protocol::Status::SUCCESS,
                },
                padding: &[],
            }
            .payload(),
        })
        .await;
}

// Test: Configure RSS selecting a valid but unopened subchannel.
// Expected: The configuration is accepted without requiring that channel to open.
#[async_test]
async fn set_rss_parameter_no_valid_queues(driver: DefaultDriver) {
    let endpoint_state = TestNicEndpointState::new();
    let endpoint = TestNicEndpoint::new(Some(endpoint_state.clone()));
    let test_vf = Box::new(TestVirtualFunction::new(Some(123)));
    let builder = Nic::builder();
    let nic = builder.virtual_function(test_vf).build(
        &VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone())),
        Guid::new_random(),
        Box::new(endpoint),
        [1, 2, 3, 4, 5, 6].into(),
        0,
    );

    let mut nic = TestNicDevice::new_with_nic(&driver, nic).await;
    nic.start_vmbus_channel();
    let mut channel = nic.connect_vmbus_channel().await;
    channel
        .initialize(0, protocol::NdisConfigCapabilities::new().with_sriov(true))
        .await;

    #[repr(C)]
    #[derive(FromBytes, Immutable, IntoBytes, KnownLayout)]
    struct RssParams {
        params: rndisprot::NdisReceiveScaleParameters,
        hash_secret_key: [u8; 40],
        indirection_table: [u32; 1],
    }

    let rss_params = RssParams {
        params: rndisprot::NdisReceiveScaleParameters {
            header: rndisprot::NdisObjectHeader {
                object_type: rndisprot::NdisObjectType::RSS_PARAMETERS,
                revision: 1,
                size: size_of::<RssParams>() as u16,
            },
            flags: rndisprot::NdisRssParamFlags::new(),
            base_cpu_number: 0,
            hash_information: rndisprot::NdisHashInformation::new()
                .with_hash_function(rndisprot::NDIS_HASH_FUNCTION_TOEPLITZ),
            indirection_table_size: 4,
            pad0: 0,
            indirection_table_offset: offset_of!(RssParams, indirection_table) as u32,
            hash_secret_key_size: 40,
            pad1: 0,
            hash_secret_key_offset: offset_of!(RssParams, hash_secret_key) as u32,
            processor_masks_offset: 0,
            number_of_processor_masks: 0,
            processor_masks_entry_size: 0,
            default_processor_number: 0,
        },
        hash_secret_key: [0; 40],
        // There is no queue '1' as there are no subchannels.
        indirection_table: [1],
    };
    channel
        .send_rndis_control_message(
            rndisprot::MESSAGE_TYPE_SET_MSG,
            rndisprot::SetRequest {
                request_id: 0,
                oid: rndisprot::Oid::OID_GEN_RECEIVE_SCALE_PARAMETERS,
                information_buffer_length: size_of::<RssParams>() as u32,
                information_buffer_offset: size_of::<rndisprot::SetRequest>() as u32,
                device_vc_handle: 0,
            },
            rss_params.as_bytes(),
        )
        .await;
    let rndis_parser = channel.rndis_message_parser();
    let transaction_id = channel
        .read_with(|packet| match packet {
            IncomingPacket::Data(packet) => {
                let (header, external_ranges) = rndis_parser.parse_control_message(packet);
                assert_eq!(header.message_type, rndisprot::MESSAGE_TYPE_SET_CMPLT);
                let set_complete: rndisprot::SetComplete = rndis_parser.get(&external_ranges);
                assert_eq!(set_complete.status, rndisprot::STATUS_SUCCESS);
                packet.transaction_id().unwrap()
            }
            _ => panic!("Unexpected packet"),
        })
        .await
        .expect("RSS completion message");
    channel
        .write(OutgoingPacket {
            transaction_id,
            packet_type: OutgoingPacketType::Completion,
            payload: &NvspMessage {
                header: protocol::MessageHeader {
                    message_type: protocol::MESSAGE1_TYPE_SEND_RNDIS_PACKET_COMPLETE,
                },
                data: protocol::Message1SendRndisPacketComplete {
                    status: protocol::Status::SUCCESS,
                },
                padding: &[],
            }
            .payload(),
        })
        .await;
}

// Don't include queue zero in the indirection table. Worker[0] is supposed to
// own the reserved IDs, meaning it is always expected to have an operable
// queue.
// Test: Configure RSS without queue zero and then open the selected subchannel.
// Expected: Primary control completion and the transmit indirection table survive.
#[async_test]
async fn set_rss_parameter_unused_first_queue(driver: DefaultDriver) {
    let endpoint_state = TestNicEndpointState::new();
    let endpoint = TestNicEndpoint::new(Some(endpoint_state.clone()));
    let test_vf = Box::new(TestVirtualFunction::new(Some(123)));
    let test_vf_state = test_vf.state();
    let builder = Nic::builder();
    let nic = builder.virtual_function(test_vf).build(
        &VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone())),
        Guid::new_random(),
        Box::new(endpoint),
        [1, 2, 3, 4, 5, 6].into(),
        0,
    );

    let mut nic = TestNicDevice::new_with_nic(&driver, nic).await;
    nic.start_vmbus_channel();
    let mut channel = nic.connect_vmbus_channel().await;
    channel
        .initialize(1, protocol::NdisConfigCapabilities::new().with_sriov(true))
        .await;

    channel
        .send_rndis_control_message(
            rndisprot::MESSAGE_TYPE_INITIALIZE_MSG,
            rndisprot::InitializeRequest {
                request_id: 123,
                major_version: rndisprot::MAJOR_VERSION,
                minor_version: rndisprot::MINOR_VERSION,
                max_transfer_size: 0,
            },
            &[],
        )
        .await;

    let _: rndisprot::InitializeComplete = channel
        .read_rndis_control_message(rndisprot::MESSAGE_TYPE_INITIALIZE_CMPLT)
        .await
        .unwrap();

    channel
        .read_with(|packet| match packet {
            IncomingPacket::Data(_) => (),
            _ => panic!("Unexpected packet"),
        })
        .await
        .expect("association packet");

    assert!(
        test_vf_state
            .await_ready(true, Duration::from_millis(333))
            .await
            .is_ok()
    );

    let message = NvspMessage {
        header: protocol::MessageHeader {
            message_type: protocol::MESSAGE5_TYPE_SUB_CHANNEL,
        },
        data: protocol::Message5SubchannelRequest {
            operation: protocol::SubchannelOperation::ALLOCATE,
            num_sub_channels: 1,
        },
        padding: &[],
    };
    channel
        .write(OutgoingPacket {
            transaction_id: 123,
            packet_type: OutgoingPacketType::InBandWithCompletion,
            payload: &message.payload(),
        })
        .await;
    channel
        .read_with(|packet| match packet {
            IncomingPacket::Completion(completion) => {
                let mut reader = completion.reader();
                let header: protocol::MessageHeader = reader.read_plain().unwrap();
                assert_eq!(header.message_type, protocol::MESSAGE5_TYPE_SUB_CHANNEL);
                let completion_data: protocol::Message5SubchannelComplete =
                    reader.read_plain().unwrap();
                assert_eq!(completion_data.status, protocol::Status::SUCCESS);
                assert_eq!(completion_data.num_sub_channels, 1);
            }
            _ => panic!("Unexpected packet"),
        })
        .await
        .expect("completion message");

    #[repr(C)]
    #[derive(FromBytes, Immutable, IntoBytes, KnownLayout)]
    struct RssParams {
        params: rndisprot::NdisReceiveScaleParameters,
        hash_secret_key: [u8; 40],
        indirection_table: [u32; 1],
    }

    let rss_params = RssParams {
        params: rndisprot::NdisReceiveScaleParameters {
            header: rndisprot::NdisObjectHeader {
                object_type: rndisprot::NdisObjectType::RSS_PARAMETERS,
                revision: 1,
                size: size_of::<RssParams>() as u16,
            },
            flags: rndisprot::NdisRssParamFlags::new(),
            base_cpu_number: 0,
            hash_information: rndisprot::NdisHashInformation::new()
                .with_hash_function(rndisprot::NDIS_HASH_FUNCTION_TOEPLITZ),
            indirection_table_size: 4,
            pad0: 0,
            indirection_table_offset: offset_of!(RssParams, indirection_table) as u32,
            hash_secret_key_size: 40,
            pad1: 0,
            hash_secret_key_offset: offset_of!(RssParams, hash_secret_key) as u32,
            processor_masks_offset: 0,
            number_of_processor_masks: 0,
            processor_masks_entry_size: 0,
            default_processor_number: 0,
        },
        hash_secret_key: [0; 40],
        indirection_table: [1],
    };
    channel
        .send_rndis_control_message(
            rndisprot::MESSAGE_TYPE_SET_MSG,
            rndisprot::SetRequest {
                request_id: 0,
                oid: rndisprot::Oid::OID_GEN_RECEIVE_SCALE_PARAMETERS,
                information_buffer_length: size_of::<RssParams>() as u32,
                information_buffer_offset: size_of::<rndisprot::SetRequest>() as u32,
                device_vc_handle: 0,
            },
            rss_params.as_bytes(),
        )
        .await;
    let rndis_parser = channel.rndis_message_parser();
    let transaction_id = channel
        .read_with(|packet| match packet {
            IncomingPacket::Data(packet) => {
                let (header, external_ranges) = rndis_parser.parse_control_message(packet);
                assert_eq!(header.message_type, rndisprot::MESSAGE_TYPE_SET_CMPLT);
                let set_complete: rndisprot::SetComplete = rndis_parser.get(&external_ranges);
                assert_eq!(set_complete.status, rndisprot::STATUS_SUCCESS);
                packet.transaction_id().unwrap()
            }
            _ => panic!("Unexpected packet"),
        })
        .await
        .expect("RSS completion message");

    channel.connect_subchannel(1).await;

    channel
        .read_with(|packet| match packet {
            IncomingPacket::Data(packet) => {
                let mut reader = packet.reader();
                let header: protocol::MessageHeader = reader.read_plain().unwrap();
                assert_eq!(
                    header.message_type,
                    protocol::MESSAGE5_TYPE_SEND_INDIRECTION_TABLE
                );
                let indirection_table_desc: protocol::Message5SendIndirectionTable =
                    reader.read_plain().unwrap();
                let skip_bytes = indirection_table_desc.table_offset as usize
                    - (size_of::<protocol::MessageHeader>()
                        + size_of::<protocol::Message5SendIndirectionTable>());
                assert!(reader.skip(skip_bytes).is_ok());
                let indirection_table: Vec<u32> = reader
                    .read_n(indirection_table_desc.table_entry_count as usize)
                    .unwrap();
                // TODO: Is this supposed to reflect the table we sent?
                for (idx, queue_idx) in indirection_table.iter().enumerate() {
                    assert_eq!(*queue_idx, idx as u32 % 2);
                }
            }
            _ => panic!("Unexpected packet"),
        })
        .await
        .expect("indirection table message after all channels connected");

    // Complete the MESSAGE_TYPE_SET_CMPLT packet from earlier.
    channel
        .write(OutgoingPacket {
            transaction_id,
            packet_type: OutgoingPacketType::Completion,
            payload: &NvspMessage {
                header: protocol::MessageHeader {
                    message_type: protocol::MESSAGE1_TYPE_SEND_RNDIS_PACKET_COMPLETE,
                },
                data: protocol::Message1SendRndisPacketComplete {
                    status: protocol::Status::SUCCESS,
                },
                padding: &[],
            }
            .payload(),
        })
        .await;
}

// Test: Send a complete Ethernet payload through GPA-direct RNDIS framing.
// Expected: The backend receives all bytes and the guest receives success.
#[async_test]
async fn rndis_send_single_packet_message(driver: DefaultDriver) {
    let endpoint_state = TestNicEndpointState::new();
    let endpoint = TestNicEndpoint::new(Some(endpoint_state.clone()));
    let builder = Nic::builder();
    let nic = builder.build(
        &VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone())),
        Guid::new_random(),
        Box::new(endpoint),
        [1, 2, 3, 4, 5, 6].into(),
        0,
    );

    let mut nic = TestNicDevice::new_with_nic(&driver, nic).await;
    nic.start_vmbus_channel();
    let mut channel = nic.connect_vmbus_channel().await;
    channel
        .initialize(0, protocol::NdisConfigCapabilities::new())
        .await;
    channel
        .send_rndis_control_message(
            rndisprot::MESSAGE_TYPE_INITIALIZE_MSG,
            rndisprot::InitializeRequest {
                request_id: 123,
                major_version: rndisprot::MAJOR_VERSION,
                minor_version: rndisprot::MINOR_VERSION,
                max_transfer_size: 0,
            },
            &[],
        )
        .await;

    let initialize_complete: rndisprot::InitializeComplete = channel
        .read_rndis_control_message(rndisprot::MESSAGE_TYPE_INITIALIZE_CMPLT)
        .await
        .unwrap();
    assert_eq!(initialize_complete.request_id, 123);
    assert_eq!(initialize_complete.status, rndisprot::STATUS_SUCCESS);
    assert_eq!(initialize_complete.major_version, rndisprot::MAJOR_VERSION);
    assert_eq!(initialize_complete.minor_version, rndisprot::MINOR_VERSION);

    assert_eq!(endpoint_state.lock().stop_endpoint_counter, 1);

    let frame = vec![0xCC; 60];
    channel
        .send_rndis_control_message_no_completion(
            rndisprot::MESSAGE_TYPE_PACKET_MSG,
            rndisprot::Packet {
                data_offset: size_of::<rndisprot::Packet>() as u32,
                data_length: frame.len() as u32,
                oob_data_offset: 0,
                oob_data_length: 0,
                num_oob_data_elements: 0,
                per_packet_info_offset: 0,
                per_packet_info_length: 0,
                vc_handle: 0,
                reserved: 0,
            },
            frame.as_slice(),
        )
        .await;

    let completion = channel.read_rndis_packet_complete_message().await.unwrap();
    assert_eq!(completion.status, protocol::Status::SUCCESS);
    assert_eq!(endpoint_state.lock().tx_packets, [frame]);
}

#[test]
fn checked_tx_segment_count_boundary() {
    assert_eq!(checked_tx_segment_count(1).unwrap(), 1);
    assert_eq!(checked_tx_segment_count(u8::MAX.into()).unwrap(), u8::MAX);
    assert!(matches!(
        checked_tx_segment_count(usize::from(u8::MAX) + 1),
        Err(WorkerError::TooManyTxSegments(256))
    ));
}

// Test: Submit two concatenated RNDIS packets and then a zero-length second packet.
// Expected: Valid payloads reach the backend; the malformed batch fails explicitly.
#[async_test]
async fn rndis_send_multiple_packet_message(driver: DefaultDriver) {
    let endpoint_state = TestNicEndpointState::new();
    let endpoint = TestNicEndpoint::new(Some(endpoint_state.clone()));
    let builder = Nic::builder();
    let nic = builder.build(
        &VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone())),
        Guid::new_random(),
        Box::new(endpoint),
        [1, 2, 3, 4, 5, 6].into(),
        0,
    );

    let mut nic = TestNicDevice::new_with_nic(&driver, nic).await;
    nic.start_vmbus_channel();
    let mut channel = nic.connect_vmbus_channel().await;
    channel
        .initialize(0, protocol::NdisConfigCapabilities::new())
        .await;
    channel
        .send_rndis_control_message(
            rndisprot::MESSAGE_TYPE_INITIALIZE_MSG,
            rndisprot::InitializeRequest {
                request_id: 123,
                major_version: rndisprot::MAJOR_VERSION,
                minor_version: rndisprot::MINOR_VERSION,
                max_transfer_size: 0,
            },
            &[],
        )
        .await;

    let initialize_complete: rndisprot::InitializeComplete = channel
        .read_rndis_control_message(rndisprot::MESSAGE_TYPE_INITIALIZE_CMPLT)
        .await
        .unwrap();
    assert_eq!(initialize_complete.request_id, 123);
    assert_eq!(initialize_complete.status, rndisprot::STATUS_SUCCESS);
    assert_eq!(initialize_complete.major_version, rndisprot::MAJOR_VERSION);
    assert_eq!(initialize_complete.minor_version, rndisprot::MINOR_VERSION);

    assert_eq!(endpoint_state.lock().stop_endpoint_counter, 1);

    let extras = vec![vec![0xAA; 20], vec![0xBB; 20]];
    let mut packets = vec![
        rndisprot::Packet {
            data_offset: size_of::<rndisprot::Packet>() as u32,
            data_length: extras[0].len() as u32,
            oob_data_offset: 0,
            oob_data_length: 0,
            num_oob_data_elements: 0,
            per_packet_info_offset: 0,
            per_packet_info_length: 0,
            vc_handle: 0,
            reserved: 0,
        },
        rndisprot::Packet {
            data_offset: size_of::<rndisprot::Packet>() as u32,
            data_length: extras[1].len() as u32,
            oob_data_offset: 0,
            oob_data_length: 0,
            num_oob_data_elements: 0,
            per_packet_info_offset: 0,
            per_packet_info_length: 0,
            vc_handle: 0,
            reserved: 0,
        },
    ];
    channel
        .send_rndis_multiplepacket_no_completion(packets.clone(), extras.clone())
        .await;

    let completion = channel.read_rndis_packet_complete_message().await.unwrap();
    assert_eq!(completion.status, protocol::Status::SUCCESS);
    assert_eq!(endpoint_state.lock().tx_packets, extras);

    // Assign the second RNDIS packet an invalid length
    packets[1].data_length = 0;

    channel
        .send_rndis_multiplepacket_no_completion(packets, extras)
        .await;
    let completion = channel.read_rndis_packet_complete_message().await.unwrap();
    assert_eq!(completion.status, protocol::Status::FAILURE);
    assert_eq!(endpoint_state.lock().tx_packets.len(), 2);
}

// Start with six queues (primary plus five subchannels) each with one receive
// buffer. Send an rx packet on each queue. Then reduce active queues to four,
// such that the total receive buffers (six) does not evenly divide among the
// remaining queues. Complete the packets on the original queues they were
// received to ensure that they are redirected appropriately to the new owning
// queue.
// Test: Reduce six receive queues to four with outstanding buffers on every queue.
// Expected: Completions on old queues return capacity to each new owning queue.
#[async_test]
async fn set_rss_parameter_bufs_not_evenly_divisible(driver: DefaultDriver) {
    const TOTAL_QUEUES: u32 = 6;
    let endpoint_state = TestNicEndpointState::new();
    let endpoint = TestNicEndpoint::new(Some(endpoint_state.clone()));
    let test_vf = Box::new(TestVirtualFunction::new(Some(123)));
    let builder = Nic::builder();
    let nic = builder.virtual_function(test_vf).build(
        &VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone())),
        Guid::new_random(),
        Box::new(endpoint),
        [1, 2, 3, 4, 5, 6].into(),
        0,
    );

    let mut nic = TestNicDevice::new_with_nic(&driver, nic).await;
    nic.start_vmbus_channel();
    let mut channel = nic.connect_vmbus_channel().await;
    channel
        .initialize(
            TOTAL_QUEUES as usize - 1,
            protocol::NdisConfigCapabilities::new().with_sriov(true),
        )
        .await;

    let rndis_parser = channel.rndis_message_parser();

    channel
        .send_rndis_control_message(
            rndisprot::MESSAGE_TYPE_INITIALIZE_MSG,
            rndisprot::InitializeRequest {
                request_id: 123,
                major_version: rndisprot::MAJOR_VERSION,
                minor_version: rndisprot::MINOR_VERSION,
                max_transfer_size: 0,
            },
            &[],
        )
        .await;

    let _: rndisprot::InitializeComplete = channel
        .read_rndis_control_message(rndisprot::MESSAGE_TYPE_INITIALIZE_CMPLT)
        .await
        .unwrap();

    channel
        .read_with(|packet| match packet {
            IncomingPacket::Data(_) => (),
            _ => panic!("Unexpected packet"),
        })
        .await
        .expect("association packet");

    let message = NvspMessage {
        header: protocol::MessageHeader {
            message_type: protocol::MESSAGE5_TYPE_SUB_CHANNEL,
        },
        data: protocol::Message5SubchannelRequest {
            operation: protocol::SubchannelOperation::ALLOCATE,
            num_sub_channels: TOTAL_QUEUES - 1,
        },
        padding: &[],
    };
    channel
        .write(OutgoingPacket {
            transaction_id: 123,
            packet_type: OutgoingPacketType::InBandWithCompletion,
            payload: &message.payload(),
        })
        .await;
    channel
        .read_with(|packet| match packet {
            IncomingPacket::Completion(completion) => {
                let mut reader = completion.reader();
                let header: protocol::MessageHeader = reader.read_plain().unwrap();
                assert_eq!(header.message_type, protocol::MESSAGE5_TYPE_SUB_CHANNEL);
                let completion_data: protocol::Message5SubchannelComplete =
                    reader.read_plain().unwrap();
                assert_eq!(completion_data.status, protocol::Status::SUCCESS);
                assert_eq!(completion_data.num_sub_channels, TOTAL_QUEUES - 1);
            }
            _ => panic!("Unexpected packet"),
        })
        .await
        .expect("completion message");

    for idx in 1..TOTAL_QUEUES {
        channel.connect_subchannel(idx).await;
    }

    let transaction_id = channel
        .read_with(|packet| match packet {
            IncomingPacket::Data(packet) => {
                let mut reader = packet.reader();
                let header: protocol::MessageHeader = reader.read_plain().unwrap();
                assert_eq!(
                    header.message_type,
                    protocol::MESSAGE5_TYPE_SEND_INDIRECTION_TABLE
                );
                packet.transaction_id()
            }
            _ => panic!("Unexpected packet"),
        })
        .await
        .expect("indirection table message after all channels connected");
    if let Some(transaction_id) = transaction_id {
        channel
            .write(OutgoingPacket {
                transaction_id,
                packet_type: OutgoingPacketType::Completion,
                payload: &NvspMessage {
                    header: protocol::MessageHeader {
                        message_type: protocol::MESSAGE1_TYPE_SEND_RNDIS_PACKET_COMPLETE,
                    },
                    data: protocol::Message1SendRndisPacketComplete {
                        status: protocol::Status::SUCCESS,
                    },
                    padding: &[],
                }
                .payload(),
            })
            .await;
    }

    // Set packet filter
    channel
        .send_rndis_control_message(
            rndisprot::MESSAGE_TYPE_SET_MSG,
            rndisprot::SetRequest {
                request_id: 0,
                oid: rndisprot::Oid::OID_GEN_CURRENT_PACKET_FILTER,
                information_buffer_length: size_of::<u32>() as u32,
                information_buffer_offset: size_of::<rndisprot::SetRequest>() as u32,
                device_vc_handle: 0,
            },
            &rndisprot::NPROTO_PACKET_FILTER.into_bits().to_le_bytes(),
        )
        .await;

    let set_complete: rndisprot::SetComplete = channel
        .read_rndis_control_message(rndisprot::MESSAGE_TYPE_SET_CMPLT)
        .await
        .unwrap();

    assert_eq!(set_complete.request_id, 0);
    assert_eq!(set_complete.status, rndisprot::STATUS_SUCCESS);

    // Receive a packet on every queue.
    {
        let locked_state = endpoint_state.lock();
        for idx in 0..locked_state.queues.len() {
            locked_state.send_rx(idx, vec![idx as u8]);
        }
    }

    // Get the transaction IDs for all of the received packets.
    let mut rx_tx_ids = Vec::new();
    for idx in 0..TOTAL_QUEUES {
        rx_tx_ids.push(
            channel
                .read_subchannel_with(idx, |packet| match packet {
                    IncomingPacket::Data(packet) => {
                        let (_, external_ranges) = rndis_parser.parse_data_message(packet);
                        let data: u8 = rndis_parser.get_data_packet_content(&external_ranges);
                        assert_eq!(idx, data as u32);
                        packet.transaction_id().unwrap()
                    }
                    _ => panic!("Unexpected packet"),
                })
                .await
                .expect("Data packet"),
        );
    }

    // Reduce to four active queues.
    #[repr(C)]
    #[derive(FromBytes, Immutable, IntoBytes, KnownLayout)]
    struct RssParams {
        params: rndisprot::NdisReceiveScaleParameters,
        hash_secret_key: [u8; 40],
        indirection_table: [u32; 4],
    }

    let rss_params = RssParams {
        params: rndisprot::NdisReceiveScaleParameters {
            header: rndisprot::NdisObjectHeader {
                object_type: rndisprot::NdisObjectType::RSS_PARAMETERS,
                revision: 1,
                size: size_of::<RssParams>() as u16,
            },
            flags: rndisprot::NdisRssParamFlags::new(),
            base_cpu_number: 0,
            hash_information: rndisprot::NdisHashInformation::new()
                .with_hash_function(rndisprot::NDIS_HASH_FUNCTION_TOEPLITZ),
            indirection_table_size: 4 * size_of::<u32>() as u16,
            pad0: 0,
            indirection_table_offset: offset_of!(RssParams, indirection_table) as u32,
            hash_secret_key_size: 40,
            pad1: 0,
            hash_secret_key_offset: offset_of!(RssParams, hash_secret_key) as u32,
            processor_masks_offset: 0,
            number_of_processor_masks: 0,
            processor_masks_entry_size: 0,
            default_processor_number: 0,
        },
        hash_secret_key: [0; 40],
        indirection_table: [0, 1, 2, 3],
    };
    channel
        .send_rndis_control_message(
            rndisprot::MESSAGE_TYPE_SET_MSG,
            rndisprot::SetRequest {
                request_id: 0,
                oid: rndisprot::Oid::OID_GEN_RECEIVE_SCALE_PARAMETERS,
                information_buffer_length: size_of::<RssParams>() as u32,
                information_buffer_offset: size_of::<rndisprot::SetRequest>() as u32,
                device_vc_handle: 0,
            },
            rss_params.as_bytes(),
        )
        .await;
    let transaction_id = channel
        .read_with(|packet| match packet {
            IncomingPacket::Data(packet) => {
                let (header, external_ranges) = rndis_parser.parse_control_message(packet);
                assert_eq!(header.message_type, rndisprot::MESSAGE_TYPE_SET_CMPLT);
                let set_complete: rndisprot::SetComplete = rndis_parser.get(&external_ranges);
                assert_eq!(set_complete.status, rndisprot::STATUS_SUCCESS);
                packet.transaction_id().unwrap()
            }
            _ => panic!("Unexpected packet"),
        })
        .await
        .expect("RSS completion message");
    channel
        .write(OutgoingPacket {
            transaction_id,
            packet_type: OutgoingPacketType::Completion,
            payload: &NvspMessage {
                header: protocol::MessageHeader {
                    message_type: protocol::MESSAGE1_TYPE_SEND_RNDIS_PACKET_COMPLETE,
                },
                data: protocol::Message1SendRndisPacketComplete {
                    status: protocol::Status::SUCCESS,
                },
                padding: &[],
            }
            .payload(),
        })
        .await;

    // Complete the rx packets on the original six queues.
    for (idx, rx_tx_id) in rx_tx_ids.into_iter().enumerate() {
        tracing::info!(idx, rx_tx_id, "completing receive packet");
        channel
            .write_subchannel(
                idx as u32,
                OutgoingPacket {
                    transaction_id: rx_tx_id,
                    packet_type: OutgoingPacketType::Completion,
                    payload: &NvspMessage {
                        header: protocol::MessageHeader {
                            message_type: protocol::MESSAGE1_TYPE_SEND_RNDIS_PACKET_COMPLETE,
                        },
                        data: protocol::Message1SendRndisPacketComplete {
                            status: protocol::Status::SUCCESS,
                        },
                        padding: &[],
                    }
                    .payload(),
                },
            )
            .await;
    }
    for round in 0..2 {
        for idx in 0..4 {
            let expected = [0x40 + round * 4 + idx as u8; 60];
            endpoint_state
                .lock()
                .send_rx(idx as usize, expected.to_vec());
            let transaction_id = channel
                .read_subchannel_with(idx, |packet| {
                    let IncomingPacket::Data(data) = packet else {
                        panic!("expected peer receive packet")
                    };
                    let (header, ranges) = rndis_parser.parse_data_message(data);
                    assert_eq!(header.message_type, rndisprot::MESSAGE_TYPE_PACKET_MSG);
                    let received: [u8; 60] = rndis_parser.get_data_packet_content(&ranges);
                    assert_eq!(received, expected, "queue {idx}, round {round}");
                    data.transaction_id().unwrap()
                })
                .await
                .expect("old-queue completion must return new-owner capacity");
            channel
                .write_subchannel(
                    idx,
                    OutgoingPacket {
                        transaction_id,
                        packet_type: OutgoingPacketType::Completion,
                        payload: &NvspMessage {
                            header: protocol::MessageHeader {
                                message_type: protocol::MESSAGE1_TYPE_SEND_RNDIS_PACKET_COMPLETE,
                            },
                            data: protocol::Message1SendRndisPacketComplete {
                                status: protocol::Status::SUCCESS,
                            },
                            padding: &[],
                        }
                        .payload(),
                    },
                )
                .await;
        }
    }
}

// The netvsp task coordinator can be interrupted for various reasons:
//     1. A notification from the main worker task.
//     2. A notification from the endpoint or VF control.
//     3. A vmbus operation, like retarget VP.
//
// Each of these will cause processing of the main worker loop and/or
// coordinator processing to restart, while there may be oustanding work in
// flight. Stress some of these restart mechanisms to make sure work is not
// lost and state is maintained properly during these transitions.
// Test: Interleave VF, link, retarget and guest requests across worker restarts.
// Expected: Guest work continues and host-initiated switches select synthetic.
#[async_test]
async fn race_coordinator_and_worker_stop_events(driver: DefaultDriver) {
    let endpoint_state = TestNicEndpointState::new();
    let endpoint = TestNicEndpoint::new(Some(endpoint_state.clone()));
    let test_vf = Box::new(TestVirtualFunction::new(Some(123)));
    let test_vf_state = test_vf.state();
    let builder = Nic::builder();
    let nic = builder.virtual_function(test_vf).build(
        &VmTaskDriverSource::new(ThreadDriverBackend::new(driver.clone())),
        Guid::new_random(),
        Box::new(endpoint),
        [1, 2, 3, 4, 5, 6].into(),
        0,
    );

    let mut nic = TestNicDevice::new_with_nic(&driver, nic).await;
    nic.start_vmbus_channel();
    let mut channel = nic.connect_vmbus_channel().await;
    channel
        .initialize(0, protocol::NdisConfigCapabilities::new().with_sriov(true))
        .await;
    channel
        .send_rndis_control_message(
            rndisprot::MESSAGE_TYPE_INITIALIZE_MSG,
            rndisprot::InitializeRequest {
                request_id: 123,
                major_version: rndisprot::MAJOR_VERSION,
                minor_version: rndisprot::MINOR_VERSION,
                max_transfer_size: 0,
            },
            &[],
        )
        .await;

    let _: rndisprot::InitializeComplete = channel
        .read_rndis_control_message(rndisprot::MESSAGE_TYPE_INITIALIZE_CMPLT)
        .await
        .unwrap();

    let _ = channel
        .read_with(|packet| match packet {
            IncomingPacket::Data(data) => {
                let mut reader = data.reader();
                let header: protocol::MessageHeader = reader.read_plain().unwrap();
                assert_eq!(
                    header.message_type,
                    protocol::MESSAGE4_TYPE_SEND_VF_ASSOCIATION,
                );
                let association_data: protocol::Message4SendVfAssociation =
                    reader.read_plain().unwrap();
                assert_eq!(association_data.vf_allocated, 1);
                assert_eq!(association_data.serial_number, test_vf_state.id().unwrap());
                data.transaction_id().expect("should request completion")
            }
            _ => panic!("Unexpected packet"),
        })
        .await
        .expect("association packet");

    assert!(
        test_vf_state
            .await_ready(true, Duration::from_millis(333))
            .await
            .is_ok()
    );

    let link_update_completion_message = NvspMessage {
        header: protocol::MessageHeader {
            message_type: protocol::MESSAGE1_TYPE_SEND_RNDIS_PACKET_COMPLETE,
        },
        data: protocol::Message1SendRndisPacketComplete {
            status: protocol::Status::SUCCESS,
        },
        padding: &[],
    };

    let rndis_parser = channel.rndis_message_parser();
    for i in 0..25 {
        // Trigger a link update 2/3 of the time. This also will queue a timer,
        // which is another event, as true->true is considered a toggle.
        let link_update = if (i % 3) < 2 {
            TestNicEndpointState::update_link_status(&endpoint_state, [true].as_slice());
            true
        } else {
            false
        };
        // Change the VF availability every other instance.
        if (i % 2) == 0 {
            let is_add = (i % 4) == 0;
            test_vf_state
                .update_id(
                    if is_add { Some(124) } else { None },
                    Some(Duration::from_millis(100)),
                )
                .await
                .unwrap();
        }

        // send switch data path messages
        channel
            .write(OutgoingPacket {
                transaction_id: 123,
                packet_type: OutgoingPacketType::InBandWithCompletion,
                payload: &NvspMessage {
                    header: protocol::MessageHeader {
                        message_type: protocol::MESSAGE4_TYPE_SWITCH_DATA_PATH,
                    },
                    data: protocol::Message4SwitchDataPath {
                        active_data_path: protocol::DataPath::SYNTHETIC.0,
                    },
                    padding: &[],
                }
                .payload(),
            })
            .await;
        channel
            .write(OutgoingPacket {
                transaction_id: 123,
                packet_type: OutgoingPacketType::InBandWithCompletion,
                payload: &NvspMessage {
                    header: protocol::MessageHeader {
                        message_type: protocol::MESSAGE4_TYPE_SWITCH_DATA_PATH,
                    },
                    data: protocol::Message4SwitchDataPath {
                        active_data_path: protocol::DataPath::VF.0,
                    },
                    padding: &[],
                }
                .payload(),
            })
            .await;

        let mut extra_packets = i;
        for _ in 0..extra_packets {
            channel
                .send_rndis_control_message_no_completion(
                    rndisprot::MESSAGE_TYPE_KEEPALIVE_MSG,
                    rndisprot::KeepaliveRequest { request_id: i },
                    &[],
                )
                .await;
        }

        // Trigger a retarget VP 2/3 of the time offset with the link update,
        // such that 1/3 times only link update or retarget VP will be
        // triggered.
        if (i % 3) != 1 {
            channel.retarget_vp(i).await;
        }

        if link_update {
            extra_packets += 1;
        }
        loop {
            if extra_packets == 0 {
                break;
            }
            let link_update_id = channel
                .read_with(|packet| match packet {
                    IncomingPacket::Completion(_) => None,
                    IncomingPacket::Data(data) => {
                        let mut reader = data.reader();
                        let header: protocol::MessageHeader = reader.read_plain().unwrap();
                        match header.message_type {
                            protocol::MESSAGE4_TYPE_SEND_VF_ASSOCIATION => {
                                let association_data: protocol::Message4SendVfAssociation =
                                    reader.read_plain().unwrap();
                                tracing::info!(
                                    is_vf = association_data.vf_allocated,
                                    vfid = association_data.serial_number,
                                    "Message: VF association"
                                );
                            }
                            protocol::MESSAGE4_TYPE_SWITCH_DATA_PATH => {
                                tracing::info!("Message: switch data path");
                                let switch_result: protocol::Message4SwitchDataPath =
                                    reader.read_plain().unwrap();
                                // Switch data path is expected when the data
                                // path is forced to synthetic.
                                assert_eq!(
                                    switch_result.active_data_path,
                                    protocol::DataPath::SYNTHETIC.0
                                );
                            }
                            _ => {
                                let (rndis_header, _) = rndis_parser.parse_control_message(data);
                                if rndis_header.message_type
                                    == rndisprot::MESSAGE_TYPE_KEEPALIVE_CMPLT
                                {
                                    tracing::info!("Message: keepalive completion");
                                } else {
                                    tracing::info!(
                                        rndis_header.message_type,
                                        "Message: link status update"
                                    );
                                }
                            }
                        }
                        Some(data.transaction_id().expect("should request completion"))
                    }
                })
                .await
                .expect("completion message");
            if let Some(transaction_id) = link_update_id {
                channel
                    .write(OutgoingPacket {
                        transaction_id,
                        packet_type: OutgoingPacketType::Completion,
                        payload: &link_update_completion_message.payload(),
                    })
                    .await;
            } else {
                extra_packets -= 1;
            }
        }
    }
}

// Test: Send a TCP packet requesting segmentation offload.
// Expected: Full data and segmentation metadata reach the backend with success.
#[async_test]
async fn rndis_send_lso_packet(driver: DefaultDriver) {
    let endpoint_state = TestNicEndpointState::new();
    let endpoint = TestNicEndpoint::new(Some(endpoint_state.clone()));
    let builder = Nic::builder();
    let nic = builder.build(
        &VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone())),
        Guid::new_random(),
        Box::new(endpoint),
        [1, 2, 3, 4, 5, 6].into(),
        0,
    );

    let mut nic = TestNicDevice::new_with_nic(&driver, nic).await;
    nic.start_vmbus_channel();
    let mut channel = nic.connect_vmbus_channel().await;
    channel
        .initialize(0, protocol::NdisConfigCapabilities::new())
        .await;
    channel
        .send_rndis_control_message(
            rndisprot::MESSAGE_TYPE_INITIALIZE_MSG,
            rndisprot::InitializeRequest {
                request_id: 123,
                major_version: rndisprot::MAJOR_VERSION,
                minor_version: rndisprot::MINOR_VERSION,
                max_transfer_size: 0,
            },
            &[],
        )
        .await;

    let initialize_complete: rndisprot::InitializeComplete = channel
        .read_rndis_control_message(rndisprot::MESSAGE_TYPE_INITIALIZE_CMPLT)
        .await
        .unwrap();
    assert_eq!(initialize_complete.request_id, 123);
    assert_eq!(initialize_complete.status, rndisprot::STATUS_SUCCESS);
    assert_eq!(initialize_complete.major_version, rndisprot::MAJOR_VERSION);
    assert_eq!(initialize_complete.minor_version, rndisprot::MINOR_VERSION);

    assert_eq!(endpoint_state.lock().stop_endpoint_counter, 1);

    let data = build_ipv4_tcp_packet();
    let tcp_checksum = false;
    let udp_checksum = false;
    let lso = true;
    channel
        .send_rndis_packet_offload(data.as_slice(), tcp_checksum, udp_checksum, lso)
        .await;

    let completion = channel.read_rndis_packet_complete_message().await.unwrap();
    assert_eq!(completion.status, protocol::Status::SUCCESS);
    let state = endpoint_state.lock();
    assert_eq!(state.tx_packets, [data]);
    assert_eq!(state.tx_metadata.len(), 1);
    assert!(state.tx_metadata[0].flags.offload_tcp_segmentation());
    assert_eq!(state.tx_metadata[0].l4_len, 20);
    assert_eq!(state.tx_metadata[0].max_segment_size, 1460);
}

// Test: Send LSO requests at and immediately above the backend MSS width.
// Expected: MSS 65535 is preserved; MSS 65536 fails without backend delivery.
#[async_test]
async fn rndis_send_lso_packet_mss_boundary(driver: DefaultDriver) {
    let endpoint_state = TestNicEndpointState::new();
    let endpoint = TestNicEndpoint::new(Some(endpoint_state.clone()));
    let nic = Nic::builder().build(
        &VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone())),
        Guid::new_random(),
        Box::new(endpoint),
        [1, 2, 3, 4, 5, 6].into(),
        0,
    );
    let mut nic = TestNicDevice::new_with_nic(&driver, nic).await;
    nic.start_vmbus_channel();
    let mut channel = nic.connect_vmbus_channel().await;
    channel
        .initialize(0, protocol::NdisConfigCapabilities::new())
        .await;
    channel
        .send_rndis_control_message(
            rndisprot::MESSAGE_TYPE_INITIALIZE_MSG,
            rndisprot::InitializeRequest {
                request_id: 123,
                major_version: rndisprot::MAJOR_VERSION,
                minor_version: rndisprot::MINOR_VERSION,
                max_transfer_size: 0,
            },
            &[],
        )
        .await;
    let initialize_complete: rndisprot::InitializeComplete = channel
        .read_rndis_control_message(rndisprot::MESSAGE_TYPE_INITIALIZE_CMPLT)
        .await
        .unwrap();
    assert_eq!(initialize_complete.status, rndisprot::STATUS_SUCCESS);

    let data = build_ipv4_tcp_packet();
    channel
        .send_rndis_lso_packet_with_mss(&data, u16::MAX.into())
        .await;
    let completion = channel.read_rndis_packet_complete_message().await.unwrap();
    assert_eq!(completion.status, protocol::Status::SUCCESS);
    {
        let state = endpoint_state.lock();
        assert_eq!(state.tx_packets.as_slice(), std::slice::from_ref(&data));
        assert_eq!(state.tx_metadata.len(), 1);
        assert_eq!(state.tx_metadata[0].max_segment_size, u16::MAX);
    }

    channel
        .send_rndis_lso_packet_with_mss(&data, u32::from(u16::MAX) + 1)
        .await;
    let completion = channel.read_rndis_packet_complete_message().await.unwrap();
    assert_eq!(completion.status, protocol::Status::FAILURE);
    assert_eq!(endpoint_state.lock().tx_packets.len(), 1);

    channel.send_rndis_lso_packet_with_mss(&data, 1460).await;
    let completion = channel.read_rndis_packet_complete_message().await.unwrap();
    assert_eq!(completion.status, protocol::Status::SUCCESS);
    let state = endpoint_state.lock();
    assert_eq!(state.tx_packets, [data.clone(), data]);
    assert_eq!(state.tx_metadata.len(), 2);
    assert_eq!(state.tx_metadata[1].max_segment_size, 1460);
}

// Test: Request LSO with the TCP header outside the packet or its data-offset
//       byte exactly past the end, then send a valid LSO packet on the same NIC.
// Expected: Both malformed requests fail without backend delivery; valid LSO
//       still succeeds with the correct payload and header metadata.
#[async_test]
async fn rndis_send_lso_packet_invalid_tcp_header_offset(driver: DefaultDriver) {
    let endpoint_state = TestNicEndpointState::new();
    let endpoint = TestNicEndpoint::new(Some(endpoint_state.clone()));
    let builder = Nic::builder();
    let nic = builder.build(
        &VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone())),
        Guid::new_random(),
        Box::new(endpoint),
        [1, 2, 3, 4, 5, 6].into(),
        0,
    );

    let mut nic = TestNicDevice::new_with_nic(&driver, nic).await;
    nic.start_vmbus_channel();
    let mut channel = nic.connect_vmbus_channel().await;
    channel
        .initialize(0, protocol::NdisConfigCapabilities::new())
        .await;
    channel
        .send_rndis_control_message(
            rndisprot::MESSAGE_TYPE_INITIALIZE_MSG,
            rndisprot::InitializeRequest {
                request_id: 123,
                major_version: rndisprot::MAJOR_VERSION,
                minor_version: rndisprot::MINOR_VERSION,
                max_transfer_size: 0,
            },
            &[],
        )
        .await;

    let initialize_complete: rndisprot::InitializeComplete = channel
        .read_rndis_control_message(rndisprot::MESSAGE_TYPE_INITIALIZE_CMPLT)
        .await
        .unwrap();
    assert_eq!(initialize_complete.request_id, 123);
    assert_eq!(initialize_complete.status, rndisprot::STATUS_SUCCESS);

    assert_eq!(endpoint_state.lock().stop_endpoint_counter, 1);

    let data = build_ipv4_tcp_packet();
    // Offset 48 passes the transport-offset check but puts the data-offset byte at 60.
    for invalid_tcp_header_offset in [100u16, 48] {
        let mem = channel.nic.mock_vmbus.memory.clone();
        let gpadl_view = channel
            .gpadl_map
            .clone()
            .view()
            .map(channel.send_buf_id)
            .unwrap();
        let mut buf_writer = PagedRanges::new(&*gpadl_view).writer(&mem);

        let per_packet_info_offset = size_of::<rndisprot::Packet>() as u32;
        let per_packet_info_length = size_of::<rndisprot::PerPacketInfo>() as u32
            + size_of::<rndisprot::TcpLsoInfo>() as u32;
        let message_length = size_of::<rndisprot::MessageHeader>()
            + size_of::<rndisprot::Packet>()
            + per_packet_info_length as usize
            + data.len();

        buf_writer
            .write(
                rndisprot::MessageHeader {
                    message_type: rndisprot::MESSAGE_TYPE_PACKET_MSG,
                    message_length: message_length as u32,
                }
                .as_bytes(),
            )
            .unwrap();

        buf_writer
            .write(
                rndisprot::Packet {
                    data_offset: per_packet_info_offset + per_packet_info_length,
                    data_length: data.len() as u32,
                    oob_data_offset: 0,
                    oob_data_length: 0,
                    num_oob_data_elements: 0,
                    per_packet_info_offset,
                    per_packet_info_length,
                    vc_handle: 0,
                    reserved: 0,
                }
                .as_bytes(),
            )
            .unwrap();

        const NORMAL_MTU: u32 = 1460;
        let lso_info =
            rndisprot::TcpLsoInfo(NORMAL_MTU | (u32::from(invalid_tcp_header_offset) << 20));

        buf_writer
            .write(
                rndisprot::PerPacketInfo {
                    size: size_of::<rndisprot::PerPacketInfo>() as u32
                        + size_of::<rndisprot::TcpLsoInfo>() as u32,
                    typ: rndisprot::PPI_LSO,
                    per_packet_information_offset: size_of::<rndisprot::PerPacketInfo>() as u32,
                }
                .as_bytes(),
            )
            .unwrap();
        buf_writer.write(lso_info.as_bytes()).unwrap();
        buf_writer.write(data.as_bytes()).unwrap();

        let message = NvspMessage {
            header: protocol::MessageHeader {
                message_type: protocol::MESSAGE1_TYPE_SEND_RNDIS_PACKET,
            },
            data: protocol::Message1SendRndisPacket {
                channel_type: protocol::DATA_CHANNEL_TYPE,
                send_buffer_section_index: 0xffffffff,
                send_buffer_section_size: 0,
            },
            padding: &[],
        };

        let gpadl_map_view = channel
            .gpadl_map
            .clone()
            .view()
            .map(channel.send_buf_id)
            .unwrap();
        let gpa_range = gpadl_map_view.first().unwrap().subrange(0, message_length);
        let transaction_id = channel.transaction_id;
        channel
            .write(OutgoingPacket {
                transaction_id: channel.transaction_id,
                packet_type: OutgoingPacketType::GpaDirect(&[gpa_range]),
                payload: &message.payload(),
            })
            .await;
        channel.transaction_id += 1;

        channel
            .read_with(|packet| {
                assert_transmit_status(packet, transaction_id, protocol::Status::FAILURE);
            })
            .await
            .unwrap();
        assert!(endpoint_state.lock().tx_packets.is_empty());
        assert!(endpoint_state.lock().tx_metadata.is_empty());
        verify_keepalive_progress(&mut channel).await;
    }

    let transaction_id = channel.transaction_id;
    channel
        .send_rndis_packet_offload(&data, false, false, true)
        .await;
    channel
        .read_with(|packet| {
            assert_transmit_status(packet, transaction_id, protocol::Status::SUCCESS);
        })
        .await
        .unwrap();
    let state = endpoint_state.lock();
    assert_eq!(state.tx_packets, [data]);
    assert_eq!(state.tx_metadata.len(), 1);
    assert!(state.tx_metadata[0].flags.offload_tcp_segmentation());
    assert_eq!(state.tx_metadata[0].transport_header_offset, 34);
    assert_eq!(state.tx_metadata[0].l4_len, 20);
    assert_eq!(state.tx_metadata[0].max_segment_size, 1460);
}

// Test: Send a TCP packet requesting checksum offload.
// Expected: Full packet data and TCP-checksum metadata reach the backend.
#[async_test]
async fn rndis_send_tcp_checksum_packet(driver: DefaultDriver) {
    let endpoint_state = TestNicEndpointState::new();
    let endpoint = TestNicEndpoint::new(Some(endpoint_state.clone()));
    let builder = Nic::builder();
    let nic = builder.build(
        &VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone())),
        Guid::new_random(),
        Box::new(endpoint),
        [1, 2, 3, 4, 5, 6].into(),
        0,
    );

    let mut nic = TestNicDevice::new_with_nic(&driver, nic).await;
    nic.start_vmbus_channel();
    let mut channel = nic.connect_vmbus_channel().await;
    channel
        .initialize(0, protocol::NdisConfigCapabilities::new())
        .await;
    channel
        .send_rndis_control_message(
            rndisprot::MESSAGE_TYPE_INITIALIZE_MSG,
            rndisprot::InitializeRequest {
                request_id: 123,
                major_version: rndisprot::MAJOR_VERSION,
                minor_version: rndisprot::MINOR_VERSION,
                max_transfer_size: 0,
            },
            &[],
        )
        .await;

    let initialize_complete: rndisprot::InitializeComplete = channel
        .read_rndis_control_message(rndisprot::MESSAGE_TYPE_INITIALIZE_CMPLT)
        .await
        .unwrap();
    assert_eq!(initialize_complete.request_id, 123);
    assert_eq!(initialize_complete.status, rndisprot::STATUS_SUCCESS);
    assert_eq!(initialize_complete.major_version, rndisprot::MAJOR_VERSION);
    assert_eq!(initialize_complete.minor_version, rndisprot::MINOR_VERSION);

    assert_eq!(endpoint_state.lock().stop_endpoint_counter, 1);

    let data = build_ipv4_tcp_packet();
    let tcp_checksum = true;
    let udp_checksum = false;
    let lso = false;
    channel
        .send_rndis_packet_offload(data.as_slice(), tcp_checksum, udp_checksum, lso)
        .await;

    let completion = channel.read_rndis_packet_complete_message().await.unwrap();
    assert_eq!(completion.status, protocol::Status::SUCCESS);
    let state = endpoint_state.lock();
    assert_eq!(state.tx_packets, [data]);
    assert_eq!(state.tx_metadata.len(), 1);
    assert!(state.tx_metadata[0].flags.offload_tcp_checksum());
    assert!(!state.tx_metadata[0].flags.offload_tcp_segmentation());
}

/// Send a TCP checksum offload packet with a specific `tcp_header_offset`
/// value in the PPI and return the captured `TxMetadata`.
async fn send_checksum_packet_with_header_offset(
    channel: &mut TestNicChannel<'_>,
    endpoint_state: &Arc<parking_lot::Mutex<TestNicEndpointState>>,
    is_ipv4: bool,
    tcp_header_offset: u16,
) -> net_backend::TxMetadata {
    let checksum_info = rndisprot::TxTcpIpChecksumInfo::new_zeroed()
        .set_is_ipv4(is_ipv4)
        .set_is_ipv6(!is_ipv4)
        .set_tcp_checksum(true)
        .set_ip_header_checksum(is_ipv4)
        .set_tcp_header_offset(tcp_header_offset);

    let ppi_header = rndisprot::PerPacketInfo {
        size: size_of::<rndisprot::PerPacketInfo>() as u32
            + size_of::<rndisprot::TxTcpIpChecksumInfo>() as u32,
        typ: rndisprot::PPI_TCP_IP_CHECKSUM,
        per_packet_information_offset: size_of::<rndisprot::PerPacketInfo>() as u32,
    };

    let per_packet_info_offset = size_of::<rndisprot::Packet>() as u32;
    let per_packet_info_length = ppi_header.size;

    let data = if is_ipv4 {
        build_ipv4_tcp_packet()
    } else {
        build_ipv6_tcp_packet()
    };
    let message_length = size_of::<rndisprot::MessageHeader>()
        + size_of::<rndisprot::Packet>()
        + per_packet_info_length as usize
        + data.len();

    let mem = channel.nic.mock_vmbus.memory.clone();
    let gpadl_view = channel
        .gpadl_map
        .clone()
        .view()
        .map(channel.send_buf_id)
        .unwrap();
    let mut buf_writer = PagedRanges::new(&*gpadl_view).writer(&mem);

    buf_writer
        .write(
            rndisprot::MessageHeader {
                message_type: rndisprot::MESSAGE_TYPE_PACKET_MSG,
                message_length: message_length as u32,
            }
            .as_bytes(),
        )
        .unwrap();

    buf_writer
        .write(
            rndisprot::Packet {
                data_offset: per_packet_info_offset + per_packet_info_length,
                data_length: data.len() as u32,
                oob_data_offset: 0,
                oob_data_length: 0,
                num_oob_data_elements: 0,
                per_packet_info_offset,
                per_packet_info_length,
                vc_handle: 0,
                reserved: 0,
            }
            .as_bytes(),
        )
        .unwrap();

    buf_writer.write(ppi_header.as_bytes()).unwrap();
    buf_writer.write(checksum_info.as_bytes()).unwrap();
    buf_writer.write(&data).unwrap();

    let message = NvspMessage {
        header: protocol::MessageHeader {
            message_type: protocol::MESSAGE1_TYPE_SEND_RNDIS_PACKET,
        },
        data: protocol::Message1SendRndisPacket {
            channel_type: protocol::DATA_CHANNEL_TYPE,
            send_buffer_section_index: 0xffffffff,
            send_buffer_section_size: 0,
        },
        padding: &[],
    };

    let gpadl_map_view = channel
        .gpadl_map
        .clone()
        .view()
        .map(channel.send_buf_id)
        .unwrap();
    let gpa_range = gpadl_map_view.first().unwrap().subrange(0, message_length);
    channel
        .write(OutgoingPacket {
            transaction_id: channel.transaction_id,
            packet_type: OutgoingPacketType::GpaDirect(&[gpa_range]),
            payload: &message.payload(),
        })
        .await;
    channel.transaction_id += 1;

    let completion = channel.read_rndis_packet_complete_message().await.unwrap();
    assert_eq!(completion.status, protocol::Status::SUCCESS);
    assert_eq!(endpoint_state.lock().tx_packets, [data]);

    endpoint_state
        .lock()
        .tx_metadata
        .last()
        .cloned()
        .expect("packet metadata should be captured")
}

/// Regression test: when a guest sends a TCP checksum offload packet with
/// `tcp_header_offset` set to 0, the code must fall back to the minimum
/// IPv4 header length instead of panicking or computing an invalid offset.
// Test: Request IPv4 TCP checksum offload with a zero transport-header offset.
// Expected: Backend metadata uses 14-byte Ethernet and 20-byte IPv4 fallback sizes.
#[async_test]
async fn rndis_send_tcp_checksum_packet_zero_transport_header_offset_ipv4(driver: DefaultDriver) {
    let endpoint_state = TestNicEndpointState::new();
    let endpoint = TestNicEndpoint::new(Some(endpoint_state.clone()));
    let nic = Nic::builder().build(
        &VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone())),
        Guid::new_random(),
        Box::new(endpoint),
        [1, 2, 3, 4, 5, 6].into(),
        0,
    );
    let mut nic = TestNicDevice::new_with_nic(&driver, nic).await;
    nic.start_vmbus_channel();
    let mut channel = nic.connect_vmbus_channel().await;
    channel
        .initialize(0, protocol::NdisConfigCapabilities::new())
        .await;
    channel
        .send_rndis_control_message(
            rndisprot::MESSAGE_TYPE_INITIALIZE_MSG,
            rndisprot::InitializeRequest {
                request_id: 1,
                major_version: rndisprot::MAJOR_VERSION,
                minor_version: rndisprot::MINOR_VERSION,
                max_transfer_size: 0,
            },
            &[],
        )
        .await;
    let init: rndisprot::InitializeComplete = channel
        .read_rndis_control_message(rndisprot::MESSAGE_TYPE_INITIALIZE_CMPLT)
        .await
        .unwrap();
    assert_eq!(init.status, rndisprot::STATUS_SUCCESS);

    let metadata =
        send_checksum_packet_with_header_offset(&mut channel, &endpoint_state, true, 0).await;

    assert!(metadata.flags.offload_tcp_checksum());
    assert!(metadata.flags.is_ipv4());
    assert_eq!(
        metadata.l2_len,
        net_backend::ETHERNET_HEADER_LEN as u8,
        "non-VLAN packets must use a 14-byte L2 header"
    );
    assert_eq!(
        metadata.l3_len,
        net_backend::IPV4_MIN_HEADER_LEN,
        "transport_header_offset=0 must fall back to IPv4 minimum header length (20)"
    );
}

/// Regression test: same as the IPv4 variant but for IPv6 — when a guest
/// sends a TCP checksum offload packet with `tcp_header_offset` set to 0,
/// the code must fall back to the minimum IPv6 header length (40).
// Test: Request IPv6 TCP checksum offload with a zero transport-header offset.
// Expected: Backend metadata uses 14-byte Ethernet and 40-byte IPv6 fallback sizes.
#[async_test]
async fn rndis_send_tcp_checksum_packet_zero_transport_header_offset_ipv6(driver: DefaultDriver) {
    let endpoint_state = TestNicEndpointState::new();
    let endpoint = TestNicEndpoint::new(Some(endpoint_state.clone()));
    let nic = Nic::builder().build(
        &VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone())),
        Guid::new_random(),
        Box::new(endpoint),
        [1, 2, 3, 4, 5, 6].into(),
        0,
    );
    let mut nic = TestNicDevice::new_with_nic(&driver, nic).await;
    nic.start_vmbus_channel();
    let mut channel = nic.connect_vmbus_channel().await;
    channel
        .initialize(0, protocol::NdisConfigCapabilities::new())
        .await;
    channel
        .send_rndis_control_message(
            rndisprot::MESSAGE_TYPE_INITIALIZE_MSG,
            rndisprot::InitializeRequest {
                request_id: 1,
                major_version: rndisprot::MAJOR_VERSION,
                minor_version: rndisprot::MINOR_VERSION,
                max_transfer_size: 0,
            },
            &[],
        )
        .await;
    let init: rndisprot::InitializeComplete = channel
        .read_rndis_control_message(rndisprot::MESSAGE_TYPE_INITIALIZE_CMPLT)
        .await
        .unwrap();
    assert_eq!(init.status, rndisprot::STATUS_SUCCESS);

    let metadata =
        send_checksum_packet_with_header_offset(&mut channel, &endpoint_state, false, 0).await;

    assert!(metadata.flags.offload_tcp_checksum());
    assert!(metadata.flags.is_ipv6());
    assert!(!metadata.flags.is_ipv4());
    assert_eq!(
        metadata.l2_len,
        net_backend::ETHERNET_HEADER_LEN as u8,
        "non-VLAN packets must use a 14-byte L2 header"
    );
    assert_eq!(
        metadata.l3_len,
        net_backend::IPV6_MIN_HEADER_LEN,
        "transport_header_offset=0 must fall back to IPv6 minimum header length (40)"
    );
}

const TEST_DESTINATION_MAC: [u8; 6] = [0x10, 0x11, 0x12, 0x13, 0x14, 0x15];
const TEST_SOURCE_MAC: [u8; 6] = [0x20, 0x21, 0x22, 0x23, 0x24, 0x25];

#[repr(C)]
#[derive(FromBytes, IntoBytes, Immutable, KnownLayout)]
struct TestEthernetHeader {
    destination: [u8; 6],
    source: [u8; 6],
    ether_type: U16,
}

#[repr(C)]
#[derive(FromBytes, IntoBytes, Immutable, KnownLayout)]
struct TestIpv6Header {
    version_traffic_class_flow_label: U32,
    payload_length: U16,
    next_header: u8,
    hop_limit: u8,
    source: [u8; 16],
    destination: [u8; 16],
}

#[repr(C)]
#[derive(FromBytes, IntoBytes, Immutable, KnownLayout)]
struct TestTcpHeader {
    source_port: U16,
    destination_port: U16,
    sequence_number: U32,
    acknowledgment_number: U32,
    data_offset_reserved: u8,
    flags: u8,
    window: U16,
    checksum: U16,
    urgent_pointer: U16,
}

/// Helper: serialize a minimal Ethernet/IPv6/TCP frame for checksum-layout tests.
/// Preserve fixture addresses and payload while deriving lengths from typed headers.
fn build_ipv6_tcp_packet() -> Vec<u8> {
    const PAYLOAD: [u8; 6] = [0; 6];
    let ethernet = TestEthernetHeader {
        destination: TEST_DESTINATION_MAC,
        source: TEST_SOURCE_MAC,
        ether_type: 0x86dd.into(),
    };
    let ipv6 = TestIpv6Header {
        version_traffic_class_flow_label: (6 << 28).into(),
        payload_length: (size_of::<TestTcpHeader>() as u16 + PAYLOAD.len() as u16).into(),
        next_header: 6,
        hop_limit: 64,
        ..TestIpv6Header::new_zeroed()
    };
    let tcp = TestTcpHeader {
        data_offset_reserved: ((size_of::<TestTcpHeader>() / size_of::<u32>()) as u8) << 4,
        ..TestTcpHeader::new_zeroed()
    };
    [
        ethernet.as_bytes(),
        ipv6.as_bytes(),
        tcp.as_bytes(),
        &PAYLOAD,
    ]
    .concat()
}

fn build_ipv4_tcp_packet() -> Vec<u8> {
    let mut data = vec![0u8; 60];

    data[..6].copy_from_slice(&TEST_DESTINATION_MAC); // dst MAC
    data[6..12].copy_from_slice(&TEST_SOURCE_MAC); // src MAC
    data[12..14].copy_from_slice(&0x0800u16.to_be_bytes()); // EtherType = IPv4

    data[14] = 0x45; // IPv4, 20-byte header
    data[16..18].copy_from_slice(&(46u16).to_be_bytes()); // total length
    data[22] = 64; // TTL
    data[23] = 6; // Protocol = TCP

    data[34 + 12] = 0x50; // TCP data offset = 5 (20 bytes)

    data
}

// Test: Send TCP checksum offload with out-of-band VLAN metadata.
// Expected: Backend packet bytes retain standard Ethernet geometry and VLAN ID 37.
#[async_test]
async fn rndis_send_tcp_checksum_packet_with_vlan_ppi(driver: DefaultDriver) {
    let endpoint_state = TestNicEndpointState::new();
    let endpoint = TestNicEndpoint::new(Some(endpoint_state.clone()));
    let builder = Nic::builder();
    let nic = builder.build(
        &VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone())),
        Guid::new_random(),
        Box::new(endpoint),
        [1, 2, 3, 4, 5, 6].into(),
        0,
    );

    let mut nic = TestNicDevice::new_with_nic(&driver, nic).await;
    nic.start_vmbus_channel();
    let mut channel = nic.connect_vmbus_channel().await;
    channel
        .initialize(0, protocol::NdisConfigCapabilities::new())
        .await;
    channel
        .send_rndis_control_message(
            rndisprot::MESSAGE_TYPE_INITIALIZE_MSG,
            rndisprot::InitializeRequest {
                request_id: 123,
                major_version: rndisprot::MAJOR_VERSION,
                minor_version: rndisprot::MINOR_VERSION,
                max_transfer_size: 0,
            },
            &[],
        )
        .await;

    let initialize_complete: rndisprot::InitializeComplete = channel
        .read_rndis_control_message(rndisprot::MESSAGE_TYPE_INITIALIZE_CMPLT)
        .await
        .unwrap();
    assert_eq!(initialize_complete.request_id, 123);
    assert_eq!(initialize_complete.status, rndisprot::STATUS_SUCCESS);

    let data = build_ipv4_tcp_packet();
    let vlan_info = rndisprot::EthVlanInfo::read_from_bytes(&(37u32 << 4).to_le_bytes()).unwrap();
    channel
        .send_rndis_packet_offload_with_vlan(&data, true, false, false, vlan_info)
        .await;

    let completion = channel.read_rndis_packet_complete_message().await.unwrap();
    assert_eq!(completion.status, protocol::Status::SUCCESS);

    let metadata = endpoint_state
        .lock()
        .tx_metadata
        .last()
        .cloned()
        .expect("packet metadata should be captured");
    assert!(metadata.flags.offload_tcp_checksum());
    assert!(metadata.flags.offload_ip_header_checksum());
    assert!(metadata.flags.is_ipv4());
    assert_eq!(
        metadata.l2_len, 14,
        "VLAN tag is in PPI only; frame data has a standard 14-byte L2 header"
    );
    assert_eq!(
        metadata.l3_len, 20,
        "IPv4 packets must keep a 20-byte L3 header"
    );
    let state = endpoint_state.lock();
    assert_eq!(state.tx_packets, [data]);
    assert_eq!(state.tx_metadata[0].vlan.unwrap().vlan_id(), 37);
}

// Test: Send segmentation offload with out-of-band VLAN metadata.
// Expected: Backend bytes and headers remain intact with MSS 1460 and VLAN ID 91.
#[async_test]
async fn rndis_send_lso_packet_with_vlan_ppi(driver: DefaultDriver) {
    let endpoint_state = TestNicEndpointState::new();
    let endpoint = TestNicEndpoint::new(Some(endpoint_state.clone()));
    let builder = Nic::builder();
    let nic = builder.build(
        &VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone())),
        Guid::new_random(),
        Box::new(endpoint),
        [1, 2, 3, 4, 5, 6].into(),
        0,
    );

    let mut nic = TestNicDevice::new_with_nic(&driver, nic).await;
    nic.start_vmbus_channel();
    let mut channel = nic.connect_vmbus_channel().await;
    channel
        .initialize(0, protocol::NdisConfigCapabilities::new())
        .await;
    channel
        .send_rndis_control_message(
            rndisprot::MESSAGE_TYPE_INITIALIZE_MSG,
            rndisprot::InitializeRequest {
                request_id: 123,
                major_version: rndisprot::MAJOR_VERSION,
                minor_version: rndisprot::MINOR_VERSION,
                max_transfer_size: 0,
            },
            &[],
        )
        .await;

    let initialize_complete: rndisprot::InitializeComplete = channel
        .read_rndis_control_message(rndisprot::MESSAGE_TYPE_INITIALIZE_CMPLT)
        .await
        .unwrap();
    assert_eq!(initialize_complete.request_id, 123);
    assert_eq!(initialize_complete.status, rndisprot::STATUS_SUCCESS);

    let data = build_ipv4_tcp_packet();
    let vlan_info = rndisprot::EthVlanInfo::read_from_bytes(&(91u32 << 4).to_le_bytes()).unwrap();
    channel
        .send_rndis_packet_offload_with_vlan(&data, false, false, true, vlan_info)
        .await;

    let completion = channel.read_rndis_packet_complete_message().await.unwrap();
    assert_eq!(completion.status, protocol::Status::SUCCESS);

    let metadata = endpoint_state
        .lock()
        .tx_metadata
        .last()
        .cloned()
        .expect("packet metadata should be captured");
    assert!(metadata.flags.offload_tcp_segmentation());
    assert!(metadata.flags.offload_tcp_checksum());
    assert!(metadata.flags.offload_ip_header_checksum());
    assert!(metadata.flags.is_ipv4());
    assert_eq!(
        metadata.l2_len, 14,
        "VLAN tag is in PPI only; frame data has a standard 14-byte L2 header"
    );
    assert_eq!(
        metadata.l3_len, 20,
        "IPv4 packets must keep a 20-byte L3 header"
    );
    assert_eq!(metadata.max_segment_size, 1460);
    let state = endpoint_state.lock();
    assert_eq!(state.tx_packets, [data]);
    assert_eq!(state.tx_metadata[0].vlan.unwrap().vlan_id(), 91);
}

/// Helper: issue a keepalive to prove that earlier work did not break control progress.
/// Require a correlated, successful reply before the test continues.
async fn verify_keepalive_progress(channel: &mut TestNicChannel<'_>) {
    let request_id = 0xa55a;
    channel
        .send_rndis_control_message(
            rndisprot::MESSAGE_TYPE_KEEPALIVE_MSG,
            rndisprot::KeepaliveRequest { request_id },
            &[],
        )
        .await;
    let reply: rndisprot::KeepaliveComplete = channel
        .read_rndis_control_message(rndisprot::MESSAGE_TYPE_KEEPALIVE_CMPLT)
        .await
        .unwrap();
    assert_eq!(reply.request_id, request_id);
    assert_eq!(reply.status, rndisprot::STATUS_SUCCESS);
}

async fn initialize_rndis_control(channel: &mut TestNicChannel<'_>) {
    channel
        .send_rndis_control_message(
            rndisprot::MESSAGE_TYPE_INITIALIZE_MSG,
            rndisprot::InitializeRequest {
                request_id: 1,
                major_version: rndisprot::MAJOR_VERSION,
                minor_version: rndisprot::MINOR_VERSION,
                max_transfer_size: 0,
            },
            &[],
        )
        .await;

    let init_complete: rndisprot::InitializeComplete = channel
        .read_rndis_control_message(rndisprot::MESSAGE_TYPE_INITIALIZE_CMPLT)
        .await
        .unwrap();
    assert_eq!(init_complete.status, rndisprot::STATUS_SUCCESS);
}

async fn set_packet_filter(channel: &mut TestNicChannel<'_>) {
    channel
        .send_rndis_control_message(
            rndisprot::MESSAGE_TYPE_SET_MSG,
            rndisprot::SetRequest {
                request_id: 2,
                oid: rndisprot::Oid::OID_GEN_CURRENT_PACKET_FILTER,
                information_buffer_length: size_of::<u32>() as u32,
                information_buffer_offset: size_of::<rndisprot::SetRequest>() as u32,
                device_vc_handle: 0,
            },
            &rndisprot::NPROTO_PACKET_FILTER.into_bits().to_le_bytes(),
        )
        .await;

    let set_complete: rndisprot::SetComplete = channel
        .read_rndis_control_message(rndisprot::MESSAGE_TYPE_SET_CMPLT)
        .await
        .unwrap();
    assert_eq!(set_complete.status, rndisprot::STATUS_SUCCESS);
}

/// Helper to initialize RNDIS and set the packet filter on a channel so
/// that RX packets will be delivered to the guest.
async fn initialize_rndis_for_rx(channel: &mut TestNicChannel<'_>) {
    initialize_rndis_control(channel).await;
    set_packet_filter(channel).await;
}

/// Helper to inject an RX packet on queue 0, read it from the guest channel,
/// parse the RNDIS PPI, and complete the transfer.
async fn inject_and_parse_rx(
    channel: &mut TestNicChannel<'_>,
    endpoint_state: &Arc<parking_lot::Mutex<TestNicEndpointState>>,
    parser: &RndisMessageParser,
    data: Vec<u8>,
    metadata: RxMetadata,
) -> RxPpiInfo {
    let expected_data = data.clone();
    {
        let locked_state = endpoint_state.lock();
        locked_state.send_rx_with_metadata(0, data, metadata);
    }

    let (ppi, txid) = channel
        .read_with(|packet| match packet {
            IncomingPacket::Data(data) => {
                let (header, external_ranges) = parser.parse_data_message(data);
                assert_eq!(header.message_type, rndisprot::MESSAGE_TYPE_PACKET_MSG);
                let mut reader = PagedRanges::new(external_ranges.iter()).reader(&parser.mem);
                reader.skip(size_of::<rndisprot::MessageHeader>()).unwrap();
                let packet: rndisprot::Packet = reader.read_plain().unwrap();
                assert_eq!(packet.data_offset, 248 + metadata.offset as u32);
                assert_eq!(packet.data_length as usize, expected_data.len());
                assert_eq!(packet.oob_data_offset, 0);
                assert_eq!(packet.oob_data_length, 0);
                assert_eq!(packet.num_oob_data_elements, 0);
                assert_eq!(packet.vc_handle, 0);
                assert_eq!(packet.reserved, 0);
                let mut reader = PagedRanges::new(external_ranges.iter()).reader(&parser.mem);
                reader.skip(8 + packet.data_offset as usize).unwrap();
                let mut received = vec![0; expected_data.len()];
                reader.read(&mut received).unwrap();
                assert_eq!(received, expected_data);
                let ppi = parser.parse_rx_ppi(&external_ranges);
                let txid = data
                    .transaction_id()
                    .expect("data packets should have txid");
                (ppi, txid)
            }
            _ => panic!("Unexpected packet type on RX"),
        })
        .await
        .expect("RX data packet");

    // Complete the transfer so the buffer is returned.
    channel
        .write(OutgoingPacket {
            transaction_id: txid,
            packet_type: OutgoingPacketType::Completion,
            payload: &NvspMessage {
                header: protocol::MessageHeader {
                    message_type: protocol::MESSAGE1_TYPE_SEND_RNDIS_PACKET_COMPLETE,
                },
                data: protocol::Message1SendRndisPacketComplete {
                    status: protocol::Status::SUCCESS,
                },
                padding: &[],
            }
            .payload(),
        })
        .await;

    ppi
}

/// The guest reads the tag from the VLAN PPI, so the backend has to take it out of the frame.
#[async_test]
async fn backend_is_asked_for_the_vlan_tag_out_of_band(driver: DefaultDriver) {
    let endpoint_state = TestNicEndpointState::new();
    let endpoint = TestNicEndpoint::new(Some(endpoint_state.clone()));
    let nic = Nic::builder().build(
        &VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone())),
        Guid::new_random(),
        Box::new(endpoint),
        [1, 2, 3, 4, 5, 6].into(),
        0,
    );

    let mut nic_dev = TestNicDevice::new_with_nic(&driver, nic).await;
    nic_dev.start_vmbus_channel();
    let mut channel = nic_dev.connect_vmbus_channel().await;
    channel
        .initialize(0, protocol::NdisConfigCapabilities::new())
        .await;
    initialize_rndis_for_rx(&mut channel).await;

    let parser = channel.rndis_message_parser();
    let data = vec![0xAA; 60];
    let metadata = RxMetadata {
        len: data.len(),
        ..Default::default()
    };
    inject_and_parse_rx(&mut channel, &endpoint_state, &parser, data, metadata).await;

    let state = endpoint_state.lock();
    assert!(!state.rx_offloads.is_empty());
    assert!(state.rx_offloads.iter().all(|offloads| offloads.vlan_strip));
}

// Test: Receive a packet with VLAN priority, DEI and ID metadata.
// Expected: Guest bytes are intact and VLAN/checksum PPI describe the packet.
#[async_test]
async fn rndis_rx_vlan_packet(driver: DefaultDriver) {
    let endpoint_state = TestNicEndpointState::new();
    let endpoint = TestNicEndpoint::new(Some(endpoint_state.clone()));
    let nic = Nic::builder().build(
        &VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone())),
        Guid::new_random(),
        Box::new(endpoint),
        [1, 2, 3, 4, 5, 6].into(),
        0,
    );

    let mut nic_dev = TestNicDevice::new_with_nic(&driver, nic).await;
    nic_dev.start_vmbus_channel();
    let mut channel = nic_dev.connect_vmbus_channel().await;
    channel
        .initialize(0, protocol::NdisConfigCapabilities::new())
        .await;
    initialize_rndis_for_rx(&mut channel).await;

    let parser = channel.rndis_message_parser();
    let data = vec![0xAA; 60];
    let metadata = RxMetadata {
        len: data.len(),
        vlan: Some(
            net_backend::VlanMetadata::new()
                .with_priority(5)
                .with_drop_eligible_indicator(true)
                .with_vlan_id(100),
        ),
        ..Default::default()
    };

    let ppi = inject_and_parse_rx(&mut channel, &endpoint_state, &parser, data, metadata).await;

    let vlan = ppi.vlan.expect("VLAN PPI should be present");
    assert_eq!(vlan.vlan_id(), 100);
    assert_eq!(vlan.priority(), 5);
    assert_eq!(vlan.drop_eligible_indicator(), true);
    // Checksum PPI should also be present (always emitted).
    assert!(
        ppi.checksum.is_some(),
        "checksum PPI should always be present"
    );
}

// Test: Receive a VLAN packet with validated IP and TCP checksums.
// Expected: Guest payload, VLAN fields and checksum-success bits are preserved.
#[async_test]
async fn rndis_rx_vlan_packet_with_tcp_checksum(driver: DefaultDriver) {
    let endpoint_state = TestNicEndpointState::new();
    let endpoint = TestNicEndpoint::new(Some(endpoint_state.clone()));
    let nic = Nic::builder().build(
        &VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone())),
        Guid::new_random(),
        Box::new(endpoint),
        [1, 2, 3, 4, 5, 6].into(),
        0,
    );

    let mut nic = TestNicDevice::new_with_nic(&driver, nic).await;
    nic.start_vmbus_channel();
    let mut channel = nic.connect_vmbus_channel().await;
    channel
        .initialize(0, protocol::NdisConfigCapabilities::new())
        .await;
    initialize_rndis_for_rx(&mut channel).await;

    let parser = channel.rndis_message_parser();
    let data = vec![0xBB; 60];
    let metadata = RxMetadata {
        len: data.len(),
        ip_checksum: RxChecksumState::Good,
        l4_checksum: RxChecksumState::Good,
        l4_protocol: L4Protocol::Tcp,
        vlan: Some(
            net_backend::VlanMetadata::new()
                .with_priority(3)
                .with_drop_eligible_indicator(false)
                .with_vlan_id(42),
        ),
        ..Default::default()
    };

    let ppi = inject_and_parse_rx(&mut channel, &endpoint_state, &parser, data, metadata).await;

    // Verify VLAN PPI.
    let vlan = ppi.vlan.expect("VLAN PPI should be present");
    assert_eq!(vlan.vlan_id(), 42);
    assert_eq!(vlan.priority(), 3);
    assert_eq!(vlan.drop_eligible_indicator(), false);

    // Verify checksum PPI reports TCP checksum succeeded.
    let csum = ppi.checksum.expect("checksum PPI should be present");
    assert!(csum.tcp_checksum_succeeded());
    assert!(csum.ip_checksum_succeeded());
    assert!(!csum.tcp_checksum_failed());
}

// Test: Receive a plain packet without VLAN metadata.
// Expected: The complete payload arrives with checksum PPI and no VLAN PPI.
#[async_test]
async fn rndis_rx_packet_no_vlan(driver: DefaultDriver) {
    let endpoint_state = TestNicEndpointState::new();
    let endpoint = TestNicEndpoint::new(Some(endpoint_state.clone()));
    let nic = Nic::builder().build(
        &VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone())),
        Guid::new_random(),
        Box::new(endpoint),
        [1, 2, 3, 4, 5, 6].into(),
        0,
    );

    let mut nic = TestNicDevice::new_with_nic(&driver, nic).await;
    nic.start_vmbus_channel();
    let mut channel = nic.connect_vmbus_channel().await;
    channel
        .initialize(0, protocol::NdisConfigCapabilities::new())
        .await;
    initialize_rndis_for_rx(&mut channel).await;

    let parser = channel.rndis_message_parser();
    let data = vec![0xCC; 60];
    let metadata = RxMetadata {
        len: data.len(),
        ..Default::default()
    };

    let ppi = inject_and_parse_rx(&mut channel, &endpoint_state, &parser, data, metadata).await;

    assert!(
        ppi.vlan.is_none(),
        "VLAN PPI should not be present when no VLAN metadata is set"
    );
    assert!(
        ppi.checksum.is_some(),
        "checksum PPI should always be present"
    );
}

// Test: Receive a packet carrying the maximum usable VLAN ID and priority.
// Expected: All guest payload bytes survive and PPI retains the VLAN fields.
#[async_test]
async fn rndis_rx_vlan_preserves_packet_data(driver: DefaultDriver) {
    let endpoint_state = TestNicEndpointState::new();
    let endpoint = TestNicEndpoint::new(Some(endpoint_state.clone()));
    let nic = Nic::builder().build(
        &VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone())),
        Guid::new_random(),
        Box::new(endpoint),
        [1, 2, 3, 4, 5, 6].into(),
        0,
    );

    let mut nic_dev = TestNicDevice::new_with_nic(&driver, nic).await;
    nic_dev.start_vmbus_channel();
    let mut channel = nic_dev.connect_vmbus_channel().await;
    channel
        .initialize(0, protocol::NdisConfigCapabilities::new())
        .await;
    initialize_rndis_for_rx(&mut channel).await;

    let parser = channel.rndis_message_parser();
    let data = vec![0xDD; 60];
    let metadata = RxMetadata {
        len: data.len(),
        vlan: Some(
            net_backend::VlanMetadata::new()
                .with_priority(7)
                .with_drop_eligible_indicator(false)
                .with_vlan_id(4094),
        ),
        ..Default::default()
    };

    {
        let locked_state = endpoint_state.lock();
        locked_state.send_rx_with_metadata(0, data.clone(), metadata);
    }

    channel
        .read_with(|packet| match packet {
            IncomingPacket::Data(data_packet) => {
                let (_, external_ranges) = parser.parse_data_message(data_packet);
                // Verify the packet data is intact after the 256-byte RNDIS header.
                let received: [u8; 60] = parser.get_data_packet_content(&external_ranges);
                assert_eq!(&received[..], &data[..], "packet data should be preserved");

                // Also verify the VLAN PPI.
                let ppi = parser.parse_rx_ppi(&external_ranges);
                let vlan = ppi.vlan.expect("VLAN PPI should be present");
                assert_eq!(vlan.vlan_id(), 4094);
                assert_eq!(vlan.priority(), 7);
            }
            _ => panic!("Unexpected packet type on RX"),
        })
        .await
        .expect("RX data packet");
}

/// Helper: builds an RSS-enable parameter block that the set_rss_parameter
/// OID path accepts.
fn build_rss_enable_params() -> Vec<u8> {
    #[repr(C)]
    #[derive(FromBytes, Immutable, IntoBytes, KnownLayout)]
    struct RssParams {
        params: rndisprot::NdisReceiveScaleParameters,
        hash_secret_key: [u8; 40],
        indirection_table: [u32; 1],
    }

    let rss_params = RssParams {
        params: rndisprot::NdisReceiveScaleParameters {
            header: rndisprot::NdisObjectHeader {
                object_type: rndisprot::NdisObjectType::RSS_PARAMETERS,
                revision: 1,
                size: size_of::<RssParams>() as u16,
            },
            flags: rndisprot::NdisRssParamFlags::new(),
            base_cpu_number: 0,
            hash_information: rndisprot::NdisHashInformation::new()
                .with_hash_function(rndisprot::NDIS_HASH_FUNCTION_TOEPLITZ),
            indirection_table_size: 4,
            pad0: 0,
            indirection_table_offset: offset_of!(RssParams, indirection_table) as u32,
            hash_secret_key_size: 40,
            pad1: 0,
            hash_secret_key_offset: offset_of!(RssParams, hash_secret_key) as u32,
            processor_masks_offset: 0,
            number_of_processor_masks: 0,
            processor_masks_entry_size: 0,
            default_processor_number: 0,
        },
        hash_secret_key: [0; 40],
        indirection_table: [0],
    };
    rss_params.as_bytes().to_vec()
}

/// Helper: builds an RSS-disable parameter block (sets
/// `NdisRssParamFlags::disable_rss`).
fn build_rss_disable_params() -> Vec<u8> {
    #[repr(C)]
    #[derive(FromBytes, Immutable, IntoBytes, KnownLayout)]
    struct RssParams {
        params: rndisprot::NdisReceiveScaleParameters,
        hash_secret_key: [u8; 40],
        indirection_table: [u32; 1],
    }

    let rss_params = RssParams {
        params: rndisprot::NdisReceiveScaleParameters {
            header: rndisprot::NdisObjectHeader {
                object_type: rndisprot::NdisObjectType::RSS_PARAMETERS,
                revision: 1,
                size: size_of::<RssParams>() as u16,
            },
            flags: rndisprot::NdisRssParamFlags::new().with_disable_rss(true),
            base_cpu_number: 0,
            hash_information: rndisprot::NdisHashInformation::new(),
            indirection_table_size: 4,
            pad0: 0,
            indirection_table_offset: offset_of!(RssParams, indirection_table) as u32,
            hash_secret_key_size: 40,
            pad1: 0,
            hash_secret_key_offset: offset_of!(RssParams, hash_secret_key) as u32,
            processor_masks_offset: 0,
            number_of_processor_masks: 0,
            processor_masks_entry_size: 0,
            default_processor_number: 0,
        },
        hash_secret_key: [0; 40],
        indirection_table: [0],
    };
    rss_params.as_bytes().to_vec()
}

/// Helper: send an RSS OID SET and consume the SET_CMPLT + completion.
async fn send_rss_oid_and_complete(channel: &mut TestNicChannel<'_>, rss_bytes: &[u8]) {
    channel
        .send_rndis_control_message(
            rndisprot::MESSAGE_TYPE_SET_MSG,
            rndisprot::SetRequest {
                request_id: 0,
                oid: rndisprot::Oid::OID_GEN_RECEIVE_SCALE_PARAMETERS,
                information_buffer_length: rss_bytes.len() as u32,
                information_buffer_offset: size_of::<rndisprot::SetRequest>() as u32,
                device_vc_handle: 0,
            },
            rss_bytes,
        )
        .await;

    let rndis_parser = channel.rndis_message_parser();
    let transaction_id = channel
        .read_with(|packet| match packet {
            IncomingPacket::Data(packet) => {
                let (header, _external_ranges) = rndis_parser.parse_control_message(packet);
                assert_eq!(header.message_type, rndisprot::MESSAGE_TYPE_SET_CMPLT);
                packet.transaction_id().unwrap()
            }
            _ => panic!("Unexpected packet"),
        })
        .await
        .expect("RSS completion message");

    channel
        .write(OutgoingPacket {
            transaction_id,
            packet_type: OutgoingPacketType::Completion,
            payload: &NvspMessage {
                header: protocol::MessageHeader {
                    message_type: protocol::MESSAGE1_TYPE_SEND_RNDIS_PACKET_COMPLETE,
                },
                data: protocol::Message1SendRndisPacketComplete {
                    status: protocol::Status::SUCCESS,
                },
                padding: &[],
            }
            .payload(),
        })
        .await;
}

/// Verifies that in-flight TX packets receive completions after an endpoint
/// restart triggered by an RSS parameter change.
///
/// Uses `TestNicEndpoint` with `sync_tx` set to `false` so queues return
/// `sync=false` from `tx_avail`, leaving TX packets in the
/// `pending_tx_packets` state. When `restart_queues()` stops the endpoint,
/// `reset_tx_after_endpoint_stop()` should queue completions so the guest
/// is unblocked.
// Test: Restart RSS queues while an asynchronous guest transmit is outstanding.
// Expected: The accepted transaction completes and released transmit capacity works.
#[async_test]
async fn tx_inflight_packets_completed_after_endpoint_restart(driver: DefaultDriver) {
    let endpoint_state = TestNicEndpointState::new();
    endpoint_state.lock().sync_tx = false;
    let endpoint = TestNicEndpoint::new(Some(endpoint_state.clone()));
    let builder = Nic::builder();
    let nic = builder.build(
        &VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone())),
        Guid::new_random(),
        Box::new(endpoint),
        [1, 2, 3, 4, 5, 6].into(),
        0,
    );

    let mut nic = TestNicDevice::new_with_nic(&driver, nic).await;
    nic.start_vmbus_channel();
    let mut channel = nic.connect_vmbus_channel().await;
    channel
        .initialize(0, protocol::NdisConfigCapabilities::new())
        .await;

    // Send RNDIS init so the device enters the active state.
    channel
        .send_rndis_control_message(
            rndisprot::MESSAGE_TYPE_INITIALIZE_MSG,
            rndisprot::InitializeRequest {
                request_id: 1,
                major_version: rndisprot::MAJOR_VERSION,
                minor_version: rndisprot::MINOR_VERSION,
                max_transfer_size: 0,
            },
            &[],
        )
        .await;
    let _init_complete: rndisprot::InitializeComplete = channel
        .read_rndis_control_message(rndisprot::MESSAGE_TYPE_INITIALIZE_CMPLT)
        .await
        .unwrap();

    let stop_before = endpoint_state.lock().stop_endpoint_counter;

    // Send a data packet. Because `sync_tx` is false, `tx_avail` returns
    // `(false, N)`, the packet stays in-flight (pending_packet_count > 0).
    let frame = vec![0xBB; 60];
    let transaction_id = channel.transaction_id;
    channel
        .send_rndis_control_message_no_completion(
            rndisprot::MESSAGE_TYPE_PACKET_MSG,
            rndisprot::Packet {
                data_offset: size_of::<rndisprot::Packet>() as u32,
                data_length: frame.len() as u32,
                oob_data_offset: 0,
                oob_data_length: 0,
                num_oob_data_elements: 0,
                per_packet_info_offset: 0,
                per_packet_info_length: 0,
                vc_handle: 0,
                reserved: 0,
            },
            frame.as_slice(),
        )
        .await;

    // The TX is NOT completed synchronously because the mock endpoint is
    // async. A completion should NOT arrive yet.
    // (We don't assert no-completion here because the worker may not have
    // processed the packet yet; instead we proceed to trigger the restart.)

    // Trigger an RSS parameter change, which causes restart_queues() →
    // endpoint.stop() → reset_tx_after_endpoint_stop().
    endpoint_state.lock().sync_tx = true;
    let rss_bytes = build_rss_enable_params();
    send_rss_oid_and_complete(&mut channel, &rss_bytes).await;

    // Endpoint should have been stopped once more.
    let stop_after = endpoint_state.lock().stop_endpoint_counter;
    assert!(
        stop_after > stop_before,
        "endpoint.stop() should have been called during restart_queues()"
    );

    // The in-flight TX packet should now have a completion queued by
    // reset_tx_after_endpoint_stop(). Read it.
    channel
        .read_with(|packet| {
            let IncomingPacket::Completion(completion) = packet else {
                panic!("expected the outstanding transmit completion")
            };
            assert_eq!(completion.transaction_id(), transaction_id);
            assert_wire_message(
                completion.reader(),
                protocol::MESSAGE1_TYPE_SEND_RNDIS_PACKET_COMPLETE,
                &protocol::Status::SUCCESS.0.to_le_bytes(),
                EXPECTED_LEGACY_NVSP_WIRE_SIZE,
            );
        })
        .await
        .unwrap();
    let retry = build_ipv4_tcp_packet();
    channel
        .send_rndis_packet_offload(&retry, true, false, false)
        .await;
    let completion = channel.read_rndis_packet_complete_message().await.unwrap();
    assert_eq!(completion.status, protocol::Status::SUCCESS);
    assert_eq!(endpoint_state.lock().tx_packets, [frame, retry]);
}

/// Verifies that disabling RSS when RSS is already disabled does NOT trigger
/// a redundant endpoint restart.
///
/// The PR optimizes `handle_oid_set` to skip `restart_endpoint = true` when
/// `!had_rss && primary.rss_state.is_none()`.
// Test: Disable RSS on an adapter that never enabled it.
// Expected: The OID succeeds without another backend stop operation.
#[async_test]
async fn rss_disable_when_already_disabled_skips_endpoint_restart(driver: DefaultDriver) {
    let endpoint_state = TestNicEndpointState::new();
    let endpoint = TestNicEndpoint::new(Some(endpoint_state.clone()));
    let builder = Nic::builder();
    let nic = builder.build(
        &VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone())),
        Guid::new_random(),
        Box::new(endpoint),
        [1, 2, 3, 4, 5, 6].into(),
        0,
    );

    let mut nic = TestNicDevice::new_with_nic(&driver, nic).await;
    nic.start_vmbus_channel();
    let mut channel = nic.connect_vmbus_channel().await;
    channel
        .initialize(0, protocol::NdisConfigCapabilities::new())
        .await;

    // RNDIS Initialize.
    channel
        .send_rndis_control_message(
            rndisprot::MESSAGE_TYPE_INITIALIZE_MSG,
            rndisprot::InitializeRequest {
                request_id: 1,
                major_version: rndisprot::MAJOR_VERSION,
                minor_version: rndisprot::MINOR_VERSION,
                max_transfer_size: 0,
            },
            &[],
        )
        .await;
    let _: rndisprot::InitializeComplete = channel
        .read_rndis_control_message(rndisprot::MESSAGE_TYPE_INITIALIZE_CMPLT)
        .await
        .unwrap();

    // Record stop counter after init (init itself causes one stop).
    let stop_before = endpoint_state.lock().stop_endpoint_counter;

    // RSS is not enabled yet. Send an RSS-disable OID — this should be a
    // no-op that skips the endpoint restart.
    let rss_disable_bytes = build_rss_disable_params();
    send_rss_oid_and_complete(&mut channel, &rss_disable_bytes).await;

    let stop_after = endpoint_state.lock().stop_endpoint_counter;
    assert_eq!(
        stop_before, stop_after,
        "endpoint.stop() should NOT be called when RSS was already disabled"
    );
}

/// Verifies that disabling RSS when RSS was previously enabled DOES trigger
/// an endpoint restart (the skip optimization only applies when both states
/// are disabled).
// Test: Enable RSS and subsequently disable it.
// Expected: Each change is accepted and disabling stops the previous backend.
#[async_test]
async fn rss_enable_then_disable_triggers_endpoint_restart(driver: DefaultDriver) {
    let endpoint_state = TestNicEndpointState::new();
    let endpoint = TestNicEndpoint::new(Some(endpoint_state.clone()));
    let builder = Nic::builder();
    let nic = builder.build(
        &VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone())),
        Guid::new_random(),
        Box::new(endpoint),
        [1, 2, 3, 4, 5, 6].into(),
        0,
    );

    let mut nic = TestNicDevice::new_with_nic(&driver, nic).await;
    nic.start_vmbus_channel();
    let mut channel = nic.connect_vmbus_channel().await;
    channel
        .initialize(0, protocol::NdisConfigCapabilities::new())
        .await;

    // RNDIS Initialize.
    channel
        .send_rndis_control_message(
            rndisprot::MESSAGE_TYPE_INITIALIZE_MSG,
            rndisprot::InitializeRequest {
                request_id: 1,
                major_version: rndisprot::MAJOR_VERSION,
                minor_version: rndisprot::MINOR_VERSION,
                max_transfer_size: 0,
            },
            &[],
        )
        .await;
    let _: rndisprot::InitializeComplete = channel
        .read_rndis_control_message(rndisprot::MESSAGE_TYPE_INITIALIZE_CMPLT)
        .await
        .unwrap();

    // Enable RSS first.
    let rss_enable_bytes = build_rss_enable_params();
    send_rss_oid_and_complete(&mut channel, &rss_enable_bytes).await;

    // Record stop counter after RSS enable.
    let stop_before = endpoint_state.lock().stop_endpoint_counter;

    // Now disable RSS — since RSS was previously enabled, this MUST trigger
    // an endpoint restart.
    let rss_disable_bytes = build_rss_disable_params();
    send_rss_oid_and_complete(&mut channel, &rss_disable_bytes).await;

    let stop_after = endpoint_state.lock().stop_endpoint_counter;
    assert!(
        stop_after > stop_before,
        "endpoint.stop() should be called when transitioning from RSS enabled to disabled"
    );
}

/// Requesting num_sub_channels == max_queues should be rejected
/// because the subchannels plus the primary channel must fit within max_queues
/// (i.e. subchannels must be strictly less than max_queues) or we panic.
// Test: Request as many subchannels as the total queue limit.
// Expected: The request fails because the primary queue also consumes capacity.
#[async_test]
async fn subchannel_request_equal_to_max_queues_rejected(driver: DefaultDriver) {
    const MAX_QUEUES: u16 = 2;

    let endpoint_state = TestNicEndpointState::new();
    let endpoint = TestNicEndpoint::new(Some(endpoint_state.clone()));
    let nic = Nic::builder().max_queues(MAX_QUEUES).build(
        &VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone())),
        Guid::new_random(),
        Box::new(endpoint),
        [1, 2, 3, 4, 5, 6].into(),
        0,
    );

    let mut nic = TestNicDevice::new_with_nic(&driver, nic).await;
    nic.start_vmbus_channel();
    let mut channel = nic.connect_vmbus_channel().await;
    channel
        .initialize(
            MAX_QUEUES as usize - 1,
            protocol::NdisConfigCapabilities::new(),
        )
        .await;

    channel
        .send_rndis_control_message(
            rndisprot::MESSAGE_TYPE_INITIALIZE_MSG,
            rndisprot::InitializeRequest {
                request_id: 1,
                major_version: rndisprot::MAJOR_VERSION,
                minor_version: rndisprot::MINOR_VERSION,
                max_transfer_size: 0,
            },
            &[],
        )
        .await;
    let _: rndisprot::InitializeComplete = channel
        .read_rndis_control_message(rndisprot::MESSAGE_TYPE_INITIALIZE_CMPLT)
        .await
        .unwrap();

    let message = NvspMessage {
        header: protocol::MessageHeader {
            message_type: protocol::MESSAGE5_TYPE_SUB_CHANNEL,
        },
        data: protocol::Message5SubchannelRequest {
            operation: protocol::SubchannelOperation::ALLOCATE,
            num_sub_channels: MAX_QUEUES as u32, // subchannels == max_queues == 2
        },
        padding: &[],
    };
    channel
        .write(OutgoingPacket {
            transaction_id: 123,
            packet_type: OutgoingPacketType::InBandWithCompletion,
            payload: &message.payload(),
        })
        .await;

    // Request should be rejected because num_sub_channels == max_queues.
    // Would require max_queues + 1 total queues, exceeding the worker count.
    channel
        .read_with(|packet| match packet {
            IncomingPacket::Completion(completion) => {
                let mut reader = completion.reader();
                let header: protocol::MessageHeader = reader.read_plain().unwrap();
                assert_eq!(header.message_type, protocol::MESSAGE5_TYPE_SUB_CHANNEL);
                let completion_data: protocol::Message5SubchannelComplete =
                    reader.read_plain().unwrap();
                assert_eq!(
                    completion_data.status,
                    protocol::Status::FAILURE,
                    "subchannel request with num_sub_channels == max_queues should be rejected"
                );
            }
            _ => panic!("Unexpected packet"),
        })
        .await
        .expect("completion message");
}

/// Sending RSS parameters with `indirection_table_size == 0` should be rejected
/// with `STATUS_INVALID_DATA`.
// Test: Enable RSS with an empty indirection table.
// Expected: A correlated INVALID_DATA reply is returned.
#[async_test]
async fn rss_set_with_zero_indirection_table_size_rejected(driver: DefaultDriver) {
    let endpoint_state = TestNicEndpointState::new();
    let endpoint = TestNicEndpoint::new(Some(endpoint_state.clone()));
    let nic = Nic::builder().build(
        &VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone())),
        Guid::new_random(),
        Box::new(endpoint),
        [1, 2, 3, 4, 5, 6].into(),
        0,
    );

    let mut nic = TestNicDevice::new_with_nic(&driver, nic).await;
    nic.start_vmbus_channel();
    let mut channel = nic.connect_vmbus_channel().await;
    channel
        .initialize(0, protocol::NdisConfigCapabilities::new())
        .await;

    // RNDIS Initialize.
    channel
        .send_rndis_control_message(
            rndisprot::MESSAGE_TYPE_INITIALIZE_MSG,
            rndisprot::InitializeRequest {
                request_id: 1,
                major_version: rndisprot::MAJOR_VERSION,
                minor_version: rndisprot::MINOR_VERSION,
                max_transfer_size: 0,
            },
            &[],
        )
        .await;
    let _: rndisprot::InitializeComplete = channel
        .read_rndis_control_message(rndisprot::MESSAGE_TYPE_INITIALIZE_CMPLT)
        .await
        .unwrap();

    // Build RSS params with indirection_table_size == 0.
    #[repr(C)]
    #[derive(FromBytes, Immutable, IntoBytes, KnownLayout)]
    struct RssParams {
        params: rndisprot::NdisReceiveScaleParameters,
        hash_secret_key: [u8; 40],
    }

    let rss_params = RssParams {
        params: rndisprot::NdisReceiveScaleParameters {
            header: rndisprot::NdisObjectHeader {
                object_type: rndisprot::NdisObjectType::RSS_PARAMETERS,
                revision: 1,
                size: size_of::<RssParams>() as u16,
            },
            flags: rndisprot::NdisRssParamFlags::new(),
            base_cpu_number: 0,
            hash_information: rndisprot::NdisHashInformation::new()
                .with_hash_function(rndisprot::NDIS_HASH_FUNCTION_TOEPLITZ),
            indirection_table_size: 0, // invalid — must be rejected
            pad0: 0,
            indirection_table_offset: size_of::<RssParams>() as u32,
            hash_secret_key_size: 40,
            pad1: 0,
            hash_secret_key_offset: offset_of!(RssParams, hash_secret_key) as u32,
            processor_masks_offset: 0,
            number_of_processor_masks: 0,
            processor_masks_entry_size: 0,
            default_processor_number: 0,
        },
        hash_secret_key: [0; 40],
    };

    channel
        .send_rndis_control_message(
            rndisprot::MESSAGE_TYPE_SET_MSG,
            rndisprot::SetRequest {
                request_id: 0,
                oid: rndisprot::Oid::OID_GEN_RECEIVE_SCALE_PARAMETERS,
                information_buffer_length: size_of::<RssParams>() as u32,
                information_buffer_offset: size_of::<rndisprot::SetRequest>() as u32,
                device_vc_handle: 0,
            },
            rss_params.as_bytes(),
        )
        .await;

    // Read the SET_CMPLT and verify it reports STATUS_INVALID_DATA.
    let set_complete: rndisprot::SetComplete = channel
        .read_rndis_control_message(rndisprot::MESSAGE_TYPE_SET_CMPLT)
        .await
        .unwrap();
    assert_eq!(
        set_complete.status,
        rndisprot::STATUS_INVALID_DATA,
        "indirection_table_size == 0 should be rejected with STATUS_INVALID_DATA"
    );
}

// Test: Partition receive buffers among zero queues.
// Expected: ZeroQueueCount is returned rather than dividing by zero.
#[test]
fn rx_buffer_ranges_zero_queue_count() {
    let result = RxBufferRanges::new(100, 0);
    match result {
        Err(WorkerError::InvalidRxBufferConfig(RxBufferConfigError::ZeroQueueCount)) => {}
        Err(other) => panic!("expected InvalidRxBufferConfig(ZeroQueueCount), got: {other}"),
        Ok(_) => panic!("expected error, got Ok"),
    }
}

// Test: Partition fewer buffers than the control reservation requires.
// Expected: InsufficientBuffers is returned without subtracting past zero.
#[test]
fn rx_buffer_ranges_buffer_count_below_reserved() {
    let result = RxBufferRanges::new(RX_RESERVED_CONTROL_BUFFERS - 1, 1);
    match result {
        Err(WorkerError::InvalidRxBufferConfig(RxBufferConfigError::InsufficientBuffers)) => {}
        Err(other) => panic!("expected InvalidRxBufferConfig(InsufficientBuffers), got: {other}"),
        Ok(_) => panic!("expected error, got Ok"),
    }
}

// Test: Partition only the reserved buffers with no receive capacity.
// Expected: ZeroBuffersPerQueue is returned.
#[test]
fn rx_buffer_ranges_zero_buffers_per_queue() {
    // buffer_count == RX_RESERVED_CONTROL_BUFFERS means 0 buffers available for queues
    let result = RxBufferRanges::new(RX_RESERVED_CONTROL_BUFFERS, 1);
    match result {
        Err(WorkerError::InvalidRxBufferConfig(RxBufferConfigError::ZeroBuffersPerQueue)) => {}
        Err(other) => panic!("expected InvalidRxBufferConfig(ZeroBuffersPerQueue), got: {other}"),
        Ok(_) => panic!("expected error, got Ok"),
    }
}

// Test: Partition four usable buffers between two queues.
// Expected: Cross-queue releases reach the owning receiver and preserve peers.
#[test]
fn rx_buffer_ranges_valid() {
    let buffer_count = RX_RESERVED_CONTROL_BUFFERS + 4;
    let queue_count = 2;
    let (ranges, mut recvs) = RxBufferRanges::new(buffer_count, queue_count).unwrap();
    assert_eq!(ranges.buffers_per_queue, 2);
    assert_eq!(recvs.len(), queue_count as usize);
    assert_eq!(ranges.buffer_id_send.len(), queue_count as usize);
    let ranges = Arc::new(ranges);
    let first = RxBufferRange::new(ranges.clone(), 16..18, None);
    let second = RxBufferRange::new(ranges, 18..20, None);
    assert!(!first.send_if_remote(0));
    assert!(!first.send_if_remote(16));
    assert!(!second.send_if_remote(19));
    assert!(first.send_if_remote(18));
    assert!(second.send_if_remote(17));
    assert_eq!(recvs[0].try_next().unwrap(), Some(17));
    assert_eq!(recvs[1].try_next().unwrap(), Some(18));
    assert!(recvs[0].try_next().is_err());
    assert!(recvs[1].try_next().is_err());
}

// Test: Query MAC options using a correlated RNDIS request.
// Expected: VLAN, priority and the established baseline capability bits are present.
#[async_test]
async fn oid_query_mac_options_reports_vlan_support(driver: DefaultDriver) {
    let endpoint_state = TestNicEndpointState::new();
    let endpoint = TestNicEndpoint::new(Some(endpoint_state.clone()));
    let builder = Nic::builder();
    let nic = builder.build(
        &VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone())),
        Guid::new_random(),
        Box::new(endpoint),
        [1, 2, 3, 4, 5, 6].into(),
        0,
    );

    let mut nic = TestNicDevice::new_with_nic(&driver, nic).await;
    nic.start_vmbus_channel();
    let mut channel = nic.connect_vmbus_channel().await;
    channel
        .initialize(0, protocol::NdisConfigCapabilities::new())
        .await;
    channel
        .send_rndis_control_message(
            rndisprot::MESSAGE_TYPE_INITIALIZE_MSG,
            rndisprot::InitializeRequest {
                request_id: 1,
                major_version: rndisprot::MAJOR_VERSION,
                minor_version: rndisprot::MINOR_VERSION,
                max_transfer_size: 0,
            },
            &[],
        )
        .await;
    let _: rndisprot::InitializeComplete = channel
        .read_rndis_control_message(rndisprot::MESSAGE_TYPE_INITIALIZE_CMPLT)
        .await
        .unwrap();

    // Send OID query for MAC_OPTIONS.
    channel
        .send_rndis_control_message(
            rndisprot::MESSAGE_TYPE_QUERY_MSG,
            rndisprot::QueryRequest {
                request_id: 10,
                oid: rndisprot::Oid::OID_GEN_MAC_OPTIONS,
                information_buffer_length: 0,
                information_buffer_offset: size_of::<rndisprot::QueryRequest>() as u32,
                device_vc_handle: 0,
            },
            &[],
        )
        .await;

    // Read the QUERY_CMPLT response which contains QueryComplete + u32 payload.
    #[repr(C)]
    #[derive(FromBytes, Immutable, IntoBytes, KnownLayout)]
    struct QueryCompleteWithU32 {
        header: rndisprot::QueryComplete,
        value: u32,
    }

    let response: QueryCompleteWithU32 = channel
        .read_rndis_control_message(rndisprot::MESSAGE_TYPE_QUERY_CMPLT)
        .await
        .unwrap();

    assert_eq!(response.header.request_id, 10);
    assert_eq!(response.header.status, rndisprot::STATUS_SUCCESS);
    assert_eq!(
        response.header.information_buffer_length,
        size_of::<u32>() as u32,
    );

    let options = rndisprot::MacOptions::from(response.value);
    assert!(
        options.priority_8021p(),
        "MAC_OPTIONS must advertise 802.1p priority support"
    );
    assert!(
        options.vlan_8021q(),
        "MAC_OPTIONS must advertise 802.1Q VLAN support"
    );
    // Verify the baseline flags are still present.
    assert!(options.no_loopback());
    assert!(options.copy_lookahead_data());
    assert!(options.transfers_not_pend());
}

// Test: Set lookahead before enabling receive delivery.
// Expected: The OID succeeds and a complete plain packet reaches guest memory.
#[async_test]
async fn oid_set_current_lookahead_allows_rx_initialization(driver: DefaultDriver) {
    let endpoint_state = TestNicEndpointState::new();
    let endpoint = TestNicEndpoint::new(Some(endpoint_state.clone()));
    let nic = Nic::builder().build(
        &VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone())),
        Guid::new_random(),
        Box::new(endpoint),
        [1, 2, 3, 4, 5, 6].into(),
        0,
    );

    let mut nic = TestNicDevice::new_with_nic(&driver, nic).await;
    nic.start_vmbus_channel();
    let mut channel = nic.connect_vmbus_channel().await;
    channel
        .initialize(0, protocol::NdisConfigCapabilities::new())
        .await;
    initialize_rndis_control(&mut channel).await;

    let request_id = 10;
    channel
        .send_rndis_control_message(
            rndisprot::MESSAGE_TYPE_SET_MSG,
            rndisprot::SetRequest {
                request_id,
                oid: rndisprot::Oid::OID_GEN_CURRENT_LOOKAHEAD,
                information_buffer_length: size_of::<u32>() as u32,
                information_buffer_offset: size_of::<rndisprot::SetRequest>() as u32,
                device_vc_handle: 0,
            },
            &(DEFAULT_MTU - net_backend::ETHERNET_HEADER_LEN).to_le_bytes(),
        )
        .await;

    let set_complete: rndisprot::SetComplete = channel
        .read_rndis_control_message(rndisprot::MESSAGE_TYPE_SET_CMPLT)
        .await
        .unwrap();
    assert_eq!(set_complete.request_id, request_id);
    assert_eq!(set_complete.status, rndisprot::STATUS_SUCCESS);

    set_packet_filter(&mut channel).await;

    let data = vec![0xAA; 60];
    let metadata = RxMetadata {
        len: data.len(),
        ..Default::default()
    };
    let parser = channel.rndis_message_parser();
    let ppi = inject_and_parse_rx(&mut channel, &endpoint_state, &parser, data, metadata).await;
    assert!(ppi.vlan.is_none());
}

// Test: Set lookahead using only three bytes.
// Expected: The original request ID returns STATUS_FAILURE.
#[async_test]
async fn oid_set_current_lookahead_rejects_short_payload(driver: DefaultDriver) {
    let mut nic = TestNicDevice::new(&driver).await;
    nic.start_vmbus_channel();
    let mut channel = nic.connect_vmbus_channel().await;
    channel
        .initialize(0, protocol::NdisConfigCapabilities::new())
        .await;
    initialize_rndis_control(&mut channel).await;

    let request_id = 11;
    channel
        .send_rndis_control_message(
            rndisprot::MESSAGE_TYPE_SET_MSG,
            rndisprot::SetRequest {
                request_id,
                oid: rndisprot::Oid::OID_GEN_CURRENT_LOOKAHEAD,
                information_buffer_length: 3,
                information_buffer_offset: size_of::<rndisprot::SetRequest>() as u32,
                device_vc_handle: 0,
            },
            &[0; 3],
        )
        .await;

    let set_complete: rndisprot::SetComplete = channel
        .read_rndis_control_message(rndisprot::MESSAGE_TYPE_SET_CMPLT)
        .await
        .unwrap();
    assert_eq!(set_complete.request_id, request_id);
    assert_eq!(set_complete.status, rndisprot::STATUS_FAILURE);
}

/// Sends a string-valued `OID_GEN_RNDIS_CONFIG_PARAMETER` and returns the status.
async fn set_config_parameter(
    channel: &mut TestNicChannel<'_>,
    request_id: u32,
    name: &str,
    value: &str,
) -> u32 {
    let name = name.encode_utf16().collect::<Vec<_>>();
    let value = value.encode_utf16().collect::<Vec<_>>();
    let name_offset = size_of::<rndisprot::RndisConfigParameterInfo>() as u32;
    let name_length = size_of_val(name.as_slice()) as u32;
    let info = rndisprot::RndisConfigParameterInfo {
        name_offset,
        name_length,
        parameter_type: rndisprot::NdisParameterType::STRING,
        value_offset: name_offset + name_length,
        value_length: size_of_val(value.as_slice()) as u32,
    };
    let mut payload = info.as_bytes().to_vec();
    payload.extend_from_slice(name.as_bytes());
    payload.extend_from_slice(value.as_bytes());
    channel
        .send_rndis_control_message(
            rndisprot::MESSAGE_TYPE_SET_MSG,
            rndisprot::SetRequest {
                request_id,
                oid: rndisprot::Oid::OID_GEN_RNDIS_CONFIG_PARAMETER,
                information_buffer_length: payload.len() as u32,
                information_buffer_offset: size_of::<rndisprot::SetRequest>() as u32,
                device_vc_handle: 0,
            },
            &payload,
        )
        .await;

    let set_complete: rndisprot::SetComplete = channel
        .read_rndis_control_message(rndisprot::MESSAGE_TYPE_SET_CMPLT)
        .await
        .unwrap();
    assert_eq!(set_complete.request_id, request_id);
    set_complete.status
}

#[async_test]
async fn rndis_config_parameter_is_answered_by_name(driver: DefaultDriver) {
    let mut nic = TestNicDevice::new(&driver).await;
    nic.start_vmbus_channel();
    let mut channel = nic.connect_vmbus_channel().await;
    channel
        .initialize(0, protocol::NdisConfigCapabilities::new())
        .await;
    initialize_rndis_control(&mut channel).await;

    for (request_id, name, value, status) in [
        // A MAC address, as Linux sends it, is accepted and ignored whichever
        // way it starts.
        (
            20,
            "NetworkAddress",
            "0c241100aabb",
            rndisprot::STATUS_SUCCESS,
        ),
        (
            21,
            "NetworkAddress",
            "bc241100aabb",
            rndisprot::STATUS_SUCCESS,
        ),
        // A keyword with no handler is ignored, even if its value is not a digit.
        (22, "*Unhandled", "Enabled", rndisprot::STATUS_SUCCESS),
        (23, "*Unhandled", "1", rndisprot::STATUS_SUCCESS),
        // A keyword with a handler still needs a digit.
        (24, "*LsoV2IPv4", "yes", rndisprot::STATUS_INVALID_DATA),
        (25, "*LsoV2IPv4", "1", rndisprot::STATUS_SUCCESS),
        (
            26,
            "*UDPChecksumOffloadIPv4",
            "yes",
            rndisprot::STATUS_INVALID_DATA,
        ),
        (
            27,
            "*UDPChecksumOffloadIPv4",
            "3",
            rndisprot::STATUS_SUCCESS,
        ),
    ] {
        assert_eq!(
            set_config_parameter(&mut channel, request_id, name, value).await,
            status,
            "{name}={value}"
        );
    }
}

// Test: Transmit a VLAN-tagged packet followed by a plain packet.
// Expected: Both full payloads arrive and VLAN metadata does not leak to the second.
#[async_test]
async fn mixed_vlan_transmits_preserve_payloads_and_metadata(driver: DefaultDriver) {
    let endpoint_state = TestNicEndpointState::new();
    let endpoint = TestNicEndpoint::new(Some(endpoint_state.clone()));
    let nic = Nic::builder().build(
        &VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone())),
        Guid::new_random(),
        Box::new(endpoint),
        [1, 2, 3, 4, 5, 6].into(),
        0,
    );

    let mut nic_dev = TestNicDevice::new_with_nic(&driver, nic).await;
    nic_dev.start_vmbus_channel();
    let mut channel = nic_dev.connect_vmbus_channel().await;
    channel
        .initialize(0, protocol::NdisConfigCapabilities::new())
        .await;
    channel
        .send_rndis_control_message(
            rndisprot::MESSAGE_TYPE_INITIALIZE_MSG,
            rndisprot::InitializeRequest {
                request_id: 1,
                major_version: rndisprot::MAJOR_VERSION,
                minor_version: rndisprot::MINOR_VERSION,
                max_transfer_size: 0,
            },
            &[],
        )
        .await;
    let _: rndisprot::InitializeComplete = channel
        .read_rndis_control_message(rndisprot::MESSAGE_TYPE_INITIALIZE_CMPLT)
        .await
        .unwrap();

    // Send a VLAN-tagged packet.
    let data = build_ipv4_tcp_packet();
    let vlan_info = rndisprot::EthVlanInfo::read_from_bytes(&(42u32 << 4).to_le_bytes()).unwrap();
    channel
        .send_rndis_packet_offload_with_vlan(&data, true, false, false, vlan_info)
        .await;
    let completion = channel.read_rndis_packet_complete_message().await.unwrap();
    assert_eq!(completion.status, protocol::Status::SUCCESS);

    // Send a non-VLAN packet.
    channel
        .send_rndis_packet_offload(&data, true, false, false)
        .await;
    let completion = channel.read_rndis_packet_complete_message().await.unwrap();
    assert_eq!(completion.status, protocol::Status::SUCCESS);

    let state = endpoint_state.lock();
    assert_eq!(state.tx_packets, [data.clone(), data]);
    assert_eq!(state.tx_metadata.len(), 2);
    assert_eq!(state.tx_metadata[0].vlan.unwrap().vlan_id(), 42);
    assert!(state.tx_metadata[1].vlan.is_none());
}

// Test: Receive a VLAN-tagged packet followed by a plain packet.
// Expected: Both full payloads arrive and the second has no stale VLAN PPI.
#[async_test]
async fn mixed_vlan_receives_clear_previous_metadata(driver: DefaultDriver) {
    let endpoint_state = TestNicEndpointState::new();
    let endpoint = TestNicEndpoint::new(Some(endpoint_state.clone()));
    let nic = Nic::builder().build(
        &VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone())),
        Guid::new_random(),
        Box::new(endpoint),
        [1, 2, 3, 4, 5, 6].into(),
        0,
    );

    let mut nic_dev = TestNicDevice::new_with_nic(&driver, nic).await;
    nic_dev.start_vmbus_channel();
    let mut channel = nic_dev.connect_vmbus_channel().await;
    channel
        .initialize(0, protocol::NdisConfigCapabilities::new())
        .await;
    initialize_rndis_for_rx(&mut channel).await;

    let parser = channel.rndis_message_parser();

    // Inject a VLAN-tagged RX packet.
    let vlan_data = vec![0xAA; 60];
    let vlan_metadata = RxMetadata {
        len: vlan_data.len(),
        vlan: Some(
            net_backend::VlanMetadata::new()
                .with_priority(3)
                .with_drop_eligible_indicator(false)
                .with_vlan_id(42),
        ),
        ..Default::default()
    };
    let ppi = inject_and_parse_rx(
        &mut channel,
        &endpoint_state,
        &parser,
        vlan_data,
        vlan_metadata,
    )
    .await;
    let vlan = ppi.vlan.expect("VLAN PPI should be present");
    assert_eq!(vlan.vlan_id(), 42);
    assert_eq!(vlan.priority(), 3);
    assert!(!vlan.drop_eligible_indicator());

    // Inject a non-VLAN RX packet.
    let plain_data = vec![0xBB; 60];
    let plain_metadata = RxMetadata {
        len: plain_data.len(),
        ..Default::default()
    };
    let ppi = inject_and_parse_rx(
        &mut channel,
        &endpoint_state,
        &parser,
        plain_data,
        plain_metadata,
    )
    .await;
    assert!(ppi.vlan.is_none(), "VLAN PPI should not be present");
}

/// Helper: inspect a subchannel's exact filter after guest traffic proves progress.
/// Detect stale nonzero filters that payload delivery alone cannot distinguish.
async fn assert_subchannel_packet_filter(channel: &TestNicChannel<'_>, idx: u32, expected: u32) {
    let path = format!("queues/{idx}/packet_filter");
    let mut inspection = inspect::InspectionBuilder::new(&path).inspect(&channel.nic.channel);
    mesh::CancelContext::new()
        .with_timeout(Duration::from_secs(5))
        .until_cancelled(inspection.resolve())
        .await
        .expect("subchannel filter inspection must complete");
    let inspect::Node::Value(value) = inspection.results() else {
        panic!("expected a packet filter value for subchannel {idx}");
    };
    assert_eq!(
        value.kind,
        inspect::ValueKind::Unsigned(u64::from(expected)),
        "subchannel {idx} must use the updated packet filter"
    );
}

// Test: Race subchannel restart requests, an endpoint restart and a filter update.
// Expected: One stop coalesces the race; every peer uses the new filter and delivers data.
#[async_test]
async fn subchannel_tx_restart(driver: DefaultDriver) {
    const TOTAL_QUEUES: u32 = 4;
    let endpoint_state = TestNicEndpointState::new();
    let endpoint = TestNicEndpoint::new(Some(endpoint_state.clone()));
    let nic = Nic::builder().build(
        &VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone())),
        Guid::new_random(),
        Box::new(endpoint),
        [1, 2, 3, 4, 5, 6].into(),
        0,
    );

    let mut nic = TestNicDevice::new_with_nic(&driver, nic).await;
    nic.start_vmbus_channel();
    let mut channel = nic.connect_vmbus_channel().await;
    channel
        .initialize(
            TOTAL_QUEUES as usize - 1,
            protocol::NdisConfigCapabilities::new(),
        )
        .await;

    // RNDIS initialize.
    channel
        .send_rndis_control_message(
            rndisprot::MESSAGE_TYPE_INITIALIZE_MSG,
            rndisprot::InitializeRequest {
                request_id: 1,
                major_version: rndisprot::MAJOR_VERSION,
                minor_version: rndisprot::MINOR_VERSION,
                max_transfer_size: 0,
            },
            &[],
        )
        .await;
    let _: rndisprot::InitializeComplete = channel
        .read_rndis_control_message(rndisprot::MESSAGE_TYPE_INITIALIZE_CMPLT)
        .await
        .unwrap();

    // Allocate the sub-channels.
    let alloc_message = NvspMessage {
        header: protocol::MessageHeader {
            message_type: protocol::MESSAGE5_TYPE_SUB_CHANNEL,
        },
        data: protocol::Message5SubchannelRequest {
            operation: protocol::SubchannelOperation::ALLOCATE,
            num_sub_channels: TOTAL_QUEUES - 1,
        },
        padding: &[],
    };
    channel
        .write(OutgoingPacket {
            transaction_id: 123,
            packet_type: OutgoingPacketType::InBandWithCompletion,
            payload: &alloc_message.payload(),
        })
        .await;
    channel
        .read_with(|packet| match packet {
            IncomingPacket::Completion(completion) => {
                let mut reader = completion.reader();
                let header: protocol::MessageHeader = reader.read_plain().unwrap();
                assert_eq!(header.message_type, protocol::MESSAGE5_TYPE_SUB_CHANNEL);
                let completion_data: protocol::Message5SubchannelComplete =
                    reader.read_plain().unwrap();
                assert_eq!(completion_data.status, protocol::Status::SUCCESS);
                assert_eq!(completion_data.num_sub_channels, TOTAL_QUEUES - 1);
            }
            _ => panic!("Unexpected packet"),
        })
        .await
        .expect("sub-channel allocation completion");

    for idx in 1..TOTAL_QUEUES {
        channel.connect_subchannel(idx).await;
    }

    // Drain the indirection-table data packet from the primary and complete it.
    let transaction_id = channel
        .read_with(|packet| match packet {
            IncomingPacket::Data(packet) => {
                let mut reader = packet.reader();
                let header: protocol::MessageHeader = reader.read_plain().unwrap();
                assert_eq!(
                    header.message_type,
                    protocol::MESSAGE5_TYPE_SEND_INDIRECTION_TABLE
                );
                packet.transaction_id()
            }
            _ => panic!("Unexpected packet"),
        })
        .await
        .expect("indirection table message");
    if let Some(transaction_id) = transaction_id {
        channel
            .write(OutgoingPacket {
                transaction_id,
                packet_type: OutgoingPacketType::Completion,
                payload: &NvspMessage {
                    header: protocol::MessageHeader {
                        message_type: protocol::MESSAGE1_TYPE_SEND_RNDIS_PACKET_COMPLETE,
                    },
                    data: protocol::Message1SendRndisPacketComplete {
                        status: protocol::Status::SUCCESS,
                    },
                    padding: &[],
                }
                .payload(),
            })
            .await;
    }

    // Enable a packet filter so RX traffic is delivered to the guest.
    let request_id = 456;
    channel
        .send_rndis_control_message(
            rndisprot::MESSAGE_TYPE_SET_MSG,
            rndisprot::SetRequest {
                request_id,
                oid: rndisprot::Oid::OID_GEN_CURRENT_PACKET_FILTER,
                information_buffer_length: size_of::<u32>() as u32,
                information_buffer_offset: size_of::<rndisprot::SetRequest>() as u32,
                device_vc_handle: 0,
            },
            &rndisprot::NPROTO_PACKET_FILTER.into_bits().to_le_bytes(),
        )
        .await;
    let set_complete: rndisprot::SetComplete = channel
        .read_rndis_control_message(rndisprot::MESSAGE_TYPE_SET_CMPLT)
        .await
        .unwrap();
    assert_eq!(set_complete.request_id, request_id);
    assert_eq!(set_complete.status, rndisprot::STATUS_SUCCESS);

    // Queue a filter-change SET without awaiting its completion.
    // The primary worker sends `CoordinatorMessage::Update`.
    const NEW_FILTER: rndisprot::NdisPacketFilter =
        rndisprot::NdisPacketFilter::new().with_directed(true);
    let request_id_filter_change = 457;
    channel
        .send_rndis_control_message_no_completion(
            rndisprot::MESSAGE_TYPE_SET_MSG,
            rndisprot::SetRequest {
                request_id: request_id_filter_change,
                oid: rndisprot::Oid::OID_GEN_CURRENT_PACKET_FILTER,
                information_buffer_length: size_of::<u32>() as u32,
                information_buffer_offset: size_of::<rndisprot::SetRequest>() as u32,
                device_vc_handle: 0,
            },
            &NEW_FILTER.into_bits().to_le_bytes(),
        )
        .await;

    let stop_before = endpoint_state.lock().stop_endpoint_counter;
    let restart_complete = endpoint_state.lock().stopped.listen();

    {
        // Arm a one-shot TryRestart on every sub-channel queue and wake each
        // one by routing an RX packet through it.
        // Each sub-channel sends `CoordinatorMessage::Restart`.
        let mut locked = endpoint_state.lock();
        for idx in 1..TOTAL_QUEUES as usize {
            locked.trigger_tx_restart(idx);
            locked.send_rx(idx, vec![0xAA + idx as u8; 60]);
        }
        // Additionally inject an `EndpointAction::RestartRequired`.
        locked
            .endpoint_action_updater
            .as_ref()
            .expect("endpoint_action_updater populated by TestNicEndpoint::new")
            .send(EndpointAction::RestartRequired);
    }

    // Drain primary-channel packets until we observe the SET_CMPLT for the
    // filter change.
    let parser = channel.rndis_message_parser();
    let mut received_set_complete = false;
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while !received_set_complete {
        if std::time::Instant::now() >= deadline {
            panic!("timeout waiting for SET_CMPLT for filter change");
        }
        channel
            .read_with_timeout(Duration::from_secs(1), |packet| match packet {
                IncomingPacket::Completion(_) => {}
                IncomingPacket::Data(data) => {
                    let (rndis_header, external_ranges) = parser.parse_control_message(data);
                    assert_eq!(rndis_header.message_type, rndisprot::MESSAGE_TYPE_SET_CMPLT);
                    let set_complete: rndisprot::SetComplete = parser.get(&external_ranges);
                    assert_eq!(set_complete.request_id, request_id_filter_change);
                    assert_eq!(set_complete.status, rndisprot::STATUS_SUCCESS);
                    received_set_complete = true;
                }
            })
            .await
            .expect("packet from primary channel during racing phase");
    }

    // Observe the real Endpoint::stop call without repeatedly polling diagnostics.
    mesh::CancelContext::new()
        .with_timeout(Duration::from_secs(5))
        .until_cancelled(restart_complete)
        .await
        .expect("racing restarts must stop the endpoint");

    // The coordinator must coalesce restarts into one cycle.
    let stop_after = endpoint_state.lock().stop_endpoint_counter;
    let cycles = stop_after - stop_before;
    assert_eq!(cycles, 1, "expected exactly 1 restart cycle, got {cycles}");

    // Deliver another RX packet on every sub-channel and verify each worker
    // is alive and functional after the restart cycle.
    {
        let locked = endpoint_state.lock();
        for idx in 1..TOTAL_QUEUES as usize {
            locked.send_rx(idx, vec![0xBB + idx as u8; 60]);
        }
    }
    for idx in 1..TOTAL_QUEUES {
        let mut received_retry = false;
        for _ in 0..2 {
            let (transaction_id, is_retry) = channel
                .read_subchannel_with(idx, |packet| match packet {
                    IncomingPacket::Data(data) => {
                        let (header, ranges) = parser.parse_data_message(data);
                        assert_eq!(header.message_type, rndisprot::MESSAGE_TYPE_PACKET_MSG);
                        let received: [u8; 60] = parser.get_data_packet_content(&ranges);
                        assert!(
                            received == [0xAA + idx as u8; 60]
                                || received == [0xBB + idx as u8; 60],
                            "the addressed queue must preserve a complete submitted packet"
                        );
                        (
                            data.transaction_id().unwrap(),
                            received == [0xBB + idx as u8; 60],
                        )
                    }
                    _ => panic!("Unexpected packet on sub-channel {idx}"),
                })
                .await
                .unwrap_or_else(|_| panic!("sub-channel {idx} RX packet after restart cycle"));
            channel
                .write_subchannel(
                    idx,
                    OutgoingPacket {
                        transaction_id,
                        packet_type: OutgoingPacketType::Completion,
                        payload: &NvspMessage {
                            header: protocol::MessageHeader {
                                message_type: protocol::MESSAGE1_TYPE_SEND_RNDIS_PACKET_COMPLETE,
                            },
                            data: protocol::Message1SendRndisPacketComplete {
                                status: protocol::Status::SUCCESS,
                            },
                            padding: &[],
                        }
                        .payload(),
                    },
                )
                .await;
            if is_retry {
                received_retry = true;
                break;
            }
        }
        assert!(
            received_retry,
            "queue {idx} must deliver its post-restart packet"
        );
        assert_subchannel_packet_filter(&channel, idx, NEW_FILTER.into_bits()).await;
    }
}

#[path = "behavior_tests.rs"]
mod behavior_tests;
