// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Virtio network device implementation.
//!
//! This crate implements a virtio-net device that connects a guest's virtual
//! NIC to a pluggable [`net_backend::Endpoint`]. It currently operates with a
//! single queue pair (one RX, one TX) and supports synchronous and asynchronous
//! TX completion modes depending on the backend.

#![expect(missing_docs)]
#![forbid(unsafe_code)]

mod buffers;
mod egress;
mod quiesce;
pub mod resolver;
mod saved_state;

#[cfg(test)]
mod tests;

use crate::buffers::VirtioWorkPool;
use anyhow::Context as _;
use bitfield_struct::bitfield;
use guestmem::GuestMemory;
use inspect::Inspect;
use inspect::InspectMut;
use inspect_counters::Counter;
use inspect_counters::Histogram;
use net_backend::Endpoint;
use net_backend::EndpointAction;
use net_backend::QueueConfig;
use net_backend::RxId;
use net_backend::RxOffloadSupport;
use net_backend::TxFlags;
use net_backend::TxId;
use net_backend::TxMetadata;
use net_backend::TxOffloadSupport;
use net_backend::TxSegment;
use net_backend::TxSegmentType;
use net_backend_resources::egress::EgressDenied;
use net_backend_resources::egress::EgressPolicy;
use net_backend_resources::mac_address::MacAddress;
use pal_async::wait::PolledWait;
use std::future::pending;
use std::mem::offset_of;
use std::ops::ControlFlow;
use std::sync::Arc;
use std::task::Poll;
use task_control::AsyncRun;
use task_control::InspectTaskMut;
use task_control::StopTask;
use task_control::TaskControl;
use thiserror::Error;
use virtio::DeviceTraits;
use virtio::DeviceTraitsSharedMemory;
use virtio::QueueResources;
use virtio::VirtioDevice;
use virtio::VirtioQueue;
use virtio::VirtioQueueCallbackWork;
use virtio::device::saved_state::DeviceStateValidator;
use virtio::in_order::InOrderCompletion;
use virtio::queue::QueueCompletion;
use virtio::queue::QueueState;
use virtio::spec::VirtioDeviceFeatures;
use vmcore::save_restore::RestoreError;
use vmcore::save_restore::SaveError;
use vmcore::save_restore::SavedStateBlob;
use vmcore::vm_task::VmTaskDriver;
use vmcore::vm_task::VmTaskDriverSource;
use zerocopy::FromBytes;
use zerocopy::Immutable;
use zerocopy::IntoBytes;
use zerocopy::KnownLayout;
use zerocopy::little_endian::U16;
use zerocopy::little_endian::U32;

// These correspond to VIRTIO_NET_F_ flags.
#[bitfield(u32)]
#[derive(IntoBytes, Immutable, KnownLayout, FromBytes)]
struct NetworkFeaturesBank0 {
    pub csum: bool,
    pub guest_csum: bool,
    pub ctrl_guest_offloads: bool,
    pub mtu: bool,
    _reserved: bool,
    pub mac: bool,
    _reserved2: bool,
    pub guest_tso4: bool,
    pub guest_tso6: bool,
    pub guest_ecn: bool,
    pub guest_ufo: bool,
    pub host_tso4: bool,
    pub host_tso6: bool,
    pub host_ecn: bool,
    pub host_ufo: bool,
    pub mrg_rxbuf: bool,
    pub status: bool,
    pub ctrl_vq: bool,
    pub ctrl_rx: bool,
    pub ctrl_vlan: bool,
    _reserved3: bool,
    pub guest_announce: bool,
    pub mq: bool,
    pub ctrl_mac_addr: bool,
    #[bits(8)]
    _unavailable: u8,
}
#[bitfield(u32)]
#[derive(IntoBytes, Immutable, KnownLayout, FromBytes)]
struct NetworkFeaturesBank1 {
    #[bits(18)]
    _unused: u32,
    pub device_stats: bool, // VIRTIO_NET_F_DEVICE_STATS(50)
    pub hash_tunnel: bool,
    pub vq_notf_coal: bool,
    pub notf_coal: bool,
    pub guest_uso4: bool,
    pub guest_uso6: bool,
    pub host_uso: bool,
    pub hash_report: bool,
    _reserved: bool,
    pub guest_hdrlen: bool,
    pub rss: bool,
    pub rsc_ext: bool,
    pub standby: bool,
    pub speed_duplex: bool,
}
#[bitfield(u32)]
#[derive(IntoBytes, Immutable, KnownLayout, FromBytes)]
struct NetworkFeaturesBank2 {
    pub rss_context: bool, // VIRTIO_NET_F_RSS_CONTEXT(64)
    pub guest_udp_tunnel_gso: bool,
    pub guest_udp_tunnel_gso_csum: bool,
    pub host_udp_tunnel_gso: bool,
    pub host_udp_tunnel_gso_csum: bool,
    pub out_net_header: bool,
    pub ipsec: bool,
    #[bits(25)]
    _unused: u32,
}

// These correspond to VIRTIO_NET_S_ flags.
#[bitfield(u16)]
#[derive(IntoBytes, Immutable, KnownLayout, FromBytes)]
struct NetStatus {
    pub link_up: bool,
    pub announce: bool,
    #[bits(14)]
    _reserved: u16,
}

const DEFAULT_MTU: u16 = 1500;
const BITS_PER_MEGABIT: u64 = 1_000_000;

#[expect(dead_code)]
const VIRTIO_NET_MAX_QUEUES: u16 = 0x8000;

#[repr(C)]
#[derive(IntoBytes, Immutable)]
struct NetConfig {
    pub mac: [u8; 6],
    pub status: U16,
    pub max_virtqueue_pairs: U16,
    pub mtu: U16,
    pub speed: U32,                            // MBit/s; 0xffffffff - unknown speed
    pub duplex: u8,                            // 0 - half, 1 - full, 0xff - unknown
    pub rss_max_key_size: u8,                  // VIRTIO_NET_F_RSS or VIRTIO_NET_F_HASH_REPORT
    pub rss_max_indirection_table_length: U16, // VIRTIO_NET_F_RSS
    pub supported_hash_types: U32,             // VIRTIO_NET_F_RSS or VIRTIO_NET_F_HASH_REPORT
}

// These correspond to VIRTIO_NET_HDR_F_ flags.
#[bitfield(u8)]
#[derive(IntoBytes, Immutable, KnownLayout, FromBytes)]
struct VirtioNetHeaderFlags {
    pub needs_csum: bool,
    pub data_valid: bool,
    pub rsc_info: bool,
    #[bits(5)]
    _reserved: u8,
}

#[bitfield(u8)]
#[derive(IntoBytes, Immutable, KnownLayout, FromBytes)]
struct VirtioNetHeaderGso {
    #[bits(3)]
    pub protocol: VirtioNetHeaderGsoProtocol,
    #[bits(4)]
    _reserved: u8,
    pub ecn: bool,
}

// These correspond to VIRTIO_NET_HDR_GSO_ values.
open_enum::open_enum! {
    #[derive(IntoBytes, Immutable, KnownLayout, FromBytes)]
    enum VirtioNetHeaderGsoProtocol: u8 {
        NONE = 0,
        TCPV4 = 1,
        UDP = 3,
        TCPV6 = 4,
        UDP_L4 = 5,
    }
}

impl VirtioNetHeaderGsoProtocol {
    const fn from_bits(bits: u8) -> Self {
        Self(bits)
    }

    const fn into_bits(self) -> u8 {
        self.0
    }
}

#[derive(IntoBytes, Immutable, KnownLayout, FromBytes)]
#[repr(C)]
struct VirtioNetHeader {
    pub flags: u8,
    pub gso_type: u8,
    pub hdr_len: u16,
    pub gso_size: u16,
    pub csum_start: u16,
    pub csum_offset: u16,
    pub num_buffers: u16,
    pub hash_value: u32,       // Only if VIRTIO_NET_F_HASH_REPORT negotiated
    pub hash_report: u16,      // Only if VIRTIO_NET_F_HASH_REPORT negotiated
    pub padding_reserved: u16, // Only if VIRTIO_NET_F_HASH_REPORT negotiated
}

const fn header_size() -> usize {
    // TODO: Verify hash flags are not set, since header size would be larger in that case.
    offset_of!(VirtioNetHeader, hash_value)
}

struct Adapter {
    control: virtio::VirtioDeviceControl,
    driver: VmTaskDriver,
    max_queue_pairs: u16,
    tx_fast_completions: bool,
    mac_address: MacAddress,
    tx_offload_support: TxOffloadSupport,
    enable_rx_gso: bool,
    egress_policy: Option<EgressPolicy>,
    save_restore: Option<saved_state::SaveRestoreConfig>,
}

pub struct Device {
    registers: NetConfig,
    coordinator: TaskControl<CoordinatorState, Coordinator>,
    adapter: Arc<Adapter>,
    driver_source: VmTaskDriverSource,
    /// Per-pair state tracking.
    pairs: Vec<QueuePairState>,
    lifecycle: saved_state::Lifecycle,
}

/// Tracks the state of a queue pair through the configure_queue lifecycle.
#[expect(clippy::large_enum_variant)]
enum QueuePairState {
    /// No queues started for this pair.
    Empty,
    /// One queue started, waiting for its partner.
    HalfOpen {
        driver: VmTaskDriver,
        queue: VirtioQueue,
        queue_size: u16,
        /// true if this is the RX queue (even index), false if TX (odd).
        is_rx: bool,
        feature_banks: [u32; 2],
    },
    /// Both queues configured; the coordinator owns their retained workers.
    Configured,
}

impl VirtioDevice for Device {
    fn traits(&self) -> DeviceTraits {
        let offloads = &self.adapter.tx_offload_support;

        // VIRTIO_NET_F_CSUM: we can handle partial checksum from the guest
        let csum = offloads.tcp && offloads.udp;
        // VIRTIO_NET_F_HOST_TSO4/6: we can handle TSO from the guest
        let host_tso = offloads.tso && offloads.tcp;
        // VIRTIO_NET_F_HOST_USO (bank 1): we can handle UDP segmentation from
        // the guest. This is the modern USO feature (bit 56); the legacy
        // HOST_UFO (bit 14) is not offered because it is deprecated in modern
        // Linux kernels.
        let host_uso = offloads.uso && offloads.udp;

        let features_bank0 = NetworkFeaturesBank0::new()
            .with_mac(true)
            .with_status(true)
            .with_mtu(true)
            .with_csum(csum)
            .with_guest_csum(true)
            .with_guest_tso4(self.adapter.enable_rx_gso)
            .with_guest_tso6(self.adapter.enable_rx_gso)
            .with_host_tso4(host_tso)
            .with_host_tso6(host_tso);

        let features_bank1 = NetworkFeaturesBank1::new()
            .with_host_uso(host_uso)
            .with_guest_hdrlen(true)
            .with_speed_duplex(true);

        DeviceTraits {
            device_id: virtio::spec::VirtioDeviceType::NET,
            device_features: VirtioDeviceFeatures::new()
                .with_bank(0, features_bank0.into_bits())
                .with_bank(1, features_bank1.into_bits())
                .with_ring_event_idx(true)
                .with_ring_indirect_desc(true)
                .with_ring_packed(true)
                // We guarantee in-order descriptor completion per queue. We
                // don't yet take advantage of the ability to do batched
                // completions, but we may in the future.
                .with_in_order(true),
            max_queues: 2 * self.registers.max_virtqueue_pairs.get(),
            device_register_length: size_of::<NetConfig>() as u32,
            shared_memory: DeviceTraitsSharedMemory { id: 0, size: 0 },
        }
    }

    async fn read_config(&mut self, offset: u16, dst: &mut [u8]) -> virtio::ConfigRevision {
        virtio::read_config_bytes(self.registers.as_bytes(), offset, dst);
        virtio::ConfigRevision::FIXED
    }

    async fn write_registers_u32(&mut self, _offset: u16, _val: u32) {}

    async fn configure_queue(
        &mut self,
        idx: u16,
        resources: QueueResources,
        features: &VirtioDeviceFeatures,
        initial_state: Option<QueueState>,
    ) -> anyhow::Result<()> {
        let pair_idx = (idx / 2) as usize;
        let is_rx = idx.is_multiple_of(2);

        self.validate_queue_configuration(pair_idx, is_rx, features)?;
        if matches!(self.pairs.get(pair_idx), Some(QueuePairState::Configured)) {
            anyhow::ensure!(
                !self.coordinator.is_running(),
                "cannot reconfigure a running virtio-net pair"
            );
            self.clear_queues();
        }
        match &self.pairs[pair_idx] {
            QueuePairState::Empty => {
                // First queue of the pair — buffer it.

                // Build the driver for this queue pair
                let mut builder = self.driver_source.builder();
                // TODO: set this correctly
                builder.target_vp(0);
                // If tx completions arrive quickly, then just do tx processing
                // on whatever processor the guest happens to signal from.
                // Subsequent transmits will be pulled from the completion
                // processor.
                builder.run_on_target(!self.adapter.tx_fast_completions);
                let driver = builder.build("virtio-net");

                let queue_size = resources.params.size;
                let queue_event = PolledWait::new(&driver, resources.event)
                    .context("failed creating queue event")?;
                let queue = VirtioQueue::new(
                    *features,
                    resources.params,
                    resources.guest_memory,
                    resources.notify,
                    queue_event,
                    initial_state,
                )
                .context("failed creating virtio net queue")?;

                self.pairs[pair_idx] = QueuePairState::HalfOpen {
                    driver,
                    queue,
                    queue_size,
                    is_rx,
                    feature_banks: [features.bank(0), features.bank(1)],
                };
            }
            QueuePairState::HalfOpen {
                driver,
                is_rx: pending_is_rx,
                ..
            } => {
                if *pending_is_rx == is_rx {
                    anyhow::bail!(
                        "duplicate {} queue for pair {pair_idx}",
                        if is_rx { "RX" } else { "TX" }
                    );
                }

                let guest_memory = resources.guest_memory.clone();
                let queue_size = resources.params.size;
                let queue = PolledWait::new(driver, resources.event)
                    .context("failed creating queue event")
                    .and_then(|queue_event| {
                        VirtioQueue::new(
                            *features,
                            resources.params,
                            resources.guest_memory,
                            resources.notify,
                            queue_event,
                            initial_state,
                        )
                        .context("failed creating virtio net queue")
                    });
                let queue = match queue {
                    Ok(queue) => queue,
                    Err(err) => {
                        // The pair does not start, so its first queue, which
                        // has not run, stops with it, and the transport keeps
                        // the progress that it saved for both.
                        self.pairs[pair_idx] = QueuePairState::Empty;
                        return Err(err);
                    }
                };

                // Both queues are successfully constructed; extract the first and form the pair.
                let first_pair = !self
                    .pairs
                    .iter()
                    .any(|p| matches!(p, QueuePairState::Configured));

                let prev = std::mem::replace(&mut self.pairs[pair_idx], QueuePairState::Configured);
                let QueuePairState::HalfOpen {
                    driver,
                    queue: pending_queue,
                    queue_size: pending_queue_size,
                    is_rx: pending_is_rx,
                    feature_banks: _,
                } = prev
                else {
                    unreachable!()
                };

                let negotiated_features = NetworkFeaturesBank0::from(features.bank(0));
                let negotiated_features_bank1 = NetworkFeaturesBank1::from(features.bank(1));

                let (rx_queue, rx_queue_size, tx_queue, tx_queue_size) = if pending_is_rx {
                    (pending_queue, pending_queue_size, queue, queue_size)
                } else {
                    (queue, queue_size, pending_queue, pending_queue_size)
                };

                if first_pair {
                    self.insert_coordinator(self.pairs.len() as u16, negotiated_features);
                }

                let virtio_state = VirtioState {
                    rx_queue,
                    rx_queue_size,
                    tx_queue,
                    tx_queue_size,
                    rx_in_order: InOrderCompletion::new(rx_queue_size),
                    tx_in_order: InOrderCompletion::new(tx_queue_size),
                };
                self.insert_worker(
                    virtio_state,
                    pair_idx,
                    &guest_memory,
                    negotiated_features,
                    negotiated_features_bank1,
                    driver,
                );

                if first_pair {
                    if let Err(err) = self.create_endpoint_queues().await {
                        self.clear_queues();
                        return Err(err);
                    }
                }
            }
            QueuePairState::Configured => {
                anyhow::bail!("queue pair {pair_idx} already active");
            }
        }
        Ok(())
    }

    async fn start_queue(&mut self, _idx: u16) {
        self.lifecycle.running = true;
        if self.coordinator.has_state() {
            self.coordinator.start();
        }
    }

    async fn stop_queue(&mut self, idx: u16) -> Option<QueueState> {
        self.lifecycle.running = false;
        if let ControlFlow::Break(state) = self.stop_saved_queue(idx).await {
            return state;
        }
        let pair_idx = (idx / 2) as usize;

        if pair_idx < self.pairs.len() {
            if let QueuePairState::HalfOpen { is_rx, .. } = self.pairs[pair_idx] {
                let stopping_rx = idx.is_multiple_of(2);
                if is_rx != stopping_rx {
                    // The caller is stopping the queue that wasn't started;
                    // leave the pending half intact.
                    return None;
                }
                let QueuePairState::HalfOpen { queue, .. } = &self.pairs[pair_idx] else {
                    unreachable!()
                };
                return Some(queue.queue_state());
            } else if matches!(self.pairs[pair_idx], QueuePairState::Configured) {
                // Stop the coordinator (which stops all workers).
                self.coordinator.stop().await;
                if let Some(coordinator) = self.coordinator.state_mut() {
                    for worker in &mut coordinator.workers {
                        worker.stop().await;
                    }
                }
                let worker = self.coordinator.state_mut().unwrap().workers[pair_idx]
                    .state_mut()
                    .unwrap();
                return Some(if idx.is_multiple_of(2) {
                    worker.virtio_state.rx_queue.queue_state()
                } else {
                    worker.virtio_state.tx_queue.queue_state()
                });
            }
        }

        None
    }

    async fn reset(&mut self) {
        self.clear_queues();
        self.lifecycle.reset();
    }

    async fn quiesce_input(&mut self) -> anyhow::Result<()> {
        self.quiesce_endpoint_input().await
    }

    async fn resume_input(&mut self) -> anyhow::Result<()> {
        self.resume_endpoint_input().await
    }

    fn supports_save_restore(&self) -> bool {
        self.adapter.save_restore.is_some()
    }

    fn save_device(&mut self) -> Result<Option<SavedStateBlob>, SaveError> {
        self.save_private_state()
    }

    fn restore_device(&mut self, state: Option<SavedStateBlob>) -> Result<(), RestoreError> {
        self.restore_private_state(state)
    }

    fn device_state_validator(&self) -> DeviceStateValidator {
        self.private_state_validator()
    }
}

impl Device {
    fn clear_queues(&mut self) {
        if self.coordinator.has_state() {
            let coordinator = self.coordinator.state_mut().unwrap();
            for worker in &mut coordinator.workers {
                worker.task_mut().state.take();
                if worker.has_state() {
                    worker.remove();
                }
            }
            self.coordinator.remove();
        }
        self.pairs.fill_with(|| QueuePairState::Empty);
    }
}

/// A worker's endpoint queue.
#[derive(InspectMut)]
#[inspect(tag = "input")]
enum EndpointQueueState {
    /// The queue is in normal operation and gets the RX buffers that the guest
    /// makes available.
    Active(#[inspect(mut, rename = "queue")] Box<dyn net_backend::Queue>),
    /// The input gate holds the queue's host input. See
    /// [`quiesce::QuiescedEndpointQueue`].
    Quiesced(#[inspect(mut, flatten)] quiesce::QuiescedEndpointQueue),
}

#[derive(InspectMut)]
struct NetQueue {
    #[inspect(flatten, mut)]
    state: Option<EndpointQueueState>,
}

impl InspectTaskMut<Worker> for NetQueue {
    fn inspect_mut(&mut self, req: inspect::Request<'_>, worker: Option<&mut Worker>) {
        req.respond().merge(self).merge(worker);
    }
}

/// Buffers used during packet processing.
#[derive(Inspect)]
struct ProcessingData {
    #[inspect(with = "Vec::len")]
    tx_segments: Vec<TxSegment>,
    #[inspect(skip)]
    tx_done: Box<[TxId]>,
    #[inspect(skip)]
    rx_ready: Box<[RxId]>,
}

impl ProcessingData {
    fn new(rx_queue_size: u16, tx_queue_size: u16) -> Self {
        Self {
            tx_segments: Vec::new(),
            tx_done: vec![TxId(0); tx_queue_size as usize].into(),
            rx_ready: vec![RxId(0); rx_queue_size as usize].into(),
        }
    }
}

#[derive(Inspect, Default)]
struct QueueStats {
    tx_stalled: Counter,
    spurious_wakes: Counter,
    rx_packets: Counter,
    tx_packets: Counter,
    tx_dropped: Counter,
    rx_dropped: Counter,
    tx_packets_per_wake: Histogram<10>,
    rx_packets_per_wake: Histogram<10>,
}

#[derive(Inspect)]
struct ActiveState {
    #[inspect(with = "|x| x.iter().flatten().count()")]
    pending_tx_packets: Vec<Option<PendingTxPacket>>,
    pending_rx_packets: VirtioWorkPool,
    data: ProcessingData,
    stats: QueueStats,
}

impl ActiveState {
    fn new(mem: GuestMemory, rx_queue_size: u16, tx_queue_size: u16) -> Self {
        Self {
            pending_tx_packets: (0..tx_queue_size).map(|_| None).collect(),
            pending_rx_packets: VirtioWorkPool::new(mem, rx_queue_size),
            data: ProcessingData::new(rx_queue_size, tx_queue_size),
            stats: Default::default(),
        }
    }
}

/// The state for a tx packet that's currently pending in the backend endpoint.
struct PendingTxPacket {
    completion: QueueCompletion,
}

pub struct NicBuilder {
    control: virtio::VirtioDeviceControl,
    max_queue_pairs: u16,
    enable_rx_gso: bool,
    egress_policy: Option<EgressPolicy>,
    save_restore: Option<saved_state::SaveRestoreConfig>,
}

impl NicBuilder {
    pub fn control(mut self, control: virtio::VirtioDeviceControl) -> Self {
        self.control = control;
        self
    }

    pub fn max_queues(mut self, max_queue_pairs: u16) -> Self {
        self.max_queue_pairs = max_queue_pairs;
        self
    }

    /// Enables advertising guest TCP segmentation offload.
    pub fn enable_rx_gso(mut self, enable: bool) -> Self {
        self.enable_rx_gso = enable;
        self
    }

    /// Creates a new NIC.
    ///
    /// Fails if the network backend does not complete buffers in order.
    /// virtio-net guarantees in-order descriptor completion per queue (so the
    /// outstanding set is exactly the contiguous `[used_index, avail_index)`
    /// range), which requires a backend that always completes in order. Every
    /// real backend is ordered; this rejects the misconfiguration up front
    /// rather than letting the device come up and wedge when the guest
    /// activates it.
    ///
    /// A device built for save and restore also fails if the backend's queues
    /// do not support quiesce, which saving the device needs to drain them.
    pub fn build(
        self,
        driver_source: &VmTaskDriverSource,
        endpoint: Box<dyn Endpoint>,
        mac_address: MacAddress,
    ) -> anyhow::Result<Device> {
        if !endpoint.is_ordered() {
            anyhow::bail!(
                "network backend '{}' does not complete packets in order; \
                 virtio-net requires an ordered backend",
                endpoint.endpoint_type()
            );
        }
        if self.save_restore.is_some() && !endpoint.supports_queue_quiesce() {
            anyhow::bail!(
                "network backend '{}' does not support queue quiesce; \
                 virtio-net save and restore requires it",
                endpoint.endpoint_type()
            );
        }
        let endpoint = self.configure_egress(endpoint)?;

        // TODO: Implement VIRTIO_NET_F_MQ and VIRTIO_NET_F_RSS logic based on mulitqueue support.
        // let multiqueue = endpoint.multiqueue_support();
        // let max_queue_pairs = self.max_queue_pairs.clamp(1, multiqueue.max_queues.min(VIRTIO_NET_MAX_QUEUES));
        let max_queue_pairs = 1;

        let driver = driver_source.simple();
        let tx_offload_support = endpoint.tx_offload_support();
        let speed = u32::try_from(endpoint.link_speed() / BITS_PER_MEGABIT)
            .ok()
            .filter(|speed| *speed <= i32::MAX as u32)
            .unwrap_or(u32::MAX);
        let adapter = Arc::new(Adapter {
            control: self.control,
            driver,
            max_queue_pairs,
            tx_fast_completions: endpoint.tx_fast_completions(),
            mac_address,
            tx_offload_support,
            enable_rx_gso: self.enable_rx_gso,
            egress_policy: self.egress_policy,
            save_restore: self.save_restore,
        });

        let coordinator = TaskControl::new(CoordinatorState {
            endpoint,
            adapter: adapter.clone(),
        });

        let registers = NetConfig {
            mac: mac_address.to_bytes(),
            status: NetStatus::new().with_link_up(true).into_bits().into(),
            max_virtqueue_pairs: max_queue_pairs.into(),
            mtu: DEFAULT_MTU.into(),
            speed: speed.into(),
            duplex: 0xff,
            rss_max_key_size: 0,
            rss_max_indirection_table_length: U16::ZERO,
            supported_hash_types: U32::ZERO,
        };

        Ok(Device {
            registers,
            coordinator,
            adapter,
            driver_source: driver_source.clone(),
            pairs: (0..max_queue_pairs)
                .map(|_| QueuePairState::Empty)
                .collect(),
            lifecycle: Default::default(),
        })
    }
}

fn negotiated_rx_offload_support(features: NetworkFeaturesBank0) -> RxOffloadSupport {
    let checksum = features.guest_csum();
    RxOffloadSupport {
        checksum,
        tcpv4_gso: checksum && features.guest_tso4(),
        tcpv6_gso: checksum && features.guest_tso6(),
        // A virtio net header has no tag field, so the tag stays in the frame.
        vlan_strip: false,
    }
}

impl Device {
    pub fn builder() -> NicBuilder {
        NicBuilder {
            control: Default::default(),
            max_queue_pairs: !0,
            enable_rx_gso: false,
            egress_policy: None,
            save_restore: None,
        }
    }
}

impl InspectMut for Device {
    fn inspect_mut(&mut self, req: inspect::Request<'_>) {
        self.coordinator.inspect_mut(req);
    }
}

impl Device {
    fn insert_coordinator(&mut self, num_queues: u16, negotiated_features: NetworkFeaturesBank0) {
        self.coordinator.insert(
            &self.adapter.driver,
            "virtio-net-coordinator".to_string(),
            Coordinator {
                workers: (0..self.adapter.max_queue_pairs)
                    .map(|_| TaskControl::new(NetQueue { state: None }))
                    .collect(),
                num_queues,
                enabled_rx_offloads: negotiated_rx_offload_support(negotiated_features),
                restart: true,
                endpoint_queues_created: false,
                input_quiesced: self.lifecycle.input_quiesced,
            },
        );
    }

    /// Creates the endpoint queues of the coordinator that `configure_queue` has
    /// just inserted, before the coordinator starts, so that an endpoint that
    /// cannot provide them fails the queue start instead of leaving the device
    /// without endpoint queues.
    async fn create_endpoint_queues(&mut self) -> anyhow::Result<()> {
        let (state, coordinator) = self.coordinator.get_mut();
        let coordinator = coordinator.context("virtio-net coordinator state is unavailable")?;
        coordinator
            .restart_queues(state)
            .await
            .context("failed to create the network endpoint queues")?;
        coordinator.endpoint_queues_created = true;
        Ok(())
    }

    /// Allocates and inserts a worker.
    ///
    /// The coordinator must be stopped.
    fn insert_worker(
        &mut self,
        virtio_state: VirtioState,
        idx: usize,
        guest_memory: &GuestMemory,
        negotiated_features: NetworkFeaturesBank0,
        negotiated_features_bank1: NetworkFeaturesBank1,
        driver: VmTaskDriver,
    ) {
        let active_state = ActiveState::new(
            guest_memory.clone(),
            virtio_state.rx_queue_size,
            virtio_state.tx_queue_size,
        );
        let worker = Worker {
            driver: driver.clone(),
            virtio_state,
            active_state,
            negotiated_features,
            negotiated_features_bank1,
            egress_policy: self.adapter.egress_policy.clone(),
        };
        let coordinator = self.coordinator.state_mut().unwrap();
        let worker_task = &mut coordinator.workers[idx];
        worker_task.insert(&driver, "virtio-net".to_string(), worker);
    }
}

struct Coordinator {
    workers: Vec<TaskControl<NetQueue, Worker>>,
    num_queues: u16,
    enabled_rx_offloads: RxOffloadSupport,
    restart: bool,
    /// Whether `configure_queue` has created the endpoint queues that the first
    /// restart would otherwise create.
    endpoint_queues_created: bool,
    input_quiesced: bool,
}

struct CoordinatorState {
    endpoint: Box<dyn Endpoint>,
    adapter: Arc<Adapter>,
}

impl InspectTaskMut<Coordinator> for CoordinatorState {
    fn inspect_mut(&mut self, req: inspect::Request<'_>, coordinator: Option<&mut Coordinator>) {
        let mut resp = req.respond();

        let adapter = self.adapter.as_ref();
        resp.field("mac_address", adapter.mac_address)
            .field("max_queue_pairs", adapter.max_queue_pairs);

        resp.field("endpoint_type", self.endpoint.endpoint_type())
            .field(
                "endpoint_max_queues",
                self.endpoint.multiqueue_support().max_queues,
            )
            .field_mut("endpoint", self.endpoint.as_mut());

        if let Some(coordinator) = coordinator {
            resp.fields_mut(
                "queues",
                coordinator.workers[..coordinator.num_queues as usize]
                    .iter_mut()
                    .enumerate(),
            );
        }
    }
}

impl AsyncRun<Coordinator> for CoordinatorState {
    async fn run(
        &mut self,
        stop: &mut StopTask<'_>,
        coordinator: &mut Coordinator,
    ) -> Result<(), task_control::Cancelled> {
        coordinator.process(stop, self).await
    }
}

impl Coordinator {
    async fn process(
        &mut self,
        stop: &mut StopTask<'_>,
        state: &mut CoordinatorState,
    ) -> Result<(), task_control::Cancelled> {
        loop {
            if self.restart {
                stop.until_stopped(self.stop_workers()).await?;
                // The queue restart operation is not restartable, so do not
                // poll on `stop` here.
                if !std::mem::take(&mut self.endpoint_queues_created)
                    && let Err(err) = self.restart_queues(state).await
                {
                    tracing::error!(
                        error = &err as &dyn std::error::Error,
                        "failed to restart queues"
                    );
                }
                self.establish_input_gate(stop).await?;
                self.restart = false;
            }
            if !self.input_quiesced {
                self.stop_workers().await;
                for worker in &mut self.workers {
                    let (queue, worker_state) = worker.get_mut();
                    if let Err(error) = worker_state.unwrap().resume_endpoint(queue) {
                        tracing::error!(%error, "failed to resume endpoint input");
                        state.adapter.control.request_reset();
                        return Ok(());
                    }
                }
            }
            self.start_workers();
            match stop
                .until_stopped(state.endpoint.wait_for_endpoint_action())
                .await?
            {
                EndpointAction::RestartRequired => self.restart = true,
                EndpointAction::LinkStatusNotify(_) => {
                    tracing::error!("unexpected link status notification")
                }
            }
        }
    }

    async fn stop_workers(&mut self) {
        for worker in &mut self.workers {
            worker.stop().await;
        }
    }

    async fn restart_queues(&mut self, c_state: &mut CoordinatorState) -> Result<(), WorkerError> {
        // Drop all of the current queues.
        for worker in &mut self.workers {
            worker.task_mut().state = None;
        }

        let queue_config = self
            .workers
            .iter()
            .map(|worker| QueueConfig {
                driver: Box::new(worker.state().unwrap().driver.clone()),
                enabled_rx_offloads: self.enabled_rx_offloads,
            })
            .collect::<Vec<_>>();

        let mut queues = Vec::new();
        c_state
            .endpoint
            .get_queues(queue_config, None, &mut queues)
            .await
            .map_err(WorkerError::Endpoint)?;

        assert_eq!(queues.len(), self.workers.len());

        for (worker, queue) in self.workers.iter_mut().zip(queues) {
            let state = &mut worker.state_mut().unwrap().active_state;
            // While input is quiesced, a queue that supports quiesce gets no RX
            // buffers until input resumes.
            let queue = if self.input_quiesced {
                EndpointQueueState::gated(queue)
            } else {
                Err(queue)
            };
            let queue = queue.unwrap_or_else(|mut queue| {
                let n = state
                    .pending_rx_packets
                    .fill_ready(&mut state.data.rx_ready);
                queue.rx_avail(&mut state.pending_rx_packets, &state.data.rx_ready[..n]);
                EndpointQueueState::Active(queue)
            });
            worker.task_mut().state = Some(queue);
        }

        Ok(())
    }

    fn start_workers(&mut self) {
        for worker in &mut self.workers {
            worker.start();
        }
    }
}

impl AsyncRun<Worker> for NetQueue {
    async fn run(
        &mut self,
        stop: &mut StopTask<'_>,
        worker: &mut Worker,
    ) -> Result<(), task_control::Cancelled> {
        match worker.process(stop, self).await {
            Ok(()) => {}
            Err(WorkerError::Cancelled(cancelled)) => return Err(cancelled),
            Err(err) => {
                tracing::error!(err = &err as &dyn std::error::Error, "virtio net error");
            }
        }
        Ok(())
    }
}

#[derive(Inspect)]
struct VirtioState {
    rx_queue: VirtioQueue,
    rx_queue_size: u16,
    tx_queue: VirtioQueue,
    tx_queue_size: u16,
    /// In-order completion discipline for the RX queue. virtio-net requires
    /// the used ring to be published in avail order so the outstanding set is
    /// exactly the contiguous `[used_index, avail_index)` range.
    rx_in_order: InOrderCompletion,
    /// In-order completion discipline for the TX queue.
    tx_in_order: InOrderCompletion,
}

#[derive(Debug, Error)]
enum WorkerError {
    #[error("virtio queue processing error")]
    VirtioQueue(#[source] std::io::Error),
    #[error("endpoint")]
    Endpoint(#[source] anyhow::Error),
    #[error("cancelled")]
    Cancelled(task_control::Cancelled),
}

#[derive(Debug, Error)]
enum TxPacketError {
    #[error("failed to read virtio-net header")]
    ReadHeader(#[source] guestmem::GuestMemoryError),
    #[error("empty or too-small packet")]
    Empty,
    #[error("too many segments")]
    TooManySegments,
    #[error("packet length {0} exceeds the 65535-byte backend bound")]
    TooLarge(u32),
    #[error("egress policy denied packet")]
    EgressDenied(#[source] EgressDenied),
}

impl From<task_control::Cancelled> for WorkerError {
    fn from(value: task_control::Cancelled) -> Self {
        Self::Cancelled(value)
    }
}

#[derive(InspectMut)]
struct Worker {
    #[inspect(skip)]
    driver: VmTaskDriver,
    virtio_state: VirtioState,
    active_state: ActiveState,
    #[inspect(skip)]
    negotiated_features: NetworkFeaturesBank0,
    #[inspect(skip)]
    negotiated_features_bank1: NetworkFeaturesBank1,
    #[inspect(skip)]
    egress_policy: Option<EgressPolicy>,
}

impl Worker {
    async fn process(
        &mut self,
        stop: &mut StopTask<'_>,
        queue: &mut NetQueue,
    ) -> Result<(), WorkerError> {
        // Be careful not to wait on actions with unbounded blocking time (e.g.
        // guest actions, or waiting for network packets to arrive) without
        // wrapping the wait on `stop.until_stopped`.
        if queue.state.is_none() {
            // wait for an active queue
            stop.until_stopped(pending()).await?
        }

        self.main_loop(stop, queue).await?;
        Ok(())
    }

    async fn main_loop(
        &mut self,
        stop: &mut StopTask<'_>,
        queue: &mut NetQueue,
    ) -> Result<(), WorkerError> {
        let check = stop.check_handle()?;
        let epqueue_state = queue.state.as_mut().unwrap();

        loop {
            let did_some_work = self.process_endpoint_rx(epqueue_state)?
                | self.process_virtio_rx(epqueue_state, &check)?
                | self.process_virtio_tx(epqueue_state, &check)?
                | self.process_endpoint_tx(epqueue_state)?;

            if !did_some_work {
                self.active_state.stats.spurious_wakes.increment();
            }

            // This should be the only await point waiting on network traffic or
            // guest actions. Wrap it in `stop.until_stopped` to allow
            // cancellation.
            let pending_rx_packets = &mut self.active_state.pending_rx_packets;
            let tx_segments = &self.active_state.data.tx_segments;
            let tx_in_order = &self.virtio_state.tx_in_order;
            let rx_in_order = &self.virtio_state.rx_in_order;
            let tx_queue = &mut self.virtio_state.tx_queue;
            let rx_queue = &mut self.virtio_state.rx_queue;
            stop.until_stopped(std::future::poll_fn(|cx| {
                if let Poll::Ready(()) = epqueue_state.poll_ready(cx, pending_rx_packets) {
                    return Poll::Ready(());
                }

                if tx_segments.is_empty()
                    && let Poll::Ready(()) = tx_in_order.poll_kick(tx_queue, cx)
                {
                    return Poll::Ready(());
                }

                if let Poll::Ready(()) = rx_in_order.poll_kick(rx_queue, cx) {
                    return Poll::Ready(());
                }

                Poll::Pending
            }))
            .await?;
        }
    }

    fn process_virtio_tx(
        &mut self,
        queue_state: &mut EndpointQueueState,
        check: &task_control::StopCheck<'_>,
    ) -> Result<bool, WorkerError> {
        let mut did_work = false;
        loop {
            check.check()?;
            did_work |= self.transmit_pending_segments(queue_state)?;
            if !self.active_state.data.tx_segments.is_empty() {
                break;
            }
            // Only batch up to 8 packets at a time.
            for _ in 0..8 {
                let Some(work) = self
                    .virtio_state
                    .tx_in_order
                    .try_next(&mut self.virtio_state.tx_queue)
                    .map_err(WorkerError::VirtioQueue)?
                else {
                    break;
                };
                self.queue_tx_packet(work);
                did_work = true;
            }
            if self.active_state.data.tx_segments.is_empty() {
                break;
            }
        }
        Ok(did_work)
    }

    fn queue_tx_packet(&mut self, work: VirtioQueueCallbackWork) {
        let seg_start = self.active_state.data.tx_segments.len();
        match self.try_queue_tx_packet(&work) {
            Ok(idx) => {
                self.active_state.pending_tx_packets[idx as usize] = Some(PendingTxPacket {
                    completion: work.into_completion(),
                });
            }
            Err(err) => {
                self.active_state.stats.tx_dropped.increment();
                self.active_state.data.tx_segments.truncate(seg_start);
                tracelimit::warn_ratelimited!(
                    error = &err as &dyn std::error::Error,
                    "dropping TX packet"
                );
                // Complete (drop) the packet in avail order via the in-order
                // completion discipline.
                self.virtio_state.tx_in_order.complete(
                    &mut self.virtio_state.tx_queue,
                    work.into_completion(),
                    0,
                );
            }
        }
    }

    /// Build TX segments and offload metadata for a packet.
    ///
    /// On success, returns the descriptor index. The segments have been
    /// appended to `tx_segments` with the head metadata filled in.
    /// On failure, the caller must truncate `tx_segments` back to its
    /// prior length.
    fn try_queue_tx_packet(
        &mut self,
        work: &VirtioQueueCallbackWork,
    ) -> Result<u16, TxPacketError> {
        let idx = work.descriptor_index();
        assert!(
            self.active_state.pending_tx_packets[idx as usize].is_none(),
            "TX descriptor {idx} is already tracked"
        );

        let total_readable = work.get_payload_length(false) as usize;
        let packet_len: u32 = total_readable
            .checked_sub(header_size())
            .and_then(|len| u32::try_from(len).ok())
            .ok_or(TxPacketError::Empty)?;
        if packet_len > u16::MAX.into() {
            return Err(TxPacketError::TooLarge(packet_len));
        }

        // Read the virtio-net header + enough of the Ethernet frame to parse
        // the EtherType (and a potential VLAN tag).
        const PACKET_PEEK: usize = 98; // Ethernet + VLAN + max IPv4 + TCP header.
        let mut peek_buf = [0u8; size_of::<VirtioNetHeader>() + PACKET_PEEK];
        let bytes_read = work
            .read(
                self.active_state.pending_rx_packets.mem(),
                &mut peek_buf[..header_size() + PACKET_PEEK],
            )
            .map_err(TxPacketError::ReadHeader)?;

        let header = VirtioNetHeader::read_from_prefix(&peek_buf)
            .map(|(h, _)| h)
            .ok();
        let packet_prefix = if bytes_read > header_size() {
            &peek_buf[header_size()..bytes_read]
        } else {
            &[]
        };
        self.authorize_egress(packet_prefix, packet_len)?;

        let segments = &mut self.active_state.data.tx_segments;
        let seg_start = segments.len();
        let mut header_bytes_remaining = header_size() as u32;
        for p in &work.payload {
            if p.writeable {
                continue;
            } else if header_bytes_remaining >= p.length {
                header_bytes_remaining -= p.length;
            } else if header_bytes_remaining > 0 {
                segments.push(TxSegment {
                    ty: TxSegmentType::Tail,
                    gpa: p.address + header_bytes_remaining as u64,
                    len: p.length - header_bytes_remaining,
                });
                header_bytes_remaining = 0;
            } else {
                segments.push(TxSegment {
                    ty: TxSegmentType::Tail,
                    gpa: p.address,
                    len: p.length,
                });
            }
        }
        let seg_count = segments.len() - seg_start;
        if seg_count == 0 {
            return Err(TxPacketError::Empty);
        }
        let segment_count: u8 =
            u8::try_from(seg_count).map_err(|_| TxPacketError::TooManySegments)?;

        // Map virtio-net header fields to TxMetadata offload flags.
        let tx_metadata = Self::parse_tx_offloads(
            header.as_ref(),
            packet_prefix,
            packet_len,
            self.negotiated_features,
            self.negotiated_features_bank1,
        );

        self.active_state.data.tx_segments[seg_start].ty = TxSegmentType::Head(TxMetadata {
            id: TxId(idx.into()),
            segment_count,
            len: packet_len,
            ..tx_metadata
        });
        Ok(idx)
    }

    /// Parse virtio-net header offload fields into a `TxMetadata` template.
    ///
    /// `packet_prefix` should contain at least the first 18 bytes of the
    /// Ethernet frame (enough to read the EtherType and a potential VLAN tag).
    ///
    /// The returned `TxMetadata` has `id`, `segment_count`, and `len` set to
    /// defaults — the caller must fill those in.
    fn parse_tx_offloads(
        header: Option<&VirtioNetHeader>,
        packet_prefix: &[u8],
        packet_len: u32,
        features: NetworkFeaturesBank0,
        features_bank1: NetworkFeaturesBank1,
    ) -> TxMetadata {
        let Some(header) = header else {
            return TxMetadata::default();
        };

        let flags_byte = VirtioNetHeaderFlags::from(header.flags);
        let gso = VirtioNetHeaderGso::from(header.gso_type);
        let gso_protocol = gso.protocol();

        let mut flags = TxFlags::new();
        let mut l2_len: u8 = 0;
        let mut l3_len: u16 = 0;
        let mut l4_len: u8 = 0;
        let mut max_segment_size: u16 = 0;

        // Parse the Ethernet header to determine IP version and L2 length.
        let (parsed_l2_len, is_ipv4_from_eth, is_ipv6_from_eth) =
            Self::parse_ethertype(packet_prefix);

        // Resolve IP version. TCP GSO types (TCPV4/TCPV6) encode the IP
        // version directly. For everything else (UDP_L4, NONE), fall back
        // to the EtherType parsed from the Ethernet header.
        let (is_ipv4, is_ipv6) = match gso_protocol {
            VirtioNetHeaderGsoProtocol::TCPV4 => (true, false),
            VirtioNetHeaderGsoProtocol::TCPV6 => (false, true),
            _ => (is_ipv4_from_eth, is_ipv6_from_eth),
        };

        // Only honor NEEDS_CSUM if VIRTIO_NET_F_CSUM was negotiated.
        if flags_byte.needs_csum() && features.csum() {
            // The guest requests partial checksum offload.
            // csum_start is the byte offset (from packet start) of the L4
            // header. csum_offset is the byte offset within the L4 header
            // of the checksum field.
            l2_len = parsed_l2_len;

            // Only proceed if we successfully parsed the Ethernet header
            // and the csum_start offset is consistent.
            if l2_len > 0
                && header.csum_start > l2_len as u16
                && (header.csum_start as u32)
                    .checked_add(header.csum_offset as u32 + 2)
                    .is_some_and(|end| end <= packet_len)
            {
                l3_len = header.csum_start - l2_len as u16;

                // Determine TCP vs UDP from csum_offset:
                //   TCP checksum is at offset 16 within the TCP header.
                //   UDP checksum is at offset 6 within the UDP header.
                let is_tcp = header.csum_offset == 16;
                let is_udp = header.csum_offset == 6;

                if is_tcp {
                    flags.set_offload_tcp_checksum(true);
                } else if is_udp {
                    flags.set_offload_udp_checksum(true);
                }

                // Only enable checksum offloads if we know the IP version;
                // backends require consistent is_ipv4/is_ipv6 and header lengths.
                if !is_ipv4 && !is_ipv6 {
                    flags.set_offload_tcp_checksum(false);
                    flags.set_offload_udp_checksum(false);
                }

                flags.set_is_ipv4(is_ipv4);
                flags.set_is_ipv6(is_ipv6);
            }
            // Don't set offload_ip_header_checksum here: virtio guests
            // always compute the IPv4 header checksum themselves (the
            // virtio CSUM feature only covers L4 checksums). The GSO
            // path below sets it because hardware backends (e.g. MANA)
            // need it to know they must compute per-segment checksums.
        }

        // GSO (segmentation offload) — only honor if the corresponding
        // HOST_TSO/HOST_USO feature was negotiated. Per the virtio spec, all
        // GSO features require VIRTIO_NET_F_CSUM and packets must set
        // NEEDS_CSUM; guard against a misbehaving guest that sends GSO
        // packets without CSUM negotiated or without the per-packet flag.
        // Requiring NEEDS_CSUM ensures that the checksum-field validation
        // above has run and produced validated l2_len/l3_len values.
        let gso_enabled = flags_byte.needs_csum()
            && features.csum()
            && match gso_protocol {
                VirtioNetHeaderGsoProtocol::TCPV4 => features.host_tso4(),
                VirtioNetHeaderGsoProtocol::TCPV6 => features.host_tso6(),
                VirtioNetHeaderGsoProtocol::UDP_L4 => features_bank1.host_uso(),
                _ => false,
            };
        if gso_enabled {
            if l2_len == 0 {
                l2_len = parsed_l2_len;
            }

            // Validate gso_size and l2_len before enabling segmentation.
            if l2_len > 0 && header.gso_size > 0 {
                // l3_len was derived from the validated csum_start in the
                // NEEDS_CSUM block above. Do not re-derive it here from
                // unvalidated header fields.

                let is_udp = gso_protocol == VirtioNetHeaderGsoProtocol::UDP_L4;

                // Derive l4_len from hdr_len if available:
                //   hdr_len = l2_len + l3_len + l4_len (total header length)
                let total_hdr = header.hdr_len as u32;
                let l2_l3 = l2_len as u32 + l3_len as u32;
                if total_hdr > l2_l3 && total_hdr <= packet_len {
                    let computed_l4 = total_hdr - l2_l3;
                    if computed_l4 <= u8::MAX as u32 {
                        l4_len = computed_l4 as u8;
                    }
                }

                // For UDP GSO, hdr_len==0 is acceptable (fixed 8-byte header).
                // For TCP GSO, we need a valid l4_len to proceed.
                // Also require a known IP version; backends need consistent
                // is_ipv4/is_ipv6 flags for correct offload processing.
                let valid_lengths = l3_len > 0
                    && (is_ipv4 || is_ipv6)
                    && (l4_len > 0 || (is_udp && header.hdr_len == 0));

                if valid_lengths {
                    if is_udp {
                        flags.set_offload_udp_segmentation(true);
                        // Guest omits the UDP checksum for GSO packets; ask
                        // the backend to fill it in.
                        flags.set_offload_udp_checksum(true);
                        flags.set_offload_tcp_checksum(false);
                        max_segment_size = header.gso_size;
                    } else {
                        flags.set_offload_tcp_segmentation(true);
                        flags.set_offload_tcp_checksum(true);
                        flags.set_offload_udp_checksum(false);
                        max_segment_size = header.gso_size;
                    }

                    flags.set_is_ipv4(is_ipv4);
                    flags.set_is_ipv6(is_ipv6);
                    if is_ipv4 {
                        flags.set_offload_ip_header_checksum(true);
                    }
                }
            }
        }

        TxMetadata {
            flags,
            l2_len,
            l3_len,
            l4_len,
            max_segment_size,
            ..Default::default()
        }
    }

    /// Parse the EtherType from the start of an Ethernet frame.
    ///
    /// Returns `(l2_len, is_ipv4, is_ipv6)`. Handles 802.1Q VLAN tags.
    fn parse_ethertype(packet: &[u8]) -> (u8, bool, bool) {
        const ETHERTYPE_IPV4: u16 = 0x0800;
        const ETHERTYPE_IPV6: u16 = 0x86DD;
        const ETHERTYPE_VLAN: u16 = 0x8100;

        if packet.len() < 14 {
            return (0, false, false);
        }

        let ethertype = u16::from_be_bytes([packet[12], packet[13]]);
        if ethertype == ETHERTYPE_VLAN {
            // VLAN-tagged: real EtherType is 4 bytes further.
            if packet.len() < 18 {
                return (0, false, false);
            }
            let inner = u16::from_be_bytes([packet[16], packet[17]]);
            (18, inner == ETHERTYPE_IPV4, inner == ETHERTYPE_IPV6)
        } else {
            (14, ethertype == ETHERTYPE_IPV4, ethertype == ETHERTYPE_IPV6)
        }
    }

    fn process_virtio_rx(
        &mut self,
        epqueue: &mut EndpointQueueState,
        check: &task_control::StopCheck<'_>,
    ) -> Result<bool, WorkerError> {
        // Fill the receive queue with any available buffers.
        let mut rx_ids = Vec::new();
        let cancelled = loop {
            // Rejected buffers complete inline and can be reposted, so queue
            // capacity does not bound this loop.
            if let Err(cancelled) = check.check() {
                break Some(cancelled);
            }
            let Some(work) = self
                .virtio_state
                .rx_in_order
                .try_next(&mut self.virtio_state.rx_queue)
                .map_err(WorkerError::VirtioQueue)?
            else {
                break None;
            };
            tracing::trace!("rx packet");
            match self.active_state.pending_rx_packets.queue_work(work) {
                Ok(rx_id) => rx_ids.push(rx_id),
                Err(work) => {
                    // Complete (drop) the buffer in avail order via the in-order
                    // completion discipline. Reason traced by callee.
                    self.active_state.stats.rx_dropped.increment();
                    self.virtio_state.rx_in_order.complete(
                        &mut self.virtio_state.rx_queue,
                        work.into_completion(),
                        0,
                    );
                }
            }
        };
        let did_work = !rx_ids.is_empty();
        if did_work {
            epqueue.post_rx(&mut self.active_state.pending_rx_packets, rx_ids.as_slice());
        }
        if let Some(cancelled) = cancelled {
            return Err(cancelled.into());
        }
        Ok(did_work)
    }

    fn process_endpoint_rx(
        &mut self,
        epqueue: &mut EndpointQueueState,
    ) -> Result<bool, WorkerError> {
        let state = &mut self.active_state;
        let n = epqueue
            .rx_poll(&mut state.pending_rx_packets, &mut state.data.rx_ready)
            .map_err(WorkerError::Endpoint)?;
        if n == 0 {
            return Ok(false);
        }

        for ready_id in state.data.rx_ready[..n].iter() {
            let (work, bytes, dropped) = state.pending_rx_packets.take_rx_work(*ready_id);
            if dropped {
                state.stats.rx_dropped.increment();
            } else {
                state.stats.rx_packets.increment();
            }
            self.virtio_state.rx_in_order.complete(
                &mut self.virtio_state.rx_queue,
                work.into_completion(),
                bytes,
            );
        }

        state.stats.rx_packets_per_wake.add_sample(n as u64);
        Ok(true)
    }

    fn process_endpoint_tx(
        &mut self,
        epqueue: &mut EndpointQueueState,
    ) -> Result<bool, WorkerError> {
        // Drain completed transmits.
        let n = epqueue
            .tx_poll(
                &mut self.active_state.pending_rx_packets,
                &mut self.active_state.data.tx_done,
            )
            .map_err(|tx_error| WorkerError::Endpoint(tx_error.into()))?;
        if n == 0 {
            return Ok(false);
        }

        for i in 0..n {
            let id = self.active_state.data.tx_done[i];
            self.complete_tx_packet(id)?;
        }
        self.active_state
            .stats
            .tx_packets_per_wake
            .add_sample(n as u64);

        Ok(true)
    }

    fn transmit_pending_segments(
        &mut self,
        queue_state: &mut EndpointQueueState,
    ) -> Result<bool, WorkerError> {
        if self.active_state.data.tx_segments.is_empty() {
            return Ok(false);
        }
        let (sync, segments_sent) = queue_state
            .tx_avail(
                &mut self.active_state.pending_rx_packets,
                &self.active_state.data.tx_segments,
            )
            .map_err(WorkerError::Endpoint)?;

        if sync {
            // Complete the packets now.
            let mut i = 0;
            loop {
                let segments = &self.active_state.data.tx_segments[..segments_sent][i..];
                let Some(head) = segments.first() else {
                    break;
                };
                let TxSegmentType::Head(metadata) = &head.ty else {
                    unreachable!()
                };
                let id = metadata.id;
                i += metadata.segment_count as usize;
                self.complete_tx_packet(id)?;
            }
        }

        self.active_state.data.tx_segments.drain(..segments_sent);
        Ok(segments_sent != 0)
    }

    fn complete_tx_packet(&mut self, id: TxId) -> Result<(), WorkerError> {
        let state = &mut self.active_state;
        let tx_packet = state.pending_tx_packets[id.0 as usize].take().unwrap();
        self.virtio_state.tx_in_order.complete(
            &mut self.virtio_state.tx_queue,
            tx_packet.completion,
            0,
        );
        self.active_state.stats.tx_packets.increment();
        Ok(())
    }
}
