// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Balloon-free Hyper-V dynamic memory 2.0.
//!
//! Startup memory is a count floor, not a protected GPA interval. Removal may
//! reclaim boot memory; its addresses are retained for subsequent re-addition.

#![forbid(unsafe_code)]

mod protocol;
pub mod resolver;
mod save_restore;
mod transport;

#[cfg(test)]
mod tests;

use async_trait::async_trait;
use futures::FutureExt;
use inspect::Inspect;
use memory_range::MemoryRange;
use pal_async::task::Spawn;
use pal_async::task::Task;
use pal_async::timer::Instant;
use pal_async::timer::PolledTimer;
use parking_lot::Mutex;
use protocol::*;
use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Duration;
use task_control::Cancelled;
use task_control::StopTask;
use vmbus_async::async_dgram::AsyncRecvExt;
use vmbus_async::pipe::MessagePipe;
use vmbus_channel::RawAsyncChannel;
use vmbus_channel::bus::OfferParams;
use vmbus_channel::channel::ChannelOpenError;
use vmbus_channel::gpadl_ring::GpadlRingMem;
use vmcore::ram_control::RamError;
use vmcore::ram_control::RamNode;
use vmcore::ram_control::RamNodeTargetRequest;
use vmcore::ram_control::RamRangeControl;
use vmcore::ram_control::RamState;
use vmcore::ram_control::RamTargetState;
use vmcore::ram_control::ResolvedRamGroupControl;
use vmcore::vm_task::VmTaskDriverSource;

const RETRY_DELAY: Duration = Duration::from_secs(1);
const LARGE_PAGE: u64 = 2 * 1024 * 1024;
const HUGE_PAGE: u64 = 1024 * 1024 * 1024;
const BATCH: u64 = 128 * 1024 * 1024;
const _: () = assert!(BATCH / LARGE_PAGE <= MAX_READD_RANGES as u64);

#[derive(Debug, thiserror::Error)]
enum DeviceError {
    #[error("unexpected dynamic memory message or transaction")]
    UnexpectedMessage,
    #[error("guest returned invalid, overlapping, nonlocal, or excessive memory ranges")]
    InvalidRanges,
    #[error("guest does not support the required dynamic memory capabilities")]
    Unsupported,
}

fn decode_range(range: PageRange) -> anyhow::Result<MemoryRange> {
    let range = MemoryRange::try_from(range)?;
    if !range.start().is_multiple_of(LARGE_PAGE) || !range.len().is_multiple_of(LARGE_PAGE) {
        return Err(DeviceError::InvalidRanges.into());
    }
    Ok(range)
}

struct Node {
    topology: RamNode,
    target: u64,
    plugged: u64,
    fresh_end: u64,
    removed: Vec<MemoryRange>,
    retained: Vec<MemoryRange>,
    hot_add_failed: bool,
    stalled: bool,
    retry_at: Option<Instant>,
}

impl Node {
    fn owns(&self, range: MemoryRange) -> bool {
        let mut owned = self.topology.boot_ranges.clone();
        if let Some(growth) = self.topology.growth_range
            && self.fresh_end > growth.start()
        {
            owned.push(MemoryRange::new(growth.start()..self.fresh_end));
        }
        owned.sort_unstable_by_key(MemoryRange::start);
        memory_range::subtract_ranges([range], owned)
            .next()
            .is_none()
    }

    fn validate_target(&self, size: u64) -> anyhow::Result<()> {
        anyhow::ensure!(
            size >= self.topology.startup_size
                && size <= self.topology.maximum_size
                && (size - self.topology.startup_size).is_multiple_of(self.topology.block_size),
            "target must be between startup and maximum total bytes, in {} byte increments",
            self.topology.block_size,
        );
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Inspect)]
enum Negotiation {
    Version,
    Capabilities,
    Ready,
    Rejected,
}

#[derive(Clone)]
enum Operation {
    Remove {
        node: usize,
        transaction: u32,
        requested: u64,
        target: u64,
        returned: Vec<MemoryRange>,
        bytes: u64,
    },
    HotAdd {
        node: usize,
        transaction: u32,
        range: MemoryRange,
        target: u64,
    },
    Readd {
        node: usize,
        transaction: u32,
        range: MemoryRange,
    },
    Return {
        node: usize,
        transaction: u32,
        bytes: u64,
    },
}

impl Operation {
    fn transaction(&self) -> u32 {
        match self {
            Self::Remove { transaction, .. }
            | Self::HotAdd { transaction, .. }
            | Self::Readd { transaction, .. }
            | Self::Return { transaction, .. } => *transaction,
        }
    }
}

struct State {
    nodes: Vec<Node>,
    negotiation: Negotiation,
    capabilities: u64,
    alignment: u64,
    maximum_page: u64,
    transaction: u32,
    guest_transaction: Option<u32>,
    operation: Option<Operation>,
    outbound: VecDeque<OutgoingMessage>,
    transition: bool,
    failed: Option<String>,
    backing_failed: bool,
}

impl State {
    fn new(nodes: Vec<RamNode>, block_size: u64) -> anyhow::Result<Self> {
        anyhow::ensure!(
            block_size.is_power_of_two(),
            "RAM transition granularity must be a power of two"
        );
        anyhow::ensure!(!nodes.is_empty(), "dynamic memory requires a RAM node");
        let mut all_ranges = Vec::new();
        let mut ids = Vec::new();
        for node in &nodes {
            anyhow::ensure!(!ids.contains(&node.node), "duplicate dynamic memory node");
            ids.push(node.node);
            anyhow::ensure!(
                matches!(node.block_size, LARGE_PAGE | HUGE_PAGE)
                    && node.block_size.is_multiple_of(block_size),
                "backing granularity must match the protocol's 2 MiB or 1 GiB removal chunks"
            );
            anyhow::ensure!(
                node.startup_size.is_multiple_of(LARGE_PAGE)
                    && node.maximum_size >= node.startup_size
                    && (node.maximum_size - node.startup_size).is_multiple_of(node.block_size),
                "invalid dynamic memory node limits"
            );
            let mut startup = 0u64;
            for range in &node.boot_ranges {
                startup = startup
                    .checked_add(range.len())
                    .ok_or_else(|| anyhow::anyhow!("RAM size overflow"))?;
            }
            anyhow::ensure!(
                startup == node.startup_size,
                "startup RAM topology/count mismatch"
            );
            anyhow::ensure!(
                node.growth_range.map_or(0, |range| range.len())
                    >= node.maximum_size - node.startup_size,
                "insufficient hot-add address space"
            );
            for &range in node.boot_ranges.iter().chain(node.growth_range.iter()) {
                anyhow::ensure!(
                    !range.is_empty()
                        && range.start().is_multiple_of(LARGE_PAGE)
                        && range.len().is_multiple_of(LARGE_PAGE)
                        && range.end() <= MAX_ADDRESS
                        && !all_ranges.iter().any(|other| range.overlaps(other)),
                    "invalid or overlapping dynamic memory topology"
                );
                all_ranges.push(range);
            }
        }
        Ok(Self {
            nodes: nodes
                .into_iter()
                .map(|topology| Node {
                    target: topology.startup_size,
                    plugged: topology.startup_size,
                    fresh_end: topology.growth_range.map_or(0, |range| range.start()),
                    topology,
                    removed: Vec::new(),
                    retained: Vec::new(),
                    hot_add_failed: false,
                    stalled: false,
                    retry_at: None,
                })
                .collect(),
            negotiation: Negotiation::Version,
            capabilities: 0,
            alignment: LARGE_PAGE,
            maximum_page: 0,
            transaction: 0,
            guest_transaction: None,
            operation: None,
            outbound: VecDeque::new(),
            transition: false,
            failed: None,
            backing_failed: false,
        })
    }

    fn check(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.failed.is_none(),
            "dynamic memory failed: {:?}",
            self.failed
        );
        Ok(())
    }

    fn node(&mut self, id: u32) -> anyhow::Result<&mut Node> {
        self.nodes
            .iter_mut()
            .find(|node| node.topology.node == id)
            .ok_or_else(|| anyhow::anyhow!("unknown dynamic memory node {id}"))
    }

    fn next_transaction(&mut self) -> u32 {
        self.transaction = self.transaction.wrapping_add(1).max(1);
        self.transaction
    }

    fn reset(&mut self, id: u32, size: u64) -> anyhow::Result<()> {
        anyhow::ensure!(!self.backing_failed, "backing failed; recreate the VM");
        anyhow::ensure!(!self.transition, "backing transition is still active");
        let Node {
            topology,
            target,
            plugged,
            fresh_end,
            removed,
            retained,
            hot_add_failed,
            stalled,
            retry_at,
        } = self.node(id)?;
        anyhow::ensure!(
            size == topology.startup_size,
            "reset must restore startup RAM"
        );
        *plugged = size;
        *fresh_end = topology.growth_range.map_or(0, |range| range.start());
        removed.clear();
        retained.clear();
        *hot_add_failed = false;
        *stalled = false;
        *retry_at = None;
        tracing::info!(
            node = id,
            plugged_bytes = size,
            target_bytes = *target,
            "reset dynamic memory node"
        );
        let Self {
            nodes: _,
            negotiation,
            capabilities,
            alignment,
            maximum_page,
            transaction: _,
            guest_transaction,
            operation,
            outbound,
            transition: _,
            failed,
            backing_failed: _,
        } = self;
        *operation = None;
        outbound.clear();
        *negotiation = Negotiation::Version;
        *capabilities = 0;
        *alignment = LARGE_PAGE;
        *maximum_page = 0;
        *guest_transaction = None;
        *failed = None;
        Ok(())
    }

    fn fail(&mut self, error: impl std::fmt::Display) {
        if self.failed.is_none() {
            let transaction = self.operation.as_ref().map(Operation::transaction);
            tracelimit::error_ratelimited!(
                error = %error,
                negotiation = ?self.negotiation,
                ?transaction,
                guest_transaction = ?self.guest_transaction,
                transition = self.transition,
                queued_packets = self.outbound.len(),
                backing_failed = self.backing_failed,
                "dynamic memory device failed"
            );
            self.failed = Some(error.to_string());
        }
    }

    fn backing_error(&mut self, error: &RamError) {
        self.backing_failed |= matches!(error, RamError::Failed(_));
        self.fail(error);
    }

    fn next_retry(&self) -> Option<Instant> {
        if self.negotiation != Negotiation::Ready
            || self.operation.is_some()
            || !self.outbound.is_empty()
        {
            return None;
        }
        self.nodes
            .iter()
            .filter(|node| !node.stalled && node.target != node.plugged)
            .map(|node| node.retry_at.unwrap_or_else(Instant::now))
            .min()
    }
}

/// One VM-wide dynamic memory controller. Management survives channel closure.
pub struct Device {
    memory: Arc<dyn RamRangeControl>,
    shared: Arc<Mutex<State>>,
    wake: mesh::Receiver<()>,
    wake_closed: bool,
    retry_timer: PolledTimer,
    _target_task: Task<()>,
}

impl Device {
    /// Constructs a device and starts its independent management endpoint.
    pub fn new(
        driver: &VmTaskDriverSource,
        memory: ResolvedRamGroupControl,
        mut receiver: mesh::Receiver<RamNodeTargetRequest>,
    ) -> anyhow::Result<Self> {
        let shared = Arc::new(Mutex::new(State::new(memory.nodes, memory.block_size)?));
        tracing::info!(
            nodes = shared.lock().nodes.len(),
            block_size = memory.block_size,
            "created balloon-free dynamic memory device"
        );
        let state = shared.clone();
        let (notify, wake) = mesh::channel();
        let task = driver.simple().spawn("dynamic-memory-target", async move {
            while let Ok(request) = receiver.recv().await {
                let mut state = state.lock();
                let changed = !matches!(&request, RamNodeTargetRequest::Query(_));
                match request {
                    RamNodeTargetRequest::Set(rpc) => rpc.handle_failable_sync(|(id, size)| {
                        state.check()?;
                        let node = state.node(id)?;
                        node.validate_target(size)?;
                        node.target = size;
                        node.stalled = false;
                        node.retry_at = None;
                        tracing::debug!(
                            node = id,
                            target_bytes = size,
                            plugged_bytes = node.plugged,
                            "accepted dynamic memory target"
                        );
                        Ok::<_, anyhow::Error>(())
                    }),
                    RamNodeTargetRequest::Query(rpc) => rpc.handle_failable_sync(|id| {
                        state.check()?;
                        let node = state.node(id)?;
                        Ok::<_, anyhow::Error>(RamTargetState {
                            requested_size: node.target,
                            plugged_size: node.plugged,
                        })
                    }),
                    RamNodeTargetRequest::Reset(rpc) => {
                        rpc.handle_failable_sync(|(id, size)| state.reset(id, size))
                    }
                    RamNodeTargetRequest::ResetIncomplete(rpc) => rpc.handle_failable_sync(|()| {
                        state.fail("RAM backing reset is incomplete; retry VM reset");
                        Ok::<_, anyhow::Error>(())
                    }),
                    RamNodeTargetRequest::Failed(error) => {
                        state.backing_failed = true;
                        state.fail(error);
                    }
                }
                if changed {
                    notify.send(());
                }
            }
        });
        Ok(Self {
            memory: memory.control,
            shared,
            wake,
            wake_closed: false,
            retry_timer: PolledTimer::new(&driver.simple()),
            _target_task: task,
        })
    }

    async fn prepare_next(&mut self) -> anyhow::Result<()> {
        let plan = {
            let mut state = self.shared.lock();
            state.check()?;
            if state.negotiation != Negotiation::Ready
                || state.operation.is_some()
                || !state.outbound.is_empty()
            {
                return Ok(());
            }
            let now = Instant::now();
            loop {
                let Some(index) = state.nodes.iter().position(|node| {
                    !node.stalled
                        && node.target != node.plugged
                        && node.retry_at.is_none_or(|deadline| deadline <= now)
                }) else {
                    return Ok(());
                };
                state.nodes[index].retry_at = None;
                let transaction = state.next_transaction();
                let node = &state.nodes[index];
                if node.target < node.plugged {
                    let bytes =
                        (node.plugged - node.target).min(BATCH.max(node.topology.block_size));
                    let target = node.target;
                    tracing::debug!(
                        node = node.topology.node,
                        transaction,
                        requested_bytes = bytes,
                        target_bytes = target,
                        plugged_bytes = node.plugged,
                        "requesting NUMA-local large-page hot-remove"
                    );
                    let request = RemoveRequest {
                        virtual_node: node.topology.node,
                        page_count: (bytes / PAGE_SIZE) as u32,
                        qos: RemoveQos::new()
                            .with_large(true)
                            .with_local(true)
                            .with_huge(node.topology.block_size == HUGE_PAGE),
                        reserved: 0,
                    }
                    .encode(transaction)?;
                    state.operation = Some(Operation::Remove {
                        node: index,
                        transaction,
                        requested: bytes,
                        target,
                        returned: Vec::new(),
                        bytes: 0,
                    });
                    state.outbound.push_back(request);
                    return Ok(());
                }
                let wanted = (node.target - node.plugged)
                    .min(BATCH.max(node.topology.block_size).max(state.alignment));
                let (range, fresh) = if let Some(&removed) = node.removed.first() {
                    (
                        MemoryRange::new(
                            removed.start()..removed.start() + wanted.min(removed.len()),
                        ),
                        false,
                    )
                } else {
                    if node.hot_add_failed {
                        state.nodes[index].stalled = true;
                        continue;
                    }
                    let Some(growth) = node.topology.growth_range else {
                        state.nodes[index].stalled = true;
                        continue;
                    };
                    let len = wanted.min(growth.end() - node.fresh_end);
                    let alignment = state.alignment.max(node.topology.block_size);
                    let len = len / alignment * alignment;
                    if len == 0 || !node.fresh_end.is_multiple_of(alignment) {
                        state.nodes[index].stalled = true;
                        continue;
                    }
                    (MemoryRange::new(node.fresh_end..node.fresh_end + len), true)
                };
                if (range.end() - 1) / PAGE_SIZE > state.maximum_page {
                    state.nodes[index].stalled = true;
                    continue;
                }
                let target = node.target;
                state.transition = true;
                break (index, transaction, range, fresh, target);
            }
        };
        // Accepted owner work is deliberately outside any cancellation wrapper.
        let (node, transaction, range, fresh, target) = plan;
        tracing::debug!(
            node = self.shared.lock().nodes[node].topology.node,
            transaction,
            address = range.start(),
            bytes = range.len(),
            fresh,
            "preparing dynamic memory backing before addition"
        );
        let result = self.memory.plug(range.start(), range.len()).await;
        let mut state = self.shared.lock();
        state.transition = false;
        match result {
            Ok(()) => {}
            Err(RamError::Busy) => {
                state.check()?;
                if state.nodes[node].target == target {
                    state.nodes[node].retry_at = Some(Instant::now().saturating_add(RETRY_DELAY));
                }
                tracing::debug!(
                    transaction,
                    "backing allocation busy; retaining target for retry"
                );
                return Ok(());
            }
            Err(error) => {
                state.backing_error(&error);
                return Err(error.into());
            }
        }
        state.operation = Some(if fresh {
            Operation::HotAdd {
                node,
                transaction,
                range,
                target,
            }
        } else {
            Operation::Readd {
                node,
                transaction,
                range,
            }
        });
        if fresh {
            state.outbound.push_back(
                HotAddRequest {
                    range: range.try_into()?,
                }
                .encode(transaction)?,
            );
        } else {
            queue_readd(&mut state, transaction, &[range])?;
        }
        Ok(())
    }

    async fn receive(&mut self, bytes: &[u8]) -> anyhow::Result<()> {
        let message = Message::parse(bytes)?;
        // Windows assigns a sender-local counter in DmcSendMessage, replacing
        // even response headers' copied request IDs. Correlate by the single
        // outstanding operation and validate the guest's sequence separately.
        // Nonblocking status sends may fail after consuming a counter value.
        if self
            .shared
            .lock()
            .guest_transaction
            .is_some_and(|previous| {
                let advance = message.header.transaction.wrapping_sub(previous);
                advance == 0 || advance >= (1 << 31)
            })
        {
            return Err(DeviceError::UnexpectedMessage.into());
        }
        if message.header.message_type != MessageType::STATUS_REPORT {
            tracing::debug!(
                message_type = ?message.header.message_type,
                transaction = message.header.transaction,
                message_size = bytes.len(),
                "received dynamic memory message"
            );
        }
        if matches!(
            message.header.message_type,
            MessageType::STATUS_REPORT
                | MessageType::REMOVE_RESPONSE
                | MessageType::HOT_ADD_RESPONSE
                | MessageType::UNBALLOON_RESPONSE
        ) && self.shared.lock().negotiation != Negotiation::Ready
        {
            return Err(DeviceError::UnexpectedMessage.into());
        }
        match message.header.message_type {
            MessageType::VERSION_REQUEST => {
                let request = message.read::<VersionRequest>()?;
                let version = request.version;
                let accepted = version == VERSION_2_0;
                let mut state = self.shared.lock();
                if state.negotiation != Negotiation::Version {
                    return Err(DeviceError::UnexpectedMessage.into());
                }
                state.negotiation = if accepted {
                    Negotiation::Capabilities
                } else {
                    Negotiation::Version
                };
                tracelimit::info_ratelimited!(
                    version,
                    accepted,
                    transaction = message.header.transaction,
                    "negotiating dynamic memory protocol"
                );
                state.outbound.push_front(
                    VersionResponse {
                        flags: VersionResponseFlags::new().with_accepted(accepted),
                    }
                    .encode(message.header.transaction)?,
                );
            }
            MessageType::CAPABILITIES_REPORT => {
                let report = message.read::<CapabilitiesReport>()?;
                let caps = report.capabilities;
                let alignment = caps.hot_add_alignment();
                let mut state = self.shared.lock();
                if state.negotiation != Negotiation::Capabilities {
                    return Err(DeviceError::UnexpectedMessage.into());
                }
                let needs_huge = state.nodes.iter().any(|node| {
                    node.topology.block_size == HUGE_PAGE
                        && node.topology.maximum_size > node.topology.startup_size
                });
                let accepted = caps.hot_add()
                    && caps.hot_remove()
                    && (!needs_huge || caps.huge_page_allocations());
                state.capabilities = caps.into();
                state.alignment = alignment.max(LARGE_PAGE);
                state.maximum_page = report.maximum_page_number;
                state.negotiation = if accepted {
                    Negotiation::Ready
                } else {
                    Negotiation::Rejected
                };
                tracelimit::info_ratelimited!(
                    capabilities = u64::from(caps),
                    accepted,
                    hot_remove = accepted,
                    hot_add_alignment = state.alignment,
                    maximum_page = state.maximum_page,
                    transaction = message.header.transaction,
                    "negotiated dynamic memory capabilities"
                );
                // HotRemove is mandatory; pressure reporting is not needed.
                state.outbound.push_front(
                    CapabilitiesResponse {
                        flags: CapabilitiesResponseFlags::new()
                            .with_accepted(accepted)
                            .with_hot_remove(accepted)
                            .with_suppress_pressure_reports(accepted),
                    }
                    .encode(message.header.transaction)?,
                );
                if !accepted {
                    state.fail(DeviceError::Unsupported);
                }
            }
            MessageType::STATUS_REPORT => {
                // Pressure does not alter the management-authoritative target.
                message.read::<StatusReport>()?;
            }
            MessageType::REMOVE_RESPONSE => self.remove_response(&message).await?,
            MessageType::HOT_ADD_RESPONSE | MessageType::UNBALLOON_RESPONSE => {
                self.add_response(&message).await?
            }
            _ => return Err(DeviceError::UnexpectedMessage.into()),
        }
        self.shared.lock().guest_transaction = Some(message.header.transaction);
        Ok(())
    }

    async fn remove_response(&mut self, message: &Message<'_>) -> anyhow::Result<()> {
        let response = message.read_ranges::<RemoveResponse>()?;
        let more = response.message.flags.more_pages();
        let ranges = response
            .ranges
            .into_iter()
            .map(decode_range)
            .collect::<Result<Vec<_>, _>>()?;
        {
            let mut state = self.shared.lock();
            if !state.outbound.is_empty() {
                return Err(DeviceError::UnexpectedMessage.into());
            }
            let Some(Operation::Remove {
                node,
                requested,
                returned,
                bytes,
                ..
            }) = state.operation.as_ref()
            else {
                return Err(DeviceError::UnexpectedMessage.into());
            };
            let owner = &state.nodes[*node];
            let mut total = *bytes;
            for (index, &range) in ranges.iter().enumerate() {
                total = total
                    .checked_add(range.len())
                    .ok_or(DeviceError::InvalidRanges)?;
                if total > *requested
                    || !owner.owns(range)
                    || !range.start().is_multiple_of(owner.topology.block_size)
                    || !range.len().is_multiple_of(owner.topology.block_size)
                    || owner
                        .removed
                        .iter()
                        .chain(returned.iter())
                        .chain(ranges[..index].iter())
                        .any(|other| range.overlaps(other))
                {
                    return Err(DeviceError::InvalidRanges.into());
                }
            }
            if let Some(Operation::Remove {
                returned, bytes, ..
            }) = &mut state.operation
            {
                *bytes = total;
                let count = ranges.len();
                returned.extend(ranges);
                tracing::debug!(
                    transaction = message.header.transaction,
                    result = ?response.message.result,
                    fragment_ranges = count,
                    total_ranges = returned.len(),
                    total_bytes = total,
                    more,
                    "validated dynamic memory removal response fragment"
                );
            }
            if more {
                return Ok(());
            }
            state.transition = true;
        }
        let operation = self.shared.lock().operation.clone();
        let Some(Operation::Remove {
            node,
            returned,
            bytes,
            requested,
            target,
            ..
        }) = operation
        else {
            unreachable!("validated removal operation disappeared")
        };
        let mut busy = Vec::new();
        // Validate the entire multipart response before reclaiming anything.
        for range in &returned {
            let result = self.memory.state(range.start(), range.len()).await;
            if !matches!(result, Ok(RamState::Plugged)) {
                self.shared.lock().transition = false;
                if let Err(error) = result {
                    self.shared.lock().backing_error(&error);
                    return Err(error.into());
                }
                return Err(DeviceError::InvalidRanges.into());
            }
        }
        for range in returned {
            match self.memory.unplug(range.start(), range.len()).await {
                Ok(()) => {
                    let mut state = self.shared.lock();
                    state.nodes[node].plugged -= range.len();
                    state.nodes[node].removed.push(range);
                }
                Err(RamError::Busy) => busy.push(range),
                Err(error) => {
                    let mut state = self.shared.lock();
                    state.transition = false;
                    state.backing_error(&error);
                    return Err(error.into());
                }
            }
        }
        let mut state = self.shared.lock();
        state.transition = false;
        state.operation = None;
        if (bytes < requested || !busy.is_empty()) && state.nodes[node].target == target {
            state.nodes[node].retry_at = Some(Instant::now().saturating_add(RETRY_DELAY));
        }
        tracing::debug!(
            node = state.nodes[node].topology.node,
            transaction = message.header.transaction,
            requested_bytes = requested,
            returned_bytes = bytes,
            busy_bytes = busy.iter().map(|range| range.len()).sum::<u64>(),
            plugged_bytes = state.nodes[node].plugged,
            retry_pending = state.nodes[node].retry_at.is_some(),
            "completed dynamic memory removal"
        );
        // Busy pages are still backed. Return ownership to the guest with the
        // hot-remove mode's re-add operation, never legacy ballooning.
        if !busy.is_empty() {
            let transaction = state.next_transaction();
            state.operation = Some(Operation::Return {
                node,
                transaction,
                bytes: busy.iter().map(|range| range.len()).sum(),
            });
            // Larger backing blocks enlarge the batch, not its range count.
            // Even an entirely busy batch fits in one re-add message.
            queue_readd(&mut state, transaction, &busy)?;
        }
        Ok(())
    }

    async fn add_response(&mut self, message: &Message<'_>) -> anyhow::Result<()> {
        let operation = {
            let state = self.shared.lock();
            if !state.outbound.is_empty() {
                return Err(DeviceError::UnexpectedMessage.into());
            }
            state
                .operation
                .clone()
                .ok_or(DeviceError::UnexpectedMessage)?
        };
        match (operation, message.header.message_type) {
            (
                Operation::HotAdd {
                    node,
                    range,
                    target,
                    ..
                },
                MessageType::HOT_ADD_RESPONSE,
            ) => {
                self.hot_add_response(message, node, range, target).await?;
            }
            (Operation::Readd { node, range, .. }, MessageType::UNBALLOON_RESPONSE) => {
                message.read::<ReaddResponse>()?;
                let mut state = self.shared.lock();
                let owner = &mut state.nodes[node];
                let index = owner
                    .removed
                    .iter()
                    .position(|removed| removed.contains(&range))
                    .ok_or(DeviceError::InvalidRanges)?;
                let old = owner.removed.remove(index);
                if range.end() < old.end() {
                    owner.removed.push(MemoryRange::new(range.end()..old.end()));
                }
                owner.plugged += range.len();
                tracing::debug!(
                    node = owner.topology.node,
                    transaction = message.header.transaction,
                    address = range.start(),
                    bytes = range.len(),
                    plugged_bytes = owner.plugged,
                    "completed re-addition of removed memory"
                );
            }
            (Operation::Return { node, bytes, .. }, MessageType::UNBALLOON_RESPONSE) => {
                message.read::<ReaddResponse>()?;
                tracing::debug!(
                    node = self.shared.lock().nodes[node].topology.node,
                    transaction = message.header.transaction,
                    bytes,
                    "returned busy memory to the guest"
                );
            }
            _ => return Err(DeviceError::UnexpectedMessage.into()),
        }
        self.shared.lock().operation = None;
        Ok(())
    }

    async fn hot_add_response(
        &mut self,
        message: &Message<'_>,
        node: usize,
        range: MemoryRange,
        target: u64,
    ) -> anyhow::Result<()> {
        let response = message.read::<HotAddResponse>()?;
        let accepted = u64::from(response.page_count) * PAGE_SIZE;
        let block_size = self.shared.lock().nodes[node].topology.block_size;
        if accepted > range.len() || !accepted.is_multiple_of(block_size) {
            return Err(DeviceError::InvalidRanges.into());
        }
        let mut pinned_tail = None;
        if accepted < range.len() {
            self.shared.lock().transition = true;
            let result = self
                .memory
                .unplug(range.start() + accepted, range.len() - accepted)
                .await;
            let mut state = self.shared.lock();
            state.transition = false;
            // On Busy the unaccepted backing remains retained, never reclaimed
            // under a pin. No further fresh additions are attempted.
            match result {
                Ok(()) => {}
                Err(RamError::Busy) => {
                    pinned_tail = Some(MemoryRange::new(range.start() + accepted..range.end()));
                }
                Err(error) => {
                    state.backing_error(&error);
                    return Err(error.into());
                }
            }
        }
        let mut state = self.shared.lock();
        let owner = &mut state.nodes[node];
        owner.plugged += accepted;
        owner.fresh_end += accepted;
        owner.hot_add_failed = accepted < range.len();
        owner.stalled = accepted < range.len() && owner.target == target;
        tracing::debug!(
            node = owner.topology.node,
            transaction = message.header.transaction,
            address = range.start(),
            requested_bytes = range.len(),
            accepted_bytes = accepted,
            plugged_bytes = owner.plugged,
            "completed fresh memory hot-add"
        );
        if let Some(tail) = pinned_tail {
            owner.retained.push(tail);
            state.fail("guest rejected hot-add memory whose backing is still pinned; reset or recreate the VM");
        }
        Ok(())
    }
}

fn queue_readd(state: &mut State, transaction: u32, ranges: &[MemoryRange]) -> anyhow::Result<()> {
    assert!(!ranges.is_empty() && ranges.len() <= MAX_READD_RANGES);
    tracing::debug!(
        transaction,
        ranges = ranges.len(),
        bytes = ranges.iter().map(|range| range.len()).sum::<u64>(),
        "queuing re-addition of removed memory"
    );
    let ranges = ranges
        .iter()
        .copied()
        .map(PageRange::try_from)
        .collect::<Result<Vec<_>, _>>()?;
    state.outbound.push_back(
        ReaddRequest {
            flags: ReaddFlags::new(),
            range_count: 0,
        }
        .encode(transaction, &ranges)?,
    );
    Ok(())
}

async fn wait_for_retry(timer: &mut PolledTimer, deadline: Option<Instant>) {
    match deadline {
        Some(deadline) => {
            timer.sleep_until(deadline).await;
        }
        None => std::future::pending().await,
    }
}

/// Transport state only; the memory ledger belongs to the device.
pub struct Channel {
    pipe: MessagePipe<GpadlRingMem>,
    buffer: Vec<u8>,
}

impl Device {
    fn inspect(&mut self, req: inspect::Request<'_>, _runner: Option<&mut Channel>) {
        let state = self.shared.lock();
        req.respond()
            .field("negotiation", &state.negotiation)
            .field("capabilities", state.capabilities)
            .field("guest_transaction", state.guest_transaction)
            .field("hot_add_alignment", state.alignment)
            .field("transition", state.transition)
            .field("outstanding_transaction", state.operation.is_some())
            .field("queued_packets", state.outbound.len())
            .field("failed", &state.failed)
            .field("backing_failed", state.backing_failed)
            .child("nodes", |req| {
                let mut response = req.respond();
                for node in &state.nodes {
                    response.child(&node.topology.node.to_string(), |req| {
                        req.respond()
                            .field("target", node.target)
                            .field("plugged", node.plugged)
                            .field("startup", node.topology.startup_size)
                            .field("maximum", node.topology.maximum_size)
                            .field("block_size", node.topology.block_size)
                            .field("fresh_end", node.fresh_end)
                            .field("removed_ranges", node.removed.len())
                            .field("retained_ranges", node.retained.len())
                            .field("hot_add_failed", node.hot_add_failed)
                            .field("retry_pending", node.retry_at.is_some())
                            .field("stalled", node.stalled);
                    });
                }
            });
    }

    fn open(
        &mut self,
        channel: RawAsyncChannel<GpadlRingMem>,
        _guest_memory: guestmem::GuestMemory,
    ) -> Result<Channel, ChannelOpenError> {
        let mut state = self.shared.lock();
        state.negotiation = Negotiation::Version;
        state.guest_transaction = None;
        tracelimit::info_ratelimited!(
            outstanding_transaction = state.operation.is_some(),
            queued_packets = state.outbound.len(),
            "opened dynamic memory channel"
        );
        state.outbound.retain(|packet| {
            !matches!(
                packet.header().message_type,
                MessageType::VERSION_RESPONSE | MessageType::CAPABILITIES_RESPONSE
            )
        });
        Ok(Channel {
            pipe: MessagePipe::new_raw(channel)?,
            buffer: vec![0; MAX_MESSAGE],
        })
    }

    async fn run(
        &mut self,
        stop: &mut StopTask<'_>,
        runner: &mut Channel,
    ) -> Result<(), Cancelled> {
        loop {
            stop.check()?;
            // Outbound messages and outstanding operations remain recorded if
            // task control interrupts a ring-space wait.
            let outbound = {
                let state = self.shared.lock();
                state
                    .outbound
                    .front()
                    .filter(|packet| {
                        state.negotiation == Negotiation::Ready
                            || matches!(
                                packet.header().message_type,
                                MessageType::VERSION_RESPONSE | MessageType::CAPABILITIES_RESPONSE
                            )
                    })
                    .cloned()
            };
            if let Some(packet) = outbound {
                match stop
                    .until_stopped(runner.pipe.wait_write_ready(packet.as_bytes().len()))
                    .await?
                {
                    Ok(()) => {}
                    Err(error) => {
                        self.shared.lock().fail(error);
                        return Ok(());
                    }
                }
                if let Err(error) = runner.pipe.try_send(packet.as_bytes()) {
                    self.shared.lock().fail(error);
                    return Ok(());
                }
                tracing::debug!(
                    message_type = ?packet.header().message_type,
                    transaction = packet.header().transaction,
                    message_size = packet.as_bytes().len(),
                    "sent dynamic memory message"
                );
                self.shared.lock().outbound.pop_front();
                continue;
            }
            if self.shared.lock().failed.is_some() {
                return Ok(());
            }
            if let Err(error) = self.prepare_next().await {
                self.shared.lock().fail(error);
                return Ok(());
            }
            let has_outbound = {
                let state = self.shared.lock();
                state.negotiation == Negotiation::Ready && !state.outbound.is_empty()
            };
            if has_outbound {
                continue;
            }
            let retry_at = self.shared.lock().next_retry();
            let (event, wake_closed) = stop.until_stopped(async {
                futures::select! {
                    result = runner.pipe.recv(&mut runner.buffer).fuse() => (Some(result), false),
                    closed = async {
                        if self.wake_closed {
                            std::future::pending::<()>().await;
                        }
                        self.wake.recv().await.is_err()
                    }.fuse() => (None, closed),
                    _ = wait_for_retry(&mut self.retry_timer, retry_at).fuse() => {
                        tracing::debug!("dynamic memory retry deadline reached");
                        (None, false)
                    },
                }
            }).await?;
            self.wake_closed |= wake_closed;
            if let Some(result) = event {
                let len = match result {
                    Ok(len) => len,
                    Err(error) => {
                        self.shared.lock().fail(error);
                        return Ok(());
                    }
                };
                if let Err(error) = self.receive(&runner.buffer[..len]).await {
                    self.shared.lock().fail(format_args!(
                        "processing dynamic memory packet ({len} bytes): {error:#}"
                    ));
                    return Ok(());
                }
            }
        }
    }

    async fn close(&mut self) {
        // A channel reconnect is not a VM reset. Keep all backing ownership,
        // multipart responses, and pending additions.
        let mut state = self.shared.lock();
        if state.operation.is_some() && state.outbound.is_empty() {
            state.fail(
                "dynamic memory channel closed with an unacknowledged operation; reset the VM",
            );
        }
        tracelimit::info_ratelimited!(
            outstanding_transaction = state.operation.is_some(),
            queued_packets = state.outbound.len(),
            "closed dynamic memory channel; retaining backing and wire progress"
        );
        state.negotiation = Negotiation::Version;
    }
}
