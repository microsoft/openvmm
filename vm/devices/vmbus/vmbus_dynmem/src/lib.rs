// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Balloon-free Hyper-V dynamic memory 2.0.
//!
//! Startup memory is a count floor, not a protected GPA interval. Removal may
//! reclaim boot memory; its addresses are retained for subsequent re-addition.
//! Save/restore is deliberately unsupported.

#![forbid(unsafe_code)]

mod protocol;
pub mod resolver;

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
use vmbus_channel::simple::SaveRestoreSimpleVmbusDevice;
use vmbus_channel::simple::SimpleVmbusDevice;
use vmcore::ram_control::RamError;
use vmcore::ram_control::RamNode;
use vmcore::ram_control::RamNodeTargetRequest;
use vmcore::ram_control::RamRangeControl;
use vmcore::ram_control::RamState;
use vmcore::ram_control::RamTargetState;
use vmcore::ram_control::ResolvedRamGroupControl;
use vmcore::vm_task::VmTaskDriverSource;

const REMOVE_RETRY_DELAY: Duration = Duration::from_secs(1);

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
        self.topology
            .boot_ranges
            .iter()
            .any(|&boot| contains(boot, range))
            || self.topology.growth_range.is_some_and(|growth| {
                growth.start() <= range.start() && range.end() <= self.fresh_end
            })
    }

    fn validate_target(&self, size: u64) -> anyhow::Result<()> {
        anyhow::ensure!(
            size >= self.topology.startup_size
                && size <= self.topology.maximum_size
                && size.is_multiple_of(LARGE_PAGE),
            "target must be 2 MiB aligned and between startup and maximum total bytes"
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
    outbound: VecDeque<Vec<u8>>,
    transition: bool,
    failed: Option<String>,
    backing_failed: bool,
}

impl State {
    fn new(nodes: Vec<RamNode>, block_size: u64) -> anyhow::Result<Self> {
        anyhow::ensure!(
            block_size == LARGE_PAGE,
            "dynamic memory requires 2 MiB backing blocks"
        );
        anyhow::ensure!(!nodes.is_empty(), "dynamic memory requires a RAM node");
        let mut all_ranges = Vec::new();
        let mut ids = Vec::new();
        for node in &nodes {
            anyhow::ensure!(!ids.contains(&node.node), "duplicate dynamic memory node");
            ids.push(node.node);
            anyhow::ensure!(
                node.startup_size.is_multiple_of(LARGE_PAGE)
                    && node.maximum_size >= node.startup_size
                    && node.maximum_size.is_multiple_of(LARGE_PAGE),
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
                        && range.end() <= (1 << 52)
                        && !all_ranges.iter().any(|&other| overlaps(range, other)),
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
        let node = self.node(id)?;
        anyhow::ensure!(
            size == node.topology.startup_size,
            "reset must restore startup RAM"
        );
        node.plugged = size;
        node.fresh_end = node.topology.growth_range.map_or(0, |range| range.start());
        node.removed.clear();
        node.retained.clear();
        node.hot_add_failed = false;
        node.stalled = false;
        node.retry_at = None;
        tracing::info!(
            node = id,
            plugged_bytes = size,
            target_bytes = node.target,
            "reset dynamic memory node"
        );
        self.operation = None;
        self.outbound.clear();
        self.negotiation = Negotiation::Version;
        self.capabilities = 0;
        self.guest_transaction = None;
        self.failed = None;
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
            .filter_map(|node| node.retry_at)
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
                    let bytes = (node.plugged - node.target).min(BATCH);
                    let target = node.target;
                    tracing::debug!(
                        node = node.topology.node,
                        transaction,
                        requested_bytes = bytes,
                        target_bytes = target,
                        plugged_bytes = node.plugged,
                        "requesting NUMA-local large-page hot-remove"
                    );
                    let mut body = Vec::new();
                    body.extend(node.topology.node.to_le_bytes());
                    body.extend(((bytes >> 12) as u32).to_le_bytes());
                    body.extend((REMOVE_QOS_LARGE | REMOVE_QOS_LOCAL).to_le_bytes());
                    body.extend(0u32.to_le_bytes());
                    state.operation = Some(Operation::Remove {
                        node: index,
                        transaction,
                        requested: bytes,
                        target,
                        returned: Vec::new(),
                        bytes: 0,
                    });
                    state
                        .outbound
                        .push_back(packet(REMOVE_REQUEST, transaction, &body));
                    return Ok(());
                }
                let wanted = (node.target - node.plugged).min(BATCH);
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
                    let len = len / state.alignment * state.alignment;
                    if len == 0 || !node.fresh_end.is_multiple_of(state.alignment) {
                        state.nodes[index].stalled = true;
                        continue;
                    }
                    (MemoryRange::new(node.fresh_end..node.fresh_end + len), true)
                };
                if (range.end() - 1) >> 12 > state.maximum_page {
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
        if let Err(error) = result {
            state.backing_error(&error);
            return Err(error.into());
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
            state.outbound.push_back(packet(
                HOT_ADD_REQUEST,
                transaction,
                &range_bits(range).to_le_bytes(),
            ));
        } else {
            queue_readd(&mut state, transaction, &[range]);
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
                let advance = message.transaction.wrapping_sub(previous);
                advance == 0 || advance >= (1 << 31)
            })
        {
            return Err(ProtocolError::UnexpectedMessage.into());
        }
        if message.kind != STATUS_REPORT {
            tracing::debug!(
                message_type = message.kind,
                transaction = message.transaction,
                message_size = bytes.len(),
                "received dynamic memory message"
            );
        }
        if matches!(
            message.kind,
            STATUS_REPORT | REMOVE_RESPONSE | HOT_ADD_RESPONSE | UNBALLOON_RESPONSE
        ) && self.shared.lock().negotiation != Negotiation::Ready
        {
            return Err(ProtocolError::UnexpectedMessage.into());
        }
        match message.kind {
            VERSION_REQUEST => {
                message.exact(8)?;
                let version = message.u32(0)?;
                let accepted = version == VERSION;
                if message.u32(4)? & !1 != 0 {
                    return Err(ProtocolError::InvalidMessage.into());
                }
                let mut state = self.shared.lock();
                if state.negotiation != Negotiation::Version {
                    return Err(ProtocolError::UnexpectedMessage.into());
                }
                state.negotiation = if accepted {
                    Negotiation::Capabilities
                } else {
                    Negotiation::Version
                };
                tracelimit::info_ratelimited!(
                    version,
                    accepted,
                    transaction = message.transaction,
                    "negotiating dynamic memory protocol"
                );
                state.outbound.push_front(packet(
                    VERSION_RESPONSE,
                    message.transaction,
                    &u64::from(accepted).to_le_bytes(),
                ));
            }
            CAPABILITIES_REPORT => {
                message.exact(24)?;
                let caps = message.u64(0)?;
                let alignment = (1024 * 1024u64) << ((caps >> 2) & 15);
                let mut state = self.shared.lock();
                if state.negotiation != Negotiation::Capabilities {
                    return Err(ProtocolError::UnexpectedMessage.into());
                }
                let required = CAP_HOT_ADD | CAP_HOT_REMOVE;
                let accepted = caps & required == required;
                state.capabilities = caps;
                state.alignment = alignment.max(LARGE_PAGE);
                state.maximum_page = message.u64(16)?;
                state.negotiation = if accepted {
                    Negotiation::Ready
                } else {
                    Negotiation::Rejected
                };
                tracelimit::info_ratelimited!(
                    capabilities = caps,
                    accepted,
                    hot_remove = accepted,
                    hot_add_alignment = state.alignment,
                    maximum_page = state.maximum_page,
                    transaction = message.transaction,
                    "negotiated dynamic memory capabilities"
                );
                // HotRemove is mandatory; pressure reporting is not needed.
                state.outbound.push_front(packet(
                    CAPABILITIES_RESPONSE,
                    message.transaction,
                    &(if accepted {
                        CAPABILITIES_ACCEPTED | USE_HOT_REMOVE | SUPPRESS_PRESSURE_REPORTS
                    } else {
                        0
                    })
                    .to_le_bytes(),
                ));
                if !accepted {
                    state.fail(ProtocolError::Unsupported);
                }
            }
            STATUS_REPORT => {
                // Pressure does not alter the management-authoritative target.
                message.exact(40)?;
            }
            REMOVE_RESPONSE => self.remove_response(&message).await?,
            HOT_ADD_RESPONSE | UNBALLOON_RESPONSE => self.add_response(&message).await?,
            _ => return Err(ProtocolError::UnexpectedMessage.into()),
        }
        self.shared.lock().guest_transaction = Some(message.transaction);
        Ok(())
    }

    async fn remove_response(&mut self, message: &Message<'_>) -> anyhow::Result<()> {
        let result = message.u32(0)?;
        let count = message.u32(4)? as usize;
        let more = message.u64(8)?;
        if more > 1 || count != (message.body.len() - 16) / 8 {
            return Err(ProtocolError::InvalidMessage.into());
        }
        let mut ranges = Vec::with_capacity(count);
        for index in 0..count {
            ranges.push(decode_range(message.u64(16 + index * 8)?)?);
        }
        {
            let mut state = self.shared.lock();
            if !state.outbound.is_empty() {
                return Err(ProtocolError::UnexpectedMessage.into());
            }
            let Some(Operation::Remove {
                node,
                requested,
                returned,
                bytes,
                ..
            }) = state.operation.as_ref()
            else {
                return Err(ProtocolError::UnexpectedMessage.into());
            };
            if result != 0 && (count != 0 || more != 0) {
                return Err(ProtocolError::UnexpectedMessage.into());
            }
            let owner = &state.nodes[*node];
            let mut total = *bytes;
            for (index, &range) in ranges.iter().enumerate() {
                total = total
                    .checked_add(range.len())
                    .ok_or(ProtocolError::InvalidRanges)?;
                if total > *requested
                    || !owner.owns(range)
                    || owner
                        .removed
                        .iter()
                        .chain(returned.iter())
                        .chain(ranges[..index].iter())
                        .any(|&other| overlaps(range, other))
                {
                    return Err(ProtocolError::InvalidRanges.into());
                }
            }
            if more != 0 && count == 0 {
                return Err(ProtocolError::InvalidRanges.into());
            }
            if let Some(Operation::Remove {
                returned, bytes, ..
            }) = &mut state.operation
            {
                *bytes = total;
                returned.extend(ranges);
                tracing::debug!(
                    transaction = message.transaction,
                    result,
                    fragment_ranges = count,
                    total_ranges = returned.len(),
                    total_bytes = total,
                    more = more != 0,
                    "validated dynamic memory removal response fragment"
                );
            }
            if more != 0 {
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
                return Err(ProtocolError::InvalidRanges.into());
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
            state.nodes[node].retry_at = Some(Instant::now().saturating_add(REMOVE_RETRY_DELAY));
        }
        tracing::debug!(
            node = state.nodes[node].topology.node,
            transaction = message.transaction,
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
            // A removal batch has at most BATCH / LARGE_PAGE ranges, which
            // fit in one re-add message even if every range is busy.
            queue_readd(&mut state, transaction, &busy);
        }
        Ok(())
    }

    async fn add_response(&mut self, message: &Message<'_>) -> anyhow::Result<()> {
        let operation = {
            let state = self.shared.lock();
            if !state.outbound.is_empty() {
                return Err(ProtocolError::UnexpectedMessage.into());
            }
            state
                .operation
                .clone()
                .ok_or(ProtocolError::UnexpectedMessage)?
        };
        match (operation, message.kind) {
            (
                Operation::HotAdd {
                    node,
                    range,
                    target,
                    ..
                },
                HOT_ADD_RESPONSE,
            ) => {
                self.hot_add_response(message, node, range, target).await?;
            }
            (Operation::Readd { node, range, .. }, UNBALLOON_RESPONSE) => {
                message.exact(0)?;
                let mut state = self.shared.lock();
                let owner = &mut state.nodes[node];
                let index = owner
                    .removed
                    .iter()
                    .position(|&removed| contains(removed, range))
                    .ok_or(ProtocolError::InvalidRanges)?;
                let old = owner.removed.remove(index);
                if range.end() < old.end() {
                    owner.removed.push(MemoryRange::new(range.end()..old.end()));
                }
                owner.plugged += range.len();
                tracing::debug!(
                    node = owner.topology.node,
                    transaction = message.transaction,
                    address = range.start(),
                    bytes = range.len(),
                    plugged_bytes = owner.plugged,
                    "completed re-addition of removed memory"
                );
            }
            (Operation::Return { node, bytes, .. }, UNBALLOON_RESPONSE) => {
                message.exact(0)?;
                tracing::debug!(
                    node = self.shared.lock().nodes[node].topology.node,
                    transaction = message.transaction,
                    bytes,
                    "returned busy memory to the guest"
                );
            }
            _ => return Err(ProtocolError::UnexpectedMessage.into()),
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
        message.exact(8)?;
        let pages = u64::from(message.u32(0)?);
        let result = message.u32(4)?;
        if result > 1
            || pages > range.len() >> 12
            || (pages << 12) % LARGE_PAGE != 0
            || (result == 0 && pages != 0)
        {
            return Err(ProtocolError::InvalidMessage.into());
        }
        let accepted = pages << 12;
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
            transaction = message.transaction,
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

fn queue_readd(state: &mut State, transaction: u32, ranges: &[MemoryRange]) {
    assert!(!ranges.is_empty() && ranges.len() <= MAX_READD_RANGES);
    tracing::debug!(
        transaction,
        ranges = ranges.len(),
        bytes = ranges.iter().map(|range| range.len()).sum::<u64>(),
        "queuing re-addition of removed memory"
    );
    let mut body = Vec::new();
    body.extend(0u32.to_le_bytes());
    body.extend((ranges.len() as u32).to_le_bytes());
    for &range in ranges {
        body.extend(range_bits(range).to_le_bytes());
    }
    state
        .outbound
        .push_back(packet(UNBALLOON_REQUEST, transaction, &body));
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

#[async_trait]
impl SimpleVmbusDevice for Device {
    type SavedState = vmcore::save_restore::SavedStateNotSupported;
    type Runner = Channel;

    fn offer(&self) -> OfferParams {
        OfferParams {
            interface_name: "dynamic-memory".into(),
            interface_id: guid::guid!("525074dc-8985-46e2-8057-a307dc18a502"),
            instance_id: guid::guid!("00000000-0000-0000-0000-000000000000"),
            ..Default::default()
        }
    }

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
            packet[0] != VERSION_RESPONSE as u8 && packet[0] != CAPABILITIES_RESPONSE as u8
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
                            || packet[0] == VERSION_RESPONSE as u8
                            || packet[0] == CAPABILITIES_RESPONSE as u8
                    })
                    .cloned()
            };
            if let Some(packet) = outbound {
                match stop
                    .until_stopped(runner.pipe.wait_write_ready(packet.len()))
                    .await?
                {
                    Ok(()) => {}
                    Err(error) => {
                        self.shared.lock().fail(error);
                        return Ok(());
                    }
                }
                if let Err(error) = runner.pipe.try_send(&packet) {
                    self.shared.lock().fail(error);
                    return Ok(());
                }
                tracing::debug!(
                    message_type = u16::from_le_bytes([packet[0], packet[1]]),
                    transaction = u32::from_le_bytes([packet[4], packet[5], packet[6], packet[7]]),
                    message_size = packet.len(),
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
                        tracing::debug!("dynamic memory removal retry deadline reached");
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
                        "processing dynamic memory packet ({len} bytes, header {:?}): {error:#}",
                        runner.buffer.get(..8)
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
        tracelimit::info_ratelimited!(
            outstanding_transaction = state.operation.is_some(),
            queued_packets = state.outbound.len(),
            "closed dynamic memory channel; retaining backing and wire progress"
        );
        state.negotiation = Negotiation::Version;
    }

    fn supports_save_restore(
        &mut self,
    ) -> Option<
        &mut dyn SaveRestoreSimpleVmbusDevice<SavedState = Self::SavedState, Runner = Channel>,
    > {
        None
    }
}
