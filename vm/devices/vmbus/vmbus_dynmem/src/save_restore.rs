// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use anyhow::Context;
use mesh::payload::Protobuf;
use vmcore::save_restore::{SaveError, SavedStateRoot};

#[derive(Clone, Protobuf, SavedStateRoot)]
#[mesh(package = "vmbus_dynmem")]
pub(super) struct SavedState {
    #[mesh(1)]
    pub open: bool,
    #[mesh(2)]
    pub nodes: Vec<SavedNode>,
    #[mesh(3)]
    phase: SavedNegotiation,
    #[mesh(4)]
    capabilities: u64,
    #[mesh(5)]
    alignment: u64,
    #[mesh(6)]
    maximum_page: u64,
    #[mesh(7)]
    transaction: u32,
    #[mesh(8)]
    guest_transaction: Option<u32>,
    #[mesh(9)]
    operation: Option<SavedOperation>,
    #[mesh(10)]
    outbound: Vec<Vec<u8>>,
    #[mesh(11)]
    failed: Option<String>,
    #[mesh(12)]
    backing_failed: bool,
}

#[derive(Clone, Copy, Protobuf)]
#[mesh(package = "vmbus_dynmem")]
enum SavedNegotiation {
    #[mesh(1)]
    Version,
    #[mesh(2)]
    Capabilities,
    #[mesh(3)]
    Ready,
    #[mesh(4)]
    Rejected,
}

#[derive(Clone, Protobuf, PartialEq, Eq)]
#[mesh(package = "vmbus_dynmem")]
struct SavedRange {
    #[mesh(1)]
    start: u64,
    #[mesh(2)]
    end: u64,
}

impl From<MemoryRange> for SavedRange {
    fn from(range: MemoryRange) -> Self {
        Self {
            start: range.start(),
            end: range.end(),
        }
    }
}

impl SavedRange {
    fn restore(self) -> anyhow::Result<MemoryRange> {
        let Self { start, end } = self;
        anyhow::ensure!(
            start < end
                && end <= MAX_ADDRESS
                && start.is_multiple_of(LARGE_PAGE)
                && end.is_multiple_of(LARGE_PAGE),
            "invalid saved RAM range"
        );
        Ok(MemoryRange::new(start..end))
    }
}

#[derive(Clone, Protobuf, PartialEq, Eq)]
#[mesh(package = "vmbus_dynmem")]
struct SavedTopology {
    #[mesh(1)]
    node: u32,
    #[mesh(2)]
    startup_size: u64,
    #[mesh(3)]
    maximum_size: u64,
    #[mesh(4)]
    block_size: u64,
    #[mesh(5)]
    boot: Vec<SavedRange>,
    #[mesh(6)]
    growth: Option<SavedRange>,
}

impl From<&RamNode> for SavedTopology {
    fn from(node: &RamNode) -> Self {
        let RamNode {
            node,
            startup_size,
            maximum_size,
            block_size,
            boot_ranges,
            growth_range,
        } = node;
        Self {
            node: *node,
            startup_size: *startup_size,
            maximum_size: *maximum_size,
            block_size: *block_size,
            boot: boot_ranges.iter().copied().map(Into::into).collect(),
            growth: growth_range.map(Into::into),
        }
    }
}

#[derive(Clone, Protobuf)]
#[mesh(package = "vmbus_dynmem")]
pub(super) struct SavedNode {
    #[mesh(1)]
    topology: SavedTopology,
    #[mesh(2)]
    target: u64,
    #[mesh(3)]
    plugged: u64,
    #[mesh(4)]
    fresh_end: u64,
    #[mesh(5)]
    removed: Vec<SavedRange>,
    #[mesh(6)]
    retained: Vec<SavedRange>,
    #[mesh(7)]
    hot_add_failed: bool,
    #[mesh(8)]
    stalled: bool,
    #[mesh(9)]
    retry_pending: bool,
}

impl From<&Node> for SavedNode {
    fn from(node: &Node) -> Self {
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
        } = node;
        Self {
            topology: topology.into(),
            target: *target,
            plugged: *plugged,
            fresh_end: *fresh_end,
            removed: removed.iter().copied().map(Into::into).collect(),
            retained: retained.iter().copied().map(Into::into).collect(),
            hot_add_failed: *hot_add_failed,
            stalled: *stalled,
            retry_pending: retry_at.is_some(),
        }
    }
}

#[derive(Clone, Protobuf)]
#[mesh(package = "vmbus_dynmem")]
enum SavedOperation {
    #[mesh(1)]
    Remove {
        #[mesh(1)]
        node: u32,
        #[mesh(2)]
        transaction: u32,
        #[mesh(3)]
        requested: u64,
        #[mesh(4)]
        target: u64,
        #[mesh(5)]
        returned: Vec<SavedRange>,
        #[mesh(6)]
        bytes: u64,
    },
    #[mesh(2)]
    HotAdd {
        #[mesh(1)]
        node: u32,
        #[mesh(2)]
        transaction: u32,
        #[mesh(3)]
        range: SavedRange,
        #[mesh(4)]
        target: u64,
    },
    #[mesh(3)]
    Readd {
        #[mesh(1)]
        node: u32,
        #[mesh(2)]
        transaction: u32,
        #[mesh(3)]
        range: SavedRange,
    },
    #[mesh(4)]
    Return {
        #[mesh(1)]
        node: u32,
        #[mesh(2)]
        transaction: u32,
        #[mesh(3)]
        bytes: u64,
    },
}

impl SavedOperation {
    fn save(operation: &Operation, nodes: &[Node]) -> Self {
        match operation {
            Operation::Remove {
                node,
                transaction,
                requested,
                target,
                returned,
                bytes,
            } => Self::Remove {
                node: nodes[*node].topology.node,
                transaction: *transaction,
                requested: *requested,
                target: *target,
                returned: returned.iter().copied().map(Into::into).collect(),
                bytes: *bytes,
            },
            Operation::HotAdd {
                node,
                transaction,
                range,
                target,
            } => Self::HotAdd {
                node: nodes[*node].topology.node,
                transaction: *transaction,
                range: (*range).into(),
                target: *target,
            },
            Operation::Readd {
                node,
                transaction,
                range,
            } => Self::Readd {
                node: nodes[*node].topology.node,
                transaction: *transaction,
                range: (*range).into(),
            },
            Operation::Return {
                node,
                transaction,
                bytes,
            } => Self::Return {
                node: nodes[*node].topology.node,
                transaction: *transaction,
                bytes: *bytes,
            },
        }
    }

    fn restore(self, nodes: &[Node]) -> anyhow::Result<Operation> {
        let node_id = match &self {
            Self::Remove { node, .. }
            | Self::HotAdd { node, .. }
            | Self::Readd { node, .. }
            | Self::Return { node, .. } => *node,
        };
        let index = nodes
            .iter()
            .position(|node| node.topology.node == node_id)
            .context("saved operation refers to an unknown RAM node")?;
        let node = &nodes[index];
        let block = node.topology.block_size;
        let operation = match self {
            Self::Remove {
                node: _,
                transaction,
                requested,
                target,
                returned,
                bytes,
            } => {
                node.validate_target(target)?;
                anyhow::ensure!(
                    requested != 0
                        && requested.is_multiple_of(block)
                        && requested <= BATCH.max(block)
                        && requested <= node.plugged.saturating_sub(target),
                    "invalid saved removal size"
                );
                let returned = restore_ranges(returned)?;
                validate_owned(node, &returned)?;
                anyhow::ensure!(
                    returned
                        .iter()
                        .all(|range| !node.removed.iter().any(|old| old.overlaps(range))),
                    "saved removal overlaps reclaimed RAM"
                );
                anyhow::ensure!(
                    bytes == returned.iter().map(MemoryRange::len).sum::<u64>()
                        && bytes <= requested,
                    "invalid saved multipart removal count"
                );
                Operation::Remove {
                    node: index,
                    transaction,
                    requested,
                    target,
                    returned,
                    bytes,
                }
            }
            Self::HotAdd {
                node: _,
                transaction,
                range,
                target,
            } => {
                node.validate_target(target)?;
                let range = range.restore()?;
                PageRange::try_from(range)?;
                anyhow::ensure!(
                    range.start() == node.fresh_end
                        && node
                            .topology
                            .growth_range
                            .is_some_and(|growth| growth.contains(&range))
                        && range.start().is_multiple_of(block)
                        && range.len().is_multiple_of(block)
                        && range.len() <= target.saturating_sub(node.plugged),
                    "invalid saved hot-add range"
                );
                Operation::HotAdd {
                    node: index,
                    transaction,
                    range,
                    target,
                }
            }
            Self::Readd {
                node: _,
                transaction,
                range,
            } => {
                let range = range.restore()?;
                PageRange::try_from(range)?;
                validate_owned(node, &[range])?;
                anyhow::ensure!(
                    node.removed
                        .iter()
                        .any(|old| old.start() == range.start() && old.contains(&range))
                        && range.len() <= node.topology.maximum_size - node.plugged,
                    "saved re-add is not reclaimed RAM"
                );
                Operation::Readd {
                    node: index,
                    transaction,
                    range,
                }
            }
            Self::Return {
                node: _,
                transaction,
                bytes,
            } => {
                anyhow::ensure!(
                    bytes != 0 && bytes.is_multiple_of(block) && bytes <= BATCH.max(block),
                    "invalid saved busy return size"
                );
                Operation::Return {
                    node: index,
                    transaction,
                    bytes,
                }
            }
        };
        Ok(operation)
    }
}

fn restore_ranges(ranges: Vec<SavedRange>) -> anyhow::Result<Vec<MemoryRange>> {
    ranges.into_iter().map(SavedRange::restore).collect()
}

fn validate_owned(node: &Node, ranges: &[MemoryRange]) -> anyhow::Result<()> {
    let mut sorted = ranges.to_vec();
    sorted.sort_unstable_by_key(MemoryRange::start);
    anyhow::ensure!(
        sorted.windows(2).all(|pair| !pair[0].overlaps(&pair[1])),
        "overlapping saved RAM ranges"
    );
    anyhow::ensure!(
        ranges.iter().all(|range| node.owns(*range)
            && range.start().is_multiple_of(node.topology.block_size)
            && range.len().is_multiple_of(node.topology.block_size)),
        "saved RAM range is outside its node or backing granularity"
    );
    Ok(())
}

impl Device {
    pub(super) async fn validate_backing(&self, state: &State) -> anyhow::Result<()> {
        for (index, node) in state.nodes.iter().enumerate() {
            let mut plugged = node.topology.boot_ranges.clone();
            if let Some(growth) = node.topology.growth_range
                && node.fresh_end > growth.start()
            {
                plugged.push(MemoryRange::new(growth.start()..node.fresh_end));
            }
            plugged.sort_unstable_by_key(MemoryRange::start);
            let mut removed = node.removed.clone();
            removed.sort_unstable_by_key(MemoryRange::start);
            let mut plugged: Vec<_> = memory_range::subtract_ranges(plugged, removed).collect();
            plugged.extend(node.retained.iter().copied());
            match state.operation {
                Some(
                    Operation::HotAdd { node, range, .. } | Operation::Readd { node, range, .. },
                ) if node == index => plugged.push(range),
                _ => {}
            }
            plugged.sort_unstable_by_key(MemoryRange::start);
            let plugged: Vec<_> = memory_range::flatten_ranges(plugged).collect();
            let mut all = node.topology.boot_ranges.clone();
            all.extend(node.topology.growth_range);
            all.sort_unstable_by_key(MemoryRange::start);
            let unplugged: Vec<_> =
                memory_range::subtract_ranges(all, plugged.iter().copied()).collect();
            for (ranges, expected) in [
                (plugged, RamState::Plugged),
                (unplugged, RamState::Unplugged),
            ] {
                for range in ranges {
                    anyhow::ensure!(
                        self.memory.state(range.start(), range.len()).await? == expected,
                        "restored RAM backing disagrees with node {} at {range}",
                        node.topology.node
                    );
                }
            }
        }
        Ok(())
    }

    pub(super) fn save_state(&self, open: bool) -> Result<SavedState, SaveError> {
        let Self {
            memory: _,
            shared,
            wake: _,
            wake_closed: _,
            retry_timer: _,
            _target_task: _,
        } = self;
        let state = shared.lock();
        let State {
            nodes,
            negotiation,
            capabilities,
            alignment,
            maximum_page,
            transaction,
            guest_transaction,
            operation,
            outbound,
            transition,
            failed,
            backing_failed,
        } = &*state;
        if *transition {
            return Err(SaveError::Other(anyhow::anyhow!(
                "RAM backing transition is still active"
            )));
        }
        Ok(SavedState {
            open,
            nodes: nodes.iter().map(Into::into).collect(),
            phase: match negotiation {
                Negotiation::Version => SavedNegotiation::Version,
                Negotiation::Capabilities => SavedNegotiation::Capabilities,
                Negotiation::Ready => SavedNegotiation::Ready,
                Negotiation::Rejected => SavedNegotiation::Rejected,
            },
            capabilities: *capabilities,
            alignment: *alignment,
            maximum_page: *maximum_page,
            transaction: *transaction,
            guest_transaction: *guest_transaction,
            operation: operation
                .as_ref()
                .map(|operation| SavedOperation::save(operation, nodes)),
            outbound: outbound
                .iter()
                .map(|packet| packet.as_bytes().to_vec())
                .collect(),
            failed: failed.clone(),
            backing_failed: *backing_failed,
        })
    }

    pub(super) fn restore_state(&self, saved: SavedState) -> anyhow::Result<(bool, State)> {
        let SavedState {
            open,
            nodes,
            phase,
            capabilities,
            alignment,
            maximum_page,
            transaction,
            guest_transaction,
            operation,
            outbound,
            failed,
            backing_failed,
        } = saved;
        let topology = self
            .shared
            .lock()
            .nodes
            .iter()
            .map(|node| node.topology.clone())
            .collect();
        let mut state = State::new(topology, LARGE_PAGE)?;
        anyhow::ensure!(
            nodes.len() == state.nodes.len(),
            "saved RAM node count differs"
        );
        for (saved, node) in nodes.into_iter().zip(&mut state.nodes) {
            let SavedNode {
                topology,
                target,
                plugged,
                fresh_end,
                removed,
                retained,
                hot_add_failed,
                stalled,
                retry_pending,
            } = saved;
            anyhow::ensure!(
                topology == SavedTopology::from(&node.topology),
                "saved RAM topology differs"
            );
            node.validate_target(target)?;
            node.validate_target(plugged)?;
            let growth_start = node.topology.growth_range.map_or(0, |range| range.start());
            anyhow::ensure!(
                fresh_end >= growth_start
                    && fresh_end <= node.topology.growth_range.map_or(0, |range| range.end())
                    && fresh_end.is_multiple_of(node.topology.block_size),
                "invalid saved fresh RAM extent"
            );
            node.target = target;
            node.plugged = plugged;
            node.fresh_end = fresh_end;
            node.removed = restore_ranges(removed)?;
            validate_owned(node, &node.removed)?;
            node.retained = restore_ranges(retained)?;
            anyhow::ensure!(
                node.retained.is_empty()
                    || (node.retained.len() == 1 && hot_add_failed && failed.is_some()),
                "saved retained RAM is not associated with a failed hot-add"
            );
            anyhow::ensure!(
                node.retained.iter().all(|range| node
                    .topology
                    .growth_range
                    .is_some_and(|growth| growth.contains(range))
                    && range.start() == fresh_end
                    && range.start().is_multiple_of(node.topology.block_size)
                    && range.len().is_multiple_of(node.topology.block_size)),
                "invalid saved retained RAM"
            );
            let removed: u64 = node.removed.iter().map(MemoryRange::len).sum();
            anyhow::ensure!(
                node.topology.startup_size + (fresh_end - growth_start)
                    == plugged
                        .checked_add(removed)
                        .context("saved RAM count overflow")?,
                "saved RAM count disagrees with its ranges"
            );
            node.hot_add_failed = hot_add_failed;
            node.stalled = stalled;
            // Host-local backoff restarts without serializing an absolute clock.
            node.retry_at = retry_pending.then(|| Instant::now().saturating_add(RETRY_DELAY));
        }
        state.negotiation = match phase {
            SavedNegotiation::Version => Negotiation::Version,
            SavedNegotiation::Capabilities => Negotiation::Capabilities,
            SavedNegotiation::Ready => Negotiation::Ready,
            SavedNegotiation::Rejected => Negotiation::Rejected,
        };
        let caps = Capabilities::from(capabilities);
        anyhow::ensure!(
            alignment.is_power_of_two() && alignment >= LARGE_PAGE,
            "invalid saved hot-add alignment"
        );
        if state.negotiation == Negotiation::Ready {
            anyhow::ensure!(
                caps.hot_add()
                    && caps.hot_remove()
                    && alignment == caps.hot_add_alignment().max(LARGE_PAGE)
                    && state
                        .nodes
                        .iter()
                        .all(|node| node.topology.block_size != HUGE_PAGE
                            || node.topology.maximum_size == node.topology.startup_size
                            || caps.huge_page_allocations()),
                "invalid saved capability negotiation"
            );
        }
        state.capabilities = capabilities;
        state.alignment = alignment;
        state.maximum_page = maximum_page;
        state.transaction = transaction;
        state.guest_transaction = guest_transaction;
        state.operation = operation
            .map(|operation| operation.restore(&state.nodes))
            .transpose()?;
        anyhow::ensure!(outbound.len() <= 3, "too many saved dynamic memory packets");
        state.outbound = outbound
            .into_iter()
            .map(|bytes| OutgoingMessage::decode(&bytes))
            .collect::<Result<_, _>>()?;
        state.failed = failed;
        state.backing_failed = backing_failed;
        anyhow::ensure!(
            !backing_failed || state.failed.is_some(),
            "missing saved backing failure"
        );
        validate_outbound(&state)?;
        Ok((open, state))
    }
}

fn validate_outbound(state: &State) -> anyhow::Result<()> {
    let mut requests = 0;
    for packet in &state.outbound {
        let message = Message::parse(packet.as_bytes())?;
        if matches!(
            message.header.message_type,
            MessageType::VERSION_RESPONSE | MessageType::CAPABILITIES_RESPONSE
        ) {
            continue;
        }

        requests += 1;
        let operation = state
            .operation
            .as_ref()
            .context("saved request has no operation")?;
        anyhow::ensure!(
            message.header.transaction == operation.transaction(),
            "saved request transaction differs"
        );
        match operation {
            Operation::HotAdd { range, .. } => anyhow::ensure!(
                MemoryRange::try_from(message.read::<HotAddRequest>()?.range)? == *range,
                "saved hot-add packet differs"
            ),
            Operation::Remove {
                node,
                requested,
                returned,
                ..
            } => {
                let request = message.read::<RemoveRequest>()?;
                anyhow::ensure!(
                    request.virtual_node == state.nodes[*node].topology.node
                        && u64::from(request.page_count) * PAGE_SIZE == *requested
                        && returned.is_empty()
                        && request.qos.local()
                        && request.qos.large()
                        && request.qos.huge()
                            == (state.nodes[*node].topology.block_size == HUGE_PAGE),
                    "saved remove packet differs"
                );
            }
            Operation::Readd { range, .. } => {
                let request = message.read_ranges::<ReaddRequest>()?;
                anyhow::ensure!(
                    request.ranges.len() == 1
                        && MemoryRange::try_from(request.ranges[0])? == *range,
                    "saved re-add packet differs"
                );
            }
            Operation::Return { node, bytes, .. } => {
                let request = message.read_ranges::<ReaddRequest>()?;
                let ranges = request
                    .ranges
                    .into_iter()
                    .map(decode_range)
                    .collect::<Result<Vec<_>, _>>()?;
                validate_owned(&state.nodes[*node], &ranges)?;
                anyhow::ensure!(
                    ranges.iter().map(MemoryRange::len).sum::<u64>() == *bytes
                        && ranges.iter().all(|range| !state.nodes[*node]
                            .removed
                            .iter()
                            .any(|removed| removed.overlaps(range))),
                    "saved busy return packet differs"
                );
            }
        }
    }
    anyhow::ensure!(requests <= 1, "duplicate saved dynamic memory requests");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::{device, grow, negotiate};
    use mesh::rpc::RpcSend;
    use pal_async::{DefaultDriver, async_test};

    #[async_test]
    async fn restore_rejects_hotadd_larger_than_its_accepted_target(driver: DefaultDriver) {
        let (mut device, _, target) = device(driver);
        assert!(negotiate(&mut device, 0x42).await);
        target
            .call_failable(RamNodeTargetRequest::Set, (0, 5 * LARGE_PAGE))
            .await
            .unwrap();
        device.prepare_next().await.unwrap();
        let mut saved = device.save_state(true).unwrap();
        saved.outbound.clear();
        let Some(SavedOperation::HotAdd { range, .. }) = &mut saved.operation else {
            panic!("expected pending hot-add");
        };
        range.end = range.start + 4 * LARGE_PAGE;
        assert!(device.restore_state(saved).is_err());
    }

    #[async_test]
    async fn restore_rejects_readd_starting_inside_a_removed_extent(driver: DefaultDriver) {
        let (mut device, _, target) = device(driver);
        assert!(negotiate(&mut device, 0x42).await);
        grow(&mut device, &target, 6 * LARGE_PAGE).await;
        let mut saved = device.save_state(true).unwrap();
        let start = device.shared.lock().nodes[0].topology.boot_ranges[0].start();
        saved.nodes[0]
            .removed
            .push(MemoryRange::new(start..start + 2 * LARGE_PAGE).into());
        saved.nodes[0].plugged -= 2 * LARGE_PAGE;
        saved.operation = Some(SavedOperation::Readd {
            node: 0,
            transaction: 123,
            range: MemoryRange::new(start + LARGE_PAGE..start + 2 * LARGE_PAGE).into(),
        });
        assert!(device.restore_state(saved).is_err());
    }

    #[async_test]
    async fn restore_rejects_busy_returns_of_reclaimed_pages(driver: DefaultDriver) {
        let (mut device, _, target) = device(driver);
        assert!(negotiate(&mut device, 0x42).await);
        grow(&mut device, &target, 6 * LARGE_PAGE).await;
        let mut saved = device.save_state(true).unwrap();
        let range = device.shared.lock().nodes[0].topology.boot_ranges[0];
        let range = MemoryRange::new(range.start()..range.start() + LARGE_PAGE);
        saved.nodes[0].removed.push(range.into());
        saved.nodes[0].plugged -= LARGE_PAGE;
        saved.operation = Some(SavedOperation::Return {
            node: 0,
            transaction: 123,
            bytes: LARGE_PAGE,
        });
        saved.outbound = vec![
            ReaddRequest {
                flags: ReaddFlags::new(),
                range_count: 0,
            }
            .encode(123, &[PageRange::try_from(range).unwrap()])
            .unwrap()
            .into_bytes(),
        ];
        assert!(device.restore_state(saved).is_err());
    }
}
