// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use mesh::rpc::RpcSend;
use pal_async::DefaultDriver;
use pal_async::async_test;
use test_with_tracing::test;
use vmcore::vm_task::SingleDriverBackend;

const BOOT: u64 = 128 * 1024 * 1024;
const GROWTH: u64 = 1024 * 1024 * 1024;

impl Device {
    async fn receive_guest(&mut self, packet: &[u8]) -> anyhow::Result<()> {
        let transaction = self
            .shared
            .lock()
            .guest_transaction
            .map_or(1, |previous| previous.wrapping_add(1));
        let mut packet = packet.to_vec();
        packet[4..8].copy_from_slice(&transaction.to_le_bytes());
        self.receive(&packet).await
    }
}

#[derive(Default, Inspect)]
struct Backing {
    #[inspect(skip)]
    unplugged: Mutex<Vec<MemoryRange>>,
    #[inspect(skip)]
    calls: Mutex<Vec<(&'static str, MemoryRange)>>,
    #[inspect(skip)]
    busy: Mutex<Vec<MemoryRange>>,
}

#[async_trait]
impl RamRangeControl for Backing {
    async fn plug(&self, address: u64, len: u64) -> Result<(), RamError> {
        let range = MemoryRange::new(address..address + len);
        self.calls.lock().push(("plug", range));
        let mut unplugged = self.unplugged.lock();
        *unplugged = unplugged
            .iter()
            .copied()
            .flat_map(|old| memory_range::subtract_ranges([old], [range]))
            .collect();
        Ok(())
    }

    async fn unplug(&self, address: u64, len: u64) -> Result<(), RamError> {
        let range = MemoryRange::new(address..address + len);
        self.calls.lock().push(("unplug", range));
        if self.busy.lock().iter().any(|&old| overlaps(old, range)) {
            return Err(RamError::Busy);
        }
        self.unplugged.lock().push(range);
        Ok(())
    }

    async fn state(&self, address: u64, len: u64) -> Result<RamState, RamError> {
        let range = MemoryRange::new(address..address + len);
        Ok(
            if self
                .unplugged
                .lock()
                .iter()
                .any(|&old| overlaps(old, range))
            {
                RamState::Unplugged
            } else {
                RamState::Plugged
            },
        )
    }
}

fn node(id: u32, boot: u64, growth: u64) -> RamNode {
    RamNode {
        node: id,
        startup_size: 4 * LARGE_PAGE,
        maximum_size: 8 * LARGE_PAGE,
        boot_ranges: vec![MemoryRange::new(boot..boot + 4 * LARGE_PAGE)],
        growth_range: Some(MemoryRange::new(growth..growth + 4 * LARGE_PAGE)),
    }
}

fn device(driver: DefaultDriver) -> (Device, Arc<Backing>, mesh::Sender<RamNodeTargetRequest>) {
    let backing = Arc::new(Backing::default());
    let (target, receiver) = mesh::channel();
    let device = Device::new(
        &VmTaskDriverSource::new(SingleDriverBackend::new(driver)),
        ResolvedRamGroupControl {
            nodes: vec![node(0, BOOT, GROWTH), node(1, BOOT * 2, GROWTH * 2)],
            control: backing.clone(),
            block_size: LARGE_PAGE,
        },
        receiver,
    )
    .unwrap();
    (device, backing, target)
}

async fn negotiate(device: &mut Device, caps: u64) {
    let mut body = Vec::new();
    body.extend(VERSION.to_le_bytes());
    body.extend(0u32.to_le_bytes());
    device
        .receive_guest(&packet(VERSION_REQUEST, 1, &body))
        .await
        .unwrap();
    assert_eq!(
        Message::parse(&device.shared.lock().outbound.pop_front().unwrap())
            .unwrap()
            .kind,
        VERSION_RESPONSE
    );
    let mut body = Vec::new();
    body.extend(caps.to_le_bytes());
    body.extend(0u64.to_le_bytes());
    body.extend(((1u64 << 40) - 1).to_le_bytes());
    device
        .receive_guest(&packet(CAPABILITIES_REPORT, 2, &body))
        .await
        .unwrap();
    let response = device.shared.lock().outbound.pop_front().unwrap();
    assert_eq!(
        Message::parse(&response).unwrap().u64(0).unwrap(),
        if caps & 0x42 == 0x42 { 7 } else { 0 }
    );
}

fn outbound(device: &mut Device, kind: u16) -> (u32, Vec<u8>) {
    let bytes = device.shared.lock().outbound.pop_front().unwrap();
    let parsed = Message::parse(&bytes).unwrap();
    assert_eq!(parsed.kind, kind);
    (parsed.transaction, parsed.body.to_vec())
}

async fn grow(device: &mut Device, target: &mesh::Sender<RamNodeTargetRequest>, bytes: u64) {
    target
        .call_failable(RamNodeTargetRequest::Set, (0, bytes))
        .await
        .unwrap();
    device.prepare_next().await.unwrap();
    let (transaction, body) = outbound(device, HOT_ADD_REQUEST);
    let range = decode_range(u64::from_le_bytes(body.try_into().unwrap())).unwrap();
    let mut response = Vec::new();
    response.extend(((range.len() >> 12) as u32).to_le_bytes());
    response.extend(1u32.to_le_bytes());
    device
        .receive_guest(&packet(HOT_ADD_RESPONSE, transaction, &response))
        .await
        .unwrap();
}

fn removal(transaction: u32, ranges: &[MemoryRange], more: bool) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend(0u32.to_le_bytes());
    body.extend((ranges.len() as u32).to_le_bytes());
    body.extend(u64::from(more).to_le_bytes());
    for &range in ranges {
        body.extend(range_bits(range).to_le_bytes());
    }
    packet(REMOVE_RESPONSE, transaction, &body)
}

#[async_test]
async fn blocked_node_does_not_prevent_other_nodes_from_growing(driver: DefaultDriver) {
    let (mut device, _backing, target) = device(driver);
    // The guest requires 4 MiB fresh additions. Node 0's 2 MiB target cannot
    // progress, but node 1 has a satisfiable target.
    negotiate(&mut device, 0x42 | (2 << 2)).await;
    for (node, size) in [(0, 5 * LARGE_PAGE), (1, 6 * LARGE_PAGE)] {
        target
            .call_failable(RamNodeTargetRequest::Set, (node, size))
            .await
            .unwrap();
    }
    device.prepare_next().await.unwrap();
    let (_, body) = outbound(&mut device, HOT_ADD_REQUEST);
    assert_eq!(
        decode_range(u64::from_le_bytes(body.try_into().unwrap())).unwrap(),
        MemoryRange::new(GROWTH * 2..GROWTH * 2 + 2 * LARGE_PAGE)
    );
}

#[async_test]
async fn boot_memory_shrink_then_regrow_uses_readd(driver: DefaultDriver) {
    let (mut device, backing, target) = device(driver);
    negotiate(&mut device, 0x42).await;
    grow(&mut device, &target, 6 * LARGE_PAGE).await;
    target
        .call_failable(RamNodeTargetRequest::Set, (0, 4 * LARGE_PAGE))
        .await
        .unwrap();
    device.prepare_next().await.unwrap();
    let (transaction, body) = outbound(&mut device, REMOVE_REQUEST);
    assert_eq!(u32::from_le_bytes(body[8..12].try_into().unwrap()), 3);
    let removed = MemoryRange::new(BOOT..BOOT + 2 * LARGE_PAGE);
    device
        .receive_guest(&removal(transaction, &[removed], false))
        .await
        .unwrap();
    let count = target
        .call_failable(RamNodeTargetRequest::Query, 0)
        .await
        .unwrap();
    assert_eq!(count.plugged_size, 4 * LARGE_PAGE);
    assert_eq!(backing.unplugged.lock().as_slice(), &[removed]);
    for (count, address) in [(5, BOOT), (6, BOOT + LARGE_PAGE)] {
        target
            .call_failable(RamNodeTargetRequest::Set, (0, count * LARGE_PAGE))
            .await
            .unwrap();
        device.prepare_next().await.unwrap();
        let range = MemoryRange::new(address..address + LARGE_PAGE);
        assert_eq!(backing.calls.lock().last().unwrap(), &("plug", range));
        let (transaction, body) = outbound(&mut device, UNBALLOON_REQUEST);
        assert_eq!(body.len(), 16);
        assert_eq!(
            decode_range(u64::from_le_bytes(body[8..].try_into().unwrap())).unwrap(),
            range
        );
        device
            .receive_guest(&packet(UNBALLOON_RESPONSE, transaction, &[]))
            .await
            .unwrap();
        assert_eq!(
            target
                .call_failable(RamNodeTargetRequest::Query, 0)
                .await
                .unwrap()
                .plugged_size,
            count * LARGE_PAGE
        );
        if count == 5 {
            assert_eq!(
                backing.unplugged.lock().as_slice(),
                &[MemoryRange::new(BOOT + LARGE_PAGE..removed.end())]
            );
        }
    }
    assert!(device.shared.lock().nodes[0].removed.is_empty());
}

#[async_test]
async fn multipart_validation_precedes_reclaim(driver: DefaultDriver) {
    let (mut device, backing, target) = device(driver);
    negotiate(&mut device, 0x42).await;
    grow(&mut device, &target, 6 * LARGE_PAGE).await;
    target
        .call_failable(RamNodeTargetRequest::Set, (0, 4 * LARGE_PAGE))
        .await
        .unwrap();
    device.prepare_next().await.unwrap();
    let (transaction, _) = outbound(&mut device, REMOVE_REQUEST);
    let first = MemoryRange::new(BOOT..BOOT + LARGE_PAGE);
    device
        .receive_guest(&removal(transaction, &[first], true))
        .await
        .unwrap();
    assert!(backing.unplugged.lock().is_empty());
    assert!(
        device
            .receive_guest(&removal(transaction, &[first], false))
            .await
            .is_err()
    );
    assert!(backing.unplugged.lock().is_empty());
    let wrong_node = MemoryRange::new(BOOT * 2..BOOT * 2 + LARGE_PAGE);
    assert!(
        device
            .receive_guest(&removal(transaction, &[wrong_node], false))
            .await
            .is_err()
    );
    assert!(backing.unplugged.lock().is_empty());
    let second = MemoryRange::new(BOOT + LARGE_PAGE..BOOT + 2 * LARGE_PAGE);
    device
        .receive_guest(&removal(transaction, &[second], false))
        .await
        .unwrap();
    assert_eq!(backing.unplugged.lock().len(), 2);
}

#[async_test]
async fn busy_removal_retains_and_returns_pages(driver: DefaultDriver) {
    let (mut device, backing, target) = device(driver);
    negotiate(&mut device, 0x42).await;
    grow(&mut device, &target, 6 * LARGE_PAGE).await;
    target
        .call_failable(RamNodeTargetRequest::Set, (0, 4 * LARGE_PAGE))
        .await
        .unwrap();
    device.prepare_next().await.unwrap();
    let (transaction, _) = outbound(&mut device, REMOVE_REQUEST);
    let busy = MemoryRange::new(BOOT..BOOT + LARGE_PAGE);
    let reclaimed = MemoryRange::new(BOOT + LARGE_PAGE..BOOT + 2 * LARGE_PAGE);
    backing.busy.lock().push(busy);
    device
        .receive_guest(&removal(transaction, &[busy, reclaimed], false))
        .await
        .unwrap();
    assert_eq!(backing.unplugged.lock().as_slice(), &[reclaimed]);
    assert_eq!(
        target
            .call_failable(RamNodeTargetRequest::Query, 0)
            .await
            .unwrap()
            .plugged_size,
        5 * LARGE_PAGE
    );
    let (transaction, _) = outbound(&mut device, UNBALLOON_REQUEST);
    device
        .receive_guest(&packet(UNBALLOON_RESPONSE, transaction, &[]))
        .await
        .unwrap();
    assert_eq!(
        device.shared.lock().nodes[0].removed.as_slice(),
        &[reclaimed]
    );
    assert!(device.shared.lock().nodes[0].retry_at.is_some());
    assert!(!device.shared.lock().nodes[0].stalled);
}

#[async_test]
async fn management_before_open_and_reset_clear_ledger(driver: DefaultDriver) {
    let (mut device, _backing, target) = device(driver);
    assert!(
        target
            .call_failable(RamNodeTargetRequest::Set, (0, 2 * LARGE_PAGE))
            .await
            .is_err()
    );
    target
        .call_failable(RamNodeTargetRequest::Set, (0, 6 * LARGE_PAGE))
        .await
        .unwrap();
    assert_eq!(
        target
            .call_failable(RamNodeTargetRequest::Query, 0)
            .await
            .unwrap()
            .requested_size,
        6 * LARGE_PAGE
    );
    negotiate(&mut device, 0x42).await;
    device.prepare_next().await.unwrap();
    assert!(device.shared.lock().operation.is_some());
    target
        .call_failable(RamNodeTargetRequest::Reset, (0, 4 * LARGE_PAGE))
        .await
        .unwrap();
    let state = device.shared.lock();
    assert_eq!(state.nodes[0].fresh_end, GROWTH);
    assert!(state.operation.is_none());
    assert!(state.outbound.is_empty());
    assert_eq!(state.nodes[0].plugged, 4 * LARGE_PAGE);
    assert_eq!(state.nodes[0].target, 6 * LARGE_PAGE);
}

#[async_test]
async fn requires_true_hotremove_and_rejects_bad_wire_ranges(driver: DefaultDriver) {
    let (mut device, _backing, target) = device(driver);
    negotiate(&mut device, 3).await;
    assert!(device.shared.lock().failed.is_some());
    assert!(
        target
            .call_failable(RamNodeTargetRequest::Set, (0, 6 * LARGE_PAGE))
            .await
            .is_err()
    );
    assert!(decode_range(1 << 40).is_err());
    assert!(Message::parse(&packet(VERSION_REQUEST, 0, &[0; 7])).is_err());
}

#[async_test]
async fn replayed_guest_sequence_excess_counts_and_wrong_state_do_not_reclaim(
    driver: DefaultDriver,
) {
    let (mut device, backing, target) = device(driver);
    negotiate(&mut device, 0x42).await;
    grow(&mut device, &target, 6 * LARGE_PAGE).await;
    target
        .call_failable(RamNodeTargetRequest::Set, (0, 4 * LARGE_PAGE))
        .await
        .unwrap();
    device.prepare_next().await.unwrap();
    let (transaction, _) = outbound(&mut device, REMOVE_REQUEST);
    let range = MemoryRange::new(BOOT..BOOT + 2 * LARGE_PAGE);
    let replayed = device.shared.lock().guest_transaction.unwrap();
    assert!(
        device
            .receive(&removal(replayed, &[range], false))
            .await
            .is_err()
    );
    let excess = MemoryRange::new(BOOT..BOOT + 3 * LARGE_PAGE);
    assert!(
        device
            .receive_guest(&removal(transaction, &[excess], false))
            .await
            .is_err()
    );
    let mut invalid_count = removal(transaction, &[range], false);
    invalid_count[12..16].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(device.receive_guest(&invalid_count).await.is_err());
    backing.unplugged.lock().push(range);
    let calls = backing.calls.lock().len();
    assert!(
        device
            .receive_guest(&removal(transaction, &[range], false))
            .await
            .is_err()
    );
    assert_eq!(backing.calls.lock().len(), calls);
    assert!(!device.shared.lock().transition);
}

#[async_test]
async fn busy_ranges_return_together_and_preserve_new_target(driver: DefaultDriver) {
    let (mut device, backing, target) = device(driver);
    negotiate(&mut device, 0x42).await;
    grow(&mut device, &target, 6 * LARGE_PAGE).await;
    target
        .call_failable(RamNodeTargetRequest::Set, (0, 4 * LARGE_PAGE))
        .await
        .unwrap();
    device.prepare_next().await.unwrap();
    let (transaction, _) = outbound(&mut device, REMOVE_REQUEST);
    target
        .call_failable(RamNodeTargetRequest::Set, (0, 8 * LARGE_PAGE))
        .await
        .unwrap();
    let a = MemoryRange::new(BOOT..BOOT + LARGE_PAGE);
    let b = MemoryRange::new(BOOT + LARGE_PAGE..BOOT + 2 * LARGE_PAGE);
    backing.busy.lock().extend([a, b]);
    device
        .receive_guest(&removal(transaction, &[a, b], false))
        .await
        .unwrap();
    // An acknowledgement cannot complete a return that has not been sent.
    assert!(
        device
            .receive_guest(&packet(UNBALLOON_RESPONSE, 0, &[]))
            .await
            .is_err()
    );
    let (returned_transaction, body) = outbound(&mut device, UNBALLOON_REQUEST);
    assert_eq!(u32::from_le_bytes(body[..4].try_into().unwrap()), 0);
    assert_eq!(u32::from_le_bytes(body[4..8].try_into().unwrap()), 2);
    assert_eq!(
        decode_range(u64::from_le_bytes(body[8..16].try_into().unwrap())).unwrap(),
        a
    );
    assert_eq!(
        decode_range(u64::from_le_bytes(body[16..24].try_into().unwrap())).unwrap(),
        b
    );
    assert!(backing.unplugged.lock().is_empty());
    device
        .receive_guest(&packet(UNBALLOON_RESPONSE, returned_transaction, &[]))
        .await
        .unwrap();
    assert!(!device.shared.lock().nodes[0].stalled);
    device.prepare_next().await.unwrap();
    outbound(&mut device, HOT_ADD_REQUEST);
}

#[async_test]
async fn close_preserves_pending_addition_and_prepared_backing(driver: DefaultDriver) {
    let (mut device, backing, target) = device(driver);
    negotiate(&mut device, 0x42).await;
    target
        .call_failable(RamNodeTargetRequest::Set, (0, 6 * LARGE_PAGE))
        .await
        .unwrap();
    device.prepare_next().await.unwrap();
    assert_eq!(backing.calls.lock().len(), 1);
    device.close().await;
    assert!(device.shared.lock().operation.is_some());
    // A re-negotiation must send its responses ahead of the pending add.
    negotiate(&mut device, 0x42).await;
    let (transaction, _) = outbound(&mut device, HOT_ADD_REQUEST);
    let mut body = Vec::new();
    body.extend((((2 * LARGE_PAGE) >> 12) as u32).to_le_bytes());
    body.extend(1u32.to_le_bytes());
    device
        .receive_guest(&packet(HOT_ADD_RESPONSE, transaction, &body))
        .await
        .unwrap();
    assert_eq!(backing.calls.lock().len(), 1);
    assert_eq!(
        target
            .call_failable(RamNodeTargetRequest::Query, 0)
            .await
            .unwrap()
            .plugged_size,
        6 * LARGE_PAGE
    );
}

#[async_test]
async fn partial_hotadd_rolls_back_tail_and_does_not_retry_new_addresses(driver: DefaultDriver) {
    let (mut device, backing, target) = device(driver);
    negotiate(&mut device, 0x42).await;
    target
        .call_failable(RamNodeTargetRequest::Set, (0, 6 * LARGE_PAGE))
        .await
        .unwrap();
    device.prepare_next().await.unwrap();
    let (transaction, _) = outbound(&mut device, HOT_ADD_REQUEST);
    let mut body = Vec::new();
    body.extend(((LARGE_PAGE >> 12) as u32).to_le_bytes());
    body.extend(1u32.to_le_bytes());
    device
        .receive_guest(&packet(HOT_ADD_RESPONSE, transaction, &body))
        .await
        .unwrap();
    assert_eq!(
        backing.calls.lock().last().unwrap(),
        &(
            "unplug",
            MemoryRange::new(GROWTH + LARGE_PAGE..GROWTH + 2 * LARGE_PAGE)
        )
    );
    assert_eq!(
        target
            .call_failable(RamNodeTargetRequest::Query, 0)
            .await
            .unwrap()
            .plugged_size,
        5 * LARGE_PAGE
    );
    target
        .call_failable(RamNodeTargetRequest::Set, (0, 6 * LARGE_PAGE))
        .await
        .unwrap();
    device.prepare_next().await.unwrap();
    assert!(device.shared.lock().outbound.is_empty());
}

#[async_test]
async fn partial_and_busy_removal_retry_without_another_target(driver: DefaultDriver) {
    let (mut device, backing, target) = device(driver);
    negotiate(&mut device, 0x42).await;
    grow(&mut device, &target, 6 * LARGE_PAGE).await;
    target
        .call_failable(RamNodeTargetRequest::Set, (0, 4 * LARGE_PAGE))
        .await
        .unwrap();
    device.prepare_next().await.unwrap();
    let (transaction, _) = outbound(&mut device, REMOVE_REQUEST);
    let first = MemoryRange::new(BOOT..BOOT + LARGE_PAGE);
    device
        .receive_guest(&removal(transaction, &[first], false))
        .await
        .unwrap();
    assert_eq!(
        target
            .call_failable(RamNodeTargetRequest::Query, 0)
            .await
            .unwrap()
            .plugged_size,
        5 * LARGE_PAGE
    );
    device.prepare_next().await.unwrap();
    assert!(device.shared.lock().outbound.is_empty());
    let deadline = device.shared.lock().next_retry().unwrap();
    wait_for_retry(&mut device.retry_timer, Some(deadline)).await;
    device.prepare_next().await.unwrap();
    let (transaction, body) = outbound(&mut device, REMOVE_REQUEST);
    assert_eq!(
        u32::from_le_bytes(body[4..8].try_into().unwrap()),
        (LARGE_PAGE >> 12) as u32
    );
    let second = MemoryRange::new(BOOT + LARGE_PAGE..BOOT + 2 * LARGE_PAGE);
    backing.busy.lock().push(second);
    device
        .receive_guest(&removal(transaction, &[second], false))
        .await
        .unwrap();
    // Busy ownership must be returned and acknowledged before another removal.
    assert!(device.shared.lock().next_retry().is_none());
    let (transaction, _) = outbound(&mut device, UNBALLOON_REQUEST);
    device
        .receive_guest(&packet(UNBALLOON_RESPONSE, transaction, &[]))
        .await
        .unwrap();
    backing.busy.lock().clear();
    device.prepare_next().await.unwrap();
    assert!(device.shared.lock().outbound.is_empty());
    let deadline = device.shared.lock().next_retry().unwrap();
    wait_for_retry(&mut device.retry_timer, Some(deadline)).await;
    device.prepare_next().await.unwrap();
    let (transaction, _) = outbound(&mut device, REMOVE_REQUEST);
    device
        .receive_guest(&removal(transaction, &[second], false))
        .await
        .unwrap();
    let result = target
        .call_failable(RamNodeTargetRequest::Query, 0)
        .await
        .unwrap();
    assert_eq!(result.requested_size, 4 * LARGE_PAGE);
    assert_eq!(result.plugged_size, result.requested_size);
    assert!(device.shared.lock().next_retry().is_none());
}

#[async_test]
async fn rejected_hotadd_retains_pinned_backing_in_failure_ledger(driver: DefaultDriver) {
    let (mut device, backing, target) = device(driver);
    negotiate(&mut device, 0x42).await;
    target
        .call_failable(RamNodeTargetRequest::Set, (0, 6 * LARGE_PAGE))
        .await
        .unwrap();
    device.prepare_next().await.unwrap();
    let (transaction, _) = outbound(&mut device, HOT_ADD_REQUEST);
    let rejected = MemoryRange::new(GROWTH..GROWTH + 2 * LARGE_PAGE);
    backing.busy.lock().push(rejected);
    device
        .receive_guest(&packet(HOT_ADD_RESPONSE, transaction, &[0; 8]))
        .await
        .unwrap();
    let state = device.shared.lock();
    assert_eq!(state.nodes[0].retained.as_slice(), &[rejected]);
    assert_eq!(state.nodes[0].plugged, 4 * LARGE_PAGE);
    assert!(state.failed.is_some());
    assert!(state.operation.is_none());
    assert!(!state.transition);
    assert!(backing.unplugged.lock().is_empty());
}

#[async_test]
async fn windows_sender_sequence_is_independent_of_host_transactions(driver: DefaultDriver) {
    let (mut device, backing, target) = device(driver);
    negotiate(&mut device, 0x42).await;
    target
        .call_failable(RamNodeTargetRequest::Set, (0, 6 * LARGE_PAGE))
        .await
        .unwrap();
    device.prepare_next().await.unwrap();
    let (host_transaction, _) = outbound(&mut device, HOT_ADD_REQUEST);
    assert_eq!(host_transaction, 1);
    let mut response = Vec::new();
    response.extend((((2 * LARGE_PAGE) >> 12) as u32).to_le_bytes());
    response.extend(1u32.to_le_bytes());
    // Windows sent version/capabilities as 1/2 and stamps its response as 3,
    // despite initially copying the host request's ID in its header helper.
    device
        .receive(&packet(HOT_ADD_RESPONSE, 3, &response))
        .await
        .unwrap();
    assert_eq!(device.shared.lock().nodes[0].plugged, 6 * LARGE_PAGE);
    // Status reports also consume sender sequence numbers. Failed nonblocking
    // sends can leave gaps, so sequence advancement need not be exactly one.
    device
        .receive(&packet(STATUS_REPORT, 5, &[0; 40]))
        .await
        .unwrap();
    target
        .call_failable(RamNodeTargetRequest::Set, (0, 4 * LARGE_PAGE))
        .await
        .unwrap();
    device.prepare_next().await.unwrap();
    let (host_transaction, _) = outbound(&mut device, REMOVE_REQUEST);
    assert_eq!(host_transaction, 2);
    let first = MemoryRange::new(BOOT..BOOT + LARGE_PAGE);
    let second = MemoryRange::new(BOOT + LARGE_PAGE..BOOT + 2 * LARGE_PAGE);
    device.receive(&removal(6, &[first], true)).await.unwrap();
    assert!(device.receive(&removal(6, &[second], false)).await.is_err());
    assert!(backing.unplugged.lock().is_empty());
    device.receive(&removal(7, &[second], false)).await.unwrap();
    assert_eq!(device.shared.lock().nodes[0].plugged, 4 * LARGE_PAGE);
    target
        .call_failable(RamNodeTargetRequest::Set, (0, 6 * LARGE_PAGE))
        .await
        .unwrap();
    for (host_transaction, guest_transaction) in [(3, 8), (4, 9)] {
        device.prepare_next().await.unwrap();
        assert_eq!(outbound(&mut device, UNBALLOON_REQUEST).0, host_transaction);
        device
            .receive(&packet(UNBALLOON_RESPONSE, guest_transaction, &[]))
            .await
            .unwrap();
    }
    assert_eq!(device.shared.lock().nodes[0].plugged, 6 * LARGE_PAGE);
    device.shared.lock().guest_transaction = Some(u32::MAX);
    device
        .receive(&packet(STATUS_REPORT, 0, &[0; 40]))
        .await
        .unwrap();
    device
        .receive(&packet(STATUS_REPORT, 1, &[0; 40]))
        .await
        .unwrap();
    assert!(
        device
            .receive(&packet(STATUS_REPORT, u32::MAX, &[0; 40]))
            .await
            .is_err()
    );
}

#[test]
fn fixed_and_cpu_only_nodes_are_valid_but_overlapping_topology_is_not() {
    let cpu_only = RamNode {
        node: 1,
        startup_size: 0,
        maximum_size: 0,
        boot_ranges: vec![],
        growth_range: None,
    };
    assert!(State::new(vec![node(0, BOOT, GROWTH), cpu_only], LARGE_PAGE).is_ok());
    assert!(
        State::new(
            vec![node(0, BOOT, GROWTH), node(1, BOOT, GROWTH * 2)],
            LARGE_PAGE
        )
        .is_err()
    );
}
