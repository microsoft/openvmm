// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use mesh::rpc::RpcSend;
use pal_async::DefaultDriver;
use pal_async::async_test;
use test_with_tracing::test;
use vmcore::vm_task::SingleDriverBackend;
use zerocopy::{FromBytes, FromZeros, IntoBytes};

const BOOT: u64 = 128 * 1024 * 1024;
const GROWTH: u64 = 1024 * 1024 * 1024;

impl Device {
    async fn receive_guest(&mut self, packet: &[u8]) -> anyhow::Result<()> {
        let transaction = self
            .shared
            .lock()
            .guest_transaction
            .map_or(1, |previous| previous.wrapping_add(1));
        let mut bytes = packet.to_vec();
        let (mut header, _) = Header::read_from_prefix(packet).unwrap();
        header.transaction = transaction;
        header.write_to_prefix(bytes.as_mut_slice()).unwrap();
        self.receive(&bytes).await
    }
}

#[derive(Default, Inspect)]
pub(super) struct Backing {
    #[inspect(skip)]
    unplugged: Mutex<Vec<MemoryRange>>,
    #[inspect(skip)]
    calls: Mutex<Vec<(&'static str, MemoryRange)>>,
    #[inspect(skip)]
    busy: Mutex<Vec<MemoryRange>>,
    #[inspect(skip)]
    plug_busy: Mutex<Vec<MemoryRange>>,
}

#[async_trait]
impl RamRangeControl for Backing {
    async fn plug(&self, address: u64, len: u64) -> Result<(), RamError> {
        let range = MemoryRange::new(address..address + len);
        self.calls.lock().push(("plug", range));
        if self.plug_busy.lock().contains(&range) {
            return Err(RamError::Busy);
        }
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
        if self.busy.lock().iter().any(|old| old.overlaps(&range)) {
            return Err(RamError::Busy);
        }
        self.unplugged.lock().push(range);
        Ok(())
    }

    async fn state(&self, address: u64, len: u64) -> Result<RamState, RamError> {
        let range = MemoryRange::new(address..address + len);
        Ok(
            if self.unplugged.lock().iter().any(|old| old.overlaps(&range)) {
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
        block_size: LARGE_PAGE,
        boot_ranges: vec![MemoryRange::new(boot..boot + 4 * LARGE_PAGE)],
        growth_range: Some(MemoryRange::new(growth..growth + 4 * LARGE_PAGE)),
    }
}

fn huge_node() -> RamNode {
    RamNode {
        node: 0,
        startup_size: HUGE_PAGE,
        maximum_size: 3 * HUGE_PAGE,
        block_size: HUGE_PAGE,
        boot_ranges: vec![MemoryRange::new(0..HUGE_PAGE)],
        growth_range: Some(MemoryRange::new(2 * HUGE_PAGE..4 * HUGE_PAGE)),
    }
}

pub(super) fn device(
    driver: DefaultDriver,
) -> (Device, Arc<Backing>, mesh::Sender<RamNodeTargetRequest>) {
    device_with_nodes(
        driver,
        vec![node(0, BOOT, GROWTH), node(1, BOOT * 2, GROWTH * 2)],
    )
}

fn device_with_nodes(
    driver: DefaultDriver,
    nodes: Vec<RamNode>,
) -> (Device, Arc<Backing>, mesh::Sender<RamNodeTargetRequest>) {
    let backing = Arc::new(Backing::default());
    let (target, receiver) = mesh::channel();
    let device = Device::new(
        &VmTaskDriverSource::new(SingleDriverBackend::new(driver)),
        ResolvedRamGroupControl {
            nodes,
            control: backing.clone(),
            block_size: LARGE_PAGE,
        },
        receiver,
    )
    .unwrap();
    (device, backing, target)
}

fn checkpoint(
    device: Device,
    driver: DefaultDriver,
    open: bool,
) -> (Device, mesh::Sender<RamNodeTargetRequest>) {
    let saved = vmcore::save_restore::SavedStateBlob::new(device.save_state(open).unwrap());
    let memory = ResolvedRamGroupControl {
        nodes: device
            .shared
            .lock()
            .nodes
            .iter()
            .map(|node| node.topology.clone())
            .collect(),
        control: device.memory.clone(),
        block_size: LARGE_PAGE,
    };
    drop(device);
    let (target, receiver) = mesh::channel();
    let restored = Device::new(
        &VmTaskDriverSource::new(SingleDriverBackend::new(driver)),
        memory,
        receiver,
    )
    .unwrap();
    let (saved_open, state) = restored.restore_state(saved.parse().unwrap()).unwrap();
    assert_eq!(saved_open, open);
    *restored.shared.lock() = state;
    (restored, target)
}

#[async_test]
async fn backing_granularity_drives_huge_removal_without_restricting_other_nodes(
    driver: DefaultDriver,
) {
    let huge = huge_node();
    let (mut unsupported, _, _) = device_with_nodes(driver.clone(), vec![huge.clone()]);
    assert!(!negotiate(&mut unsupported, 0x42).await);
    let (mut device, backing, target) =
        device_with_nodes(driver, vec![huge, node(1, 6 * HUGE_PAGE, 8 * HUGE_PAGE)]);
    assert!(negotiate(&mut device, 0xc2).await);
    assert!(
        target
            .call_failable(RamNodeTargetRequest::Set, (0, HUGE_PAGE + LARGE_PAGE))
            .await
            .is_err()
    );
    target
        .call_failable(RamNodeTargetRequest::Set, (0, 2 * HUGE_PAGE))
        .await
        .unwrap();
    target
        .call_failable(RamNodeTargetRequest::Set, (1, 5 * LARGE_PAGE))
        .await
        .unwrap();
    device.prepare_next().await.unwrap();
    let (transaction, request) = outbound(&mut device, MessageType::HOT_ADD_REQUEST);
    assert_eq!(
        MemoryRange::try_from(read::<HotAddRequest>(&request).range).unwrap(),
        MemoryRange::new(2 * HUGE_PAGE..3 * HUGE_PAGE)
    );
    let calls = backing.calls.lock().len();
    assert!(
        device
            .receive_guest(&added(transaction, LARGE_PAGE, HotAddResult::SUCCESS))
            .await
            .is_err()
    );
    assert_eq!(backing.calls.lock().len(), calls);
    device
        .receive_guest(&added(transaction, HUGE_PAGE, HotAddResult::SUCCESS))
        .await
        .unwrap();
    target
        .call_failable(RamNodeTargetRequest::Set, (0, HUGE_PAGE))
        .await
        .unwrap();
    device.prepare_next().await.unwrap();
    let (transaction, request) = outbound(&mut device, MessageType::REMOVE_REQUEST);
    let request = read::<RemoveRequest>(&request);
    assert!(request.qos.huge() && request.qos.local());
    assert_eq!(u64::from(request.page_count) * PAGE_SIZE, HUGE_PAGE);
    let calls = backing.calls.lock().len();
    assert!(
        device
            .receive_guest(&removal(
                transaction,
                &[MemoryRange::new(0..LARGE_PAGE)],
                false
            ))
            .await
            .is_err()
    );
    assert_eq!(backing.calls.lock().len(), calls);
    device
        .receive_guest(&removal(
            transaction,
            &[MemoryRange::new(0..HUGE_PAGE)],
            false,
        ))
        .await
        .unwrap();
    assert_eq!(device.shared.lock().nodes[0].plugged, HUGE_PAGE);
    assert_eq!(
        backing.unplugged.lock().as_slice(),
        &[MemoryRange::new(0..HUGE_PAGE)]
    );

    // The ordinary node still grows in 2 MiB units in the same VM.
    device.prepare_next().await.unwrap();
    let (transaction, request) = outbound(&mut device, MessageType::HOT_ADD_REQUEST);
    assert_eq!(
        MemoryRange::try_from(read::<HotAddRequest>(&request).range)
            .unwrap()
            .len(),
        LARGE_PAGE
    );
    device
        .receive_guest(&added(transaction, LARGE_PAGE, HotAddResult::SUCCESS))
        .await
        .unwrap();
    target
        .call_failable(RamNodeTargetRequest::Set, (0, 2 * HUGE_PAGE))
        .await
        .unwrap();
    device.prepare_next().await.unwrap();
    let (transaction, request) = outbound(&mut device, MessageType::UNBALLOON_REQUEST);
    let request = read_ranges::<ReaddRequest>(&request);
    assert_eq!(
        MemoryRange::try_from(request.ranges[0]).unwrap(),
        MemoryRange::new(0..HUGE_PAGE)
    );
    device.receive_guest(&readded(transaction)).await.unwrap();
    assert_eq!(device.shared.lock().nodes[0].plugged, 2 * HUGE_PAGE);
    assert!(backing.unplugged.lock().is_empty());
}

#[async_test]
async fn backing_allocation_pressure_retries_without_failing_the_device(driver: DefaultDriver) {
    let (mut device, backing, target) = device_with_nodes(
        driver,
        vec![huge_node(), node(1, 6 * HUGE_PAGE, 8 * HUGE_PAGE)],
    );
    assert!(negotiate(&mut device, 0xc2).await);
    backing
        .plug_busy
        .lock()
        .push(MemoryRange::new(2 * HUGE_PAGE..3 * HUGE_PAGE));
    target
        .call_failable(RamNodeTargetRequest::Set, (0, 2 * HUGE_PAGE))
        .await
        .unwrap();
    target
        .call_failable(RamNodeTargetRequest::Set, (1, 5 * LARGE_PAGE))
        .await
        .unwrap();
    device.prepare_next().await.unwrap();
    assert!(device.shared.lock().failed.is_none());
    assert!(device.shared.lock().outbound.is_empty());
    let state = target
        .call_failable(RamNodeTargetRequest::Query, 0)
        .await
        .unwrap();
    assert_eq!(state.requested_size, 2 * HUGE_PAGE);
    assert_eq!(state.plugged_size, HUGE_PAGE);
    let deadline = device.shared.lock().next_retry().unwrap();
    assert!(deadline <= Instant::now());
    wait_for_retry(&mut device.retry_timer, Some(deadline)).await;
    device.prepare_next().await.unwrap();
    let (transaction, request) = outbound(&mut device, MessageType::HOT_ADD_REQUEST);
    assert_eq!(
        MemoryRange::try_from(read::<HotAddRequest>(&request).range).unwrap(),
        MemoryRange::new(8 * HUGE_PAGE..8 * HUGE_PAGE + LARGE_PAGE)
    );
    device
        .receive_guest(&added(transaction, LARGE_PAGE, HotAddResult::SUCCESS))
        .await
        .unwrap();
    backing.plug_busy.lock().clear();
    let deadline = device.shared.lock().next_retry().unwrap();
    wait_for_retry(&mut device.retry_timer, Some(deadline)).await;
    device.prepare_next().await.unwrap();
    let (transaction, request) = outbound(&mut device, MessageType::HOT_ADD_REQUEST);
    assert_eq!(
        MemoryRange::try_from(read::<HotAddRequest>(&request).range)
            .unwrap()
            .len(),
        HUGE_PAGE
    );
    device
        .receive_guest(&added(transaction, HUGE_PAGE, HotAddResult::SUCCESS))
        .await
        .unwrap();
    assert_eq!(
        target
            .call_failable(RamNodeTargetRequest::Query, 0)
            .await
            .unwrap()
            .plugged_size,
        2 * HUGE_PAGE
    );
}

pub(super) async fn negotiate(device: &mut Device, caps: u64) -> bool {
    device
        .receive_guest(
            &VersionRequest {
                version: VERSION_2_0,
                flags: VersionRequestFlags::new(),
            }
            .encode(1)
            .unwrap()
            .into_bytes(),
        )
        .await
        .unwrap();
    let (_, response) = outbound(device, MessageType::VERSION_RESPONSE);
    assert!(read::<VersionResponse>(&response).flags.accepted());
    device
        .receive_guest(
            &CapabilitiesReport {
                capabilities: Capabilities::from(caps),
                minimum_page_count: 0,
                maximum_page_number: MAX_PAGE_NUMBER,
            }
            .encode(2)
            .unwrap()
            .into_bytes(),
        )
        .await
        .unwrap();
    let (_, response) = outbound(device, MessageType::CAPABILITIES_RESPONSE);
    let flags = read::<CapabilitiesResponse>(&response).flags;
    assert_eq!(flags.hot_remove(), flags.accepted());
    assert_eq!(flags.suppress_pressure_reports(), flags.accepted());
    flags.accepted()
}

fn outbound(device: &mut Device, kind: MessageType) -> (u32, OutgoingMessage) {
    let packet = device.shared.lock().outbound.pop_front().unwrap();
    assert_eq!(packet.header().message_type, kind);
    (packet.header().transaction, packet)
}

fn read<T: FixedMessage>(packet: &OutgoingMessage) -> T {
    Message::parse(packet.as_bytes()).unwrap().read().unwrap()
}

fn read_ranges<T: RangeMessage>(packet: &OutgoingMessage) -> RangedMessage<T> {
    Message::parse(packet.as_bytes())
        .unwrap()
        .read_ranges()
        .unwrap()
}

fn added(transaction: u32, bytes: u64, result: HotAddResult) -> Vec<u8> {
    HotAddResponse {
        page_count: (bytes / PAGE_SIZE) as u32,
        result,
    }
    .encode(transaction)
    .unwrap()
    .into_bytes()
}

fn readded(transaction: u32) -> Vec<u8> {
    ReaddResponse {}.encode(transaction).unwrap().into_bytes()
}

fn status(transaction: u32) -> Vec<u8> {
    StatusReport::new_zeroed()
        .encode(transaction)
        .unwrap()
        .into_bytes()
}

pub(super) async fn grow(
    device: &mut Device,
    target: &mesh::Sender<RamNodeTargetRequest>,
    bytes: u64,
) {
    target
        .call_failable(RamNodeTargetRequest::Set, (0, bytes))
        .await
        .unwrap();
    device.prepare_next().await.unwrap();
    let (transaction, request) = outbound(device, MessageType::HOT_ADD_REQUEST);
    let range = MemoryRange::try_from(read::<HotAddRequest>(&request).range).unwrap();
    device
        .receive_guest(&added(transaction, range.len(), HotAddResult::SUCCESS))
        .await
        .unwrap();
}

fn removal(transaction: u32, ranges: &[MemoryRange], more: bool) -> Vec<u8> {
    let ranges = ranges
        .iter()
        .copied()
        .map(PageRange::try_from)
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    RemoveResponse {
        result: RemoveResult::SUCCESS,
        range_count: 0,
        flags: RemoveResponseFlags::new().with_more_pages(more),
    }
    .encode(transaction, &ranges)
    .unwrap()
    .into_bytes()
}

#[async_test]
async fn fresh_growth_honors_alignment_larger_than_the_default_batch(driver: DefaultDriver) {
    let alignment = 256 * 1024 * 1024;
    let mut topology = node(0, BOOT, GROWTH);
    topology.maximum_size = topology.startup_size + alignment;
    topology.growth_range = Some(MemoryRange::new(GROWTH..GROWTH + alignment));
    let requested = topology.maximum_size;
    let (mut device, _, target) = device_with_nodes(driver, vec![topology]);
    assert!(negotiate(&mut device, 0x42 | (8 << 2)).await);
    target
        .call_failable(RamNodeTargetRequest::Set, (0, requested))
        .await
        .unwrap();
    device.prepare_next().await.unwrap();
    let (transaction, request) = outbound(&mut device, MessageType::HOT_ADD_REQUEST);
    assert_eq!(
        MemoryRange::try_from(read::<HotAddRequest>(&request).range).unwrap(),
        MemoryRange::new(GROWTH..GROWTH + alignment)
    );
    device
        .receive_guest(&added(transaction, alignment, HotAddResult::SUCCESS))
        .await
        .unwrap();
    assert_eq!(
        target
            .call_failable(RamNodeTargetRequest::Query, 0)
            .await
            .unwrap()
            .plugged_size,
        requested
    );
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
    let (_, request) = outbound(&mut device, MessageType::HOT_ADD_REQUEST);
    assert_eq!(
        MemoryRange::try_from(read::<HotAddRequest>(&request).range).unwrap(),
        MemoryRange::new(GROWTH * 2..GROWTH * 2 + 2 * LARGE_PAGE)
    );
}

#[async_test]
async fn removal_and_readd_can_span_adjacent_boot_and_added_ram(driver: DefaultDriver) {
    let mut ram = node(0, BOOT, BOOT + 5 * LARGE_PAGE);
    ram.boot_ranges = vec![
        MemoryRange::new(BOOT + 3 * LARGE_PAGE..BOOT + 5 * LARGE_PAGE),
        MemoryRange::new(BOOT..BOOT + 2 * LARGE_PAGE),
    ];
    let mut neighbour = node(1, BOOT - 4 * LARGE_PAGE, GROWTH);
    neighbour.maximum_size = neighbour.startup_size;
    neighbour.growth_range = None;
    let (mut device, backing, target) = device_with_nodes(driver.clone(), vec![ram, neighbour]);
    assert!(negotiate(&mut device, 0x42).await);
    grow(&mut device, &target, 6 * LARGE_PAGE).await;
    target
        .call_failable(RamNodeTargetRequest::Set, (0, 4 * LARGE_PAGE))
        .await
        .unwrap();
    device.prepare_next().await.unwrap();
    let (transaction, _) = outbound(&mut device, MessageType::REMOVE_REQUEST);
    let calls = backing.calls.lock().len();
    for invalid in [
        MemoryRange::new(BOOT + LARGE_PAGE..BOOT + 3 * LARGE_PAGE),
        MemoryRange::new(BOOT + 6 * LARGE_PAGE..BOOT + 8 * LARGE_PAGE),
        MemoryRange::new(BOOT - LARGE_PAGE..BOOT + LARGE_PAGE),
    ] {
        assert!(
            device
                .receive_guest(&removal(transaction, &[invalid], false))
                .await
                .is_err()
        );
        assert_eq!(backing.calls.lock().len(), calls);
    }
    let range = MemoryRange::new(BOOT + 4 * LARGE_PAGE..BOOT + 6 * LARGE_PAGE);
    device
        .receive_guest(&removal(transaction, &[range], false))
        .await
        .unwrap();
    assert_eq!(backing.unplugged.lock().as_slice(), &[range]);
    assert_eq!(
        target
            .call_failable(RamNodeTargetRequest::Query, 0)
            .await
            .unwrap()
            .plugged_size,
        4 * LARGE_PAGE
    );
    target
        .call_failable(RamNodeTargetRequest::Set, (0, 6 * LARGE_PAGE))
        .await
        .unwrap();
    device.prepare_next().await.unwrap();
    let (mut device, target) = checkpoint(device, driver, true);
    let (transaction, packet) = outbound(&mut device, MessageType::UNBALLOON_REQUEST);
    assert_eq!(
        MemoryRange::try_from(read_ranges::<ReaddRequest>(&packet).ranges[0]).unwrap(),
        range
    );
    device.receive_guest(&readded(transaction)).await.unwrap();
    assert_eq!(
        target
            .call_failable(RamNodeTargetRequest::Query, 0)
            .await
            .unwrap()
            .plugged_size,
        6 * LARGE_PAGE
    );
    assert!(backing.unplugged.lock().is_empty());
}

#[test]
fn ownership_can_span_multiple_adjacent_boot_extents_in_any_order() {
    let mut ram = node(0, BOOT, BOOT + 4 * LARGE_PAGE);
    ram.boot_ranges = vec![
        MemoryRange::new(BOOT + 2 * LARGE_PAGE..BOOT + 4 * LARGE_PAGE),
        MemoryRange::new(BOOT..BOOT + 2 * LARGE_PAGE),
    ];
    let state = State::new(vec![ram], LARGE_PAGE).unwrap();
    assert!(state.nodes[0].owns(MemoryRange::new(BOOT + LARGE_PAGE..BOOT + 3 * LARGE_PAGE)));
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
    let (transaction, request) = outbound(&mut device, MessageType::REMOVE_REQUEST);
    let request = read::<RemoveRequest>(&request);
    assert!(request.qos.large() && request.qos.local() && !request.qos.huge());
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
        let (transaction, request) = outbound(&mut device, MessageType::UNBALLOON_REQUEST);
        let request = read_ranges::<ReaddRequest>(&request);
        assert_eq!(request.ranges.len(), 1);
        assert_eq!(MemoryRange::try_from(request.ranges[0]).unwrap(), range);
        device.receive_guest(&readded(transaction)).await.unwrap();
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
    let (transaction, _) = outbound(&mut device, MessageType::REMOVE_REQUEST);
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
    let (transaction, _) = outbound(&mut device, MessageType::REMOVE_REQUEST);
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
    let (transaction, _) = outbound(&mut device, MessageType::UNBALLOON_REQUEST);
    device.receive_guest(&readded(transaction)).await.unwrap();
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
async fn incomplete_reset_preserves_ranges_and_recovers_after_success(driver: DefaultDriver) {
    let (mut device, backing, target) = device(driver);
    assert!(negotiate(&mut device, 0x42).await);
    grow(&mut device, &target, 6 * LARGE_PAGE).await;
    let removed = MemoryRange::new(BOOT..BOOT + 2 * LARGE_PAGE);
    backing
        .unplug(removed.start(), removed.len())
        .await
        .unwrap();
    {
        let mut state = device.shared.lock();
        state.nodes[0].removed.push(removed);
        state.nodes[0].plugged -= removed.len();
    }
    target
        .call_failable(RamNodeTargetRequest::ResetIncomplete, ())
        .await
        .unwrap();
    {
        let state = device.shared.lock();
        assert!(state.check().is_err());
        assert!(!state.backing_failed);
        assert_eq!(state.nodes[0].plugged, 4 * LARGE_PAGE);
        assert_eq!(state.nodes[0].fresh_end, GROWTH + 2 * LARGE_PAGE);
        assert_eq!(state.nodes[0].removed, [removed]);
    }
    assert!(device.prepare_next().await.is_err());
    assert!(
        target
            .call_failable(RamNodeTargetRequest::Set, (0, 6 * LARGE_PAGE))
            .await
            .is_err()
    );
    backing.plug(removed.start(), removed.len()).await.unwrap();
    backing.unplug(GROWTH, 2 * LARGE_PAGE).await.unwrap();
    target
        .call_failable(RamNodeTargetRequest::Reset, (0, 4 * LARGE_PAGE))
        .await
        .unwrap();
    let state = device.shared.lock();
    state.check().unwrap();
    assert!(state.nodes[0].removed.is_empty());
    assert_eq!(state.nodes[0].fresh_end, GROWTH);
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
    assert!(decode_range(PageRange::from(1u64 << 40)).is_err());
    assert!(Message::parse(&[0; 15]).is_err());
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
    let (transaction, _) = outbound(&mut device, MessageType::REMOVE_REQUEST);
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
    let invalid_prefix = RemoveResponse {
        result: RemoveResult::SUCCESS,
        range_count: u32::MAX,
        flags: RemoveResponseFlags::new(),
    };
    invalid_prefix
        .write_to_prefix(&mut invalid_count[size_of::<Header>()..])
        .unwrap();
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
    let (transaction, _) = outbound(&mut device, MessageType::REMOVE_REQUEST);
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
    assert!(device.receive_guest(&readded(0)).await.is_err());
    let (returned_transaction, request) = outbound(&mut device, MessageType::UNBALLOON_REQUEST);
    let request = read_ranges::<ReaddRequest>(&request);
    assert!(!request.message.flags.more_pages());
    assert_eq!(request.ranges.len(), 2);
    assert_eq!(MemoryRange::try_from(request.ranges[0]).unwrap(), a);
    assert_eq!(MemoryRange::try_from(request.ranges[1]).unwrap(), b);
    assert!(backing.unplugged.lock().is_empty());
    device
        .receive_guest(&readded(returned_transaction))
        .await
        .unwrap();
    assert!(!device.shared.lock().nodes[0].stalled);
    device.prepare_next().await.unwrap();
    outbound(&mut device, MessageType::HOT_ADD_REQUEST);
}

#[async_test]
async fn closed_channel_save_restore_preserves_pending_addition_and_prepared_backing(
    driver: DefaultDriver,
) {
    let (mut device, backing, target) = device(driver.clone());
    negotiate(&mut device, 0x42).await;
    target
        .call_failable(RamNodeTargetRequest::Set, (0, 6 * LARGE_PAGE))
        .await
        .unwrap();
    device.prepare_next().await.unwrap();
    assert_eq!(backing.calls.lock().len(), 1);
    device.close().await;
    assert!(device.shared.lock().operation.is_some());
    let (mut device, target) = checkpoint(device, driver, false);
    // A re-negotiation must send its responses ahead of the pending add.
    negotiate(&mut device, 0x42).await;
    let (transaction, _) = outbound(&mut device, MessageType::HOT_ADD_REQUEST);
    device
        .receive_guest(&added(transaction, 2 * LARGE_PAGE, HotAddResult::SUCCESS))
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
async fn save_restore_preserves_sent_hotadd_without_reallocating(driver: DefaultDriver) {
    let (mut device, backing, target) = device(driver.clone());
    assert!(negotiate(&mut device, 0x42).await);
    target
        .call_failable(RamNodeTargetRequest::Set, (0, 6 * LARGE_PAGE))
        .await
        .unwrap();
    device.prepare_next().await.unwrap();
    let (transaction, _) = outbound(&mut device, MessageType::HOT_ADD_REQUEST);
    let (mut device, target) = checkpoint(device, driver, true);
    assert!(device.shared.lock().outbound.is_empty());
    device
        .receive_guest(&added(transaction, 2 * LARGE_PAGE, HotAddResult::SUCCESS))
        .await
        .unwrap();
    assert_eq!(
        target
            .call_failable(RamNodeTargetRequest::Query, 0)
            .await
            .unwrap()
            .plugged_size,
        6 * LARGE_PAGE
    );
    assert_eq!(backing.calls.lock().len(), 1);
}

#[async_test]
async fn save_restore_preserves_multipart_removal_and_pending_readd(driver: DefaultDriver) {
    let (mut device, backing, target) = device(driver.clone());
    assert!(negotiate(&mut device, 0x42).await);
    grow(&mut device, &target, 6 * LARGE_PAGE).await;
    target
        .call_failable(RamNodeTargetRequest::Set, (0, 4 * LARGE_PAGE))
        .await
        .unwrap();
    device.prepare_next().await.unwrap();
    let (transaction, _) = outbound(&mut device, MessageType::REMOVE_REQUEST);
    let first = MemoryRange::new(BOOT..BOOT + LARGE_PAGE);
    device
        .receive_guest(&removal(transaction, &[first], true))
        .await
        .unwrap();
    let (mut device, target) = checkpoint(device, driver.clone(), true);
    assert_eq!(backing.calls.lock().len(), 1);
    let second = MemoryRange::new(first.end()..first.end() + LARGE_PAGE);
    device
        .receive_guest(&removal(transaction, &[second], false))
        .await
        .unwrap();
    assert_eq!(
        target
            .call_failable(RamNodeTargetRequest::Query, 0)
            .await
            .unwrap()
            .plugged_size,
        4 * LARGE_PAGE
    );
    target
        .call_failable(RamNodeTargetRequest::Set, (0, 5 * LARGE_PAGE))
        .await
        .unwrap();
    device.prepare_next().await.unwrap();
    let (transaction, _) = outbound(&mut device, MessageType::UNBALLOON_REQUEST);
    let calls = backing.calls.lock().len();
    let (mut device, target) = checkpoint(device, driver, true);
    device.receive_guest(&readded(transaction)).await.unwrap();
    assert_eq!(
        target
            .call_failable(RamNodeTargetRequest::Query, 0)
            .await
            .unwrap()
            .plugged_size,
        5 * LARGE_PAGE
    );
    assert_eq!(backing.calls.lock().len(), calls);
}

#[async_test]
async fn save_restore_retains_busy_return_and_the_pending_shrink_target(driver: DefaultDriver) {
    let (mut device, backing, target) = device(driver.clone());
    assert!(negotiate(&mut device, 0x42).await);
    grow(&mut device, &target, 6 * LARGE_PAGE).await;
    target
        .call_failable(RamNodeTargetRequest::Set, (0, 4 * LARGE_PAGE))
        .await
        .unwrap();
    device.prepare_next().await.unwrap();
    let (transaction, _) = outbound(&mut device, MessageType::REMOVE_REQUEST);
    let range = MemoryRange::new(BOOT..BOOT + 2 * LARGE_PAGE);
    backing.busy.lock().push(range);
    device
        .receive_guest(&removal(transaction, &[range], false))
        .await
        .unwrap();
    let calls = backing.calls.lock().len();
    let (mut device, target) = checkpoint(device, driver, true);
    let (transaction, packet) = outbound(&mut device, MessageType::UNBALLOON_REQUEST);
    assert_eq!(
        MemoryRange::try_from(read_ranges::<ReaddRequest>(&packet).ranges[0]).unwrap(),
        range
    );
    device.receive_guest(&readded(transaction)).await.unwrap();
    let state = target
        .call_failable(RamNodeTargetRequest::Query, 0)
        .await
        .unwrap();
    assert_eq!(state.requested_size, 4 * LARGE_PAGE);
    assert_eq!(state.plugged_size, 6 * LARGE_PAGE);
    assert_eq!(backing.calls.lock().len(), calls);
    assert!(device.shared.lock().next_retry().is_some());
}

#[async_test]
async fn restore_detects_a_ledger_that_disagrees_with_backing(driver: DefaultDriver) {
    let mut topology = node(0, BOOT, GROWTH);
    topology.maximum_size = topology.startup_size;
    topology.growth_range = None;
    let (device, backing, _) = device_with_nodes(driver, vec![topology]);
    let (_, state) = device
        .restore_state(device.save_state(false).unwrap())
        .unwrap();
    device.validate_backing(&state).await.unwrap();
    backing
        .unplugged
        .lock()
        .push(MemoryRange::new(BOOT..BOOT + LARGE_PAGE));
    assert!(device.validate_backing(&state).await.is_err());
}

#[async_test]
async fn restore_rejects_missing_nodes_and_an_active_transition_cannot_be_saved(
    driver: DefaultDriver,
) {
    let (device, _, _) = device(driver);
    let mut saved = device.save_state(false).unwrap();
    saved.nodes.clear();
    assert!(device.restore_state(saved).is_err());
    device.shared.lock().transition = true;
    assert!(device.save_state(false).is_err());
}

#[async_test]
async fn lost_add_response_requires_reset_without_reclaiming_prepared_backing(
    driver: DefaultDriver,
) {
    let (mut device, backing, target) = device(driver);
    assert!(negotiate(&mut device, 0x42).await);
    target
        .call_failable(RamNodeTargetRequest::Set, (0, 6 * LARGE_PAGE))
        .await
        .unwrap();
    device.prepare_next().await.unwrap();
    outbound(&mut device, MessageType::HOT_ADD_REQUEST);
    device.close().await;
    assert!(
        device
            .shared
            .lock()
            .failed
            .as_deref()
            .is_some_and(|error| error.contains("reset"))
    );
    assert!(device.shared.lock().operation.is_some());
    assert_eq!(
        backing.calls.lock().as_slice(),
        &[("plug", MemoryRange::new(GROWTH..GROWTH + 2 * LARGE_PAGE))]
    );
    assert!(
        target
            .call_failable(RamNodeTargetRequest::Set, (1, 6 * LARGE_PAGE))
            .await
            .is_err()
    );
    target
        .call_failable(RamNodeTargetRequest::Reset, (0, 4 * LARGE_PAGE))
        .await
        .unwrap();
    assert!(negotiate(&mut device, 0x42).await);
    device.prepare_next().await.unwrap();
    outbound(&mut device, MessageType::HOT_ADD_REQUEST);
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
    let (transaction, _) = outbound(&mut device, MessageType::HOT_ADD_REQUEST);
    device
        .receive_guest(&added(transaction, LARGE_PAGE, HotAddResult::SUCCESS))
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
    let (transaction, _) = outbound(&mut device, MessageType::REMOVE_REQUEST);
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
    let (transaction, request) = outbound(&mut device, MessageType::REMOVE_REQUEST);
    assert_eq!(
        read::<RemoveRequest>(&request).page_count,
        (LARGE_PAGE / PAGE_SIZE) as u32
    );
    let second = MemoryRange::new(BOOT + LARGE_PAGE..BOOT + 2 * LARGE_PAGE);
    backing.busy.lock().push(second);
    device
        .receive_guest(&removal(transaction, &[second], false))
        .await
        .unwrap();
    // Busy ownership must be returned and acknowledged before another removal.
    assert!(device.shared.lock().next_retry().is_none());
    let (transaction, _) = outbound(&mut device, MessageType::UNBALLOON_REQUEST);
    device.receive_guest(&readded(transaction)).await.unwrap();
    backing.busy.lock().clear();
    device.prepare_next().await.unwrap();
    assert!(device.shared.lock().outbound.is_empty());
    let deadline = device.shared.lock().next_retry().unwrap();
    wait_for_retry(&mut device.retry_timer, Some(deadline)).await;
    device.prepare_next().await.unwrap();
    let (transaction, _) = outbound(&mut device, MessageType::REMOVE_REQUEST);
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
    let (transaction, _) = outbound(&mut device, MessageType::HOT_ADD_REQUEST);
    let rejected = MemoryRange::new(GROWTH..GROWTH + 2 * LARGE_PAGE);
    backing.busy.lock().push(rejected);
    device
        .receive_guest(&added(transaction, 0, HotAddResult::FAILURE))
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
    let (host_transaction, _) = outbound(&mut device, MessageType::HOT_ADD_REQUEST);
    assert_eq!(host_transaction, 1);
    // Windows sent version/capabilities as 1/2 and stamps its response as 3,
    // despite initially copying the host request's ID in its header helper.
    device
        .receive(&added(3, 2 * LARGE_PAGE, HotAddResult::SUCCESS))
        .await
        .unwrap();
    assert_eq!(device.shared.lock().nodes[0].plugged, 6 * LARGE_PAGE);
    // Status reports also consume sender sequence numbers. Failed nonblocking
    // sends can leave gaps, so sequence advancement need not be exactly one.
    device.receive(&status(5)).await.unwrap();
    target
        .call_failable(RamNodeTargetRequest::Set, (0, 4 * LARGE_PAGE))
        .await
        .unwrap();
    device.prepare_next().await.unwrap();
    let (host_transaction, _) = outbound(&mut device, MessageType::REMOVE_REQUEST);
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
        assert_eq!(
            outbound(&mut device, MessageType::UNBALLOON_REQUEST).0,
            host_transaction
        );
        device.receive(&readded(guest_transaction)).await.unwrap();
    }
    assert_eq!(device.shared.lock().nodes[0].plugged, 6 * LARGE_PAGE);
    device.shared.lock().guest_transaction = Some(u32::MAX);
    device.receive(&status(0)).await.unwrap();
    device.receive(&status(1)).await.unwrap();
    assert!(device.receive(&status(u32::MAX)).await.is_err());
}

#[test]
fn fixed_and_cpu_only_nodes_are_valid_but_overlapping_topology_is_not() {
    let cpu_only = RamNode {
        node: 1,
        startup_size: 0,
        maximum_size: 0,
        block_size: LARGE_PAGE,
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

#[test]
fn typed_wire_messages_match_independent_byte_fixtures() {
    let version = [1, 0, 16, 0, 0x44, 0x33, 0x22, 0x11, 0, 0, 2, 0, 1, 0, 0, 0];
    let request = Message::parse(&version)
        .unwrap()
        .read::<VersionRequest>()
        .unwrap();
    assert_eq!(request.version, 0x0002_0000);
    assert!(request.flags.last_attempt());
    assert_eq!(request.encode(0x1122_3344).unwrap().as_bytes(), version);
    assert!(
        Message::parse(&version)
            .unwrap()
            .read::<HotAddRequest>()
            .is_err()
    );

    // The PFN occupies 40 bits and the count occupies the remaining 24.
    let hot_add = [
        10, 0, 16, 0, 0x44, 0x33, 0x22, 0x11, 0x9a, 0x78, 0x56, 0x34, 0x12, 0xef, 0xcd, 0xab,
    ];
    let request = Message::parse(&hot_add)
        .unwrap()
        .read::<HotAddRequest>()
        .unwrap();
    let range = MemoryRange::try_from(request.range).unwrap();
    assert_eq!(range.start(), 0x0001_2345_6789_a000);
    assert_eq!(range.len(), 0x00ab_cdef * 4096);
    assert_eq!(
        HotAddRequest {
            range: range.try_into().unwrap()
        }
        .encode(0x1122_3344)
        .unwrap()
        .as_bytes(),
        hot_add
    );

    // Valid wire ranges can be 4 KiB: 2 MiB is a device policy, not wire layout.
    let readd = [
        8, 0, 32, 0, 0x44, 0x33, 0x22, 0x11, 1, 0, 0, 0, 2, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0x10,
        0, 0, 0, 0, 2, 0, 0,
    ];
    let request = Message::parse(&readd)
        .unwrap()
        .read_ranges::<ReaddRequest>()
        .unwrap();
    assert!(request.message.flags.more_pages());
    assert_eq!(
        MemoryRange::try_from(request.ranges[0]).unwrap(),
        MemoryRange::new(0x1000..0x2000)
    );
    assert_eq!(
        MemoryRange::try_from(request.ranges[1]).unwrap(),
        MemoryRange::new(0x10000..0x12000)
    );
    assert!(decode_range(request.ranges[0]).is_err());
    assert_eq!(
        request
            .message
            .encode(0x1122_3344, &request.ranges)
            .unwrap()
            .as_bytes(),
        readd
    );
}

#[test]
fn wire_validation_rejects_bad_sizes_reserved_bits_and_range_counts() {
    let valid = VersionRequest {
        version: VERSION_2_0,
        flags: VersionRequestFlags::new(),
    }
    .encode(1)
    .unwrap()
    .into_bytes();
    for len in 0..size_of::<Header>() {
        assert!(Message::parse(&valid[..len]).is_err());
    }
    let mut reserved = valid.clone();
    // Independent malformed fixture: bit 1 of VersionRequest's flags is reserved.
    reserved[12] = 2;
    assert!(
        Message::parse(&reserved)
            .unwrap()
            .read::<VersionRequest>()
            .is_err()
    );

    let mut trailing = valid;
    trailing.extend_from_slice(&[0; 8]);
    let (mut header, _) = Header::read_from_prefix(&trailing).unwrap();
    header.size = trailing.len() as u16;
    header.write_to_prefix(trailing.as_mut_slice()).unwrap();
    assert!(
        Message::parse(&trailing)
            .unwrap()
            .read::<VersionRequest>()
            .is_err()
    );

    let range = PageRange::try_from(MemoryRange::new(BOOT..BOOT + LARGE_PAGE)).unwrap();
    let response = RemoveResponse {
        result: RemoveResult::SUCCESS,
        range_count: 0,
        flags: RemoveResponseFlags::new(),
    };
    let mut bytes = response.encode(1, &[range]).unwrap().into_bytes();
    RemoveResponse {
        range_count: 2,
        ..response
    }
    .write_to_prefix(&mut bytes[size_of::<Header>()..])
    .unwrap();
    assert!(
        Message::parse(&bytes)
            .unwrap()
            .read_ranges::<RemoveResponse>()
            .is_err()
    );

    assert!(
        VersionResponse {
            flags: VersionResponseFlags::from(2u64),
        }
        .encode(1)
        .is_err()
    );
    assert!(
        CapabilitiesResponse {
            flags: CapabilitiesResponseFlags::from(8u64),
        }
        .encode(1)
        .is_err()
    );
    assert!(
        RemoveRequest {
            virtual_node: 0,
            page_count: 1,
            qos: RemoveQos::from(8u32),
            reserved: 0,
        }
        .encode(1)
        .is_err()
    );
    assert!(
        RemoveResponse {
            flags: RemoveResponseFlags::new().with_more_pages(true),
            ..response
        }
        .encode(1, &[])
        .is_err()
    );
    let empty = response.encode(1, &[]).unwrap();
    assert!(
        Message::parse(empty.as_bytes())
            .unwrap()
            .read_ranges::<RemoveResponse>()
            .unwrap()
            .ranges
            .is_empty()
    );
    for result in [HotAddResult::FAILURE, HotAddResult(2)] {
        let mut bytes = added(1, PAGE_SIZE, HotAddResult::SUCCESS);
        HotAddResponse {
            page_count: 1,
            result,
        }
        .write_to_prefix(&mut bytes[size_of::<Header>()..])
        .unwrap();
        assert!(
            Message::parse(&bytes)
                .unwrap()
                .read::<HotAddResponse>()
                .is_err()
        );
    }

    RemoveResponse {
        range_count: 1,
        flags: RemoveResponseFlags::from(2u64),
        ..response
    }
    .write_to_prefix(&mut bytes[size_of::<Header>()..])
    .unwrap();
    assert!(
        Message::parse(&bytes)
            .unwrap()
            .read_ranges::<RemoveResponse>()
            .is_err()
    );
}

#[test]
fn range_messages_enforce_the_wire_size_limit() {
    let ranges: Vec<_> = (0..=MAX_READD_RANGES)
        .map(|page| {
            PageRange::new()
                .with_start_page(page as u64)
                .with_page_count(1)
        })
        .collect();
    let request = ReaddRequest {
        flags: ReaddFlags::new(),
        range_count: 0,
    };
    let packet = request.encode(1, &ranges[..MAX_READD_RANGES]).unwrap();
    assert_eq!(packet.as_bytes().len(), MAX_MESSAGE);
    assert_eq!(
        Message::parse(packet.as_bytes())
            .unwrap()
            .read_ranges::<ReaddRequest>()
            .unwrap()
            .ranges
            .len(),
        MAX_READD_RANGES
    );
    assert!(request.encode(1, &ranges).is_err());
    assert!(PageRange::try_from(MemoryRange::EMPTY).is_err());
    assert!(PageRange::try_from(MemoryRange::new(0..(1 << 24) * PAGE_SIZE)).is_err());
    assert!(
        MemoryRange::try_from(
            PageRange::new()
                .with_start_page(MAX_PAGE_NUMBER)
                .with_page_count(2)
        )
        .is_err()
    );
}
