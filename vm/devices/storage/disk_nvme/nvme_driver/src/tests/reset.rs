// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Tests for transparent controller reset.

use super::NvmeTestEmulatedDevice;
use super::NvmeTestMapping;
use crate::NamespaceHandle;
use crate::NvmeDriver;
use crate::RequestError;
use crate::driver::reset_limits;
use crate::queue_pair::AdminAerHandler;
use crate::queue_pair::DrainAfterRestoreBuilder;
use crate::queue_pair::MAX_CQ_ENTRIES;
use crate::queue_pair::MAX_SQ_ENTRIES;
use crate::queue_pair::NoOpAerHandler;
use crate::queue_pair::QueuePair;
use crate::queue_pair::RESET_ABORT_STATUS;
use crate::queue_pair::admin_cmd;
use crate::registers::Bar0;
use crate::registers::DeviceRegisters;
use chipset_device::mmio::ExternallyManagedMmioIntercepts;
use disk_backend::Disk;
use disk_prwrap::DiskWithReservations;
use futures::FutureExt;
use futures::StreamExt;
use futures::future::Either;
use futures::future::join;
use futures::future::join_all;
use futures::future::select;
use guestmem::GuestMemory;
use guid::Guid;
use inspect::Inspect;
use memory_range::MemoryRange;
use mesh::CancelContext;
use mesh::CellUpdater;
use mesh::rpc::RpcSend;
use nvme_resources::fault::AdminQueueFaultBehavior;
use nvme_resources::fault::AdminQueueFaultConfig;
use nvme_resources::fault::AsyncEventFault;
use nvme_resources::fault::AsyncEventFaultConfig;
use nvme_resources::fault::FaultConfiguration;
use nvme_resources::fault::IoQueueFaultBehavior;
use nvme_resources::fault::IoQueueFaultConfig;
use nvme_resources::fault::PciFaultBehavior;
use nvme_resources::fault::PciFaultConfig;
use nvme_spec as spec;
use nvme_spec::AdminOpcode;
use nvme_spec::AsynchronousEventInformationErrorStatus;
use nvme_spec::AsynchronousEventRequestDw0;
use nvme_spec::AsynchronousEventType;
use nvme_spec::nvm;
use nvme_test::NvmeFaultController;
use nvme_test::command_match::CommandMatchBuilder;
use page_pool_alloc::PagePool;
use page_pool_alloc::PagePoolAllocator;
use page_pool_alloc::PoolSource;
use page_pool_alloc::TestMapper;
use pal_async::DefaultDriver;
use pal_async::DefaultPool;
use pal_async::async_test;
use pal_async::task::Spawn;
use parking_lot::Mutex;
use pci_core::msi::MsiConnection;
use scsi_buffers::OwnedRequestBuffers;
use sparse_mmap::MappableRef;
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
use std::time::Duration;
use test_with_tracing::test;
use user_driver::DeviceBacking;
use user_driver::DeviceRegisterIo;
use user_driver::DmaClient;
use user_driver::memory::MemoryBlock;
use user_driver_emulated_mock::DeviceTestMemory;
use vmcore::save_restore::SaveRestore;
use vmcore::vm_task::SingleDriverBackend;
use vmcore::vm_task::VmTaskDriverSource;
use vmcore::vm_task::thread::ThreadDriverBackend;
use zerocopy::FromZeros;

type TestDriver = NvmeDriver<NvmeTestEmulatedDevice<NvmeFaultController, PagePoolAllocator>>;

const TEST_TIMEOUT: Duration = Duration::from_secs(20);

struct Fixture {
    nvme: TestDriver,
    namespace: NamespaceHandle,
    payload_mem: GuestMemory,
    /// While set, completions for commands matching the configured opcodes
    /// are dropped after the command executes.
    io_drop: CellUpdater<bool>,
    /// Receives a message for each dropped completion.
    dropped: mesh::Receiver<()>,
    /// Activates the configured admin queue faults.
    admin_faults: CellUpdater<bool>,
    /// Raises asynchronous events.
    async_events: mesh::Sender<AsyncEventFault>,
    registers: NvmeTestMapping<NvmeFaultController>,
    mocked_csts: Arc<Mutex<Option<(usize, u32)>>>,
    _memory: DeviceTestMemory,
}

struct FixtureConfig {
    cpu_count: u32,
    /// I/O opcodes whose completions are dropped while `io_drop` is set.
    drop_opcodes: Vec<nvm::NvmOpcode>,
    /// Overrides `CAP.TO` (in 500ms units).
    cap_to: Option<u8>,
    /// Admin queue faults, active while `Fixture::admin_faults` is set.
    admin_fault: AdminQueueFaultConfig,
    /// PCI faults, active while `Fixture::admin_faults` is set.
    pci_fault: PciFaultConfig,
    /// Run each of the emulated controller's I/O queues on its own thread.
    threaded: bool,
    /// While `io_drop` is set, delay each write completion by this much, so
    /// that writes are still outstanding when a reset hits.
    io_delay: Option<Duration>,
    /// Let the controller access the payload memory directly. Otherwise, the
    /// driver copies I/O through bounce buffers from its queues' page pools.
    allow_dma: bool,
}

impl Default for FixtureConfig {
    fn default() -> Self {
        Self {
            cpu_count: 1,
            drop_opcodes: vec![nvm::NvmOpcode::WRITE],
            cap_to: None,
            admin_fault: AdminQueueFaultConfig::new(),
            pci_fault: PciFaultConfig::new(),
            threaded: false,
            io_delay: None,
            allow_dma: true,
        }
    }
}

impl Fixture {
    /// Completes the outstanding Asynchronous Event Request with `dw0`.
    async fn raise_event(&self, dw0: AsynchronousEventRequestDw0) {
        with_timeout(self.async_events.call(AsyncEventFault::Raise, dw0.into()))
            .await
            .unwrap();
    }

    async fn raise_persistent_internal_error(&self) {
        self.raise_event(persistent_internal_error()).await
    }
}

fn persistent_internal_error() -> AsynchronousEventRequestDw0 {
    AsynchronousEventRequestDw0::new()
        .with_event_type(AsynchronousEventType::ERROR_STATUS.0)
        .with_information(AsynchronousEventInformationErrorStatus::PERSISTENT_INTERNAL_ERROR.0)
        .with_log_page_identifier(nvme_spec::LogPageIdentifier::ERROR_INFORMATION.0)
}

/// An emulated controller with fault injection, before a driver is created.
struct TestDevice {
    device: NvmeTestEmulatedDevice<NvmeFaultController, PagePoolAllocator>,
    driver_source: VmTaskDriverSource,
    cpu_count: u32,
    payload_mem: GuestMemory,
    io_drop: CellUpdater<bool>,
    dropped: mesh::Receiver<()>,
    admin_faults: CellUpdater<bool>,
    async_events: mesh::Sender<AsyncEventFault>,
    registers: NvmeTestMapping<NvmeFaultController>,
    memory: DeviceTestMemory,
}

impl TestDevice {
    /// Returns another handle to the same emulated controller.
    fn device(&self) -> NvmeTestEmulatedDevice<NvmeFaultController, PagePoolAllocator> {
        NvmeTestEmulatedDevice {
            device: self.device.device.clone(),
            mocked_response_u32: self.device.mocked_response_u32.clone(),
            mocked_response_u64: self.device.mocked_response_u64.clone(),
        }
    }
}

async fn fixture(driver: &DefaultDriver, config: FixtureConfig) -> Fixture {
    fixture_with_device(test_device(driver, config).await).await
}

async fn fixture_with_device(d: TestDevice) -> Fixture {
    let mocked_csts = d.device.mocked_response_u32.clone();
    let mut nvme = NvmeDriver::new(&d.driver_source, d.cpu_count, d.device, false, false, true)
        .await
        .unwrap();
    let namespace = nvme.namespace(1).await.unwrap();

    Fixture {
        nvme,
        namespace,
        payload_mem: d.payload_mem,
        io_drop: d.io_drop,
        dropped: d.dropped,
        admin_faults: d.admin_faults,
        async_events: d.async_events,
        registers: d.registers,
        mocked_csts,
        _memory: d.memory,
    }
}

async fn test_device(driver: &DefaultDriver, config: FixtureConfig) -> TestDevice {
    let memory = DeviceTestMemory::new(4096, config.allow_dma, "nvme_controller_reset");
    let guest_mem = memory.guest_memory();
    let payload_mem = memory.payload_mem();
    let dma_client = memory.dma_client();

    let mut io_drop = CellUpdater::new(false);
    let mut admin_faults = CellUpdater::new(false);
    let (dropped_send, dropped) = mesh::channel();
    let (async_events, async_events_recv) = mesh::channel();

    let mut io_fault = IoQueueFaultConfig::new(io_drop.cell());
    for opcode in &config.drop_opcodes {
        io_fault = io_fault.with_completion_queue_fault(
            CommandMatchBuilder::new()
                .match_cdw0_opcode(opcode.0)
                .build(),
            IoQueueFaultBehavior::Drop(dropped_send.clone()),
        );
    }
    if let Some(delay) = config.io_delay {
        io_fault = io_fault.with_completion_queue_fault(
            CommandMatchBuilder::new()
                .match_cdw0_opcode(nvm::NvmOpcode::WRITE.0)
                .build(),
            IoQueueFaultBehavior::Delay(delay),
        );
    }
    let faults = FaultConfiguration::new(admin_faults.cell())
        .with_admin_queue_fault(config.admin_fault)
        .with_pci_fault(config.pci_fault)
        .with_io_queue_fault(io_fault)
        .with_async_event_fault(AsyncEventFaultConfig::new(async_events_recv));

    let driver_source = if config.threaded {
        VmTaskDriverSource::new(ThreadDriverBackend::new(driver.clone()))
    } else {
        VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone()))
    };
    let msi_conn = MsiConnection::new();
    let controller = NvmeFaultController::new(
        &driver_source,
        guest_mem,
        &msi_conn.target(),
        &mut ExternallyManagedMmioIntercepts,
        nvme_test::NvmeFaultControllerCaps {
            msix_count: config.cpu_count.max(2) as u16,
            max_io_queues: config.cpu_count as u16,
            subsystem_id: Guid::new_random(),
        },
        faults,
        false,
    );
    for nsid in [1, 2] {
        controller
            .client()
            .add_namespace(
                nsid,
                Disk::new(DiskWithReservations::new(
                    disklayer_ram::ram_disk(2 << 20, false).unwrap(),
                ))
                .unwrap(),
            )
            .await
            .unwrap();
    }

    let mut device = NvmeTestEmulatedDevice::new(controller, msi_conn, dma_client);
    let registers = device.map_bar(0).unwrap();
    if let Some(to) = config.cap_to {
        let cap_offset = nvme_spec::Register::CAP.0 as usize;
        let cap = nvme_spec::Cap::from(registers.read_u64(cap_offset)).with_to(to);
        device.set_mock_response_u64(Some((cap_offset, cap.into())));
    }
    TestDevice {
        device,
        driver_source,
        cpu_count: config.cpu_count,
        payload_mem,
        io_drop,
        dropped,
        admin_faults,
        async_events,
        registers,
        memory,
    }
}

async fn with_timeout<T>(fut: impl Future<Output = T>) -> T {
    CancelContext::new()
        .with_timeout(TEST_TIMEOUT)
        .until_cancelled(fut)
        .await
        .expect("test timed out")
}

/// Drives `ios` until the controller has dropped `n` completions.
async fn until_dropped<F: Future + Unpin>(ios: &mut F, dropped: &mut mesh::Receiver<()>, n: usize) {
    with_timeout(async {
        for _ in 0..n {
            match select(dropped.next(), &mut *ios).await {
                Either::Left((Some(()), _)) => {}
                _ => panic!("expected the controller to drop a completion"),
            }
        }
    })
    .await
}

#[track_caller]
fn assert_reset_aborted<T: std::fmt::Debug>(r: Result<T, RequestError>) {
    match r {
        Err(RequestError::Nvme(err)) if err.status() == RESET_ABORT_STATUS => {}
        r => panic!("expected reset abort, got {r:?}"),
    }
}

/// A Persistent Internal Error, reported while the controller also sets
/// `CSTS.CFS`, resets the controller and replays outstanding I/O, including
/// writes copied through bounce buffers, whose pages the reset must keep.
#[async_test]
async fn test_persistent_internal_error_with_fatal_status(driver: DefaultDriver) {
    let mut f = fixture(
        &driver,
        FixtureConfig {
            allow_dma: false,
            ..Default::default()
        },
    )
    .await;
    let buf = OwnedRequestBuffers::linear(0, 512, true);
    let buf = buf.buffer(&f.payload_mem);

    f.payload_mem.write_at(0, &[0x5a; 512]).unwrap();
    f.io_drop.set(true).await;
    let mut write = Box::pin(
        f.namespace
            .write(0, 1, 1, false, &f.payload_mem, buf.range()),
    );
    until_dropped(&mut write, &mut f.dropped, 1).await;
    f.io_drop.set(false).await;
    // The bounce buffer holds the data now; change the source.
    f.payload_mem.write_at(0, &[0; 512]).unwrap();

    // Report a fatal status until the driver disables the controller.
    let csts_offset = nvme_spec::Register::CSTS.0 as usize;
    let csts = nvme_spec::Csts::from(f.registers.read_u32(csts_offset)).with_cfs(true);
    *f.mocked_csts.lock() = Some((csts_offset, csts.into()));
    f.raise_persistent_internal_error().await;
    let mut timer = pal_async::timer::PolledTimer::new(&driver);
    let cc_offset = nvme_spec::Register::CC.0 as usize;
    with_timeout(async {
        while nvme_spec::Cc::from(f.registers.read_u32(cc_offset)).en() {
            timer.sleep(Duration::from_millis(1)).await;
        }
    })
    .await;
    *f.mocked_csts.lock() = None;

    with_timeout(write).await.unwrap();
    with_timeout(f.namespace.read(0, 1, 1, &f.payload_mem, buf.range()))
        .await
        .unwrap();
    let mut data = [0; 512];
    f.payload_mem.read_at(0, &mut data).unwrap();
    assert_eq!(data, [0x5a; 512]);

    f.nvme.shutdown().await;
}

/// More commands are outstanding at reset than fit in the SQ. All of them
/// are replayed, and complete successfully.
#[async_test]
async fn test_reset_replays_more_than_sq_capacity(driver: DefaultDriver) {
    const BATCH: u64 = 200;
    let mut f = fixture(&driver, FixtureConfig::default()).await;
    let write_buf = OwnedRequestBuffers::linear(0, 512, true);
    let write_buf = write_buf.buffer(&f.payload_mem);
    let read_buf = OwnedRequestBuffers::linear(4096, 512, true);
    let read_buf = read_buf.buffer(&f.payload_mem);
    f.payload_mem.write_at(0, &[0x11; 512]).unwrap();

    f.io_drop.set(true).await;
    let write = |lba| {
        f.namespace
            .write(0, lba, 1, false, &f.payload_mem, write_buf.range())
    };
    let mut first = Box::pin(join_all((0..BATCH).map(write)));
    until_dropped(&mut first, &mut f.dropped, BATCH as usize).await;
    // A completed read reports the SQ head, freeing SQ slots for more
    // writes while the first batch is still outstanding.
    with_timeout(
        f.namespace
            .read(0, 1000, 1, &f.payload_mem, read_buf.range()),
    )
    .await
    .unwrap();
    let mut second = Box::pin(join_all((BATCH..BATCH * 2).map(write)));
    until_dropped(&mut second, &mut f.dropped, BATCH as usize).await;
    assert!(BATCH * 2 > MAX_SQ_ENTRIES.into());

    f.io_drop.set(false).await;
    with_timeout(f.nvme.reset_controller_for_test()).await;
    let (first, second) = with_timeout(join(first, second)).await;
    for r in first.into_iter().chain(second) {
        r.unwrap();
    }

    f.payload_mem.write_at(4096, &[0; 512]).unwrap();
    with_timeout(
        f.namespace
            .read(0, BATCH * 2 - 1, 1, &f.payload_mem, read_buf.range()),
    )
    .await
    .unwrap();
    let mut data = [0; 512];
    f.payload_mem.read_at(4096, &mut data).unwrap();
    assert_eq!(data, [0x11; 512]);

    f.nvme.shutdown().await;
}

/// Every I/O queue is recreated with its original identity, and outstanding
/// commands on each are replayed.
#[async_test]
async fn test_reset_recreates_all_io_queues(driver: DefaultDriver) {
    const CPUS: u32 = 4;
    let mut f = fixture(
        &driver,
        FixtureConfig {
            cpu_count: CPUS,
            ..Default::default()
        },
    )
    .await;
    let buf = OwnedRequestBuffers::linear(0, 512, true);
    let buf = buf.buffer(&f.payload_mem);

    // Create a queue for each CPU.
    for cpu in 0..CPUS {
        with_timeout(f.namespace.flush(cpu)).await.unwrap();
    }
    assert_eq!(f.nvme.fallback_cpu_count(), 0);

    f.io_drop.set(true).await;
    let mut writes = Box::pin(join_all((0..CPUS).map(|cpu| {
        f.namespace
            .write(cpu, cpu.into(), 1, false, &f.payload_mem, buf.range())
    })));
    until_dropped(&mut writes, &mut f.dropped, CPUS as usize).await;
    f.io_drop.set(false).await;

    with_timeout(f.nvme.reset_controller_for_test()).await;
    for r in with_timeout(writes).await {
        r.unwrap();
    }
    for cpu in 0..CPUS {
        with_timeout(f.namespace.write(
            cpu,
            100 + u64::from(cpu),
            1,
            false,
            &f.payload_mem,
            buf.range(),
        ))
        .await
        .unwrap();
    }

    f.nvme.shutdown().await;
}

/// Non-idempotent reservation commands are failed rather than replayed,
/// while other outstanding I/O is replayed.
#[async_test]
async fn test_reset_fails_reservation_register(driver: DefaultDriver) {
    let mut f = fixture(
        &driver,
        FixtureConfig {
            drop_opcodes: vec![nvm::NvmOpcode::WRITE, nvm::NvmOpcode::RESERVATION_REGISTER],
            ..Default::default()
        },
    )
    .await;
    let buf = OwnedRequestBuffers::linear(0, 512, true);
    let buf = buf.buffer(&f.payload_mem);

    f.io_drop.set(true).await;
    let mut ios = Box::pin(join(
        f.namespace.reservation_register(
            0,
            nvm::ReservationRegisterAction::REGISTER,
            None,
            0x1234,
            None,
        ),
        f.namespace
            .write(0, 0, 1, false, &f.payload_mem, buf.range()),
    ));
    until_dropped(&mut ios, &mut f.dropped, 2).await;
    f.io_drop.set(false).await;

    with_timeout(f.nvme.reset_controller_for_test()).await;
    let (register, write) = with_timeout(ios).await;
    assert_reset_aborted(register);
    write.unwrap();

    f.nvme.shutdown().await;
}

/// The AER is re-armed after a reset, so a second Persistent Internal Error
/// triggers a second reset.
#[async_test]
async fn test_reset_rearms_aer(driver: DefaultDriver) {
    let mut f = fixture(&driver, FixtureConfig::default()).await;
    let buf = OwnedRequestBuffers::linear(0, 512, true);
    let buf = buf.buffer(&f.payload_mem);

    for round in 0..2 {
        f.io_drop.set(true).await;
        let mut write =
            Box::pin(
                f.namespace
                    .write(0, round, 1, false, &f.payload_mem, buf.range()),
            );
        until_dropped(&mut write, &mut f.dropped, 1).await;
        f.io_drop.set(false).await;

        // The write only completes if the AER triggers a reset that replays
        // it.
        f.raise_persistent_internal_error().await;
        with_timeout(write).await.unwrap();
    }

    f.nvme.shutdown().await;
}

/// A Persistent Internal Error reported while a reset brings the controller
/// back up (the AER is re-armed as soon as the admin queue resumes) causes
/// another reset once the first one finishes, after which AERs are re-armed.
#[async_test]
async fn test_persistent_internal_error_during_reset(driver: DefaultDriver) {
    let (enable_seen_send, enable_seen) = mesh::oneshot();
    let mut f = fixture(
        &driver,
        FixtureConfig {
            pci_fault: PciFaultConfig::new()
                .with_cc_enable_fault(PciFaultBehavior::Verify(Some(enable_seen_send))),
            // Hold the bring-up until the event has been raised.
            admin_fault: AdminQueueFaultConfig::new().with_submission_queue_fault(
                CommandMatchBuilder::new()
                    .match_cdw0_opcode(AdminOpcode::IDENTIFY.0)
                    .build(),
                AdminQueueFaultBehavior::Delay(Duration::from_millis(200)),
            ),
            ..Default::default()
        },
    )
    .await;
    let buf = OwnedRequestBuffers::linear(0, 512, true);
    let buf = buf.buffer(&f.payload_mem);

    f.io_drop.set(true).await;
    let mut write = Box::pin(
        f.namespace
            .write(0, 0, 1, false, &f.payload_mem, buf.range()),
    );
    until_dropped(&mut write, &mut f.dropped, 1).await;
    f.io_drop.set(false).await;

    // Raise the event once the reset enables the controller again. The
    // controller reports it on the first AER of the bring-up, ahead of the
    // completions the bring-up waits for.
    f.admin_faults.set(true).await;
    let mut reset = Box::pin(f.nvme.reset_controller_for_test());
    match with_timeout(select(enable_seen, &mut reset)).await {
        Either::Left((seen, _)) => seen.unwrap(),
        Either::Right(_) => panic!("reset finished without enabling the controller"),
    }
    let (_, ()) = with_timeout(join(f.raise_persistent_internal_error(), reset)).await;
    f.admin_faults.set(false).await;
    until_reset_count(&driver, &f.nvme, 2).await;
    with_timeout(write).await.unwrap();

    f.raise_persistent_internal_error().await;
    until_reset_count(&driver, &f.nvme, 3).await;
    with_timeout(
        f.namespace
            .write(0, 1, 1, false, &f.payload_mem, buf.range()),
    )
    .await
    .unwrap();

    f.nvme.shutdown().await;
}

/// Waits until the driver has started `n` controller resets in total.
async fn until_reset_count(driver: &DefaultDriver, nvme: &impl Inspect, n: u64) {
    let mut timer = pal_async::timer::PolledTimer::new(driver);
    with_timeout(async {
        loop {
            let mut inspection = inspect::inspect("controller_reset/reset_count", nvme);
            inspection.resolve().await;
            match inspection.results() {
                inspect::Node::Value(inspect::Value {
                    kind: inspect::ValueKind::Unsigned(count),
                    ..
                }) if count >= n => break,
                inspect::Node::Value(_) => {}
                node => panic!("unexpected reset count: {}", node.json()),
            }
            timer.sleep(Duration::from_millis(10)).await;
        }
    })
    .await
}

/// A Persistent Internal Error is handled even while the read of the changed
/// namespace list for an earlier notice never completes. The reset aborts
/// that read.
#[async_test]
async fn test_reset_with_stuck_changed_namespace_read(driver: DefaultDriver) {
    let (log_page_seen_send, log_page_seen) = mesh::oneshot();
    let get_log_page = || {
        CommandMatchBuilder::new()
            .match_cdw0_opcode(AdminOpcode::GET_LOG_PAGE.0)
            .build()
    };
    let mut f = fixture(
        &driver,
        FixtureConfig {
            admin_fault: AdminQueueFaultConfig::new()
                .with_submission_queue_fault(
                    get_log_page(),
                    AdminQueueFaultBehavior::Verify(Some(log_page_seen_send)),
                )
                .with_completion_queue_fault(get_log_page(), AdminQueueFaultBehavior::Drop),
            ..Default::default()
        },
    )
    .await;
    let buf = OwnedRequestBuffers::linear(0, 512, true);
    let buf = buf.buffer(&f.payload_mem);

    // An outstanding write that only completes if the controller is reset.
    f.io_drop.set(true).await;
    let mut write = Box::pin(
        f.namespace
            .write(0, 0, 1, false, &f.payload_mem, buf.range()),
    );
    until_dropped(&mut write, &mut f.dropped, 1).await;
    f.io_drop.set(false).await;

    // A namespace notice, whose changed namespace list read never completes.
    f.admin_faults.set(true).await;
    f.raise_event(
        AsynchronousEventRequestDw0::new()
            .with_event_type(AsynchronousEventType::NOTICE.0)
            .with_information(
                nvme_spec::AsynchronousEventInformationNotice::NAMESPACE_ATTRIBUTE_CHANGED.0,
            )
            .with_log_page_identifier(nvme_spec::LogPageIdentifier::CHANGED_NAMESPACE_LIST.0),
    )
    .await;
    with_timeout(log_page_seen).await.unwrap();

    f.raise_persistent_internal_error().await;
    with_timeout(write).await.unwrap();

    f.admin_faults.set(false).await;
    f.nvme.shutdown().await;
}

/// A reset requested while the driver is creating an I/O queue, and the
/// controller never completes the creation command, still runs. The reset
/// recreates the new queue, which is then used normally.
#[async_test]
async fn test_reset_during_io_queue_creation(driver: DefaultDriver) {
    let (create_seen_send, create_seen) = mesh::oneshot();
    let create_cq = || {
        CommandMatchBuilder::new()
            .match_cdw0_opcode(AdminOpcode::CREATE_IO_COMPLETION_QUEUE.0)
            .build()
    };
    let f = fixture(
        &driver,
        FixtureConfig {
            cpu_count: 2,
            admin_fault: AdminQueueFaultConfig::new()
                .with_submission_queue_fault(
                    create_cq(),
                    AdminQueueFaultBehavior::Verify(Some(create_seen_send)),
                )
                .with_completion_queue_fault(create_cq(), AdminQueueFaultBehavior::Drop),
            ..Default::default()
        },
    )
    .await;
    let mut f = f;
    let buf = OwnedRequestBuffers::linear(0, 512, true);
    let buf = buf.buffer(&f.payload_mem);

    // The first I/O on CPU 1 creates its queue. The controller executes the
    // Create I/O Completion Queue command but never completes it. Command
    // processing does not yield between noticing the command and dropping its
    // completion, so the faults can be deactivated as soon as it is seen.
    f.admin_faults.set(true).await;
    let mut write = Box::pin(
        f.namespace
            .write(1, 0, 1, false, &f.payload_mem, buf.range()),
    );
    match with_timeout(select(create_seen, &mut write)).await {
        Either::Left((seen, _)) => seen.unwrap(),
        Either::Right((r, _)) => panic!("write completed before queue creation: {r:?}"),
    }
    f.admin_faults.set(false).await;

    f.raise_persistent_internal_error().await;
    with_timeout(write).await.unwrap();
    assert_eq!(
        f.nvme.fallback_cpu_count(),
        0,
        "cpu 1 should use the queue created for it"
    );
    with_timeout(
        f.namespace
            .write(1, 1, 1, false, &f.payload_mem, buf.range()),
    )
    .await
    .unwrap();

    f.nvme.shutdown().await;
}

/// If a reset requested while an I/O queue is being created fails because the
/// controller does not stop, the creation command may never complete. The
/// worker stops waiting for it: the new queue is kept (its memory may still
/// be in use) and fails its I/O, and the worker keeps serving requests.
#[async_test]
async fn test_failed_reset_during_io_queue_creation(driver: DefaultDriver) {
    let (create_seen_send, create_seen) = mesh::oneshot();
    let create_cq = || {
        CommandMatchBuilder::new()
            .match_cdw0_opcode(AdminOpcode::CREATE_IO_COMPLETION_QUEUE.0)
            .build()
    };
    let mut f = fixture(
        &driver,
        FixtureConfig {
            cpu_count: 2,
            cap_to: Some(1),
            admin_fault: AdminQueueFaultConfig::new()
                .with_submission_queue_fault(
                    create_cq(),
                    AdminQueueFaultBehavior::Verify(Some(create_seen_send)),
                )
                .with_completion_queue_fault(create_cq(), AdminQueueFaultBehavior::Drop),
            ..Default::default()
        },
    )
    .await;
    let buf = OwnedRequestBuffers::linear(0, 512, true);
    let buf = buf.buffer(&f.payload_mem);

    f.admin_faults.set(true).await;
    let mut write = Box::pin(
        f.namespace
            .write(1, 0, 1, false, &f.payload_mem, buf.range()),
    );
    match with_timeout(select(create_seen, &mut write)).await {
        Either::Left((seen, _)) => seen.unwrap(),
        Either::Right((r, _)) => panic!("write completed before queue creation: {r:?}"),
    }
    f.admin_faults.set(false).await;

    // Keep CSTS.RDY set, so that the reset cannot stop the controller.
    let csts_offset = nvme_spec::Register::CSTS.0 as usize;
    let csts = nvme_spec::Csts::from(f.registers.read_u32(csts_offset));
    *f.mocked_csts.lock() = Some((csts_offset, csts.into()));

    f.raise_persistent_internal_error().await;
    assert_reset_aborted(with_timeout(write).await);
    assert_reset_aborted(
        with_timeout(
            f.namespace
                .write(0, 1, 1, false, &f.payload_mem, buf.range()),
        )
        .await,
    );

    *f.mocked_csts.lock() = None;
    with_timeout(f.nvme.shutdown()).await;
}

/// Opening a namespace does not fail because a reset aborted its Identify
/// Namespace command: the command is retried.
#[async_test]
async fn test_reset_during_namespace_open(driver: DefaultDriver) {
    let (identify_seen_send, identify_seen) = mesh::oneshot();
    let identify = || {
        CommandMatchBuilder::new()
            .match_cdw0_opcode(AdminOpcode::IDENTIFY.0)
            .build()
    };
    let mut f = fixture(
        &driver,
        FixtureConfig {
            admin_fault: AdminQueueFaultConfig::new()
                .with_submission_queue_fault(
                    identify(),
                    AdminQueueFaultBehavior::Verify(Some(identify_seen_send)),
                )
                .with_completion_queue_fault(identify(), AdminQueueFaultBehavior::Drop),
            ..Default::default()
        },
    )
    .await;

    // The controller executes Identify Namespace but never completes it, until
    // a reset aborts it. Command processing does not yield between noticing
    // the command and dropping its completion, so the faults can be
    // deactivated as soon as it is seen.
    f.admin_faults.set(true).await;
    let mut open = Box::pin(f.nvme.namespace(2));
    match with_timeout(select(identify_seen, &mut open)).await {
        Either::Left((seen, _)) => seen.unwrap(),
        Either::Right((r, _)) => panic!("namespace opened before identify: {r:?}"),
    }
    f.admin_faults.set(false).await;

    with_timeout(
        f.async_events
            .call(AsyncEventFault::Raise, persistent_internal_error().into()),
    )
    .await
    .unwrap();
    let namespace = with_timeout(open).await.unwrap();
    drop(namespace);

    f.nvme.shutdown().await;
}

/// Once the reset budget is exhausted, the controller fails: outstanding and
/// new requests complete with an error instead of hanging.
#[async_test]
async fn test_reset_budget_exhausted(driver: DefaultDriver) {
    let mut f = fixture(&driver, FixtureConfig::default()).await;
    let buf = OwnedRequestBuffers::linear(0, 512, true);
    let buf = buf.buffer(&f.payload_mem);

    for lba in 0..reset_limits::BUDGET_RESETS as u64 {
        with_timeout(f.nvme.reset_controller_for_test()).await;
        with_timeout(
            f.namespace
                .write(0, lba, 1, false, &f.payload_mem, buf.range()),
        )
        .await
        .unwrap();
    }

    f.io_drop.set(true).await;
    let mut write = Box::pin(
        f.namespace
            .write(0, 100, 1, false, &f.payload_mem, buf.range()),
    );
    until_dropped(&mut write, &mut f.dropped, 1).await;
    f.io_drop.set(false).await;

    with_timeout(f.nvme.reset_controller_for_test()).await;
    assert_reset_aborted(with_timeout(write).await);
    assert_reset_aborted(
        with_timeout(
            f.namespace
                .write(0, 101, 1, false, &f.payload_mem, buf.range()),
        )
        .await,
    );

    f.nvme.shutdown().await;
}

/// If the controller never reports `CSTS.RDY == 0`, it may still be doing DMA,
/// so outstanding requests stay pending. New requests fail immediately.
#[async_test]
async fn test_reset_controller_does_not_stop(driver: DefaultDriver) {
    let mut f = fixture(
        &driver,
        FixtureConfig {
            cap_to: Some(1),
            ..Default::default()
        },
    )
    .await;
    let buf = OwnedRequestBuffers::linear(0, 512, true);
    let buf = buf.buffer(&f.payload_mem);

    f.io_drop.set(true).await;
    let mut write = Box::pin(
        f.namespace
            .write(0, 0, 1, false, &f.payload_mem, buf.range()),
    );
    until_dropped(&mut write, &mut f.dropped, 1).await;
    f.io_drop.set(false).await;

    // Keep CSTS.RDY set no matter what the driver does.
    let csts_offset = nvme_spec::Register::CSTS.0 as usize;
    let csts = nvme_spec::Csts::from(f.registers.read_u32(csts_offset));
    assert!(csts.rdy());
    *f.mocked_csts.lock() = Some((csts_offset, csts.into()));

    with_timeout(f.nvme.reset_controller_for_test()).await;
    assert!(
        (&mut write).now_or_never().is_none(),
        "outstanding write must stay pending while the controller may still do DMA"
    );
    assert_reset_aborted(
        with_timeout(
            f.namespace
                .write(0, 1, 1, false, &f.payload_mem, buf.range()),
        )
        .await,
    );

    // Shutdown resets the controller, after which the write is released.
    *f.mocked_csts.lock() = None;
    with_timeout(f.nvme.shutdown()).await;
    assert!(matches!(
        with_timeout(write).await,
        Err(RequestError::Gone(_))
    ));
}

/// Resets, both requested directly and by Persistent Internal Errors, while
/// several threads issue I/O and the emulated controller runs each I/O queue
/// on its own thread, so that completions race with the reset pausing and
/// harvesting the queues. Every request succeeds, and every read returns the
/// data last written.
#[async_test]
async fn test_reset_under_concurrent_io(driver: DefaultDriver) {
    const CPUS: u32 = 4;
    const ROUNDS: u64 = 3;
    for round in 0..ROUNDS {
        let mut f = fixture(
            &driver,
            FixtureConfig {
                cpu_count: CPUS,
                drop_opcodes: Vec::new(),
                threaded: true,
                // Without a delay, commands outstanding at a reset have
                // mostly completed by the time the controller stops, and are
                // harvested. With it, most are replayed.
                io_delay: (round > 0).then_some(Duration::from_millis(2)),
                // One round copies I/O through bounce buffers.
                allow_dma: round != 1,
                ..Default::default()
            },
        )
        .await;
        f.io_drop.set(true).await;
        let namespace = Arc::new(f.namespace);
        let stop = Arc::new(AtomicBool::new(false));
        let workers: Vec<_> = (0..CPUS)
            .map(|cpu| {
                let (thread, io_driver) = DefaultPool::spawn_on_thread(format!("io-{cpu}"));
                let task = io_driver.spawn(
                    "io",
                    io_until_stopped(namespace.clone(), f.payload_mem.clone(), cpu, stop.clone()),
                );
                (thread, io_driver, task)
            })
            .collect();

        let mut timer = pal_async::timer::PolledTimer::new(&driver);
        for reset in 1..=reset_limits::BUDGET_RESETS as u64 {
            timer.sleep(Duration::from_millis(20)).await;
            if reset % 2 == 0 {
                f.async_events
                    .call(AsyncEventFault::Raise, persistent_internal_error().into())
                    .await
                    .unwrap();
                until_reset_count(&driver, &f.nvme, reset).await;
            } else {
                with_timeout(f.nvme.reset_controller_for_test()).await;
            }
        }
        timer.sleep(Duration::from_millis(20)).await;
        stop.store(true, Ordering::Relaxed);

        for (thread, io_driver, task) in workers {
            let ios = with_timeout(task).await.unwrap();
            assert!(ios > 0);
            drop(io_driver);
            thread.join().unwrap();
        }
        drop(namespace);
        with_timeout(f.nvme.shutdown()).await;
    }
}

/// Repeatedly writes a pattern unique to `cpu` and each write, of varying
/// size, to a region of the disk used only by `cpu`, and reads it back.
/// Returns the number of writes.
async fn io_until_stopped(
    namespace: Arc<NamespaceHandle>,
    mem: GuestMemory,
    cpu: u32,
    stop: Arc<AtomicBool>,
) -> Result<u64, String> {
    // Up to four pages, so that PRP lists are in use when a reset hits.
    const MAX_BLOCKS: u32 = 32;
    const MAX_LEN: usize = MAX_BLOCKS as usize * 512;
    let write_offset = u64::from(cpu) * 2 * MAX_LEN as u64;
    let read_offset = write_offset + MAX_LEN as u64;
    let mut n = 0u64;
    while !stop.load(Ordering::Relaxed) {
        let blocks = [1, 8, MAX_BLOCKS][n as usize % 3];
        let len = blocks as usize * 512;
        let lba = u64::from(cpu) * 1024 + (n % 16) * u64::from(MAX_BLOCKS);
        // Every 8 bytes identify the CPU, the write, and their position, so
        // that data from another CPU, an earlier write, or another offset
        // (such as a misordered page) is detected.
        let data: Vec<u8> = (0..len as u64 / 8)
            .flat_map(|word| ((u64::from(cpu) << 56) | (n << 16) | word).to_le_bytes())
            .collect();
        mem.write_at(write_offset, &data).unwrap();
        let write_buf = OwnedRequestBuffers::linear(write_offset, len, true);
        namespace
            .write(
                cpu,
                lba,
                blocks,
                false,
                &mem,
                write_buf.buffer(&mem).range(),
            )
            .await
            .map_err(|err| format!("cpu {cpu} write {n} failed: {err:?}"))?;

        mem.fill_at(read_offset, 0, len).unwrap();
        let read_buf = OwnedRequestBuffers::linear(read_offset, len, false);
        namespace
            .read(cpu, lba, blocks, &mem, read_buf.buffer(&mem).range())
            .await
            .map_err(|err| format!("cpu {cpu} read {n} failed: {err:?}"))?;
        let mut read = vec![0; len];
        mem.read_at(read_offset, &mut read).unwrap();
        if read != data {
            return Err(format!("cpu {cpu} read {n} returned the wrong data"));
        }
        n += 1;
    }
    Ok(n)
}

/// A reset while the I/O completion queue has wrapped (its expected phase is
/// 0) replays outstanding I/O, and the queue works afterwards, including
/// after it wraps again over entries posted before the reset.
#[async_test]
async fn test_reset_with_wrapped_completion_queue(driver: DefaultDriver) {
    const OUTSTANDING: u64 = 3;
    let mut f = fixture(&driver, FixtureConfig::default()).await;
    let write_buf = OwnedRequestBuffers::linear(0, 512, true);
    let write_buf = write_buf.buffer(&f.payload_mem);
    let read_buf = OwnedRequestBuffers::linear(4096, 512, true);
    let read_buf = read_buf.buffer(&f.payload_mem);
    let cq_len = u64::from(MAX_CQ_ENTRIES);

    let read_many = async |f: &Fixture, n| {
        for lba in 0..n {
            with_timeout(
                f.namespace
                    .read(0, 1000 + lba, 1, &f.payload_mem, read_buf.range()),
            )
            .await
            .unwrap();
        }
    };

    read_many(&f, cq_len + 10).await;
    assert!(
        !io_cq_phase(&f.nvme).await,
        "completion queue has not wrapped"
    );

    f.payload_mem.write_at(0, &[0x33; 512]).unwrap();
    f.io_drop.set(true).await;
    let mut writes = Box::pin(join_all((0..OUTSTANDING).map(|lba| {
        f.namespace
            .write(0, lba, 1, false, &f.payload_mem, write_buf.range())
    })));
    until_dropped(&mut writes, &mut f.dropped, OUTSTANDING as usize).await;
    f.io_drop.set(false).await;

    with_timeout(f.nvme.reset_controller_for_test()).await;
    for r in with_timeout(writes).await {
        r.unwrap();
    }
    assert!(io_cq_phase(&f.nvme).await, "completion queue was not reset");

    // Wrap again, past the entries posted before the reset.
    read_many(&f, cq_len + 10).await;
    for lba in 0..OUTSTANDING {
        f.payload_mem.write_at(4096, &[0; 512]).unwrap();
        with_timeout(
            f.namespace
                .read(0, lba, 1, &f.payload_mem, read_buf.range()),
        )
        .await
        .unwrap();
        let mut data = [0; 512];
        f.payload_mem.read_at(4096, &mut data).unwrap();
        assert_eq!(data, [0x33; 512]);
    }

    f.nvme.shutdown().await;
}

/// Returns the expected phase of the first I/O queue's completion queue.
async fn io_cq_phase(nvme: &TestDriver) -> bool {
    let mut inspection = inspect::inspect("io/0/queue/cq/phase", nvme);
    with_timeout(inspection.resolve()).await;
    match inspection.results() {
        inspect::Node::Value(inspect::Value {
            kind: inspect::ValueKind::Bool(v),
            ..
        }) => v,
        node => panic!("unexpected phase: {}", node.json()),
    }
}

/// A controller that is slow at every step of a reset, though never slow
/// enough for any single step to time out, is failed once the recovery
/// deadline passes, rather than holding up I/O for as long as it likes.
#[async_test]
async fn test_reset_recovery_deadline(driver: DefaultDriver) {
    const CPUS: u32 = 2;
    // Each queue creation command is slower than nothing but faster than the
    // admin command timeout. Together they take longer than the deadline.
    const DELAY: Duration = Duration::from_millis(1500);
    let create_queue = |opcode: AdminOpcode| {
        CommandMatchBuilder::new()
            .match_cdw0_opcode(opcode.0)
            .build()
    };
    assert!(DELAY < reset_limits::ADMIN_TIMEOUT);
    assert!(DELAY * 2 * CPUS > reset_limits::RECOVERY_DEADLINE);
    let mut f = fixture(
        &driver,
        FixtureConfig {
            cpu_count: CPUS,
            admin_fault: AdminQueueFaultConfig::new()
                .with_submission_queue_fault(
                    create_queue(AdminOpcode::CREATE_IO_COMPLETION_QUEUE),
                    AdminQueueFaultBehavior::Delay(DELAY),
                )
                .with_submission_queue_fault(
                    create_queue(AdminOpcode::CREATE_IO_SUBMISSION_QUEUE),
                    AdminQueueFaultBehavior::Delay(DELAY),
                ),
            ..Default::default()
        },
    )
    .await;
    let buf = OwnedRequestBuffers::linear(0, 512, true);
    let buf = buf.buffer(&f.payload_mem);
    for cpu in 0..CPUS {
        with_timeout(f.namespace.flush(cpu)).await.unwrap();
    }
    assert_eq!(f.nvme.fallback_cpu_count(), 0);

    f.io_drop.set(true).await;
    let mut write = Box::pin(
        f.namespace
            .write(0, 0, 1, false, &f.payload_mem, buf.range()),
    );
    until_dropped(&mut write, &mut f.dropped, 1).await;
    f.io_drop.set(false).await;

    f.admin_faults.set(true).await;
    with_timeout(f.nvme.reset_controller_for_test()).await;
    f.admin_faults.set(false).await;

    // The controller stopped when the deadline passed, so the outstanding
    // write is failed rather than left pending.
    assert_reset_aborted(with_timeout(write).await);
    assert_reset_aborted(
        with_timeout(
            f.namespace
                .write(1, 1, 1, false, &f.payload_mem, buf.range()),
        )
        .await,
    );

    f.nvme.shutdown().await;
}

/// A command that never completes, however often it is replayed, is failed
/// once it reaches the replay limit. Other I/O keeps working.
#[async_test]
async fn test_reset_replay_limit(driver: DefaultDriver) {
    let mut f = fixture(&driver, FixtureConfig::default()).await;
    let buf = OwnedRequestBuffers::linear(0, 512, true);
    let buf = buf.buffer(&f.payload_mem);

    f.io_drop.set(true).await;
    let mut write = Box::pin(
        f.namespace
            .write(0, 0, 1, false, &f.payload_mem, buf.range()),
    );
    until_dropped(&mut write, &mut f.dropped, 1).await;
    for _ in 0..reset_limits::MAX_REPLAYS {
        with_timeout(f.nvme.reset_controller_for_test()).await;
        // Replayed, and dropped again.
        until_dropped(&mut write, &mut f.dropped, 1).await;
    }
    f.io_drop.set(false).await;

    with_timeout(f.nvme.reset_controller_for_test()).await;
    assert_reset_aborted(with_timeout(write).await);
    with_timeout(
        f.namespace
            .write(0, 1, 1, false, &f.payload_mem, buf.range()),
    )
    .await
    .unwrap();

    f.nvme.shutdown().await;
}

/// Shares one [`TestMapper`] between pools, so that a pool can be restored
/// over the same memory as if after servicing.
#[derive(Inspect)]
struct SharedMapper(#[inspect(skip)] Arc<TestMapper>);

impl PoolSource for SharedMapper {
    fn address_bias(&self) -> u64 {
        self.0.address_bias()
    }

    fn file_offset(&self, address: u64) -> u64 {
        self.0.file_offset(address)
    }

    fn mappable(&self) -> MappableRef<'_> {
        self.0.mappable()
    }
}

/// A DMA client whose allocator can be replaced, so that the same emulated
/// device can be handed to a driver restored from a new pool.
#[derive(Inspect)]
struct SwappableDmaClient(#[inspect(skip)] Mutex<Arc<PagePoolAllocator>>);

impl DmaClient for SwappableDmaClient {
    fn allocate_dma_buffer(&self, total_size: usize) -> anyhow::Result<MemoryBlock> {
        self.0.lock().allocate_dma_buffer(total_size)
    }

    fn attach_pending_buffers(&self) -> anyhow::Result<Vec<MemoryBlock>> {
        self.0.lock().attach_pending_buffers()
    }
}

/// A failed controller is saved (keeping its memory across servicing), and
/// the restored driver resets it and resumes I/O.
#[async_test]
async fn test_failed_controller_save_restore(driver: DefaultDriver) {
    save_restore_needing_reset(driver, SavedNeed::ControllerFailed, true).await
}

/// A failed controller restored by a driver with controller reset disabled
/// stays failed: restore succeeds, and requests fail rather than hang.
#[async_test]
async fn test_failed_controller_restore_with_reset_disabled(driver: DefaultDriver) {
    save_restore_needing_reset(driver, SavedNeed::ControllerFailed, false).await
}

/// A controller saved with a requested reset that had not run is reset while
/// restoring, which retires a command whose completion it lost, and resumes
/// I/O.
#[async_test]
async fn test_pending_reset_save_restore(driver: DefaultDriver) {
    save_restore_needing_reset(driver, SavedNeed::ResetPending { running: true }, true).await
}

/// As `test_pending_reset_save_restore`, but the controller has stopped by
/// the time the driver is restored. Restore must not reject it.
#[async_test]
async fn test_pending_reset_restore_with_stopped_controller(driver: DefaultDriver) {
    save_restore_needing_reset(driver, SavedNeed::ResetPending { running: false }, true).await
}

/// A controller saved with a requested reset that had not run, restored by a
/// driver with controller reset disabled, is failed rather than treated as
/// working: requests fail rather than wait forever behind a command whose
/// completion the controller lost.
#[async_test]
async fn test_pending_reset_restore_with_reset_disabled(driver: DefaultDriver) {
    save_restore_needing_reset(driver, SavedNeed::ResetPending { running: true }, false).await
}

/// Why a saved controller needs a reset.
enum SavedNeed {
    /// The controller had failed.
    ControllerFailed,
    /// The controller had requested a reset that had not run. It is still
    /// running at restore, or has stopped.
    ResetPending { running: bool },
}

async fn save_restore_needing_reset(
    driver: DefaultDriver,
    need: SavedNeed,
    reset_on_restore: bool,
) {
    const PAGES: u64 = 4096;
    const POOL_NAME: &str = "nvme_failed_restore";
    let mapper = Arc::new(TestMapper::new(PAGES).unwrap());
    let guest_mem = GuestMemory::new("test", mapper.sparse_mapping());
    let half = PAGES / 2 * 4096;
    let payload_mem = guest_mem.subrange(half, half, false).unwrap();
    let pool_ranges = [MemoryRange::from_4k_gpn_range(0..PAGES / 2)];
    let mut pool = PagePool::new(&pool_ranges, SharedMapper(mapper.clone())).unwrap();
    let dma_client = Arc::new(SwappableDmaClient(Mutex::new(Arc::new(
        pool.allocator(POOL_NAME.into()).unwrap(),
    ))));

    let mut drop_writes = CellUpdater::new(false);
    let (dropped_send, mut dropped) = mesh::channel();
    let driver_source = VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone()));
    let msi_conn = MsiConnection::new();
    let controller = NvmeFaultController::new(
        &driver_source,
        guest_mem,
        &msi_conn.target(),
        &mut ExternallyManagedMmioIntercepts,
        nvme_test::NvmeFaultControllerCaps {
            msix_count: 2,
            max_io_queues: 1,
            subsystem_id: Guid::new_random(),
        },
        FaultConfiguration::new(CellUpdater::new(false).cell()).with_io_queue_fault(
            IoQueueFaultConfig::new(drop_writes.cell()).with_completion_queue_fault(
                CommandMatchBuilder::new()
                    .match_cdw0_opcode(nvm::NvmOpcode::WRITE.0)
                    .build(),
                IoQueueFaultBehavior::Drop(dropped_send),
            ),
        ),
        false,
    );
    controller
        .client()
        .add_namespace(1, disklayer_ram::ram_disk(2 << 20, false).unwrap())
        .await
        .unwrap();
    let device = NvmeTestEmulatedDevice::new(controller, msi_conn, dma_client.clone());
    let mut restored_device = NvmeTestEmulatedDevice {
        device: device.device.clone(),
        mocked_response_u32: Arc::new(Mutex::new(None)),
        mocked_response_u64: Arc::new(Mutex::new(None)),
    };
    let restored_csts = restored_device.mocked_response_u32.clone();

    let mut nvme = NvmeDriver::new(&driver_source, 1, device, false, false, true)
        .await
        .unwrap();
    let namespace = nvme.namespace(1).await.unwrap();
    let buf = OwnedRequestBuffers::linear(0, 512, true);
    let buf = buf.buffer(&payload_mem);
    payload_mem.write_at(0, &[0x22; 512]).unwrap();
    with_timeout(namespace.write(0, 0, 1, false, &payload_mem, buf.range()))
        .await
        .unwrap();

    match need {
        SavedNeed::ControllerFailed => {
            // Exhaust the reset budget so that the controller fails.
            for _ in 0..=reset_limits::BUDGET_RESETS {
                with_timeout(nvme.reset_controller_for_test()).await;
            }
            assert_reset_aborted(
                with_timeout(namespace.write(0, 1, 1, false, &payload_mem, buf.range())).await,
            );
        }
        SavedNeed::ResetPending { .. } => {
            // Keep a write outstanding across servicing: its completion is
            // lost, so only a reset releases the drain after restore.
            drop_writes.set(true).await;
            let mut write = Box::pin(namespace.write(0, 2, 1, false, &payload_mem, buf.range()));
            until_dropped(&mut write, &mut dropped, 1).await;
            drop_writes.set(false).await;
            // In servicing, the old process exits with the write outstanding.
            drop(write);
        }
    }

    // Service: save the driver and the pool, then restore both.
    let mut saved = with_timeout(nvme.save()).await.unwrap();
    match need {
        SavedNeed::ControllerFailed => assert!(saved.worker_data.controller_failed),
        SavedNeed::ResetPending { .. } => {
            // As if a Persistent Internal Error arrived just before save.
            assert!(!saved.worker_data.controller_failed);
            let aer = saved
                .worker_data
                .admin
                .as_mut()
                .unwrap()
                .handler_data
                .aer_handler
                .as_mut()
                .unwrap();
            assert!(!aer.reset_pending);
            aer.reset_pending = true;
        }
    }
    let pool_state = pool.save().unwrap();
    drop(namespace);
    // In servicing, the old process exits without touching the controller.
    // Here, shut the old driver down so that it releases its handle to the
    // emulated controller. That clears CC.EN, which the failed controller
    // already has cleared. A controller with a pending reset that is still
    // running is enabled again (its admin queue registers are unchanged).
    nvme.update_servicing_flags(false);
    with_timeout(nvme.shutdown()).await;
    if matches!(need, SavedNeed::ResetPending { running: true }) {
        let bar0 = restored_device.device.map_bar(0).unwrap();
        let cc_offset = nvme_spec::Register::CC.0 as usize;
        let cc = nvme_spec::Cc::from(bar0.read_u32(cc_offset)).with_en(true);
        bar0.write_u32(cc_offset, cc.into());
        let csts_offset = nvme_spec::Register::CSTS.0 as usize;
        let mut timer = pal_async::timer::PolledTimer::new(&driver);
        with_timeout(async {
            while !nvme_spec::Csts::from(bar0.read_u32(csts_offset)).rdy() {
                timer.sleep(Duration::from_millis(1)).await;
            }
        })
        .await;
    }

    let mut restored_pool = PagePool::new(&pool_ranges, SharedMapper(mapper.clone())).unwrap();
    restored_pool.restore(pool_state).unwrap();
    *dma_client.0.lock() = Arc::new(restored_pool.allocator(POOL_NAME.into()).unwrap());

    if matches!(need, SavedNeed::ControllerFailed) && !reset_on_restore {
        // Model a controller that failed without stopping, which only a reset
        // could recover. (The emulated controller has actually stopped.)
        let csts_offset = nvme_spec::Register::CSTS.0 as usize;
        *restored_csts.lock() = Some((csts_offset, nvme_spec::Csts::new().with_rdy(true).into()));
    }
    let mut nvme = with_timeout(NvmeDriver::restore(
        &driver_source,
        1,
        restored_device,
        &saved,
        false,
        false,
        reset_on_restore,
    ))
    .await
    .unwrap();
    restored_pool.validate_restore(false).unwrap();
    let namespace = nvme.namespace(1).await.unwrap();
    if !reset_on_restore {
        assert_reset_aborted(
            with_timeout(namespace.read(0, 0, 1, &payload_mem, buf.range())).await,
        );
        drop(namespace);
        *restored_csts.lock() = None;
        nvme.update_servicing_flags(false);
        with_timeout(nvme.shutdown()).await;
        return;
    }

    // The restored driver reset the controller (its count starts at zero).
    until_reset_count(&driver, &nvme, 1).await;

    payload_mem.write_at(0, &[0; 512]).unwrap();
    with_timeout(namespace.read(0, 0, 1, &payload_mem, buf.range()))
        .await
        .unwrap();
    let mut data = [0; 512];
    payload_mem.read_at(0, &mut data).unwrap();
    assert_eq!(data, [0x22; 512]);
    with_timeout(namespace.write(0, 1, 1, false, &payload_mem, buf.range()))
        .await
        .unwrap();

    drop(namespace);
    nvme.update_servicing_flags(false);
    with_timeout(nvme.shutdown()).await;
}

/// A save does not wait for commands still waiting to be resubmitted after a
/// reset, since the controller may stop making progress again. Those commands
/// are not on the controller, so they are not saved as outstanding: a restored
/// driver would wait for them forever.
#[async_test]
async fn test_save_with_replay_pending(driver: DefaultDriver) {
    const BATCH: u64 = 200;
    let mut f = fixture(&driver, FixtureConfig::default()).await;
    let write_buf = OwnedRequestBuffers::linear(0, 512, true);
    let write_buf = write_buf.buffer(&f.payload_mem);
    let read_buf = OwnedRequestBuffers::linear(4096, 512, true);
    let read_buf = read_buf.buffer(&f.payload_mem);

    // More outstanding writes than fit in the SQ, as in
    // `test_reset_replays_more_than_sq_capacity`.
    f.io_drop.set(true).await;
    let write = |lba| {
        f.namespace
            .write(0, lba, 1, false, &f.payload_mem, write_buf.range())
    };
    let mut first = Box::pin(join_all((0..BATCH).map(write)));
    until_dropped(&mut first, &mut f.dropped, BATCH as usize).await;
    with_timeout(
        f.namespace
            .read(0, 1000, 1, &f.payload_mem, read_buf.range()),
    )
    .await
    .unwrap();
    let mut second = Box::pin(join_all((BATCH..BATCH * 2).map(write)));
    until_dropped(&mut second, &mut f.dropped, BATCH as usize).await;

    // Completions are still dropped, so the driver never learns that the
    // controller consumed the resubmitted commands. Its SQ stays full, and the
    // remaining commands keep waiting to be resubmitted.
    with_timeout(f.nvme.reset_controller_for_test()).await;
    let saved = with_timeout(f.nvme.save()).await.unwrap();
    let saved_commands: usize = saved
        .worker_data
        .io
        .iter()
        .map(|q| q.queue_data.handler_data.pending_cmds.commands.len())
        .sum();
    assert_eq!(
        saved_commands,
        usize::from(MAX_SQ_ENTRIES) - 1,
        "only the commands resubmitted to the controller are saved as outstanding"
    );

    drop((first, second));
    f.io_drop.set(false).await;
    f.nvme.update_servicing_flags(false);
    with_timeout(f.nvme.shutdown()).await;
}

/// If a reset finds a controller that does not stop, commands still waiting to
/// be resubmitted after an earlier reset are failed, since that reset stopped
/// the controller and it has not seen them since. Only the commands the
/// controller may still be processing stay pending.
#[async_test]
async fn test_reset_controller_does_not_stop_with_replay_pending(driver: DefaultDriver) {
    const BATCH: u64 = 200;
    let mut f = fixture(
        &driver,
        FixtureConfig {
            cap_to: Some(1),
            ..Default::default()
        },
    )
    .await;
    let write_buf = OwnedRequestBuffers::linear(0, 512, true);
    let write_buf = write_buf.buffer(&f.payload_mem);
    let read_buf = OwnedRequestBuffers::linear(4096, 512, true);
    let read_buf = read_buf.buffer(&f.payload_mem);

    // More outstanding writes than fit in the SQ, as in
    // `test_save_with_replay_pending`.
    f.io_drop.set(true).await;
    let write = |lba| {
        Box::pin(
            f.namespace
                .write(0, lba, 1, false, &f.payload_mem, write_buf.range()),
        )
    };
    let mut writes: Vec<_> = (0..BATCH).map(write).collect();
    until_dropped(
        &mut join_all(writes.iter_mut()),
        &mut f.dropped,
        BATCH as usize,
    )
    .await;
    with_timeout(
        f.namespace
            .read(0, 1000, 1, &f.payload_mem, read_buf.range()),
    )
    .await
    .unwrap();
    writes.extend((BATCH..BATCH * 2).map(write));
    until_dropped(
        &mut join_all(writes[BATCH as usize..].iter_mut()),
        &mut f.dropped,
        BATCH as usize,
    )
    .await;

    // The first reset resubmits as many writes as fit in the SQ. Their
    // completions are dropped, so the rest keep waiting to be resubmitted.
    with_timeout(f.nvme.reset_controller_for_test()).await;
    let on_controller = usize::from(MAX_SQ_ENTRIES) - 1;
    until_dropped(
        &mut join_all(writes.iter_mut()),
        &mut f.dropped,
        on_controller,
    )
    .await;

    // The second reset finds a controller that does not stop.
    let csts_offset = nvme_spec::Register::CSTS.0 as usize;
    *f.mocked_csts.lock() = Some((csts_offset, nvme_spec::Csts::new().with_rdy(true).into()));
    with_timeout(f.nvme.reset_controller_for_test()).await;

    let mut pending = 0;
    for write in &mut writes {
        match write.now_or_never() {
            Some(r) => assert_reset_aborted(r),
            None => pending += 1,
        }
    }
    assert_eq!(pending, on_controller);

    *f.mocked_csts.lock() = None;
    f.io_drop.set(false).await;
    with_timeout(f.nvme.shutdown()).await;
}

/// Admin commands sent before a controller reset, but not yet accepted by the
/// paused admin queue, are retired with the abort status. Otherwise they would
/// reach the controller ahead of its bring-up after the reset.
#[async_test]
async fn test_reset_retires_buffered_admin_commands(driver: DefaultDriver) {
    let memory = DeviceTestMemory::new(1024, true, "nvme_buffered_admin");
    let driver_source = VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone()));
    let msi_conn = MsiConnection::new();
    let controller = NvmeFaultController::new(
        &driver_source,
        memory.guest_memory(),
        &msi_conn.target(),
        &mut ExternallyManagedMmioIntercepts,
        nvme_test::NvmeFaultControllerCaps {
            msix_count: 2,
            max_io_queues: 1,
            subsystem_id: Guid::new_random(),
        },
        FaultConfiguration::new(CellUpdater::new(false).cell()),
        false,
    );
    let mut device = NvmeTestEmulatedDevice::new(controller, msi_conn, memory.dma_client());
    let registers = Arc::new(DeviceRegisters::new(Bar0(device.map_bar(0).unwrap())));
    let interrupt = device.map_interrupt(0, 0).unwrap();
    let mut admin = QueuePair::new(
        driver.clone(),
        &device,
        0,
        64,
        64,
        interrupt,
        registers,
        false,
        AdminAerHandler::new_disabled(),
        DrainAfterRestoreBuilder::new_no_drain(),
        false,
    )
    .unwrap();

    admin.pause().await;
    let issuer = admin.issuer().clone();
    let mut command =
        std::pin::pin!(issuer.issue_neither(admin_cmd(AdminOpcode::CREATE_IO_COMPLETION_QUEUE)));
    assert!(
        futures::poll!(command.as_mut()).is_pending(),
        "the paused queue cannot accept the command"
    );

    let stats = admin.prepare_reenable(reset_limits::MAX_REPLAYS);
    assert_eq!(stats.aborted, 1);
    assert_reset_aborted(with_timeout(command).await);

    drop(admin.shutdown().await);
}

/// Commands restored from servicing are retired rather than resubmitted
/// after a reset: their PRPs may point to queue memory that the restored
/// process has since allocated for other I/O. Retiring them still releases
/// the drain-after-restore barrier.
#[async_test]
async fn test_reset_retires_restored_commands(driver: DefaultDriver) {
    let memory = DeviceTestMemory::new(1024, true, "nvme_restored_commands");
    let driver_source = VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone()));
    let msi_conn = MsiConnection::new();
    let controller = NvmeFaultController::new(
        &driver_source,
        memory.guest_memory(),
        &msi_conn.target(),
        &mut ExternallyManagedMmioIntercepts,
        nvme_test::NvmeFaultControllerCaps {
            msix_count: 2,
            max_io_queues: 1,
            subsystem_id: Guid::new_random(),
        },
        FaultConfiguration::new(CellUpdater::new(false).cell()),
        false,
    );
    let mut device = NvmeTestEmulatedDevice::new(controller, msi_conn, memory.dma_client());
    let registers = Arc::new(DeviceRegisters::new(Bar0(device.map_bar(0).unwrap())));

    // A command pending on an I/O queue at save. The controller is not
    // enabled, so the command never completes.
    let interrupt = device.map_interrupt(1, 0).unwrap();
    let queue = QueuePair::new(
        driver.clone(),
        &device,
        1,
        64,
        64,
        interrupt,
        registers.clone(),
        false,
        NoOpAerHandler,
        DrainAfterRestoreBuilder::new_no_drain(),
        false,
    )
    .unwrap();
    let issuer = queue.issuer().clone();
    let mut flush = std::pin::pin!(issuer.issue_neither(spec::Command {
        cdw0: spec::Cdw0::new().with_opcode(nvm::NvmOpcode::FLUSH.0),
        nsid: 1,
        ..FromZeros::new_zeroed()
    }));
    assert!(futures::poll!(flush.as_mut()).is_pending());
    let saved = with_timeout(queue.save()).await.unwrap();
    assert_eq!(saved.handler_data.pending_cmds.commands.len(), 1);

    let mem = memory
        .dma_client()
        .allocate_dma_buffer(saved.mem_len)
        .unwrap();
    let drain = DrainAfterRestoreBuilder::new(1, "test".into());
    let mut restored = QueuePair::restore(
        driver.clone(),
        device.map_interrupt(1, 0).unwrap(),
        registers,
        mem,
        "test",
        &saved,
        false,
        NoOpAerHandler,
        drain.new_draining(),
        false,
    )
    .unwrap();

    restored.pause().await;
    let stats = restored.prepare_reenable(reset_limits::MAX_REPLAYS);
    assert_eq!(stats.replayed, 0);
    assert_eq!(stats.aborted, 1);
    assert!(drain.is_drain_complete());

    drop(restored.shutdown().await);
    drop(queue.shutdown().await);
}

/// A request to a queue that failed while the controller may still be running
/// never writes the queue's memory. After servicing, the restored driver's
/// page allocator considers free the pages that commands from before
/// servicing may still use, such as a bounce buffer the controller is still
/// reading.
#[async_test]
async fn test_failed_queue_does_not_touch_queue_memory(driver: DefaultDriver) {
    const PAGES: u64 = 256;
    let memory = DeviceTestMemory::new(PAGES, false, "nvme_failed_queue_memory");
    let driver_source = VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone()));
    let msi_conn = MsiConnection::new();
    let controller = NvmeFaultController::new(
        &driver_source,
        memory.guest_memory(),
        &msi_conn.target(),
        &mut ExternallyManagedMmioIntercepts,
        nvme_test::NvmeFaultControllerCaps {
            msix_count: 2,
            max_io_queues: 1,
            subsystem_id: Guid::new_random(),
        },
        FaultConfiguration::new(CellUpdater::new(false).cell()),
        false,
    );
    let mut device = NvmeTestEmulatedDevice::new(controller, msi_conn, memory.dma_client());
    let registers = Arc::new(DeviceRegisters::new(Bar0(device.map_bar(0).unwrap())));
    let interrupt = device.map_interrupt(1, 0).unwrap();
    let mut queue = QueuePair::new(
        driver.clone(),
        &device,
        1,
        64,
        64,
        interrupt,
        registers,
        false,
        NoOpAerHandler,
        DrainAfterRestoreBuilder::new_no_drain(),
        false,
    )
    .unwrap();

    // Fail the queue as a restored driver does for a controller that may
    // still be running.
    queue.pause().await;
    queue.fail(false);
    queue.resume();

    // The payload memory is not accessible to the device, so a write would
    // copy it through a bounce buffer from the queue's pool.
    const PATTERN: u8 = 0xb7;
    let payload = memory.payload_mem();
    payload.write_at(0, &[PATTERN; 4096]).unwrap();
    let buf = OwnedRequestBuffers::linear(0, 4096, true);
    assert_reset_aborted(
        with_timeout(queue.issuer().issue_external(
            spec::Command {
                cdw0: spec::Cdw0::new().with_opcode(nvm::NvmOpcode::WRITE.0),
                nsid: 1,
                ..FromZeros::new_zeroed()
            },
            &payload,
            buf.buffer(&payload).range(),
        ))
        .await,
    );

    // The device-accessible half of memory holds the queue memory.
    let mut dma_mem = vec![0; (PAGES / 2 * 4096) as usize];
    memory.guest_memory().read_at(0, &mut dma_mem).unwrap();
    assert!(
        !dma_mem
            .chunks_exact(64)
            .any(|chunk| chunk.iter().all(|&b| b == PATTERN)),
        "a request to the failed queue wrote the queue's memory"
    );

    drop(queue.shutdown().await);
}

/// If the controller fails without stopping, outstanding requests keep their
/// pages from the queue's pool, since the controller may still use them. New
/// requests that need pages from the exhausted pool fail instead of waiting
/// for pages that are never freed.
#[async_test]
async fn test_failed_controller_with_exhausted_page_pool(driver: DefaultDriver) {
    // Each write spans 3 pages, so it needs a PRP list page from the queue's
    // pool, which has 64 pages.
    const WRITES: usize = 64;
    const BLOCKS: u32 = 24;
    let mut f = fixture(
        &driver,
        FixtureConfig {
            cap_to: Some(1),
            ..Default::default()
        },
    )
    .await;
    let buf = OwnedRequestBuffers::linear(0, BLOCKS as usize * 512, true);
    let buf = buf.buffer(&f.payload_mem);

    f.io_drop.set(true).await;
    let write = |lba| {
        f.namespace
            .write(0, lba, BLOCKS, false, &f.payload_mem, buf.range())
    };
    let mut outstanding = Box::pin(join_all((0..WRITES as u64).map(|i| write(i * 64))));
    until_dropped(&mut outstanding, &mut f.dropped, WRITES).await;
    let mut waiting = Box::pin(write(10_000));
    assert!(
        futures::poll!(waiting.as_mut()).is_pending(),
        "the write waits for a page"
    );

    // Keep CSTS.RDY set, so that the reset cannot stop the controller.
    let csts_offset = nvme_spec::Register::CSTS.0 as usize;
    let csts = nvme_spec::Csts::from(f.registers.read_u32(csts_offset));
    *f.mocked_csts.lock() = Some((csts_offset, csts.into()));
    with_timeout(f.nvme.reset_controller_for_test()).await;

    assert_reset_aborted(with_timeout(waiting).await);
    assert_reset_aborted(with_timeout(write(20_000)).await);

    f.io_drop.set(false).await;
    *f.mocked_csts.lock() = None;
    with_timeout(f.nvme.shutdown()).await;
    drop(outstanding);
}

/// A save handled right after a command was written to the SQ, before the
/// queue would otherwise ring the doorbell, hands the command to the
/// controller first. Otherwise the restored driver would submit a command
/// whose PRP list or bounce buffer belonged to the previous process.
#[async_test]
async fn test_save_rings_sq_doorbell(driver: DefaultDriver) {
    let memory = DeviceTestMemory::new(1024, true, "nvme_save_doorbell");
    let driver_source = VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone()));
    let msi_conn = MsiConnection::new();
    let controller = NvmeFaultController::new(
        &driver_source,
        memory.guest_memory(),
        &msi_conn.target(),
        &mut ExternallyManagedMmioIntercepts,
        nvme_test::NvmeFaultControllerCaps {
            msix_count: 2,
            max_io_queues: 1,
            subsystem_id: Guid::new_random(),
        },
        FaultConfiguration::new(CellUpdater::new(false).cell()),
        false,
    );
    let mut device = NvmeTestEmulatedDevice::new(controller, msi_conn, memory.dma_client());
    let registers = Arc::new(DeviceRegisters::new(Bar0(device.map_bar(0).unwrap())));
    let interrupt = device.map_interrupt(1, 0).unwrap();
    let mut queue = QueuePair::new(
        driver.clone(),
        &device,
        1,
        64,
        64,
        interrupt,
        registers,
        false,
        NoOpAerHandler,
        DrainAfterRestoreBuilder::new_no_drain(),
        false,
    )
    .unwrap();

    // Buffer a command and then a save before the queue handler runs. The
    // handler writes the command to the SQ and then handles the save. (The
    // resumed handler does not run until this single-threaded test yields.)
    queue.pause().await;
    let issuer = queue.issuer().clone();
    let mut flush = std::pin::pin!(issuer.issue_neither(spec::Command {
        cdw0: spec::Cdw0::new().with_opcode(nvm::NvmOpcode::FLUSH.0),
        nsid: 1,
        ..FromZeros::new_zeroed()
    }));
    assert!(futures::poll!(flush.as_mut()).is_pending());
    queue.resume();
    let saved = with_timeout(queue.save()).await.unwrap();

    let sq = &saved.handler_data.sq_state;
    assert_eq!(saved.handler_data.pending_cmds.commands.len(), 1);
    assert_eq!(sq.tail, 1);
    assert_eq!(
        sq.committed_tail, sq.tail,
        "saved with the doorbell not rung"
    );

    drop(queue.shutdown().await);
}

/// If an admin command times out while bringing the controller back up after
/// a reset, the controller is failed. Requests outstanding at the reset are
/// completed if the controller can be stopped, and new requests fail rather
/// than hang.
#[async_test]
async fn test_bring_up_admin_timeout_controller_stops(driver: DefaultDriver) {
    bring_up_admin_timeout(driver, true).await
}

/// As above, but the controller cannot be stopped after the timeout. The
/// timed-out command's memory is kept, since the controller may still use it.
/// I/O outstanding at the reset is still completed: the controller dropped it
/// when it first stopped, and the I/O queues were never resumed. New requests
/// fail rather than hang.
#[async_test]
async fn test_bring_up_admin_timeout_controller_does_not_stop(driver: DefaultDriver) {
    bring_up_admin_timeout(driver, false).await
}

async fn bring_up_admin_timeout(driver: DefaultDriver, controller_stops: bool) {
    let (identify_seen_send, identify_seen) = mesh::oneshot();
    let identify = || {
        CommandMatchBuilder::new()
            .match_cdw0_opcode(AdminOpcode::IDENTIFY.0)
            .build()
    };
    let mut f = fixture(
        &driver,
        FixtureConfig {
            cap_to: Some(1),
            admin_fault: AdminQueueFaultConfig::new()
                .with_submission_queue_fault(
                    identify(),
                    AdminQueueFaultBehavior::Verify(Some(identify_seen_send)),
                )
                .with_completion_queue_fault(identify(), AdminQueueFaultBehavior::Drop),
            ..Default::default()
        },
    )
    .await;
    let buf = OwnedRequestBuffers::linear(0, 512, true);
    let buf = buf.buffer(&f.payload_mem);

    // A write outstanding at the reset.
    f.io_drop.set(true).await;
    let mut write = Box::pin(
        f.namespace
            .write(0, 0, 1, false, &f.payload_mem, buf.range()),
    );
    until_dropped(&mut write, &mut f.dropped, 1).await;
    f.io_drop.set(false).await;

    let admin_free_before = admin_free_pages(&f.nvme).await;

    // The reset brings the controller back up, but never gets a completion
    // for its Identify Controller command.
    f.admin_faults.set(true).await;
    let mut reset = Box::pin(f.nvme.reset_controller_for_test());
    match with_timeout(select(identify_seen, &mut reset)).await {
        Either::Left((seen, _)) => seen.unwrap(),
        Either::Right(_) => panic!("reset finished without identifying the controller"),
    }
    if !controller_stops {
        // From now on, the controller keeps reporting CSTS.RDY.
        let csts_offset = nvme_spec::Register::CSTS.0 as usize;
        *f.mocked_csts.lock() = Some((csts_offset, nvme_spec::Csts::new().with_rdy(true).into()));
    }
    with_timeout(reset).await;
    f.admin_faults.set(false).await;

    // The timed-out Identify stays pending, with its memory, unless the
    // controller stopped. (A re-armed AER may be pending alongside it.)
    let mut inspection = inspect::inspect("admin/commands/commands", &f.nvme);
    with_timeout(inspection.resolve()).await;
    let pending_opcodes = pending_admin_opcodes(&inspection.results());
    let identify = AdminOpcode::IDENTIFY.0 as u64;
    assert_eq!(
        pending_opcodes.contains(&identify),
        !controller_stops,
        "pending admin opcodes: {pending_opcodes:?}"
    );
    // Its data page stays allocated, so that it is never reused while the
    // controller may still write to it.
    assert_eq!(
        admin_free_pages(&f.nvme).await,
        admin_free_before - usize::from(!controller_stops)
    );

    assert_reset_aborted(with_timeout(write).await);
    assert_reset_aborted(
        with_timeout(
            f.namespace
                .write(0, 1, 1, false, &f.payload_mem, buf.range()),
        )
        .await,
    );
    // Admin commands, such as opening another namespace, fail too.
    assert!(with_timeout(f.nvme.namespace(2)).await.is_err());

    *f.mocked_csts.lock() = None;
    with_timeout(f.nvme.shutdown()).await;
}

/// A Persistent Internal Error reported while the Identify Controller command
/// of the driver's initialization is stuck fails initialization rather than
/// hanging, since the worker cannot reset the controller yet. Loading the
/// driver again recovers.
#[async_test]
async fn test_persistent_internal_error_during_init(driver: DefaultDriver) {
    let (identify_seen_send, identify_seen) = mesh::oneshot();
    let identify = || {
        CommandMatchBuilder::new()
            .match_cdw0_opcode(AdminOpcode::IDENTIFY.0)
            .build()
    };
    let mut d = test_device(
        &driver,
        FixtureConfig {
            admin_fault: AdminQueueFaultConfig::new()
                .with_submission_queue_fault(
                    identify(),
                    AdminQueueFaultBehavior::Verify(Some(identify_seen_send)),
                )
                .with_completion_queue_fault(identify(), AdminQueueFaultBehavior::Drop),
            ..Default::default()
        },
    )
    .await;

    d.admin_faults.set(true).await;
    let mut init = Box::pin(NvmeDriver::new(
        &d.driver_source,
        d.cpu_count,
        d.device(),
        false,
        false,
        true,
    ));
    match with_timeout(select(identify_seen, &mut init)).await {
        Either::Left((seen, _)) => seen.unwrap(),
        Either::Right(_) => panic!("initialization finished without identifying the controller"),
    }
    let (raised, init) = with_timeout(join(
        d.async_events
            .call(AsyncEventFault::Raise, persistent_internal_error().into()),
        init,
    ))
    .await;
    raised.unwrap();
    let Err(err) = init else {
        panic!("initialization succeeded without an Identify Controller completion");
    };
    assert!(
        format!("{err:#}").contains("needs a reset"),
        "unexpected error: {err:#}"
    );
    d.admin_faults.set(false).await;

    let f = fixture_with_device(d).await;
    let buf = OwnedRequestBuffers::linear(0, 512, true);
    let buf = buf.buffer(&f.payload_mem);
    with_timeout(
        f.namespace
            .write(0, 0, 1, false, &f.payload_mem, buf.range()),
    )
    .await
    .unwrap();
    with_timeout(f.nvme.shutdown()).await;
}

/// Controller reset is never enabled for a fused keepalive device, even if
/// requested: such a device must not receive admin commands after a servicing
/// restore, and a reset issues them. A reset request is ignored.
#[async_test]
async fn test_no_reset_for_fused_keepalive_device(driver: DefaultDriver) {
    let d = test_device(&driver, FixtureConfig::default()).await;
    let mut nvme = with_timeout(NvmeDriver::new(
        &d.driver_source,
        d.cpu_count,
        d.device(),
        false,
        true,
        true,
    ))
    .await
    .unwrap();
    let mut inspection = inspect::inspect("controller_reset/enabled", &nvme);
    with_timeout(inspection.resolve()).await;
    assert!(
        matches!(
            inspection.results(),
            inspect::Node::Value(inspect::Value {
                kind: inspect::ValueKind::Bool(false),
                ..
            })
        ),
        "controller reset enabled for a fused keepalive device"
    );

    with_timeout(nvme.reset_controller_for_test()).await;
    let mut inspection = inspect::inspect("controller_reset/reset_count", &nvme);
    with_timeout(inspection.resolve()).await;
    assert!(matches!(
        inspection.results(),
        inspect::Node::Value(inspect::Value {
            kind: inspect::ValueKind::Unsigned(0),
            ..
        })
    ));

    let namespace = with_timeout(nvme.namespace(1)).await.unwrap();
    let buf = OwnedRequestBuffers::linear(0, 512, true);
    with_timeout(namespace.write(
        0,
        0,
        1,
        false,
        &d.payload_mem,
        buf.buffer(&d.payload_mem).range(),
    ))
    .await
    .unwrap();
    drop(namespace);
    with_timeout(nvme.shutdown()).await;
}

/// If a reset requested while initialization creates the first I/O queue
/// fails the controller, initialization fails rather than returning a driver
/// for a failed controller, so that loading the driver can be retried.
#[async_test]
async fn test_failed_reset_during_init_fails_init(driver: DefaultDriver) {
    let (create_cq_seen_send, create_cq_seen) = mesh::oneshot();
    let create_cq = || {
        CommandMatchBuilder::new()
            .match_cdw0_opcode(AdminOpcode::CREATE_IO_COMPLETION_QUEUE.0)
            .build()
    };
    // Every Create I/O Completion Queue command is stuck: the one creating
    // the first queue, and the one recreating it during the reset, which
    // times out and fails the controller.
    let mut d = test_device(
        &driver,
        FixtureConfig {
            admin_fault: AdminQueueFaultConfig::new()
                .with_submission_queue_fault(
                    create_cq(),
                    AdminQueueFaultBehavior::Verify(Some(create_cq_seen_send)),
                )
                .with_completion_queue_fault(create_cq(), AdminQueueFaultBehavior::Drop),
            ..Default::default()
        },
    )
    .await;

    d.admin_faults.set(true).await;
    let mut init = Box::pin(NvmeDriver::new(
        &d.driver_source,
        d.cpu_count,
        d.device(),
        false,
        false,
        true,
    ));
    match with_timeout(select(create_cq_seen, &mut init)).await {
        Either::Left((seen, _)) => seen.unwrap(),
        Either::Right(_) => panic!("initialization finished without creating an I/O queue"),
    }
    let (raised, init) = with_timeout(join(
        d.async_events
            .call(AsyncEventFault::Raise, persistent_internal_error().into()),
        init,
    ))
    .await;
    raised.unwrap();
    assert!(
        init.is_err(),
        "initialization succeeded with a failed controller"
    );
    d.admin_faults.set(false).await;

    let f = fixture_with_device(d).await;
    let buf = OwnedRequestBuffers::linear(0, 512, true);
    let buf = buf.buffer(&f.payload_mem);
    with_timeout(
        f.namespace
            .write(0, 0, 1, false, &f.payload_mem, buf.range()),
    )
    .await
    .unwrap();
    with_timeout(f.nvme.shutdown()).await;
}

/// Returns the number of free pages in the admin queue's page allocator.
async fn admin_free_pages(nvme: &TestDriver) -> usize {
    let mut inspection = inspect::inspect("alloc/free", nvme.admin_issuer_for_test());
    with_timeout(inspection.resolve()).await;
    match inspection.results() {
        inspect::Node::Value(inspect::Value {
            kind: inspect::ValueKind::Unsigned(v),
            ..
        }) => v as usize,
        node => panic!("unexpected free page count: {}", node.json()),
    }
}

/// Returns the opcodes of the commands in an inspected pending command table.
fn pending_admin_opcodes(node: &inspect::Node) -> Vec<u64> {
    fn child<'a>(node: &'a inspect::Node, name: &str) -> &'a inspect::Node {
        match node {
            inspect::Node::Dir(entries) => {
                &entries
                    .iter()
                    .find(|e| e.name == name)
                    .unwrap_or_else(|| panic!("missing {name}: {}", node.json()))
                    .node
            }
            node => panic!("expected a directory: {}", node.json()),
        }
    }
    let inspect::Node::Dir(entries) = node else {
        panic!("expected a directory: {}", node.json());
    };
    entries
        .iter()
        .map(|e| {
            let opcode = child(child(&e.node, "command"), "cdw0");
            match child(opcode, "opcode") {
                inspect::Node::Value(inspect::Value {
                    kind: inspect::ValueKind::Unsigned(v),
                    ..
                }) => *v,
                node => panic!("unexpected opcode: {}", node.json()),
            }
        })
        .collect()
}
