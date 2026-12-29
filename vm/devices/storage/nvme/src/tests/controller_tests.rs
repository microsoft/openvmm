// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::test_helpers::TestNvmeMmioRegistration;
use crate::AddNamespaceError;
use crate::BAR0_LEN;
use crate::MAX_NSID;
use crate::NvmeController;
use crate::NvmeControllerCaps;
use crate::PAGE_SIZE64;
use crate::prp::PrpRange;
use crate::spec;
use crate::spec::nvm;
use crate::tests::test_helpers::read_completion_from_queue;
use crate::tests::test_helpers::test_memory;
use crate::tests::test_helpers::write_command_to_queue;
use chipset_device::mmio::MmioIntercept;
use chipset_device::pci::ByteEnabledDwordRead;
use chipset_device::pci::ByteEnabledDwordWrite;
use chipset_device::pci::PciConfigSpace;
use disk_backend::Disk;
use disk_prwrap::DiskWithReservations;
use disklayer_ram::ram_disk;
use guestmem::GuestMemory;
use guid::Guid;
use pal_async::DefaultDriver;
use pal_async::async_test;
use pci_core::bus_range::AssignedBusRange;
use pci_core::dma::DmaTarget;
use pci_core::msi::MsiConnection;
use pci_core::test_helpers::TestPciInterruptController;
use user_driver::backoff::Backoff;
use vmcore::device_state::ChangeDeviceState;
use vmcore::vm_task::SingleDriverBackend;
use vmcore::vm_task::VmTaskDriverSource;
use zerocopy::FromZeros;
use zerocopy::IntoBytes;

fn instantiate_controller(
    driver: DefaultDriver,
    gm: &GuestMemory,
    int_controller: Option<&TestPciInterruptController>,
) -> NvmeController {
    instantiate_controller_with_subsystem_id(driver, gm, int_controller, Guid::new_random())
}

/// Variant that pins the controller's subsystem_id so tests can predict
/// fields derived from it (e.g. the Identify Controller Serial Number).
fn instantiate_controller_with_subsystem_id(
    driver: DefaultDriver,
    gm: &GuestMemory,
    int_controller: Option<&TestPciInterruptController>,
    subsystem_id: Guid,
) -> NvmeController {
    let mut mmio_reg = TestNvmeMmioRegistration {};
    let vm_task_driver = &VmTaskDriverSource::new(SingleDriverBackend::new(driver));
    let msi_conn = MsiConnection::new();
    let dma_target = DmaTarget::new(AssignedBusRange::new(), 0, gm.clone(), &msi_conn);
    let controller = NvmeController::new(
        vm_task_driver,
        &dma_target,
        &mut mmio_reg,
        NvmeControllerCaps {
            msix_count: 64,
            max_io_queues: 64,
            subsystem_id,
        },
    );

    if let Some(intc) = int_controller {
        msi_conn.connect(intc.signal_msi());
    }
    controller
}

#[async_test]
async fn teardown_closes_namespace_requests_with_live_client(driver: DefaultDriver) {
    let controller = instantiate_controller(driver, &test_memory(), None);
    let client = controller.client();
    client
        .add_namespace(1, ram_disk(1 << 20, false).unwrap())
        .await
        .unwrap();
    controller.teardown().await;
    assert!(client.remove_namespace(1).await.is_err());
    assert!(matches!(
        client
            .add_namespace(1, ram_disk(1 << 20, false).unwrap())
            .await,
        Err(AddNamespaceError::ControllerStopped(_))
    ));
}

fn write_msix_table_entry(
    controller: &mut NvmeController,
    table_index: u16,
    address: u64,
    data: u32,
    masked: bool,
) {
    // This code works by writing to MMIO space, as if all the BARs are squished together.
    // The first BAR is of length DOORBELLS.end.  The MSI-X table comes after that.
    let mmio_address = BAR0_LEN + (table_index as u64 * 16);
    let mut data_control = data as u64;
    if masked {
        data_control |= 1u64 << 32;
    }
    controller
        .mmio_write(mmio_address, address.as_bytes())
        .unwrap();
    controller
        .mmio_write(mmio_address + 8, data_control.as_bytes())
        .unwrap();
}

pub async fn wait_for_msi(
    driver: DefaultDriver,
    intc: &TestPciInterruptController,
    timeout_in_milliseconds: u32,
    expected_address: u64,
    expected_data: u32,
) {
    let wait_periods = timeout_in_milliseconds / 10;
    let mut backoff = Backoff::new(&driver);

    for _i in 0..wait_periods {
        let int = intc.get_next_interrupt();
        if let Some(int_inner) = int {
            assert_eq!(int_inner.0, expected_address);
            assert_eq!(int_inner.1, expected_data);
            return;
        }

        backoff.back_off().await;
    }

    // Should never drop off the end, here.
    panic!();
}

pub async fn instantiate_and_build_admin_queue(
    acq_buffer: &PrpRange,
    acq_entries: u32,
    asq_buffer: &PrpRange,
    asq_entries: u32,
    trigger_interrupt: bool,
    int_controller: Option<&TestPciInterruptController>,
    driver: DefaultDriver,
    gm: &GuestMemory,
) -> NvmeController {
    let nvmec = instantiate_controller(driver.clone(), gm, int_controller);
    build_admin_queue_for_controller(
        nvmec,
        acq_buffer,
        acq_entries,
        asq_buffer,
        asq_entries,
        trigger_interrupt,
        driver,
    )
    .await
}

/// Same as [`instantiate_and_build_admin_queue`] but takes an
/// already-built controller. Useful when the test needs to control
/// fields of [`NvmeControllerCaps`] (e.g. a fixed `subsystem_id`).
async fn build_admin_queue_for_controller(
    mut nvmec: NvmeController,
    acq_buffer: &PrpRange,
    acq_entries: u32,
    asq_buffer: &PrpRange,
    asq_entries: u32,
    trigger_interrupt: bool,
    driver: DefaultDriver,
) -> NvmeController {
    // Set the BARs.
    nvmec
        .pci_cfg_write(0x10, ByteEnabledDwordWrite::with_all_bytes_enabled(0))
        .unwrap();
    nvmec
        .pci_cfg_write(
            0x20,
            ByteEnabledDwordWrite::with_all_bytes_enabled(BAR0_LEN as u32),
        )
        .unwrap();

    // Find the MSI-X cap struct.
    let mut cfg_dword = 0;
    nvmec
        .pci_cfg_read(
            0x34,
            ByteEnabledDwordRead::with_all_bytes_enabled(&mut cfg_dword),
        )
        .unwrap();
    cfg_dword &= 0xff;
    loop {
        // Read a cap struct header and pull out the fields.
        let mut cap_header = 0;
        nvmec
            .pci_cfg_read(
                cfg_dword as u16,
                ByteEnabledDwordRead::with_all_bytes_enabled(&mut cap_header),
            )
            .unwrap();
        if cap_header & 0xff == 0x11 {
            // Read the table BIR and offset.
            let mut table_loc = 0;
            nvmec
                .pci_cfg_read(
                    cfg_dword as u16 + 4,
                    ByteEnabledDwordRead::with_all_bytes_enabled(&mut table_loc),
                )
                .unwrap();
            // Code in other places assumes that the MSI-X table is at the beginning
            // of BAR 4.  If this becomes a fluid concept, capture the values
            // here and use them, rather than just asserting on them.
            assert_eq!(table_loc & 0x7, 4);
            assert_eq!(table_loc >> 3, 0);

            // Found MSI-X, enable it.
            nvmec
                .pci_cfg_write(
                    cfg_dword as u16,
                    ByteEnabledDwordWrite::with_all_bytes_enabled(0x80000000),
                )
                .unwrap();
            break;
        }
        // Isolate the ptr to the next cap struct.
        cfg_dword = (cap_header >> 8) & 0xff;
        if cfg_dword == 0 {
            // Hit the end.
            panic!();
        }
    }

    // Turn on MMIO access by writing to the Command register in config space.  Enable
    // MMIO and DMA.
    nvmec
        .pci_cfg_write(4, ByteEnabledDwordWrite::with_all_bytes_enabled(6))
        .unwrap();

    // Set the ACQ base.
    let base = acq_buffer.range().gpns()[0] * PAGE_SIZE64;
    nvmec.write_bar0(0x30, base.as_bytes()).unwrap();

    // Set ASQ base.
    let base = asq_buffer.range().gpns()[0] * PAGE_SIZE64;
    nvmec.write_bar0(0x28, base.as_bytes()).unwrap();

    // Set AQA.
    let aqa: u32 = (asq_entries - 1) | ((acq_entries - 1) << 16);
    nvmec.write_bar0(0x24, aqa.as_bytes()).unwrap();

    // Set MSI-X table entry for the admin queue.
    write_msix_table_entry(&mut nvmec, 0, 0xfeed0000, 0x1111, !trigger_interrupt);

    let mut backoff = Backoff::new(&driver);

    // Enable the controller.
    let mut dword = 0u32;
    nvmec.read_bar0(0x14, dword.as_mut_bytes()).unwrap();
    dword |= 1;
    nvmec.write_bar0(0x14, dword.as_bytes()).unwrap();
    backoff.back_off().await;
    nvmec.read_bar0(0x14, dword.as_mut_bytes()).unwrap();
    assert!(dword & 1 != 0);

    // Read CSTS
    let mut ready = false;
    for _i in 0..5 {
        nvmec.read_bar0(0x1c, dword.as_mut_bytes()).unwrap();
        let csts = spec::Csts::from(dword);
        assert_eq!(csts.cfs(), false);
        if csts.rdy() {
            ready = true;
            break;
        }
        backoff.back_off().await;
    }
    assert!(ready);
    nvmec
}

#[async_test]
async fn test_basic_registers(driver: DefaultDriver) {
    let gm = test_memory();
    let mut nvmec = instantiate_controller(driver, &gm, None);
    let mut dword = 0u32;

    // Read controller caps, version.
    nvmec.read_bar0(0, dword.as_mut_bytes()).unwrap();
    assert_eq!(dword, 0xFF0100FF);
    let mut qword = 0u64;
    nvmec.read_bar0(0, qword.as_mut_bytes()).unwrap();
    assert_eq!(qword, 0x20FF0100FF);
    nvmec.read_bar0(8, dword.as_mut_bytes()).unwrap();
    assert_eq!(dword, 0x20000);

    // Read ACQ and write it back, see that it sticks.
    nvmec.read_bar0(0x30, qword.as_mut_bytes()).unwrap();
    assert_eq!(qword, 0);
    qword = 0x1000;
    nvmec.write_bar0(0x30, qword.as_bytes()).unwrap();
    nvmec.read_bar0(0x30, qword.as_mut_bytes()).unwrap();
    assert_eq!(qword, 0x1000);
}

#[async_test]
async fn test_invalid_configuration(driver: DefaultDriver) {
    let gm = test_memory();
    let mut nvmec = instantiate_controller(driver, &gm, None);
    let mut dword = 0u32;
    nvmec.read_bar0(0x14, dword.as_mut_bytes()).unwrap();
    // Set MPS to some disallowed value
    dword |= 0x380;
    nvmec.write_bar0(0x14, dword.as_bytes()).unwrap();
    // Read CSTS, expect fatal error
    nvmec.read_bar0(0x1c, dword.as_mut_bytes()).unwrap();
    assert!(dword & 2 != 0);
}

#[async_test]
async fn test_enable_controller(driver: DefaultDriver) {
    let gm = test_memory();
    let mut nvmec = instantiate_controller(driver, &gm, None);

    // Set the ACQ base to 0x1000 and the ASQ base to 0x2000.
    let mut qword = 0x1000;
    nvmec.write_bar0(0x30, qword.as_bytes()).unwrap();
    qword = 0x2000;
    nvmec.write_bar0(0x28, qword.as_bytes()).unwrap();

    // Set the queues so that they have four entries apiece.
    let mut dword = 0x30003;
    nvmec.write_bar0(0x24, dword.as_bytes()).unwrap();

    // Enable the controller.
    nvmec.read_bar0(0x14, dword.as_mut_bytes()).unwrap();
    dword |= 1;
    nvmec.write_bar0(0x14, dword.as_bytes()).unwrap();
    nvmec.read_bar0(0x14, dword.as_mut_bytes()).unwrap();
    assert!(dword & 1 != 0);

    // Read CSTS
    nvmec.read_bar0(0x1c, dword.as_mut_bytes()).unwrap();
    assert!(dword & 2 == 0);
}

#[async_test]
async fn test_multi_page_admin_queues(driver: DefaultDriver) {
    let gm = test_memory();
    let mut nvmec = instantiate_controller(driver, &gm, None);

    // Set the ACQ base to 0x1000 and the ASQ base to 0x3000.
    let mut qword = 0x1000;
    nvmec.write_bar0(0x30, qword.as_bytes()).unwrap();
    qword = 0x3000;
    nvmec.write_bar0(0x28, qword.as_bytes()).unwrap();

    // Set the queues so that they have 512 entries apiece.
    let mut dword = 0x1ff01ff;
    nvmec.write_bar0(0x24, dword.as_bytes()).unwrap();

    // Enable the controller.
    nvmec.read_bar0(0x14, dword.as_mut_bytes()).unwrap();
    dword |= 1;
    nvmec.write_bar0(0x14, dword.as_bytes()).unwrap();
    nvmec.read_bar0(0x14, dword.as_mut_bytes()).unwrap();
    assert!(dword & 1 != 0);

    // Read CSTS
    nvmec.read_bar0(0x1c, dword.as_mut_bytes()).unwrap();
    assert!(dword & 2 == 0);
}

#[async_test]
async fn test_send_identify(driver: DefaultDriver) {
    let dm1 = PrpRange::new(vec![0], 0, PAGE_SIZE64).unwrap();
    let dm2 = PrpRange::new(vec![0x1000], 0, PAGE_SIZE64).unwrap();
    let gm = test_memory();
    let int_controller = TestPciInterruptController::new();

    // Build a controller with 64 entries in the admin queue (just so that the ASQ fits in one page).
    let mut nvmec = instantiate_and_build_admin_queue(
        &dm1,
        64,
        &dm2,
        64,
        true,
        Some(&int_controller),
        driver.clone(),
        &gm,
    )
    .await;

    // There should be no MSI-X triggered at this point.
    let next_int = int_controller.get_next_interrupt();
    assert!(next_int.is_none());

    // Construct an admin queue command into the first entry in the ASQ, which is at 0x1000 in the "test memory".
    let mut entry = spec::Command::new_zeroed();
    entry.cdw0.set_opcode(spec::AdminOpcode::IDENTIFY.0);
    let cdw10 = spec::Cdw10Identify::new().with_cns(spec::Cns::CONTROLLER.0);
    entry.cdw10 = u32::from(cdw10);
    entry.dptr[0] = 1;

    write_command_to_queue(&gm, &dm2, 0, &entry);

    // Ring the admin queue doorbell.
    nvmec.write_bar0(0x1000, 1u32.as_bytes()).unwrap();

    wait_for_msi(driver.clone(), &int_controller, 1000, 0xfeed0000, 0x1111).await;

    let cqe = read_completion_from_queue(&gm, &dm1, 0);
    assert_eq!(cqe.status.status(), spec::Status::SUCCESS.0);
}

// =============================================================================
// Regression tests for the I/O worker `io_count` accounting.
//
// Each I/O queue worker (one per I/O CQ) tracks `sq.io_count` — the number of
// dispatched I/Os that have not yet been credited back. Every dispatched I/O
// must increment exactly once and decrement exactly once over its lifetime,
// regardless of whether the completion is posted directly to the CQ or first
// queued in `state.completions` (because the CQ was full) and posted later.
// Two failure modes have historically lived in this code:
//
//   * Inline completions for commands targeting an invalid namespace are
//     synthesized without incrementing `io_count`. If the decrement path
//     decrements anyway, `io_count` underflows and panics.
//
//   * Dispatched I/Os that hit a full CQ get re-queued in `state.completions`
//     and drained later as `Event::CompletionReady`. If the decrement is
//     skipped for that drain path, `io_count` leaks; after enough leaks it
//     exceeds `MAX_IO_QUEUE_DEPTH` and the SQ is permanently throttled.
//
// The tests below exercise both shapes through the real `NvmeController`.

/// Helper: create an I/O completion queue and an I/O submission queue bound
/// to it via admin commands, draining the admin completions as it goes.
/// Returns the next free admin slot.
#[expect(clippy::too_many_arguments)]
async fn create_io_queue_pair(
    nvmec: &mut NvmeController,
    gm: &GuestMemory,
    admin_cq_buf: &PrpRange,
    admin_sq_buf: &PrpRange,
    int_controller: &TestPciInterruptController,
    driver: DefaultDriver,
    starting_admin_slot: u32,
    qid: u16,
    cq_gpa: u64,
    sq_gpa: u64,
    cq_qsize_z: u16,
    sq_qsize_z: u16,
    cq_iv: u16,
) -> u32 {
    let mut admin_slot = starting_admin_slot;

    // CREATE_IO_COMPLETION_QUEUE
    let mut command = spec::Command::new_zeroed();
    command
        .cdw0
        .set_opcode(spec::AdminOpcode::CREATE_IO_COMPLETION_QUEUE.0);
    command.cdw10 = spec::Cdw10CreateIoQueue::new()
        .with_qid(qid)
        .with_qsize_z(cq_qsize_z)
        .into();
    command.cdw11 = spec::Cdw11CreateIoCompletionQueue::new()
        .with_pc(true)
        .with_ien(true)
        .with_iv(cq_iv)
        .into();
    command.dptr[0] = cq_gpa;
    command.cdw0.set_cid(0xc100 + qid);

    write_command_to_queue(gm, admin_sq_buf, admin_slot as usize, &command);
    nvmec
        .write_bar0(0x1000, (admin_slot + 1).as_bytes())
        .unwrap();
    wait_for_msi(driver.clone(), int_controller, 1000, 0xfeed0000, 0x1111).await;
    let cqe = read_completion_from_queue(gm, admin_cq_buf, admin_slot as usize);
    assert_eq!(cqe.status.status(), spec::Status::SUCCESS.0);
    assert_eq!(cqe.cid, 0xc100 + qid);
    admin_slot += 1;

    // CREATE_IO_SUBMISSION_QUEUE bound to the CQ just created.
    let mut command = spec::Command::new_zeroed();
    command
        .cdw0
        .set_opcode(spec::AdminOpcode::CREATE_IO_SUBMISSION_QUEUE.0);
    command.cdw10 = spec::Cdw10CreateIoQueue::new()
        .with_qid(qid)
        .with_qsize_z(sq_qsize_z)
        .into();
    command.cdw11 = spec::Cdw11CreateIoSubmissionQueue::new()
        .with_pc(true)
        .with_qprio(0)
        .with_cqid(qid)
        .into();
    command.dptr[0] = sq_gpa;
    command.cdw0.set_cid(0xc200 + qid);

    write_command_to_queue(gm, admin_sq_buf, admin_slot as usize, &command);
    nvmec
        .write_bar0(0x1000, (admin_slot + 1).as_bytes())
        .unwrap();
    wait_for_msi(driver.clone(), int_controller, 1000, 0xfeed0000, 0x1111).await;
    let cqe = read_completion_from_queue(gm, admin_cq_buf, admin_slot as usize);
    assert_eq!(cqe.status.status(), spec::Status::SUCCESS.0);
    assert_eq!(cqe.cid, 0xc200 + qid);
    admin_slot + 1
}

/// Doorbell offset for SQ `qid`. NVMe doorbell stride is 4 bytes and the
/// admin SQ is at offset `0x1000`; SQ `qid` is at `0x1000 + (2*qid)*4`.
const fn sq_db(qid: u16) -> u64 {
    0x1000 + (2 * qid as u64) * 4
}

/// Doorbell offset for CQ `qid`. CQ `qid` is at `0x1000 + (2*qid + 1)*4`.
const fn cq_db(qid: u16) -> u64 {
    0x1000 + (2 * qid as u64 + 1) * 4
}

/// Smoke test: an I/O command targeting a non-existent namespace must
/// complete with INVALID_NAMESPACE_OR_FORMAT instead of panicking.
///
/// The original bug here was an unconditional `sq.io_count -= 1` at the
/// bottom of the I/O worker loop, which underflowed because the inline
/// invalid-namespace completion never incremented `io_count`.
#[async_test]
async fn test_io_command_invalid_namespace(driver: DefaultDriver) {
    let admin_cq_buf = PrpRange::new(vec![0], 0, PAGE_SIZE64).unwrap();
    let admin_sq_buf = PrpRange::new(vec![0x1000], 0, PAGE_SIZE64).unwrap();
    let gm = test_memory();
    let int_controller = TestPciInterruptController::new();

    let mut nvmec = instantiate_and_build_admin_queue(
        &admin_cq_buf,
        64,
        &admin_sq_buf,
        64,
        true,
        Some(&int_controller),
        driver.clone(),
        &gm,
    )
    .await;

    // Set up MSI-X for the I/O CQ (vector 1).
    write_msix_table_entry(&mut nvmec, 1, 0xfeed0000, 0x2222, false);

    let io_cq_gpa: u64 = 0x4000;
    let io_sq_gpa: u64 = 0x5000;
    let _admin_slot = create_io_queue_pair(
        &mut nvmec,
        &gm,
        &admin_cq_buf,
        &admin_sq_buf,
        &int_controller,
        driver.clone(),
        0,
        /* qid = */ 1,
        io_cq_gpa,
        io_sq_gpa,
        /* cq_qsize_z = */ 16,
        /* sq_qsize_z = */ 16,
        /* cq_iv = */ 1,
    )
    .await;

    // Send a READ to NSID=0xFFFF (no namespaces are attached, so any NSID
    // is invalid).
    let mut io_cmd = spec::Command::new_zeroed();
    io_cmd.cdw0.set_opcode(nvm::NvmOpcode::READ.0);
    io_cmd.cdw0.set_cid(42);
    io_cmd.nsid = 0xFFFF;

    let io_sq_buf = PrpRange::new(vec![io_sq_gpa], 0, PAGE_SIZE64).unwrap();
    let io_cq_buf = PrpRange::new(vec![io_cq_gpa], 0, PAGE_SIZE64).unwrap();
    write_command_to_queue(&gm, &io_sq_buf, 0, &io_cmd);
    nvmec.write_bar0(sq_db(1), 1u32.as_bytes()).unwrap();

    wait_for_msi(driver.clone(), &int_controller, 1000, 0xfeed0000, 0x2222).await;

    let cqe = read_completion_from_queue(&gm, &io_cq_buf, 0);
    assert_eq!(cqe.cid, 42);
    assert_eq!(
        cqe.status.status(),
        spec::Status::INVALID_NAMESPACE_OR_FORMAT.0,
        "command to invalid namespace should return INVALID_NAMESPACE_OR_FORMAT"
    );
}

/// An I/O command answers each kind of NSID with the status NVMe Base 2.1
/// gives it: an invalid NSID (0h, above NN) Invalid Namespace or Format, an
/// inactive one Invalid Field in Command (section 3.2.1.5), for a read and a
/// Flush alike. The broadcast FFFFFFFFh answers by opcode: Invalid Namespace
/// or Format for a Flush (Flush Behavior 10b, section 7.2), Invalid Field in
/// Command for anything else (Figure 92). That includes the reserved opcode
/// 03h, which the attached namespace answers Invalid Command Opcode: the NSID
/// is checked before the opcode. Every NSID answer sets Do Not Retry; the
/// opcode refusal and the successes do not.
///
/// The rows to the attached namespace run last on the same SQ, so the rows
/// above cannot pass by refusing every NSID or every Flush.
#[async_test]
async fn test_io_command_status_per_nsid(driver: DefaultDriver) {
    let admin_cq_buf = PrpRange::new(vec![0], 0, PAGE_SIZE64).unwrap();
    let admin_sq_buf = PrpRange::new(vec![0x1000], 0, PAGE_SIZE64).unwrap();
    let gm = test_memory();
    let int_controller = TestPciInterruptController::new();

    let mut nvmec = instantiate_and_build_admin_queue(
        &admin_cq_buf,
        64,
        &admin_sq_buf,
        64,
        true,
        Some(&int_controller),
        driver.clone(),
        &gm,
    )
    .await;

    let disk = ram_disk(1 << 20, /* read_only = */ false).unwrap();
    nvmec.client().add_namespace(1, disk).await.unwrap();

    write_msix_table_entry(&mut nvmec, 1, 0xfeed0000, 0x2222, false);

    let io_cq_gpa: u64 = 0x4000;
    let io_sq_gpa: u64 = 0x5000;
    let read_buf_gpa: u64 = 0x8000;
    let _admin_slot = create_io_queue_pair(
        &mut nvmec,
        &gm,
        &admin_cq_buf,
        &admin_sq_buf,
        &int_controller,
        driver.clone(),
        0,
        /* qid = */ 1,
        io_cq_gpa,
        io_sq_gpa,
        /* cq_qsize_z = */ 16,
        /* sq_qsize_z = */ 16,
        /* cq_iv = */ 1,
    )
    .await;
    let io_sq_buf = PrpRange::new(vec![io_sq_gpa], 0, PAGE_SIZE64).unwrap();
    let io_cq_buf = PrpRange::new(vec![io_cq_gpa], 0, PAGE_SIZE64).unwrap();

    struct Row {
        what: &'static str,
        opcode: nvm::NvmOpcode,
        nsid: u32,
        status: spec::Status,
        dnr: bool,
    }
    let rows = [
        Row {
            what: "read, NSID 0h",
            opcode: nvm::NvmOpcode::READ,
            nsid: 0,
            status: spec::Status::INVALID_NAMESPACE_OR_FORMAT,
            dnr: true,
        },
        Row {
            what: "flush, NSID 0h",
            opcode: nvm::NvmOpcode::FLUSH,
            nsid: 0,
            status: spec::Status::INVALID_NAMESPACE_OR_FORMAT,
            dnr: true,
        },
        Row {
            what: "read, inactive NSID",
            opcode: nvm::NvmOpcode::READ,
            nsid: 2,
            status: spec::Status::INVALID_FIELD_IN_COMMAND,
            dnr: true,
        },
        Row {
            what: "flush, inactive NSID",
            opcode: nvm::NvmOpcode::FLUSH,
            nsid: 2,
            status: spec::Status::INVALID_FIELD_IN_COMMAND,
            dnr: true,
        },
        Row {
            what: "read, NSID NN (inactive)",
            opcode: nvm::NvmOpcode::READ,
            nsid: MAX_NSID,
            status: spec::Status::INVALID_FIELD_IN_COMMAND,
            dnr: true,
        },
        Row {
            what: "read, NSID above NN",
            opcode: nvm::NvmOpcode::READ,
            nsid: MAX_NSID + 1,
            status: spec::Status::INVALID_NAMESPACE_OR_FORMAT,
            dnr: true,
        },
        Row {
            what: "read, NSID FFFFFFFFh",
            opcode: nvm::NvmOpcode::READ,
            nsid: 0xffff_ffff,
            status: spec::Status::INVALID_FIELD_IN_COMMAND,
            dnr: true,
        },
        Row {
            what: "flush, NSID FFFFFFFFh",
            opcode: nvm::NvmOpcode::FLUSH,
            nsid: 0xffff_ffff,
            status: spec::Status::INVALID_NAMESPACE_OR_FORMAT,
            dnr: true,
        },
        Row {
            what: "opcode 03h, NSID FFFFFFFFh",
            opcode: nvm::NvmOpcode(0x03),
            nsid: 0xffff_ffff,
            status: spec::Status::INVALID_FIELD_IN_COMMAND,
            dnr: true,
        },
        Row {
            what: "opcode 03h, attached NSID",
            opcode: nvm::NvmOpcode(0x03),
            nsid: 1,
            status: spec::Status::INVALID_COMMAND_OPCODE,
            dnr: false,
        },
        Row {
            what: "read, attached NSID",
            opcode: nvm::NvmOpcode::READ,
            nsid: 1,
            status: spec::Status::SUCCESS,
            dnr: false,
        },
        Row {
            what: "flush, attached NSID",
            opcode: nvm::NvmOpcode::FLUSH,
            nsid: 1,
            status: spec::Status::SUCCESS,
            dnr: false,
        },
    ];
    for (slot, row) in rows.iter().enumerate() {
        let cid = 0x900 + slot as u16;
        let mut command = spec::Command::new_zeroed();
        command.cdw0.set_opcode(row.opcode.0);
        command.cdw0.set_cid(cid);
        command.nsid = row.nsid;
        // One block from LBA 0 for the read (NLB is zero-based); a Flush
        // ignores it.
        command.dptr[0] = read_buf_gpa;
        write_command_to_queue(&gm, &io_sq_buf, slot, &command);
        nvmec
            .write_bar0(sq_db(1), (slot as u32 + 1).as_bytes())
            .unwrap();
        wait_for_msi(driver.clone(), &int_controller, 1000, 0xfeed0000, 0x2222).await;

        let cqe = read_completion_from_queue(&gm, &io_cq_buf, slot);
        assert_eq!(cqe.cid, cid, "{}: completion for another command", row.what);
        assert_eq!(
            cqe.status.status(),
            row.status.0,
            "{}: expected {:?}",
            row.what,
            row.status
        );
        assert_eq!(cqe.status.dnr(), row.dnr, "{}: DNR", row.what);
    }
}

/// Regression test: when multiple invalid-namespace inline completions are
/// queued in `state.completions` (because the CQ is full) and the SQ is then
/// deleted before they drain, `delete_sq` must not decrement `io_count` for
/// them — those completions never incremented it.
///
/// Pre-fix, `delete_sq` unconditionally decremented `io_count` for every
/// queued completion belonging to the SQ being deleted. Because inline
/// invalid-namespace completions never incremented `io_count`, this
/// underflowed (the worker had `io_count == 0`) and panicked. The panic
/// killed the admin worker task, so the DELETE_SQ completion would never
/// be posted and this test would time out waiting for its admin MSI.
#[async_test]
async fn test_invalid_namespace_queued_then_delete_sq(driver: DefaultDriver) {
    let admin_cq_buf = PrpRange::new(vec![0], 0, PAGE_SIZE64).unwrap();
    let admin_sq_buf = PrpRange::new(vec![0x1000], 0, PAGE_SIZE64).unwrap();
    let gm = test_memory();
    let int_controller = TestPciInterruptController::new();

    let mut nvmec = instantiate_and_build_admin_queue(
        &admin_cq_buf,
        64,
        &admin_sq_buf,
        64,
        true,
        Some(&int_controller),
        driver.clone(),
        &gm,
    )
    .await;

    // Set up MSI-X for the I/O CQ (vector 1).
    write_msix_table_entry(&mut nvmec, 1, 0xfeed0000, 0x2222, false);

    // Create a tiny I/O CQ (qsize_z=1 → 2 entries, only 1 usable before
    // `cq.write` returns `Ok(false)` and pushes onto `state.completions`),
    // and a comfortably-sized I/O SQ.
    let io_cq_gpa: u64 = 0x4000;
    let io_sq_gpa: u64 = 0x5000;
    let mut admin_slot = create_io_queue_pair(
        &mut nvmec,
        &gm,
        &admin_cq_buf,
        &admin_sq_buf,
        &int_controller,
        driver.clone(),
        0,
        /* qid = */ 1,
        io_cq_gpa,
        io_sq_gpa,
        /* cq_qsize_z = */ 1,
        /* sq_qsize_z = */ 16,
        /* cq_iv = */ 1,
    )
    .await;

    let io_sq_buf = PrpRange::new(vec![io_sq_gpa], 0, PAGE_SIZE64).unwrap();

    // Submit four invalid-NS READs without consuming any CQ completions.
    // The first one fills the CQ; the remaining three are queued in
    // `state.completions` with `decrement_io_count: false`.
    for i in 0..4u16 {
        let mut io_cmd = spec::Command::new_zeroed();
        io_cmd.cdw0.set_opcode(nvm::NvmOpcode::READ.0);
        io_cmd.cdw0.set_cid(100 + i);
        io_cmd.nsid = 0xFFFF; // invalid
        write_command_to_queue(&gm, &io_sq_buf, i as usize, &io_cmd);
    }
    nvmec.write_bar0(sq_db(1), 4u32.as_bytes()).unwrap();

    // Wait for the single CQ slot to be filled (the first interrupt), so we
    // know the worker has had a chance to process the SQ entries and queue
    // the rest in `state.completions`. (We deliberately do *not* bump the
    // CQ head doorbell — leaving the queued completions in place for
    // `delete_sq` to encounter.)
    wait_for_msi(driver.clone(), &int_controller, 1000, 0xfeed0000, 0x2222).await;
    // Let the worker finish queueing the rest before we issue DELETE_SQ.
    let mut backoff = Backoff::new(&driver);
    backoff.back_off().await;

    // DELETE_IO_SUBMISSION_QUEUE for our SQ. Pre-fix, `delete_sq` would
    // panic on `sq.io_count -= 1` while retaining `state.completions`
    // (io_count was zero throughout because invalid-NS never increments
    // it). The admin worker would die and we'd never see this completion.
    let mut command = spec::Command::new_zeroed();
    command
        .cdw0
        .set_opcode(spec::AdminOpcode::DELETE_IO_SUBMISSION_QUEUE.0);
    command.cdw10 = spec::Cdw10DeleteIoQueue::new().with_qid(1).into();
    command.cdw0.set_cid(50);
    write_command_to_queue(&gm, &admin_sq_buf, admin_slot as usize, &command);
    nvmec
        .write_bar0(0x1000, (admin_slot + 1).as_bytes())
        .unwrap();

    // We expect the admin completion for DELETE_SQ to come back. If the
    // worker panicked, this will time out.
    wait_for_msi(driver.clone(), &int_controller, 5000, 0xfeed0000, 0x1111).await;
    let cqe = read_completion_from_queue(&gm, &admin_cq_buf, admin_slot as usize);
    assert_eq!(
        cqe.status.status(),
        spec::Status::SUCCESS.0,
        "DELETE_SQ should complete cleanly even with inline invalid-NS \
         completions queued in state.completions"
    );
    assert_eq!(cqe.cid, 50);
    admin_slot += 1;

    // Sanity check: the controller is still healthy enough to accept
    // another admin command (a panicked admin worker would not respond).
    let mut command = spec::Command::new_zeroed();
    command.cdw0.set_opcode(spec::AdminOpcode::IDENTIFY.0);
    command.cdw10 = u32::from(spec::Cdw10Identify::new().with_cns(spec::Cns::CONTROLLER.0));
    command.dptr[0] = 0x6000;
    command.cdw0.set_cid(51);
    write_command_to_queue(&gm, &admin_sq_buf, admin_slot as usize, &command);
    nvmec
        .write_bar0(0x1000, (admin_slot + 1).as_bytes())
        .unwrap();
    wait_for_msi(driver.clone(), &int_controller, 1000, 0xfeed0000, 0x1111).await;
    let cqe = read_completion_from_queue(&gm, &admin_cq_buf, admin_slot as usize);
    assert_eq!(cqe.status.status(), spec::Status::SUCCESS.0);
    assert_eq!(cqe.cid, 51);
}

/// Regression test: dispatched I/Os whose completion hits a full CQ are
/// re-queued in `state.completions`. When drained later as
/// `Event::CompletionReady`, the dispatch-side `io_count += 1` must still
/// be balanced by a `-= 1`; otherwise `io_count` leaks and eventually
/// exceeds `MAX_IO_QUEUE_DEPTH`, permanently throttling the SQ.
///
/// Setup: a 2-entry I/O CQ (one usable slot) and a 16-entry SQ filled
/// with FLUSH commands against a ram-disk-backed namespace. With the
/// tiny CQ, dispatched completions almost immediately back up into
/// `state.completions`. With a working accounting scheme, the worker
/// drains all 16 as the test bumps the CQ head doorbell. With a broken
/// scheme, only the first ~9 dispatch and complete; the remaining SQ
/// entries are abandoned because `io_count` stays at `MAX_IO_QUEUE_DEPTH`,
/// and waiting for those completions times out.
#[async_test]
async fn test_full_cq_does_not_leak_io_count(driver: DefaultDriver) {
    let admin_cq_buf = PrpRange::new(vec![0], 0, PAGE_SIZE64).unwrap();
    let admin_sq_buf = PrpRange::new(vec![0x1000], 0, PAGE_SIZE64).unwrap();
    let gm = test_memory();
    let int_controller = TestPciInterruptController::new();

    let mut nvmec = instantiate_and_build_admin_queue(
        &admin_cq_buf,
        64,
        &admin_sq_buf,
        64,
        true,
        Some(&int_controller),
        driver.clone(),
        &gm,
    )
    .await;

    // Attach a 1 MiB ram disk as nsid=1 so FLUSHes on it actually exercise
    // the dispatched-I/O code path (rather than the inline invalid-NS
    // path). FLUSH on a ram disk is effectively a no-op, so it completes
    // quickly and predictably.
    let disk = ram_disk(1 << 20, /* read_only = */ false).unwrap();
    nvmec.client().add_namespace(1, disk).await.unwrap();

    // Set up MSI-X for the I/O CQ (vector 1).
    write_msix_table_entry(&mut nvmec, 1, 0xfeed0000, 0x2222, false);

    // Tiny CQ (qsize_z=1 → 2 entries, capacity 1), generous SQ.
    let io_cq_gpa: u64 = 0x4000;
    let io_sq_gpa: u64 = 0x5000;
    let _admin_slot = create_io_queue_pair(
        &mut nvmec,
        &gm,
        &admin_cq_buf,
        &admin_sq_buf,
        &int_controller,
        driver.clone(),
        0,
        /* qid = */ 1,
        io_cq_gpa,
        io_sq_gpa,
        /* cq_qsize_z = */ 1,
        /* sq_qsize_z = */ 31,
        /* cq_iv = */ 1,
    )
    .await;

    let io_sq_buf = PrpRange::new(vec![io_sq_gpa], 0, PAGE_SIZE64).unwrap();
    let io_cq_buf = PrpRange::new(vec![io_cq_gpa], 0, PAGE_SIZE64).unwrap();

    // Submit 16 FLUSH commands. With CQ capacity 1, the worker can only
    // post one completion directly; the rest must be queued in
    // `state.completions` and drained as we bump the CQ head doorbell.
    const N: u16 = 16;
    for i in 0..N {
        let mut io_cmd = spec::Command::new_zeroed();
        io_cmd.cdw0.set_opcode(nvm::NvmOpcode::FLUSH.0);
        io_cmd.cdw0.set_cid(200 + i);
        io_cmd.nsid = 1;
        write_command_to_queue(&gm, &io_sq_buf, i as usize, &io_cmd);
    }
    nvmec.write_bar0(sq_db(1), (N as u32).as_bytes()).unwrap();

    // Drain all N completions. Each iteration: wait for the next CQ MSI,
    // read the entry at the current CQ slot, bump the CQ head doorbell to
    // free the slot. The worker must refill the slot from
    // `state.completions` (and dispatch more SQ entries as its `io_count`
    // drops below `MAX_IO_QUEUE_DEPTH`). With a leaking `io_count`, the
    // SQ stalls and not all N will arrive.
    let mut received = std::collections::BTreeSet::new();
    for i in 0..N as usize {
        // CQ has 2 slots (qsize_z=1 → len 2), so the producer's tail
        // alternates between slots 0 and 1 as it wraps.
        let slot = i % 2;
        wait_for_msi(driver.clone(), &int_controller, 5000, 0xfeed0000, 0x2222).await;
        let cqe = read_completion_from_queue(&gm, &io_cq_buf, slot);
        assert_eq!(
            cqe.status.status(),
            spec::Status::SUCCESS.0,
            "FLUSH #{} (cid={}) returned status {:#x}",
            i,
            cqe.cid,
            cqe.status.status()
        );
        assert!(
            received.insert(cqe.cid),
            "duplicate completion for cid {}",
            cqe.cid
        );
        // Advance the head doorbell past the slot we just consumed.
        let new_head = (((i + 1) % 2) as u32).to_le();
        nvmec.write_bar0(cq_db(1), new_head.as_bytes()).unwrap();
    }

    // Every submitted command must have completed exactly once.
    let expected: std::collections::BTreeSet<u16> = (200..200 + N).collect();
    assert_eq!(
        received, expected,
        "missing FLUSH completions — likely io_count leak throttled the SQ"
    );
}

/// Regression test: Identify Controller must report a Serial Number
/// derived from the configured NVM subsystem identifier
/// (`subsystem_id`) rather than the historical hard-coded
/// `"SN: 000001          "` literal.
///
/// NVMe defines SN as a per-NVM-subsystem field (Base section 4.7.1 /
/// Identify Controller Figure 328); collapsing every emulated
/// controller's SN to the same literal value defeats host-side
/// subsystem-identity tracking and unique-id derivation. This test
/// exercises the actual IDENTIFY_CONTROLLER admin command end-to-end
/// and verifies the SN bytes in the guest-memory response match the
/// expected derived value.
#[async_test]
async fn test_identify_controller_serial_number_is_derived(driver: DefaultDriver) {
    let acq_buf = PrpRange::new(vec![0], 0, PAGE_SIZE64).unwrap();
    let asq_buf = PrpRange::new(vec![0x1000], 0, PAGE_SIZE64).unwrap();
    let gm = test_memory();
    let int_controller = TestPciInterruptController::new();

    // Pick a fixed subsystem_id so we can compute the expected SN.
    let subsystem_id = Guid {
        data1: 0x0001_0203,
        data2: 0x0405,
        data3: 0x0607,
        data4: [0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f],
    };
    let nvmec = instantiate_controller_with_subsystem_id(
        driver.clone(),
        &gm,
        Some(&int_controller),
        subsystem_id,
    );
    let mut nvmec =
        build_admin_queue_for_controller(nvmec, &acq_buf, 64, &asq_buf, 64, true, driver.clone())
            .await;

    // Place the Identify Controller response in a dedicated page so we
    // can read it back as a typed structure. Page 0 = CQ, page 1 = SQ,
    // page 2 (GPA 0x2000) is free.
    const IDENTIFY_DATA_GPA: u64 = 0x2000;

    let mut cmd = spec::Command::new_zeroed();
    cmd.cdw0.set_opcode(spec::AdminOpcode::IDENTIFY.0);
    cmd.cdw0.set_cid(901);
    cmd.cdw10 = u32::from(spec::Cdw10Identify::new().with_cns(spec::Cns::CONTROLLER.0));
    cmd.dptr[0] = IDENTIFY_DATA_GPA;
    write_command_to_queue(&gm, &asq_buf, 0, &cmd);
    nvmec.write_bar0(0x1000, 1u32.as_bytes()).unwrap();

    wait_for_msi(driver.clone(), &int_controller, 1000, 0xfeed0000, 0x1111).await;
    let cqe = read_completion_from_queue(&gm, &acq_buf, 0);
    assert_eq!(cqe.cid, 901);
    assert_eq!(cqe.status.status(), spec::Status::SUCCESS.0);

    // Read the Identify Controller response back out of guest memory and
    // check the SN bytes (field offset 4..24, length 20).
    let identify: spec::IdentifyController = gm.read_plain(IDENTIFY_DATA_GPA).unwrap();
    // Expected SN: first 10 bytes of SHA-256(subsystem_id) rendered as
    // 20 lowercase ASCII hex chars. For the GUID configured above, the
    // 16-byte SHA-256 input is [03, 02, 01, 00, 05, 04, 07, 06, 08, 09,
    // 0a, 0b, 0c, 0d, 0e, 0f] (little-endian for data1/data2/data3, raw
    // for data4); the first 10 bytes of its digest are 66 68 18 c7 e8 2e
    // a3 bc 29 2b, hex-encoded to "666818c7e82ea3bc292b".
    let expected_sn: [u8; 20] = *b"666818c7e82ea3bc292b";
    let actual_sn: [u8; 20] = identify.sn.into();
    assert_eq!(
        actual_sn, expected_sn,
        "Identify Controller SN must be derived from subsystem_id, not the \
         legacy hard-coded literal"
    );
    // Defense in depth: explicitly verify we are not regressing to the
    // old hard-coded value.
    assert_ne!(actual_sn, *b"SN: 000001          ");
}

/// Regression test for the Asynchronous Event Configuration feature
/// (Set/Get Features FID 0Bh).
///
/// The NVMe Base specification lists this Feature as mandatory for I/O
/// controllers (Base 2.0c section 3.1.2.1.1 / Base 2.3 section 3.1.3.6
/// Figure 32). Initiators that strictly follow the spec may refuse to
/// allocate any Asynchronous Event Request resources when the Set
/// Features command for this Feature is rejected, which breaks
/// downstream AEN delivery (including the changed-namespace AEN that
/// drives namespace hot-add notification).
///
/// This test pins the contract: Set Features 0Bh must succeed and Get
/// Features 0Bh must return the same value the host last wrote.
#[async_test]
async fn test_set_get_features_async_event_config(driver: DefaultDriver) {
    let admin_cq_buf = PrpRange::new(vec![0], 0, PAGE_SIZE64).unwrap();
    let admin_sq_buf = PrpRange::new(vec![0x1000], 0, PAGE_SIZE64).unwrap();
    let gm = test_memory();
    let int_controller = TestPciInterruptController::new();

    let mut nvmec = instantiate_and_build_admin_queue(
        &admin_cq_buf,
        64,
        &admin_sq_buf,
        64,
        true,
        Some(&int_controller),
        driver.clone(),
        &gm,
    )
    .await;

    // A non-trivial mask that exercises bits in both the low SMART/Health
    // byte and the higher notice classes (including bit 8 — Attached
    // Namespace Attribute Notices, which is the bit that gates the
    // namespace-change AEN). Also flips a high opaque bit (bit 21, Lost
    // Host Communication Notices) to prove the round-trip is byte-exact
    // rather than masked to a subset.
    const MASK: u32 = 0x0020_011F;

    // ----- Set Features 0Bh -----
    let mut cmd = spec::Command::new_zeroed();
    cmd.cdw0.set_opcode(spec::AdminOpcode::SET_FEATURES.0);
    cmd.cdw0.set_cid(601);
    cmd.cdw10 =
        u32::from(spec::Cdw10SetFeatures::new().with_fid(spec::Feature::ASYNC_EVENT_CONFIG.0));
    cmd.cdw11 = MASK;
    write_command_to_queue(&gm, &admin_sq_buf, 0, &cmd);
    nvmec.write_bar0(0x1000, 1u32.as_bytes()).unwrap();

    wait_for_msi(driver.clone(), &int_controller, 1000, 0xfeed0000, 0x1111).await;
    let set_cqe = read_completion_from_queue(&gm, &admin_cq_buf, 0);
    assert_eq!(set_cqe.cid, 601);
    assert_eq!(
        set_cqe.status.status(),
        spec::Status::SUCCESS.0,
        "Set Features 0Bh must succeed (mandatory for I/O controllers)"
    );

    // Advance the admin CQ head past slot 0 so the worker can post the
    // next completion into slot 1.
    nvmec.write_bar0(cq_db(0), 1u32.as_bytes()).unwrap();

    // ----- Get Features 0Bh -----
    let mut cmd = spec::Command::new_zeroed();
    cmd.cdw0.set_opcode(spec::AdminOpcode::GET_FEATURES.0);
    cmd.cdw0.set_cid(602);
    cmd.cdw10 =
        u32::from(spec::Cdw10GetFeatures::new().with_fid(spec::Feature::ASYNC_EVENT_CONFIG.0));
    write_command_to_queue(&gm, &admin_sq_buf, 1, &cmd);
    nvmec.write_bar0(0x1000, 2u32.as_bytes()).unwrap();

    wait_for_msi(driver.clone(), &int_controller, 1000, 0xfeed0000, 0x1111).await;
    let get_cqe = read_completion_from_queue(&gm, &admin_cq_buf, 1);
    assert_eq!(get_cqe.cid, 602);
    assert_eq!(get_cqe.status.status(), spec::Status::SUCCESS.0);
    assert_eq!(
        get_cqe.dw0, MASK,
        "Get Features 0Bh must echo back the previously configured mask byte-exactly"
    );
}

/// Regression test for Asynchronous Event Configuration mask
/// enforcement.
///
/// The Asynchronous Event Configuration feature (FID 0Bh) controls
/// which classes of asynchronous event notification the controller
/// is allowed to fire (NVMe Base 2.0c section 5.21.1.11 / Base 2.3
/// section 5.2.26.1.5). Bit 8 ("Attached Namespace Attribute Notices")
/// gates the changed-namespace AEN; per spec, "If this bit is cleared
/// to '0', then the controller shall not send the Attached Namespace
/// Attribute Changed asynchronous event to the host."
///
/// This test exercises both the negative path (mask cleared suppresses
/// the queued namespace-change AEN) and the positive path (toggling
/// the mask back on causes the previously-suppressed event to be
/// delivered without needing a fresh trigger). It also confirms the
/// emitted completion encodes the correct event type and log page
/// identifier so a host that reads it knows to fetch the
/// CHANGED_NAMESPACE_LIST log page.
#[async_test]
async fn test_async_event_config_masks_namespace_aen(driver: DefaultDriver) {
    let admin_cq_buf = PrpRange::new(vec![0], 0, PAGE_SIZE64).unwrap();
    let admin_sq_buf = PrpRange::new(vec![0x1000], 0, PAGE_SIZE64).unwrap();
    let gm = test_memory();
    let int_controller = TestPciInterruptController::new();

    let mut nvmec = instantiate_and_build_admin_queue(
        &admin_cq_buf,
        64,
        &admin_sq_buf,
        64,
        true,
        Some(&int_controller),
        driver.clone(),
        &gm,
    )
    .await;

    // -------------------------------------------------------------
    // Step 1: Set the AEC mask to 0 (every notification class
    // disabled, including bit 8 / Attached Namespace Attribute
    // Notices).
    // -------------------------------------------------------------
    let mut cmd = spec::Command::new_zeroed();
    cmd.cdw0.set_opcode(spec::AdminOpcode::SET_FEATURES.0);
    cmd.cdw0.set_cid(701);
    cmd.cdw10 =
        u32::from(spec::Cdw10SetFeatures::new().with_fid(spec::Feature::ASYNC_EVENT_CONFIG.0));
    cmd.cdw11 = 0;
    write_command_to_queue(&gm, &admin_sq_buf, 0, &cmd);
    nvmec.write_bar0(0x1000, 1u32.as_bytes()).unwrap();

    wait_for_msi(driver.clone(), &int_controller, 1000, 0xfeed0000, 0x1111).await;
    let cqe = read_completion_from_queue(&gm, &admin_cq_buf, 0);
    assert_eq!(cqe.cid, 701);
    assert_eq!(cqe.status.status(), spec::Status::SUCCESS.0);
    nvmec.write_bar0(cq_db(0), 1u32.as_bytes()).unwrap();

    // -------------------------------------------------------------
    // Step 2: Park an Asynchronous Event Request. With no AERs in
    // flight, the controller has nothing to complete an AEN against
    // even if the mask permitted firing, so this is required to make
    // the negative assertion meaningful.
    // -------------------------------------------------------------
    let mut cmd = spec::Command::new_zeroed();
    cmd.cdw0
        .set_opcode(spec::AdminOpcode::ASYNCHRONOUS_EVENT_REQUEST.0);
    cmd.cdw0.set_cid(702);
    write_command_to_queue(&gm, &admin_sq_buf, 1, &cmd);
    nvmec.write_bar0(0x1000, 2u32.as_bytes()).unwrap();
    // No MSI is expected at this point - the AER simply parks.

    // -------------------------------------------------------------
    // Step 3: Trigger a namespace change. With the mask cleared the
    // controller MUST NOT fire the corresponding AEN.
    // -------------------------------------------------------------
    let disk = ram_disk(1 << 20, /* read_only = */ false).unwrap();
    nvmec.client().add_namespace(2, disk).await.unwrap();

    // Wait ~500ms watching for any MSI. None should fire.
    let mut backoff = Backoff::new(&driver);
    for _ in 0..50 {
        if let Some(int) = int_controller.get_next_interrupt() {
            panic!(
                "unexpected AEN MSI while AEC mask=0: addr={:#x} data={:#x}",
                int.0, int.1
            );
        }
        backoff.back_off().await;
    }

    // -------------------------------------------------------------
    // Step 4: Toggle the mask back on (just bit 8 / NAN). The
    // namespace change from step 3 is still queued in
    // state.changed_namespaces; the parked AER is still outstanding.
    // The next loop iteration after the Set Features completes must
    // observe the now-enabled mask and fire the AEN.
    // -------------------------------------------------------------
    let mask_on =
        u32::from(spec::Cdw11FeatureAsyncEventConfig::new().with_namespace_attribute_notices(true));
    let mut cmd = spec::Command::new_zeroed();
    cmd.cdw0.set_opcode(spec::AdminOpcode::SET_FEATURES.0);
    cmd.cdw0.set_cid(703);
    cmd.cdw10 =
        u32::from(spec::Cdw10SetFeatures::new().with_fid(spec::Feature::ASYNC_EVENT_CONFIG.0));
    cmd.cdw11 = mask_on;
    write_command_to_queue(&gm, &admin_sq_buf, 2, &cmd);
    nvmec.write_bar0(0x1000, 3u32.as_bytes()).unwrap();

    // Set Features completion arrives in admin CQ slot 1.
    wait_for_msi(driver.clone(), &int_controller, 1000, 0xfeed0000, 0x1111).await;
    let set_cqe = read_completion_from_queue(&gm, &admin_cq_buf, 1);
    assert_eq!(set_cqe.cid, 703);
    assert_eq!(set_cqe.status.status(), spec::Status::SUCCESS.0);
    nvmec.write_bar0(cq_db(0), 2u32.as_bytes()).unwrap();

    // The AEN completion (against the AER parked in step 2) arrives in
    // admin CQ slot 2.
    wait_for_msi(driver.clone(), &int_controller, 1000, 0xfeed0000, 0x1111).await;
    let aen_cqe = read_completion_from_queue(&gm, &admin_cq_buf, 2);
    assert_eq!(
        aen_cqe.cid, 702,
        "AEN completion must be posted against the parked AER's cid"
    );
    assert_eq!(aen_cqe.status.status(), spec::Status::SUCCESS.0);

    let dw0 = spec::AsynchronousEventRequestDw0::from(aen_cqe.dw0);
    assert_eq!(
        dw0.event_type(),
        spec::AsynchronousEventType::NOTICE.0,
        "AEN event_type must be NOTICE"
    );
    assert_eq!(
        dw0.log_page_identifier(),
        spec::LogPageIdentifier::CHANGED_NAMESPACE_LIST.0,
        "AEN log_page_identifier must point at CHANGED_NAMESPACE_LIST"
    );
}

/// `add_namespace` validates the NSID against the subsystem's valid range
/// (`1..=MAX_NSID`) and rejects duplicates. Verify each failure mode maps to
/// the right `AddNamespaceError` variant and that the boundary NSIDs are
/// accepted.
#[async_test]
async fn test_add_namespace_validation(driver: DefaultDriver) {
    let gm = test_memory();
    let nvmec = instantiate_controller(driver, &gm, None);
    let client = nvmec.client();

    // NSID 0 is reserved and must be rejected as out of range.
    let err = client
        .add_namespace(0, ram_disk(1 << 20, false).unwrap())
        .await
        .unwrap_err();
    assert!(
        matches!(err, AddNamespaceError::OutOfRange(0)),
        "NSID 0 should be OutOfRange, got {err:?}"
    );

    // An NSID above the subsystem maximum must be rejected.
    let err = client
        .add_namespace(MAX_NSID + 1, ram_disk(1 << 20, false).unwrap())
        .await
        .unwrap_err();
    assert!(
        matches!(err, AddNamespaceError::OutOfRange(n) if n == MAX_NSID + 1),
        "NSID above MAX_NSID should be OutOfRange, got {err:?}"
    );

    // The boundary values 1 and MAX_NSID are valid.
    client
        .add_namespace(1, ram_disk(1 << 20, false).unwrap())
        .await
        .unwrap();
    client
        .add_namespace(MAX_NSID, ram_disk(1 << 20, false).unwrap())
        .await
        .unwrap();

    // Re-adding an existing NSID must be reported as a conflict.
    let err = client
        .add_namespace(1, ram_disk(1 << 20, false).unwrap())
        .await
        .unwrap_err();
    assert!(
        matches!(err, AddNamespaceError::Conflict(1)),
        "duplicate NSID should be Conflict, got {err:?}"
    );
}

/// Issue an IDENTIFY CONTROLLER command into admin slot `slot`, write the
/// result to `data_gpa`, and return the reported `NN` (maximum valid NSID)
/// field.
async fn identify_controller_nn(
    nvmec: &mut NvmeController,
    gm: &GuestMemory,
    asq: &PrpRange,
    acq: &PrpRange,
    int_controller: &TestPciInterruptController,
    driver: DefaultDriver,
    slot: u32,
    data_gpa: u64,
) -> u32 {
    let mut entry = spec::Command::new_zeroed();
    entry.cdw0.set_opcode(spec::AdminOpcode::IDENTIFY.0);
    entry.cdw10 = u32::from(spec::Cdw10Identify::new().with_cns(spec::Cns::CONTROLLER.0));
    entry.dptr[0] = data_gpa;

    write_command_to_queue(gm, asq, slot as usize, &entry);
    nvmec.write_bar0(0x1000, (slot + 1).as_bytes()).unwrap();
    wait_for_msi(driver, int_controller, 1000, 0xfeed0000, 0x1111).await;

    let cqe = read_completion_from_queue(gm, acq, slot as usize);
    assert_eq!(cqe.status.status(), spec::Status::SUCCESS.0);

    gm.read_plain::<spec::IdentifyController>(data_gpa)
        .unwrap()
        .nn
}

/// The `NN` field of Identify Controller reports the fixed size of the NSID
/// address space (`MAX_NSID`), independent of how many namespaces are
/// actually present.
#[async_test]
async fn test_identify_reports_fixed_nn(driver: DefaultDriver) {
    let acq = PrpRange::new(vec![0], 0, PAGE_SIZE64).unwrap();
    let asq = PrpRange::new(vec![0x1000], 0, PAGE_SIZE64).unwrap();
    let gm = test_memory();
    let int_controller = TestPciInterruptController::new();

    let mut nvmec = instantiate_and_build_admin_queue(
        &acq,
        64,
        &asq,
        64,
        true,
        Some(&int_controller),
        driver.clone(),
        &gm,
    )
    .await;

    // No namespaces present: NN still reports the fixed subsystem maximum.
    let nn = identify_controller_nn(
        &mut nvmec,
        &gm,
        &asq,
        &acq,
        &int_controller,
        driver.clone(),
        0,
        0x8000,
    )
    .await;
    assert_eq!(nn, MAX_NSID, "NN must report MAX_NSID with no namespaces");

    // Add a namespace; NN must remain MAX_NSID rather than tracking the
    // highest present NSID.
    nvmec
        .client()
        .add_namespace(1, ram_disk(1 << 20, false).unwrap())
        .await
        .unwrap();

    let nn = identify_controller_nn(
        &mut nvmec,
        &gm,
        &asq,
        &acq,
        &int_controller,
        driver.clone(),
        1,
        0x9000,
    )
    .await;
    assert_eq!(
        nn, MAX_NSID,
        "NN must remain MAX_NSID after adding a namespace"
    );
}

// =============================================================================
// Mandatory Set/Get Features compliance (NVMe Base 2.3 §3.1.3.6, Figure 32).
//
// An I/O controller must *accept* every mandatory feature and round-trip its
// CDW11 rather than aborting with Invalid Field in Command. These tests submit
// real admin Set/Get Features commands through the controller and verify the
// stored value is echoed back.

fn set_feature_command(fid: spec::Feature, cdw11: u32) -> spec::Command {
    let mut command = spec::Command::new_zeroed();
    command.cdw0.set_opcode(spec::AdminOpcode::SET_FEATURES.0);
    command.cdw10 = spec::Cdw10SetFeatures::new().with_fid(fid.0).into();
    command.cdw11 = cdw11;
    command
}

fn get_feature_command(fid: spec::Feature, cdw11: u32) -> spec::Command {
    let mut command = spec::Command::new_zeroed();
    command.cdw0.set_opcode(spec::AdminOpcode::GET_FEATURES.0);
    command.cdw10 = spec::Cdw10GetFeatures::new().with_fid(fid.0).into();
    command.cdw11 = cdw11;
    command
}

/// Submits a single admin command in slot `admin_slot` and returns its
/// completion.
async fn submit_admin_command(
    nvmec: &mut NvmeController,
    gm: &GuestMemory,
    asq: &PrpRange,
    acq: &PrpRange,
    int_controller: &TestPciInterruptController,
    driver: DefaultDriver,
    admin_slot: u32,
    command: &spec::Command,
) -> spec::Completion {
    write_command_to_queue(gm, asq, admin_slot as usize, command);
    nvmec
        .write_bar0(0x1000, (admin_slot + 1).as_bytes())
        .unwrap();
    wait_for_msi(driver, int_controller, 1000, 0xfeed0000, 0x1111).await;
    read_completion_from_queue(gm, acq, admin_slot as usize)
}

#[async_test]
async fn test_mandatory_features_roundtrip(driver: DefaultDriver) {
    let acq = PrpRange::new(vec![0], 0, PAGE_SIZE64).unwrap();
    let asq = PrpRange::new(vec![0x1000], 0, PAGE_SIZE64).unwrap();
    let gm = test_memory();
    let int_controller = TestPciInterruptController::new();

    let mut nvmec = instantiate_and_build_admin_queue(
        &acq,
        64,
        &asq,
        64,
        true,
        Some(&int_controller),
        driver.clone(),
        &gm,
    )
    .await;

    let mut admin_slot = 0u32;

    // Helper: submit a command, assert its status, and return the completion.
    macro_rules! submit {
        ($command:expr, $expected_status:expr) => {{
            let cqe = submit_admin_command(
                &mut nvmec,
                &gm,
                &asq,
                &acq,
                &int_controller,
                driver.clone(),
                admin_slot,
                &$command,
            )
            .await;
            assert_eq!(
                cqe.status.status(),
                spec::Status($expected_status).0,
                "unexpected status for admin_slot {admin_slot}"
            );
            admin_slot += 1;
            cqe
        }};
    }

    // Features whose entire CDW11 round-trips verbatim.
    for (fid, cdw11) in [
        (spec::Feature::ARBITRATION, 0x0102_0304u32),
        (
            spec::Feature::ERROR_RECOVERY,
            u32::from(
                spec::Cdw11FeatureErrorRecovery::new()
                    .with_tler(100)
                    .with_dulbe(true),
            ),
        ),
        (
            spec::Feature::INTERRUPT_COALESCING,
            u32::from(
                spec::Cdw11FeatureInterruptCoalescing::new()
                    .with_thr(8)
                    .with_time(16),
            ),
        ),
    ] {
        submit!(set_feature_command(fid, cdw11), spec::Status::SUCCESS.0);
        let cqe = submit!(get_feature_command(fid, 0), spec::Status::SUCCESS.0);
        assert_eq!(cqe.dw0, cdw11, "feature {fid:?} did not round-trip");
    }

    // Power Management: PS 0 is accepted, PS != 0 is rejected.
    let pm = u32::from(
        spec::Cdw11FeaturePowerManagement::new()
            .with_ps(0)
            .with_wh(2),
    );
    submit!(
        set_feature_command(spec::Feature::POWER_MANAGEMENT, pm),
        spec::Status::SUCCESS.0
    );
    let cqe = submit!(
        get_feature_command(spec::Feature::POWER_MANAGEMENT, 0),
        spec::Status::SUCCESS.0
    );
    assert_eq!(cqe.dw0, pm);
    submit!(
        set_feature_command(
            spec::Feature::POWER_MANAGEMENT,
            spec::Cdw11FeaturePowerManagement::new().with_ps(1).into(),
        ),
        spec::Status::INVALID_FIELD_IN_COMMAND.0
    );

    // Temperature Threshold: accepted but stateless — the emulator models no
    // temperature sensors, so Set is ignored and Get reports the reset defaults.
    submit!(
        set_feature_command(
            spec::Feature::TEMPERATURE_THRESHOLD,
            spec::Cdw11FeatureTemperatureThreshold::new()
                .with_tmpth(350)
                .with_tmpsel(0)
                .with_thsel(0)
                .into(),
        ),
        spec::Status::SUCCESS.0
    );
    // Over-temperature threshold defaults to the maximum (effectively disabled).
    let over = spec::Cdw11FeatureTemperatureThreshold::new().with_thsel(0);
    let cqe = submit!(
        get_feature_command(spec::Feature::TEMPERATURE_THRESHOLD, over.into()),
        spec::Status::SUCCESS.0
    );
    assert_eq!(
        spec::Cdw11FeatureTemperatureThreshold::from(cqe.dw0).tmpth(),
        0xffff
    );
    // Under-temperature threshold defaults to zero.
    let under = spec::Cdw11FeatureTemperatureThreshold::new().with_thsel(1);
    let cqe = submit!(
        get_feature_command(spec::Feature::TEMPERATURE_THRESHOLD, under.into()),
        spec::Status::SUCCESS.0
    );
    assert_eq!(
        spec::Cdw11FeatureTemperatureThreshold::from(cqe.dw0).tmpth(),
        0x0000
    );

    // Interrupt Vector Configuration: valid vector accepted, unknown rejected.
    let ivc = spec::Cdw11FeatureInterruptVectorConfig::new()
        .with_iv(0)
        .with_cd(true);
    submit!(
        set_feature_command(spec::Feature::INTERRUPT_VECTOR_CONFIG, ivc.into()),
        spec::Status::SUCCESS.0
    );
    let cqe = submit!(
        get_feature_command(
            spec::Feature::INTERRUPT_VECTOR_CONFIG,
            spec::Cdw11FeatureInterruptVectorConfig::new()
                .with_iv(0)
                .into(),
        ),
        spec::Status::SUCCESS.0
    );
    assert_eq!(cqe.dw0, u32::from(ivc));
    submit!(
        set_feature_command(
            spec::Feature::INTERRUPT_VECTOR_CONFIG,
            spec::Cdw11FeatureInterruptVectorConfig::new()
                .with_iv(0xffff)
                .into(),
        ),
        spec::Status::INVALID_FIELD_IN_COMMAND.0
    );

    // Save (Set) and non-current Select (Get) are unsupported because
    // Identify Controller ONCS.SSFS is 0: they must be rejected rather than
    // silently applied.
    let mut save_cmd = set_feature_command(spec::Feature::ARBITRATION, 0);
    save_cmd.cdw10 = spec::Cdw10SetFeatures::new()
        .with_fid(spec::Feature::ARBITRATION.0)
        .with_save(true)
        .into();
    submit!(save_cmd, spec::Status::FEATURE_IDENTIFIER_NOT_SAVEABLE.0);

    let mut sel_cmd = get_feature_command(spec::Feature::ARBITRATION, 0);
    sel_cmd.cdw10 = spec::Cdw10GetFeatures::new()
        .with_fid(spec::Feature::ARBITRATION.0)
        .with_sel(1)
        .into();
    // This is the last command submitted, so the `admin_slot` increment inside
    // `submit!` is never read afterwards.
    #[expect(unused_assignments, reason = "final submit! bumps admin_slot")]
    {
        submit!(sel_cmd, spec::Status::INVALID_FIELD_IN_COMMAND.0);
    }
}

/// Get Features of Reservation Persistence (FID 83h) answers each kind of
/// NSID with the status NVMe Base 2.1 gives it: FFFFFFFFh with Invalid
/// Field in Command (section 5.1.25.1.30), an invalid NSID (0h, or above NN)
/// with Invalid Namespace or Format and an inactive one with Invalid Field in
/// Command (Figure 92, section 3.2.1.5), and an attached namespace with
/// reservations with its PTPL state.
#[async_test]
async fn test_get_features_reservation_persistence_status_per_nsid(driver: DefaultDriver) {
    let acq = PrpRange::new(vec![0], 0, PAGE_SIZE64).unwrap();
    let asq = PrpRange::new(vec![0x1000], 0, PAGE_SIZE64).unwrap();
    let gm = test_memory();
    let int_controller = TestPciInterruptController::new();

    let mut nvmec = instantiate_and_build_admin_queue(
        &acq,
        64,
        &asq,
        64,
        true,
        Some(&int_controller),
        driver.clone(),
        &gm,
    )
    .await;

    // PTPL defaults to off; set it so the success row reads a value that
    // only the backend can have supplied.
    let disk = Disk::new(DiskWithReservations::new(ram_disk(1 << 20, false).unwrap())).unwrap();
    disk.pr()
        .unwrap()
        .register(None, 0x1234, Some(true))
        .await
        .unwrap();
    nvmec.client().add_namespace(1, disk).await.unwrap();

    struct Row {
        what: &'static str,
        nsid: u32,
        status: spec::Status,
    }
    let rows = [
        Row {
            what: "the broadcast NSID FFFFFFFFh",
            nsid: 0xffff_ffff,
            status: spec::Status::INVALID_FIELD_IN_COMMAND,
        },
        Row {
            what: "the invalid NSID 0h",
            nsid: 0,
            status: spec::Status::INVALID_NAMESPACE_OR_FORMAT,
        },
        Row {
            what: "an invalid NSID above NN",
            nsid: MAX_NSID + 1,
            status: spec::Status::INVALID_NAMESPACE_OR_FORMAT,
        },
        Row {
            what: "an inactive NSID",
            nsid: 2,
            status: spec::Status::INVALID_FIELD_IN_COMMAND,
        },
        Row {
            what: "the attached namespace with reservations",
            nsid: 1,
            status: spec::Status::SUCCESS,
        },
    ];
    for (slot, row) in rows.iter().enumerate() {
        let mut command = get_feature_command(spec::Feature::NVM_RESERVATION_PERSISTENCE, 0);
        command.cdw0.set_cid(0x830 + slot as u16);
        command.nsid = row.nsid;
        let cqe = submit_admin_command(
            &mut nvmec,
            &gm,
            &asq,
            &acq,
            &int_controller,
            driver.clone(),
            slot as u32,
            &command,
        )
        .await;
        assert_eq!(
            cqe.cid,
            0x830 + slot as u16,
            "{}: the completion is another command's",
            row.what
        );
        assert_eq!(
            cqe.status.status(),
            row.status.0,
            "{}: expected {:?}",
            row.what,
            row.status
        );
        if row.status == spec::Status::SUCCESS {
            assert_eq!(cqe.dw0, 1, "{}: DW0 is not the PTPL state", row.what);
        }
    }
}

/// CNS 06h (I/O Command Set specific Identify Controller): the NVM command set
/// (CSI 0h) defines no such data structure, so the controller must return a
/// zero-filled 4096-byte structure (NVMe Base 2.3 §5.2.13.2.6). A request for
/// an unsupported command set is rejected with Invalid Field in Command.
#[async_test]
async fn test_identify_io_command_set_specific_controller(driver: DefaultDriver) {
    let acq = PrpRange::new(vec![0], 0, PAGE_SIZE64).unwrap();
    let asq = PrpRange::new(vec![0x1000], 0, PAGE_SIZE64).unwrap();
    let gm = test_memory();
    let int_controller = TestPciInterruptController::new();

    let mut nvmec = instantiate_and_build_admin_queue(
        &acq,
        64,
        &asq,
        64,
        true,
        Some(&int_controller),
        driver.clone(),
        &gm,
    )
    .await;

    let data_gpa = 0x8000u64;
    // Pre-fill the target with a non-zero pattern to prove the controller
    // actually writes a zero-filled structure back.
    gm.write_plain::<[u8; 4096]>(data_gpa, &[0xff; 4096])
        .unwrap();

    let mut cmd = spec::Command::new_zeroed();
    cmd.cdw0.set_opcode(spec::AdminOpcode::IDENTIFY.0);
    cmd.cdw10 = spec::Cdw10Identify::new()
        .with_cns(spec::Cns::SPECIFIC_CONTROLLER_IO_COMMAND_SET.0)
        .into();
    cmd.cdw11 = 0; // CSI 0h (NVM command set)
    cmd.dptr[0] = data_gpa;

    let cqe = submit_admin_command(
        &mut nvmec,
        &gm,
        &asq,
        &acq,
        &int_controller,
        driver.clone(),
        0,
        &cmd,
    )
    .await;
    assert_eq!(cqe.status.status(), spec::Status::SUCCESS.0);
    let data = gm.read_plain::<[u8; 4096]>(data_gpa).unwrap();
    assert!(
        data.iter().all(|&b| b == 0),
        "CNS 06h must return a zero-filled structure"
    );

    // A request for a command set the controller does not support (CSI 1h) must
    // be aborted with Invalid Field in Command.
    cmd.cdw11 = 1 << 24;
    let cqe = submit_admin_command(
        &mut nvmec,
        &gm,
        &asq,
        &acq,
        &int_controller,
        driver.clone(),
        1,
        &cmd,
    )
    .await;
    assert_eq!(
        cqe.status.status(),
        spec::Status::INVALID_FIELD_IN_COMMAND.0
    );
}

/// The Supported Log Pages log page (LID 00h) is mandatory for an NVMe 2.0 I/O
/// controller. It must report an LSUPP bit for each supported log page (NVMe
/// Base 2.3 §5.2.12.1.1, Figures 207/208).
#[async_test]
async fn test_get_supported_log_pages(driver: DefaultDriver) {
    let acq = PrpRange::new(vec![0], 0, PAGE_SIZE64).unwrap();
    let asq = PrpRange::new(vec![0x1000], 0, PAGE_SIZE64).unwrap();
    let gm = test_memory();
    let int_controller = TestPciInterruptController::new();

    let mut nvmec = instantiate_and_build_admin_queue(
        &acq,
        64,
        &asq,
        64,
        true,
        Some(&int_controller),
        driver.clone(),
        &gm,
    )
    .await;

    let data_gpa = 0x8000u64;
    // Pre-fill so we can confirm unsupported LIDs are reported as zero.
    gm.write_plain::<[u8; 1024]>(data_gpa, &[0xff; 1024])
        .unwrap();

    let mut cmd = spec::Command::new_zeroed();
    cmd.cdw0.set_opcode(spec::AdminOpcode::GET_LOG_PAGE.0);
    // 1024 bytes = 256 dwords; NUMDL is a 0-based dword count.
    cmd.cdw10 = spec::Cdw10GetLogPage::new()
        .with_lid(spec::LogPageIdentifier::SUPPORTED_LOG_PAGES.0)
        .with_numdl_z(255)
        .into();
    cmd.dptr[0] = data_gpa;

    let cqe = submit_admin_command(
        &mut nvmec,
        &gm,
        &asq,
        &acq,
        &int_controller,
        driver.clone(),
        0,
        &cmd,
    )
    .await;
    assert_eq!(cqe.status.status(), spec::Status::SUCCESS.0);

    let page = gm.read_plain::<[u32; 256]>(data_gpa).unwrap();
    let supported = [0usize, 1, 2, 3, 4];
    for (lid, entry) in page.iter().enumerate() {
        let lsupp = spec::LidSupportedAndEffects::from(*entry).lsupp();
        assert_eq!(
            lsupp,
            supported.contains(&lid),
            "LID {lid:#x} LSUPP bit mismatch"
        );
    }
}

/// The SMART / Health Information log page is not supported per namespace
/// (LPA.SMARTS is 0), so NSID 0h and FFFFFFFFh both return the controller log
/// page and any other NSID is Invalid Field in Command (NVMe Base 2.1 section
/// 5.1.12.1.3).
#[async_test]
async fn test_get_smart_log_page_nsid(driver: DefaultDriver) {
    let acq = PrpRange::new(vec![0], 0, PAGE_SIZE64).unwrap();
    let asq = PrpRange::new(vec![0x1000], 0, PAGE_SIZE64).unwrap();
    let gm = test_memory();
    let int_controller = TestPciInterruptController::new();

    let mut nvmec = instantiate_and_build_admin_queue(
        &acq,
        64,
        &asq,
        64,
        true,
        Some(&int_controller),
        driver.clone(),
        &gm,
    )
    .await;

    let data_gpa = 0x8000u64;
    for (admin_slot, (nsid, expected)) in [
        (0, spec::Status::SUCCESS),
        (!0, spec::Status::SUCCESS),
        (1, spec::Status::INVALID_FIELD_IN_COMMAND),
    ]
    .into_iter()
    .enumerate()
    {
        gm.write_plain::<[u8; 512]>(data_gpa, &[0xff; 512]).unwrap();

        let mut cmd = spec::Command::new_zeroed();
        cmd.cdw0.set_opcode(spec::AdminOpcode::GET_LOG_PAGE.0);
        cmd.nsid = nsid;
        // 512 bytes = 128 dwords; NUMDL is a 0-based dword count.
        cmd.cdw10 = spec::Cdw10GetLogPage::new()
            .with_lid(spec::LogPageIdentifier::HEALTH_INFORMATION.0)
            .with_numdl_z(127)
            .into();
        cmd.dptr[0] = data_gpa;

        let cqe = submit_admin_command(
            &mut nvmec,
            &gm,
            &asq,
            &acq,
            &int_controller,
            driver.clone(),
            admin_slot as u32,
            &cmd,
        )
        .await;
        assert_eq!(
            cqe.status.status(),
            expected.0,
            "unexpected status for nsid {nsid:#x}"
        );
        if expected == spec::Status::SUCCESS {
            let page = gm.read_plain::<[u8; 512]>(data_gpa).unwrap();
            assert_eq!(page, [0; 512], "log page not written for nsid {nsid:#x}");
        }
    }
}

/// An admin command that asks for SGLs (PSDT not 00b) fails with Invalid
/// Field in Command and does not run.
#[async_test]
async fn test_admin_command_with_psdt_set_is_refused(driver: DefaultDriver) {
    let acq = PrpRange::new(vec![0], 0, PAGE_SIZE64).unwrap();
    let asq = PrpRange::new(vec![0x1000], 0, PAGE_SIZE64).unwrap();
    let gm = test_memory();
    let int_controller = TestPciInterruptController::new();
    let mut nvmec = instantiate_and_build_admin_queue(
        &acq,
        64,
        &asq,
        64,
        true,
        Some(&int_controller),
        driver.clone(),
        &gm,
    )
    .await;

    let data_gpa = 0x10000;
    // PSDT 00b runs last on the same queue, so the refusals cannot pass by
    // refusing every Identify.
    for (slot, psdt) in [0b01u8, 0b10, 0b11, 0b00].into_iter().enumerate() {
        gm.fill_at(data_gpa, 0xa5, PAGE_SIZE64 as usize).unwrap();
        let mut command = spec::Command::new_zeroed();
        command.cdw0.set_opcode(spec::AdminOpcode::IDENTIFY.0);
        command.cdw0.set_cid(0x600 + slot as u16);
        command.cdw0.set_psdt(psdt);
        command.cdw10 = spec::Cdw10Identify::new()
            .with_cns(spec::Cns::CONTROLLER.0)
            .into();
        command.dptr[0] = data_gpa;
        let cqe = submit_admin_command(
            &mut nvmec,
            &gm,
            &asq,
            &acq,
            &int_controller,
            driver.clone(),
            slot as u32,
            &command,
        )
        .await;
        assert_eq!(cqe.cid, command.cdw0.cid(), "PSDT {psdt:02b}: wrong cid");
        let identify = gm.read_plain::<spec::IdentifyController>(data_gpa).unwrap();
        if psdt == 0 {
            assert_eq!(
                (cqe.status.status(), cqe.status.dnr()),
                (spec::Status::SUCCESS.0, false),
                "PSDT 00b: Identify failed"
            );
            assert_eq!(identify.sgls, 0, "Identify reports SGL support");
        } else {
            assert_eq!(
                (cqe.status.status(), cqe.status.dnr()),
                (spec::Status::INVALID_FIELD_IN_COMMAND.0, true),
                "PSDT {psdt:02b}: expected Invalid Field in Command with DNR"
            );
            assert!(
                identify.as_bytes().iter().all(|&b| b == 0xa5),
                "PSDT {psdt:02b}: Identify wrote its buffer"
            );
        }
    }
}

/// An I/O command that asks for SGLs (PSDT not 00b) fails with Invalid Field
/// in Command and never reaches the disk.
#[async_test]
async fn test_io_command_with_psdt_set_is_refused(driver: DefaultDriver) {
    let admin_cq_buf = PrpRange::new(vec![0], 0, PAGE_SIZE64).unwrap();
    let admin_sq_buf = PrpRange::new(vec![0x1000], 0, PAGE_SIZE64).unwrap();
    let gm = test_memory();
    let int_controller = TestPciInterruptController::new();
    let mut nvmec = instantiate_and_build_admin_queue(
        &admin_cq_buf,
        64,
        &admin_sq_buf,
        64,
        true,
        Some(&int_controller),
        driver.clone(),
        &gm,
    )
    .await;
    let disk = ram_disk(1 << 20, /* read_only = */ false).unwrap();
    nvmec.client().add_namespace(1, disk).await.unwrap();
    write_msix_table_entry(&mut nvmec, 1, 0xfeed0000, 0x2222, false);

    let io_cq_gpa: u64 = 0x4000;
    let io_sq_gpa: u64 = 0x5000;
    let read_buf_gpa: u64 = 0x8000;
    create_io_queue_pair(
        &mut nvmec,
        &gm,
        &admin_cq_buf,
        &admin_sq_buf,
        &int_controller,
        driver.clone(),
        0,
        /* qid = */ 1,
        io_cq_gpa,
        io_sq_gpa,
        /* cq_qsize_z = */ 16,
        /* sq_qsize_z = */ 16,
        /* cq_iv = */ 1,
    )
    .await;
    let io_sq_buf = PrpRange::new(vec![io_sq_gpa], 0, PAGE_SIZE64).unwrap();
    let io_cq_buf = PrpRange::new(vec![io_cq_gpa], 0, PAGE_SIZE64).unwrap();

    // PSDT 00b runs last on the same queue, so the refusals cannot pass by
    // refusing every read.
    for (slot, psdt) in [0b01u8, 0b10, 0b11, 0b00].into_iter().enumerate() {
        gm.fill_at(read_buf_gpa, 0xa5, 512).unwrap();
        let cid = 0x780 + slot as u16;
        let mut command = spec::Command::new_zeroed();
        command.cdw0.set_opcode(nvm::NvmOpcode::READ.0);
        command.cdw0.set_cid(cid);
        command.cdw0.set_psdt(psdt);
        command.nsid = 1;
        // One block from LBA 0 (NLB is zero-based).
        command.dptr[0] = read_buf_gpa;
        write_command_to_queue(&gm, &io_sq_buf, slot, &command);
        nvmec
            .write_bar0(sq_db(1), (slot as u32 + 1).as_bytes())
            .unwrap();
        wait_for_msi(driver.clone(), &int_controller, 1000, 0xfeed0000, 0x2222).await;

        let cqe = read_completion_from_queue(&gm, &io_cq_buf, slot);
        assert_eq!(cqe.cid, cid, "PSDT {psdt:02b}: wrong cid");
        let buf = gm.read_plain::<[u8; 512]>(read_buf_gpa).unwrap();
        if psdt == 0 {
            assert_eq!(
                (cqe.status.status(), cqe.status.dnr()),
                (spec::Status::SUCCESS.0, false),
                "PSDT 00b: read failed"
            );
            assert_eq!(buf, [0; 512], "PSDT 00b: read did not return the disk data");
        } else {
            assert_eq!(
                (cqe.status.status(), cqe.status.dnr()),
                (spec::Status::INVALID_FIELD_IN_COMMAND.0, true),
                "PSDT {psdt:02b}: expected Invalid Field in Command with DNR"
            );
            assert_eq!(buf, [0xa5; 512], "PSDT {psdt:02b}: read wrote its buffer");
        }
    }
}

/// An admin command with a non-zero FUSE field fails without running.
#[async_test]
async fn test_admin_command_with_fuse_refused(driver: DefaultDriver) {
    let acq = PrpRange::new(vec![0], 0, PAGE_SIZE64).unwrap();
    let asq = PrpRange::new(vec![0x1000], 0, PAGE_SIZE64).unwrap();
    let gm = test_memory();
    let int_controller = TestPciInterruptController::new();
    let mut nvmec = instantiate_and_build_admin_queue(
        &acq,
        64,
        &asq,
        64,
        true,
        Some(&int_controller),
        driver.clone(),
        &gm,
    )
    .await;

    let identify_gpa = 0x10000;
    // FUSE 00b last, so the refusals cannot pass by refusing everything.
    for (slot, fuse) in [0b01, 0b10, 0b11, 0b00].into_iter().enumerate() {
        gm.fill_at(identify_gpa, 0xa5, PAGE_SIZE64 as usize)
            .unwrap();
        let mut command = spec::Command::new_zeroed();
        command.cdw0.set_opcode(spec::AdminOpcode::IDENTIFY.0);
        command.cdw0.set_cid(slot as u16);
        command.cdw0.set_fuse(fuse);
        command.cdw10 = spec::Cdw10Identify::new()
            .with_cns(spec::Cns::CONTROLLER.0)
            .into();
        command.dptr[0] = identify_gpa;
        let cqe = submit_admin_command(
            &mut nvmec,
            &gm,
            &asq,
            &acq,
            &int_controller,
            driver.clone(),
            slot as u32,
            &command,
        )
        .await;
        let id: spec::IdentifyController = gm.read_plain(identify_gpa).unwrap();
        if fuse == 0 {
            assert_eq!(cqe.status.status(), spec::Status::SUCCESS.0);
            assert_eq!(id.vid, crate::VENDOR_ID);
        } else {
            assert_eq!(
                cqe.status.status(),
                spec::Status::INVALID_FIELD_IN_COMMAND.0,
                "FUSE {fuse:#04b}"
            );
            assert!(cqe.status.dnr(), "FUSE {fuse:#04b}");
            assert_eq!(id.vid, 0xa5a5, "FUSE {fuse:#04b}: Identify ran");
        }
    }
}

/// An I/O command with a non-zero FUSE field fails without reaching the disk.
#[async_test]
async fn test_io_command_with_fuse_refused(driver: DefaultDriver) {
    let admin_cq_buf = PrpRange::new(vec![0], 0, PAGE_SIZE64).unwrap();
    let admin_sq_buf = PrpRange::new(vec![0x1000], 0, PAGE_SIZE64).unwrap();
    let gm = test_memory();
    let int_controller = TestPciInterruptController::new();
    let mut nvmec = instantiate_and_build_admin_queue(
        &admin_cq_buf,
        64,
        &admin_sq_buf,
        64,
        true,
        Some(&int_controller),
        driver.clone(),
        &gm,
    )
    .await;

    // A new RAM disk reads zeros, so a read that reached it overwrites the
    // buffer's fill.
    let disk = ram_disk(1 << 20, /* read_only = */ false).unwrap();
    nvmec.client().add_namespace(1, disk).await.unwrap();
    write_msix_table_entry(&mut nvmec, 1, 0xfeed0000, 0x2222, false);

    let io_cq_gpa: u64 = 0x4000;
    let io_sq_gpa: u64 = 0x5000;
    let read_buf_gpa: u64 = 0x8000;
    create_io_queue_pair(
        &mut nvmec,
        &gm,
        &admin_cq_buf,
        &admin_sq_buf,
        &int_controller,
        driver.clone(),
        0,
        /* qid = */ 1,
        io_cq_gpa,
        io_sq_gpa,
        /* cq_qsize_z = */ 16,
        /* sq_qsize_z = */ 16,
        /* cq_iv = */ 1,
    )
    .await;
    let io_sq_buf = PrpRange::new(vec![io_sq_gpa], 0, PAGE_SIZE64).unwrap();
    let io_cq_buf = PrpRange::new(vec![io_cq_gpa], 0, PAGE_SIZE64).unwrap();

    // FUSE 00b last, so the refusals cannot pass by refusing everything.
    for (slot, fuse) in [0b01, 0b10, 0b11, 0b00].into_iter().enumerate() {
        gm.fill_at(read_buf_gpa, 0xa5, 512).unwrap();
        let mut command = spec::Command::new_zeroed();
        command.cdw0.set_opcode(nvm::NvmOpcode::READ.0);
        command.cdw0.set_cid(slot as u16);
        command.cdw0.set_fuse(fuse);
        command.nsid = 1;
        // One block from LBA 0 (NLB is zero-based).
        command.dptr[0] = read_buf_gpa;
        write_command_to_queue(&gm, &io_sq_buf, slot, &command);
        nvmec
            .write_bar0(sq_db(1), (slot as u32 + 1).as_bytes())
            .unwrap();
        wait_for_msi(driver.clone(), &int_controller, 1000, 0xfeed0000, 0x2222).await;

        let cqe = read_completion_from_queue(&gm, &io_cq_buf, slot);
        let data: [u8; 512] = gm.read_plain(read_buf_gpa).unwrap();
        if fuse == 0 {
            assert_eq!(cqe.status.status(), spec::Status::SUCCESS.0);
            assert_eq!(data, [0; 512]);
        } else {
            assert_eq!(
                cqe.status.status(),
                spec::Status::INVALID_FIELD_IN_COMMAND.0,
                "FUSE {fuse:#04b}"
            );
            assert!(cqe.status.dnr(), "FUSE {fuse:#04b}");
            assert_eq!(data, [0xa5; 512], "FUSE {fuse:#04b}: the read ran");
        }
    }
}
