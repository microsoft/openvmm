// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Contract test of the time ABI's reference-time mode: a guest on a
//! partition of the mode's profile reads the identity leaves exactly, uses the
//! synthetic MSRs that the profile grants, keeps time with a valid reference
//! TSC page, and takes #GP from the reference counter, the hidden TSC MSRs,
//! and, on KVM and WHP, its own writes of `IA32_TSC`.

use super::fixture::Fixture;
use super::guest::MARK_PORT;
use super::guest::run;
use super::guest::start_real_mode;
use anyhow::Context as _;
use hvdef::Vtl;
use std::time::Duration;
use virt::BindProcessor as _;
use virt::Hypervisor;
use virt::Partition;
use virt::PartitionAccessState;
use virt::PartitionMemoryMapper;
use virt::Processor as _;
use virt::time_abi::reftime;
use virt::time_abi::reftime::ResumeFrom;
use virt::vm::AccessVmState as _;
use virt::vp::AccessVpState as _;

/// The fixture's RAM: the interrupt vector table, the guest's code, the
/// reference TSC page, its data, and its stack.
const RAM_SIZE: u64 = 0x10000;
/// Where the guest's code starts.
const CODE: u16 = 0x400;
/// Where the guest's #GP handler starts.
const GP_HANDLER: u16 = 0xe00;
/// The guest physical address of the reference TSC page.
const PAGE: u16 = 0x1000;
/// Where the guest stores what it read.
const D_VP_INDEX: u16 = 0x2000;
const D_GUEST_OS_ID: u16 = 0x2008;
const D_TSC_HZ: u16 = 0x2010;
const D_APIC_HZ: u16 = 0x2018;
const D_SEQUENCE: u16 = 0x2020;
const D_SEQUENCE_AGAIN: u16 = 0x2024;
const D_TSC: u16 = 0x2028;
const D_SCALE: u16 = 0x2030;
const D_OFFSET: u16 = 0x2038;
const D_FAULTS: u16 = 0x2040;
/// [`D_FAULTS`] just before the guest writes `IA32_TSC`.
const D_FAULTS_BEFORE_TSC_WRITE: u16 = 0x2048;
/// Where the guest reads the page after its write of `IA32_TSC`, as
/// [`read_page`] lays it out.
const D_WRITTEN_SEQUENCE: u16 = 0x2050;
const D_WRITTEN_TSC: u16 = 0x2058;
const D_CPUID: u16 = 0x3000;
const STACK: u16 = 0x8000;
/// The guest's mark once it has read everything.
const DONE_MARK: u8 = b'E';
/// The value that the guest writes to the guest OS ID MSR.
const GUEST_OS_ID: u32 = 0x8100_0001;
/// The leaves past the identity leaves and the explicit zero leaves that the
/// guest reads, which read zero.
const SENTINEL_LEAVES: [u32; 7] = [
    0x4000_0010,
    0x4000_007f,
    0x4000_0083,
    0x4000_008f,
    0x4000_00ff,
    0x4000_0100,
    0x4000_0200,
];
/// The MSRs that raise #GP: the reference counter and `IA32_TSC_ADJUST`.
const FAULTING_MSRS: [u32; 2] = [hvdef::HV_X64_MSR_TIME_REF_COUNT, 0x3b];
/// How long to wait for the VP to do what is certain to happen.
const TIMEOUT: Duration = Duration::from_secs(10);
/// How far the reference time that the guest computes from the page may lag
/// the partition's, read once the VP has stopped: 1 s, in 100 ns units.
const MAX_REFERENCE_LAG: i64 = 10_000_000;
/// How far it may lead the partition's, through rounding: 1 ms.
const MAX_REFERENCE_LEAD: i64 = 10_000;
/// How far the guest writes its TSC ahead of itself, in cycles.
const TSC_WRITE_AHEAD: u64 = 1 << 40;

/// What a guest write of `IA32_TSC` does on a backend.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TscWrite {
    /// It raises #GP and leaves the TSC, the page, and reference time as they
    /// were: KVM and WHP.
    Faults,
    /// It takes effect, and the hypervisor invalidates the page for good:
    /// MSHV, whose hypervisor offers no intercept of it.
    #[cfg_attr(not(target_os = "linux"), expect(dead_code))]
    InvalidatesPage,
}

/// Real-mode code, assembled by hand.
#[derive(Default)]
struct Code(Vec<u8>);

impl Code {
    fn bytes(&mut self, bytes: &[u8]) {
        self.0.extend_from_slice(bytes);
    }

    /// `mov eax, value` or, with `0xb9`, `mov ecx, value`.
    fn mov_imm32(&mut self, opcode: u8, value: u32) {
        self.bytes(&[0x66, opcode]);
        self.bytes(&value.to_le_bytes());
    }

    /// `mov [address], reg32`, where `modrm` selects the register: `0x06`
    /// for EAX, `0x0e` for ECX, `0x16` for EDX, and `0x1e` for EBX.
    fn store(&mut self, modrm: u8, address: u16) {
        self.bytes(&[0x66, 0x89, modrm]);
        self.bytes(&address.to_le_bytes());
    }

    /// `mov eax, [address]`.
    fn load_eax(&mut self, address: u16) {
        self.bytes(&[0x66, 0xa1]);
        self.bytes(&address.to_le_bytes());
    }

    /// Reads `msr` into EDX:EAX and stores it at `address`.
    fn read_msr(&mut self, msr: u32, address: u16) {
        self.mov_imm32(0xb9, msr);
        self.bytes(&[0x0f, 0x32]); // rdmsr
        self.store(0x06, address);
        self.store(0x16, address + 4);
    }

    /// Writes `value` to `msr`.
    fn write_msr(&mut self, msr: u32, value: u32) {
        self.mov_imm32(0xb9, msr);
        self.mov_imm32(0xb8, value);
        self.bytes(&[0x66, 0x31, 0xd2]); // xor edx, edx
        self.bytes(&[0x0f, 0x30]); // wrmsr
    }

    /// Copies the dword at `from` to `to`.
    fn copy(&mut self, from: u16, to: u16) {
        self.load_eax(from);
        self.store(0x06, to);
    }
}

/// The leaves that the guest reads: the identity leaves and the explicit zero
/// leaves of a VM with one VP, then the sentinel leaves.
fn cpuid_leaves() -> Vec<u32> {
    reftime::hypervisor_cpuid_leaves(1)
        .iter()
        .map(|leaf| leaf.function)
        .chain(SENTINEL_LEAVES)
        .collect()
}

/// Returns the guest's code, which starts at [`CODE`], and its #GP handler,
/// which starts at [`GP_HANDLER`].
fn program() -> (Vec<u8>, Vec<u8>) {
    let mut code = Code::default();
    for (i, leaf) in cpuid_leaves().into_iter().enumerate() {
        let at = D_CPUID + 16 * u16::try_from(i).unwrap();
        code.mov_imm32(0xb8, leaf);
        code.bytes(&[0x66, 0x31, 0xc9]); // xor ecx, ecx
        code.bytes(&[0x0f, 0xa2]); // cpuid
        for (register, modrm) in [0x06, 0x1e, 0x0e, 0x16].into_iter().enumerate() {
            code.store(modrm, at + 4 * register as u16);
        }
    }
    code.read_msr(hvdef::HV_X64_MSR_VP_INDEX, D_VP_INDEX);
    code.write_msr(hvdef::HV_X64_MSR_GUEST_OS_ID, GUEST_OS_ID);
    code.read_msr(hvdef::HV_X64_MSR_GUEST_OS_ID, D_GUEST_OS_ID);
    code.read_msr(hvdef::HV_X64_MSR_TSC_FREQUENCY, D_TSC_HZ);
    code.read_msr(hvdef::HV_X64_MSR_APIC_FREQUENCY, D_APIC_HZ);
    code.write_msr(hvdef::HV_X64_MSR_REFERENCE_TSC, u32::from(PAGE) | 1);
    // Read the page as Linux does: the sequence, the TSC, the scale and the
    // offset, and the sequence again.
    code.copy(PAGE, D_SEQUENCE);
    code.bytes(&[0x0f, 0x31]); // rdtsc
    code.store(0x06, D_TSC);
    code.store(0x16, D_TSC + 4);
    for field in [8, 12, 16, 20] {
        code.copy(PAGE + field, D_SCALE + field - 8);
    }
    code.copy(PAGE, D_SEQUENCE_AGAIN);
    for msr in FAULTING_MSRS {
        code.mov_imm32(0xb9, msr);
        code.bytes(&[0x0f, 0x32]); // rdmsr, which the #GP handler skips
    }
    // Move the TSC ahead of itself by TSC_WRITE_AHEAD cycles, then read the
    // page again.
    code.copy(D_FAULTS, D_FAULTS_BEFORE_TSC_WRITE);
    code.bytes(&[0x0f, 0x31]); // rdtsc
    code.bytes(&[0x66, 0x81, 0xc2]); // add edx, TSC_WRITE_AHEAD >> 32
    code.bytes(&u32::try_from(TSC_WRITE_AHEAD >> 32).unwrap().to_le_bytes());
    code.mov_imm32(0xb9, x86defs::X86X_MSR_TSC);
    code.bytes(&[0x0f, 0x30]); // wrmsr, which the #GP handler skips if it faults
    read_page(&mut code, D_WRITTEN_SEQUENCE, D_WRITTEN_TSC);
    code.bytes(&[0xb0, DONE_MARK, 0xe6, MARK_PORT]); // mov al, DONE_MARK; out MARK_PORT, al
    code.bytes(&[0xfa, 0xf4]); // cli; hlt

    let mut handler = Code::default();
    handler.bytes(&[0xff, 0x06]); // inc word [D_FAULTS]
    handler.bytes(&D_FAULTS.to_le_bytes());
    handler.bytes(&[0x89, 0xe5]); // mov bp, sp
    handler.bytes(&[0x83, 0x46, 0x00, 0x02]); // add word [bp], 2: skip the rdmsr or wrmsr
    handler.bytes(&[0xcf]); // iret
    assert!(usize::from(CODE) + code.0.len() <= usize::from(GP_HANDLER));
    (code.0, handler.0)
}

// A partition in the time ABI's reference-time mode presents the guest the
// mode's identity leaves exactly, and zero past them; it grants the VP index,
// the guest OS ID, the frequency MSRs, at the backend's rates, and the
// reference TSC page, which the hypervisor keeps valid; the reference
// counter and IA32_TSC_ADJUST raise #GP; and a guest write of IA32_TSC does
// what `tsc_write` says.
fn reference_time_contract<H: Hypervisor>(
    fixture: &Fixture,
    hv: &mut H,
    tsc_write: TscWrite,
) -> anyhow::Result<()>
where
    H::Partition: Partition + PartitionAccessState + PartitionMemoryMapper,
{
    let selected = cpu_profile::select_auto(&cpu_profile::HostCpuSignature::current())
        .context("no pinned CPU profile serves this host")?;
    let profile = cpu_profile::PartitionProfile::pinned(selected.id())?;
    let (partition, mut binder) = fixture.build_reference_time(hv, profile)?;
    partition
        .reference_time()
        .context("the partition has no reference-time primitives")?
        .preflight()?;
    let caps = partition.caps();
    anyhow::ensure!(
        caps.hv1 && caps.hv1_reference_tsc_page,
        "the partition does not model Hyper-V with its reference TSC page"
    );
    let rates = caps
        .clock_frequencies
        .context("the backend reports no clock frequencies")?;

    let (code, handler) = program();
    let memory = fixture.memory();
    memory.write_at(CODE.into(), &code)?;
    memory.write_at(GP_HANDLER.into(), &handler)?;
    // The real-mode #GP vector, 13, points at the handler.
    memory.write_at(13 * 4, &[GP_HANDLER.to_le_bytes(), [0, 0]].concat())?;
    let mut processor = binder.bind()?;
    start_real_mode(&mut processor, CODE, STACK)?;
    // The VMM thaws partition time when it starts the VPs: MSHV runs no VP
    // while it is frozen.
    if let Some(time) = partition.supports_time_control() {
        time.thaw_time();
    }
    let marks = run(&partition, &mut processor, TIMEOUT)?;
    anyhow::ensure!(
        marks == [DONE_MARK],
        "the guest did not finish: it wrote {marks:x?}"
    );

    let read_u64 = |address: u16| memory.read_plain::<u64>(address.into());
    let read_u32 = |address: u16| memory.read_plain::<u32>(address.into());
    let leaves = cpuid_leaves();
    let mut results = Vec::with_capacity(leaves.len());
    for i in 0..leaves.len() {
        let at = D_CPUID + 16 * u16::try_from(i).unwrap();
        results.push([
            read_u32(at)?,
            read_u32(at + 4)?,
            read_u32(at + 8)?,
            read_u32(at + 12)?,
        ]);
    }
    let view = |function: u32| {
        leaves
            .iter()
            .position(|&leaf| leaf == function)
            .map_or([0; 4], |i| results[i])
    };
    reftime::check_identity(&mut |function, _| view(function), 1)?;
    for leaf in SENTINEL_LEAVES {
        anyhow::ensure!(
            view(leaf) == [0; 4],
            "CPUID {leaf:#x} reads {:#x?}",
            view(leaf)
        );
    }

    anyhow::ensure!(read_u64(D_VP_INDEX)? == 0, "the VP index is not 0");
    anyhow::ensure!(
        read_u64(D_GUEST_OS_ID)? == u64::from(GUEST_OS_ID),
        "the guest OS ID reads {:#x}",
        read_u64(D_GUEST_OS_ID)?
    );
    anyhow::ensure!(
        (read_u64(D_TSC_HZ)?, read_u64(D_APIC_HZ)?) == (rates.tsc_hz, rates.apic_hz),
        "the frequency MSRs read {} Hz and {} Hz, not the backend's {} Hz and {} Hz",
        read_u64(D_TSC_HZ)?,
        read_u64(D_APIC_HZ)?,
        rates.tsc_hz,
        rates.apic_hz
    );

    let sequence = read_u32(D_SEQUENCE)?;
    let scale = read_u64(D_SCALE)?;
    anyhow::ensure!(
        sequence != 0 && sequence != u32::MAX && sequence == read_u32(D_SEQUENCE_AGAIN)?,
        "the reference TSC page is invalid or changed: sequence {sequence:#x}, then {:#x}",
        read_u32(D_SEQUENCE_AGAIN)?
    );
    anyhow::ensure!(scale != 0, "the reference TSC page has scale 0");
    let page_time = ((u128::from(read_u64(D_TSC)?) * u128::from(scale)) >> 64) as u64;
    let page_time = page_time.wrapping_add(read_u64(D_OFFSET)?);
    let partition_time = partition.access_state(Vtl::Vtl0).reftime()?.value;
    let lag = partition_time.wrapping_sub(page_time) as i64;
    anyhow::ensure!(
        (-MAX_REFERENCE_LEAD..=MAX_REFERENCE_LAG).contains(&lag),
        "the page gave reference time {page_time}, and the partition then read {partition_time}"
    );

    let faults_before_write = read_u32(D_FAULTS_BEFORE_TSC_WRITE)? & 0xffff;
    anyhow::ensure!(
        faults_before_write == FAULTING_MSRS.len() as u32,
        "{faults_before_write} of the reads of {FAULTING_MSRS:#x?} raised #GP"
    );
    let write_faulted = read_u32(D_FAULTS)? & 0xffff != faults_before_write;
    let before = PageRead::load(memory, D_SEQUENCE, D_TSC)?;
    let after = PageRead::load(memory, D_WRITTEN_SEQUENCE, D_WRITTEN_TSC)?;
    // The TSC cycles from the page read before the write to the one after it,
    // which include TSC_WRITE_AHEAD if the write took effect.
    let elapsed = after.tsc.wrapping_sub(before.tsc);
    let max_elapsed = rates.tsc_hz * TIMEOUT.as_secs();
    match tsc_write {
        TscWrite::Faults => {
            anyhow::ensure!(
                write_faulted,
                "the guest's write of IA32_TSC did not raise #GP"
            );
            anyhow::ensure!(
                elapsed < max_elapsed,
                "the guest's TSC moved by {elapsed} cycles across its write of IA32_TSC"
            );
            let after_time = after.time().with_context(|| {
                format!(
                    "the guest's write of IA32_TSC invalidated the page: sequence {:#x}, then {:#x}",
                    after.sequence, after.sequence_again
                )
            })?;
            anyhow::ensure!(
                (after.scale, after.offset) == (before.scale, before.offset),
                "the guest's write of IA32_TSC changed the page's scale and offset from {:#x} \
                 and {:#x} to {:#x} and {:#x}",
                before.scale,
                before.offset,
                after.scale,
                after.offset
            );
            let lag = partition_time.wrapping_sub(after_time) as i64;
            anyhow::ensure!(
                (-MAX_REFERENCE_LEAD..=MAX_REFERENCE_LAG).contains(&lag),
                "after the guest's write of IA32_TSC, the page gave reference time {after_time}, \
                 and the partition then read {partition_time}"
            );
        }
        TscWrite::InvalidatesPage => {
            anyhow::ensure!(!write_faulted, "the guest's write of IA32_TSC raised #GP");
            anyhow::ensure!(
                elapsed.wrapping_sub(TSC_WRITE_AHEAD) < max_elapsed,
                "the guest's TSC moved by {elapsed} cycles across its write of IA32_TSC, which \
                 moved it ahead by {TSC_WRITE_AHEAD}"
            );
            anyhow::ensure!(
                (after.sequence, after.sequence_again) == (0, 0),
                "the guest's write of IA32_TSC left the page valid: sequence {:#x}, then {:#x}",
                after.sequence,
                after.sequence_again
            );
        }
    }
    Ok(())
}

/// Where the restore test's guest stores what it read, besides its page read
/// before the capture: the two sequence loads of the read that the capture
/// tears, and a page read after the restore, as [`read_page`] lays it out.
const D_TORN_SEQUENCE: u16 = 0x2100;
const D_TORN_SEQUENCE_AGAIN: u16 = 0x2104;
const D_AFTER_SEQUENCE: u16 = 0x2108;
const D_AFTER_TSC: u16 = 0x2110;
/// How many TSC cycles the restore test's guest spins for after the restore,
/// before it reads the page, which the test sets.
const D_SPIN: u16 = 0x2128;
/// The restore test guest's mark once the capture may stop it, in the middle
/// of a page read.
const TORN_MARK: u8 = b'T';
/// Its mark once it has read the page after the restore.
const RESTORED_MARK: u8 = b'R';

/// Appends a page read as Linux does it to `code`: the sequence at
/// `sequence`, the TSC, the scale and the offset at `tsc` and the two
/// quadwords after it, and the sequence again at `sequence + 4`.
fn read_page(code: &mut Code, sequence: u16, tsc: u16) {
    code.copy(PAGE, sequence);
    code.bytes(&[0x0f, 0x31]); // rdtsc
    code.store(0x06, tsc);
    code.store(0x16, tsc + 4);
    for field in [8, 12, 16, 20] {
        code.copy(PAGE + field, tsc + field);
    }
    code.copy(PAGE, sequence + 4);
}

/// Returns the restore test's guest code, which starts at [`CODE`]: it
/// enables the page, reads it, and loads its sequence, then stops for the
/// capture; after the restore, it loads the sequence again, as the second
/// load of the read that the capture tore, spins for the TSC cycles at
/// [`D_SPIN`], and reads the page.
fn restore_program() -> Vec<u8> {
    let mut code = Code::default();
    code.write_msr(hvdef::HV_X64_MSR_REFERENCE_TSC, u32::from(PAGE) | 1);
    read_page(&mut code, D_SEQUENCE, D_TSC);
    code.copy(PAGE, D_TORN_SEQUENCE);
    code.bytes(&[0xb0, TORN_MARK, 0xe6, MARK_PORT]);
    code.copy(PAGE, D_TORN_SEQUENCE_AGAIN);
    code.bytes(&[0x0f, 0x31]); // rdtsc
    code.bytes(&[0x66, 0x89, 0xc6]); // mov esi, eax
    code.bytes(&[0x0f, 0x31]); // spin: rdtsc
    code.bytes(&[0x66, 0x29, 0xf0]); // sub eax, esi
    code.bytes(&[0x66, 0x3b, 0x06]); // cmp eax, [D_SPIN]
    code.bytes(&D_SPIN.to_le_bytes());
    code.bytes(&[0x72, 0xf4]); // jb spin
    read_page(&mut code, D_AFTER_SEQUENCE, D_AFTER_TSC);
    code.bytes(&[0xb0, RESTORED_MARK, 0xe6, MARK_PORT]);
    code.bytes(&[0xfa, 0xf4]); // cli; hlt
    assert!(usize::from(CODE) + code.0.len() <= usize::from(PAGE));
    code.0
}

/// A page read that the guest stored: its two sequence loads, the TSC, and
/// the scale and offset.
struct PageRead {
    sequence: u32,
    sequence_again: u32,
    tsc: u64,
    scale: u64,
    offset: u64,
}

impl PageRead {
    fn load(memory: &guestmem::GuestMemory, sequence: u16, tsc: u16) -> anyhow::Result<Self> {
        Ok(Self {
            sequence: memory.read_plain(sequence.into())?,
            sequence_again: memory.read_plain((sequence + 4).into())?,
            tsc: memory.read_plain(tsc.into())?,
            scale: memory.read_plain((tsc + 8).into())?,
            offset: memory.read_plain((tsc + 16).into())?,
        })
    }

    /// Returns the reference time that the read gives, if the page was valid
    /// and unchanged throughout it.
    fn time(&self) -> Option<u64> {
        (self.sequence != 0 && self.sequence != u32::MAX && self.sequence == self.sequence_again)
            .then(|| {
                (((u128::from(self.tsc) * u128::from(self.scale)) >> 64) as u64)
                    .wrapping_add(self.offset)
            })
    }
}

// A capture in the time ABI's reference-time mode stops a VP in the middle of
// a read of the reference TSC page, between its two loads of the page's
// sequence number, and saves the partition at the capture anchor. A restore
// into a new partition resumes reference time from the anchor's, `R_c`, and
// VP 0's TSC from the anchor's, `T_c`, and the reader finds another sequence
// number than the one that it loaded first, so it retries the read rather
// than combine the page's old and new contents. The page that it then reads
// gives the partition's reference time.
fn reference_time_restore<H: Hypervisor>(fixture: &Fixture, hv: &mut H) -> anyhow::Result<()>
where
    H::Partition: Partition + PartitionAccessState + PartitionMemoryMapper,
{
    restore_and_read(fixture, hv, 0, Duration::ZERO, false)
}

// A restore with the `invalidate-reference-page` test hook invalidates the
// reference TSC page for good as reference time restarts: the reader that
// the capture tore, and the guest's page read after the restore, find
// sequence number 0, which tells a reader that the page is invalid.
fn reference_time_restore_invalidated<H: Hypervisor>(
    fixture: &Fixture,
    hv: &mut H,
) -> anyhow::Result<()>
where
    H::Partition: Partition + PartitionAccessState + PartitionMemoryMapper,
{
    restore_and_read(fixture, hv, 0, Duration::ZERO, true)
}

/// Runs the restore test, whose restore runs the guest TSC at the native rate
/// offset by `tsc_rate_offset_ppm`, and invalidates the page with
/// `invalidate_page`, and whose guest spins for `spin` after the restore
/// before it reads the page.
fn restore_and_read<H: Hypervisor>(
    fixture: &Fixture,
    hv: &mut H,
    tsc_rate_offset_ppm: i32,
    spin: Duration,
    invalidate_page: bool,
) -> anyhow::Result<()>
where
    H::Partition: Partition + PartitionAccessState + PartitionMemoryMapper,
{
    let selected = cpu_profile::select_auto(&cpu_profile::HostCpuSignature::current())
        .context("no pinned CPU profile serves this host")?;
    let memory = fixture.memory();
    memory.write_at(CODE.into(), &restore_program())?;

    let profile = cpu_profile::PartitionProfile::pinned(selected.id())?;
    let (vm_state, mut vp_state, anchor, freezes_time) = {
        let (partition, mut binder) = fixture.build_reference_time(hv, profile)?;
        let backend = partition
            .reference_time()
            .context("the partition has no reference-time primitives")?;
        backend.preflight()?;
        let mut processor = binder.bind()?;
        start_real_mode(&mut processor, CODE, STACK)?;
        let time = partition.supports_time_control();
        if let Some(time) = time {
            time.thaw_time();
        }
        // Let the page's time and sequence move past their first values.
        std::thread::sleep(Duration::from_millis(20));
        let marks = run(&partition, &mut processor, TIMEOUT)?;
        anyhow::ensure!(
            marks == [TORN_MARK],
            "the guest did not stop in its page read: it wrote {marks:x?}"
        );

        // The capture: the partition unit's stop freezes time where it can,
        // then the save, then the anchor.
        if let Some(time) = time {
            time.freeze_time();
        }
        // A hypervisor that keeps the page's sequence number itself, rather
        // than in guest RAM, freezes time, and the saved state holds the
        // sequence number.
        anyhow::ensure!(
            partition.caps().hv1_reference_tsc_sequence == backend.freezes_time(),
            "the partition {} the page's sequence number in its saved state",
            if backend.freezes_time() {
                "does not hold"
            } else {
                "holds"
            }
        );
        let vm_state = partition.access_state(Vtl::Vtl0).save_all()?;
        let vp_state = processor.access_state(Vtl::Vtl0).save_all()?;
        let anchor = backend.capture_anchor()?;
        (vm_state, vp_state, anchor, backend.freezes_time())
    };
    let before = PageRead::load(memory, D_SEQUENCE, D_TSC)?;
    let before_time = before
        .time()
        .context("the page was invalid or changed during the read before the capture")?;
    let torn_sequence: u32 = memory.read_plain(D_TORN_SEQUENCE.into())?;
    let r_c = anchor.reading.reference_time;
    anyhow::ensure!(
        before_time <= r_c,
        "the guest read reference time {before_time} before the capture anchor's {r_c}"
    );

    let profile = cpu_profile::PartitionProfile::pinned(selected.id())?;
    let (partition, mut binder) = fixture.build_reference_time(hv, profile)?;
    let backend = partition
        .reference_time()
        .context("the partition has no reference-time primitives")?;
    backend.preflight()?;
    let mut processor = binder.bind()?;
    partition.access_state(Vtl::Vtl0).restore_all(&vm_state)?;
    // A backend whose time runs resumes the TSC from the anchor itself.
    if !freezes_time {
        vp_state.clear_tsc();
    }
    processor.access_state(Vtl::Vtl0).restore_all(&vp_state)?;
    let resumed = backend.resume_time(&ResumeFrom {
        reference_time: r_c,
        tsc: anchor.tsc,
        tsc_rate_offset_ppm,
        invalidate_page,
    })?;
    let spin_cycles = u32::try_from(u128::from(resumed.tsc_hz) * spin.as_nanos() / 1_000_000_000)?;
    memory.write_plain(D_SPIN.into(), &spin_cycles)?;
    let marks = run(&partition, &mut processor, TIMEOUT)?;
    let partition_time = partition.access_state(Vtl::Vtl0).reftime()?.value;
    let since_resume_ns = virt::time_abi::host::sample_host_time()?
        .monotonic_ns
        .saturating_sub(resumed.host.monotonic_ns);
    anyhow::ensure!(
        marks == [RESTORED_MARK],
        "the guest did not finish after the restore: it wrote {marks:x?}"
    );

    let torn_sequence_again: u32 = memory.read_plain(D_TORN_SEQUENCE_AGAIN.into())?;
    let after = PageRead::load(memory, D_AFTER_SEQUENCE, D_AFTER_TSC)?;
    if invalidate_page {
        anyhow::ensure!(
            torn_sequence_again == 0 && after.sequence == 0 && after.sequence_again == 0,
            "the page stayed valid after the restore that invalidated it: the guest loaded \
             sequence {torn_sequence_again:#x}, then {:#x} and {:#x}",
            after.sequence,
            after.sequence_again
        );
        return Ok(());
    }
    anyhow::ensure!(
        torn_sequence_again != torn_sequence && torn_sequence_again != 0,
        "the reader that the capture tore finds sequence {torn_sequence_again:#x} after the \
         restore, and {torn_sequence:#x} before it, so it does not retry"
    );
    let after_time = after
        .time()
        .context("the page was invalid or changed during the read after the restore")?;
    let since_anchor = after_time.wrapping_sub(r_c) as i64;
    let restore_latency = i64::try_from(since_resume_ns / 100)? + MAX_REFERENCE_LEAD;
    anyhow::ensure!(
        (-1..=restore_latency).contains(&since_anchor),
        "the guest read reference time {after_time} after the restore: {since_anchor} past the \
         capture anchor's {r_c}, which the time since the restore anchor bounds by \
         {restore_latency}"
    );
    // A page that the hypervisor scaled for another TSC rate than the guest
    // TSC's would run ahead of, or behind, the partition's reference time.
    let lag = partition_time.wrapping_sub(after_time) as i64;
    anyhow::ensure!(
        (-MAX_REFERENCE_LEAD..=MAX_REFERENCE_LAG).contains(&lag),
        "the page gave reference time {after_time} after the restore, and the partition then \
         read {partition_time}"
    );
    let tsc_since_anchor = after.tsc.wrapping_sub(anchor.tsc) as i64;
    let tsc_latency = i64::try_from(
        u128::from(since_resume_ns + 1_000_000) * u128::from(resumed.tsc_hz) / 1_000_000_000,
    )?;
    anyhow::ensure!(
        (0..=tsc_latency).contains(&tsc_since_anchor),
        "VP 0's TSC is {} after the restore: {tsc_since_anchor} cycles past the capture \
         anchor's {}",
        after.tsc,
        anchor.tsc
    );
    Ok(())
}

macro_rules! reference_time_test {
    ($backend:ident, $tsc_write:expr) => {
        petri::multitest!(vec![
            crate::native::$backend::test(
                concat!(stringify!($backend), "::reference_time_contract"),
                true,
                || {
                    // Evaluate the capabilities, as `backend_test!` does, so
                    // that a failed probe fails the test.
                    let _ = crate::native::$backend::capabilities(true);
                    cpu_profile::select_auto(&cpu_profile::HostCpuSignature::current()).is_ok()
                },
                async |driver, mut hv| {
                    reference_time_contract(
                        &Fixture::with_ram(driver, RAM_SIZE).await?,
                        &mut hv,
                        $tsc_write,
                    )
                },
            ),
            crate::native::$backend::test(
                concat!(stringify!($backend), "::reference_time_restore"),
                true,
                || {
                    let _ = crate::native::$backend::capabilities(true);
                    cpu_profile::select_auto(&cpu_profile::HostCpuSignature::current()).is_ok()
                },
                async |driver, mut hv| {
                    reference_time_restore(&Fixture::with_ram(driver, RAM_SIZE).await?, &mut hv)
                },
            ),
            crate::native::$backend::test(
                concat!(stringify!($backend), "::reference_time_restore_invalidated"),
                true,
                || {
                    let _ = crate::native::$backend::capabilities(true);
                    cpu_profile::select_auto(&cpu_profile::HostCpuSignature::current()).is_ok()
                },
                async |driver, mut hv| {
                    reference_time_restore_invalidated(
                        &Fixture::with_ram(driver, RAM_SIZE).await?,
                        &mut hv,
                    )
                },
            ),
        ]);
    };
}

#[cfg(target_os = "linux")]
reference_time_test!(kvm, TscWrite::Faults);
#[cfg(target_os = "linux")]
reference_time_test!(mshv, TscWrite::InvalidatesPage);
#[cfg(windows)]
reference_time_test!(whp, TscWrite::Faults);
