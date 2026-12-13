// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Linux /dev/mshv implementation of the virt::generic interfaces.

#![cfg(all(target_os = "linux", guest_is_native))]
// UNSAFETY: Calling HV APIs and manually managing memory.
#![expect(unsafe_code)]

mod run_vp;
mod timing;

cfg_select! {
    guest_arch = "aarch64" => {
        mod aarch64;
        use aarch64 as arch;
    }
    guest_arch = "x86_64" => {
        mod x86_64;
        use x86_64 as arch;
    }
}

// irqfd is arch-independent (MSI routing + MSHV_IRQFD), wired up on both
// x86_64 and aarch64.
pub mod irqfd;

use anyhow::Context as _;
use guestmem::DoorbellRegistration;
use guestmem::GuestMemory;
use hv1_emulator::message_queues::MessageQueues;
use hvdef::HV_PAGE_SHIFT;
use hvdef::HvDeliverabilityNotificationsRegister;
use hvdef::HvError;
use hvdef::HvMessage;
use hvdef::HvMessageType;
use hvdef::HvPartitionPropertyCode;
use hvdef::Vtl;
use hvdef::hypercall::HV_INTERCEPT_ACCESS_MASK_EXECUTE;
use hvdef::hypercall::HvRegisterAssoc;
use inspect::Inspect;
use inspect::InspectMut;
use mshv_bindings::MSHV_SET_MEM_BIT_EXECUTABLE;
use mshv_bindings::MSHV_SET_MEM_BIT_WRITABLE;
use mshv_bindings::mshv_install_intercept;
use mshv_bindings::mshv_user_mem_region;
use mshv_ioctls::Mshv;
use mshv_ioctls::MshvError;
use mshv_ioctls::VcpuFd;
use mshv_ioctls::VmFd;
use mshv_ioctls::set_bits;
use pal::unix::pthread::*;
use pal_event::Event;
use parking_lot::Mutex;
use parking_lot::RwLock;
use std::convert::Infallible;
use std::future::poll_fn;
use std::io;
use std::os::fd::AsFd;
use std::os::fd::AsRawFd;
use std::os::fd::IntoRawFd as _;
use std::sync::Arc;
use std::sync::Weak;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
use std::task::Waker;
use thiserror::Error;
use virt::NeedsYield;
use virt::PartitionAccessState;
use virt::ProtoPartitionConfig;
use virt::StopVp;
use virt::VpHaltReason;
use virt::VpIndex;
use virt::io::CpuIo;
use vmcore::interrupt::Interrupt;
use vmcore::reference_time::GetReferenceTime;
use vmcore::reference_time::ReferenceTimeResult;
use vmcore::synic::GuestEventPort;

/// Extension trait for [`VcpuFd`] to accept hvdef register types directly.
trait VcpuFdExt {
    fn get_hvdef_regs(&self, regs: &mut [HvRegisterAssoc]) -> Result<(), KernelError>;
    fn set_hvdef_regs(&self, regs: &[HvRegisterAssoc]) -> Result<(), KernelError>;
}

impl VcpuFdExt for VcpuFd {
    fn get_hvdef_regs(&self, regs: &mut [HvRegisterAssoc]) -> Result<(), KernelError> {
        use mshv_bindings::hv_register_assoc;
        const {
            assert!(size_of::<HvRegisterAssoc>() == size_of::<hv_register_assoc>());
            assert!(align_of::<HvRegisterAssoc>() >= align_of::<hv_register_assoc>());
        }
        // SAFETY: HvRegisterAssoc and hv_register_assoc have the same layout.
        self.get_reg(unsafe {
            std::mem::transmute::<&mut [HvRegisterAssoc], &mut [hv_register_assoc]>(regs)
        })?;
        Ok(())
    }

    fn set_hvdef_regs(&self, regs: &[HvRegisterAssoc]) -> Result<(), KernelError> {
        use mshv_bindings::hv_register_assoc;
        const {
            assert!(size_of::<HvRegisterAssoc>() == size_of::<hv_register_assoc>());
            assert!(align_of::<HvRegisterAssoc>() >= align_of::<hv_register_assoc>());
        }
        // SAFETY: HvRegisterAssoc and hv_register_assoc have the same layout.
        self.set_reg(unsafe {
            std::mem::transmute::<&[HvRegisterAssoc], &[hv_register_assoc]>(regs)
        })?;
        Ok(())
    }
}

/// Hypervisor backend for Linux /dev/mshv.
#[derive(Debug)]
pub struct LinuxMshv {
    mshv: Mshv,
    snp_disable_cpuid_offload: bool,
}

impl LinuxMshv {
    /// Creates a new instance of the LinuxMshv hypervisor backend.
    pub fn new() -> io::Result<Self> {
        let file = fs_err::File::open("/dev/mshv")?;
        Ok(Self::from(std::fs::File::from(file)))
    }

    /// Configures whether MSHV SNP CPUID offloads are disabled.
    pub fn with_snp_cpuid_offload_disabled(mut self, disabled: bool) -> Self {
        self.snp_disable_cpuid_offload = disabled;
        self
    }
}

impl From<std::fs::File> for LinuxMshv {
    fn from(file: std::fs::File) -> Self {
        LinuxMshv {
            // SAFETY: We take ownership of the file descriptor and pass it to Mshv.
            // TODO: fix mshv_bindings to not need this unsafe code.
            mshv: unsafe { Mshv::new_with_fd_number(file.into_raw_fd()) },
            snp_disable_cpuid_offload: false,
        }
    }
}

impl<'a> MshvProtoPartition<'a> {
    /// Performs the post-init partition setup common to both architectures:
    /// creates VPs, BSP, installs intercepts, sets up the signal handler,
    /// and checks for unsupported VTL2 configuration.
    /// On x86_64, the BSP is instead created when partition memory is finalized.
    fn new(config: ProtoPartitionConfig<'a>, vmfd: VmFd) -> Result<Self, Error> {
        if config.processor_topology.vp_count() > u8::MAX as u32 {
            return Err(ErrorInner::TooManyVps(config.processor_topology.vp_count()).into());
        }

        let vps = config
            .processor_topology
            .vps_arch()
            .map(|vp| MshvVpInner {
                vp_info: vp,
                thread: RwLock::new(None),
                needs_yield: NeedsYield::new(),
                message_queues: MessageQueues::new(),
                message_queues_pending: AtomicBool::new(false),
                #[cfg(guest_arch = "x86_64")]
                extint_pending: AtomicBool::new(false),
                #[cfg(guest_arch = "x86_64")]
                created: AtomicBool::new(false),
                #[cfg(guest_arch = "x86_64")]
                lapic_written: AtomicBool::new(false),
                waker: RwLock::new(None),
            })
            .collect();

        #[cfg(guest_arch = "aarch64")]
        let bsp = vmfd
            .create_vcpu(0)
            .map_err(|e| ErrorInner::CreateVcpu(e.into()))?;

        // Nested partitions leave HV#1 handling to L0. OpenVMM's intercepts
        // service its VMBus server, which is unavailable in this mode.
        if !config.nested_virt {
            vmfd.install_intercept(mshv_install_intercept {
                access_type_mask: HV_INTERCEPT_ACCESS_MASK_EXECUTE,
                intercept_type: hvdef::hypercall::HvInterceptType::HvInterceptTypeHypercall.0,
                intercept_parameter: Default::default(),
            })
            .map_err(|e| {
                ErrorInner::InstallIntercept(
                    hvdef::hypercall::HvInterceptType::HvInterceptTypeHypercall,
                    e.into(),
                )
            })?;

            vmfd.install_intercept(mshv_install_intercept {
                access_type_mask: HV_INTERCEPT_ACCESS_MASK_EXECUTE,
                intercept_type:
                    hvdef::hypercall::HvInterceptType::HvInterceptTypeUnknownSynicConnection.0,
                intercept_parameter: Default::default(),
            })
            .map_err(|e| {
                ErrorInner::InstallIntercept(
                    hvdef::hypercall::HvInterceptType::HvInterceptTypeUnknownSynicConnection,
                    e.into(),
                )
            })?;

            vmfd.install_intercept(mshv_install_intercept {
                access_type_mask: HV_INTERCEPT_ACCESS_MASK_EXECUTE,
                intercept_type:
                    hvdef::hypercall::HvInterceptType::HvInterceptTypeRetargetInterruptWithUnknownDeviceId.0,
                intercept_parameter: Default::default(),
            })
            .map_err(|e| {
                ErrorInner::InstallIntercept(
                    hvdef::hypercall::HvInterceptType::HvInterceptTypeRetargetInterruptWithUnknownDeviceId,
                    e.into(),
                )
            })?;
        }

        run_vp::init().map_err(ErrorInner::RunVpSignal)?;

        if let Some(hv_config) = &config.hv_config {
            if hv_config.vtl2.is_some() {
                return Err(ErrorInner::Vtl2NotSupported.into());
            }
        }

        Ok(MshvProtoPartition {
            config,
            #[cfg(guest_arch = "x86_64")]
            isolation: arch::MshvProtoPartitionIsolation::None,
            #[cfg(guest_arch = "x86_64")]
            cpu_profile_host: None,
            vmfd,
            vps,
            #[cfg(guest_arch = "aarch64")]
            bsp,
        })
    }
}

/// Returns whether MSHV is available on this machine.
pub fn is_available() -> Result<bool, Error> {
    match std::fs::metadata("/dev/mshv") {
        Ok(_) => Ok(true),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(ErrorInner::AvailableCheck(err).into()),
    }
}

/// Probes partition scrub support using a temporary, non-isolated partition.
pub fn is_partition_scrub_available() -> bool {
    let probe = || -> anyhow::Result<bool> {
        let hv = LinuxMshv::new().context("open MSHV for partition scrub probe")?;
        let vmfd = hv
            .mshv
            .create_vm()
            .context("create scrub probe partition")?;
        vmfd.initialize()
            .context("initialize scrub probe partition")?;
        let _vp = vmfd.create_vcpu(0).context("create scrub probe VP")?;
        scrub_partition(&vmfd).context("scrub probe partition")
    };
    match probe() {
        Ok(supported) => supported,
        Err(err) => {
            tracing::warn!(error = &*err, "MSHV partition scrub probe failed");
            false
        }
    }
}

/// Returns whether MSHV can create SEV-SNP partitions on this machine.
/// This function currently probes SNP availability by attempting to create
/// a temporary SNP partition.
///
/// The probe does not initialize the partition. The mshv_root driver cannot
/// tear down an initialized SNP partition that never imported its memory, so
/// that partition would permanently use one of the host's SNP partition slots.
///
/// TODO: Replace this probe with a proper usermode query once the MSHV
/// driver exposes SNP status.
#[cfg(guest_arch = "x86_64")]
pub fn is_snp_available() -> bool {
    let probe = || -> Result<(), MshvError> {
        let mshv = Mshv::new()?;
        mshv.create_vm_with_type(mshv_ioctls::VmType::Snp)?;
        Ok(())
    };
    match probe() {
        Ok(()) => true,
        Err(err) => {
            tracing::debug!(
                error = &err as &dyn std::error::Error,
                "SNP partition probe failed"
            );
            false
        }
    }
}

/// Prototype partition.
pub struct MshvProtoPartition<'a> {
    config: ProtoPartitionConfig<'a>,
    #[cfg(guest_arch = "x86_64")]
    isolation: arch::MshvProtoPartitionIsolation,
    /// The processor features the host partition offered, read when the
    /// partition has a CPU profile.
    #[cfg(guest_arch = "x86_64")]
    cpu_profile_host: Option<cpu_profile::hv_banks::HvFeatures>,
    vmfd: VmFd,
    vps: Vec<MshvVpInner>,
    #[cfg(guest_arch = "aarch64")]
    bsp: VcpuFd,
}

/// A partition running on the /dev/mshv hypervisor.
#[derive(Inspect)]
pub struct MshvPartition {
    #[inspect(flatten)]
    inner: Arc<MshvPartitionInner>,
    #[inspect(skip)]
    synic_ports: Arc<virt::synic::SynicPorts<MshvPartitionInner>>,
}

enum MshvIsolationState {
    None,
    #[cfg(guest_arch = "x86_64")]
    Snp(arch::SnpPartitionState),
}

impl MshvIsolationState {
    #[cfg(guest_arch = "x86_64")]
    fn check_vp_state_supported(&self) -> Result<(), Error> {
        match self {
            Self::None => Ok(()),
            Self::Snp(_) => Err(ErrorInner::IsolatedVpStateUnsupported.into()),
        }
    }

    fn supports_device_memory(&self) -> bool {
        // TODO: Track device backing separately from SNP RAM before supporting
        // it, so it cannot become private or receive SNP host-access operations.
        matches!(self, Self::None)
    }

    #[cfg(guest_arch = "x86_64")]
    fn initial_vp_state_source(&self) -> virt::InitialVpStateSource {
        match self {
            Self::None => virt::InitialVpStateSource::Registers,
            Self::Snp(_) => virt::InitialVpStateSource::ImportedContext,
        }
    }

    #[cfg(guest_arch = "x86_64")]
    fn snp(&self) -> Option<&arch::SnpPartitionState> {
        match self {
            Self::None => None,
            Self::Snp(snp) => Some(snp),
        }
    }

    fn map_user_memory(&self, vmfd: &VmFd, region: mshv_user_mem_region) -> anyhow::Result<bool> {
        match self {
            Self::None => {
                vmfd.map_user_memory(region)?;
                Ok(true)
            }
            #[cfg(guest_arch = "x86_64")]
            Self::Snp(snp) => match *snp.launch_state.lock() {
                // Record pre-launch mappings without exposing them to MSHV.
                // SNP launch flushes them after loader writes are complete.
                arch::SnpLaunchState::NotStarted => Ok(false),
                arch::SnpLaunchState::Started => {
                    anyhow::bail!("cannot add a memory mapping while SNP launch is in progress")
                }
                arch::SnpLaunchState::Finished => {
                    vmfd.map_user_memory(region)?;
                    Ok(true)
                }
                arch::SnpLaunchState::Failed => {
                    anyhow::bail!("cannot add a memory mapping after SNP launch failed")
                }
            },
        }
    }
}

#[derive(Inspect)]
struct MshvPartitionInner {
    #[inspect(skip)]
    vmfd: VmFd,
    /// The BSP's VcpuFd, retained for partition-level register access
    /// (VM state get/set). Only used while VPs are stopped.
    #[cfg(guest_arch = "aarch64")]
    #[inspect(skip)]
    bsp_vcpufd: VcpuFd,
    #[cfg(guest_arch = "x86_64")]
    #[inspect(rename = "memory_finalized", with = "|x| x.get().is_some()")]
    finalized: std::sync::OnceLock<arch::finalize::MshvFinalizedPartition>,
    #[inspect(skip)]
    memory: Mutex<MshvMemoryRangeState>,
    gm: GuestMemory,
    mem_layout: vm_topology::memory::MemoryLayout,
    #[inspect(skip)]
    vps: Vec<MshvVpInner>,
    #[cfg(guest_arch = "x86_64")]
    irq_routes: virt::irqcon::IrqRoutes,
    #[inspect(skip)]
    gsi_states: Mutex<Box<[irqfd::GsiState; irqfd::NUM_GSIS]>>,
    #[cfg(guest_arch = "aarch64")]
    caps: virt::PartitionCapabilities,
    synic_ports: virt::synic::SynicPortMap,
    #[cfg(guest_arch = "x86_64")]
    #[inspect(flatten)]
    config: arch::finalize::CreationConfig,
    #[cfg(guest_arch = "x86_64")]
    software_devices: virt::x86::apic_software_device::ApicSoftwareDevices,
    #[inspect(skip)]
    isolation: MshvIsolationState,
    time_frozen: Mutex<bool>,
    /// Whether the current partition reset scrubbed hypervisor-managed state.
    /// Published before per-VP reset requests are dispatched.
    reset_with_scrub: AtomicBool,
    /// The CPU profile state, for a partition built with one.
    #[cfg(guest_arch = "x86_64")]
    #[inspect(skip)]
    cpu_profile: Option<arch::cpu_profile::MshvCpuProfile>,
    /// The NVX time ABI state, for a partition built with it in its raw-TSC
    /// mode.
    #[cfg(guest_arch = "x86_64")]
    time_abi: Option<arch::time_abi::MshvTimeAbi>,
    /// Whether the partition was built with the time ABI in its
    /// reference-time mode.
    #[cfg(guest_arch = "x86_64")]
    reference_time: bool,
    /// The partition unit's freeze of partition time that holds, dated,
    /// which anchors a capture in the reference-time mode.
    #[cfg(guest_arch = "x86_64")]
    #[inspect(skip)]
    freeze_date: virt::time_abi::reftime::FreezeDate,
    /// aarch64 GIC MSI controller config, used to decode PCIe MSIs into SPI
    /// assertions via a v2m frame.
    #[cfg(guest_arch = "aarch64")]
    #[inspect(skip)]
    gic_msi: vm_topology::processor::aarch64::GicMsiController,
}

struct MshvVpInner {
    vp_info: vm_topology::processor::TargetVpInfo,
    thread: RwLock<Option<Pthread>>,
    needs_yield: NeedsYield,
    message_queues: MessageQueues,
    /// Set by device threads after enqueuing a message to signal the VP
    /// thread to flush its message queues.
    message_queues_pending: AtomicBool,
    /// Set when the userspace PIC pulses LINT0 and cleared after ExtINT delivery.
    #[cfg(guest_arch = "x86_64")]
    extint_pending: AtomicBool,
    /// Set once this VP exists in the hypervisor. The BSP is created when
    /// partition memory is finalized and an application processor when its
    /// binder is first bound, so a restore-time VP prefix leaves the suffix
    /// uncreated.
    #[cfg(guest_arch = "x86_64")]
    created: AtomicBool,
    /// Set when the VMM writes this VP's LAPIC state. The next VP run
    /// consumes it and re-asserts the highest pending edge-triggered vector
    /// (see `MshvProcessor::assert_pending_interrupt`).
    #[cfg(guest_arch = "x86_64")]
    lapic_written: AtomicBool,
    /// Waker for the VP run loop task. Set by the VP thread, used by device
    /// threads to re-poll the run loop when new messages are enqueued.
    waker: RwLock<Option<Waker>>,
}

impl MshvVpInner {
    fn reset(&self) {
        let Self {
            vp_info: _,
            thread: _,
            needs_yield: _,
            message_queues,
            message_queues_pending,
            #[cfg(guest_arch = "x86_64")]
            extint_pending,
            // The VP still exists in the hypervisor after a reset.
            #[cfg(guest_arch = "x86_64")]
                created: _,
            // Reset rewrites the LAPIC, and the next run consumes this flag.
            #[cfg(guest_arch = "x86_64")]
                lapic_written: _,
            waker: _,
        } = self;

        message_queues.clear();
        message_queues_pending.store(false, Ordering::Relaxed);
        // The PIC is reset too, so an ExtINT that it signaled is stale.
        #[cfg(guest_arch = "x86_64")]
        extint_pending.store(false, Ordering::Release);
    }
}

struct MshvVpInnerCleaner<'a> {
    vpinner: &'a MshvVpInner,
}

impl Drop for MshvVpInnerCleaner<'_> {
    fn drop(&mut self) {
        self.vpinner.thread.write().take();
    }
}

impl GetReferenceTime for MshvPartitionInner {
    fn now(&self) -> ReferenceTimeResult {
        // Use the partition property instead of a VP register to avoid
        // deadlocking when VPs are running.
        let ref_time = self
            .vmfd
            .get_partition_property(HvPartitionPropertyCode::ReferenceTime.0)
            .unwrap();
        ReferenceTimeResult {
            ref_time,
            system_time: None,
        }
    }
}

impl virt::PartitionTimeControl for MshvPartition {
    fn freeze_time(&self) {
        // The freeze of a reference-time partition anchors a capture that
        // follows it.
        #[cfg(guest_arch = "x86_64")]
        if self.inner.reference_time {
            if let Some(bracket) = self
                .inner
                .freeze_time_dated()
                .expect("failed to freeze partition time")
            {
                self.inner.freeze_date.froze(bracket);
            }
            return;
        }
        self.inner
            .freeze_time()
            .expect("failed to freeze partition time");
    }

    fn thaw_time(&self) {
        #[cfg(guest_arch = "x86_64")]
        self.inner.freeze_date.thawed();
        self.inner
            .thaw_time()
            .expect("failed to thaw partition time");
    }
}

impl virt::ResetPartition for MshvPartition {
    type Error = Error;

    fn reset(&self) -> Result<(), Error> {
        let Self {
            inner,
            synic_ports: _,
        } = self;
        let MshvPartitionInner {
            vmfd,
            #[cfg(guest_arch = "aarch64")]
                bsp_vcpufd: _,
            #[cfg(guest_arch = "x86_64")]
                finalized: _,
            memory: _,
            gm: _,
            mem_layout: _,
            vps: _,
            #[cfg(guest_arch = "x86_64")]
            irq_routes,
            gsi_states: _,
            #[cfg(guest_arch = "aarch64")]
                caps: _,
            synic_ports: _,
            #[cfg(guest_arch = "x86_64")]
                config: _,
            #[cfg(guest_arch = "x86_64")]
                software_devices: _,
            isolation: _,
            time_frozen,
            reset_with_scrub,
            #[cfg(guest_arch = "x86_64")]
                cpu_profile: _,
            #[cfg(guest_arch = "x86_64")]
                time_abi: _,
            #[cfg(guest_arch = "x86_64")]
                reference_time: _,
            #[cfg(guest_arch = "x86_64")]
            freeze_date,
            #[cfg(guest_arch = "aarch64")]
                gic_msi: _,
        } = inner.as_ref();

        reset_with_scrub.store(false, Ordering::Release);
        // A reset freezes time without the partition unit, so no capture can
        // anchor on an earlier freeze.
        #[cfg(guest_arch = "x86_64")]
        freeze_date.thawed();
        let scrubbed = scrub_partition(vmfd).map_err(ErrorInner::ScrubPartition)?;

        #[cfg(guest_arch = "x86_64")]
        if inner.nested_virt() && !scrubbed {
            return Err(ErrorInner::NestedResetRequiresScrub.into());
        }

        #[cfg(guest_arch = "x86_64")]
        for irq in 0..virt::irqcon::IRQ_LINES as u8 {
            irq_routes.set_irq_route(irq, None);
        }

        if scrubbed {
            // Re-establish the frozen-time invariant even if the cached value
            // was already true before scrub.
            let mut frozen = time_frozen.lock();
            vmfd.set_partition_property(HvPartitionPropertyCode::TimeFreeze.0, 1)
                .map_err(|e| ErrorInner::SetPartitionProperty(e.into()))?;
            *frozen = true;
        }

        self.reset_arch_state(scrubbed)?;
        reset_with_scrub.store(scrubbed, Ordering::Release);
        tracing::debug!(scrubbed, "reset mshv partition");
        Ok(())
    }
}

/// Returns false only when the kernel does not implement partition scrub.
fn scrub_partition(vmfd: &VmFd) -> io::Result<bool> {
    // TODO: Use mshv-ioctls once it exposes MSHV_SCRUB_PARTITION.
    // SAFETY: The partition fd is valid, the ioctl takes no arguments, and
    // ResetPartition's caller has stopped all VPs and quiesced device work.
    let ret = unsafe { libc::ioctl(vmfd.as_raw_fd(), libc::_IO(0xb8, 0x0b) as _) };
    if ret < 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENOTTY) {
            return Ok(false);
        }
        return Err(err);
    }
    Ok(true)
}

impl MshvPartitionInner {
    fn vp(&self, vp_index: VpIndex) -> &MshvVpInner {
        &self.vps[vp_index.index() as usize]
    }

    /// Freezes partition time. Time stays frozen until [`Self::thaw_time`].
    fn freeze_time(&self) -> Result<(), Error> {
        let mut frozen = self.time_frozen.lock();
        if !*frozen {
            self.vmfd
                .set_partition_property(HvPartitionPropertyCode::TimeFreeze.0, 1)
                .map_err(|e| ErrorInner::SetPartitionProperty(e.into()))?;
            *frozen = true;
        }
        Ok(())
    }

    /// Freezes partition time, as [`Self::freeze_time`] does, and returns the
    /// host clock reads around the call that froze it, unless it was frozen
    /// already.
    #[cfg(guest_arch = "x86_64")]
    fn freeze_time_dated(
        &self,
    ) -> Result<
        Option<Result<virt::time_abi::reftime::HostBracket, virt::time_abi::TimeAbiError>>,
        Error,
    > {
        let mut frozen = self.time_frozen.lock();
        if *frozen {
            return Ok(None);
        }
        let (result, bracket) = virt::time_abi::reftime::HostBracket::around(|| {
            self.vmfd
                .set_partition_property(HvPartitionPropertyCode::TimeFreeze.0, 1)
        });
        result.map_err(|e| ErrorInner::SetPartitionProperty(e.into()))?;
        *frozen = true;
        Ok(Some(bracket))
    }

    /// Thaws frozen partition time, and returns the host clock reads around
    /// the call that thawed it (`E_REFTIME_SET` if time runs, or the thaw
    /// fails, which leaves it frozen).
    #[cfg(guest_arch = "x86_64")]
    fn thaw_time_dated(
        &self,
    ) -> Result<virt::time_abi::reftime::HostBracket, virt::time_abi::TimeAbiError> {
        use virt::time_abi::reftime::set_error;
        let mut frozen = self.time_frozen.lock();
        if !*frozen {
            return Err(set_error("partition time is not frozen"));
        }
        let (result, bracket) = virt::time_abi::reftime::HostBracket::around(|| {
            self.vmfd
                .set_partition_property(HvPartitionPropertyCode::TimeFreeze.0, 0)
        });
        result.map_err(|e| {
            set_error(format!(
                "cannot resume partition time: {}",
                Error::from(ErrorInner::SetPartitionProperty(e.into()))
            ))
        })?;
        *frozen = false;
        bracket
    }

    /// Thaws partition time if it is frozen.
    fn thaw_time(&self) -> Result<(), Error> {
        let mut frozen = self.time_frozen.lock();
        if *frozen {
            self.vmfd
                .set_partition_property(HvPartitionPropertyCode::TimeFreeze.0, 0)
                .map_err(|e| ErrorInner::SetPartitionProperty(e.into()))?;
            *frozen = false;
        }
        Ok(())
    }

    fn post_message(&self, vp_index: VpIndex, sint: u8, message: &HvMessage) {
        let vp = self.vp(vp_index);
        let wake = vp.message_queues.enqueue_message(sint, message);
        // Signal the VP thread to flush message queues.
        if wake && !vp.message_queues_pending.swap(true, Ordering::Release) {
            if let Some(waker) = &*vp.waker.read() {
                waker.wake_by_ref();
            }
        }
    }

    /// Posts a message directly to a VP's SynIC sint.
    ///
    /// This wraps the HvCallPostMessageDirect hypercall via the raw hvcall
    /// interface. This is used instead of the `mshv-ioctls` method because
    /// that method is only available on x86.
    // TODO: upstream an arch-independent version to mshv-ioctls.
    fn post_message_direct(&self, vp: u32, sint: u8, message: &HvMessage) -> Result<(), MshvError> {
        use mshv_bindings::mshv_root_hvcall;

        let post_message = hvdef::hypercall::PostMessageDirect {
            partition_id: 0,
            vp_index: vp,
            vtl: Vtl::Vtl0 as u8,
            padding0: [0; 3],
            sint,
            padding1: [0; 3],
            message: zerocopy::Unalign::new(*message),
            padding2: 0,
        };

        let mut args = mshv_root_hvcall {
            code: hvdef::HypercallCode::HvCallPostMessageDirect.0,
            in_sz: size_of::<hvdef::hypercall::PostMessageDirect>() as u16,
            in_ptr: (&raw const post_message) as u64,
            ..Default::default()
        };
        self.vmfd.hvcall(&mut args)
    }

    /// Signals a SynIC event directly on a VP.
    ///
    /// This wraps the HvCallSignalEventDirect hypercall via the raw hvcall
    /// interface. This is used instead of the `mshv-ioctls` method because
    /// that method is only available on x86.
    // TODO: upstream an arch-independent version to mshv-ioctls.
    fn signal_event_direct(&self, vp: u32, sint: u8, flag: u16) -> Result<(), MshvError> {
        use mshv_bindings::mshv_root_hvcall;
        use zerocopy::FromZeros;

        let input = hvdef::hypercall::SignalEventDirect {
            target_partition: 0,
            target_vp: vp,
            target_vtl: 0,
            target_sint: sint,
            flag_number: flag,
        };
        let mut output = hvdef::hypercall::SignalEventDirectOutput::new_zeroed();

        let mut args = mshv_root_hvcall {
            code: hvdef::HypercallCode::HvCallSignalEventDirect.0,
            in_sz: size_of::<hvdef::hypercall::SignalEventDirect>() as u16,
            out_sz: size_of::<hvdef::hypercall::SignalEventDirectOutput>() as u16,
            in_ptr: (&raw const input) as u64,
            out_ptr: (&raw mut output) as u64,
            ..Default::default()
        };
        self.vmfd.hvcall(&mut args)
    }
}

/// Binds a virtual processor to the current thread.
pub struct MshvProcessorBinder {
    partition: Arc<MshvPartitionInner>,
    vcpufd: Option<VcpuFd>,
    vpindex: VpIndex,
    #[cfg(guest_arch = "x86_64")]
    snp: Option<arch::SnpVpState>,
}

/// Wraps a VcpuFd for running a VP. On x86_64, also provides access to the
/// register page for fast register reads/writes.
struct MshvVpRunner<'a> {
    vcpufd: &'a VcpuFd,
    #[cfg(guest_arch = "x86_64")]
    reg_page: Option<*mut hvdef::HvX64RegisterPage>,
    #[cfg(guest_arch = "x86_64")]
    ghcb_page: Option<*mut x86defs::snp::GhcbPage>,
}

impl MshvVpRunner<'_> {
    fn run(&mut self) -> io::Result<HvMessage> {
        run_vp::run(self.vcpufd)
    }
}

#[cfg(guest_arch = "x86_64")]
impl MshvVpRunner<'_> {
    fn reg_page(&mut self) -> &mut hvdef::HvX64RegisterPage {
        let page = self
            .reg_page
            .expect("register page is unavailable for isolated VPs");
        // SAFETY: VP is stopped (returned from run()), so we have exclusive
        // access. The pointer is the kernel's VP register-page mapping and
        // remains valid for the processor borrow.
        unsafe { &mut *page }
    }

    fn ghcb_page(&mut self) -> Option<&mut x86defs::snp::GhcbPage> {
        // SAFETY: The mapped page is owned by the mutably borrowed processor
        // binder and remains valid for this processor borrow.
        self.ghcb_page.map(|page| unsafe { &mut *page })
    }
}

/// A bound virtual processor for the /dev/mshv hypervisor.
#[derive(InspectMut)]
pub struct MshvProcessor<'a> {
    #[inspect(skip)]
    partition: &'a MshvPartitionInner,
    #[inspect(skip)]
    inner: &'a MshvVpInner,
    #[inspect(skip)]
    vpindex: VpIndex,
    #[inspect(skip)]
    runner: MshvVpRunner<'a>,
    /// The deliverability notification state currently registered with the
    /// hypervisor.
    #[inspect(skip)]
    deliverability_notifications: HvDeliverabilityNotificationsRegister,
}

impl MshvProcessor<'_> {
    /// Posts any queued messages for the given sints, and requests
    /// deliverability notifications for any sints that still have pending
    /// messages.
    fn flush_messages(&mut self, deliverable_sints: u16) {
        let nonempty_sints =
            self.inner
                .message_queues
                .post_pending_messages(deliverable_sints, |sint, message| {
                    match self
                        .partition
                        .post_message_direct(self.vpindex.index(), sint, message)
                    {
                        Ok(()) => {
                            tracing::trace!(sint, "sint message posted successfully");
                            Ok(())
                        }
                        Err(e) => {
                            tracelimit::warn_ratelimited!(
                                error = &e as &dyn std::error::Error,
                                "dropping sint message"
                            );
                            Err(HvError::ObjectInUse)
                        }
                    }
                });

        if self.deliverability_notifications.sints() != nonempty_sints {
            let notifications = self.deliverability_notifications.with_sints(nonempty_sints);
            tracing::trace!(?notifications, "setting deliverability notifications");
            self.partition
                .vmfd
                .register_deliverabilty_notifications(
                    self.vpindex.index(),
                    u64::from(notifications),
                )
                .expect("requesting deliverability is not a fallible operation");
            self.deliverability_notifications = notifications;
        }
    }

    /// Handles a synic sint deliverable exit. The deliverable sints bitmap
    /// is architecture-specific (different message types for x86_64 and
    /// aarch64), so the caller extracts it and passes it here.
    fn handle_sint_deliverable(&mut self, deliverable_sints: u16) {
        // Clear the delivered sints from both the current and next state.
        self.deliverability_notifications
            .set_sints(self.deliverability_notifications.sints() & !deliverable_sints);

        self.flush_messages(deliverable_sints);
    }

    fn reset_local_state(&mut self) {
        let Self {
            partition: _,
            inner,
            vpindex: _,
            runner:
                MshvVpRunner {
                    vcpufd: _,
                    #[cfg(guest_arch = "x86_64")]
                        reg_page: _,
                    #[cfg(guest_arch = "x86_64")]
                        ghcb_page: _,
                },
            deliverability_notifications,
        } = self;

        inner.reset();
        *deliverability_notifications = HvDeliverabilityNotificationsRegister::new();
    }
}

#[track_caller]
fn handle_invalid_vp_register_exit(
    vp_index: VpIndex,
    exit: &HvMessage,
    dev: &impl CpuIo,
) -> VpHaltReason {
    let error: Error =
        if usize::from(exit.header.len) != size_of::<hvdef::HvInvalidVpRegisterMessage>() {
            ErrorInner::InvalidVpRegisterMessage {
                vp_index: vp_index.index(),
                payload_len: exit.header.len,
            }
            .into()
        } else {
            let message = exit.as_message::<hvdef::HvInvalidVpRegisterMessage>();
            ErrorInner::InvalidVpRegisterValue {
                vp_index: message.vp_index,
            }
            .into()
        };
    dev.fatal_error(error.into())
}

impl virt::Processor for MshvProcessor<'_> {
    type StateAccess<'a>
        = &'a mut Self
    where
        Self: 'a;

    fn set_debug_state(
        &mut self,
        _vtl: Vtl,
        _state: Option<&virt::x86::DebugState>,
    ) -> Result<(), <&mut Self as virt::vp::AccessVpState>::Error> {
        Err(ErrorInner::NotSupported.into())
    }

    async fn run_vp(
        &mut self,
        stop: StopVp<'_>,
        dev: &impl CpuIo,
    ) -> Result<Infallible, VpHaltReason> {
        let vpinner = self.inner;
        run_vp::prepare_thread();
        let _cleaner = MshvVpInnerCleaner { vpinner };

        assert!(vpinner.thread.write().replace(Pthread::current()).is_none());

        // A LAPIC state written since the last run may hold a pending vector
        // that the hypervisor hasn't delivered, and partition time may have
        // been frozen and thawed since then. Assert it again now that the VP
        // is about to run.
        #[cfg(guest_arch = "x86_64")]
        if vpinner.lapic_written.swap(false, Ordering::AcqRel) {
            if let Err(err) = self.reassert_pending_interrupt() {
                tracelimit::warn_ratelimited!(
                    error = &err as &dyn std::error::Error,
                    "failed to re-assert a pending LAPIC vector"
                );
            }
        }

        // Ensure any messages present from a state restore are flushed on
        // the first loop iteration.
        if vpinner.message_queues.pending_sints() != 0 {
            vpinner
                .message_queues_pending
                .store(true, Ordering::Relaxed);
        }

        let mut last_waker: Option<Waker> = None;

        loop {
            vpinner.needs_yield.maybe_yield().await;
            stop.check()?;

            // Ensure the waker is set so device threads can wake us.
            poll_fn(|cx| {
                if !last_waker.as_ref().is_some_and(|w| cx.waker().will_wake(w)) {
                    last_waker = Some(cx.waker().clone());
                    *vpinner.waker.write() = last_waker.clone();
                }
                std::task::Poll::Ready(())
            })
            .await;

            // Flush any messages enqueued by device threads.
            if vpinner.message_queues_pending.load(Ordering::Relaxed) {
                vpinner
                    .message_queues_pending
                    .store(false, Ordering::SeqCst);
                let pending_sints = vpinner.message_queues.pending_sints();
                if pending_sints != 0 {
                    self.flush_messages(pending_sints);
                }
            }

            #[cfg(guest_arch = "x86_64")]
            self.request_extint_notification();

            match self.runner.run() {
                Ok(exit) => {
                    self.handle_exit(&exit, dev).await?;
                }
                Err(e) => match e.raw_os_error() {
                    Some(libc::EAGAIN) | Some(libc::EINTR) => {}
                    _ => tracing::error!(
                        error = &e as &dyn std::error::Error,
                        "vcpufd.run returned error"
                    ),
                },
            }
        }
    }

    fn flush_async_requests(&mut self) {}

    fn access_state(&mut self, vtl: Vtl) -> Self::StateAccess<'_> {
        assert_eq!(vtl, Vtl::Vtl0);
        self
    }

    fn reset(&mut self) -> Result<(), impl std::error::Error + Send + Sync + 'static> {
        use virt::vp::AccessVpState;

        let vp_info = self.inner.vp_info;
        let scrubbed = self.partition.reset_with_scrub.load(Ordering::Acquire);
        if scrubbed {
            self.finish_reset()?;
        } else {
            self.access_state(Vtl::Vtl0)
                .reset_all(&vp_info)
                .map_err(|e| ErrorInner::ResetState(Box::new(e)))?;
        }

        self.reset_local_state();

        if scrubbed && cfg!(debug_assertions) {
            self.access_state(Vtl::Vtl0).check_reset_all(&vp_info);
        }

        Ok::<(), Error>(())
    }
}

impl hv1_hypercall::PostMessage for arch::MshvHypercallHandler<'_> {
    fn post_message(&mut self, connection_id: u32, message: &[u8]) -> hvdef::HvResult<()> {
        self.partition
            .synic_ports
            .handle_post_message(Vtl::Vtl0, connection_id, false, message)
    }
}

impl hv1_hypercall::SignalEvent for arch::MshvHypercallHandler<'_> {
    fn signal_event(&mut self, connection_id: u32, flag: u16) -> hvdef::HvResult<()> {
        self.partition
            .synic_ports
            .handle_signal_event(Vtl::Vtl0, connection_id, flag)
    }
}

/// Error type for /dev/mshv operations.
#[derive(Error, Debug)]
#[error(transparent)]
pub struct Error(ErrorInner);

impl<T: Into<ErrorInner>> From<T> for Error {
    fn from(err: T) -> Self {
        Error(err.into())
    }
}

// TODO: Chunk this up into smaller types.
#[derive(Error, Debug)]
enum ErrorInner {
    #[error("failed to initialize MSHV VP cancellation signal")]
    RunVpSignal(#[source] io::Error),
    #[error("operation not supported")]
    NotSupported,
    #[error("VP {vp_index} reported an invalid register value")]
    InvalidVpRegisterValue { vp_index: u32 },
    #[error("invalid VP register message payload length {payload_len} for VP {vp_index}")]
    InvalidVpRegisterMessage { vp_index: u32, payload_len: u8 },
    #[cfg(guest_arch = "x86_64")]
    #[error("saving or restoring {0} is not supported by MSHV")]
    UnsupportedState(&'static str),
    #[error("create_vm failed")]
    CreateVMFailed(#[source] KernelError),
    #[error("failed to initialize VM")]
    CreateVMInitFailed(#[source] anyhow::Error),
    #[error("failed to create VCPU")]
    CreateVcpu(#[source] KernelError),
    #[cfg(guest_arch = "x86_64")]
    #[error("VP register page is unavailable")]
    MissingRegisterPage,
    #[cfg(guest_arch = "x86_64")]
    #[error(transparent)]
    Snp(#[from] arch::SnpError),
    #[cfg(guest_arch = "x86_64")]
    #[error("guest memory is not attached")]
    GuestMemoryNotAttached,
    #[cfg(guest_arch = "x86_64")]
    #[error("partition memory has not been finalized")]
    PartitionNotFinalized,
    #[cfg(guest_arch = "x86_64")]
    #[error("partition memory was already finalized")]
    PartitionAlreadyFinalized,
    #[error("vtl2 not supported")]
    Vtl2NotSupported,
    #[error("isolation not supported")]
    IsolationNotSupported,
    #[cfg(guest_arch = "x86_64")]
    #[error("invalid MSHV configuration: {0}")]
    InvalidConfiguration(&'static str),
    #[cfg(guest_arch = "x86_64")]
    #[error("SNP IGVM requests unsupported highest VTL {0}")]
    UnsupportedSnpVtl(u8),
    #[cfg(guest_arch = "x86_64")]
    #[error("SNP IGVM requests unsupported shared GPA boundary {0:#x}")]
    UnsupportedSnpSharedGpaBoundary(u64),
    #[cfg(guest_arch = "x86_64")]
    #[error("MSHV does not support SNP IGVM relocation")]
    SnpIgvmRelocationUnsupported,
    #[cfg(guest_arch = "x86_64")]
    #[error("SNP IGVM must contain exactly one BSP VP context")]
    InvalidSnpIgvmTopology,
    #[cfg(guest_arch = "x86_64")]
    #[error("failed to parse the SNP IGVM VMSA")]
    InvalidSnpIgvmVmsa,
    #[cfg(guest_arch = "x86_64")]
    #[error(
        "unsupported SNP IGVM VMSA state: SEV features {sev_features:#x}, virtual TOM {virtual_tom:#x}"
    )]
    UnsupportedSnpIgvmVmsa { sev_features: u64, virtual_tom: u64 },
    #[cfg(guest_arch = "x86_64")]
    #[error("SNP IGVM VMSA backing memory is not contiguous")]
    InvalidSnpVmsaBacking,
    #[cfg(guest_arch = "x86_64")]
    #[error("SNP IGVM VMSA GPA {0:#x} is invalid")]
    InvalidSnpVmsaGpa(u64),
    #[cfg(guest_arch = "x86_64")]
    #[error("SNP IGVM VMSA overlaps configured guest RAM")]
    SnpVmsaOverlapsRam,
    #[cfg(guest_arch = "x86_64")]
    #[error("SNP VMSA import does not match the configured IGVM VP context")]
    InvalidSnpVmsaImport,
    #[error("failed to stat /dev/mshv")]
    AvailableCheck(#[source] io::Error),
    #[error("failed to get partition property")]
    GetPartitionProperty(#[source] KernelError),
    #[error("failed to set partition property")]
    SetPartitionProperty(#[source] KernelError),
    #[error("register access error")]
    Register(#[source] KernelError),
    #[cfg(guest_arch = "x86_64")]
    #[error("failed to get VP state {ty}")]
    GetVpState {
        #[source]
        error: KernelError,
        ty: u8,
    },
    #[cfg(guest_arch = "x86_64")]
    #[error("failed to set VP state {ty}")]
    SetVpState {
        #[source]
        error: KernelError,
        ty: u8,
    },
    #[cfg(guest_arch = "x86_64")]
    #[error("failed to re-assert pending LAPIC vector {vector:#x}")]
    AssertPendingInterrupt {
        #[source]
        error: KernelError,
        vector: u8,
    },
    #[error("failed to reset state")]
    ResetState(#[source] Box<virt::state::StateError<Error>>),
    #[error("failed to scrub partition")]
    ScrubPartition(#[source] io::Error),
    #[error("failed to install {0:?} intercept")]
    InstallIntercept(hvdef::hypercall::HvInterceptType, #[source] KernelError),
    #[cfg(guest_arch = "x86_64")]
    #[error("nested virtualization reset requires partition scrub support")]
    NestedResetRequiresScrub,
    #[cfg(guest_arch = "x86_64")]
    #[error("saving nested virtualization state is not supported by MSHV")]
    NestedStateSaveUnsupported,
    #[cfg(guest_arch = "x86_64")]
    #[error("restoring nested virtualization state is not supported by MSHV")]
    NestedStateRestoreUnsupported,
    #[cfg(guest_arch = "x86_64")]
    #[error("accessing VP state is not supported for isolated partitions")]
    IsolatedVpStateUnsupported,
    #[cfg(guest_arch = "x86_64")]
    #[error("failed to register cpuid override")]
    RegisterCpuid(#[source] KernelError),
    #[error("too many virtual processors: {0}")]
    TooManyVps(u32),
    #[cfg(guest_arch = "x86_64")]
    #[error("unsupported processor vendor: {0:?}")]
    UnsupportedProcessorVendor(hvdef::HvProcessorVendor),
    #[cfg(guest_arch = "x86_64")]
    #[error("failed to create virtual device")]
    NewDevice(#[source] virt::x86::apic_software_device::DeviceIdInUse),
    #[cfg(guest_arch = "x86_64")]
    #[error(transparent)]
    TimeAbi(#[from] virt::time_abi::TimeAbiError),
    #[cfg(guest_arch = "x86_64")]
    #[error("failed to get host partition property {0:?}")]
    GetHostPartitionProperty(HvPartitionPropertyCode, #[source] KernelError),
    #[cfg(guest_arch = "x86_64")]
    #[error("failed to query the CPUID values of the fingerprint probe partition")]
    FingerprintCpuid(#[source] KernelError),
}

/// Equivalent to [`MshvError`] but has a much better error message.
#[derive(Error, Debug)]
enum KernelError {
    #[error("kernel error")]
    Kernel(#[source] io::Error),
    #[error("hypercall {code:#x?} error")]
    Hypercall {
        code: hvdef::HypercallCode,
        #[source]
        error: HvError,
    },
}

impl From<MshvError> for KernelError {
    fn from(err: MshvError) -> Self {
        match err {
            MshvError::Errno(e) => KernelError::Kernel(e.into()),
            MshvError::Hypercall {
                code,
                status_raw,
                status: _,
            } => KernelError::Hypercall {
                code: hvdef::HypercallCode(code),
                error: HvError::from(
                    std::num::NonZeroU16::new(status_raw)
                        .expect("not an error, hypercall returned success"),
                ),
            },
        }
    }
}

/// Creates a VM with retry on EINTR.
fn create_vm_with_retry(
    mshv: &Mshv,
    args: &mshv_bindings::mshv_create_partition_v2,
) -> Result<VmFd, Error> {
    loop {
        match mshv.create_vm_with_args(args) {
            Ok(fd) => return Ok(fd),
            Err(e) => {
                if e.errno() == libc::EINTR {
                    continue;
                } else {
                    return Err(ErrorInner::CreateVMFailed(e.into()).into());
                }
            }
        }
    }
}

/// Returns the base set of synthetic processor features shared by both
/// architectures. Each architecture may add extra features before passing
/// the result to `set_partition_property`.
fn common_synthetic_features() -> hvdef::HvPartitionSyntheticProcessorFeatures {
    hvdef::HvPartitionSyntheticProcessorFeatures::new()
        .with_hypervisor_present(true)
        .with_hv1(true)
        .with_access_vp_run_time_reg(true)
        .with_access_partition_reference_counter(true)
        .with_access_synic_regs(true)
        .with_access_synthetic_timer_regs(true)
        .with_access_intr_ctrl_regs(true)
        .with_access_hypercall_regs(true)
        .with_access_vp_index(true)
        // access_vp_regs enables HvCallGetVpRegisters / HvCallSetVpRegisters
        // for the guest. cloud-hypervisor sets this unconditionally in
        // `make_default_synthetic_features_mask`, and it is required for
        // nested-virt L1 guests to be recognized as parent partitions by
        // the mshv Linux driver (which gates /dev/mshv on the
        // create_partitions privilege that L0 mshv derives from this bit).
        .with_access_vp_regs(true)
        .with_fast_hypercall_output(true)
        .with_direct_synthetic_timers(true)
        .with_extended_processor_masks(true)
        .with_tb_flush_hypercalls(true)
        .with_synthetic_cluster_ipi(true)
        .with_notify_long_spin_wait(true)
        .with_query_numa_distance(true)
        .with_signal_events(true)
        .with_retarget_device_interrupt(true)
}

impl PartitionAccessState for MshvPartition {
    type StateAccess<'a> = &'a MshvPartition;

    fn access_state(&self, vtl: Vtl) -> Self::StateAccess<'_> {
        assert_eq!(vtl, Vtl::Vtl0);
        self
    }
}

#[derive(Debug, Default)]
struct MshvMemoryRangeState {
    ranges: Vec<Option<MshvMemoryRange>>,
}

#[derive(Debug, Copy, Clone)]
struct MshvMemoryRange {
    region: mshv_user_mem_region,
    mapped: bool,
}

impl virt::PartitionMemoryMapper for MshvPartition {
    fn supports_device_memory(&self) -> bool {
        self.inner.isolation.supports_device_memory()
    }

    fn memory_mapper(&self, vtl: Vtl) -> Arc<dyn virt::PartitionMemoryMap> {
        assert_eq!(vtl, Vtl::Vtl0);
        self.inner.clone()
    }

    fn host_access(&self) -> Option<Arc<dyn virt::PartitionHostAccess>> {
        #[cfg(guest_arch = "x86_64")]
        if self.inner.isolation.snp().is_some() {
            return Some(self.inner.clone());
        }
        None
    }
}

// TODO: figure out a better abstraction that also works for KVM and WHP.
impl virt::PartitionHostAccess for MshvPartitionInner {
    fn acquire_host_access(&self, _addr: u64, _size: u64, _write: bool) -> anyhow::Result<()> {
        #[cfg(guest_arch = "x86_64")]
        if let Some(snp) = self.isolation.snp() {
            return snp.acquire_host_access(self, _addr, _size, _write);
        }
        anyhow::bail!("acquiring host access is not supported")
    }
}

impl virt::PartitionMemoryMap for MshvPartitionInner {
    unsafe fn map_range(
        &self,
        data: *mut u8,
        size: usize,
        addr: u64,
        writable: bool,
        exec: bool,
    ) -> anyhow::Result<()> {
        let mut state = self.memory.lock();

        // Memory slots cannot be resized but can be moved within the guest
        // address space. Find the existing slot if there is one.
        let mut slot_to_use = None;
        for (slot, range) in state.ranges.iter_mut().enumerate() {
            match range {
                Some(range) if range.region.userspace_addr == data as u64 => {
                    slot_to_use = Some(slot);
                    break;
                }
                Some(_) => (),
                None => slot_to_use = Some(slot),
            }
        }
        if slot_to_use.is_none() {
            slot_to_use = Some(state.ranges.len());
            state.ranges.push(None);
        }
        let slot_to_use = slot_to_use.unwrap();

        let mut flags = 0;
        if writable {
            flags |= set_bits!(u8, MSHV_SET_MEM_BIT_WRITABLE);
        }
        if exec {
            flags |= set_bits!(u8, MSHV_SET_MEM_BIT_EXECUTABLE);
        }
        let mem_region = mshv_user_mem_region {
            size: size as u64,
            guest_pfn: addr >> HV_PAGE_SHIFT,
            userspace_addr: data as u64,
            flags,
            rsvd: [0; 7],
        };

        let _span = tracing::info_span!(
            "mshv map user memory",
            guest_pfn = mem_region.guest_pfn,
            size = mem_region.size,
            writable,
            exec,
        )
        .entered();
        let mapped = self.isolation.map_memory_timed(&self.vmfd, mem_region)?;
        state.ranges[slot_to_use] = Some(MshvMemoryRange {
            region: mem_region,
            mapped,
        });
        Ok(())
    }

    fn unmap_range(&self, addr: u64, size: u64) -> anyhow::Result<()> {
        let unmap_start = addr >> HV_PAGE_SHIFT;
        let unmap_end = addr
            .checked_add(size)
            .ok_or_else(|| anyhow::anyhow!("unmap range overflows the guest address space"))?
            >> HV_PAGE_SHIFT;
        let mut state = self.memory.lock();
        for range in state.ranges.iter().flatten() {
            let region_start = range.region.guest_pfn;
            let region_end = region_start
                .checked_add(range.region.size >> HV_PAGE_SHIFT)
                .ok_or_else(|| anyhow::anyhow!("tracked memory region overflows GPA space"))?;
            anyhow::ensure!(
                (unmap_start <= region_start && region_end <= unmap_end)
                    || region_end <= unmap_start
                    || unmap_end <= region_start,
                "unmap range partially overlaps a tracked memory region"
            );
        }

        for entry in &mut state.ranges {
            let Some(range) = entry.as_ref() else {
                continue;
            };
            let region = &range.region;
            let region_start = region.guest_pfn;
            let region_end = region_start
                .checked_add(region.size >> HV_PAGE_SHIFT)
                .ok_or_else(|| anyhow::anyhow!("tracked memory region overflows GPA space"))?;
            if unmap_start <= region_start && region_end <= unmap_end {
                // Region is fully contained in the unmap range.
                let _span = tracing::info_span!(
                    "mshv unmap user memory",
                    guest_pfn = region.guest_pfn,
                    size = region.size,
                )
                .entered();
                if range.mapped {
                    self.vmfd.unmap_user_memory(*region)?;
                }
                *entry = None;
            }
        }
        Ok(())
    }
}

/// Holds the state needed to deassign an MSHV ioeventfd on drop.
///
/// The kernel's `mshv_deassign_ioeventfd` matches entries by (eventfd,
/// addr, len, datamatch/wildcard), so we must keep all of these alive
/// for the deassign ioctl.
struct MshvDoorbellEntry {
    partition: Weak<MshvPartitionInner>,
    event: Event,
    guest_address: u64,
    datamatch: u64,
    len: u32,
    flags: u32,
}

impl MshvDoorbellEntry {
    fn new(
        partition: &Arc<MshvPartitionInner>,
        guest_address: u64,
        value: Option<u64>,
        length: Option<u32>,
        fd: &Event,
    ) -> io::Result<MshvDoorbellEntry> {
        let flags = if value.is_some() {
            1 << mshv_bindings::MSHV_IOEVENTFD_BIT_DATAMATCH
        } else {
            0
        };
        let datamatch = value.unwrap_or(0);
        let len = length.unwrap_or(0);
        let event = fd.clone();

        let ioeventfd = mshv_bindings::mshv_user_ioeventfd {
            datamatch,
            addr: guest_address,
            len,
            fd: event.as_fd().as_raw_fd(),
            flags,
            ..Default::default()
        };
        // SAFETY: `partition.vmfd` is valid because it is owned by
        // `MshvPartitionInner`. The `ioeventfd` struct is properly
        // initialized on the stack.
        let ret = unsafe {
            libc::ioctl(
                partition.vmfd.as_raw_fd(),
                mshv_ioctls::MSHV_IOEVENTFD() as _,
                std::ptr::from_ref(&ioeventfd),
            )
        };
        if ret < 0 {
            return Err(io::Error::last_os_error());
        }

        Ok(Self {
            partition: Arc::downgrade(partition),
            event,
            guest_address,
            datamatch,
            len,
            flags,
        })
    }
}

impl Drop for MshvDoorbellEntry {
    fn drop(&mut self) {
        if let Some(partition) = self.partition.upgrade() {
            let ioeventfd = mshv_bindings::mshv_user_ioeventfd {
                datamatch: self.datamatch,
                addr: self.guest_address,
                len: self.len,
                fd: self.event.as_fd().as_raw_fd(),
                flags: self.flags | (1 << mshv_bindings::MSHV_IOEVENTFD_BIT_DEASSIGN),
                ..Default::default()
            };
            // SAFETY: `partition.vmfd` is valid because we successfully
            // upgraded the weak reference. The `ioeventfd` struct is
            // properly initialized on the stack.
            let ret = unsafe {
                libc::ioctl(
                    partition.vmfd.as_raw_fd(),
                    mshv_ioctls::MSHV_IOEVENTFD() as _,
                    std::ptr::from_ref(&ioeventfd),
                )
            };
            assert!(
                ret >= 0,
                "failed to unregister doorbell at {:#x}: {}",
                self.guest_address,
                io::Error::last_os_error()
            );
        }
    }
}

impl DoorbellRegistration for MshvPartition {
    fn register_doorbell(
        &self,
        guest_address: u64,
        value: Option<u64>,
        length: Option<u32>,
        fd: &Event,
    ) -> io::Result<Box<dyn Send + Sync>> {
        Ok(Box::new(MshvDoorbellEntry::new(
            &self.inner,
            guest_address,
            value,
            length,
            fd,
        )?))
    }
}

impl virt::synic::Synic for MshvPartitionInner {
    fn port_map(&self) -> &virt::synic::SynicPortMap {
        &self.synic_ports
    }

    fn post_message(&self, _vtl: Vtl, vp: VpIndex, sint: u8, typ: u32, payload: &[u8]) {
        self.post_message(vp, sint, &HvMessage::new(HvMessageType(typ), 0, payload));
    }

    fn new_guest_event_port(
        self: Arc<Self>,
        _vtl: Vtl,
        vp: u32,
        sint: u8,
        flag: u16,
    ) -> Box<dyn GuestEventPort> {
        Box::new(MshvGuestEventPort {
            partition: Arc::downgrade(&self),
            params: Arc::new(Mutex::new(MshvEventPortParams {
                vp: VpIndex::new(vp),
                sint,
                flag,
            })),
        })
    }

    fn prefer_os_events(&self) -> bool {
        false
    }
}

/// `GuestEventPort` implementation for MSHV partitions.
#[derive(Debug, Clone)]
struct MshvGuestEventPort {
    partition: Weak<MshvPartitionInner>,
    params: Arc<Mutex<MshvEventPortParams>>,
}

#[derive(Debug, Copy, Clone)]
struct MshvEventPortParams {
    vp: VpIndex,
    sint: u8,
    flag: u16,
}

impl GuestEventPort for MshvGuestEventPort {
    fn interrupt(&self) -> Interrupt {
        let partition = self.partition.clone();
        let params = self.params.clone();
        Interrupt::from_fn(move || {
            let MshvEventPortParams { vp, sint, flag } = *params.lock();
            if let Some(partition) = partition.upgrade() {
                match partition
                    .signal_event_direct(vp.index(), sint, flag)
                    .map_err(KernelError::from)
                {
                    Ok(()) => {}
                    Err(
                        err @ KernelError::Hypercall {
                            error: HvError::InvalidSynicState,
                            ..
                        },
                    ) => {
                        tracing::debug!(
                            vp = vp.index(),
                            sint,
                            flag,
                            error = &err as &dyn std::error::Error,
                            "failed to signal synic (expected)"
                        );
                    }
                    Err(err) => {
                        tracelimit::error_ratelimited!(
                            vp = vp.index(),
                            sint,
                            flag,
                            error = &err as &dyn std::error::Error,
                            "failed to signal synic"
                        );
                    }
                }
            }
        })
    }

    fn set_target_vp(&mut self, vp: u32) -> Result<(), vmcore::synic::HypervisorError> {
        self.params.lock().vp = VpIndex::new(vp);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::cell::RefCell;
    use test_with_tracing::test;
    use zerocopy::IntoBytes;

    struct TestCpuIo {
        error: RefCell<Option<Box<dyn std::error::Error + Send + Sync>>>,
        halt: Cell<Option<VpHaltReason>>,
    }

    impl TestCpuIo {
        fn new(halt: Option<VpHaltReason>) -> Self {
            Self {
                error: RefCell::new(None),
                halt: Cell::new(halt),
            }
        }
    }

    impl CpuIo for TestCpuIo {
        fn is_mmio(&self, _address: u64) -> bool {
            unreachable!()
        }

        fn acknowledge_pic_interrupt(&self) -> Option<u8> {
            unreachable!()
        }

        fn handle_eoi(&self, _irq: u32) {
            unreachable!()
        }

        async fn read_mmio(&self, _vp: VpIndex, _address: u64, _data: &mut [u8]) {
            unreachable!()
        }

        async fn write_mmio(&self, _vp: VpIndex, _address: u64, _data: &[u8]) {
            unreachable!()
        }

        async fn read_io(&self, _vp: VpIndex, _port: u16, _data: &mut [u8]) {
            unreachable!()
        }

        async fn write_io(&self, _vp: VpIndex, _port: u16, _data: &[u8]) {
            unreachable!()
        }

        fn fatal_error(&self, error: Box<dyn std::error::Error + Send + Sync>) -> VpHaltReason {
            assert!(self.error.replace(Some(error)).is_none());
            self.halt.take().expect("test fatal policy panic")
        }
    }

    fn invalid_vp_register_exit(vp_index: u32) -> HvMessage {
        let payload = hvdef::HvInvalidVpRegisterMessage {
            vp_index,
            reserved: 0,
        };
        HvMessage::new(
            HvMessageType::HvMessageTypeInvalidVpRegisterValue,
            0,
            payload.as_bytes(),
        )
    }

    #[test]
    fn invalid_vp_register_exit_reports_vp_and_preserves_policy() {
        for halt in [VpHaltReason::SingleStep, VpHaltReason::Reset] {
            let expected = std::mem::discriminant(&halt);
            let dev = TestCpuIo::new(Some(halt));
            let exit = invalid_vp_register_exit(7);

            let halt = handle_invalid_vp_register_exit(VpIndex::new(3), &exit, &dev);
            assert_eq!(std::mem::discriminant(&halt), expected);
            let error = dev.error.into_inner().unwrap().downcast::<Error>().unwrap();
            assert!(matches!(
                &error.0,
                ErrorInner::InvalidVpRegisterValue { vp_index: 7 }
            ));
            assert_eq!(error.to_string(), "VP 7 reported an invalid register value");
        }
    }

    #[test]
    fn invalid_vp_register_exit_validates_payload_lengths() {
        let expected_len = size_of::<hvdef::HvInvalidVpRegisterMessage>();
        for payload_len in 0..=u8::MAX {
            let dev = TestCpuIo::new(Some(VpHaltReason::SingleStep));
            let mut exit = invalid_vp_register_exit(7);
            exit.header.len = payload_len;

            assert!(matches!(
                handle_invalid_vp_register_exit(VpIndex::new(3), &exit, &dev),
                VpHaltReason::SingleStep
            ));
            let error = dev.error.into_inner().unwrap().downcast::<Error>().unwrap();
            if usize::from(payload_len) == expected_len {
                assert!(matches!(
                    &error.0,
                    ErrorInner::InvalidVpRegisterValue { vp_index: 7 }
                ));
            } else {
                assert!(matches!(
                    &error.0,
                    ErrorInner::InvalidVpRegisterMessage {
                        vp_index: 3,
                        payload_len: actual,
                    } if *actual == payload_len
                ));
            }
        }
    }

    #[test]
    #[should_panic(expected = "test fatal policy panic")]
    fn invalid_vp_register_exit_preserves_panicking_policy() {
        let dev = TestCpuIo::new(None);
        let _ =
            handle_invalid_vp_register_exit(VpIndex::new(7), &invalid_vp_register_exit(7), &dev);
    }
}
