// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#![expect(missing_docs)]
#![cfg(all(target_os = "macos", guest_is_native, guest_arch = "aarch64"))]

//! A hypervisor backend using macos's Hypervisor framework.

// UNSAFETY: Calling Hypervisor framework APIs and manually managing memory.
#![expect(unsafe_code)]

mod abi;
mod hypercall;
mod vp_state;

use crate::hypercall::HvfHypercallHandler;
use crate::hypercall::OverlayPageRegister;
use aarch64defs::Cpsr64;
use aarch64defs::DebugFeatures0El1;
use aarch64defs::ExceptionClass;
use aarch64defs::GicCpuInterface;
use aarch64defs::IntermPhysAddrSize;
use aarch64defs::IssDataAbort;
use aarch64defs::IssSystem;
use aarch64defs::MmFeatures0El1;
use aarch64defs::MmFeatures2El1;
use aarch64defs::MpidrEl1;
use aarch64defs::ProcessorFeatures0El1;
use aarch64defs::ProcessorFeatures1El1;
use aarch64defs::SystemReg;
use aarch64defs::Vendor;
use aarch64defs::smccc::FastCall;
use aarch64defs::smccc::PsciError;
use aarch64defs::smccc::SmcCall;
use abi::HvfError;
use anyhow::Context;
use guestmem::GuestMemory;
use hv1_emulator::synic::GlobalSynic;
use hv1_emulator::synic::ProcessorSynic;
use hvdef::HvMessage;
use hvdef::HvMessageType;
use hvdef::Vtl;
use inspect::Inspect;
use inspect::InspectMut;
use inspect_counters::Counter;
use memory_range::MemoryRange;
use parking_lot::Mutex;
use parking_lot::RwLock;
use std::convert::Infallible;
use std::future::poll_fn;
use std::num::NonZeroU64;
use std::ops::Deref;
use std::ops::Range;
use std::ptr::null_mut;
use std::sync::Arc;
use std::sync::Weak;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;
use std::sync::atomic::fence;
use std::task::Poll;
use std::task::Waker;
use std::time::Duration;
use thiserror::Error;
use virt::BindProcessor;
use virt::NeedsYield;
use virt::Processor;
use virt::StopVp;
use virt::VpHaltReason;
use virt::VpIndex;
use virt::aarch64::Aarch64PartitionCapabilities;
use virt::aarch64::vm::AccessVmState;
use virt::io::CpuIo;
use virt::state::StateElement;
use virt::vp::AccessVpState;
use virt_support_gic as gic;
use vm_topology::processor::aarch64::Aarch64VpInfo;
use vmcore::interrupt::Interrupt;
use vmcore::reference_time::GetReferenceTime;
use vmcore::reference_time::ReferenceTimeResult;
use vmcore::reference_time::ReferenceTimeSource;
use vmcore::synic::GuestEventPort;
use vmcore::vmtime::VmTime;
use vmcore::vmtime::VmTimeAccess;
use zerocopy::FromBytes;
use zerocopy::FromZeros;

const HV_ARM64_HVC_SMCCC_IDENTIFIER: u32 = (1 << 30) | (6 << 24) | 1;

#[derive(Debug)]
pub struct HvfHypervisor;

#[derive(Debug, Error)]
#[error(transparent)]
pub struct Error(#[from] anyhow::Error);

impl From<HvfError> for Error {
    fn from(value: HvfError) -> Self {
        <Result<(), _>>::Err(value)
            .context("hypervisor framework error")
            .unwrap_err()
            .into()
    }
}

/// Returns the number of host CPUs.
fn host_cpus() -> usize {
    std::thread::available_parallelism().map_or(1, |n| n.get())
}

/// Returns the number of host performance cores, or of all host CPUs when the
/// host does not report performance levels.
fn host_performance_cores() -> usize {
    pal::unix::sysctl_by_name(c"hw.perflevel0.physicalcpu")
        .ok()
        .and_then(|bytes| u32::read_from_bytes(&bytes).ok())
        .map(|n| n as usize)
        .filter(|&n| n > 0)
        .unwrap_or_else(host_cpus)
}

/// Refuses more VPs than host performance cores without Hyper-V
/// enlightenments.
///
/// Guests sometimes need every processor at the same time. While loading boot
/// drivers, for example, Windows replaces each page of their non-paged
/// sections under an IPI rendezvous (`KeIpiGenericCall` from
/// `MiWritePteHighLevel`): the initiator calls the rendezvous routine
/// directly, and every other processor spins in the IPI handler until all have
/// arrived and the initiator has finished. With enlightenments, the spinning
/// processors periodically call `HvNotifyLongSpinWait`, which exits to the VMM
/// and lets the backend back off (see `back_off_contended_spin`). Without
/// them, they spin in guest code: HVF has no pause-loop exiting, and the
/// `CNTVCT_EL0` reads in those loops do not trap, so the backend cannot tell
/// spinning from work.
///
/// With more VPs than host performance cores, macOS cannot run every VP at
/// once: some wait for a core or land on an efficiency core. The spinning VPs
/// keep their cores busy while a VP that the rendezvous waits for sits
/// descheduled, so each rendezvous costs about a host scheduling quantum, and
/// a Windows boot that performs thousands of them stalls.
///
/// Heuristics did not make such boots reliable: backing off VPs that stay
/// inside an interrupt handler, and forcing out VPs that run guest code long
/// without exiting. As of December 2026, on an M1 Ultra (16 performance
/// cores), Windows 11 without enlightenments booted with 20 VPs in one of four
/// tries with them and never with 32. Linux rarely needs every processor at
/// once and boots in this configuration, but the backend cannot tell which
/// guest will run, so it refuses the configuration rather than let a guest
/// stall.
fn check_unenlightened_vp_count(
    vp_count: u32,
    enlightened: bool,
    performance_cores: usize,
) -> anyhow::Result<()> {
    if !enlightened && vp_count as usize > performance_cores {
        anyhow::bail!(
            "{vp_count} VPs without Hyper-V enlightenments exceed the host's \
             {performance_cores} performance cores; enable the enlightenments \
             or use at most {performance_cores} VPs"
        );
    }
    Ok(())
}

impl virt::Hypervisor for HvfHypervisor {
    type ProtoPartition<'a> = HvfProtoPartition<'a>;
    type Partition = HvfPartition;
    type Error = Error;

    fn platform_info(&self) -> virt::PlatformInfo {
        virt::PlatformInfo {
            platform_gsiv: None,
            supports_gic_v3: true,
            supports_its: false,
            device_assignment_msi_iova: virt::DeviceAssignmentMsiIova::Unsupported,
        }
    }

    fn new_partition<'a>(
        &'a mut self,
        config: virt::ProtoPartitionConfig<'a>,
    ) -> Result<Self::ProtoPartition<'a>, Self::Error> {
        if config.isolation.is_isolated() {
            return Err(anyhow::anyhow!("HVF does not support isolated partitions").into());
        }
        check_unenlightened_vp_count(
            config.processor_topology.vp_count(),
            config.hv_config.is_some(),
            host_performance_cores(),
        )?;

        let mut ipa_bit_length = 0;
        // SAFETY: `ipa_bit_length` is a valid out parameter.
        unsafe { abi::hv_vm_config_get_default_ipa_size(&mut ipa_bit_length) }
            .chk()
            .context("failed to query the default HVF IPA size")?;
        let ipa_bit_length =
            u8::try_from(ipa_bit_length).context("default HVF IPA size does not fit in u8")?;
        let ipa_range = IntermPhysAddrSize::from_ipa_bit_length(ipa_bit_length)
            .with_context(|| format!("unsupported default HVF IPA size: {ipa_bit_length}"))?;

        Ok(HvfProtoPartition {
            config,
            ipa_bit_length,
            ipa_range,
        })
    }
}

pub struct HvfProtoPartition<'a> {
    config: virt::ProtoPartitionConfig<'a>,
    ipa_bit_length: u8,
    ipa_range: IntermPhysAddrSize,
}

impl virt::ProtoPartition for HvfProtoPartition<'_> {
    type Partition = HvfPartition;
    type ProcessorBinder = HvfProcessorBinder;
    type Error = Error;

    fn build(
        self,
        config: virt::PartitionConfig<'_>,
    ) -> Result<(Self::Partition, Vec<Self::ProcessorBinder>), Self::Error> {
        use vm_topology::processor::aarch64::GicVersion;

        let gic_redistributors_base = match self.config.processor_topology.gic_version() {
            GicVersion::V3 {
                redistributors_base,
            } => redistributors_base,
            GicVersion::V2 { .. } => {
                return Err(
                    anyhow::anyhow!("HVF does not support GICv2; only GICv3 is supported").into(),
                );
            }
        };

        // Do this before creating the VM: nothing destroys the VM if this
        // function fails after creating it.
        let reference_clock = ReferenceClock::new()?;

        // SAFETY: no safety requirements. A null configuration selects the
        // default IPA width queried when the prototype partition was created.
        unsafe { abi::hv_vm_create(null_mut()) }.chk()?;

        let hv1 = HvfHv1State::new(self.config.processor_topology.vp_count());
        let hv1_vps = self
            .config
            .processor_topology
            .vps()
            .map(|vp_info| hv1.synic.add_vp(vp_info.vp_index))
            .collect::<Vec<_>>();

        let mut gicd = gic::Distributor::new(
            self.config.processor_topology.gic_distributor_base(),
            MemoryRange::new(
                gic_redistributors_base
                    ..gic_redistributors_base
                        + aarch64defs::GIC_REDISTRIBUTOR_SIZE
                            * self.config.processor_topology.vp_count() as u64,
            ),
            // The SPIs follow the 32 SGIs and PPIs.
            self.config.processor_topology.gic_nr_irqs() - 32,
        );
        let last_vp = self.config.processor_topology.vp_count() - 1;
        let gicrs = self
            .config
            .processor_topology
            .vps_arch()
            .map(|vp_info| {
                let last = vp_info.base.vp_index.index() == last_vp;
                gicd.add_redistributor(vp_info.mpidr.into(), last)
            })
            .collect::<Vec<_>>();

        let inner = Arc::new(HvfPartitionInner {
            caps: Aarch64PartitionCapabilities {
                isolation: virt::IsolationType::None,
                // Apple Silicon does not support aarch32.
                supports_aarch32_el0: false,
                vendor: Vendor::ARM,
            },
            virt_timer_ppi: self.config.processor_topology.virt_timer_ppi(),
            gic_msi: self.config.processor_topology.gic_msi(),
            enlightened: self.config.hv_config.is_some(),
            oversubscribed: self.config.processor_topology.vp_count() as usize > host_cpus(),
            reference_clock,
            vps: self
                .config
                .processor_topology
                .vps_arch()
                .map(|vp_info| HvfVpInner {
                    needs_yield: NeedsYield::new(),
                    vcpu: RwLock::new(!0),
                    in_vcpu_run: false.into(),
                    vcpu_run_exits: 0.into(),
                    message_queues: hv1_emulator::message_queues::MessageQueues::new(),
                    waker: Default::default(),
                    power: Mutex::new(if vp_info.base.vp_index.is_bsp() {
                        VpPower::On
                    } else {
                        VpPower::Off
                    }),
                    vp_info,
                })
                .collect(),
            gicd,
            guest_memory: config.guest_memory.clone(),
            vmtime: self.config.vmtime.access("hvf"),
            hv1,
            mappings: Default::default(),
            synic_ports: Default::default(),
            ipa_range: self.ipa_range,
        });

        let mut vps = Vec::new();
        for ((vp, hv1), gicr) in self
            .config
            .processor_topology
            .vps_arch()
            .zip(hv1_vps)
            .zip(gicrs)
        {
            vps.push(HvfProcessorBinder {
                partition: inner.clone(),
                vp_index: vp.base.vp_index,
                state: Some(VpInitState {
                    gicr,
                    hv1,
                    vmtime: self
                        .config
                        .vmtime
                        .access(format!("vp{}", vp.base.vp_index.index())),
                    gicr_range: {
                        // Guaranteed to be Some since we validated GICv3 above.
                        let gicr = vp.gicr.unwrap();
                        gicr..gicr + aarch64defs::GIC_REDISTRIBUTOR_SIZE
                    },
                }),
            });
        }

        let synic_ports = Arc::new(virt::synic::SynicPorts::new(inner.clone()));

        let partition = HvfPartition { inner, synic_ports };
        Ok((partition, vps))
    }

    fn max_physical_address_size(&self) -> u8 {
        self.ipa_bit_length
    }
}

#[derive(Inspect)]
#[inspect(transparent)]
pub struct HvfPartition {
    inner: Arc<HvfPartitionInner>,
    #[inspect(skip)]
    synic_ports: Arc<virt::synic::SynicPorts<HvfPartitionInner>>,
}

impl Drop for HvfPartitionInner {
    fn drop(&mut self) {
        // SAFETY: no safety requirements.
        if let Err(err) = unsafe { abi::hv_vm_destroy() }.chk() {
            tracing::error!(?err, "failed to destroy HVF VM");
        }
    }
}

impl virt::Partition for HvfPartition {
    fn initial_vp_state_source(&self) -> virt::InitialVpStateSource {
        virt::InitialVpStateSource::Registers
    }

    fn supports_reset(
        &self,
    ) -> Option<&dyn virt::ResetPartition<Error = <Self as virt::Hv1>::Error>> {
        None
    }

    fn caps(&self) -> &Aarch64PartitionCapabilities {
        &self.inner.caps
    }

    fn request_yield(&self, vp_index: VpIndex) {
        let vp = &self.inner.vps[vp_index.index() as usize];
        if vp.needs_yield.request_yield() {
            // Pairs with the fence in `enter_guest`: either the VP observes the
            // yield request before calling `hv_vcpu_run`, or this observes
            // `in_vcpu_run` and forces an exit. Per `hv_vcpu.h`, an exit
            // requested before `hv_vcpu_run` makes that call return without
            // entering the guest, so the exit is never lost.
            fence(Ordering::SeqCst);
            vp.force_exit();
        }
    }
}

impl virt::Aarch64Partition for HvfPartition {
    fn as_signal_msi(&self, _vtl: Vtl) -> Option<Arc<dyn pci_core::msi::SignalMsi>> {
        // Deliver MSIs written to the GICv2m frame as edge-triggered SPIs.
        let vm_topology::processor::aarch64::GicMsiController::V2m(v2m) = &self.inner.gic_msi
        else {
            return None;
        };
        Some(Arc::new(virt::aarch64::gic_v2m::GicV2mSignalMsi::new(
            v2m,
            self.inner.clone(),
        )))
    }

    fn control_gic(&self, _vtl: Vtl) -> Arc<dyn virt::irqcon::ControlGic> {
        self.inner.clone()
    }
}

impl virt::Hv1 for HvfPartition {
    type Error = Error;
    type Device = virt::aarch64::gic_software_device::GicSoftwareDevice;

    fn reference_time_source(&self) -> Option<ReferenceTimeSource> {
        Some(ReferenceTimeSource::from(
            self.inner.clone() as Arc<dyn GetReferenceTime>
        ))
    }

    fn new_virtual_device(
        &self,
    ) -> Option<&dyn virt::DeviceBuilder<Device = Self::Device, Error = Self::Error>> {
        Some(self)
    }

    fn synic(&self) -> anyhow::Result<Arc<dyn vmcore::synic::SynicPortAccess>> {
        Ok(self.synic_ports.clone())
    }
}

impl virt::DeviceBuilder for HvfPartition {
    fn build(&self, _vtl: Vtl, _device_id: u64) -> Result<Self::Device, Self::Error> {
        Ok(virt::aarch64::gic_software_device::GicSoftwareDevice::new(
            self.inner.clone(),
        ))
    }
}

impl GetReferenceTime for HvfPartitionInner {
    fn now(&self) -> ReferenceTimeResult {
        ReferenceTimeResult {
            ref_time: self.reference_clock.now(),
            system_time: None,
        }
    }
}

/// The partition reference time, in 100 ns units.
///
/// It is derived from the guest's virtual counter so that the guest can read
/// it through the reference TSC page without exiting: reference time is
/// `((CNTVCT_EL0 * scale) >> 64) + offset`. Every vCPU's vtimer offset is set
/// to zero, so `CNTVCT_EL0` is `mach_absolute_time()`.
#[derive(Debug, Inspect)]
struct ReferenceClock {
    #[inspect(hex)]
    scale: u64,
    offset: i64,
}

impl ReferenceClock {
    fn new() -> anyhow::Result<Self> {
        let frequency = counter_frequency()?;
        let mut clock = Self {
            scale: Self::scale(frequency).with_context(|| {
                format!("the {frequency} Hz counter is too slow for reference time")
            })?,
            offset: 0,
        };
        // Start the reference time at zero.
        clock.offset = (clock.now() as i64).wrapping_neg();
        Ok(clock)
    }

    /// Returns the 64.64 fixed-point factor converting counter ticks to 100 ns
    /// units.
    ///
    /// Returns `None` for a counter that ticks no faster than every 100 ns:
    /// the reference TSC page holds only the fractional 64 bits of the factor,
    /// so the factor must be less than one.
    fn scale(frequency: NonZeroU64) -> Option<u64> {
        u64::try_from((10_000_000_u128 << 64) / u128::from(frequency.get())).ok()
    }

    /// Returns the reference TSC page contents, from which the guest computes
    /// the same reference time as [`Self::now`].
    fn tsc_page(&self) -> hvdef::HvReferenceTscPage {
        hvdef::HvReferenceTscPage {
            // The scale and offset never change, so the sequence never needs
            // to.
            tsc_sequence: 1,
            tsc_scale: self.scale,
            tsc_offset: self.offset,
            ..FromZeros::new_zeroed()
        }
    }

    fn now(&self) -> u64 {
        // SAFETY: no requirements.
        let counter = unsafe { abi::mach_absolute_time() };
        let scaled = (u128::from(counter) * u128::from(self.scale)) >> 64;
        (scaled as u64).wrapping_add_signed(self.offset)
    }
}

impl virt::irqcon::ControlGic for HvfPartitionInner {
    fn set_spi_irq(&self, irq_id: u32, high: bool) {
        if let Some(vp) = self.gicd.set_pending(irq_id, high) {
            if let Some(vp) = self.vps.get(vp) {
                vp.wake();
            }
        }
    }
}

impl virt::synic::Synic for HvfPartitionInner {
    fn port_map(&self) -> &virt::synic::SynicPortMap {
        &self.synic_ports
    }

    fn post_message(&self, _vtl: Vtl, vp: VpIndex, sint: u8, typ: u32, payload: &[u8]) {
        if let Some(vp) = self.vps.get(vp.index() as usize) {
            if vp
                .message_queues
                .enqueue_message(sint, &HvMessage::new(HvMessageType(typ), 0, payload))
            {
                vp.wake();
            }
        }
    }

    fn new_guest_event_port(
        self: Arc<Self>,
        _vtl: Vtl,
        vp: u32,
        sint: u8,
        flag: u16,
    ) -> Box<dyn GuestEventPort> {
        Box::new(HvfEventPort {
            partition: Arc::downgrade(&self),
            params: Arc::new(RwLock::new(HvfEventPortParams {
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

struct HvfEventPort {
    partition: Weak<HvfPartitionInner>,
    params: Arc<RwLock<HvfEventPortParams>>,
}

struct HvfEventPortParams {
    vp: VpIndex,
    sint: u8,
    flag: u16,
}

impl GuestEventPort for HvfEventPort {
    fn interrupt(&self) -> Interrupt {
        let partition = self.partition.clone();
        let params = self.params.clone();
        Interrupt::from_fn(move || {
            if let Some(partition) = partition.upgrade() {
                let params = params.read();
                let HvfEventPortParams { vp, sint, flag } = *params;
                let _ =
                    partition
                        .hv1
                        .synic
                        .signal_event(vp, sint, flag, &mut |vector, _auto_eoi| {
                            if partition.gicd.raise_ppi(vp, vector) {
                                tracing::debug!(vector, "ppi from event");
                                partition.vps[vp.index() as usize].wake();
                            }
                        });
            }
        })
    }

    fn set_target_vp(&mut self, vp: u32) -> Result<(), vmcore::synic::HypervisorError> {
        self.params.write().vp = VpIndex::new(vp);
        Ok(())
    }
}

impl virt::PartitionMemoryMapper for HvfPartition {
    fn memory_mapper(&self, vtl: Vtl) -> Arc<dyn virt::PartitionMemoryMap> {
        assert_eq!(vtl, Vtl::Vtl0);
        self.inner.clone()
    }
}

impl virt::PartitionMemoryMap for HvfPartitionInner {
    fn unmap_range(&self, addr: u64, size: u64) -> anyhow::Result<()> {
        let range = MemoryRange::new(addr..addr + size);
        self.mappings.lock().retain(|mapping| {
            if !range.overlaps(mapping) {
                return true;
            }
            assert!(range.contains(mapping));
            // SAFETY: no safety requirements.
            unsafe { abi::hv_vm_unmap(mapping.start(), mapping.len() as usize) }
                .chk()
                .expect("cannot fail");
            false
        });
        Ok(())
    }

    unsafe fn map_range(
        &self,
        data: *mut u8,
        size: usize,
        addr: u64,
        writable: bool,
        exec: bool,
    ) -> anyhow::Result<()> {
        let mut mappings = self.mappings.lock();
        let mut flags = abi::HvMemoryFlags::READ.0;
        if writable {
            flags |= abi::HvMemoryFlags::WRITE.0;
        }
        if exec {
            flags |= abi::HvMemoryFlags::EXEC.0;
        }
        // SAFETY: the caller guarantees that the memory pointed to by data is
        // valid until `unmap_range` is called (or the partition is destroyed).
        unsafe { abi::hv_vm_map(data.cast(), addr, size, flags) }.chk()?;
        mappings.push(MemoryRange::new(addr..addr + size as u64));
        Ok(())
    }
}

impl virt::PartitionAccessState for HvfPartition {
    type StateAccess<'a>
        = HvfPartitionStateAccess<'a>
    where
        Self: 'a;

    fn access_state(&self, _vtl: Vtl) -> Self::StateAccess<'_> {
        HvfPartitionStateAccess {
            partition: &self.inner,
        }
    }
}

pub struct HvfPartitionStateAccess<'a> {
    partition: &'a HvfPartitionInner,
}

impl AccessVmState for HvfPartitionStateAccess<'_> {
    type Error = Error;

    fn caps(&self) -> &Aarch64PartitionCapabilities {
        &self.partition.caps
    }

    fn commit(&mut self) -> Result<(), Self::Error> {
        Ok(())
    }
}

#[derive(Inspect)]
struct HvfPartitionInner {
    caps: Aarch64PartitionCapabilities,
    virt_timer_ppi: u32,
    #[inspect(debug)]
    gic_msi: vm_topology::processor::aarch64::GicMsiController,
    /// Whether the guest is offered the Hyper-V interface: the hypervisor
    /// identification call and hypercalls.
    enlightened: bool,
    /// Whether there are more VPs than host CPUs.
    oversubscribed: bool,
    reference_clock: ReferenceClock,
    #[inspect(skip)]
    vps: Vec<HvfVpInner>,
    gicd: gic::Distributor,
    guest_memory: GuestMemory,
    vmtime: VmTimeAccess,
    hv1: HvfHv1State,
    #[inspect(with = "|x| inspect::adhoc(|req| inspect::iter_by_index(&*x.lock()).inspect(req))")]
    mappings: Mutex<Vec<MemoryRange>>,
    synic_ports: virt::synic::SynicPortMap,
    #[inspect(skip)]
    ipa_range: IntermPhysAddrSize,
}

#[derive(Inspect)]
struct HvfHv1State {
    guest_os_id: AtomicU64,
    partition_info_page: Mutex<OverlayPageRegister>,
    reference_tsc_page: Mutex<OverlayPageRegister>,
    #[inspect(iter_by_index)]
    guest_crash_p: [AtomicU64; 5],
    synic: GlobalSynic,
}

impl HvfHv1State {
    fn new(max_vp_count: u32) -> Self {
        Self {
            guest_os_id: 0.into(),
            partition_info_page: Default::default(),
            reference_tsc_page: Default::default(),
            guest_crash_p: Default::default(),
            synic: GlobalSynic::new(max_vp_count),
        }
    }
}

#[derive(Debug, Inspect)]
struct HvfVpInner {
    #[inspect(skip)]
    needs_yield: NeedsYield,
    vp_info: Aarch64VpInfo,
    /// The HVF vCPU ID, or `!0` while there is no vCPU. Forcing an exit holds
    /// this for read so that the vCPU cannot be destroyed concurrently.
    #[inspect(skip)]
    vcpu: RwLock<u64>,
    /// Set from just before `hv_vcpu_run` until it returns.
    in_vcpu_run: AtomicBool,
    /// Counts returns from `hv_vcpu_run`.
    vcpu_run_exits: AtomicU64,
    message_queues: hv1_emulator::message_queues::MessageQueues,
    #[inspect(skip)]
    waker: RwLock<Option<Waker>>,
    power: Mutex<VpPower>,
}

/// A VP's PSCI power state: the BSP starts on, and the others off.
#[derive(Debug, Inspect)]
#[inspect(external_tag)]
enum VpPower {
    Off,
    /// A `CPU_ON` request that the VP has not taken yet.
    OnPending(CpuOnState),
    On,
}

#[derive(Debug, Inspect)]
struct CpuOnState {
    pc: u64,
    x0: u64,
}

/// How long to park a VP thread that is spinning on a contended lock or
/// barrier when the host is oversubscribed. There, `sched_yield` on macOS keeps
/// spinning threads on XNU's run queue (`TH_RUN`); sleeping briefly lets XNU
/// schedule preempted lock-holder and IPI-target VPs onto physical cores.
const CONTENDED_SPIN_BACKOFF: Duration = Duration::from_micros(50);

impl HvfVpInner {
    /// Forces the vCPU to exit `hv_vcpu_run`, or to return from its next run
    /// immediately if it is not running.
    fn cancel_run(&self) {
        let vcpu = self.vcpu.read();
        if *vcpu != !0 {
            // SAFETY: `vcpu` points to one HVF vCPU ID, which the read lock
            // keeps from being destroyed.
            if let Err(err) = unsafe { abi::hv_vcpus_exit(&*vcpu, 1) }.chk() {
                tracelimit::error_ratelimited!(?err, "failed to force HVF vCPU exit");
            }
        }
    }

    /// Announces that the VP is about to call `hv_vcpu_run`. Returns `false`,
    /// with nothing announced, if a yield is requested: the VP must then not
    /// call it.
    ///
    /// Pairs with the fence in `request_yield`: either this observes the yield
    /// request, or the requester observes `in_vcpu_run` and forces
    /// `hv_vcpu_run` to exit.
    fn enter_guest(&self) -> bool {
        self.in_vcpu_run.store(true, Ordering::Relaxed);
        fence(Ordering::SeqCst);
        if self.needs_yield.is_yield_requested() {
            self.in_vcpu_run.store(false, Ordering::Relaxed);
            return false;
        }
        true
    }

    /// Records that `hv_vcpu_run` returned.
    fn exit_guest(&self) {
        self.vcpu_run_exits.fetch_add(1, Ordering::Release);
        self.in_vcpu_run.store(false, Ordering::Release);
    }

    /// Forces the VP out of `hv_vcpu_run` if it is in or about to enter it.
    /// Returns the VP's exit count from before that, for `wait_for_exit`.
    fn force_exit(&self) -> Option<u64> {
        let exits = self.vcpu_run_exits.load(Ordering::Acquire);
        if !self.in_vcpu_run.load(Ordering::Acquire) {
            return None;
        }
        self.cancel_run();
        Some(exits)
    }

    /// Waits until the VP has returned from `hv_vcpu_run` since `force_exit`
    /// returned `exits`.
    fn wait_for_exit(&self, exits: u64) {
        while self.in_vcpu_run.load(Ordering::Acquire)
            && self.vcpu_run_exits.load(Ordering::Acquire) == exits
        {
            std::thread::yield_now();
        }
    }

    fn wake(&self) {
        // Before the VP's first poll there is no waker, but then the VP has not
        // run yet and will observe the new state when it does.
        if let Some(waker) = &*self.waker.read() {
            waker.wake_by_ref();
        }
    }
}

pub struct HvfProcessorBinder {
    partition: Arc<HvfPartitionInner>,
    vp_index: VpIndex,
    state: Option<VpInitState>,
}

#[derive(Inspect)]
struct VpInitState {
    gicr: gic::Redistributor,
    hv1: ProcessorSynic,
    vmtime: VmTimeAccess,
    #[inspect(debug)]
    gicr_range: Range<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct IdRegisters {
    pfr0: u64,
    pfr1: u64,
    dfr0: u64,
    mmfr0: u64,
    mmfr2: u64,
}

impl IdRegisters {
    fn read(vcpu: &HvfVcpu) -> Result<Self, HvfError> {
        Ok(Self {
            pfr0: vcpu.sys_reg(abi::HvSysReg::ID_AA64PFR0_EL1)?,
            pfr1: vcpu.sys_reg(abi::HvSysReg::ID_AA64PFR1_EL1)?,
            dfr0: vcpu.sys_reg(abi::HvSysReg::ID_AA64DFR0_EL1)?,
            mmfr0: vcpu.sys_reg(abi::HvSysReg::ID_AA64MMFR0_EL1)?,
            mmfr2: vcpu.sys_reg(abi::HvSysReg::ID_AA64MMFR2_EL1)?,
        })
    }

    fn install(self, vcpu: &mut HvfVcpu) -> anyhow::Result<()> {
        for (register, expected, name) in [
            (abi::HvSysReg::ID_AA64PFR0_EL1, self.pfr0, "ID_AA64PFR0_EL1"),
            (abi::HvSysReg::ID_AA64PFR1_EL1, self.pfr1, "ID_AA64PFR1_EL1"),
            (abi::HvSysReg::ID_AA64DFR0_EL1, self.dfr0, "ID_AA64DFR0_EL1"),
            (
                abi::HvSysReg::ID_AA64MMFR0_EL1,
                self.mmfr0,
                "ID_AA64MMFR0_EL1",
            ),
            (
                abi::HvSysReg::ID_AA64MMFR2_EL1,
                self.mmfr2,
                "ID_AA64MMFR2_EL1",
            ),
        ] {
            vcpu.set_sys_reg(register, expected)
                .with_context(|| format!("failed to set {name}"))?;
            let actual = vcpu
                .sys_reg(register)
                .with_context(|| format!("failed to read back {name}"))?;
            anyhow::ensure!(
                actual == expected,
                "{name} readback mismatch: expected {expected:#x}, got {actual:#x}"
            );
        }
        Ok(())
    }
}

/// Derives the guest CPU model from HVF's host capability baseline.
///
/// Arm DDI 0601 (2026-06) defines `ID_AA64PFR0_EL1.GIC=0b0001` as the
/// GICv3/v4 system-register interface and `ID_AA64PFR0_EL1.EL2=0b0001` as
/// AArch64 EL2 implemented. An `enlightened` guest sees EL2 implemented, which
/// Windows's ARM64 HAL checks before accepting `"MsHyperV"` as a hypervisor
/// and enabling Hyper-V SynIC SGI interrupts; other guests do not. The guest
/// still enters at EL1 with `ID_AA64MMFR2_EL1.NV=0`, and this backend does
/// not preserve PMU, SVE, SME, NV, CnP, or EL3 state.
fn id_register_policy(
    host: IdRegisters,
    ipa_range: IntermPhysAddrSize,
    enlightened: bool,
) -> IdRegisters {
    let pfr0 = ProcessorFeatures0El1::from(host.pfr0)
        .with_gic(GicCpuInterface::GICV3_OR_GICV4)
        .with_el2(enlightened.into())
        .with_el3(0)
        .with_sve(0);
    let pfr1 = ProcessorFeatures1El1::from(host.pfr1).with_sme(0);
    let dfr0 = DebugFeatures0El1::from(host.dfr0).with_pmu_ver(0);
    let mmfr0 = MmFeatures0El1::from(host.mmfr0).with_pa_range(ipa_range);
    let mmfr2 = MmFeatures2El1::from(host.mmfr2).with_cnp(0).with_nv(0);

    IdRegisters {
        pfr0: pfr0.into(),
        pfr1: pfr1.into(),
        dfr0: dfr0.into(),
        mmfr0: mmfr0.into(),
        mmfr2: mmfr2.into(),
    }
}

impl BindProcessor for HvfProcessorBinder {
    type Processor<'a> = HvfProcessor<'a>;
    type Error = Error;

    fn bind(&mut self) -> Result<Self::Processor<'_>, Self::Error> {
        let mut vcpu = HvfVcpu::new()?;
        // The reference clock takes `CNTVCT_EL0` to be `mach_absolute_time()`.
        // SAFETY: no requirements.
        unsafe { abi::hv_vcpu_set_vtimer_offset(vcpu.vcpu, 0) }.chk()?;

        let state = self.state.take().unwrap();
        let inner = &self.partition.vps[self.vp_index.index() as usize];

        id_register_policy(
            IdRegisters::read(&vcpu)?,
            self.partition.ipa_range,
            self.partition.enlightened,
        )
        .install(&mut vcpu)?;
        // Set the MPIDR.
        vcpu.set_sys_reg(abi::HvSysReg::MPIDR_EL1, inner.vp_info.mpidr.into())?;

        // Store the vcpu index in the partition.
        *inner.vcpu.write() = vcpu.vcpu;

        let mut vp = HvfProcessor {
            partition: &self.partition,
            inner,
            vcpu,
            wfi: false,
            exits: Default::default(),
            gicr: state.gicr,
            hv1: state.hv1,
            vp_assist_page: Default::default(),
            sync_context: 0,
            synthetic_exception_vector: 0,
            vmtime: state.vmtime,
        };

        // Set initial register state.
        let mut state = vp.access_state(Vtl::Vtl0);
        state
            .set_registers(&StateElement::at_reset(
                &self.partition.caps,
                &inner.vp_info,
            ))
            .unwrap();

        Ok(vp)
    }
}

#[derive(InspectMut)]
pub struct HvfProcessor<'a> {
    #[inspect(skip)]
    partition: &'a HvfPartitionInner,
    #[inspect(flatten)]
    inner: &'a HvfVpInner,
    gicr: gic::Redistributor,
    hv1: ProcessorSynic,
    vp_assist_page: OverlayPageRegister,
    sync_context: u64,
    synthetic_exception_vector: u64,
    vmtime: VmTimeAccess,
    #[inspect(flatten)]
    vcpu: HvfVcpu,
    wfi: bool,
    exits: ExitStats,
}

#[derive(Debug, Inspect)]
struct HvfVcpu {
    vcpu: u64,
    #[inspect(skip)]
    exit: ExitPtr,
}

#[derive(Debug)]
struct ExitPtr(*mut abi::HvVcpuExit);

impl Deref for ExitPtr {
    type Target = abi::HvVcpuExit;

    fn deref(&self) -> &Self::Target {
        // SAFETY: the data pointed to is known to be valid and in fact
        // exclusively owned by us at this point.
        unsafe { &*self.0 }
    }
}

impl HvfVcpu {
    fn new() -> Result<Self, HvfError> {
        let mut vcpu = 0;
        let mut exit = null_mut();
        // SAFETY: `vcpu` and `exit` are valid buffers to receive the output parameters.
        unsafe { abi::hv_vcpu_create(&mut vcpu, &mut exit, null_mut()) }.chk()?;
        Ok(Self {
            vcpu,
            exit: ExitPtr(exit),
        })
    }

    fn cpsr(&self) -> Cpsr64 {
        let cpsr = Cpsr64::from(
            self.reg(abi::HvReg::CPSR)
                .expect("unrecoverable error getting CPSR"),
        );
        assert!(!cpsr.aa32(), "ARM32 not supported");
        cpsr
    }

    fn gp(&self, n: u8) -> u64 {
        if n < 31 {
            self.reg(abi::HvReg(abi::HvReg::X0.0 + n as u32))
                .expect("unrecoverable error getting GP")
        } else {
            let reg = if self.cpsr().sp() {
                abi::HvSysReg::SP_EL1
            } else {
                abi::HvSysReg::SP_EL0
            };
            self.sys_reg(reg).expect("unrecoverable error getting SP")
        }
    }

    fn set_gp(&mut self, n: u8, value: u64) {
        if n < 31 {
            self.set_reg(abi::HvReg(abi::HvReg::X0.0 + n as u32), value)
                .expect("unrecoverable failure to set GP")
        } else {
            let reg = if self.cpsr().sp() {
                abi::HvSysReg::SP_EL1
            } else {
                abi::HvSysReg::SP_EL0
            };
            self.set_sys_reg(reg, value)
                .expect("unrecoverable failure to set SP")
        }
    }

    fn pc(&self) -> u64 {
        self.reg(abi::HvReg::PC)
            .expect("unrecoverable error getting PC")
    }

    fn set_pc(&mut self, pc: u64) {
        self.set_reg(abi::HvReg::PC, pc)
            .expect("unrecoverable failure to set PC")
    }

    fn reg(&self, reg: abi::HvReg) -> Result<u64, HvfError> {
        let mut value = 0;
        // SAFETY: `value` is a valid buffer to receive the output.
        unsafe {
            abi::hv_vcpu_get_reg(self.vcpu, reg, &mut value).chk()?;
        }
        Ok(value)
    }

    fn sys_reg(&self, reg: abi::HvSysReg) -> Result<u64, HvfError> {
        let mut value = 0;
        // SAFETY: `value` is a valid buffer to receive the output.
        unsafe {
            abi::hv_vcpu_get_sys_reg(self.vcpu, reg, &mut value).chk()?;
        }
        Ok(value)
    }

    fn set_reg(&mut self, reg: abi::HvReg, value: u64) -> Result<(), HvfError> {
        // SAFETY: no special rquirements
        unsafe {
            abi::hv_vcpu_set_reg(self.vcpu, reg, value).chk()?;
        }
        Ok(())
    }

    fn set_sys_reg(&mut self, reg: abi::HvSysReg, value: u64) -> Result<(), HvfError> {
        // SAFETY: no special rquirements
        unsafe {
            abi::hv_vcpu_set_sys_reg(self.vcpu, reg, value).chk()?;
        }
        Ok(())
    }
}

impl Drop for HvfVcpu {
    fn drop(&mut self) {
        // SAFETY: this vCPU belongs to the current thread.
        if let Err(err) = unsafe { abi::hv_vcpu_destroy(self.vcpu) }.chk() {
            tracing::error!(?err, "failed to destroy HVF vCPU");
        }
    }
}

const MAX_HOST_TIMER_WAIT: Duration = Duration::from_hours(24);

/// How long a VP runs guest code before it comes back for a synthetic timer
/// that was due again right after its timers were rescanned.
const TIMER_RESCAN_DELAY: Duration = Duration::from_micros(100);

/// Converts a synthetic timer's due time into a bounded host wait. Both times
/// are reference times in 100 ns units.
///
/// A guest can program a due time beyond the range of the host's `Instant`.
/// Bound each host wait as [`vtimer_wait_duration`] does. The VP rescans its
/// synthetic timers when the wait ends, so the guest-visible deadline does not
/// change.
fn synthetic_timer_wait_duration(now: u64, due: u64) -> Duration {
    let ref_diff = due.saturating_sub(now);
    Duration::from_nanos_u128(u128::from(ref_diff) * 100).min(MAX_HOST_TIMER_WAIT)
}

/// Converts an architected counter comparison into a bounded host wait.
///
/// Arm DDI 0601 (2026-06), `CNTVCT_EL0` and `CNTV_CVAL_EL0`, defines the
/// virtual timer against the monotonically increasing 64-bit system counter.
/// A guest can program a compare value beyond the range of the host's
/// `Instant`. Bound each host wait to the same one-day horizon used by the VM
/// time keeper, then recompute without changing the guest-visible deadline.
fn vtimer_wait_duration(counter: u64, compare: u64, frequency: NonZeroU64) -> Option<Duration> {
    if compare <= counter {
        return None;
    }

    let ticks = compare - counter;
    let frequency = frequency.get();
    Some(
        Duration::from_nanos_u128(u128::from(ticks) * 1_000_000_000 / u128::from(frequency))
            .min(MAX_HOST_TIMER_WAIT),
    )
}

/// Returns the frequency of the counter that the host and the guest share.
fn counter_frequency() -> anyhow::Result<NonZeroU64> {
    NonZeroU64::new(safe_intrinsics::read_cntfrq_el0()).context("CNTFRQ_EL0 reported zero")
}

/// Decodes `ESR_EL2.ISS.Rt` for a trapped system-register instruction.
///
/// Arm DDI 0601 (2026-06), `ESR_EL2` System instruction traps, assigns
/// `Rt=31` to XZR. A read targeting XZR discards the result, while a write
/// sourcing XZR supplies zero.
fn system_register_operand(rt: u8) -> Option<u8> {
    (rt != 31).then_some(rt)
}

/// Returns whether a trapped WF* instruction is WFI.
///
/// Arm DDI 0601 (2026-06), `ESR_EL2.ISS.TI`, encodes WFI, WFE, WFIT, and WFET
/// as `0b00` through `0b11`. Only WFI enters this backend's interrupt wait;
/// the others return until event and timed-wait semantics are implemented.
fn trapped_wfx_is_wfi(iss: u32) -> bool {
    iss & 0b11 == 0
}

/// Counts returns from `hv_vcpu_run`, by reason.
#[derive(Debug, Default, Inspect)]
struct ExitStats {
    canceled: Counter,
    mmio: Counter,
    sysreg: SysregExitStats,
    hypercall: Counter,
    get_vp_registers: Counter,
    get_time_ref_count: Counter,
    set_vp_registers: Counter,
    post_message: Counter,
    signal_event: Counter,
    long_spin_wait: Counter,
    sync_context: Counter,
    smccc: Counter,
    wfi: Counter,
    wfe: Counter,
    vtimer: Counter,
}

/// Counts trapped system register accesses, splitting out the emulated GIC
/// CPU interface.
#[derive(Debug, Default, Inspect)]
struct SysregExitStats {
    icc_iar: Counter,
    icc_eoir: Counter,
    icc_dir: Counter,
    icc_pmr: Counter,
    icc_sgi: Counter,
    icc_other: Counter,
    counter: Counter,
    cycle_counter: Counter,
    other: Counter,
}

impl SysregExitStats {
    fn counter(&mut self, reg: SystemReg) -> &mut Counter {
        match reg {
            SystemReg::ICC_IAR0_EL1 | SystemReg::ICC_IAR1_EL1 => &mut self.icc_iar,
            SystemReg::ICC_EOIR0_EL1 | SystemReg::ICC_EOIR1_EL1 => &mut self.icc_eoir,
            SystemReg::ICC_DIR_EL1 => &mut self.icc_dir,
            SystemReg::ICC_PMR_EL1 => &mut self.icc_pmr,
            SystemReg::ICC_SGI0R_EL1 | SystemReg::ICC_SGI1R_EL1 => &mut self.icc_sgi,
            SystemReg::ICC_RPR_EL1
            | SystemReg::ICC_HPPIR0_EL1
            | SystemReg::ICC_HPPIR1_EL1
            | SystemReg::ICC_BPR0_EL1
            | SystemReg::ICC_BPR1_EL1
            | SystemReg::ICC_CTLR_EL1
            | SystemReg::ICC_IGRPEN0_EL1
            | SystemReg::ICC_IGRPEN1_EL1
            | SystemReg::ICC_AP0R0_EL1
            | SystemReg::ICC_AP1R0_EL1
            | SystemReg::ICC_SRE_EL1 => &mut self.icc_other,
            SystemReg::CNTPCT_EL0 | SystemReg::CNTVCT_EL0 => &mut self.counter,
            SystemReg::PMCCNTR_EL0 => &mut self.cycle_counter,
            _ => &mut self.other,
        }
    }
}

impl HvfProcessor<'_> {
    /// Backs off after the guest reports spinning on a contended lock or
    /// barrier.
    ///
    /// Without oversubscription the lock holder or IPI target is running on
    /// another host CPU, so return to the guest right away.
    fn back_off_contended_spin(&self) {
        if self.partition.oversubscribed {
            std::thread::sleep(CONTENDED_SPIN_BACKOFF);
        }
    }

    /// Reflects the physical and virtual Arm system-counter bases.
    ///
    /// Apple's `hv_vcpu.h` defines the virtual count as
    /// `CNTVCT_EL0 = mach_absolute_time() - vtimer_offset`; the physical count
    /// uses the unshifted host counter.
    fn read_counter_sysreg(&self, reg: SystemReg) -> Result<Option<u64>, HvfError> {
        let value = match reg {
            SystemReg::CNTPCT_EL0 => {
                // SAFETY: no requirements.
                unsafe { abi::mach_absolute_time() }
            }
            SystemReg::CNTVCT_EL0 => {
                let mut offset = 0;
                // SAFETY: `offset` is a valid out parameter.
                unsafe { abi::hv_vcpu_get_vtimer_offset(self.vcpu.vcpu, &mut offset) }.chk()?;
                // SAFETY: no requirements.
                unsafe { abi::mach_absolute_time() }.wrapping_sub(offset)
            }
            // HVF does not virtualize the PMU and the ID register policy hides
            // it, but the Windows arm64 boot manager reads the cycle counter
            // anyway and divides by its delta when calibrating. A constant
            // zero makes it fault with a divide-by-zero `brk #0xf004` before
            // the kernel is loaded. Report a counter that advances at roughly
            // 1 GHz, derived from the 24 MHz host timebase.
            //
            // TODO: this is a stopgap. Emulate the cycle counter properly:
            // honor PMCR_EL0.{E,C}, PMCNTENSET_EL0.C and PMCCFILTR_EL0, and
            // keep per-VP counter state so it survives save/restore.
            SystemReg::PMCCNTR_EL0 => {
                // SAFETY: no requirements.
                unsafe { abi::mach_absolute_time() }.wrapping_mul(42)
            }
            _ => return Ok(None),
        };
        Ok(Some(value))
    }

    fn hypercall(&mut self, _dev: &impl CpuIo, smccc: bool) {
        let guest_memory = &self.partition.guest_memory;
        let handler = HvfHypercallHandler::new(self);
        HvfHypercallHandler::DISPATCHER.dispatch(
            guest_memory,
            hv1_hypercall::Arm64RegisterIo::new(handler, true, smccc),
        );
    }

    fn deliver_sints(&mut self, sints: u16) {
        self.inner
            .message_queues
            .post_pending_messages(sints, |sint, message| {
                self.hv1
                    .post_message(sint, message, &mut |vector, _auto_eoi| {
                        self.gicr.raise(vector)
                    })
            });
    }

    /// Computes the host deadline for an enabled, unmasked virtual timer.
    ///
    /// Arm DDI 0601 (2026-06), `CNTV_CTL_EL0.{ENABLE,IMASK,ISTATUS}` and
    /// `CNTV_CVAL_EL0`, defines when the level output is asserted. HVF reports
    /// that output only while the vCPU runs, so a VP parked after WFI must first
    /// wait until the same architected compare value, then re-enter HVF.
    fn vtimer_deadline(&self) -> anyhow::Result<Option<VmTime>> {
        const ENABLE: u64 = 1 << 0;
        const IMASK: u64 = 1 << 1;
        const ISTATUS: u64 = 1 << 2;

        let ctl = self
            .vcpu
            .sys_reg(abi::HvSysReg::CNTV_CTL_EL0)
            .context("failed to read CNTV_CTL_EL0")?;
        if ctl & ENABLE == 0 || ctl & IMASK != 0 {
            return Ok(None);
        }
        let now = self.vmtime.now();
        if ctl & ISTATUS != 0 {
            return Ok(Some(now));
        }

        let cval = self
            .vcpu
            .sys_reg(abi::HvSysReg::CNTV_CVAL_EL0)
            .context("failed to read CNTV_CVAL_EL0")?;
        let mut offset = 0;
        // SAFETY: `offset` is a valid out parameter.
        unsafe { abi::hv_vcpu_get_vtimer_offset(self.vcpu.vcpu, &mut offset) }
            .chk()
            .context("failed to read the virtual timer offset")?;
        // SAFETY: no requirements.
        let guest_now = unsafe { abi::mach_absolute_time() }.wrapping_sub(offset);
        let frequency = counter_frequency()?;

        Ok(Some(
            vtimer_wait_duration(guest_now, cval, frequency)
                .map_or(now, |duration| now.wrapping_add(duration)),
        ))
    }

    fn handle_smccc(&mut self, fc: FastCall) {
        match SmcCall(fc.with_hint(false).with_smc64(false)) {
            SmcCall::SMCCC_VERSION => {
                self.vcpu.set_gp(0, (1 << 16) | 1);
            }
            SmcCall::SMCCC_ARCH_FEATURES => {
                let feature_bits =
                    match SmcCall(FastCall::from(self.vcpu.gp(1) as u32).with_smc64(false)) {
                        SmcCall::SMCCC_ARCH_FEATURES => Some(0),
                        _ => None,
                    };
                self.vcpu.set_gp(0, feature_bits.unwrap_or(!0));
            }
            call => {
                tracelimit::warn_ratelimited!(?call, "ignoring unknown SMCCC call");
                self.vcpu.set_gp(0, !0);
            }
        }
    }

    fn handle_psci(&mut self, fc: FastCall) -> Result<(), VpHaltReason> {
        let mask = if fc.smc64() {
            u64::MAX
        } else {
            u32::MAX as u64
        };
        let r = match SmcCall(fc.with_smc64(false).with_hint(false)) {
            SmcCall::PSCI_VERSION => 1 << 16,
            SmcCall::PSCI_FEATURES => {
                let feature_bits =
                    match SmcCall(FastCall::from(self.vcpu.gp(1) as u32).with_smc64(false)) {
                        SmcCall::SMCCC_VERSION => Some(0),
                        SmcCall::CPU_SUSPEND => Some(0),
                        SmcCall::CPU_ON => Some(0),
                        SmcCall::CPU_OFF => Some(0),
                        SmcCall::AFFINITY_INFO => Some(0),
                        SmcCall::SYSTEM_OFF => Some(0),
                        SmcCall::SYSTEM_RESET => Some(0),
                        SmcCall::PSCI_FEATURES => Some(0),
                        _ => None,
                    };
                feature_bits.unwrap_or(PsciError::NOT_SUPPORTED.0)
            }
            SmcCall::CPU_SUSPEND => PsciError::INVALID_PARAMETERS.0,
            SmcCall::CPU_ON => {
                let target_cpu = self.vcpu.gp(1) & mask;
                let entry_point = self.vcpu.gp(2) & mask;
                let context_id = self.vcpu.gp(3) & mask;
                if let Some(vp) = self.partition.vps.iter().find(|vp| {
                    u64::from(vp.vp_info.mpidr) & u64::from(MpidrEl1::AFFINITY_MASK) == target_cpu
                }) {
                    let mut power = vp.power.lock();
                    match *power {
                        VpPower::On => PsciError::ALREADY_ON.0,
                        VpPower::OnPending(_) => PsciError::ON_PENDING.0,
                        VpPower::Off => {
                            *power = VpPower::OnPending(CpuOnState {
                                pc: entry_point,
                                x0: context_id,
                            });
                            drop(power);
                            vp.wake();
                            PsciError::SUCCESS.0
                        }
                    }
                } else {
                    PsciError::INVALID_PARAMETERS.0
                }
            }
            SmcCall::CPU_OFF => PsciError::DENIED.0,
            SmcCall::AFFINITY_INFO => PsciError::INVALID_PARAMETERS.0,
            SmcCall::SYSTEM_RESET => return Err(VpHaltReason::Reset),
            SmcCall::SYSTEM_OFF => return Err(VpHaltReason::PowerOff),
            SmcCall::MIGRATE_INFO_TYPE => PsciError::NOT_SUPPORTED.0,
            call => {
                tracelimit::warn_ratelimited!(?call, "ignoring unknown PSCI32 call");
                PsciError::NOT_SUPPORTED.0
            }
        };
        self.vcpu.set_gp(0, r as u64);
        Ok(())
    }

    fn handle_vendor_hyp(&mut self, fc: FastCall) {
        match SmcCall(fc.with_hint(false).with_smc64(false)) {
            SmcCall::VENDOR_HYP_UID => {
                for (i, &v) in hvdef::VENDOR_HYP_UID_MS_HYPERVISOR.iter().enumerate() {
                    self.vcpu.set_gp(i as u8, v.into());
                }
            }
            call => {
                tracelimit::warn_ratelimited!(?call, "ignoring unknown VENDOR_HYP call");
                self.vcpu.set_gp(0, !0);
            }
        }
    }
}

impl Drop for HvfProcessor<'_> {
    fn drop(&mut self) {
        let waker = self.inner.waker.write().take();
        // Wait out any in-flight `cancel_run` before the vCPU is destroyed.
        *self.inner.vcpu.write() = !0;
        drop(waker);
    }
}

impl<'p> Processor for HvfProcessor<'p> {
    type StateAccess<'a>
        = vp_state::HvfVpStateAccess<'a, 'p>
    where
        Self: 'a;

    fn set_debug_state(
        &mut self,
        _vtl: Vtl,
        _state: Option<&virt::x86::DebugState>,
    ) -> Result<(), <vp_state::HvfVpStateAccess<'_, 'p> as AccessVpState>::Error> {
        Ok(())
    }

    async fn run_vp(
        &mut self,
        stop: StopVp<'_>,
        dev: &impl CpuIo,
    ) -> Result<Infallible, VpHaltReason> {
        let vp_index = self.inner.vp_info.base.vp_index;
        let partition = self.partition;
        // Wakes a VP whose interrupts this VP changed. This VP itself rechecks
        // its interrupts before reentering the guest.
        let wake_other = move |index: usize| {
            if index != vp_index.index() as usize {
                partition.vps[index].wake();
            }
        };
        let mut last_waker = None;
        loop {
            self.inner.needs_yield.maybe_yield().await;

            poll_fn(|cx| {
                let mut rescanned_timers = false;
                'scan: loop {
                    stop.check()?;

                    if !last_waker
                        .as_ref()
                        .is_some_and(|waker| cx.waker().will_wake(waker))
                    {
                        last_waker = Some(cx.waker().clone());
                        self.inner.waker.write().clone_from(&last_waker);
                    }

                    {
                        let mut power = self.inner.power.lock();
                        match *power {
                            VpPower::Off => break Poll::Pending,
                            VpPower::OnPending(CpuOnState { pc, x0 }) => {
                                tracing::debug!(x0, pc, "cpu on");
                                self.vcpu.set_gp(0, x0);
                                self.vcpu.set_pc(pc);
                                *power = VpPower::On;
                            }
                            VpPower::On => {}
                        }
                    }

                    self.hv1
                        .request_sint_readiness(self.inner.message_queues.pending_sints());

                    let ref_time_now = self.partition.reference_clock.now();
                    let (ready_sints, next_ref_time) =
                        self.hv1.scan(ref_time_now, &mut |ppi, _auto_eoi| {
                            tracing::debug!(ppi, "ppi from message");
                            self.gicr.raise(ppi);
                        });

                    if let Some(next_ref_time) = next_ref_time {
                        // Convert from reference timer basis to vmtime basis via
                        // difference of programmed timer and current reference time.
                        let ref_duration =
                            synthetic_timer_wait_duration(ref_time_now, next_ref_time);
                        let timeout = self.vmtime.now().wrapping_add(ref_duration);
                        self.vmtime.set_timeout_if_before(timeout);
                    } else {
                        self.vmtime.cancel_timeout();
                    }

                    if ready_sints != 0 {
                        self.deliver_sints(ready_sints);
                        continue;
                    }

                    // HVF keeps an IRQ asserted until `hv_vcpu_run` next
                    // returns, so set the line on every pass: that withdraws
                    // an IRQ asserted for an entry that did not happen (a
                    // yield request, or another pass of this loop) once it is
                    // no longer deliverable.
                    let irq_pending = self.partition.gicd.irq_pending(&self.gicr);
                    // SAFETY: no requirements.
                    unsafe {
                        abi::hv_vcpu_set_pending_interrupt(
                            self.vcpu.vcpu,
                            abi::HvInterruptType::IRQ,
                            irq_pending,
                        )
                    }
                    .chk()
                    .map_err(|err| dev.fatal_error(err.into()))?;
                    if irq_pending {
                        self.wfi = false;
                    }

                    if self.wfi {
                        // A pending interrupt clears WFI above. Otherwise, arm
                        // the architected virtual-timer deadline and park on the
                        // existing VP waker. Timer expiry re-enters HVF; the
                        // subsequent VTIMER_ACTIVATED exit raises the level PPI.
                        let vtimer_deadline = self
                            .vtimer_deadline()
                            .map_err(|err| dev.fatal_error(err.into()))?;
                        if let Some(deadline) = vtimer_deadline {
                            self.vmtime.set_timeout_if_before(deadline);
                        }
                        if self.vmtime.poll_timeout(cx).is_ready() {
                            if vtimer_deadline
                                .is_some_and(|deadline| !deadline.is_after(self.vmtime.now()))
                            {
                                self.wfi = false;
                            }
                            continue;
                        }
                        return Poll::Pending;
                    }

                    // Rescan once if a synthetic timer expired meanwhile, but no
                    // more, so that a very short periodic timer cannot keep the
                    // VP from entering the guest. If the timeout has expired
                    // again by then, enter the guest anyway and come back
                    // shortly: `poll_timeout` wakes the VP only for a timeout
                    // that has not expired yet, and the timer would otherwise
                    // wait for the VP's next exit.
                    while next_ref_time.is_some()
                        && let Poll::Ready(now) = self.vmtime.poll_timeout(cx)
                    {
                        if !rescanned_timers {
                            rescanned_timers = true;
                            continue 'scan;
                        }
                        self.vmtime
                            .set_timeout(now.wrapping_add(TIMER_RESCAN_DELAY));
                    }

                    break Poll::Ready(Result::<_, VpHaltReason>::Ok(()));
                }
            })
            .await?;

            if !self
                .gicr
                .is_pending_or_active(self.partition.virt_timer_ppi)
            {
                // SAFETY: no requirements.
                unsafe {
                    abi::hv_vcpu_set_vtimer_mask(self.vcpu.vcpu, false)
                        .chk()
                        .map_err(|err| dev.fatal_error(err.into()))?;
                }
            }

            if !self.inner.enter_guest() {
                continue;
            }

            // SAFETY: we are not concurrently accessing `exit`.
            let result = unsafe { abi::hv_vcpu_run(self.vcpu.vcpu) }.chk();
            self.inner.exit_guest();
            result.map_err(|err| dev.fatal_error(err.into()))?;

            match self.vcpu.exit.reason {
                abi::HvExitReason::CANCELED => {
                    self.exits.canceled.increment();
                    continue;
                }
                abi::HvExitReason::EXCEPTION => {
                    let exception = self.vcpu.exit.exception;
                    tracing::trace!(
                        esr = u64::from(exception.syndrome),
                        va = exception.virtual_address,
                        pa = exception.physical_address,
                        "exception"
                    );
                    let advance = |vcpu: &mut HvfVcpu| {
                        let instr_len = if exception.syndrome.il() { 4 } else { 2 };
                        let pc = vcpu.pc();
                        vcpu.set_pc(pc.wrapping_add(instr_len));
                    };
                    match ExceptionClass(exception.syndrome.ec()) {
                        ExceptionClass::DATA_ABORT_LOWER => {
                            self.exits.mmio.increment();
                            let iss = IssDataAbort::from(exception.syndrome.iss());
                            if !iss.isv() {
                                return Err(dev.fatal_error(
                                    anyhow::anyhow!("can't handle data abort without isv: {iss:?}")
                                        .into(),
                                ));
                            }
                            let len = 1 << iss.sas();
                            let sign_extend = iss.sse();

                            // Per "AArch64 System Register Descriptions/D23.2 General system control registers"
                            // the SRT field is defined as
                            //
                            // > The register number of the Wt/Xt/Rt operand of the faulting
                            // > instruction.
                            //
                            // In the A64 ISA TRM, Wt/Xt/Rt is used to designate the register number where the SP
                            // register is not used whereas the addition of `|SP` tells that the SP register might
                            // be used. Hence, the SRT field uses `0b11111` to encode `xzr`.
                            //
                            // Writing to `xzr` has no arch-observable effects, reading returns the all-zero's bit
                            // pattern.
                            let reg = iss.srt();

                            if iss.wnr() {
                                let data = match reg {
                                    0..=30 => self.vcpu.gp(reg),
                                    31 => 0,
                                    _ => unreachable!(),
                                }
                                .to_ne_bytes();
                                if !self.partition.gicd.write(
                                    exception.physical_address,
                                    &data[..len],
                                    wake_other,
                                ) {
                                    dev.write_mmio(
                                        vp_index,
                                        exception.physical_address,
                                        &data[..len],
                                    )
                                    .await;
                                }
                            } else if reg != 31 {
                                let mut data = [0; 8];
                                if !self
                                    .partition
                                    .gicd
                                    .read(exception.physical_address, &mut data[..len])
                                {
                                    dev.read_mmio(
                                        vp_index,
                                        exception.physical_address,
                                        &mut data[..len],
                                    )
                                    .await;
                                }
                                let mut data = u64::from_ne_bytes(data);
                                if sign_extend {
                                    let shift = 64 - len * 8;
                                    data = ((data.cast_signed() << shift) >> shift).cast_unsigned();
                                    if !iss.sf() {
                                        data &= 0xffffffff;
                                    }
                                }
                                self.vcpu.set_gp(reg, data);
                            }
                            advance(&mut self.vcpu);
                        }
                        ExceptionClass::SYSTEM => {
                            let iss = IssSystem::from(exception.syndrome.iss());
                            let reg = iss.system_reg();
                            self.exits.sysreg.counter(reg).increment();
                            if iss.direction() {
                                let value = if let Some(value) =
                                    self.partition.gicd.read_sysreg(&mut self.gicr, reg)
                                {
                                    value
                                } else if let Some(value) = self
                                    .read_counter_sysreg(reg)
                                    .map_err(|err| dev.fatal_error(err.into()))?
                                {
                                    value
                                } else {
                                    tracelimit::warn_ratelimited!(
                                        ?reg,
                                        "returning zero for unknown system register"
                                    );
                                    0
                                };
                                if let Some(rt) = system_register_operand(iss.rt()) {
                                    self.vcpu.set_gp(rt, value);
                                }
                            } else {
                                let value = system_register_operand(iss.rt())
                                    .map_or(0, |rt| self.vcpu.gp(rt));
                                if !self.partition.gicd.write_sysreg(
                                    &mut self.gicr,
                                    reg,
                                    value,
                                    wake_other,
                                ) {
                                    tracelimit::warn_ratelimited!(
                                        ?reg,
                                        value,
                                        "ignoring write to unknown system register"
                                    );
                                }
                            }
                            advance(&mut self.vcpu);
                        }
                        ec @ (ExceptionClass::HVC | ExceptionClass::SMC) => {
                            // HVC automatically advances pc.
                            let mut advance_pc = ec == ExceptionClass::SMC;
                            let mut hypercall = false;
                            match exception.syndrome.iss() as u16 {
                                0 => {
                                    let x0 = self.vcpu.gp(0) as u32;
                                    let fc = FastCall::from(x0);
                                    let handled = 'handle: {
                                        if fc.fast() {
                                            match fc.service() {
                                                aarch64defs::smccc::Service::SMCCC => {
                                                    self.handle_smccc(fc);
                                                }
                                                aarch64defs::smccc::Service::PSCI => {
                                                    self.handle_psci(fc)?
                                                }
                                                aarch64defs::smccc::Service::VENDOR_HYP
                                                    if self.partition.enlightened =>
                                                {
                                                    self.handle_vendor_hyp(fc);
                                                }
                                                _ => break 'handle false,
                                            }
                                        } else {
                                            match x0 {
                                                HV_ARM64_HVC_SMCCC_IDENTIFIER
                                                    if ec == ExceptionClass::HVC
                                                        && self.partition.enlightened =>
                                                {
                                                    hypercall = true;
                                                    self.hypercall(dev, true);
                                                    advance_pc = false;
                                                }
                                                _ => break 'handle false,
                                            }
                                        }
                                        true
                                    };
                                    if !handled {
                                        tracelimit::warn_ratelimited!(
                                            x0,
                                            ?ec,
                                            "ignoring SMCCC HVC/SMC"
                                        );
                                        // Set not supported error.
                                        self.vcpu.set_gp(0, !0);
                                    }
                                }
                                1 if self.partition.enlightened => {
                                    hypercall = true;
                                    self.hypercall(dev, false);
                                }
                                immed => {
                                    tracelimit::warn_ratelimited!(immed, ?ec, "ignoring HVC/SMC");
                                    self.vcpu.set_gp(0, !0);
                                }
                            }
                            if hypercall {
                                self.exits.hypercall.increment();
                            } else {
                                self.exits.smccc.increment();
                            }
                            if advance_pc {
                                advance(&mut self.vcpu);
                            }
                        }
                        ExceptionClass::WFI => {
                            if trapped_wfx_is_wfi(exception.syndrome.iss()) {
                                self.exits.wfi.increment();
                                self.wfi = true;
                            } else {
                                // A trapped WFE indicates a contended spin-wait.
                                self.exits.wfe.increment();
                                self.back_off_contended_spin();
                            }
                            advance(&mut self.vcpu);
                        }
                        class => {
                            return Err(dev.fatal_error(
                                anyhow::anyhow!(
                                    "unsupported exception class: {class:?} {iss:#x}",
                                    iss = exception.syndrome.iss()
                                )
                                .into(),
                            ));
                        }
                    }
                }
                abi::HvExitReason::VTIMER_ACTIVATED => {
                    self.exits.vtimer.increment();
                    self.gicr.raise(self.partition.virt_timer_ppi);
                }
                reason => {
                    return Err(dev.fatal_error(
                        anyhow::anyhow!("unsupported exit reason: {reason:?}").into(),
                    ));
                }
            }
        }
    }

    fn flush_async_requests(&mut self) {}

    fn access_state(&mut self, vtl: Vtl) -> Self::StateAccess<'_> {
        assert_eq!(vtl, Vtl::Vtl0);
        vp_state::HvfVpStateAccess { processor: self }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unenlightened_vps_must_fit_the_performance_cores() {
        check_unenlightened_vp_count(16, false, 16).unwrap();
        check_unenlightened_vp_count(32, true, 16).unwrap();
        let err = check_unenlightened_vp_count(17, false, 16).unwrap_err();
        assert_eq!(
            err.to_string(),
            "17 VPs without Hyper-V enlightenments exceed the host's 16 performance \
             cores; enable the enlightenments or use at most 16 VPs"
        );
    }

    #[test]
    fn reference_clock_scales_the_counter_to_100ns_units() {
        // Apple silicon's 24 MHz counter ticks 5/12 of 100 ns.
        let scale = ReferenceClock::scale(NonZeroU64::new(24_000_000).unwrap()).unwrap();
        assert_eq!(scale, 0x6aaa_aaaa_aaaa_aaaa);
        let ticks_per_second = 24_000_000_u128;
        assert_eq!((ticks_per_second * u128::from(scale)) >> 64, 9_999_999);

        // A factor of one or more does not fit the 64 fractional bits.
        assert_eq!(
            ReferenceClock::scale(NonZeroU64::new(10_000_001).unwrap()),
            Some(0xffff_fe52_80d9_24c8)
        );
        for frequency in [10_000_000, 9_999_999, 1] {
            assert_eq!(
                ReferenceClock::scale(NonZeroU64::new(frequency).unwrap()),
                None,
                "{frequency}"
            );
        }

        let clock = ReferenceClock::new().unwrap();
        // Bound the elapsed reference time by the host's own measurement
        // rather than a fixed limit, which a loaded host can overshoot.
        let start = std::time::Instant::now();
        let first = clock.now();
        assert!(first < 10_000_000, "reference time should start near zero");
        std::thread::sleep(Duration::from_millis(20));
        let elapsed = clock.now() - first;
        let host_elapsed = (start.elapsed().as_nanos() / 100) as u64;
        assert!(
            (150_000..=host_elapsed + 10_000).contains(&elapsed),
            "{elapsed} reference time units in {host_elapsed} units of host time"
        );
    }

    #[test]
    fn policy_preserves_unowned_fields_and_hides_unvirtualized_features() {
        let host = IdRegisters {
            pfr0: u64::MAX,
            pfr1: u64::MAX,
            dfr0: u64::MAX,
            mmfr0: u64::MAX,
            mmfr2: u64::MAX,
        };
        let guest = id_register_policy(host, IntermPhysAddrSize::IPA_40_BITS_1_TB, true);
        // Only enlightened guests see EL2.
        let unenlightened = id_register_policy(host, IntermPhysAddrSize::IPA_40_BITS_1_TB, false);
        assert_eq!(ProcessorFeatures0El1::from(unenlightened.pfr0).el2(), 0);

        let expected_pfr0 = ProcessorFeatures0El1::from(host.pfr0)
            .with_gic(GicCpuInterface::GICV3_OR_GICV4)
            .with_el2(1)
            .with_el3(0)
            .with_sve(0);
        let expected_pfr1 = ProcessorFeatures1El1::from(host.pfr1).with_sme(0);
        let expected_dfr0 = DebugFeatures0El1::from(host.dfr0).with_pmu_ver(0);
        let expected_mmfr0 =
            MmFeatures0El1::from(host.mmfr0).with_pa_range(IntermPhysAddrSize::IPA_40_BITS_1_TB);
        let expected_mmfr2 = MmFeatures2El1::from(host.mmfr2).with_cnp(0).with_nv(0);

        assert_eq!(guest.pfr0, expected_pfr0.into());
        assert_eq!(guest.pfr1, expected_pfr1.into());
        assert_eq!(guest.dfr0, expected_dfr0.into());
        assert_eq!(guest.mmfr0, expected_mmfr0.into());
        assert_eq!(guest.mmfr2, expected_mmfr2.into());

        assert_eq!(expected_pfr0.gic(), GicCpuInterface::GICV3_OR_GICV4);
        assert_eq!(expected_pfr0.el2(), 1);
        assert_eq!(expected_pfr0.el3(), 0);
        assert_eq!(expected_pfr0.sve(), 0);
        assert_eq!(expected_pfr1.sme(), 0);
        assert_eq!(expected_dfr0.pmu_ver(), 0);
        assert_eq!(
            expected_mmfr0.pa_range(),
            IntermPhysAddrSize::IPA_40_BITS_1_TB
        );
        assert_eq!(expected_mmfr2.cnp(), 0);
        assert_eq!(expected_mmfr2.nv(), 0);
    }

    #[test]
    fn policy_advertises_gicv3_and_queried_ipa_size() {
        let guest = id_register_policy(
            IdRegisters {
                pfr0: 0,
                pfr1: 0,
                dfr0: 0,
                mmfr0: 0,
                mmfr2: 0,
            },
            IntermPhysAddrSize::IPA_48_BITS_256_TB,
            false,
        );

        assert_eq!(
            ProcessorFeatures0El1::from(guest.pfr0).gic(),
            GicCpuInterface::GICV3_OR_GICV4
        );
        assert_eq!(
            MmFeatures0El1::from(guest.mmfr0).pa_range(),
            IntermPhysAddrSize::IPA_48_BITS_256_TB
        );
    }

    #[test]
    fn ipa_bit_length_maps_to_arm_parange() {
        for (bits, expected) in [
            (32, IntermPhysAddrSize::IPA_32_BITS_4_GB),
            (36, IntermPhysAddrSize::IPA_36_BITS_64_GB),
            (40, IntermPhysAddrSize::IPA_40_BITS_1_TB),
            (42, IntermPhysAddrSize::IPA_42_BITS_4_TB),
            (44, IntermPhysAddrSize::IPA_44_BITS_16_TB),
            (48, IntermPhysAddrSize::IPA_48_BITS_256_TB),
            (52, IntermPhysAddrSize::IPA_52_BITS_4_PB),
            (56, IntermPhysAddrSize::IPA_56_BITS_64_PB),
        ] {
            assert_eq!(
                IntermPhysAddrSize::from_ipa_bit_length(bits),
                Some(expected)
            );
        }
        assert_eq!(IntermPhysAddrSize::from_ipa_bit_length(39), None);
    }

    #[test]
    fn counter_comparison_distinguishes_expired_and_future_deadlines() {
        let frequency = NonZeroU64::new(10).unwrap();

        assert_eq!(vtimer_wait_duration(10, 10, frequency), None);
        assert_eq!(vtimer_wait_duration(11, 10, frequency), None);
        assert_eq!(
            vtimer_wait_duration(10, 25, frequency),
            Some(Duration::new(1, 500_000_000))
        );
    }

    #[test]
    fn synthetic_timer_wait_is_bounded() {
        // A due time in the past is due now.
        assert_eq!(synthetic_timer_wait_duration(25, 10), Duration::ZERO);
        assert_eq!(
            synthetic_timer_wait_duration(10, 25),
            Duration::from_nanos(1500)
        );
        // A wait that the host's `Instant` cannot represent is cut short, to
        // be computed again when it ends.
        assert_eq!(
            synthetic_timer_wait_duration(0, 1 << 62),
            MAX_HOST_TIMER_WAIT
        );
        assert_eq!(
            synthetic_timer_wait_duration(0, u64::MAX),
            MAX_HOST_TIMER_WAIT
        );
    }

    #[test]
    fn counter_comparison_uses_architected_unsigned_ordering() {
        let frequency = NonZeroU64::new(1).unwrap();

        assert_eq!(
            vtimer_wait_duration(1, u64::MAX, frequency),
            Some(MAX_HOST_TIMER_WAIT)
        );
        assert_eq!(vtimer_wait_duration(u64::MAX - 10, 9, frequency), None);
    }

    #[test]
    fn system_register_rt_31_decodes_as_xzr() {
        assert_eq!(system_register_operand(0), Some(0));
        assert_eq!(system_register_operand(30), Some(30));
        assert_eq!(system_register_operand(31), None);
    }

    #[test]
    fn esr_ti_distinguishes_wfi_from_other_wait_instructions() {
        assert!(trapped_wfx_is_wfi(0b00));
        assert!(!trapped_wfx_is_wfi(0b01));
        assert!(!trapped_wfx_is_wfi(0b10));
        assert!(!trapped_wfx_is_wfi(0b11));
    }
}
