// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! CPU admission must preserve architectural reset and clock contracts.

use super::native;
use anyhow::Context as _;
use guestmem::GuestMemory;
use hvdef::Vtl;
use pal_async::DefaultDriver;
use std::time::Duration;
use virt::BindProcessor as _;
use virt::Hypervisor as _;
use virt::Partition as _;
use virt::Processor as _;
use virt::ProtoPartition as _;
use virt::ResetPartition as _;
use virt::VpIndex;
use virt::X86Partition as _;
use virt::irqcon::ApicInterrupt;
use virt::irqcon::DeliveryMode;
use virt::state::StateElement as _;
use virt::vp;
use virt::vp::AccessVpState as _;
use vm_topology::memory::MemoryLayout;
use vm_topology::processor::TopologyBuilder;
use vm_topology::processor::x86::X2ApicState;
use vmcore::vmtime::VmTime;
use vmcore::vmtime::VmTimeKeeper;
use x86defs::xsave::Fxsave;
use x86defs::xsave::XSAVE_LEGACY_LEN;
use x86defs::xsave::XSAVE_VARIABLE_OFFSET;
use x86defs::xsave::XsaveFeatures;
use x86defs::xsave::XsaveHeader;
use zerocopy::FromBytes;
use zerocopy::FromZeros;
use zerocopy::IntoBytes;

petri::multitest!(vec![
    native::kvm::test(
        "kvm::hotplug_tsc_readd",
        false,
        stable_tsc_supported,
        async |driver, hv| tsc_hotplug(driver, hv, TscAdmission::Readd).await,
    ),
    native::kvm::test(
        "kvm::hotplug_tsc_after_reset",
        false,
        stable_tsc_supported,
        async |driver, hv| tsc_hotplug(driver, hv, TscAdmission::AfterReset).await,
    ),
    native::kvm::test(
        "kvm::hotplug_nested_readd",
        false,
        nested_tsc_supported,
        async |driver, hv| tsc_hotplug(driver, hv, TscAdmission::NestedReadd).await,
    ),
    native::mshv::test(
        "mshv::hotplug_requires_partition_scrub",
        true,
        || native::mshv::capabilities(true)
            .as_ref()
            .map_or(true, |caps| caps.hv1),
        hotplug_requires_partition_scrub,
    ),
    native::mshv::test(
        "mshv::hotplug_rebind_resets_state",
        true,
        mshv_hotplug_supported,
        async |driver, hv| hotplug_rebind_resets_state(driver, hv, MshvHotplugMode::Plain).await,
    ),
    native::mshv::test(
        "mshv::hotplug_nested_rebind",
        true,
        mshv_hotplug_supported,
        async |driver, hv| hotplug_rebind_resets_state(driver, hv, MshvHotplugMode::Nested).await,
    ),
]);

fn mshv_hotplug_supported() -> bool {
    native::mshv::capabilities(true)
        .as_ref()
        .map_or(true, |caps| {
            caps.time_control
                && caps.reset
                && caps.hv1
                && virt_mshv::is_partition_scrub_available()
        })
}

fn stable_tsc_supported() -> bool {
    let probe = || -> Result<bool, kvm::Error> {
        let kvm = kvm::Kvm::new()?;
        let mut partition = kvm.new_vm(kvm::VmType::Default)?;
        partition.add_vp(0)?;
        Ok(partition.vp(0).tsc_frequency()?.is_some())
    };
    probe().unwrap_or(true)
}

enum TscAdmission {
    Readd,
    AfterReset,
    NestedReadd,
}

fn nested_tsc_supported() -> bool {
    let probe = || -> anyhow::Result<bool> {
        let kvm = kvm::Kvm::new()?;
        // Partition creation also requires guest VMX or SVM support.
        let guest_vmx_or_svm = kvm.supported_cpuid()?.iter().any(|leaf| {
            (leaf.function == 1 && leaf.ecx & (1 << 5) != 0)
                || (leaf.function == 0x8000_0001 && leaf.ecx & (1 << 2) != 0)
        });
        Ok(guest_vmx_or_svm && kvm.check_extension(kvm::KVM_CAP_NESTED_STATE)? > 0)
    };
    stable_tsc_supported() && probe().unwrap_or(true)
}

async fn tsc_hotplug(
    driver: DefaultDriver,
    mut hv: virt_kvm::Kvm,
    admission: TscAdmission,
) -> anyhow::Result<()> {
    let topology = TopologyBuilder::new_x86().build(3)?;
    let memory_layout = MemoryLayout::new(4096, &[], &[], &[], None)?;
    let memory = GuestMemory::allocate(4096);
    let keeper = VmTimeKeeper::new(&driver, VmTime::from_100ns(0));
    let time_source = keeper.builder().build(&driver).await?;
    let proto = hv.new_partition(virt::ProtoPartitionConfig {
        processor_topology: &topology,
        hv_config: None,
        vmtime: &time_source,
        isolation: virt::ProtoPartitionIsolation::None,
        nested_virt: matches!(admission, TscAdmission::NestedReadd),
    })?;
    let (partition, binders) = proto.build(virt::PartitionConfig {
        cpu_hotplug: true,
        mem_layout: &memory_layout,
        guest_memory: &memory,
        cpuid: &[],
        vtl0_alias_map: None,
        fault_resolver: None,
    })?;
    let khz = partition
        .caps()
        .clock_frequencies
        .context("KVM must report a stable TSC frequency")?
        .tsc_hz
        / 1000;
    let [mut bsp_binder, mut ap_binder, mut late_binder] =
        binders.try_into().ok().context("expected three VPs")?;
    let mut bsp = bsp_binder.bind()?;
    {
        // Leave stale state behind that re-admission must reset.
        let mut ap = ap_binder.bind()?;
        let mut state = ap.access_state(Vtl::Vtl0);
        let mut registers = state.registers()?;
        registers.rip = 0x1234;
        state.set_registers(&registers)?;
        let mut activity = state.activity()?;
        activity.mp_state = vp::MpState::Running;
        activity.nmi_pending = true;
        activity.interrupt_shadow = true;
        state.set_activity(&activity)?;
        state.commit()?;
        anyhow::ensure!(state.activity()? == activity, "activity seed was not applied");
    }
    // A SIPI sent to the absent AP must not start it after re-admission.
    partition.request_apic_interrupt(
        Vtl::Vtl0,
        ApicInterrupt::new(DeliveryMode::SIPI, topology.vp_arch(VpIndex::new(1)).apic_id, 0x10),
    );
    match admission {
        TscAdmission::Readd | TscAdmission::NestedReadd => {}
        TscAdmission::AfterReset => bsp.reset()?,
    }
    std::thread::sleep(Duration::from_millis(20));
    let (mut ap, ap_index) = match admission {
        TscAdmission::Readd | TscAdmission::NestedReadd => (ap_binder.bind()?, 1),
        TscAdmission::AfterReset => (late_binder.bind()?, 2),
    };
    // Bracket the AP read so host scheduling delays cannot masquerade as skew.
    // Allow two milliseconds for clock-read/synchronization precision, not an
    // independent epoch. Both failure sequences lose much more than this.
    let before = bsp.access_state(Vtl::Vtl0).tsc()?.value;
    let actual = ap.access_state(Vtl::Vtl0).tsc()?.value;
    let after = bsp.access_state(Vtl::Vtl0).tsc()?.value;
    let tolerance = khz * 2;
    anyhow::ensure!(
        actual.wrapping_sub(before.wrapping_sub(tolerance))
            <= after.wrapping_sub(before) + 2 * tolerance,
        "admitted AP TSC {actual} is outside BSP interval {before}..{after} at {khz} kHz"
    );
    let caps = partition.caps();
    let ap_info = topology.vp_arch(VpIndex::new(ap_index));
    let mut state = ap.access_state(Vtl::Vtl0);
    anyhow::ensure!(
        state.registers()?.rip == vp::Registers::at_reset(caps, &ap_info).rip
            && state.activity()? == vp::Activity::at_reset(caps, &ap_info),
        "admitted AP retained state from before removal"
    );
    Ok(())
}

async fn hotplug_requires_partition_scrub(
    driver: DefaultDriver,
    mut hv: virt_mshv::LinuxMshv,
) -> anyhow::Result<()> {
    let scrub = virt_mshv::is_partition_scrub_available();
    anyhow::ensure!(
        hv.supports_cpu_hotplug() == scrub,
        "CPU hotplug capability must require partition scrub"
    );
    let topology = TopologyBuilder::new_x86()
        .x2apic(X2ApicState::Supported)
        .build(1)?;
    let memory_layout = MemoryLayout::new(4096, &[], &[], &[], None)?;
    let memory = GuestMemory::allocate(4096);
    let keeper = VmTimeKeeper::new(&driver, VmTime::from_100ns(0));
    let time_source = keeper.builder().build(&driver).await?;

    for cpu_hotplug in [false, true] {
        let proto = hv.new_partition(virt::ProtoPartitionConfig {
            processor_topology: &topology,
            hv_config: Some(virt::HvConfig {
                allow_device_assignment: false,
                vtl2: None,
            }),
            vmtime: &time_source,
            isolation: virt::ProtoPartitionIsolation::None,
            nested_virt: false,
        })?;
        let result = proto.build(virt::PartitionConfig {
            cpu_hotplug,
            mem_layout: &memory_layout,
            guest_memory: &memory,
            cpuid: &[],
            vtl0_alias_map: None,
            fault_resolver: None,
        });
        if cpu_hotplug && !scrub {
            let Err(error) = result else {
                anyhow::bail!("CPU hotplug was accepted without partition scrub");
            };
            anyhow::ensure!(
                error.to_string().contains("MSHV_SCRUB_PARTITION"),
                "unexpected rejection: {error}"
            );
        } else {
            let (_partition, mut binders) = result?;
            let _processor = binders[0].bind()?;
        }
    }
    Ok(())
}

enum MshvHotplugMode {
    Plain,
    Nested,
}

async fn hotplug_rebind_resets_state(
    driver: DefaultDriver,
    mut hv: virt_mshv::LinuxMshv,
    mode: MshvHotplugMode,
) -> anyhow::Result<()> {
    let nested = matches!(mode, MshvHotplugMode::Nested);
    let topology = TopologyBuilder::new_x86()
        .x2apic(X2ApicState::Supported)
        .build(2)?;
    let memory_layout = MemoryLayout::new(4096, &[], &[], &[], None)?;
    let memory = GuestMemory::allocate(4096);
    let keeper = VmTimeKeeper::new(&driver, VmTime::from_100ns(0));
    let time_source = keeper.builder().build(&driver).await?;
    let proto = hv.new_partition(virt::ProtoPartitionConfig {
        processor_topology: &topology,
        hv_config: Some(virt::HvConfig {
            allow_device_assignment: false,
            vtl2: None,
        }),
        vmtime: &time_source,
        isolation: virt::ProtoPartitionIsolation::None,
        nested_virt: nested,
    })?;
    let (partition, binders) = proto.build(virt::PartitionConfig {
        cpu_hotplug: true,
        mem_layout: &memory_layout,
        guest_memory: &memory,
        cpuid: &[],
        vtl0_alias_map: None,
        fault_resolver: None,
    })?;
    let [mut bsp_binder, mut ap_binder] = binders
        .try_into()
        .ok()
        .context("expected two processor binders")?;
    let mut bsp = bsp_binder.bind()?;
    let ap_info = topology.vp_arch(VpIndex::new(1));
    let caps = partition.caps();

    for reset_partition in [true, false] {
        let (xsave, synic) = {
            let mut ap = ap_binder.bind()?;
            let mut state = ap.access_state(Vtl::Vtl0);
            let mut registers = state.registers()?;
            registers.rip = 0x1234;
            state.set_registers(&registers)?;
            let mut debug = state.debug_regs()?;
            debug.dr7 |= 1;
            state.set_debug_regs(&debug)?;
            let mut activity = state.activity()?;
            activity.mp_state = vp::MpState::Running;
            activity.nmi_pending = true;
            activity.interrupt_shadow = true;
            state.set_activity(&activity)?;
            state.set_xcr(&vp::Xcr0 {
                value: XsaveFeatures::LEGACY.into_bits(),
            })?;
            let mut image = vp::Xsave::at_reset(caps, &ap_info).compact().to_vec();
            let mut fp = Fxsave::new_zeroed();
            fp.fcw = 0x027f;
            fp.mxcsr = x86defs::xsave::DEFAULT_MXCSR;
            fp.xmm[0] = [0x5a; 16];
            image[..XSAVE_LEGACY_LEN].copy_from_slice(fp.as_bytes());
            let mut header = XsaveHeader::read_from_prefix(&image[XSAVE_LEGACY_LEN..])
                .expect("reset XSAVE image contains its header")
                .0;
            header.xstate_bv = XsaveFeatures::LEGACY.into_bits();
            image[XSAVE_LEGACY_LEN..XSAVE_VARIABLE_OFFSET].copy_from_slice(header.as_bytes());
            let xsave = vp::Xsave::from_compact(&image, caps);
            state.set_xsave(&xsave)?;
            let mut synic = vp::SyntheticMsrs::at_reset(caps, &ap_info);
            synic.scontrol = 0;
            synic.sint[0] |= 0x40;
            state.set_synic_msrs(&synic)?;
            state.commit()?;
            anyhow::ensure!(state.registers()?.rip == registers.rip, "RIP seed was not applied");
            anyhow::ensure!(state.debug_regs()? == debug, "debug-register seed was not applied");
            anyhow::ensure!(state.activity()? == activity, "activity seed was not applied");
            anyhow::ensure!(state.xcr()?.value == 3, "XCR0 seed was not applied");
            anyhow::ensure!(state.xsave()? == xsave, "XSAVE seed was not applied");
            anyhow::ensure!(state.synic_msrs()? == synic, "SynIC seed was not applied");
            (xsave, synic)
        };

        if reset_partition {
            // The ejected AP has no bound processor to receive a VP reset.
            partition.reset()?;
            bsp.reset()?;
        }
        let tsc = vp::Tsc { value: 123_456_789 };
        bsp.access_state(Vtl::Vtl0).set_tsc(&tsc)?;
        let mut ap = ap_binder.bind()?;
        let mut state = ap.access_state(Vtl::Vtl0);
        anyhow::ensure!(
            state.registers()?.rip == vp::Registers::at_reset(caps, &ap_info).rip,
            "rebound AP retained non-INIT RIP (partition_reset={reset_partition})"
        );
        anyhow::ensure!(
            state.debug_regs()? == vp::DebugRegisters::at_reset(caps, &ap_info),
            "rebound AP retained debug state (partition_reset={reset_partition})"
        );
        anyhow::ensure!(
            state.xcr()?.value == if nested && !reset_partition { 3 } else { 1 },
            "unexpected XCR0 after admission (partition_reset={reset_partition})"
        );
        anyhow::ensure!(
            state.xsave()? == if nested && !reset_partition { xsave } else { vp::Xsave::at_reset(caps, &ap_info) },
            "unexpected XSAVE after admission (partition_reset={reset_partition})"
        );
        anyhow::ensure!(
            state.synic_msrs()? == if nested && !reset_partition { synic } else { vp::SyntheticMsrs::at_reset(caps, &ap_info) },
            "unexpected SynIC state after admission (partition_reset={reset_partition})"
        );
        anyhow::ensure!(
            state.activity()? == vp::Activity::at_reset(caps, &ap_info),
            "rebound AP is not in reset activity state"
        );
        anyhow::ensure!(state.tsc()? == tsc, "AP TSC did not match the frozen BSP");
        anyhow::ensure!(
            bsp.access_state(Vtl::Vtl0).tsc()? == tsc,
            "AP reset changed BSP time"
        );
    }
    if nested && caps.vendor.is_amd_compatible() {
        {
            let mut ap = ap_binder.bind()?;
            let mut state = ap.access_state(Vtl::Vtl0);
            let mut registers = state.registers()?;
            registers.efer = x86defs::Efer::from(registers.efer)
                .with_svme(true)
                .into();
            state.set_registers(&registers)?;
        }
        match ap_binder.bind() {
            Ok(_) => anyhow::bail!("admitted an AP with nested virtualization active"),
            Err(error) => anyhow::ensure!(
                error.to_string().contains("nested virtualization is active"),
                "unexpected admission failure: {error}"
            ),
        }
        partition.reset()?;
        bsp.reset()?;
        let _ap = ap_binder.bind()?;
    }
    Ok(())
}
