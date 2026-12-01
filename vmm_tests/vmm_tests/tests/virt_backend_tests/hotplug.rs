// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Retained MSHV processors must be reset before they are admitted again.

use super::native;
use anyhow::Context as _;
use guestmem::GuestMemory;
use hvdef::Vtl;
use pal_async::DefaultDriver;
use virt::BindProcessor as _;
use virt::Hypervisor as _;
use virt::Partition as _;
use virt::PartitionAccessState as _;
use virt::Processor as _;
use virt::ProtoPartition as _;
use virt::VpIndex;
use virt::state::StateElement as _;
use virt::vm::AccessVmState as _;
use virt::vp;
use virt::vp::AccessVpState as _;
use vm_topology::memory::MemoryLayout;
use vm_topology::processor::TopologyBuilder;
use vm_topology::processor::x86::X2ApicState;
use vmcore::vmtime::VmTime;
use vmcore::vmtime::VmTimeKeeper;
use x86defs::xsave::Fxsave;
use x86defs::xsave::XFEATURE_SSE;
use x86defs::xsave::XFEATURE_X87;
use x86defs::xsave::XSAVE_LEGACY_LEN;
use x86defs::xsave::XSAVE_VARIABLE_OFFSET;
use x86defs::xsave::XsaveHeader;
use zerocopy::FromBytes;
use zerocopy::FromZeros;
use zerocopy::IntoBytes;

petri::multitest!(vec![native::mshv::test(
    "mshv::hotplug_rebind_resets_state",
    true,
    || native::mshv::capabilities(true)
        .as_ref()
        .map_or(true, |caps| caps.time_control && caps.reset && caps.hv1),
    hotplug_rebind_resets_state,
)]);

async fn hotplug_rebind_resets_state(
    driver: DefaultDriver,
    mut hv: virt_mshv::LinuxMshv,
) -> anyhow::Result<()> {
    let topology = TopologyBuilder::new_x86()
        .x2apic(X2ApicState::Supported)
        .build(2)?;
    let memory_layout = MemoryLayout::new(4096, &[], &[], &[], None)?;
    let memory = GuestMemory::allocate(4096);
    let keeper = VmTimeKeeper::new(&driver, VmTime::from_100ns(0));
    let time_source = keeper.builder().build(&driver).await?;
    let mut proto = hv.new_partition(virt::ProtoPartitionConfig {
        processor_topology: &topology,
        hv_config: Some(virt::HvConfig {
            allow_device_assignment: false,
            vtl2: None,
        }),
        vmtime: &time_source,
        isolation: virt::ProtoPartitionIsolation::None,
        nested_virt: false,
    })?;
    anyhow::ensure!(proto.enable_cpu_hotplug(), "CPU hotplug unavailable");
    let (partition, binders) = proto.build(virt::PartitionConfig {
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
    let bsp_info = topology.vp_arch(VpIndex::BSP);
    let ap_info = topology.vp_arch(VpIndex::new(1));
    let caps = partition.caps();

    for reset_partition in [true, false] {
        {
            let mut ap = ap_binder.bind()?;
            let mut state = ap.access_state(Vtl::Vtl0);
            state.set_xcr(&vp::Xcr0 {
                value: XFEATURE_X87 | XFEATURE_SSE,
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
            header.xstate_bv = XFEATURE_X87 | XFEATURE_SSE;
            image[XSAVE_LEGACY_LEN..XSAVE_VARIABLE_OFFSET].copy_from_slice(header.as_bytes());
            let xsave = vp::Xsave::from_compact(&image, caps);
            state.set_xsave(&xsave)?;
            let mut synic = vp::SyntheticMsrs::at_reset(caps, &ap_info);
            synic.scontrol = 0;
            synic.sint[0] |= 0x40;
            state.set_synic_msrs(&synic)?;
            state.commit()?;
            anyhow::ensure!(state.xcr()?.value == 3, "XCR0 seed was not applied");
            anyhow::ensure!(state.xsave()? == xsave, "XSAVE seed was not applied");
            anyhow::ensure!(state.synic_msrs()? == synic, "SynIC seed was not applied");
        }

        if reset_partition {
            // Exercise the per-register fallback even on hosts that support
            // partition scrub. The ejected AP deliberately has no bound
            // processor to receive the normal per-VP reset.
            partition.access_state(Vtl::Vtl0).reset_all(&bsp_info)?;
            bsp.reset()?;
        }
        let tsc = vp::Tsc { value: 123_456_789 };
        bsp.access_state(Vtl::Vtl0).set_tsc(&tsc)?;
        let mut ap = ap_binder.bind()?;
        let mut state = ap.access_state(Vtl::Vtl0);
        anyhow::ensure!(
            state.xcr()? == vp::Xcr0::at_reset(caps, &ap_info),
            "rebound AP retained XCR0 (partition_reset={reset_partition})"
        );
        anyhow::ensure!(
            state.xsave()? == vp::Xsave::at_reset(caps, &ap_info),
            "rebound AP retained XSAVE (partition_reset={reset_partition})"
        );
        anyhow::ensure!(
            state.synic_msrs()? == vp::SyntheticMsrs::at_reset(caps, &ap_info),
            "rebound AP retained SynIC state (partition_reset={reset_partition})"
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
    Ok(())
}
