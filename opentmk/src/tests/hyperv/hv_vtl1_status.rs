// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use hvdef::HvRegisterVsmPartitionStatus;
use hvdef::HvRegisterVsmVpStatus;
use hvdef::HvX64RegisterName;
use hvdef::Vtl;

use crate::tmk_assert;
use hvdef::HV_VP_INDEX_SELF;
use hvdef::hypercall::EnablePartitionVtlFlags;
use opentmk_core::context::StartVpFlags;
use opentmk_core::context::VirtualProcessorPlatformTrait;
use opentmk_core::context::VpExecToken;
use opentmk_core::context::VtlPlatformTrait;

/// Validates partition and VP VTL status when enabling VTL1 with MBEC.
pub fn exec<T>(ctx: &mut T)
where
    T: VtlPlatformTrait + VirtualProcessorPlatformTrait<T>,
{
    let vsm_capabilities = ctx.get_register_vtl(HvX64RegisterName::VsmCapabilities.0, Vtl::Vtl0);
    tmk_assert!(
        vsm_capabilities.is_ok(),
        "VsmCapabilities should be readable"
    );
    log::info!("VsmCapabilities: {:#x}", vsm_capabilities.unwrap());

    let vsm_partition_status =
        ctx.get_register_vtl(HvX64RegisterName::VsmPartitionStatus.0, Vtl::Vtl0);
    tmk_assert!(
        vsm_partition_status.is_ok(),
        "VsmPartitionStatus should be readable before setup_partition_vtl"
    );

    let vsm_partition_status =
        HvRegisterVsmPartitionStatus::from(vsm_partition_status.unwrap() as u64);
    log::info!(
        "VsmPartitionStatus before setup_partition_vtl: {:?}",
        vsm_partition_status
    );

    tmk_assert!(
        (vsm_partition_status.enabled_vtl_set() & (1u16 << (Vtl::Vtl0 as u8))) != 0,
        format!(
            "VsmPartitionStatus should include VTL0 before setup_partition_vtl, got {:#x}",
            vsm_partition_status.enabled_vtl_set()
        )
    );

    tmk_assert!(
        (vsm_partition_status.enabled_vtl_set() & (1u16 << (Vtl::Vtl1 as u8))) == 0,
        format!(
            "VsmPartitionStatus should not include VTL1 before setup_partition_vtl, got {:#x}",
            vsm_partition_status.enabled_vtl_set()
        )
    );

    let r = ctx.setup_partition_vtl(
        Vtl::Vtl1,
        Some(EnablePartitionVtlFlags::new().with_enable_mbec(true)),
    );
    tmk_assert!(r.is_ok(), "setup_partition_vtl should succeed");

    let vsm_partition_status =
        ctx.get_register_vtl(HvX64RegisterName::VsmPartitionStatus.0, Vtl::Vtl0);
    tmk_assert!(
        vsm_partition_status.is_ok(),
        "VsmPartitionStatus should be readable after setup_partition_vtl"
    );

    let vsm_partition_status =
        HvRegisterVsmPartitionStatus::from(vsm_partition_status.unwrap() as u64);
    log::info!(
        "VsmPartitionStatus after setup_partition_vtl: {:?}",
        vsm_partition_status
    );
    tmk_assert!(
        (vsm_partition_status.enabled_vtl_set() & (1u16 << (Vtl::Vtl0 as u8))) != 0,
        format!(
            "VsmPartitionStatus should include VTL0 after setup_partition_vtl, got {:#x}",
            vsm_partition_status.enabled_vtl_set()
        )
    );
    tmk_assert!(
        (vsm_partition_status.enabled_vtl_set() & (1u16 << (Vtl::Vtl1 as u8))) != 0,
        format!(
            "VsmPartitionStatus should include VTL1 after setup_partition_vtl, got {:#x}",
            vsm_partition_status.enabled_vtl_set()
        )
    );

    let vsm_vp_status = ctx.get_register_vtl(HvX64RegisterName::VsmVpStatus.0, Vtl::Vtl0);
    tmk_assert!(
        vsm_vp_status.is_ok(),
        "VsmVpStatus should be readable before EnableVpVtl"
    );
    let vsm_vp_status = HvRegisterVsmVpStatus::from(vsm_vp_status.unwrap() as u64);
    log::info!("VsmVpStatus before EnableVpVtl(VTL1): {:?}", vsm_vp_status);
    tmk_assert!(
        vsm_vp_status.active_mbec_enabled(),
        "active_mbec_enabled is partition-wide and should be true"
    );
    tmk_assert!(
        (vsm_vp_status.enabled_vtl_set() & (1u16 << (Vtl::Vtl0 as u8))) != 0,
        format!(
            "VsmVpStatus should indicate VTL0 is enabled before EnableVpVtl, got {:#x}",
            vsm_vp_status.enabled_vtl_set()
        )
    );
    tmk_assert!(
        (vsm_vp_status.enabled_vtl_set() & (1u16 << (Vtl::Vtl1 as u8))) == 0,
        format!(
            "VsmVpStatus should not include VTL1 before EnableVpVtl, got {:#x}",
            vsm_vp_status.enabled_vtl_set()
        )
    );

    let r = ctx.enable_vp_vtl_with_default_context(HV_VP_INDEX_SELF, Vtl::Vtl1);
    tmk_assert!(
        r.is_ok(),
        "EnableVpVtl(VTL1) should succeed on vp using index self"
    );

    let vsm_vp_status = ctx.get_register_vtl(HvX64RegisterName::VsmVpStatus.0, Vtl::Vtl0);
    tmk_assert!(
        vsm_vp_status.is_ok(),
        "VsmVpStatus should be readable after EnableVpVtl"
    );
    let vp_status = HvRegisterVsmVpStatus::from(vsm_vp_status.unwrap() as u64);
    log::info!("VsmVpStatus after EnableVpVtl(VTL1): {:?}", vp_status);

    tmk_assert!(
        (vp_status.enabled_vtl_set() & (1u16 << (Vtl::Vtl1 as u8))) != 0,
        format!(
            "enabled_vtl_set should include VTL1 after EnableVpVtl, got {:#x}",
            vp_status.enabled_vtl_set()
        )
    );
    tmk_assert!(
        vp_status.active_vtl() == Vtl::Vtl0 as u8,
        format!(
            "active VTL should be VTL0 after EnableVpVtl while still executing in VTL0, got {}",
            vp_status.active_vtl()
        )
    );

    let r = ctx.start_on_vp(
        StartVpFlags::new().with_skip_enable_vp_vtl(true),
        VpExecToken::new(0, Vtl::Vtl1).command(|ctx: &mut T| {
            let current_vtl = ctx.get_current_vtl();
            tmk_assert!(current_vtl.is_ok(), "current VTL should be readable");
            tmk_assert!(
                current_vtl.unwrap() == Vtl::Vtl1,
                "VsmVpStatus should be queried while executing in VTL1"
            );

            let vsm_vp_status = ctx.get_register_vtl(HvX64RegisterName::VsmVpStatus.0, Vtl::Vtl0);
            tmk_assert!(
                vsm_vp_status.is_ok(),
                "VsmVpStatus for VTL0 should be readable from VTL1"
            );
            let vp_status = HvRegisterVsmVpStatus::from(vsm_vp_status.unwrap() as u64);
            log::info!("VsmVpStatus for VTL0 queried from VTL1: {:?}", vp_status);
            tmk_assert!(
                vp_status.active_vtl() == Vtl::Vtl0 as u8,
                format!(
                    "active VTL should be VTL0 when queried from VTL1 for VTL0, got {}",
                    vp_status.active_vtl()
                )
            );

            ctx.switch_to_low_vtl();
        }),
    );
    tmk_assert!(
        r.is_ok(),
        "VsmVpStatus query from VTL1 should complete successfully"
    );
}
