// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use hvdef::HvRegisterVsmPartitionConfig;
use hvdef::HvRegisterVsmVpSecureVtlConfig;
use hvdef::HvX64RegisterName;
use hvdef::Vtl;

use crate::tmk_assert;
use hvdef::hypercall::EnablePartitionVtlFlags;
use opentmk_core::context::StartVpFlags;
use opentmk_core::context::VirtualProcessorPlatformTrait;
use opentmk_core::context::VpExecToken;
use opentmk_core::context::VtlPlatformTrait;

/// Validates VSM config updates from VTL1, including MBEC activation for VTL0.
pub fn exec<T>(ctx: &mut T)
where
    T: VtlPlatformTrait + VirtualProcessorPlatformTrait<T>,
{
    let r = ctx.setup_partition_vtl(
        Vtl::Vtl1,
        Some(EnablePartitionVtlFlags::new().with_enable_mbec(true)),
    );
    tmk_assert!(r.is_ok(), "setup_partition_vtl should succeed");

    let r = ctx.start_on_vp(StartVpFlags::new(), VpExecToken::new(0, Vtl::Vtl1).command(move |ctx: &mut T| {
        let vsm_partition_config = ctx.get_register(HvX64RegisterName::VsmPartitionConfig.0);
        tmk_assert!(
            vsm_partition_config.is_ok(),
            "VsmPartitionConfig should be readable from VTL1 before setup"
        );

        let vsm_partition_config =
            HvRegisterVsmPartitionConfig::from(vsm_partition_config.unwrap() as u64);
        tmk_assert!(
            vsm_partition_config.default_vtl_protection_mask() == 0xF,
            format!(
                "DefaultVtlProtectionMask should be 0xF before setup, got {:#x}",
                vsm_partition_config.default_vtl_protection_mask()
            )
        );
        tmk_assert!(
            !vsm_partition_config.enable_vtl_protection(),
            "EnableVtlProtection should be false before setup"
        );

        let configured_partition_config = HvRegisterVsmPartitionConfig::new()
            .with_enable_vtl_protection(true)
            .with_default_vtl_protection_mask(0xF);
        let r = ctx.set_register(
            HvX64RegisterName::VsmPartitionConfig.0,
            configured_partition_config.into_bits() as u128,
        );
        tmk_assert!(
            r.is_ok(),
            "set_register(VsmPartitionConfig) should succeed from VTL1"
        );

        let vsm_partition_config = ctx.get_register(HvX64RegisterName::VsmPartitionConfig.0);
        tmk_assert!(
            vsm_partition_config.is_ok(),
            "VsmPartitionConfig should be readable from VTL1 after setup"
        );

        let vsm_partition_config =
            HvRegisterVsmPartitionConfig::from(vsm_partition_config.unwrap() as u64);
        tmk_assert!(
            vsm_partition_config.into_bits() == configured_partition_config.into_bits(),
            format!(
                "VsmPartitionConfig readback should match written value, expected {:?}, got {:?}",
                configured_partition_config, vsm_partition_config
            )
        );

        let secure_cfg = HvRegisterVsmVpSecureVtlConfig::new().with_mbec_enabled(true);
        let r = ctx.set_register(
            HvX64RegisterName::VsmVpSecureConfigVtl0.0,
            secure_cfg.into_bits() as u128,
        );
        tmk_assert!(
            r.is_ok(),
            "set_register(VsmVpSecureConfigVtl0) should succeed from VTL1"
        );

        ctx.switch_to_low_vtl();
    }));
    tmk_assert!(r.is_ok(), "start_on_vp for VSM config test should succeed");
}
