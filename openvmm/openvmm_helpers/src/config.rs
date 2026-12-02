// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Helpers for constructing VM configurations.

use openvmm_defs::config::LinuxDirectBootMode;
use openvmm_defs::config::LinuxIsolationConfig;
use openvmm_defs::config::LoadMode;

/// Whether this boot path exposes the host's ACPI power button to the guest.
///
/// IGVM images and the SNP bootshim supply their own firmware tables, and
/// device-tree-only Linux boot has no ACPI button description.
/// `None` carries no firmware information;
/// snapshot restore must reconstruct the original device configuration.
pub fn supports_acpi_power_button(load_mode: &LoadMode) -> bool {
    match load_mode {
        LoadMode::Linux {
            isolation: LinuxIsolationConfig::Snp { .. },
            ..
        } => false,
        LoadMode::Linux { boot_mode, .. } => match boot_mode {
            LinuxDirectBootMode::Acpi => true,
            LinuxDirectBootMode::DeviceTree => false,
        },
        LoadMode::Uefi { .. } | LoadMode::Pcat { .. } => true,
        LoadMode::Igvm { .. } | LoadMode::None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use test_with_tracing::test;

    #[test]
    fn snp_shim_does_not_expose_host_acpi_power_button() {
        let kernel = tempfile::tempfile().unwrap();
        let mut load_mode = LoadMode::Linux {
            kernel,
            initrd: None,
            snp_bootshim: Some(tempfile::tempfile().unwrap()),
            cmdline: String::new(),
            enable_serial: true,
            isolation: LinuxIsolationConfig::Snp {
                restricted_injection: false,
            },
            boot_mode: LinuxDirectBootMode::Acpi,
            smbios: Default::default(),
        };
        assert!(!supports_acpi_power_button(&load_mode));
        let LoadMode::Linux {
            isolation,
            snp_bootshim,
            ..
        } = &mut load_mode
        else {
            unreachable!();
        };
        *isolation = LinuxIsolationConfig::None;
        *snp_bootshim = None;
        assert!(supports_acpi_power_button(&load_mode));
    }
}
