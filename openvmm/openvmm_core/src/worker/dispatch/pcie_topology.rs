// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! PCIe topology construction and validation helpers.
//!
//! These turn the manifest's [`PcieRootComplexConfig`]/[`PciePortConfig`]
//! entries into runtime root-port definitions and validate that the configured
//! root complexes form a consistent bus-number topology before the VM is built.

use cxl_spec::pci_registers::flex_bus_port_dvsec::CxlFlexBusPortDvsecCapability;
use openvmm_defs::config::PcieHotplugMode;
use openvmm_defs::config::PciePortConfig;
use openvmm_defs::config::PcieRootComplexConfig;
use openvmm_defs::config::PcieSwitchConfig;
use pci_core::spec::caps::acs::DEFAULT_ACS_CAP_MASK;
use pci_core::spec::caps::pci_express::MaxEndEndTlpPrefixes;
use pcie::GenericPciePortDefinition;
use pcie::PciePortSettings;

/// Builds port PCIe settings from manifest flags.
///
/// When CXL is enabled, emit a default Flex Bus capability advertising both
/// cache and memory support.
///
/// When PASID is enabled, advertise support for up to four TLP prefixes to
/// work for both switch and root ports.
fn build_port_settings(port_cfg: &PciePortConfig) -> PciePortSettings {
    PciePortSettings {
        acs_capabilities_supported: port_cfg
            .acs_capabilities_supported
            .unwrap_or(DEFAULT_ACS_CAP_MASK),
        cxl_flex_bus_port_capability: port_cfg.cxl.then_some(
            CxlFlexBusPortDvsecCapability::new()
                .with_cache_capable(true)
                .with_mem_capable(true),
        ),
        tlp_prefixing_supported: port_cfg.pasid.then_some(MaxEndEndTlpPrefixes::Four),
        attention_button: port_cfg.hotplug == Some(PcieHotplugMode::NativeAttentionButton),
    }
}

/// Converts a manifest port entry into the runtime port definition.
pub(super) fn build_port_definition(port_cfg: &PciePortConfig) -> GenericPciePortDefinition {
    let settings = build_port_settings(port_cfg);

    GenericPciePortDefinition {
        name: port_cfg.name.as_str().into(),
        devfn: port_cfg.devfn,
        // Linux uses the slot capability to reserve bridge windows even when
        // ACPI retains ownership of hotplug via _OSC.
        hotplug: port_cfg.hotplug.is_some(),
        settings,
    }
}

pub(super) fn acpi_hotplug_port_count(
    root_complexes: &[PcieRootComplexConfig],
    switches: &[PcieSwitchConfig],
) -> anyhow::Result<u32> {
    anyhow::ensure!(
        !switches.iter().flat_map(|s| &s.ports).any(|p| p
            .hotplug
            .is_some_and(|h| matches!(h, PcieHotplugMode::Acpi))),
        "ACPI PCIe hotplug is only supported on root ports"
    );
    Ok(root_complexes
        .iter()
        .flat_map(|rc| &rc.ports)
        .filter(|port| {
            port.hotplug
                .is_some_and(|h| matches!(h, PcieHotplugMode::Acpi))
        })
        .count()
        .try_into()?)
}

/// Refuses an attention button on a switch downstream port.
///
/// Runtime hot-add and hot-remove reach root ports only, so nothing could press it. The
/// command line and ttrpc parsers refuse it too; this covers a caller that builds the
/// config directly.
pub(super) fn validate_switch_attention_buttons(
    switches: &[PcieSwitchConfig],
) -> anyhow::Result<()> {
    anyhow::ensure!(
        !switches
            .iter()
            .flat_map(|s| &s.ports)
            .any(|p| p.hotplug == Some(PcieHotplugMode::NativeAttentionButton)),
        "the PCIe attention button is only supported on root ports"
    );
    Ok(())
}

/// Validates that the configured PCIe root complexes form a consistent
/// topology: each bus range is well-formed (`start_bus <= end_bus`) and no two
/// root complexes on the same PCI segment have overlapping bus ranges.
pub(super) fn validate_pcie_root_complexes(
    root_complexes: &[PcieRootComplexConfig],
) -> anyhow::Result<()> {
    for (index, root_complex) in root_complexes.iter().enumerate() {
        if root_complex.start_bus > root_complex.end_bus {
            anyhow::bail!(
                "invalid PCIe root complex '{}': start_bus ({}) must be less than or equal to end_bus ({})",
                root_complex.name,
                root_complex.start_bus,
                root_complex.end_bus,
            );
        }

        for previous in &root_complexes[..index] {
            if root_complex.segment == previous.segment
                && root_complex.start_bus <= previous.end_bus
                && previous.start_bus <= root_complex.end_bus
            {
                anyhow::bail!(
                    "invalid PCIe root complex '{}': bus range {}..={} overlaps with '{}' bus range {}..={} on PCI segment {}",
                    root_complex.name,
                    root_complex.start_bus,
                    root_complex.end_bus,
                    previous.name,
                    previous.start_bus,
                    previous.end_bus,
                    root_complex.segment,
                );
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use openvmm_defs::config::PcieMmioRangeConfig;
    use test_with_tracing::test;

    fn rc(name: &str, segment: u16, start_bus: u8, end_bus: u8) -> PcieRootComplexConfig {
        PcieRootComplexConfig {
            index: 0,
            name: name.to_string(),
            segment,
            start_bus,
            end_bus,
            legacy_pci_config_io: false,
            low_mmio: PcieMmioRangeConfig::Dynamic { size: 0 },
            high_mmio: PcieMmioRangeConfig::Dynamic { size: 0 },
            ports: Vec::new(),
            cxl: None,
            iommu: None,
            vnode: None,
            preserve_bars: false,
        }
    }

    #[test]
    fn accepts_disjoint_ranges() {
        let rcs = [
            rc("rc0", 0, 0, 4),
            rc("rc1", 0, 5, 9),
            // Same bus range but a different segment is fine.
            rc("rc2", 1, 0, 4),
        ];
        validate_pcie_root_complexes(&rcs).unwrap();
    }

    #[test]
    fn rejects_inverted_bus_range() {
        let rcs = [rc("rc0", 0, 4, 0)];
        assert!(validate_pcie_root_complexes(&rcs).is_err());
    }

    #[test]
    fn rejects_overlapping_ranges_on_same_segment() {
        let rcs = [rc("rc0", 0, 0, 4), rc("rc1", 0, 4, 8)];
        assert!(validate_pcie_root_complexes(&rcs).is_err());
    }

    fn acpi_port(name: &str) -> PciePortConfig {
        PciePortConfig {
            name: name.into(),
            devfn: None,
            hotplug: Some(PcieHotplugMode::Acpi),
            acs_capabilities_supported: None,
            cxl: false,
            pasid: false,
        }
    }

    #[test]
    fn selects_only_the_acpi_root_port() {
        let mut rcs = [rc("rc0", 0, 0, 4), rc("rc1", 0, 5, 9)];
        rcs[0].ports.push(PciePortConfig {
            hotplug: Some(PcieHotplugMode::Native),
            ..acpi_port("rp0")
        });
        assert_eq!(acpi_hotplug_port_count(&rcs, &[]).unwrap(), 0);

        rcs[1].ports.push(acpi_port("rp1"));
        assert_eq!(acpi_hotplug_port_count(&rcs, &[]).unwrap(), 1);
    }

    #[test]
    fn counts_acpi_root_ports_across_bridges() {
        let mut rcs = [rc("rc0", 0, 0, 4), rc("rc1", 0, 5, 9)];
        rcs[0].ports.push(acpi_port("rp0"));
        rcs[1].ports.push(acpi_port("rp1"));
        rcs[1].ports.push(acpi_port("rp2"));
        assert_eq!(acpi_hotplug_port_count(&rcs, &[]).unwrap(), 3);
    }

    #[test]
    fn rejects_acpi_switch_ports() {
        let switches = [PcieSwitchConfig {
            name: "switch0".into(),
            parent_port: "rp0".into(),
            ports: vec![acpi_port("downstream0")],
        }];
        assert!(acpi_hotplug_port_count(&[rc("rc0", 0, 0, 4)], &switches).is_err());
    }

    #[test]
    fn rejects_attention_button_switch_ports() {
        let switches = [PcieSwitchConfig {
            name: "switch0".into(),
            parent_port: "rp0".into(),
            ports: vec![PciePortConfig {
                hotplug: Some(PcieHotplugMode::NativeAttentionButton),
                ..acpi_port("downstream0")
            }],
        }];
        assert!(validate_switch_attention_buttons(&switches).is_err());
        let mut native = switches;
        native[0].ports[0].hotplug = Some(PcieHotplugMode::Native);
        validate_switch_attention_buttons(&native).unwrap();
    }

    #[test]
    fn only_the_attention_button_mode_adds_the_button() {
        for (hotplug, button) in [
            (None, false),
            (Some(PcieHotplugMode::Native), false),
            (Some(PcieHotplugMode::Acpi), false),
            (Some(PcieHotplugMode::NativeAttentionButton), true),
        ] {
            let definition = build_port_definition(&PciePortConfig {
                hotplug,
                ..acpi_port("rp0")
            });
            assert_eq!(definition.hotplug, hotplug.is_some());
            assert_eq!(definition.settings.attention_button, button);
        }
    }
}
