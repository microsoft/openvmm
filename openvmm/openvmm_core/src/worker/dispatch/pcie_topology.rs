// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! PCIe topology construction and validation helpers.
//!
//! These turn the manifest's [`PcieRootComplexConfig`]/[`PciePortConfig`]
//! entries into runtime root-port definitions and validate that the configured
//! root complexes form a consistent bus-number topology before the VM is built.

use cxl_spec::pci_registers::flex_bus_port_dvsec::CxlFlexBusPortDvsecCapability;
use openvmm_defs::config::PCIE_MAX_EJECT_TIMEOUT;
use openvmm_defs::config::PciePortConfig;
use openvmm_defs::config::PcieRootComplexConfig;
use openvmm_defs::config::PcieSwitchConfig;
use pci_core::spec::caps::acs::DEFAULT_ACS_CAP_MASK;
use pci_core::spec::caps::pci_express::MaxEndEndTlpPrefixes;
use pcie::GenericPciePortDefinition;
use pcie::PciePortSettings;
use std::collections::HashMap;
use std::time::Duration;

/// Builds port PCIe settings from manifest flags.
///
/// When CXL is enabled, emit a default Flex Bus capability advertising both
/// cache and memory support.
///
/// When PASID is enabled, advertise support for up to four TLP prefixes to
/// work for both switch and root ports.
fn build_port_settings(port_cfg: &PciePortConfig) -> PciePortSettings {
    PciePortSettings {
        attention_button: port_cfg
            .hotplug
            .is_some_and(|hotplug| hotplug.attention_button.is_some()),
        acs_capabilities_supported: port_cfg
            .acs_capabilities_supported
            .unwrap_or(DEFAULT_ACS_CAP_MASK),
        cxl_flex_bus_port_capability: port_cfg.cxl.then_some(
            CxlFlexBusPortDvsecCapability::new()
                .with_cache_capable(true)
                .with_mem_capable(true),
        ),
        tlp_prefixing_supported: port_cfg.pasid.then_some(MaxEndEndTlpPrefixes::Four),
    }
}

/// Converts a manifest port entry into the runtime port definition.
pub(super) fn build_port_definition(port_cfg: &PciePortConfig) -> GenericPciePortDefinition {
    let settings = build_port_settings(port_cfg);

    GenericPciePortDefinition {
        name: port_cfg.name.as_str().into(),
        devfn: port_cfg.devfn,
        hotplug: port_cfg.hotplug.is_some(),
        settings,
    }
}

pub(super) fn acpi_hotplug_port_count(
    root_complexes: &[PcieRootComplexConfig],
    switches: &[PcieSwitchConfig],
) -> anyhow::Result<u32> {
    anyhow::ensure!(
        !switches
            .iter()
            .flat_map(|s| &s.ports)
            .any(|p| p.acpi_hotplug),
        "ACPI PCIe hotplug is only supported on root ports"
    );
    Ok(root_complexes
        .iter()
        .flat_map(|rc| &rc.ports)
        .filter(|port| port.acpi_hotplug)
        .count()
        .try_into()?)
}

/// Maps each root port configured for orderly removal to its eject timeout.
///
/// Root ports only: runtime hot-add and hot-remove reach root-complex ports, so a switch
/// downstream port with an attention button is refused, as the command line and ttrpc
/// parsers refuse it. Nothing could press that button.
///
/// A timeout above [`PCIE_MAX_EJECT_TIMEOUT`] is refused, not clamped, as the command line
/// and ttrpc parsers do: a pending removal defers stop, reset and save, so the cap must hold
/// for every caller that builds a [`PciePortConfig`], not only those going through a parser.
///
/// An attention button on the ACPI hotplug port is refused: that port is removed through
/// the ACPI eject method (`EjectPcieDevice`), not by the native hotplug driver.
pub(super) fn eject_timeouts(
    root_complexes: &[PcieRootComplexConfig],
    switches: &[PcieSwitchConfig],
) -> anyhow::Result<HashMap<String, Duration>> {
    for switch in switches {
        for port in &switch.ports {
            anyhow::ensure!(
                port.hotplug
                    .is_none_or(|hotplug| hotplug.attention_button.is_none()),
                "invalid PCIe switch downstream port '{}' on '{}': only root ports can have \
                 an attention button",
                port.name,
                switch.name,
            );
        }
    }
    let mut timeouts = HashMap::new();
    for rc in root_complexes {
        for port in &rc.ports {
            let Some(timeout) = port.hotplug.and_then(|hotplug| hotplug.attention_button) else {
                continue;
            };
            anyhow::ensure!(
                !port.acpi_hotplug,
                "invalid PCIe root port '{}' on '{}': the ACPI hotplug port cannot also have \
                 an attention button",
                port.name,
                rc.name,
            );
            anyhow::ensure!(
                timeout <= PCIE_MAX_EJECT_TIMEOUT,
                "invalid PCIe root port '{}' on '{}': eject timeout {} ms exceeds the maximum of {} ms",
                port.name,
                rc.name,
                timeout.as_millis(),
                PCIE_MAX_EJECT_TIMEOUT.as_millis(),
            );
            timeouts.insert(port.name.clone(), timeout);
        }
    }
    Ok(timeouts)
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
    use openvmm_defs::config::PcieHotplugConfig;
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

    fn port(name: &str, hotplug: Option<PcieHotplugConfig>) -> PciePortConfig {
        PciePortConfig {
            name: name.into(),
            devfn: None,
            hotplug,
            acs_capabilities_supported: None,
            cxl: false,
            pasid: false,
            acpi_hotplug: false,
        }
    }

    #[test]
    fn attention_button_follows_the_hotplug_config() {
        let button = Some(PcieHotplugConfig {
            attention_button: Some(Duration::from_secs(15)),
        });
        for hotplug in [None, Some(PcieHotplugConfig::default()), button] {
            let definition = build_port_definition(&port("rp0", hotplug));
            assert_eq!(definition.hotplug, hotplug.is_some());
            assert_eq!(
                definition.settings.attention_button,
                hotplug.is_some_and(|h| h.attention_button.is_some())
            );
        }
    }

    #[test]
    fn eject_timeouts_list_only_attention_button_ports() {
        let mut rc0 = rc("rc0", 0, 0, 4);
        rc0.ports = vec![
            port("plain", None),
            port("hotplug", Some(PcieHotplugConfig::default())),
            port(
                "button",
                Some(PcieHotplugConfig {
                    attention_button: Some(Duration::from_millis(1500)),
                }),
            ),
        ];
        let timeouts = eject_timeouts(&[rc0], &[]).unwrap();
        assert_eq!(timeouts.len(), 1);
        assert_eq!(timeouts["button"], Duration::from_millis(1500));
    }

    #[test]
    fn eject_timeouts_refuse_a_timeout_above_the_maximum() {
        let button = |timeout| {
            Some(PcieHotplugConfig {
                attention_button: Some(timeout),
            })
        };
        let mut rc0 = rc("rc0", 0, 0, 4);
        rc0.ports = vec![port("max", button(PCIE_MAX_EJECT_TIMEOUT))];
        assert_eq!(
            eject_timeouts(std::slice::from_ref(&rc0), &[]).unwrap()["max"],
            PCIE_MAX_EJECT_TIMEOUT
        );

        rc0.ports.push(port(
            "long",
            button(PCIE_MAX_EJECT_TIMEOUT + Duration::from_millis(1)),
        ));
        let err = eject_timeouts(&[rc0], &[]).unwrap_err().to_string();
        assert!(err.contains("'long'") && err.contains("exceeds"), "{err}");
    }

    #[test]
    fn eject_timeouts_refuse_a_button_on_the_acpi_hotplug_port() {
        let mut rc0 = rc("rc0", 0, 0, 4);
        rc0.ports = vec![PciePortConfig {
            hotplug: Some(PcieHotplugConfig {
                attention_button: Some(Duration::from_secs(15)),
            }),
            ..acpi_port("acpi")
        }];
        let err = eject_timeouts(std::slice::from_ref(&rc0), &[])
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("'acpi'") && err.contains("ACPI hotplug"),
            "{err}"
        );

        // The ACPI port without a button stays accepted and lists no timeout.
        rc0.ports = vec![acpi_port("acpi")];
        assert!(eject_timeouts(&[rc0], &[]).unwrap().is_empty());
    }

    #[test]
    fn eject_timeouts_refuse_a_button_on_a_switch_downstream_port() {
        let switch = |hotplug| PcieSwitchConfig {
            name: "sw0".into(),
            parent_port: "rp0".into(),
            ports: vec![port("dp0", hotplug)],
        };
        let err = eject_timeouts(
            &[],
            &[switch(Some(PcieHotplugConfig {
                attention_button: Some(Duration::from_secs(15)),
            }))],
        )
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("'dp0'") && err.contains("only root ports"),
            "{err}"
        );

        // Plain hotplug on a switch port stays accepted and lists no timeout.
        assert!(
            eject_timeouts(&[], &[switch(Some(PcieHotplugConfig::default()))])
                .unwrap()
                .is_empty()
        );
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
            hotplug: Some(PcieHotplugConfig::default()),
            acs_capabilities_supported: None,
            cxl: false,
            pasid: false,
            acpi_hotplug: true,
        }
    }

    #[test]
    fn selects_only_the_acpi_root_port() {
        let mut rcs = [rc("rc0", 0, 0, 4), rc("rc1", 0, 5, 9)];
        rcs[0].ports.push(PciePortConfig {
            acpi_hotplug: false,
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
}
