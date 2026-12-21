// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use crate::multiarch::OsFlavor;
use crate::multiarch::cmd;
use anyhow::Context;
use futures::FutureExt;
use guid::Guid;
use net_backend_resources::mac_address::MacAddress;
use pal_async::DefaultDriver;
use pal_async::timer::PolledTimer;
use petri::PetriVmBuilder;
use petri::openvmm::OpenVmmPetriBackend;
use petri_artifacts_vmm_test::artifacts::virtio_win::VIRTIO_WINDOWS_DRIVERS;
use pipette_client::PipetteClient;
use std::fmt;
use std::time::Duration;
use vm_resource::IntoResource;
use vmm_test_macros::openvmm_test;
use vmm_test_macros::vmm_test_with;

/// List of MAC addresses for tests to use.
const PCIE_NIC_MAC_ADDRESSES: [MacAddress; 2] = [
    MacAddress::new([0x00, 0x15, 0x5D, 0x12, 0x12, 0x12]),
    MacAddress::new([0x00, 0x15, 0x5D, 0x12, 0x12, 0x13]),
];

/// List of NVMe Subsystem IDs for tests to use.
const PCIE_NVME_SUBSYSTEM_IDS: [Guid; 2] = [
    guid::guid!("55bfb22d-3f6c-4d5a-8ed8-d779dbdae6b8"),
    guid::guid!("6e4fbff0-eefc-4982-9e09-faf2f185701e"),
];

struct ParsedPciDevice {
    vendor_id: u16,
    device_id: u16,
    class_code: u32,
}

impl fmt::Debug for ParsedPciDevice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ParsedPciDevice")
            .field("vendor_id", &format_args!("0x{:X}", self.vendor_id))
            .field("device_id", &format_args!("0x{:X}", self.device_id))
            .field("class_code", &format_args!("0x{:X}", self.class_code))
            .finish()
    }
}

async fn parse_guest_pci_devices(
    os_flavor: OsFlavor,
    agent: &PipetteClient,
) -> anyhow::Result<Vec<ParsedPciDevice>> {
    let mut devs = vec![];
    match os_flavor {
        OsFlavor::Linux => {
            const PCI_SYSFS_PATH: &str = "/sys/bus/pci/devices";
            let sh = agent.unix_shell();
            let ls_output = cmd!(sh, "ls {PCI_SYSFS_PATH}").read().await?;
            let ls_devices = ls_output.as_str().lines();

            for ls_device in ls_devices {
                let device_sysfs_path = format!("{PCI_SYSFS_PATH}/{ls_device}");

                // Device may disappear between ls and cat (e.g., during hotplug
                // removal), so skip devices whose sysfs files can't be read.
                let Ok(vendor_output) = cmd!(sh, "cat {device_sysfs_path}/vendor").read().await
                else {
                    continue;
                };
                let vendor_output = vendor_output.trim();
                let Ok(vendor_id) = u16::from_str_radix(
                    vendor_output.strip_prefix("0x").unwrap_or(vendor_output),
                    16,
                ) else {
                    continue;
                };

                let Ok(device_output) = cmd!(sh, "cat {device_sysfs_path}/device").read().await
                else {
                    continue;
                };
                let device_output = device_output.trim();
                let Ok(device_id) = u16::from_str_radix(
                    device_output.strip_prefix("0x").unwrap_or(device_output),
                    16,
                ) else {
                    continue;
                };

                let Ok(class_output) = cmd!(sh, "cat {device_sysfs_path}/class").read().await
                else {
                    continue;
                };
                let class_output = class_output.trim();
                let Ok(class_code) = u32::from_str_radix(
                    class_output.strip_prefix("0x").unwrap_or(class_output),
                    16,
                ) else {
                    continue;
                };

                devs.push(ParsedPciDevice {
                    vendor_id,
                    device_id,
                    class_code,
                });
            }
        }
        OsFlavor::Windows => {
            let sh = agent.windows_shell();
            let output = cmd!(
                sh,
                "pnputil.exe /enum-devices /bus PCI /connected /properties"
            )
            .read()
            .await?;

            let lines = output.as_str().lines();
            let mut parsing_hwids = false;
            for line in lines {
                // Reset state when we hit a new DEVPKEY section, even if we
                // were still looking for hardware IDs.
                if line.contains("DEVPKEY_Device_HardwareIds") {
                    parsing_hwids = true;
                    continue;
                } else if line.contains("DEVPKEY") {
                    parsing_hwids = false;
                    continue;
                }

                if parsing_hwids {
                    // Find one matching PCI\VEN_XXXX&DEV_YYYY&CC_ZZZZZZ
                    let mut toks = line.trim().split('_');
                    if let (Some(tok0), Some(tok1), Some(tok2), Some(tok3)) =
                        (toks.next(), toks.next(), toks.next(), toks.next())
                    {
                        if tok0.ends_with("VEN")
                            && tok1.ends_with("DEV")
                            && tok2.ends_with("CC")
                            && tok3.len() == 6
                        {
                            if let (Ok(vendor_id), Ok(device_id), Ok(class_code)) = (
                                u16::from_str_radix(&tok1[..4], 16),
                                u16::from_str_radix(&tok2[..4], 16),
                                u32::from_str_radix(&tok3[..6], 16),
                            ) {
                                devs.push(ParsedPciDevice {
                                    vendor_id,
                                    device_id,
                                    class_code,
                                });
                            }
                            parsing_hwids = false;
                        }
                    }
                }
            }
        }
        _ => unreachable!(),
    }

    Ok(devs)
}

/// Test PCIe root complex discovery and root port enumeration by
/// guest software in a single segment topology.
#[openvmm_test(
    linux_direct_x64,
    uefi_x64(vhd(windows_datacenter_core_2022_x64)),
    uefi_x64(vhd(ubuntu_2404_server_x64)),
    uefi_aarch64(vhd(windows_11_enterprise_aarch64)),
    uefi_aarch64(vhd(ubuntu_2404_server_aarch64))
)]
async fn pcie_root_emulation_single_segment(
    config: PetriVmBuilder<OpenVmmPetriBackend>,
) -> anyhow::Result<()> {
    let os_flavor = config.os_flavor();
    let (vm, agent) = config
        .modify_backend(|b| b.with_pcie_root_topology(1, 4, 4))
        .run()
        .await?;

    let guest_devices = parse_guest_pci_devices(os_flavor, &agent).await?;
    tracing::info!(?guest_devices, "guest devices");

    let root_port_count = guest_devices
        .iter()
        .filter(|d| d.vendor_id == 0x1414 && d.device_id == 0xc030 && d.class_code == 0x060400)
        .count();

    assert_eq!(root_port_count, 16);

    agent.power_off().await?;
    vm.wait_for_clean_teardown().await?;
    Ok(())
}

/// Test PCIe root complex discovery and root port enumeration by
/// guest software in a topology with multiple segments. Uses 10
/// ports per root complex to exercise multi-function packing across
/// multiple PCI device slots.
#[openvmm_test(
    linux_direct_x64,
    uefi_x64(vhd(windows_datacenter_core_2022_x64)),
    uefi_x64(vhd(ubuntu_2404_server_x64)),
    uefi_aarch64(vhd(windows_11_enterprise_aarch64)),
    uefi_aarch64(vhd(ubuntu_2404_server_aarch64))
)]
async fn pcie_root_emulation_multi_segment(
    config: PetriVmBuilder<OpenVmmPetriBackend>,
) -> anyhow::Result<()> {
    let os_flavor = config.os_flavor();
    let (vm, agent) = config
        .modify_backend(|b| b.with_pcie_root_topology(4, 1, 10))
        .run()
        .await?;

    let guest_devices = parse_guest_pci_devices(os_flavor, &agent).await?;
    tracing::info!(?guest_devices, "guest devices");

    let root_port_count = guest_devices
        .iter()
        .filter(|d| d.vendor_id == 0x1414 && d.device_id == 0xc030 && d.class_code == 0x060400)
        .count();

    assert_eq!(root_port_count, 40);

    agent.power_off().await?;
    vm.wait_for_clean_teardown().await?;
    Ok(())
}

/// Test PCIe switch enumeration when attached to both root
/// ports and the downstream switch ports of other switches.
#[openvmm_test(
    linux_direct_x64,
    uefi_x64(vhd(windows_datacenter_core_2022_x64)),
    uefi_x64(vhd(ubuntu_2404_server_x64)),
    uefi_aarch64(vhd(windows_11_enterprise_aarch64)),
    uefi_aarch64(vhd(ubuntu_2404_server_aarch64))
)]
async fn pcie_switches(config: PetriVmBuilder<OpenVmmPetriBackend>) -> anyhow::Result<()> {
    let os_flavor = config.os_flavor();
    let (vm, agent) = config
        .modify_backend(|b| {
            b.with_pcie_root_topology(1, 1, 4)
                .with_pcie_switch("s0rc0rp0", "sw0", 2, false)
                .with_pcie_switch("s0rc0rp1", "sw1", 2, false)
                .with_pcie_switch("sw1-downstream-1", "sw2", 2, false)
        })
        .run()
        .await?;

    let guest_devices = parse_guest_pci_devices(os_flavor, &agent).await?;
    tracing::info!(?guest_devices, "guest devices");

    let upstream_switch_port_count = guest_devices
        .iter()
        .filter(|d| d.vendor_id == 0x1414 && d.device_id == 0xc031 && d.class_code == 0x060400)
        .count();
    assert_eq!(upstream_switch_port_count, 3);

    let downstream_switch_port_count = guest_devices
        .iter()
        .filter(|d| d.vendor_id == 0x1414 && d.device_id == 0xc032 && d.class_code == 0x060400)
        .count();
    assert_eq!(downstream_switch_port_count, 6);

    agent.power_off().await?;
    vm.wait_for_clean_teardown().await?;
    Ok(())
}

/// Test PCIe device enumeration using a selection of device
/// emulators, when attached to both root ports and downstream
/// switch ports.
///
/// NOTE: This test relies on device specific software (drivers,
/// tooling) within the guest OS to perform the validation.
#[openvmm_test(linux_direct_x64)]
async fn pcie_devices(config: PetriVmBuilder<OpenVmmPetriBackend>) -> anyhow::Result<()> {
    let os_flavor = config.os_flavor();
    let (vm, agent) = config
        .modify_backend(|b| {
            b.with_pcie_root_topology(1, 1, 8)
                .with_pcie_nvme("s0rc0rp0", PCIE_NVME_SUBSYSTEM_IDS[0])
                .with_pcie_nic("s0rc0rp1", PCIE_NIC_MAC_ADDRESSES[0])
                .with_pcie_switch("s0rc0rp3", "sw0", 2, false)
                .with_pcie_nvme("sw0-downstream-0", PCIE_NVME_SUBSYSTEM_IDS[1])
                .with_pcie_nic("sw0-downstream-1", PCIE_NIC_MAC_ADDRESSES[1])
        })
        .run()
        .await?;

    let guest_devices = parse_guest_pci_devices(os_flavor, &agent).await?;
    tracing::info!(?guest_devices, "guest devices");

    // Confirm the NVMe controllers enumerate at the PCI level
    let nvme_count = guest_devices
        .iter()
        .filter(|d| d.class_code == 0x010802)
        .count();
    assert_eq!(nvme_count, 2);

    // Confirm the MANA device enumerates at the PCI level
    let nic_count = guest_devices
        .iter()
        .filter(|d| d.class_code == 0x020000)
        .count();
    assert_eq!(nic_count, 2);

    let sh = agent.unix_shell();

    // Confirm the NVMe controllers show up as block devices
    let nsid_output = cmd!(sh, "cat /sys/block/nvme0n1/nsid").read().await?;
    assert_eq!(nsid_output, "1");
    let nsid_output = cmd!(sh, "cat /sys/block/nvme1n1/nsid").read().await?;
    assert_eq!(nsid_output, "1");

    // Confirm the MANA devices show up as ethernet adapters with
    // the right MAC addresses
    let mut mac_output: [String; 2] = [
        cmd!(sh, "cat /sys/class/net/eth0/address").read().await?,
        cmd!(sh, "cat /sys/class/net/eth1/address").read().await?,
    ];
    mac_output.sort();
    assert_eq!(mac_output[0], "00:15:5d:12:12:12");
    assert_eq!(mac_output[1], "00:15:5d:12:12:13");

    agent.power_off().await?;
    vm.wait_for_clean_teardown().await?;
    Ok(())
}

/// Test PCIe hotplug: hot-add a device to a hotplug-capable port, verify the
/// guest sees it across a reboot, then hot-remove it and verify it's gone.
#[vmm_test_with(openvmm, configs(linux_direct_x64))]
#[vmm_test_with(
    openvmm,
    requires(windows_partition_reset),
    configs(uefi_x64(vhd(windows_datacenter_core_2022_x64)))
)]
async fn pcie_hotplug(
    config: PetriVmBuilder<OpenVmmPetriBackend>,
    _: (),
    driver: DefaultDriver,
) -> anyhow::Result<()> {
    let os_flavor = config.os_flavor();
    let (mut vm, agent) = config
        .modify_backend(|b| b.with_pcie_root_topology(1, 1, 2))
        .run()
        .await?;

    // Verify initial state: only root ports, no endpoints
    let initial_devices = parse_guest_pci_devices(os_flavor, &agent).await?;
    let initial_endpoints = initial_devices
        .iter()
        .filter(|d| d.class_code != 0x060400) // filter out PCI-to-PCI bridges (root ports)
        .count();
    tracing::info!(?initial_devices, "initial PCI devices");
    assert_eq!(initial_endpoints, 0, "expected no endpoints initially");

    // Hot-add an NVMe controller (no namespaces) to the first root port
    let nvme_resource = vm_resource::Resource::new(nvme_resources::NvmeControllerHandle {
        subsystem_id: PCIE_NVME_SUBSYSTEM_IDS[0],
        msix_count: 2,
        max_io_queues: 1,
        namespaces: vec![],
        requests: None,
    });
    vm.add_pcie_device("s0rc0rp0".into(), nvme_resource).await?;

    // Wait for the guest to enumerate the device (poll with retries)
    let mut timer = PolledTimer::new(&driver);
    let mut found = false;
    for attempt in 0..30 {
        let devices = parse_guest_pci_devices(os_flavor, &agent).await?;
        let endpoints = devices.iter().filter(|d| d.class_code != 0x060400).count();
        if endpoints >= 1 {
            tracing::info!(?devices, attempt, "device appeared after hotplug");
            found = true;
            break;
        }
        timer.sleep(Duration::from_millis(500)).await;
    }
    assert!(found, "expected NVMe endpoint to appear after hot-add");

    agent.reboot().await?;
    let agent = vm.wait_for_reset().await?;

    let devices = parse_guest_pci_devices(os_flavor, &agent).await?;
    let endpoints = devices.iter().filter(|d| d.class_code != 0x060400).count();
    tracing::info!(?devices, "PCI devices after reboot");
    assert_eq!(endpoints, 1, "expected hot-added endpoint after reboot");

    // Wait for the guest to fully process the add event before removing.
    timer.sleep(Duration::from_secs(5)).await;

    // Hot-remove the device
    vm.remove_pcie_device("s0rc0rp0".into()).await?;

    // Verify the device is gone. Both Linux (pciehp) and Windows (pci.sys)
    // process native PCIe hotplug surprise-removal through their respective
    // hotplug state machines within a few seconds.
    let mut removed = false;
    for attempt in 0..30 {
        let devices = parse_guest_pci_devices(os_flavor, &agent).await?;
        let endpoints = devices.iter().filter(|d| d.class_code != 0x060400).count();
        if endpoints == 0 {
            tracing::info!(attempt, "device removed after hot-remove");
            removed = true;
            break;
        }
        timer.sleep(Duration::from_millis(500)).await;
    }
    assert!(removed, "expected endpoint to disappear after hot-remove");

    agent.power_off().await?;
    vm.wait_for_clean_teardown().await?;
    Ok(())
}

#[vmm_test_with(
    openvmm,
    configs(
        linux_direct_x64,
        linux_direct_aarch64,
        uefi_x64(vhd(ubuntu_2404_server_x64)),
        uefi_aarch64(vhd(ubuntu_2404_server_aarch64)),
    )
)]
async fn pcie_acpi_eject(
    config: PetriVmBuilder<OpenVmmPetriBackend>,
    _: (),
    driver: DefaultDriver,
) -> anyhow::Result<()> {
    pcie_acpi_removal(config, driver, AcpiRemoval::Orderly, AcpiDisk::Virtio).await
}

#[vmm_test_with(
    openvmm,
    configs(linux_direct_x64, uefi_x64(vhd(ubuntu_2404_server_x64)))
)]
async fn pcie_acpi_force_remove(
    config: PetriVmBuilder<OpenVmmPetriBackend>,
    _: (),
    driver: DefaultDriver,
) -> anyhow::Result<()> {
    pcie_acpi_removal(config, driver, AcpiRemoval::Forced, AcpiDisk::Virtio).await
}

#[vmm_test_with(openvmm, configs(linux_direct_x64))]
async fn pcie_acpi_force_remove_with_pending_write(
    config: PetriVmBuilder<OpenVmmPetriBackend>,
    _: (),
    driver: DefaultDriver,
) -> anyhow::Result<()> {
    pcie_acpi_removal(config, driver, AcpiRemoval::PendingWrite, AcpiDisk::Virtio).await
}

#[vmm_test_with(openvmm, configs(linux_direct_x64))]
async fn pcie_acpi_nvme_eject(
    config: PetriVmBuilder<OpenVmmPetriBackend>,
    _: (),
    driver: DefaultDriver,
) -> anyhow::Result<()> {
    pcie_acpi_removal(config, driver, AcpiRemoval::Orderly, AcpiDisk::Nvme).await
}

#[vmm_test_with(openvmm, configs(linux_direct_x64))]
async fn pcie_acpi_nvme_force_remove_with_pending_write(
    config: PetriVmBuilder<OpenVmmPetriBackend>,
    _: (),
    driver: DefaultDriver,
) -> anyhow::Result<()> {
    pcie_acpi_removal(config, driver, AcpiRemoval::PendingWrite, AcpiDisk::Nvme).await
}

#[vmm_test_with(openvmm, configs(linux_direct_x64))]
async fn pcie_acpi_gdma_removal(
    config: PetriVmBuilder<OpenVmmPetriBackend>,
    _: (),
    driver: DefaultDriver,
) -> anyhow::Result<()> {
    const PORT: &str = "s0rc0rp0";
    let (mut vm, agent) = config
        .modify_backend(|b| {
            b.with_pcie_root_topology(1, 1, 1)
                .with_pcie_acpi_hotplug_port(PORT)
        })
        .run()
        .await?;
    let sh = agent.unix_shell();
    let mac = PCIE_NIC_MAC_ADDRESSES[0];
    let address = mac.to_string().replace('-', ":");
    let find_interface = r#"
for attempt in $(seq 60); do
    if path=$(grep -lFx "$1" /sys/class/net/*/address); then
        path=${path%/address}
        printf '%s\n' "${path##*/}"
        exit 0
    fi
    sleep 0.25
done
echo "GDMA interface with MAC $1 did not appear" >&2
exit 1
"#;
    for removal in [AcpiRemoval::Orderly, AcpiRemoval::Forced] {
        let endpoint = net_backend_resources::consomme::ConsommeHandle {
            cidr: None,
            params: Default::default(),
            ports: Vec::new(),
            internal_dns: true,
            recv: None,
        };
        vm.add_pcie_device(
            PORT.into(),
            gdma_resources::GdmaDeviceHandle {
                vports: vec![gdma_resources::VportDefinition {
                    mac_address: mac,
                    endpoint: endpoint.into_resource(),
                }],
            }
            .into_resource(),
        )
        .await?;

        let interface = cmd!(sh, "sh -c {find_interface} sh {address}")
            .read()
            .await?;
        cmd!(sh, "ip addr replace 10.0.0.2/24 dev {interface}")
            .run()
            .await?;
        cmd!(sh, "ip link set {interface} up").run().await?;
        cmd!(sh, "ping -I {interface} -c 3 -W 5 10.0.0.1")
            .run()
            .await?;
        let path = format!("/sys/class/net/{interface}");
        if matches!(removal, AcpiRemoval::Orderly) {
            vm.backend()
                .eject_pcie_device(PORT.into(), Duration::from_secs(15))
                .await?;
            cmd!(sh, "test ! -e {path}").run().await?;
        } else {
            let config = cmd!(sh, "readlink -f {path}/device/config").read().await?;
            let read_id = async || cmd!(sh, "od -An -tx1 -N4 {config}").read().await;
            assert!(
                read_id()
                    .await?
                    .split_whitespace()
                    .eq(["14", "14", "ba", "00"])
            );
            disable_target_acpi_hotplug_notifications(&sh).await?;
            let backend = vm.backend();
            let mut timer = PolledTimer::new(&driver);
            futures::select! {
                result = backend.force_remove_pcie_device(PORT.into()).fuse() => result?,
                _ = timer.sleep(Duration::from_secs(15)).fuse() => {
                    anyhow::bail!("GDMA host cleanup did not finish");
                }
            }
            assert!(read_id().await?.split_whitespace().eq(["ff"; 4]));
        }
    }

    vm.teardown().await
}

enum AcpiRemoval {
    Orderly,
    Forced,
    PendingWrite,
}

#[derive(Clone, Copy)]
enum AcpiDisk {
    Virtio,
    Nvme,
}

async fn pcie_acpi_removal(
    config: PetriVmBuilder<OpenVmmPetriBackend>,
    driver: DefaultDriver,
    removal: AcpiRemoval,
    target: AcpiDisk,
) -> anyhow::Result<()> {
    use disk_backend_resources::LayeredDiskHandle;
    use disk_backend_resources::layer::RamDiskLayerHandle;
    use virtio_resources::VirtioPciDeviceHandle;
    use virtio_resources::blk::VirtioBlkHandle;

    const PORT: &str = "s0rc0rp0";
    const PEER_PORT: &str = "s0rc0rp1";
    const PEER_SERIAL: &str = "acpi_eject_peer";
    let os_flavor = config.os_flavor();
    let (mut vm, agent) = config
        .modify_backend(|b| {
            b.with_pcie_root_topology(1, 1, 2)
                .with_pcie_acpi_hotplug_port(PORT)
                .with_pcie_acpi_hotplug_port(PEER_PORT)
        })
        .run()
        .await?;
    let sh = agent.unix_shell();
    let kernel_config = cmd!(
        sh,
        "sh -c 'if test -r /proc/config.gz; then zcat /proc/config.gz; else cat /boot/config-$(uname -r); fi'"
    )
    .read()
    .await
    .context("reading guest kernel config")?;
    if !kernel_config
        .lines()
        .any(|line| line == "CONFIG_HOTPLUG_PCI_ACPI=y")
    {
        anyhow::ensure!(
            !matches!(removal, AcpiRemoval::PendingWrite) && !matches!(target, AcpiDisk::Nvme),
            "this test requires CONFIG_HOTPLUG_PCI_ACPI=y"
        );
        tracing::warn!("skipping ACPI PCI eject: guest kernel lacks CONFIG_HOTPLUG_PCI_ACPI=y");
        agent.power_off().await?;
        vm.wait_for_clean_teardown().await?;
        return Ok(());
    }

    let root_port_count = |devices: &[ParsedPciDevice]| {
        devices
            .iter()
            .filter(|d| d.vendor_id == 0x1414 && d.device_id == 0xc030 && d.class_code == 0x060400)
            .count()
    };
    let initial = parse_guest_pci_devices(os_flavor, &agent).await?;
    assert_eq!(root_port_count(&initial), 2);

    let virtio_disk = |serial: &str, disk| {
        VirtioPciDeviceHandle(
            VirtioBlkHandle {
                disk,
                read_only: false,
                serial: Some(serial.into()),
                options: Default::default(),
            }
            .into_resource(),
        )
        .into_resource()
    };
    let nvme_id = PCIE_NVME_SUBSYSTEM_IDS[0];
    let make_disk = |kind, serial: &str, disk| match kind {
        AcpiDisk::Virtio => virtio_disk(serial, disk),
        AcpiDisk::Nvme => nvme_resources::NvmeControllerHandle {
            subsystem_id: nvme_id,
            msix_count: 2,
            max_io_queues: 1,
            namespaces: vec![nvme_resources::NamespaceDefinition {
                nsid: 1,
                read_only: false,
                disk,
            }],
            requests: None,
        }
        .into_resource(),
    };
    let ram_disk = || {
        LayeredDiskHandle::single_layer(RamDiskLayerHandle {
            len: Some(8 * 1024 * 1024),
            sector_size: None,
        })
        .into_resource()
    };

    let wait_for_disk = async |kind, serial: &str| {
        let nqn = format!("nqn.2014-08.org.nvmexpress:uuid:{nvme_id}");
        let (script, id) = match kind {
            AcpiDisk::Virtio => (
                r#"
for path in /sys/block/vd*/serial; do
    [ -r "$path" ] || continue
    [ "$(cat "$path")" = "$1" ] || continue
    disk=${path%/serial}
    disk=/dev/${disk##*/}
    if [ -b "$disk" ]; then
        printf '%s\n' "$disk"
        break
    fi
done
"#,
                serial,
            ),
            AcpiDisk::Nvme => (
                r#"
for path in /sys/class/nvme/nvme*/subsysnqn; do
    [ -r "$path" ] || continue
    [ "$(cat "$path")" = "$1" ] || continue
    ctrl=${path%/subsysnqn}
    disk=/dev/${ctrl##*/}n1
    if [ -b "$disk" ]; then
        printf '%s\n' "$disk"
        break
    fi
done
"#,
                nqn.as_str(),
            ),
        };
        let mut timer = PolledTimer::new(&driver);
        for _ in 0..60 {
            let disk = cmd!(sh, "sh -c {script} sh {id}").read().await?;
            // The block device node can appear before the disk accepts I/O.
            if !disk.is_empty()
                && cmd!(sh, "dd if={disk} of=/dev/null bs=512 count=1 iflag=direct")
                    .run()
                    .await
                    .is_ok()
            {
                return Ok(disk);
            }
            timer.sleep(Duration::from_millis(250)).await;
        }
        anyhow::bail!("disk '{id}' did not become ready after ACPI Bus Check")
    };
    let write_marker = async |disk: &str, marker: &str| {
        cmd!(
            sh,
            "sh -c 'printf \"%s\" \"$1\" | dd of=\"$2\" bs=512 count=1 oflag=direct conv=sync,fsync' sh {marker} {disk}"
        )
        .run()
        .await
    };
    let read_marker = async |disk: &str, marker: &str| -> anyhow::Result<()> {
        let len = marker.len().to_string();
        let read = cmd!(
            sh,
            "sh -c 'dd if=\"$2\" bs=512 count=1 iflag=direct | head -c \"$1\"' sh {len} {disk}"
        )
        .read()
        .await?;
        assert_eq!(read, marker);
        Ok(())
    };

    vm.add_pcie_device(PEER_PORT.into(), virtio_disk(PEER_SERIAL, ram_disk()))
        .await?;
    let peer = wait_for_disk(AcpiDisk::Virtio, PEER_SERIAL).await?;
    write_marker(&peer, PEER_SERIAL).await?;
    if !matches!(removal, AcpiRemoval::Orderly) {
        let serial = "acpi_force_remove";
        let backing = if matches!(removal, AcpiRemoval::PendingWrite) {
            let file = tempfile::tempfile()?;
            file.set_len(8 * 1024 * 1024)?;
            let (delay, delay_cell) = mesh::cell(Duration::ZERO);
            let disk = disk_backend_resources::DelayDiskHandle {
                disk: disk_backend_resources::FileDiskHandle(file.try_clone()?).into_resource(),
                delay: delay_cell,
            };
            vm.add_pcie_device(PORT.into(), make_disk(target, serial, disk.into_resource()))
                .await?;
            Some((file, delay))
        } else {
            vm.add_pcie_device(PORT.into(), make_disk(target, serial, ram_disk()))
                .await?;
            None
        };
        let disk = wait_for_disk(target, serial).await?;
        if backing.is_none() {
            write_marker(&disk, serial).await?;
        }

        disable_target_acpi_hotplug_notifications(&sh).await?;
        if let Some((backing, mut delay)) = backing {
            delay.set(Duration::from_secs(10)).await;
            force_remove_with_pending_write(&driver, &mut vm, &agent, PORT, &disk, backing, target)
                .await?;
        } else {
            read_marker(&disk, serial).await?;
            vm.backend().force_remove_pcie_device(PORT.into()).await?;
        }
        vm.add_pcie_device(PORT.into(), virtio_disk("acpi_replacement", ram_disk()))
            .await?;
        read_marker(&peer, PEER_SERIAL).await?;
        vm.backend()
            .eject_pcie_device(PEER_PORT.into(), Duration::from_secs(15))
            .await?;
        cmd!(sh, "test ! -e {peer}").run().await?;
        tracing::info!("completed forced ACPI PCIe removal with peer I/O and eject intact");

        // Guest shutdown can hang flushing the removed disk.
        return vm.teardown().await;
    }

    async fn force_remove_with_pending_write(
        driver: &DefaultDriver,
        vm: &mut petri::PetriVm<OpenVmmPetriBackend>,
        agent: &PipetteClient,
        port: &str,
        disk: &str,
        mut backing: std::fs::File,
        kind: AcpiDisk,
    ) -> anyhow::Result<()> {
        use std::io::Read;
        use std::io::Seek;

        const MARKER: &str = "write_before_forced_removal";
        let sh = agent.unix_shell();
        let name = disk.trim_start_matches("/dev/");
        let (config_path, pci_id) = match kind {
            AcpiDisk::Virtio => (
                format!("/sys/class/block/{name}/../../../config"),
                ["f4", "1a", "42", "10"],
            ),
            AcpiDisk::Nvme => {
                let (controller, _) = name.rsplit_once('n').context("invalid NVMe disk name")?;
                (
                    format!("/sys/class/nvme/{controller}/device/config"),
                    ["14", "14", "3e", "c0"],
                )
            }
        };
        let config = cmd!(sh, "readlink -f {config_path}").read().await?;
        let read_id = async || cmd!(sh, "od -An -tx1 -N4 {config}").read().await;
        assert!(read_id().await?.split_whitespace().eq(pci_id));
        let read_backing = |file: &mut std::fs::File| -> anyhow::Result<_> {
            file.seek(std::io::SeekFrom::Start(64 * 512))?;
            let mut bytes = [0; 512];
            file.read_exact(&mut bytes)?;
            Ok(bytes)
        };
        let pending_io = async || -> anyhow::Result<u64> {
            let path = format!("pcie-hotplug:{port}");
            let node = vm.inspect_vmm(&path).await?;
            let value: serde_json::Value = serde_json::from_str(&node.json().to_string())?;
            match kind {
                AcpiDisk::Virtio => &value["device"]["workers"]["0"]["ios"],
                AcpiDisk::Nvme => &value["io_cqs"]["1"]["sqs"]["1"]["io_count"],
            }
            .as_u64()
            .with_context(|| format!("missing queue I/O count: {node}"))
        };
        assert_eq!(pending_io().await?, 0);

        let write = cmd!(
            sh,
            "sh -c 'printf \"%s\" \"$1\" | dd of=\"$2\" bs=512 seek=64 count=1 oflag=direct conv=sync' sh {MARKER} {disk}"
        );
        let mut write = std::pin::pin!(write.run().fuse());
        let accepted = async {
            let mut timer = PolledTimer::new(driver);
            while pending_io().await? == 0 {
                timer.sleep(Duration::from_millis(50)).await;
            }
            anyhow::Ok(())
        };
        let mut timer = PolledTimer::new(driver);
        futures::select_biased! {
            result = accepted.fuse() => result?,
            result = write => {
                result?;
                anyhow::bail!("guest write completed before the worker reported it in flight");
            }
            _ = timer.sleep(Duration::from_secs(5)).fuse() => {
                anyhow::bail!("disk did not report the guest write in flight");
            }
        }

        let backend = vm.backend();
        let mut force = std::pin::pin!(backend.force_remove_pcie_device(port.into()).fuse());
        let disconnected = async {
            let mut timer = PolledTimer::new(driver);
            while !read_id().await?.split_whitespace().eq(["ff"; 4]) {
                timer.sleep(Duration::from_millis(50)).await;
            }
            anyhow::Ok(())
        };
        futures::select_biased! {
            result = force => {
                result?;
                anyhow::bail!("forced removal completed before observing the pending write");
            }
            result = disconnected.fuse() => result?,
            _ = timer.sleep(Duration::from_secs(5)).fuse() => {
                anyhow::bail!("forced removal did not disconnect the endpoint");
            }
        }
        assert_eq!(read_backing(&mut backing)?, [0; 512]);
        assert!(force.as_mut().now_or_never().is_none());
        futures::select_biased! {
            result = force => result?,
            _ = timer.sleep(Duration::from_secs(15)).fuse() => {
                anyhow::bail!("forced removal did not finish after the delayed write");
            }
        }
        assert!(read_backing(&mut backing)?.starts_with(MARKER.as_bytes()));
        tracing::info!("forced ACPI PCIe removal drained the pending write");
        Ok(())
    }

    let markers: &[_] = match target {
        AcpiDisk::Virtio => &["acpi_eject_first", "acpi_eject_second"],
        AcpiDisk::Nvme => &["acpi_eject_first"],
    };
    for &marker in markers {
        vm.add_pcie_device(PORT.into(), make_disk(target, marker, ram_disk()))
            .await?;
        let disk = wait_for_disk(target, marker).await?;
        assert_ne!(disk, peer);
        let attached = parse_guest_pci_devices(os_flavor, &agent).await?;
        assert_eq!(attached.len(), initial.len() + 2);
        write_marker(&disk, marker).await?;
        read_marker(&disk, marker).await?;
        let error = vm.remove_pcie_device(PORT.into()).await.unwrap_err();
        assert!(format!("{error:#}").contains("use orderly eject"));
        cmd!(sh, "test -b {disk}").run().await?;

        vm.backend()
            .eject_pcie_device(PORT.into(), Duration::from_secs(15))
            .await?;
        cmd!(sh, "test ! -e {disk}").run().await?;
        let remaining = parse_guest_pci_devices(os_flavor, &agent).await?;
        assert_eq!(remaining.len(), initial.len() + 1);
        assert_eq!(root_port_count(&remaining), 2);
        read_marker(&peer, PEER_SERIAL).await?;
    }

    let error = vm.remove_pcie_device(PEER_PORT.into()).await.unwrap_err();
    assert!(format!("{error:#}").contains("use orderly eject"));
    vm.backend()
        .eject_pcie_device(PEER_PORT.into(), Duration::from_secs(15))
        .await?;
    cmd!(sh, "test ! -e {peer}").run().await?;
    let remaining = parse_guest_pci_devices(os_flavor, &agent).await?;
    assert_eq!(remaining.len(), initial.len());
    assert_eq!(root_port_count(&remaining), 2);
    tracing::info!("completed ACPI eject cycles with two independent ports");

    agent.power_off().await?;
    vm.wait_for_clean_teardown().await?;
    Ok(())
}

/// Orderly removal on a native PCIe port with an attention button: the host
/// presses the button, the guest's pciehp driver releases the device and
/// powers the slot off, and only then is the device detached.
#[vmm_test_with(
    openvmm,
    configs(linux_direct_x64, uefi_x64(vhd(ubuntu_2404_server_x64)))
)]
async fn pcie_native_orderly_removal(
    config: PetriVmBuilder<OpenVmmPetriBackend>,
    _: (),
    driver: DefaultDriver,
) -> anyhow::Result<()> {
    use disk_backend_resources::LayeredDiskHandle;
    use disk_backend_resources::layer::RamDiskLayerHandle;
    use virtio_resources::VirtioPciDeviceHandle;
    use virtio_resources::blk::VirtioBlkHandle;

    const PORT: &str = "s0rc0rp0";
    const PLAIN_PORT: &str = "s0rc0rp1";
    // Linux pciehp waits five seconds after a button press before it acts, on
    // hot-add as well as on removal.
    const SLOT_TIMEOUT: Duration = Duration::from_secs(30);

    let os_flavor = config.os_flavor();
    let (mut vm, agent) = config
        .modify_backend(|b| {
            b.with_pcie_root_topology(1, 1, 2)
                .with_pcie_attention_button_port(PORT)
        })
        .run()
        .await?;
    let sh = agent.unix_shell();
    let initial = parse_guest_pci_devices(os_flavor, &agent).await?;

    let virtio_disk = |serial: &str| {
        VirtioPciDeviceHandle(
            VirtioBlkHandle {
                disk: LayeredDiskHandle::single_layer(RamDiskLayerHandle {
                    len: Some(8 * 1024 * 1024),
                    sector_size: None,
                })
                .into_resource(),
                read_only: false,
                serial: Some(serial.into()),
                options: Default::default(),
            }
            .into_resource(),
        )
        .into_resource()
    };
    let wait_for_disk = async |serial: &str| {
        let script = r#"
for path in /sys/block/vd*/serial; do
    [ -r "$path" ] || continue
    [ "$(cat "$path")" = "$1" ] || continue
    disk=${path%/serial}
    disk=/dev/${disk##*/}
    if [ -b "$disk" ]; then
        printf '%s\n' "$disk"
        break
    fi
done
"#;
        let mut timer = PolledTimer::new(&driver);
        for _ in 0..120 {
            let disk = cmd!(sh, "sh -c {script} sh {serial}").read().await?;
            if !disk.is_empty()
                && cmd!(sh, "dd if={disk} of=/dev/null bs=512 count=1 iflag=direct")
                    .run()
                    .await
                    .is_ok()
            {
                return Ok(disk);
            }
            timer.sleep(Duration::from_millis(250)).await;
        }
        anyhow::bail!("disk '{serial}' did not become ready after hot-add")
    };

    // Twice on the same port: the second hot-add must find the slot powered
    // off again and the guest must power it back on.
    for serial in ["orderly_first", "orderly_second"] {
        vm.add_pcie_device(PORT.into(), virtio_disk(serial)).await?;
        let disk = wait_for_disk(serial).await?;
        cmd!(
            sh,
            "sh -c 'printf \"%s\" \"$1\" | dd of=\"$2\" bs=512 count=1 oflag=direct conv=sync,fsync' sh {serial} {disk}"
        )
        .run()
        .await?;
        vm.backend()
            .eject_pcie_device(PORT.into(), SLOT_TIMEOUT)
            .await?;
        // The removal completes only after the guest released the device.
        cmd!(sh, "test ! -e {disk}").run().await?;
        let remaining = parse_guest_pci_devices(os_flavor, &agent).await?;
        assert_eq!(remaining.len(), initial.len());
    }

    // A port without a button refuses orderly removal and keeps the device.
    // The disk stays attached for the shutdown: a surprise removal here would
    // leave the guest's virtio reset polling a status register that reads
    // all-ones, so the clean shutdown below could not be asserted.
    vm.add_pcie_device(PLAIN_PORT.into(), virtio_disk("plain_port"))
        .await?;
    let disk = wait_for_disk("plain_port").await?;
    let error = vm
        .backend()
        .eject_pcie_device(PLAIN_PORT.into(), SLOT_TIMEOUT)
        .await
        .unwrap_err();
    assert!(
        format!("{error:#}").contains("attention button"),
        "unexpected error: {error:#}"
    );
    cmd!(sh, "test -b {disk}").run().await?;

    agent.power_off().await?;
    vm.wait_for_clean_teardown().await?;
    Ok(())
}

async fn disable_target_acpi_hotplug_notifications(
    sh: &pipette_client::shell::UnixShell<'_>,
) -> anyhow::Result<()> {
    // Linux GED numbering can vary.
    let unbind_target_ged = r#"
set -e
driver=/sys/bus/platform/drivers/acpi-ged
for device in "$driver"/ACPI0013:*; do
    [ -r "$device/firmware_node/path" ] || continue
    [ "$(cat "$device/firmware_node/path")" = '\_SB_.PHPE' ] || continue
    printf '%s' "${device##*/}" > "$driver/unbind"
    exit 0
done
echo 'target PCIe hotplug GED not bound to acpi-ged' >&2
exit 1
"#;
    cmd!(sh, "sh -c {unbind_target_ged}")
        .run()
        .await
        .context("disabling ACPI hotplug notifications for the target slot")?;
    Ok(())
}

/// Verify PCIe root complex state survives a save/restore cycle.
///
/// This test:
/// 1. Boots a VM with a PCIe root complex and 4 root ports
/// 2. Enumerates PCI devices visible to the guest
/// 3. Pulses save/restore (pause → save → restore → resume)
/// 4. Re-enumerates PCI devices and verifies they match
#[vmm_test_with(
    openvmm,
    unstable(on = mshv, reason = "PCIe save/restore test times out on MSHV in CI; root cause unknown"),
    configs(linux_direct_x64)
)]
async fn pcie_save_restore(config: PetriVmBuilder<OpenVmmPetriBackend>) -> anyhow::Result<()> {
    let os_flavor = config.os_flavor();
    let (mut vm, agent) = config
        .modify_backend(|b| b.with_pcie_root_topology(1, 1, 4))
        .run()
        .await?;

    // Snapshot pre-save PCI topology from the guest
    let devices_before = parse_guest_pci_devices(os_flavor, &agent).await?;
    tracing::info!(?devices_before, "PCI devices before save/restore");

    let root_ports_before = devices_before
        .iter()
        .filter(|d| d.vendor_id == 0x1414 && d.device_id == 0xc030 && d.class_code == 0x060400)
        .count();
    assert_eq!(
        root_ports_before, 4,
        "expected 4 root ports before save/restore"
    );

    // Pulse save/restore — drop agent first (vsock won't survive)
    drop(agent);
    vm.backend().verify_save_restore().await?;

    // Reconnect to the guest
    let agent = vm.backend().wait_for_agent(false).await?;

    // Re-enumerate and compare
    let devices_after = parse_guest_pci_devices(os_flavor, &agent).await?;
    tracing::info!(?devices_after, "PCI devices after save/restore");

    let root_ports_after = devices_after
        .iter()
        .filter(|d| d.vendor_id == 0x1414 && d.device_id == 0xc030 && d.class_code == 0x060400)
        .count();
    assert_eq!(
        root_ports_after, 4,
        "expected 4 root ports after save/restore"
    );

    // Verify total device count is unchanged (no devices lost or duplicated)
    assert_eq!(
        devices_before.len(),
        devices_after.len(),
        "PCI device count changed across save/restore"
    );

    agent.power_off().await?;
    vm.wait_for_clean_teardown().await?;
    Ok(())
}

/// Boot a guest through UEFI from an NVMe device in an asymmetric multi-segment
/// PCIe topology. Validates that UEFI's driver stack correctly enumerates
/// multiple root complexes spread across multiple segments and boots from an
/// NVMe device that is not on the first root complex.
///
/// Topology: five root complexes — two on segment 0 (`s0rc0`, `s0rc1`) and
/// three on segment 1 (`s1rc0`, `s1rc1`, `s1rc2`). The boot NVMe controller is
/// placed on the second root complex of segment 1 (`s1rc1rp0`). A second NVMe
/// controller (with its own namespace) is placed on the first root complex
/// (`s0rc0rp0`). The remaining root complexes are intentionally left empty.
#[openvmm_test(
    uefi_x64(vhd(alpine_3_23_x64)),
    uefi_x64(vhd(windows_datacenter_core_2022_x64)),
    uefi_aarch64(vhd(alpine_3_23_aarch64)),
    uefi_aarch64(vhd(windows_11_enterprise_aarch64))
)]
async fn pcie_nvme_boot(config: PetriVmBuilder<OpenVmmPetriBackend>) -> anyhow::Result<()> {
    let os_flavor = config.os_flavor();
    let (vm, agent) = config
        .with_boot_device_type(petri::BootDeviceType::PcieNvme)
        .with_default_boot_always_attempt(true)
        // Boot from the NVMe controller on the second root complex of segment 1.
        .with_pcie_boot_port("s1rc1rp0")
        .modify_backend(|b| {
            // Asymmetric topology: 2 root complexes on segment 0, then 3 root
            // complexes on segment 1 (the second call appends to segment 1).
            // One root port per root complex.
            b.with_pcie_root_topology(1, 2, 1)
                .with_pcie_root_topology(1, 3, 1)
                // Second NVMe controller on the first root complex.
                .with_pcie_nvme("s0rc0rp0", PCIE_NVME_SUBSYSTEM_IDS[0])
        })
        .run()
        .await?;

    // Booting to a working agent already proves UEFI found and booted from the
    // NVMe device on s1rc1. Additionally confirm both NVMe controllers (the
    // boot device on segment 1 and the extra device on segment 0) enumerate in
    // the guest.
    let guest_devices = parse_guest_pci_devices(os_flavor, &agent).await?;
    tracing::info!(?guest_devices, "guest devices");

    let nvme_count = guest_devices
        .iter()
        .filter(|d| d.class_code == 0x010802)
        .count();
    assert!(
        nvme_count >= 2,
        "expected both NVMe controllers (boot on s1rc1, extra on s0rc0) visible in guest, found {nvme_count}"
    );

    agent.power_off().await?;
    vm.wait_for_clean_teardown().await?;
    Ok(())
}

/// Boot a guest through UEFI from a virtio-blk device on an emulated PCIe root
/// port. Exercises UEFI's virtio-blk driver stack (UEFI must read the OS off
/// the device to load it) and confirms the guest's root filesystem lands on the
/// virtio-blk disk.
///
/// Only Linux guests are covered: the base Windows images do not carry an inbox
/// virtio-blk driver, so Windows cannot mount the OS volume from virtio-blk.
#[openvmm_test(uefi_x64(vhd(alpine_3_23_x64)), uefi_aarch64(vhd(alpine_3_23_aarch64)))]
async fn pcie_virtio_blk_boot(config: PetriVmBuilder<OpenVmmPetriBackend>) -> anyhow::Result<()> {
    let (vm, agent) = config
        .with_boot_device_type(petri::BootDeviceType::PcieVirtioBlk)
        .with_default_boot_always_attempt(true)
        .modify_backend(|b| b.with_pcie_root_topology(1, 1, 1))
        .run()
        .await?;

    // Confirm we actually booted from virtio-blk. Linux only assigns the "vd"
    // prefix to virtio-blk block devices (NVMe uses "nvme*", SCSI uses "sd*"),
    // so a "/dev/vd*" root device proves the OS was loaded off the virtio-blk
    // disk rather than some other device.
    let mounts = String::from_utf8(agent.read_file("/proc/mounts").await?)
        .context("/proc/mounts is not valid UTF-8")?;
    let root_device = mounts
        .lines()
        .find_map(|line| {
            let mut fields = line.split_whitespace();
            let source = fields.next()?;
            let target = fields.next()?;
            (target == "/").then_some(source)
        })
        .context("no root mount found in /proc/mounts")?;
    tracing::info!(root_device, "guest root device");
    assert!(
        root_device.starts_with("/dev/vd"),
        "expected to boot from a virtio-blk device, but root is {root_device}"
    );

    agent.power_off().await?;
    vm.wait_for_clean_teardown().await?;
    Ok(())
}

/// Test SMMUv3 IOMMU emulation with a mixed topology:
///
/// - Root complex s0rc0 (segment 0): SMMU enabled, virtio-net + NVMe behind it
/// - Root complex s1rc0 (segment 1): no SMMU, virtio-net behind it
///
/// Verifies:
/// 1. Linux discovers the SMMUv3 (dmesg shows arm-smmu-v3 init)
/// 2. IORT ACPI table is present
/// 3. Devices behind the SMMU RC are in IOMMU groups
/// 4. Devices on both RCs enumerate and function (block I/O, network interfaces)
/// 5. DMA through SMMU works (NVMe I/O behind the SMMU)
#[openvmm_test(linux_direct_aarch64)]
async fn smmu_mixed_topology(config: PetriVmBuilder<OpenVmmPetriBackend>) -> anyhow::Result<()> {
    let (vm, agent) = config
        .modify_backend(|b| {
            b.with_pcie_root_topology(2, 1, 4) // 2 segments, 1 RC each, 4 ports each
                .with_smmu(&["s0rc0"]) // SMMU only on segment 0's RC
                .with_pcie_nvme("s0rc0rp0", PCIE_NVME_SUBSYSTEM_IDS[0])
                .with_virtio_nic("s0rc0rp1", PCIE_NIC_MAC_ADDRESSES[0])
                .with_pcie_nvme("s1rc0rp0", PCIE_NVME_SUBSYSTEM_IDS[1])
                .with_virtio_nic("s1rc0rp1", PCIE_NIC_MAC_ADDRESSES[1])
                // Set real ACS capability bits on root ports so Linux creates
                // per-device IOMMU groups (SV + RR + CR + UF).
                .with_custom_config(|c| {
                    for rc in &mut c.pcie_root_complexes {
                        for port in &mut rc.ports {
                            port.acs_capabilities_supported = Some(0x5D);
                        }
                    }
                })
        })
        .run()
        .await?;

    let sh = agent.unix_shell();

    // 1. Verify SMMUv3 is discovered by Linux
    let dmesg = cmd!(sh, "dmesg").read().await?;
    tracing::info!(dmesg_len = dmesg.len(), "dmesg captured");

    let smmu_lines: Vec<&str> = dmesg
        .lines()
        .filter(|l| l.contains("smmu") || l.contains("SMMU") || l.contains("arm-smmu"))
        .collect();
    tracing::info!(?smmu_lines, "SMMU-related dmesg lines");
    assert!(
        dmesg.contains("arm-smmu-v3"),
        "Linux should discover the SMMUv3 in dmesg. SMMU lines:\n{}",
        smmu_lines.join("\n")
    );

    // 2. Verify IORT ACPI table is present
    let acpi_tables = cmd!(sh, "ls /sys/firmware/acpi/tables/").read().await?;
    assert!(
        acpi_tables.contains("IORT"),
        "IORT ACPI table should be present. Tables: {acpi_tables}"
    );

    // 3–5. Common IOMMU validation: IOMMU groups, NVMe DMA, net, no faults.
    verify_iommu_mixed_topology(&sh, |l| l.contains("arm-smmu-v3") && l.contains("event"), 2)
        .await?;

    agent.power_off().await?;
    vm.wait_for_clean_teardown().await?;
    Ok(())
}

/// Verify that IORT routes devices by bus range when an untranslated root
/// precedes an SMMU-backed root on the same PCI segment.
#[openvmm_test(linux_direct_aarch64)]
async fn smmu_mixed_topology_shared_segment(
    config: PetriVmBuilder<OpenVmmPetriBackend>,
) -> anyhow::Result<()> {
    let (vm, agent) = config
        .modify_backend(|b| {
            b.with_pcie_root_topology(1, 2, 4)
                .with_smmu(&["s0rc1"])
                .with_virtio_nic("s0rc0rp0", PCIE_NIC_MAC_ADDRESSES[0])
                .with_pcie_nvme("s0rc1rp0", PCIE_NVME_SUBSYSTEM_IDS[0])
                .with_custom_config(|c| {
                    for rc in &mut c.pcie_root_complexes {
                        for port in &mut rc.ports {
                            port.acs_capabilities_supported = Some(0x5D);
                        }
                    }
                    let openvmm_defs::config::LoadMode::Linux { cmdline, .. } = &mut c.load_mode
                    else {
                        unreachable!("test uses Linux direct boot");
                    };
                    cmdline.push_str(" iommu.passthrough=0");
                })
        })
        .run()
        .await?;
    let sh = agent.unix_shell();

    let nvme_path = cmd!(sh, "readlink -f /sys/class/nvme/nvme0/device")
        .read()
        .await?;
    anyhow::ensure!(
        nvme_path.split('/').any(|part| part == "pci0000:80"),
        "NVMe must be behind the second root on segment 0: {nvme_path}"
    );
    let domain = sh
        .read_file("/sys/class/nvme/nvme0/device/iommu_group/type")
        .await?;
    anyhow::ensure!(
        matches!(domain.trim(), "DMA" | "DMA-FQ"),
        "NVMe must use SMMU translation, got {domain:?}"
    );

    verify_net_interfaces(&sh, &PCIE_NIC_MAC_ADDRESSES[..1]).await?;
    let interfaces = cmd!(sh, "ls /sys/class/net").read().await?;
    let expected_mac = PCIE_NIC_MAC_ADDRESSES[0].to_string().replace('-', ":");
    let mut found_untranslated_nic = false;
    for interface in interfaces.split_whitespace() {
        let address = sh
            .read_file(format!("/sys/class/net/{interface}/address"))
            .await?;
        if !address.trim().eq_ignore_ascii_case(&expected_mac) {
            continue;
        }
        let pci_path = cmd!(sh, "readlink -f /sys/class/net/{interface}/device/..")
            .read()
            .await?;
        let pci_path = pci_path.trim();
        anyhow::ensure!(
            pci_path.split('/').any(|part| part == "pci0000:00"),
            "NIC must be behind the first root on segment 0: {pci_path}"
        );
        cmd!(sh, "test ! -e {pci_path}/iommu_group").run().await?;
        found_untranslated_nic = true;
    }
    anyhow::ensure!(found_untranslated_nic, "untranslated NIC not found");

    // There is only one NVMe disk, so the segment selector cannot pick a
    // different, untranslated endpoint.
    verify_nvme_dma_on_segment(&sh, 1, "0000").await?;
    let dmesg = cmd!(sh, "dmesg").read().await?;
    let faults: Vec<_> = dmesg
        .lines()
        .filter(|line| line.contains("arm-smmu-v3") && line.contains("event"))
        .collect();
    anyhow::ensure!(faults.is_empty(), "unexpected SMMU faults: {faults:?}");

    agent.power_off().await?;
    vm.wait_for_clean_teardown().await?;
    Ok(())
}

/// Exercise untagged DMA with software SMMU substream support advertised.
/// The NVMe endpoint has no PASID capability, so Linux uses a single CD:
/// S1DSS must be ignored even though IDR1.SSIDSIZE is nonzero.
/// The suffix includes this test in the AArch64 TCG incubator CI pass.
#[openvmm_test(linux_direct_aarch64)]
async fn smmu_software_ssidsize_aarch64_tcg(
    config: PetriVmBuilder<OpenVmmPetriBackend>,
) -> anyhow::Result<()> {
    const SSID_BITS: u8 = 14;
    let (vm, agent) = config
        .with_no_vmbus()
        .with_memory(petri::MemoryConfig {
            startup_bytes: 1024 * 1024 * 1024,
            ..Default::default()
        })
        .modify_backend(|b| {
            b.with_pcie_root_topology(1, 1, 2)
                // rp0 is occupied by the no-VMBus agent transport.
                .with_pcie_nvme("s0rc0rp1", PCIE_NVME_SUBSYSTEM_IDS[0])
                .with_custom_config(|c| {
                    c.hypervisor.with_hv = false;
                    let rc = c
                        .pcie_root_complexes
                        .iter_mut()
                        .find(|rc| rc.name == "s0rc0")
                        .expect("test root complex exists");
                    rc.iommu = Some(openvmm_defs::config::PcieIommuConfig::Smmu {
                        accel: false,
                        oas: openvmm_defs::config::SmmuOas::Auto,
                        ssidsize: openvmm_defs::config::SmmuSsidSize::Fixed(SSID_BITS),
                    });
                    for port in &mut rc.ports {
                        port.acs_capabilities_supported = Some(0x5D);
                    }
                    let openvmm_defs::config::LoadMode::Linux { cmdline, .. } = &mut c.load_mode
                    else {
                        unreachable!("test uses Linux direct boot");
                    };
                    cmdline.push_str(" iommu.passthrough=0");
                })
        })
        .run()
        .await?;
    let sh = agent.unix_shell();

    // Linux names each discovered SMMU by its MMIO base. Read IDR1 through
    // guest MMIO to verify the setting reached the actual device model.
    let iommus = cmd!(sh, "ls /sys/class/iommu").read().await?;
    let smmus: Vec<_> = iommus
        .split_whitespace()
        .filter_map(|name| name.strip_prefix("smmu3."))
        .collect();
    anyhow::ensure!(smmus.len() == 1, "expected one SMMU, got: {iommus}");
    let base = u64::from_str_radix(smmus[0].trim_start_matches("0x"), 16)
        .context("invalid SMMU MMIO base in sysfs")?;
    let idr1_addr = format!("{:#x}", base + 4);
    let idr1 = cmd!(sh, "devmem {idr1_addr} 32").read().await?;
    let idr1 = u32::from_str_radix(idr1.trim().trim_start_matches("0x"), 16)
        .context("invalid IDR1 value")?;
    assert_eq!((idr1 >> 6) & 0x1f, u32::from(SSID_BITS), "guest SSIDSIZE");

    // Require translation rather than identity DMA on the emulated NVMe.
    let domain = sh
        .read_file("/sys/class/nvme/nvme0/device/iommu_group/type")
        .await?;
    anyhow::ensure!(
        matches!(domain.trim(), "DMA" | "DMA-FQ"),
        "NVMe must use SMMU translation, got {domain:?}"
    );
    verify_nvme_dma_on_segment(&sh, 1, "0000").await?;
    let dmesg = cmd!(sh, "dmesg").read().await?;
    let faults: Vec<_> = dmesg
        .lines()
        .filter(|line| line.contains("arm-smmu-v3") && line.contains("event"))
        .collect();
    anyhow::ensure!(faults.is_empty(), "unexpected SMMU faults: {faults:?}");

    agent.power_off().await?;
    vm.wait_for_clean_teardown().await?;
    Ok(())
}

/// Test AMD IOMMU emulation with a mixed topology:
///
/// - Root complex s0rc0 (segment 0): IOMMU enabled, virtio-net + NVMe behind it
/// - Root complex s1rc0 (segment 1): no IOMMU, virtio-net behind it
///
/// Verifies:
/// 1. Linux discovers the AMD IOMMU (dmesg shows AMD-Vi init)
/// 2. IVRS ACPI table is present
/// 3. Devices behind the IOMMU RC are in IOMMU groups
/// 4. Devices on both RCs enumerate and function (block I/O, network interface)
/// 5. DMA through the IOMMU works (NVMe I/O behind the IOMMU)
///
/// Restricted to AMD-vendor hosts: the AMD IOMMU emulator's IVHD entries
/// surface a host-cpuid-derived AMD-Vi family/model that Linux's IOMMU
/// driver only accepts when the boot CPU also reports as AMD.
///
/// Runs under both Linux direct boot and UEFI (Ubuntu VHD) to verify the
/// IVRS ACPI table is threaded through the UEFI firmware as well.
#[vmm_test_with(
    openvmm,
    amd,
    configs(linux_direct_x64, uefi_x64(vhd(ubuntu_2404_server_x64)))
)]
async fn amd_iommu_mixed_topology(
    config: PetriVmBuilder<OpenVmmPetriBackend>,
) -> anyhow::Result<()> {
    let (vm, agent) = config
        .modify_backend(|b| {
            b.with_pcie_root_topology(2, 1, 4) // 2 segments, 1 RC each, 4 ports each
                .with_amd_iommu(&["s0rc0"]) // IOMMU only on segment 0's RC
                .with_pcie_nvme("s0rc0rp0", PCIE_NVME_SUBSYSTEM_IDS[0])
                .with_virtio_nic("s0rc0rp1", PCIE_NIC_MAC_ADDRESSES[0])
                .with_pcie_nvme("s1rc0rp0", PCIE_NVME_SUBSYSTEM_IDS[1])
                .with_virtio_nic("s1rc0rp1", PCIE_NIC_MAC_ADDRESSES[1])
                // Set real ACS capability bits on root ports so Linux creates
                // per-device IOMMU groups (SV + RR + CR + UF).
                .with_custom_config(|c| {
                    for rc in &mut c.pcie_root_complexes {
                        for port in &mut rc.ports {
                            port.acs_capabilities_supported = Some(0x5D);
                        }
                    }
                })
        })
        .run()
        .await?;

    let sh = agent.unix_shell();

    // 1. Verify IOMMU is discovered by Linux
    let dmesg = cmd!(sh, "dmesg").read().await?;
    tracing::info!(dmesg_len = dmesg.len(), "dmesg captured");

    assert!(
        dmesg.contains("AMD-Vi") || dmesg.contains("AMD IOMMUv2") || dmesg.contains("AMD IOMMU"),
        "Linux should discover the AMD IOMMU in dmesg. dmesg excerpt:\n{}",
        dmesg
            .lines()
            .filter(|l| l.contains("IOMMU") || l.contains("iommu") || l.contains("AMD-Vi"))
            .collect::<Vec<_>>()
            .join("\n")
    );

    // 2. Verify IVRS ACPI table is present
    let acpi_tables = cmd!(sh, "ls /sys/firmware/acpi/tables/").read().await?;
    assert!(
        acpi_tables.contains("IVRS"),
        "IVRS ACPI table should be present. Tables: {acpi_tables}"
    );

    // 3b. Verify interrupt remapping is active for IOAPIC interrupts.
    verify_ioapic_interrupt_remapping(&sh, &dmesg, "AMD-Vi", |l| {
        let l = l.to_ascii_lowercase();
        l.contains("remap") || l.contains("amd-vi")
    })
    .await?;

    // 3–5. Common IOMMU validation: IOMMU groups, NVMe DMA, net, no faults.
    verify_iommu_mixed_topology(
        &sh,
        |l| l.contains("AMD-Vi: Event") || l.contains("IO_PAGE_FAULT"),
        2,
    )
    .await?;

    agent.power_off().await?;
    vm.wait_for_clean_teardown().await?;
    Ok(())
}

/// Test Intel VT-d IOMMU emulation across a multi-segment topology:
///
/// - Root complex s0rc0 (segment 0): VT-d IOMMU enabled, NVMe + virtio-net
/// - Root complex s1rc0 (segment 1): VT-d IOMMU enabled, NVMe + virtio-net
///
/// Every root complex has its own VT-d unit. Unlike AMD-Vi, Intel VT-d cannot
/// have a device on a segment with no VT-d unit: enabling VT-d forces global
/// interrupt remapping (x2APIC), under which Linux can't allocate MSIs for a
/// device outside every DRHD's scope (so OpenVMM rejects that configuration).
///
/// Checks the actual SRTP-latched scalable mode, both segments' block/network
/// DMA, IOMMU groups and interrupt remapping. This is kernel compatibility
/// coverage, not proof that the kernel enables SSADE; exact A/D mutations are
/// tested by the intel_vtd production-MMIO unit harness.
#[vmm_test_with(
    openvmm,
    intel,
    configs(linux_direct_x64, uefi_x64(vhd(ubuntu_2404_server_x64)))
)]
async fn intel_vtd_multi_segment(
    config: PetriVmBuilder<OpenVmmPetriBackend>,
) -> anyhow::Result<()> {
    run_intel_vtd_multi_segment(config, true).await
}

/// Force the same advertised hardware back to legacy tables.
#[vmm_test_with(
    openvmm,
    intel,
    configs(linux_direct_x64, uefi_x64(vhd(ubuntu_2404_server_x64)))
)]
async fn intel_vtd_multi_segment_legacy(
    config: PetriVmBuilder<OpenVmmPetriBackend>,
) -> anyhow::Result<()> {
    run_intel_vtd_multi_segment(config, false).await
}

async fn run_intel_vtd_multi_segment(
    config: PetriVmBuilder<OpenVmmPetriBackend>,
    scalable: bool,
) -> anyhow::Result<()> {
    let direct = config.properties().is_linux_direct;
    // Both the direct-boot Linux 6.18 artifact and Ubuntu 24.04's 6.8 driver
    // support sm_on/sm_off (Documentation/admin-guide/kernel-parameters.txt).
    let mode_option = if scalable {
        "intel_iommu=on,sm_on"
    } else {
        "intel_iommu=on,sm_off"
    };
    let kernel_options = format!("{mode_option} iommu.passthrough=0");
    let direct_kernel_options = kernel_options.clone();
    let (mut vm, mut agent) = config
        .modify_backend(move |b| {
            b.with_pcie_root_topology(2, 1, 4) // 2 segments, 1 RC each, 4 ports each
                .with_intel_vtd(&["s0rc0", "s1rc0"]) // VT-d on every RC
                .with_pcie_nvme("s0rc0rp0", PCIE_NVME_SUBSYSTEM_IDS[0])
                .with_virtio_nic("s0rc0rp1", PCIE_NIC_MAC_ADDRESSES[0])
                .with_pcie_nvme("s1rc0rp0", PCIE_NVME_SUBSYSTEM_IDS[1])
                .with_virtio_nic("s1rc0rp1", PCIE_NIC_MAC_ADDRESSES[1])
                .with_custom_config(|c| {
                    if let openvmm_defs::config::LoadMode::Linux { cmdline, .. } = &mut c.load_mode
                    {
                        cmdline.push(' ');
                        cmdline.push_str(&direct_kernel_options);
                    }
                    // SV + RR + CR + UF isolate the four endpoints.
                    for rc in &mut c.pcie_root_complexes {
                        for port in &mut rc.ports {
                            port.acs_capabilities_supported = Some(0x5D);
                        }
                    }
                })
        })
        .run()
        .await?;

    if !direct {
        // UEFI boots the VHD's kernel, not LoadMode::Linux. Configure GRUB on
        // the disposable guest disk and reboot; never count the initial boot
        // as coverage of the requested mode.
        let sh = agent.unix_shell();
        let grub = format!("GRUB_CMDLINE_LINUX=\"$GRUB_CMDLINE_LINUX {kernel_options}\"\n");
        cmd!(sh, "tee /etc/default/grub.d/99-petri-intel-vtd.cfg")
            .stdin(grub)
            .ignore_stdout()
            .run()
            .await
            .context("Ubuntu UEFI mode selection requires a writable GRUB configuration")?;
        cmd!(sh, "update-grub")
            .run()
            .await
            .context("configure Ubuntu VT-d kernel mode")?;
        agent.reboot().await?;
        agent = vm
            .wait_for_reset()
            .await
            .context("reboot Ubuntu with the requested VT-d mode")?;
    }

    let sh = agent.unix_shell();
    let cmdline = cmd!(sh, "cat /proc/cmdline").read().await?;
    assert!(
        cmdline.split_whitespace().any(|s| s == mode_option),
        "requested VT-d mode missing from actual guest command line: {cmdline}"
    );
    let kernel = cmd!(sh, "uname -r").read().await?;
    tracing::info!(%kernel, %cmdline, scalable, "VT-d guest mode");
    verify_intel_vtd_state(&vm, scalable).await?;

    // 1. Verify Intel IOMMU is discovered by Linux
    let dmesg = cmd!(sh, "dmesg").read().await?;
    tracing::info!(dmesg_len = dmesg.len(), "dmesg captured");

    assert!(
        dmesg.contains("DMAR") || dmesg.contains("Intel IOMMU") || dmesg.contains("intel-iommu"),
        "Linux should discover the Intel IOMMU in dmesg. dmesg excerpt:\n{}",
        dmesg
            .lines()
            .filter(|l| {
                l.contains("IOMMU")
                    || l.contains("iommu")
                    || l.contains("DMAR")
                    || l.contains("dmar")
            })
            .collect::<Vec<_>>()
            .join("\n")
    );

    // 2. Verify DMAR ACPI table is present
    let acpi_tables = cmd!(sh, "ls /sys/firmware/acpi/tables/").read().await?;
    assert!(
        acpi_tables.contains("DMAR"),
        "DMAR ACPI table should be present. Tables: {acpi_tables}"
    );

    // 3b. Verify interrupt remapping is active for IOAPIC interrupts.
    verify_ioapic_interrupt_remapping(&sh, &dmesg, "Intel VT-d", |l| {
        let l = l.to_ascii_lowercase();
        l.contains("remap") || l.contains("dmar") || l.contains("intel-iommu")
    })
    .await?;

    verify_intel_vtd_endpoint_groups(&sh).await?;
    for segment in ["0000", "0001"] {
        verify_nvme_dma_on_segment(&sh, 2, segment).await?;
    }
    verify_intel_vtd_network_dma(&sh).await?;
    let dmesg = cmd!(sh, "dmesg").read().await?;
    let faults: Vec<_> = dmesg
        .lines()
        .filter(|line| {
            let line = line.to_ascii_lowercase();
            (line.contains("dmar") || line.contains("iommu"))
                && (line.contains("fault reason")
                    || line.contains("handling fault")
                    || line.contains("[dma")
                    || line.contains("[intr")
                    || line.contains("error"))
        })
        .collect();
    assert!(
        faults.is_empty(),
        "VT-d faults after DMA/interrupt traffic:\n{}",
        faults.join("\n")
    );
    verify_intel_vtd_state(&vm, scalable).await?;

    agent.power_off().await?;
    vm.wait_for_clean_teardown().await?;
    Ok(())
}

async fn verify_intel_vtd_state(
    vm: &petri::PetriVm<OpenVmmPetriBackend>,
    scalable: bool,
) -> anyhow::Result<()> {
    for rc in ["s0rc0", "s1rc0"] {
        // Chipset state units are merged at the worker's inspect root.
        let path = format!("intel-vtd-{rc}");
        let node = vm.inspect_vmm(&path).await?;
        let state: serde_json::Value = serde_json::from_str(&node.json().to_string())?;
        for field in ["translation_enabled", "ir_enabled", "qi_enabled"] {
            assert_eq!(state[field].as_bool(), Some(true), "{path}/{field}: {node}");
        }
        assert_eq!(
            state["translation_table_mode"].as_u64(),
            Some(u64::from(scalable)),
            "{path}: expected SRTP-latched mode, not just ECAP discovery: {node}"
        );
        // These kernels choose QI width from ECAP.SMTS, even with sm_off.
        assert_eq!(
            state["queue_descriptor_bits"].as_u64(),
            Some(256),
            "{path}: unexpected Linux invalidation queue width: {node}"
        );
        assert_eq!(
            state["fault_status"].as_u64(),
            Some(0),
            "{path}: pending VT-d fault: {node}"
        );
    }
    Ok(())
}

async fn verify_intel_vtd_endpoint_groups(
    sh: &pipette_client::shell::UnixShell<'_>,
) -> anyhow::Result<()> {
    let devices = cmd!(sh, "ls /sys/bus/pci/devices").read().await?;
    let mut groups = std::collections::BTreeSet::new();
    for segment in ["0000:", "0001:"] {
        let mut endpoints = 0;
        for device in devices
            .split_whitespace()
            .filter(|d| d.starts_with(segment))
        {
            let class = cmd!(sh, "cat /sys/bus/pci/devices/{device}/class")
                .read()
                .await?;
            if !matches!(class.trim(), "0x010802" | "0x020000") {
                continue;
            }
            let group_path = format!("/sys/bus/pci/devices/{device}/iommu_group");
            cmd!(sh, "test -d {group_path}").run().await?;
            groups.insert(cmd!(sh, "readlink -f {group_path}").read().await?);
            endpoints += 1;
        }
        assert_eq!(
            endpoints, 2,
            "expected block and network endpoints on {segment}"
        );
    }
    assert_eq!(
        groups.len(),
        4,
        "ACS should isolate all four DMA endpoints: {groups:?}"
    );
    Ok(())
}

async fn verify_intel_vtd_network_dma(
    sh: &pipette_client::shell::UnixShell<'_>,
) -> anyhow::Result<()> {
    verify_net_interfaces(sh, &PCIE_NIC_MAC_ADDRESSES).await?;
    let devices = cmd!(sh, "ls /sys/class/net").read().await?;
    let mut interfaces = Vec::new();
    for (index, mac) in PCIE_NIC_MAC_ADDRESSES.iter().enumerate() {
        let mut found = None;
        for interface in devices.split_whitespace() {
            let address = cmd!(sh, "cat /sys/class/net/{interface}/address")
                .read()
                .await?;
            let address: MacAddress = address
                .trim()
                .parse()
                .with_context(|| format!("invalid MAC address for {interface}"))?;
            if address == *mac {
                let path = cmd!(sh, "readlink -f /sys/class/net/{interface}/device")
                    .read()
                    .await?;
                let segment = format!("{index:04x}:");
                assert!(
                    path.split('/').any(|p| p.starts_with(&segment)),
                    "{interface} should be on segment {index}: {path}"
                );
                found = Some(interface.to_owned());
                break;
            }
        }
        let interface = found.with_context(|| format!("no interface for {mac}"))?;
        // Each independent Consomme backend uses the same subnet. Exercise
        // one NIC at a time to avoid ambiguous guest routes; pipette uses VMBus.
        cmd!(sh, "ip link set {interface} down").run().await?;
        interfaces.push(interface);
    }
    for interface in interfaces {
        cmd!(sh, "ip addr replace 10.0.0.2/24 dev {interface}")
            .run()
            .await?;
        cmd!(sh, "ip link set {interface} up").run().await?;
        cmd!(sh, "ping -I {interface} -c 3 -W 5 10.0.0.1")
            .run()
            .await
            .with_context(|| format!("bidirectional DMA on {interface}"))?;
        cmd!(sh, "ip link set {interface} down").run().await?;
    }
    Ok(())
}

/// Boot a guest with VMBus entirely disabled.
///
/// Uses PCIe NVMe for the boot disk, virtio-vsock for pipette communication,
/// and a second PCIe NVMe controller for the cidata agent disk. Validates
/// that the guest boots and pipette is reachable without any VMBus devices.
#[openvmm_test(uefi_x64(vhd(alpine_3_23_x64)))]
async fn boot_no_vmbus_pcie_nvme(
    config: PetriVmBuilder<OpenVmmPetriBackend>,
) -> anyhow::Result<()> {
    let (vm, agent) = config
        .with_no_vmbus()
        .with_boot_device_type(petri::BootDeviceType::PcieNvme)
        .with_default_boot_always_attempt(true)
        .modify_backend(|b| b.with_pcie_root_topology(1, 1, 3))
        .run()
        .await?;

    agent.power_off().await?;
    vm.wait_for_clean_teardown().await?;
    Ok(())
}

/// Common IOMMU validation for the mixed-topology tests.
///
/// After the platform-specific IOMMU discovery and ACPI table checks, this
/// function verifies that DMA remapping is actually working:
///
/// 1. At least `min_iommu_groups` IOMMU groups exist (ensures all devices
///    behind the IOMMU are scoped correctly, not just one).
/// 2. NVMe DMA works on the IOMMU-backed segment.
/// 3. Network interfaces are present on both segments.
/// 4. No IOMMU faults in dmesg (using the caller-provided `fault_filter`).
///    This is checked last, after exercising DMA/MSI, so that runtime faults
///    triggered by the actual translation and interrupt-remapping paths are
///    caught in addition to any boot-time faults.
async fn verify_iommu_mixed_topology(
    sh: &pipette_client::shell::UnixShell<'_>,
    fault_filter: impl Fn(&str) -> bool,
    min_iommu_groups: usize,
) -> anyhow::Result<()> {
    // Verify IOMMU groups cover all devices behind the IOMMU RC.
    let iommu_groups = cmd!(sh, "ls /sys/kernel/iommu_groups/").read().await?;
    let group_count = iommu_groups.split_whitespace().count();
    tracing::info!(%iommu_groups, group_count, "IOMMU groups");
    assert!(
        group_count >= min_iommu_groups,
        "expected at least {min_iommu_groups} IOMMU groups, got {group_count}"
    );

    // Verify NVMe DMA works through the IOMMU (segment 0 / PCI domain 0000).
    verify_nvme_dma_on_segment(sh, 2, "0000").await?;

    // Verify the expected network interfaces exist with distinct MAC addresses.
    verify_net_interfaces(sh, &PCIE_NIC_MAC_ADDRESSES).await?;

    // Verify no IOMMU faults — faults indicate broken device scope, missing
    // page table mappings, or devices not covered by the IOMMU. Re-read dmesg
    // here (after the DMA exercise above) so faults from the actual
    // translation/interrupt-remapping path are caught, not just boot-time ones.
    let dmesg = cmd!(sh, "dmesg").read().await?;
    let faults: Vec<&str> = dmesg.lines().filter(|l| fault_filter(l)).collect();
    assert!(
        faults.is_empty(),
        "IOMMU faults detected — DMA remapping is not working correctly:\n{}",
        faults.join("\n")
    );

    Ok(())
}

/// Verify that IOAPIC interrupts are routed through interrupt remapping.
///
/// Linux reports this path as `IR-IO-APIC` in `/proc/interrupts`. To prove the
/// route is live, this captures the serial IRQ count, generates serial output,
/// and confirms the count increases.
async fn verify_ioapic_interrupt_remapping(
    sh: &pipette_client::shell::UnixShell<'_>,
    dmesg: &str,
    iommu: &str,
    ir_dmesg_filter: impl Fn(&str) -> bool,
) -> anyhow::Result<()> {
    tracing::info!(
        iommu,
        ir_dmesg = %dmesg
            .lines()
            .filter(|l| ir_dmesg_filter(l))
            .collect::<Vec<_>>()
            .join("\n"),
        "interrupt remapping dmesg lines"
    );

    // `/dev/ttyS1` is used rather than the console `/dev/ttyS0` so nothing else
    // (kernel console, getty) owns the tty while the test drives it. The 8250
    // driver only requests the port's IRQ while the port is open, so `ttyS1`
    // has no `/proc/interrupts` line until then — both snapshots have to be
    // taken from a shell that is holding the port open. `set -e` matters so any
    // failure in the snapshot or write sequence causes the script to fail (and the
    // test to surface the error) instead of silently continuing.
    //
    // The traffic has to be larger than the tty's transmit buffer (one page).
    // A smaller write only lands in that buffer and returns immediately,
    // leaving the transmission — and therefore every interrupt it raises —
    // racing the second snapshot below. Overflowing the buffer makes `write()`
    // block until the driver has drained it, and the driver only drains from
    // its THR-empty interrupt handler, so a completed write proves interrupts
    // were delivered.
    const SNAPSHOT_SEPARATOR: &str = "===petri-after===";
    const TX_PAGES: usize = 4;
    let script = format!(
        "set -e; exec 3>/dev/ttyS1; cat /proc/interrupts; echo {SNAPSHOT_SEPARATOR}; \
         dd if=/dev/zero bs=4096 count={TX_PAGES} 2>/dev/null >&3; cat /proc/interrupts"
    );
    let snapshots = cmd!(sh, "sh -c {script}").read().await?;
    let (interrupts, interrupts_after) = snapshots
        .split_once(SNAPSHOT_SEPARATOR)
        .context("serial IRQ snapshot separator missing")?;
    tracing::info!(%interrupts, %interrupts_after, "/proc/interrupts");

    let serial_irq = interrupts
        .lines()
        .find(|l| l.contains("ttyS1"))
        .context("serial port IRQ (ttyS1) not present in /proc/interrupts")?;
    assert!(
        serial_irq.contains("IR-IO-APIC"),
        "serial IRQ should route through the IR-IO-APIC chip once interrupt \
         remapping is enabled, got: {serial_irq}"
    );

    let count_before = sum_irq_count(serial_irq);
    let serial_irq_after = interrupts_after
        .lines()
        .find(|l| l.contains("ttyS1"))
        .context("serial port IRQ (ttyS1) disappeared from /proc/interrupts")?;
    let count_after = sum_irq_count(serial_irq_after);
    tracing::info!(count_before, count_after, "serial IOAPIC interrupt counts");
    assert!(
        count_after > count_before,
        "serial (IOAPIC) interrupt count should increase after generating \
         serial traffic with interrupt remapping enabled: \
         before={count_before} after={count_after}"
    );

    Ok(())
}

/// Sum the per-CPU interrupt counts from a `/proc/interrupts` line.
///
/// A line looks like `" 3:   42    0   IR-IO-APIC   3-edge   ttyS1"`: the
/// leading token is the IRQ label and the trailing tokens are the chip and
/// device name, so only the numeric per-CPU columns in between are summed.
fn sum_irq_count(line: &str) -> u64 {
    line.split_whitespace()
        .skip(1)
        .map_while(|tok| tok.parse::<u64>().ok())
        .sum()
}

/// Verify that NVMe block devices are visible in the guest and exercise DMA
/// on the device whose PCI path falls in the given domain (segment).
async fn verify_nvme_dma_on_segment(
    sh: &pipette_client::shell::UnixShell<'_>,
    expected_count: usize,
    pci_domain: &str,
) -> anyhow::Result<()> {
    let block_devs = cmd!(sh, "ls /sys/block/").read().await?;
    let nvme_devs: Vec<&str> = block_devs
        .split_whitespace()
        .filter(|d| d.starts_with("nvme"))
        .collect();
    assert_eq!(
        nvme_devs.len(),
        expected_count,
        "expected {expected_count} NVMe block devices, found {}: {block_devs}",
        nvme_devs.len(),
    );

    // Find the NVMe device on the target PCI domain and exercise DMA.
    let domain_prefix = format!("{pci_domain}:");
    let mut target = None;
    for dev in &nvme_devs {
        let pci_path = cmd!(sh, "readlink -f /sys/block/{dev}/device")
            .read()
            .await?;
        if pci_path
            .split('/')
            .any(|seg| seg.starts_with(&domain_prefix))
        {
            target = Some(*dev);
            break;
        }
    }
    let target =
        target.unwrap_or_else(|| panic!("no NVMe device found on PCI domain {pci_domain}"));

    tracing::info!(target, pci_domain, "exercising DMA on NVMe device");
    let script = format!(
        "set -eu; dir=$(mktemp -d); \
         trap 'rm -f \"$dir/expected\" \"$dir/actual\"; rmdir \"$dir\"' EXIT; \
         dd if=/dev/urandom of=\"$dir/expected\" bs=4096 count=16; \
         dd if=\"$dir/expected\" of=/dev/{target} bs=4096 count=16 oflag=direct; \
         dd if=/dev/{target} of=\"$dir/actual\" bs=4096 count=16 iflag=direct; \
         cmp \"$dir/expected\" \"$dir/actual\""
    );
    cmd!(sh, "sh -c {script}").run().await?;

    Ok(())
}

/// Assert that the guest has a non-loopback interface for every expected MAC.
async fn verify_net_interfaces(
    sh: &pipette_client::shell::UnixShell<'_>,
    expected_macs: &[MacAddress],
) -> anyhow::Result<()> {
    let expected_mac_count = expected_macs.len();
    let expected_macs = expected_macs
        .iter()
        .copied()
        .collect::<std::collections::HashSet<_>>();
    assert_eq!(
        expected_macs.len(),
        expected_mac_count,
        "expected network interface MAC addresses must be unique"
    );

    let net_devs = cmd!(sh, "ls /sys/class/net/").read().await?;
    let net_count = net_devs.split_whitespace().filter(|d| *d != "lo").count();
    tracing::info!(%net_devs, net_count, "network devices");
    assert!(
        net_count >= expected_mac_count,
        "expected at least {} network interfaces, got {net_count}: {net_devs}",
        expected_mac_count
    );

    let guest_macs = cmd!(sh, "sh -c 'cat /sys/class/net/*/address'")
        .read()
        .await?
        .lines()
        .filter_map(|address| address.parse().ok())
        .collect::<std::collections::HashSet<MacAddress>>();
    tracing::info!(?guest_macs, "network interface MAC addresses");
    for expected_mac in &expected_macs {
        assert!(
            guest_macs.contains(expected_mac),
            "expected network interface with MAC {expected_mac}; found {guest_macs:?}"
        );
    }
    Ok(())
}

/// Boot Windows with VMBus entirely disabled.
///
/// Uses a prepped Windows image with NetKVM pre-installed and pipette
/// configured for TCP transport. Boots from PCIe NVMe, uses virtio-net +
/// consomme for TCP pipette communication.
#[openvmm_test(uefi_x64(vhd(windows_datacenter_core_2022_x64_no_vmbus_prepped)))]
async fn boot_no_vmbus_windows(config: PetriVmBuilder<OpenVmmPetriBackend>) -> anyhow::Result<()> {
    let (vm, agent) = config
        .with_no_vmbus()
        .with_boot_device_type(petri::BootDeviceType::PcieNvme)
        .with_default_boot_always_attempt(true)
        .modify_backend(|b| {
            b.with_pcie_root_topology(1, 1, 3)
                .with_tcp_pipette_nic("s0rc0rp2", PCIE_NIC_MAC_ADDRESSES[0])
        })
        .run()
        .await?;

    agent.power_off().await?;
    vm.wait_for_clean_teardown().await?;
    Ok(())
}

async fn verify_consomme_dhcp_windows(
    sh: &pipette_client::shell::WindowsShell<'_>,
    driver: &DefaultDriver,
) -> anyhow::Result<()> {
    // Wait for the NIC to get a DHCP address from consomme.
    // Consomme assigns 10.0.0.2 to the client.
    let mut timer = PolledTimer::new(driver);
    let mut found = false;
    for attempt in 0..30 {
        let ipconfig = cmd!(sh, "ipconfig").read().await?;
        if ipconfig.contains("10.0.0.2") {
            tracing::info!(attempt, "NIC got DHCP address");
            found = true;
            break;
        }
        tracing::debug!(attempt, "waiting for DHCP address...");
        timer.sleep(Duration::from_secs(2)).await;
    }
    assert!(found, "NIC did not get a DHCP address (expected 10.0.0.2)");

    // Verify we can ping the gateway. The first ping immediately after the NIC
    // gets its DHCP lease can time out while the guest network stack finishes
    // coming up (e.g. resolving the gateway's ARP entry), so retry until we get
    // a reply. `ping` exits non-zero when a request times out, so ignore the
    // status and inspect the output instead of failing the command outright.
    let mut pinged = false;
    for attempt in 0..5 {
        let ping_output = cmd!(sh, "ping -n 1 10.0.0.1")
            .ignore_status()
            .read()
            .await?;
        if ping_output.contains("Reply from 10.0.0.1") {
            tracing::info!(attempt, %ping_output, "ping output");
            pinged = true;
            break;
        }
        tracing::debug!(attempt, %ping_output, "waiting for gateway to respond to ping...");
        timer.sleep(Duration::from_secs(2)).await;
    }
    assert!(
        pinged,
        "ping to consomme gateway failed (no reply from 10.0.0.1)"
    );

    Ok(())
}

/// Boot Windows with a virtio-net NIC on PCIe, install the NetKVM driver
/// online via pipette, and verify the NIC gets a DHCP address from consomme.
///
/// This validates that our virtio-net emulation works with the upstream
/// virtio-win NetKVM driver on Windows.
#[openvmm_test(
    uefi_x64(vhd(windows_datacenter_core_2022_x64))[VIRTIO_WINDOWS_DRIVERS],
    uefi_aarch64(vhd(windows_11_enterprise_aarch64))[VIRTIO_WINDOWS_DRIVERS]
)]
async fn virtio_net_windows(
    config: PetriVmBuilder<OpenVmmPetriBackend>,
    (virtio_win,): (petri::ResolvedArtifact<VIRTIO_WINDOWS_DRIVERS>,),
    driver: DefaultDriver,
) -> anyhow::Result<()> {
    use openvmm_defs::config::{Aarch64TopologyConfig, ArchTopologyConfig, GicMsiConfig};
    use petri_artifacts_common::tags::MachineArch;

    let arm64 = config.arch() == MachineArch::Aarch64;
    let (driver_subdir, segment, port) = if arm64 {
        ("NetKVM/w11/ARM64", 1, "s1rc0rp0")
    } else {
        ("NetKVM/2k22/amd64", 0, "s0rc0rp0")
    };
    let driver_dir = virtio_win.get().join(driver_subdir);

    let (vm, agent) = config
        .modify_backend(move |b| {
            b.with_pcie_root_topology_at(segment, 1, 1, 1)
                .with_virtio_nic(port, PCIE_NIC_MAC_ADDRESSES[0])
                .with_custom_config(move |c| {
                    if arm64 {
                        // Windows reserves all 64 NIC MSI-X entries; the root port needs one more SPI.
                        c.processor_topology.arch =
                            Some(ArchTopologyConfig::Aarch64(Aarch64TopologyConfig {
                                gic_msi: GicMsiConfig::V2m {
                                    spi_count: Some(65),
                                },
                                ..Default::default()
                            }));
                    }
                })
        })
        .run()
        .await?;

    let sh = agent.windows_shell();

    // Create the driver directory in the guest
    cmd!(sh, "cmd.exe /c mkdir C:\\drivers").run().await?;

    // Push driver files into the guest
    let driver_files = [
        "netkvm.cat",
        "netkvm.inf",
        "netkvm.sys",
        "netkvmco.exe",
        "netkvmp.exe",
    ];
    for filename in &driver_files {
        let local_path = driver_dir.join(filename);
        let file = fs_err::File::open(&local_path)?;
        let guest_path = format!("C:/drivers/{filename}");
        agent
            .write_file(&guest_path, futures::io::AllowStdIo::new(file))
            .await
            .with_context(|| format!("failed to write {guest_path}"))?;
    }

    // Install the driver
    let output = cmd!(sh, "pnputil.exe /add-driver C:/drivers/netkvm.inf /install")
        .read()
        .await?;
    tracing::info!(%output, "pnputil output");

    verify_consomme_dhcp_windows(&sh, &driver).await?;

    agent.power_off().await?;
    vm.wait_for_clean_teardown().await?;
    Ok(())
}

/// Boot Windows with a virtio-net NIC on PCIe, enable kernel network debugging
/// (KDNET) over that NIC via `bcdedit`, reboot, and verify that the Microsoft
/// Kernel Debug Network Adapter appears and can send and receive packets.
///
/// When KDNET binds a NIC, the physical device is claimed by the in-box virtio
/// KDNET transport before the OS driver loads, and `kdnic.sys` exposes a shared
/// "Microsoft Kernel Debug Network Adapter" to the OS so that normal networking
/// continues to work alongside the debugger. This validates that our virtio-net
/// emulation works with the Windows in-box KDNET virtio transport. WinDbg
/// connectivity itself is intentionally not exercised.
///
/// Uses Windows Server 2025: the `FORCEHVTONOTSHAREDEBUGDEVICE` load option that
/// steers KDNET onto the PCI device (rather than the Hyper-V synthetic debug
/// NIC) was added to winload in mid-2021, right at the Server 2022 (20348) fork
/// boundary, and is not reliably present there.
#[vmm_test_with(
    openvmm,
    requires(windows_partition_reset),
    configs(uefi_x64(vhd(windows_datacenter_core_2025_x64)))
)]
async fn virtio_net_kdnet_windows(
    config: PetriVmBuilder<OpenVmmPetriBackend>,
    _: (),
    driver: DefaultDriver,
) -> anyhow::Result<()> {
    let (mut vm, agent) = config
        .modify_backend(|b| {
            b.with_pcie_root_topology(1, 1, 1)
                .with_virtio_nic("s0rc0rp0", PCIE_NIC_MAC_ADDRESSES[0])
        })
        .run()
        .await?;

    let sh = agent.windows_shell();

    // The virtio-net device should be present on the PCI bus even
    // though no OS driver is installed for it.
    let devs = parse_guest_pci_devices(OsFlavor::Windows, &agent).await?;
    tracing::info!(?devs, "guest PCI devices");
    assert!(
        devs.iter()
            .any(|d| d.vendor_id == 0x1af4 && d.device_id == 0x1041),
        "virtio-net device (VEN_1AF4 DEV_1041) not found on PCI bus"
    );

    // Determine the virtio-net device's PCI bus/device/function so KDNET's
    // `busparams` can point at it. The `cmd!` macro treats `{`/`}` as
    // interpolation, so the PowerShell (which needs braces) is written to a
    // script file in the guest and executed from there.
    const BUSPARAMS_SCRIPT: &str = concat!(
        "$ErrorActionPreference = 'Stop'\r\n",
        "$d = Get-PnpDevice -PresentOnly | Where-Object { $_.InstanceId -like 'PCI\\VEN_1AF4&DEV_1041*' } | Select-Object -First 1\r\n",
        "if ($null -eq $d) { throw 'virtio-net device not found' }\r\n",
        "$bus  = (Get-PnpDeviceProperty -InstanceId $d.InstanceId -KeyName 'DEVPKEY_Device_BusNumber').Data\r\n",
        "$addr = (Get-PnpDeviceProperty -InstanceId $d.InstanceId -KeyName 'DEVPKEY_Device_Address').Data\r\n",
        "Write-Output ('{0}.{1}.{2}' -f $bus, ($addr -shr 16), ($addr -band 0xffff))\r\n",
    );
    let script_path = "C:/get_kdnet_busparams.ps1";
    agent
        .write_file(
            script_path,
            futures::io::Cursor::new(BUSPARAMS_SCRIPT.as_bytes().to_vec()),
        )
        .await
        .context("failed to write busparams script")?;

    let busparams = cmd!(
        sh,
        "powershell.exe -NoProfile -ExecutionPolicy Bypass -File {script_path}"
    )
    .read()
    .await?;
    let busparams = busparams.trim();
    tracing::info!(busparams, "virtio-net KDNET busparams");

    // Enable KDNET over the virtio-net device. The debugger host IP is set to
    // the consomme gateway (10.0.0.1); no debugger is actually connected.
    cmd!(
        sh,
        "bcdedit.exe /dbgsettings net hostip:10.0.0.1 port:50000 key:1.2.3.4 busparams:{busparams}"
    )
    .run()
    .await?;
    cmd!(sh, "bcdedit.exe /debug on").run().await?;

    // OpenVMM exposes Hyper-V enlightenments, so by default the Windows boot
    // loader routes network kernel debugging to the synthetic VMBus debug NIC
    // and ignores `busparams` entirely (see BlBdInitializeDeviceDescriptorEx:
    // when a hypervisor is detected it overrides the debug device to
    // PCI_VID_MSHV_SYNTH_NET and marks it Configured). The
    // `FORCEHVTONOTSHAREDEBUGDEVICE` load option sets ForceNonShared, which
    // skips that override and forces KDNET to use the PCI device named by
    // `busparams` — i.e. our virtio-net NIC. Without a bcd id, `/set` targets
    // the current OS boot entry.
    cmd!(
        sh,
        "bcdedit.exe /set loadoptions FORCEHVTONOTSHAREDEBUGDEVICE"
    )
    .run()
    .await?;

    // Reboot so KDNET binds the NIC on the next boot, then reconnect to pipette
    // (which runs over VMBus, independent of the virtio NIC).
    agent.reboot().await?;
    let agent = vm.wait_for_reset().await?;
    let sh = agent.windows_shell();

    // Confirm KDNET is configured for NET debugging.
    let dbgsettings = cmd!(sh, "bcdedit.exe /dbgsettings").read().await?;
    tracing::info!(%dbgsettings, "bcdedit dbgsettings after reboot");
    assert!(
        dbgsettings.to_lowercase().contains("net"),
        "expected NET debug type in dbgsettings: {dbgsettings}"
    );

    // Verify that DHCP eventually completes and gets connectivity.
    verify_consomme_dhcp_windows(&sh, &driver).await?;

    // The Microsoft Kernel Debug Network Adapter (kdnic) should now be present
    // and, once DHCP completes, obtain the consomme client address (10.0.0.2).
    // `ipconfig /all` reports both the adapter description and its address.
    let ipconfig = cmd!(sh, "ipconfig /all").read().await?;
    assert!(ipconfig.contains("Kernel Debug Network Adapter"));
    assert!(ipconfig.contains("10.0.0.2"));

    agent.power_off().await?;
    vm.wait_for_clean_teardown().await?;
    Ok(())
}
