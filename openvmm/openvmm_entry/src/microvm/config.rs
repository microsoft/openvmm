// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! MicroVM parts of the VM configuration built from the command line.

use super::MicrovmResources;
use super::MicrovmRestore;
use super::console::ConsoleEndpoint;
use super::console::effective_microvm_console;
use super::console::effective_microvm_control_console;
use super::console::microvm_console_attachments_share_endpoint;
use super::console::microvm_console_disconnect_policy;
use super::console::microvm_console_socket_cleanup;
use super::console::microvm_control_broker_config;
use super::console::validate_microvm_console_attachment_namespace;
use super::filesystem::EffectiveMicrovmFilesystem;
use super::filesystem::MicrovmFilesystemRequest;
use super::filesystem::effective_microvm_filesystem;
use super::network::EffectiveMicrovmNetwork;
use super::network::effective_microvm_network;
use super::network::microvm_ingress;
use super::network::microvm_network_endpoint;
use super::network::microvm_restore_network;
use super::output::MicrovmOutputDrain;
use super::output::OutputCompletion;
use super::output::RelayDrain;
use super::output::spawn_drainable_output;
use super::output::spawn_output;
use super::restore::fresh_microvm_generation_id;
use crate::ConsoleState;
use crate::Options;
use crate::cli_args;
use crate::cli_args::SerialConfigCli;
use crate::cli_args::VirtioBusCli;
use crate::cli_args::microvm::MachineProfileCli;
use crate::serial_io;
use crate::storage_builder::StorageBuilder;
use anyhow::Context;
use anyhow::bail;
use chipset_resources::microvm::MicrovmPortbHandle;
use chipset_resources::microvm::MicrovmShutdownHandle;
use chipset_resources::microvm::MicrovmSnapshotRequestHandle;
use futures::AsyncReadExt;
use net_backend_resources::consomme::static_ipv4::StaticIpv4Config;
use openvmm_defs::config::Config;
use openvmm_defs::config::DeviceVtl;
use openvmm_defs::config::LoadMode;
use openvmm_defs::microvm::MachineProfile;
use openvmm_defs::microvm::MicrovmSandboxBlockRole;
use openvmm_defs::microvm::build_microvm_command_line;
use openvmm_defs::microvm::build_microvm_control_command_line;
use pal_async::DefaultDriver;
use serial_core::resources::DisconnectedSerialBackendHandle;
use std::cell::RefCell;
use std::path::PathBuf;
use std::time::Duration;
use virtio_resources::console::attachment::VirtioConsoleDisconnectPolicy;
use virtio_resources::console::control::VirtioControlConsoleBrokerConfig;
use vm_manifest_builder::MachineArch;
use vm_resource::IntoResource;
use vm_resource::Resource;
use vm_resource::ResourceId;
use vm_resource::kind::SerialBackendHandle;
use vm_resource::kind::VirtioDeviceHandle;
use vmgs_resources::VmgsResource;
use vmotherboard::ChipsetDeviceHandle;

/// MicroVM state computed while building a VM configuration from the command
/// line, or from a management RPC request that the server converts to the
/// command line's options. All methods are no-ops for the standard machine
/// profile.
pub(crate) struct MicrovmConfigBuilder<'a> {
    opt: &'a Options,
    restore: &'a MicrovmRestore,
    active: bool,
    network: Option<EffectiveMicrovmNetwork>,
    filesystem: Option<EffectiveMicrovmFilesystem>,
    gateway_dns: Option<std::net::IpAddr>,
    console: Option<ConsoleEndpoint>,
    control_console: Option<ConsoleEndpoint>,
    control_broker_config: Option<VirtioControlConsoleBrokerConfig>,
    control_console_backend: Option<Resource<SerialBackendHandle>>,
    portb: Option<PortbHost>,
    /// The drain of the boot console's relay to the terminal.
    console_relay: Option<RelayDrain>,
    resources: MicrovmResources,
}

/// The host side of portb.
enum PortbHost {
    /// The terminal or stderr, with the completion of its output relay.
    Terminal(Resource<SerialBackendHandle>, OutputCompletion),
    /// The serial port 0 endpoint of a management RPC request, if it has one.
    #[cfg(any(feature = "ttrpc", feature = "grpc"))]
    Endpoint(Option<Resource<SerialBackendHandle>>),
}

impl<'a> MicrovmConfigBuilder<'a> {
    /// Validates the microVM options and resolves the effective network,
    /// filesystem, and console attachments.
    pub(crate) fn new(opt: &'a Options, restore: &'a MicrovmRestore) -> anyhow::Result<Self> {
        let active = opt.machine == MachineProfileCli::Microvm;
        let restore_machine_contract = restore.machine_contract.as_ref();
        if let Some(contract) = restore_machine_contract {
            openvmm_helpers::snapshot::microvm::validate_supported_microvm_contract(contract)?;
        }
        opt.validate_microvm_options()?;
        let network = if active {
            effective_microvm_network(opt, restore_machine_contract)?
        } else {
            None
        };
        let filesystem = if active {
            effective_microvm_filesystem(
                MicrovmFilesystemRequest::from_options(opt),
                super::filesystem::MicrovmFilesystemPolicyPaths {
                    denied: &opt.microvm.microvm_mount_deny,
                    allowed: &opt.microvm.microvm_mount_allow,
                    writable: &opt.microvm.microvm_mount_write,
                },
                opt.microvm.microvm_mount_owner.map_or(
                    openvmm_defs::microvm::MicrovmFilesystemOwner::Vmm,
                    Into::into,
                ),
                restore_machine_contract,
            )?
        } else {
            None
        };
        if opt.microvm.snapshot_destination.is_some()
            && let Some(filesystem) = &filesystem
        {
            tracing::warn!(
                stable_id = filesystem.attachment.stable_id,
                access_mode = filesystem.config.access.as_str(),
                "microVM snapshot excludes live host filesystem contents; restore revalidates the external directory and may fail after host changes"
            );
        }
        let gateway_dns = network
            .as_ref()
            .and_then(|network| network.policy.gateway_dns_server());

        if active
            && (opt.com1.is_some()
                || opt.com2.is_some()
                || opt.com3.is_some()
                || opt.com4.is_some()
                || opt.vmbus_com1_serial.is_some()
                || opt.vmbus_com2_serial.is_some()
                || opt.debugcon.is_some())
        {
            bail!("microVM does not expose UART, debugcon, or VMBus serial");
        }

        let console = if active {
            effective_microvm_console(opt.virtio_console.as_ref(), restore_machine_contract)?
        } else {
            None
        };
        let control_console = if active {
            effective_microvm_control_console(
                opt.microvm.microvm_control_console.as_ref(),
                restore_machine_contract,
            )?
        } else {
            None
        };
        opt.validate_control_stdin_console(console.as_ref().map(|(config, _, _)| config))?;
        let control_broker_config = control_console
            .as_ref()
            .map(|(endpoint, _, _)| microvm_control_broker_config(opt, endpoint))
            .transpose()?;
        anyhow::ensure!(
            control_console.is_none() || console.is_some(),
            "microVM control console requires the boot virtio-console"
        );
        if let (Some((_, _, boot)), Some((_, _, control))) = (&console, &control_console)
            && control.identity_kind != "disconnected"
        {
            anyhow::ensure!(
                !microvm_console_attachments_share_endpoint(boot, control),
                "microVM boot and control consoles require distinct endpoints"
            );
        }
        if let Some((_, _, attachment)) = &console
            && let Some(snapshot_dir) = opt
                .restore_snapshot
                .as_deref()
                .or(opt.microvm.snapshot_destination.as_deref())
        {
            validate_microvm_console_attachment_namespace(attachment, snapshot_dir)?;
        }
        if let Some((_, _, attachment)) = &control_console
            && let Some(snapshot_dir) = opt
                .restore_snapshot
                .as_deref()
                .or(opt.microvm.snapshot_destination.as_deref())
        {
            validate_microvm_console_attachment_namespace(attachment, snapshot_dir)?;
        }

        let resources = MicrovmResources {
            console_attachment: console
                .as_ref()
                .map(|(_, _, attachment)| attachment.clone()),
            control_console_attachment: control_console
                .as_ref()
                .map(|(_, _, attachment)| attachment.clone()),
            network_attachment: network.as_ref().map(|network| network.attachment.clone()),
            egress_policy: network
                .as_ref()
                .map(|network| network.contract_policy.clone()),
            filesystem: filesystem
                .as_ref()
                .map(|filesystem| super::MicrovmFilesystemHost {
                    attachment: filesystem.attachment.clone(),
                    root_path: PathBuf::from(&filesystem.root_path),
                    children: filesystem
                        .children
                        .iter()
                        .map(|(root_path, attachment)| {
                            (PathBuf::from(root_path), attachment.clone())
                        })
                        .collect(),
                }),
            ..Default::default()
        };

        Ok(Self {
            opt,
            restore,
            active,
            network,
            filesystem,
            gateway_dns,
            console,
            control_console,
            control_broker_config,
            control_console_backend: None,
            portb: None,
            console_relay: None,
            resources,
        })
    }

    /// Returns whether the microVM machine profile is selected.
    pub(crate) fn is_active(&self) -> bool {
        self.active
    }

    /// Returns the backend used for `--com1` when it is not specified.
    pub(crate) fn default_com1_backend(&self) -> SerialConfigCli {
        if self.active {
            SerialConfigCli::None
        } else {
            SerialConfigCli::Console
        }
    }

    /// Connects the host side of the portb console (`hvc0`), which takes no
    /// host input.
    ///
    /// When the boot virtio-console does not own the terminal, portb does: it
    /// writes to stdout, and OpenVMM discards keystrokes until Ctrl-Q opens
    /// the REPL. This must run before the other serial devices, which would
    /// otherwise take the terminal.
    pub(crate) fn setup_portb(
        &mut self,
        console_state: &RefCell<Option<ConsoleState<'static>>>,
        serial_driver: &DefaultDriver,
    ) -> anyhow::Result<()> {
        if !self.active {
            return Ok(());
        }
        let backend = if self.opt.microvm.microvm_control_auth_stdin
            || self
                .console
                .as_ref()
                .is_some_and(|(config, _, _)| matches!(config, SerialConfigCli::Console))
        {
            SerialConfigCli::Stderr
        } else {
            SerialConfigCli::Console
        };
        let (backend, output, _) = setup_host_console(
            "microvm-portb",
            backend,
            "hvc0",
            false,
            console_state,
            serial_driver,
        )?;
        self.portb = Some(PortbHost::Terminal(backend, output));
        Ok(())
    }

    /// Connects the host side of portb to `endpoint`, the serial port 0
    /// endpoint of a management RPC request, instead of the terminal, or
    /// leaves portb disconnected without one. Only a connected endpoint has
    /// output to drain.
    #[cfg(any(feature = "ttrpc", feature = "grpc"))]
    pub(crate) fn set_portb_endpoint(&mut self, endpoint: Option<Resource<SerialBackendHandle>>) {
        if self.active {
            self.portb = Some(PortbHost::Endpoint(endpoint));
        }
    }

    /// Connects the host side of the boot virtio-console and the dedicated
    /// control console, returning the boot console backend.
    pub(crate) fn setup_virtio_consoles(
        &mut self,
        console_state: &RefCell<Option<ConsoleState<'static>>>,
        serial_driver: &DefaultDriver,
    ) -> anyhow::Result<Option<Resource<SerialBackendHandle>>> {
        let virtio_console_backend = if let Some(serial_cfg) =
            self.console.as_ref().map(|(config, _, _)| config.clone())
        {
            match serial_cfg {
                SerialConfigCli::Pipe(path) => {
                    let backend = serial_io::connect::bind_serial_without_cleanup(&path)
                        .with_context(|| {
                            format!(
                                "failed to bind microVM virtio console listener {}",
                                path.display()
                            )
                        })?;
                    self.resources.console_socket_cleanup = microvm_console_socket_cleanup(path)?;
                    Some(backend)
                }
                SerialConfigCli::ConnectPipe(path) => Some(
                    serial_io::connect::connect_serial_with_timeout(
                        &path,
                        Duration::from_millis(
                            openvmm_defs::microvm::MICROVM_CONSOLE_RECONNECT_TIMEOUT_MS,
                        ),
                    )
                    .with_context(|| {
                        format!(
                            "failed to reconnect microVM virtio console client {}",
                            path.display()
                        )
                    })?,
                ),
                SerialConfigCli::Console => {
                    let (backend, _, relay) = setup_host_console(
                        "virtio-console",
                        SerialConfigCli::Console,
                        "hvc1",
                        true,
                        console_state,
                        serial_driver,
                    )?;
                    self.console_relay = relay;
                    Some(backend)
                }
                SerialConfigCli::None => Some(DisconnectedSerialBackendHandle.into_resource()),
                _ => unreachable!("microVM console backend was validated as an attachment"),
            }
        } else {
            None
        };
        if let Some(serial_cfg) = self
            .control_console
            .as_ref()
            .map(|(config, _, _)| config.clone())
        {
            self.control_console_backend = match serial_cfg {
                SerialConfigCli::Pipe(path) => {
                    let backend =
                        serial_io::microvm::bind_control_serial(&path).with_context(|| {
                            format!(
                                "failed to bind microVM control console listener {}",
                                path.display()
                            )
                        })?;
                    self.resources.control_console_socket_cleanup =
                        microvm_console_socket_cleanup(path)?;
                    Some(backend)
                }
                SerialConfigCli::None => Some(DisconnectedSerialBackendHandle.into_resource()),
                _ => unreachable!("microVM control console backend was validated"),
            };
        }
        Ok(virtio_console_backend)
    }

    /// Adds the fixed-role sandbox block devices, with a direct-claimed
    /// restore's paired scratch and a platform restore's absent fresh scratch.
    pub(crate) async fn add_sandbox_blocks(
        &self,
        storage: &mut StorageBuilder,
    ) -> anyhow::Result<()> {
        let opt = self.opt;
        for block in &opt.microvm.microvm_sandbox_block {
            let disk = &block.disk;
            anyhow::ensure!(
                disk.vtl == DeviceVtl::Vtl0
                    && !disk.is_dvd
                    && disk.underhill.is_none()
                    && disk.pcie_port.is_none()
                    && disk.num_queues.is_none()
                    && disk.controller.is_none()
                    && disk.nsid.is_none()
                    && disk.lun.is_none()
                    && disk.relay.is_none(),
                "--microvm-sandbox-block accepts only a plain VTL0 disk backend"
            );
            storage
                .add_microvm_sandbox_block(
                    block.role,
                    &disk.kind,
                    disk.read_only,
                    opt.microvm.snapshot_destination.is_some() || opt.restore_snapshot.is_some(),
                    self.restore
                        .distro_capacity
                        .filter(|_| block.role == MicrovmSandboxBlockRole::Distro),
                )
                .await?;
        }
        if let Some((file, path)) = &self.restore.claimed_scratch {
            let file = file
                .try_clone()
                .context("failed to duplicate the claimed scratch handle")?;
            storage.add_microvm_claimed_scratch(file, path)?;
        }
        if let Some(geometry) = self.restore.absent_scratch {
            storage.add_microvm_absent_scratch(geometry);
        }
        Ok(())
    }

    /// Adds the portb, shutdown, and snapshot-request chipset devices.
    pub(crate) fn add_chipset_devices(
        &mut self,
        chipset_devices: &mut Vec<ChipsetDeviceHandle>,
    ) -> anyhow::Result<()> {
        let (io, output_drain) = match self.portb.take() {
            None => return Ok(()),
            Some(PortbHost::Terminal(io, output_completion)) => {
                let (drain, output_drain) =
                    MicrovmOutputDrain::new(Some(output_completion), self.console_relay.take());
                self.resources.output_drain = Some(drain);
                (io, Some(output_drain))
            }
            #[cfg(any(feature = "ttrpc", feature = "grpc"))]
            Some(PortbHost::Endpoint(Some(io))) => {
                let (drain, output_drain) = MicrovmOutputDrain::new(None, None);
                self.resources.output_drain = Some(drain);
                (io, Some(output_drain))
            }
            #[cfg(any(feature = "ttrpc", feature = "grpc"))]
            Some(PortbHost::Endpoint(None)) => {
                (DisconnectedSerialBackendHandle.into_resource(), None)
            }
        };
        let opt = self.opt;
        let (generation_id, time_abi_restore) = if self.restore.machine_contract.is_some() {
            let network = if self.restore.network_settings {
                let network = self
                    .network
                    .as_ref()
                    .context("a restore that replaces the network policy requires a NIC")?;
                Some(microvm_restore_network(&network.policy))
            } else {
                None
            };
            let (generation_id, base) = self
                .restore
                .time_abi_restore_packet(opt.microvm.restore_processors, network)?;
            (
                generation_id,
                Some(self.resources.time_abi_restore_packet(base)),
            )
        } else {
            (fresh_microvm_generation_id()?, None)
        };
        let hooks = time_abi_test_hooks(opt)?;
        let time_abi = super::time_abi_chipset(chipset_devices, &hooks, time_abi_restore);
        chipset_devices.push(ChipsetDeviceHandle {
            name: MicrovmPortbHandle::ID.to_owned(),
            resource: MicrovmPortbHandle {
                io,
                generation_id,
                output_drain,
                time_abi,
            }
            .into_resource(),
        });
        chipset_devices.push(ChipsetDeviceHandle {
            name: MicrovmShutdownHandle::ID.to_owned(),
            resource: MicrovmShutdownHandle.into_resource(),
        });
        chipset_devices.push(ChipsetDeviceHandle {
            name: MicrovmSnapshotRequestHandle::ID.to_owned(),
            resource: {
                let (notify, requests) = mesh::channel();
                self.resources.snapshot_requests = Some(requests);
                MicrovmSnapshotRequestHandle {
                    notify: Some(notify),
                }
                .into_resource()
            },
        });
        Ok(())
    }

    /// Returns the MP-table Linux load mode of the microVM profile.
    pub(crate) fn load_mode(&self, arch: MachineArch) -> anyhow::Result<Option<LoadMode>> {
        if !self.active {
            return Ok(None);
        }
        let opt = self.opt;
        if arch != MachineArch::X86_64 {
            bail!("the microVM profile requires an x86-64 guest");
        }
        if opt.igvm.is_some() || opt.pcat || opt.uefi.is_some() {
            bail!("the microVM profile requires Linux direct boot");
        }

        let (kernel, initrd, cmdline) = if let Some(contract) = &self.restore.machine_contract {
            (
                tempfile::tempfile().context("failed to create inert restore kernel handle")?,
                None,
                contract.effective_command_line.clone(),
            )
        } else {
            let kernel = fs_err::File::open(
                (opt.kernel.0)
                    .as_ref()
                    .context("must provide a Linux kernel when using --machine microvm")?,
            )
            .context("failed to open Linux kernel")?;
            let initrd = (opt.initrd.0)
                .as_ref()
                .map(fs_err::File::open)
                .transpose()
                .context("failed to open Linux initrd")?;
            (
                kernel.into(),
                initrd.map(Into::into),
                build_effective_microvm_command_line(
                    &opt.cmdline,
                    opt.processors,
                    self.console.is_some(),
                    self.control_console.is_some(),
                    opt.microvm.microvm_workload_identity,
                    opt.microvm.microvm_lifecycle,
                )?,
            )
        };

        Ok(Some(LoadMode::Linux {
            kernel,
            initrd,
            cmdline,
            enable_serial: false,
            isolation: openvmm_defs::config::LinuxIsolationConfig::None,
            boot_mode: openvmm_defs::config::LinuxDirectBootMode::MpTable,
            smbios: Box::default(),
        }))
    }

    /// Rejects VMGS before the standard VMGS resource is opened.
    pub(crate) fn validate_vmgs(&self) -> anyhow::Result<()> {
        if self.active && self.opt.vmgs.is_some() {
            bail!("microVM does not support VMGS");
        }
        Ok(())
    }

    /// Drops the default VMGS resource, which the microVM does not expose.
    pub(crate) fn filter_vmgs(&self, vmgs: &mut Option<VmgsResource>) {
        if self.active {
            *vmgs = None;
        }
    }

    /// Adds the fixed-slot virtio-net and virtio-fs devices.
    pub(crate) fn add_virtio_devices(
        &mut self,
        add_virtio_device: &mut impl FnMut(VirtioBusCli, Resource<VirtioDeviceHandle>),
    ) -> anyhow::Result<()> {
        if let Some(network) = self.network.as_ref() {
            let config = &network.config;
            let endpoint = microvm_network_endpoint(
                config,
                &network.policy,
                &self.opt.microvm.host_loopback_forward,
                self.opt.microvm_private_network_ingress(),
            )?;
            add_virtio_device(
                VirtioBusCli::Mmio,
                virtio_resources::net::VirtioNetHandle {
                    max_queues: Some(1),
                    enable_rx_gso: false,
                    mac_address: config.guest_mac,
                    endpoint,
                    egress_policy: Some(network.policy.clone()),
                    save_restore: true,
                    static_ipv4: Some(StaticIpv4Config {
                        guest_ipv4: config.guest_ipv4,
                        prefix_length: config.prefix_length,
                        gateway_ipv4: config.derived_gateway_ipv4,
                        gateway_mac: config.gateway_mac,
                    }),
                    effective_features: Some(openvmm_defs::microvm::MICROVM_VIRTIO_NET_FEATURES),
                }
                .into_resource(),
            );
        }

        if self.active {
            let slot = &openvmm_defs::microvm::MICROVM_FILESYSTEM_SLOTS[0];
            let (fs, profile) = match &self.filesystem {
                Some(filesystem) if filesystem.config.is_aggregate() => (
                    virtio_resources::fs::VirtioFsBackend::Aggregate {
                        children: filesystem
                            .config
                            .children
                            .iter()
                            .zip(&filesystem.children)
                            .map(|(child, (root_path, _))| {
                                virtio_resources::fs::VirtioFsAggregateChild {
                                    name: child.name.clone(),
                                    root_path: root_path.clone(),
                                    mount_options: String::new(),
                                }
                            })
                            .collect(),
                    },
                    virtio_resources::fs::microvm::VirtioFsProfile::MicrovmAggregate {
                        stable_id: slot.stable_id.to_owned(),
                        children: filesystem
                            .config
                            .children
                            .iter()
                            .zip(&filesystem.children)
                            .map(|(child, (_, attachment))| {
                                virtio_resources::fs::microvm::MicrovmAggregateChild {
                                    name: child.name.clone(),
                                    kind: aggregate_child_kind(child.kind),
                                    root_identity: attachment.identity.clone(),
                                    read_only: child.access.is_read_only(),
                                    denied_paths: child.denied_paths.clone(),
                                    allowed_paths: child.allowed_paths.clone(),
                                    writable_paths: child.writable_paths.clone(),
                                }
                            })
                            .collect(),
                        caller_identity: filesystem.config.owner.is_caller(),
                    },
                ),
                Some(filesystem) => (
                    virtio_resources::fs::VirtioFsBackend::HostFs {
                        root_path: filesystem.root_path.clone(),
                        mount_options: String::new(),
                        windows_options: None,
                    },
                    virtio_resources::fs::microvm::VirtioFsProfile::Microvm {
                        stable_id: slot.stable_id.to_owned(),
                        root_identity: filesystem.attachment.identity.clone(),
                        read_only: filesystem.config.access.is_read_only(),
                        denied_paths: filesystem.config.denied_paths.clone(),
                        allowed_paths: filesystem.config.allowed_paths.clone(),
                        writable_paths: filesystem.config.writable_paths.clone(),
                        caller_identity: filesystem.config.owner.is_caller(),
                    },
                ),
                None => (
                    virtio_resources::fs::VirtioFsBackend::Dormant,
                    virtio_resources::fs::microvm::VirtioFsProfile::MicrovmDormant {
                        stable_id: slot.stable_id.to_owned(),
                    },
                ),
            };
            add_virtio_device(
                VirtioBusCli::Mmio,
                virtio_resources::fs::VirtioFsHandle {
                    tag: slot.tag.to_owned(),
                    fs,
                    profile,
                }
                .into_resource(),
            );
        }
        Ok(())
    }

    /// Builds the boot virtio-console device handle.
    pub(crate) fn virtio_console_handle(
        &self,
        backend: Resource<SerialBackendHandle>,
    ) -> virtio_resources::console::VirtioConsoleHandle {
        virtio_resources::console::VirtioConsoleHandle {
            backend,
            disconnect_policy: if self.active {
                self.console.as_ref().map_or(
                    VirtioConsoleDisconnectPolicy::Retain,
                    |(_, attachment, _)| microvm_console_disconnect_policy(attachment),
                )
            } else {
                VirtioConsoleDisconnectPolicy::Discard
            },
            attachment: self
                .console
                .as_ref()
                .map(|(_, attachment, _)| attachment.clone()),
        }
    }

    /// Adds the dedicated control virtio-console device.
    pub(crate) fn add_control_console(
        &mut self,
        add_virtio_device: &mut impl FnMut(VirtioBusCli, Resource<VirtioDeviceHandle>),
    ) -> anyhow::Result<()> {
        if let Some(backend) = self.control_console_backend.take() {
            let broker_config = self.control_broker_config.take().context(
                "control-console backend is missing broker authentication configuration",
            )?;
            let resource: Resource<VirtioDeviceHandle> =
                virtio_resources::console::control::VirtioControlConsoleHandle {
                    backend,
                    broker_config,
                    attachment: self
                        .control_console
                        .as_ref()
                        .map(|(_, attachment, _)| attachment.clone()),
                }
                .into_resource();
            add_virtio_device(VirtioBusCli::Mmio, resource);
        }
        Ok(())
    }

    /// Completes the microVM configuration after the storage devices have been
    /// added, and validates the machine contract of every profile. `resources`
    /// holds the snapshot sources of the sandbox blocks, which the storage
    /// builder added, and receives the rest of the microVM's host resources.
    pub(crate) fn finish(
        mut self,
        cfg: &mut Config,
        resources: &mut MicrovmResources,
    ) -> anyhow::Result<()> {
        let opt = self.opt;
        let restore_machine_contract = self.restore.machine_contract.as_ref();
        if self.active {
            cfg.processor_topology.vps_per_socket = Some(opt.processors);
            cfg.processor_topology.enable_smt = Some(false);
            #[cfg(guest_arch = "x86_64")]
            {
                cfg.processor_topology.arch = Some(openvmm_defs::config::ArchTopologyConfig::X86(
                    openvmm_defs::config::X86TopologyConfig {
                        apic_id_offset: 0,
                        x2apic: openvmm_defs::config::X2ApicConfig::Unsupported,
                    },
                ));
            }
        }
        cfg.microvm.network = self.network.as_ref().map(|network| network.config.clone());
        let microvm_filesystems = self
            .filesystem
            .iter()
            .map(|filesystem| filesystem.config.clone())
            .collect::<Vec<_>>();
        cfg.microvm.filesystem_bootstrap = restore_machine_contract
            .map(|contract| contract.microvm_filesystem.is_some())
            .unwrap_or_else(|| !microvm_filesystems.is_empty());
        cfg.microvm.filesystems = microvm_filesystems;
        cfg.microvm.memory_capacity = restore_machine_contract
            .and_then(|contract| {
                (contract.memory_expansion_version != 0).then_some(contract.memory_capacity_bytes)
            })
            .or(opt.microvm.memory_capacity.map(|capacity| capacity.0));
        cfg.microvm.snapshot_memory_ranges = restore_machine_contract
            .filter(|contract| contract.memory_expansion_version != 0)
            .map(|contract| {
                contract
                    .memory_ranges
                    .iter()
                    .map(|range| {
                        memory_range::MemoryRange::new(
                            range.gpa_start..range.gpa_start + range.length,
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();
        cfg.microvm.restore_memory_ranges = self
            .restore
            .memory_ranges
            .iter()
            .map(|range| {
                memory_range::MemoryRange::new(range.gpa_start..range.gpa_start + range.length)
            })
            .collect();
        if cfg.machine_profile == MachineProfile::Microvm {
            let hooks = time_abi_test_hooks(opt)?;
            if hooks.active() {
                tracing::warn!(?hooks, "time ABI test hooks are active");
            }
            let requested_profile = opt.microvm.cpu_profile.as_deref().unwrap_or("auto");
            let (cpu_profile, generation) = match self.restore.time_abi_records() {
                // The controller's restore preflight checks the requested
                // profile against the snapshot's.
                Some((time, record)) => {
                    (record.id.clone(), time.capture_generation.saturating_add(1))
                }
                None => (requested_profile.to_owned(), 0),
            };
            cfg.microvm.time_abi = Some(openvmm_defs::time_abi::TimeAbiParameters {
                cpu_profile,
                generation,
                hooks,
                reference_time: opt.microvm.x_time_abi_reftime,
            });
        } else {
            anyhow::ensure!(
                opt.microvm.cpu_profile.is_none()
                    && opt.microvm.x_time_abi_test_hook.is_empty()
                    && !opt.microvm.x_time_abi_verify
                    && !opt.microvm.x_time_abi_reftime,
                "--cpu-profile, --x-time-abi-test-hook, --x-time-abi-verify, and --x-time-abi-reftime require the microVM machine profile"
            );
        }

        let requested_hypervisor = opt
            .hypervisor
            .as_deref()
            .and_then(|spec| spec.split(':').next());
        if cfg.machine_profile == MachineProfile::Microvm && restore_machine_contract.is_none() {
            let cmdline = match &mut cfg.load_mode {
                LoadMode::Linux {
                    cmdline,
                    boot_mode: openvmm_defs::config::LinuxDirectBootMode::MpTable,
                    ..
                } => cmdline,
                _ => {
                    unreachable!("microVM configuration was constructed with a supported load mode")
                }
            };
            let has_console = cfg
                .virtio_devices
                .iter()
                .any(|(_, device)| device.id() == "virtio-console");
            let has_control_console = cfg.virtio_devices.iter().any(|(_, device)| {
                device.id() == openvmm_defs::microvm::MICROVM_VIRTIO_CONTROL_CONSOLE_ID
            });
            let ingress = self
                .network
                .as_ref()
                .and_then(|network| microvm_ingress(&network.policy));
            let network = cfg
                .microvm
                .network
                .as_ref()
                .map(|network| (network, self.gateway_dns, ingress));
            if let Some(snapshot_tier) = opt.microvm.snapshot_tier {
                anyhow::ensure!(
                    !cmdline
                        .split_ascii_whitespace()
                        .any(|token| token.starts_with("nvx_snapshot_tier=")),
                    "nvx_snapshot_tier is reserved for the host snapshot policy"
                );
                if !cmdline.is_empty() {
                    cmdline.push(' ');
                }
                cmdline.push_str("nvx_snapshot_tier=");
                cmdline.push_str(snapshot_tier.manifest_name());
            }
            openvmm_defs::microvm::append_microvm_virtio_discovery(
                cmdline,
                network,
                &cfg.microvm.filesystems,
                has_console,
                has_control_console,
                &cfg.microvm.sandbox_blocks,
            )?;
        }
        openvmm_defs::microvm::validate_machine_config(cfg, requested_hypervisor)?;

        let sandbox_block_sources = std::mem::take(&mut resources.sandbox_block_sources);
        *resources = MicrovmResources {
            sandbox_block_sources,
            ..std::mem::take(&mut self.resources)
        };
        Ok(())
    }
}

/// Returns the virtio-fs resource kind of a microVM aggregate child of `kind`.
fn aggregate_child_kind(
    kind: openvmm_defs::microvm::MicrovmFilesystemChildKind,
) -> virtio_resources::fs::microvm::MicrovmAggregateChildKind {
    use openvmm_defs::microvm::MicrovmFilesystemChildKind;
    use virtio_resources::fs::microvm::MicrovmAggregateChildKind;
    match kind {
        MicrovmFilesystemChildKind::Directory => MicrovmAggregateChildKind::Directory,
        MicrovmFilesystemChildKind::File => MicrovmAggregateChildKind::File,
    }
}

/// Connects a portb or boot virtio-console endpoint to the host console or
/// stderr, returning its backend, its output-relay completion, and, for the
/// console, the drain of its relay. The device receives the console's input
/// when `input` is set; otherwise, OpenVMM discards it.
fn setup_host_console(
    name: &str,
    backend: SerialConfigCli,
    device: &'static str,
    input: bool,
    console_state: &RefCell<Option<ConsoleState<'static>>>,
    serial_driver: &DefaultDriver,
) -> anyhow::Result<(
    Resource<SerialBackendHandle>,
    OutputCompletion,
    Option<RelayDrain>,
)> {
    Ok(match backend {
        SerialConfigCli::Console => {
            if let Some(console_state) = console_state.borrow().as_ref() {
                bail!("console already set by {}", console_state.device);
            }
            let (config, serial, pending) =
                serial_io::anonymous_serial_pair_with_pending(serial_driver)?;
            let (serial_read, serial_write) = AsyncReadExt::split(serial);
            let input: Box<dyn futures::AsyncWrite + Unpin + Send> = if input {
                Box::new(serial_write)
            } else {
                Box::new(futures::io::sink())
            };
            *console_state.borrow_mut() = Some(ConsoleState { device, input });
            let (completed, relay) =
                spawn_drainable_output(name, serial_read, pending, term::raw_stdout())?;
            (config, completed, Some(relay))
        }
        SerialConfigCli::Stderr => {
            let (config, serial) = serial_io::anonymous_serial_pair(serial_driver)?;
            let completed = spawn_output(name, serial, term::raw_stderr())?;
            (config, completed, None)
        }
        _ => unreachable!("microVM host consoles use the console or stderr"),
    })
}

/// Returns the time ABI test hooks selected on the command line.
fn time_abi_test_hooks(opt: &Options) -> anyhow::Result<virt::time_abi::TimeAbiTestHooks> {
    Ok(virt::time_abi::TimeAbiTestHooks::parse(
        &opt.microvm.x_time_abi_test_hook,
    )?)
}

fn build_effective_microvm_command_line(
    user_args: &[String],
    processor_count: u32,
    has_console: bool,
    has_control_console: bool,
    workload_identity: Option<cli_args::microvm::MicrovmWorkloadIdentityCli>,
    lifecycle: Option<cli_args::microvm::MicrovmLifecycleCli>,
) -> anyhow::Result<String> {
    let mut cmdline = if has_control_console {
        build_microvm_control_command_line(user_args, has_console)
    } else {
        build_microvm_command_line(user_args, has_console)
    }?;
    openvmm_defs::microvm::append_microvm_processor_limit(&mut cmdline, processor_count)?;
    if let Some(identity) = workload_identity {
        openvmm_defs::microvm::append_microvm_workload_identity(
            &mut cmdline,
            identity.uid,
            identity.gid,
        )?;
    }
    if let Some(lifecycle) = lifecycle {
        openvmm_defs::microvm::append_microvm_lifecycle(
            &mut cmdline,
            lifecycle == cli_args::microvm::MicrovmLifecycleCli::Managed,
        )?;
    }
    Ok(cmdline)
}

#[cfg(test)]
mod tests {
    use super::*;
    use openvmm_defs::microvm::MICROVM_COMMAND_LINE_MAX_SIZE;
    use openvmm_defs::microvm::MICROVM_CONSOLE_COMMAND_LINE;
    use openvmm_defs::microvm::check_microvm_command_line;
    use test_with_tracing::test;

    #[test]
    fn boot_only_command_line_preserves_control_free_arguments() {
        let user_args = [
            r#"note="left right""#.to_owned(),
            "--".to_owned(),
            "driver_async_probe=virtio_mmio".to_owned(),
            "nvx_control_tty=hvc9".to_owned(),
            "virtio-mmio.device=0x1000@0xc0000000:1".to_owned(),
        ];
        assert!(
            build_effective_microvm_command_line(&user_args, 1, true, false, None, None).is_ok()
        );
        assert!(
            build_effective_microvm_command_line(&user_args, 1, true, true, None, None).is_err()
        );
    }

    #[test]
    fn workload_identity_is_host_owned_and_fixed() {
        let identity = cli_args::microvm::MicrovmWorkloadIdentityCli {
            uid: 65_534,
            gid: 65_534,
        };
        let command_line =
            build_effective_microvm_command_line(&[], 1, false, false, Some(identity), None)
                .unwrap();
        assert!(command_line.contains("nvx_workload_uid=65534"));
        assert!(command_line.contains("nvx_workload_gid=65534"));
        assert!(
            build_effective_microvm_command_line(
                &["nvx_workload_uid=1".to_owned()],
                1,
                false,
                false,
                Some(identity),
                None,
            )
            .is_err()
        );
    }

    #[test]
    fn workload_lifecycle_is_host_owned() {
        let command_line = build_effective_microvm_command_line(
            &[],
            1,
            true,
            true,
            Some(cli_args::microvm::MicrovmWorkloadIdentityCli {
                uid: 65_534,
                gid: 65_534,
            }),
            Some(cli_args::microvm::MicrovmLifecycleCli::Managed),
        )
        .unwrap();
        assert!(command_line.contains("nvx_lifecycle=managed"));
        assert!(
            build_effective_microvm_command_line(
                &["nvx_lifecycle=one-shot".to_owned()],
                1,
                true,
                true,
                None,
                Some(cli_args::microvm::MicrovmLifecycleCli::Managed),
            )
            .is_err()
        );
    }

    #[test]
    fn effective_command_line_limit_includes_the_profile_tokens() {
        let build = |fill: usize| {
            build_effective_microvm_command_line(
                &["x".repeat(fill)],
                8,
                true,
                true,
                Some(cli_args::microvm::MicrovmWorkloadIdentityCli {
                    uid: u32::MAX,
                    gid: u32::MAX,
                }),
                Some(cli_args::microvm::MicrovmLifecycleCli::OneShot),
            )
        };
        // The profile's tokens follow the caller's, and the guest kernel must
        // receive both: 2,047 bytes of text pass, and 2,048 fail with the
        // shared check's error, whose text openvmm_defs tests. The expected
        // line joins the console command line, the caller's argument, and the
        // tokens as the profile's own functions write them, whose formats
        // openvmm_defs tests, so it does not come from the builder.
        let mut profile_tokens = String::new();
        openvmm_defs::microvm::append_microvm_processor_limit(&mut profile_tokens, 8).unwrap();
        openvmm_defs::microvm::append_microvm_workload_identity(
            &mut profile_tokens,
            u32::MAX,
            u32::MAX,
        )
        .unwrap();
        openvmm_defs::microvm::append_microvm_lifecycle(&mut profile_tokens, false).unwrap();
        let expected = |fill: usize| {
            format!(
                "{MICROVM_CONSOLE_COMMAND_LINE} {}{profile_tokens}",
                "x".repeat(fill)
            )
        };
        let fill = (MICROVM_COMMAND_LINE_MAX_SIZE - 1)
            .checked_sub(MICROVM_CONSOLE_COMMAND_LINE.len() + 1 + profile_tokens.len())
            .expect("the profile's tokens leave room for the caller's argument");
        let longest = build(fill).unwrap();
        assert_eq!(longest, expected(fill));
        assert_eq!(longest.len(), MICROVM_COMMAND_LINE_MAX_SIZE - 1);
        let over = check_microvm_command_line(&expected(fill + 1)).unwrap_err();
        assert_eq!(build(fill + 1).unwrap_err().to_string(), over.to_string());
    }
}
