// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Resource definitions for the GET family of devices.

#![forbid(unsafe_code)]

/// Guest Emulation Log device resources.
pub mod gel {
    use mesh::MeshPayload;
    use vm_resource::ResourceId;
    use vm_resource::kind::VmbusDeviceHandleKind;

    /// Handle to a guest emulation log device.
    #[derive(MeshPayload)]
    pub struct GuestEmulationLogHandle;

    impl ResourceId<VmbusDeviceHandleKind> for GuestEmulationLogHandle {
        const ID: &'static str = "gel";
    }
}

/// Guest crash device resources.
pub mod crash {
    use mesh::MeshPayload;
    use mesh::rpc::FailableRpc;
    use std::fs::File;
    use vm_resource::ResourceId;
    use vm_resource::kind::VmbusDeviceHandleKind;

    /// Handle to a guest crash dump device.
    #[derive(MeshPayload)]
    pub struct GuestCrashDeviceHandle {
        /// A channel the device can use to get a file to write a dump to.
        pub request_dump: mesh::Sender<FailableRpc<mesh::OneshotReceiver<()>, File>>,
        /// The maximum size of the dump that the device will write.
        pub max_dump_size: u64,
    }

    impl ResourceId<VmbusDeviceHandleKind> for GuestCrashDeviceHandle {
        const ID: &'static str = "guest_crash_device";
    }
}

/// Guest Emulation Device resources.
pub mod ged {
    use inspect::Inspect;
    use mesh::MeshPayload;
    use mesh::error::RemoteError;
    use mesh::payload::Protobuf;
    use mesh::rpc::Rpc;
    use thiserror::Error;
    use vm_resource::Resource;
    use vm_resource::ResourceId;
    use vm_resource::kind::FramebufferHandleKind;
    use vm_resource::kind::VmbusDeviceHandleKind;
    use vmgs_resources::VmgsResource;

    /// A resource handle for a guest emulation device.
    #[derive(MeshPayload)]
    pub struct GuestEmulationDeviceHandle {
        /// The firmware configuration for the guest.
        pub firmware: GuestFirmwareConfig,
        /// Enable COM1 for VTL0 and the VMBUS redirector in VTL2.
        pub com1: bool,
        /// Enable COM2 for VTL0 and the VMBUS redirector in VTL2.
        pub com2: bool,
        /// Only allow guest to host serial traffic
        pub serial_tx_only: bool,
        /// Enable vmbus redirection.
        pub vmbus_redirection: bool,
        /// The TPM reference implementation version to expose to the guest.
        pub tpm_version: Option<GedTpmVersion>,
        /// Encoded VTL2 settings.
        pub vtl2_settings: Option<Vec<u8>>,
        /// The disk to back the GET's VMGS interface.
        pub vmgs: VmgsResource,
        /// Framebuffer device control.
        pub framebuffer: Option<Resource<FramebufferHandleKind>>,
        /// Access to VTL2 functionality.
        pub guest_request_recv: mesh::Receiver<GuestEmulationRequest>,
        /// Notification of firmware events.
        pub firmware_event_send: Option<mesh::Sender<FirmwareEvent>>,
        /// Optional Petri observer for IPMI SEL notifications already received over GET.
        pub ipmi_sel_event_send: Option<mesh::Sender<IpmiSelEvent>>,
        /// Enable secure boot.
        pub secure_boot_enabled: bool,
        /// The secure boot template type.
        pub secure_boot_template: GuestSecureBootTemplateType,
        /// Enable battery.
        pub enable_battery: bool,
        /// Enable the IPMI KCS interface.
        pub enable_ipmi: bool,
        /// Suppress attestation and disable TPM state persistence.
        pub no_persistent_secrets: bool,
        /// Test configuration for IGVM Attest message.
        pub igvm_attest_test_config: Option<IgvmAttestTestConfig>,
        /// Send the test seed for GspById requests
        pub test_gsp_by_id: bool,
        /// EFI diagnostics log level
        pub efi_diagnostics_log_level: EfiDiagnosticsLogLevelType,
        /// Force UEFI to bounce-buffer all DMA traffic.
        pub force_dma_bounce_enabled: bool,
        /// Enable hibernation.
        pub enable_hibernation: bool,
        /// SMBIOS identity overrides delivered to the guest firmware.
        pub smbios: smbios_defs::SmbiosConfig,
        /// VTL0 UEFI images the host can load in response to `LoadFirmware`.
        pub uefi_overload_images: Vec<UefiOverloadImage>,
    }

    /// A `LoadFirmware` token: the firmware `major.minor` (major in the high
    /// byte) that OpenHCL recorded when the guest hibernated.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, MeshPayload, Inspect)]
    #[inspect(transparent(hex))]
    pub struct LoadFirmwareToken(pub u64);

    /// A VTL0 UEFI image the GED writes into guest memory in response to a
    /// `LoadFirmware` request.
    #[derive(MeshPayload)]
    pub struct UefiOverloadImage {
        /// The `LoadFirmware` token that selects this image.
        pub token: LoadFirmwareToken,
        /// The guest physical address to write the image at.
        pub base_gpa: u64,
        /// The entry point's offset from `base_gpa`.
        pub entry_offset: u64,
        /// The image bytes.
        pub image: Vec<u8>,
    }

    /// An IPMI SEL notification received from OpenHCL.
    #[derive(Debug, Clone, Copy, MeshPayload, PartialEq, Eq)]
    pub struct IpmiSelEvent {
        /// BMC-assigned SEL record identifier.
        pub record_id: u16,
        /// Completed SEL record.
        pub record: ipmi_protocol::SelRecord,
    }

    /// The firmware and chipset configuration for the guest.
    #[derive(MeshPayload)]
    pub enum GuestFirmwareConfig {
        /// Boot from UEFI with Hyper-V generation 2 devices.
        Uefi {
            /// Tell UEFI to consider booting from VPCI.
            enable_vpci_boot: bool,
            /// Enable UEFI firmware debugging for VTL0.
            firmware_debug: bool,
            /// Enable UEFI memory protections for VTL0.
            enable_memory_protections: bool,
            /// Disable the UEFI frontpage which will cause the VM to shutdown instead when unable to boot.
            disable_frontpage: bool,
            /// Where to send UEFI console output
            console_mode: UefiConsoleMode,
            /// Perform a default boot even if boot entries exist and fail
            default_boot_always_attempt: bool,
        },
        /// Boot from PC/AT BIOS with Hyper-V generation 1 devices.
        Pcat {
            /// The boot order for the PC/AT firmware.
            boot_order: [PcatBootDevice; 4],
        },
    }

    /// UEFI Console Mode
    #[derive(MeshPayload, Clone, Debug, Copy)]
    pub enum UefiConsoleMode {
        /// video+kbd (having a head)
        Default = 0,
        /// headless with COM1 serial console
        COM1 = 1,
        /// headless with COM2 serial console
        COM2 = 2,
        /// headless
        None = 3,
    }

    /// The guest's secure boot template type to use.
    #[derive(MeshPayload, Clone, Debug, Copy)]
    pub enum GuestSecureBootTemplateType {
        /// No template specified.
        None,
        /// The microsoft windows template.
        MicrosoftWindows,
        /// The Microsoft UEFI certificate authority template.
        MicrosoftUefiCertificateAuthority,
    }

    /// The guest's EFI diagnostics log level type to use.
    #[derive(MeshPayload, Clone, Debug, Copy, Default)]
    pub enum EfiDiagnosticsLogLevelType {
        /// Default log level
        #[default]
        Default,
        /// Include INFO logs
        Info,
        /// All logs
        Full,
    }

    /// The TPM reference implementation version to expose to the guest.
    #[derive(MeshPayload, Clone, Debug, Copy, PartialEq)]
    pub enum GedTpmVersion {
        /// TPM reference implementation version 1.38
        V138,
        /// TPM reference implementation version 1.85
        V185,
    }

    /// The boot devices for a PC/AT BIOS.
    #[derive(MeshPayload, Debug, Clone, Copy, PartialEq)]
    pub enum PcatBootDevice {
        /// Boot from a floppy disk.
        Floppy,
        /// Boot from a hard drive.
        HardDrive,
        /// Boot from an optical drive.
        Optical,
        /// Boot from the network.
        Network,
    }

    impl ResourceId<VmbusDeviceHandleKind> for GuestEmulationDeviceHandle {
        const ID: &'static str = "ged";
    }

    /// Define servicing behavior.
    #[derive(MeshPayload, Default)]
    pub struct GuestServicingFlags {
        /// Retain memory for NVMe devices.
        pub nvme_keepalive: bool,
        /// Retain memory for MANA devices.
        pub mana_keepalive: bool,
    }

    /// Actions a client can request that the Guest Emulation
    /// Device perform.
    #[derive(MeshPayload)]
    pub enum GuestEmulationRequest {
        /// Wait for VTL2 to connect to the GET.
        WaitForConnect(Rpc<(), ()>),
        /// Wait for VTL2 to start VTL0.
        WaitForVtl0Start(Rpc<(), Result<(), Vtl0StartError>>),
        /// Save VTL2 state.
        SaveGuestVtl2State(Rpc<GuestServicingFlags, Result<(), SaveRestoreError>>),
        /// Update the VTL2 settings.
        ModifyVtl2Settings(Rpc<Vec<u8>, Result<(), ModifyVtl2SettingsError>>),
    }

    /// An error waiting to start VTL0.
    #[derive(Debug, Error, Clone, MeshPayload)]
    #[error("guest reported VTL0 start error: {0}")]
    pub struct Vtl0StartError(pub String);

    /// The various errors that can occur during a save or restore
    /// operation for guest VTL2 state.
    #[derive(Debug, Error, MeshPayload)]
    #[expect(missing_docs)]
    pub enum SaveRestoreError {
        #[error("an operation is in progress")]
        OperationInProgress,
        #[error("vmbus io error")]
        Io(#[source] RemoteError),
        #[error("guest error")]
        GuestError,
    }

    /// An error that can occur during a VTL2 settings update.
    #[derive(Debug, Error, MeshPayload)]
    #[expect(missing_docs)]
    pub enum ModifyVtl2SettingsError {
        #[error("large settings not supported")]
        LargeSettingsNotSupported,
        #[error("an operation is already in progress")]
        OperationInProgress,
        #[error("guest error: {0}")]
        Guest(String),
    }

    /// Firmware events generated by the guest.
    ///
    /// TODO: For now, these mainly represent UEFI events without the corresponding extra information. This should be
    ///       rethought when OpenVMM supports Linux Direct, IGVM, and other types.
    #[derive(Debug, Protobuf, PartialEq, Eq, Copy, Clone)]
    pub enum FirmwareEvent {
        /// Boot was successful.
        BootSuccess,
        /// Boot failed.
        BootFailed,
        /// No boot device could be found.
        NoBootDevice,
        /// A boot attempt was made.
        BootAttempt,
    }

    /// Configuration for the GED's IGVM Attest request handler in test
    /// scenarios.
    ///
    /// Non-extended variants (`AkCertRequestFailureAndRetry`,
    /// `AkCertPersistentAcrossBoot`) are used by OpenVMM-hosted tests
    /// that invoke the GED directly.  Extended variants and the
    /// `KeyReleaseFailure*` variants are used by Hyper-V tests via
    /// the `test_igvm_agent_rpc_server`, where the Hyper-V boot
    /// sequence (including `initial_reboot`) generates extra IGVM
    /// attest requests before the test code runs.
    #[derive(Debug, MeshPayload, Copy, Clone, Inspect)]
    pub enum IgvmAttestTestConfig {
        /// Config for testing AK cert retry after failure.
        ///
        /// Plan: two failures then one success.  Used by OpenVMM-hosted
        /// tests where no extra boot-time requests occur.
        AkCertRequestFailureAndRetry,
        /// Config for testing AK cert retry after failure — extended
        /// plan for Hyper-V tests.
        ///
        /// Hyper-V VMs go through an `initial_reboot` and may generate
        /// multiple background AK cert requests during the initial boot
        /// and the reboot.  The extra failure actions absorb those
        /// requests so the final success action is available when the
        /// guest test code runs.
        AkCertRequestFailureAndRetryExtended,
        /// Config for testing AK cert persistency across boots.
        ///
        /// Issue certificate A when metadata is absent, then require exact A
        /// metadata and respond once with bit 5 set and a poison payload that
        /// must not be written to NV. Later requests must still report A and
        /// receive no transport response, exercising the persistent cache.
        AkCertPersistentAcrossBoot,
        /// Config for testing AK cert persistency across boots —
        /// scripted replacement for Hyper-V tests.
        ///
        /// Same policy as `AkCertRenewal`: issue A, replace it with B on exact
        /// A metadata, then require exact B metadata with no transport response.
        /// Replacement is scripted, not based on certificate expiry.
        AkCertPersistentAcrossBootExtended,
        /// Config for testing the `skip_hw_unsealing` signal from the
        /// IGVM agent.
        ///
        /// When the agent responds with `skip_hw_unsealing`, the
        /// attestation code skips the hardware unsealing step even if
        /// the hardware key protector and derived keys are available.
        /// This causes `initialize_platform_security` to fall through
        /// to a scheme-specific error (KP / GSP / GspById), making
        /// VMGS unlock fail.
        KeyReleaseFailureSkipHwUnsealing,
        /// Config for testing key release failure without the
        /// `skip_hw_unsealing` signal.
        ///
        /// When the agent responds with a plain failure (no skip
        /// signal), the attestation code falls back to hardware
        /// unsealing using the hardware key protector saved on the
        /// previous successful boot.  The VM should boot normally.
        KeyReleaseFailure,
        /// Config for testing a host/agent-requested TPM state refresh.
        ///
        /// The agent's GSP RPC reports `state_refresh_request`, which
        /// drives `refresh_tpm_seeds` in OpenHCL and causes the vTPM
        /// seeds (and therefore the AK) to be regenerated on the next
        /// boot.  AK cert requests are served so the guest has a valid
        /// AK to read across boots.
        StateRefresh,
        /// Issue a real synthetic AK certificate, then approve it without renewal.
        AkCertNoRenewal,
        /// Script an AK certificate replacement, not an expiry-based renewal.
        ///
        /// Issue A with bit 5 clear when metadata is absent. On exact A metadata,
        /// issue B with bit 5 clear. Later requests must report exact B metadata
        /// and receive no transport response, exercising the persistent cache.
        AkCertRenewal,
    }
}
