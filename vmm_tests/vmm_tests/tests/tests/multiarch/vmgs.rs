// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#[cfg(windows)]
use anyhow::Context;
use petri::CommandError;
#[cfg(windows)]
use petri::IsolationType;
use petri::PetriGuestStateLifetime;
use petri::PetriVmBuilder;
use petri::PetriVmmBackend;
use petri::ResolvedArtifact;
#[cfg(windows)]
use petri::hyperv::HyperVPetriBackend;
use petri::run_host_cmd;
use petri_artifacts_common::tags::IsVmgsTool;
#[cfg(windows)]
use petri_artifacts_vmm_test::artifacts::guest_tools::TPM_GUEST_TESTS_WINDOWS_X64;
#[cfg(windows)]
use petri_artifacts_vmm_test::artifacts::openhcl_igvm::LATEST_CVM_X64 as CVM_IGVM;
use petri_artifacts_vmm_test::artifacts::test_vmgs::VMGS_WITH_BOOT_ENTRY;
#[cfg(windows)]
use petri_artifacts_vmm_test::artifacts::vmfw_dll::LATEST_CVM_X64 as CVM_FIRMWARE_DLL;
use petri_artifacts_vmm_test::artifacts::vmgstool::VMGSTOOL_DEV_NATIVE;
use petri_artifacts_vmm_test::artifacts::vmgstool::VMGSTOOL_NATIVE;
use std::path::Path;
use std::process::Command;
use tempfile::TempDir;
use vmgs_resources::GuestStateEncryptionPolicy;
use vmm_test_macros::openvmm_test;
use vmm_test_macros::vmm_test;
use vmm_test_macros::vmm_test_with;

#[cfg(windows)]
const MIB: u64 = 1024 * 1024;

/// Verify that UEFI default boots even if invalid boot entries exist
/// when `default_boot_always_attempt` is enabled.
#[vmm_test(
    openvmm_uefi_aarch64(vhd(windows_11_enterprise_aarch64))[VMGS_WITH_BOOT_ENTRY],
    openvmm_uefi_aarch64(vhd(ubuntu_2404_server_aarch64))[VMGS_WITH_BOOT_ENTRY],
    openvmm_uefi_x64(vhd(windows_datacenter_core_2022_x64))[VMGS_WITH_BOOT_ENTRY],
    openvmm_uefi_x64(vhd(ubuntu_2504_server_x64))[VMGS_WITH_BOOT_ENTRY],
    openvmm_openhcl_uefi_x64(vhd(windows_datacenter_core_2022_x64))[VMGS_WITH_BOOT_ENTRY],
    openvmm_openhcl_uefi_x64(vhd(ubuntu_2504_server_x64))[VMGS_WITH_BOOT_ENTRY],
    hyperv_openhcl_uefi_aarch64(vhd(windows_11_enterprise_aarch64))[VMGS_WITH_BOOT_ENTRY],
    hyperv_openhcl_uefi_aarch64(vhd(ubuntu_2404_server_aarch64))[VMGS_WITH_BOOT_ENTRY],
    hyperv_openhcl_uefi_x64(vhd(windows_datacenter_core_2022_x64))[VMGS_WITH_BOOT_ENTRY],
    hyperv_openhcl_uefi_x64(vhd(ubuntu_2504_server_x64))[VMGS_WITH_BOOT_ENTRY]
)]
async fn default_boot<T: PetriVmmBackend>(
    config: PetriVmBuilder<T>,
    (initial_vmgs,): (ResolvedArtifact<VMGS_WITH_BOOT_ENTRY>,),
) -> Result<(), anyhow::Error> {
    let (vm, agent) = config
        .with_guest_state_lifetime(PetriGuestStateLifetime::Disk)
        .with_initial_vmgs(initial_vmgs)
        .with_default_boot_always_attempt(true)
        .run()
        .await?;

    agent.power_off().await?;
    vm.wait_for_clean_teardown().await?;

    Ok(())
}

/// Verify that UEFI successfully boots an operating system after reprovisioning
/// the VMGS when invalid boot entries existed initially.
#[vmm_test(
    openvmm_uefi_aarch64(vhd(windows_11_enterprise_aarch64))[VMGS_WITH_BOOT_ENTRY],
    openvmm_uefi_aarch64(vhd(ubuntu_2404_server_aarch64))[VMGS_WITH_BOOT_ENTRY],
    openvmm_uefi_x64(vhd(windows_datacenter_core_2022_x64))[VMGS_WITH_BOOT_ENTRY],
    openvmm_uefi_x64(vhd(ubuntu_2504_server_x64))[VMGS_WITH_BOOT_ENTRY],
    openvmm_openhcl_uefi_x64(vhd(windows_datacenter_core_2022_x64))[VMGS_WITH_BOOT_ENTRY],
    openvmm_openhcl_uefi_x64(vhd(ubuntu_2504_server_x64))[VMGS_WITH_BOOT_ENTRY],
    hyperv_openhcl_uefi_aarch64(vhd(windows_11_enterprise_aarch64))[VMGS_WITH_BOOT_ENTRY],
    hyperv_openhcl_uefi_aarch64(vhd(ubuntu_2404_server_aarch64))[VMGS_WITH_BOOT_ENTRY],
    hyperv_openhcl_uefi_x64(vhd(windows_datacenter_core_2022_x64))[VMGS_WITH_BOOT_ENTRY],
    hyperv_openhcl_uefi_x64(vhd(ubuntu_2504_server_x64))[VMGS_WITH_BOOT_ENTRY]
)]
async fn clear_vmgs<T: PetriVmmBackend>(
    config: PetriVmBuilder<T>,
    (initial_vmgs,): (ResolvedArtifact<VMGS_WITH_BOOT_ENTRY>,),
) -> Result<(), anyhow::Error> {
    let (vm, agent) = config
        .with_guest_state_lifetime(PetriGuestStateLifetime::ReprovisionSingle)
        .with_initial_vmgs(initial_vmgs)
        .run()
        .await?;

    agent.power_off().await?;
    vm.wait_for_clean_teardown().await?;

    Ok(())
}

/// Verify that UEFI fails to boot if invalid boot entries exist
///
/// This test exists to ensure we are not getting a false positive for
/// the `default_boot` and `clear_vmgs` test above.
#[vmm_test_with(noagent, configs(
    openvmm_uefi_aarch64(vhd(windows_11_enterprise_aarch64))[VMGS_WITH_BOOT_ENTRY],
    openvmm_uefi_aarch64(vhd(ubuntu_2404_server_aarch64))[VMGS_WITH_BOOT_ENTRY],
    openvmm_uefi_x64(vhd(windows_datacenter_core_2022_x64))[VMGS_WITH_BOOT_ENTRY],
    openvmm_uefi_x64(vhd(ubuntu_2504_server_x64))[VMGS_WITH_BOOT_ENTRY],
    openvmm_openhcl_uefi_x64(vhd(windows_datacenter_core_2022_x64))[VMGS_WITH_BOOT_ENTRY],
    openvmm_openhcl_uefi_x64(vhd(ubuntu_2504_server_x64))[VMGS_WITH_BOOT_ENTRY],
    hyperv_openhcl_uefi_aarch64(vhd(windows_11_enterprise_aarch64))[VMGS_WITH_BOOT_ENTRY],
    hyperv_openhcl_uefi_aarch64(vhd(ubuntu_2404_server_aarch64))[VMGS_WITH_BOOT_ENTRY],
    hyperv_openhcl_uefi_x64(vhd(windows_datacenter_core_2022_x64))[VMGS_WITH_BOOT_ENTRY],
    hyperv_openhcl_uefi_x64(vhd(ubuntu_2504_server_x64))[VMGS_WITH_BOOT_ENTRY]
))]
async fn invalid_boot_entries<T: PetriVmmBackend>(
    config: PetriVmBuilder<T>,
    (initial_vmgs,): (ResolvedArtifact<VMGS_WITH_BOOT_ENTRY>,),
) -> Result<(), anyhow::Error> {
    let vm = config
        .with_expect_boot_failure()
        .with_guest_state_lifetime(PetriGuestStateLifetime::Disk)
        .with_initial_vmgs(initial_vmgs)
        .run_without_agent()
        .await?;

    vm.wait_for_clean_teardown().await?;

    Ok(())
}

/// Test vmgstool create command
#[vmm_test(
    openvmm_openhcl_uefi_x64(vhd(ubuntu_2504_server_x64))[VMGSTOOL_NATIVE],
    hyperv_openhcl_uefi_aarch64(vhd(ubuntu_2404_server_aarch64))[VMGSTOOL_NATIVE],
    hyperv_openhcl_uefi_x64(vhd(ubuntu_2504_server_x64))[VMGSTOOL_NATIVE]
)]
async fn vmgstool_create<T: PetriVmmBackend>(
    config: PetriVmBuilder<T>,
    (vmgstool,): (ResolvedArtifact<impl IsVmgsTool>,),
) -> Result<(), anyhow::Error> {
    let temp_dir = tempfile::tempdir()?;
    let vmgs_path = temp_dir.path().join("test.vmgs");
    let vmgstool_path = vmgstool.get();

    let mut cmd = Command::new(vmgstool_path);
    cmd.arg("create").arg("--filepath").arg(&vmgs_path);
    run_host_cmd(cmd).await?;

    let (mut vm, agent) = config
        .with_guest_state_lifetime(PetriGuestStateLifetime::Disk)
        .with_persistent_vmgs(&vmgs_path)
        .run()
        .await?;

    agent.power_off().await?;
    vm.wait_for_clean_shutdown().await?;

    // Hyper-V VMs copy the VMGS rather than use it in-place, so update the
    // path here.
    let vmgs_path = vm.get_guest_state_file().await?.unwrap_or(vmgs_path);

    run_vmgstool_verification(vmgstool_path, &vmgs_path, None, &temp_dir).await?;

    vm.teardown().await?;

    Ok(())
}

/// Verify that the running OpenHCL image matches the IGVM copied into VMGS.
#[cfg(windows)]
#[vmm_test(
    hyperv_openhcl_uefi_x64[snp](vhd(windows_datacenter_core_2025_x64_prepped))[
        VMGSTOOL_NATIVE, CVM_FIRMWARE_DLL, CVM_IGVM, TPM_GUEST_TESTS_WINDOWS_X64
    ],
    hyperv_openhcl_uefi_x64[tdx](vhd(windows_datacenter_core_2025_x64_prepped))[
        VMGSTOOL_NATIVE, CVM_FIRMWARE_DLL, CVM_IGVM, TPM_GUEST_TESTS_WINDOWS_X64
    ],
)]
async fn vmgstool_copy_igvmfile<T: PetriVmmBackend>(
    config: PetriVmBuilder<T>,
    (vmgstool, firmware_dll, igvm, tpm_guest_tests): (
        ResolvedArtifact<impl IsVmgsTool>,
        ResolvedArtifact<CVM_FIRMWARE_DLL>,
        ResolvedArtifact<CVM_IGVM>,
        ResolvedArtifact<TPM_GUEST_TESTS_WINDOWS_X64>,
    ),
) -> anyhow::Result<()> {
    copy_igvmfile_and_boot(
        config,
        vmgstool.get(),
        firmware_dll.get(),
        igvm.get(),
        tpm_guest_tests.get(),
        None,
    )
    .await
}

// TEMPORARY: Remove both capacity probes after testing the 128 MiB boundary.
#[cfg(windows)]
#[vmm_test(
    hyperv_openhcl_uefi_x64[snp](vhd(windows_datacenter_core_2025_x64_prepped))[
        VMGSTOOL_NATIVE, CVM_FIRMWARE_DLL, CVM_IGVM, TPM_GUEST_TESTS_WINDOWS_X64
    ],
    hyperv_openhcl_uefi_x64[tdx](vhd(windows_datacenter_core_2025_x64_prepped))[
        VMGSTOOL_NATIVE, CVM_FIRMWARE_DLL, CVM_IGVM, TPM_GUEST_TESTS_WINDOWS_X64
    ],
)]
async fn vmgstool_copy_igvmfile_capacity_127mib<T: PetriVmmBackend>(
    config: PetriVmBuilder<T>,
    (vmgstool, firmware_dll, igvm, tpm_guest_tests): (
        ResolvedArtifact<impl IsVmgsTool>,
        ResolvedArtifact<CVM_FIRMWARE_DLL>,
        ResolvedArtifact<CVM_IGVM>,
        ResolvedArtifact<TPM_GUEST_TESTS_WINDOWS_X64>,
    ),
) -> anyhow::Result<()> {
    copy_igvmfile_and_boot(
        config,
        vmgstool.get(),
        firmware_dll.get(),
        igvm.get(),
        tpm_guest_tests.get(),
        Some(127 * MIB),
    )
    .await
}

#[cfg(windows)]
#[vmm_test(
    hyperv_openhcl_uefi_x64[snp](vhd(windows_datacenter_core_2025_x64_prepped))[
        VMGSTOOL_NATIVE, CVM_FIRMWARE_DLL, CVM_IGVM, TPM_GUEST_TESTS_WINDOWS_X64
    ],
    hyperv_openhcl_uefi_x64[tdx](vhd(windows_datacenter_core_2025_x64_prepped))[
        VMGSTOOL_NATIVE, CVM_FIRMWARE_DLL, CVM_IGVM, TPM_GUEST_TESTS_WINDOWS_X64
    ],
)]
async fn vmgstool_copy_igvmfile_capacity_129mib<T: PetriVmmBackend>(
    config: PetriVmBuilder<T>,
    (vmgstool, firmware_dll, igvm, tpm_guest_tests): (
        ResolvedArtifact<impl IsVmgsTool>,
        ResolvedArtifact<CVM_FIRMWARE_DLL>,
        ResolvedArtifact<CVM_IGVM>,
        ResolvedArtifact<TPM_GUEST_TESTS_WINDOWS_X64>,
    ),
) -> anyhow::Result<()> {
    copy_igvmfile_and_boot(
        config,
        vmgstool.get(),
        firmware_dll.get(),
        igvm.get(),
        tpm_guest_tests.get(),
        Some(129 * MIB),
    )
    .await
}

#[cfg(windows)]
async fn copy_igvmfile_and_boot<T: PetriVmmBackend>(
    config: PetriVmBuilder<T>,
    vmgstool: &Path,
    firmware_dll: &Path,
    igvm: &Path,
    tpm_guest_tests: &Path,
    capacity: Option<u64>,
) -> anyhow::Result<()> {
    let temp_dir = tempfile::tempdir()?;
    let vmgs_path = temp_dir.path().join("test.vmgs");
    let expected = {
        let igvm = fs_err::read(igvm)?;
        create_vmgs_with_igvm(
            vmgstool,
            &vmgs_path,
            firmware_dll,
            "OPENHCL",
            &igvm,
            capacity,
        )
        .await?;
        FirmwareIdentity::from_igvm(&igvm, config.isolation())?
    };

    let (vm, agent) = boot_and_verify_firmware(
        config.with_openhcl_from_vmgs(),
        &vmgs_path,
        expected,
        tpm_guest_tests,
    )
    .await?;
    agent.power_off().await?;
    vm.wait_for_clean_teardown().await?;
    Ok(())
}

/// Verify that Hyper-V uses VMGS even when the in-box DLL contains the same image.
#[cfg(windows)]
#[vmm_test_with(
    hyperv,
    amd_milan_or_genoa,
    configs(legacy_hcl_uefi_x64[snp](vhd(windows_datacenter_core_2025_x64_prepped))[
        VMGSTOOL_NATIVE, TPM_GUEST_TESTS_WINDOWS_X64
    ]),
)]
async fn vmgstool_copy_igvmfile_legacy_hcl(
    config: PetriVmBuilder<HyperVPetriBackend>,
    (vmgstool, tpm_guest_tests): (
        ResolvedArtifact<impl IsVmgsTool>,
        ResolvedArtifact<TPM_GUEST_TESTS_WINDOWS_X64>,
    ),
) -> anyhow::Result<()> {
    use std::path::PathBuf;

    let system_root = std::env::var_os("SystemRoot").context("SystemRoot is not set")?;
    let dll = PathBuf::from(system_root).join(r"System32\vmfirmwarehcl.dll");
    let temp_dir = tempfile::tempdir()?;
    let vmgs_path = temp_dir.path().join("test.vmgs");
    let igvm = read_legacy_snp_igvm(&dll)?;
    create_vmgs_with_igvm(vmgstool.get(), &vmgs_path, &dll, "SNP", &igvm, None).await?;
    let expected = FirmwareIdentity::from_legacy_snp_igvm(igvm)?;

    let (mut vm, agent) =
        boot_and_verify_firmware(config, &vmgs_path, expected, tpm_guest_tests.get()).await?;
    vm.backend().verify_igvm_loaded_from_vmgs().await?;
    agent.power_off().await?;
    vm.wait_for_clean_teardown().await?;
    Ok(())
}

#[cfg(windows)]
fn read_legacy_snp_igvm(dll: &Path) -> anyhow::Result<Vec<u8>> {
    use resource_dll_parser::DllResourceDescriptor;
    use resource_dll_parser::try_find_resource_from_dll;
    use std::io::Read;
    use std::io::Seek;
    use std::io::SeekFrom;

    let mut file = fs_err::File::open(dll)?;
    let (offset, len) =
        try_find_resource_from_dll(&file, &DllResourceDescriptor::new(b"VMFW", 13515))
            .with_context(|| format!("locating the legacy SNP resource in {}", dll.display()))?
            .context("legacy HCL firmware is not a resource DLL")?;
    file.seek(SeekFrom::Start(offset))?;
    let mut bytes = vec![0; len];
    file.read_exact(&mut bytes)?;
    Ok(bytes)
}

#[cfg(windows)]
async fn boot_and_verify_firmware<T: PetriVmmBackend>(
    config: PetriVmBuilder<T>,
    vmgs_path: &Path,
    expected: FirmwareIdentity,
    tpm_guest_tests: &Path,
) -> anyhow::Result<(petri::PetriVm<T>, pipette_client::PipetteClient)> {
    let (vm, agent) = config
        .with_tpm(true)
        .with_tpm_state_persistence(true)
        .with_guest_state_lifetime(PetriGuestStateLifetime::Disk)
        .with_persistent_vmgs(vmgs_path)
        .run()
        .await?;

    let report = super::tpm::read_windows_attestation_report(&agent, tpm_guest_tests).await?;
    assert_eq!(
        FirmwareIdentity::from_report(&report)?,
        expected,
        "running firmware identity does not match the VMGS image"
    );
    Ok((vm, agent))
}

#[cfg(windows)]
#[derive(Debug, PartialEq, Eq)]
enum FirmwareIdentity {
    Snp {
        measurement: [u8; 48],
        id_key_digest: [u8; 48],
    },
    Tdx {
        mrtd: [u8; 48],
    },
}

#[cfg(windows)]
impl FirmwareIdentity {
    fn from_legacy_snp_igvm(mut bytes: Vec<u8>) -> anyhow::Result<Self> {
        use igvm_defs::IGVM_FIXED_HEADER;
        use zerocopy::FromBytes;

        let parse =
            |bytes: &[u8]| igvm::IgvmFile::new_from_binary(bytes, Some(igvm::IsolationType::Snp));
        let image = match parse(&bytes) {
            Err(igvm::Error::InvalidChecksum {
                expected,
                header_value: 0,
            }) => {
                // Some in-box v1 images omit the CRC. Only the parser's copy needs it.
                let (header, _) = IGVM_FIXED_HEADER::mut_from_prefix(&mut bytes)
                    .ok()
                    .context("invalid legacy IGVM fixed header")?;
                anyhow::ensure!(
                    header.format_version == igvm_defs::IGVM_FORMAT_VERSION_1,
                    "expected a legacy v1 IGVM"
                );
                header.checksum = expected;
                parse(&bytes)
            }
            result => result,
        }
        .context("parsing the legacy SNP IGVM")?;
        Self::from_snp_id_block(&image)
    }

    fn from_igvm(bytes: &[u8], isolation: Option<IsolationType>) -> anyhow::Result<Self> {
        use igvm::IgvmPlatformHeader;

        let igvm = igvm::IgvmFile::new_from_binary(bytes, None).context("parsing the CVM IGVM")?;
        match isolation {
            Some(IsolationType::Snp) => Self::from_snp_id_block(&igvm),
            Some(IsolationType::Tdx) => {
                let mask = igvm
                    .platforms()
                    .iter()
                    .find_map(|IgvmPlatformHeader::SupportedPlatform(p)| {
                        (p.platform_type == igvm::IsolationType::Tdx.into())
                            .then_some(p.compatibility_mask)
                    })
                    .context("CVM IGVM has no TDX platform")?;
                let mrtd = igvm::measurement::generate_tdx_measurement(igvm.directives(), mask)
                    .context("computing the CVM IGVM's TDX launch measurement")?;
                Ok(Self::Tdx { mrtd })
            }
            _ => anyhow::bail!("expected SNP or TDX isolation, got {isolation:?}"),
        }
    }

    fn from_snp_id_block(igvm: &igvm::IgvmFile) -> anyhow::Result<Self> {
        use igvm::IgvmDirectiveHeader;
        use sha2::Digest;
        use x86defs::snp::SnpPspIdAuthPublicKey;
        use zerocopy::FromZeros;
        use zerocopy::IntoBytes;

        let mut blocks = igvm.directives().iter().filter_map(|header| match header {
            IgvmDirectiveHeader::SnpIdBlock {
                ld, id_public_key, ..
            } => Some((*ld, id_public_key)),
            _ => None,
        });
        let (measurement, key) = blocks.next().context("CVM IGVM has no SNP ID block")?;
        anyhow::ensure!(
            blocks.next().is_none(),
            "CVM IGVM has multiple SNP ID blocks"
        );

        // The PSP hashes the padded ID_AUTH key, not the shorter IGVM encoding.
        let public_key = SnpPspIdAuthPublicKey {
            curve: key.curve,
            qx: key.qx,
            qy: key.qy,
            ..SnpPspIdAuthPublicKey::new_zeroed()
        };
        Ok(Self::Snp {
            measurement,
            id_key_digest: sha2::Sha384::digest(public_key.as_bytes()).into(),
        })
    }

    fn from_report(
        request: &openhcl_attestation_protocol::igvm_attest::get::IgvmAttestRequestBase,
    ) -> anyhow::Result<Self> {
        use openhcl_attestation_protocol::igvm_attest::get::IgvmAttestReportType;
        use zerocopy::FromBytes;

        match request.request_data.report_type {
            IgvmAttestReportType::SNP_VM_REPORT => {
                let report = x86defs::snp::SnpReport::read_from_bytes(&request.attestation_report)
                    .ok()
                    .context("invalid SNP report size")?;
                Ok(Self::Snp {
                    measurement: report.measurement,
                    id_key_digest: report.id_key_digest,
                })
            }
            IgvmAttestReportType::TDX_VM_REPORT => {
                // The vTPM pads a TDREPORT to the size of an SNP report.
                let (report, _) =
                    x86defs::tdx::TdReport::read_from_prefix(&request.attestation_report)
                        .ok()
                        .context("truncated TDX report")?;
                Ok(Self::Tdx {
                    mrtd: report.td_info.td_info_base.mr_td,
                })
            }
            other => anyhow::bail!("expected an SNP or TDX attestation report, got {other:?}"),
        }
    }
}

#[cfg(windows)]
async fn create_vmgs_with_igvm(
    vmgstool: &Path,
    vmgs_path: &Path,
    firmware_dll: &Path,
    resource_code: &str,
    igvm: &[u8],
    capacity: Option<u64>,
) -> anyhow::Result<()> {
    const GUEST_STATE_HEADROOM: u64 = 64 * MIB;
    let capacity = capacity
        .unwrap_or_else(|| (igvm.len() as u64).next_multiple_of(MIB) + GUEST_STATE_HEADROOM);

    let mut cmd = Command::new(vmgstool);
    cmd.arg("create")
        .arg("--filepath")
        .arg(vmgs_path)
        .arg("--file-size")
        .arg(capacity.to_string());
    run_host_cmd(cmd).await?;

    let mut cmd = Command::new(vmgstool);
    cmd.arg("copy-igvmfile")
        .arg("--filepath")
        .arg(vmgs_path)
        .arg("--data-path")
        .arg(firmware_dll)
        .args(["--resource-code", resource_code]);
    run_host_cmd(cmd).await?;

    let vhd = disk_vhd1::Vhd1Disk::open_fixed(std::fs::File::open(vmgs_path)?, true)?;
    let mut vmgs = vmgs::Vmgs::open(disk_backend::Disk::new(vhd)?, None).await?;
    anyhow::ensure!(
        vmgs.read_file(vmgs::FileId::GUEST_FIRMWARE).await? == igvm,
        "VMGS GUEST_FIRMWARE does not match the CVM IGVM"
    );
    Ok(())
}

/// Test vmgstool remove-boot-entries command to make sure it removes the
/// invalid boot entries and the vm boots.
#[vmm_test(
    openvmm_openhcl_uefi_x64(vhd(ubuntu_2504_server_x64))[VMGSTOOL_NATIVE, VMGS_WITH_BOOT_ENTRY],
    hyperv_openhcl_uefi_aarch64(vhd(ubuntu_2404_server_aarch64))[VMGSTOOL_NATIVE, VMGS_WITH_BOOT_ENTRY],
    hyperv_openhcl_uefi_x64(vhd(ubuntu_2504_server_x64))[VMGSTOOL_NATIVE, VMGS_WITH_BOOT_ENTRY],
)]
async fn vmgstool_remove_boot_entries<T: PetriVmmBackend>(
    config: PetriVmBuilder<T>,
    (vmgstool, initial_vmgs): (
        ResolvedArtifact<impl IsVmgsTool>,
        ResolvedArtifact<VMGS_WITH_BOOT_ENTRY>,
    ),
) -> Result<(), anyhow::Error> {
    let temp_dir = tempfile::tempdir()?;
    let vmgs_path = temp_dir.path().join("test.vmgs");
    let vmgstool_path = vmgstool.get();

    std::fs::copy(initial_vmgs.get(), &vmgs_path)?;

    let mut cmd = Command::new(vmgstool_path);
    cmd.arg("uefi-nvram")
        .arg("remove-boot-entries")
        .arg("--filepath")
        .arg(&vmgs_path);

    run_host_cmd(cmd).await?;

    let (vm, agent) = config
        .with_guest_state_lifetime(PetriGuestStateLifetime::Disk)
        .with_persistent_vmgs(&vmgs_path)
        .run()
        .await?;

    agent.power_off().await?;
    vm.wait_for_clean_teardown().await?;

    Ok(())
}

/// Test key for encrypting VMGS that matches test seed and bios guid in the
/// openvmm guest emulation device.
const TEST_GSP_BY_ID: [u8; 32] = [
    0x30, 0x4, 0xE2, 0x1E, 0x2E, 0x5E, 0x26, 0xDA, 0x18, 0xFA, 0x7F, 0x3, 0x8, 0x29, 0xB8, 0x91,
    0x61, 0xAD, 0x54, 0xB4, 0xAC, 0x4D, 0x9A, 0xEF, 0x72, 0xB3, 0x28, 0x41, 0xF2, 0xB7, 0x5, 0x1A,
];

/// Test vmgstool encryption
#[openvmm_test(
    openvmm_openhcl_uefi_x64(vhd(ubuntu_2504_server_x64))[VMGSTOOL_NATIVE],
)]
async fn vmgstool_encryption<T: PetriVmmBackend>(
    config: PetriVmBuilder<T>,
    (vmgstool,): (ResolvedArtifact<impl IsVmgsTool>,),
) -> Result<(), anyhow::Error> {
    let temp_dir = tempfile::tempdir()?;
    let vmgs_path = temp_dir.path().join("test.vmgs");
    let key_path = temp_dir.path().join("key.bin");
    let vmgstool_path = vmgstool.get();

    std::fs::write(&key_path, TEST_GSP_BY_ID)?;

    let mut cmd = Command::new(vmgstool_path);
    cmd.arg("create")
        .arg("--filepath")
        .arg(&vmgs_path)
        .arg("--keypath")
        .arg(&key_path)
        .arg("--encryptionalgorithm")
        .arg("AES_GCM");
    run_host_cmd(cmd).await?;

    let (vm, agent) = config
        .with_guest_state_lifetime(PetriGuestStateLifetime::Disk)
        .with_persistent_vmgs(&vmgs_path)
        .with_guest_state_encryption(GuestStateEncryptionPolicy::GspById(true))
        .run()
        .await?;

    agent.power_off().await?;
    vm.wait_for_clean_teardown().await?;

    run_vmgstool_verification(vmgstool_path, &vmgs_path, Some(&key_path), &temp_dir).await?;

    Ok(())
}

/// test some vmgstool commands by verifying that the vmgs file is in a good state
async fn run_vmgstool_verification(
    vmgstool_path: &Path,
    vmgs_path: &Path,
    key_path: Option<&Path>,
    temp_dir: &TempDir,
) -> anyhow::Result<()> {
    // check that the headers are valid
    let mut cmd = Command::new(vmgstool_path);
    cmd.arg("dump-headers").arg("--filepath").arg(vmgs_path);
    run_host_cmd(cmd).await?;

    // make sure the vmgs was actually used and that there are some boot
    // entries now.
    let mut cmd = Command::new(vmgstool_path);
    cmd.arg("query-size")
        .arg("--filepath")
        .arg(vmgs_path)
        .arg("--file-id")
        .arg("1");
    run_host_cmd(cmd).await?;

    let mut cmd = Command::new(vmgstool_path);
    cmd.arg("uefi-nvram")
        .arg("remove-boot-entries")
        .arg("--filepath")
        .arg(vmgs_path)
        .arg("--dry-run");
    if let Some(key_path) = key_path {
        cmd.arg("--keypath").arg(key_path);
    }
    run_host_cmd(cmd).await?;

    // check encryption
    let mut cmd = Command::new(vmgstool_path);
    cmd.arg("query-encryption").arg("--filepath").arg(vmgs_path);
    let res = run_host_cmd(cmd).await;
    let code = match res {
        Ok(_) => Some(0),
        Err(CommandError::Command(status, _)) => status.code(),
        _ => None,
    };
    if key_path.is_none() {
        // No encryption
        assert_eq!(code, Some(2));
    } else {
        // GspById
        assert_eq!(code, Some(6));
    }

    // write and read
    let data_path = temp_dir.path().join("test.bin");
    let contents = b"hello world";
    std::fs::write(&data_path, contents)?;

    let mut cmd = Command::new(vmgstool_path);
    cmd.arg("write")
        .arg("--filepath")
        .arg(vmgs_path)
        .arg("--data-path")
        .arg(&data_path)
        .arg("--fileid")
        .arg("3")
        .arg("--allow-overwrite");
    if let Some(key_path) = key_path {
        cmd.arg("--keypath").arg(key_path);
    }
    run_host_cmd(cmd).await?;

    let out_data_path = temp_dir.path().join("out.bin");
    let mut cmd = Command::new(vmgstool_path);
    cmd.arg("dump")
        .arg("--filepath")
        .arg(vmgs_path)
        .arg("--data-path")
        .arg(&out_data_path)
        .arg("--fileid")
        .arg("3");
    if let Some(key_path) = key_path {
        cmd.arg("--keypath").arg(key_path);
    }
    run_host_cmd(cmd).await?;

    let output = std::fs::read(&out_data_path)?;
    assert_eq!(&contents[..], &output[..]);

    let mut cmd = Command::new(vmgstool_path);
    cmd.arg("move")
        .arg("--filepath")
        .arg(vmgs_path)
        .arg("--src")
        .arg("3")
        .arg("--dst")
        .arg("17");
    if let Some(key_path) = key_path {
        cmd.arg("--keypath").arg(key_path);
    }
    run_host_cmd(cmd).await?;

    let out_data_path = temp_dir.path().join("out.bin");
    let mut cmd = Command::new(vmgstool_path);
    cmd.arg("dump")
        .arg("--filepath")
        .arg(vmgs_path)
        .arg("--data-path")
        .arg(&out_data_path)
        .arg("--fileid")
        .arg("17");
    if let Some(key_path) = key_path {
        cmd.arg("--keypath").arg(key_path);
    }
    run_host_cmd(cmd).await?;

    let output = std::fs::read(&out_data_path)?;
    assert_eq!(&contents[..], &output[..]);

    Ok(())
}

/// Test vmgstool encryption
#[openvmm_test(
    openvmm_openhcl_uefi_x64(vhd(ubuntu_2504_server_x64))[VMGSTOOL_DEV_NATIVE],
)]
async fn vmgstool_update_key<T: PetriVmmBackend>(
    config: PetriVmBuilder<T>,
    (vmgstool,): (ResolvedArtifact<impl IsVmgsTool>,),
) -> Result<(), anyhow::Error> {
    let temp_dir = tempfile::tempdir()?;
    let vmgs_path = temp_dir.path().join("test.vmgs");
    let key1_path = temp_dir.path().join("key1.bin");
    let key2_path = temp_dir.path().join("key2.bin");
    let key3_path = temp_dir.path().join("key3.bin");
    let vmgstool_path = vmgstool.get();

    std::fs::write(&key3_path, TEST_GSP_BY_ID)?;

    let mut cmd = Command::new(vmgstool_path);
    cmd.arg("test")
        .arg("two-keys")
        .arg("--filepath")
        .arg(&vmgs_path)
        .arg("--first-key-path")
        .arg(&key1_path)
        .arg("--second-key-path")
        .arg(&key2_path);
    run_host_cmd(cmd).await?;

    let mut cmd = Command::new(vmgstool_path);
    cmd.arg("update-key")
        .arg("--filepath")
        .arg(&vmgs_path)
        .arg("--keypath")
        .arg(&key2_path)
        .arg("--newkeypath")
        .arg(&key3_path)
        .arg("--encryptionalgorithm")
        .arg("AES_GCM");
    run_host_cmd(cmd).await?;

    let (vm, agent) = config
        .with_guest_state_lifetime(PetriGuestStateLifetime::Disk)
        .with_persistent_vmgs(&vmgs_path)
        .with_guest_state_encryption(GuestStateEncryptionPolicy::GspById(true))
        .run()
        .await?;

    agent.power_off().await?;
    vm.wait_for_clean_teardown().await?;

    run_vmgstool_verification(vmgstool_path, &vmgs_path, Some(&key3_path), &temp_dir).await?;

    Ok(())
}
