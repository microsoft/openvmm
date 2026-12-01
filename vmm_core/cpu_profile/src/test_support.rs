// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Fixtures shared by the unit tests.

use crate::CpuProfile;
use crate::Hex32;
use crate::Hex64;
use crate::cpuid::CpuidEntry;
use crate::fingerprint::BackendFingerprint;
use crate::fingerprint::CpuFingerprint;
use crate::fingerprint::IA32_ARCH_CAPABILITIES;
use crate::fingerprint::ToolIdentity;
use crate::host::HostCpu;
use crate::host::HostIdentity;
use crate::host::HostOs;
use crate::hv_banks::HvFeatures;
use crate::signature::decode_signature;

/// Returns the pinned profile `id`.
pub(crate) fn profile(id: &str) -> &'static CpuProfile {
    crate::pinned(id).unwrap_or_else(|error| panic!("{error}"))
}

/// Returns a profile's CPUID values as fingerprint entries.
pub(crate) fn profile_entries(profile: &CpuProfile) -> Vec<CpuidEntry> {
    profile
        .cpuid()
        .iter()
        .map(|entry| CpuidEntry::new(entry.leaf.0, entry.subleaf.map(|s| s.0), entry.values()))
        .collect()
}

/// Returns the fingerprint of a host whose `backend` supports exactly
/// `profile`: its CPUID values and, as a KVM host would report it, its pinned
/// `IA32_ARCH_CAPABILITIES` value.
pub(crate) fn fingerprint(profile: &CpuProfile, backend: &str) -> CpuFingerprint {
    fingerprint_with(profile, backend, profile_entries(profile))
}

/// Returns the fingerprint of a host whose `backend` reports `cpuid`, of
/// `profile`'s CPU.
pub(crate) fn fingerprint_with(
    profile: &CpuProfile,
    backend: &str,
    cpuid: Vec<CpuidEntry>,
) -> CpuFingerprint {
    let host = host_identity(profile.vendor().as_bytes(), &|leaf| profile.lookup(leaf, 0));
    let mut backend = BackendFingerprint::new(backend, "test", cpuid);
    backend.msrs.arch_capabilities = profile
        .msr(IA32_ARCH_CAPABILITIES)
        .map(|(value, _)| Hex64(value));
    CpuFingerprint::new(tool(), host, backend)
}

/// Returns the fingerprint of a host whose `backend` reports `cpuid`, of the
/// CPU whose vendor, signature, and brand `cpuid` reports.
pub(crate) fn host_fingerprint(backend: &str, cpuid: Vec<CpuidEntry>) -> CpuFingerprint {
    backend_host_fingerprint(BackendFingerprint::new(backend, "test", cpuid))
}

/// Returns the fingerprint of a host whose backend reports `backend`, of the
/// CPU whose vendor, signature, and brand the backend's CPUID reports.
fn backend_host_fingerprint(backend: BackendFingerprint) -> CpuFingerprint {
    let leaf = |leaf| crate::cpuid::lookup(&backend.cpuid, leaf, 0).unwrap_or_default();
    let [_, ebx, ecx, edx] = leaf(0);
    let host = host_identity(&crate::signature::vendor_bytes(ebx, edx, ecx), &leaf);
    CpuFingerprint::new(tool(), host, backend)
}

fn tool() -> ToolIdentity {
    ToolIdentity {
        name: "test".to_owned(),
        version: "0".to_owned(),
    }
}

/// Returns the identity of a host of `vendor`'s CPU whose signature and
/// brand string `cpuid(leaf)` reports.
fn host_identity(vendor: &[u8], cpuid: &dyn Fn(u32) -> [u32; 4]) -> HostIdentity {
    let signature = cpuid(1)[0];
    let (family, model, stepping) = decode_signature(vendor, signature);
    let brand = (0x8000_0002..=0x8000_0004)
        .flat_map(cpuid)
        .flat_map(u32::to_le_bytes)
        .collect::<Vec<_>>();
    HostIdentity {
        cpu: HostCpu {
            vendor: String::from_utf8_lossy(vendor).into_owned(),
            signature: Hex32(signature),
            family,
            model,
            stepping,
            brand: String::from_utf8_lossy(&brand)
                .trim_end_matches('\0')
                .to_owned(),
            microcode: Vec::new(),
            invariant_tsc: true,
            tsc_deadline: true,
            tsc_adjust: true,
        },
        os: HostOs {
            kind: "linux".to_owned(),
            release: None,
            version: None,
            cpu_flags: Vec::new(),
            clocksource: None,
            available_clocksources: Vec::new(),
        },
        hypervisor: None,
    }
}

/// The CPUID of an AMD EPYC 7763 (Milan: family 0x19, model 1, stepping 1)
/// as a WHP probe partition presents it on an Azure host, which
/// `--cpu-fingerprint` recorded: each leaf, subleaf, and the registers. WHP
/// offers that host neither the speculation controls of `0x80000008` EBX nor
/// anything in `0x80000021`, and reports no cache sharing in `0x8000001D`.
pub(crate) const MILAN_WHP_CPUID: [(u32, Option<u32>, [u32; 4]); 57] = [
    (0x0, None, [0xd, 0x6874_7541, 0x444d_4163, 0x6974_6e65]),
    (0x1, None, [0x00a0_0f11, 0x800, 0x76fa_3203, 0x078b_fbff]),
    (0x2, None, [0; 4]),
    (0x3, None, [0; 4]),
    (0x4, Some(0), [0; 4]),
    (0x5, None, [0; 4]),
    (0x6, None, [0, 0, 1, 0]),
    (0x7, Some(0), [0, 0x219c_07a9, 0x0040_0684, 0x10]),
    (0x8, None, [0; 4]),
    (0x9, None, [0; 4]),
    (0xa, None, [0; 4]),
    (0xb, Some(0), [0; 4]),
    (0xc, None, [0; 4]),
    (0xd, Some(0), [0x7, 0x340, 0x340, 0]),
    (0xd, Some(1), [0xf, 0x368, 0x1800, 0]),
    (0xd, Some(2), [0x100, 0x240, 0, 0]),
    (0xd, Some(0xb), [0x10, 0, 1, 0]),
    (0xd, Some(0xc), [0x18, 0, 1, 0]),
    (0x4000_0000, None, [0; 4]),
    (
        0x8000_0000,
        None,
        [0x8000_0021, 0x6874_7541, 0x444d_4163, 0x6974_6e65],
    ),
    (
        0x8000_0001,
        None,
        [0x00a0_0f11, 0x4000_0000, 0x0040_03f3, 0x2fd3_fbff],
    ),
    (
        0x8000_0002,
        None,
        [0x2044_4d41, 0x4359_5045, 0x3637_3720, 0x3436_2033],
    ),
    (
        0x8000_0003,
        None,
        [0x726f_432d, 0x7250_2065, 0x7365_636f, 0x2072_6f73],
    ),
    (
        0x8000_0004,
        None,
        [0x2020_2020, 0x2020_2020, 0x2020_2020, 0x0020_2020],
    ),
    (
        0x8000_0005,
        None,
        [0xff40_ff40, 0xff40_ff40, 0x2008_0140, 0x2008_0140],
    ),
    (
        0x8000_0006,
        None,
        [0x4800_2200, 0x6800_4200, 0x0200_6140, 0x0800_9140],
    ),
    (0x8000_0007, None, [0; 4]),
    (0x8000_0008, None, [0x3030, 0x3000_0015, 0, 0x0001_0000]),
    (0x8000_0009, None, [0; 4]),
    (0x8000_000a, None, [0; 4]),
    (0x8000_000b, None, [0; 4]),
    (0x8000_000c, None, [0; 4]),
    (0x8000_000d, None, [0; 4]),
    (0x8000_000e, None, [0; 4]),
    (0x8000_000f, None, [0; 4]),
    (0x8000_0010, None, [0; 4]),
    (0x8000_0011, None, [0; 4]),
    (0x8000_0012, None, [0; 4]),
    (0x8000_0013, None, [0; 4]),
    (0x8000_0014, None, [0; 4]),
    (0x8000_0015, None, [0; 4]),
    (0x8000_0016, None, [0; 4]),
    (0x8000_0017, None, [0; 4]),
    (0x8000_0018, None, [0; 4]),
    (0x8000_0019, None, [0; 4]),
    (0x8000_001a, None, [0x2, 0, 0, 0]),
    (0x8000_001b, None, [0; 4]),
    (0x8000_001c, None, [0; 4]),
    (0x8000_001d, Some(0), [0x121, 0x01c0_003f, 0x3f, 0]),
    (0x8000_001d, Some(1), [0x122, 0x01c0_003f, 0x3f, 0]),
    (0x8000_001d, Some(2), [0x143, 0x01c0_003f, 0x3ff, 0x2]),
    (0x8000_001d, Some(3), [0x163, 0x03c0_003f, 0x7fff, 0x1]),
    (0x8000_001d, Some(4), [0; 4]),
    (0x8000_001e, None, [0; 4]),
    (0x8000_001f, None, [0; 4]),
    (0x8000_0020, None, [0; 4]),
    (0x8000_0021, None, [0; 4]),
];

/// Returns [`MILAN_WHP_CPUID`] as fingerprint entries.
pub(crate) fn milan_whp_entries() -> Vec<CpuidEntry> {
    entries(&MILAN_WHP_CPUID)
}

/// The CPUID of an AMD EPYC 9V74 (Genoa: family 0x19, model 0x11,
/// stepping 1) as KVM reports it (`KVM_GET_SUPPORTED_CPUID`) in an Azure VM
/// with nested virtualization, a GitHub-hosted Actions runner, which
/// `--cpu-fingerprint` recorded: each leaf, subleaf, and the registers.
/// That KVM offers only the x87, SSE, and AVX XSAVE states, PSFD without a
/// `SPEC_CTRL` control, and, as KVM does on every AMD host, Intel's
/// `IA32_ARCH_CAPABILITIES` enumeration.
pub(crate) const GENOA_KVM_CPUID: [(u32, Option<u32>, [u32; 4]); 71] = [
    (0x0, None, [0x1c, 0x6874_7541, 0x444d_4163, 0x6974_6e65]),
    (
        0x1,
        None,
        [0x00a1_0f11, 0x0010_0800, 0xf7fa_3203, 0x078b_fbff],
    ),
    (0x2, None, [0; 4]),
    (0x3, None, [0; 4]),
    (0x4, Some(0), [0; 4]),
    (0x5, None, [0; 4]),
    (0x6, None, [0x4, 0, 0, 0]),
    (0x7, Some(0), [0, 0x219c_07ab, 0x0040_0604, 0x2000_0010]),
    (0x8, None, [0; 4]),
    (0x9, None, [0; 4]),
    (0xa, None, [0; 4]),
    (0xb, Some(0), [0; 4]),
    (0xc, None, [0; 4]),
    (0xd, Some(0), [0x7, 0x340, 0x340, 0]),
    (0xd, Some(1), [0xf, 0x340, 0, 0]),
    (0xd, Some(2), [0x100, 0x240, 0, 0]),
    (0xe, None, [0; 4]),
    (0xf, Some(0), [0; 4]),
    (0x10, Some(0), [0; 4]),
    (0x11, None, [0; 4]),
    (0x12, Some(0), [0; 4]),
    (0x13, None, [0; 4]),
    (0x14, Some(0), [0; 4]),
    (0x15, None, [0; 4]),
    (0x16, None, [0; 4]),
    (0x17, Some(0), [0; 4]),
    (0x18, Some(0), [0; 4]),
    (0x19, None, [0; 4]),
    (0x1a, None, [0; 4]),
    (0x1b, None, [0; 4]),
    (0x1c, None, [0; 4]),
    (
        0x4000_0000,
        None,
        [0x4000_0001, 0x4b4d_564b, 0x564b_4d56, 0x4d],
    ),
    (0x4000_0001, None, [0x0100_7efb, 0, 0, 0]),
    (
        0x8000_0000,
        None,
        [0x8000_0021, 0x6874_7541, 0x444d_4163, 0x6974_6e65],
    ),
    (
        0x8000_0001,
        None,
        [0x00a1_0f11, 0x4000_0000, 0x0040_03f7, 0x2fd3_fbff],
    ),
    (0x8000_0002, None, [0; 4]),
    (0x8000_0003, None, [0; 4]),
    (0x8000_0004, None, [0; 4]),
    (
        0x8000_0005,
        None,
        [0xff48_ff40, 0xff48_ff40, 0x2008_0140, 0x2008_0140],
    ),
    (
        0x8000_0006,
        None,
        [0x5c00_2200, 0x6c00_4200, 0x0400_6140, 0x0a00_9140],
    ),
    (0x8000_0007, None, [0, 0, 0, 0x100]),
    (0x8000_0008, None, [0x0030_3030, 0x1000_0005, 0x400f, 0]),
    (0x8000_0009, None, [0; 4]),
    (0x8000_000a, None, [0x1, 0x8, 0, 0x1000_9479]),
    (0x8000_000b, None, [0; 4]),
    (0x8000_000c, None, [0; 4]),
    (0x8000_000d, None, [0; 4]),
    (0x8000_000e, None, [0; 4]),
    (0x8000_000f, None, [0; 4]),
    (0x8000_0010, None, [0; 4]),
    (0x8000_0011, None, [0; 4]),
    (0x8000_0012, None, [0; 4]),
    (0x8000_0013, None, [0; 4]),
    (0x8000_0014, None, [0; 4]),
    (0x8000_0015, None, [0; 4]),
    (0x8000_0016, None, [0; 4]),
    (0x8000_0017, None, [0; 4]),
    (0x8000_0018, None, [0; 4]),
    (0x8000_0019, None, [0; 4]),
    (0x8000_001a, None, [0x2, 0, 0, 0]),
    (0x8000_001b, None, [0; 4]),
    (0x8000_001c, None, [0; 4]),
    (0x8000_001d, Some(0), [0x4121, 0x01c0_003f, 0x3f, 0]),
    (0x8000_001d, Some(1), [0x4122, 0x01c0_003f, 0x3f, 0]),
    (0x8000_001d, Some(2), [0x4143, 0x01c0_003f, 0x7ff, 0x2]),
    (
        0x8000_001d,
        Some(3),
        [0x0003_c163, 0x03c0_003f, 0x7fff, 0x1],
    ),
    (0x8000_001d, Some(4), [0; 4]),
    (0x8000_001e, None, [0; 4]),
    (0x8000_001f, None, [0; 4]),
    (0x8000_0020, None, [0; 4]),
    (0x8000_0021, None, [0x204, 0, 0x6, 0]),
];

/// Returns [`GENOA_KVM_CPUID`] as fingerprint entries.
pub(crate) fn genoa_kvm_entries() -> Vec<CpuidEntry> {
    entries(&GENOA_KVM_CPUID)
}

/// The CPUID of an AMD EPYC 9V74 (Genoa: family 0x19, model 0x11,
/// stepping 1) as MSHV presents it in an Azure VM with nested
/// virtualization, which `--cpu-fingerprint` recorded: each leaf, subleaf,
/// and the registers of a probe partition that enables every processor and
/// XSAVE feature of the host partition ([`GENOA_MSHV_HOST`]). That MSHV
/// offers AVX-512 and CET's XSAVE states, enumerates the basic leaves only up
/// to 0xD, and presents nothing in `0x80000021`: neither `LFENCE`
/// serialization nor the TSA immunities that the Genoa runner's Azure host
/// presents to KVM ([`GENOA_KVM_CPUID`]).
pub(crate) const GENOA_MSHV_CPUID: [(u32, Option<u32>, [u32; 4]); 61] = [
    (0x0, None, [0xd, 0x6874_7541, 0x444d_4163, 0x6974_6e65]),
    (0x1, None, [0x00a1_0f11, 0x800, 0x76fa_3203, 0x078b_fbff]),
    (0x2, None, [0; 4]),
    (0x3, None, [0; 4]),
    (0x4, Some(0), [0; 4]),
    (0x5, None, [0; 4]),
    (0x6, None, [0, 0, 0x1, 0]),
    (0x7, Some(0), [0x1, 0xf1bf_07a9, 0x0040_5fc6, 0x10]),
    (0x7, Some(1), [0x20, 0, 0, 0]),
    (0x8, None, [0; 4]),
    (0x9, None, [0; 4]),
    (0xa, None, [0; 4]),
    (0xb, Some(0), [0; 4]),
    (0xc, None, [0; 4]),
    (0xd, Some(0), [0xe7, 0x980, 0x980, 0]),
    (0xd, Some(1), [0xf, 0x9a8, 0x1800, 0]),
    (0xd, Some(2), [0x100, 0x240, 0, 0]),
    (0xd, Some(5), [0x40, 0x340, 0, 0]),
    (0xd, Some(6), [0x200, 0x380, 0, 0]),
    (0xd, Some(7), [0x400, 0x580, 0, 0]),
    (0xd, Some(0xb), [0x10, 0, 0x1, 0]),
    (0xd, Some(0xc), [0x18, 0, 0x1, 0]),
    (0x4000_0000, None, [0; 4]),
    (
        0x8000_0000,
        None,
        [0x8000_0021, 0x6874_7541, 0x444d_4163, 0x6974_6e65],
    ),
    (
        0x8000_0001,
        None,
        [0x00a1_0f11, 0x4000_0000, 0x0040_03f3, 0x2fd3_fbff],
    ),
    (
        0x8000_0002,
        None,
        [0x2044_4d41, 0x4359_5045, 0x3756_3920, 0x3038_2034],
    ),
    (
        0x8000_0003,
        None,
        [0x726f_432d, 0x7250_2065, 0x7365_636f, 0x2072_6f73],
    ),
    (
        0x8000_0004,
        None,
        [0x2020_2020, 0x2020_2020, 0x2020_2020, 0x0020_2020],
    ),
    (
        0x8000_0005,
        None,
        [0xff48_ff40, 0xff48_ff40, 0x2008_0140, 0x2008_0140],
    ),
    (
        0x8000_0006,
        None,
        [0x5c00_2200, 0x6c00_4200, 0x0400_6140, 0x0a00_9140],
    ),
    (0x8000_0007, None, [0; 4]),
    (0x8000_0008, None, [0x3030, 0x3000_0015, 0, 0x0001_0000]),
    (0x8000_0009, None, [0; 4]),
    (0x8000_000a, None, [0; 4]),
    (0x8000_000b, None, [0; 4]),
    (0x8000_000c, None, [0; 4]),
    (0x8000_000d, None, [0; 4]),
    (0x8000_000e, None, [0; 4]),
    (0x8000_000f, None, [0; 4]),
    (0x8000_0010, None, [0; 4]),
    (0x8000_0011, None, [0; 4]),
    (0x8000_0012, None, [0; 4]),
    (0x8000_0013, None, [0; 4]),
    (0x8000_0014, None, [0; 4]),
    (0x8000_0015, None, [0; 4]),
    (0x8000_0016, None, [0; 4]),
    (0x8000_0017, None, [0; 4]),
    (0x8000_0018, None, [0; 4]),
    (0x8000_0019, None, [0; 4]),
    (0x8000_001a, None, [0x2, 0, 0, 0]),
    (0x8000_001b, None, [0; 4]),
    (0x8000_001c, None, [0; 4]),
    (0x8000_001d, Some(0), [0x121, 0x01c0_003f, 0x3f, 0]),
    (0x8000_001d, Some(1), [0x122, 0x01c0_003f, 0x3f, 0]),
    (0x8000_001d, Some(2), [0x143, 0x01c0_003f, 0x7ff, 0x2]),
    (0x8000_001d, Some(3), [0x163, 0x03c0_003f, 0x7fff, 0x1]),
    (0x8000_001d, Some(4), [0; 4]),
    (0x8000_001e, None, [0; 4]),
    (0x8000_001f, None, [0; 4]),
    (0x8000_0020, None, [0; 4]),
    (0x8000_0021, None, [0; 4]),
];

/// The processor features that the host partition of [`GENOA_MSHV_CPUID`]'s
/// host offers its child partitions: none of the TSA immunities.
pub(crate) const GENOA_MSHV_HOST: HvFeatures = HvFeatures {
    banks: [0x0602_0fcb_67f7_9fbf, 0x0000_0050_e000_01ed],
    xsave: 0xff_ffdf,
};

/// Returns the fingerprint of the MSHV host of [`GENOA_MSHV_CPUID`], with
/// its processor features.
pub(crate) fn genoa_mshv_fingerprint() -> CpuFingerprint {
    let mut backend = BackendFingerprint::new("mshv", "test", entries(&GENOA_MSHV_CPUID));
    let [bank0, bank1] = GENOA_MSHV_HOST.banks;
    backend.set_feature_bank("mshv.host.ProcessorFeatures0", bank0);
    backend.set_feature_bank("mshv.host.ProcessorFeatures1", bank1);
    backend.set_feature_bank("mshv.host.ProcessorXsaveFeatures", GENOA_MSHV_HOST.xsave);
    backend_host_fingerprint(backend)
}

/// The CPUID of an AMD EPYC 9V74 (Genoa: family 0x19, model 0x11,
/// stepping 1) as WHP presents it in an Azure VM with nested
/// virtualization, which `--cpu-fingerprint` recorded (microsoft/nvx#928):
/// each leaf, subleaf, and the registers of a probe partition that enables
/// every processor and XSAVE feature WHP offers ([`GENOA_WHP_HOST`]). That
/// WHP offers the x87, SSE, AVX, and CET XSAVE states, enumerates the basic
/// leaves only up to 0xD, and presents nothing in `0x80000021`: neither
/// `LFENCE` serialization nor the TSA immunities that the Genoa runner's
/// Azure host presents to KVM ([`GENOA_KVM_CPUID`]). Its CPUID is the Milan
/// host's ([`MILAN_WHP_CPUID`]) but for the CPU's identity and its cache and
/// TLB descriptors.
pub(crate) const GENOA_WHP_CPUID: [(u32, Option<u32>, [u32; 4]); 57] = [
    (0x0, None, [0xd, 0x6874_7541, 0x444d_4163, 0x6974_6e65]),
    (0x1, None, [0x00a1_0f11, 0x800, 0x76fa_3203, 0x078b_fbff]),
    (0x2, None, [0; 4]),
    (0x3, None, [0; 4]),
    (0x4, Some(0), [0; 4]),
    (0x5, None, [0; 4]),
    (0x6, None, [0, 0, 0x1, 0]),
    (0x7, Some(0), [0, 0x219c_07a9, 0x0040_0684, 0x10]),
    (0x8, None, [0; 4]),
    (0x9, None, [0; 4]),
    (0xa, None, [0; 4]),
    (0xb, Some(0), [0; 4]),
    (0xc, None, [0; 4]),
    (0xd, Some(0), [0x7, 0x340, 0x340, 0]),
    (0xd, Some(1), [0xf, 0x368, 0x1800, 0]),
    (0xd, Some(2), [0x100, 0x240, 0, 0]),
    (0xd, Some(0xb), [0x10, 0, 0x1, 0]),
    (0xd, Some(0xc), [0x18, 0, 0x1, 0]),
    (0x4000_0000, None, [0; 4]),
    (
        0x8000_0000,
        None,
        [0x8000_0021, 0x6874_7541, 0x444d_4163, 0x6974_6e65],
    ),
    (
        0x8000_0001,
        None,
        [0x00a1_0f11, 0x4000_0000, 0x0040_03f3, 0x2fd3_fbff],
    ),
    (
        0x8000_0002,
        None,
        [0x2044_4d41, 0x4359_5045, 0x3756_3920, 0x3038_2034],
    ),
    (
        0x8000_0003,
        None,
        [0x726f_432d, 0x7250_2065, 0x7365_636f, 0x2072_6f73],
    ),
    (
        0x8000_0004,
        None,
        [0x2020_2020, 0x2020_2020, 0x2020_2020, 0x0020_2020],
    ),
    (
        0x8000_0005,
        None,
        [0xff48_ff40, 0xff48_ff40, 0x2008_0140, 0x2008_0140],
    ),
    (
        0x8000_0006,
        None,
        [0x5c00_2200, 0x6c00_4200, 0x0400_6140, 0x0a00_9140],
    ),
    (0x8000_0007, None, [0; 4]),
    (0x8000_0008, None, [0x3030, 0x3000_0015, 0, 0x0001_0000]),
    (0x8000_0009, None, [0; 4]),
    (0x8000_000a, None, [0; 4]),
    (0x8000_000b, None, [0; 4]),
    (0x8000_000c, None, [0; 4]),
    (0x8000_000d, None, [0; 4]),
    (0x8000_000e, None, [0; 4]),
    (0x8000_000f, None, [0; 4]),
    (0x8000_0010, None, [0; 4]),
    (0x8000_0011, None, [0; 4]),
    (0x8000_0012, None, [0; 4]),
    (0x8000_0013, None, [0; 4]),
    (0x8000_0014, None, [0; 4]),
    (0x8000_0015, None, [0; 4]),
    (0x8000_0016, None, [0; 4]),
    (0x8000_0017, None, [0; 4]),
    (0x8000_0018, None, [0; 4]),
    (0x8000_0019, None, [0; 4]),
    (0x8000_001a, None, [0x2, 0, 0, 0]),
    (0x8000_001b, None, [0; 4]),
    (0x8000_001c, None, [0; 4]),
    (0x8000_001d, Some(0), [0x121, 0x01c0_003f, 0x3f, 0]),
    (0x8000_001d, Some(1), [0x122, 0x01c0_003f, 0x3f, 0]),
    (0x8000_001d, Some(2), [0x143, 0x01c0_003f, 0x7ff, 0x2]),
    (0x8000_001d, Some(3), [0x163, 0x03c0_003f, 0x7fff, 0x1]),
    (0x8000_001d, Some(4), [0; 4]),
    (0x8000_001e, None, [0; 4]),
    (0x8000_001f, None, [0; 4]),
    (0x8000_0020, None, [0; 4]),
    (0x8000_0021, None, [0; 4]),
];

/// The processor features that WHP offers the host of [`GENOA_WHP_CPUID`],
/// as it does the Milan host: none of the TSA immunities.
pub(crate) const GENOA_WHP_HOST: HvFeatures = HvFeatures {
    banks: [0x0602_0fcb_67f7_9fbf, 0x0000_0000_2000_01ed],
    xsave: 0x50_381f,
};

/// Returns the fingerprint of the WHP host of [`GENOA_WHP_CPUID`], with its
/// processor features.
pub(crate) fn genoa_whp_fingerprint() -> CpuFingerprint {
    let mut backend = BackendFingerprint::new("whp", "test", entries(&GENOA_WHP_CPUID));
    let [bank0, bank1] = GENOA_WHP_HOST.banks;
    backend.set_feature_bank("whp.capability.ProcessorFeaturesBanks.bank0", bank0);
    backend.set_feature_bank("whp.capability.ProcessorFeaturesBanks.bank1", bank1);
    backend.set_feature_bank(
        "whp.capability.ProcessorXsaveFeatures",
        GENOA_WHP_HOST.xsave,
    );
    backend_host_fingerprint(backend)
}

/// The CPUID of an AMD EPYC 9V45 (Turin: family 0x1a, model 2, stepping 1)
/// as KVM reports it in an Azure VM with nested virtualization, a
/// GitHub-hosted Actions runner, which `--cpu-fingerprint` recorded. That
/// KVM offers the AVX-512 XSAVE states too, and, as on the Genoa runner,
/// PSFD without a `SPEC_CTRL` control and Intel's
/// `IA32_ARCH_CAPABILITIES` enumeration.
pub(crate) const TURIN_KVM_CPUID: [(u32, Option<u32>, [u32; 4]); 75] = [
    (0x0, None, [0x1c, 0x6874_7541, 0x444d_4163, 0x6974_6e65]),
    (
        0x1,
        None,
        [0x00b0_0f21, 0x0010_0800, 0xf7fa_3203, 0x078b_fbff],
    ),
    (0x2, None, [0; 4]),
    (0x3, None, [0; 4]),
    (0x4, Some(0), [0; 4]),
    (0x5, None, [0; 4]),
    (0x6, None, [0x4, 0, 0, 0]),
    (0x7, Some(0), [0x1, 0xf1bf_07ab, 0x0040_5f46, 0x2000_0110]),
    (0x7, Some(1), [0x30, 0, 0, 0]),
    (0x8, None, [0; 4]),
    (0x9, None, [0; 4]),
    (0xa, None, [0; 4]),
    (0xb, Some(0), [0; 4]),
    (0xc, None, [0; 4]),
    (0xd, Some(0), [0xe7, 0x980, 0x980, 0]),
    (0xd, Some(1), [0xf, 0x980, 0, 0]),
    (0xd, Some(2), [0x100, 0x240, 0, 0]),
    (0xd, Some(5), [0x40, 0x340, 0, 0]),
    (0xd, Some(6), [0x200, 0x380, 0, 0]),
    (0xd, Some(7), [0x400, 0x580, 0, 0]),
    (0xe, None, [0; 4]),
    (0xf, Some(0), [0; 4]),
    (0x10, Some(0), [0; 4]),
    (0x11, None, [0; 4]),
    (0x12, Some(0), [0; 4]),
    (0x13, None, [0; 4]),
    (0x14, Some(0), [0; 4]),
    (0x15, None, [0; 4]),
    (0x16, None, [0; 4]),
    (0x17, Some(0), [0; 4]),
    (0x18, Some(0), [0; 4]),
    (0x19, None, [0; 4]),
    (0x1a, None, [0; 4]),
    (0x1b, None, [0; 4]),
    (0x1c, None, [0; 4]),
    (
        0x4000_0000,
        None,
        [0x4000_0001, 0x4b4d_564b, 0x564b_4d56, 0x4d],
    ),
    (0x4000_0001, None, [0x0100_7efb, 0, 0, 0]),
    (
        0x8000_0000,
        None,
        [0x8000_0021, 0x6874_7541, 0x444d_4163, 0x6974_6e65],
    ),
    (
        0x8000_0001,
        None,
        [0x00b0_0f21, 0x4000_0000, 0x0040_03f7, 0x2fd3_fbff],
    ),
    (0x8000_0002, None, [0; 4]),
    (0x8000_0003, None, [0; 4]),
    (0x8000_0004, None, [0; 4]),
    (
        0x8000_0005,
        None,
        [0xff60_ff40, 0xff60_ff40, 0x300c_0140, 0x2008_0140],
    ),
    (
        0x8000_0006,
        None,
        [0x4080_2040, 0x6080_4040, 0x0400_8140, 0x0c00_9140],
    ),
    (0x8000_0007, None, [0, 0, 0, 0x100]),
    (0x8000_0008, None, [0x0030_3030, 0x5002_0005, 0x400f, 0]),
    (0x8000_0009, None, [0; 4]),
    (0x8000_000a, None, [0x1, 0x8, 0, 0x1000_9479]),
    (0x8000_000b, None, [0; 4]),
    (0x8000_000c, None, [0; 4]),
    (0x8000_000d, None, [0; 4]),
    (0x8000_000e, None, [0; 4]),
    (0x8000_000f, None, [0; 4]),
    (0x8000_0010, None, [0; 4]),
    (0x8000_0011, None, [0; 4]),
    (0x8000_0012, None, [0; 4]),
    (0x8000_0013, None, [0; 4]),
    (0x8000_0014, None, [0; 4]),
    (0x8000_0015, None, [0; 4]),
    (0x8000_0016, None, [0; 4]),
    (0x8000_0017, None, [0; 4]),
    (0x8000_0018, None, [0; 4]),
    (0x8000_0019, None, [0; 4]),
    (0x8000_001a, None, [0x2, 0, 0, 0]),
    (0x8000_001b, None, [0; 4]),
    (0x8000_001c, None, [0; 4]),
    (0x8000_001d, Some(0), [0x4121, 0x02c0_003f, 0x3f, 0]),
    (0x8000_001d, Some(1), [0x4122, 0x01c0_003f, 0x3f, 0]),
    (0x8000_001d, Some(2), [0x4143, 0x03c0_003f, 0x3ff, 0x2]),
    (
        0x8000_001d,
        Some(3),
        [0x0003_c163, 0x03c0_003f, 0x7fff, 0x1],
    ),
    (0x8000_001d, Some(4), [0; 4]),
    (0x8000_001e, None, [0; 4]),
    (0x8000_001f, None, [0; 4]),
    (0x8000_0020, None, [0; 4]),
    (0x8000_0021, None, [0x204, 0, 0x6, 0]),
];

/// Returns [`TURIN_KVM_CPUID`] as fingerprint entries.
pub(crate) fn turin_kvm_entries() -> Vec<CpuidEntry> {
    entries(&TURIN_KVM_CPUID)
}

/// The CPUID that KVM reports on the Ubuntu 24.04 and 26.04 GitHub-hosted
/// Actions runners with an AMD EPYC 9V45, under Linux 7.0
/// (7.0.0-1019-azure), as `--cpu-fingerprint` recorded it
/// (microsoft/nvx#409): [`TURIN_KVM_CPUID`], which `amd.turin.v1` derives
/// from, but for these leaves. The Azure hosts no longer present the TSA
/// immunities in `0x80000021` ECX, and this KVM offers CET's shadow stack
/// with its XSAVE states, and enumerates that `EFER.LMSLE` is unsupported.
pub(crate) const TURIN_KVM_LINUX_7_CHANGES: [(u32, Option<u32>, [u32; 4]); 6] = [
    (0x7, Some(0), [0x1, 0xf1bf_07ab, 0x0040_5fc6, 0x2000_0110]),
    (0xd, Some(1), [0xf, 0x9a8, 0x1800, 0]),
    (0xd, Some(0xb), [0x10, 0, 0x1, 0]),
    (0xd, Some(0xc), [0x18, 0, 0x1, 0]),
    (0x8000_0008, None, [0x0030_3030, 0x5012_0005, 0x400f, 0]),
    (0x8000_0021, None, [0x204, 0, 0, 0]),
];

/// The feature MSRs that the KVM of [`TURIN_KVM_LINUX_7_CHANGES`] reports:
/// the microcode patch level, `MSR_PLATFORM_INFO`, Intel's
/// `IA32_ARCH_CAPABILITIES` and `IA32_PERF_CAPABILITIES`, which KVM
/// emulates on AMD hosts too, and `DE_CFG`.
pub(crate) const TURIN_KVM_LINUX_7_MSRS: [(u32, u64); 5] = [
    (0x8b, 0xffff_ffff),
    (0xce, 0x8000_0000),
    (IA32_ARCH_CAPABILITIES, 0x4000_0000_0c00_0069),
    (0x345, 0),
    (0xc001_1029, 0x2),
];

/// Returns the fingerprint of the KVM of [`TURIN_KVM_LINUX_7_CHANGES`],
/// with its feature MSRs.
pub(crate) fn turin_kvm_linux_7_fingerprint() -> CpuFingerprint {
    let cpuid = changed_entries(&TURIN_KVM_CPUID, &TURIN_KVM_LINUX_7_CHANGES);
    let mut backend = BackendFingerprint::new("kvm", "test", cpuid);
    backend.set_feature_msrs(TURIN_KVM_LINUX_7_MSRS);
    backend_host_fingerprint(backend)
}

/// The CPUID that KVM reports on the Ubuntu 22.04 GitHub-hosted Actions
/// runners with an AMD EPYC 9V45, under Linux 6.8 (6.8.0-1070-azure), as
/// `--cpu-fingerprint` recorded it (microsoft/nvx#409): [`TURIN_KVM_CPUID`]
/// but for these leaves. As under Linux 7.0
/// ([`TURIN_KVM_LINUX_7_CHANGES`]), it has no TSA immunity. Its KVM
/// predates Linux 6.13, from which KVM offers the IBPB_RET enumeration,
/// `0x80000008` EBX bit 30, and it reports no guest physical address size
/// in `0x80000008` EAX, and neither the TSC-deadline timer nor the
/// hypervisor bit in leaf 1.
pub(crate) const TURIN_KVM_LINUX_6_8_CHANGES: [(u32, Option<u32>, [u32; 4]); 3] = [
    (
        0x1,
        None,
        [0x00b0_0f21, 0x0010_0800, 0x76fa_3203, 0x078b_fbff],
    ),
    (0x8000_0008, None, [0x3030, 0x1002_0005, 0x400f, 0]),
    (0x8000_0021, None, [0x204, 0, 0, 0]),
];

/// Returns the fingerprint of the KVM of [`TURIN_KVM_LINUX_6_8_CHANGES`],
/// with its feature MSRs, those of [`TURIN_KVM_LINUX_7_MSRS`] but
/// `MSR_PLATFORM_INFO`, which it does not report.
pub(crate) fn turin_kvm_linux_6_8_fingerprint() -> CpuFingerprint {
    let cpuid = changed_entries(&TURIN_KVM_CPUID, &TURIN_KVM_LINUX_6_8_CHANGES);
    let mut backend = BackendFingerprint::new("kvm", "test", cpuid);
    backend.set_feature_msrs(
        TURIN_KVM_LINUX_7_MSRS
            .into_iter()
            .filter(|&(index, _)| index != 0xce),
    );
    backend_host_fingerprint(backend)
}

/// The CPUID of an AMD EPYC 9V45 (Turin: family 0x1a, model 2, stepping 1)
/// as WHP presents it in an Azure VM with nested virtualization, a
/// GitHub-hosted Actions runner with Windows Server 2025 (Microsoft Hv
/// 10.0.26100.33648), which `--cpu-fingerprint` recorded
/// (microsoft/nvx#409): each leaf, subleaf, and the registers of a probe
/// partition that enables every processor and XSAVE feature WHP offers
/// ([`TURIN_WHP_HOST`]). As on the Genoa hosts ([`GENOA_WHP_CPUID`]), that
/// WHP enumerates the basic leaves only up to 0xD and presents nothing in
/// `0x80000021`: neither `LFENCE` serialization nor the TSA immunities that
/// [`TURIN_KVM_CPUID`]'s host presents. It offers the AVX-512 and CET XSAVE
/// states.
pub(crate) const TURIN_WHP_CPUID: [(u32, Option<u32>, [u32; 4]); 61] = [
    (0x0, None, [0xd, 0x6874_7541, 0x444d_4163, 0x6974_6e65]),
    (0x1, None, [0x00b0_0f21, 0x800, 0x76fa_3203, 0x078b_fbff]),
    (0x2, None, [0; 4]),
    (0x3, None, [0; 4]),
    (0x4, Some(0), [0; 4]),
    (0x5, None, [0; 4]),
    (0x6, None, [0, 0, 0x1, 0]),
    (0x7, Some(0), [0x1, 0xf1bf_07a9, 0x0040_5fc6, 0x110]),
    (0x7, Some(1), [0x30, 0, 0, 0]),
    (0x8, None, [0; 4]),
    (0x9, None, [0; 4]),
    (0xa, None, [0; 4]),
    (0xb, Some(0), [0; 4]),
    (0xc, None, [0; 4]),
    (0xd, Some(0), [0xe7, 0x980, 0x980, 0]),
    (0xd, Some(1), [0xf, 0x9a8, 0x1800, 0]),
    (0xd, Some(2), [0x100, 0x240, 0, 0]),
    (0xd, Some(5), [0x40, 0x340, 0, 0]),
    (0xd, Some(6), [0x200, 0x380, 0, 0]),
    (0xd, Some(7), [0x400, 0x580, 0, 0]),
    (0xd, Some(0xb), [0x10, 0, 0x1, 0]),
    (0xd, Some(0xc), [0x18, 0, 0x1, 0]),
    (0x4000_0000, None, [0; 4]),
    (
        0x8000_0000,
        None,
        [0x8000_0021, 0x6874_7541, 0x444d_4163, 0x6974_6e65],
    ),
    (
        0x8000_0001,
        None,
        [0x00b0_0f21, 0x4000_0000, 0x0040_03f3, 0x2fd3_fbff],
    ),
    (
        0x8000_0002,
        None,
        [0x2044_4d41, 0x4359_5045, 0x3456_3920, 0x3639_2035],
    ),
    (
        0x8000_0003,
        None,
        [0x726f_432d, 0x7250_2065, 0x7365_636f, 0x2072_6f73],
    ),
    (
        0x8000_0004,
        None,
        [0x2020_2020, 0x2020_2020, 0x2020_2020, 0x0020_2020],
    ),
    (
        0x8000_0005,
        None,
        [0xff60_ff40, 0xff60_ff40, 0x300c_0140, 0x2008_0140],
    ),
    (
        0x8000_0006,
        None,
        [0x4080_2040, 0x6080_4040, 0x0400_8140, 0x0c00_9140],
    ),
    (0x8000_0007, None, [0; 4]),
    (0x8000_0008, None, [0x3030, 0x7002_0015, 0, 0x0001_0000]),
    (0x8000_0009, None, [0; 4]),
    (0x8000_000a, None, [0; 4]),
    (0x8000_000b, None, [0; 4]),
    (0x8000_000c, None, [0; 4]),
    (0x8000_000d, None, [0; 4]),
    (0x8000_000e, None, [0; 4]),
    (0x8000_000f, None, [0; 4]),
    (0x8000_0010, None, [0; 4]),
    (0x8000_0011, None, [0; 4]),
    (0x8000_0012, None, [0; 4]),
    (0x8000_0013, None, [0; 4]),
    (0x8000_0014, None, [0; 4]),
    (0x8000_0015, None, [0; 4]),
    (0x8000_0016, None, [0; 4]),
    (0x8000_0017, None, [0; 4]),
    (0x8000_0018, None, [0; 4]),
    (0x8000_0019, None, [0; 4]),
    (0x8000_001a, None, [0x2, 0, 0, 0]),
    (0x8000_001b, None, [0; 4]),
    (0x8000_001c, None, [0; 4]),
    (0x8000_001d, Some(0), [0x121, 0x02c0_003f, 0x3f, 0]),
    (0x8000_001d, Some(1), [0x122, 0x01c0_003f, 0x3f, 0]),
    (0x8000_001d, Some(2), [0x143, 0x03c0_003f, 0x3ff, 0x2]),
    (0x8000_001d, Some(3), [0x163, 0x03c0_003f, 0x7fff, 0x1]),
    (0x8000_001d, Some(4), [0; 4]),
    (0x8000_001e, None, [0; 4]),
    (0x8000_001f, None, [0; 4]),
    (0x8000_0020, None, [0; 4]),
    (0x8000_0021, None, [0; 4]),
];

/// The processor features that WHP offers the host of [`TURIN_WHP_CPUID`]:
/// none of the TSA immunities.
pub(crate) const TURIN_WHP_HOST: HvFeatures = HvFeatures {
    banks: [0x0602_0fcb_67f7_9fbf, 0x0000_0000_e000_01ed],
    xsave: 0x41ff_ffdf,
};

/// Returns the fingerprint of the WHP host of [`TURIN_WHP_CPUID`], with its
/// processor features, as `--cpu-fingerprint` recorded them.
pub(crate) fn turin_whp_fingerprint() -> CpuFingerprint {
    whp_fingerprint(entries(&TURIN_WHP_CPUID), TURIN_WHP_HOST)
}

/// The processor features that the WHP of Windows Server 2022 (Microsoft Hv
/// 10.0.20348.5773) offers a GitHub-hosted Actions runner with an AMD EPYC
/// 9V45: [`TURIN_WHP_HOST`]'s but for bank 1, which offers the invariant TSC
/// and neither BTC_NO nor the IBPB_RET and StibpAlwaysOn enumerations
/// (`ibpb_rsb_flush_support` and `stibp_always_on_support`).
pub(crate) const TURIN_WHP_SERVER_2022_HOST: HvFeatures = HvFeatures {
    banks: [0x0602_0fcb_67f7_9fbf, 0x0000_0000_0000_01cf],
    xsave: 0x41ff_ffdf,
};

/// Returns the fingerprint of the WHP of [`TURIN_WHP_SERVER_2022_HOST`], as
/// `--cpu-fingerprint` recorded it (microsoft/nvx#409): its CPUID is
/// [`TURIN_WHP_CPUID`] but for `0x80000007` EDX, which presents the
/// invariant TSC, and `0x80000008` EBX, which presents none of what bank 1
/// lacks.
pub(crate) fn turin_whp_server_2022_fingerprint() -> CpuFingerprint {
    let cpuid = changed_entries(
        &TURIN_WHP_CPUID,
        &[
            (0x8000_0007, None, [0, 0, 0, 0x100]),
            (0x8000_0008, None, [0x3030, 0x1000_0015, 0, 0x0001_0000]),
        ],
    );
    whp_fingerprint(cpuid, TURIN_WHP_SERVER_2022_HOST)
}

/// Returns the fingerprint of a WHP host whose probe partition reports
/// `cpuid`, with the processor features `host`, under the names that
/// `--cpu-fingerprint` records them with.
fn whp_fingerprint(cpuid: Vec<CpuidEntry>, host: HvFeatures) -> CpuFingerprint {
    let mut backend = BackendFingerprint::new("whp", "test", cpuid);
    let [bank0, bank1] = host.banks;
    backend.set_feature_bank("whp.capability.ProcessorFeatures", bank0);
    backend.set_feature_bank("whp.capability.ProcessorFeaturesBanks.bank0", bank0);
    backend.set_feature_bank("whp.capability.ProcessorFeaturesBanks.bank1", bank1);
    backend.set_feature_bank("whp.capability.ProcessorXsaveFeatures", host.xsave);
    backend_host_fingerprint(backend)
}

/// Returns a recorded CPUID `table` as fingerprint entries, with the
/// registers of each of `changes` in place of its leaf's and subleaf's, or
/// added where the table lacks them.
fn changed_entries(
    table: &[(u32, Option<u32>, [u32; 4])],
    changes: &[(u32, Option<u32>, [u32; 4])],
) -> Vec<CpuidEntry> {
    let mut table = table.to_vec();
    for &(leaf, subleaf, registers) in changes {
        match table
            .iter_mut()
            .find(|entry| (entry.0, entry.1) == (leaf, subleaf))
        {
            Some(entry) => entry.2 = registers,
            None => table.push((leaf, subleaf, registers)),
        }
    }
    entries(&table)
}

/// The CPUID of an Intel Xeon 6973P-C (Granite Rapids: family 6, model 0xad,
/// stepping 1) as WHP presents it in an Azure VM with nested virtualization,
/// a `Standard_D4s_v7` runner with Windows 25H2, which `--cpu-fingerprint`
/// recorded (microsoft/nvx#1055): each leaf, subleaf, and the registers of a
/// probe partition that enables every processor and XSAVE feature WHP offers
/// ([`GRANITE_RAPIDS_WHP_HOST`]). That WHP offers AMX's and CET's XSAVE
/// states, besides AVX-512's, AMX's features and tile leaves `0x1d` and
/// `0x1e`, and AVX10.1 with its leaf `0x24`.
pub(crate) const GRANITE_RAPIDS_WHP_CPUID: [(u32, Option<u32>, [u32; 4]); 69] = [
    (0x0, None, [0x24, 0x756e_6547, 0x6c65_746e, 0x4965_6e69]),
    (0x1, None, [0x000a_06d1, 0x800, 0x76fa_3203, 0x0f8b_fbff]),
    (0x2, None, [0x00fe_ff01, 0xf0, 0, 0]),
    (0x3, None, [0; 4]),
    (0x4, Some(0), [0x121, 0x02c0_003f, 0x3f, 0]),
    (0x4, Some(1), [0x122, 0x03c0_003f, 0x3f, 0]),
    (0x4, Some(2), [0x143, 0x03c0_003f, 0x7ff, 0]),
    (0x4, Some(3), [0x163, 0x03c0_003f, 0x0007_7fff, 0]),
    (0x4, Some(4), [0; 4]),
    (0x5, None, [0; 4]),
    (0x6, None, [0, 0, 0x1, 0]),
    (0x7, Some(0), [0x2, 0xf1bf_2fb9, 0x1a41_5fe6, 0x23d1_4010]),
    (0x7, Some(1), [0x0020_1c30, 0, 0, 0x0008_4000]),
    (0x7, Some(2), [0, 0, 0, 0x1]),
    (0x8, None, [0; 4]),
    (0x9, None, [0; 4]),
    (0xa, None, [0; 4]),
    (0xb, Some(0), [0; 4]),
    (0xc, None, [0; 4]),
    (0xd, Some(0), [0x0006_00e7, 0x2b00, 0x2b00, 0]),
    (0xd, Some(1), [0x1f, 0x2a00, 0x1800, 0]),
    (0xd, Some(2), [0x100, 0x240, 0, 0]),
    (0xd, Some(5), [0x40, 0x440, 0, 0]),
    (0xd, Some(6), [0x200, 0x480, 0, 0]),
    (0xd, Some(7), [0x400, 0x680, 0, 0]),
    (0xd, Some(0xb), [0x10, 0, 0x1, 0]),
    (0xd, Some(0xc), [0x18, 0, 0x1, 0]),
    (0xd, Some(0x11), [0x40, 0xac0, 0x2, 0]),
    (0xd, Some(0x12), [0x2000, 0xb00, 0x6, 0]),
    (0xe, None, [0; 4]),
    (0xf, Some(0), [0; 4]),
    (0xf, Some(1), [0; 4]),
    (0x10, Some(0), [0; 4]),
    (0x10, Some(1), [0; 4]),
    (0x10, Some(2), [0; 4]),
    (0x10, Some(3), [0; 4]),
    (0x11, None, [0; 4]),
    (0x12, Some(0), [0; 4]),
    (0x12, Some(1), [0; 4]),
    (0x12, Some(2), [0; 4]),
    (0x13, None, [0; 4]),
    (0x14, Some(0), [0; 4]),
    (0x15, None, [0; 4]),
    (0x16, None, [0; 4]),
    (0x17, Some(0), [0; 4]),
    (0x18, Some(0), [0; 4]),
    (0x19, None, [0; 4]),
    (0x1a, None, [0; 4]),
    (0x1b, None, [0; 4]),
    (0x1c, None, [0; 4]),
    (0x1d, Some(0), [0x1, 0, 0, 0]),
    (0x1d, Some(1), [0x0400_2000, 0x0008_0040, 0x10, 0]),
    (0x1e, Some(0), [0, 0x4010, 0, 0]),
    (0x1f, Some(0), [0; 4]),
    (0x20, None, [0; 4]),
    (0x21, None, [0; 4]),
    (0x22, None, [0; 4]),
    (0x23, None, [0; 4]),
    (0x24, Some(0), [0, 0x0007_0001, 0, 0]),
    (0x4000_0000, None, [0; 4]),
    (0x8000_0000, None, [0x8000_0008, 0, 0, 0]),
    (0x8000_0001, None, [0, 0, 0x121, 0x2c10_0800]),
    (
        0x8000_0002,
        None,
        [0x6574_6e49, 0x2952_286c, 0x6f65_5820, 0x2952_286e],
    ),
    (0x8000_0003, None, [0x3739_3620, 0x432d_5033, 0, 0]),
    (0x8000_0004, None, [0; 4]),
    (0x8000_0005, None, [0; 4]),
    (0x8000_0006, None, [0, 0, 0x0800_7040, 0]),
    (0x8000_0007, None, [0; 4]),
    (0x8000_0008, None, [0x3930, 0, 0, 0]),
];

/// The processor features that WHP offers the host of
/// [`GRANITE_RAPIDS_WHP_CPUID`], AMX's included.
pub(crate) const GRANITE_RAPIDS_WHP_HOST: HvFeatures = HvFeatures {
    banks: [0x2e0a_8bff_e7f7_859f, 0x0001_200e_0ef9_f7f1],
    xsave: 0x38_7eff_ffdf,
};

/// Returns [`GRANITE_RAPIDS_WHP_CPUID`] as fingerprint entries.
pub(crate) fn granite_rapids_whp_entries() -> Vec<CpuidEntry> {
    entries(&GRANITE_RAPIDS_WHP_CPUID)
}

/// Returns the fingerprint of the WHP host of [`GRANITE_RAPIDS_WHP_CPUID`],
/// with its processor features, as `--cpu-fingerprint` recorded them.
pub(crate) fn granite_rapids_whp_fingerprint() -> CpuFingerprint {
    let mut backend = BackendFingerprint::new("whp", "test", granite_rapids_whp_entries());
    let [bank0, bank1] = GRANITE_RAPIDS_WHP_HOST.banks;
    backend.set_feature_bank("whp.capability.ProcessorFeatures", bank0);
    backend.set_feature_bank("whp.capability.ProcessorFeaturesBanks.bank0", bank0);
    backend.set_feature_bank("whp.capability.ProcessorFeaturesBanks.bank1", bank1);
    backend.set_feature_bank(
        "whp.capability.ProcessorXsaveFeatures",
        GRANITE_RAPIDS_WHP_HOST.xsave,
    );
    backend_host_fingerprint(backend)
}
/// The CPUID of an Intel Xeon 6973P-C (Granite Rapids: family 6, model 0xad,
/// stepping 1) as KVM reports it in an Azure VM with nested virtualization, a
/// GitHub-hosted Actions runner with Linux 7.0, which `--cpu-fingerprint`
/// recorded. That KVM offers AMX's features but not its tile states, which
/// need a permission that the fingerprint does not request, no CET state,
/// and AVX10.1 with its leaf `0x24`, as the WHP of
/// [`GRANITE_RAPIDS_WHP_CPUID`] does.
pub(crate) const GRANITE_RAPIDS_KVM_CPUID: [(u32, Option<u32>, [u32; 4]); 60] = [
    (0x0, None, [0x24, 0x756e_6547, 0x6c65_746e, 0x4965_6e69]),
    (
        0x1,
        None,
        [0x000a_06d1, 0x0004_0800, 0xf7fa_3223, 0x0f8b_fbff],
    ),
    (0x2, None, [0x00fe_ff01, 0xf0, 0, 0]),
    (0x3, None, [0; 4]),
    (0x4, Some(0), [0x0400_4121, 0x02c0_003f, 0x3f, 0]),
    (0x4, Some(1), [0x0400_4122, 0x03c0_003f, 0x3f, 0]),
    (0x4, Some(2), [0x0400_4143, 0x03c0_003f, 0x7ff, 0]),
    (0x4, Some(3), [0x0400_c163, 0x03c0_003f, 0x0007_7fff, 0]),
    (0x4, Some(4), [0; 4]),
    (0x5, None, [0; 4]),
    (0x6, None, [0x4, 0, 0, 0]),
    (0x7, Some(0), [0x2, 0xf1bf_2fbb, 0x1a41_5f66, 0x23c1_4010]),
    (0x7, Some(1), [0x0020_1c30, 0, 0, 0x0008_4000]),
    (0x7, Some(2), [0, 0, 0, 0x1]),
    (0x8, None, [0; 4]),
    (0x9, None, [0; 4]),
    (0xa, None, [0; 4]),
    (0xb, Some(0), [0; 4]),
    (0xc, None, [0; 4]),
    (0xd, Some(0), [0xe7, 0xa80, 0xa80, 0]),
    (0xd, Some(1), [0x1f, 0x980, 0, 0]),
    (0xd, Some(2), [0x100, 0x240, 0, 0]),
    (0xd, Some(5), [0x40, 0x440, 0, 0]),
    (0xd, Some(6), [0x200, 0x480, 0, 0]),
    (0xd, Some(7), [0x400, 0x680, 0, 0]),
    (0xe, None, [0; 4]),
    (0xf, Some(0), [0; 4]),
    (0x10, Some(0), [0; 4]),
    (0x11, None, [0; 4]),
    (0x12, Some(0), [0; 4]),
    (0x13, None, [0; 4]),
    (0x14, Some(0), [0; 4]),
    (0x15, None, [0; 4]),
    (0x16, None, [0; 4]),
    (0x17, Some(0), [0; 4]),
    (0x18, Some(0), [0; 4]),
    (0x19, None, [0; 4]),
    (0x1a, None, [0; 4]),
    (0x1b, None, [0; 4]),
    (0x1c, None, [0; 4]),
    (0x1d, Some(0), [0x1, 0, 0, 0]),
    (0x1d, Some(1), [0x0400_2000, 0x0008_0040, 0x10, 0]),
    (0x1e, Some(0), [0, 0x4010, 0, 0]),
    (0x1f, Some(0), [0; 4]),
    (0x20, None, [0; 4]),
    (0x21, None, [0; 4]),
    (0x22, None, [0; 4]),
    (0x23, None, [0; 4]),
    (0x24, Some(0), [0, 0x0007_0001, 0, 0]),
    (
        0x4000_0000,
        None,
        [0x4000_0001, 0x4b4d_564b, 0x564b_4d56, 0x4d],
    ),
    (0x4000_0001, None, [0x0100_7efb, 0, 0, 0]),
    (0x8000_0000, None, [0x8000_0008, 0, 0, 0]),
    (0x8000_0001, None, [0, 0, 0x121, 0x2c10_0800]),
    (0x8000_0002, None, [0; 4]),
    (0x8000_0003, None, [0; 4]),
    (0x8000_0004, None, [0; 4]),
    (0x8000_0005, None, [0; 4]),
    (0x8000_0006, None, [0, 0, 0x0800_7040, 0]),
    (0x8000_0007, None, [0, 0, 0, 0x100]),
    (0x8000_0008, None, [0x0030_3930, 0, 0, 0]),
];

/// The `IA32_ARCH_CAPABILITIES` value that the KVM of
/// [`GRANITE_RAPIDS_KVM_CPUID`]'s host reports for guests.
pub(crate) const GRANITE_RAPIDS_KVM_ARCH_CAPABILITIES: u64 = 0x0c00_e16d;

/// Returns the fingerprint of the KVM host of [`GRANITE_RAPIDS_KVM_CPUID`],
/// with its `IA32_ARCH_CAPABILITIES` value.
pub(crate) fn granite_rapids_kvm_fingerprint() -> CpuFingerprint {
    let mut backend = BackendFingerprint::new("kvm", "test", entries(&GRANITE_RAPIDS_KVM_CPUID));
    backend.set_feature_msrs([(IA32_ARCH_CAPABILITIES, GRANITE_RAPIDS_KVM_ARCH_CAPABILITIES)]);
    backend_host_fingerprint(backend)
}
/// The CPUID of an Intel Core i9-12900H (Alder Lake-H: family 6, model 0x9a,
/// stepping 3) as WHP presents it on a Windows 11 laptop (Microsoft Hv
/// 10.0.26100.9911), which `--cpu-fingerprint` recorded: each leaf, subleaf,
/// and the registers of a probe partition that enables every processor and
/// XSAVE feature WHP offers ([`ALDER_LAKE_WHP_HOST`]). `intel.alderlake.v1`
/// derives from it. That WHP offers the x87, SSE, AVX, and CET XSAVE states,
/// and a 46-bit guest physical address width.
pub(crate) const ALDER_LAKE_WHP_CPUID: [(u32, Option<u32>, [u32; 4]); 55] = [
    (0x0, None, [0x1c, 0x756e_6547, 0x6c65_746e, 0x4965_6e69]),
    (0x1, None, [0x0009_06a3, 0x800, 0x77fa_3203, 0x0f8b_fbff]),
    (0x2, None, [0x00fe_ff01, 0xf0, 0, 0]),
    (0x3, None, [0; 4]),
    (0x4, Some(0), [0x121, 0x02c0_003f, 0x3f, 0]),
    (0x4, Some(1), [0x122, 0x01c0_003f, 0x3f, 0]),
    (0x4, Some(2), [0x143, 0x0240_003f, 0x7ff, 0]),
    (0x4, Some(3), [0x163, 0x02c0_003f, 0x7fff, 0]),
    (0x4, Some(4), [0; 4]),
    (0x5, None, [0; 4]),
    (0x6, None, [0, 0, 0x1, 0]),
    (0x7, Some(0), [0x2, 0x219c_27ab, 0x1840_07a4, 0xac10_4410]),
    (0x7, Some(1), [0x810, 0, 0, 0]),
    (0x7, Some(2), [0, 0, 0, 0x1]),
    (0x8, None, [0; 4]),
    (0x9, None, [0; 4]),
    (0xa, None, [0; 4]),
    (0xb, Some(0), [0; 4]),
    (0xc, None, [0; 4]),
    (0xd, Some(0), [0x7, 0x340, 0x340, 0]),
    (0xd, Some(1), [0xf, 0x368, 0x1800, 0]),
    (0xd, Some(2), [0x100, 0x240, 0, 0]),
    (0xd, Some(0xb), [0x10, 0, 0x1, 0]),
    (0xd, Some(0xc), [0x18, 0, 0x1, 0]),
    (0xe, None, [0; 4]),
    (0xf, Some(0), [0; 4]),
    (0xf, Some(1), [0; 4]),
    (0x10, Some(0), [0; 4]),
    (0x10, Some(1), [0; 4]),
    (0x10, Some(2), [0; 4]),
    (0x10, Some(3), [0; 4]),
    (0x11, None, [0; 4]),
    (0x12, Some(0), [0; 4]),
    (0x12, Some(1), [0; 4]),
    (0x12, Some(2), [0; 4]),
    (0x13, None, [0; 4]),
    (0x14, Some(0), [0; 4]),
    (0x15, None, [0; 4]),
    (0x16, None, [0; 4]),
    (0x17, Some(0), [0; 4]),
    (0x18, Some(0), [0; 4]),
    (0x19, None, [0; 4]),
    (0x1a, None, [0; 4]),
    (0x1b, None, [0; 4]),
    (0x1c, None, [0; 4]),
    (0x4000_0000, None, [0; 4]),
    (0x8000_0000, None, [0x8000_0008, 0, 0, 0]),
    (0x8000_0001, None, [0, 0, 0x121, 0x2c10_0800]),
    (
        0x8000_0002,
        None,
        [0x6874_3231, 0x6e65_4720, 0x746e_4920, 0x5228_6c65],
    ),
    (
        0x8000_0003,
        None,
        [0x6f43_2029, 0x5428_6572, 0x6920_294d, 0x3231_2d39],
    ),
    (0x8000_0004, None, [0x4830_3039, 0, 0, 0]),
    (0x8000_0005, None, [0; 4]),
    (0x8000_0006, None, [0, 0, 0x0500_7040, 0]),
    (0x8000_0007, None, [0, 0, 0, 0x100]),
    (0x8000_0008, None, [0x302e, 0, 0, 0]),
];

/// The processor features that WHP offers the host of
/// [`ALDER_LAKE_WHP_CPUID`].
pub(crate) const ALDER_LAKE_WHP_HOST: HvFeatures = HvFeatures {
    banks: [0x3e1b_fbcf_e7f7_859f, 0x0002_000f_1e97_77e3],
    xsave: 0x4058_381f,
};

/// Returns the fingerprint of the WHP host of [`ALDER_LAKE_WHP_CPUID`], with
/// its processor features, as `--cpu-fingerprint` recorded them.
pub(crate) fn alder_lake_whp_fingerprint() -> CpuFingerprint {
    whp_fingerprint(entries(&ALDER_LAKE_WHP_CPUID), ALDER_LAKE_WHP_HOST)
}

/// The processor features that WHP offers an Intel Core i9-12900KF (Alder
/// Lake-S: family 6, model 0x97, stepping 2) on a Windows 11 desktop
/// (Microsoft Hv 10.0.26100.9711): [`ALDER_LAKE_WHP_HOST`]'s but for bank 1,
/// which lacks `rfds_clear_support`.
pub(crate) const ALDER_LAKE_S_WHP_HOST: HvFeatures = HvFeatures {
    banks: [0x3e1b_fbcf_e7f7_859f, 0x0000_000f_1e97_77e3],
    xsave: 0x4058_381f,
};

/// Returns the fingerprint of the WHP of [`ALDER_LAKE_S_WHP_HOST`], as
/// `--cpu-fingerprint` recorded it (microsoft/nvx#1194): its CPUID is
/// [`ALDER_LAKE_WHP_CPUID`] but for the CPU's signature, its L3 cache, its
/// brand string, and `0x80000008` EAX, whose 39-bit guest physical address
/// width `intel.alderlake.v1`'s 46 bits exceed.
pub(crate) fn alder_lake_s_whp_fingerprint() -> CpuFingerprint {
    let cpuid = changed_entries(
        &ALDER_LAKE_WHP_CPUID,
        &[
            (0x1, None, [0x0009_0672, 0x800, 0x77fa_3203, 0x0f8b_fbff]),
            (0x4, Some(3), [0x163, 0x02c0_003f, 0x9fff, 0]),
            (0x8000_0004, None, [0x4b30_3039, 0x46, 0, 0]),
            (0x8000_0008, None, [0x3027, 0, 0, 0]),
        ],
    );
    whp_fingerprint(cpuid, ALDER_LAKE_S_WHP_HOST)
}

/// The CPUID that KVM reports on the Core i9-12900H of
/// [`ALDER_LAKE_WHP_CPUID`] under WSL 2, with Linux 6.18
/// (6.18.58.1-microsoft-standard-WSL2) nested in the Microsoft hypervisor,
/// as `--cpu-fingerprint` recorded it. That KVM offers neither CET nor its
/// XSAVE states.
pub(crate) const ALDER_LAKE_KVM_CPUID: [(u32, Option<u32>, [u32; 4]); 48] = [
    (0x0, None, [0x1c, 0x756e_6547, 0x6c65_746e, 0x4965_6e69]),
    (
        0x1,
        None,
        [0x0009_06a3, 0x0020_0800, 0xf7fa_3223, 0x0f8b_fbff],
    ),
    (0x2, None, [0x00fe_ff01, 0xf0, 0, 0]),
    (0x3, None, [0; 4]),
    (0x4, Some(0), [0x3c00_4121, 0x02c0_003f, 0x3f, 0]),
    (0x4, Some(1), [0x3c00_4122, 0x01c0_003f, 0x3f, 0]),
    (0x4, Some(2), [0x3c00_4143, 0x0240_003f, 0x7ff, 0]),
    (0x4, Some(3), [0x3c07_c163, 0x02c0_003f, 0x7fff, 0]),
    (0x4, Some(4), [0; 4]),
    (0x5, None, [0; 4]),
    (0x6, None, [0x4, 0, 0, 0]),
    (0x7, Some(0), [0x2, 0x219c_27ab, 0x1840_0724, 0xbc00_4410]),
    (0x7, Some(1), [0x810, 0, 0, 0]),
    (0x7, Some(2), [0, 0, 0, 0x11]),
    (0x8, None, [0; 4]),
    (0x9, None, [0; 4]),
    (0xa, None, [0; 4]),
    (0xb, Some(0), [0; 4]),
    (0xc, None, [0; 4]),
    (0xd, Some(0), [0x7, 0x340, 0x340, 0]),
    (0xd, Some(1), [0xf, 0x340, 0, 0]),
    (0xd, Some(2), [0x100, 0x240, 0, 0]),
    (0xe, None, [0; 4]),
    (0xf, Some(0), [0; 4]),
    (0x10, Some(0), [0; 4]),
    (0x11, None, [0; 4]),
    (0x12, Some(0), [0; 4]),
    (0x13, None, [0; 4]),
    (0x14, Some(0), [0; 4]),
    (0x15, None, [0; 4]),
    (0x16, None, [0; 4]),
    (0x17, Some(0), [0; 4]),
    (0x18, Some(0), [0; 4]),
    (0x19, None, [0; 4]),
    (0x1a, None, [0; 4]),
    (0x1b, None, [0; 4]),
    (0x1c, None, [0; 4]),
    (
        0x4000_0000,
        None,
        [0x4000_0001, 0x4b4d_564b, 0x564b_4d56, 0x4d],
    ),
    (0x4000_0001, None, [0x0100_7efb, 0, 0, 0]),
    (0x8000_0000, None, [0x8000_0008, 0, 0, 0]),
    (0x8000_0001, None, [0, 0, 0x121, 0x2c10_0800]),
    (0x8000_0002, None, [0; 4]),
    (0x8000_0003, None, [0; 4]),
    (0x8000_0004, None, [0; 4]),
    (0x8000_0005, None, [0; 4]),
    (0x8000_0006, None, [0, 0, 0x0500_7040, 0]),
    (0x8000_0007, None, [0, 0, 0, 0x100]),
    (0x8000_0008, None, [0x002e_302e, 0x0100_d000, 0, 0]),
];

/// The feature MSRs that the KVM of [`ALDER_LAKE_KVM_CPUID`] reports: the
/// microcode patch level, `MSR_PLATFORM_INFO`, `IA32_ARCH_CAPABILITIES`,
/// `IA32_PERF_CAPABILITIES`, and the VMX capability MSRs `0x480` to `0x491`.
/// Its `IA32_ARCH_CAPABILITIES` has neither `FB_CLEAR` nor `TAA_NO`, which
/// Linux's KVM clears on every CPU without TSX, Alder Lake's included.
pub(crate) const ALDER_LAKE_KVM_MSRS: [(u32, u64); 22] = [
    (0x8b, 0xffff_ffff_0000_0000),
    (0xce, 0x8000_0000),
    (IA32_ARCH_CAPABILITIES, 0x4000_0000_1400_e06f),
    (0x345, 0),
    (0x480, 0x1d8_1000_11e5_7ed0),
    (0x481, 0x7f_0000_0016),
    (0x482, 0xf7f9_fffe_0401_e172),
    (0x483, 0x7f_ffff_0003_6dff),
    (0x484, 0xf3ff_0000_11ff),
    (0x485, 0x2000_0165),
    (0x486, 0x8000_0021),
    (0x487, 0xffff_ffff),
    (0x488, 0x2000),
    (0x489, 0xb7_2fff),
    (0x48a, 0x32),
    (0x48b, 0x612_58ae_0000_0000),
    (0x48c, 0xf01_0633_4041),
    (0x48d, 0x7f_0000_0016),
    (0x48e, 0xf7f9_fffe_0400_6172),
    (0x48f, 0x7f_ffff_0003_6dfb),
    (0x490, 0xf3ff_0000_11fb),
    (0x491, 0),
];

/// Returns the fingerprint of the KVM of [`ALDER_LAKE_KVM_CPUID`], with its
/// feature MSRs.
pub(crate) fn alder_lake_kvm_fingerprint() -> CpuFingerprint {
    let mut backend = BackendFingerprint::new("kvm", "test", entries(&ALDER_LAKE_KVM_CPUID));
    backend.set_feature_msrs(ALDER_LAKE_KVM_MSRS);
    backend_host_fingerprint(backend)
}

/// Returns a recorded CPUID `table` as fingerprint entries.
fn entries(table: &[(u32, Option<u32>, [u32; 4])]) -> Vec<CpuidEntry> {
    table
        .iter()
        .map(|&(leaf, subleaf, registers)| CpuidEntry::new(leaf, subleaf, registers))
        .collect()
}
