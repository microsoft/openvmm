// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Deriving a CPU profile from host fingerprints.
//!
//! A profile serves one CPU generation on every backend, so it is the
//! intersection of what every backend supports on every fingerprinted host
//! of the generation, under a fixed policy:
//!
//! 1. Within each backend, and then across backends, each CPUID register is
//!    combined by its class: feature flags by intersection, numeric limits
//!    by minimum, and descriptive values (signature, cache, TLB) by majority,
//!    one vote per host within a backend and one per backend across them. A
//!    tie takes the value of the generation's latest pinned revision below
//!    the one derived when that is one of the tied values, and the profile's
//!    provenance names each vote that it settled; any other tie is an error.
//! 2. Only the leaves of [`DATA_LEAVES`] keep data, and in AMD profiles also
//!    those of [`AMD_DATA_LEAVES`], AMD's cache, topology, and speculation
//!    leaves; every other leaf in range is zero. The time ABI's CPU time bits
//!    are applied, and features a VM must not see (virtualization, power
//!    management, performance monitoring, debug, SGX, RDT, PT, CET, key
//!    locker) are cleared, in AMD profiles also where AMD enumerates them
//!    (SVM, IBS, LWP, the performance counter extensions, MONITORX, RDPRU,
//!    PPIN, CPPC, and the like), and so is AVX10, whose leaf `0x24` keeps no
//!    data ([`AVX10`]). AMD's speculation controls and immunities stay, those
//!    of `0x80000021` included, but for what KVM cannot present: `BTC_NO`
//!    goes, and PSFD stays only beside a `SPEC_CTRL` control
//!    ([`has_spec_ctrl_control`]). Intel's enumerations of its speculation
//!    controls and `IA32_ARCH_CAPABILITIES`, which KVM adds on AMD hosts
//!    ([`INTEL_SPECULATION_ENUMERATIONS`]), go too.
//! 3. The XSAVE features are the intersection, within [`ALLOWED_XCR0`], and
//!    the XSAVE leaf is rebuilt from them; every host must agree on the
//!    layout. A feature whose XSAVE state is not enabled is cleared, AMX's
//!    too, whose tile states [`ALLOWED_XCR0`] never enables.
//! 4. The brand string is generic per generation, such as
//!    `Intel(R) Xeon(R) Processor (<display name>)`,
//!    `Intel(R) Core(TM) Processor (<display name>)`, or
//!    `AMD EPYC Processor (<display name>)`, without a frequency
//!    ([`KnownGeneration::brand`]), so every host of a generation presents
//!    it whatever its SKU, and the hosts' brands are not compared.
//! 5. `IA32_ARCH_CAPABILITIES` is pinned in [`ARCH_CAPABILITIES_PINNED_MASK`]
//!    to what every backend can present: KVM's value, and for MSHV and WHP
//!    the bits their processor feature banks derive. `ITS_NO` is pinned
//!    clear because the Hyper-V backends cannot present it.
//! 6. The bits OpenVMM sets per VM ([`vm_owned_bits`](crate::vm_owned_bits))
//!    are zero and unmasked.
//!
//! The AMD rules apply only to AMD profiles, so the policy derives every
//! Intel profile as it did before AMD profiles existed.
//!
//! [`derive_host_profile`] applies the same policy to one fingerprint of the
//! host that OpenVMM runs on, for `--cpu-profile host`: a development profile
//! that serves only that host's CPU model and stepping, and that no catalog
//! pins.
//!
//! The policy sets and clears bits and zeroes leaves, so a profile that it
//! produced is a fixed point of it. A restore uses that to check the host
//! profile that a snapshot carries, a document as trustworthy as the
//! snapshot ([`host_profile_for_restore`](crate::host_profile_for_restore)):
//! it applies the policy's own rules to the profile and refuses a profile that
//! they would change, so the rules that it checks cannot drift apart from the
//! derivation's.

use crate::Hex32;
use crate::Hex64;
use crate::cpuid;
use crate::cpuid::EXTENDED_LEAF_BASE;
use crate::cpuid::XsaveComponent;
use crate::error::ProfileError;
use crate::error::ProfileErrorCode;
use crate::fingerprint::CpuFingerprint;
use crate::fingerprint::IA32_ARCH_CAPABILITIES;
use crate::hv_banks;
use crate::profile::CpuProfile;
use crate::profile::CpuidLeafValue;
use crate::profile::Generation;
use crate::profile::GenerationCpu;
use crate::profile::PinnedMsr;
use crate::profile::Provenance;
use crate::profile::ProvenanceSource;
use crate::profile::VM_OWNED_LEAVES;
use crate::profile::describe_leaf;
use crate::profile::pinned_mask;
use crate::signature::HostCpuSignature;
use crate::signature::decode_signature;
use crate::surface::REGISTERS;
use crate::surface::RegisterClass;
use crate::surface::bits_phrase;
use crate::surface::field_value;
use crate::surface::register_class;
use crate::vendor::CpuVendor;
use std::collections::BTreeMap;
use std::collections::BTreeSet;
use thiserror::Error;

/// The version of the derivation policy, recorded in each profile's
/// provenance.
pub const POLICY: &str = "openvmm-cpu-profile-policy/v1";

/// The leaves that keep data; every other leaf in range is zero.
pub const DATA_LEAVES: [u32; 16] = [
    0x0,
    0x1,
    0x2,
    0x4,
    0x6,
    0x7,
    0xd,
    0x18,
    EXTENDED_LEAF_BASE,
    EXTENDED_LEAF_BASE + 1,
    EXTENDED_LEAF_BASE + 2,
    EXTENDED_LEAF_BASE + 3,
    EXTENDED_LEAF_BASE + 4,
    EXTENDED_LEAF_BASE + 6,
    EXTENDED_LEAF_BASE + 7,
    EXTENDED_LEAF_BASE + 8,
];

/// The leaves that also keep data in AMD profiles: the L1 cache and TLB leaf
/// `0x80000005`, the cache topology leaf `0x8000001D`, the processor topology
/// leaf `0x8000001E`, whose fields OpenVMM sets per VM, and `0x80000021`,
/// which enumerates AutoIBRS, `LFENCE` serialization, SBPB, `SRSO_NO`, and
/// the TSA immunities. Intel CPUs leave them zero or out of range.
pub const AMD_DATA_LEAVES: [u32; 4] = [
    EXTENDED_LEAF_BASE + 5,
    EXTENDED_LEAF_BASE + 0x1d,
    EXTENDED_LEAF_BASE + 0x1e,
    EXTENDED_LEAF_BASE + 0x21,
];

/// The XCR0 bits a profile may enable: x87, SSE, AVX, MPX, AVX-512, and
/// PKRU. Not AMX's tile states: KVM enables them only with a dynamic XSAVE
/// permission, which OpenVMM does not request, and a profile is the same on
/// every backend, so profiles clear AMX's features too.
pub const ALLOWED_XCR0: u64 = 0x2ff;

/// The IA32_XSS bits a profile may enable: none yet.
pub const ALLOWED_XSS: u64 = 0;

/// The XSAVE extensions of `CPUID.(0xd,1):EAX` a profile may enable:
/// XSAVEOPT, XSAVEC, XGETBV with ECX=1, and XSAVES. XFD only matters with
/// AMX.
pub const ALLOWED_XSAVE_EXTENSIONS: u32 = 0xf;

/// `IA32_ARCH_CAPABILITIES.ITS_NO`.
pub const ARCH_CAPABILITIES_ITS_NO: u64 = 1 << 62;

/// The `IA32_ARCH_CAPABILITIES` bits that profiles pin: those the Hyper-V
/// processor feature banks derive, and `ITS_NO`.
pub const ARCH_CAPABILITIES_PINNED_MASK: u64 =
    hv_banks::ARCH_CAPABILITIES_BANK_MASK | ARCH_CAPABILITIES_ITS_NO;

/// `CPUID.0x80000008:EBX[28]`, PSFD: predictive store forwarding can be
/// disabled, through `SPEC_CTRL`.
pub const AMD_PSFD: u32 = 1 << 28;

/// `CPUID.0x80000008:EBX[29]`, `BTC_NO`: the CPU is not affected by branch
/// type confusion.
pub const AMD_BTC_NO: u32 = 1 << 29;

/// The bits of `CPUID.(7,0):EDX` that enumerate Intel's speculation controls
/// and `IA32_ARCH_CAPABILITIES`: IBRS and IBPB (26), STIBP (27),
/// `IA32_ARCH_CAPABILITIES` (29), and SSBD (31). KVM sets them on AMD hosts
/// too, and emulates the MSR, but AMD CPUs enumerate their speculation
/// controls in `0x80000008` EBX and have no `IA32_ARCH_CAPABILITIES`, so AMD
/// profiles clear them.
pub const INTEL_SPECULATION_ENUMERATIONS: u32 = 1 << 26 | 1 << 27 | 1 << 29 | 1 << 31;

/// `CPUID.(7,1):EDX[19]`, AVX10, whose version and vector lengths leaf `0x24`
/// enumerates. Profiles clear it, because leaf `0x24` is not a data leaf:
/// AVX10.1, its first version, has no instruction that the AVX-512 feature
/// bits, which stay, do not enumerate.
pub const AVX10: u32 = 1 << 19;

/// Returns whether a CPUID whose `CPUID.(7,0):EDX` is `leaf7_edx` and whose
/// `CPUID.0x80000008:EBX` is `ext8_ebx` enumerates a `SPEC_CTRL` control, as
/// KVM's `guest_has_spec_ctrl_msr()` decides whether a guest may access
/// `SPEC_CTRL`: Intel's IBRS (`EDX[26]`), or AMD's IBRS, STIBP, or SSBD
/// (`EBX` bits 14, 15, and 24). AMD profiles keep [`AMD_PSFD`] only where it
/// holds, and OpenVMM's KVM backend applies it to KVM's supported CPUID.
pub fn has_spec_ctrl_control(leaf7_edx: u32, ext8_ebx: u32) -> bool {
    leaf7_edx & 1 << 26 != 0 || ext8_ebx & (1 << 14 | 1 << 15 | 1 << 24) != 0
}

/// A CPU generation that profiles are derived for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KnownGeneration {
    /// The vendor of the generation's CPUs.
    pub vendor: CpuVendor,
    /// The generation name, as logs and reports spell it.
    pub name: &'static str,
    /// The CPUs of the generation: family, model, and inclusive stepping
    /// range.
    pub cpus: &'static [(u32, u32, [u32; 2])],
    /// A human-readable name.
    pub description: &'static str,
    /// The brand string of every profile of the generation: generic, with
    /// the generation's display name and without a SKU or frequency.
    pub brand: &'static str,
}

impl KnownGeneration {
    /// Returns the generation as profiles record it.
    pub(crate) fn generation(&self) -> Generation {
        Generation {
            name: self.name.to_owned(),
            cpus: self
                .cpus
                .iter()
                .map(|&(family, model, steppings)| GenerationCpu {
                    family,
                    model,
                    steppings,
                })
                .collect(),
        }
    }
}

/// The generations profiles exist for.
pub const KNOWN_GENERATIONS: [KnownGeneration; 8] = [
    KnownGeneration {
        vendor: CpuVendor::Intel,
        name: "skylake-sp",
        // Steppings 5 to 7 are Cascade Lake, and 10 and 11 Cooper Lake.
        cpus: &[(6, 85, [0, 4])],
        description: "Intel Xeon Scalable, first generation (Skylake-SP)",
        brand: "Intel(R) Xeon(R) Processor (Skylake-SP)",
    },
    KnownGeneration {
        vendor: CpuVendor::Intel,
        name: "icelake-sp",
        cpus: &[(6, 106, [0, 15])],
        description: "Intel Xeon Scalable, third generation (Ice Lake-SP)",
        brand: "Intel(R) Xeon(R) Processor (Ice Lake-SP)",
    },
    KnownGeneration {
        vendor: CpuVendor::Intel,
        name: "emeraldrapids",
        cpus: &[(6, 207, [0, 15])],
        description: "Intel Xeon Scalable, fifth generation (Emerald Rapids)",
        brand: "Intel(R) Xeon(R) Processor (Emerald Rapids)",
    },
    KnownGeneration {
        vendor: CpuVendor::Intel,
        name: "graniterapids",
        // Granite Rapids-AP and -SP (173). Granite Rapids-D is model 174.
        cpus: &[(6, 173, [0, 15])],
        description: "Intel Xeon 6 with P-cores (Granite Rapids)",
        brand: "Intel(R) Xeon(R) Processor (Granite Rapids)",
    },
    KnownGeneration {
        vendor: CpuVendor::Intel,
        name: "alderlake",
        // Alder Lake-S (151) and Alder Lake-P and -H (154).
        cpus: &[(6, 151, [0, 15]), (6, 154, [0, 15])],
        description: "Intel Core, twelfth generation (Alder Lake)",
        brand: "Intel(R) Core(TM) Processor (Alder Lake)",
    },
    KnownGeneration {
        vendor: CpuVendor::Amd,
        name: "milan",
        // Every stepping of the Milan die, Milan-X's included (stepping 2):
        // no other generation uses family 25 model 1. Genoa is model 17.
        cpus: &[(25, 1, [0, 15])],
        description: "AMD EPYC, third generation (Milan)",
        brand: "AMD EPYC Processor (Milan)",
    },
    KnownGeneration {
        vendor: CpuVendor::Amd,
        name: "genoa",
        // Every stepping of the Genoa die, Genoa-X's included: no other
        // generation uses family 25 model 17. Bergamo and Siena (Zen 4c),
        // Storm Peak, and the Zen 4 client CPUs are other models.
        cpus: &[(25, 17, [0, 15])],
        description: "AMD EPYC, fourth generation (Genoa)",
        brand: "AMD EPYC Processor (Genoa)",
    },
    KnownGeneration {
        vendor: CpuVendor::Amd,
        name: "turin",
        // Every stepping of the Turin die (Zen 5): family 26 model 2. Turin
        // Dense (Zen 5c) and the Zen 5 client CPUs are other models.
        cpus: &[(26, 2, [0, 15])],
        description: "AMD EPYC, fifth generation (Turin)",
        brand: "AMD EPYC Processor (Turin)",
    },
];

/// Returns the known generation named `name`.
pub fn known_generation(name: &str) -> Option<&'static KnownGeneration> {
    KNOWN_GENERATIONS
        .iter()
        .find(|generation| generation.name == name)
}

/// A failure to derive a profile.
#[derive(Debug, Error)]
pub enum DeriveError {
    /// No fingerprint was given.
    #[error("no fingerprints")]
    NoFingerprints,
    /// A fingerprint's host is not in the generation.
    #[error("the {backend} fingerprint {digest} is of {host}, not generation {generation}")]
    WrongGeneration {
        /// The fingerprint's backend.
        backend: String,
        /// The fingerprint's digest.
        digest: String,
        /// The host CPU.
        host: String,
        /// The generation.
        generation: String,
    },
    /// The values of a descriptive register tie.
    #[error("no majority for {what}: {values}")]
    Tie {
        /// The register.
        what: String,
        /// The tied values and their votes.
        values: String,
    },
    /// The hosts disagree on the layout of an XSAVE component.
    #[error("the hosts disagree on the layout of XSAVE component {0}")]
    XsaveLayout(u32),
    /// A feature the time ABI requires is missing.
    #[error("not every backend supports {0}, which the time ABI requires")]
    TimeFeature(&'static str),
    /// The derived profile is invalid.
    #[error("the derived profile is invalid: {0}")]
    Invalid(String),
}

/// A CPUID table: the four registers of each leaf and subleaf.
type Table = BTreeMap<(u32, Option<u32>), [u32; 4]>;

/// The generation name of every host profile ([`derive_host_profile`]). No
/// known generation uses it.
pub const HOST_GENERATION: &str = "host";

/// Returns the brand string of every host profile of `vendor`'s CPUs.
fn host_brand(vendor: CpuVendor) -> &'static str {
    match vendor {
        CpuVendor::Intel => "Intel(R) Processor (host profile)",
        CpuVendor::Amd => "AMD Processor (host profile)",
    }
}

/// What a derivation derives a profile for: a known generation, or one host.
struct Target<'a> {
    /// The vendor of the profile's CPUs.
    vendor: CpuVendor,
    /// The generation that the profile records.
    generation: Generation,
    /// The profile's description.
    description: String,
    /// The profile's brand string.
    brand: &'a str,
}

/// Derives revision `revision` of the profile of `generation` from the
/// `fingerprints` of its hosts, on any backends.
///
/// A tied vote on a descriptive register takes the value of the generation's
/// latest pinned revision below `revision` when that is one of the tied
/// values, so that a revision that adds a host of another model or SKU keeps
/// what the earlier revision presents there; the profile's provenance names
/// each vote that it settled. Any other tie fails with [`DeriveError::Tie`],
/// as every tie of a generation's first revision does. Offline only: it reads
/// the pinned profiles, as [`pinned_profiles`](crate::pinned_profiles) does.
pub fn derive_profile(
    generation: &KnownGeneration,
    revision: u32,
    fingerprints: &[CpuFingerprint],
) -> Result<CpuProfile, DeriveError> {
    derive(
        &Target {
            vendor: generation.vendor,
            generation: generation.generation(),
            description: format!(
                "{}, on every backend; NVX time ABI v1",
                generation.description
            ),
            brand: generation.brand,
        },
        revision,
        fingerprints,
        crate::catalog::previous_revision(generation, revision),
    )
}

/// Returns whether host profiles serve the CPU `host`, so that
/// `--cpu-profile host`, and `auto` on a CPU that no pinned profile serves,
/// can boot on it: [`derive_host_profile`] derives them for the CPUs of every
/// vendor that profiles serve, Intel's and AMD's.
pub fn supports_host_profiles(host: &HostCpuSignature) -> bool {
    CpuVendor::from_cpuid_vendor(&host.vendor()).is_some()
}

/// Derives the host profile of the host and backend that `fingerprint`
/// describes, for `--cpu-profile host` and for `auto`'s fallback on a CPU
/// that no pinned profile serves: the profile that the derivation
/// policy gives for this one fingerprint, with the ID
/// `<vendor>.host.v1`, the generation [`HOST_GENERATION`] limited to the
/// host's family, model, and stepping, and a generic brand string of the
/// vendor.
///
/// Unlike a pinned profile, a host profile is neither reviewed nor
/// immutable: a microcode, firmware, or hypervisor update can change it.
///
/// Fails with `E_PROFILE_HOST_UNKNOWN` for a CPU of a vendor that profiles do
/// not serve ([`supports_host_profiles`]), and with `E_PROFILE_UNSUPPORTED`
/// when the backend lacks a feature that the time ABI requires.
pub fn derive_host_profile(fingerprint: &CpuFingerprint) -> Result<CpuProfile, ProfileError> {
    let host = host_signature(fingerprint);
    let cpu = &fingerprint.host.cpu;
    let Some(vendor) = CpuVendor::from_cpuid_vendor(cpu.vendor.as_bytes()) else {
        return Err(ProfileError::new(
            ProfileErrorCode::ProfileHostUnknown,
            format!(
                "host CPU profiles support only Intel and AMD CPUs, and the host CPU is {host}"
            ),
        ));
    };
    let (family, model, stepping) = decode_signature(cpu.vendor.as_bytes(), cpu.signature.0);
    derive(
        &Target {
            vendor,
            generation: Generation {
                name: HOST_GENERATION.to_owned(),
                cpus: vec![GenerationCpu {
                    family,
                    model,
                    steppings: [stepping, stepping],
                }],
            },
            description: format!(
                "Host profile of {host}, derived from one {} CPU fingerprint for development; \
                 not pinned; NVX time ABI v1",
                fingerprint.backend.name
            ),
            brand: host_brand(vendor),
        },
        1,
        std::slice::from_ref(fingerprint),
        None,
    )
    .map_err(|error| {
        let code = match error {
            DeriveError::TimeFeature(_) => ProfileErrorCode::ProfileUnsupported,
            _ => ProfileErrorCode::ProfileHostUnknown,
        };
        ProfileError::new(
            code,
            format!("cannot derive a host CPU profile for {host}: {error}"),
        )
    })
}

/// Returns the vendor and signature of the host that `fingerprint`
/// describes.
fn host_signature(fingerprint: &CpuFingerprint) -> HostCpuSignature {
    let cpu = &fingerprint.host.cpu;
    let mut vendor = [0; 12];
    let host_vendor = cpu.vendor.as_bytes();
    if host_vendor.len() == vendor.len() {
        vendor.copy_from_slice(host_vendor);
    }
    HostCpuSignature::new(vendor, cpu.signature.0)
}

/// Derives revision `revision` of the profile of `target` from
/// `fingerprints`, with the tied votes that `previous`, an earlier revision,
/// settles; see the module documentation.
fn derive(
    target: &Target<'_>,
    revision: u32,
    fingerprints: &[CpuFingerprint],
    previous: Option<&CpuProfile>,
) -> Result<CpuProfile, DeriveError> {
    if fingerprints.is_empty() {
        return Err(DeriveError::NoFingerprints);
    }
    let profile_generation = &target.generation;
    let vendor = target.vendor;
    for fingerprint in fingerprints {
        let host = host_signature(fingerprint);
        if !profile_generation.contains(vendor.cpuid_vendor(), &host) {
            return Err(DeriveError::WrongGeneration {
                backend: fingerprint.backend.name.clone(),
                digest: fingerprint.digest.clone(),
                host: host.to_string(),
                generation: profile_generation.name.clone(),
            });
        }
    }

    let mut backends = BTreeMap::<&str, Vec<&CpuFingerprint>>::new();
    for fingerprint in fingerprints {
        backends
            .entry(&fingerprint.backend.name)
            .or_default()
            .push(fingerprint);
    }
    let mut settled = Vec::new();
    let backend_tables = backends
        .iter()
        .map(|(backend, members)| {
            let tables = members
                .iter()
                .map(|member| table(vendor, &member.backend.cpuid))
                .collect::<Vec<_>>();
            combine(&tables, &format!("{backend} hosts"), previous, &mut settled)
        })
        .collect::<Result<Vec<_>, _>>()?;
    let combined = combine(&backend_tables, "backends", previous, &mut settled)?;

    let mut leaves = apply_policy(vendor, &combined)?;

    // The brand string: generic per generation.
    for (leaf, value) in (EXTENDED_LEAF_BASE + 2..).zip(brand_leaves(target.brand)) {
        if let Some(entry) = leaves.get_mut(&(leaf, None)) {
            *entry = value;
        }
    }

    // XSAVE.
    let xcr0 = fingerprints.iter().fold(ALLOWED_XCR0, |xcr0, fingerprint| {
        xcr0 & fingerprint.backend.xsave.xcr0_supported.0
    });
    let xss = fingerprints.iter().fold(ALLOWED_XSS, |xss, fingerprint| {
        xss & fingerprint.backend.xsave.xss_supported.0
    });
    let mut components = Vec::<XsaveComponent>::new();
    for index in (2..63).filter(|index| (xcr0 | xss) & (1 << index) != 0) {
        let mut layouts = fingerprints.iter().map(|fingerprint| {
            fingerprint
                .backend
                .xsave
                .components
                .iter()
                .find(|component| component.index == index)
        });
        let first = layouts.next().flatten();
        match first {
            Some(component) if layouts.all(|layout| layout == Some(component)) => {
                components.push(component.clone());
            }
            _ => return Err(DeriveError::XsaveLayout(index)),
        }
    }
    let extensions = fingerprints
        .iter()
        .fold(ALLOWED_XSAVE_EXTENSIONS, |extensions, fingerprint| {
            extensions & fingerprint.backend.xsave.extensions.0
        });
    leaves.retain(|&(leaf, _), _| leaf != 0xd);
    leaves.insert(
        (0xd, Some(0)),
        [
            xcr0 as u32,
            0,
            cpuid::xsave_standard_size(&components, xcr0),
            (xcr0 >> 32) as u32,
        ],
    );
    leaves.insert(
        (0xd, Some(1)),
        [extensions, 0, xss as u32, (xss >> 32) as u32],
    );
    for component in &components {
        let flags = u32::from(component.supervisor)
            | u32::from(component.align64) << 1
            | u32::from(component.xfd) << 2;
        leaves.insert(
            (0xd, Some(component.index)),
            [component.size, component.offset, flags, 0],
        );
    }
    clear_stateless_features(&mut leaves, xcr0);

    // IA32_ARCH_CAPABILITIES.
    let mut msrs = Vec::new();
    if leaves.get(&(0x7, Some(0))).copied().unwrap_or_default()[3] & 1 << 29 != 0 {
        let value = fingerprints
            .iter()
            .map(|fingerprint| {
                let backend = &fingerprint.backend;
                match backend.msrs.arch_capabilities {
                    Some(value) => value.0,
                    None => hv_banks::fingerprint_banks(backend)
                        .map_or(0, hv_banks::arch_capabilities_from_banks),
                }
            })
            .fold(ARCH_CAPABILITIES_PINNED_MASK, |value, presentable| {
                value & presentable
            })
            & !ARCH_CAPABILITIES_ITS_NO;
        msrs.push(PinnedMsr {
            index: Hex32(IA32_ARCH_CAPABILITIES),
            value: Hex64(value),
            mask: Hex64(ARCH_CAPABILITIES_PINNED_MASK),
        });
    }

    // Unmask the bits OpenVMM sets per VM.
    let leaves = leaves
        .into_iter()
        .map(|((leaf, subleaf), value)| {
            let mask = pinned_mask(vendor, leaf, subleaf, value);
            let value = [0, 1, 2, 3].map(|register| value[register] & mask[register]);
            CpuidLeafValue::new(leaf, subleaf, value, mask)
        })
        .collect::<Vec<_>>();
    let physical_address_width = combined
        .get(&(EXTENDED_LEAF_BASE + 8, None))
        .copied()
        .unwrap_or_default()[0] as u8;

    let note = match previous {
        Some(previous) if !settled.is_empty() => format!(
            "; tied votes took the values of {}: {}",
            previous.id(),
            settled.join(", ")
        ),
        _ => String::new(),
    };
    let provenance = Provenance {
        method: format!(
            "derived by cpu_profile::derive under {POLICY}: per-register consensus within each \
             backend, then across backends, of the hosts' supported CPU surfaces{note}"
        ),
        sources: backends
            .iter()
            .map(|(backend, members)| ProvenanceSource {
                backend: (*backend).to_owned(),
                hosts: members.len() as u32,
                surface_digests: members
                    .iter()
                    .map(|member| member.surface_digest.clone())
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect(),
            })
            .collect(),
    };
    CpuProfile::from_parts(
        format!("{}.{}.v{revision}", vendor.id(), profile_generation.name),
        target.description.clone(),
        vendor.cpuid_vendor().to_owned(),
        profile_generation.clone(),
        leaves,
        xcr0,
        xss,
        physical_address_width,
        msrs,
        provenance,
    )
    .map_err(DeriveError::Invalid)
}

/// Returns the table of a fingerprint's CPUID for combining: without the
/// hypervisor range, the XSAVE leaf (rebuilt from the fingerprints' XSAVE
/// information), and the brand string (generic per generation), and with
/// the bits OpenVMM sets per VM in a profile of `vendor`'s CPUs cleared, so
/// hosts are compared only on what a profile pins.
fn table(vendor: CpuVendor, entries: &[cpuid::CpuidEntry]) -> Table {
    entries
        .iter()
        .filter(|entry| {
            let leaf = entry.leaf.0;
            !(cpuid::HYPERVISOR_LEAF_BASE..EXTENDED_LEAF_BASE).contains(&leaf)
                && leaf != 0xd
                && !(EXTENDED_LEAF_BASE + 2..=EXTENDED_LEAF_BASE + 4).contains(&leaf)
        })
        .map(|entry| {
            let (leaf, subleaf) = entry.key();
            let value = entry.registers();
            let mask = pinned_mask(vendor, leaf, subleaf, value);
            (
                (leaf, subleaf),
                [0, 1, 2, 3].map(|register| value[register] & mask[register]),
            )
        })
        .collect()
}

/// Combines `tables` register by register, settling a tied vote with the
/// value of `previous`, an earlier revision, and recording each vote that it
/// settles in `settled`; see the module documentation.
fn combine(
    tables: &[Table],
    voters: &str,
    previous: Option<&CpuProfile>,
    settled: &mut Vec<String>,
) -> Result<Table, DeriveError> {
    let keys = tables
        .iter()
        .flat_map(|table| table.keys().copied())
        .collect::<BTreeSet<_>>();
    let mut combined = Table::new();
    for (leaf, subleaf) in keys {
        let mut registers = [0; 4];
        for (register, out) in registers.iter_mut().enumerate() {
            let values = tables
                .iter()
                .map(|table| table.get(&(leaf, subleaf)).copied().unwrap_or_default()[register])
                .collect::<Vec<_>>();
            *out = match register_class(leaf, subleaf.unwrap_or(0), register) {
                RegisterClass::Features => values.iter().fold(!0, |bits, value| bits & value),
                RegisterClass::Limits(fields) => fields.iter().fold(0, |out, &(shift, width)| {
                    let minimum = values
                        .iter()
                        .map(|&value| field_value(value, shift, width))
                        .min()
                        .unwrap_or(0);
                    out | minimum << shift
                }),
                RegisterClass::Informational => {
                    let what = || {
                        format!(
                            "{} {} among the {voters}",
                            describe_leaf(leaf, subleaf),
                            REGISTERS[register]
                        )
                    };
                    // The earlier revision's value, where it lists the entry.
                    let earlier = previous.and_then(|profile| {
                        profile
                            .cpuid()
                            .iter()
                            .find(|entry| entry.key() == (leaf, subleaf))
                            .map(|entry| entry.values()[register])
                    });
                    match vote(&values, earlier) {
                        Vote::Majority(value) => value,
                        Vote::Settled(value) => {
                            settled.push(what());
                            value
                        }
                        Vote::Tie(values) => {
                            return Err(DeriveError::Tie {
                                what: what(),
                                values,
                            });
                        }
                    }
                }
            };
        }
        combined.insert((leaf, subleaf), registers);
    }
    Ok(combined)
}

/// The outcome of a vote on a descriptive register.
enum Vote {
    /// The value with the most votes.
    Majority(u32),
    /// The tied value that the earlier revision holds.
    Settled(u32),
    /// A tie that no earlier revision settles, with the tied values and their
    /// votes.
    Tie(String),
}

/// Returns the value with the most votes among `values`, or, on a tie, the
/// tied value `earlier`, the earlier revision's, if it is one.
fn vote(values: &[u32], earlier: Option<u32>) -> Vote {
    let mut votes = BTreeMap::<u32, usize>::new();
    for &value in values {
        *votes.entry(value).or_default() += 1;
    }
    let best = votes.values().copied().max().unwrap_or_default();
    let winners = votes
        .iter()
        .filter(|&(_, &count)| count == best)
        .map(|(&value, _)| value)
        .collect::<Vec<_>>();
    match (winners.as_slice(), earlier) {
        ([value], _) => Vote::Majority(*value),
        (_, Some(value)) if winners.contains(&value) => Vote::Settled(value),
        _ => Vote::Tie(
            votes
                .iter()
                .map(|(value, count)| format!("{value:#x} ({count})"))
                .collect::<Vec<_>>()
                .join(", "),
        ),
    }
}

/// Lays out the profile's leaves from the combined table: the dense leaf and
/// subleaf set, the [`DATA_LEAVES`] allowlist (and [`AMD_DATA_LEAVES`] when
/// `vendor` is AMD), the CPU time bits, and the features a VM must not see.
/// The XSAVE leaf and the brand are filled in later.
fn apply_policy(vendor: CpuVendor, combined: &Table) -> Result<Table, DeriveError> {
    let get = |leaf: u32, subleaf: Option<u32>| {
        combined.get(&(leaf, subleaf)).copied().unwrap_or_default()
    };
    let max_basic = get(0, None)[0];
    let max_extended = get(EXTENDED_LEAF_BASE, None)[0];
    let mut leaves = Table::new();
    let all_leaves = (0..=max_basic).chain(EXTENDED_LEAF_BASE..=max_extended);
    for leaf in all_leaves.filter(|leaf| !VM_OWNED_LEAVES.contains(leaf)) {
        let data = DATA_LEAVES.contains(&leaf)
            || (vendor == CpuVendor::Amd && AMD_DATA_LEAVES.contains(&leaf));
        if !cpuid::is_indexed_leaf(leaf) {
            leaves.insert((leaf, None), if data { get(leaf, None) } else { [0; 4] });
            continue;
        }
        let last = match leaf {
            _ if !data => 0,
            // Up to and including the first null cache type.
            0x4 | 0x8000_001d => (0..0x40)
                .find(|&subleaf| get(leaf, Some(subleaf))[0] & 0x1f == 0)
                .unwrap_or(0x3f),
            // Rebuilt from the XSAVE features later.
            0xd => continue,
            _ => get(leaf, Some(0))[0].min(0x3f),
        };
        for subleaf in 0..=last {
            let value = if data {
                get(leaf, Some(subleaf))
            } else {
                [0; 4]
            };
            leaves.insert((leaf, Some(subleaf)), value);
        }
    }

    let edit =
        |leaves: &mut Table, key: (u32, Option<u32>), register: usize, set: u32, clear: u32| {
            if let Some(value) = leaves.get_mut(&key) {
                value[register] = (value[register] | set) & !clear;
            }
        };
    let require =
        |leaves: &Table, key: (u32, Option<u32>), register: usize, bit: u32, what: &'static str| {
            if leaves
                .get(&key)
                .is_none_or(|value| value[register] & bit == 0)
            {
                Err(DeriveError::TimeFeature(what))
            } else {
                Ok(())
            }
        };
    // CPUID.1: the hypervisor bit (time ABI); no VMX, SMX, EST, TM2, DTES64,
    // MONITOR, DS-CPL, SDBG, xTPR, PDCM (time ABI, no PMU), DCA, or
    // TSC-deadline (time ABI); no DS, ACPI, TM, or PBE.
    edit(
        &mut leaves,
        (0x1, None),
        2,
        1 << 31,
        1 << 2
            | 1 << 3
            | 1 << 4
            | 1 << 5
            | 1 << 6
            | 1 << 7
            | 1 << 8
            | 1 << 11
            | 1 << 14
            | 1 << 15
            | 1 << 18
            | 1 << 24,
    );
    edit(
        &mut leaves,
        (0x1, None),
        3,
        0,
        1 << 21 | 1 << 22 | 1 << 29 | 1 << 31,
    );
    require(&leaves, (0x1, None), 3, 1 << 4, "the TSC")?;
    // CPUID.6: ARAT only (time ABI).
    leaves.insert((0x6, None), [1 << 2, 0, 0, 0]);
    // CPUID.(7,0): no TSC_ADJUST (time ABI), SGX, RDT, or Intel PT; no CET,
    // key locker, or SGX launch control; no hybrid, PCONFIG, or arch LBR.
    edit(
        &mut leaves,
        (0x7, Some(0)),
        1,
        0,
        1 << 1 | 1 << 2 | 1 << 12 | 1 << 15 | 1 << 25,
    );
    edit(
        &mut leaves,
        (0x7, Some(0)),
        2,
        0,
        1 << 7 | 1 << 23 | 1 << 30,
    );
    edit(
        &mut leaves,
        (0x7, Some(0)),
        3,
        0,
        1 << 15 | 1 << 18 | 1 << 19 | 1 << 20,
    );
    // CPUID.(7,1): no AVX10, whose leaf 0x24 keeps no data.
    edit(&mut leaves, (0x7, Some(1)), 3, 0, AVX10);
    // CPUID.0x80000001: RDTSCP (time ABI).
    require(
        &leaves,
        (EXTENDED_LEAF_BASE + 1, None),
        3,
        1 << 27,
        "RDTSCP",
    )?;
    // CPUID.0x80000007: the invariant TSC only (time ABI).
    leaves.insert((EXTENDED_LEAF_BASE + 7, None), [0, 0, 0, 1 << 8]);
    // CPUID.0x80000008: the address widths only; no GuestPhysBits, which only
    // newer KVM reports, and no AMD core count.
    edit(
        &mut leaves,
        (EXTENDED_LEAF_BASE + 8, None),
        0,
        0,
        0xffff_0000,
    );
    edit(&mut leaves, (EXTENDED_LEAF_BASE + 8, None), 2, 0, !0);
    edit(&mut leaves, (EXTENDED_LEAF_BASE + 8, None), 3, 0, !0);
    if vendor == CpuVendor::Amd {
        // CPUID.0x80000001 EBX: no brand ID or package type, which describe
        // the host's SKU and socket rather than the CPU's features.
        edit(&mut leaves, (EXTENDED_LEAF_BASE + 1, None), 1, 0, !0);
        // CPUID.0x80000001 ECX: no SVM, IBS, SKINIT, watchdog timer, LWP, or
        // node ID MSR; no core, northbridge, or LLC performance counter
        // extensions, performance TSC, data breakpoint or address mask
        // extensions, or MONITORX. No 3DNowPrefetch either: the Hyper-V root
        // of a nested Azure host does not see it, so that host's cold-boot
        // support check, which reads the root's CPUID, would fail a profile
        // that pins it, although WHP's guests see it; Linux infers PREFETCHW
        // from long mode whatever the bit says.
        edit(
            &mut leaves,
            (EXTENDED_LEAF_BASE + 1, None),
            2,
            0,
            1 << 2
                | 1 << 8
                | 1 << 10
                | 1 << 12
                | 1 << 13
                | 1 << 15
                | 1 << 19
                | 1 << 23
                | 1 << 24
                | 1 << 26
                | 1 << 27
                | 1 << 28
                | 1 << 29
                | 1 << 30,
        );
        // CPUID.0x80000008 EBX: no instructions-retired counter, INVLPGB
        // (nested pages included), RDPRU, which reads APERF and MPERF, memory
        // bandwidth enforcement, PPIN, CPPC, or branch sampling. No BTC_NO
        // either: KVM never enumerates it in KVM_GET_SUPPORTED_CPUID, so every
        // KVM host would fail a profile that set it, and a guest loses
        // nothing without it, because Linux marks no CPU of family 0x19 or
        // later as affected by RETBLEED, which is all the bit decides. The
        // speculation controls and the other immunities stay.
        edit(
            &mut leaves,
            (EXTENDED_LEAF_BASE + 8, None),
            1,
            0,
            1 << 1 | 1 << 3 | 1 << 4 | 1 << 6 | 1 << 21 | 1 << 23 | 1 << 27 | AMD_BTC_NO | 1 << 31,
        );
        // CPUID.(7,0) EDX: none of Intel's speculation controls or
        // IA32_ARCH_CAPABILITIES, which KVM enumerates on AMD hosts beside
        // AMD's own controls in 0x80000008 EBX, and emulates. No AMD CPU has
        // them: AMD enumerates its controls and immunities in 0x80000008 and
        // 0x80000021, which the Hyper-V banks map, and the Milan host's WHP
        // presents none of the bits, so a profile derived from KVM alone
        // would otherwise fail the Hyper-V hosts of its generation. A guest
        // loses nothing: it uses AMD's controls, and Linux takes no AMD CPU
        // to be affected by the vulnerabilities whose immunities the MSR
        // reports. With the bit clear, the profile pins no
        // IA32_ARCH_CAPABILITIES value.
        edit(
            &mut leaves,
            (0x7, Some(0)),
            3,
            0,
            INTEL_SPECULATION_ENUMERATIONS,
        );
        // PSFD is a bit of SPEC_CTRL, so it means nothing to a guest that
        // cannot access SPEC_CTRL, and KVM lets a guest access it only if the
        // guest's CPUID has a SPEC_CTRL control. The rule reads the derived
        // table, the CPUID that a guest of the profile has: applied to each
        // fingerprint instead, it would keep PSFD where every backend offers
        // it beside a different control, which the intersection then drops.
        let register = |leaves: &Table, key, register: usize| {
            leaves
                .get(&key)
                .map_or(0, |value: &[u32; 4]| value[register])
        };
        if !has_spec_ctrl_control(
            register(&leaves, (0x7, Some(0)), 3),
            register(&leaves, (EXTENDED_LEAF_BASE + 8, None), 1),
        ) {
            edit(&mut leaves, (EXTENDED_LEAF_BASE + 8, None), 1, 0, AMD_PSFD);
        }
        // CPUID.0x80000021: AutoIBRS, LFENCE serialization, SBPB, SRSO_NO,
        // and the TSA immunities stay; no CPUID faulting, which writes HWCR,
        // or workload classification; nothing in EBX (the microcode patch and
        // return address predictor sizes) or EDX.
        edit(
            &mut leaves,
            (EXTENDED_LEAF_BASE + 0x21, None),
            0,
            0,
            1 << 17 | 1 << 22,
        );
        edit(&mut leaves, (EXTENDED_LEAF_BASE + 0x21, None), 1, 0, !0);
        edit(&mut leaves, (EXTENDED_LEAF_BASE + 0x21, None), 3, 0, !0);
    }
    Ok(leaves)
}

/// Clears the features whose XSAVE state `xcr0` does not enable.
///
/// MSHV and WHP derive a partition's processor features from the profile's
/// CPUID bits ([`hv_banks::profile_features`]), so a feature that stayed
/// without its state would still be the partition's. AMX's would: on a
/// Granite Rapids host, such a WHP partition presents AMX's XSAVE components
/// (`0xd.17` and `0xd.18`) and tile palette (`0x1d.1`), which the profile
/// does not list, and a cold boot fails with `E_CPU_UNLISTED`
/// (microsoft/nvx#1055).
fn clear_stateless_features(leaves: &mut Table, xcr0: u64) {
    const AVX: u64 = 1 << 2;
    const MPX: u64 = 3 << 3;
    const AVX512: u64 = 7 << 5;
    const PKRU: u64 = 1 << 9;
    const AMX: u64 = 3 << 17;
    let enabled = |state: u64| xcr0 & state == state;
    if let Some(value) = leaves.get_mut(&(0x1, None)) {
        if !enabled(AVX) {
            // AVX, FMA, and F16C.
            value[2] &= !(1 << 28 | 1 << 12 | 1 << 29);
        }
    }
    if let Some(value) = leaves.get_mut(&(0x7, Some(0))) {
        if !enabled(AVX) {
            // AVX2, VAES, and VPCLMULQDQ.
            value[1] &= !(1 << 5);
            value[2] &= !(1 << 9 | 1 << 10);
        }
        if !enabled(MPX) {
            value[1] &= !(1 << 14);
        }
        if !enabled(AVX512) {
            // AVX512F, DQ, IFMA, PF, ER, CD, BW, and VL; VBMI, VBMI2, VNNI,
            // BITALG, and VPOPCNTDQ; 4VNNIW, 4FMAPS, VP2INTERSECT, and FP16.
            value[1] &=
                !(1 << 16 | 1 << 17 | 1 << 21 | 1 << 26 | 1 << 27 | 1 << 28 | 1 << 30 | 1 << 31);
            value[2] &= !(1 << 1 | 1 << 6 | 1 << 11 | 1 << 12 | 1 << 14);
            value[3] &= !(1 << 2 | 1 << 3 | 1 << 8 | 1 << 23);
        }
        if !enabled(PKRU) {
            // PKU.
            value[2] &= !(1 << 3);
        }
        if !enabled(AMX) {
            // AMX-BF16, AMX-TILE, and AMX-INT8.
            value[3] &= !(1 << 22 | 1 << 24 | 1 << 25);
        }
    }
    if let Some(value) = leaves.get_mut(&(0x7, Some(1))) {
        if !enabled(AVX) {
            // AVX-VNNI.
            value[0] &= !(1 << 4);
        }
        if !enabled(AVX512) {
            // AVX512-BF16.
            value[0] &= !(1 << 5);
        }
        if !enabled(AMX) {
            // AMX-FP16 and AMX-COMPLEX.
            value[0] &= !(1 << 21);
            value[3] &= !(1 << 8);
        }
    }
}

/// Returns every way in which `profile`, a valid profile, falls outside the
/// derivation's policy on the CPU features that a guest may see, each described
/// for an error message, or nothing if it follows the policy.
///
/// The policy sets and clears bits and zeroes leaves, so a profile that the
/// derivation produced is a fixed point of it, and a profile follows the
/// policy exactly when applying it changes nothing. This applies
/// [`apply_policy`], and [`clear_stateless_features`] with the profile's XCR0,
/// to the profile's CPUID table and compares the result with the table, and
/// checks that the XSAVE features stay within [`ALLOWED_XCR0`],
/// [`ALLOWED_XSS`], and [`ALLOWED_XSAVE_EXTENSIONS`]. Those are the
/// derivation's own rules, so a rule that it gains refuses a profile that lacks
/// it.
///
/// The check covers what the policy decides, the features, and not the rest of
/// what a derivation fixes, which is not features or which other checks bound:
/// the layout of the XSAVE components, the pinned MSRs, and the guest physical
/// address width are what the destination backend must support, so a profile
/// cannot claim more than the backend presents
/// ([`verify_support`](crate::verify_support)); the generation is checked
/// against the host ([`check_generation`](crate::check_generation)); and the
/// brand string, whose leaves the policy keeps, and the provenance are only
/// informative.
///
/// The pinned profiles follow the policy, which the tests check, and so does
/// every host profile that this OpenVMM derives. A host profile that a
/// snapshot carries can fall outside it, because its document was edited, or
/// because an OpenVMM whose policy differed derived it.
pub(crate) fn policy_violations(profile: &CpuProfile) -> Vec<String> {
    // `apply_policy` leaves out the XSAVE leaf, which the derivation rebuilds
    // from the hosts' XSAVE information after it.
    let table: Table = profile
        .cpuid()
        .iter()
        .filter(|entry| entry.leaf.0 != 0xd)
        .map(|entry| (entry.key(), entry.values()))
        .collect();
    let mut violations = match apply_policy(profile.cpu_vendor(), &table) {
        Ok(mut allowed) => {
            clear_stateless_features(&mut allowed, profile.xcr0());
            table_differences(&table, &allowed)
        }
        Err(error) => vec![error.to_string()],
    };
    for (what, enabled, allowed) in [
        ("XCR0", profile.xcr0(), ALLOWED_XCR0),
        ("IA32_XSS", profile.xss(), ALLOWED_XSS),
        (
            "CPUID.(0xd,1):EAX",
            profile.lookup(0xd, 1)[0].into(),
            ALLOWED_XSAVE_EXTENSIONS.into(),
        ),
    ] {
        if enabled & !allowed != 0 {
            violations.push(format!(
                "{what} {enabled:#x} enables {:#x}, beyond the policy's {allowed:#x}",
                enabled & !allowed
            ));
        }
    }
    violations
}

/// Returns each difference between the CPUID `table` of a profile and the
/// `allowed` table that the derivation's policy makes of it: the bits that the
/// policy clears and the profile sets, the bits that the policy sets and the
/// profile does not, and the entries that only one of them has.
fn table_differences(table: &Table, allowed: &Table) -> Vec<String> {
    let mut differences = Vec::new();
    for &key in table.keys().chain(allowed.keys()).collect::<BTreeSet<_>>() {
        let what = describe_leaf(key.0, key.1);
        match (table.get(&key), allowed.get(&key)) {
            (Some(value), Some(want)) => {
                for (register, name) in REGISTERS.iter().enumerate() {
                    let set = value[register] & !want[register];
                    if set != 0 {
                        differences.push(format!(
                            "{what} {name} {} set, which the policy clears",
                            bits_phrase(set.into())
                        ));
                    }
                    let clear = !value[register] & want[register];
                    if clear != 0 {
                        differences.push(format!(
                            "{what} {name} {} clear, which the policy sets",
                            bits_phrase(clear.into())
                        ));
                    }
                }
            }
            (Some(_), None) => differences.push(format!(
                "{what} is listed, but the policy lists no such entry"
            )),
            (None, _) => differences.push(format!("{what} is not listed, but the policy lists it")),
        }
    }
    differences
}

/// Returns the CPUID brand string leaves `0x80000002..=0x80000004` for
/// `brand`, padded with zeros.
fn brand_leaves(brand: &str) -> [[u32; 4]; 3] {
    let mut bytes = [0u8; 48];
    let brand = brand.as_bytes();
    let len = brand.len().min(47);
    bytes[..len].copy_from_slice(&brand[..len]);
    let mut leaves = [[0; 4]; 3];
    for (i, word) in bytes.as_chunks::<4>().0.iter().enumerate() {
        leaves[i / 4][i % 4] = u32::from_le_bytes(*word);
    }
    leaves
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cpuid::CpuidEntry;
    use crate::test_support::GRANITE_RAPIDS_WHP_HOST;
    use crate::test_support::alder_lake_kvm_fingerprint;
    use crate::test_support::alder_lake_s_whp_fingerprint;
    use crate::test_support::alder_lake_whp_fingerprint;
    use crate::test_support::fingerprint;
    use crate::test_support::fingerprint_with;
    use crate::test_support::genoa_kvm_entries;
    use crate::test_support::genoa_mshv_fingerprint;
    use crate::test_support::genoa_whp_fingerprint;
    use crate::test_support::granite_rapids_kvm_fingerprint;
    use crate::test_support::granite_rapids_whp_entries;
    use crate::test_support::granite_rapids_whp_fingerprint;
    use crate::test_support::host_fingerprint;
    use crate::test_support::milan_whp_entries;
    use crate::test_support::profile;
    use crate::test_support::profile_entries;
    use crate::test_support::turin_kvm_entries;
    use crate::test_support::turin_kvm_linux_6_8_fingerprint;
    use crate::test_support::turin_kvm_linux_7_fingerprint;
    use crate::test_support::turin_whp_fingerprint;
    use crate::test_support::turin_whp_server_2022_fingerprint;
    use hvdef::HvX64PartitionProcessorXsaveFeatures as XsaveBank;
    use test_with_tracing::test;

    const ICELAKE: &str = "intel.icelake-sp.v1";

    fn generation(name: &str) -> &'static KnownGeneration {
        known_generation(name).unwrap()
    }

    /// Returns the fingerprint of a `backend` host of `profile`'s CPU whose
    /// CPUID is the profile's, changed by `edit`.
    fn edited(
        profile: &CpuProfile,
        backend: &str,
        edit: impl FnOnce(&mut Vec<CpuidEntry>),
    ) -> CpuFingerprint {
        let mut entries = profile_entries(profile);
        edit(&mut entries);
        fingerprint_with(profile, backend, entries)
    }

    /// Changes register `register` of `leaf` and `subleaf`.
    fn set(
        entries: &mut [CpuidEntry],
        leaf: u32,
        subleaf: Option<u32>,
        register: usize,
        f: impl FnOnce(u32) -> u32,
    ) {
        let entry = entries
            .iter_mut()
            .find(|entry| entry.key() == (leaf, subleaf))
            .unwrap();
        let mut registers = entry.registers();
        registers[register] = f(registers[register]);
        *entry = CpuidEntry::new(leaf, subleaf, registers);
    }

    #[test]
    fn rederiving_a_pinned_profile_reproduces_it() {
        for pinned in crate::pinned_profiles() {
            let known = generation(&pinned.generation().name);
            let revision = pinned
                .id()
                .rsplit_once(".v")
                .and_then(|(_, revision)| revision.parse().ok())
                .unwrap();
            let derived = derive_profile(
                known,
                revision,
                &[fingerprint(pinned, "kvm"), fingerprint(pinned, "whp")],
            )
            .unwrap();
            assert_eq!(derived.id(), pinned.id());
            assert_eq!(derived.description(), pinned.description());
            assert_eq!(derived.generation(), pinned.generation());
            assert_eq!(derived.cpuid(), pinned.cpuid());
            assert_eq!(derived.xcr0(), pinned.xcr0());
            assert_eq!(derived.xss(), pinned.xss());
            assert_eq!(derived.xsave_components(), pinned.xsave_components());
            assert_eq!(
                derived.physical_address_width(),
                pinned.physical_address_width()
            );
            assert_eq!(derived.msrs(), pinned.msrs());
            assert_eq!(
                derived
                    .provenance()
                    .sources
                    .iter()
                    .map(|source| (source.backend.as_str(), source.hosts))
                    .collect::<Vec<_>>(),
                [("kvm", 1), ("whp", 1)]
            );
        }
    }

    #[test]
    fn votes_only_on_pinned_bits() {
        // KVM reports the host's topology fields and no brand string; two
        // backends must still agree.
        let pinned = profile(ICELAKE);
        let kvm = edited(pinned, "kvm", |entries| {
            set(entries, 1, None, 1, |ebx| ebx | 8 << 16);
            set(entries, 4, Some(0), 0, |eax| eax | 0xc000_0000);
            for leaf in 0x8000_0002..=0x8000_0004 {
                set(entries, leaf, None, 0, |_| 0);
            }
        });
        let derived = derive_profile(
            generation("icelake-sp"),
            1,
            &[kvm, fingerprint(pinned, "whp")],
        )
        .unwrap();
        assert_eq!(derived.cpuid(), pinned.cpuid());
    }

    /// Returns the brand string of `profile`.
    fn brand(profile: &CpuProfile) -> String {
        let bytes = (0x8000_0002..=0x8000_0004)
            .flat_map(|leaf| profile.lookup(leaf, 0))
            .flat_map(u32::to_le_bytes)
            .collect::<Vec<_>>();
        let end = bytes.iter().position(|&byte| byte == 0).unwrap();
        String::from_utf8(bytes[..end].to_vec()).unwrap()
    }

    #[test]
    fn the_brand_is_generic_per_generation() {
        for known in &KNOWN_GENERATIONS {
            // The brand string holds 47 bytes and a terminator.
            assert!(known.brand.len() < 48, "{}", known.brand);
        }
        for pinned in crate::pinned_profiles() {
            assert_eq!(brand(pinned), generation(&pinned.generation().name).brand);
        }

        // A host of another SKU derives the same brand.
        let pinned = profile(ICELAKE);
        let mut other_sku = edited(pinned, "whp", |entries| {
            for leaf in 0x8000_0002..=0x8000_0004 {
                set(entries, leaf, None, 0, |eax| eax ^ 0x0101_0101);
            }
        });
        other_sku.host.cpu.brand = "Intel(R) Xeon(R) Gold 6338 CPU @ 2.00GHz".to_owned();
        let derived = derive_profile(
            generation("icelake-sp"),
            1,
            &[fingerprint(pinned, "kvm"), other_sku],
        )
        .unwrap();
        assert_eq!(brand(&derived), "Intel(R) Xeon(R) Processor (Ice Lake-SP)");
        assert_eq!(derived.cpuid(), pinned.cpuid());
    }

    #[test]
    fn intersects_features_and_votes_on_descriptions() {
        let pinned = profile(ICELAKE);
        let fingerprints = [
            // PKU, and another TLB descriptor.
            edited(pinned, "kvm", |entries| {
                set(entries, 7, Some(0), 2, |ecx| ecx | 1 << 3);
                set(entries, 2, None, 1, |ebx| ebx + 1);
            }),
            // No AVX512-VBMI.
            edited(pinned, "mshv", |entries| {
                set(entries, 7, Some(0), 2, |ecx| ecx & !(1 << 1));
            }),
            fingerprint(pinned, "whp"),
        ];
        let derived = derive_profile(generation("icelake-sp"), 2, &fingerprints).unwrap();
        assert_eq!(derived.id(), "intel.icelake-sp.v2");
        assert_eq!(derived.lookup(7, 0)[2], pinned.lookup(7, 0)[2] & !(1 << 1));
        assert_eq!(derived.lookup(2, 0), pinned.lookup(2, 0));

        // Two backends that disagree have no majority, and a generation's
        // first revision has no earlier one to settle their tie.
        let tie = derive_profile(generation("icelake-sp"), 1, &fingerprints[..2]).unwrap_err();
        assert!(
            matches!(&tie, DeriveError::Tie { what, .. } if what == "CPUID 0x2 EBX among the backends"),
            "{tie}"
        );
    }

    /// A tied vote takes the value of the generation's latest pinned revision
    /// below the one derived, when that is one of the tied values, among the
    /// hosts of a backend and among the backends alike, and the provenance
    /// names each vote that it settled. Any other tie stays an error, and a
    /// derivation without a tie records none.
    #[test]
    fn the_previous_revision_settles_a_tie() {
        let pinned = profile(ICELAKE);
        let tlb = |backend, offset| {
            edited(pinned, backend, |entries| {
                set(entries, 2, None, 1, |ebx| ebx + offset);
            })
        };
        let settled_by_v1 = |what: &str| {
            format!(
                "{}; tied votes took the values of intel.icelake-sp.v1: {what}",
                pinned.provenance().method
            )
        };

        // Two KVM hosts, one of another TLB descriptor, in either order.
        let hosts = [fingerprint(pinned, "kvm"), tlb("kvm", 1)];
        let derived = derive_profile(generation("icelake-sp"), 2, &hosts).unwrap();
        assert_eq!(derived.id(), "intel.icelake-sp.v2");
        assert_eq!(derived.cpuid(), pinned.cpuid());
        assert_eq!(
            derived.provenance().method,
            settled_by_v1("CPUID 0x2 EBX among the kvm hosts")
        );
        let reversed = [tlb("kvm", 1), fingerprint(pinned, "kvm")];
        assert_eq!(
            derive_profile(generation("icelake-sp"), 2, &reversed).unwrap(),
            derived
        );

        // Two backends.
        let backends = [tlb("kvm", 1), fingerprint(pinned, "whp")];
        let derived = derive_profile(generation("icelake-sp"), 2, &backends).unwrap();
        assert_eq!(derived.cpuid(), pinned.cpuid());
        assert_eq!(
            derived.provenance().method,
            settled_by_v1("CPUID 0x2 EBX among the backends")
        );

        // A tie that the previous revision does not settle: a first revision,
        // and tied values of which the previous revision holds neither.
        let tie = |revision, hosts: &[CpuFingerprint]| {
            let error = derive_profile(generation("icelake-sp"), revision, hosts).unwrap_err();
            match error {
                DeriveError::Tie { what, values } => (what, values),
                error => panic!("{error}"),
            }
        };
        let ebx = pinned.lookup(2, 0)[1];
        assert_eq!(
            tie(1, &hosts),
            (
                "CPUID 0x2 EBX among the kvm hosts".to_owned(),
                format!("{ebx:#x} (1), {:#x} (1)", ebx + 1)
            )
        );
        assert_eq!(
            tie(2, &[tlb("kvm", 1), tlb("kvm", 2)]),
            (
                "CPUID 0x2 EBX among the kvm hosts".to_owned(),
                format!("{:#x} (1), {:#x} (1)", ebx + 1, ebx + 2)
            )
        );

        // A majority needs no earlier revision, and the provenance names none.
        let derived = derive_profile(
            generation("icelake-sp"),
            2,
            &[hosts[0].clone(), tlb("kvm", 1), tlb("kvm", 1)],
        )
        .unwrap();
        assert_eq!(derived.lookup(2, 0)[1], ebx + 1);
        assert_eq!(derived.provenance().method, pinned.provenance().method);
    }

    #[test]
    fn pins_the_arch_capabilities_every_backend_can_present() {
        let pinned = profile(ICELAKE);
        let mut kvm = fingerprint(pinned, "kvm");
        kvm.backend.msrs.arch_capabilities = Some(Hex64(0x4000_0000_0c00_016d));
        let mut whp = fingerprint(pinned, "whp");
        whp.backend.msrs.arch_capabilities = None;
        whp.backend.set_feature_bank(
            "whp.capability.ProcessorFeaturesBanks.bank0",
            0x2e0a_8bff_e7f7_859f,
        );
        whp.backend.set_feature_bank(
            "whp.capability.ProcessorFeaturesBanks.bank1",
            0x0001_000e_0000_00f1,
        );
        let derived = derive_profile(generation("icelake-sp"), 1, &[kvm.clone(), whp]).unwrap();
        assert_eq!(
            derived.msr(IA32_ARCH_CAPABILITIES),
            Some((0x0800_0121, ARCH_CAPABILITIES_PINNED_MASK))
        );
        // ITS_NO stays clear even where every backend presents it.
        let derived = derive_profile(generation("icelake-sp"), 1, &[kvm]).unwrap();
        assert_eq!(
            derived.msr(IA32_ARCH_CAPABILITIES),
            Some((0x0c00_0129, ARCH_CAPABILITIES_PINNED_MASK))
        );
    }

    #[test]
    fn clears_features_whose_xsave_state_is_disabled() {
        let pinned = profile(ICELAKE);
        // No AVX-512 state.
        let fingerprint = edited(pinned, "kvm", |entries| {
            set(entries, 0xd, Some(0), 0, |eax| eax & !0xe0);
            entries.retain(|entry| !matches!(entry.key(), (0xd, Some(5..=7))));
        });
        let derived = derive_profile(generation("icelake-sp"), 1, &[fingerprint]).unwrap();
        assert_eq!(derived.xcr0(), 0x7);
        assert_eq!(derived.lookup(7, 0)[1] & (1 << 16 | 1 << 31), 0);
        assert_eq!(derived.lookup(7, 0)[2] & (1 << 1 | 1 << 14), 0);
        assert_eq!(derived.lookup(0xd, 0)[2], 832);
        assert_eq!(derived.xsave_components().len(), 1);
    }

    /// AMX's tile states are outside [`ALLOWED_XCR0`], so a profile clears
    /// AMX's features too. The WHP of a Granite Rapids host offers AMX
    /// (`test_support::GRANITE_RAPIDS_WHP_CPUID`), and a WHP partition takes
    /// its processor features from its profile's CPUID bits, so the partition
    /// of that host's host profile now enables no AMX state either. With
    /// AMX's features set, it presented AMX's XSAVE components and tile
    /// palette outside the profile, and every cold boot failed with
    /// `E_CPU_UNLISTED` (microsoft/nvx#1055).
    #[test]
    fn a_profile_has_no_amx_without_its_xsave_states() {
        const AMX_7_0_EDX: u32 = 1 << 22 | 1 << 24 | 1 << 25;
        const AMX_FP16: u32 = 1 << 21;
        let whp = granite_rapids_whp_fingerprint();
        // The fixture is the fingerprint that the issue posted.
        assert_eq!(
            whp.surface_digest,
            "sha256:6ea62e2941525b3ab863bc98f916753f8e2634445cf63a8dc704d80feb96b29d"
        );
        let offered = |leaf, subleaf| cpuid::lookup(&whp.backend.cpuid, leaf, subleaf).unwrap();
        assert_eq!(offered(7, 0)[3] & AMX_7_0_EDX, AMX_7_0_EDX);
        assert_eq!(offered(7, 1)[0] & AMX_FP16, AMX_FP16);
        assert_eq!(whp.backend.xsave.xcr0_supported.0 & 3 << 17, 3 << 17);
        let available = XsaveBank::from(GRANITE_RAPIDS_WHP_HOST.xsave);
        assert!(available.amx_tile_support() && available.amx_fp16_support());

        let host = derive_host_profile(&whp).unwrap();
        assert_eq!(host.xcr0(), 0xe7);
        assert_eq!(host.lookup(7, 0)[3] & AMX_7_0_EDX, 0);
        assert_eq!(host.lookup(7, 1)[0] & AMX_FP16, 0);
        // The other features of leaf 7.0 EDX stay: FSRM, SERIALIZE,
        // TSXLDTRK, AVX512-FP16, and IA32_ARCH_CAPABILITIES. CET's IBT goes,
        // as on every host.
        assert_eq!(
            host.lookup(7, 0)[3],
            1 << 4 | 1 << 14 | 1 << 16 | 1 << 23 | 1 << 29
        );
        let features = hv_banks::profile_features(&host, GRANITE_RAPIDS_WHP_HOST).unwrap();
        let xsave = XsaveBank::from(features.xsave);
        assert!(!xsave.amx_tile_support(), "{xsave:?}");
        assert!(!xsave.amx_bf16_support(), "{xsave:?}");
        assert!(!xsave.amx_int8_support(), "{xsave:?}");
        assert!(!xsave.amx_fp16_support(), "{xsave:?}");
        assert!(!xsave.xfd_support(), "{xsave:?}");
        assert!(xsave.avx512_support(), "{xsave:?}");

        // AMX-COMPLEX, which this host does not offer, goes too.
        const AMX_COMPLEX: u32 = 1 << 8;
        assert_eq!(offered(7, 1)[3] & AMX_COMPLEX, 0);
        let mut entries = granite_rapids_whp_entries();
        set(&mut entries, 7, Some(1), 3, |edx| edx | AMX_COMPLEX);
        let complex = derive_host_profile(&host_fingerprint("whp", entries)).unwrap();
        assert_eq!(complex.lookup(7, 1)[3] & AMX_COMPLEX, 0);
        assert_eq!(complex.lookup(7, 1)[3], host.lookup(7, 1)[3]);
    }

    /// Leaf `0x24` keeps no data, so a profile clears AVX10, which leaf
    /// `0x24` describes, rather than enumerate AVX10 with version 0. The WHP
    /// of the Granite Rapids host offers AVX10.1 at every vector length; its
    /// host profile keeps the AVX-512 features, which enumerate every
    /// instruction of AVX10.1, and its WHP partition has no AVX10.
    #[test]
    fn a_profile_has_no_avx10_without_its_leaf() {
        let whp = granite_rapids_whp_fingerprint();
        let offered = |leaf, subleaf| cpuid::lookup(&whp.backend.cpuid, leaf, subleaf).unwrap();
        assert_eq!(offered(7, 1)[3] & AVX10, AVX10);
        // Version 1, with 128-, 256-, and 512-bit vectors.
        assert_eq!(offered(0x24, 0), [0, 0x7_0001, 0, 0]);
        let available = XsaveBank::from(GRANITE_RAPIDS_WHP_HOST.xsave);
        assert!(available.avx10_1_256_support() && available.avx10_1_512_support());

        let host = derive_host_profile(&whp).unwrap();
        assert_eq!(host.lookup(7, 1)[3] & AVX10, 0);
        assert_eq!(host.lookup(0x24, 0), [0; 4]);
        // AVX512F, DQ, IFMA, CD, BW, and VL; VBMI, VBMI2, GFNI, VAES,
        // VPCLMULQDQ, VNNI, BITALG, and VPOPCNTDQ; FP16; and BF16 stay.
        let avx512 = [
            (
                0,
                1,
                1 << 16 | 1 << 17 | 1 << 21 | 1 << 28 | 1 << 30 | 1 << 31,
            ),
            (
                0,
                2,
                1 << 1 | 1 << 6 | 1 << 8 | 1 << 9 | 1 << 10 | 1 << 11 | 1 << 12 | 1 << 14,
            ),
            (0, 3, 1 << 23),
            (1, 0, 1 << 5),
        ];
        for (subleaf, register, bits) in avx512 {
            assert_eq!(
                host.lookup(7, subleaf)[register] & bits,
                bits,
                "7.{subleaf}"
            );
        }
        let features = hv_banks::profile_features(&host, GRANITE_RAPIDS_WHP_HOST).unwrap();
        let xsave = XsaveBank::from(features.xsave);
        assert!(!xsave.avx10_1_256_support(), "{xsave:?}");
        assert!(!xsave.avx10_1_512_support(), "{xsave:?}");
        assert!(
            xsave.avx512_support() && xsave.avx512_fp16_support(),
            "{xsave:?}"
        );
    }

    #[test]
    fn rejects_inconsistent_inputs() {
        let pinned = profile(ICELAKE);
        assert!(matches!(
            derive_profile(generation("icelake-sp"), 1, &[]),
            Err(DeriveError::NoFingerprints)
        ));
        assert!(matches!(
            derive_profile(generation("skylake-sp"), 1, &[fingerprint(pinned, "kvm")]),
            Err(DeriveError::WrongGeneration { .. })
        ));

        let moved = edited(pinned, "whp", |entries| {
            set(entries, 0xd, Some(7), 1, |offset| offset + 64);
        });
        assert!(matches!(
            derive_profile(
                generation("icelake-sp"),
                1,
                &[fingerprint(pinned, "kvm"), moved]
            ),
            Err(DeriveError::XsaveLayout(7))
        ));

        let no_rdtscp = edited(pinned, "whp", |entries| {
            set(entries, 0x8000_0001, None, 3, |edx| edx & !(1 << 27));
        });
        assert!(matches!(
            derive_profile(generation("icelake-sp"), 1, &[no_rdtscp]),
            Err(DeriveError::TimeFeature("RDTSCP"))
        ));
    }

    #[test]
    fn a_host_profile_applies_the_policy_to_one_host() {
        let pinned = profile("intel.alderlake.v1");
        let host = derive_host_profile(&fingerprint(pinned, "whp")).unwrap();
        assert_eq!(host.id(), "intel.host.v1");
        assert_eq!(host.vendor(), "GenuineIntel");
        assert_eq!(
            host.generation(),
            &Generation {
                name: HOST_GENERATION.to_owned(),
                cpus: vec![GenerationCpu {
                    family: 6,
                    model: 154,
                    steppings: [3, 3],
                }],
            }
        );
        assert!(
            host.description()
                .starts_with("Host profile of GenuineIntel family 6 model 154 stepping 3"),
            "{}",
            host.description()
        );
        assert!(host.description().contains("one whp CPU fingerprint"));
        assert_eq!(brand(&host), "Intel(R) Processor (host profile)");
        // Everything else is what the catalog's derivation gives for the
        // same fingerprint.
        let brand_leaves = 0x8000_0002..=0x8000_0004;
        let without_brand = |profile: &CpuProfile| {
            profile
                .cpuid()
                .iter()
                .filter(|entry| !brand_leaves.contains(&entry.leaf.0))
                .cloned()
                .collect::<Vec<_>>()
        };
        assert_eq!(without_brand(&host), without_brand(pinned));
        assert_eq!(host.xcr0(), pinned.xcr0());
        assert_eq!(host.xss(), pinned.xss());
        assert_eq!(host.xsave_components(), pinned.xsave_components());
        assert_eq!(host.msrs(), pinned.msrs());
        assert_eq!(
            host.physical_address_width(),
            pinned.physical_address_width()
        );
        // The derivation is deterministic, and the profile is canonical.
        let again = derive_host_profile(&fingerprint(pinned, "whp")).unwrap();
        assert_eq!(again.digest(), host.digest());
        assert_eq!(CpuProfile::decode(&host.encode()).unwrap(), host);
    }

    #[test]
    fn host_profiles_fail_with_the_time_abi_codes() {
        let pinned = profile("intel.alderlake.v1");
        let mut hygon = host_fingerprint("kvm", milan_whp_entries());
        hygon.host.cpu.vendor = "HygonGenuine".to_owned();
        let error = derive_host_profile(&hygon).unwrap_err();
        assert_eq!(error.code, ProfileErrorCode::ProfileHostUnknown);
        assert!(error.message.contains("only Intel and AMD CPUs"), "{error}");

        let no_rdtscp = edited(pinned, "whp", |entries| {
            set(entries, 0x8000_0001, None, 3, |edx| edx & !(1 << 27));
        });
        let error = derive_host_profile(&no_rdtscp).unwrap_err();
        assert_eq!(error.code, ProfileErrorCode::ProfileUnsupported);
        assert!(
            error.message.starts_with(
                "cannot derive a host CPU profile for GenuineIntel family 6 model 154 stepping 3"
            ),
            "{error}"
        );
        assert!(
            error
                .message
                .ends_with("RDTSCP, which the time ABI requires")
        );
    }

    #[test]
    fn no_known_generation_is_the_host_generation() {
        assert!(known_generation(HOST_GENERATION).is_none());
    }

    /// Host profiles serve the CPUs that [`derive_host_profile`] accepts:
    /// Intel's and AMD's.
    #[test]
    fn host_profiles_serve_intel_and_amd_cpus() {
        let intel = fingerprint(profile("intel.alderlake.v1"), "whp");
        let amd = host_fingerprint("whp", milan_whp_entries());
        let mut hygon = amd.clone();
        hygon.host.cpu.vendor = "HygonGenuine".to_owned();
        for (fingerprint, served) in [(intel, true), (amd, true), (hygon, false)] {
            let host = host_signature(&fingerprint);
            assert_eq!(supports_host_profiles(&host), served, "{host}");
            assert_eq!(derive_host_profile(&fingerprint).is_ok(), served, "{host}");
        }
    }

    /// Returns `profile` with register `register` of the entry for `leaf` and
    /// `subleaf` changed by `edit`, which no validation checks.
    fn with_register(
        profile: &CpuProfile,
        leaf: u32,
        subleaf: Option<u32>,
        register: usize,
        edit: impl FnOnce(u32) -> u32,
    ) -> CpuProfile {
        let mut edited = profile.clone();
        let value = &mut edited
            .cpuid
            .iter_mut()
            .find(|entry| entry.key() == (leaf, subleaf))
            .unwrap()
            .value[register]
            .0;
        *value = edit(*value);
        edited
    }

    /// Returns the fingerprints of the recorded hosts: the hosts of every
    /// pinned profile, on KVM and WHP, and the recorded AMD, Granite Rapids,
    /// and Alder Lake hosts of KVM, MSHV, and WHP, under the kernels and
    /// Windows releases that they ran.
    fn recorded_fingerprints() -> Vec<CpuFingerprint> {
        let mut fingerprints = Vec::new();
        for pinned in crate::pinned_profiles() {
            for backend in ["kvm", "whp"] {
                fingerprints.push(fingerprint(pinned, backend));
            }
        }
        fingerprints.extend([
            host_fingerprint("whp", milan_whp_entries()),
            host_fingerprint("kvm", genoa_kvm_entries()),
            genoa_mshv_fingerprint(),
            genoa_whp_fingerprint(),
            host_fingerprint("kvm", turin_kvm_entries()),
            turin_kvm_linux_6_8_fingerprint(),
            turin_kvm_linux_7_fingerprint(),
            turin_whp_fingerprint(),
            turin_whp_server_2022_fingerprint(),
            granite_rapids_kvm_fingerprint(),
            granite_rapids_whp_fingerprint(),
            alder_lake_whp_fingerprint(),
            alder_lake_s_whp_fingerprint(),
            alder_lake_kvm_fingerprint(),
        ]);
        fingerprints
    }

    /// What this derivation produces follows its policy: every pinned profile,
    /// and every host profile that it derives from a recorded host, Intel's
    /// and AMD's, on every backend. A restore therefore refuses no snapshot
    /// that this OpenVMM captured.
    #[test]
    fn derived_profiles_follow_the_policy() {
        for pinned in crate::pinned_profiles() {
            assert_eq!(
                policy_violations(pinned),
                Vec::<String>::new(),
                "{}",
                pinned.id()
            );
        }
        for fingerprint in recorded_fingerprints() {
            let host = derive_host_profile(&fingerprint).unwrap();
            assert_eq!(
                policy_violations(&host),
                Vec::<String>::new(),
                "{}",
                host.description()
            );
        }
    }

    /// Whatever a host reports, the host profile that this derivation gives
    /// for it follows the policy, so that a restore refuses no snapshot that
    /// this OpenVMM captured, on any host: random bits of a recorded host's
    /// CPUID, in every leaf but the ones that decide the vendor, the
    /// generation, and how many leaves a profile lists, derive a profile or
    /// fail to, and a profile that derives follows the policy.
    #[test]
    fn a_derived_host_profile_follows_the_policy_whatever_the_host_reports() {
        let mut state = 0x2545_f491_4f6c_dd1d_u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let mut derived = 0;
        for recorded in recorded_fingerprints() {
            for _ in 0..16 {
                let mut fingerprint = recorded.clone();
                let mut flipped = Vec::new();
                for _ in 0..1 + next() % 8 {
                    let entries = &mut fingerprint.backend.cpuid;
                    let index = (next() % entries.len() as u64) as usize;
                    let (leaf, subleaf) = entries[index].key();
                    let (register, bit) = ((next() % 4) as usize, next() % 32);
                    if matches!(leaf, 0 | 0xd | 0x8000_0000) || (leaf, register) == (1, 0) {
                        continue;
                    }
                    set(entries, leaf, subleaf, register, |value| value ^ 1 << bit);
                    flipped.push((describe_leaf(leaf, subleaf), register, bit));
                }
                if let Ok(host) = derive_host_profile(&fingerprint) {
                    derived += 1;
                    assert_eq!(
                        policy_violations(&host),
                        Vec::<String>::new(),
                        "{} with {flipped:?}",
                        host.description()
                    );
                }
            }
        }
        assert!(derived > 100, "{derived} derived");
    }

    /// A profile follows the policy only if it gives the guest none of the
    /// features that the derivation withholds, whatever the hosts offer. These
    /// are CPUID's bits of virtualization (VMX and SVM), power management and
    /// thermal control, monitoring and debug, secure enclaves, resource
    /// director technology, processor trace, control-flow enforcement, key
    /// locker, hybrid and PCONFIG, architectural LBR, and AVX10, as the
    /// Intel SDM and the AMD APM define them, and AMD's instruction-based
    /// sampling, lightweight profiling, and `MONITORX`.
    #[test]
    fn a_profile_that_gives_the_guest_a_withheld_feature_is_outside_the_policy() {
        // Leaf, subleaf, register, bit, and the feature, in the profile of
        // either vendor.
        const WITHHELD: [(u32, Option<u32>, usize, u32, &str); 25] = [
            (0x1, None, 2, 2, "DTES64"),
            (0x1, None, 2, 3, "MONITOR"),
            (0x1, None, 2, 4, "DS-CPL"),
            (0x1, None, 2, 5, "VMX"),
            (0x1, None, 2, 6, "SMX"),
            (0x1, None, 2, 7, "EIST"),
            (0x1, None, 2, 8, "TM2"),
            (0x1, None, 2, 11, "SDBG"),
            (0x1, None, 2, 14, "xTPR update control"),
            (0x1, None, 2, 15, "PDCM"),
            (0x1, None, 2, 18, "DCA"),
            (0x1, None, 2, 24, "TSC-deadline"),
            (0x1, None, 3, 21, "DS"),
            (0x1, None, 3, 22, "ACPI"),
            (0x1, None, 3, 29, "TM"),
            (0x1, None, 3, 31, "PBE"),
            (0x7, Some(0), 1, 1, "IA32_TSC_ADJUST"),
            (0x7, Some(0), 1, 2, "SGX"),
            (0x7, Some(0), 1, 12, "RDT-M"),
            (0x7, Some(0), 1, 15, "RDT-A"),
            (0x7, Some(0), 1, 25, "Intel PT"),
            (0x7, Some(0), 2, 7, "CET shadow stacks"),
            (0x7, Some(0), 2, 23, "key locker"),
            (0x7, Some(0), 2, 30, "SGX launch control"),
            (0x7, Some(0), 3, 20, "CET IBT"),
        ];
        const WITHHELD_BY_INTEL: [(u32, Option<u32>, usize, u32, &str); 4] = [
            (0x7, Some(0), 3, 15, "hybrid"),
            (0x7, Some(0), 3, 18, "PCONFIG"),
            (0x7, Some(0), 3, 19, "architectural LBR"),
            (0x7, Some(1), 3, 19, "AVX10"),
        ];
        const WITHHELD_BY_AMD: [(u32, Option<u32>, usize, u32, &str); 6] = [
            (0x8000_0001, None, 2, 2, "SVM"),
            (0x8000_0001, None, 2, 10, "IBS"),
            (0x8000_0001, None, 2, 12, "SKINIT"),
            (0x8000_0001, None, 2, 13, "watchdog timer"),
            (0x8000_0001, None, 2, 15, "LWP"),
            (0x8000_0001, None, 2, 29, "MONITORX"),
        ];
        let intel =
            derive_host_profile(&fingerprint(profile("intel.graniterapids.v1"), "kvm")).unwrap();
        let amd = derive_host_profile(&host_fingerprint("whp", milan_whp_entries())).unwrap();
        for (host, withheld) in [
            (&intel, [&WITHHELD[..], &WITHHELD_BY_INTEL[..]].concat()),
            (&amd, [&WITHHELD[..], &WITHHELD_BY_AMD[..]].concat()),
        ] {
            assert_eq!(policy_violations(host), Vec::<String>::new());
            for (leaf, subleaf, register, bit, feature) in withheld {
                let edited = with_register(host, leaf, subleaf, register, |value| {
                    assert_eq!(value & 1 << bit, 0, "{feature}");
                    value | 1 << bit
                });
                assert_eq!(
                    policy_violations(&edited),
                    [format!(
                        "{} {} bit {bit} is set, which the policy clears",
                        describe_leaf(leaf, subleaf),
                        REGISTERS[register]
                    )],
                    "{} with {feature}",
                    host.id()
                );
            }
        }
    }

    /// The bits that the policy sets, which the time ABI requires, are bits
    /// that the profile must have: without the hypervisor bit, a guest runs
    /// as if on hardware.
    #[test]
    fn a_profile_that_lacks_a_bit_that_the_policy_sets_is_outside_it() {
        let host =
            derive_host_profile(&fingerprint(profile("intel.graniterapids.v1"), "kvm")).unwrap();
        let edited = with_register(&host, 0x1, None, 2, |ecx| ecx & !(1 << 31));
        assert_eq!(
            policy_violations(&edited),
            ["CPUID 0x1 ECX bit 31 is clear, which the policy sets"]
        );
    }

    /// The policy's other parts: the data leaves, the features whose XSAVE
    /// state is not enabled, the XSAVE state, and PSFD.
    #[test]
    fn the_policys_other_parts_are_checked() {
        let intel =
            derive_host_profile(&fingerprint(profile("intel.graniterapids.v1"), "kvm")).unwrap();
        let amd = derive_host_profile(&host_fingerprint("whp", milan_whp_entries())).unwrap();

        // A leaf that keeps no data, Intel PT's, has data, and lists a
        // subleaf that the policy does not list.
        let mut pt = with_register(&intel, 0x14, Some(0), 1, |ebx| ebx | 1);
        assert_eq!(
            policy_violations(&pt),
            ["CPUID 0x14.0 EBX bit 0 is set, which the policy clears"]
        );
        pt = with_register(&pt, 0x14, Some(0), 0, |eax| eax | 1);
        pt.cpuid
            .push(CpuidLeafValue::new(0x14, Some(1), [0; 4], [!0; 4]));
        assert_eq!(
            policy_violations(&pt),
            [
                "CPUID 0x14.0 EAX bit 0 is set, which the policy clears",
                "CPUID 0x14.0 EBX bit 0 is set, which the policy clears",
                "CPUID 0x14.1 is listed, but the policy lists no such entry",
            ]
        );

        // The AVX-512 features, without their XSAVE state.
        let mut no_avx512 = intel.clone();
        assert_eq!(intel.xcr0() & 7 << 5, 7 << 5);
        no_avx512.xcr0 = Hex64(intel.xcr0() & !(7 << 5));
        let violations = policy_violations(&no_avx512);
        assert!(!violations.is_empty());
        for violation in &violations {
            assert!(
                violation.contains(" set, which the policy clears"),
                "{violation}"
            );
        }
        assert!(
            violations
                .iter()
                .any(|violation| violation.starts_with("CPUID 0x7.0 EBX bits 16, ")),
            "{violations:?}"
        );

        // XSAVE state beyond the policy's: AMX's TILECFG in XCR0, CET's user
        // state in IA32_XSS, and XFD in the XSAVE extensions.
        let mut xsave = intel.clone();
        xsave.xcr0 = Hex64(intel.xcr0() | 1 << 17);
        assert_eq!(
            policy_violations(&xsave),
            [format!(
                "XCR0 {:#x} enables 0x20000, beyond the policy's 0x2ff",
                intel.xcr0() | 1 << 17
            )]
        );
        xsave.xcr0 = intel.xcr0;
        xsave.xss = Hex64(1 << 11);
        assert_eq!(
            policy_violations(&xsave),
            ["IA32_XSS 0x800 enables 0x800, beyond the policy's 0x0"]
        );
        let xfd = with_register(&intel, 0xd, Some(1), 0, |eax| eax | 1 << 4);
        assert_eq!(
            policy_violations(&xfd),
            ["CPUID.(0xd,1):EAX 0x1f enables 0x10, beyond the policy's 0xf"]
        );

        // PSFD, a bit of SPEC_CTRL, without a control to reach SPEC_CTRL: the
        // Milan host's WHP offers no control.
        assert!(!has_spec_ctrl_control(
            amd.lookup(0x7, 0)[3],
            amd.lookup(0x8000_0008, 0)[1]
        ));
        let psfd = with_register(&amd, 0x8000_0008, None, 1, |ebx| ebx | AMD_PSFD);
        assert_eq!(
            policy_violations(&psfd),
            ["CPUID 0x80000008 EBX bit 28 is set, which the policy clears"]
        );
        // With one, it is allowed.
        let psfd = with_register(&psfd, 0x8000_0008, None, 1, |ebx| ebx | 1 << 14);
        assert_eq!(policy_violations(&psfd), Vec::<String>::new());
    }

    /// The vendor decides which AMD rules apply: AMD's features and leaves
    /// that Intel profiles keep, as the derivation keeps them
    /// (`the_amd_rules_leave_intel_profiles_unchanged`), stay allowed there,
    /// and the check refuses them in an AMD profile.
    #[test]
    fn the_amd_rules_apply_only_to_amd_profiles() {
        let intel =
            derive_host_profile(&fingerprint(profile("intel.alderlake.v1"), "whp")).unwrap();
        let amd = derive_host_profile(&host_fingerprint("whp", milan_whp_entries())).unwrap();
        // MONITORX, which AMD profiles clear.
        let monitorx = |host| with_register(host, 0x8000_0001, None, 2, |ecx| ecx | 1 << 29);
        assert_eq!(policy_violations(&monitorx(&intel)), Vec::<String>::new());
        assert_eq!(
            policy_violations(&monitorx(&amd)),
            ["CPUID 0x80000001 ECX bit 29 is set, which the policy clears"]
        );
    }

    /// Returns the profile of AMD's Milan generation that `fingerprints`
    /// derive, as the catalog pins it.
    fn derive_milan(fingerprints: &[CpuFingerprint]) -> Result<CpuProfile, DeriveError> {
        derive_profile(generation("milan"), 1, fingerprints)
    }

    /// The pinned Milan profile is the policy's profile of the one host it was
    /// derived from: an AMD EPYC 7763 that WHP serves on an Azure host, whose
    /// CPUID `test_support::MILAN_WHP_CPUID` records.
    #[test]
    fn the_milan_profile_is_its_hosts_derivation() {
        let pinned = profile("amd.milan.v1");
        let derived = derive_milan(&[host_fingerprint("whp", milan_whp_entries())]).unwrap();
        assert_eq!(derived.id(), pinned.id());
        assert_eq!(derived.description(), pinned.description());
        assert_eq!(derived.generation(), pinned.generation());
        assert_eq!(derived.cpuid(), pinned.cpuid());
        assert_eq!(derived.xcr0(), pinned.xcr0());
        assert_eq!(derived.xss(), pinned.xss());
        assert_eq!(derived.xsave_components(), pinned.xsave_components());
        assert_eq!(derived.msrs(), pinned.msrs());
        assert_eq!(brand(pinned), "AMD EPYC Processor (Milan)");
    }

    /// A KVM host of the same CPU supports the Milan profile: KVM never
    /// enumerates `BTC_NO`, and OpenVMM's KVM backend withholds PSFD without
    /// a `SPEC_CTRL` control, which that host's KVM, nested on Azure, would
    /// not offer either; the profile has neither.
    #[test]
    fn a_kvm_host_of_its_cpu_supports_the_milan_profile() {
        let mut entries = milan_whp_entries();
        set(&mut entries, 0x8000_0008, None, 1, |ebx| {
            ebx & !(AMD_PSFD | AMD_BTC_NO)
        });
        let surface =
            crate::HostCpuSurface::from_fingerprint(&host_fingerprint("kvm", entries).backend);
        assert_eq!(
            crate::support_violations(profile("amd.milan.v1"), &surface),
            Vec::<String>::new()
        );
    }

    /// The pinned Genoa and Turin profiles are the policy's profiles of the
    /// one host each was derived from: an AMD EPYC 9V74 and an AMD EPYC 9V45
    /// that KVM serves in Azure VMs of GitHub-hosted Actions runners, whose
    /// CPUID `test_support::GENOA_KVM_CPUID` and `TURIN_KVM_CPUID` record. Each
    /// host supports its profile.
    #[test]
    fn the_genoa_and_turin_profiles_are_their_hosts_derivations() {
        for (id, name, entries, brand_string, xcr0) in [
            (
                "amd.genoa.v1",
                "genoa",
                genoa_kvm_entries(),
                "AMD EPYC Processor (Genoa)",
                0x7,
            ),
            (
                "amd.turin.v1",
                "turin",
                turin_kvm_entries(),
                "AMD EPYC Processor (Turin)",
                0xe7,
            ),
        ] {
            let pinned = profile(id);
            let host = host_fingerprint("kvm", entries);
            let derived = derive_profile(generation(name), 1, std::slice::from_ref(&host)).unwrap();
            assert_eq!(derived.id(), pinned.id());
            assert_eq!(derived.description(), pinned.description());
            assert_eq!(derived.generation(), pinned.generation());
            assert_eq!(derived.cpuid(), pinned.cpuid(), "{id}");
            assert_eq!(derived.xcr0(), pinned.xcr0(), "{id}");
            assert_eq!(derived.xss(), pinned.xss(), "{id}");
            assert_eq!(derived.xsave_components(), pinned.xsave_components());
            assert_eq!(derived.msrs(), pinned.msrs(), "{id}");
            assert_eq!(pinned.xcr0(), xcr0, "{id}");
            assert_eq!(brand(pinned), brand_string);
            let surface = crate::HostCpuSurface::from_fingerprint(&host.backend);
            assert_eq!(
                crate::support_violations(pinned, &surface),
                Vec::<String>::new(),
                "{id}"
            );
        }
    }

    /// The pinned Granite Rapids profile is the policy's profile of the hosts
    /// it was derived from, Intel Xeon 6973P-C VMs on Azure: the WHP of a
    /// runner of microsoft/nvx#1055 (`test_support::GRANITE_RAPIDS_WHP_CPUID`)
    /// and the KVM of a GitHub-hosted Actions runner
    /// (`GRANITE_RAPIDS_KVM_CPUID`), whose surface a second such runner
    /// shared. It has neither AMX, whose tile states the KVM fingerprint
    /// lacks and the policy never enables, nor AVX10, nor CET, which only WHP
    /// offers, and both hosts support it.
    #[test]
    fn the_granite_rapids_profile_is_its_hosts_derivation() {
        let pinned = profile("intel.graniterapids.v1");
        let kvm = granite_rapids_kvm_fingerprint();
        let whp = granite_rapids_whp_fingerprint();
        let derived = derive_profile(
            generation("graniterapids"),
            1,
            &[kvm.clone(), kvm.clone(), whp.clone()],
        )
        .unwrap();
        assert_eq!(derived.id(), pinned.id());
        assert_eq!(derived.description(), pinned.description());
        assert_eq!(derived.generation(), pinned.generation());
        assert_eq!(derived.cpuid(), pinned.cpuid());
        assert_eq!(derived.xcr0(), pinned.xcr0());
        assert_eq!(derived.xss(), pinned.xss());
        assert_eq!(derived.xsave_components(), pinned.xsave_components());
        assert_eq!(
            derived.physical_address_width(),
            pinned.physical_address_width()
        );
        assert_eq!(derived.msrs(), pinned.msrs());
        assert_eq!(
            derived
                .provenance()
                .sources
                .iter()
                .map(|source| (source.backend.as_str(), source.hosts))
                .collect::<Vec<_>>(),
            [("kvm", 2), ("whp", 1)]
        );
        assert_eq!(brand(pinned), "Intel(R) Xeon(R) Processor (Granite Rapids)");

        assert_eq!(pinned.xcr0(), 0xe7);
        assert_eq!(
            pinned.lookup(7, 0)[3] & (1 << 20 | 1 << 22 | 1 << 24 | 1 << 25),
            0
        );
        assert_eq!(pinned.lookup(7, 1)[0] & 1 << 21, 0);
        assert_eq!(pinned.lookup(7, 1)[3] & AVX10, 0);
        assert_eq!(pinned.lookup(0x24, 0), [0; 4]);
        // The immunities that both KVM and WHP's banks present: neither
        // GDS_NO nor SKIP_L1DFL_VMENTRY, which only KVM presents.
        assert_eq!(
            pinned.msr(IA32_ARCH_CAPABILITIES),
            Some((0x0800_e121, ARCH_CAPABILITIES_PINNED_MASK))
        );
        for host in [&kvm, &whp] {
            let surface = crate::HostCpuSurface::from_fingerprint(&host.backend);
            assert_eq!(
                crate::support_violations(pinned, &surface),
                Vec::<String>::new(),
                "{}",
                host.backend.name
            );
        }
    }

    /// `amd.genoa.v2` is the policy's profile of the KVM host that
    /// `amd.genoa.v1` derives from and of an Azure VM with the same CPU whose
    /// MSHV enumerates the basic leaves only up to 0xD and presents nothing
    /// in `0x80000021` (`test_support::GENOA_MSHV_CPUID`): v1 without
    /// `LFENCE` serialization, the TSA immunities, and the zero basic leaves
    /// above 0xD. Both hosts support it, and the MSHV host does not support
    /// v1.
    #[test]
    fn the_second_genoa_profile_serves_the_kvm_and_mshv_hosts() {
        let pinned = profile("amd.genoa.v2");
        let first = profile("amd.genoa.v1");
        let kvm = host_fingerprint("kvm", genoa_kvm_entries());
        let mshv = genoa_mshv_fingerprint();
        let derived = derive_profile(generation("genoa"), 2, &[kvm.clone(), mshv.clone()]).unwrap();
        assert_eq!(derived.id(), pinned.id());
        assert_eq!(derived.description(), pinned.description());
        assert_eq!(derived.generation(), pinned.generation());
        assert_eq!(derived.cpuid(), pinned.cpuid());
        assert_eq!(derived.xcr0(), pinned.xcr0());
        assert_eq!(derived.xss(), pinned.xss());
        assert_eq!(derived.xsave_components(), pinned.xsave_components());
        assert_eq!(
            derived.physical_address_width(),
            pinned.physical_address_width()
        );
        assert_eq!(derived.msrs(), pinned.msrs());

        // v1 but for the maximum basic leaf and 0x80000021.
        assert_eq!((first.lookup(0, 0)[0], pinned.lookup(0, 0)[0]), (0x1c, 0xd));
        assert_eq!(first.lookup(0x8000_0021, 0), [0x204, 0, 0x6, 0]);
        assert_eq!(pinned.lookup(0x8000_0021, 0), [0; 4]);
        for entry in first.cpuid() {
            let (leaf, subleaf) = entry.key();
            match pinned
                .cpuid()
                .iter()
                .find(|pinned| pinned.key() == (leaf, subleaf))
            {
                Some(_) if leaf == 0 || leaf == 0x8000_0021 => {}
                Some(pinned) => assert_eq!(pinned, entry),
                None => {
                    assert!((0xe..=0x1c).contains(&leaf), "{leaf:#x}");
                    assert_eq!(entry.values(), [0; 4], "{leaf:#x}");
                }
            }
        }

        // The hosts disagree on AMD's INVLPGB and RDPRU limits, which take
        // their minimum, as other limits do, rather than tie.
        let limits = |fingerprint: &CpuFingerprint| {
            cpuid::lookup(&fingerprint.backend.cpuid, 0x8000_0008, 0).unwrap()[3]
        };
        assert_eq!((limits(&kvm), limits(&mshv)), (0, 0x1_0000));
        assert_eq!(pinned.lookup(0x8000_0008, 0)[3], 0);

        for host in [&kvm, &mshv] {
            let surface = crate::HostCpuSurface::from_fingerprint(&host.backend);
            assert_eq!(
                crate::support_violations(pinned, &surface),
                Vec::<String>::new(),
                "{}",
                host.backend.name
            );
        }
        let surface = crate::HostCpuSurface::from_fingerprint(&mshv.backend);
        assert_eq!(
            crate::support_violations(first, &surface),
            [
                "CPUID 0x0 EAX[31:0] is 0x1c, above the supported 0xd",
                "CPUID 0x80000021 EAX bits 2, 9 are not supported",
                "CPUID 0x80000021 ECX bits 1, 2 are not supported",
            ]
        );
    }

    /// The WHP host of `test_support::GENOA_WHP_CPUID` supports
    /// `amd.genoa.v2`, and adding it to the KVM and MSHV hosts that v2
    /// derives from derives v2's CPUID, XSAVE state, and MSRs again: it lacks
    /// nothing that v2 takes from them.
    #[test]
    fn the_whp_host_adds_nothing_to_the_second_genoa_profile() {
        let pinned = profile("amd.genoa.v2");
        let whp = genoa_whp_fingerprint();
        let surface = crate::HostCpuSurface::from_fingerprint(&whp.backend);
        assert_eq!(
            crate::support_violations(pinned, &surface),
            Vec::<String>::new()
        );

        let hosts = [
            host_fingerprint("kvm", genoa_kvm_entries()),
            genoa_mshv_fingerprint(),
            whp,
        ];
        let derived = derive_profile(generation("genoa"), 2, &hosts).unwrap();
        assert_eq!(derived.id(), pinned.id());
        assert_eq!(derived.cpuid(), pinned.cpuid());
        assert_eq!(derived.xcr0(), pinned.xcr0());
        assert_eq!(derived.xss(), pinned.xss());
        assert_eq!(derived.xsave_components(), pinned.xsave_components());
        assert_eq!(
            derived.physical_address_width(),
            pinned.physical_address_width()
        );
        assert_eq!(derived.msrs(), pinned.msrs());
    }

    /// `amd.turin.v2` is the policy's profile of the Turin hosts of today's
    /// GitHub-hosted Actions runners, Azure VMs with an AMD EPYC 9V45: the
    /// KVM of Ubuntu 22.04, with Linux 6.8, and of Ubuntu 24.04 and 26.04,
    /// with Linux 7.0, and the WHP of Windows Server 2022 and 2025
    /// (`test_support::turin_*_fingerprint`), whose fixtures reproduce the
    /// surface digests that `--cpu-fingerprint` recorded. None supports
    /// `amd.turin.v1`: the Azure hosts no longer present its TSA
    /// immunities. Every one supports v2, which is v1 without them, `LFENCE`
    /// serialization, NoSmmCtlMsr, the zero basic leaves above 0xD, and the
    /// StibpAlwaysOn and IBPB_RET enumerations, which qualify controls,
    /// STIBP and IBPB, that no AMD profile presents. The KVM host that v1
    /// derives from supports v2 too, and adds nothing to it.
    #[test]
    fn the_second_turin_profile_serves_the_runners() {
        let pinned = profile("amd.turin.v2");
        let first = profile("amd.turin.v1");
        let hosts = [
            (
                turin_kvm_linux_6_8_fingerprint(),
                "sha256:db4ea3ed88ca1118508eb935a1a9e29077be548102b10d9c291d72922e2712f6",
            ),
            (
                turin_kvm_linux_7_fingerprint(),
                "sha256:9178a96a739d800bc66acb265933d14875b01f239bdac686b9cd3cee947398c9",
            ),
            (
                turin_whp_server_2022_fingerprint(),
                "sha256:f14afa510f096a08b0891b714d9b15b0860eb02bfa67d3c31a14524b8a526a49",
            ),
            (
                turin_whp_fingerprint(),
                "sha256:9a3849f69ffe08ce076088fe1a1cdaa2dff0b2000a70413a9e9455ca1abf787a",
            ),
        ];
        for (host, digest) in &hosts {
            assert_eq!(host.surface_digest, *digest, "{}", host.backend.name);
        }
        let hosts = hosts.map(|(host, _)| host);
        let derived = derive_profile(generation("turin"), 2, &hosts).unwrap();
        assert_eq!(derived.id(), pinned.id());
        assert_eq!(derived.description(), pinned.description());
        assert_eq!(derived.generation(), pinned.generation());
        assert_eq!(derived.cpuid(), pinned.cpuid());
        assert_eq!(derived.xcr0(), pinned.xcr0());
        assert_eq!(derived.xss(), pinned.xss());
        assert_eq!(derived.xsave_components(), pinned.xsave_components());
        assert_eq!(
            derived.physical_address_width(),
            pinned.physical_address_width()
        );
        assert_eq!(derived.msrs(), pinned.msrs());
        assert_eq!(derived.provenance(), pinned.provenance());

        // v1 but for the maximum basic leaf, 0x80000008 EBX, and 0x80000021.
        const STIBP_ALWAYS_ON: u32 = 1 << 17;
        const IBPB_RET: u32 = 1 << 30;
        assert_eq!((first.lookup(0, 0)[0], pinned.lookup(0, 0)[0]), (0x1c, 0xd));
        assert_eq!(
            (
                first.lookup(0x8000_0008, 0)[1],
                pinned.lookup(0x8000_0008, 0)[1]
            ),
            (STIBP_ALWAYS_ON | IBPB_RET | 0x5, 0x5)
        );
        assert_eq!(first.lookup(0x8000_0021, 0), [0x204, 0, 0x6, 0]);
        assert_eq!(pinned.lookup(0x8000_0021, 0), [0; 4]);
        for entry in first.cpuid() {
            let (leaf, subleaf) = entry.key();
            match pinned
                .cpuid()
                .iter()
                .find(|pinned| pinned.key() == (leaf, subleaf))
            {
                Some(_) if [0, 0x8000_0008, 0x8000_0021].contains(&leaf) => {}
                Some(pinned) => assert_eq!(pinned, entry),
                None => {
                    assert!((0xe..=0x1c).contains(&leaf), "{leaf:#x}");
                    assert_eq!(entry.values(), [0; 4], "{leaf:#x}");
                }
            }
        }

        let violations = |profile: &CpuProfile, host: &CpuFingerprint| {
            crate::support_violations(
                profile,
                &crate::HostCpuSurface::from_fingerprint(&host.backend),
            )
        };
        let tsa = "CPUID 0x80000021 ECX bits 1, 2 are not supported";
        let whp = [
            "CPUID 0x0 EAX[31:0] is 0x1c, above the supported 0xd",
            "CPUID 0x80000021 EAX bits 2, 9 are not supported",
            tsa,
        ];
        for (host, expected) in hosts.iter().zip([
            &["CPUID 0x80000008 EBX bit 30 is not supported", tsa][..],
            &[tsa],
            &[
                whp[0],
                "CPUID 0x80000008 EBX bits 17, 30 are not supported",
                whp[1],
                whp[2],
            ],
            &whp,
        ]) {
            assert_eq!(violations(first, host), expected, "{}", host.backend.name);
            assert_eq!(
                violations(pinned, host),
                Vec::<String>::new(),
                "{}",
                host.backend.name
            );
        }

        let v1_host = host_fingerprint("kvm", turin_kvm_entries());
        assert_eq!(violations(pinned, &v1_host), Vec::<String>::new());
        let mut more = hosts.to_vec();
        more.push(v1_host);
        let again = derive_profile(generation("turin"), 2, &more).unwrap();
        assert_eq!(again.cpuid(), pinned.cpuid());
        assert_eq!(again.xcr0(), pinned.xcr0());
        assert_eq!(again.xss(), pinned.xss());
        assert_eq!(again.xsave_components(), pinned.xsave_components());
        assert_eq!(
            again.physical_address_width(),
            pinned.physical_address_width()
        );
        assert_eq!(again.msrs(), pinned.msrs());
    }

    /// `intel.alderlake.v2` is the policy's profile of the recorded Alder
    /// Lake hosts (`test_support::alder_lake_*_fingerprint`), whose fixtures
    /// reproduce the surface digests that `--cpu-fingerprint` recorded: the
    /// WHP of the Core i9-12900H (Alder Lake-H) that `intel.alderlake.v1`
    /// derives from, the WHP of a Core i9-12900KF (Alder Lake-S), whose
    /// 39-bit guest physical address width v1's 46 bits exceed
    /// (microsoft/nvx#1194), and the KVM of the 12900H under WSL 2, which
    /// presents neither of v1's `TAA_NO` and `FB_CLEAR`. The WHP hosts'
    /// signatures and L3 caches tie, and v1's values settle the ties, so v2 is
    /// v1 but for the address width and those two bits, and every host
    /// supports it.
    #[test]
    fn the_second_alder_lake_profile_serves_the_recorded_hosts() {
        let pinned = profile("intel.alderlake.v2");
        let first = profile("intel.alderlake.v1");
        let hosts = [
            (
                alder_lake_whp_fingerprint(),
                "sha256:8e0184d897cb2641df7306afe86a1d4af5f4740d775719f4be49bcd1e0f15b53",
            ),
            (
                alder_lake_s_whp_fingerprint(),
                "sha256:ffb2d5b30e0ee9b3c28c44e21712c92649bb5df56901ad6689303c14efabe715",
            ),
            (
                alder_lake_kvm_fingerprint(),
                "sha256:6400a268cf7969260cacd1278ad55e7551ab7285189ba222c429fd9e04912d96",
            ),
        ];
        for (host, digest) in &hosts {
            assert_eq!(host.surface_digest, *digest, "{}", host.host.cpu.brand);
        }
        let hosts = hosts.map(|(host, _)| host);
        assert_eq!(
            &derive_profile(generation("alderlake"), 2, &hosts).unwrap(),
            pinned
        );
        assert!(
            pinned.provenance().method.ends_with(
                "; tied votes took the values of intel.alderlake.v1: CPUID 0x1 EAX among the \
                 whp hosts, CPUID 0x4.3 ECX among the whp hosts"
            ),
            "{}",
            pinned.provenance().method
        );
        // Without an earlier revision, the WHP hosts' signatures tie.
        let tie = derive_profile(generation("alderlake"), 1, &hosts).unwrap_err();
        assert!(
            matches!(&tie, DeriveError::Tie { what, .. } if what == "CPUID 0x1 EAX among the whp hosts"),
            "{tie}"
        );

        // v1 but for the guest physical address width, TAA_NO, and FB_CLEAR.
        const TAA_NO: u64 = 1 << 8;
        const FB_CLEAR: u64 = 1 << 17;
        assert_eq!(
            (
                first.physical_address_width(),
                pinned.physical_address_width()
            ),
            (46, 39)
        );
        assert_eq!(
            (first.lookup(0x8000_0008, 0), pinned.lookup(0x8000_0008, 0)),
            ([0x302e, 0, 0, 0], [0x3027, 0, 0, 0])
        );
        let (value, mask) = first.msr(IA32_ARCH_CAPABILITIES).unwrap();
        assert_eq!(value & (TAA_NO | FB_CLEAR), TAA_NO | FB_CLEAR);
        assert_eq!(
            pinned.msr(IA32_ARCH_CAPABILITIES),
            Some((value & !(TAA_NO | FB_CLEAR), mask))
        );
        assert_eq!(first.cpuid().len(), pinned.cpuid().len());
        for (first, pinned) in first.cpuid().iter().zip(pinned.cpuid()) {
            if first.key() != (0x8000_0008, None) {
                assert_eq!(first, pinned);
            }
        }
        assert_eq!(first.xcr0(), pinned.xcr0());
        assert_eq!(first.xss(), pinned.xss());
        assert_eq!(first.xsave_components(), pinned.xsave_components());

        // Every recorded host supports v2, and only the host that v1 derives
        // from supports v1.
        let violations = |profile: &CpuProfile, host: &CpuFingerprint| {
            crate::support_violations(
                profile,
                &crate::HostCpuSurface::from_fingerprint(&host.backend),
            )
        };
        for (host, expected) in hosts.iter().zip([
            &[][..],
            &["the guest physical address width 46 exceeds the supported 39"],
            &["MSR 0x10a bits 8, 17 are not supported"],
        ]) {
            let host_name = format!("{} on {}", host.host.cpu.brand, host.backend.name);
            assert_eq!(violations(first, host), expected, "{host_name}");
            assert_eq!(
                violations(pinned, host),
                Vec::<String>::new(),
                "{host_name}"
            );
        }
    }

    /// KVM enumerates Intel's speculation controls and
    /// `IA32_ARCH_CAPABILITIES` on AMD hosts too, as the Genoa and Turin
    /// hosts' KVM does, and emulates the MSR. An AMD profile has none of
    /// them and pins no `IA32_ARCH_CAPABILITIES` value, so a profile derived
    /// from KVM alone stays one that the Hyper-V backends can serve; AMD's
    /// own controls stay.
    #[test]
    fn an_amd_profile_has_none_of_intels_speculation_enumerations() {
        let amd_controls = 1 << 12 | 1 << 14 | 1 << 15 | 1 << 24;
        let mut entries = milan_whp_entries();
        set(&mut entries, 0x7, Some(0), 3, |edx| {
            edx | INTEL_SPECULATION_ENUMERATIONS
        });
        set(&mut entries, 0x8000_0008, None, 1, |ebx| ebx | amd_controls);
        let mut kvm = host_fingerprint("kvm", entries);
        kvm.backend.msrs.arch_capabilities = Some(Hex64(0x4000_0000_0c00_0069));
        let derived = derive_milan(&[kvm]).unwrap();
        assert_eq!(
            derived.lookup(0x7, 0)[3] & INTEL_SPECULATION_ENUMERATIONS,
            0
        );
        assert_eq!(derived.msr(IA32_ARCH_CAPABILITIES), None);
        assert_eq!(
            derived.lookup(0x8000_0008, 0)[1] & amd_controls,
            amd_controls
        );
        for pinned in crate::pinned_profiles()
            .iter()
            .filter(|pinned| pinned.cpu_vendor() == CpuVendor::Amd)
        {
            assert_eq!(
                pinned.lookup(0x7, 0)[3] & INTEL_SPECULATION_ENUMERATIONS,
                0,
                "{}",
                pinned.id()
            );
            assert_eq!(pinned.msr(IA32_ARCH_CAPABILITIES), None, "{}", pinned.id());
        }
    }

    /// The CPUID entry of `profile` at `leaf` and `subleaf`.
    fn entry(profile: &CpuProfile, leaf: u32, subleaf: Option<u32>) -> &CpuidLeafValue {
        profile
            .cpuid()
            .iter()
            .find(|entry| entry.key() == (leaf, subleaf))
            .unwrap_or_else(|| panic!("{} lacks {}", profile.id(), describe_leaf(leaf, subleaf)))
    }

    #[test]
    fn an_amd_host_profile_leaves_amd_topology_to_the_vm() {
        let host = derive_host_profile(&host_fingerprint("whp", milan_whp_entries())).unwrap();
        assert_eq!(host.id(), "amd.host.v1");
        assert_eq!(host.vendor(), "AuthenticAMD");
        assert_eq!(host.cpu_vendor(), CpuVendor::Amd);
        assert_eq!(
            host.generation(),
            &Generation {
                name: HOST_GENERATION.to_owned(),
                cpus: vec![GenerationCpu {
                    family: 0x19,
                    model: 1,
                    steppings: [1, 1],
                }],
            }
        );
        assert!(
            host.description()
                .starts_with("Host profile of AuthenticAMD family 25 model 1 stepping 1"),
            "{}",
            host.description()
        );
        assert_eq!(brand(&host), "AMD Processor (host profile)");

        // The cache topology lists every cache up to the null cache type, as
        // leaf 4 does on Intel, with the sharing count left to the VM.
        let caches = host
            .cpuid()
            .iter()
            .filter(|entry| entry.leaf.0 == 0x8000_001d)
            .map(|entry| entry.subleaf.map(|subleaf| subleaf.0))
            .collect::<Vec<_>>();
        assert_eq!(caches, [Some(0), Some(1), Some(2), Some(3), Some(4)]);
        let l3 = entry(&host, 0x8000_001d, Some(3));
        assert_eq!(l3.values(), [0x163, 0x03c0_003f, 0x7fff, 0x1]);
        assert_eq!(l3.masks(), [0xfc00_3fff, !0, !0, !0]);
        assert_eq!(entry(&host, 0x8000_001d, Some(4)).masks(), [!0; 4]);
        // The core count and APIC ID size, and the processor topology leaf,
        // are the VM's.
        assert_eq!(entry(&host, 0x8000_0008, None).masks()[2], !0xf0ff);
        assert_eq!(
            entry(&host, 0x8000_001e, None).masks(),
            [0, 0xffff_0000, 0xffff_f800, !0]
        );
        // The L1 cache and TLB leaf keeps its data; leaf 4, which AMD CPUs
        // leave zero, is pinned zero.
        assert_eq!(
            host.lookup(0x8000_0005, 0),
            [0xff40_ff40, 0xff40_ff40, 0x2008_0140, 0x2008_0140]
        );
        assert_eq!(entry(&host, 0x4, Some(0)).masks(), [!0; 4]);
        // Topology extensions stay: the cache and processor topology leaves
        // depend on them.
        assert_ne!(host.lookup(0x8000_0001, 0)[2] & 1 << 22, 0);
        // The policy's time bits apply as on Intel.
        assert_eq!(host.lookup(0x8000_0007, 0), [0, 0, 0, 1 << 8]);
        assert_eq!(host.lookup(6, 0), [1 << 2, 0, 0, 0]);
        // The derivation is deterministic, and the profile is canonical.
        let again = derive_host_profile(&host_fingerprint("whp", milan_whp_entries())).unwrap();
        assert_eq!(again.digest(), host.digest());
        assert_eq!(CpuProfile::decode(&host.encode()).unwrap(), host);
    }

    #[test]
    fn the_amd_policy_keeps_the_speculation_controls_and_clears_what_a_vm_must_not_see() {
        // A Milan host whose backend offers SVM, IBS, LWP, the performance
        // counter extensions, MONITORX, the speculation controls and
        // immunities, RDPRU, PPIN, CPPC, and 0x80000021's features, and
        // reports its own core count, cache sharing, and topology, as KVM
        // can on bare metal, and BTC_NO, as WHP does.
        let mut entries = milan_whp_entries();
        set(&mut entries, 0x8000_0001, None, 2, |ecx| {
            ecx | 1 << 2 | 1 << 10 | 1 << 15 | 1 << 23 | 1 << 24 | 1 << 28 | 1 << 29
        });
        set(&mut entries, 0x8000_0008, None, 1, |ebx| {
            ebx | 1 << 1 | 1 << 12 | 1 << 14 | 1 << 15 | 1 << 23 | 1 << 24 | 1 << 27
        });
        set(&mut entries, 0x8000_0008, None, 2, |_| 0x0000_707f);
        set(&mut entries, 0x8000_001d, Some(3), 0, |eax| eax | 15 << 14);
        set(&mut entries, 0x8000_001e, None, 1, |_| 0x0000_0103);
        set(&mut entries, 0x8000_0021, None, 0, |_| {
            1 << 2 | 1 << 6 | 1 << 8 | 1 << 17 | 1 << 22 | 1 << 27 | 1 << 29
        });
        set(&mut entries, 0x8000_0021, None, 1, |_| 0x10);
        set(&mut entries, 0x8000_0021, None, 2, |_| 1 << 1 | 1 << 2);
        let derived = derive_milan(&[host_fingerprint("kvm", entries)]).unwrap();
        assert_eq!(derived.id(), "amd.milan.v1");
        assert_eq!(brand(&derived), "AMD EPYC Processor (Milan)");

        let x1 = derived.lookup(0x8000_0001, 0)[2];
        for (bit, name) in [(0, "LAHF"), (5, "ABM"), (6, "SSE4A"), (22, "TOPOEXT")] {
            assert_ne!(x1 & 1 << bit, 0, "{name}");
        }
        for (bit, name) in [
            (2, "SVM"),
            (8, "3DNowPrefetch"),
            (10, "IBS"),
            (15, "LWP"),
            (23, "PERFCTR_CORE"),
            (24, "PERFCTR_NB"),
            (28, "PERFCTR_LLC"),
            (29, "MONITORX"),
        ] {
            assert_eq!(x1 & 1 << bit, 0, "{name}");
        }
        let x8 = derived.lookup(0x8000_0008, 0)[1];
        // PSFD stays beside IBRS, STIBP, and SSBD, the SPEC_CTRL controls.
        for (bit, name) in [
            (0, "CLZERO"),
            (12, "IBPB"),
            (14, "IBRS"),
            (15, "STIBP"),
            (24, "SSBD"),
            (28, "PSFD"),
        ] {
            assert_ne!(x8 & 1 << bit, 0, "{name}");
        }
        for (bit, name) in [
            (1, "IRPERF"),
            (4, "RDPRU"),
            (23, "PPIN"),
            (27, "CPPC"),
            (29, "BTC_NO"),
        ] {
            assert_eq!(x8 & 1 << bit, 0, "{name}");
        }
        // AutoIBRS, LFENCE serialization, the null selector rule, SBPB,
        // SRSO_NO, and the TSA immunities stay; CPUID faulting and workload
        // classification go, and so does EBX.
        assert_eq!(
            derived.lookup(0x8000_0021, 0),
            [
                1 << 2 | 1 << 6 | 1 << 8 | 1 << 27 | 1 << 29,
                0,
                1 << 1 | 1 << 2,
                0
            ]
        );
        // The host's core count, cache sharing, and topology are not the
        // profile's, and neither are its brand ID and package type.
        assert_eq!(derived.lookup(0x8000_0008, 0)[2], 0);
        assert_eq!(derived.lookup(0x8000_001d, 3)[0], 0x163);
        assert_eq!(derived.lookup(0x8000_001e, 0), [0; 4]);
        assert_eq!(derived.lookup(0x8000_0001, 0)[1], 0);
    }

    /// PSFD is a bit of `SPEC_CTRL`, so an AMD profile keeps it only beside a
    /// `SPEC_CTRL` control, as KVM's `guest_has_spec_ctrl_msr()` requires of
    /// a guest's CPUID and OpenVMM's KVM backend of KVM's supported CPUID:
    /// AMD's IBRS, STIBP, or SSBD. Intel's IBRS, which KVM enumerates on AMD
    /// hosts too, is no control of an AMD profile, and IBPB controls another
    /// MSR. The rule reads the derived profile, so controls that the
    /// backends do not share do not keep PSFD. `BTC_NO`, which KVM never
    /// offers, always goes.
    #[test]
    fn an_amd_profile_keeps_psfd_only_beside_a_spec_ctrl_control() {
        let with = |leaf: u32, register: usize, bits: u32| {
            let mut entries = milan_whp_entries();
            let subleaf = (leaf == 7).then_some(0);
            set(&mut entries, leaf, subleaf, register, |value| value | bits);
            entries
        };
        let spec =
            |profile: &CpuProfile| profile.lookup(0x8000_0008, 0)[1] & (AMD_PSFD | AMD_BTC_NO);
        // The Milan WHP host offers PSFD and BTC_NO, and no SPEC_CTRL control.
        let whp = derive_milan(&[host_fingerprint("whp", milan_whp_entries())]).unwrap();
        assert_eq!(spec(&whp), 0);
        for (leaf, register, bit, name) in
            [(0x8000_0008, 1, 12, "AMD IBPB"), (0x7, 3, 26, "Intel IBRS")]
        {
            let derived =
                derive_milan(&[host_fingerprint("kvm", with(leaf, register, 1 << bit))]).unwrap();
            assert_eq!(spec(&derived), 0, "{name}");
        }
        for (leaf, register, bit, name) in [
            (0x8000_0008, 1, 14, "AMD IBRS"),
            (0x8000_0008, 1, 15, "AMD STIBP"),
            (0x8000_0008, 1, 24, "AMD SSBD"),
        ] {
            let derived =
                derive_milan(&[host_fingerprint("kvm", with(leaf, register, 1 << bit))]).unwrap();
            assert_eq!(spec(&derived), AMD_PSFD, "{name}");
            assert!(
                has_spec_ctrl_control(derived.lookup(7, 0)[3], derived.lookup(0x8000_0008, 0)[1]),
                "{name}"
            );
        }
        // Each backend offers PSFD with another control, so the profile has
        // neither control and no PSFD.
        let derived = derive_milan(&[
            host_fingerprint("kvm", with(0x8000_0008, 1, 1 << 14)),
            host_fingerprint("whp", with(0x8000_0008, 1, 1 << 24)),
        ])
        .unwrap();
        assert_eq!(
            derived.lookup(0x8000_0008, 0)[1] & (1 << 14 | 1 << 24 | AMD_PSFD | AMD_BTC_NO),
            0
        );
    }

    /// The AMD policy leaves nothing pinned that differs between the hosts of
    /// a generation or between a Hyper-V root's view and its guests': AMD
    /// CPUs repeat their signature in `0x80000001` EAX, which describes the
    /// CPU as leaf 1's does, so a host of another stepping, such as
    /// Milan-X's 2, supports the profile, and so does a host whose root does
    /// not see 3DNowPrefetch.
    #[test]
    fn other_hosts_of_the_generation_support_an_amd_profile() {
        let derived = derive_milan(&[host_fingerprint("whp", milan_whp_entries())]).unwrap();
        assert_eq!(derived.lookup(0x8000_0001, 0)[0], 0x00a0_0f11);
        let mut stepping2 = milan_whp_entries();
        set(&mut stepping2, 1, None, 0, |_| 0x00a0_0f12);
        set(&mut stepping2, 0x8000_0001, None, 0, |_| 0x00a0_0f12);
        // Its backend reports another package type, too, and, as the
        // Hyper-V root of a nested Azure host sees it, no 3DNowPrefetch.
        set(&mut stepping2, 0x8000_0001, None, 1, |_| 0);
        set(&mut stepping2, 0x8000_0001, None, 2, |ecx| ecx & !(1 << 8));
        let surface =
            crate::HostCpuSurface::from_fingerprint(&host_fingerprint("whp", stepping2).backend);
        assert_eq!(
            crate::support_violations(&derived, &surface),
            Vec::<String>::new()
        );
    }

    #[test]
    fn amd_cache_topology_is_descriptive() {
        // Two backends report the reference host's L3, and a third another
        // SKU's: the majority's stays, where intersecting would mix them.
        let mut other_sku = milan_whp_entries();
        set(&mut other_sku, 0x8000_001d, Some(3), 2, |_| 0x3fff);
        let fingerprints = [
            host_fingerprint("kvm", other_sku.clone()),
            host_fingerprint("mshv", milan_whp_entries()),
            host_fingerprint("whp", milan_whp_entries()),
        ];
        let derived = derive_milan(&fingerprints).unwrap();
        assert_eq!(derived.lookup(0x8000_001d, 3)[2], 0x7fff);
        // Two backends that disagree have no majority.
        let tie = derive_milan(&fingerprints[..2]).unwrap_err();
        assert!(
            matches!(&tie, DeriveError::Tie { what, .. } if what == "CPUID 0x8000001d.3 ECX among the backends"),
            "{tie}"
        );
    }

    /// The AMD rules do not reach Intel profiles: an Intel host whose
    /// backend reports values in AMD's leaves and fields derives the
    /// profile that the Intel rules alone give.
    #[test]
    fn the_amd_rules_leave_intel_profiles_unchanged() {
        let pinned = profile("intel.alderlake.v1");
        let kvm = edited(pinned, "kvm", |entries| {
            // MONITORX and PPIN, which AMD profiles clear; AMD's L1 cache
            // leaf, which AMD profiles keep; and an AMD core count, which AMD
            // profiles leave to the VM.
            set(entries, 0x8000_0001, None, 2, |ecx| ecx | 1 << 29);
            set(entries, 0x8000_0005, None, 2, |_| 0x2008_0140);
            set(entries, 0x8000_0008, None, 1, |ebx| ebx | 1 << 23);
            set(entries, 0x8000_0008, None, 2, |_| 0x0000_701f);
        });
        let derived = derive_profile(generation("alderlake"), 1, &[kvm]).unwrap();
        assert_eq!(
            derived.lookup(0x8000_0001, 0)[2],
            pinned.lookup(0x8000_0001, 0)[2] | 1 << 29
        );
        assert_eq!(
            derived.lookup(0x8000_0008, 0)[1],
            pinned.lookup(0x8000_0008, 0)[1] | 1 << 23
        );
        assert_eq!(derived.lookup(0x8000_0005, 0), [0; 4]);
        assert_eq!(derived.lookup(0x8000_0008, 0)[2], 0);
        assert_eq!(entry(&derived, 0x8000_0008, None).masks(), [!0; 4]);

        // PSFD without a SPEC_CTRL control, and BTC_NO, which AMD profiles
        // clear, stay too: the Ice Lake-SP profile has no SPEC_CTRL control,
        // which Azure withholds from its hosts.
        let pinned = profile("intel.icelake-sp.v1");
        assert!(!has_spec_ctrl_control(
            pinned.lookup(7, 0)[3],
            pinned.lookup(0x8000_0008, 0)[1]
        ));
        let kvm = edited(pinned, "kvm", |entries| {
            set(entries, 0x8000_0008, None, 1, |ebx| {
                ebx | AMD_PSFD | AMD_BTC_NO
            });
        });
        let derived = derive_profile(generation("icelake-sp"), 1, &[kvm]).unwrap();
        assert_eq!(
            derived.lookup(0x8000_0008, 0)[1],
            pinned.lookup(0x8000_0008, 0)[1] | AMD_PSFD | AMD_BTC_NO
        );
    }
}
