// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! The hypervisor identity CPUID leaves: the ranges that the time ABI
//! controls, and the values of its identity leaves, which
//! [`reftime::identity_cpuid_leaves`](super::reftime::identity_cpuid_leaves)
//! presents.

use crate::CpuidLeaf;
use std::ops::RangeInclusive;

/// The identity leaves the time ABI defines. Every other leaf in this range
/// reads as zero or as the vendor's out-of-range result.
pub const IDENTITY_CPUID_RANGE: RangeInclusive<u32> = 0x4000_0000..=0x4000_00ff;
/// Every leaf a hypervisor may use, including the bases at `0x400xxx00`
/// that carry KVM, Xen, or VMware signatures.
pub const HYPERVISOR_CPUID_RANGE: RangeInclusive<u32> = 0x4000_0000..=0x4fff_ffff;
/// The highest identity leaf.
pub const IDENTITY_MAX_LEAF: u32 = 0x4000_0005;
/// Leaves beyond the identity that every backend programs as zero, because
/// Linux and Hyper-V-aware software probe them and KVM cannot list the whole
/// range.
pub const IDENTITY_ZERO_LEAVES: [RangeInclusive<u32>; 2] =
    [0x4000_0006..=0x4000_000f, 0x4000_0080..=0x4000_0082];
/// `"Microsoft Hv"` in EBX, ECX, and EDX of leaf `0x40000000`.
pub const VENDOR_SIGNATURE: [u32; 3] = [0x7263_694d, 0x666f_736f, 0x7648_2074];
/// `"Hv#1"` in EAX of leaf `0x40000001`.
pub const INTERFACE_SIGNATURE: u32 = 0x3123_7648;
/// `"NVX"` in EAX of leaf `0x40000002`.
pub const NVX_BUILD_SIGNATURE: u32 = 0x0058_564e;
/// Time ABI 1.0 in EBX of leaf `0x40000002`.
pub const TIME_ABI_VERSION_EBX: u32 = 0x0001_0000;
/// `FrequencyRegsAvailable` in EDX of leaf `0x40000003`.
pub const FEATURES_EDX: u32 = 0x0000_0100;
/// "Never notify" spinlock retries in EBX of leaf `0x40000004`.
pub const SPINLOCK_RETRIES_EBX: u32 = 0xffff_ffff;

/// Returns the explicit zero leaves of [`IDENTITY_ZERO_LEAVES`].
pub fn identity_zero_cpuid_leaves() -> impl Iterator<Item = CpuidLeaf> {
    IDENTITY_ZERO_LEAVES
        .into_iter()
        .flatten()
        .map(|leaf| CpuidLeaf::new(leaf, [0; 4]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signatures_spell_their_names() {
        let vendor: Vec<u8> = VENDOR_SIGNATURE
            .iter()
            .flat_map(|word| word.to_le_bytes())
            .collect();
        assert_eq!(vendor, b"Microsoft Hv");
        assert_eq!(&INTERFACE_SIGNATURE.to_le_bytes(), b"Hv#1");
        assert_eq!(&NVX_BUILD_SIGNATURE.to_le_bytes(), b"NVX\0");
    }

    #[test]
    fn explicit_zero_leaves_cover_their_ranges() {
        let listed: Vec<_> = identity_zero_cpuid_leaves()
            .map(|leaf| (leaf.function, leaf.result, leaf.mask))
            .collect();
        let mut expected: Vec<u32> = (0x4000_0006..=0x4000_000f).collect();
        expected.extend(0x4000_0080..=0x4000_0082);
        assert_eq!(
            listed,
            expected
                .into_iter()
                .map(|function| (function, [0; 4], [!0; 4]))
                .collect::<Vec<_>>()
        );
    }
}
