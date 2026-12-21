// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::FakeCpuid;
use super::leaf1;
use crate::x86::X86PartitionCapabilities;
use crate::x86::X86PartitionCapabilitiesError;
use crate::x86::XsaveCapabilities;
use crate::x86::XsaveFeature;
use test_with_tracing::test;
use vm_topology::processor::x86::X2ApicState;
use x86defs::cpuid::Vendor;
use x86defs::cpuid::VersionAndFeaturesEcx;
use x86defs::xsave::XSAVE_VARIABLE_OFFSET;

/// Returns the standard and compact XSAVE lengths of components
/// `features`, which are numbered from 2.
fn xsave_lengths(features: &[XsaveFeature]) -> (u32, u32) {
    let mut caps = XsaveCapabilities {
        features: 0,
        supervisor_features: 0,
        standard_len: 0,
        compact_len: 0,
        feature_info: [XsaveFeature::default(); 63],
    };
    for (index, &feature) in (2..).zip(features) {
        caps.features |= 1 << index;
        caps.feature_info[index] = feature;
    }
    (caps.standard_len_for(!0), caps.compact_len_for(!0))
}

#[test]
fn xsave_lengths_saturate_at_the_largest_length() {
    let feature = |offset, len, align| XsaveFeature { offset, len, align };
    let base = XSAVE_VARIABLE_OFFSET as u32;

    // A length of 2^32 - 1 fits, and one of 2^32 does not.
    for len in [u32::MAX - base, u32::MAX - base + 1] {
        assert_eq!(
            xsave_lengths(&[feature(base, len, false)]),
            (u32::MAX, u32::MAX)
        );
    }
    assert_eq!(
        xsave_lengths(&[feature(u32::MAX - 0x100, 0x100, false)]),
        (u32::MAX, base + 0x100)
    );
    assert_eq!(
        xsave_lengths(&[feature(u32::MAX - 0x100, 0x101, false)]),
        (u32::MAX, base + 0x101)
    );

    // The last representable multiple of 64 remains exact; rounding past
    // it saturates, as does anything that follows a saturated length.
    let last = 0xffff_ffc0;
    for len in [last - 1, last] {
        assert_eq!(
            xsave_lengths(&[feature(base, len - base, false), feature(base, 0, true)]),
            (len, last)
        );
    }
    assert_eq!(
        xsave_lengths(&[feature(base, last - base, false), feature(base, 0x20, true)]),
        (last, last + 0x20)
    );
    assert_eq!(
        xsave_lengths(&[
            feature(base, last + 1 - base, false),
            feature(base, 0x20, true)
        ]),
        (last + 1, u32::MAX)
    );
    assert_eq!(
        xsave_lengths(&[
            feature(base, u32::MAX - base, false),
            feature(base, 0x20, true),
            feature(base, 0x20, false)
        ]),
        (u32::MAX, u32::MAX)
    );
}

/// Returns the capabilities of a CPU with XSAVE whose components from 2
/// are `(size, offset, align)`, and whose XSAVE area for XCR0 is
/// `xsave_len` bytes.
fn xsave_capabilities(
    components: &[(u32, u32, bool)],
    xsave_len: u32,
) -> Result<X86PartitionCapabilities, X86PartitionCapabilitiesError> {
    let mut cpuid = FakeCpuid::new(Vendor::INTEL, 0xd)
        .with(1, 0, leaf1(VersionAndFeaturesEcx::new().with_xsave(true)))
        .with(0xd, 0, [(1 << (components.len() + 2)) - 1, 0, xsave_len, 0]);
    for (index, &(size, offset, align)) in (2..).zip(components) {
        cpuid = cpuid.with(0xd, index, [size, offset, u32::from(align) << 1, 0]);
    }
    cpuid.caps(X2ApicState::Unsupported)
}

#[test]
fn from_cpuid_saturates_xsave_lengths_that_overflow() {
    for (components, standard_len, compact_len) in [
        // A component that ends past 2^32.
        (vec![(0x100, 0xffff_ff00, false)], u32::MAX, 0x340),
        // Components whose compact places add up past 2^32.
        (
            vec![(0x8000_0000, 0x240, false), (0x8000_0000, 0x240, false)],
            0x8000_0240,
            u32::MAX,
        ),
        // A component aligned after a length past the last multiple of 64.
        (
            vec![(u32::MAX - 0x240 - 31, 0x240, false), (0, 0x240, true)],
            u32::MAX - 31,
            u32::MAX,
        ),
    ] {
        let caps = xsave_capabilities(&components, u32::MAX).unwrap();
        assert_eq!(caps.xsave.standard_len, standard_len, "{components:x?}");
        assert_eq!(caps.xsave.compact_len, compact_len, "{components:x?}");
    }

    // The saturated standard length is still compared with the area that
    // the CPU advertises.
    let error = xsave_capabilities(&[(0x100, 0xffff_ff00, false)], 0x1000).unwrap_err();
    assert!(
        matches!(
            error,
            X86PartitionCapabilitiesError::XSaveLengthTooSmall {
                advertised: 0x1000,
                required: u32::MAX,
            }
        ),
        "{error}"
    );
}
