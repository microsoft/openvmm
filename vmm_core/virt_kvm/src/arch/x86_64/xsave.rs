// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Validation and restoration of a VP's XSAVE state.

use crate::KvmError;
use virt::x86::X86PartitionCapabilities;
use virt::x86::XsaveCapabilities;
use virt::x86::vp::Xsave;
use x86defs::xsave::XSAVE_LEGACY_LEN;
use x86defs::xsave::XsaveFeatures;

const XSTATE_BV_WORD: usize = XSAVE_LEGACY_LEN / size_of::<u64>();

/// Reject unsupported components before converting or writing the area, so a
/// rejected component leaves the VP's XSAVE state unchanged.
pub(super) fn restore(
    vp: &kvm::Processor<'_>,
    caps: &X86PartitionCapabilities,
    value: &Xsave,
) -> Result<(), KvmError> {
    check_xstate_bv(value, &caps.xsave)?;
    let mut data = [0; 4096];
    value.write_standard(&mut data, caps);
    vp.set_xsave(&data)?;
    Ok(())
}

/// KVM_SET_XSAVE accepts user components supported by the host even when the
/// guest's CPUID does not enumerate them, but KVM_GET_XSAVE drops those
/// components. Reject them rather than silently losing restored state.
///
/// x87 and SSE are available even without CPUID leaf 0xD. Supervisor features
/// are not accepted by KVM's standard-format XSAVE interface. A normal save
/// stays within the guest's supported XCR0, and a reset's XSTATE_BV is zero.
///
/// This checks only the component bitmap, not the area's layout or length.
/// An area too short to hold XSTATE_BV selects no component here.
fn check_xstate_bv(value: &Xsave, caps: &XsaveCapabilities) -> Result<(), KvmError> {
    let xstate_bv = value.data.get(XSTATE_BV_WORD).copied().unwrap_or(0);
    if xstate_bv & !(caps.features | XsaveFeatures::LEGACY.into_bits()) != 0 {
        return Err(KvmError::InvalidState(
            "XSTATE_BV selects an XSAVE component that the partition does not have",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
