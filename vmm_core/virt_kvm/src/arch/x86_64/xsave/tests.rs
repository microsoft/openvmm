// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::XSTATE_BV_WORD;
use super::check_xstate_bv;
use super::restore;
use crate::KvmError;
use kvm::KVM_CPUID_FLAG_SIGNIFCANT_INDEX;
use kvm::Kvm;
use kvm::Processor;
use kvm::VmType;
use kvm::kvm_cpuid_entry2;
use test_with_tracing::test;
use virt::x86::X86PartitionCapabilities;
use virt::x86::XsaveCapabilities;
use virt::x86::XsaveFeature;
use virt::x86::vp::Xsave;
use vm_topology::processor::TopologyBuilder;
use vm_topology::processor::x86::X2ApicState;
use x86defs::cpuid::CpuidFunction;
use x86defs::xsave::XsaveFeatures;

const X87: u64 = 1 << 0;
const SSE: u64 = 1 << 1;
const AVX: u64 = 1 << 2;
const AVX512_OPMASK: u64 = 1 << 5;
const PKRU: u64 = 1 << 9;
const CET_USER: u64 = 1 << 11;

fn avx_caps() -> XsaveCapabilities {
    let mut feature_info = [XsaveFeature::default(); 63];
    feature_info[2] = XsaveFeature {
        offset: 576,
        len: 256,
        align: false,
    };
    XsaveCapabilities {
        features: X87 | SSE | AVX,
        supervisor_features: 0,
        standard_len: 832,
        compact_len: 832,
        feature_info,
    }
}

fn area(xstate_bv: u64) -> Xsave {
    let mut data = vec![0; 832 / 8];
    data[XSTATE_BV_WORD] = xstate_bv;
    data[XSTATE_BV_WORD + 1] = XsaveFeatures::LEGACY
        .with_ymm(true)
        .with_compacted(true)
        .into_bits();
    Xsave { data }
}

#[test]
fn an_xstate_bv_within_the_caps_is_accepted() {
    let caps = avx_caps();
    for xstate_bv in [0, X87, SSE, X87 | SSE, AVX, X87 | SSE | AVX] {
        check_xstate_bv(&area(xstate_bv), &caps).unwrap();
    }
}

#[test]
fn a_partition_without_xsave_still_takes_x87_and_sse() {
    let caps = XsaveCapabilities {
        features: 0,
        supervisor_features: 0,
        standard_len: 576,
        compact_len: 576,
        feature_info: [XsaveFeature::default(); 63],
    };
    for xstate_bv in [0, X87, SSE, X87 | SSE] {
        check_xstate_bv(&area(xstate_bv), &caps).unwrap();
    }
    assert!(matches!(
        check_xstate_bv(&area(AVX), &caps),
        Err(KvmError::InvalidState(_))
    ));
}

#[test]
fn an_xstate_bv_selecting_a_component_the_caps_lack_is_refused() {
    let caps = avx_caps();
    for xstate_bv in [
        AVX512_OPMASK,
        X87 | SSE | AVX | AVX512_OPMASK,
        0xe0,
        PKRU,
        CET_USER,
        1 << 62,
        1 << 63,
    ] {
        assert!(
            matches!(
                check_xstate_bv(&area(xstate_bv), &caps),
                Err(KvmError::InvalidState(_))
            ),
            "XSTATE_BV {xstate_bv:#x}"
        );
    }
}

#[test]
fn a_component_is_accepted_only_where_the_caps_have_it() {
    let mut caps = avx_caps();
    let opmask = area(AVX512_OPMASK);
    assert!(check_xstate_bv(&opmask, &caps).is_err());
    caps.features |= AVX512_OPMASK;
    check_xstate_bv(&opmask, &caps).unwrap();
    caps.supervisor_features = CET_USER;
    assert!(check_xstate_bv(&area(CET_USER), &caps).is_err());
}

#[test]
fn an_area_too_short_to_hold_xstate_bv_selects_no_component() {
    let caps = avx_caps();
    for words in [0, 1, XSTATE_BV_WORD] {
        check_xstate_bv(
            &Xsave {
                data: vec![u64::MAX; words],
            },
            &caps,
        )
        .unwrap();
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    Refused,
    Kept,
    Dropped,
}

fn is_xsave_leaf(entry: &kvm_cpuid_entry2) -> bool {
    entry.function == CpuidFunction::ExtendedStateEnumeration.0 && entry.index == 0
}

fn caps(cpuid: &[kvm_cpuid_entry2]) -> X86PartitionCapabilities {
    let topology = TopologyBuilder::new_x86()
        .x2apic(X2ApicState::Supported)
        .build(1)
        .unwrap();
    X86PartitionCapabilities::from_cpuid(&topology, &mut |function, index| {
        cpuid
            .iter()
            .find(|entry| {
                entry.function == function
                    && (entry.flags & KVM_CPUID_FLAG_SIGNIFCANT_INDEX == 0 || entry.index == index)
            })
            .map_or([0; 4], |entry| [entry.eax, entry.ebx, entry.ecx, entry.edx])
    })
    .unwrap()
}

fn one_component(caps: &X86PartitionCapabilities, component: u32) -> Xsave {
    let mut data = vec![0; caps.xsave.compact_len as usize / 8];
    data[XSTATE_BV_WORD] = 1 << component;
    data[XSTATE_BV_WORD + 1] =
        XsaveFeatures::from(caps.xsave.features | caps.xsave.supervisor_features)
            .with_compacted(true)
            .into_bits();
    Xsave { data }
}

fn read(vp: &Processor<'_>) -> [u8; 4096] {
    let mut state = [0; 4096];
    vp.get_xsave(&mut state).unwrap();
    state
}

fn selects(vp: &Processor<'_>, caps: &X86PartitionCapabilities, component: u32) -> bool {
    Xsave::from_standard(&read(vp), caps).data[XSTATE_BV_WORD] & (1 << component) != 0
}

/// A restore gives the VP the component in the area, or fails without writing.
/// The guest CPUID determines which components KVM retains on the next save.
#[test]
#[ignore = "requires /dev/kvm"]
fn a_restore_gives_the_vp_its_component_or_writes_nothing() {
    let kvm = Kvm::new().unwrap();
    let supported: Vec<_> = kvm
        .supported_cpuid()
        .unwrap()
        .into_iter()
        .filter(|entry| entry.function & 0xf000_0000 != 0x4000_0000)
        .collect();
    let leaf = supported.iter().find(|entry| is_xsave_leaf(entry)).unwrap();
    let host_xcr0 = u64::from(leaf.eax) | u64::from(leaf.edx) << 32;
    assert_eq!(host_xcr0 & 3, 3);

    // Distinct x87 state reveals a write even when KVM drops the restored bit.
    let mut marker = [0; 4096];
    marker[..2].copy_from_slice(&0x27f_u16.to_le_bytes());
    marker[XSTATE_BV_WORD * 8] = 1;

    for xcr0 in [host_xcr0, host_xcr0 & 0x7, 3] {
        let mut cpuid = supported.clone();
        let leaf = cpuid.iter_mut().find(|entry| is_xsave_leaf(entry)).unwrap();
        leaf.eax = xcr0 as u32;
        leaf.edx = (xcr0 >> 32) as u32;
        let caps = caps(&cpuid);
        assert_eq!(caps.xsave.features, xcr0);

        let mut vm = kvm.new_vm(VmType::Default).unwrap();
        vm.add_vp(0).unwrap();
        let vp = vm.vp(0);
        vp.set_cpuid(&cpuid).unwrap();

        let mut outcomes = Vec::new();
        for component in 2..64 {
            let area = one_component(&caps, component);
            let mut data = [0; 4096];
            area.write_standard(&mut data, &caps);
            let outcome = match vp.set_xsave(&data) {
                Err(_) => Outcome::Refused,
                Ok(()) if selects(&vp, &caps, component) => Outcome::Kept,
                Ok(()) => Outcome::Dropped,
            };

            vp.set_xsave(&marker).unwrap();
            let before = read(&vp);
            let restored = restore(&vp, &caps, &area);
            let context = format!("XCR0 mask {xcr0:#x}, component {component}: {outcome:?}");
            match outcome {
                Outcome::Kept => {
                    restored.expect(&context);
                    assert!(selects(&vp, &caps, component), "{context}");
                }
                Outcome::Dropped => {
                    assert!(
                        matches!(restored, Err(KvmError::InvalidState(_))),
                        "{context}: {restored:?}"
                    );
                    assert!(read(&vp) == before, "{context}, written");
                }
                Outcome::Refused => {
                    assert!(restored.is_err(), "{context}");
                    assert!(read(&vp) == before, "{context}, written");
                }
            }
            outcomes.push((component, outcome));
        }
        tracing::info!(xcr0, ?outcomes, "restored components");
    }
}
