// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use crate::tests::common::SingleCellCpu;
use crate::tests::common::TestCpu;
use crate::tests::common::run_u128_test;
use futures::FutureExt;
use iced_x86::Code;
use iced_x86::Instruction;
use iced_x86::MemoryOperand;
use iced_x86::Register;
use iced_x86::code_asm::*;
use test_with_tracing::test;
use x86defs::RFlags;
use x86emu::Cpu;

#[test]
fn non_temporal_stores_require_alignment() {
    for instruction in [
        CodeAssembler::movntdq,
        CodeAssembler::movntps,
        CodeAssembler::movntpd,
    ] {
        let mut cpu = SingleCellCpu::<u128>::new(0.into());
        cpu.valid_gva = 0x205;
        cpu.mem_val = 0x1234;
        cpu.set_xmm(0, 0x5678);
        let mut asm = CodeAssembler::new(64).unwrap();
        instruction(&mut asm, xmmword_ptr(0x205), xmm0).unwrap();
        let bytes = asm.assemble(0).unwrap();
        let result = x86emu::Emulator::new(&mut cpu, x86defs::cpuid::Vendor::INTEL, &bytes)
            .run()
            .now_or_never()
            .unwrap();
        assert!(matches!(
            *result.unwrap_err(),
            x86emu::Error::InstructionException(
                x86defs::Exception::GENERAL_PROTECTION_FAULT,
                Some(0),
                _
            ),
        ));
        assert_eq!(cpu.mem_val, 0x1234);
        assert_eq!(cpu.state.rip, 0);
    }
}

#[test]
fn mov_regvalue_to_memory_sse() {
    let variations: &[&dyn Fn(
        &mut CodeAssembler,
        AsmMemoryOperand,
        AsmRegisterXmm,
    ) -> Result<(), IcedError>] = &[
        &CodeAssembler::movaps,
        &CodeAssembler::movapd,
        &CodeAssembler::movups,
        &CodeAssembler::movupd,
        &CodeAssembler::movdqa,
        &CodeAssembler::movdqu,
        &CodeAssembler::movntdq,
        &CodeAssembler::movntps,
        &CodeAssembler::movntpd,
    ];

    for instr in variations {
        let cpu = run_u128_test(
            RFlags::new(),
            |asm| instr(asm, xmmword_ptr(0x200), xmm15),
            |cpu| {
                cpu.valid_gva = 0x200;
                cpu.set_xmm(15, 0x1234567890abcdef13579ace24680bdf);
            },
        );

        assert_eq!(cpu.mem_val, 0x1234567890abcdef13579ace24680bdfu128);
    }
}

#[test]
fn mov_memory_to_regvalue_sse() {
    let variations: &[&dyn Fn(
        &mut CodeAssembler,
        AsmRegisterXmm,
        AsmMemoryOperand,
    ) -> Result<(), IcedError>] = &[
        &CodeAssembler::movaps,
        &CodeAssembler::movapd,
        &CodeAssembler::movups,
        &CodeAssembler::movupd,
        &CodeAssembler::movdqa,
        &CodeAssembler::movdqu,
    ];

    for instr in variations {
        let mut cpu = run_u128_test(
            RFlags::new(),
            |asm| instr(asm, xmm15, xmmword_ptr(0x200)),
            |cpu| {
                cpu.valid_gva = 0x200;
                cpu.mem_val = 0x1234567890abcdef13579ace24680bdfu128;
            },
        );

        assert_eq!(cpu.xmm(15), 0x1234567890abcdef13579ace24680bdf);
    }
}

#[test]
#[should_panic(expected = "MandatoryAlignment")]
fn movaps_unaligned() {
    run_u128_test(
        RFlags::new(),
        |asm| asm.movaps(xmmword_ptr(0x205), xmm15),
        |cpu| {
            cpu.valid_gva = 0x205;
            cpu.set_xmm(15, 0x1234567890abcdef13579ace24680bdf);
        },
    );
}

#[test]
#[should_panic(expected = "MandatoryAlignment")]
fn movapd_unaligned() {
    run_u128_test(
        RFlags::new(),
        |asm| asm.movapd(xmmword_ptr(0x205), xmm15),
        |cpu| {
            cpu.valid_gva = 0x205;
            cpu.set_xmm(15, 0x1234567890abcdef13579ace24680bdf);
        },
    );
}

#[test]
#[should_panic(expected = "MandatoryAlignment")]
fn movdqa_unaligned() {
    run_u128_test(
        RFlags::new(),
        |asm| asm.movdqa(xmmword_ptr(0x205), xmm15),
        |cpu| {
            cpu.valid_gva = 0x205;
            cpu.set_xmm(15, 0x1234567890abcdef13579ace24680bdf);
        },
    );
}

/// Loads zero-extend into the register, and stores write only the operand.
#[test]
fn mov_sse_scalar() {
    const XMM_VALUE: u128 = 0x1234567890abcdef13579ace24680bdf;
    const MEM_VALUE: u128 = 0xfedcba9876543210f0e1d2c3b4a59687;

    let mem = MemoryOperand::with_base_displ(Register::RDI, 0x44);
    let init = |cpu: &mut SingleCellCpu<u128>| {
        cpu.set_gp(x86emu::Gp::RDI.into(), 0x200);
        cpu.valid_gva = 0x244;
        cpu.mem_val = MEM_VALUE;
        cpu.set_xmm(0, XMM_VALUE);
    };

    // Build the instructions directly, since the assembler only uses one of
    // the two movq encodings.
    for (load, store, mask) in [
        (
            Code::Movss_xmm_xmmm32,
            Code::Movss_xmmm32_xmm,
            u32::MAX as u128,
        ),
        (
            Code::Movsd_xmm_xmmm64,
            Code::Movsd_xmmm64_xmm,
            u64::MAX as u128,
        ),
        (Code::Movd_xmm_rm32, Code::Movd_rm32_xmm, u32::MAX as u128),
        (Code::Movq_xmm_rm64, Code::Movq_rm64_xmm, u64::MAX as u128),
        (
            Code::Movq_xmm_xmmm64,
            Code::Movq_xmmm64_xmm,
            u64::MAX as u128,
        ),
    ] {
        let mut cpu = run_u128_test(
            RFlags::new(),
            |asm| asm.add_instruction(Instruction::with2(load, Register::XMM0, mem)?),
            init,
        );
        assert_eq!(cpu.xmm(0), MEM_VALUE & mask, "{load:?}");

        let cpu = run_u128_test(
            RFlags::new(),
            |asm| asm.add_instruction(Instruction::with2(store, mem, Register::XMM0)?),
            init,
        );
        assert_eq!(
            cpu.mem_val,
            (MEM_VALUE & !mask) | (XMM_VALUE & mask),
            "{store:?}"
        );
    }
}
