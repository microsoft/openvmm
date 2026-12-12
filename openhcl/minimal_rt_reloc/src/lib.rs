// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Code to apply relocations in an environment without a runtime.
//!
//! Do not reach out to global variables or function pointers (and the Rust
//! formatting facilities in particular or panic processing) from this code as
//! they generate relocation records.
//!
//! This is a separate crate from `minimal_rt` so that we can scope build
//! overrides, needed to prevent relocations from being generated in this code,
//! to just this module.

#![no_std]
// UNSAFETY: Manipulating instructions in memory.
#![expect(unsafe_code)]

/// Stores error code and line number in the registers and triggers a fault.
///
/// It's not possible to call panic!() here because that would generate
/// relocation records, which would defeat the purpose of this code.
#[track_caller]
fn abort(code: u64) {
    let line = core::panic::Location::caller().line();
    // SAFETY: `ud2`/`brk` raise an exception, after which the boot environment
    // never resumes execution, as `noreturn` requires.
    unsafe {
        #[cfg(target_arch = "x86_64")]
        core::arch::asm!("ud2", in("rdi") code, in("rsi") line, options(noreturn));
        #[cfg(target_arch = "aarch64")]
        core::arch::asm!("brk #0", in("x0") code, in("x1") line, options(noreturn));
    }
}

open_enum::open_enum! {
    enum ElfDynTag: u64 {
        NULL = 0,
        RELA = 7,
        RELAENT = 9,
        REL = 17,
        RELENT = 19,
        RELACOUNT = 0x6ffffff9,
        RELCOUNT = 0x6ffffffa,
    }
}

const R_ERROR_RELA: u64 = 1;
const R_ERROR_RELASZ: u64 = 2;
const R_ERROR_REL: u64 = 3;
const R_ERROR_RELSZ: u64 = 4;

const R_RELATIVE: u32 = cfg_select! {
    target_arch = "x86_64" => 8,
    target_arch = "aarch64" => 0x403,
};

#[derive(Clone, Copy)]
#[repr(C)]
struct Elf64Dyn {
    tag: ElfDynTag,
    val: usize,
}

#[derive(Clone, Copy)]
#[repr(C)]
struct Elf64Rela {
    offset: u64,
    info: u64,
    addend: u64,
}

#[derive(Clone, Copy)]
#[repr(C)]
struct Elf64Rel {
    offset: u64,
    info: u64,
}

fn rela_type(rela: &Elf64Rela) -> u32 {
    rela.info as u32
}

fn rel_type(rel: &Elf64Rel) -> u32 {
    rel.info as u32
}

/// # Safety
///
/// `begin..end` must be a readable, 8-byte-aligned array of `Elf64Rel` records
/// of the image mapped at `mapped_addr`, as described by its dynamic section,
/// and each record's target must be writable, not overlap the records, and not
/// be referenced by any live Rust reference.
unsafe fn apply_rel(mapped_addr: u64, vaddr: u64, begin: usize, end: usize) {
    // SAFETY: The caller guarantees that the records are valid for reads and
    // aligned. They are plain integers, so any bit pattern is valid.
    let rel = unsafe {
        core::slice::from_raw_parts(
            begin as *const Elf64Rel,
            (end - begin) / size_of::<Elf64Rel>(),
        )
    };
    for rel in rel {
        if rel_type(rel) != R_RELATIVE {
            abort(R_ERROR_REL)
        }

        let rel_addr = rel.offset.wrapping_add(mapped_addr) as *mut u64;

        // SAFETY: The caller guarantees that the relocation target is valid for
        // reads and writes and not aliased. It may be unaligned.
        unsafe {
            let rel = core::ptr::read_unaligned(rel_addr);
            core::ptr::write_unaligned(rel_addr, rel.wrapping_add(vaddr));
        }
    }
}

/// # Safety
///
/// `begin..end` must be a readable, 8-byte-aligned array of `Elf64Rela`
/// records of the image mapped at `mapped_addr`, as described by its dynamic
/// section, and each record's target must be writable, not overlap the records,
/// and not be referenced by any live Rust reference.
unsafe fn apply_rela(mapped_addr: u64, vaddr: u64, begin: usize, end: usize) {
    // SAFETY: The caller guarantees that the records are valid for reads and
    // aligned. They are plain integers, so any bit pattern is valid.
    let rela = unsafe {
        core::slice::from_raw_parts(
            begin as *const Elf64Rela,
            (end - begin) / size_of::<Elf64Rela>(),
        )
    };
    for rel in rela {
        if rela_type(rel) != R_RELATIVE {
            abort(R_ERROR_RELA);
        }

        // SAFETY: The caller guarantees that the relocation target is valid for
        // writes and not aliased. It may be unaligned.
        unsafe {
            core::ptr::write_unaligned(
                rel.offset.wrapping_add(mapped_addr) as *mut u64,
                rel.addend.wrapping_add(vaddr),
            );
        }
    }
}

/// Apply relocations to the image mapped at `mapped_addr` so that it can be run
/// at `vaddr`, using the _DYNAMIC section at `dynamic_addr`.
///
/// # Safety
/// The caller must ensure that this is called only during startup, with the
/// appropriate arguments, since this updates code and data across the binary.
/// Specifically, `dynamic_addr` must point to the image's `DT_NULL`-terminated
/// dynamic section, the relocation tables it describes must be readable and
/// aligned at their offsets from `mapped_addr`, and the relocation targets
/// must be writable and not in use by any other code.
pub unsafe extern "C" fn relocate(mapped_addr: usize, vaddr: usize, dynamic_addr: usize) {
    if mapped_addr == dynamic_addr {
        // Empty dynamic section or wrong linker flags (no PIE?),
        // exit
        return;
    }

    let mut rela_offset = None;
    let mut rela_entry_size = 0;
    let mut rela_count = 0;

    let mut rel_offset = None;
    let mut rel_entry_size = 0;
    let mut rel_count = 0;

    let mut dynamic = dynamic_addr as *const Elf64Dyn;
    loop {
        // SAFETY: The caller guarantees that `dynamic_addr` points to a
        // `DT_NULL`-terminated dynamic section, and the loop stops at the
        // terminator. The open enum and integer fields accept any bit pattern.
        let Elf64Dyn { tag, val } = unsafe { dynamic.read_unaligned() };
        match tag {
            ElfDynTag::NULL => break,
            ElfDynTag::RELA => {
                rela_offset = Some(val);
            }
            ElfDynTag::RELAENT => {
                rela_entry_size = val;
            }
            ElfDynTag::REL => {
                rel_offset = Some(val);
            }
            ElfDynTag::RELENT => {
                rel_entry_size = val;
            }
            ElfDynTag::RELACOUNT => {
                rela_count = val;
            }
            ElfDynTag::RELCOUNT => {
                rel_count = val;
            }
            _ => {}
        }

        dynamic = dynamic.wrapping_add(1);
    }

    if let Some(rela_offset) = rela_offset {
        const RELA_ENTRY_SIZE: usize = size_of::<Elf64Rela>();
        if rela_entry_size != RELA_ENTRY_SIZE {
            abort(R_ERROR_RELASZ);
        }

        let begin = mapped_addr + rela_offset;
        let end = begin + rela_count * RELA_ENTRY_SIZE;
        // SAFETY: The caller guarantees that the dynamic section describes
        // valid relocation records and targets.
        unsafe { apply_rela(mapped_addr as u64, vaddr as u64, begin, end) };
    }

    if let Some(rel_offset) = rel_offset {
        const REL_ENTRY_SIZE: usize = size_of::<Elf64Rel>();
        if rel_entry_size != REL_ENTRY_SIZE {
            abort(R_ERROR_RELSZ);
        }

        let begin = mapped_addr + rel_offset;
        let end = begin + rel_count * REL_ENTRY_SIZE;
        // SAFETY: The caller guarantees that the dynamic section describes
        // valid relocation records and targets.
        unsafe { apply_rel(mapped_addr as u64, vaddr as u64, begin, end) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RELA_TARGET: usize = 0;
    const REL_TARGET: usize = 1;
    const UNTOUCHED: usize = 2;

    /// A fake image, laid out like a linked binary: targets, relocation
    /// records, and the dynamic section, all at offsets from the image base.
    #[repr(C)]
    struct Image {
        targets: [u64; 3],
        rela: [Elf64Rela; 1],
        rel: [Elf64Rel; 1],
        dynamic: [Elf64Dyn; 10],
    }

    fn image() -> Image {
        let target_offset = |i: usize| (core::mem::offset_of!(Image, targets) + i * 8) as u64;
        let info = R_RELATIVE as u64;
        Image {
            targets: [0, 0x2000, 0x3000],
            rela: [Elf64Rela {
                offset: target_offset(RELA_TARGET),
                info,
                addend: 0x1000,
            }],
            rel: [Elf64Rel {
                offset: target_offset(REL_TARGET),
                info,
            }],
            dynamic: [
                // Tags that the relocator does not understand must be ignored.
                Elf64Dyn {
                    tag: ElfDynTag(4),
                    val: 0,
                }, // DT_HASH
                Elf64Dyn {
                    tag: ElfDynTag(0x6ffffffb),
                    val: 0,
                }, // DT_FLAGS_1
                Elf64Dyn {
                    tag: ElfDynTag::RELA,
                    val: core::mem::offset_of!(Image, rela),
                },
                Elf64Dyn {
                    tag: ElfDynTag::RELAENT,
                    val: size_of::<Elf64Rela>(),
                },
                Elf64Dyn {
                    tag: ElfDynTag::RELACOUNT,
                    val: 1,
                },
                Elf64Dyn {
                    tag: ElfDynTag::REL,
                    val: core::mem::offset_of!(Image, rel),
                },
                Elf64Dyn {
                    tag: ElfDynTag::RELENT,
                    val: size_of::<Elf64Rel>(),
                },
                Elf64Dyn {
                    tag: ElfDynTag::RELCOUNT,
                    val: 1,
                },
                Elf64Dyn {
                    tag: ElfDynTag::NULL,
                    val: 0,
                },
                // Entries after DT_NULL must not be processed.
                Elf64Dyn {
                    tag: ElfDynTag::RELACOUNT,
                    val: 100,
                },
            ],
        }
    }

    fn relocate_image(image: &mut Image, vaddr: usize) {
        let mapped_addr = core::ptr::from_mut(image).expose_provenance();
        let dynamic_addr = image.dynamic.as_ptr().expose_provenance();
        // SAFETY: The image's dynamic section describes relocation records
        // and targets within the image, which is exclusively borrowed.
        unsafe { relocate(mapped_addr, vaddr, dynamic_addr) };
    }

    #[test]
    fn applies_rela_and_rel_relocations() {
        let mut image = image();
        relocate_image(&mut image, 0x10_0000);
        assert_eq!(image.targets[RELA_TARGET], 0x10_1000);
        assert_eq!(image.targets[REL_TARGET], 0x10_2000);
        assert_eq!(image.targets[UNTOUCHED], 0x3000);
    }

    #[test]
    fn empty_dynamic_section_is_ignored() {
        let mut image = image();
        let mapped_addr = core::ptr::from_mut(&mut image).expose_provenance();
        // SAFETY: When the dynamic section is at the image base, nothing is
        // read or written.
        unsafe { relocate(mapped_addr, 0x10_0000, mapped_addr) };
        assert_eq!(image.targets, [0, 0x2000, 0x3000]);
    }
}
