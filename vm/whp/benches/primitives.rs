// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! WHP primitive operation performance tests.

#[cfg(all(windows, target_arch = "x86_64"))]
// UNSAFETY: Mapping host memory into WHP partitions.
#[expect(unsafe_code)]
mod windows {
    use criterion::BenchmarkId;
    use criterion::Criterion;
    use criterion::Throughput;
    use criterion::criterion_group;
    use pal_event::Event;
    use std::os::windows::io::AsHandle;
    use std::sync::Arc;
    use std::sync::atomic::AtomicU8;
    use std::sync::atomic::Ordering;
    use zerocopy::Immutable;
    use zerocopy::IntoBytes;

    const MAP_RWX: whp::abi::WHV_MAP_GPA_RANGE_FLAGS = whp::abi::WHV_MAP_GPA_RANGE_FLAGS(
        whp::abi::WHvMapGpaRangeFlagRead.0
            | whp::abi::WHvMapGpaRangeFlagWrite.0
            | whp::abi::WHvMapGpaRangeFlagExecute.0,
    );

    /// A page of guest memory. The guest accesses it concurrently, so all
    /// host accesses are atomic.
    #[repr(C, align(4096))]
    struct Page([AtomicU8; 4096]);

    impl Page {
        /// Allocates a zeroed page that lives for the rest of the process, so
        /// it can stay mapped into a partition indefinitely.
        fn leak() -> &'static Self {
            Box::leak(Box::new(Page([const { AtomicU8::new(0) }; 4096])))
        }

        fn write(&self, offset: usize, data: &[u8]) {
            for (b, &v) in self.0[offset..offset + data.len()].iter().zip(data) {
                b.store(v, Ordering::Relaxed);
            }
        }

        fn as_ptr(&self) -> *mut u8 {
            self.0.as_ptr().cast_mut().cast()
        }
    }

    fn mmio_exit(c: &mut Criterion) {
        let mut pc = whp::PartitionConfig::new().unwrap();

        pc.set_property(whp::PartitionProperty::ProcessorCount(1))
            .unwrap();

        let p = pc.create().unwrap();

        p.create_vp(0).create().unwrap();
        let vp = p.vp(0);

        let mut runner = vp.runner();
        c.bench_function("mmio_exit", |b| {
            b.iter(|| {
                let exit = runner.run().unwrap();
                match exit.reason {
                    whp::ExitReason::MemoryAccess(_) => (),
                    _ => panic!("{:?}", exit),
                }
            })
        });
    }

    fn noapic_interrupt(c: &mut Criterion) {
        let mut pc = whp::PartitionConfig::new().unwrap();

        pc.set_property(whp::PartitionProperty::ProcessorCount(1))
            .unwrap();

        let p = pc.create().unwrap();

        p.create_vp(0).create().unwrap();

        let mem = Page::leak();
        let stack = Page::leak();
        /*
            a: mov byte ptr [bx], al
            hlt
            jmp a
        */
        mem.write(0xff0, b"\x88\x07\xf4\xeb\xfb");
        /*
            iret
        */
        mem.write(0xf00, b"\xcf");
        // Real-mode IVT entry for vector 64: offset 0xff00, segment 0xf000.
        mem.write(64 * 4, [0xff00u16, 0xf000].as_bytes());
        // SAFETY: the pages are leaked, so they remain valid for as long as
        // they are mapped.
        unsafe {
            p.map_range(None, mem.as_ptr(), 4096, 0xff000, MAP_RWX)
                .unwrap();
            p.map_range(None, mem.as_ptr(), 4096, 0, MAP_RWX).unwrap();
            p.map_range(None, stack.as_ptr(), 4096, 0xf000, MAP_RWX)
                .unwrap();
        }

        let vp = p.vp(0);
        whp::set_registers!(
            vp,
            [
                (whp::Register64::Rax, 1),
                (whp::Register64::Rbx, 0x400),
                (whp::Register64::Rflags, 0x202)
            ]
        )
        .unwrap();

        let cell = &mem.0[0x400];

        let mut runner = vp.runner();
        c.bench_function("hlt_exit", |b| {
            b.iter(|| {
                let exit = runner.run().unwrap();
                match exit.reason {
                    whp::ExitReason::Halt => assert_eq!(cell.swap(0, Ordering::Relaxed), 1),
                    _ => panic!("{:#x?}", exit),
                }
            })
        });
        c.bench_function("hlt_exit_then_interrupt", |b| {
            b.iter(|| {
                let exit = runner.run().unwrap();
                match exit.reason {
                    whp::ExitReason::Halt => {
                        assert_eq!(cell.swap(0, Ordering::Relaxed), 1);
                        whp::set_registers!(
                            vp,
                            [(whp::Register64::PendingInterruption, 0x1 | (64 << 16))]
                        )
                        .unwrap();
                    }
                    _ => panic!("{:#x?}", exit),
                }
            })
        });
    }

    fn set_32bit_mode(vp: &whp::Processor<'_>) {
        let cs = whp::abi::WHV_X64_SEGMENT_REGISTER {
            Base: 0,
            Limit: 0xffffffff,
            Selector: 0x8,
            Attributes: 0xcf9b,
        };

        let ds = whp::abi::WHV_X64_SEGMENT_REGISTER {
            Base: 0,
            Limit: 0xffffffff,
            Selector: 0x10,
            Attributes: 0xcf93,
        };

        whp::set_registers!(
            vp,
            [
                (whp::RegisterSegment::Cs, cs),
                (whp::RegisterSegment::Ds, ds),
                (whp::RegisterSegment::Es, ds),
                (whp::RegisterSegment::Fs, ds),
                (whp::RegisterSegment::Gs, ds),
                (whp::RegisterSegment::Ss, ds),
                (whp::Register64::Cr0, 1),
            ]
        )
        .unwrap();
    }

    fn event_signal(c: &mut Criterion) {
        let ea = Event::new();
        let eb = Event::new();

        {
            let ea = ea.clone();
            let eb = eb.clone();
            std::thread::spawn(move || {
                loop {
                    ea.wait();
                    eb.signal();
                }
            })
        };

        c.bench_function("event_roundtrip_no_direct_switch", |b| {
            b.iter(|| {
                ea.signal();
                eb.wait();
            });
        });
    }

    fn apic_interrupt(c: &mut Criterion) {
        let mut pc = whp::PartitionConfig::new().unwrap();

        pc.set_property(whp::PartitionProperty::ProcessorCount(1))
            .unwrap()
            .set_property(whp::PartitionProperty::LocalApicEmulationMode(
                whp::abi::WHvX64LocalApicEmulationModeXApic,
            ))
            .unwrap();

        let p = Arc::new(pc.create().unwrap());
        p.create_vp(0).create().unwrap();

        let code_page = Page::leak();
        let data_page = Page::leak();
        let stack_page = Page::leak();
        let table_page = Page::leak();
        {
            /*
                mov dword ptr 0xf0[ecx], 0x1ff /* configure APIC */
                a:
                sti
                hlt
                cli
                mov byte ptr [ebx], al
                jmp a
            */
            let code = b"\xc7\x81\xf0\x00\x00\x00\xff\x01\x00\x00\xfb\xf4\xfa\x88\x03\xeb\xf9";
            code_page.write(0, code);

            /*
                mov dword ptr 0xf0[ecx], 0x1ff /* configure APIC */
                sti
                a:
                pause
                jmp a
            */
            let tight_loop_code = b"\xc7\x81\xf0\x00\x00\x00\xff\x01\x00\x00\xfb\xf3\x90\xeb\xfc";
            code_page.write(TIGHT_LOOP_OFFSET, tight_loop_code);

            /*
                mov dword ptr 0xb0[ecx], 0 /* apic EOI */
                iretd
            */
            let icode = b"\xc7\x81\xb0\x00\x00\x00\x00\x00\x00\x00\xcf";
            code_page.write(ISR_OFFSET, icode);

            /*
                mov dword ptr 0xb0[ecx], 0 /* apic EOI */
                mov byte ptr [ebx], al
                iretd
            */
            let iscode = b"\xc7\x81\xb0\x00\x00\x00\x00\x00\x00\x00\x88\x03\xcf";
            code_page.write(SIGNAL_ISR_OFFSET, iscode);
        }
        {
            #[repr(C)]
            #[derive(Clone, Copy, Default, IntoBytes, Immutable)]
            pub struct GdtEntry {
                pub limit_low: u16,
                pub base_low: u16,
                pub base_middle: u8,
                pub attr_low: u8,
                pub attr_high: u8,
                pub base_high: u8,
            }

            let gdt = [
                Default::default(),
                GdtEntry {
                    limit_low: 0xffff,
                    attr_low: 0x9b,
                    attr_high: 0xcf,
                    ..Default::default()
                },
                GdtEntry {
                    limit_low: 0xffff,
                    attr_low: 0x93,
                    attr_high: 0xcf,
                    ..Default::default()
                },
                Default::default(),
            ];
            table_page.write(GDT_OFFSET, gdt.as_bytes());

            #[repr(C)]
            #[derive(Clone, Copy, Default, IntoBytes, Immutable)]
            pub struct IdtEntry {
                pub offset_low: u16,
                pub selector: u16,
                pub zero: u8,
                pub type_attr: u8,
                pub offset_high: u16,
            }

            let mut idt = [IdtEntry::default(); 256];
            fn entry(addr: u64) -> IdtEntry {
                IdtEntry {
                    offset_low: addr as u16,
                    selector: 0x8,
                    zero: 0,
                    type_attr: 0x8e, // present, 32-bit interrupt gate
                    offset_high: (addr >> 16) as u16,
                }
            }
            idt[ISR_VECTOR as usize] = entry(CODE_ADDRESS + ISR_OFFSET as u64);
            idt[SIGNAL_ISR_VECTOR as usize] = entry(CODE_ADDRESS + SIGNAL_ISR_OFFSET as u64);
            table_page.write(IDT_OFFSET, idt.as_bytes());
        }
        // SAFETY: the pages are leaked, so they remain valid for as long as
        // they are mapped.
        unsafe {
            p.map_range(None, code_page.as_ptr(), 4096, CODE_ADDRESS, MAP_RWX)
                .unwrap();
            p.map_range(None, data_page.as_ptr(), 4096, DATA_ADDRESS, MAP_RWX)
                .unwrap();
            p.map_range(None, table_page.as_ptr(), 4096, TABLE_ADDRESS, MAP_RWX)
                .unwrap();
            p.map_range(None, stack_page.as_ptr(), 4096, STACK_ADDRESS, MAP_RWX)
                .unwrap();
        }

        let vp = p.vp(0);
        set_32bit_mode(&vp);

        const CODE_ADDRESS: u64 = 0x100000;
        const TIGHT_LOOP_OFFSET: usize = 0x100;
        const ISR_OFFSET: usize = 0x200;
        const SIGNAL_ISR_OFFSET: usize = 0x300;
        const DATA_ADDRESS: u64 = 0x200000;
        const TABLE_ADDRESS: u64 = 0x300000;
        const GDT_OFFSET: usize = 0;
        const IDT_OFFSET: usize = 0x100;
        const STACK_ADDRESS: u64 = 0x400000;
        const APIC_BASE: u64 = 0xfee00000;
        const ISR_VECTOR: u32 = 32;
        const SIGNAL_ISR_VECTOR: u32 = 33;

        whp::set_registers!(
            vp,
            [
                (whp::Register64::Rip, CODE_ADDRESS),
                (whp::Register64::Rsp, STACK_ADDRESS + 0x1000),
                (whp::Register64::Rax, 1),
                (whp::Register64::Rbx, DATA_ADDRESS),
                (whp::Register64::Rcx, APIC_BASE),
                (
                    whp::RegisterTable::Idtr,
                    whp::abi::WHV_X64_TABLE_REGISTER {
                        Base: TABLE_ADDRESS + IDT_OFFSET as u64,
                        Limit: 256 * 8,
                        Pad: [0; 3]
                    }
                ),
                (
                    whp::RegisterTable::Gdtr,
                    whp::abi::WHV_X64_TABLE_REGISTER {
                        Base: TABLE_ADDRESS + GDT_OFFSET as u64,
                        Limit: 4 * 8,
                        Pad: [0; 3]
                    }
                ),
            ]
        )
        .unwrap();

        // Enable the APIC.
        let mut apic = vp.get_apic().unwrap();
        apic[0xf0..0xf4].copy_from_slice(&0x1ffu32.to_ne_bytes());
        vp.set_apic(&apic).unwrap();

        let cell = &data_page.0[0];

        let run = |offset: usize, event: Option<Event>| {
            assert!(cell.load(Ordering::Relaxed) == 0);
            whp::set_registers!(
                vp,
                [
                    (whp::Register64::Rip, CODE_ADDRESS + offset as u64),
                    (whp::Register64::Rflags, 2),
                    (whp::Register64::InternalActivityState, 0),
                ]
            )
            .unwrap();

            let p = p.clone();
            std::thread::spawn(move || {
                let vp = p.vp(0);
                let mut runner = vp.runner();
                loop {
                    let exit = runner.run().unwrap();
                    match exit.reason {
                        whp::ExitReason::Canceled => break,
                        whp::ExitReason::MemoryAccess(_) if let Some(event) = &event => {
                            vp.set_register(
                                whp::Register64::Rip,
                                exit.vp_context.Rip.wrapping_add(2) & 0xffffffff,
                            )
                            .unwrap();
                            event.signal();
                        }
                        _ => panic!("{:#x?}", exit),
                    }
                }
            })
        };

        let stop = |thread: std::thread::JoinHandle<()>| {
            vp.cancel_run().unwrap();
            thread.join().unwrap();
            assert!(cell.load(Ordering::Relaxed) == 0);
        };

        let event = Event::new();

        let mut group = c.benchmark_group("apic");
        group.throughput(Throughput::Elements(1));

        group.bench_function("interrupt_stopped", |b| {
            b.iter(|| {
                p.interrupt(
                    whp::abi::WHvX64InterruptTypeFixed,
                    whp::abi::WHvX64InterruptDestinationModePhysical,
                    whp::abi::WHvX64InterruptTriggerModeEdge,
                    0,
                    ISR_VECTOR,
                )
                .unwrap();
            });
            // Drain the pending interrupt.
            let thread = run(0, None);
            while cell.load(Ordering::Acquire) == 0 {}
            cell.store(0, Ordering::Relaxed);
            stop(thread);
        });

        #[derive(PartialEq, Eq, Debug, Copy, Clone)]
        enum Method {
            Poll,
            Emulate,
            Doorbell,
        }

        for halt in &[true, false] {
            for method in &[Method::Poll, Method::Emulate, Method::Doorbell] {
                group.bench_with_input(
                    BenchmarkId::new(
                        format!("interrupt_{}", if *halt { "halted" } else { "running" }),
                        format!("{:?}", method),
                    ),
                    &(*method, *halt),
                    |b, (method, halt)| {
                        let m = &whp::DoorbellMatch {
                            guest_address: DATA_ADDRESS,
                            length: Some(1),
                            value: None,
                        };

                        match method {
                            Method::Emulate => {
                                p.unmap_range(DATA_ADDRESS, 4096).unwrap();
                            }
                            Method::Doorbell => {
                                p.register_doorbell(m, event.as_handle()).unwrap();
                            }
                            Method::Poll => (),
                        };

                        let thread = run(
                            if *halt { 0 } else { TIGHT_LOOP_OFFSET },
                            if *method == Method::Emulate {
                                Some(event.clone())
                            } else {
                                None
                            },
                        );

                        let vector = if *halt { ISR_VECTOR } else { SIGNAL_ISR_VECTOR };

                        b.iter(|| {
                            p.interrupt(
                                whp::abi::WHvX64InterruptTypeFixed,
                                whp::abi::WHvX64InterruptDestinationModePhysical,
                                whp::abi::WHvX64InterruptTriggerModeEdge,
                                0,
                                vector,
                            )
                            .unwrap();
                            if *method == Method::Poll {
                                while cell.load(Ordering::Acquire) == 0 {}
                                cell.store(0, Ordering::Relaxed);
                            } else {
                                event.wait();
                            }
                        });

                        if !halt {
                            std::thread::sleep(std::time::Duration::from_millis(50));
                        }

                        stop(thread);

                        if !halt {
                            // If we are still in the interrupt handler then the next test is going
                            // to behave unpredictably.
                            let rip = vp.get_register(whp::Register64::Rip).unwrap();
                            assert!(
                                rip >= CODE_ADDRESS + TIGHT_LOOP_OFFSET as u64
                                    && rip < CODE_ADDRESS + TIGHT_LOOP_OFFSET as u64 + 0x100
                            );
                        }

                        // Restore the partition state.
                        match method {
                            Method::Emulate => {
                                // SAFETY: the page is leaked, so it remains
                                // valid for as long as it is mapped.
                                unsafe {
                                    p.map_range(
                                        None,
                                        data_page.as_ptr(),
                                        4096,
                                        DATA_ADDRESS,
                                        MAP_RWX,
                                    )
                                }
                                .unwrap();
                            }
                            Method::Doorbell => {
                                p.unregister_doorbell(m).unwrap();
                            }
                            Method::Poll => (),
                        }
                    },
                );
            }
        }
    }

    criterion_group!(
        benches,
        mmio_exit,
        noapic_interrupt,
        apic_interrupt,
        event_signal
    );
}

#[cfg(all(windows, target_arch = "x86_64"))]
criterion::criterion_main!(windows::benches);

#[cfg(not(all(windows, target_arch = "x86_64")))]
fn main() {}
