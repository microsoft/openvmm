// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Runs a VP on a few bytes of real-mode code that a test writes into the
//! fixture's RAM. The guest reports its progress by writing marks to
//! [`MARK_PORT`].

use futures::executor::block_on;
use hvdef::Vtl;
use std::cell::RefCell;
use std::future::poll_fn;
use std::pin::pin;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
use std::sync::mpsc;
use std::time::Duration;
use virt::Partition;
use virt::Processor;
use virt::StopVpSource;
use virt::VpHaltReason;
use virt::VpIndex;
use virt::io::CpuIo;
use virt::vp;
use virt::vp::AccessVpState as _;
use virt::x86::SegmentRegister;

/// The port that the guest writes its marks to.
pub(crate) const MARK_PORT: u8 = 0x80;

/// The guest's side of the VP's I/O: it stops the VP at each mark that the
/// guest writes, and records what else the VP meets, which it does not expect.
struct GuestIo<'a> {
    stop: &'a StopVpSource,
    marks: RefCell<Vec<u8>>,
    unexpected: RefCell<Vec<String>>,
}

impl GuestIo<'_> {
    fn unexpected(&self, what: String) {
        self.unexpected.borrow_mut().push(what);
        self.stop.stop();
    }
}

impl CpuIo for GuestIo<'_> {
    fn is_mmio(&self, _address: u64) -> bool {
        false
    }

    fn acknowledge_pic_interrupt(&self) -> Option<u8> {
        None
    }

    fn handle_eoi(&self, irq: u32) {
        self.unexpected(format!("an EOI of {irq}"));
    }

    async fn read_mmio(&self, _vp: VpIndex, address: u64, _data: &mut [u8]) {
        self.unexpected(format!("an MMIO read at {address:#x}"));
    }

    async fn write_mmio(&self, _vp: VpIndex, address: u64, _data: &[u8]) {
        self.unexpected(format!("an MMIO write at {address:#x}"));
    }

    async fn read_io(&self, _vp: VpIndex, port: u16, _data: &mut [u8]) {
        self.unexpected(format!("a read of port {port:#x}"));
    }

    async fn write_io(&self, _vp: VpIndex, port: u16, data: &[u8]) {
        match data.first() {
            Some(&mark) if port == u16::from(MARK_PORT) => {
                self.marks.borrow_mut().push(mark);
                self.stop.stop();
            }
            _ => self.unexpected(format!("a write of {data:x?} to port {port:#x}")),
        }
    }

    fn fatal_error(&self, error: Box<dyn std::error::Error + Send + Sync>) -> VpHaltReason {
        self.unexpected(format!("a fatal error: {error:#}"));
        VpHaltReason::PowerOff
    }
}

/// Points the VP at real-mode code at `ip` in segment 0, with its stack at
/// `sp`.
pub(crate) fn start_real_mode(
    processor: &mut impl Processor,
    ip: u16,
    sp: u16,
) -> anyhow::Result<()> {
    let mut state = processor.access_state(Vtl::Vtl0);
    let registers = state.registers()?;
    state.set_registers(&vp::Registers {
        cs: SegmentRegister {
            base: 0,
            limit: 0xffff,
            selector: 0,
            attributes: 0x9b,
        },
        rip: ip.into(),
        rsp: sp.into(),
        ..registers
    })?;
    state.commit()?;
    Ok(())
}

/// Runs the VP until the guest writes a mark, or until `limit` passes, and
/// returns the marks that the guest wrote.
pub(crate) fn run(
    partition: &impl Partition,
    processor: &mut impl Processor,
    limit: Duration,
) -> anyhow::Result<Vec<u8>> {
    let stop = StopVpSource::new();
    let io = GuestIo {
        stop: &stop,
        marks: RefCell::new(Vec::new()),
        unexpected: RefCell::new(Vec::new()),
    };
    let timed_out = &AtomicBool::new(false);
    let halt = std::thread::scope(|scope| {
        let (done, wait_done) = mpsc::channel::<()>();
        scope.spawn(move || {
            // A VP that the hypervisor keeps halted runs no code, so only a
            // cancelled run stops it.
            if let Err(mpsc::RecvTimeoutError::Timeout) = wait_done.recv_timeout(limit) {
                timed_out.store(true, Ordering::SeqCst);
                partition.request_yield(VpIndex::BSP);
            }
        });
        let mut run = pin!(processor.run_vp(stop.checker(), &io));
        let halt = block_on(poll_fn(|cx| {
            if timed_out.load(Ordering::SeqCst) {
                stop.stop();
            }
            run.as_mut().poll(cx)
        }));
        drop(done);
        halt
    });
    anyhow::ensure!(
        io.unexpected.borrow().is_empty(),
        "the VP met {:?}",
        io.unexpected.borrow()
    );
    match halt {
        Err(VpHaltReason::Stop(_)) => {}
        Err(reason) => anyhow::bail!("the VP halted: {reason:?}"),
        Ok(never) => match never {},
    }
    Ok(io.marks.into_inner())
}
