// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Guest register writes while a disk IO is in flight, and oversized commands.
//!
//! A disk IO only makes progress when the device is polled, so a command is in
//! flight from its last byte until the next call to `poll`.

use chipset_device::io::IoResult;
use chipset_device::pio::ControlPortIoIntercept;
use chipset_device::pio::PortIoIntercept;
use chipset_device::pio::RegisterPortIoIntercept;
use chipset_device::poll_device::PollDevice;
use disk_backend::Disk;
use disk_backend::DiskError;
use disk_backend::DiskIo;
use disk_backend::UnmapBehavior;
use floppy::DriveRibbon;
use floppy::FloppyDiskController;
use guestmem::GuestMemory;
use guestmem::MemoryRead;
use guestmem::MemoryWrite;
use pal_async::async_test;
use parking_lot::Mutex;
use scsi_buffers::RequestBuffers;
use std::future::Future;
use std::future::poll_fn;
use std::pin::pin;
use std::sync::Arc;
use std::task::Context;
use std::task::Poll;
use std::task::Waker;
use test_with_tracing::test;
use vmcore::device_state::ChangeDeviceState;
use vmcore::isa_dma_channel::IsaDmaBuffer;
use vmcore::isa_dma_channel::IsaDmaChannel;
use vmcore::isa_dma_channel::IsaDmaDirection;
use vmcore::line_interrupt::LineInterrupt;
use vmcore::line_interrupt::test_helpers::TestLineInterruptTarget;
use vmcore::save_restore::SaveRestore;

const BASE: u16 = 0x3f0;
const DOR: u16 = BASE + 2;
const MSR: u16 = BASE + 4;
const DSR: u16 = BASE + 4;
const DATA: u16 = BASE + 5;

const MSR_RQM: u8 = 0x80;
const MSR_DIO: u8 = 0x40;

const DOR_IN_RESET: u8 = 0x00;
const DOR_ENABLED: u8 = 0x0c;
const DOR_ENABLED_DMA_OFF: u8 = 0x04;
const DSR_RESET: u8 = 0x80;

const IRQ: u32 = 6;
const SECTOR: usize = 512;
const SECTORS: u64 = 2880;
const DMA_ADDRESS: u64 = 0x1000;
const UNTOUCHED: u8 = 0xaa;

#[derive(Default)]
struct DiskState {
    held: bool,
    waker: Option<Waker>,
    reads: Vec<u64>,
    writes: Vec<(u64, Vec<u8>)>,
}

/// A disk whose sector `n` reads as `n + 1` in every byte, and whose IOs can be
/// held back.
#[derive(Clone, Default)]
struct TestDisk(Arc<Mutex<DiskState>>);

impl TestDisk {
    fn hold(&self) {
        self.0.lock().held = true;
    }

    fn release(&self) {
        let waker = {
            let mut state = self.0.lock();
            state.held = false;
            state.waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    async fn wait(&self) {
        poll_fn(|cx| {
            let mut state = self.0.lock();
            if state.held {
                state.waker = Some(cx.waker().clone());
                Poll::Pending
            } else {
                Poll::Ready(())
            }
        })
        .await
    }

    fn reads(&self) -> Vec<u64> {
        self.0.lock().reads.clone()
    }

    fn writes(&self) -> Vec<(u64, Vec<u8>)> {
        self.0.lock().writes.clone()
    }
}

impl inspect::Inspect for TestDisk {
    fn inspect(&self, req: inspect::Request<'_>) {
        req.ignore();
    }
}

impl DiskIo for TestDisk {
    fn disk_type(&self) -> &str {
        "test"
    }

    fn sector_count(&self) -> u64 {
        SECTORS
    }

    fn sector_size(&self) -> u32 {
        SECTOR as u32
    }

    fn disk_id(&self) -> Option<[u8; 16]> {
        None
    }

    fn physical_sector_size(&self) -> u32 {
        SECTOR as u32
    }

    fn is_fua_respected(&self) -> bool {
        false
    }

    fn is_read_only(&self) -> bool {
        false
    }

    async fn unmap(&self, _: u64, _: u64, _: bool) -> Result<(), DiskError> {
        Ok(())
    }

    fn unmap_behavior(&self) -> UnmapBehavior {
        UnmapBehavior::Ignored
    }

    async fn read_vectored(
        &self,
        buffers: &RequestBuffers<'_>,
        sector: u64,
    ) -> Result<(), DiskError> {
        self.wait().await;
        self.0.lock().reads.push(sector);
        let data: Vec<u8> = (0..buffers.len())
            .map(|i| (sector as usize + i / SECTOR + 1) as u8)
            .collect();
        buffers.writer().write(&data)?;
        Ok(())
    }

    async fn write_vectored(
        &self,
        buffers: &RequestBuffers<'_>,
        sector: u64,
        _fua: bool,
    ) -> Result<(), DiskError> {
        self.wait().await;
        let mut data = vec![0; buffers.len()];
        buffers.reader().read(&mut data)?;
        self.0.lock().writes.push((sector, data));
        Ok(())
    }

    async fn sync_cache(&self) -> Result<(), DiskError> {
        Ok(())
    }
}

struct TestDma;

impl IsaDmaChannel for TestDma {
    fn check_transfer_size(&mut self) -> u16 {
        SECTOR as u16
    }

    fn request(&mut self, _direction: IsaDmaDirection) -> Option<IsaDmaBuffer> {
        Some(IsaDmaBuffer {
            address: DMA_ADDRESS,
            size: SECTOR,
        })
    }

    fn complete(&mut self) {}
}

struct Region {
    addr: Option<u16>,
    len: u16,
}

impl ControlPortIoIntercept for Region {
    fn region_name(&self) -> &str {
        "floppy"
    }

    fn map(&mut self, addr: u16) {
        self.addr = Some(addr);
    }

    fn unmap(&mut self) {
        self.addr = None;
    }

    fn addr(&self) -> Option<u16> {
        self.addr
    }

    fn len(&self) -> u16 {
        self.len
    }

    fn offset_of(&self, addr: u16) -> Option<u16> {
        addr.checked_sub(self.addr?).filter(|&o| o < self.len)
    }
}

struct Ports;

impl RegisterPortIoIntercept for Ports {
    fn new_io_region(&mut self, _name: &str, len: u16) -> Box<dyn ControlPortIoIntercept> {
        Box::new(Region { addr: None, len })
    }
}

struct Floppy {
    device: FloppyDiskController,
    disk: TestDisk,
    memory: GuestMemory,
    irq: Arc<TestLineInterruptTarget>,
}

impl Floppy {
    /// A controller that has been reset, and whose reset interrupts have been
    /// acknowledged.
    fn new() -> Self {
        let mut floppy = Self::new_in_reset();
        floppy.write(DOR, DOR_ENABLED);
        floppy.sense_reset_interrupts();
        floppy
    }

    fn new_in_reset() -> Self {
        let disk = TestDisk::default();
        let memory = GuestMemory::allocate(0x10000);
        memory.write_at(DMA_ADDRESS, &[UNTOUCHED; SECTOR]).unwrap();
        let irq = TestLineInterruptTarget::new_arc();
        let device = FloppyDiskController::new(
            memory.clone(),
            LineInterrupt::new_with_target("floppy", irq.clone(), IRQ),
            &mut Ports,
            BASE,
            DriveRibbon::from_vec(vec![Disk::new(disk.clone()).unwrap()]).unwrap(),
            Box::new(TestDma),
        )
        .unwrap();
        Self {
            device,
            disk,
            memory,
            irq,
        }
    }

    fn write(&mut self, port: u16, value: u8) {
        assert!(matches!(self.device.io_write(port, &[value]), IoResult::Ok));
    }

    fn read(&mut self, port: u16) -> u8 {
        let mut value = [0];
        assert!(matches!(
            self.device.io_read(port, &mut value),
            IoResult::Ok
        ));
        value[0]
    }

    fn command(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            self.write(DATA, byte);
        }
    }

    /// READ DATA of one sector of cylinder 0, head 0. `sector` counts from 1.
    fn read_sector(&mut self, sector: u8) {
        self.command(&[0xe6, 0, 0, 0, sector, 2, 18, 0x1b, 0xff]);
    }

    /// WRITE DATA of one sector of cylinder 0, head 0, from `data`.
    fn write_sector(&mut self, sector: u8, data: u8) {
        self.memory.write_at(DMA_ADDRESS, &[data; SECTOR]).unwrap();
        self.command(&[0xc5, 0, 0, 0, sector, 2, 18, 0x1b, 0xff]);
    }

    fn format_track(&mut self) {
        self.command(&[0x4d, 0, 2, 18, 0x54, 0xf6]);
    }

    fn result(&mut self) -> Vec<u8> {
        let mut result = Vec::new();
        while self.read(MSR) & (MSR_RQM | MSR_DIO) == (MSR_RQM | MSR_DIO) {
            result.push(self.read(DATA));
            assert!(result.len() <= 16);
        }
        result
    }

    fn sense_reset_interrupts(&mut self) {
        for drive in 0..4 {
            self.command(&[0x08]);
            assert_eq!(self.result(), [0xc0 | drive, 0]);
        }
    }

    fn poll(&mut self) {
        self.device
            .poll_device(&mut Context::from_waker(Waker::noop()));
    }

    fn irq(&self) -> bool {
        self.irq.is_high(IRQ)
    }

    fn ready(&mut self) -> bool {
        self.read(MSR) & MSR_RQM != 0
    }

    fn dma_buffer(&self) -> [u8; SECTOR] {
        let mut data = [0; SECTOR];
        self.memory.read_at(DMA_ADDRESS, &mut data).unwrap();
        data
    }

    /// Reads `sector` to completion and checks that it went to guest memory.
    fn assert_reads(&mut self, sector: u8) {
        self.read_sector(sector);
        self.poll();
        assert!(self.irq());
        assert_eq!(self.dma_buffer(), [sector; SECTOR]);
        let result = self.result();
        assert_eq!(result.len(), 7);
        // ST0 reports a normal termination.
        assert_eq!(result[0] & 0xc0, 0);
    }
}

#[test]
fn second_read_while_the_first_is_in_flight() {
    let mut floppy = Floppy::new();
    floppy.read_sector(1);
    floppy.read_sector(2);
    assert!(!floppy.ready());

    floppy.poll();
    assert!(floppy.irq());
    assert_eq!(floppy.dma_buffer(), [1; SECTOR]);
    assert_eq!(floppy.result().len(), 7);
    assert_eq!(floppy.disk.reads(), [0]);

    floppy.assert_reads(2);
}

#[test]
fn immediate_command_between_two_reads() {
    let mut floppy = Floppy::new();
    floppy.read_sector(1);
    // VERSION
    floppy.command(&[0x10]);
    floppy.read_sector(2);
    assert!(!floppy.ready());

    floppy.poll();
    assert_eq!(floppy.dma_buffer(), [1; SECTOR]);
    assert_eq!(floppy.result().len(), 7);
    assert_eq!(floppy.disk.reads(), [0]);
}

#[test]
fn second_write_while_the_first_is_in_flight() {
    let mut floppy = Floppy::new();
    floppy.write_sector(1, 0x11);
    floppy.write_sector(2, 0x22);
    floppy.poll();
    assert!(floppy.irq());
    assert_eq!(floppy.result().len(), 7);
    assert_eq!(floppy.disk.writes(), [(0, vec![0x11; SECTOR])]);
}

#[test]
fn second_format_while_the_first_is_in_flight() {
    let mut floppy = Floppy::new();
    floppy.format_track();
    floppy.format_track();
    floppy.poll();
    assert!(floppy.irq());
    assert_eq!(floppy.result().len(), 7);
    assert_eq!(floppy.disk.writes().len(), 1);
}

/// The guest resets the controller with a read in flight. It must see neither
/// the reset interrupt nor a ready controller until the read is over, and
/// nothing of the read afterwards.
fn reset_during_read(reset: impl FnOnce(&mut Floppy)) {
    let mut floppy = Floppy::new();
    floppy.disk.hold();
    floppy.read_sector(1);
    floppy.poll();

    reset(&mut floppy);
    assert!(!floppy.ready());
    assert!(!floppy.irq());
    // Ignored, as the controller is not ready.
    floppy.command(&[0x08]);
    floppy.poll();
    assert!(!floppy.ready());
    assert!(!floppy.irq());

    floppy.disk.release();
    floppy.poll();
    assert!(floppy.irq());
    assert_eq!(floppy.read(MSR), MSR_RQM);
    assert_eq!(floppy.dma_buffer(), [UNTOUCHED; SECTOR]);
    floppy.sense_reset_interrupts();

    floppy.assert_reads(2);
    assert_eq!(floppy.disk.reads(), [0, 1]);
}

#[test]
fn dor_reset_during_io() {
    reset_during_read(|floppy| {
        floppy.write(DOR, DOR_IN_RESET);
        floppy.write(DOR, DOR_ENABLED);
    });
}

#[test]
fn dsr_reset_during_io() {
    reset_during_read(|floppy| floppy.write(DSR, DSR_RESET));
}

#[test]
fn second_reset_during_io() {
    reset_during_read(|floppy| {
        floppy.write(DOR, DOR_IN_RESET);
        floppy.write(DOR, DOR_ENABLED);
        floppy.write(DSR, DSR_RESET);
        floppy.write(DOR, DOR_IN_RESET);
        floppy.write(DOR, DOR_ENABLED);
    });
}

#[test]
fn interrupt_gate_toggled_during_a_discarded_io() {
    reset_during_read(|floppy| {
        floppy.write(DOR, DOR_IN_RESET);
        floppy.write(DOR, DOR_ENABLED);
        floppy.write(DOR, DOR_ENABLED_DMA_OFF);
        floppy.write(DOR, DOR_ENABLED);
    });
}

#[test]
fn io_ends_while_the_guest_holds_the_controller_in_reset() {
    let mut floppy = Floppy::new();
    floppy.read_sector(1);
    floppy.write(DOR, DOR_IN_RESET);
    floppy.poll();
    assert!(!floppy.irq());

    floppy.write(DOR, DOR_ENABLED);
    assert!(floppy.irq());
    assert!(floppy.ready());
    assert_eq!(floppy.dma_buffer(), [UNTOUCHED; SECTOR]);
    floppy.sense_reset_interrupts();
    floppy.assert_reads(2);
}

#[test]
fn reset_during_write() {
    let mut floppy = Floppy::new();
    floppy.write_sector(1, 0x11);
    floppy.write(DOR, DOR_IN_RESET);
    floppy.write(DOR, DOR_ENABLED);
    assert!(!floppy.ready());

    floppy.poll();
    assert!(floppy.irq());
    floppy.sense_reset_interrupts();
    // The write was already under way, so it still reaches the disk.
    assert_eq!(floppy.disk.writes(), [(0, vec![0x11; SECTOR])]);
}

#[async_test]
async fn vm_reset_waits_for_the_io() {
    let mut floppy = Floppy::new();
    floppy.disk.hold();
    floppy.read_sector(1);
    floppy.poll();

    {
        // The reset drives the IO itself: nothing polls the device here.
        let disk = floppy.disk.clone();
        let mut reset = pin!(ChangeDeviceState::reset(&mut floppy.device));
        let waiting = poll_fn(|cx| Poll::Ready(reset.as_mut().poll(cx).is_pending())).await;
        assert!(waiting);
        disk.release();
        reset.await;
    }

    // The reset leaves the controller held in reset, with nothing pending.
    assert!(!floppy.irq());
    assert_eq!(floppy.dma_buffer(), [UNTOUCHED; SECTOR]);
    floppy.write(DOR, DOR_ENABLED);
    assert!(floppy.ready());
    floppy.sense_reset_interrupts();
    floppy.assert_reads(2);
}

#[async_test]
async fn vm_reset_after_a_guest_reset_during_io() {
    let mut floppy = Floppy::new();
    floppy.read_sector(1);
    floppy.write(DOR, DOR_IN_RESET);
    floppy.write(DOR, DOR_ENABLED);

    ChangeDeviceState::reset(&mut floppy.device).await;
    assert!(!floppy.irq());
    floppy.write(DOR, DOR_ENABLED);
    floppy.sense_reset_interrupts();
    floppy.assert_reads(2);
}

#[test]
fn save_during_a_discarded_io() {
    let mut floppy = Floppy::new();
    floppy.disk.hold();
    floppy.read_sector(1);
    floppy.write(DOR, DOR_IN_RESET);
    floppy.write(DOR, DOR_ENABLED);
    let saved = floppy.device.save().unwrap();

    let mut restored = Floppy::new_in_reset();
    restored.device.restore(saved).unwrap();
    assert!(restored.irq());
    assert!(restored.ready());
    restored.sense_reset_interrupts();
    restored.assert_reads(2);

    // Saving left the running controller waiting for its IO.
    assert!(!floppy.ready());
    assert!(!floppy.irq());
}

#[test]
fn command_longer_than_the_fifo() {
    let mut floppy = Floppy::new();
    // RESTORE takes 16 parameter bytes, one more than fits.
    floppy.command(&[0x4e]);
    floppy.command(&[0; 16]);
    assert_eq!(floppy.result(), [0x80]);

    // VERSION
    floppy.command(&[0x10]);
    assert_eq!(floppy.result(), [0x90]);
}
