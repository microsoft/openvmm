// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Integration tests for the virtio-vsock device.
//!
//! These tests construct a full `VirtioVsockDevice` with guest memory, real
//! virtio queues, and Unix domain socket listeners — then drive the vsock
//! handshake and data transfer through the descriptor rings, just as a guest
//! driver would.

use crate::VirtioVsockDevice;
use crate::saved_state::SavedConnection;
use crate::saved_state::SavedState;
use crate::spec::*;
use core::panic;
use futures::AsyncReadExt;
use futures::AsyncWriteExt;
use guestmem::GuestMemory;
use guestmem::GuestMemoryAccess;
use guestmem::GuestMemoryBackingError;
use mesh::CancelContext;
use mesh::CancelReason;
use pal_async::DefaultDriver;
use pal_async::async_test;
use pal_async::socket::PolledSocket;
use pal_async::wait::PolledWait;
use pal_event::Event;
use sparse_mmap::SparseMapping;
use std::collections::HashMap;
use std::future::poll_fn;
use std::io::Read;
use std::io::Write;
use std::net::Shutdown;
use std::path::PathBuf;
use std::ptr::NonNull;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;
use std::thread;
use std::time::Duration;
use std::vec;
use test_with_tracing::test;
use unix_socket::UnixListener;
use virtio::QueueResources;
use virtio::VirtioDevice;
use virtio::queue::QueueParams;
use virtio::queue::QueueState;
use virtio::spec::VirtioDeviceFeatures;
use virtio::spec::queue::DescriptorFlags;
use virtio::test_helpers::init_avail_ring;
use virtio::test_helpers::init_used_ring;
use virtio::test_helpers::make_available;
use virtio::test_helpers::read_used;
use virtio::test_helpers::wait_for_used;
use virtio::test_helpers::write_descriptor;
use vmcore::interrupt::Interrupt;
use vmcore::save_restore::SavedStateBlob;
use vmcore::vm_task::SingleDriverBackend;
use vmcore::vm_task::VmTaskDriverSource;
use zerocopy::FromBytes;
use zerocopy::IntoBytes;

// --- Constants ---

const QUEUE_SIZE: u16 = 256;
const GUEST_CID: u64 = 3;

// Memory layout for three virtqueues (rx=0, tx=1, event=2).
// Each queue has a descriptor table, avail ring, and used ring.
const RX_DESC_ADDR: u64 = 0x0000;
const RX_AVAIL_ADDR: u64 = 0x1000;
const RX_USED_ADDR: u64 = 0x2000;

const TX_DESC_ADDR: u64 = 0x3000;
const TX_AVAIL_ADDR: u64 = 0x4000;
const TX_USED_ADDR: u64 = 0x5000;

const EVENT_DESC_ADDR: u64 = 0x6000;
const EVENT_AVAIL_ADDR: u64 = 0x7000;
const EVENT_USED_ADDR: u64 = 0x8000;

// Data area for packet headers and payloads
const DATA_BASE: u64 = 0x10000;
const TOTAL_MEM_SIZE: usize = 0x100000;

// The vsock header is 44 bytes.
const HDR_SIZE: u32 = VSOCK_HEADER_SIZE as u32;

// Default buffer allocation advertised by the guest.
const GUEST_BUF_ALLOC: u32 = 65536;

/// Yield execution to the async executor, allowing spawned tasks to run.
async fn yield_now() {
    let mut yielded = false;
    poll_fn(|cx| {
        if !yielded {
            cx.waker().wake_by_ref();
            yielded = true;
            std::task::Poll::Pending
        } else {
            std::task::Poll::Ready(())
        }
    })
    .await
}

#[derive(Default)]
struct MemoryFault {
    read: AtomicU64,
    write: AtomicU64,
    preemptive_locks: AtomicUsize,
    exports: AtomicUsize,
}

struct FaultMemory {
    memory: GuestMemory,
    fault: Arc<MemoryFault>,
}

// SAFETY: This test backing has no exposed mapping. All accesses are checked
// and copied through the allocated GuestMemory owned by the backing.
unsafe impl GuestMemoryAccess for FaultMemory {
    fn mapping(&self) -> Option<NonNull<u8>> {
        None
    }

    fn max_address(&self) -> u64 {
        TOTAL_MEM_SIZE as u64
    }

    fn subrange(
        &self,
        _offset: u64,
        _len: u64,
        allow_preemptive_locking: bool,
    ) -> Result<Option<GuestMemory>, GuestMemoryBackingError> {
        if allow_preemptive_locking {
            self.fault.preemptive_locks.fetch_add(1, Ordering::SeqCst);
        }
        Ok(None)
    }

    unsafe fn read_fallback(
        &self,
        address: u64,
        dest: *mut u8,
        len: usize,
    ) -> Result<(), GuestMemoryBackingError> {
        if self.fault.read.load(Ordering::SeqCst) == address {
            return Err(GuestMemoryBackingError::other(
                address,
                std::io::Error::other("injected read fault"),
            ));
        }
        // SAFETY: The caller supplies a valid destination for this copy.
        let dest = unsafe { std::slice::from_raw_parts_mut(dest, len) };
        self.memory
            .read_at(address, dest)
            .map_err(|err| GuestMemoryBackingError::other(address, err))
    }

    unsafe fn write_fallback(
        &self,
        address: u64,
        src: *const u8,
        len: usize,
    ) -> Result<(), GuestMemoryBackingError> {
        if self.fault.write.load(Ordering::SeqCst) == address {
            return Err(GuestMemoryBackingError::other(
                address,
                std::io::Error::other("injected write fault"),
            ));
        }
        // SAFETY: The caller supplies a valid source for this copy.
        let src = unsafe { std::slice::from_raw_parts(src, len) };
        self.memory
            .write_at(address, src)
            .map_err(|err| GuestMemoryBackingError::other(address, err))
    }

    fn expose_va(&self, _address: u64, _len: u64) -> Result<(), GuestMemoryBackingError> {
        self.fault.exports.fetch_add(1, Ordering::SeqCst);
        panic!("unmapped vsock must not export guest virtual addresses")
    }

    fn lock_kernel_gpns(&self, _gpns: &[u64]) -> Result<bool, GuestMemoryBackingError> {
        self.fault.exports.fetch_add(1, Ordering::SeqCst);
        panic!("unmapped vsock must not lock guest pages")
    }
}

// --- Test Harness ---

fn socket_path(dir: &tempfile::TempDir, name: &str) -> PathBuf {
    let path = dir.path().join(name);
    // Relative paths keep Unix sockets usable in deeply nested workspaces.
    let cwd = std::env::current_dir().unwrap();
    path.strip_prefix(cwd).unwrap_or(&path).to_owned()
}

struct TestHarness {
    device: VirtioVsockDevice,
    mem: GuestMemory,
    driver: DefaultDriver,
    // Per-queue kick events (guest -> device notifications)
    rx_queue_event: Event,
    tx_queue_event: Event,
    event_queue_event: Event,
    // Per-queue interrupt events (device -> guest notifications)
    rx_interrupt_event: Event,
    tx_interrupt_event: Event,
    event_interrupt_event: Event,
    features: VirtioDeviceFeatures,
    // Track avail/used indices per queue
    rx_avail_idx: u16,
    rx_used_idx: u16,
    tx_avail_idx: u16,
    tx_used_idx: u16,
    event_avail_idx: u16,
    event_used_idx: u16,
    // Descriptor index allocators per queue
    next_rx_desc: u16,
    next_tx_desc: u16,
    next_event_desc: u16,
    event_buffers: HashMap<u16, u64>,
    next_data_offset: u64,
    // Temporary directory for socket files
    _tmp_dir: tempfile::TempDir,
    host_listener_path: PathBuf,
    generation: usize,
}

impl TestHarness {
    fn with_memory_mode(mut self, mode: TestMemoryMode) -> Self {
        match mode {
            TestMemoryMode::Mapped => {}
            TestMemoryMode::NonLockable => {
                self.mem = GuestMemory::new(
                    "nonlockable vsock test",
                    crate::tests::NonLockableMemory(self.mem),
                );
            }
        }
        self
    }

    fn with_fault_memory(mut self) -> (Self, Arc<MemoryFault>) {
        let fault = Arc::new(MemoryFault {
            read: AtomicU64::new(u64::MAX),
            write: AtomicU64::new(u64::MAX),
            ..Default::default()
        });
        self.mem = GuestMemory::new(
            "vsock fault test",
            FaultMemory {
                memory: self.mem,
                fault: fault.clone(),
            },
        );
        (self, fault)
    }

    async fn start_queue(
        &mut self,
        index: u16,
        initial_state: Option<QueueState>,
    ) -> anyhow::Result<()> {
        let resources = self.queue_resources(index as usize);
        self.device
            .start_queue(index, resources, &self.features, initial_state)
            .await
    }

    fn reset_rings(&mut self) {
        for (avail, used) in [
            (RX_AVAIL_ADDR, RX_USED_ADDR),
            (TX_AVAIL_ADDR, TX_USED_ADDR),
            (EVENT_AVAIL_ADDR, EVENT_USED_ADDR),
        ] {
            init_avail_ring(&self.mem, avail);
            init_used_ring(&self.mem, used);
        }
        self.rx_avail_idx = 0;
        self.rx_used_idx = 0;
        self.tx_avail_idx = 0;
        self.tx_used_idx = 0;
        self.event_avail_idx = 0;
        self.event_used_idx = 0;
        self.next_rx_desc = 0;
        self.next_tx_desc = 0;
        self.next_event_desc = 0;
        self.event_buffers.clear();
        self.next_data_offset = DATA_BASE;
    }

    async fn verify_fresh_reset(&mut self, listener: &mut PolledSocket<UnixListener>, port: u32) {
        use futures::AsyncReadExt;

        self.device.reset().await;
        self.reset_rings();
        self.start_queue(0, None).await.unwrap();
        self.start_queue(1, None).await.unwrap();
        self.start_queue(2, None).await.unwrap();
        let stream = self.connect_guest_to_host(listener, 1024, port).await;
        let mut stream = PolledSocket::new(&self.driver, stream).unwrap();
        let data = b"fresh stream";
        self.post_tx_packet(
            &self.guest_header(1024, port, Operation::RW, data.len() as u32, 0),
            data,
        );
        self.wait_for_tx_used().await;
        let mut received = [0; 12];
        CancelContext::new()
            .with_timeout(Duration::from_secs(5))
            .until_cancelled(stream.read_exact(&mut received))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&received, data);
        assert_eq!(
            virtio::test_helpers::read_used_idx(&self.mem, TX_USED_ADDR),
            2
        );
        for index in 0..3 {
            self.device.stop_queue(index).await.unwrap();
        }
    }

    /// Create a harness with a Unix listener at the expected socket path for the
    /// given port, plus a separate listener for host-initiated connections.
    fn new(driver: &DefaultDriver, tmp_dir: tempfile::TempDir) -> Self {
        Self::with_memory(driver, tmp_dir, GuestMemory::allocate(TOTAL_MEM_SIZE))
    }

    fn with_memory(driver: &DefaultDriver, tmp_dir: tempfile::TempDir, mem: GuestMemory) -> Self {
        // Initialize all three queue ring structures.
        init_avail_ring(&mem, RX_AVAIL_ADDR);
        init_used_ring(&mem, RX_USED_ADDR);
        init_avail_ring(&mem, TX_AVAIL_ADDR);
        init_used_ring(&mem, TX_USED_ADDR);
        init_avail_ring(&mem, EVENT_AVAIL_ADDR);
        init_used_ring(&mem, EVENT_USED_ADDR);

        let driver_source = VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone()));

        // Create the host-initiated connection listener (not used by most tests,
        // but required by the constructor).
        let host_listener_path = socket_path(&tmp_dir, "host_listener.sock");
        let host_listener = UnixListener::bind(&host_listener_path).expect("bind host listener");

        let base_path = socket_path(&tmp_dir, "vsock");
        let device = VirtioVsockDevice::new(&driver_source, GUEST_CID, base_path, host_listener)
            .expect("create vsock device");

        let rx_queue_event = Event::new();
        let tx_queue_event = Event::new();
        let event_queue_event = Event::new();
        let rx_interrupt_event = Event::new();
        let tx_interrupt_event = Event::new();
        let event_interrupt_event = Event::new();

        Self {
            device,
            mem,
            driver: driver.clone(),
            rx_queue_event,
            tx_queue_event,
            event_queue_event,
            rx_interrupt_event,
            tx_interrupt_event,
            event_interrupt_event,
            features: VirtioDeviceFeatures::new(),
            rx_avail_idx: 0,
            rx_used_idx: 0,
            tx_avail_idx: 0,
            tx_used_idx: 0,
            event_avail_idx: 0,
            event_used_idx: 0,
            next_rx_desc: 0,
            next_tx_desc: 0,
            next_event_desc: 0,
            event_buffers: HashMap::new(),
            next_data_offset: DATA_BASE,
            _tmp_dir: tmp_dir,
            host_listener_path,
            generation: 0,
        }
    }

    /// Enable the device by starting all three queues.
    async fn enable(&mut self) {
        self.start_queues([None; 3]).await;
    }

    async fn start_queues(&mut self, states: [Option<QueueState>; 3]) {
        if self.device.pending_restore.is_some() {
            self.device.finish_restore().await;
        }
        for (index, state) in states.into_iter().enumerate() {
            self.start_queue(index as u16, state).await.unwrap();
        }
    }

    fn queue_resources(&self, index: usize) -> QueueResources {
        let (desc_addr, avail_addr, used_addr, kick, interrupt) = match index {
            0 => (
                RX_DESC_ADDR,
                RX_AVAIL_ADDR,
                RX_USED_ADDR,
                &self.rx_queue_event,
                &self.rx_interrupt_event,
            ),
            1 => (
                TX_DESC_ADDR,
                TX_AVAIL_ADDR,
                TX_USED_ADDR,
                &self.tx_queue_event,
                &self.tx_interrupt_event,
            ),
            2 => (
                EVENT_DESC_ADDR,
                EVENT_AVAIL_ADDR,
                EVENT_USED_ADDR,
                &self.event_queue_event,
                &self.event_interrupt_event,
            ),
            _ => panic!("invalid test queue index"),
        };
        QueueResources {
            params: QueueParams {
                size: QUEUE_SIZE,
                enable: true,
                desc_addr,
                avail_addr,
                used_addr,
            },
            notify: Interrupt::from_event(interrupt.clone()),
            event: kick.clone(),
            guest_memory: self.mem.clone(),
        }
    }

    async fn stop_queues(&mut self) -> [Option<QueueState>; 3] {
        let mut states = [None; 3];
        for (index, state) in states.iter_mut().enumerate() {
            *state = self.device.stop_queue(index as u16).await;
        }
        states
    }

    async fn snapshot(&mut self) -> (SavedStateBlob, [Option<QueueState>; 3]) {
        let queues = self.stop_queues().await;
        let state = self.device.save_device_state().await.unwrap().unwrap();
        let encoded = mesh::payload::encode(state);
        (mesh::payload::decode(&encoded).unwrap(), queues)
    }

    fn recreate_device(&mut self) {
        assert!(self.device.queues_stopped());
        self.generation += 1;
        self.host_listener_path = self
            ._tmp_dir
            .path()
            .join(format!("host_listener_{}.sock", self.generation));
        let driver_source = VmTaskDriverSource::new(SingleDriverBackend::new(self.driver.clone()));
        self.device = VirtioVsockDevice::new(
            &driver_source,
            GUEST_CID,
            self._tmp_dir.path().join("vsock"),
            UnixListener::bind(&self.host_listener_path).unwrap(),
        )
        .unwrap();
    }

    fn assert_reset(&self, gpa: u64, host_port: u32, guest_port: u32) {
        let header = self.read_header(gpa);
        assert_eq!(header.operation(), Operation::RST);
        assert_eq!({ header.src_cid }, VSOCK_CID_HOST);
        assert_eq!({ header.dst_cid }, GUEST_CID);
        assert_eq!({ header.src_port }, host_port);
        assert_eq!({ header.dst_port }, guest_port);
        assert_eq!(header.socket_type(), SocketType::STREAM);
        assert_eq!({ header.len }, 0);
        assert_eq!({ header.buf_alloc }, 0);
        assert_eq!({ header.fwd_cnt }, 0);
    }

    async fn exchange(
        &mut self,
        stream: &mut PolledSocket<unix_socket::UnixStream>,
        guest_port: u32,
        host_port: u32,
        payload: &[u8],
    ) {
        CancelContext::new()
            .with_timeout(Duration::from_secs(5))
            .until_cancelled(async {
                let header = self.guest_header(
                    guest_port,
                    host_port,
                    Operation::RW,
                    payload.len() as u32,
                    0,
                );
                self.post_tx_packet(&header, payload);
                self.wait_for_tx_used().await;
                let mut received = vec![0; payload.len()];
                stream.read_exact(&mut received).await.unwrap();
                assert_eq!(received, payload);

                stream.write_all(payload).await.unwrap();
                loop {
                    let (_, gpa) = self.post_rx_buffer(HDR_SIZE + payload.len() as u32);
                    self.wait_for_rx_used().await;
                    let header = self.read_header(gpa);
                    if header.operation() == Operation::RW {
                        assert_eq!(self.read_rx_data(gpa, header.len), payload);
                        break;
                    }
                    assert_eq!(header.operation(), Operation::CREDIT_UPDATE);
                }
            })
            .await
            .expect("timed out exchanging data");
    }

    /// Allocate a data region in guest memory and return its GPA.
    fn alloc_data(&mut self, size: u32) -> u64 {
        let gpa = self.next_data_offset;
        self.next_data_offset += size as u64;
        assert!(
            self.next_data_offset <= TOTAL_MEM_SIZE as u64,
            "ran out of test memory"
        );
        gpa
    }

    /// Build a vsock header for a guest-originated packet.
    fn guest_header(
        &self,
        src_port: u32,
        dst_port: u32,
        op: Operation,
        len: u32,
        flags: u32,
    ) -> VsockHeader {
        VsockHeader {
            src_cid: GUEST_CID,
            dst_cid: VSOCK_CID_HOST,
            src_port,
            dst_port,
            len,
            socket_type: SocketType::STREAM.0,
            op: op.0,
            flags,
            buf_alloc: GUEST_BUF_ALLOC,
            fwd_cnt: 0,
        }
    }

    /// Post a vsock packet on the tx queue (guest -> host).
    ///
    /// The packet consists of a single descriptor containing the header
    /// followed by optional data payload. Returns the descriptor index used.
    fn post_tx_packet(&mut self, header: &VsockHeader, data: &[u8]) -> u16 {
        let desc_idx = self.next_tx_desc;
        self.next_tx_desc = (self.next_tx_desc + 1) % QUEUE_SIZE;

        let total_len = HDR_SIZE + data.len() as u32;
        let gpa = self.alloc_data(total_len);

        // Write header
        self.mem.write_at(gpa, header.as_bytes()).unwrap();
        // Write data payload after the header
        if !data.is_empty() {
            self.mem.write_at(gpa + HDR_SIZE as u64, data).unwrap();
        }

        // Single readable descriptor
        let flags = DescriptorFlags::new();
        write_descriptor(&self.mem, TX_DESC_ADDR, desc_idx, gpa, total_len, flags, 0);

        make_available(
            &self.mem,
            TX_AVAIL_ADDR,
            QUEUE_SIZE,
            desc_idx,
            &mut self.tx_avail_idx,
        );
        self.tx_queue_event.signal();

        desc_idx
    }

    /// Post a buffer on the rx queue for the device to fill (host -> guest).
    ///
    /// The buffer is a single writable descriptor with space for header + data.
    /// Returns (descriptor index, GPA of the buffer).
    fn post_rx_buffer(&mut self, buf_size: u32) -> (u16, u64) {
        let desc_idx = self.next_rx_desc;
        self.next_rx_desc = (self.next_rx_desc + 1) % QUEUE_SIZE;

        let gpa = self.alloc_data(buf_size);
        // Zero the buffer
        let zeroes = vec![0u8; buf_size as usize];
        self.mem.write_at(gpa, &zeroes).unwrap();

        // Single writable descriptor
        let flags = DescriptorFlags::new().with_write(true);
        write_descriptor(&self.mem, RX_DESC_ADDR, desc_idx, gpa, buf_size, flags, 0);

        make_available(
            &self.mem,
            RX_AVAIL_ADDR,
            QUEUE_SIZE,
            desc_idx,
            &mut self.rx_avail_idx,
        );
        self.rx_queue_event.signal();

        (desc_idx, gpa)
    }

    fn post_event_buffer(&mut self, size: u32) -> (u16, u64) {
        let descriptor = self.next_event_desc;
        self.next_event_desc = (descriptor + 1) % QUEUE_SIZE;
        let gpa = self.alloc_data(size);
        self.mem.write_at(gpa, &vec![0xff; size as usize]).unwrap();
        write_descriptor(
            &self.mem,
            EVENT_DESC_ADDR,
            descriptor,
            gpa,
            size,
            DescriptorFlags::new().with_write(true),
            0,
        );
        self.event_buffers.insert(descriptor, gpa);
        self.replenish_event(descriptor);
        (descriptor, gpa)
    }

    fn replenish_event(&mut self, descriptor: u16) {
        let previous = self.event_avail_idx;
        make_available(
            &self.mem,
            EVENT_AVAIL_ADDR,
            QUEUE_SIZE,
            descriptor,
            &mut self.event_avail_idx,
        );
        let notify = if self.features.ring_event_idx() {
            let event = u16::from_le(
                self.mem
                    .read_plain::<u16>(EVENT_USED_ADDR + 4 + 8 * u64::from(QUEUE_SIZE))
                    .unwrap(),
            );
            self.event_avail_idx.wrapping_sub(event).wrapping_sub(1)
                < self.event_avail_idx.wrapping_sub(previous)
        } else {
            true
        };
        if notify {
            self.event_queue_event.signal();
        }
    }

    async fn wait_for_event_used(&mut self) -> (u16, u32) {
        let used = wait_for_used(
            &self.driver,
            &self.event_interrupt_event,
            &self.mem,
            EVENT_USED_ADDR,
            QUEUE_SIZE,
            &mut self.event_used_idx,
        )
        .await;
        if self.features.ring_event_idx() {
            self.mem
                .write_at(
                    EVENT_AVAIL_ADDR + 4 + 2 * u64::from(QUEUE_SIZE),
                    &self.event_used_idx.to_le_bytes(),
                )
                .unwrap();
        }
        used
    }

    async fn acknowledge_transport_reset(&mut self) {
        if self.event_avail_idx == self.event_used_idx {
            self.post_event_buffer(size_of::<VsockEvent>() as u32);
        }
        let (descriptor, length) = self.wait_for_event_used().await;
        assert_eq!(length, size_of::<VsockEvent>() as u32);
        assert_eq!(
            self.mem
                .read_plain::<u32>(self.event_buffers[&descriptor])
                .unwrap(),
            u32::from(crate::spec::Event::TRANSPORT_RESET.0).to_le(),
        );
        self.replenish_event(descriptor);
    }

    fn queue_resets(&mut self, count: usize) {
        for index in 0..count {
            self.device
                .worker
                .task_mut()
                .queue_pending(crate::PendingFutures::reset(
                    crate::connections::ConnectionKey {
                        local_port: 5000,
                        peer_port: 10000 + index as u32,
                    },
                ))
                .unwrap();
        }
    }

    /// Wait for the tx queue to consume a descriptor (used ring entry).
    async fn wait_for_tx_used(&mut self) -> (u16, u32) {
        wait_for_used(
            &self.driver,
            &self.tx_interrupt_event,
            &self.mem,
            TX_USED_ADDR,
            QUEUE_SIZE,
            &mut self.tx_used_idx,
        )
        .await
    }

    /// Wait for the rx queue to produce a response (used ring entry), or fail if it times out.
    async fn wait_for_rx_used(&mut self) -> (u16, u32) {
        wait_for_used(
            &self.driver,
            &self.rx_interrupt_event,
            &self.mem,
            RX_USED_ADDR,
            QUEUE_SIZE,
            &mut self.rx_used_idx,
        )
        .await
    }

    /// Wait for the rx queue to produce a response with a custom timeout, allowing the caller to
    /// handle the timeout error if desired.
    async fn wait_for_rx_used_timeout(
        &mut self,
        timeout: Duration,
    ) -> Result<(u16, u32), CancelReason> {
        let mut wait = PolledWait::new(&self.driver, self.rx_interrupt_event.clone()).unwrap();
        CancelContext::new()
            .with_timeout(timeout)
            .until_cancelled(async {
                loop {
                    if let Some(entry) =
                        read_used(&self.mem, RX_USED_ADDR, QUEUE_SIZE, &mut self.rx_used_idx)
                    {
                        return entry;
                    }
                    wait.wait().await.unwrap();
                }
            })
            .await
    }

    /// Read a VsockHeader from a guest memory address.
    fn read_header(&self, gpa: u64) -> VsockHeader {
        let mut buf = [0u8; VSOCK_HEADER_SIZE];
        self.mem.read_at(gpa, &mut buf).unwrap();
        *VsockHeader::ref_from_bytes(&buf).unwrap()
    }

    /// Read data bytes following a VsockHeader at the given GPA.
    fn read_rx_data(&self, gpa: u64, len: u32) -> Vec<u8> {
        let mut buf = vec![0u8; len as usize];
        self.mem.read_at(gpa + HDR_SIZE as u64, &mut buf).unwrap();
        buf
    }

    /// Create a Unix listener at the path the relay will use for a given port.
    fn create_port_listener(&self, port: u32) -> PolledSocket<UnixListener> {
        let socket_path = socket_path(&self._tmp_dir, &format!("vsock_{port}"));
        let listener = UnixListener::bind(&socket_path).expect("bind port listener");
        PolledSocket::new(&self.driver, listener).unwrap()
    }

    /// Perform a full guest-initiated connection handshake.
    ///
    /// 1. Post rx buffers for the RESPONSE
    /// 2. Send REQUEST on tx queue
    /// 3. Accept the connection on the host listener (async, non-blocking)
    /// 4. Wait for tx to be consumed and rx RESPONSE to arrive
    ///
    /// Returns the accepted host-side stream.
    async fn connect_guest_to_host(
        &mut self,
        listener: &mut PolledSocket<UnixListener>,
        guest_port: u32,
        host_port: u32,
    ) -> unix_socket::UnixStream {
        // Post an rx buffer for the response.
        let (_rx_desc, rx_gpa) = self.post_rx_buffer(HDR_SIZE + 1024);

        // Send the connection request.
        let header = self.guest_header(guest_port, host_port, Operation::REQUEST, 0, 0);
        self.post_tx_packet(&header, &[]);

        // Accept the connection on the host side using async polling so the
        // device worker can make progress on the same async executor.
        let (stream, _) = CancelContext::new()
            .with_timeout(Duration::from_secs(5))
            .until_cancelled(listener.accept())
            .await
            .expect("timed out waiting for host accept")
            .expect("accept failed");

        // Wait for tx consumed.
        let (_tx_id, _tx_len) = self.wait_for_tx_used().await;

        // Wait for the RESPONSE on the rx queue.
        let (_rx_id, rx_len) = self.wait_for_rx_used().await;
        assert!(rx_len >= HDR_SIZE);

        let resp_hdr = self.read_header(rx_gpa);
        let op = resp_hdr.op;
        let src_port = resp_hdr.src_port;
        let dst_port = resp_hdr.dst_port;
        let dst_cid = resp_hdr.dst_cid;
        assert_eq!(Operation(op), Operation::RESPONSE);
        assert_eq!(src_port, host_port);
        assert_eq!(dst_port, guest_port);
        assert_eq!(dst_cid, GUEST_CID);

        stream
    }
}

// --- Tests ---

#[async_test]
async fn vsock_pause_resume_and_save_continue_preserve_streams(driver: DefaultDriver) {
    let mut harness = TestHarness::new(&driver, tempfile::tempdir().unwrap());
    let mut listener = harness.create_port_listener(5000);
    harness.post_event_buffer(4);
    harness.enable().await;
    let stream = harness
        .connect_guest_to_host(&mut listener, 1024, 5000)
        .await;
    let mut stream = PolledSocket::new(&driver, stream).unwrap();

    assert!(harness.device.save_device_state().await.is_err());
    harness
        .exchange(&mut stream, 1024, 5000, b"before pause")
        .await;
    for capture in [false, true] {
        let queues = harness.device.pause().await.unwrap();
        assert!(queues.iter().all(Option::is_some));
        assert!(
            harness.device.worker.has_state(),
            "pause must retain queues"
        );
        assert_eq!(harness.device.pause().await.unwrap(), queues);
        if capture {
            let state = harness.device.save_device_state().await.unwrap().unwrap();
            let state = state.parse::<SavedState>().unwrap();
            assert!(state.connections_to_reset.is_empty());
            assert_eq!(state.pending_event_ack, None);
        }
        harness.device.resume().await;
        harness
            .exchange(&mut stream, 1024, 5000, b"same live stream")
            .await;
        assert!(
            read_used(
                &harness.mem,
                EVENT_USED_ADDR,
                QUEUE_SIZE,
                &mut harness.event_used_idx
            )
            .is_none()
        );
    }
}

#[async_test]
async fn vsock_lifecycle_inactive_pause_can_be_saved(driver: DefaultDriver) {
    let mut harness = TestHarness::new(&driver, tempfile::tempdir().unwrap());
    assert_eq!(harness.device.pause().await.unwrap(), vec![None; 3]);
    let saved = harness
        .device
        .save_device_state()
        .await
        .unwrap()
        .unwrap()
        .parse::<SavedState>()
        .unwrap();
    assert_eq!(saved.guest_cid, GUEST_CID);
    assert!(saved.connections_to_reset.is_empty());
    assert_eq!(saved.pending_event_ack, None);
    harness.device.resume().await;
    assert!(!harness.device.worker.is_running());
    assert!(!harness.device.worker.has_state());
}

#[async_test]
async fn vsock_lifecycle_stages_metadata_until_activation(driver: DefaultDriver) {
    let mut harness = TestHarness::new(&driver, tempfile::tempdir().unwrap());
    let mut listener = harness.create_port_listener(5000);
    harness.enable().await;
    let stream = harness
        .connect_guest_to_host(&mut listener, 1024, 5000)
        .await;
    let mut stream = PolledSocket::new(&driver, stream).unwrap();
    harness.post_event_buffer(4);
    let queues: [Option<QueueState>; 3] = harness.device.pause().await.unwrap().try_into().unwrap();
    assert!(harness.device.worker.has_state());
    let saved = harness.device.save_device_state().await.unwrap().unwrap();
    let encoded = mesh::payload::encode(saved);
    let restored = mesh::payload::decode(&encoded).unwrap();
    harness
        .device
        .restore_device_state(Some(restored))
        .await
        .unwrap();
    assert!(harness.device.pending_restore.is_some());
    assert!(
        harness.device.worker.has_state(),
        "staging must not discard old runtime"
    );
    let mut byte = [0];
    assert!(futures::FutureExt::now_or_never(stream.read(&mut byte)).is_none());
    assert_eq!(
        mesh::payload::encode(harness.device.save_device_state().await.unwrap().unwrap()),
        encoded,
        "re-save before activation must preserve staged metadata",
    );
    for (index, state) in queues.iter().enumerate() {
        let resources = harness.queue_resources(index);
        assert_eq!(
            harness
                .device
                .restore_queue(index as u16, resources, &harness.features, state.unwrap())
                .unwrap(),
            state.unwrap(),
        );
    }
    assert!(
        read_used(
            &harness.mem,
            EVENT_USED_ADDR,
            QUEUE_SIZE,
            &mut harness.event_used_idx
        )
        .is_none(),
        "reconstructing queues must not publish the transport reset",
    );
    harness.start_queues(queues).await;
    assert!(harness.device.pending_restore.is_none());
    harness.acknowledge_transport_reset().await;
    let (_, gpa) = harness.post_rx_buffer(HDR_SIZE);
    harness.wait_for_rx_used().await;
    harness.assert_reset(gpa, 5000, 1024);
    let closed = CancelContext::new()
        .with_timeout(Duration::from_secs(5))
        .until_cancelled(stream.read(&mut byte))
        .await
        .unwrap();
    assert!(matches!(closed, Ok(0) | Err(_)));
    let stream = harness
        .connect_guest_to_host(&mut listener, 1024, 5000)
        .await;
    let mut stream = PolledSocket::new(&driver, stream).unwrap();
    harness
        .exchange(&mut stream, 1024, 5000, b"activated restored metadata")
        .await;
}

#[async_test]
async fn vsock_lifecycle_reset_discards_staged_event(driver: DefaultDriver) {
    let mut harness = TestHarness::new(&driver, tempfile::tempdir().unwrap());
    let mut listener = harness.create_port_listener(5000);
    let mut state = reset_state(1).parse::<SavedState>().unwrap();
    state.pending_event_ack = Some(7);
    harness
        .device
        .restore_device_state(Some(SavedStateBlob::new(state)))
        .await
        .unwrap();
    let saved = harness
        .device
        .save_device_state()
        .await
        .unwrap()
        .unwrap()
        .parse::<SavedState>()
        .unwrap();
    assert_eq!(saved.pending_event_ack, Some(7));
    assert_eq!(saved.connections_to_reset.len(), 1);
    harness.device.reset().await;
    assert!(harness.device.pending_restore.is_none());
    let saved = harness
        .device
        .save_device_state()
        .await
        .unwrap()
        .unwrap()
        .parse::<SavedState>()
        .unwrap();
    assert!(saved.connections_to_reset.is_empty());
    assert_eq!(saved.pending_event_ack, None);
    harness.post_event_buffer(4);
    harness.enable().await;
    let stream = harness
        .connect_guest_to_host(&mut listener, 1024, 5000)
        .await;
    let mut stream = PolledSocket::new(&driver, stream).unwrap();
    harness
        .exchange(&mut stream, 1024, 5000, b"fresh after abandoned restore")
        .await;
    assert!(
        read_used(
            &harness.mem,
            EVENT_USED_ADDR,
            QUEUE_SIZE,
            &mut harness.event_used_idx
        )
        .is_none()
    );
}

#[async_test]
async fn vsock_lifecycle_queue_restore_rejects_uncompleted_work(driver: DefaultDriver) {
    let mut harness = TestHarness::new(&driver, tempfile::tempdir().unwrap());
    for index in 0..3 {
        let resources = harness.queue_resources(index);
        let error = harness
            .device
            .restore_queue(
                index as u16,
                resources,
                &harness.features,
                QueueState {
                    avail_index: 1,
                    used_index: 0,
                },
            )
            .unwrap_err();
        let vmcore::save_restore::RestoreError::InvalidSavedState(error) = error else {
            panic!("unexpected restore error: {error}");
        };
        assert!(format!("{error:#}").contains("uncompleted descriptor"));
        let resources = harness.queue_resources(index);
        assert_eq!(
            harness
                .device
                .restore_queue(
                    index as u16,
                    resources,
                    &harness.features,
                    QueueState {
                        avail_index: u16::MAX,
                        used_index: u16::MAX
                    },
                )
                .unwrap(),
            QueueState {
                avail_index: u16::MAX,
                used_index: u16::MAX
            },
        );
    }
    assert!(!harness.device.worker.has_state());
}

#[async_test]
async fn vsock_lifecycle_queue_restore_rejects_invalid_event_ack(driver: DefaultDriver) {
    for queue_size in [4, 8] {
        for cursor in [queue_size, 0x8000 | queue_size, 0x7fff, u16::MAX] {
            let mut harness = TestHarness::new(&driver, tempfile::tempdir().unwrap());
            let mut saved = reset_state(0).parse::<SavedState>().unwrap();
            saved.pending_event_ack = Some(cursor);
            harness
                .device
                .restore_device_state(Some(SavedStateBlob::new(saved)))
                .await
                .unwrap();
            let features = harness.features.with_ring_packed(true);
            let mut resources = harness.queue_resources(crate::EVENT_QUEUE_INDEX);
            resources.params.size = queue_size;
            let state = QueueState {
                avail_index: cursor & 0x8000,
                used_index: cursor & 0x8000,
            };
            let error = harness
                .device
                .restore_queue(crate::EVENT_QUEUE_INDEX as u16, resources, &features, state)
                .unwrap_err();
            let vmcore::save_restore::RestoreError::InvalidSavedState(error) = error else {
                panic!("unexpected restore error: {error}");
            };
            assert!(error.is::<crate::VsockStateError>());
            assert_eq!(
                error.to_string(),
                format!(
                    "invalid packed event acknowledgment cursor {cursor:#x} for queue size {queue_size}"
                ),
            );
            assert!(harness.device.started_queues.iter().all(Option::is_none));
            assert!(!harness.device.worker.has_state());
            assert!(!harness.device.worker.task().failed);
        }
    }
}

#[async_test]
async fn vsock_lifecycle_queue_restore_preserves_event_ack(driver: DefaultDriver) {
    for queue_size in [4, 8] {
        for packed in [false, true] {
            let cursors = if packed {
                [
                    None,
                    Some(0),
                    Some(queue_size - 1),
                    Some(0x8000),
                    Some(0x8001),
                    Some(0x8000 | (queue_size - 1)),
                ]
            } else {
                [
                    None,
                    Some(0),
                    Some(queue_size),
                    Some(100),
                    Some(0x8003),
                    Some(u16::MAX),
                ]
            };
            for pending_event_ack in cursors {
                let mut harness = TestHarness::new(&driver, tempfile::tempdir().unwrap());
                let mut saved = reset_state(0).parse::<SavedState>().unwrap();
                saved.pending_event_ack = pending_event_ack;
                harness
                    .device
                    .restore_device_state(Some(SavedStateBlob::new(saved)))
                    .await
                    .unwrap();
                let features = harness.features.with_ring_packed(packed);
                let mut resources = harness.queue_resources(crate::EVENT_QUEUE_INDEX);
                resources.params.size = queue_size;
                let cursor = pending_event_ack.unwrap_or_default();
                let progress = if packed { cursor & 0x8000 } else { cursor };
                let state = QueueState {
                    avail_index: progress,
                    used_index: progress,
                };
                assert_eq!(
                    harness
                        .device
                        .restore_queue(
                            crate::EVENT_QUEUE_INDEX as u16,
                            resources,
                            &features,
                            state,
                        )
                        .unwrap(),
                    state,
                );
                let saved = harness
                    .device
                    .save_device_state()
                    .await
                    .unwrap()
                    .unwrap()
                    .parse::<SavedState>()
                    .unwrap();
                assert_eq!(saved.pending_event_ack, pending_event_ack);
                assert!(harness.device.started_queues.iter().all(Option::is_none));
                assert!(!harness.device.worker.has_state());
            }
        }
    }
}

#[async_test]
async fn vsock_lifecycle_queue_restore_scopes_event_ack_validation(driver: DefaultDriver) {
    for cursor in [None, Some(0x8007)] {
        let mut harness = TestHarness::new(&driver, tempfile::tempdir().unwrap());
        if cursor.is_some() {
            let mut saved = reset_state(0).parse::<SavedState>().unwrap();
            saved.pending_event_ack = cursor;
            harness
                .device
                .restore_device_state(Some(SavedStateBlob::new(saved)))
                .await
                .unwrap();
        }
        let features = harness.features.with_ring_packed(true);
        let state = QueueState {
            avail_index: 0x8000,
            used_index: 0x8000,
        };
        for index in 0..crate::QUEUE_COUNT {
            let mut resources = harness.queue_resources(index);
            resources.params.size = if index == crate::EVENT_QUEUE_INDEX {
                8
            } else {
                4
            };
            assert_eq!(
                harness
                    .device
                    .restore_queue(index as u16, resources, &features, state)
                    .unwrap(),
                state,
            );
        }
        assert!(harness.device.started_queues.iter().all(Option::is_none));
        assert!(!harness.device.worker.has_state());
    }
}

#[async_test]
async fn vsock_queue_creation_checks_stream_features_on_restore_and_start(driver: DefaultDriver) {
    for stream in [false, true] {
        for seqpacket in [false, true] {
            for no_implied_stream in [false, true] {
                let features = VirtioDeviceFeatures::new().with_device_specific_low(
                    VsockFeaturesBank0::new()
                        .with_stream(stream)
                        .with_seqpacket(seqpacket)
                        .with_no_implied_stream(no_implied_stream)
                        .into_bits(),
                );
                let supported = stream || !no_implied_stream;
                for index in 0..3 {
                    let mut harness = TestHarness::new(&driver, tempfile::tempdir().unwrap());
                    let resources = harness.queue_resources(index);
                    let restored = harness.device.restore_queue(
                        index as u16,
                        resources,
                        &features,
                        QueueState::default(),
                    );
                    assert!(harness.device.started_queues.iter().all(Option::is_none));
                    assert!(!harness.device.worker.has_state());
                    let resources = harness.queue_resources(index);
                    let started = harness
                        .device
                        .start_queue(index as u16, resources, &features, None)
                        .await;
                    assert_eq!(started.is_ok(), supported, "startup features: {features:?}");
                    assert_eq!(
                        restored.is_ok(),
                        supported,
                        "restore features: {features:?}"
                    );
                    if supported {
                        assert_eq!(restored.unwrap(), QueueState::default());
                        assert_eq!(
                            harness.device.stop_queue(index as u16).await,
                            Some(QueueState::default())
                        );
                    } else {
                        let vmcore::save_restore::RestoreError::InvalidSavedState(error) =
                            restored.unwrap_err()
                        else {
                            panic!("expected invalid saved state");
                        };
                        assert!(
                            error
                                .to_string()
                                .contains("guest does not support stream sockets")
                        );
                        assert!(
                            started
                                .unwrap_err()
                                .to_string()
                                .contains("guest does not support stream sockets")
                        );
                        assert!(harness.device.started_queues.iter().all(Option::is_none));
                    }
                }
            }
        }
    }
}

#[async_test]
async fn vsock_queue_creation_preserves_progress_and_errors(driver: DefaultDriver) {
    for index in 0..3 {
        for cursor in [0, 17, u16::MAX] {
            let mut harness = TestHarness::new(&driver, tempfile::tempdir().unwrap());
            let state = QueueState {
                avail_index: cursor,
                used_index: cursor,
            };
            let resources = harness.queue_resources(index);
            assert_eq!(
                harness
                    .device
                    .restore_queue(index as u16, resources, &harness.features, state)
                    .unwrap(),
                state,
            );
            let resources = harness.queue_resources(index);
            harness
                .device
                .start_queue(index as u16, resources, &harness.features, Some(state))
                .await
                .unwrap();
            assert_eq!(harness.device.stop_queue(index as u16).await, Some(state));
        }
        for size in [0, 3] {
            let mut harness = TestHarness::new(&driver, tempfile::tempdir().unwrap());
            let mut resources = harness.queue_resources(index);
            resources.params.size = size;
            let restored = harness
                .device
                .restore_queue(
                    index as u16,
                    resources,
                    &harness.features,
                    QueueState::default(),
                )
                .unwrap_err();
            let vmcore::save_restore::RestoreError::InvalidSavedState(error) = restored else {
                panic!("expected invalid saved state");
            };
            assert!(matches!(
                error.downcast_ref::<virtio::queue::QueueError>(),
                Some(virtio::queue::QueueError::InvalidQueueSize(actual)) if *actual == size,
            ));
            let mut resources = harness.queue_resources(index);
            resources.params.size = size;
            let error = harness
                .device
                .start_queue(index as u16, resources, &harness.features, None)
                .await
                .unwrap_err();
            assert!(matches!(
                error.downcast_ref::<virtio::queue::QueueError>(),
                Some(virtio::queue::QueueError::InvalidQueueSize(actual)) if *actual == size,
            ));
            assert!(harness.device.started_queues.iter().all(Option::is_none));
            assert!(!harness.device.worker.has_state());
        }
    }
}

#[async_test]
async fn vsock_save_restore_idle_connections_and_reconnect(driver: DefaultDriver) {
    for (fresh, memory_mode) in [
        (false, TestMemoryMode::Mapped),
        (true, TestMemoryMode::Mapped),
        (false, TestMemoryMode::NonLockable),
        (true, TestMemoryMode::NonLockable),
    ] {
        let mut harness =
            TestHarness::new(&driver, tempfile::tempdir().unwrap()).with_memory_mode(memory_mode);
        let mut listener = harness.create_port_listener(5000);
        harness.enable().await;
        let stream = harness
            .connect_guest_to_host(&mut listener, 1024, 5000)
            .await;
        let mut stream = PolledSocket::new(&driver, stream).unwrap();
        harness
            .exchange(&mut stream, 1024, 5000, b"before restore")
            .await;

        // Event delivery must not need either an RX buffer or a new queue kick.
        harness.post_event_buffer(4);
        let (state, queues) = harness.snapshot().await;
        assert!(queues[0].unwrap().used_index != 0);
        if fresh {
            harness.recreate_device();
        }
        harness
            .device
            .restore_device_state(Some(state))
            .await
            .unwrap();
        harness.start_queues(queues).await;
        harness.acknowledge_transport_reset().await;
        let mut byte = [0];
        let closed = CancelContext::new()
            .with_timeout(Duration::from_secs(5))
            .until_cancelled(stream.read(&mut byte))
            .await
            .expect("old host stream did not close");
        assert!(matches!(closed, Ok(0) | Err(_)));

        let stream = harness
            .connect_guest_to_host(&mut listener, 1024, 5000)
            .await;
        let mut stream = PolledSocket::new(&driver, stream).unwrap();
        harness
            .exchange(&mut stream, 1024, 5000, b"new stream")
            .await;
    }
}

#[async_test]
async fn vsock_save_restore_preserves_unconsumed_queue_work(driver: DefaultDriver) {
    let mut harness = TestHarness::new(&driver, tempfile::tempdir().unwrap());
    let mut listener = harness.create_port_listener(5000);
    harness.enable().await;
    let old_stream = harness
        .connect_guest_to_host(&mut listener, 1024, 5000)
        .await;
    let mut old_stream = PolledSocket::new(&driver, old_stream).unwrap();
    harness
        .exchange(&mut old_stream, 1024, 5000, b"established")
        .await;
    let (state, queues) = harness.snapshot().await;
    let (response_descriptor, response_gpa) = harness.post_rx_buffer(HDR_SIZE);
    harness.post_event_buffer(4);
    let request = harness.guest_header(2048, 5000, Operation::REQUEST, 0, 0);
    let tx_descriptor = harness.post_tx_packet(&request, &[]);

    let mut memory = vec![0; TOTAL_MEM_SIZE];
    harness.mem.read_at(0, &mut memory).unwrap();
    harness.recreate_device();
    harness.mem = GuestMemory::allocate(TOTAL_MEM_SIZE);
    harness.mem.write_at(0, &memory).unwrap();
    harness.rx_queue_event = Event::new();
    harness.tx_queue_event = Event::new();
    harness.event_queue_event = Event::new();
    harness.rx_interrupt_event = Event::new();
    harness.tx_interrupt_event = Event::new();
    harness.event_interrupt_event = Event::new();
    harness
        .device
        .restore_device_state(Some(state))
        .await
        .unwrap();
    harness.start_queues(queues).await;

    assert_eq!(harness.wait_for_tx_used().await, (tx_descriptor, 0));
    harness.acknowledge_transport_reset().await;
    assert_eq!(
        harness.wait_for_rx_used().await,
        (response_descriptor, HDR_SIZE)
    );
    let response = harness.read_header(response_gpa);
    assert_eq!(response.operation(), Operation::RESPONSE);
    assert_eq!({ response.dst_port }, 2048);
    let (stream, _) = CancelContext::new()
        .with_timeout(Duration::from_secs(5))
        .until_cancelled(listener.accept())
        .await
        .unwrap()
        .unwrap();
    let mut stream = PolledSocket::new(&driver, stream).unwrap();
    harness
        .exchange(&mut stream, 2048, 5000, b"restored queue work")
        .await;
}

#[async_test]
async fn vsock_pause_resume_preserves_queued_tx(driver: DefaultDriver) {
    let mut harness = TestHarness::new(&driver, tempfile::tempdir().unwrap());
    let mut listener = harness.create_port_listener(5000);
    harness.enable().await;
    let stream = harness
        .connect_guest_to_host(&mut listener, 1024, 5000)
        .await;
    let mut stream = PolledSocket::new(&driver, stream).unwrap();
    let queues = harness.stop_queues().await;
    let payload = b"queued while paused";
    let header = harness.guest_header(1024, 5000, Operation::RW, payload.len() as u32, 0);
    let descriptor = harness.post_tx_packet(&header, payload);
    assert!(
        read_used(
            &harness.mem,
            TX_USED_ADDR,
            QUEUE_SIZE,
            &mut harness.tx_used_idx
        )
        .is_none()
    );
    harness.start_queues(queues).await;
    assert_eq!(harness.wait_for_tx_used().await, (descriptor, 0));
    let mut received = vec![0; payload.len()];
    CancelContext::new()
        .with_timeout(Duration::from_secs(5))
        .until_cancelled(stream.read_exact(&mut received))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(received, payload);
}

#[async_test]
async fn vsock_save_restore_empty(driver: DefaultDriver) {
    let mut harness = TestHarness::new(&driver, tempfile::tempdir().unwrap());
    let mut listener = harness.create_port_listener(5000);
    let (state, queues) = harness.snapshot().await;
    assert!(
        state
            .parse::<SavedState>()
            .unwrap()
            .connections_to_reset
            .is_empty()
    );
    harness.recreate_device();
    harness
        .device
        .restore_device_state(Some(state))
        .await
        .unwrap();
    harness.start_queues(queues).await;
    harness.acknowledge_transport_reset().await;
    let stream = harness
        .connect_guest_to_host(&mut listener, 1024, 5000)
        .await;
    let mut stream = PolledSocket::new(&driver, stream).unwrap();
    harness
        .exchange(&mut stream, 1024, 5000, b"first connection")
        .await;
}

fn reset_state(count: usize) -> SavedStateBlob {
    SavedStateBlob::new(SavedState {
        guest_cid: GUEST_CID,
        connections_to_reset: (0..count)
            .map(|index| SavedConnection {
                local_port: 5000,
                peer_port: 10000 + index as u32,
            })
            .collect(),
        pending_event_ack: None,
    })
}

#[test]
fn vsock_event_ack_zero_cursor_round_trip() {
    let saved = SavedStateBlob::new(SavedState {
        guest_cid: GUEST_CID,
        connections_to_reset: Vec::new(),
        pending_event_ack: Some(0),
    });
    let encoded = mesh::payload::encode(saved);
    let decoded: SavedStateBlob = mesh::payload::decode(&encoded).unwrap();
    assert_eq!(
        decoded.parse::<SavedState>().unwrap().pending_event_ack,
        Some(0)
    );
}

#[async_test]
async fn vsock_save_restore_capacity_backpressure_and_repeated_snapshot(driver: DefaultDriver) {
    let mut harness = TestHarness::new(&driver, tempfile::tempdir().unwrap());
    let count = crate::connections::MAX_ACTIVE_CONNECTIONS;
    harness
        .device
        .restore_device_state(Some(reset_state(count)))
        .await
        .unwrap();
    harness.enable().await;
    harness.acknowledge_transport_reset().await;

    // Capture once with no RX descriptors, and again after partial delivery.
    for delivered in (0..count).step_by(8) {
        if delivered == 0 || delivered == 8 {
            let (state, queues) = harness.snapshot().await;
            assert_eq!(
                state
                    .parse::<SavedState>()
                    .unwrap()
                    .connections_to_reset
                    .len(),
                count - delivered
            );
            harness.recreate_device();
            harness
                .device
                .restore_device_state(Some(state))
                .await
                .unwrap();
            harness.start_queues(queues).await;
            harness.acknowledge_transport_reset().await;
        }
        let buffers: Vec<_> = (0..8).map(|_| harness.post_rx_buffer(HDR_SIZE)).collect();
        for (index, (descriptor, gpa)) in buffers.into_iter().enumerate() {
            assert_eq!(harness.wait_for_rx_used().await, (descriptor, HDR_SIZE));
            harness.assert_reset(gpa, 5000, 10000 + (delivered + index) as u32);
        }
    }
    let (state, _) = harness.snapshot().await;
    assert!(
        state
            .parse::<SavedState>()
            .unwrap()
            .connections_to_reset
            .is_empty()
    );
    assert_eq!(usize::from(harness.rx_used_idx), count);
}

#[async_test]
async fn vsock_reset_delivery_processes_one_descriptor_per_step(driver: DefaultDriver) {
    let mut harness = TestHarness::new(&driver, tempfile::tempdir().unwrap());
    harness.queue_resets(2);
    harness.enable().await;
    harness.device.worker.stop().await;
    let mut queues = harness.device.worker.remove();
    assert!(
        !harness
            .device
            .worker
            .task_mut()
            .flush_one_reset(&mut queues)
            .unwrap()
    );
    assert_eq!(harness.device.worker.task().pending_resets.len(), 2);
    let buffers = [
        harness.post_rx_buffer(HDR_SIZE),
        harness.post_rx_buffer(HDR_SIZE),
    ];

    for (index, (descriptor, gpa)) in buffers.into_iter().enumerate() {
        assert!(
            harness
                .device
                .worker
                .task_mut()
                .flush_one_reset(&mut queues)
                .unwrap()
        );
        assert_eq!(harness.device.worker.task().pending_resets.len(), 1 - index);
        assert_eq!(harness.wait_for_rx_used().await, (descriptor, HDR_SIZE));
        harness.assert_reset(gpa, 5000, 10000 + index as u32);
    }
    assert!(
        !harness
            .device
            .worker
            .task_mut()
            .flush_one_reset(&mut queues)
            .unwrap()
    );
    assert_eq!(harness.rx_used_idx, 2);
}

#[async_test]
async fn vsock_save_restore_bad_rx_retains_reset(driver: DefaultDriver) {
    let mut harness = TestHarness::new(&driver, tempfile::tempdir().unwrap());
    harness
        .device
        .restore_device_state(Some(reset_state(1)))
        .await
        .unwrap();
    harness.enable().await;
    harness.acknowledge_transport_reset().await;
    let (bad_descriptor, _) = harness.post_rx_buffer(HDR_SIZE - 1);
    assert_eq!(harness.wait_for_rx_used().await, (bad_descriptor, 0));
    let (state, queues) = harness.snapshot().await;
    assert_eq!(
        state
            .parse::<SavedState>()
            .unwrap()
            .connections_to_reset
            .len(),
        1
    );
    harness
        .device
        .restore_device_state(Some(state))
        .await
        .unwrap();
    harness.start_queues(queues).await;
    harness.acknowledge_transport_reset().await;
    let (descriptor, gpa) = harness.post_rx_buffer(HDR_SIZE);
    assert_eq!(harness.wait_for_rx_used().await, (descriptor, HDR_SIZE));
    harness.assert_reset(gpa, 5000, 10000);
}

#[async_test]
async fn vsock_save_restore_port_reuse_retires_old_reset(driver: DefaultDriver) {
    for restoring in [false, true] {
        let mut harness = TestHarness::new(&driver, tempfile::tempdir().unwrap());
        let mut listener = harness.create_port_listener(5000);
        if restoring {
            harness
                .device
                .restore_device_state(Some(reset_state(1)))
                .await
                .unwrap();
        } else {
            harness.queue_resets(1);
        }
        let event = restoring.then(|| harness.post_event_buffer(4).0);
        harness.enable().await;
        if let Some(event) = event {
            assert_eq!(harness.wait_for_event_used().await, (event, 4));
        }
        let header = harness.guest_header(10000, 5000, Operation::REQUEST, 0, 0);
        harness.post_tx_packet(&header, &[]);
        harness.wait_for_tx_used().await;
        let (response_descriptor, response_gpa) = harness.post_rx_buffer(HDR_SIZE);
        if let Some(event) = event {
            assert!(
                harness
                    .wait_for_rx_used_timeout(Duration::from_millis(20))
                    .await
                    .is_err()
            );
            harness.replenish_event(event);
        }
        assert_eq!(
            harness.wait_for_rx_used().await,
            (response_descriptor, HDR_SIZE)
        );
        assert_eq!(
            harness.read_header(response_gpa).operation(),
            Operation::RESPONSE
        );
        let (stream, _) = CancelContext::new()
            .with_timeout(Duration::from_secs(5))
            .until_cancelled(listener.accept())
            .await
            .unwrap()
            .unwrap();
        let mut stream = PolledSocket::new(&driver, stream).unwrap();
        harness
            .exchange(&mut stream, 10000, 5000, b"reused ports")
            .await;
        let (saved, queues) = harness.snapshot().await;
        assert!(
            saved
                .parse::<SavedState>()
                .unwrap()
                .connections_to_reset
                .is_empty()
        );
        harness.start_queues(queues).await;

        let header = harness.guest_header(10000, 5000, Operation(u16::MAX), 0, 0);
        harness.post_tx_packet(&header, &[]);
        harness.wait_for_tx_used().await;
        let (descriptor, gpa) = harness.post_rx_buffer(HDR_SIZE);
        assert_eq!(harness.wait_for_rx_used().await, (descriptor, HDR_SIZE));
        harness.assert_reset(gpa, 5000, 10000);
    }
}

#[async_test]
async fn vsock_port_reuse_preserves_unrelated_resets(driver: DefaultDriver) {
    let mut harness = TestHarness::new(&driver, tempfile::tempdir().unwrap());
    let mut listener = harness.create_port_listener(5000);
    harness.queue_resets(2);
    harness.enable().await;
    let header = harness.guest_header(10000, 5000, Operation::REQUEST, 0, 0);
    harness.post_tx_packet(&header, &[]);
    harness.wait_for_tx_used().await;
    let (reset_descriptor, reset_gpa) = harness.post_rx_buffer(HDR_SIZE);
    let (response_descriptor, response_gpa) = harness.post_rx_buffer(HDR_SIZE);
    assert_eq!(
        harness.wait_for_rx_used().await,
        (reset_descriptor, HDR_SIZE)
    );
    harness.assert_reset(reset_gpa, 5000, 10001);
    assert_eq!(
        harness.wait_for_rx_used().await,
        (response_descriptor, HDR_SIZE)
    );
    assert_eq!(
        harness.read_header(response_gpa).operation(),
        Operation::RESPONSE
    );
    let (stream, _) = CancelContext::new()
        .with_timeout(Duration::from_secs(5))
        .until_cancelled(listener.accept())
        .await
        .unwrap()
        .unwrap();
    let mut stream = PolledSocket::new(&driver, stream).unwrap();
    harness
        .exchange(&mut stream, 10000, 5000, b"unrelated reset preserved")
        .await;
}

#[derive(Clone, Copy)]
enum QueuedResetTiming {
    WithoutTransportReset,
    AckReady,
    AckHandled,
}

#[async_test]
async fn vsock_port_reuse_queued_tx_precedes_reset(driver: DefaultDriver) {
    queued_replacement_before_reset(&driver, QueuedResetTiming::WithoutTransportReset).await;
}

#[async_test]
async fn vsock_port_reuse_ack_and_tx_ready_together(driver: DefaultDriver) {
    queued_replacement_before_reset(&driver, QueuedResetTiming::AckReady).await;
}

#[async_test]
async fn vsock_port_reuse_queued_tx_after_ack_precedes_reset(driver: DefaultDriver) {
    queued_replacement_before_reset(&driver, QueuedResetTiming::AckHandled).await;
}

async fn queued_replacement_before_reset(driver: &DefaultDriver, timing: QueuedResetTiming) {
    for (initial_tx, queued_packets) in [
        (0u16, 2u16),
        (0, QUEUE_SIZE),
        (u16::MAX - 1, 2),
        (u16::MAX - 1, QUEUE_SIZE),
    ] {
        let mut harness = TestHarness::new(driver, tempfile::tempdir().unwrap());
        let mut listener = harness.create_port_listener(5000);
        let event = match timing {
            QueuedResetTiming::WithoutTransportReset => {
                harness.queue_resets(1);
                None
            }
            QueuedResetTiming::AckReady | QueuedResetTiming::AckHandled => {
                harness
                    .device
                    .restore_device_state(Some(reset_state(1)))
                    .await
                    .unwrap();
                Some(harness.post_event_buffer(size_of::<VsockEvent>() as u32).0)
            }
        };
        harness.tx_avail_idx = initial_tx;
        harness.tx_used_idx = initial_tx;
        harness
            .mem
            .write_at(TX_AVAIL_ADDR + 2, &initial_tx.to_le_bytes())
            .unwrap();
        harness
            .mem
            .write_at(TX_USED_ADDR + 2, &initial_tx.to_le_bytes())
            .unwrap();
        harness
            .start_queues([
                None,
                Some(QueueState {
                    avail_index: initial_tx,
                    used_index: initial_tx,
                }),
                None,
            ])
            .await;
        if let Some(event) = event {
            assert_eq!(
                harness.wait_for_event_used().await,
                (event, size_of::<VsockEvent>() as u32)
            );
        }
        if matches!(timing, QueuedResetTiming::AckHandled) {
            harness.replenish_event(event.unwrap());
            CancelContext::new()
                .with_timeout(Duration::from_secs(5))
                .until_cancelled(async {
                    loop {
                        yield_now().await;
                        harness.device.pause().await.unwrap();
                        if harness.device.worker.task().transport_reset.is_none() {
                            break;
                        }
                        harness.device.resume().await;
                    }
                })
                .await
                .expect("transport reset acknowledgment was not processed");
        } else {
            harness.device.pause().await.unwrap();
        }
        assert_eq!(harness.device.worker.task().pending_resets.len(), 1);

        let unrelated = harness.guest_header(10001, 5001, Operation::RST, 0, 0);
        for _ in 1..queued_packets {
            harness.post_tx_packet(&unrelated, &[]);
        }
        let request = harness.guest_header(10000, 5000, Operation::REQUEST, 0, 0);
        harness.post_tx_packet(&request, &[]);
        let (descriptor, gpa) = harness.post_rx_buffer(HDR_SIZE);
        if matches!(timing, QueuedResetTiming::AckReady) {
            // Make ACK, RX, and the replacement TX ready before resuming the worker.
            harness.replenish_event(event.unwrap());
        }
        harness.device.resume().await;

        for _ in 0..queued_packets {
            harness.wait_for_tx_used().await;
        }
        assert_eq!(harness.tx_used_idx, initial_tx.wrapping_add(queued_packets));
        assert_eq!(harness.wait_for_rx_used().await, (descriptor, HDR_SIZE));
        assert_eq!(harness.read_header(gpa).operation(), Operation::RESPONSE);
        let (stream, _) = CancelContext::new()
            .with_timeout(Duration::from_secs(5))
            .until_cancelled(listener.accept())
            .await
            .unwrap()
            .unwrap();
        let mut stream = PolledSocket::new(driver, stream).unwrap();
        harness
            .exchange(&mut stream, 10000, 5000, b"queued replacement")
            .await;
        let (saved, _) = harness.snapshot().await;
        let saved = saved.parse::<SavedState>().unwrap();
        assert!(saved.connections_to_reset.is_empty());
        assert_eq!(saved.pending_event_ack, None);
    }
}

#[async_test]
async fn vsock_port_reuse_rejected_request_preserves_reset(driver: DefaultDriver) {
    for (src_cid, dst_cid, socket_type, host_available) in [
        (GUEST_CID + 1, VSOCK_CID_HOST, SocketType::STREAM.0, true),
        (GUEST_CID, VSOCK_CID_HOST + 1, SocketType::STREAM.0, true),
        (GUEST_CID, VSOCK_CID_HOST, u16::MAX, true),
        (GUEST_CID, VSOCK_CID_HOST, SocketType::STREAM.0, false),
    ] {
        let mut harness = TestHarness::new(&driver, tempfile::tempdir().unwrap());
        let _listener = host_available.then(|| harness.create_port_listener(5000));
        harness.queue_resets(1);
        harness.enable().await;
        let mut header = harness.guest_header(10000, 5000, Operation::REQUEST, 0, 0);
        header.src_cid = src_cid;
        header.dst_cid = dst_cid;
        header.socket_type = socket_type;
        harness.post_tx_packet(&header, &[]);
        harness.wait_for_tx_used().await;
        let (saved, queues) = harness.snapshot().await;
        let saved = saved.parse::<SavedState>().unwrap();
        assert_eq!(saved.connections_to_reset.len(), 1);
        assert_eq!(saved.connections_to_reset[0].local_port, 5000);
        assert_eq!(saved.connections_to_reset[0].peer_port, 10000);
        harness.start_queues(queues).await;
        let (descriptor, gpa) = harness.post_rx_buffer(HDR_SIZE);
        assert_eq!(harness.wait_for_rx_used().await, (descriptor, HDR_SIZE));
        harness.assert_reset(gpa, 5000, 10000);
    }
}

#[async_test]
async fn vsock_reset_tx_prefix_does_not_follow_refills(driver: DefaultDriver) {
    let mut harness = TestHarness::new(&driver, tempfile::tempdir().unwrap());
    harness.queue_resets(1);
    let header = harness.guest_header(10001, 5001, Operation::RST, 0, 0);
    harness.post_tx_packet(&header, &[]);
    let next_descriptor = harness.next_tx_desc;
    let next_gpa = harness.alloc_data(HDR_SIZE);
    harness.mem.write_at(next_gpa, header.as_bytes()).unwrap();
    write_descriptor(
        &harness.mem,
        TX_DESC_ADDR,
        next_descriptor,
        next_gpa,
        HDR_SIZE,
        DescriptorFlags::new(),
        0,
    );
    let (descriptor, gpa) = harness.post_rx_buffer(HDR_SIZE);
    let tx_at_reset = Arc::new(AtomicUsize::new(usize::MAX));
    let tx_notifications = Arc::new(AtomicUsize::new(0));
    for index in 0..3 {
        let mut resources = harness.queue_resources(index);
        if index == crate::TX_QUEUE_INDEX {
            resources.notify = Interrupt::from_fn({
                let mem = harness.mem.clone();
                let kick = harness.tx_queue_event.clone();
                let interrupt = harness.tx_interrupt_event.clone();
                let notifications = tx_notifications.clone();
                move || {
                    if notifications.fetch_add(1, Ordering::SeqCst) == 0 {
                        let mut available = 1;
                        make_available(
                            &mem,
                            TX_AVAIL_ADDR,
                            QUEUE_SIZE,
                            next_descriptor,
                            &mut available,
                        );
                        kick.signal();
                    }
                    interrupt.signal();
                }
            });
        } else if index == crate::RX_QUEUE_INDEX {
            resources.notify = Interrupt::from_fn({
                let mem = harness.mem.clone();
                let interrupt = harness.rx_interrupt_event.clone();
                let tx_at_reset = tx_at_reset.clone();
                move || {
                    tx_at_reset.store(
                        u16::from_le(mem.read_plain::<u16>(TX_USED_ADDR + 2).unwrap()) as usize,
                        Ordering::SeqCst,
                    );
                    interrupt.signal();
                }
            });
        }
        harness
            .device
            .start_queue(index as u16, resources, &harness.features, None)
            .await
            .unwrap();
    }
    assert_eq!(harness.wait_for_rx_used().await, (descriptor, HDR_SIZE));
    harness.assert_reset(gpa, 5000, 10000);
    assert_eq!(tx_at_reset.load(Ordering::SeqCst), 1);
    harness.wait_for_tx_used().await;
    harness.wait_for_tx_used().await;
    assert_eq!(harness.tx_used_idx, 2);
}

#[async_test]
async fn vsock_reset_tx_prefix_accepts_full_queue(driver: DefaultDriver) {
    const DESC: u64 = 0x20000;
    const AVAIL: u64 = 0x24000;
    const USED: u64 = 0x25000;

    let mut harness = TestHarness::new(&driver, tempfile::tempdir().unwrap());
    harness.queue_resets(1);
    let header = harness.guest_header(10001, 5001, Operation::RST, 0, 0);
    let payload = harness.alloc_data(HDR_SIZE);
    harness.mem.write_at(payload, header.as_bytes()).unwrap();
    init_avail_ring(&harness.mem, AVAIL);
    init_used_ring(&harness.mem, USED);
    let mut available = 0;
    for descriptor in 0..virtio::MAX_QUEUE_SIZE {
        write_descriptor(
            &harness.mem,
            DESC,
            descriptor,
            payload,
            HDR_SIZE,
            DescriptorFlags::new(),
            0,
        );
        make_available(
            &harness.mem,
            AVAIL,
            virtio::MAX_QUEUE_SIZE,
            descriptor,
            &mut available,
        );
    }
    let (descriptor, gpa) = harness.post_rx_buffer(HDR_SIZE);
    let tx_at_reset = Arc::new(AtomicUsize::new(usize::MAX));
    for index in 0..3 {
        let mut resources = harness.queue_resources(index);
        if index == crate::TX_QUEUE_INDEX {
            resources.params = QueueParams {
                size: virtio::MAX_QUEUE_SIZE,
                enable: true,
                desc_addr: DESC,
                avail_addr: AVAIL,
                used_addr: USED,
            };
        } else if index == crate::RX_QUEUE_INDEX {
            resources.notify = Interrupt::from_fn({
                let mem = harness.mem.clone();
                let interrupt = harness.rx_interrupt_event.clone();
                let tx_at_reset = tx_at_reset.clone();
                move || {
                    tx_at_reset.store(
                        u16::from_le(mem.read_plain::<u16>(USED + 2).unwrap()) as usize,
                        Ordering::SeqCst,
                    );
                    interrupt.signal();
                }
            });
        }
        harness
            .device
            .start_queue(index as u16, resources, &harness.features, None)
            .await
            .unwrap();
    }
    assert_eq!(harness.wait_for_rx_used().await, (descriptor, HDR_SIZE));
    harness.assert_reset(gpa, 5000, 10000);
    assert_eq!(
        tx_at_reset.load(Ordering::SeqCst),
        usize::from(virtio::MAX_QUEUE_SIZE)
    );
    let queues = harness.stop_queues().await;
    assert_eq!(
        queues[1],
        Some(QueueState {
            avail_index: virtio::MAX_QUEUE_SIZE,
            used_index: virtio::MAX_QUEUE_SIZE,
        })
    );
    assert!(!harness.device.worker.task().failed);
    assert!(harness.device.save_device_state().await.is_ok());
}

#[async_test]
async fn vsock_reset_tx_prefix_rejects_excessive_publication(driver: DefaultDriver) {
    let mut harness = TestHarness::new(&driver, tempfile::tempdir().unwrap());
    harness.queue_resets(1);
    let header = harness.guest_header(10001, 5001, Operation::RST, 0, 0);
    harness.post_tx_packet(&header, &[]);
    harness
        .mem
        .write_at(
            TX_AVAIL_ADDR + 2,
            &(virtio::MAX_QUEUE_SIZE + 1).to_le_bytes(),
        )
        .unwrap();
    harness.enable().await;
    CancelContext::new()
        .with_timeout(Duration::from_secs(5))
        .until_cancelled(async {
            while virtio::test_helpers::read_used_idx(&harness.mem, TX_USED_ADDR)
                < virtio::MAX_QUEUE_SIZE
            {
                yield_now().await;
            }
        })
        .await
        .expect("queued TX exceeded the bounded reset-delivery pass");
    let queues = harness.stop_queues().await;
    assert_eq!(queues[1].unwrap().used_index, virtio::MAX_QUEUE_SIZE);
    assert!(harness.device.worker.task().failed);
    assert!(harness.device.save_device_state().await.is_err());
}

#[async_test]
async fn vsock_port_reuse_duplicate_request_still_resets(driver: DefaultDriver) {
    let mut harness = TestHarness::new(&driver, tempfile::tempdir().unwrap());
    let mut listener = harness.create_port_listener(5000);
    harness.enable().await;
    let _stream = harness
        .connect_guest_to_host(&mut listener, 10000, 5000)
        .await;
    let header = harness.guest_header(10000, 5000, Operation::REQUEST, 0, 0);
    harness.post_tx_packet(&header, &[]);
    harness.wait_for_tx_used().await;
    let (descriptor, gpa) = harness.post_rx_buffer(HDR_SIZE);
    assert_eq!(harness.wait_for_rx_used().await, (descriptor, HDR_SIZE));
    harness.assert_reset(gpa, 5000, 10000);
}

#[async_test]
async fn vsock_transport_reset_waits_for_guest_ack(driver: DefaultDriver) {
    for event_idx in [false, true] {
        let mut harness = TestHarness::new(&driver, tempfile::tempdir().unwrap());
        harness.features = harness.features.with_ring_event_idx(event_idx);
        let mut listener = harness.create_port_listener(5000);
        let buffers: Vec<_> = (0..8).map(|_| harness.post_event_buffer(16)).collect();
        harness
            .device
            .restore_device_state(Some(reset_state(0)))
            .await
            .unwrap();
        harness.enable().await;
        assert_eq!(harness.wait_for_event_used().await, (buffers[0].0, 4));
        assert_eq!(harness.mem.read_plain::<u32>(buffers[0].1).unwrap(), 0);

        let (response, response_gpa) = harness.post_rx_buffer(HDR_SIZE);
        let header = harness.guest_header(1024, 5000, Operation::REQUEST, 0, 0);
        harness.post_tx_packet(&header, &[]);
        harness.wait_for_tx_used().await;
        let (_stream, _) = CancelContext::new()
            .with_timeout(Duration::from_secs(5))
            .until_cancelled(listener.accept())
            .await
            .unwrap()
            .unwrap();
        harness.event_queue_event.signal();
        assert!(
            harness
                .wait_for_rx_used_timeout(Duration::from_millis(20))
                .await
                .is_err()
        );

        let (saved, queues) = harness.snapshot().await;
        assert_eq!(
            saved.parse::<SavedState>().unwrap().pending_event_ack,
            Some(8)
        );
        harness.start_queues(queues).await;
        harness.replenish_event(buffers[0].0);
        assert_eq!(harness.wait_for_rx_used().await, (response, HDR_SIZE));
        assert_eq!(
            harness.read_header(response_gpa).operation(),
            Operation::RESPONSE
        );
        assert!(
            read_used(
                &harness.mem,
                EVENT_USED_ADDR,
                QUEUE_SIZE,
                &mut harness.event_used_idx
            )
            .is_none()
        );
        let (saved, _) = harness.snapshot().await;
        assert_eq!(saved.parse::<SavedState>().unwrap().pending_event_ack, None);
    }
}

#[async_test]
async fn vsock_transport_reset_repeated_snapshot(driver: DefaultDriver) {
    let mut harness = TestHarness::new(&driver, tempfile::tempdir().unwrap());
    let mut listener = harness.create_port_listener(5000);
    harness
        .device
        .restore_device_state(Some(reset_state(0)))
        .await
        .unwrap();
    harness.enable().await;
    let (saved, queues) = harness.snapshot().await;
    assert_eq!(saved.parse::<SavedState>().unwrap().pending_event_ack, None);
    harness.recreate_device();
    harness
        .device
        .restore_device_state(Some(saved))
        .await
        .unwrap();
    harness.start_queues(queues).await;
    let (first, _) = harness.post_event_buffer(4);
    assert_eq!(harness.wait_for_event_used().await, (first, 4));

    let (saved, queues) = harness.snapshot().await;
    assert_eq!(
        saved.parse::<SavedState>().unwrap().pending_event_ack,
        Some(1)
    );
    harness.recreate_device();
    harness
        .device
        .restore_device_state(Some(saved))
        .await
        .unwrap();
    harness.start_queues(queues).await;
    // The earlier event must be acknowledged before publishing this restore's event.
    harness.replenish_event(first);
    harness.acknowledge_transport_reset().await;
    assert_eq!(harness.event_used_idx, 2);
    let stream = harness
        .connect_guest_to_host(&mut listener, 1024, 5000)
        .await;
    let mut stream = PolledSocket::new(&driver, stream).unwrap();
    harness
        .exchange(&mut stream, 1024, 5000, b"after two resets")
        .await;
    let (saved, _) = harness.snapshot().await;
    assert_eq!(saved.parse::<SavedState>().unwrap().pending_event_ack, None);
}

#[async_test]
async fn vsock_transport_reset_bad_event_fails_save(driver: DefaultDriver) {
    for (size, writable, valid_address) in [(3, true, true), (4, false, true), (4, true, false)] {
        let mut harness = TestHarness::new(&driver, tempfile::tempdir().unwrap());
        let (descriptor, gpa) = harness.post_event_buffer(size);
        write_descriptor(
            &harness.mem,
            EVENT_DESC_ADDR,
            descriptor,
            if valid_address {
                gpa
            } else {
                TOTAL_MEM_SIZE as u64
            },
            size,
            DescriptorFlags::new().with_write(writable),
            0,
        );
        harness
            .device
            .restore_device_state(Some(reset_state(0)))
            .await
            .unwrap();
        harness.enable().await;
        assert_eq!(harness.wait_for_event_used().await, (descriptor, 0));
        harness.stop_queues().await;
        assert!(harness.device.worker.task().failed);
        assert!(harness.device.save_device_state().await.is_err());
    }
}

#[async_test]
async fn vsock_transport_reset_completion_failure_rejects_save(driver: DefaultDriver) {
    let mapping = Arc::new(SparseMapping::new(TOTAL_MEM_SIZE).unwrap());
    mapping.alloc(0, TOTAL_MEM_SIZE).unwrap();
    let mut harness = TestHarness::with_memory(
        &driver,
        tempfile::tempdir().unwrap(),
        GuestMemory::new("vsock event completion failure", mapping.clone()),
    );
    let (_, gpa) = harness.post_event_buffer(4);
    mapping.unmap(EVENT_USED_ADDR as usize, 0x1000).unwrap();
    mapping.map_zero(EVENT_USED_ADDR as usize, 0x1000).unwrap();
    harness
        .device
        .restore_device_state(Some(reset_state(0)))
        .await
        .unwrap();
    harness.enable().await;
    CancelContext::new()
        .with_timeout(Duration::from_secs(5))
        .until_cancelled(async {
            while harness.mem.read_plain::<u32>(gpa).unwrap() != 0 {
                yield_now().await;
            }
        })
        .await
        .unwrap();
    harness.stop_queues().await;
    assert!(harness.device.worker.task().failed);
    assert!(harness.device.save_device_state().await.is_err());
}

#[async_test]
async fn vsock_transport_reset_retains_pending_connect_reset(driver: DefaultDriver) {
    let mut harness = TestHarness::new(&driver, tempfile::tempdir().unwrap());
    let mut listener = harness.create_port_listener(5000);
    harness.enable().await;
    let header = harness.guest_header(1024, 5000, Operation::REQUEST, 0, 0);
    harness.post_tx_packet(&header, &[]);
    harness.wait_for_tx_used().await;
    let (_old_stream, _) = CancelContext::new()
        .with_timeout(Duration::from_secs(5))
        .until_cancelled(listener.accept())
        .await
        .unwrap()
        .unwrap();
    let (saved, queues) = harness.snapshot().await;
    assert_eq!(
        saved
            .parse::<SavedState>()
            .unwrap()
            .connections_to_reset
            .len(),
        1
    );
    harness.recreate_device();
    harness
        .device
        .restore_device_state(Some(saved))
        .await
        .unwrap();
    harness.start_queues(queues).await;
    harness.acknowledge_transport_reset().await;
    let (_, gpa) = harness.post_rx_buffer(HDR_SIZE);
    harness.wait_for_rx_used().await;
    harness.assert_reset(gpa, 5000, 1024);
    let stream = harness
        .connect_guest_to_host(&mut listener, 1024, 5000)
        .await;
    let mut stream = PolledSocket::new(&driver, stream).unwrap();
    harness
        .exchange(&mut stream, 1024, 5000, b"retry pending connect")
        .await;
}

#[async_test]
async fn vsock_transport_reset_covers_unread_handshake_response(driver: DefaultDriver) {
    let mut harness = TestHarness::new(&driver, tempfile::tempdir().unwrap());
    let mut listener = harness.create_port_listener(5000);
    harness.enable().await;
    let (response, response_gpa) = harness.post_rx_buffer(HDR_SIZE);
    let header = harness.guest_header(1024, 5000, Operation::REQUEST, 0, 0);
    harness.post_tx_packet(&header, &[]);
    harness.wait_for_tx_used().await;
    let (_old_stream, _) = CancelContext::new()
        .with_timeout(Duration::from_secs(5))
        .until_cancelled(listener.accept())
        .await
        .unwrap()
        .unwrap();
    CancelContext::new()
        .with_timeout(Duration::from_secs(5))
        .until_cancelled(async {
            while virtio::test_helpers::read_used_idx(&harness.mem, RX_USED_ADDR)
                == harness.rx_used_idx
            {
                yield_now().await;
            }
        })
        .await
        .unwrap();

    // The device has published RESPONSE, but the guest has not handled it.
    let (saved, queues) = harness.snapshot().await;
    assert_eq!(
        saved
            .parse::<SavedState>()
            .unwrap()
            .connections_to_reset
            .len(),
        1
    );
    harness.recreate_device();
    harness
        .device
        .restore_device_state(Some(saved))
        .await
        .unwrap();
    harness.start_queues(queues).await;
    harness.acknowledge_transport_reset().await;

    assert_eq!(harness.wait_for_rx_used().await, (response, HDR_SIZE));
    assert_eq!(
        harness.read_header(response_gpa).operation(),
        Operation::RESPONSE
    );
    let (_, gpa) = harness.post_rx_buffer(HDR_SIZE);
    harness.wait_for_rx_used().await;
    harness.assert_reset(gpa, 5000, 1024);
    let stream = harness
        .connect_guest_to_host(&mut listener, 1024, 5000)
        .await;
    let mut stream = PolledSocket::new(&driver, stream).unwrap();
    harness
        .exchange(&mut stream, 1024, 5000, b"retry unread response")
        .await;
}

#[async_test]
async fn vsock_transport_reset_keeps_normal_rst_scoped(driver: DefaultDriver) {
    let mut harness = TestHarness::new(&driver, tempfile::tempdir().unwrap());
    let mut listener = harness.create_port_listener(5000);
    harness
        .device
        .restore_device_state(Some(reset_state(0)))
        .await
        .unwrap();
    harness.enable().await;
    harness.acknowledge_transport_reset().await;
    let stream = harness
        .connect_guest_to_host(&mut listener, 1024, 5000)
        .await;
    let mut stream = PolledSocket::new(&driver, stream).unwrap();
    let (_, gpa) = harness.post_rx_buffer(HDR_SIZE);
    let header = harness.guest_header(1025, 5001, Operation::REQUEST, 0, 0);
    harness.post_tx_packet(&header, &[]);
    harness.wait_for_tx_used().await;
    harness.wait_for_rx_used().await;
    harness.assert_reset(gpa, 5001, 1025);
    harness
        .exchange(&mut stream, 1024, 5000, b"unrelated connection survives")
        .await;
    assert!(
        read_used(
            &harness.mem,
            EVENT_USED_ADDR,
            QUEUE_SIZE,
            &mut harness.event_used_idx
        )
        .is_none()
    );
}

#[async_test]
async fn vsock_reset_backpressure_allows_tx_and_write_ready(driver: DefaultDriver) {
    let mut harness = TestHarness::new(&driver, tempfile::tempdir().unwrap());
    let mut listener = harness.create_port_listener(5000);
    harness.enable().await;
    let stream = harness
        .connect_guest_to_host(&mut listener, 1024, 5000)
        .await;
    let mut stream = PolledSocket::new(&driver, stream).unwrap();
    let queues = harness.stop_queues().await;
    let key = crate::connections::ConnectionKey {
        local_port: 5001,
        peer_port: 1025,
    };
    harness
        .device
        .worker
        .task_mut()
        .queue_pending(crate::PendingFutures::reset(key))
        .unwrap();
    let (ready_tx, ready_rx) = mesh::oneshot();
    harness
        .device
        .worker
        .task_mut()
        .write_ready
        .push(Box::pin(async move {
            ready_tx.send(());
            crate::connections::ConnectionInstanceId { key, seq: 0 }
        }));
    harness.start_queues(queues).await;

    let payload = b"TX progresses without RX buffers";
    let header = harness.guest_header(1024, 5000, Operation::RW, payload.len() as u32, 0);
    harness.post_tx_packet(&header, payload);
    CancelContext::new()
        .with_timeout(Duration::from_secs(5))
        .until_cancelled(async {
            ready_rx.await.unwrap();
            harness.wait_for_tx_used().await;
            let mut received = vec![0; payload.len()];
            stream.read_exact(&mut received).await.unwrap();
            assert_eq!(received, payload);
        })
        .await
        .expect("reset backpressure blocked TX or write-ready processing");

    let (state, queues) = harness.snapshot().await;
    assert!(
        state
            .parse::<SavedState>()
            .unwrap()
            .connections_to_reset
            .iter()
            .any(|connection| connection.local_port == key.local_port
                && connection.peer_port == key.peer_port)
    );
    harness.start_queues(queues).await;
    let (_, gpa) = harness.post_rx_buffer(HDR_SIZE);
    harness.wait_for_rx_used().await;
    harness.assert_reset(gpa, key.local_port, key.peer_port);
    harness
        .exchange(&mut stream, 1024, 5000, b"still connected")
        .await;
}

#[async_test]
async fn vsock_save_restore_rejects_normal_rx_completion_failure(driver: DefaultDriver) {
    let mapping = Arc::new(SparseMapping::new(TOTAL_MEM_SIZE).unwrap());
    mapping.alloc(0, TOTAL_MEM_SIZE).unwrap();
    let mut harness = TestHarness::with_memory(
        &driver,
        tempfile::tempdir().unwrap(),
        GuestMemory::new("vsock RX completion failure", mapping.clone()),
    );
    let mut listener = harness.create_port_listener(5000);
    harness.enable().await;
    mapping.unmap(RX_USED_ADDR as usize, 0x1000).unwrap();
    mapping.map_zero(RX_USED_ADDR as usize, 0x1000).unwrap();
    let (_, gpa) = harness.post_rx_buffer(HDR_SIZE);
    let header = harness.guest_header(1024, 5000, Operation::REQUEST, 0, 0);
    harness.post_tx_packet(&header, &[]);
    let (_stream, _) = CancelContext::new()
        .with_timeout(Duration::from_secs(5))
        .until_cancelled(listener.accept())
        .await
        .unwrap()
        .unwrap();
    harness.wait_for_tx_used().await;
    CancelContext::new()
        .with_timeout(Duration::from_secs(5))
        .until_cancelled(async {
            while harness.read_header(gpa).operation() != Operation::RESPONSE {
                yield_now().await;
            }
        })
        .await
        .expect("normal RX packet was not written");
    harness.stop_queues().await;
    assert!(harness.device.worker.task().failed);
    assert!(harness.device.save_device_state().await.is_err());
}

#[async_test]
async fn vsock_save_restore_rejects_normal_tx_completion_failure(driver: DefaultDriver) {
    for pending_reset in [false, true] {
        let mapping = Arc::new(SparseMapping::new(TOTAL_MEM_SIZE).unwrap());
        mapping.alloc(0, TOTAL_MEM_SIZE).unwrap();
        let mut harness = TestHarness::with_memory(
            &driver,
            tempfile::tempdir().unwrap(),
            GuestMemory::new("vsock TX completion failure", mapping.clone()),
        );
        let mut listener = harness.create_port_listener(5000);
        harness.enable().await;
        let stream = harness
            .connect_guest_to_host(&mut listener, 1024, 5000)
            .await;
        let mut stream = PolledSocket::new(&driver, stream).unwrap();
        harness.device.pause().await.unwrap();
        if pending_reset {
            harness.queue_resets(1);
        }
        mapping.unmap(TX_USED_ADDR as usize, 0x1000).unwrap();
        mapping.map_zero(TX_USED_ADDR as usize, 0x1000).unwrap();

        let payload = b"delivered before completion fails";
        let header = harness.guest_header(1024, 5000, Operation::RW, payload.len() as u32, 0);
        harness.post_tx_packet(&header, payload);
        harness.device.resume().await;
        let mut received = vec![0; payload.len()];
        CancelContext::new()
            .with_timeout(Duration::from_secs(5))
            .until_cancelled(stream.read_exact(&mut received))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(received, payload);
        harness.stop_queues().await;
        assert!(harness.device.worker.task().failed);
        assert!(harness.device.save_device_state().await.is_err());
    }
}

#[async_test]
async fn vsock_reset_backpressure_bounds_pending_resets(driver: DefaultDriver) {
    let mut harness = TestHarness::new(&driver, tempfile::tempdir().unwrap());
    harness.queue_resets(crate::MAX_SAVED_CONNECTIONS);
    harness.enable().await;

    // A duplicate reset needs no additional capacity and must not block TX.
    let header = harness.guest_header(10000, 5000, Operation::CREDIT_UPDATE, 0, 0);
    harness.post_tx_packet(&header, &[]);
    harness.wait_for_tx_used().await;
    let header = harness.guest_header(10000, 5001, Operation::CREDIT_UPDATE, 0, 0);
    harness.post_tx_packet(&header, &[]);
    harness.wait_for_tx_used().await;
    harness.stop_queues().await;
    assert!(harness.device.worker.task().failed);
    assert_eq!(
        harness.device.worker.task().pending_resets.len(),
        crate::MAX_SAVED_CONNECTIONS
    );
    assert!(harness.device.save_device_state().await.is_err());
}

#[async_test]
async fn vsock_save_restore_host_initiated_and_half_open(driver: DefaultDriver) {
    for complete_handshake in [false, true] {
        let mut harness = TestHarness::new(&driver, tempfile::tempdir().unwrap());
        harness.enable().await;
        let (_, request_gpa) = harness.post_rx_buffer(HDR_SIZE);
        let stream = unix_socket::UnixStream::connect(&harness.host_listener_path).unwrap();
        let mut stream = PolledSocket::new(&driver, stream).unwrap();
        stream.write_all(b"CONNECT 8080\n").await.unwrap();
        harness.wait_for_rx_used().await;
        let request = harness.read_header(request_gpa);
        assert_eq!(request.operation(), Operation::REQUEST);
        let local_port = request.src_port;
        if complete_handshake {
            let response = harness.guest_header(8080, local_port, Operation::RESPONSE, 0, 0);
            harness.post_tx_packet(&response, &[]);
            harness.wait_for_tx_used().await;
            let expected = format!("OK {local_port}\n");
            let mut response = vec![0; expected.len()];
            CancelContext::new()
                .with_timeout(Duration::from_secs(5))
                .until_cancelled(stream.read_exact(&mut response))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(response, expected.as_bytes());
        }
        let (state, queues) = harness.snapshot().await;
        let saved = state.parse::<SavedState>().unwrap();
        assert_eq!(
            saved.connections_to_reset.len(),
            usize::from(!complete_handshake)
        );
        if !complete_handshake {
            assert_eq!(saved.connections_to_reset[0].local_port, local_port);
            assert_eq!(saved.connections_to_reset[0].peer_port, 8080);
        }
        harness.recreate_device();
        harness
            .device
            .restore_device_state(Some(state))
            .await
            .unwrap();
        harness.start_queues(queues).await;
        harness.acknowledge_transport_reset().await;
        if !complete_handshake {
            let (_, gpa) = harness.post_rx_buffer(HDR_SIZE);
            harness.wait_for_rx_used().await;
            harness.assert_reset(gpa, local_port, 8080);
        }
    }
}

#[async_test]
async fn vsock_save_restore_invalid_state_and_reset(driver: DefaultDriver) {
    let mut harness = TestHarness::new(&driver, tempfile::tempdir().unwrap());
    assert!(harness.device.supports_save_restore());
    assert!(harness.device.restore_device_state(None).await.is_err());
    assert!(
        harness
            .device
            .restore_device_state(Some(SavedStateBlob::new(
                vmcore::save_restore::NoSavedState
            )))
            .await
            .is_err()
    );
    let wrong_cid = SavedStateBlob::new(SavedState {
        guest_cid: GUEST_CID + 1,
        connections_to_reset: Vec::new(),
        pending_event_ack: None,
    });
    assert!(
        harness
            .device
            .restore_device_state(Some(wrong_cid))
            .await
            .is_err()
    );
    assert!(
        harness
            .device
            .restore_device_state(Some(reset_state(crate::MAX_SAVED_CONNECTIONS + 1)))
            .await
            .is_err()
    );
    harness
        .device
        .restore_device_state(Some(reset_state(1)))
        .await
        .unwrap();
    harness.enable().await;
    assert!(
        harness
            .device
            .restore_device_state(Some(reset_state(0)))
            .await
            .is_err()
    );
    harness.stop_queues().await;
    harness.device.reset().await;
    let (state, _) = harness.snapshot().await;
    assert!(
        state
            .parse::<SavedState>()
            .unwrap()
            .connections_to_reset
            .is_empty()
    );
}

#[async_test]
async fn normal_stop_resume_preserves_queue_cursors_without_replay(driver: DefaultDriver) {
    stop_resume_preserves_queue_cursors_without_replay(driver, TestMemoryMode::Mapped).await;
}

async fn stop_resume_preserves_queue_cursors_without_replay(
    driver: DefaultDriver,
    memory_mode: TestMemoryMode,
) {
    use futures::AsyncReadExt;

    let mut harness = TestHarness::new(&driver, tempfile::tempdir_in(".").unwrap());
    harness = harness.with_memory_mode(memory_mode);
    let mut listener = harness.create_port_listener(5210);
    harness.enable().await;
    assert!(harness.device.supports_save_restore());
    let _old_stream = harness
        .connect_guest_to_host(&mut listener, 1024, 5210)
        .await;
    let mut states = Vec::new();
    states.push(harness.device.stop_queue(0).await.unwrap());
    for index in 1..3 {
        states.push(harness.device.stop_queue(index).await.unwrap());
    }
    for (index, state) in states.into_iter().enumerate() {
        harness
            .start_queue(index as u16, Some(state))
            .await
            .unwrap();
    }
    // A replayed REQUEST would consume this response slot and fail the new
    // handshake before its REQUEST is processed.
    let stream = harness
        .connect_guest_to_host(&mut listener, 1025, 5210)
        .await;
    let mut stream = PolledSocket::new(&driver, stream).unwrap();
    let data = b"new connection after resume";
    harness.post_tx_packet(
        &harness.guest_header(1025, 5210, Operation::RW, data.len() as u32, 0),
        data,
    );
    harness.wait_for_tx_used().await;
    let mut received = vec![0; data.len()];
    CancelContext::new()
        .with_timeout(Duration::from_secs(5))
        .until_cancelled(stream.read_exact(&mut received))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(received, data);
    assert_eq!(
        virtio::test_helpers::read_used_idx(&harness.mem, TX_USED_ADDR),
        3
    );
    assert!(harness.device.supports_save_restore());
    for index in 0..3 {
        harness.device.stop_queue(index).await.unwrap();
    }
}

#[async_test]
async fn nonlockable_stop_resume_preserves_queue_cursors_without_replay(driver: DefaultDriver) {
    stop_resume_preserves_queue_cursors_without_replay(driver, TestMemoryMode::NonLockable).await;
}

#[async_test]
async fn rx_copy_faults_close_socket_without_replay(driver: DefaultDriver) {
    use futures::AsyncReadExt;

    for failure in ["header", "payload", "short"] {
        let (mut harness, fault) =
            TestHarness::new(&driver, tempfile::tempdir_in(".").unwrap()).with_fault_memory();
        let mut listener = harness.create_port_listener(5201);
        harness.enable().await;
        let stream = harness
            .connect_guest_to_host(&mut listener, 1024, 5201)
            .await;
        let mut stream = PolledSocket::new(&driver, stream).unwrap();
        let (_, gpa) = harness.post_rx_buffer(if failure == "short" {
            HDR_SIZE - 1
        } else {
            HDR_SIZE + 32
        });
        match failure {
            "header" => fault.write.store(gpa, Ordering::SeqCst),
            "payload" => fault
                .write
                .store(gpa + u64::from(HDR_SIZE), Ordering::SeqCst),
            "short" => {}
            _ => unreachable!(),
        }
        stream.write_all(b"response").await.unwrap();
        assert_eq!(harness.wait_for_rx_used().await.1, 0);
        CancelContext::new()
            .with_timeout(Duration::from_secs(5))
            .until_cancelled(async {
                let mut extra = [0; 1];
                match stream.read(&mut extra).await {
                    Ok(0) => {}
                    Err(err)
                        if failure == "short"
                            && err.kind() == std::io::ErrorKind::ConnectionReset => {}
                    result => panic!("expected socket closure, got {result:?}"),
                }
            })
            .await
            .unwrap();
        let states = harness.stop_queues().await;
        assert_eq!(states[0].unwrap().avail_index, 2);
        assert_eq!(states[0].unwrap().used_index, 2);
        if failure != "short" {
            assert_eq!(
                harness.read_header(gpa).operation(),
                if failure == "header" {
                    Operation::INVALID
                } else {
                    Operation::RW
                }
            );
            assert_eq!(harness.read_rx_data(gpa, 8), vec![0; 8]);
        }
        assert_eq!(fault.preemptive_locks.load(Ordering::SeqCst), 0);
        assert_eq!(fault.exports.load(Ordering::SeqCst), 0);
        fault.read.store(u64::MAX, Ordering::SeqCst);
        fault.write.store(u64::MAX, Ordering::SeqCst);
        harness.verify_fresh_reset(&mut listener, 5201).await;
    }
}

#[async_test]
async fn nonlockable_malformed_tx_completes_and_allows_fresh_guest_reset(driver: DefaultDriver) {
    malformed_tx_allows_fresh_guest_reset(driver).await;
}

#[async_test]
async fn direct_malformed_tx_keeps_independent_connection_and_queues(driver: DefaultDriver) {
    malformed_tx_keeps_independent_connection_and_queues(driver, TestMemoryMode::Mapped).await;
}

#[async_test]
async fn nonlockable_malformed_tx_keeps_independent_connection_and_queues(driver: DefaultDriver) {
    malformed_tx_keeps_independent_connection_and_queues(driver, TestMemoryMode::NonLockable).await;
}

async fn malformed_tx_keeps_independent_connection_and_queues(
    driver: DefaultDriver,
    memory_mode: TestMemoryMode,
) {
    use futures::AsyncReadExt;

    for malformed in 0..4 {
        let mut harness = TestHarness::new(&driver, tempfile::tempdir_in(".").unwrap())
            .with_memory_mode(memory_mode);
        let mut listener = harness.create_port_listener(5202);
        harness.enable().await;
        let _stream = harness
            .connect_guest_to_host(&mut listener, 1024, 5202)
            .await;
        let stream = harness
            .connect_guest_to_host(&mut listener, 1025, 5202)
            .await;
        let mut stream = PolledSocket::new(&driver, stream).unwrap();
        let len = if malformed == 0 {
            crate::TX_BUF_SIZE + 1
        } else {
            8
        };
        let header = harness.guest_header(1024, 5202, Operation::RW, len, 0);
        let gpa = harness.next_data_offset;
        let desc = harness.post_tx_packet(&header, &[]);
        if malformed == 1 || malformed == 2 {
            write_descriptor(
                &harness.mem,
                TX_DESC_ADDR,
                desc,
                if malformed == 2 { u64::MAX - 10 } else { gpa },
                if malformed == 1 {
                    HDR_SIZE - 1
                } else {
                    HDR_SIZE
                },
                DescriptorFlags::new(),
                0,
            );
        }
        assert_eq!(harness.wait_for_tx_used().await.1, 0);
        let (_, gpa) = harness.post_rx_buffer(HDR_SIZE + 32);
        stream.write_all(b"still receiving").await.unwrap();
        assert_eq!(harness.wait_for_rx_used().await.1, HDR_SIZE + 15);
        assert_eq!(harness.read_rx_data(gpa, 15), b"still receiving");
        let data = b"independent stream";
        harness.post_tx_packet(
            &harness.guest_header(1025, 5202, Operation::RW, data.len() as u32, 0),
            data,
        );
        harness.wait_for_tx_used().await;
        let mut received = vec![0; data.len()];
        CancelContext::new()
            .with_timeout(Duration::from_secs(5))
            .until_cancelled(stream.read_exact(&mut received))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(received, data);
        assert!(harness.device.supports_save_restore());
        for index in 0..3 {
            harness.device.stop_queue(index).await.unwrap();
        }
    }
}

#[async_test]
async fn rx_packet_error_closes_only_affected_connection(driver: DefaultDriver) {
    use futures::AsyncReadExt;

    for short in [false, true] {
        let (mut harness, fault) =
            TestHarness::new(&driver, tempfile::tempdir_in(".").unwrap()).with_fault_memory();
        let mut listener = harness.create_port_listener(5211);
        harness.enable().await;
        let bad = harness
            .connect_guest_to_host(&mut listener, 1024, 5211)
            .await;
        let good = harness
            .connect_guest_to_host(&mut listener, 1025, 5211)
            .await;
        let mut bad = PolledSocket::new(&driver, bad).unwrap();
        let mut good = PolledSocket::new(&driver, good).unwrap();
        let (_, gpa) = harness.post_rx_buffer(if short { HDR_SIZE - 1 } else { HDR_SIZE + 32 });
        if !short {
            fault.write.store(gpa, Ordering::SeqCst);
        }
        bad.write_all(b"discard").await.unwrap();
        assert_eq!(harness.wait_for_rx_used().await.1, 0);
        CancelContext::new()
            .with_timeout(Duration::from_secs(5))
            .until_cancelled(async {
                let mut byte = [0];
                match bad.read(&mut byte).await {
                    Ok(0) => {}
                    Err(err) if short && err.kind() == std::io::ErrorKind::ConnectionReset => {}
                    result => panic!("expected connection closure, got {result:?}"),
                }
            })
            .await
            .unwrap();
        fault.write.store(u64::MAX, Ordering::SeqCst);
        let (_, reset_gpa) = harness.post_rx_buffer(HDR_SIZE);
        assert_eq!(harness.wait_for_rx_used().await.1, HDR_SIZE);
        harness.assert_reset(reset_gpa, 5211, 1024);
        let (_, gpa) = harness.post_rx_buffer(HDR_SIZE + 32);
        good.write_all(b"unaffected").await.unwrap();
        assert_eq!(harness.wait_for_rx_used().await.1, HDR_SIZE + 10);
        assert_eq!(harness.read_rx_data(gpa, 10), b"unaffected");
        assert!(harness.device.supports_save_restore());
        for index in 0..3 {
            harness.device.stop_queue(index).await.unwrap();
        }
    }
}

async fn malformed_tx_allows_fresh_guest_reset(driver: DefaultDriver) {
    use futures::AsyncReadExt;

    for malformed in 0..4 {
        let mut harness = TestHarness::new(&driver, tempfile::tempdir_in(".").unwrap())
            .with_memory_mode(TestMemoryMode::NonLockable);
        let mut listener = harness.create_port_listener(5202);
        harness.enable().await;
        let stream = harness
            .connect_guest_to_host(&mut listener, 1024, 5202)
            .await;
        let mut stream = PolledSocket::new(&driver, stream).unwrap();
        let len = if malformed == 0 {
            crate::TX_BUF_SIZE + 1
        } else {
            8
        };
        let header = harness.guest_header(1024, 5202, Operation::RW, len, 0);
        let gpa = harness.next_data_offset;
        let desc = harness.post_tx_packet(&header, &[]);
        if malformed == 1 || malformed == 2 {
            write_descriptor(
                &harness.mem,
                TX_DESC_ADDR,
                desc,
                if malformed == 2 { u64::MAX - 10 } else { gpa },
                if malformed == 1 {
                    HDR_SIZE - 1
                } else {
                    HDR_SIZE
                },
                DescriptorFlags::new(),
                0,
            );
        }
        assert_eq!(harness.wait_for_tx_used().await.1, 0);
        let states = harness.stop_queues().await;
        assert_eq!(states[1].unwrap().avail_index, 2);
        assert_eq!(states[1].unwrap().used_index, 2);
        harness.verify_fresh_reset(&mut listener, 5202).await;
        CancelContext::new()
            .with_timeout(Duration::from_secs(5))
            .until_cancelled(async {
                let mut extra = [0; 1];
                assert_eq!(stream.read(&mut extra).await.unwrap(), 0);
            })
            .await
            .unwrap();
    }
}

#[async_test]
async fn nonlockable_reset_closes_socket_with_readiness_pending(driver: DefaultDriver) {
    use futures::AsyncReadExt;

    let mut harness = TestHarness::new(&driver, tempfile::tempdir_in(".").unwrap())
        .with_memory_mode(TestMemoryMode::NonLockable);
    assert!(harness.device.supports_save_restore());
    let mut listener = harness.create_port_listener(5203);
    harness.enable().await;
    let stream = harness
        .connect_guest_to_host(&mut listener, 1024, 5203)
        .await;
    let mut stream = PolledSocket::new(&driver, stream).unwrap();
    harness.post_tx_packet(&harness.guest_header(1024, 5203, Operation::RST, 0, 0), &[]);
    harness.wait_for_tx_used().await;
    let mut byte = [0; 1];
    assert_eq!(stream.read(&mut byte).await.unwrap(), 0);
    let (_, gpa) = harness.post_rx_buffer(HDR_SIZE);
    harness.post_tx_packet(&harness.guest_header(1024, 5203, Operation::RW, 1, 0), b"x");
    harness.wait_for_tx_used().await;
    assert_eq!(harness.wait_for_rx_used().await.1, HDR_SIZE);
    assert_eq!(harness.read_header(gpa).operation(), Operation::RST);
    // The worker remains usable after a connection reset.
    let _stream = harness
        .connect_guest_to_host(&mut listener, 1024, 5203)
        .await;
    for index in 0..3 {
        harness.device.stop_queue(index).await.unwrap();
    }
    harness.device.reset().await;
    harness.reset_rings();
    harness.enable().await;
    for index in 0..3 {
        harness.device.stop_queue(index).await.unwrap();
    }
}

/// Test that the device can be constructed and its config space returns the
/// correct guest CID.
#[async_test]
async fn config_returns_guest_cid(driver: DefaultDriver) {
    let tmp_dir = tempfile::tempdir().unwrap();
    let mut harness = TestHarness::new(&driver, tmp_dir);

    let lo = harness.device.read_registers_u32(0).await;
    let hi = harness.device.read_registers_u32(4).await;
    let cid = lo as u64 | ((hi as u64) << 32);
    assert_eq!(cid, GUEST_CID);
}

#[async_test]
async fn validates_guest_cid(driver: DefaultDriver) {
    let driver_source = VmTaskDriverSource::new(SingleDriverBackend::new(driver));

    for guest_cid in [3, u64::from(u32::MAX - 1)] {
        let tmp_dir = tempfile::tempdir().unwrap();
        let listener = UnixListener::bind(tmp_dir.path().join("listener")).unwrap();
        VirtioVsockDevice::new(
            &driver_source,
            guest_cid,
            tmp_dir.path().join("vsock"),
            listener,
        )
        .unwrap();
    }

    for guest_cid in [2, u64::from(u32::MAX), u64::from(u32::MAX) + 1] {
        let tmp_dir = tempfile::tempdir().unwrap();
        let listener = UnixListener::bind(tmp_dir.path().join("listener")).unwrap();
        assert!(
            VirtioVsockDevice::new(
                &driver_source,
                guest_cid,
                tmp_dir.path().join("vsock"),
                listener
            )
            .is_err()
        );
    }
}

/// Guest-initiated connection: guest sends REQUEST, device connects to the
/// host Unix socket and sends RESPONSE back to the guest.
#[async_test]
async fn guest_connect_handshake(driver: DefaultDriver) {
    let tmp_dir = tempfile::tempdir().unwrap();
    let mut harness = TestHarness::new(&driver, tmp_dir);
    let mut listener = harness.create_port_listener(5000);
    harness.enable().await;

    let _stream = harness
        .connect_guest_to_host(&mut listener, 1024, 5000)
        .await;
}

/// Guest sends data to the host through an established connection.
#[async_test]
async fn guest_to_host_data(driver: DefaultDriver) {
    let tmp_dir = tempfile::tempdir().unwrap();
    let mut harness = TestHarness::new(&driver, tmp_dir);
    let mut listener = harness.create_port_listener(5001);
    harness.enable().await;

    let mut stream = harness
        .connect_guest_to_host(&mut listener, 1024, 5001)
        .await;

    // Send data from the guest.
    let payload = b"hello from guest";
    let header = harness.guest_header(1024, 5001, Operation::RW, payload.len() as u32, 0);
    harness.post_tx_packet(&header, payload);
    let (_tx_id, _tx_len) = harness.wait_for_tx_used().await;

    // Read the data on the host side.
    let mut buf = vec![0u8; payload.len()];
    stream.read_exact(&mut buf).unwrap();
    assert_eq!(&buf, payload);
}

/// Host sends data to the guest through an established connection.
#[async_test]
async fn host_to_guest_data(driver: DefaultDriver) {
    let tmp_dir = tempfile::tempdir().unwrap();
    let mut harness = TestHarness::new(&driver, tmp_dir);
    let mut listener = harness.create_port_listener(5002);
    harness.enable().await;

    let mut stream = harness
        .connect_guest_to_host(&mut listener, 1024, 5002)
        .await;

    // Post rx buffers for the incoming data.
    let (_rx_desc, rx_gpa) = harness.post_rx_buffer(HDR_SIZE + 4096);

    // Write data from the host side.
    let payload = b"hello from host";
    stream.write_all(payload).unwrap();

    // Wait for the device to deliver the data to the guest rx queue.
    let (_rx_id, rx_len) = harness.wait_for_rx_used().await;
    assert!(rx_len >= HDR_SIZE + payload.len() as u32);

    let rx_hdr = harness.read_header(rx_gpa);
    let op = rx_hdr.op;
    let data_len = rx_hdr.len;
    assert_eq!(Operation(op), Operation::RW);
    assert_eq!(data_len, payload.len() as u32);

    let data = harness.read_rx_data(rx_gpa, data_len);
    assert_eq!(&data, payload);
}

/// Bidirectional data transfer: guest writes, host echoes, guest reads back.
#[async_test]
async fn bidirectional_echo(driver: DefaultDriver) {
    let tmp_dir = tempfile::tempdir().unwrap();
    let mut harness = TestHarness::new(&driver, tmp_dir);
    let mut listener = harness.create_port_listener(5003);
    harness.enable().await;

    let mut stream = harness
        .connect_guest_to_host(&mut listener, 1024, 5003)
        .await;

    // Post rx buffers upfront so the device can deliver credit updates and
    // data packets without blocking.
    let mut rx_gpas = Vec::new();
    for _ in 0..4 {
        let (_desc, gpa) = harness.post_rx_buffer(HDR_SIZE + 4096);
        rx_gpas.push(gpa);
    }

    // Guest sends data.
    let payload = b"echo me!";
    let header = harness.guest_header(1024, 5003, Operation::RW, payload.len() as u32, 0);
    harness.post_tx_packet(&header, payload);
    harness.wait_for_tx_used().await;

    // Host reads and echoes back.
    let mut buf = vec![0u8; payload.len()];
    stream.read_exact(&mut buf).unwrap();
    assert_eq!(&buf, payload);
    stream.write_all(&buf).unwrap();

    // Read rx used entries until we find the RW data packet, skipping
    // intermediate control packets (e.g. CREDIT_UPDATE).
    let mut rx_buf_idx = 0;
    loop {
        let (_rx_id, rx_len) = harness.wait_for_rx_used().await;
        let gpa = rx_gpas[rx_buf_idx];
        rx_buf_idx += 1;

        let rx_hdr = harness.read_header(gpa);
        let op = rx_hdr.op;
        if Operation(op) == Operation::RW {
            let data_len = rx_hdr.len;
            assert!(rx_len >= HDR_SIZE + data_len);
            let data = harness.read_rx_data(gpa, data_len);
            assert_eq!(&data, payload);
            break;
        }
        // Otherwise it's a control packet (credit update, etc.) — skip.
    }
}

/// REQUEST to a port with no listener results in RST.
#[async_test]
async fn connect_to_nonexistent_port_gets_rst(driver: DefaultDriver) {
    let tmp_dir = tempfile::tempdir().unwrap();
    let mut harness = TestHarness::new(&driver, tmp_dir);
    // No listener for port 9999.
    harness.enable().await;

    // Post an rx buffer for the RST.
    let (_rx_desc, rx_gpa) = harness.post_rx_buffer(HDR_SIZE + 64);

    // Send the connection request.
    let header = harness.guest_header(1024, 9999, Operation::REQUEST, 0, 0);
    harness.post_tx_packet(&header, &[]);

    // Wait for tx consumed.
    harness.wait_for_tx_used().await;

    // Wait for the RST on the rx queue.
    let (_rx_id, _rx_len) = harness.wait_for_rx_used().await;

    let rst_hdr = harness.read_header(rx_gpa);
    let op = rst_hdr.op;
    let dst_port = rst_hdr.dst_port;
    assert_eq!(Operation(op), Operation::RST);
    assert_eq!(dst_port, 1024);
}

/// Multiple simultaneous connections to different ports.
#[async_test]
async fn multiple_simultaneous_connections(driver: DefaultDriver) {
    let tmp_dir = tempfile::tempdir().unwrap();
    let mut harness = TestHarness::new(&driver, tmp_dir);
    let mut listener_a = harness.create_port_listener(6000);
    let mut listener_b = harness.create_port_listener(6001);
    harness.enable().await;

    // Establish connection A (guest port 1000 -> host port 6000).
    let mut stream_a = harness
        .connect_guest_to_host(&mut listener_a, 1000, 6000)
        .await;

    // Establish connection B (guest port 1001 -> host port 6001).
    let mut stream_b = harness
        .connect_guest_to_host(&mut listener_b, 1001, 6001)
        .await;

    // Send data on connection A.
    let payload_a = b"connection A data";
    let header_a = harness.guest_header(1000, 6000, Operation::RW, payload_a.len() as u32, 0);
    harness.post_tx_packet(&header_a, payload_a);
    harness.wait_for_tx_used().await;

    // Send data on connection B.
    let payload_b = b"connection B data";
    let header_b = harness.guest_header(1001, 6001, Operation::RW, payload_b.len() as u32, 0);
    harness.post_tx_packet(&header_b, payload_b);
    harness.wait_for_tx_used().await;

    // Read data from host side of connection A.
    let mut buf_a = vec![0u8; payload_a.len()];
    stream_a.read_exact(&mut buf_a).unwrap();
    assert_eq!(&buf_a, payload_a);

    // Read data from host side of connection B.
    let mut buf_b = vec![0u8; payload_b.len()];
    stream_b.read_exact(&mut buf_b).unwrap();
    assert_eq!(&buf_b, payload_b);
}

/// Multiple connections to the same host port from different guest ports.
#[async_test]
async fn multiple_connections_same_host_port(driver: DefaultDriver) {
    let tmp_dir = tempfile::tempdir().unwrap();
    let mut harness = TestHarness::new(&driver, tmp_dir);
    let mut listener = harness.create_port_listener(7000);
    harness.enable().await;

    // Connection 1: guest port 2000 -> host port 7000.
    let mut stream1 = harness
        .connect_guest_to_host(&mut listener, 2000, 7000)
        .await;

    // Connection 2: guest port 2001 -> host port 7000.
    let mut stream2 = harness
        .connect_guest_to_host(&mut listener, 2001, 7000)
        .await;

    // Send distinct data on each connection.
    let payload1 = b"stream one";
    let hdr1 = harness.guest_header(2000, 7000, Operation::RW, payload1.len() as u32, 0);
    harness.post_tx_packet(&hdr1, payload1);
    harness.wait_for_tx_used().await;

    let payload2 = b"stream two";
    let hdr2 = harness.guest_header(2001, 7000, Operation::RW, payload2.len() as u32, 0);
    harness.post_tx_packet(&hdr2, payload2);
    harness.wait_for_tx_used().await;

    // Verify each stream received the correct data.
    let mut buf1 = vec![0u8; payload1.len()];
    stream1.read_exact(&mut buf1).unwrap();
    assert_eq!(&buf1, payload1);

    let mut buf2 = vec![0u8; payload2.len()];
    stream2.read_exact(&mut buf2).unwrap();
    assert_eq!(&buf2, payload2);
}

/// Guest-initiated graceful shutdown (both send and receive).
#[async_test]
async fn guest_shutdown(driver: DefaultDriver) {
    let tmp_dir = tempfile::tempdir().unwrap();
    let mut harness = TestHarness::new(&driver, tmp_dir);
    let mut listener = harness.create_port_listener(5010);
    harness.enable().await;

    let mut stream = harness
        .connect_guest_to_host(&mut listener, 1024, 5010)
        .await;

    // Guest sends SHUTDOWN with both send and receive flags.
    let flags = ShutdownFlags::new().with_send(true).with_receive(true);
    let header = harness.guest_header(1024, 5010, Operation::SHUTDOWN, 0, flags.into());
    harness.post_tx_packet(&header, &[]);
    harness.wait_for_tx_used().await;

    // The host socket should see EOF when reading.
    let mut buf = [0u8; 64];
    let n = stream.read(&mut buf).unwrap();
    assert_eq!(n, 0, "expected EOF after guest shutdown");
}

/// Guest-initiated graceful shutdown (send only).
#[async_test]
async fn guest_shutdown_send_only(driver: DefaultDriver) {
    let tmp_dir = tempfile::tempdir().unwrap();
    let mut harness = TestHarness::new(&driver, tmp_dir);
    let mut listener = harness.create_port_listener(5010);
    harness.enable().await;

    let mut stream = harness
        .connect_guest_to_host(&mut listener, 1024, 5010)
        .await;

    // Guest sends SHUTDOWN with send only flag.
    let flags = ShutdownFlags::new().with_send(true);
    let header = harness.guest_header(1024, 5010, Operation::SHUTDOWN, 0, flags.into());
    harness.post_tx_packet(&header, &[]);
    harness.wait_for_tx_used().await;

    // The host socket should see EOF when reading.
    let mut buf = [0u8; 64];
    let n = stream.read(&mut buf).unwrap();
    assert_eq!(n, 0, "expected EOF after guest shutdown");
}

/// Guest-initiated graceful shutdown (receive only).
#[async_test]
async fn guest_shutdown_receive_only(driver: DefaultDriver) {
    let tmp_dir = tempfile::tempdir().unwrap();
    let mut harness = TestHarness::new(&driver, tmp_dir);
    let mut listener = harness.create_port_listener(5010);
    harness.enable().await;

    let mut stream = harness
        .connect_guest_to_host(&mut listener, 1024, 5010)
        .await;

    // Guest sends SHUTDOWN with receive only flag.
    let flags = ShutdownFlags::new().with_receive(true);
    let header = harness.guest_header(1024, 5010, Operation::SHUTDOWN, 0, flags.into());
    harness.post_tx_packet(&header, &[]);
    harness.wait_for_tx_used().await;

    // Post some data from the guest for the host to read.
    let payload = b"data after shutdown";
    let data_hdr = harness.guest_header(1024, 5010, Operation::RW, payload.len() as u32, 0);
    harness.post_tx_packet(&data_hdr, payload);
    harness.wait_for_tx_used().await;

    // The host socket should not see EOF when reading.
    let mut buf = [0u8; 64];
    let n = stream.read(&mut buf).unwrap();
    assert_eq!(
        n,
        payload.len(),
        "read should succeed after receive-only shutdown"
    );
}

/// Sending a large payload (multiple KB) from guest to host.
#[async_test]
async fn large_payload_guest_to_host(driver: DefaultDriver) {
    let tmp_dir = tempfile::tempdir().unwrap();
    let mut harness = TestHarness::new(&driver, tmp_dir);
    let mut listener = harness.create_port_listener(5020);
    harness.enable().await;

    let mut stream = harness
        .connect_guest_to_host(&mut listener, 1024, 5020)
        .await;

    // Send a 4KB payload from the guest.
    let payload: Vec<u8> = (0..4096).map(|i| (i % 251) as u8).collect();
    let header = harness.guest_header(1024, 5020, Operation::RW, payload.len() as u32, 0);
    harness.post_tx_packet(&header, &payload);
    harness.wait_for_tx_used().await;

    // Read all data on the host side.
    let mut received = vec![0u8; payload.len()];
    stream.read_exact(&mut received).unwrap();
    assert_eq!(received, payload);
}

/// Host-initiated connection: a host Unix client connects to the device's
/// listener, sends `CONNECT <port>\n`, the device forwards a REQUEST to the
/// guest, the guest responds with RESPONSE, and data flows bidirectionally.
#[async_test]
async fn host_connect_to_guest(driver: DefaultDriver) {
    use unix_socket::UnixStream as StdUnixStream;

    let tmp_dir = tempfile::tempdir().unwrap();
    let host_listener_path = socket_path(&tmp_dir, "host_listener.sock");
    let mut harness = TestHarness::new(&driver, tmp_dir);
    harness.enable().await;

    // Post rx buffers so the device can deliver the REQUEST to the guest.
    let mut rx_gpas = Vec::new();
    for _ in 0..4 {
        let (_desc, gpa) = harness.post_rx_buffer(HDR_SIZE + 4096);
        rx_gpas.push(gpa);
    }

    // Host connects to the device's listener socket.
    let mut host_stream =
        StdUnixStream::connect(&host_listener_path).expect("connect to host listener");
    host_stream.set_nonblocking(false).unwrap();

    // Host sends the hybrid vsock connect request for guest port 8080.
    host_stream
        .write_all(b"CONNECT 8080\n")
        .expect("send connect request");

    // Wait for the device to deliver a REQUEST to the guest on the rx queue.
    // Skip any non-REQUEST packets.
    let mut rx_buf_idx = 0;
    let (req_local_port, req_peer_port) = loop {
        let (_rx_id, _rx_len) = harness.wait_for_rx_used().await;
        let gpa = rx_gpas[rx_buf_idx];
        rx_buf_idx += 1;

        let hdr = harness.read_header(gpa);
        let op = hdr.op;
        if Operation(op) == Operation::REQUEST {
            let src_port = hdr.src_port;
            let dst_port = hdr.dst_port;
            let dst_cid = hdr.dst_cid;
            assert_eq!(dst_cid, GUEST_CID);
            assert_eq!(dst_port, 8080);
            break (src_port, dst_port);
        }
    };

    // Guest responds with RESPONSE to accept the connection.
    let response_hdr = VsockHeader {
        src_cid: GUEST_CID,
        dst_cid: VSOCK_CID_HOST,
        src_port: req_peer_port,
        dst_port: req_local_port,
        len: 0,
        socket_type: SocketType::STREAM.0,
        op: Operation::RESPONSE.0,
        flags: 0,
        buf_alloc: GUEST_BUF_ALLOC,
        fwd_cnt: 0,
    };
    harness.post_tx_packet(&response_hdr, &[]);
    harness.wait_for_tx_used().await;

    // The device should send "OK <port>\n" back through the Unix socket.
    let mut ok_buf = [0u8; 64];
    let n = host_stream.read(&mut ok_buf).expect("read OK response");
    let ok_str = std::str::from_utf8(&ok_buf[..n]).expect("valid UTF-8");
    let ok_str = ok_str.trim_end_matches('\n');
    let port_str = ok_str
        .strip_prefix("OK ")
        .unwrap_or_else(|| panic!("expected 'OK <port>', got: {ok_str:?}"));
    let ok_port: u32 = port_str
        .parse()
        .unwrap_or_else(|_| panic!("expected numeric port in OK response, got: {port_str:?}"));
    assert!(ok_port > 0, "OK port should be non-zero, got {ok_port}");

    // Now the connection is established. Send data from the host to the guest.
    let payload = b"hello from host side";
    host_stream.write_all(payload).expect("write host data");

    // Wait for RW packet on the rx queue.
    loop {
        let (_rx_id, rx_len) = harness.wait_for_rx_used().await;
        let gpa = rx_gpas[rx_buf_idx];
        rx_buf_idx += 1;

        let hdr = harness.read_header(gpa);
        let op = hdr.op;
        if Operation(op) == Operation::RW {
            let data_len = hdr.len;
            assert!(rx_len >= HDR_SIZE + data_len);
            let data = harness.read_rx_data(gpa, data_len);
            assert_eq!(&data, payload);
            break;
        }
    }

    // Send data from the guest to the host through the same connection.
    let guest_payload = b"hello from guest side";
    let rw_hdr = harness.guest_header(
        req_peer_port,
        req_local_port,
        Operation::RW,
        guest_payload.len() as u32,
        0,
    );
    harness.post_tx_packet(&rw_hdr, guest_payload);
    harness.wait_for_tx_used().await;

    // Read the data on the host side.
    let mut recv_buf = vec![0u8; guest_payload.len()];
    host_stream
        .read_exact(&mut recv_buf)
        .expect("read guest data on host");
    assert_eq!(&recv_buf, guest_payload);
}

/// Host-initiated connection using an hvsocket vsock template GUID in the
/// CONNECT message. The device should parse the GUID, extract the embedded
/// port, deliver a REQUEST to the guest, and reply with an OK containing the
/// same GUID format.
#[async_test]
async fn host_connect_to_guest_with_guid(driver: DefaultDriver) {
    use unix_socket::UnixStream as StdUnixStream;

    let tmp_dir = tempfile::tempdir().unwrap();
    let host_listener_path = socket_path(&tmp_dir, "host_listener.sock");
    let mut harness = TestHarness::new(&driver, tmp_dir);
    harness.enable().await;

    // Post rx buffers.
    let mut rx_gpas = Vec::new();
    for _ in 0..4 {
        let (_desc, gpa) = harness.post_rx_buffer(HDR_SIZE + 4096);
        rx_gpas.push(gpa);
    }

    // Host connects to the device's listener socket.
    let mut host_stream =
        StdUnixStream::connect(&host_listener_path).expect("connect to host listener");
    host_stream.set_nonblocking(false).unwrap();

    // Send CONNECT using the hvsocket vsock template GUID for port 8080.
    // Port 8080 = 0x1F90, so the GUID is 00001f90-facb-11e6-bd58-64006a7986d3.
    let connect_guid = "00001f90-facb-11e6-bd58-64006a7986d3";
    let connect_msg = format!("CONNECT {connect_guid}\n");
    host_stream
        .write_all(connect_msg.as_bytes())
        .expect("send GUID connect request");

    // Wait for the REQUEST on the rx queue.
    let mut rx_buf_idx = 0;
    let (req_local_port, req_peer_port) = loop {
        let (_rx_id, _rx_len) = harness.wait_for_rx_used().await;
        let gpa = rx_gpas[rx_buf_idx];
        rx_buf_idx += 1;

        let hdr = harness.read_header(gpa);
        let op = hdr.op;
        if Operation(op) == Operation::REQUEST {
            let src_port = hdr.src_port;
            let dst_port = hdr.dst_port;
            let dst_cid = hdr.dst_cid;
            assert_eq!(dst_cid, GUEST_CID);
            // The device should extract port 8080 from the GUID.
            assert_eq!(dst_port, 8080);
            break (src_port, dst_port);
        }
    };

    // Guest responds with RESPONSE.
    let response_hdr = VsockHeader {
        src_cid: GUEST_CID,
        dst_cid: VSOCK_CID_HOST,
        src_port: req_peer_port,
        dst_port: req_local_port,
        len: 0,
        socket_type: SocketType::STREAM.0,
        op: Operation::RESPONSE.0,
        flags: 0,
        buf_alloc: GUEST_BUF_ALLOC,
        fwd_cnt: 0,
    };
    harness.post_tx_packet(&response_hdr, &[]);
    harness.wait_for_tx_used().await;

    // The device should reply with "OK <guid>\n" using the same GUID format.
    let mut ok_buf = [0u8; 128];
    let n = host_stream.read(&mut ok_buf).expect("read OK response");
    let ok_str = std::str::from_utf8(&ok_buf[..n]).expect("valid UTF-8");
    let ok_str = ok_str.trim_end_matches('\n');
    let ok_value = ok_str
        .strip_prefix("OK ")
        .unwrap_or_else(|| panic!("expected 'OK <guid>', got: {ok_str:?}"));

    // Verify the response is a valid GUID matching the vsock template for
    // the device's local port.
    let ok_guid: guid::Guid = ok_value
        .parse()
        .unwrap_or_else(|_| panic!("expected GUID in OK response, got: {ok_value:?}"));

    // The GUID should use the vsock template with the local port embedded.
    let ok_port = hybrid_vsock::VsockPortOrId::Id(ok_guid)
        .port()
        .unwrap_or_else(|| panic!("OK GUID does not match vsock template: {ok_guid}"));
    assert!(ok_port > 0, "OK port should be non-zero, got {ok_port}");
}

/// Two simultaneous host-to-guest connections must receive different local
/// port numbers in their OK responses. This exercises port allocation.
#[async_test]
async fn host_connect_two_connections_get_different_ports(driver: DefaultDriver) {
    use unix_socket::UnixStream as StdUnixStream;

    let tmp_dir = tempfile::tempdir().unwrap();
    let host_listener_path = socket_path(&tmp_dir, "host_listener.sock");
    let mut harness = TestHarness::new(&driver, tmp_dir);
    harness.enable().await;

    // Post plenty of rx buffers for both connection handshakes.
    let mut rx_gpas = Vec::new();
    for _ in 0..8 {
        let (_desc, gpa) = harness.post_rx_buffer(HDR_SIZE + 4096);
        rx_gpas.push(gpa);
    }
    let mut rx_buf_idx = 0;

    // Helper: drive one host-to-guest connection through the handshake and
    // return the port number from the OK response.
    //
    // Because we can't call async methods on harness from a closure (borrow
    // issues), the logic is inlined below for each connection.

    // --- Connection 1 ---
    let mut host_stream1 =
        StdUnixStream::connect(&host_listener_path).expect("connect to host listener (1)");
    host_stream1.set_nonblocking(false).unwrap();
    host_stream1
        .write_all(b"CONNECT 9001\n")
        .expect("send connect (1)");

    // Wait for REQUEST for connection 1.
    let (req1_local, req1_peer) = loop {
        let (_rx_id, _rx_len) = harness.wait_for_rx_used().await;
        let gpa = rx_gpas[rx_buf_idx];
        rx_buf_idx += 1;
        let hdr = harness.read_header(gpa);
        if Operation(hdr.op) == Operation::REQUEST {
            let dst_cid = hdr.dst_cid;
            let dst_port = hdr.dst_port;
            assert_eq!(dst_cid, GUEST_CID);
            assert_eq!(dst_port, 9001);
            break (hdr.src_port, dst_port);
        }
    };

    // Guest accepts connection 1.
    let resp1 = VsockHeader {
        src_cid: GUEST_CID,
        dst_cid: VSOCK_CID_HOST,
        src_port: req1_peer,
        dst_port: req1_local,
        len: 0,
        socket_type: SocketType::STREAM.0,
        op: Operation::RESPONSE.0,
        flags: 0,
        buf_alloc: GUEST_BUF_ALLOC,
        fwd_cnt: 0,
    };
    harness.post_tx_packet(&resp1, &[]);
    harness.wait_for_tx_used().await;

    // Read OK for connection 1.
    let mut ok_buf = [0u8; 64];
    let n = host_stream1.read(&mut ok_buf).expect("read OK (1)");
    let ok1 = std::str::from_utf8(&ok_buf[..n])
        .expect("valid UTF-8")
        .trim_end_matches('\n')
        .strip_prefix("OK ")
        .unwrap_or_else(|| panic!("expected OK, got: {:?}", &ok_buf[..n]))
        .to_string();
    let port1: u32 = ok1
        .parse()
        .unwrap_or_else(|_| panic!("expected numeric port, got: {ok1:?}"));

    // --- Connection 2 ---
    let mut host_stream2 =
        StdUnixStream::connect(&host_listener_path).expect("connect to host listener (2)");
    host_stream2.set_nonblocking(false).unwrap();
    host_stream2
        .write_all(b"CONNECT 9002\n")
        .expect("send connect (2)");

    // Wait for REQUEST for connection 2.
    let (req2_local, req2_peer) = loop {
        let (_rx_id, _rx_len) = harness.wait_for_rx_used().await;
        let gpa = rx_gpas[rx_buf_idx];
        rx_buf_idx += 1;
        let hdr = harness.read_header(gpa);
        if Operation(hdr.op) == Operation::REQUEST {
            let dst_cid = hdr.dst_cid;
            let dst_port = hdr.dst_port;
            assert_eq!(dst_cid, GUEST_CID);
            assert_eq!(dst_port, 9002);
            break (hdr.src_port, dst_port);
        }
    };

    // Guest accepts connection 2.
    let resp2 = VsockHeader {
        src_cid: GUEST_CID,
        dst_cid: VSOCK_CID_HOST,
        src_port: req2_peer,
        dst_port: req2_local,
        len: 0,
        socket_type: SocketType::STREAM.0,
        op: Operation::RESPONSE.0,
        flags: 0,
        buf_alloc: GUEST_BUF_ALLOC,
        fwd_cnt: 0,
    };
    harness.post_tx_packet(&resp2, &[]);
    harness.wait_for_tx_used().await;

    // Read OK for connection 2.
    let n = host_stream2.read(&mut ok_buf).expect("read OK (2)");
    let ok2 = std::str::from_utf8(&ok_buf[..n])
        .expect("valid UTF-8")
        .trim_end_matches('\n')
        .strip_prefix("OK ")
        .unwrap_or_else(|| panic!("expected OK, got: {:?}", &ok_buf[..n]))
        .to_string();
    let port2: u32 = ok2
        .parse()
        .unwrap_or_else(|_| panic!("expected numeric port, got: {ok2:?}"));

    // The two connections must have been assigned different local ports.
    assert_ne!(
        port1, port2,
        "two simultaneous host connections should get different ports, but both got {port1}"
    );
}

/// Exercises the device's internal ring buffer by making the host stop
/// reading so the Unix socket back-pressures, then resuming reads and
/// verifying all data arrives intact and that credit updates flow.
///
/// Flow:
///  1. Establish a guest→host connection.
///  2. Shrink the host socket's receive buffer so back-pressure builds
///     quickly.
///  3. Guest sends many small RW packets without the host reading.
///  4. Eventually the device's socket write blocks and data accumulates in
///     the device's 64 KB ring buffer.
///  5. Host begins draining data — the device flushes its buffer and sends
///     CREDIT_UPDATE packets on the rx queue as `fwd_cnt` advances.
///  6. Assert that all bytes arrive and at least one CREDIT_UPDATE was seen.
///
/// N.B. Temporarily ignore on Windows since it seems to occasionally fail.
#[async_test]
#[cfg_attr(windows, ignore)]
async fn guest_send_exercises_ring_buffer(driver: DefaultDriver) {
    guest_send_exercises_ring_buffer_inner(driver, TestMemoryMode::Mapped).await;
}

#[async_test]
#[cfg_attr(windows, ignore)]
async fn nonlockable_tx_snapshot_survives_backpressure(driver: DefaultDriver) {
    guest_send_exercises_ring_buffer_inner(driver, TestMemoryMode::NonLockable).await;
}

#[derive(Clone, Copy)]
enum TestMemoryMode {
    Mapped,
    NonLockable,
}

async fn guest_send_exercises_ring_buffer_inner(
    driver: DefaultDriver,
    memory_mode: TestMemoryMode,
) {
    let tmp_dir = tempfile::tempdir_in(".").unwrap();
    let mut harness = TestHarness::new(&driver, tmp_dir).with_memory_mode(memory_mode);
    if !matches!(memory_mode, TestMemoryMode::Mapped) {
        assert!(!harness.mem.supports_kernel_lock());
        assert!(!harness.mem.supports_user_lock());
    }
    let mut listener = harness.create_port_listener(5050);
    harness.enable().await;

    let stream = harness
        .connect_guest_to_host(&mut listener, 1024, 5050)
        .await;

    // Send data from the guest in 1 KB chunks. We'll send enough to exceed the socket buffer and
    // spill into the device's ring buffer. On Windows, this seems to require about 64KB, and on
    // Linux it's around 96KB.
    const CHUNK_SIZE: usize = 1024;
    const NUM_CHUNKS: usize = 128;
    const TOTAL_BYTES: usize = CHUNK_SIZE * NUM_CHUNKS;

    let mut sent_bytes = Vec::with_capacity(TOTAL_BYTES);
    for i in 0..NUM_CHUNKS {
        let chunk: Vec<u8> = (0..CHUNK_SIZE)
            .map(|j| ((i * 7 + j * 3) % 251) as u8)
            .collect();
        let header = harness.guest_header(1024, 5050, Operation::RW, chunk.len() as u32, 0);
        // Reuse descriptor 0 and the same data region each iteration since
        // we wait for the previous one to complete before posting the next.
        harness.next_tx_desc = 0;
        harness.next_data_offset = DATA_BASE;
        harness.post_tx_packet(&header, &chunk);
        // Wait for the tx descriptor to be consumed so the device processes
        // each packet before we queue the next.
        harness.wait_for_tx_used().await;
        if !matches!(memory_mode, TestMemoryMode::Mapped) {
            harness
                .mem
                .write_at(DATA_BASE + u64::from(HDR_SIZE), &[0xff; CHUNK_SIZE])
                .unwrap();
        }
        sent_bytes.extend_from_slice(&chunk);
    }

    // Post an RX buffer so the device can send a credit update, which should be pending since it
    // eagerly sends them.
    let (_desc, gpa) = harness.post_rx_buffer(HDR_SIZE + 4096);
    let (_rx_id, _rx_len) = harness.wait_for_rx_used().await;
    let hdr = harness.read_header(gpa);
    let op = hdr.op;
    assert_eq!(Operation(op), Operation::CREDIT_UPDATE);
    assert!(
        hdr.fwd_cnt > 0,
        "device should have forwarded at least some data."
    );
    assert!(
        hdr.fwd_cnt < TOTAL_BYTES as u32,
        "some data should have been buffered"
    );

    let queues = harness.stop_queues().await;
    let saved = harness.device.save_device_state().await.unwrap().unwrap();
    let saved = saved.parse::<SavedState>().unwrap();
    assert!(saved.connections_to_reset.is_empty());
    assert_eq!(saved.pending_event_ack, None);
    harness.start_queues(queues).await;

    // Host begins reading — this unblocks the device's socket writes and
    // triggers ring buffer flushes + credit updates.
    let mut received = Vec::with_capacity(TOTAL_BYTES);
    let mut buf = [0u8; 4096];
    // Use non-blocking reads in a poll loop so the async executor can
    // process the device's write-ready events concurrently.
    let mut polled_stream = PolledSocket::new(&driver, stream).unwrap();
    CancelContext::new()
        .with_timeout(Duration::from_secs(10))
        .until_cancelled(async {
            use futures::AsyncReadExt;
            while received.len() < TOTAL_BYTES {
                let n = polled_stream
                    .read(&mut buf)
                    .await
                    .expect("host read failed");
                assert!(n > 0, "unexpected EOF from host socket");
                received.extend_from_slice(&buf[..n]);
            }
        })
        .await
        .expect("timed out reading data on host side");

    assert_eq!(received.len(), TOTAL_BYTES);
    assert_eq!(
        received, sent_bytes,
        "received data does not match sent data"
    );

    // Post another RX buffer so we can get the final credit update.
    let (_desc, gpa) = harness.post_rx_buffer(HDR_SIZE + 4096);
    let (_rx_id, _rx_len) = harness.wait_for_rx_used().await;
    let hdr = harness.read_header(gpa);
    let op = hdr.op;
    assert_eq!(Operation(op), Operation::CREDIT_UPDATE);
    let fwd_cnt = hdr.fwd_cnt;
    assert_eq!(
        fwd_cnt, TOTAL_BYTES as u32,
        "final credit update should reflect all forwarded data"
    );
}

/// Host sends data to the guest through an established connection.
#[async_test]
async fn host_send_respects_credit(driver: DefaultDriver) {
    host_send_respects_credit_inner(driver, TestMemoryMode::Mapped).await;
}

#[async_test]
async fn nonlockable_host_send_respects_credit(driver: DefaultDriver) {
    host_send_respects_credit_inner(driver, TestMemoryMode::NonLockable).await;
}

async fn host_send_respects_credit_inner(driver: DefaultDriver, memory_mode: TestMemoryMode) {
    let tmp_dir = tempfile::tempdir_in(".").unwrap();
    let mut harness = TestHarness::new(&driver, tmp_dir).with_memory_mode(memory_mode);
    if !matches!(memory_mode, TestMemoryMode::Mapped) {
        assert!(!harness.mem.supports_kernel_lock());
        assert!(!harness.mem.supports_user_lock());
    }
    let mut listener = harness.create_port_listener(5002);
    harness.enable().await;

    let stream = harness
        .connect_guest_to_host(&mut listener, 1024, 5002)
        .await;

    let mut stream = PolledSocket::new(&driver, stream).unwrap();

    // Post rx buffers for the incoming data.
    const RX_BUFFER_COUNT: usize = 128;
    let gpas: HashMap<_, _> = (0..RX_BUFFER_COUNT)
        .map(|_| harness.post_rx_buffer(HDR_SIZE + 4096))
        .collect();

    const CHUNK_SIZE: usize = 6144;
    const NUM_CHUNKS: usize = 64;
    const TOTAL_BYTES: usize = CHUNK_SIZE * NUM_CHUNKS;
    let mut sent_bytes = Vec::with_capacity(TOTAL_BYTES);
    let mut rx_bytes = Vec::with_capacity(TOTAL_BYTES);
    let mut remaining_chunk = None;
    let mut i = 0;
    while i < NUM_CHUNKS {
        let chunk = remaining_chunk.take().unwrap_or_else(|| {
            (0..CHUNK_SIZE)
                .map(|j| ((i * 7 + j * 3) % 251) as u8)
                .collect::<Vec<_>>()
        });

        // Depending on how the buffers are drained, the host write may block because the socket's
        // buffer is full even though the guest has credit. So make sure we're blocked for a bit
        // before determining we can't write more data.
        let result = CancelContext::new()
            .with_timeout(Duration::from_millis(200))
            .until_cancelled(async { stream.write(&chunk).await })
            .await;

        let size = match result {
            Ok(n) => {
                let n = n.unwrap();
                assert_ne!(n, 0);
                n
            }
            Err(_) => 0,
        };

        yield_now().await;
        // let (_, _rx_len) = CancelContext::new()
        //     .with_timeout(Duration::from_secs(5))
        //     .until_cancelled(async { harness.wait_for_rx_used().await })
        //     .await
        //     .expect("timed out waiting for rx used");

        if size < chunk.len() {
            // Once the guest has no credit remaining, the host should post a credit request and
            // stop sending data. The presence of the credit request also proves that it didn't
            // stop sending data because it ran out of RX buffers.
            tracing::info!("chunk {i}: host sent {size} bytes, waiting for credit request");
            loop {
                let (rx_id, _rx_len) = harness.wait_for_rx_used().await;
                let hdr = harness.read_header(gpas[&rx_id]);
                let op = hdr.op;
                if Operation(op) == Operation::CREDIT_REQUEST {
                    break;
                }

                assert_eq!(Operation(op), Operation::RW);
                let data = harness.read_rx_data(gpas[&rx_id], hdr.len);
                rx_bytes.extend_from_slice(&data);
            }

            tracing::info!("received credit request after: {}", rx_bytes.len());
            assert_eq!(&rx_bytes, &sent_bytes[..rx_bytes.len()]);
            harness
                .wait_for_rx_used_timeout(Duration::from_millis(100))
                .await
                .expect_err("no more RX packets expected");

            // Send a credit update to allow the host to send more data.
            let mut hdr = harness.guest_header(1024, 5002, Operation::CREDIT_UPDATE, 0, 0);
            hdr.fwd_cnt = rx_bytes.len() as u32;
            harness.post_tx_packet(&hdr, &[]);
            remaining_chunk = Some(chunk[size..].to_vec());
        } else {
            i += 1;
        }

        sent_bytes.extend_from_slice(&chunk[..size]);
    }

    stream.get().shutdown(Shutdown::Both).unwrap();

    // Consume remaining data.
    loop {
        let (rx_id, _rx_len) = harness.wait_for_rx_used().await;
        let hdr = harness.read_header(gpas[&rx_id]);
        let op = hdr.op;
        match Operation(op) {
            Operation::CREDIT_REQUEST => {
                // The host may still run out of credit while draining the unix socket buffer.
                let mut hdr = harness.guest_header(1024, 5002, Operation::CREDIT_UPDATE, 0, 0);
                hdr.fwd_cnt = rx_bytes.len() as u32;
                harness.post_tx_packet(&hdr, &[]);
            }
            Operation::RW => {
                let data = harness.read_rx_data(gpas[&rx_id], hdr.len);
                rx_bytes.extend_from_slice(&data);
            }
            Operation::SHUTDOWN => {
                break;
            }
            op => panic!("unexpected operation: {:?}", op),
        }
        if Operation(op) == Operation::CREDIT_REQUEST {
            let mut hdr = harness.guest_header(1024, 5002, Operation::CREDIT_UPDATE, 0, 0);
            hdr.fwd_cnt = rx_bytes.len() as u32;
            harness.post_tx_packet(&hdr, &[]);
            continue;
        }
    }

    harness
        .wait_for_rx_used_timeout(Duration::from_millis(100))
        .await
        .expect_err("no more RX packets expected");

    if rx_bytes.len() != sent_bytes.len() {
        let count = rx_bytes.len().min(sent_bytes.len());
        // Find the first byte that differs.
        for i in 0..count {
            if rx_bytes[i] != sent_bytes[i] {
                panic!(
                    "data mismatch at byte {i}: sent {}, received {}",
                    sent_bytes[i], rx_bytes[i]
                );
            }
        }
    }

    assert_eq!(rx_bytes.len(), sent_bytes.len());
    assert_eq!(rx_bytes, sent_bytes);
}

/// Host sends data to the guest through an established connection using a
/// fragmented RX descriptor chain that forces the bounce buffer fallback.
///
/// The bounce buffer path is exercised when the writable descriptors in the
/// RX queue form a non-contiguous, non-page-aligned memory layout that cannot
/// be directly mapped. This test splits the RX buffer into two fragments
/// separated by a gap at non-page-aligned offsets.
#[async_test]
async fn bounce_buffer_rx_fragmented_descriptor(driver: DefaultDriver) {
    let tmp_dir = tempfile::tempdir().unwrap();
    let mut harness = TestHarness::new(&driver, tmp_dir);
    let mut listener = harness.create_port_listener(5040);
    harness.enable().await;

    let mut stream = harness
        .connect_guest_to_host(&mut listener, 1024, 5040)
        .await;

    // Build a fragmented RX descriptor chain:
    //   desc N   (writable): first fragment  — header + part of data
    //   desc N+1 (writable): second fragment — rest of data
    //
    // Place fragments at non-page-aligned GPAs separated by a gap so they
    // cannot be combined into a single contiguous mapping.

    let frag1_size: u32 = HDR_SIZE + 128; // header + 128 bytes of data
    let frag2_size: u32 = 128; // remaining 128 bytes

    let frag1_gpa = harness.alloc_data(frag1_size);
    // Skip 100 bytes to create a non-page-aligned gap.
    let _gap = harness.alloc_data(100);
    let frag2_gpa = harness.alloc_data(frag2_size);

    // Verify the fragments are at non-contiguous GPAs.
    assert_ne!(
        frag1_gpa + frag1_size as u64,
        frag2_gpa,
        "fragments must not be contiguous"
    );
    assert_ne!(frag1_gpa % 4096, 0, "frag1 should not be page-aligned");

    // Zero both fragments.
    harness
        .mem
        .write_at(frag1_gpa, &vec![0u8; frag1_size as usize])
        .unwrap();
    harness
        .mem
        .write_at(frag2_gpa, &vec![0u8; frag2_size as usize])
        .unwrap();

    // Build the descriptor chain: frag1 → frag2
    let head_desc = harness.next_rx_desc;
    harness.next_rx_desc += 2;

    write_descriptor(
        &harness.mem,
        RX_DESC_ADDR,
        head_desc,
        frag1_gpa,
        frag1_size,
        DescriptorFlags::new().with_write(true).with_next(true),
        head_desc + 1,
    );
    write_descriptor(
        &harness.mem,
        RX_DESC_ADDR,
        head_desc + 1,
        frag2_gpa,
        frag2_size,
        DescriptorFlags::new().with_write(true),
        0,
    );

    make_available(
        &harness.mem,
        RX_AVAIL_ADDR,
        QUEUE_SIZE,
        head_desc,
        &mut harness.rx_avail_idx,
    );
    harness.rx_queue_event.signal();

    // Write data from the host side. The payload is 256 bytes, which should
    // be split across the two fragments (128 in frag1 after the header,
    // 128 in frag2).
    let payload: Vec<u8> = (0..256).map(|i| (i % 251) as u8).collect();
    stream.write_all(&payload).unwrap();

    // Wait for the device to deliver the data to the guest rx queue.
    let (_rx_id, rx_len) = harness.wait_for_rx_used().await;
    assert!(
        rx_len >= HDR_SIZE + payload.len() as u32,
        "used len {rx_len} too small for header + payload"
    );

    // Verify the header in the first fragment.
    let rx_hdr = harness.read_header(frag1_gpa);
    let rx_op = rx_hdr.op;
    let rx_data_len = rx_hdr.len;
    assert_eq!(Operation(rx_op), Operation::RW, "expected RW data packet");
    assert_eq!(rx_data_len, payload.len() as u32);

    // Read data from frag1 (128 bytes after the header).
    let mut data1 = vec![0u8; 128];
    harness
        .mem
        .read_at(frag1_gpa + HDR_SIZE as u64, &mut data1)
        .unwrap();

    // Read data from frag2 (remaining 128 bytes).
    let mut data2 = vec![0u8; 128];
    harness.mem.read_at(frag2_gpa, &mut data2).unwrap();

    // Reassemble and verify.
    let mut received = Vec::with_capacity(256);
    received.extend_from_slice(&data1);
    received.extend_from_slice(&data2);
    assert_eq!(
        received, payload,
        "bounce buffer RX data mismatch: fragmented descriptor chain did not round-trip correctly"
    );
}

/// Guest sends data to the host using a fragmented TX descriptor chain that
/// forces the bounce buffer fallback.
///
/// The bounce buffer path is exercised when the readable descriptors in the
/// TX queue form a non-contiguous, non-page-aligned memory layout that cannot
/// be directly mapped. This test splits the TX packet's data payload into two
/// fragments separated by a gap at non-page-aligned offsets (the header is in
/// its own descriptor).
#[async_test]
async fn bounce_buffer_tx_fragmented_descriptor(driver: DefaultDriver) {
    let tmp_dir = tempfile::tempdir().unwrap();
    let mut harness = TestHarness::new(&driver, tmp_dir);
    let mut listener = harness.create_port_listener(5041);
    harness.enable().await;

    let mut stream = harness
        .connect_guest_to_host(&mut listener, 1024, 5041)
        .await;

    // Build a fragmented TX descriptor chain:
    //   desc N   (readable): VsockHeader
    //   desc N+1 (readable): first data fragment  (128 bytes)
    //   desc N+2 (readable): second data fragment (128 bytes)
    //
    // Place the data fragments at non-page-aligned GPAs separated by a gap
    // so they cannot be combined into a single contiguous mapping.

    let frag_size: u32 = 128;
    let total_data: u32 = frag_size * 2;

    let header_gpa = harness.alloc_data(HDR_SIZE);
    let frag1_gpa = harness.alloc_data(frag_size);
    // Skip 100 bytes to create a non-page-aligned gap.
    let _gap = harness.alloc_data(100);
    let frag2_gpa = harness.alloc_data(frag_size);

    // Verify the fragments are at non-contiguous GPAs.
    assert_ne!(
        frag1_gpa + frag_size as u64,
        frag2_gpa,
        "fragments must not be contiguous"
    );
    assert_ne!(frag1_gpa % 4096, 0, "frag1 should not be page-aligned");

    // Write the vsock header.
    let header = harness.guest_header(1024, 5041, Operation::RW, total_data, 0);
    harness.mem.write_at(header_gpa, header.as_bytes()).unwrap();

    // Write recognizable patterns into the two data fragments.
    let pattern1: Vec<u8> = (0..frag_size).map(|i| (i % 251) as u8).collect();
    let pattern2: Vec<u8> = (0..frag_size).map(|i| ((i + 100) % 251) as u8).collect();
    harness.mem.write_at(frag1_gpa, &pattern1).unwrap();
    harness.mem.write_at(frag2_gpa, &pattern2).unwrap();

    // Build descriptor chain: header → frag1 → frag2
    let head_desc = harness.next_tx_desc;
    harness.next_tx_desc += 3;

    write_descriptor(
        &harness.mem,
        TX_DESC_ADDR,
        head_desc,
        header_gpa,
        HDR_SIZE,
        DescriptorFlags::new().with_next(true),
        head_desc + 1,
    );
    write_descriptor(
        &harness.mem,
        TX_DESC_ADDR,
        head_desc + 1,
        frag1_gpa,
        frag_size,
        DescriptorFlags::new().with_next(true),
        head_desc + 2,
    );
    write_descriptor(
        &harness.mem,
        TX_DESC_ADDR,
        head_desc + 2,
        frag2_gpa,
        frag_size,
        DescriptorFlags::new(),
        0,
    );

    make_available(
        &harness.mem,
        TX_AVAIL_ADDR,
        QUEUE_SIZE,
        head_desc,
        &mut harness.tx_avail_idx,
    );
    harness.tx_queue_event.signal();

    // Wait for the TX descriptor to be consumed.
    let (_tx_id, _tx_len) = harness.wait_for_tx_used().await;

    // Read the data on the host side — should be pattern1 ++ pattern2.
    let mut received = vec![0u8; total_data as usize];
    stream.read_exact(&mut received).unwrap();

    let mut expected = Vec::with_capacity(total_data as usize);
    expected.extend_from_slice(&pattern1);
    expected.extend_from_slice(&pattern2);
    assert_eq!(
        received, expected,
        "bounce buffer TX data mismatch: fragmented descriptor chain did not round-trip correctly"
    );
}

/// Host-initiated shutdown: the host closes the write side of its socket, and the device forwards a
/// SHUTDOWN packet to the guest. After the graceful shutdown timeout, a RST packet is sent to tear
/// down the connection.
/// N.B. This test takes a few seconds because it has to wait for the shutdown timeout twice.
#[async_test]
async fn host_shutdown(driver: DefaultDriver) {
    let tmp_dir = tempfile::tempdir().unwrap();
    let mut harness = TestHarness::new(&driver, tmp_dir);
    let mut listener = harness.create_port_listener(5030);
    harness.enable().await;

    let stream = harness
        .connect_guest_to_host(&mut listener, 1024, 5030)
        .await;

    // Post rx buffers so the device can deliver SHUTDOWN and RST packets.
    let mut rx_gpas = Vec::new();
    for _ in 0..4 {
        let (_desc, gpa) = harness.post_rx_buffer(HDR_SIZE + 4096);
        rx_gpas.push(gpa);
    }

    // Close the host socket. The device detects EOF on the socket read and
    // sends a SHUTDOWN to the guest, then starts the graceful shutdown timer.
    stream.shutdown(Shutdown::Write).unwrap();

    // Wait for the SHUTDOWN packet, skipping any control packets.
    let mut rx_buf_idx = 0;
    loop {
        let (_rx_id, _rx_len) = harness.wait_for_rx_used().await;
        let gpa = rx_gpas[rx_buf_idx];
        rx_buf_idx += 1;

        let hdr = harness.read_header(gpa);
        let op = hdr.op;
        if Operation(op) == Operation::SHUTDOWN {
            let dst_cid = hdr.dst_cid;
            let dst_port = hdr.dst_port;
            let src_port = hdr.src_port;
            assert_eq!(dst_cid, GUEST_CID);
            assert_eq!(dst_port, 1024);
            assert_eq!(src_port, 5030);
            assert!(
                hdr.shutdown_flags().send(),
                "SHUTDOWN should have the send flag set"
            );
            break;
        }
    }

    // On Windows, we cannot distinguish read and write shutdown so even just write will trigger the
    // timeout.
    #[cfg(not(windows))]
    {
        // Since only read was shutdown, we should NOT yet get an RST packet.
        // N.B. The graceful shutdown timeout is 2 seconds.
        if let Ok((rx_id, _rx_len)) = harness
            .wait_for_rx_used_timeout(Duration::from_secs(3))
            .await
        {
            let hdr = harness.read_header(rx_gpas[rx_id as usize]);
            panic!(
                "unexpected RX packet before graceful shutdown timeout: {:?}",
                hdr
            );
        }

        // Shutting down the read side too should trigger the timeout.
        stream.shutdown(Shutdown::Both).unwrap();
    }

    loop {
        let (_rx_id, _rx_len) = harness.wait_for_rx_used().await;
        let gpa = rx_gpas[rx_buf_idx];
        rx_buf_idx += 1;

        let hdr = harness.read_header(gpa);
        let op = hdr.op;
        if Operation(op) == Operation::RST {
            let dst_cid = hdr.dst_cid;
            let dst_port = hdr.dst_port;
            let src_port = hdr.src_port;
            assert_eq!(dst_cid, GUEST_CID);
            assert_eq!(dst_port, 1024);
            assert_eq!(src_port, 5030);
            break;
        }
    }
}

/// Stress test: spawn multiple host threads that rapidly connect, send data, and disconnect.
///
/// N.B. Temporarily ignore on Windows since it seems to occasionally fail.
#[async_test]
#[cfg_attr(windows, ignore)]
async fn stress_test(driver: DefaultDriver) {
    let tmp_dir = tempfile::tempdir().unwrap();
    let mut harness = TestHarness::new(&driver, tmp_dir);
    harness.enable().await;

    let host_listener_path = harness.host_listener_path.clone();

    // Spawn 10 host-side connection threads.
    let threads: Vec<_> = (0..10)
        .map(|_| {
            let path = host_listener_path.clone();
            thread::spawn(move || connection_thread(path))
        })
        .collect();

    // Guest side: accept incoming connections and echo data back.
    // Track per-connection fwd_cnt keyed by (device_port, guest_port).
    let mut connections: HashMap<(u32, u32), u32> = HashMap::new();
    let mut completed = 0;

    while completed < 10 {
        // Reset descriptor and data allocators — safe because we fully
        // consume each rx/tx pair before looping.
        harness.next_rx_desc = 0;
        harness.next_tx_desc = 0;
        harness.next_data_offset = DATA_BASE;

        // Post one rx buffer large enough for header + max payload (16 KB).
        let (_desc, gpa) = harness.post_rx_buffer(HDR_SIZE + 16384);
        let (_rx_id, _rx_len) = CancelContext::new()
            .with_timeout(Duration::from_secs(30))
            .until_cancelled(harness.wait_for_rx_used())
            .await
            .expect("timed out waiting for rx packet");
        let hdr = harness.read_header(gpa);

        match Operation(hdr.op) {
            Operation::REQUEST => {
                // Accept the connection.
                let response = VsockHeader {
                    src_cid: GUEST_CID,
                    dst_cid: VSOCK_CID_HOST,
                    src_port: hdr.dst_port,
                    dst_port: hdr.src_port,
                    len: 0,
                    socket_type: SocketType::STREAM.0,
                    op: Operation::RESPONSE.0,
                    flags: 0,
                    buf_alloc: GUEST_BUF_ALLOC,
                    fwd_cnt: 0,
                };
                harness.post_tx_packet(&response, &[]);
                harness.wait_for_tx_used().await;
                connections.insert((hdr.src_port, hdr.dst_port), 0);
            }
            Operation::RW => {
                let data = harness.read_rx_data(gpa, hdr.len);
                let key = (hdr.src_port, hdr.dst_port);
                let fwd_cnt = connections
                    .get_mut(&key)
                    .expect("RW for unknown connection");
                *fwd_cnt += hdr.len;

                let echo_hdr = VsockHeader {
                    src_cid: GUEST_CID,
                    dst_cid: VSOCK_CID_HOST,
                    src_port: hdr.dst_port,
                    dst_port: hdr.src_port,
                    len: data.len() as u32,
                    socket_type: SocketType::STREAM.0,
                    op: Operation::RW.0,
                    flags: 0,
                    buf_alloc: GUEST_BUF_ALLOC,
                    fwd_cnt: *fwd_cnt,
                };
                harness.post_tx_packet(&echo_hdr, &data);
                harness.wait_for_tx_used().await;
            }
            Operation::SHUTDOWN => {
                let key = (hdr.src_port, hdr.dst_port);
                let fwd_cnt = connections.get(&key).copied().unwrap_or(0);
                let rst_hdr = VsockHeader {
                    src_cid: GUEST_CID,
                    dst_cid: VSOCK_CID_HOST,
                    src_port: hdr.dst_port,
                    dst_port: hdr.src_port,
                    len: 0,
                    socket_type: SocketType::STREAM.0,
                    op: Operation::RST.0,
                    flags: 0,
                    buf_alloc: GUEST_BUF_ALLOC,
                    fwd_cnt,
                };
                harness.post_tx_packet(&rst_hdr, &[]);
                harness.wait_for_tx_used().await;
                completed += 1;
            }
            Operation::CREDIT_REQUEST => {
                // Respond with current credit so the device can continue sending.
                let key = (hdr.src_port, hdr.dst_port);
                let fwd_cnt = connections.get(&key).copied().unwrap_or(0);
                let credit_hdr = VsockHeader {
                    src_cid: GUEST_CID,
                    dst_cid: VSOCK_CID_HOST,
                    src_port: hdr.dst_port,
                    dst_port: hdr.src_port,
                    len: 0,
                    socket_type: SocketType::STREAM.0,
                    op: Operation::CREDIT_UPDATE.0,
                    flags: 0,
                    buf_alloc: GUEST_BUF_ALLOC,
                    fwd_cnt,
                };
                harness.post_tx_packet(&credit_hdr, &[]);
                harness.wait_for_tx_used().await;
            }
            _ => {
                // Ignore other packet types (e.g., CREDIT_UPDATE from device).
            }
        }
    }

    // Wait for all threads to complete.
    for t in threads {
        t.join().expect("connection thread panicked");
    }
}

fn connection_thread(host_listener_path: PathBuf) {
    let mut stream = unix_socket::UnixStream::connect(host_listener_path).unwrap();
    stream.write_all(b"CONNECT 1234\n").unwrap();
    // Wait for OK response.
    let mut buf = [0u8; 64];
    let n = stream.read(&mut buf).unwrap();
    let response = std::str::from_utf8(&buf[..n]).unwrap();
    assert!(
        response.starts_with("OK "),
        "unexpected response: {response}"
    );

    const CHUNK_SIZE: usize = 16384;
    // random number of chunks between 1 and 100
    let num_chunks = getrandom::u32().unwrap() as usize % 100 + 1;

    for _ in 0..num_chunks {
        let mut chunk = vec![0u8; CHUNK_SIZE];
        getrandom::fill(&mut chunk).unwrap();
        stream.write_all(&chunk).unwrap();
        // Receive echo from the guest.
        let mut received = vec![0u8; CHUNK_SIZE];
        stream.read_exact(&mut received).unwrap();
        assert_eq!(received, chunk, "echoed data does not match sent data");
        thread::yield_now();
    }

    stream.shutdown(Shutdown::Both).unwrap();
}
