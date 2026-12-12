// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Core SCSI traits and types for the OpenVMM storage stack.
//!
//! Defines the [`AsyncScsiDisk`] trait — the interface between SCSI transport
//! layers (`storvsp`, IDE/ATAPI) and SCSI device implementations
//! (`SimpleScsiDisk`, `SimpleScsiDvd`). Also defines
//! [`Request`], [`ScsiResult`], and save/restore types for SCSI devices.
//!
//! Implementations must fit within [`ASYNC_SCSI_DISK_STACK_SIZE`] or the
//! returned future will be heap-allocated via `StackFuture::from_or_box`.

#![forbid(unsafe_code)]

use event_listener::Event;
use inspect::Inspect;
use parking_lot::Mutex;
use scsi_buffers::RequestBuffers;
use scsi_defs::ScsiOp;
use scsi_defs::ScsiStatus;
use scsi_defs::srb::SrbStatus;
use stackfuture::StackFuture;
use std::sync::Arc;
use std::sync::atomic::AtomicU8;
use std::sync::atomic::Ordering;
use vm_resource::CanResolveTo;
use vm_resource::kind::ScsiDeviceHandleKind;
use vmcore::save_restore::RestoreError;
use vmcore::save_restore::SaveError;
use vmcore::vm_task::VmTaskDriverSource;

impl CanResolveTo<ResolvedScsiDevice> for ScsiDeviceHandleKind {
    type Input<'a> = ResolveScsiDeviceHandleParams<'a>;
}

/// A resolved [`AsyncScsiDisk`].
pub struct ResolvedScsiDevice(pub Arc<dyn AsyncScsiDisk>);

impl<T: 'static + AsyncScsiDisk> From<T> for ResolvedScsiDevice {
    fn from(value: T) -> Self {
        Self(Arc::new(value))
    }
}

/// Parameters used when ersolving [`ScsiDeviceHandleKind`].
pub struct ResolveScsiDeviceHandleParams<'a> {
    /// The VM task driver source.
    pub driver_source: &'a VmTaskDriverSource,
}

/// The amount of space reserved for an AsyncScsiDisk-returned future
///
/// This was chosen by running `cargo test --package scsidisk --lib -- --exact --no-capture` and looking at the required
/// size that was given in the failure message
pub const ASYNC_SCSI_DISK_STACK_SIZE: usize = 1256 + 336;

/// Orders requests whose transport submission order must be preserved.
#[derive(Default)]
pub struct ScsiRequestSequencer {
    tail: Option<Arc<ScsiRequestNode>>,
}

/// An admission token reserved synchronously before a request is scheduled.
#[derive(Default)]
pub struct ScsiRequestToken {
    node: Option<Arc<ScsiRequestNode>>,
}

/// Releases the next ordered request when dropped.
#[derive(Default)]
pub struct ScsiRequestCompletion(Option<Arc<ScsiRequestNode>>);

struct PendingScsiRequest(Option<Arc<ScsiRequestNode>>);

struct ScsiRequestNode {
    previous: Mutex<Option<Arc<ScsiRequestNode>>>,
    state: AtomicU8,
    changed: Event,
}

const REQUEST_PENDING: u8 = 0;
const REQUEST_CANCELLED: u8 = 1;
const REQUEST_COMPLETE: u8 = 2;

impl ScsiRequestNode {
    fn new(previous: Option<Arc<Self>>) -> Self {
        Self {
            previous: Mutex::new(previous),
            state: AtomicU8::new(REQUEST_PENDING),
            changed: Event::new(),
        }
    }

    fn cancel(&self) {
        self.state.store(REQUEST_CANCELLED, Ordering::Release);
        self.changed.notify(usize::MAX);
    }

    fn complete(&self) {
        self.previous.lock().take();
        self.state.store(REQUEST_COMPLETE, Ordering::Release);
        self.changed.notify(usize::MAX);
    }
}

impl ScsiRequestSequencer {
    /// Returns a token chained after earlier ordered requests.
    pub fn next(&mut self, ordered: bool) -> ScsiRequestToken {
        if ordered {
            let node = Arc::new(ScsiRequestNode::new(self.tail.take()));
            self.tail = Some(node.clone());
            ScsiRequestToken { node: Some(node) }
        } else {
            ScsiRequestToken::default()
        }
    }
}

impl ScsiRequestToken {
    /// Waits for earlier requests and returns a completion guard.
    pub async fn wait(mut self) -> ScsiRequestCompletion {
        let Some(node) = self.node.take() else {
            return ScsiRequestCompletion::default();
        };
        let mut pending = PendingScsiRequest(Some(node.clone()));
        let mut previous = node.previous.lock().clone();
        while let Some(predecessor) = previous {
            match predecessor.state.load(Ordering::Acquire) {
                REQUEST_COMPLETE => break,
                REQUEST_CANCELLED => {
                    previous = predecessor.previous.lock().clone();
                }
                REQUEST_PENDING => {
                    let listener = predecessor.changed.listen();
                    if predecessor.state.load(Ordering::Acquire) == REQUEST_PENDING {
                        listener.await;
                    }
                    previous = Some(predecessor);
                }
                _ => unreachable!(),
            }
        }
        pending.0.take();
        ScsiRequestCompletion(Some(node))
    }
}

impl Drop for ScsiRequestToken {
    fn drop(&mut self) {
        if let Some(node) = self.node.take() {
            node.cancel();
        }
    }
}

impl Drop for PendingScsiRequest {
    fn drop(&mut self) {
        if let Some(node) = self.0.take() {
            node.cancel();
        }
    }
}

impl Drop for ScsiRequestCompletion {
    fn drop(&mut self) {
        if let Some(node) = self.0.take() {
            node.complete();
        }
    }
}

/// Trait for issuing SCSI device requests.
pub trait AsyncScsiDisk: Send + Sync + Inspect + ScsiSaveRestore {
    /// Reserves request ordering before the transport schedules the operation.
    ///
    /// Transports must call this synchronously in submission order and retain
    /// the returned token until [`execute_scsi`](Self::execute_scsi) completes.
    fn request_token(&self, _request: &Request) -> ScsiRequestToken {
        ScsiRequestToken::default()
    }

    /// Executes a SCSI request.
    fn execute_scsi<'a>(
        &'a self,
        external_data: &'a RequestBuffers<'a>,
        request: &'a Request,
    ) -> StackFuture<'a, ScsiResult, { ASYNC_SCSI_DISK_STACK_SIZE }>;

    /// Returns whether this device exposes zoned media semantics.
    fn is_zoned(&self) -> bool {
        false
    }

    /// Drops the state that belongs to the initiator, called when the I_T nexus
    /// is lost.
    ///
    /// SAM defines several pieces of device state as scoped to the nexus rather
    /// than to the device: pending sense data, unit attention conditions, and
    /// the PREVENT ALLOW MEDIUM REMOVAL setting. When the initiator goes away,
    /// so should they, or the next initiator inherits decisions it never made.
    ///
    /// State describing the DEVICE rather than the nexus does not belong here.
    /// An ejected tray stays ejected and a persistent reservation survives,
    /// which is what real hardware does across a bus reset.
    ///
    /// The default does nothing, for a device holding no nexus-scoped state.
    fn clear_nexus_state(&self) {}
}

/// Indicates that a request targets a sequential-write-required zone.
pub const SRB_FLAGS_SEQUENTIAL_REQUIRED: u32 = 0x0000_1000;

/// A SCSI request.
#[derive(Debug)]
pub struct Request {
    /// The SCSI CDB (Command Descriptor Block).
    pub cdb: [u8; 0x10],
    /// Additional flags from the SCSI request block.
    pub srb_flags: u32,
}

impl Request {
    /// Returns the SCSI request operation from the CDB.
    pub fn scsiop(&self) -> ScsiOp {
        ScsiOp(self.cdb[0])
    }
}

/// The result of a SCSI request.
#[derive(Debug)]
pub struct ScsiResult {
    /// The SCSI status.
    pub scsi_status: ScsiStatus,
    /// The SRB status.
    ///
    /// TODO: move computation of this to storvsp.
    pub srb_status: SrbStatus,
    /// The number of bytes that were transferred.
    pub tx: usize,
    /// The sense data for a failed request.
    pub sense_data: Option<scsi_defs::SenseData>,
}

/// Trait to save/restore SCSI devices.
pub trait ScsiSaveRestore {
    /// Save the device state.
    fn save(&self) -> Result<Option<save_restore::ScsiSavedState>, SaveError>;
    /// Restore the device state.
    fn restore(&self, state: &save_restore::ScsiSavedState) -> Result<(), RestoreError>;
}

pub mod save_restore {
    //! SCSI device saved state definitions.

    #![expect(missing_docs)]

    use mesh::payload::Protobuf;

    #[derive(Debug, Copy, Clone, Eq, PartialEq, Protobuf)]
    #[mesh(package = "storage.scsi.common")]
    pub struct SavedSenseData {
        #[mesh(1)]
        pub sense_key: u8,
        #[mesh(2)]
        pub additional_sense_code: u8,
        #[mesh(3)]
        pub additional_sense_code_qualifier: u8,
    }

    #[derive(Debug, Copy, Clone, Protobuf)]
    #[mesh(package = "storage.scsi.disk")]
    pub struct ScsiDiskSavedState {
        #[mesh(1)]
        pub sector_count: u64,
        #[mesh(2)]
        pub sense_data: Option<SavedSenseData>,
    }

    #[derive(Debug, Protobuf, Copy, Clone)]
    #[mesh(package = "storage.scsi")]
    pub enum ScsiSavedState {
        #[mesh(1)]
        ScsiDvd(ScsiDvdSavedState),
        #[mesh(2)]
        ScsiDisk(ScsiDiskSavedState),
    }

    #[derive(Debug, Protobuf, Copy, Clone)]
    #[mesh(package = "storage.scsi.dvd")]
    pub struct ScsiDvdSavedState {
        #[mesh(1)]
        pub sense_data: Option<SavedSenseData>,
        #[mesh(2)]
        pub persistent: bool,
        #[mesh(3)]
        pub prevent: bool,
        #[mesh(4)]
        pub drive_state: DriveState,
        #[mesh(5)]
        pub pending_medium_event: IsoMediumEvent,
    }

    #[derive(Debug, Default, PartialEq, Eq, Copy, Clone, inspect::Inspect, Protobuf)]
    #[expect(clippy::enum_variant_names)]
    #[mesh(package = "storage.scsi.dvd")]
    pub enum DriveState {
        #[mesh(1)]
        MediumPresentTrayOpen,
        #[mesh(2)]
        MediumPresentTrayClosed,
        #[mesh(3)]
        MediumNotPresentTrayOpen,
        #[default]
        #[mesh(4)]
        MediumNotPresentTrayClosed,
    }

    impl DriveState {
        pub fn tray_open(&self) -> bool {
            *self == DriveState::MediumPresentTrayOpen
                || *self == DriveState::MediumNotPresentTrayOpen
        }

        pub fn medium_present(&self) -> bool {
            *self == DriveState::MediumPresentTrayOpen
                || *self == DriveState::MediumPresentTrayClosed
        }
    }

    #[derive(Debug, Default, Copy, Clone, PartialEq, Eq, Protobuf)]
    #[mesh(package = "storage.scsi.dvd")]
    pub enum IsoMediumEvent {
        #[default]
        #[mesh(1)]
        None = 0x00,
        #[mesh(2)]
        NoMediaToMedia = 0x01,
        #[mesh(3)]
        MediaToNoMedia = 0x02,
        #[mesh(4)]
        MediaToMedia = 0x03,
    }
}
