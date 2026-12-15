// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Guest-cooperative CPU ejection. Device accesses never wait for a VP.
//!
//! Each 16-byte slot exposes four DWORD registers: presence, write-one-to-clear
//! notifications, eject request/stop-in-progress, and guest `_OST` completion.

use chipset_device::ChipsetDevice;
use chipset_device::io::IoError;
use chipset_device::io::IoResult;
use chipset_device::mmio::MmioIntercept;
use inspect::InspectMut;
use parking_lot::Mutex;
use std::ops::RangeInclusive;
use std::sync::Arc;
use thiserror::Error;
use vmcore::device_state::ChangeDeviceState;
use vmcore::line_interrupt::LineInterrupt;
use vmcore::save_restore::RestoreError;
use vmcore::save_restore::SaveError;
use vmcore::save_restore::SaveRestore;

/// One page of independent 16-byte slots, avoiding a shared guest selector.
pub const MMIO_BASE: u64 = 0xfed9_0000;
/// Maximum slots representable by the controller's MMIO page.
pub const MAX_CPUS: u32 = 256;
/// Dedicated non-ISA IOAPIC input.
pub const IRQ: u32 = 18;

const OST_EJECT_IN_PROGRESS: u32 = 0x84;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Absent,
    Present,
    RemoveRequested,
    Stopping,
    AwaitingGuest,
    Failed { present: bool },
}

struct Slot {
    phase: Phase,
    requested: bool,
    notification: u32,
    error: Option<String>,
}

impl Slot {
    fn present(&self) -> bool {
        matches!(
            self.phase,
            Phase::Present
                | Phase::RemoveRequested
                | Phase::Stopping
                | Phase::Failed { present: true }
        )
    }

    fn pending(&self) -> bool {
        matches!(
            self.phase,
            Phase::RemoveRequested | Phase::Stopping | Phase::AwaitingGuest | Phase::Failed { .. }
        )
    }
}

struct State {
    slots: Vec<Slot>,
    boot_count: u32,
    epoch: u64,
    interrupt: LineInterrupt,
    eject: mesh::Sender<(u32, u64)>,
}

impl State {
    fn sync_interrupt(&self) {
        self.interrupt
            .set_level(self.slots.iter().any(|slot| slot.notification != 0));
    }

    fn failed(&self) -> bool {
        self.slots
            .iter()
            .any(|slot| matches!(slot.phase, Phase::Failed { .. }))
    }

    fn error(&self) -> Option<&str> {
        self.slots
            .iter()
            .filter(|slot| matches!(slot.phase, Phase::Failed { .. }))
            .chain(self.slots.iter())
            .find_map(|slot| slot.error.as_deref())
    }

    fn validate(&self, indices: &[u32], removing: bool) -> Result<(), CpuHotplugError> {
        if indices.is_empty() {
            return Err(CpuHotplugError::Empty);
        }
        let mut seen = [false; MAX_CPUS as usize];
        for &index in indices {
            if index as usize >= self.slots.len() {
                return Err(CpuHotplugError::InvalidProcessor(index));
            }
            if removing && index == 0 {
                return Err(CpuHotplugError::BootstrapProcessor);
            }
            if std::mem::replace(&mut seen[index as usize], true) {
                return Err(CpuHotplugError::DuplicateProcessor(index));
            }
        }
        if self.failed() {
            return Err(CpuHotplugError::Failed(
                self.error().unwrap_or("CPU cleanup failed").to_owned(),
            ));
        }
        if let Some(&index) = indices
            .iter()
            .find(|&&index| self.slots[index as usize].pending())
        {
            return Err(CpuHotplugError::Busy(index));
        }
        Ok(())
    }

    fn reset(&mut self) {
        self.epoch = self.epoch.wrapping_add(1);
        for (index, slot) in self.slots.iter_mut().enumerate() {
            slot.requested = index < self.boot_count as usize;
            slot.phase = if index < self.boot_count as usize {
                Phase::Present
            } else {
                Phase::Absent
            };
            slot.notification = 0;
            slot.error = None;
        }
        self.sync_interrupt();
    }
}

/// Runtime CPU information. Online state belongs to the guest, not this device.
pub struct CpuState {
    pub maximum: u32,
    pub desired: Vec<u32>,
    pub present: Vec<u32>,
    pub pending: Vec<u32>,
    pub errors: Vec<(u32, String)>,
}

/// Invalid management operation on the CPU controller.
#[derive(Debug, Error)]
pub enum CpuHotplugError {
    #[error("processor count must be between 1 and {0}")]
    InvalidCount(u32),
    #[error("at least one processor must be specified")]
    Empty,
    #[error("invalid processor index {0}")]
    InvalidProcessor(u32),
    #[error("duplicate processor index {0}")]
    DuplicateProcessor(u32),
    #[error("cannot remove the bootstrap processor")]
    BootstrapProcessor,
    #[error("VP {0} removal is still pending")]
    Busy(u32),
    #[error("CPU operation failed; reset is required: {0}")]
    Failed(String),
}

/// Host-side control of the guest-visible CPU slots.
#[derive(Clone)]
pub struct CpuHotplugControl(Arc<Mutex<State>>);

impl CpuHotplugControl {
    /// Configured boot subset, independent of in-flight operations.
    pub fn boot_count(&self) -> u32 {
        self.0.lock().boot_count
    }

    /// Reset generation used to reject stale partition requests.
    pub fn epoch(&self) -> u64 {
        self.0.lock().epoch
    }

    pub fn state(&self) -> CpuState {
        let state = self.0.lock();
        CpuState {
            maximum: state.slots.len() as u32,
            desired: state
                .slots
                .iter()
                .enumerate()
                .filter(|(_, slot)| slot.requested)
                .map(|(index, _)| index as u32)
                .collect(),
            present: state
                .slots
                .iter()
                .enumerate()
                .filter(|(_, s)| s.present())
                .map(|(i, _)| i as u32)
                .collect(),
            pending: state
                .slots
                .iter()
                .enumerate()
                .filter(|(_, s)| s.pending())
                .map(|(i, _)| i as u32)
                .collect(),
            errors: state
                .slots
                .iter()
                .enumerate()
                .filter_map(|(index, slot)| slot.error.clone().map(|error| (index as u32, error)))
                .collect(),
        }
    }

    /// Validates an addition and returns only the slots needing admission.
    pub fn prepare_add(&self, indices: &[u32]) -> Result<Vec<u32>, CpuHotplugError> {
        let state = self.0.lock();
        state.validate(indices, false)?;
        Ok(indices
            .iter()
            .copied()
            .filter(|&i| state.slots[i as usize].phase == Phase::Absent)
            .collect())
    }

    /// Publishes validated additions after all new VPs have been admitted.
    pub fn publish_add(&self, indices: &[u32]) {
        let mut state = self.0.lock();
        for &index in indices {
            let slot = &mut state.slots[index as usize];
            slot.requested = true;
            slot.error = None;
            if slot.phase == Phase::Absent {
                slot.phase = Phase::Present;
                slot.notification = 1;
            }
        }
        state.sync_interrupt();
    }

    /// Requests guest-coordinated removal of the selected processors.
    pub fn request_remove(&self, indices: &[u32]) -> Result<(), CpuHotplugError> {
        let mut state = self.0.lock();
        state.validate(indices, true)?;
        for &index in indices {
            let slot = &mut state.slots[index as usize];
            slot.requested = false;
            slot.error = None;
            if slot.phase == Phase::Present {
                slot.phase = Phase::RemoveRequested;
                slot.notification |= 2;
            }
        }
        state.sync_interrupt();
        Ok(())
    }

    /// Ignores queued work from before reset or a duplicate guest command.
    pub fn needs_stop(&self, index: u32, epoch: u64) -> bool {
        let state = self.0.lock();
        state.epoch == epoch
            && state
                .slots
                .get(index as usize)
                .is_some_and(|s| s.phase == Phase::Stopping)
    }

    /// Guest presence changes only once the backend acknowledges quiescence.
    pub fn complete_stop(&self, index: u32, epoch: u64, result: Result<(), String>) {
        let mut state = self.0.lock();
        if state.epoch != epoch {
            return;
        }
        let Some(slot) = state.slots.get_mut(index as usize) else {
            return;
        };
        if slot.phase != Phase::Stopping {
            return;
        }
        match result {
            Ok(()) => slot.phase = Phase::AwaitingGuest,
            Err(error) => {
                slot.phase = Phase::Failed { present: true };
                tracing::error!(vp_index = index, error = %error, "CPU ejection failed after guest detach");
                slot.error = Some(format!("VP {index} stop failed: {error:#}"));
            }
        }
    }
}

/// MMIO controller and GED interrupt source for a fixed processor topology.
pub struct CpuHotplug {
    control: CpuHotplugControl,
    region: (&'static str, RangeInclusive<u64>),
}

impl CpuHotplug {
    pub fn new(
        boot_count: u32,
        maximum: u32,
        interrupt: LineInterrupt,
        eject: mesh::Sender<(u32, u64)>,
    ) -> Result<(Self, CpuHotplugControl), CpuHotplugError> {
        if boot_count == 0 || boot_count > maximum || maximum > MAX_CPUS {
            return Err(CpuHotplugError::InvalidCount(maximum.min(MAX_CPUS)));
        }
        let control = CpuHotplugControl(Arc::new(Mutex::new(State {
            slots: (0..maximum)
                .map(|i| Slot {
                    phase: if i < boot_count {
                        Phase::Present
                    } else {
                        Phase::Absent
                    },
                    requested: i < boot_count,
                    notification: 0,
                    error: None,
                })
                .collect(),
            boot_count,
            epoch: 0,
            interrupt,
            eject,
        })));
        Ok((
            Self {
                control: control.clone(),
                region: ("cpu-hotplug", MMIO_BASE..=MMIO_BASE + 0xfff),
            },
            control,
        ))
    }
}

impl InspectMut for CpuHotplug {
    fn inspect_mut(&mut self, req: inspect::Request<'_>) {
        let state = self.control.state();
        req.respond()
            .field("maximum", state.maximum)
            .field("desired", inspect::iter_by_index(state.desired))
            .field("present", inspect::iter_by_index(state.present))
            .field("pending", inspect::iter_by_index(state.pending))
            .field("errors", inspect::iter_by_key(state.errors));
    }
}

impl ChipsetDevice for CpuHotplug {
    fn supports_mmio(&mut self) -> Option<&mut dyn MmioIntercept> {
        Some(self)
    }
}

impl MmioIntercept for CpuHotplug {
    fn mmio_read(&mut self, address: u64, data: &mut [u8]) -> IoResult {
        if data.len() != 4 || address & 3 != 0 {
            return IoResult::Err(IoError::InvalidAccessSize);
        }
        let Some(offset) = address.checked_sub(MMIO_BASE) else {
            return IoResult::Err(IoError::InvalidRegister);
        };
        let state = self.control.0.lock();
        let Some(slot) = state.slots.get((offset / 16) as usize) else {
            return IoResult::Err(IoError::InvalidRegister);
        };
        let value: u32 = match offset % 16 {
            0 => {
                if slot.present() {
                    0xf
                } else {
                    0
                }
            }
            4 => slot.notification,
            8 => u32::from(slot.phase == Phase::Stopping),
            12 => 0,
            _ => return IoResult::Err(IoError::InvalidRegister),
        };
        data.copy_from_slice(&value.to_le_bytes());
        IoResult::Ok
    }

    fn mmio_write(&mut self, address: u64, data: &[u8]) -> IoResult {
        let Ok(bytes) = <[u8; 4]>::try_from(data) else {
            return IoResult::Err(IoError::InvalidAccessSize);
        };
        if address & 3 != 0 {
            return IoResult::Err(IoError::UnalignedAccess);
        }
        let Some(offset) = address.checked_sub(MMIO_BASE) else {
            return IoResult::Err(IoError::InvalidRegister);
        };
        let index = offset / 16;
        let value = u32::from_le_bytes(bytes);
        let mut state = self.control.0.lock();
        let Some(slot) = state.slots.get_mut(index as usize) else {
            return IoResult::Err(IoError::InvalidRegister);
        };
        match offset % 16 {
            4 => slot.notification &= !value,
            8 if value == 1 && index != 0 && slot.phase == Phase::RemoveRequested => {
                slot.phase = Phase::Stopping;
                state.eject.send((index as u32, state.epoch));
            }
            8 => tracelimit::warn_ratelimited!(index, value, "ignoring unexpected CPU eject"),
            12 if value == 0 && slot.phase == Phase::AwaitingGuest => {
                slot.phase = Phase::Absent;
                slot.notification = 0;
            }
            12 if value != 0
                && value != OST_EJECT_IN_PROGRESS
                && slot.phase == Phase::RemoveRequested =>
            {
                slot.phase = Phase::Present;
                slot.notification = 0;
                slot.error = Some(format!(
                    "guest refused VP {index} removal before detach (_OST={value:#x})"
                ));
            }
            12 if value != 0
                && value != OST_EJECT_IN_PROGRESS
                && matches!(slot.phase, Phase::Stopping | Phase::AwaitingGuest) =>
            {
                slot.phase = Phase::Failed {
                    present: slot.present(),
                };
                slot.error = Some(format!(
                    "guest failed VP {index} ejection after detach (_OST={value:#x}); reset required"
                ));
            }
            12 => {}
            _ => return IoResult::Err(IoError::InvalidRegister),
        }
        state.sync_interrupt();
        IoResult::Ok
    }

    fn get_static_regions(&mut self) -> &[(&str, RangeInclusive<u64>)] {
        std::slice::from_ref(&self.region)
    }
}

impl ChangeDeviceState for CpuHotplug {
    fn start(&mut self) {}

    async fn stop(&mut self) {}

    async fn reset(&mut self) {
        self.control.0.lock().reset();
    }
}

impl SaveRestore for CpuHotplug {
    type SavedState = vmcore::save_restore::SavedStateNotSupported;

    fn save(&mut self) -> Result<Self::SavedState, SaveError> {
        Err(SaveError::NotSupported)
    }

    fn restore(&mut self, _saved: Self::SavedState) -> Result<(), RestoreError> {
        Err(RestoreError::SavedStateNotSupported)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use test_with_tracing::test;
    use vmcore::line_interrupt::LineSetTarget;

    #[derive(Default)]
    struct Interrupts(Mutex<bool>);

    impl LineSetTarget for Interrupts {
        fn set_irq(&self, _: u32, high: bool) {
            *self.0.lock() = high;
        }
    }

    fn fixture() -> (
        CpuHotplug,
        CpuHotplugControl,
        mesh::Receiver<(u32, u64)>,
        Arc<Interrupts>,
    ) {
        let interrupts = Arc::new(Interrupts::default());
        let (send, recv) = mesh::channel();
        let (device, control) = CpuHotplug::new(
            2,
            4,
            LineInterrupt::new_with_target("cpu", interrupts.clone(), IRQ),
            send,
        )
        .unwrap();
        (device, control, recv, interrupts)
    }

    fn read(device: &mut CpuHotplug, cpu: u32, offset: u64) -> u32 {
        let mut bytes = [0; 4];
        device
            .mmio_read(MMIO_BASE + u64::from(cpu) * 16 + offset, &mut bytes)
            .unwrap();
        u32::from_le_bytes(bytes)
    }

    fn write(device: &mut CpuHotplug, cpu: u32, offset: u64, value: u32) {
        device
            .mmio_write(
                MMIO_BASE + u64::from(cpu) * 16 + offset,
                &value.to_le_bytes(),
            )
            .unwrap();
    }

    #[test]
    fn ejection_requires_host_stop_and_guest_completion_before_reuse() {
        let (mut device, control, mut requests, _) = fixture();
        assert_eq!(control.prepare_add(&[2, 3]).unwrap(), [2, 3]);
        control.publish_add(&[2, 3]);
        control.request_remove(&[2, 3]).unwrap();
        write(&mut device, 3, 8, 1);
        let (index, epoch) = requests.try_recv().unwrap();
        assert_eq!(index, 3);
        assert_eq!(read(&mut device, 3, 0), 0xf);
        assert_eq!(
            read(&mut device, 3, 8),
            1,
            "AML must wait for an accepted host stop"
        );
        write(&mut device, 3, 12, 0); // Guest cannot acknowledge an unfinished stop.
        assert!(control.needs_stop(index, epoch));
        control.complete_stop(index, epoch, Ok(()));
        assert_eq!(read(&mut device, 3, 0), 0);
        assert_eq!(read(&mut device, 3, 8), 0);
        assert!(matches!(
            control.prepare_add(&[2, 3]),
            Err(CpuHotplugError::Busy(_))
        ));
        write(&mut device, 3, 12, 0);
        assert_eq!(control.state().pending, [2]);
        write(&mut device, 2, 8, 1);
        let (index, epoch) = requests.try_recv().unwrap();
        control.complete_stop(index, epoch, Ok(()));
        write(&mut device, 2, 12, 0);
        assert!(control.state().pending.is_empty());
        assert_eq!(control.prepare_add(&[2, 3]).unwrap(), [2, 3]);
    }

    #[test]
    fn invalid_or_duplicate_ejection_does_not_change_admission() {
        let (mut device, control, mut requests, _) = fixture();
        write(&mut device, 0, 8, 1);
        write(&mut device, 1, 8, 1);
        write(&mut device, 3, 8, 1);
        assert!(requests.try_recv().is_err());
        assert_eq!(
            read(&mut device, 1, 8),
            0,
            "unsolicited eject must not enter an AML wait"
        );
        assert_eq!(control.state().present, [0, 1]);
        control.request_remove(&[1]).unwrap();
        write(&mut device, 1, 8, 1);
        assert!(requests.try_recv().is_ok());
        write(&mut device, 1, 8, 1);
        assert!(requests.try_recv().is_err());
        assert!(matches!(
            device.mmio_write(MMIO_BASE + 1, &[1]),
            IoResult::Err(_)
        ));
        assert!(matches!(
            device.mmio_write(MMIO_BASE + 4096, &[0; 4]),
            IoResult::Err(_)
        ));
    }

    #[test]
    fn pending_removal_does_not_block_other_processors() {
        let (mut device, control, mut requests, _) = fixture();
        control.request_remove(&[1]).unwrap();
        assert_eq!(control.prepare_add(&[2]).unwrap(), [2]);
        control.publish_add(&[2]);
        assert!(matches!(
            control.prepare_add(&[1]),
            Err(CpuHotplugError::Busy(1))
        ));
        write(&mut device, 1, 8, 1);
        let (index, epoch) = requests.try_recv().unwrap();
        control.complete_stop(index, epoch, Ok(()));
        // A guest that never completes _OST must not block unrelated requests.
        assert_eq!(control.prepare_add(&[3]).unwrap(), [3]);
        control.publish_add(&[3]);
        control.request_remove(&[2]).unwrap();
        assert_eq!(control.state().pending, [1, 2]);
        assert_eq!(control.state().present, [0, 2, 3]);
    }

    #[test]
    fn reset_discards_old_stop_completion_and_restores_boot_slots() {
        futures::executor::block_on(async {
            let (mut device, control, mut requests, _) = fixture();
            control.request_remove(&[1]).unwrap();
            write(&mut device, 1, 8, 1);
            let (index, epoch) = requests.try_recv().unwrap();
            device.reset().await;
            control.complete_stop(index, epoch, Ok(()));
            assert!(!control.needs_stop(index, epoch));
            assert_eq!(control.state().present, [0, 1]);
            assert_eq!(control.state().desired, [0, 1]);
            assert!(control.state().pending.is_empty());
        });
    }

    #[test]
    fn refusal_and_host_failure_remain_distinguishable() {
        let (mut device, control, mut requests, _) = fixture();
        control.request_remove(&[1]).unwrap();
        write(&mut device, 1, 12, 0x84);
        assert!(control.state().errors.is_empty());
        write(&mut device, 1, 12, 0x80);
        assert!(control.state().pending.is_empty());
        assert_eq!(control.state().present, [0, 1]);
        assert_eq!(control.state().errors[0].0, 1);
        assert!(control.state().errors[0].1.contains("before detach"));
        assert!(requests.try_recv().is_err());
        control.publish_add(&[2]);
        assert_eq!(control.state().errors.len(), 1);
        assert!(control.prepare_add(&[1]).unwrap().is_empty());
        control.publish_add(&[1]);
        assert!(
            control.state().errors.is_empty(),
            "a new accepted request clears only that CPU's recoverable refusal"
        );

        let (mut device, control, mut requests, _) = fixture();
        control.request_remove(&[1]).unwrap();
        write(&mut device, 1, 8, 1);
        let (index, epoch) = requests.try_recv().unwrap();
        control.complete_stop(index, epoch, Err("runner lost".into()));
        assert_eq!(control.state().pending, [1]);
        assert!(control.state().errors[0].1.contains("stop failed"));
        assert_eq!(
            read(&mut device, 1, 8),
            0,
            "failed stop must release the AML wait"
        );
        assert_eq!(
            read(&mut device, 1, 0),
            0xf,
            "do not claim a failed stop ejected the CPU"
        );
        assert!(control.prepare_add(&[1]).is_err());
    }

    #[test]
    fn refusal_cannot_hide_a_post_detach_failure() {
        let (mut device, control, mut requests, _) = fixture();
        control.publish_add(&[2, 3]);
        control.request_remove(&[2, 3]).unwrap();
        write(&mut device, 2, 8, 1);
        let (index, epoch) = requests.try_recv().unwrap();
        control.complete_stop(index, epoch, Err("runner lost".into()));
        write(&mut device, 3, 12, 0x80);
        assert_eq!(
            control
                .state()
                .errors
                .iter()
                .map(|(index, _)| *index)
                .collect::<Vec<_>>(),
            [2, 3]
        );
        assert!(matches!(
            control.prepare_add(&[2, 3]),
            Err(CpuHotplugError::Failed(error)) if error.contains("VP 2 stop failed")
        ));
        for acknowledged in [false, true] {
            let (mut device, control, mut requests, _) = fixture();
            control.request_remove(&[1]).unwrap();
            write(&mut device, 1, 8, 1);
            let (index, epoch) = requests.try_recv().unwrap();
            if acknowledged {
                control.complete_stop(index, epoch, Ok(()));
            }
            write(&mut device, 1, 12, 1);
            assert!(control.state().errors[0].1.contains("after detach"));
            assert_eq!(read(&mut device, 1, 8), 0);
            assert_eq!(read(&mut device, 1, 0), if acknowledged { 0 } else { 0xf });
            control.complete_stop(index, epoch, Ok(()));
            assert!(matches!(
                control.prepare_add(&[1]),
                Err(CpuHotplugError::Failed(_))
            ));
        }
    }

    #[test]
    fn selections_are_validated_before_notifications_change() {
        let (mut device, control, _, interrupts) = fixture();
        assert!(matches!(
            control.prepare_add(&[]),
            Err(CpuHotplugError::Empty)
        ));
        assert!(matches!(
            control.prepare_add(&[2, 2]),
            Err(CpuHotplugError::DuplicateProcessor(2))
        ));
        assert!(matches!(
            control.request_remove(&[1, 0]),
            Err(CpuHotplugError::BootstrapProcessor)
        ));
        for invalid in [4, u32::MAX] {
            assert!(matches!(
                control.prepare_add(&[2, invalid]),
                Err(CpuHotplugError::InvalidProcessor(_))
            ));
        }
        assert_eq!(control.state().present, [0, 1]);
        assert_eq!(control.state().desired, [0, 1]);
        assert!(!*interrupts.0.lock());
        control.publish_add(&[2, 3]);
        assert!(*interrupts.0.lock());
        write(&mut device, 2, 4, 1);
        assert!(*interrupts.0.lock());
        write(&mut device, 3, 4, 1);
        assert!(!*interrupts.0.lock());
    }

    #[test]
    fn sparse_selection_preserves_unselected_processors_and_retries() {
        let (mut device, control, mut requests, _) = fixture();
        assert_eq!(control.prepare_add(&[3, 0]).unwrap(), [3]);
        control.publish_add(&[3, 0]);
        assert_eq!(control.state().present, [0, 1, 3]);
        assert_eq!(read(&mut device, 2, 0), 0);
        assert!(control.prepare_add(&[3]).unwrap().is_empty());

        control.request_remove(&[1, 2]).unwrap();
        assert_eq!(control.state().desired, [0, 3]);
        assert_eq!(control.state().pending, [1]);
        write(&mut device, 1, 8, 1);
        let (index, epoch) = requests.try_recv().unwrap();
        control.complete_stop(index, epoch, Ok(()));
        write(&mut device, 1, 12, 0);
        assert_eq!(control.state().present, [0, 3]);
        control.request_remove(&[1]).unwrap();
        assert!(control.state().pending.is_empty());
    }

    #[test]
    fn removal_preserves_an_unacknowledged_insertion_notification() {
        let (mut device, control, _, interrupt) = fixture();
        control.publish_add(&[3]);
        control.request_remove(&[3]).unwrap();
        assert_eq!(read(&mut device, 3, 4), 3);
        write(&mut device, 3, 4, 1);
        assert_eq!(read(&mut device, 3, 4), 2);
        assert!(*interrupt.0.lock());
        write(&mut device, 3, 4, 2);
        assert!(!*interrupt.0.lock());
        assert_eq!(control.state().pending, [3]);
    }
}
