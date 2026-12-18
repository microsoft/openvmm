// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use crate::spec::VirtioDeviceStatus;
use futures::task::AtomicWaker;
use parking_lot::Mutex;
use std::sync::Arc;
use std::task::Context;
use std::task::Poll;
use std::task::Waker;

/// Device-wide control supplied by the adapter before device construction.
/// Clones refer to the same attachment, independently of queue lifetimes.
#[derive(Clone, Default)]
pub struct VirtioDeviceControl(Arc<Inner>);

#[derive(Default)]
struct Inner {
    state: Mutex<State>,
    waker: AtomicWaker,
}

#[derive(Default, Clone, Copy)]
struct State {
    driver_ok: bool,
    needs_reset: bool,
    notify_pending: bool,
}

impl VirtioDeviceControl {
    /// Create a control for one device attachment.
    pub fn new() -> Self {
        Self::default()
    }

    /// Request a configuration notification. Does not change the config revision.
    pub fn notify_config(&self) {
        self.0.state.lock().notify_pending = true;
        self.0.waker.wake();
    }

    /// Latch DEVICE_NEEDS_RESET and, if the driver is ready, notify it.
    /// Interrupt acknowledgement does not clear the status bit.
    pub fn request_reset(&self) {
        let mut state = self.0.state.lock();
        if state.needs_reset {
            return;
        }
        state.needs_reset = true;
        if state.driver_ok {
            state.notify_pending = true;
        }
        drop(state);
        self.0.waker.wake();
    }
}

/// Adapter end of device control when the guest transport lives remotely.
/// The remote frontend, not this endpoint, owns guest interrupt readiness.
pub struct RemoteDeviceControl {
    control: VirtioDeviceControl,
}

pub enum DeviceControlRequest {
    NotifyConfig,
    NeedsReset,
}

impl RemoteDeviceControl {
    pub fn new(control: VirtioDeviceControl) -> Self {
        Self { control }
    }

    pub fn poll_request(&self, cx: &mut Context<'_>) -> Poll<DeviceControlRequest> {
        self.control.register(cx.waker());
        let mut state = self.control.0.state.lock();
        if state.needs_reset {
            Poll::Ready(DeviceControlRequest::NeedsReset)
        } else if std::mem::take(&mut state.notify_pending) {
            Poll::Ready(DeviceControlRequest::NotifyConfig)
        } else {
            Poll::Pending
        }
    }

    pub fn reset(&self) {
        self.control.reset();
    }

    pub fn needs_reset(&self) -> bool {
        self.control.0.state.lock().needs_reset
    }
}

impl VirtioDeviceControl {
    pub(crate) fn set_driver_ok(&self) {
        let mut state = self.0.state.lock();
        if state.driver_ok {
            return;
        }
        state.driver_ok = true;
        state.notify_pending |= state.needs_reset;
        let wake = state.notify_pending;
        drop(state);
        if wake {
            self.0.waker.wake();
        }
    }

    pub(crate) fn reset(&self) {
        *self.0.state.lock() = State::default();
    }

    pub(crate) fn register(&self, waker: &Waker) {
        self.0.waker.register(waker);
    }

    pub(crate) fn take_notification(&self) -> bool {
        let mut state = self.0.state.lock();
        state.driver_ok && std::mem::take(&mut state.notify_pending)
    }

    pub(crate) fn snapshot(&self, mut status: VirtioDeviceStatus) -> (VirtioDeviceStatus, bool) {
        let state = self.0.state.lock();
        status.set_device_needs_reset(state.needs_reset);
        (status, state.notify_pending)
    }

    pub(crate) fn restore(&self, status: VirtioDeviceStatus, notify_pending: bool) {
        // A newly attached backend may already have requested a notification
        // or failed. Restoring the source's latches must not discard either.
        let mut state = self.0.state.lock();
        state.driver_ok = status.driver_ok();
        state.notify_pending |= notify_pending || (state.needs_reset && state.driver_ok);
        state.needs_reset |= status.device_needs_reset();
        let wake = state.notify_pending;
        drop(state);
        if wake {
            self.0.waker.wake();
        }
    }
}
