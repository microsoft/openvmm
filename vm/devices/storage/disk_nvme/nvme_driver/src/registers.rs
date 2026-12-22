// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Device register access.

use super::spec;
use inspect::Inspect;
use pal_async::driver::Driver;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering::Relaxed;
use std::time::Duration;
use std::time::Instant;
use thiserror::Error;
use tracing::instrument;
use user_driver::DeviceBacking;
use user_driver::DeviceRegisterIo;
use user_driver::backoff::Backoff;

#[derive(Inspect)]
#[inspect(extra = "Self::inspect_extra")]
pub(crate) struct DeviceRegisters<T: DeviceBacking> {
    pub bar0: Bar0<T::Registers>,
    pub cap: spec::Cap,
    #[inspect(with = "inspect::AtomicMut")]
    inspect_hw: AtomicBool,
}

impl<T: DeviceBacking> DeviceRegisters<T> {
    pub fn new(bar0: Bar0<T::Registers>) -> Self {
        let cap = bar0.cap();
        Self {
            bar0,
            cap,
            inspect_hw: false.into(),
        }
    }

    fn doorbell_offset(&self, qid: u16, completion: bool) -> usize {
        let doorbell_stride_bits = self.cap.dstrd() + 2;
        0x1000 + ((qid as usize * 2 + completion as usize) << doorbell_stride_bits)
    }

    pub fn doorbell(&self, qid: u16, completion: bool, value: u32) {
        self.bar0
            .0
            .write_u32(self.doorbell_offset(qid, completion), value)
    }

    fn inspect_extra(&self, resp: &mut inspect::Response<'_>) {
        if self.inspect_hw.load(Relaxed) {
            resp.child("hw", |req| {
                req.respond()
                    .field("cap", self.bar0.cap())
                    .hex("asq", self.bar0.asq())
                    .hex("acq", self.bar0.acq())
                    .field("cc", self.bar0.cc())
                    .field("csts", self.bar0.csts())
                    .field("aqa", self.bar0.aqa())
                    .hex(
                        "sq0tdbl",
                        self.bar0.0.read_u32(self.doorbell_offset(0, false)),
                    )
                    .hex(
                        "cq0hdbl",
                        self.bar0.0.read_u32(self.doorbell_offset(0, true)),
                    );
            });
        }
    }
}

/// Error waiting for a `CSTS.RDY` transition.
#[derive(Debug, Error)]
pub(crate) enum WaitReadyError {
    #[error("device is gone (csts reads all ones)")]
    DeviceGone,
    #[error("controller fatal status, csts: {0:?}")]
    FatalStatus(spec::Csts),
    #[error("timed out waiting for csts.rdy, csts: {0:?}")]
    Timeout(spec::Csts),
}

/// Returns the controller's worst-case time to transition `CSTS.RDY`
/// (`CAP.TO`, in 500ms units), capped at `max`.
pub(crate) fn ready_timeout(cap: spec::Cap, max: Duration) -> Duration {
    // CAP.TO of 0 is not meaningful; treat it as the minimum unit.
    let to = Duration::from_millis(500 * u64::from(cap.to().max(1)));
    to.min(max)
}

#[derive(Inspect)]
pub(crate) struct Bar0<T: Inspect>(#[inspect(flatten)] pub T);

macro_rules! reg32 {
    ($get:ident, $set:ident, $reg:ident, $ty:ty) => {
        #[expect(clippy::allow_attributes)]
        #[allow(dead_code)]
        pub fn $get(&self) -> $ty {
            let r = <$ty>::from(self.0.read_u32(spec::Register::$reg.0 as usize));
            tracing::trace!(r = ?r, reg = stringify!($reg), "Read register");
            r
        }
        #[expect(clippy::allow_attributes)]
        #[allow(dead_code)]
        pub fn $set(&self, v: $ty) {
            tracing::trace!(v = ?v, reg = stringify!($reg), "Writing register");
            self.0.write_u32(spec::Register::$reg.0 as usize, v.into())
        }
    };
}

macro_rules! reg64 {
    ($get:ident, $set:ident, $reg:ident, $ty:ty) => {
        #[expect(clippy::allow_attributes)]
        #[allow(dead_code)]
        pub fn $get(&self) -> $ty {
            let r = <$ty>::from(self.0.read_u64(spec::Register::$reg.0 as usize));
            tracing::trace!(r = ?r, reg = stringify!($reg), "Read register");
            r
        }
        #[expect(clippy::allow_attributes)]
        #[allow(dead_code)]
        pub fn $set(&self, v: $ty) {
            tracing::trace!(v = ?v, reg = stringify!($reg), "Writing register");
            self.0.write_u64(spec::Register::$reg.0 as usize, v.into())
        }
    };
}

impl<T: DeviceRegisterIo + Inspect> Bar0<T> {
    reg64!(cap, set_cap, CAP, spec::Cap);
    reg64!(asq, set_asq, ASQ, u64);
    reg64!(acq, set_acq, ACQ, u64);
    reg32!(cc, set_cc, CC, spec::Cc);
    reg32!(csts, set_csts, CSTS, spec::Csts);
    reg32!(aqa, set_aqa, AQA, spec::Aqa);

    /// Polls `CSTS` until `CSTS.RDY == ready`, giving up after `timeout`.
    ///
    /// Fails early if the device returns all ones (it is gone) or, when
    /// waiting for the controller to become ready, if it reports a fatal
    /// error.
    pub async fn wait_ready(
        &self,
        driver: &dyn Driver,
        ready: bool,
        timeout: Duration,
    ) -> Result<(), WaitReadyError> {
        let deadline = Instant::now() + timeout;
        let mut backoff = Backoff::new(driver);
        loop {
            let csts = self.csts();
            if u32::from(csts) == !0 {
                return Err(WaitReadyError::DeviceGone);
            }
            if ready && csts.cfs() {
                return Err(WaitReadyError::FatalStatus(csts));
            }
            if csts.rdy() == ready {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(WaitReadyError::Timeout(csts));
            }
            backoff.back_off().await;
        }
    }

    #[instrument(skip_all)]
    pub async fn reset(&self, driver: &dyn Driver) -> Result<(), u32> {
        let cc = self.cc().with_en(false);
        self.set_cc(cc);
        let mut backoff = Backoff::new(driver);
        // Loop until either RDY bit is cleared
        // or CSTS read returns -1 which means
        // failure in emulation layer.
        loop {
            let csts = self.csts();
            if !csts.rdy() {
                break Ok(());
            }
            if u32::from(csts) == !0 {
                break Err(!0);
            }
            backoff.back_off().await;
        }
    }
}
