// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! A minimal virtual IPMI BMC with a byte-oriented KCS interface.
//!
//! This crate implements the KCS register state machine, a bounded System Event
//! Log (SEL), architecture-specific PIO and MMIO chipset devices, and resource
//! resolution for the device's time source and SEL event sink.

#![forbid(unsafe_code)]

pub mod device;
mod protocol;
pub mod resolver;
mod save_restore;
mod sel;
#[cfg(test)]
mod tests;

pub use chipset_resources::ipmi_kcs::SelEventSink;
use inspect::Inspect;
use inspect::InspectMut;
pub use ipmi_protocol::KCS_COMMAND_GET_STATUS_ABORT;
pub use ipmi_protocol::KCS_COMMAND_WRITE_END;
pub use ipmi_protocol::KCS_COMMAND_WRITE_START;
pub use ipmi_protocol::KCS_DATA_READ_NEXT;
pub use ipmi_protocol::KCS_STATUS_ABORTED_BY_COMMAND;
pub use ipmi_protocol::KCS_STATUS_ILLEGAL_CONTROL_CODE;
pub use ipmi_protocol::KcsState;
pub use ipmi_protocol::KcsStatus;
use ipmi_protocol::SelRecord;
use sel::RateLimiter;
use sel::SelState;
use vmcore::vmtime::VmTimeAccess;

/// Maximum KCS request or response size.
pub const KCS_MESSAGE_MAX: usize = 64;

/// Wall-clock source used for SEL timestamps and the SEL time commands.
///
/// Implementations must return UTC seconds since the Unix epoch. Negative
/// values are accepted so that startup and test clocks can be represented
/// without lossy conversion. Like a physical BMC clock, this may be
/// guest-adjustable (for example, the platform RTC), so it must not be used to
/// enforce host-facing limits.
#[async_trait::async_trait]
pub trait WallClock: Send {
    /// Returns the current wall-clock time in Unix seconds.
    async fn unix_seconds(&mut self) -> i64;
}

/// Diagnostic counters for SEL additions.
///
/// These counters are intentionally excluded from saved state.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Inspect)]
pub struct SelStats {
    /// Records successfully committed to the SEL.
    pub committed: u64,
    /// Committed records accepted by the configured event sink.
    pub forwarded: u64,
    /// Committed records not forwarded because the per-second budget was exhausted.
    pub rate_limited: u64,
    /// Committed records rejected by the configured event sink.
    pub sink_dropped: u64,
}

#[derive(Clone, Inspect)]
struct KcsTransaction {
    #[inspect(hex, with = "|s: &KcsStatus| s.into_bits()")]
    status: KcsStatus,
    #[inspect(skip)]
    data_out: u8,
    #[inspect(skip)]
    request: [u8; KCS_MESSAGE_MAX],
    #[inspect(skip)]
    request_len: usize,
    #[inspect(skip)]
    response: [u8; KCS_MESSAGE_MAX],
    #[inspect(skip)]
    response_len: usize,
    #[inspect(skip)]
    response_pos: usize,
    #[inspect(skip)]
    write_end_pending: bool,
    #[inspect(skip)]
    abort_pending: bool,
}

impl Default for KcsTransaction {
    fn default() -> Self {
        Self {
            status: KcsStatus::new(),
            data_out: 0,
            request: [0; KCS_MESSAGE_MAX],
            request_len: 0,
            response: [0; KCS_MESSAGE_MAX],
            response_len: 0,
            response_pos: 0,
            write_end_pending: false,
            abort_pending: false,
        }
    }
}

impl KcsTransaction {
    fn state(&self) -> KcsState {
        self.status.state()
    }

    fn set_state(&mut self, state: KcsState) {
        self.status.set_state(state);
    }

    fn stage_dummy(&mut self) {
        self.data_out = 0;
        self.status.set_obf(true);
    }

    fn clear_buffers(&mut self) {
        self.request.fill(0);
        self.request_len = 0;
        self.response.fill(0);
        self.response_len = 0;
        self.response_pos = 0;
        self.write_end_pending = false;
        self.abort_pending = false;
    }
}

/// Best-effort SEL forwarding with a per-second budget.
struct SelForwarder {
    sink: Box<dyn SelEventSink>,
    vmtime: VmTimeAccess,
    rate_limiter: RateLimiter,
}

/// A minimal virtual IPMI BMC exposed through byte-oriented KCS registers.
#[derive(InspectMut)]
pub struct IpmiKcs {
    #[inspect(flatten)]
    transaction: KcsTransaction,
    #[inspect(flatten)]
    sel: SelState,
    #[inspect(skip)]
    clock: Box<dyn WallClock>,
    #[inspect(skip)]
    forwarder: Option<SelForwarder>,
    #[inspect(flatten)]
    stats: SelStats,
}

impl IpmiKcs {
    /// Creates a virtual BMC without a SEL event sink.
    pub fn new(clock: Box<dyn WallClock>) -> Self {
        Self::from_parts(clock, None)
    }

    /// Creates a virtual BMC with a best-effort SEL event sink.
    ///
    /// Forwarding is rate-limited using `vmtime` so that the guest cannot
    /// replenish the budget by adjusting its RTC.
    pub fn with_event_sink(
        clock: Box<dyn WallClock>,
        vmtime: VmTimeAccess,
        sink: Box<dyn SelEventSink>,
    ) -> Self {
        Self::from_parts(
            clock,
            Some(SelForwarder {
                sink,
                vmtime,
                rate_limiter: RateLimiter::default(),
            }),
        )
    }

    fn from_parts(clock: Box<dyn WallClock>, forwarder: Option<SelForwarder>) -> Self {
        Self {
            transaction: KcsTransaction::default(),
            sel: SelState::new(),
            clock,
            forwarder,
            stats: SelStats::default(),
        }
    }

    /// Reads the KCS data register and clears OBF.
    pub fn read_data(&mut self) -> u8 {
        let value = self.transaction.data_out;
        self.transaction.status.set_obf(false);
        value
    }

    /// Reads the KCS status register without changing device state.
    pub fn read_status(&self) -> KcsStatus {
        self.transaction.status
    }

    /// Writes one byte to the KCS command register.
    pub fn write_command(&mut self, command: u8) {
        self.transaction.status.set_ibf(true);
        self.transaction.status.set_cd(true);

        match command {
            KCS_COMMAND_WRITE_START => {
                self.transaction.request.fill(0);
                self.transaction.request_len = 0;
                self.transaction.write_end_pending = false;
                self.transaction.abort_pending = false;
                self.transaction.set_state(KcsState::WRITE);
                self.transaction.stage_dummy();
            }
            KCS_COMMAND_WRITE_END => {
                self.transaction.write_end_pending = true;
                self.transaction.abort_pending = false;
                self.transaction.set_state(KcsState::WRITE);
                self.transaction.stage_dummy();
            }
            KCS_COMMAND_GET_STATUS_ABORT => self.handle_abort(KCS_STATUS_ABORTED_BY_COMMAND),
            KCS_DATA_READ_NEXT => {}
            _ => self.handle_abort(KCS_STATUS_ILLEGAL_CONTROL_CODE),
        }

        self.transaction.status.set_ibf(false);
    }

    /// Writes one byte to the KCS data register.
    pub async fn write_data(&mut self, byte: u8) {
        self.transaction.status.set_ibf(true);
        self.transaction.status.set_cd(false);

        match self.transaction.state() {
            KcsState::WRITE => self.handle_write_data(byte).await,
            KcsState::READ if byte == KCS_DATA_READ_NEXT => self.handle_read_next(),
            KcsState::READ => self.enter_error_state(),
            KcsState::IDLE | KcsState::ERROR => {}
            _ => {}
        }

        self.transaction.status.set_ibf(false);
    }

    /// Resets volatile KCS transaction state while preserving SEL and BMC time.
    pub fn reset(&mut self) {
        self.transaction = KcsTransaction::default();
    }

    /// Returns current SEL diagnostic counters.
    pub fn stats(&self) -> SelStats {
        self.stats
    }

    /// Returns the number of records currently stored in the SEL.
    pub fn sel_len(&self) -> usize {
        self.sel.records.len()
    }

    /// Returns a stored SEL record by insertion index.
    pub fn sel_record(&self, index: usize) -> Option<&SelRecord> {
        self.sel.records.get(index)
    }

    /// Returns the guest-selected signed SEL time offset in seconds.
    pub fn sel_time_offset_seconds(&self) -> i64 {
        self.sel.time_offset_seconds
    }

    async fn handle_write_data(&mut self, byte: u8) {
        if self.transaction.abort_pending {
            self.complete_abort();
            return;
        }

        if self.transaction.request_len < KCS_MESSAGE_MAX {
            self.transaction.request[self.transaction.request_len] = byte;
            self.transaction.request_len += 1;
        }

        if self.transaction.write_end_pending {
            self.transaction.write_end_pending = false;
            self.process_ipmi_message().await;
        } else {
            self.transaction.stage_dummy();
        }
    }

    fn handle_read_next(&mut self) {
        if self.transaction.response_pos < self.transaction.response_len {
            self.transaction.data_out = self.transaction.response[self.transaction.response_pos];
            self.transaction.response_pos += 1;
            self.transaction.status.set_obf(true);
        } else {
            self.transaction.stage_dummy();
            self.transaction.set_state(KcsState::IDLE);
        }
    }

    /// Starts the KCS error-recovery handshake.
    ///
    /// `status` is the KCS interface status code. The host clears OBF and
    /// writes a dummy data byte, which [`Self::complete_abort`] answers with
    /// that status code.
    fn handle_abort(&mut self, status: u8) {
        self.transaction.clear_buffers();
        self.transaction.response[0] = status;
        self.transaction.response_len = 1;
        self.transaction.abort_pending = true;
        self.transaction.set_state(KcsState::WRITE);
        self.transaction.stage_dummy();
    }

    /// Exposes the staged status code in READ state; the host's next
    /// READ_NEXT returns the interface to IDLE.
    fn complete_abort(&mut self) {
        self.transaction.abort_pending = false;
        self.transaction.response_pos = 1;
        self.transaction.data_out = self.transaction.response[0];
        self.transaction.status.set_obf(true);
        self.transaction.set_state(KcsState::READ);
    }

    fn enter_error_state(&mut self) {
        self.transaction.clear_buffers();
        self.transaction.data_out = 0xff;
        self.transaction.status.set_obf(true);
        self.transaction.set_state(KcsState::ERROR);
    }
}
