// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Transport-independent FUSE session state: the negotiated protocol values, their
//! validation, and saving and restoring them on a session.

use super::MIN_SUPPORTED_MINOR;
use super::Session;
use super::SessionInfo;
use crate::protocol::FUSE_INIT_EXT;
use crate::protocol::FUSE_KERNEL_MINOR_VERSION;
use crate::protocol::FUSE_KERNEL_VERSION;
use std::sync::atomic;
use thiserror::Error;

/// Negotiated values for a FUSE session.
///
/// This is intentionally independent from any transport or filesystem
/// implementation. It contains only negotiated protocol values, never a file
/// handle, task, or native resource.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SessionInfoState {
    /// Negotiated FUSE major version.
    pub major: u32,
    /// Negotiated FUSE minor version.
    pub minor: u32,
    /// Negotiated maximum readahead.
    pub max_readahead: u32,
    /// Feature flags advertised by the guest.
    pub capable: u32,
    /// Extended feature flags advertised by the guest.
    pub capable2: u32,
    /// Feature flags accepted by the server.
    pub want: u32,
    /// Extended feature flags accepted by the server.
    pub want2: u32,
    /// Maximum background requests.
    pub max_background: u16,
    /// Congestion threshold.
    pub congestion_threshold: u16,
    /// Maximum write size.
    pub max_write: u32,
    /// Timestamp granularity.
    pub time_gran: u32,
}

/// Protocol state of a FUSE session, independent of the filesystem's own state.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum SessionState {
    /// No FUSE_INIT negotiation has completed.
    #[default]
    Uninitialized,
    /// The values from the last completed FUSE_INIT negotiation.
    Initialized(SessionInfoState),
}

/// Errors validating or restoring FUSE session state.
#[derive(Debug, Error)]
pub enum SessionStateError {
    /// The state does not describe a supported FUSE protocol.
    #[error("unsupported FUSE protocol version")]
    UnsupportedVersion,
    /// Accepted feature bits were not advertised by the guest.
    #[error("FUSE negotiated flags are not a subset of guest capabilities")]
    InvalidFlags,
    /// The extended-init flags are inconsistent.
    #[error("FUSE extended-init flags are inconsistent")]
    InvalidExtendedFlags,
    /// A negotiated protocol limit is invalid.
    #[error("FUSE negotiated protocol limit is invalid")]
    InvalidLimits,
    /// Restoring would replace the destination's active negotiation.
    #[error("destination FUSE session is already initialized")]
    AlreadyInitialized,
}

impl SessionState {
    /// Validates that the state can be restored by this implementation.
    pub fn validate(&self) -> Result<(), SessionStateError> {
        let Self::Initialized(info) = self else {
            return Ok(());
        };
        if info.major != FUSE_KERNEL_VERSION
            || !(MIN_SUPPORTED_MINOR..=FUSE_KERNEL_MINOR_VERSION).contains(&info.minor)
        {
            return Err(SessionStateError::UnsupportedVersion);
        }
        if info.want & !info.capable != 0 {
            return Err(SessionStateError::InvalidFlags);
        }
        if (info.capable & FUSE_INIT_EXT == 0 && info.capable2 != 0)
            || (info.want & FUSE_INIT_EXT == 0 && info.want2 != 0)
            || info.want2 & !info.capable2 != 0
        {
            return Err(SessionStateError::InvalidExtendedFlags);
        }
        if info.max_write == 0 || info.time_gran == 0 {
            return Err(SessionStateError::InvalidLimits);
        }
        Ok(())
    }
}

impl Session {
    /// Captures the last completed negotiation, or the uninitialized state.
    ///
    /// To snapshot it together with filesystem or transport state, the caller must
    /// first quiesce all request queues.
    pub fn save_state(&self) -> SessionState {
        *self.state.read()
    }

    /// Restores the negotiation into an uninitialized destination session.
    ///
    /// This does not call [`crate::Fuse::init`] or reconstruct filesystem handles.
    /// The caller must restore the corresponding filesystem and transport state
    /// separately and keep dispatch stopped until all three are ready.
    pub fn restore_state(&self, state: SessionState) -> Result<(), SessionStateError> {
        state.validate()?;
        let mut current = self.state.write();
        if self.is_initialized() {
            return Err(SessionStateError::AlreadyInitialized);
        }
        *current = state;
        let (initialized, max_io_size) = match state {
            SessionState::Initialized(info) => {
                (true, super::negotiated_max_io_size(info.max_write))
            }
            SessionState::Uninitialized => (false, 0),
        };
        self.max_io_size
            .store(max_io_size, atomic::Ordering::Release);
        self.initialized
            .store(initialized, atomic::Ordering::Release);
        Ok(())
    }
}

impl From<SessionInfo> for SessionInfoState {
    fn from(info: SessionInfo) -> Self {
        let SessionInfo {
            major,
            minor,
            max_readahead,
            capable,
            capable2,
            want,
            want2,
            max_background,
            congestion_threshold,
            max_write,
            time_gran,
        } = info;
        Self {
            major,
            minor,
            max_readahead,
            capable,
            capable2,
            want,
            want2,
            max_background,
            congestion_threshold,
            max_write,
            time_gran,
        }
    }
}
