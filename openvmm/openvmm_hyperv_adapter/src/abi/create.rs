// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Validation of [`OpenVmmHyperVCreateParams`] and worker creation.

use super::InvalidEnumValue;
use super::OpenVmmHyperVCreateParams;
use super::OpenVmmHyperVOnEventFn;
use super::OpenVmmHyperVSerialPipeMode;
use super::OpenVmmHyperVWorker;
use super::abi_worker::AbiWorker;
use super::callback::HostContext;
use super::callback::c_event_forwarder;
use super::strings::StringError;
use super::strings::read_required_wide_path;
use super::strings::read_required_wide_string;
use crate::config::ConfigError;
use crate::config::HostLaunchParams;
use crate::config::SerialPipeMode;
use crate::config::WorkerConfig;
use crate::context::AdapterContext;
use crate::error::ErrorChain;
use crate::trace::VmTrace;
use crate::win32;
use crate::worker::LaunchError;
use std::io;
use std::os::windows::io::OwnedHandle;
use std::path::PathBuf;
use std::ptr;
use std::sync::Arc;
use thiserror::Error;
use windows_sys::Win32::Foundation::ERROR_INVALID_PARAMETER;
use windows_sys::core::HRESULT;

/// Why `create_worker` failed.
#[derive(Debug, Error)]
pub(super) enum CreateErrorKind {
    #[error("worker out-parameter must not be null")]
    NullWorker,
    #[error("params must not be null")]
    NullParams,
    #[error("params.structSize does not match OpenVmmHyperVCreateParams")]
    StructSize,
    #[error("params.reserved bytes must be zero")]
    Reserved,
    #[error("params.com1PipeMode must be 0 (Auto), 1 (ServerOnly), or 2 (ClientOnly)")]
    Com1PipeMode(#[source] InvalidEnumValue),
    #[error("params.vmConfigJson must not be null")]
    NullVmConfigJson,
    #[error("params.{field} {error}")]
    InvalidString {
        field: &'static str,
        error: StringError,
    },
    #[error("failed to duplicate params.workerProcessToken")]
    DuplicateToken(#[source] io::Error),
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error(transparent)]
    Launch(#[from] LaunchError),
}

impl CreateErrorKind {
    /// Returns the `HRESULT` that `create_worker` reports for this failure.
    fn hr(&self) -> HRESULT {
        match self {
            Self::NullWorker | Self::NullParams => win32::HR_POINTER,
            Self::StructSize
            | Self::Reserved
            | Self::Com1PipeMode(_)
            | Self::NullVmConfigJson
            | Self::InvalidString { .. }
            | Self::Config(_) => win32::HR_INVALIDARG,
            Self::DuplicateToken(err) => win32::hr_from_win32(
                err.raw_os_error()
                    .map_or(ERROR_INVALID_PARAMETER, |code| code as u32),
            ),
            Self::Launch(err) => err.hr(),
        }
    }

    /// Returns a constructor for an [`InvalidString`](Self::InvalidString)
    /// error in `field`.
    fn invalid_string(field: &'static str) -> impl FnOnce(StringError) -> Self {
        move |error| Self::InvalidString { field, error }
    }
}

/// A `create_worker` failure. No worker exists to report it, so
/// `create_worker` traces it before returning its `HRESULT`.
pub(super) struct CreateError {
    /// What failed.
    pub(super) kind: CreateErrorKind,
    /// The VM's trace, once the configuration has a validated VM ID.
    pub(super) trace: Option<Arc<VmTrace>>,
}

impl From<CreateErrorKind> for CreateError {
    fn from(kind: CreateErrorKind) -> Self {
        Self { kind, trace: None }
    }
}

impl CreateError {
    /// Returns the `HRESULT` that `create_worker` reports for this failure.
    pub(super) fn hr(&self) -> HRESULT {
        self.kind.hr()
    }

    /// Writes the failure to the host's ETW provider and returns its
    /// `HRESULT`. Without a VM trace, the event goes to `fallback`, whose
    /// `VmId` is empty.
    pub(super) fn trace(self, fallback: &VmTrace) -> HRESULT {
        let hr = self.hr();
        let message = format!(
            "createWorker failed with HRESULT {:#010x}: {}",
            hr as u32,
            ErrorChain(&self.kind)
        );
        match self.trace {
            Some(trace) => trace.error(message),
            None => fallback.error(message),
        }
        hr
    }
}

/// Validates `params`, launches `openvmm.exe`, and writes the new handle to
/// `*worker`.
///
/// # Safety
///
/// `params` must be null or point to a valid [`OpenVmmHyperVCreateParams`]
/// whose input buffers are readable for this call, and `worker` must be null
/// or writable.
pub(super) unsafe fn try_create_worker(
    context: &Arc<AdapterContext>,
    params: *const OpenVmmHyperVCreateParams,
    worker: *mut *mut OpenVmmHyperVWorker,
) -> Result<(), CreateError> {
    if worker.is_null() {
        return Err(CreateErrorKind::NullWorker.into());
    }
    // SAFETY: `worker` is non-null and writable.
    unsafe { worker.write(ptr::null_mut()) };
    // SAFETY: Guaranteed by the caller.
    let Some(params) = (unsafe { params.as_ref() }) else {
        return Err(CreateErrorKind::NullParams.into());
    };
    // SAFETY: Guaranteed by the caller.
    let params = unsafe { read_create_params(params) }?;
    let config = build_worker_config(context, params)?;
    let abi = AbiWorker::spawn(config)?;
    // SAFETY: `worker` is non-null and writable. The host owns the handle
    // until it calls `worker.destroy`.
    unsafe { worker.write(abi.into_handle()) };
    Ok(())
}

/// Validated copy of [`OpenVmmHyperVCreateParams`]. Only the configuration
/// JSON is still borrowed from the host.
struct CreateParams<'a> {
    vm_id: String,
    openvmm_path: PathBuf,
    firmware_path: PathBuf,
    log_directory: PathBuf,
    serial_pipe_mode: SerialPipeMode,
    vm_config_json: &'a [u8],
    worker_process_token: Option<OwnedHandle>,
    on_event: Option<(OpenVmmHyperVOnEventFn, HostContext)>,
}

/// Reads and validates `params`. The result borrows the configuration JSON
/// for as long as `params` is borrowed.
///
/// # Safety
///
/// The pointers in `params` must satisfy the contract of
/// [`try_create_worker`].
unsafe fn read_create_params(
    params: &OpenVmmHyperVCreateParams,
) -> Result<CreateParams<'_>, CreateErrorKind> {
    if params.struct_size != size_of::<OpenVmmHyperVCreateParams>() as u32 {
        return Err(CreateErrorKind::StructSize);
    }
    if params.reserved != [0; 3] {
        return Err(CreateErrorKind::Reserved);
    }
    let serial_pipe_mode = OpenVmmHyperVSerialPipeMode::try_from(u32::from(params.com1_pipe_mode))
        .map_err(CreateErrorKind::Com1PipeMode)?;
    // Only a null buffer is rejected here. The HCS parser enforces the size
    // limit, so that it lives in one place.
    if params.vm_config_json.is_null() {
        return Err(CreateErrorKind::NullVmConfigJson);
    }
    // SAFETY: Guaranteed by the caller.
    let vm_config_json = unsafe {
        std::slice::from_raw_parts(params.vm_config_json, params.vm_config_json_bytes as usize)
    };
    let invalid = CreateErrorKind::invalid_string;
    // SAFETY: Guaranteed by the caller.
    let vm_id = unsafe { read_required_wide_string(params.vm_id) }.map_err(invalid("vmId"))?;
    // SAFETY: Guaranteed by the caller.
    let openvmm_path =
        unsafe { read_required_wide_path(params.openvmm_path) }.map_err(invalid("openVmmPath"))?;
    // SAFETY: Guaranteed by the caller.
    let firmware_path = unsafe { read_required_wide_path(params.firmware_path) }
        .map_err(invalid("firmwarePath"))?;
    // SAFETY: Guaranteed by the caller.
    let log_directory = unsafe { read_required_wide_path(params.log_directory) }
        .map_err(invalid("logDirectory"))?;
    let worker_process_token = if params.worker_process_token.is_null() {
        None
    } else {
        // SAFETY: The caller guarantees a live access-token handle; this
        // duplicates it before the caller can close it.
        let token = unsafe { win32::duplicate_raw_handle_owned(params.worker_process_token) }
            .map_err(CreateErrorKind::DuplicateToken)?;
        Some(token)
    };
    Ok(CreateParams {
        vm_id,
        openvmm_path,
        firmware_path,
        log_directory,
        serial_pipe_mode: serial_pipe_mode.into(),
        vm_config_json,
        worker_process_token,
        on_event: params
            .on_event
            .map(|callback| (callback, HostContext::new(params.on_event_context))),
    })
}

/// Parses the HCS JSON into a [`WorkerConfig`] and attaches the host's event
/// callback.
fn build_worker_config(
    context: &Arc<AdapterContext>,
    params: CreateParams<'_>,
) -> Result<WorkerConfig, CreateErrorKind> {
    let host = HostLaunchParams {
        vm_id: params.vm_id,
        openvmm_path: params.openvmm_path,
        firmware_path: params.firmware_path,
        log_directory: params.log_directory,
        serial_pipe_mode: params.serial_pipe_mode,
        worker_process_token: params.worker_process_token,
    };
    let mut config = WorkerConfig::from_hcs_json(context, host, params.vm_config_json)?;
    // Built after parsing so that the callback shares the worker's trace.
    config.on_event = params
        .on_event
        .map(|(on_event, context)| c_event_forwarder(config.trace.clone(), on_event, context));
    Ok(config)
}
