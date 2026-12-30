// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Emulated TPM 2.0 device.
//!
//! This module implements the hardware TPM interface. This includes
//! both the MMIO interface for reading/writing TPM command/reply
//! buffers, as well as the IO Port interface for performing PPI requests and
//! configuring MMIO request/response regions.

#![cfg(any(feature = "tpm_1_38", feature = "tpm_1_85"))]
#![expect(missing_docs)]
#![forbid(unsafe_code)]

pub mod ak_cert;
mod recover;
pub mod resolver;
use tpm_lib::AllocateNvIndicesParams;
use tpm_lib::CommandDebugInfo;
use tpm_lib::TpmCommandError;
use tpm_lib::TpmEngine;
use tpm_lib::TpmEngineError;
use tpm_lib::TpmEngineHelper;
use tpm_lib::TpmRsa2kPublic;

use self::io_port_interface::PpiOperation;
use self::io_port_interface::TpmIoCommand;
use crate::ak_cert::TpmAkCertType;
use base64::Engine;
use chipset_device::ChipsetDevice;
use chipset_device::io::IoError;
use chipset_device::io::IoResult;
use chipset_device::io::deferred::DeferredToken;
use chipset_device::io::deferred::DeferredWrite;
use chipset_device::io::deferred::defer_write;
use chipset_device::mmio::MmioIntercept;
use chipset_device::pio::PortIoIntercept;
use chipset_device::poll_device::PollDevice;
use cvm_tracing::CVM_ALLOWED;
use cvm_tracing::CVM_CONFIDENTIAL;
use guestmem::GuestMemory;
use guid::Guid;
use inspect::Inspect;
use inspect::InspectMut;
#[cfg(feature = "tpm_1_85")]
use ms_tcg_tpm_sys::MsTpm185Platform;
#[cfg(feature = "tpm_1_38")]
use ms_tpm_20_ref::MsTpm20RefPlatform;
use parking_lot::Mutex;
use std::collections::VecDeque;
use std::future::Future;
use std::ops::RangeInclusive;
use std::pin::Pin;
use std::sync::Arc;
use std::task::Poll;
use std::task::Waker;
use thiserror::Error;
use tpm_protocol::TPM_NV_INDEX_AIK_CERT;
use tpm_protocol::TPM_NV_INDEX_ATTESTATION_REPORT;
use tpm_protocol::TPM_NV_INDEX_GUEST_ATTESTATION_INPUT;
use tpm_protocol::TPM_NV_INDEX_MITIGATED;
use tpm_protocol::tpm20proto;
use tpm_protocol::tpm20proto::CommandCodeEnum;
use tpm_protocol::tpm20proto::TPM20_RH_PLATFORM;
use tpm_resources::AkCertResponse;
use tpm_resources::TpmLogEvent;
use tpm_resources::TpmLogger;
use tpm_resources::TpmRegisterLayout;
use tpm_resources::TpmVersion;
use tpm_resources::default_vtpm_size;
use vmcore::device_state::ChangeDeviceState;
use vmcore::non_volatile_store::NonVolatileStore;
use vmcore::non_volatile_store::NonVolatileStoreError;
use zerocopy::FromBytes;
use zerocopy::IntoBytes;

pub const TPM_DEVICE_MMIO_REGION_BASE_ADDRESS: u64 = 0xfed40000;
pub const TPM_DEVICE_MMIO_REGION_SIZE: u64 = 0x70;

pub const TPM_DEVICE_IO_PORT_RANGE_BEGIN: u16 = 0x1040;
pub const TPM_DEVICE_IO_PORT_RANGE_END: u16 = 0x1048;

pub const TPM_DEVICE_IO_PORT_CONTROL_OFFSET: u16 = 0;
pub const TPM_DEVICE_IO_PORT_DATA_OFFSET: u16 = 4;

pub const TPM_DEVICE_MMIO_PORT_REGION_BASE_ADDRESS: u64 =
    TPM_DEVICE_MMIO_REGION_BASE_ADDRESS + 0x80;
pub const TPM_DEVICE_MMIO_PORT_CONTROL: u64 =
    TPM_DEVICE_MMIO_PORT_REGION_BASE_ADDRESS + TPM_DEVICE_IO_PORT_CONTROL_OFFSET as u64;
pub const TPM_DEVICE_MMIO_PORT_DATA: u64 =
    TPM_DEVICE_MMIO_PORT_REGION_BASE_ADDRESS + TPM_DEVICE_IO_PORT_DATA_OFFSET as u64;
pub const TPM_DEVICE_MMIO_PORT_REGION_SIZE: u64 = 0x8;

const SHA_256_OUTPUT_SIZE_BYTES: usize = 32;

/// Use the SNP and TDX-defined report data size for now.
// DEVNOTE: This value should be upper bound among all the supported TEE types.
const ATTESTATION_REPORT_DATA_SIZE: usize = 0x40;

// 24 hours (in seconds)
const AK_CERT_RENEW_PERIOD: std::time::Duration = std::time::Duration::from_hours(24);

// 16kB and 32kB: These are the sizes of the blob that gets provisioned for the
// vTPM state. vtpmservice provisions a 16kB blob; HCL/OpenHCL provision a 32kB
// blob.
const LEGACY_VTPM_SIZE: usize = 16 * 1024;
const STANDARD_VTPM_SIZE: usize = 32 * 1024;

#[cfg(feature = "tpm_1_38")]
static_assertions::const_assert_eq!(
    ms_tpm_20_ref::NV_MEMORY_SIZE,
    default_vtpm_size(TpmVersion::V138)
);
#[cfg(feature = "tpm_1_85")]
static_assertions::const_assert_eq!(
    ms_tcg_tpm_sys::NV_MEMORY_SIZE,
    default_vtpm_size(TpmVersion::V185)
);

/// Operation types for provisioning telemetry.
#[expect(clippy::enum_variant_names)]
#[derive(Debug)]
enum LogOpType {
    BeginVtpmKeysProvision,
    VtpmKeysProvision,
    BeginAkCertProvision,
    AkCertProvision,
}

/// Key types for provisioning telemetry.
#[derive(Debug)]
enum KeyType {
    AkPub,
    EkPub,
}

#[derive(Debug, Copy, Clone, Inspect)]
#[repr(C)]
struct PpiState {
    pending_ppi_operation: PpiOperation,
    in_query_ppi_operation: PpiOperation,
    set_ppi_operation_state: u32,
    last_ppi_operation: PpiOperation,
    last_ppi_state: u32,
    ppi_set_operation_arg3_integer2: u32,
    tpm_capability_hash_alg_bitmap: u32,
}

impl PpiState {
    fn new() -> Self {
        Self {
            pending_ppi_operation: PpiOperation::NO_OP,
            in_query_ppi_operation: PpiOperation::NO_OP,
            set_ppi_operation_state: 0,
            last_ppi_operation: PpiOperation::NO_OP,
            last_ppi_state: 0,
            ppi_set_operation_arg3_integer2: 0,
            tpm_capability_hash_alg_bitmap: 0,
        }
    }
}

/// TPM 2.0 Mobile Reference Architecture, Section 3.1
#[derive(Debug, Copy, Clone, Inspect)]
struct ControlArea {
    /// Used to control power state transition.
    pub request: u32,
    /// Used to indicate a status.
    pub status: u32,
    /// Used to abort command processing.
    pub cancel: u32,
    /// Used to indicate that a command is available for processing
    pub start: u32,
    /// Size of the Command Buffer.
    pub command_size: u32,
    /// Physical address of the Command Buffer.
    pub command_pa: u64,
    /// Size of the Response Buffer.
    pub response_size: u32,
    /// Physical address of the Response Buffer.
    pub response_pa: u64,
}

// TODO: switch this over to open_enum!
#[expect(dead_code)]
impl ControlArea {
    const OFFSET_OF_LOC_STATE: usize = 0x00;
    const OFFSET_OF_LOC_CTRL: usize = 0x08;
    const OFFSET_OF_LOC_STS: usize = 0x0C;
    const OFFSET_OF_CRB_INTF_ID: usize = 0x30;
    const OFFSET_OF_REQUEST: usize = 0x40;
    const OFFSET_OF_STATUS: usize = 0x44;
    const OFFSET_OF_CANCEL: usize = 0x48;
    const OFFSET_OF_START: usize = 0x4C;
    const OFFSET_OF_INTERRUPT_CONTROL: usize = 0x50;
    const OFFSET_OF_COMMAND_SIZE: usize = 0x58;
    const OFFSET_OF_COMMAND_PHYSICAL_ADDRESS_LO: usize = 0x5C;
    const OFFSET_OF_COMMAND_PHYSICAL_ADDRESS_HI: usize = 0x60;
    const OFFSET_OF_RESPONSE_SIZE: usize = 0x64;
    const OFFSET_OF_RESPONSE_PHYSICAL_ADDRESS_LO: usize = 0x68;
    const OFFSET_OF_RESPONSE_PHYSICAL_ADDRESS_HI: usize = 0x6C;

    fn new() -> Self {
        Self {
            request: 0,
            status: 0,
            cancel: 0,
            start: 0,
            command_size: 0,
            command_pa: 0,
            response_size: 0,
            response_pa: 0,
        }
    }
}

#[derive(Inspect)]
#[inspect(skip)]
struct TpmRuntime {
    stores: StoreState,
    mem: GuestMemory,
}

struct TpmStores {
    ppi: Box<dyn NonVolatileStore>,
    nvram: Box<dyn NonVolatileStore>,
}

/// The non-volatile stores, or the write that is currently using them.
///
/// Writes are driven from [`PollDevice::poll_device`] with the I/O deferred,
/// because blocking on the store in the I/O handler holds the device lock and
/// deadlocks against an inspect on the thread that services the store.
enum StoreState {
    Idle(TpmStores),
    Writing(RunningStoreWrite),
    /// Only seen while moving between the two states above.
    Invalid,
}

type StoreWriteFuture = Pin<Box<dyn Future<Output = TpmStores> + Send>>;

/// A store write in progress, which owns the stores until it completes.
struct RunningStoreWrite {
    write: StoreWriteFuture,
    done: DeferredWrite,
    /// Writes issued by other VPs while this one runs, in arrival order. A VP
    /// waits for its own I/O, so this holds at most one entry per VP.
    queued: VecDeque<QueuedStoreWrite>,
}

/// A store write waiting for the running one to finish.
struct QueuedStoreWrite {
    write: StoreWrite,
    done: DeferredWrite,
}

/// What a deferred store write persists.
enum StoreWrite {
    /// The serialized PPI state.
    Ppi(Vec<u8>),
    /// The NVRAM state the TPM engine has committed and not yet persisted.
    Nvram,
}

async fn persist_pending_nvram(
    store: &mut dyn NonVolatileStore,
    pending_nvram: &Mutex<Vec<u8>>,
) -> Result<(), NonVolatileStoreError> {
    let data = {
        let mut pending_nvram = pending_nvram.lock();
        if pending_nvram.is_empty() {
            return Ok(());
        }
        std::mem::take(&mut *pending_nvram)
    };

    store.persist(data).await
}

fn run_store_write(
    mut stores: TpmStores,
    write: StoreWrite,
    pending_nvram: Arc<Mutex<Vec<u8>>>,
) -> StoreWriteFuture {
    Box::pin(async move {
        match write {
            StoreWrite::Ppi(data) => {
                if let Err(e) = stores.ppi.persist(data).await {
                    tracing::warn!(
                        CVM_ALLOWED,
                        "could not persist ppi state to non-volatile store"
                    );
                    tracing::warn!(
                        CVM_CONFIDENTIAL,
                        error = &e as &dyn std::error::Error,
                        "could not persist ppi state to non-volatile store"
                    );
                }
            }
            StoreWrite::Nvram => {
                if let Err(e) = persist_pending_nvram(&mut *stores.nvram, &pending_nvram).await {
                    tracing::warn!(CVM_ALLOWED, "could not commit nvram to non-volatile store");
                    tracing::warn!(
                        CVM_CONFIDENTIAL,
                        error = &e as &dyn std::error::Error,
                        "could not commit nvram to non-volatile store"
                    );
                }
            }
        }
        stores
    })
}

#[derive(Copy, Clone, Inspect)]
pub struct TpmKeys {
    /// Attestation key in RSA public
    ak_pub: TpmRsa2kPublic,
    /// Endorsement key in RSA public
    ek_pub: TpmRsa2kPublic,
}

type AkCertRequestFuture = Box<
    dyn Send
        + Future<Output = Result<AkCertResponse, Box<dyn std::error::Error + Send + Sync + 'static>>>,
>;

struct AkCertRequest {
    is_renew: bool,
    start_time: std::time::SystemTime,
    has_cert: bool,
    fut: Pin<AkCertRequestFuture>,
}

/// Callback used to implement the monotonic timer for a TPM library.
pub type MonotonicTimer = Box<dyn Send + FnMut() -> std::time::Duration>;

#[derive(Debug, Error)]
pub enum TpmLibraryError {
    #[cfg(feature = "tpm_1_38")]
    #[error(transparent)]
    V138(#[from] ms_tpm_20_ref::Error),
    #[cfg(feature = "tpm_1_85")]
    #[error(transparent)]
    V185(#[from] ms_tcg_tpm_sys::Error),
    #[error("TPM version {0:?} is not supported by this build")]
    UnsupportedVersion(TpmVersion),
}

impl TpmLibraryError {
    fn is_mismatched_blob_size(&self) -> bool {
        match self {
            #[cfg(feature = "tpm_1_38")]
            Self::V138(e) => matches!(
                e,
                ms_tpm_20_ref::Error::NvMem(ms_tpm_20_ref::NvError::MismatchedBlobSize)
            ),
            #[cfg(feature = "tpm_1_85")]
            Self::V185(e) => matches!(
                e,
                ms_tcg_tpm_sys::Error::NvMem(ms_tcg_tpm_sys::NvError::MismatchedBlobSize { .. })
            ),
            Self::UnsupportedVersion(_) => false,
        }
    }
}

/// Wrapper around TPM libraries that implements [`TpmEngine`].
enum TpmRefLib {
    #[cfg(feature = "tpm_1_38")]
    V138(MsTpm20RefPlatform),
    #[cfg(feature = "tpm_1_85")]
    V185(MsTpm185Platform),
}

impl TpmRefLib {
    fn new(
        version: TpmVersion,
        callbacks: TpmPlatformCallbacks,
        nvram_size: usize,
    ) -> Result<Self, TpmLibraryError> {
        match version {
            #[cfg(feature = "tpm_1_38")]
            TpmVersion::V138 => MsTpm20RefPlatform::initialize(
                Box::new(callbacks),
                ms_tpm_20_ref::InitKind::ColdInitWithSize(nvram_size),
            )
            .map(Self::V138)
            .map_err(Into::into),
            #[cfg(feature = "tpm_1_85")]
            TpmVersion::V185 => MsTpm185Platform::initialize(
                Box::new(callbacks),
                ms_tcg_tpm_sys::InitKind::ColdInitWithSize(nvram_size),
            )
            .map(Self::V185)
            .map_err(Into::into),
            #[cfg_attr(
                all(feature = "tpm_1_38", feature = "tpm_1_85"),
                expect(unreachable_patterns)
            )]
            _ => Err(TpmLibraryError::UnsupportedVersion(version)),
        }
    }

    fn reset(&mut self, nvram: Option<&[u8]>) -> Result<(), TpmLibraryError> {
        match self {
            #[cfg(feature = "tpm_1_38")]
            Self::V138(inner) => inner.reset(nvram).map_err(Into::into),
            #[cfg(feature = "tpm_1_85")]
            Self::V185(inner) => inner.reset(nvram).map_err(Into::into),
        }
    }

    fn save_state(&self) -> Vec<u8> {
        match self {
            #[cfg(feature = "tpm_1_38")]
            Self::V138(inner) => inner.save_state(),
            #[cfg(feature = "tpm_1_85")]
            Self::V185(inner) => inner.save_state(),
        }
    }

    fn restore_state(&mut self, state: Vec<u8>) -> Result<(), TpmLibraryError> {
        match self {
            #[cfg(feature = "tpm_1_38")]
            Self::V138(inner) => inner.restore_state(state).map_err(Into::into),
            #[cfg(feature = "tpm_1_85")]
            Self::V185(inner) => inner.restore_state(state).map_err(Into::into),
        }
    }

    fn set_cancel_flag(&mut self, enabled: bool) {
        match self {
            #[cfg(feature = "tpm_1_38")]
            Self::V138(inner) => inner.set_cancel_flag(enabled),
            #[cfg(feature = "tpm_1_85")]
            Self::V185(inner) => inner.set_cancel_flag(enabled),
        }
    }

    fn version(&self) -> TpmVersion {
        match self {
            #[cfg(feature = "tpm_1_38")]
            Self::V138(_) => TpmVersion::V138,
            #[cfg(feature = "tpm_1_85")]
            Self::V185(_) => TpmVersion::V185,
        }
    }
}

impl TpmEngine for TpmRefLib {
    fn execute_command(
        &mut self,
        command: &mut [u8],
        response: &mut [u8],
    ) -> Result<(), TpmEngineError> {
        match self {
            #[cfg(feature = "tpm_1_38")]
            TpmRefLib::V138(inner) => MsTpm20RefPlatform::execute_command(inner, command, response)
                .map(|_| ())
                .map_err(TpmEngineError::from_error),
            #[cfg(feature = "tpm_1_85")]
            TpmRefLib::V185(inner) => MsTpm185Platform::execute_command(inner, command, response)
                .map(|_| ())
                .map_err(TpmEngineError::from_error),
        }
    }

    fn command_response_buffer_size(&self) -> usize {
        match self {
            #[cfg(feature = "tpm_1_38")]
            TpmRefLib::V138(_) => tpm_lib::TPM_V138_BUFFER_SIZE,
            #[cfg(feature = "tpm_1_85")]
            TpmRefLib::V185(_) => tpm_lib::TPM_V185_BUFFER_SIZE,
        }
    }

    fn max_nv_index_size(&self) -> u16 {
        match self {
            #[cfg(feature = "tpm_1_38")]
            TpmRefLib::V138(_) => tpm_lib::TPM_V138_MAX_NV_INDEX_SIZE,
            #[cfg(feature = "tpm_1_85")]
            TpmRefLib::V185(_) => tpm_lib::TPM_V185_MAX_NV_INDEX_SIZE,
        }
    }
}

#[derive(InspectMut)]
pub struct Tpm {
    // Static config
    register_layout: TpmRegisterLayout,
    refresh_tpm_seeds: bool,
    #[inspect(skip)]
    io_region: Option<(&'static str, RangeInclusive<u16>)>, // Valid only on HypervX64
    #[inspect(skip)]
    mmio_region: Vec<(&'static str, RangeInclusive<u64>)>,
    allow_ak_cert_renewal: bool,
    handle_ak_cert_renewal: bool,
    nvram_size: usize, // for inspect

    // For logging
    bios_guid: Guid,
    ak_pub_hash: [u8; SHA_256_OUTPUT_SIZE_BYTES],

    // Runtime glue
    rt: TpmRuntime,
    #[inspect(skip)]
    ak_cert_type: TpmAkCertType,
    #[inspect(skip)]
    logger: Option<Arc<dyn TpmLogger>>,

    // Sub-emulators
    #[inspect(skip)]
    tpm_engine_helper: TpmEngineHelper<TpmRefLib>,

    // Runtime book-keeping
    command_buffer: Box<[u8]>,
    #[inspect(rename = "has_pending_nvram", with = "|x| !x.lock().is_empty()")]
    pending_nvram: Arc<Mutex<Vec<u8>>>,
    #[inspect(skip)]
    async_ak_cert_request: Option<Pin<Box<AkCertRequest>>>,
    #[inspect(skip)]
    waker: Option<Waker>,
    #[inspect(debug)]
    ak_cert_renew_time: Option<std::time::SystemTime>,
    #[inspect(debug)]
    attestation_report_renew_time: Option<std::time::SystemTime>,

    // Volatile state
    control_area: ControlArea,
    current_io_command: Option<TpmIoCommand>,
    requested_locality: bool,
    ppi_state: PpiState,
    // Password authorization for writing to `TPM_NV_INDEX_AIK_CERT`
    // and `TPM_NV_INDEX_ATTESTATION_REPORT` nv indexes
    auth_value: Option<u64>,
    keys: Option<TpmKeys>,
}

#[derive(Error, Debug)]
#[error(transparent)]
pub struct TpmError(#[from] TpmErrorKind);

#[derive(Error, Debug)]
pub enum TpmErrorKind {
    #[error("failed to read Ppi state")]
    ReadPpiState(#[source] NonVolatileStoreError),
    #[error("failed to persist Ppi state")]
    PersistPpiState(#[source] NonVolatileStoreError),
    #[error("failed to read Nvram state")]
    ReadNvramState(#[source] NonVolatileStoreError),
    #[error("failed to persist Nvram state")]
    PersistNvramState(#[source] NonVolatileStoreError),
    #[error("failed to deserialized Ppi state")]
    InvalidPpiState,
    #[error("failed to instantiate TPM")]
    InstantiateTpm(#[source] TpmLibraryError),
    #[error("failed to reset TPM without Nvram state")]
    ResetTpmWithoutState(#[source] TpmLibraryError),
    #[error("failed to reset TPM with Nvram state")]
    ResetTpmWithState(#[source] TpmLibraryError),
    #[error("failed to initialize TPM engine")]
    InitializeTpmEngine(#[source] tpm_lib::Error),
    #[error("failed to clear TPM platform context")]
    ClearTpmPlatformContext(#[source] tpm_lib::Error),
    #[error("failed to refresh TPM seeds")]
    RefreshTpmSeeds(#[source] tpm_lib::Error),
    #[error("failed to create ak public")]
    CreateAkPublic(#[source] tpm_lib::Error),
    #[error("failed to create ek public")]
    CreateEkPublic(#[source] tpm_lib::Error),
    #[error("failed to read from nv index")]
    ReadFromNvIndex(#[source] tpm_lib::Error),
    #[error("failed to write to nv index")]
    WriteToNvIndex(#[source] tpm_lib::Error),
    #[error("failed to create ak cert request (is attestation report: {is_attestation_report})")]
    CreateAkCertRequest {
        is_attestation_report: bool,
        #[source]
        error: Box<dyn std::error::Error + Send + Sync>,
    },
    #[error("failed to set pcr banks")]
    SetPcrBanks(#[source] tpm_lib::Error),
}

struct TpmPlatformCallbacks {
    pending_nvram: Arc<Mutex<Vec<u8>>>,
    monotonic_timer: MonotonicTimer,
}

#[cfg(feature = "tpm_1_38")]
impl ms_tpm_20_ref::PlatformCallbacks for TpmPlatformCallbacks {
    fn commit_nv_state(&mut self, state: &[u8]) -> ms_tpm_20_ref::DynResult<()> {
        *self.pending_nvram.lock() = state.to_vec();
        Ok(())
    }

    fn get_crypt_random(&mut self, buf: &mut [u8]) -> ms_tpm_20_ref::DynResult<usize> {
        getrandom::fill(buf)?;
        Ok(buf.len())
    }

    fn monotonic_timer(&mut self) -> std::time::Duration {
        (self.monotonic_timer)()
    }

    fn get_unique_value(&self) -> &'static [u8] {
        b"hvlite vtpm"
    }
}

#[cfg(feature = "tpm_1_85")]
impl ms_tcg_tpm_sys::PlatformCallbacks for TpmPlatformCallbacks {
    fn commit_nv_state(&mut self, state: &[u8]) -> ms_tcg_tpm_sys::DynResult<()> {
        *self.pending_nvram.lock() = state.to_vec();
        Ok(())
    }

    fn get_crypt_random(&mut self, buf: &mut [u8]) -> ms_tcg_tpm_sys::DynResult<usize> {
        getrandom::fill(buf)?;
        Ok(buf.len())
    }

    fn monotonic_timer(&mut self) -> std::time::Duration {
        (self.monotonic_timer)()
    }

    fn get_unique_value(&self) -> &'static [u8] {
        b"openvmm vtpm"
    }
}

impl Tpm {
    pub async fn new(
        version: TpmVersion,
        register_layout: TpmRegisterLayout,
        mem: GuestMemory,
        ppi_store: Box<dyn NonVolatileStore>,
        nvram_store: Box<dyn NonVolatileStore>,
        nvram_size: Option<usize>,
        monotonic_timer: MonotonicTimer,
        refresh_tpm_seeds: bool,
        is_restoring: bool,
        ak_cert_type: TpmAkCertType,
        guest_secret_key: Option<Vec<u8>>,
        logger: Option<Arc<dyn TpmLogger>>,
        is_confidential_vm: bool,
        bios_guid: Guid,
    ) -> Result<Self, TpmError> {
        tracing::info!("initializing TPM");

        let pending_nvram = Arc::new(Mutex::new(Vec::new()));

        let nvram_size = nvram_size.unwrap_or(default_vtpm_size(version));

        let tpm_engine = TpmRefLib::new(
            version,
            TpmPlatformCallbacks {
                pending_nvram: pending_nvram.clone(),
                monotonic_timer,
            },
            nvram_size,
        )
        .map_err(TpmErrorKind::InstantiateTpm)?;

        let command_buffer = vec![0; tpm_engine.command_response_buffer_size()].into_boxed_slice();
        let tpm_engine_helper = TpmEngineHelper::new(tpm_engine);

        let io_region = if register_layout == TpmRegisterLayout::IoPort {
            Some((
                "io",
                TPM_DEVICE_IO_PORT_RANGE_BEGIN..=TPM_DEVICE_IO_PORT_RANGE_END,
            ))
        } else {
            None
        };

        let mmio_region = {
            let mut regions = vec![(
                "control_area",
                TPM_DEVICE_MMIO_REGION_BASE_ADDRESS
                    ..=TPM_DEVICE_MMIO_REGION_BASE_ADDRESS + TPM_DEVICE_MMIO_REGION_SIZE - 1,
            )];

            if register_layout == TpmRegisterLayout::Mmio {
                regions.push((
                    "port",
                    TPM_DEVICE_MMIO_PORT_REGION_BASE_ADDRESS
                        ..=TPM_DEVICE_MMIO_PORT_REGION_BASE_ADDRESS
                            + TPM_DEVICE_MMIO_PORT_REGION_SIZE
                            - 1,
                ));
            }

            regions
        };

        let mut tpm = Tpm {
            register_layout,
            refresh_tpm_seeds,
            io_region,
            mmio_region,
            allow_ak_cert_renewal: false,
            handle_ak_cert_renewal: false,
            nvram_size,
            bios_guid,
            ak_pub_hash: [0; SHA_256_OUTPUT_SIZE_BYTES],

            rt: TpmRuntime {
                stores: StoreState::Idle(TpmStores {
                    ppi: ppi_store,
                    nvram: nvram_store,
                }),
                mem,
            },
            ak_cert_type,
            logger,

            tpm_engine_helper,

            command_buffer,
            pending_nvram,
            async_ak_cert_request: None,
            waker: None,
            ak_cert_renew_time: None,
            attestation_report_renew_time: None,

            control_area: ControlArea::new(),
            current_io_command: None,
            requested_locality: false,
            ppi_state: PpiState::new(),
            auth_value: None,
            keys: None,
        };

        if !is_restoring {
            tpm.on_first_boot(guest_secret_key, is_confidential_vm)
                .await?;
        }

        tracing::info!("TPM initialized");
        Ok(tpm)
    }

    async fn flush_pending_nvram(&mut self) -> Result<(), NonVolatileStoreError> {
        let StoreState::Idle(stores) = &mut self.rt.stores else {
            unreachable!("store writes are finished before the stores are used directly")
        };
        persist_pending_nvram(&mut *stores.nvram, &self.pending_nvram).await
    }

    fn idle_stores(&mut self) -> &mut TpmStores {
        match &mut self.rt.stores {
            StoreState::Idle(stores) => stores,
            StoreState::Writing(_) | StoreState::Invalid => {
                unreachable!("store writes are finished before the stores are used directly")
            }
        }
    }

    /// Starts a deferred store write, or queues it behind the one already
    /// running.
    fn start_store_write(&mut self, write: StoreWrite) -> DeferredToken {
        let (done, token) = defer_write();
        self.rt.stores = match std::mem::replace(&mut self.rt.stores, StoreState::Invalid) {
            StoreState::Idle(stores) => {
                // Ensure poll gets called again.
                if let Some(waker) = self.waker.take() {
                    waker.wake();
                }
                StoreState::Writing(RunningStoreWrite {
                    write: run_store_write(stores, write, self.pending_nvram.clone()),
                    done,
                    queued: VecDeque::new(),
                })
            }
            StoreState::Writing(mut running) => {
                running.queued.push_back(QueuedStoreWrite { write, done });
                StoreState::Writing(running)
            }
            StoreState::Invalid => unreachable!(),
        };
        token
    }

    /// Drives the running store write, completing its I/O and starting the
    /// next queued one when it finishes.
    fn poll_store_writes(&mut self, cx: &mut std::task::Context<'_>) {
        while let StoreState::Writing(running) = &mut self.rt.stores {
            let Poll::Ready(stores) = running.write.as_mut().poll(cx) else {
                return;
            };
            let StoreState::Writing(RunningStoreWrite {
                write: _,
                done,
                mut queued,
            }) = std::mem::replace(&mut self.rt.stores, StoreState::Invalid)
            else {
                unreachable!()
            };
            done.complete();
            self.rt.stores = match queued.pop_front() {
                Some(QueuedStoreWrite { write, done }) => StoreState::Writing(RunningStoreWrite {
                    write: run_store_write(stores, write, self.pending_nvram.clone()),
                    done,
                    queued,
                }),
                None => StoreState::Idle(stores),
            };
        }
    }

    /// Runs every started store write to completion.
    async fn finish_store_writes(&mut self) {
        std::future::poll_fn(|cx| {
            self.poll_store_writes(cx);
            match self.rt.stores {
                StoreState::Writing(_) => Poll::Pending,
                StoreState::Idle(_) | StoreState::Invalid => Poll::Ready(()),
            }
        })
        .await
    }

    async fn on_first_boot(
        &mut self,
        guest_secret_key: Option<Vec<u8>>,
        is_confidential_vm: bool,
    ) -> Result<(), TpmError> {
        struct TpmQuirks {
            force_ak_regen: bool,
            large_vtpm_blob: bool,
            fixup_16k_ak_cert: bool,
            recovered: bool,
        }

        let quirks = {
            // Check whether or not we need to pave-over the blank TPM with our
            // existing nvmem state.
            let existing_nvmem_blob = (self.idle_stores().nvram)
                .restore()
                .await
                .map_err(TpmErrorKind::ReadNvramState)?;

            if let Some(mut blob) = existing_nvmem_blob {
                let recovered = if matches!(
                    self.tpm_engine_helper.tpm_engine.version(),
                    TpmVersion::V138
                ) {
                    // Previous versions before this code had a bug where sizes
                    // smaller than 32K would be reported as 32K. Fixup the blob so
                    // that the TPM nvram is consistent - this code can be removed
                    // once the fix for reporting the NVRAM size correctly is
                    // everywhere.
                    recover::recover_blob(&mut blob)
                } else {
                    false
                };

                if let Err(e) = self.tpm_engine_helper.tpm_engine.reset(Some(&blob)) {
                    if e.is_mismatched_blob_size() {
                        self.logger
                            .log_event_and_flush(TpmLogEvent::InvalidState)
                            .await;
                    }

                    return Err(TpmErrorKind::ResetTpmWithState(e).into());
                }

                TpmQuirks {
                    // If this is a confidential VM or has a vTPM blob size that indicates that it was
                    // HCL-provisioned, regenerate the AK from TPM seeds. This prevents an attack where
                    // the VTL0 admin can replace the AK and get an AKCert for it.
                    force_ak_regen: self.refresh_tpm_seeds
                        || blob.len() != LEGACY_VTPM_SIZE
                        || is_confidential_vm,

                    // If this is a small vTPM blob, potentially fixup the AK cert.
                    fixup_16k_ak_cert: blob.len() == LEGACY_VTPM_SIZE,

                    large_vtpm_blob: blob.len() >= STANDARD_VTPM_SIZE,

                    // Whether the TPM blob was recovered.
                    recovered,
                }
            } else {
                TpmQuirks {
                    // Don't need to force-regen the AK if there is no existing NVRAM.
                    force_ak_regen: false,
                    // No fixup is required, because there is no existing NVRAM blob.
                    fixup_16k_ak_cert: false,
                    // This is a brand-new vTPM and will get provisioned with at
                    // least 32kB of storage.
                    large_vtpm_blob: true,
                    // No recovery happened.
                    recovered: false,
                }
            }
        };

        let TpmQuirks {
            force_ak_regen,
            fixup_16k_ak_cert,
            large_vtpm_blob,
            recovered,
        } = quirks;

        self.tpm_engine_helper
            .initialize_tpm_engine()
            .map_err(TpmErrorKind::InitializeTpmEngine)?;

        // Look for a mitigation marker before refreshing TPM seeds. A read
        // error will prevent OpenHCL from handling AKCert renewal in the
        // refresh scenario.
        let has_mitigation_marker = if self.refresh_tpm_seeds && !large_vtpm_blob {
            match self.tpm_engine_helper.find_nv_index(TPM_NV_INDEX_MITIGATED) {
                Ok(index) => Some(index.is_some()),
                Err(e) => {
                    tracing::error!(
                        CVM_ALLOWED,
                        err = &e as &dyn std::error::Error,
                        "error reading TPM mitigation marker"
                    );
                    None
                }
            }
        } else {
            Some(false)
        };

        let create_if_missing = large_vtpm_blob
            || (self.refresh_tpm_seeds && !recovered && has_mitigation_marker == Some(false));

        // If necessary, recreate EPS & PPS.
        // The host indicates this when VM identity changes.
        if self.refresh_tpm_seeds {
            if let Err(e) = self.tpm_engine_helper.refresh_tpm_seeds() {
                self.logger
                    .log_event_and_flush(TpmLogEvent::IdentityChangeFailed)
                    .await;

                return Err(TpmErrorKind::RefreshTpmSeeds(e).into());
            }

            // Delete any existing AKCert after refreshing seeds.
            if let Err(e) = self
                .tpm_engine_helper
                .nv_undefine_space(TPM20_RH_PLATFORM, TPM_NV_INDEX_AIK_CERT)
            {
                tracing::error!(
                    CVM_ALLOWED,
                    err = &e as &dyn std::error::Error,
                    "error deleting AKCert after refreshing seeds"
                );
            }

            // Deleting the AKCert bypasses the usual path that writes the
            // mitigation marker. Write it here if needed.
            if recovered
                && has_mitigation_marker == Some(false)
                && let Err(e) = self.tpm_engine_helper.nv_define_space(
                    TPM20_RH_PLATFORM,
                    0,
                    TPM_NV_INDEX_MITIGATED,
                    1,
                )
            {
                tracing::error!(
                    CVM_ALLOWED,
                    err = &e as &dyn std::error::Error,
                    "error recording TPM recovery mitigation after refreshing seeds"
                );
            }

            tracing::info!("TPM seeds have been refreshed");
        }

        // Execute any pending PPI requests set prior to reboot
        {
            let raw_ppi_state = (self.idle_stores().ppi)
                .restore()
                .await
                .map_err(TpmErrorKind::ReadPpiState)?;

            if let Some(buf) = raw_ppi_state {
                let ppi_state = match persist_restore::deserialize_ppi_state(buf) {
                    Some(state) => state,
                    None => {
                        self.logger
                            .log_event_and_flush(TpmLogEvent::InvalidState)
                            .await;

                        return Err(TpmErrorKind::InvalidPpiState.into());
                    }
                };

                self.ppi_state = ppi_state;
                if self.ppi_state.pending_ppi_operation != PpiOperation::NO_OP {
                    self.execute_pending_ppi()?;

                    let ppi_state = persist_restore::serialize_ppi_state(self.ppi_state);
                    (self.idle_stores().ppi)
                        .persist(ppi_state)
                        .await
                        .map_err(TpmErrorKind::PersistPpiState)?;
                }
            }
        }

        if !matches!(self.ak_cert_type, TpmAkCertType::None) {
            // Create auth value for NV index password authorization.
            // The value needs to be preserved across live servicing.
            let mut auth_value = 0;
            getrandom::fill(auth_value.as_mut_bytes()).expect("rng failure");
            self.auth_value = Some(auth_value);

            // Initialize `TpmKeys`.
            // The procedure also generates randomized AK based on the TPM seed
            // and persists the AK at the Azure AIK handle.
            let start_time = std::time::SystemTime::now();
            tracing::info!(
                CVM_ALLOWED,
                op_type = ?LogOpType::BeginVtpmKeysProvision,
                key_type = ?KeyType::AkPub,
                bios_guid = %self.bios_guid,
                force_ak_regen,
                "Creating AKPub key"
            );
            let (ak_pub, can_renew_ak) = self
                .tpm_engine_helper
                .create_ak_pub(force_ak_regen)
                .map_err(|e| {
                    tracing::error!(
                        CVM_ALLOWED,
                        op_type = ?LogOpType::VtpmKeysProvision,
                        key_type = ?KeyType::AkPub,
                        bios_guid = %self.bios_guid,
                        success = false,
                        err = &e as &dyn std::error::Error,
                        latency = std::time::SystemTime::now()
                            .duration_since(start_time)
                            .map_or(0, |d| d.as_millis()),
                        "Error creating AKPub key"
                    );
                    TpmErrorKind::CreateAkPublic(e)
                })?;

            // Log a hash of the AKPub for auditing purposes.
            let mut ak_pub_hasher = crypto::sha_256::Sha256::new();
            ak_pub_hasher.update(&ak_pub.exponent);
            ak_pub_hasher.update(&ak_pub.modulus);
            self.ak_pub_hash = ak_pub_hasher.finish();

            tracing::info!(
                CVM_ALLOWED,
                op_type = ?LogOpType::VtpmKeysProvision,
                key_type = ?KeyType::AkPub,
                bios_guid = %self.bios_guid,
                ak_pub_hash = self.ak_pub_str(),
                success = true,
                latency = std::time::SystemTime::now()
                    .duration_since(start_time)
                    .map_or(0, |d| d.as_millis()),
                "Created AKPub key"
            );

            let start_time = std::time::SystemTime::now();
            tracing::info!(
                CVM_ALLOWED,
                op_type = ?LogOpType::BeginVtpmKeysProvision,
                key_type = ?KeyType::EkPub,
                "Creating EKPub key"
            );
            let ek_pub = self.tpm_engine_helper.create_ek_pub().map_err(|e| {
                tracing::error!(
                    CVM_ALLOWED,
                    op_type = ?LogOpType::VtpmKeysProvision,
                    key_type = ?KeyType::EkPub,
                    success = false,
                    err = &e as &dyn std::error::Error,
                    latency = std::time::SystemTime::now()
                        .duration_since(start_time)
                        .map_or(0, |d| d.as_millis()),
                    "Error creating EKPub key"
                );
                TpmErrorKind::CreateEkPublic(e)
            })?;
            tracing::info!(
                CVM_ALLOWED,
                op_type = ?LogOpType::VtpmKeysProvision,
                key_type = ?KeyType::EkPub,
                success = true,
                latency = std::time::SystemTime::now()
                    .duration_since(start_time)
                    .map_or(0, |d| d.as_millis()),
                "Created EKPub key"
            );

            self.keys = Some(TpmKeys { ak_pub, ek_pub });
            tracing::info!(
                CVM_ALLOWED,
                can_renew_ak,
                "loaded existing AK from VMGS vTPM state"
            );
            self.allow_ak_cert_renewal = can_renew_ak;

            // Conditionally define nv indexes for ak cert and attestation report.
            // The Nvram size can only be defined with platform hierarchy. Otherwise
            // `TPM_RC_HIERARCHY` (0c0290285) error code would return.
            // It means the Nvram index space needs to be allocated before clearing the
            // tpm hierarchy control. NV index value can be rewritten later.
            if let Err(e) = self
                .tpm_engine_helper
                .allocate_guest_attestation_nv_indices(
                    auth_value,
                    AllocateNvIndicesParams {
                        preserve_ak_cert: !self.refresh_tpm_seeds, // Preserve AK cert if TPM seeds are not refreshed
                        support_attestation_report: self.ak_cert_type.attested(),
                        mitigate_legacy_akcert: fixup_16k_ak_cert,
                        create_if_missing,
                        recovered,
                    },
                )
            {
                tracing::error!(
                    CVM_ALLOWED,
                    err = &e as &dyn std::error::Error,
                    "error defining guest attestation NV indices"
                );
            }

            // Determine whether OpenHCL should handle renewing the AKCert.
            self.handle_ak_cert_renewal = match self.ak_cert_type {
                TpmAkCertType::Trusted(_, Some(should_handle)) => {
                    // If TpmAkCertType::Trusted has the optional bool that
                    // controls AKCert renewal, follow that.
                    should_handle
                }
                TpmAkCertType::Trusted(_, _) => {
                    // Otherwise, if the existing AKCert index is platform-
                    // defined, then handle AKCert renewal from OpenHCL.
                    self.tpm_engine_helper.has_platform_akcert_index()
                }
                // If there's no AKCert, then don't handle renewal.
                TpmAkCertType::None => false,
                // If TpmAkCertType is one that should always be handled by
                // OpenHCL, then handle AKCert renewal.
                TpmAkCertType::HwAttested(_) | TpmAkCertType::SwAttested(_) => true,
            };

            if self.handle_ak_cert_renewal {
                tracing::info!(CVM_ALLOWED, "handling AKCert renewal");
                self.get_ak_cert(false)?;
            } else {
                tracing::info!(CVM_ALLOWED, "will not handle AKCert renewal");
            }

            // Initialize `TPM_NV_INDEX_ATTESTATION_REPORT` if `ak_cert_type` supports attestation
            // report.
            if self.ak_cert_type.attested() {
                self.renew_attestation_report()?;
            }
        }

        // If guest secret key is passed in, import the key into TPM.
        if let Some(guest_secret_key) = guest_secret_key {
            tracing::info!("Initializing guest secret key");

            if let Err(e) = self
                .tpm_engine_helper
                .initialize_guest_secret_key(&guest_secret_key)
            {
                // Failures are non-fatal as the feature is not necessary for booting.
                tracing::error!(CVM_ALLOWED, "Failed to initialize guest secret key");
                tracing::error!(
                    CVM_CONFIDENTIAL,
                    error = &e as &dyn std::error::Error,
                    "Failed to initialize guest secret key"
                );
            }
        }

        self.flush_pending_nvram()
            .await
            .map_err(TpmErrorKind::PersistNvramState)?;

        Ok(())
    }

    fn hyperv_port_read(&mut self, data: &mut [u8]) -> IoResult {
        let val = {
            let io_command = match self.current_io_command {
                Some(cmd) => cmd,
                None => {
                    tracelimit::warn_ratelimited!(
                        CVM_ALLOWED,
                        "Invalid tpm IO data port read (no command set)"
                    );
                    return IoResult::Ok;
                }
            };

            match io_command {
                TpmIoCommand::ESTABLISHED => self.control_area.command_pa as u32,
                TpmIoCommand::PPI_GET_PENDING_OPERATION => self.ppi_state.pending_ppi_operation.0,
                TpmIoCommand::PPI_GET_LAST_OPERATION => self.ppi_state.last_ppi_operation.0,
                TpmIoCommand::PPI_GET_LAST_RESULT => self.ppi_state.last_ppi_state,
                TpmIoCommand::PPI_SET_OPERATION => self.ppi_state.set_ppi_operation_state,
                TpmIoCommand::PPI_GET_USER_CONFIRMATION => 4,
                TpmIoCommand::GET_TCG_PROTOCOL_VERSION => {
                    io_port_interface::TcgProtocol::Tcg2 as u32
                }
                _ => {
                    tracelimit::warn_ratelimited!(
                        CVM_ALLOWED,
                        ?io_command,
                        "Invalid tpm IO data read"
                    );
                    return IoResult::Ok;
                }
            }
        };

        tracing::trace!(
            ?val,
            ?self.current_io_command,
            "TPM IO read",
        );

        let data = if let Some(data) = data.get_mut(..4) {
            data
        } else {
            return IoResult::Err(IoError::InvalidAccessSize);
        };
        data.copy_from_slice(&val.to_le_bytes()[..4]);
        IoResult::Ok
    }

    fn hyperv_port_write(&mut self, control_port: bool, data: &[u8]) -> IoResult {
        let val = if let Ok(data) = data.try_into() {
            u32::from_le_bytes(data)
        } else {
            return IoResult::Err(IoError::InvalidAccessSize);
        };

        let mut persist_ppi = None;
        if control_port {
            self.current_io_command = Some(TpmIoCommand(val));
        } else {
            let current_io_command = match self.current_io_command {
                Some(cmd) => cmd,
                None => {
                    tracelimit::warn_ratelimited!(
                        CVM_ALLOWED,
                        "Invalid tpm IO data port write (no command set)"
                    );
                    return IoResult::Ok;
                }
            };

            let mut update_ppi = true;
            match current_io_command {
                TpmIoCommand::MAP_SHARED_MEMORY => {
                    self.control_area.command_size = self.command_buffer.len() as u32;
                    self.control_area.command_pa = val as u64;
                    self.control_area.response_size =
                        self.tpm_engine_helper.reply_buffer.len() as u32;
                    self.control_area.response_pa = val as u64 + self.command_buffer.len() as u64;
                    update_ppi = false;
                }
                TpmIoCommand::PPI_SET_OPERATION_ARG3_INTEGER2 => {
                    self.ppi_state.ppi_set_operation_arg3_integer2 = val;
                }
                TpmIoCommand::PPI_SET_OPERATION => {
                    self.ppi_state.pending_ppi_operation = PpiOperation(val);
                    self.ppi_state.set_ppi_operation_state = 0;
                }
                TpmIoCommand::PPI_GET_USER_CONFIRMATION => {
                    self.ppi_state.in_query_ppi_operation = PpiOperation(val);
                }
                TpmIoCommand::CAPABILITY_HASH_ALG_BITMAP => {
                    self.ppi_state.tpm_capability_hash_alg_bitmap = val;
                }
                other => {
                    tracelimit::warn_ratelimited!(
                        CVM_ALLOWED,
                        ?other,
                        "unimplemented TpmIoCommand"
                    );
                    update_ppi = false;
                }
            };

            if update_ppi {
                persist_ppi = Some(persist_restore::serialize_ppi_state(self.ppi_state));
            }
        };

        tracing::trace!(
            control_port,
            ?val,
            ?self.current_io_command,
            "TPM IO write",
        );
        match persist_ppi {
            Some(data) => IoResult::Defer(self.start_store_write(StoreWrite::Ppi(data))),
            None => IoResult::Ok,
        }
    }

    fn execute_pending_ppi(&mut self) -> Result<(), TpmError> {
        self.ppi_state.last_ppi_state = match self.ppi_state.pending_ppi_operation {
            PpiOperation::CLEAR
            | PpiOperation::CLEAR_ENABLE_ACTIVATE
            | PpiOperation::ENABLE_ACTIVATE_CLEAR
            | PpiOperation::ENABLE_ACTIVATE_CLEAR_ENABLE_ACTIVATE => self
                .tpm_engine_helper
                .clear_tpm_platform_context()
                .map_err(TpmErrorKind::ClearTpmPlatformContext)?,
            PpiOperation::SET_PCR_BANKS => self.set_tpm_pcr_banks(
                self.ppi_state.tpm_capability_hash_alg_bitmap,
                self.ppi_state.ppi_set_operation_arg3_integer2,
            )?,
            other => {
                tracelimit::warn_ratelimited!(CVM_ALLOWED, ?other, "unknown pending PPI operation");
                0
            }
        };
        self.ppi_state.last_ppi_operation = self.ppi_state.pending_ppi_operation;
        self.ppi_state.pending_ppi_operation = PpiOperation::NO_OP;
        Ok(())
    }

    fn set_tpm_pcr_banks(
        &mut self,
        supported_pcr_banks: u32,
        pcr_banks_to_allocate: u32,
    ) -> Result<u32, TpmError> {
        let response_code = match self.tpm_engine_helper.pcr_allocate(
            TPM20_RH_PLATFORM,
            supported_pcr_banks,
            pcr_banks_to_allocate,
        ) {
            Err(error) => {
                if let TpmCommandError::TpmCommandFailed { response_code } = error {
                    tracelimit::error_ratelimited!(
                        CVM_ALLOWED,
                        err = &error as &dyn std::error::Error,
                        "tpm PcrAllocateCmd failed"
                    );

                    // Return the error code to be written to `last_ppi_state`
                    response_code
                } else {
                    // Unexpected failure
                    return Err(TpmErrorKind::SetPcrBanks(tpm_lib::Error::TpmCommandError {
                        command_debug_info: CommandDebugInfo {
                            command_code: CommandCodeEnum::PCR_Allocate,
                            auth_handle: Some(TPM20_RH_PLATFORM),
                            nv_index: None,
                        },
                        error,
                    })
                    .into());
                }
            }
            Ok(response_code) => response_code,
        };

        // The 1st reboot was triggered by the guest after setActivePcrBank.
        // It is necessary to put TPM into platform authorization state.
        // During the first reboot TPM20_CC_PCR_Allocate was executed.
        //
        // Below is the 2nd reboot of TPM device so that the new active PCRs take into effect.
        if response_code == tpm20proto::ResponseCode::Success as u32 {
            self.tpm_engine_helper
                .tpm_engine
                .reset(None)
                .map_err(TpmErrorKind::ResetTpmWithoutState)?;
            self.tpm_engine_helper
                .initialize_tpm_engine()
                .map_err(TpmErrorKind::InitializeTpmEngine)?;
            tracelimit::info_ratelimited!(CVM_ALLOWED, "tpm reset after sending PcrAllocateCmd");
        }

        Ok(response_code)
    }

    /// Create a new request needed by AK cert request callout or an attestation report exposed to the guest.
    ///
    /// This function can only be called when `ak_cert_type` is `Trusted`, `HwAttested`, or `SwAttested`.
    fn create_ak_cert_request_or_attestation_report(
        &mut self,
        is_attestation_report: bool,
    ) -> Result<tpm_resources::AkCertRequest, TpmError> {
        let mut guest_attestation_input = [0u8; ATTESTATION_REPORT_DATA_SIZE];

        // Read the guest attestation input from `TPM_NV_INDEX_GUEST_ATTESTATION_INPUT` nv index
        // if `is_attestation_report` is true.
        if is_attestation_report {
            // No need to check the result as long as it's Ok(..) because the output data will
            // remain unchanged (all 0's) if the NV index is unallocated or uninitialized.
            self.tpm_engine_helper
                .read_from_nv_index(
                    TPM_NV_INDEX_GUEST_ATTESTATION_INPUT,
                    &mut guest_attestation_input,
                )
                .map_err(TpmErrorKind::ReadFromNvIndex)?;
        }

        let existing_cert = if !is_attestation_report {
            match self.read_ak_cert() {
                Ok(cert) => cert,
                Err(error) => {
                    tracelimit::warn_ratelimited!(
                        error = &error as &dyn std::error::Error,
                        "Failed to read existing AK certificate; requesting a replacement"
                    );
                    None
                }
            }
        } else {
            None
        };
        let keys = self.keys.as_ref().expect("Tpm keys uninitialized");
        let request_ak_cert_helper = self
            .ak_cert_type
            .get_ak_cert_helper()
            .expect("`ak_cert_type` should not be `None`");

        // DEVNOTE: When `is_attestation_report` is true, the returned data represents a stable structure used by the guest OS
        // as an attestation report. When `is_attestation_report` is false, the returned data serves as a payload for an AK
        // certificate request, and its structure may evolve over time. The design ensures that updates to the AK cert request
        // format do not compromise the stability of the attestation report structure.
        let ak_cert_request = request_ak_cert_helper
            .create_ak_cert_request(
                &keys.ak_pub.modulus,
                &keys.ak_pub.exponent,
                &keys.ek_pub.modulus,
                &keys.ek_pub.exponent,
                &guest_attestation_input,
                is_attestation_report,
                existing_cert.as_deref(),
            )
            .map_err(|error| TpmErrorKind::CreateAkCertRequest {
                is_attestation_report,
                error,
            })?;

        Ok(ak_cert_request)
    }

    fn read_ak_cert(&mut self) -> Result<Option<Vec<u8>>, tpm_lib::Error> {
        let Some(index) = self
            .tpm_engine_helper
            .find_nv_index(TPM_NV_INDEX_AIK_CERT)?
        else {
            return Ok(None);
        };
        let mut cert = vec![0; usize::from(index.nv_public.nv_public.data_size.get())];
        match self
            .tpm_engine_helper
            .read_from_nv_index(TPM_NV_INDEX_AIK_CERT, &mut cert)?
        {
            tpm_lib::NvIndexState::Available => Ok(Some(cert)),
            tpm_lib::NvIndexState::Unallocated | tpm_lib::NvIndexState::Uninitialized => Ok(None),
        }
    }

    /// Renew the nv index `TPM_NV_INDEX_ATTESTATION_REPORT`.
    ///
    /// This function is expected to only be called when `ak_cert_type` is `HwAttested` or `SwAttested`.
    fn renew_attestation_report(&mut self) -> Result<(), TpmError> {
        let auth_value = self.auth_value.expect("auth value is uninitialized");
        let attestation_report = self.create_ak_cert_request_or_attestation_report(true)?;

        self.tpm_engine_helper
            .write_to_nv_index(
                auth_value,
                TPM_NV_INDEX_ATTESTATION_REPORT,
                &attestation_report.data,
            )
            .map_err(TpmErrorKind::WriteToNvIndex)?;

        self.attestation_report_renew_time = Some(std::time::SystemTime::now());

        Ok(())
    }

    /// This routine calls (via GET) external server to issue AK cert.
    /// This function can only be called when `ak_cert_type` is `Trusted`, `HwAttested`, or `SwAttested`.
    /// This function is used both to issue the initial AKCert and renew it
    /// later. is_renew indicates whether this is a subsequent renewal, for
    /// logging purposes.
    fn get_ak_cert(&mut self, is_renew: bool) -> Result<(), TpmError> {
        // Silently do nothing if renewal is not allowed.
        if !self.allow_ak_cert_renewal {
            tracing::info!(CVM_ALLOWED, "AK cert renewal is not allowed");
            return Ok(());
        }

        // Return if the request is pending
        if self.async_ak_cert_request.is_some() {
            return Ok(());
        }

        tracing::info!(
            CVM_ALLOWED,
            op_type = ?LogOpType::BeginAkCertProvision,
            is_renew,
            ak_pub_hash = self.ak_pub_str(),
            bios_guid = %self.bios_guid,
            "Request AK cert renewal"
        );

        let ak_cert_request = self.create_ak_cert_request_or_attestation_report(false)?;
        let has_cert = ak_cert_request.has_cert;
        let request_ak_cert_helper = self
            .ak_cert_type
            .get_ak_cert_helper()
            .expect("`ak_cert_type` should not be `None`");
        let fut = {
            let request_ak_cert_helper = request_ak_cert_helper.clone();
            async move {
                request_ak_cert_helper
                    .request_ak_cert(ak_cert_request.data)
                    .await
            }
        };

        self.async_ak_cert_request = Some(Box::pin(AkCertRequest {
            is_renew,
            start_time: std::time::SystemTime::now(),
            has_cert,
            fut: Box::pin(fut),
        }));

        // Ensure poll gets called again.
        if let Some(waker) = self.waker.take() {
            waker.wake();
        }

        Ok(())
    }

    /// Poll the AK cert request made by `get_ak_cert`. This function is called by [`PollDevice::poll_device`].
    fn poll_ak_cert_request(&mut self, cx: &mut std::task::Context<'_>) {
        // get_ak_cert takes this waker to schedule the next request. Refresh it
        // before polling so even an immediately ready result and early return
        // leave a waker available for the following renewal.
        if let Some(waker) = &mut self.waker {
            waker.clone_from(cx.waker());
        } else {
            self.waker = Some(cx.waker().clone());
        }
        if let Some(async_ak_cert_request) = self.async_ak_cert_request.as_mut() {
            let is_renew = async_ak_cert_request.is_renew;
            let has_cert = async_ak_cert_request.has_cert;

            if let Poll::Ready(result) = async_ak_cert_request.fut.as_mut().poll(cx) {
                // Capture the response time for successful renewal and retry backoff.
                // DEVNOTE: The system time may not reflect the real time when suspension and resumption occur.
                // See more details in `refresh_device_attestation_data_on_nv_read`.
                let now = std::time::SystemTime::now();
                let latency = now.duration_since(async_ak_cert_request.start_time);

                // Clear `async_ak_cert_request` to allow the next renewal request.
                self.async_ak_cert_request = None;

                // Parse the response. Empty response indicates that the host agent is unavailable.
                let response = match result {
                    Ok(AkCertResponse::NoRenewal) => {
                        if !has_cert {
                            tracelimit::warn_ratelimited!(
                                CVM_ALLOWED,
                                "Host declined AK certificate renewal without existing certificate metadata"
                            );
                            self.logger.log_event(TpmLogEvent::AkCertRenewalFailed);
                            return;
                        }
                        self.ak_cert_renew_time = Some(now);
                        tracing::info!(
                            CVM_ALLOWED,
                            op_type = ?LogOpType::AkCertProvision,
                            is_renew,
                            "Host indicated that the existing AK certificate does not need renewal"
                        );
                        return;
                    }
                    Ok(AkCertResponse::Certificate(data)) if !data.is_empty() => data,
                    Ok(AkCertResponse::Certificate(_data)) => {
                        tracelimit::warn_ratelimited!(
                            CVM_ALLOWED,
                            op_type = ?LogOpType::AkCertProvision,
                            bios_guid = %self.bios_guid,
                            ak_pub_hash = self.ak_pub_str(),
                            is_renew,
                            got_cert = 0,
                            latency = latency.map_or(0, |d| d.as_millis()),
                            now = ?now.duration_since(std::time::UNIX_EPOCH),
                            "The requested TPM AK cert is empty"
                        );

                        // Set the renew time if the ak cert is empty, avoiding retrying on each nv read
                        // in the case of host agent being unavailable.
                        // The next renew request will be made after `AK_CERT_RENEW_PERIOD` passes and
                        // `refresh_device_attestation_data_on_nv_read` is triggered.
                        self.ak_cert_renew_time = Some(now);

                        return;
                    }
                    Err(error) => {
                        tracelimit::warn_ratelimited!(
                            CVM_ALLOWED,
                            op_type = ?LogOpType::AkCertProvision,
                            bios_guid = %self.bios_guid,
                            ak_pub_hash = self.ak_pub_str(),
                            is_renew,
                            got_cert = 0,
                            latency = latency.map_or(0, |d| d.as_millis()),
                            now = ?now.duration_since(std::time::UNIX_EPOCH),
                            error,
                            "Failed to request new TPM AK cert",
                        );

                        // Use the non-async version of function to log the event (without flushing).
                        self.logger.log_event(TpmLogEvent::AkCertRenewalFailed);

                        return;
                    }
                };

                let auth_value = self.auth_value.expect("auth value is uninitialized");
                if let Err(e) = self.tpm_engine_helper.write_to_nv_index(
                    auth_value,
                    TPM_NV_INDEX_AIK_CERT,
                    &response,
                ) {
                    tracelimit::error_ratelimited!(
                        CVM_ALLOWED,
                        error = &e as &dyn std::error::Error,
                        "Failed write new TPM AK cert to NV index"
                    );
                    self.logger.log_event(TpmLogEvent::AkCertRenewalFailed);
                    return;
                }

                self.ak_cert_renew_time = Some(now);
                let duration = now.duration_since(std::time::UNIX_EPOCH);

                tracing::info!(
                    CVM_ALLOWED,
                    op_type = ?LogOpType::AkCertProvision,
                    bios_guid = %self.bios_guid,
                    ak_pub_hash = self.ak_pub_str(),
                    is_renew,
                    got_cert = 1,
                    size = response.len(),
                    latency = latency.map_or(0, |d| d.as_millis()),
                    cert_renew_time = ?duration,
                    "ak cert renewal is complete",
                );
            }
        }
    }

    /// Renew device attestation data (i.e., attestation report and AK cert) on NV_Read if needed
    fn refresh_device_attestation_data_on_nv_read(&mut self) {
        // Silently do nothing if renewal is not allowed.
        if !self.allow_ak_cert_renewal {
            tracing::info!(CVM_ALLOWED, "AK cert renewal is not allowed");
            return;
        }

        let Some(nv_read) = tpm20proto::protocol::NvReadCmd::deserialize(&self.command_buffer)
        else {
            return;
        };

        // Only refresh AK cert and attestation report if this is the start of an
        // NV_Read operation. Otherwise, there could be data coherency issues between
        // OS read and Underhill refresh.
        if u16::from(nv_read.offset) != 0 {
            return;
        }

        // DEVNOTE: Underhill (VTL2) currently does not have mechanisms to update the
        // system time when resuming from suspension. This means when suspension and
        // resumption occur, the 24hr system time may be longer than the 24h of real time.
        // Will revisit the implementation and make it resilient in the future.
        let now = std::time::SystemTime::now();
        let ak_cert_renew_elapsed = if let Some(renew_time) = self.ak_cert_renew_time {
            now.duration_since(renew_time)
                .expect("system clock went backwards")
        } else {
            std::time::Duration::new(0, 0)
        };

        // On start of read of attestation report index, refresh report when
        // attestation report is supported.
        if u32::from(nv_read.nv_index) == TPM_NV_INDEX_ATTESTATION_REPORT
            && self.ak_cert_type.attested()
        {
            // Renew the attestation report.
            if let Err(e) = self.renew_attestation_report() {
                tracelimit::error_ratelimited!(
                    CVM_ALLOWED,
                    error = &e as &dyn std::error::Error,
                    "Error renewing the attestation report"
                );
            }
        } else {
            // Renew AkCert if exceeds 24 hours since renewal, or not populated.
            let renew_cert_needed =
                self.ak_cert_renew_time.is_none() || ak_cert_renew_elapsed > AK_CERT_RENEW_PERIOD;

            tracing::debug!(renew_cert_needed, ak_cert_renew_time =? self.ak_cert_renew_time, "tpm: cert renew check");

            if renew_cert_needed {
                if let Err(e) = self.get_ak_cert(true) {
                    tracelimit::error_ratelimited!(
                        CVM_ALLOWED,
                        error = &e as &dyn std::error::Error,
                        "Error while renewing AK cert on NvRead"
                    );
                }
            }
        }
    }

    fn ak_pub_str(&self) -> String {
        base64::engine::general_purpose::STANDARD.encode(self.ak_pub_hash)
    }
}

impl ChangeDeviceState for Tpm {
    fn start(&mut self) {}

    async fn stop(&mut self) {
        self.finish_store_writes().await;
    }

    async fn reset(&mut self) {
        self.finish_store_writes().await;
        self.control_area = ControlArea::new();
        self.current_io_command = None;
        self.requested_locality = false;

        self.tpm_engine_helper
            .tpm_engine
            .reset(None)
            .expect("failed to reset TPM");
        self.tpm_engine_helper
            .initialize_tpm_engine()
            .expect("failed to send TPM startup commands");
        self.flush_pending_nvram()
            .await
            .expect("failed to flush nvram on reset");
    }
}

impl ChipsetDevice for Tpm {
    fn supports_pio(&mut self) -> Option<&mut dyn PortIoIntercept> {
        self.io_region.is_some().then_some(self)
    }

    fn supports_mmio(&mut self) -> Option<&mut dyn MmioIntercept> {
        Some(self)
    }

    fn supports_poll_device(&mut self) -> Option<&mut dyn PollDevice> {
        Some(self)
    }
}

impl PollDevice for Tpm {
    fn poll_device(&mut self, cx: &mut std::task::Context<'_>) {
        self.poll_store_writes(cx);
        self.poll_ak_cert_request(cx)
    }
}

impl PortIoIntercept for Tpm {
    fn io_read(&mut self, io_port: u16, data: &mut [u8]) -> IoResult {
        let port_offset = io_port - TPM_DEVICE_IO_PORT_RANGE_BEGIN;
        if port_offset != TPM_DEVICE_IO_PORT_DATA_OFFSET {
            return IoResult::Err(IoError::InvalidRegister);
        }

        self.hyperv_port_read(data)
    }

    fn io_write(&mut self, io_port: u16, data: &[u8]) -> IoResult {
        let port_offset = io_port - TPM_DEVICE_IO_PORT_RANGE_BEGIN;
        if port_offset != TPM_DEVICE_IO_PORT_CONTROL_OFFSET
            && port_offset != TPM_DEVICE_IO_PORT_DATA_OFFSET
        {
            return IoResult::Err(IoError::InvalidRegister);
        }

        self.hyperv_port_write(port_offset == TPM_DEVICE_IO_PORT_CONTROL_OFFSET, data)
    }

    fn get_static_regions(&mut self) -> &[(&str, RangeInclusive<u16>)] {
        if let Some(region) = &self.io_region {
            std::slice::from_ref(region)
        } else {
            &[]
        }
    }
}

impl MmioIntercept for Tpm {
    fn mmio_read(&mut self, address: u64, data: &mut [u8]) -> IoResult {
        if self.register_layout == TpmRegisterLayout::Mmio
            && address == TPM_DEVICE_MMIO_PORT_DATA
            && data.len() == 4
        {
            return self.hyperv_port_read(data);
        }

        let offset = (address - TPM_DEVICE_MMIO_REGION_BASE_ADDRESS) as usize;
        match data.len() {
            1 | 2 | 4 => {}
            8 => {
                if !matches!(
                    offset,
                    ControlArea::OFFSET_OF_CRB_INTF_ID
                        | ControlArea::OFFSET_OF_COMMAND_PHYSICAL_ADDRESS_LO
                        | ControlArea::OFFSET_OF_RESPONSE_PHYSICAL_ADDRESS_LO
                ) {
                    return IoResult::Err(IoError::InvalidAccessSize);
                }
            }
            _ => {
                return IoResult::Err(IoError::InvalidAccessSize);
            }
        }

        // Some Linux guests such as when running under TDX choose to read
        // certain fields byte by byte. Floor the offset to the nearest multiple
        // of 4.
        let floor_offset = offset & !0x3;
        let byte_offset = offset - floor_offset;

        tracing::trace!(address, offset, floor_offset, byte_offset, "tpm mmio read");

        let val: u64 = match floor_offset {
            ControlArea::OFFSET_OF_LOC_STATE => {
                if self.requested_locality {
                    0x83
                } else {
                    0x81
                }
            }
            ControlArea::OFFSET_OF_LOC_CTRL => 0x0, // write only register, reads return 0
            ControlArea::OFFSET_OF_LOC_STS => 0x1,  // locality 0 has been granted access
            ControlArea::OFFSET_OF_CRB_INTF_ID => 0x4011, // CRB version 0, locality 0 only, CRB capable only
            ControlArea::OFFSET_OF_REQUEST => self.control_area.request.into(),
            ControlArea::OFFSET_OF_STATUS => self.control_area.status.into(),
            ControlArea::OFFSET_OF_CANCEL => self.control_area.cancel.into(),
            ControlArea::OFFSET_OF_START => self.control_area.start.into(),
            ControlArea::OFFSET_OF_COMMAND_SIZE => self.control_area.command_size.into(),
            ControlArea::OFFSET_OF_COMMAND_PHYSICAL_ADDRESS_LO => self.control_area.command_pa,
            ControlArea::OFFSET_OF_COMMAND_PHYSICAL_ADDRESS_HI => {
                (self.control_area.command_pa & 0xffff_ffff_0000_0000) >> 32
            }
            ControlArea::OFFSET_OF_RESPONSE_SIZE => self.control_area.response_size.into(),
            ControlArea::OFFSET_OF_RESPONSE_PHYSICAL_ADDRESS_LO => self.control_area.response_pa,
            ControlArea::OFFSET_OF_RESPONSE_PHYSICAL_ADDRESS_HI => {
                (self.control_area.response_pa & 0xffff_ffff_0000_0000) >> 32
            }
            _ => {
                return IoResult::Err(IoError::InvalidRegister);
            }
        };

        let value_array = val.to_le_bytes();
        let byte_count = data.len();
        data[..byte_count].copy_from_slice(&value_array[byte_offset..(byte_offset + byte_count)]);

        IoResult::Ok
    }

    fn mmio_write(&mut self, address: u64, data: &[u8]) -> IoResult {
        if self.register_layout == TpmRegisterLayout::Mmio
            && (address == TPM_DEVICE_MMIO_PORT_CONTROL || address == TPM_DEVICE_MMIO_PORT_DATA)
            && data.len() == 4
        {
            return self.hyperv_port_write(address == TPM_DEVICE_MMIO_PORT_CONTROL, data);
        }

        if !matches!(data.len(), 1 | 2 | 4) {
            return IoResult::Err(IoError::InvalidAccessSize);
        };
        if address & 0x3 != 0 {
            return IoResult::Err(IoError::UnalignedAccess);
        };

        let mut val: u32 = 0;
        val.as_mut_bytes()[..data.len()].copy_from_slice(data);
        match (address - TPM_DEVICE_MMIO_REGION_BASE_ADDRESS) as usize {
            ControlArea::OFFSET_OF_LOC_STATE => {}
            ControlArea::OFFSET_OF_LOC_CTRL => self.requested_locality = val & 0x2 != 0x2,
            ControlArea::OFFSET_OF_LOC_STS => {}
            ControlArea::OFFSET_OF_CRB_INTF_ID => {}
            ControlArea::OFFSET_OF_REQUEST => {}
            ControlArea::OFFSET_OF_CANCEL => {
                self.control_area.cancel = if val == 0 { 0 } else { 1 };
                self.tpm_engine_helper
                    .tpm_engine
                    .set_cancel_flag(self.control_area.cancel == 1);
            }
            ControlArea::OFFSET_OF_START => {
                if val == 1 {
                    self.control_area.start = 1;

                    let res = self
                        .rt
                        .mem
                        .read_at(self.control_area.command_pa, &mut self.command_buffer);

                    if let Err(e) = res {
                        tracelimit::error_ratelimited!(
                            CVM_ALLOWED,
                            error = &e as &dyn std::error::Error,
                            "Failed to read TPM command from guest memory"
                        );
                        return IoResult::Ok;
                    }

                    let cmd_header = tpm20proto::protocol::common::CmdHeader::ref_from_prefix(
                        &self.command_buffer,
                    )
                    .ok() // TODO: zerocopy: err (https://github.com/microsoft/openvmm/issues/759)
                    .and_then(|(cmd_header, _)| cmd_header.command_code.into_enum());

                    tracing::trace!(
                        cmd = ?cmd_header,
                        "executing guest tpm cmd",
                    );

                    if self.handle_ak_cert_renewal {
                        if let Some(CommandCodeEnum::NV_Read) = cmd_header {
                            self.refresh_device_attestation_data_on_nv_read()
                        }
                    }

                    if let Err(e) = self.tpm_engine_helper.tpm_engine.execute_command(
                        &mut self.command_buffer,
                        &mut self.tpm_engine_helper.reply_buffer,
                    ) {
                        tracelimit::error_ratelimited!(
                            CVM_ALLOWED,
                            error = &e as &dyn std::error::Error,
                            "Error while executing TPM command"
                        );
                        return IoResult::Ok;
                    }

                    tracing::trace!(
                        response_code = ?tpm20proto::protocol::common::ReplyHeader::ref_from_prefix(
                        &self.tpm_engine_helper.reply_buffer,
                        )
                        .map(|(reply, _)| reply.response_code), // TODO: zerocopy: manual: review carefully! (https://github.com/microsoft/openvmm/issues/759)
                        "response code from guest tpm cmd",
                    );

                    let res = self.rt.mem.write_at(
                        self.control_area.response_pa,
                        &self.tpm_engine_helper.reply_buffer,
                    );

                    if let Err(e) = res {
                        tracelimit::error_ratelimited!(
                            CVM_ALLOWED,
                            error = &e as &dyn std::error::Error,
                            "Failed to write TPM reply into guest memory"
                        );
                        return IoResult::Ok;
                    }

                    self.control_area.start = 0;
                }
            }
            _ => return IoResult::Err(IoError::InvalidRegister),
        }

        if self.pending_nvram.lock().is_empty() {
            return IoResult::Ok;
        }
        IoResult::Defer(self.start_store_write(StoreWrite::Nvram))
    }

    fn get_static_regions(&mut self) -> &[(&str, RangeInclusive<u64>)] {
        &self.mmio_region
    }
}

/// The IO port interface bespoke to the Hyper-V implementation of the vTPM.
mod io_port_interface {
    use inspect::Inspect;
    use zerocopy::FromBytes;

    use zerocopy::Immutable;
    use zerocopy::IntoBytes;
    use zerocopy::KnownLayout;

    open_enum::open_enum! {
        /// I/O port command definitions
        #[derive(Inspect, IntoBytes, Immutable, KnownLayout, FromBytes)]
        #[inspect(debug)]
        pub enum TpmIoCommand: u32 {
            /// It can be used for engine vs. guest version negotiation. Not used.
            VERSION = 0,
            /// Map command-response interface buffer.
            MAP_SHARED_MEMORY = 1,
            /// Query host if map is succeeded.
            ESTABLISHED = 2,
            /// Get pending TPM operation requested by the OS.
            PPI_GET_PENDING_OPERATION = 3,
            /// Get TPM Operation Response to OS.
            PPI_GET_LAST_OPERATION = 5,
            PPI_GET_LAST_RESULT = 6,
            /// Set TPM operation requested by the OS.
            /// TpmIoPPISetOperationArg3Integer1
            PPI_SET_OPERATION = 7,
            /// Get user confirmation status for operation. Used in PPI over ACPI.
            PPI_GET_USER_CONFIRMATION = 8,
            /// The command to set PPI func ID 7 Arg3 (Package) Integer 2.
            PPI_SET_OPERATION_ARG3_INTEGER2 = 32,
            /// Get Tcg Protocol Version.
            GET_TCG_PROTOCOL_VERSION = 64,
            /// Report the supported hash bitmap in TPM capability.
            CAPABILITY_HASH_ALG_BITMAP = 65,
        }
    }

    #[expect(dead_code)]
    #[repr(u32)]
    #[derive(Debug, Copy, Clone)]
    pub enum TcgProtocol {
        TrEe = 0,
        Tcg2 = 1,
    }

    open_enum::open_enum! {
        /// Table 2: Physical Presence Interface Operation Summary for TPM 2.0
        ///
        /// Part of the Physical Presence Interface Specification - TCG PC Client Platform
        #[derive(Inspect, IntoBytes, Immutable, KnownLayout, FromBytes)]
        #[inspect(debug)]
        pub enum PpiOperation: u32 {
            NO_OP = 0,
            ENABLE = 1,
            DISABLE = 2,
            ACTIVATE = 3,
            DEACTIVATE = 4,
            CLEAR = 5,
            ENABLE_ACTIVATE = 6,
            DEACTIVATE_DISABLE = 7,
            SET_OWNER_INSTALL_TRUE = 8,
            SET_OWNER_INSTALL_FALSE = 9,
            ENABLE_ACTIVATE_SET_OWNER_INSTALL_TRUE = 10,
            SET_OWNER_INSTALL_FALSE_DEACTIVATE_DISABLE = 11,
            CLEAR_ENABLE_ACTIVATE = 14,
            SET_NO_PPI_PROVISION_FALSE = 15,
            SET_NO_PPI_PROVISION_TRUE = 16,
            ENABLE_ACTIVATE_CLEAR = 21,
            ENABLE_ACTIVATE_CLEAR_ENABLE_ACTIVATE = 22,
            SET_PCR_BANKS = 23,
        }
    }
}

mod persist_restore {
    use super::*;

    mod state {
        use zerocopy::FromBytes;

        use zerocopy::Immutable;
        use zerocopy::IntoBytes;
        use zerocopy::KnownLayout;

        #[derive(Debug, Copy, Clone, IntoBytes, Immutable, KnownLayout, FromBytes)]
        #[repr(C)]
        pub struct PersistedPpiState {
            pub pending_ppi_operation: u32,
            pub in_query_ppi_operation: u32,
            pub set_ppi_operation_state: u32,
            pub last_ppi_operation: u32,
            pub last_ppi_state: u32,
            pub ppi_set_operation_arg3_integer2: u32,
            pub tpm_capability_hash_alg_bitmap: u32,
        }
    }

    pub(crate) fn deserialize_ppi_state(buf: Vec<u8>) -> Option<PpiState> {
        let saved = state::PersistedPpiState::read_from_bytes(buf.as_bytes()).ok()?; // TODO: zerocopy: map_err (https://github.com/microsoft/openvmm/issues/759)
        let state::PersistedPpiState {
            pending_ppi_operation,
            in_query_ppi_operation,
            set_ppi_operation_state,
            last_ppi_operation,
            last_ppi_state,
            ppi_set_operation_arg3_integer2,
            tpm_capability_hash_alg_bitmap,
        } = saved;

        Some(PpiState {
            pending_ppi_operation: PpiOperation(pending_ppi_operation),
            in_query_ppi_operation: PpiOperation(in_query_ppi_operation),
            set_ppi_operation_state,
            last_ppi_operation: PpiOperation(last_ppi_operation),
            last_ppi_state,
            ppi_set_operation_arg3_integer2,
            tpm_capability_hash_alg_bitmap,
        })
    }

    pub(crate) fn serialize_ppi_state(state: PpiState) -> Vec<u8> {
        let PpiState {
            pending_ppi_operation,
            in_query_ppi_operation,
            set_ppi_operation_state,
            last_ppi_operation,
            last_ppi_state,
            ppi_set_operation_arg3_integer2,
            tpm_capability_hash_alg_bitmap,
        } = state;

        state::PersistedPpiState {
            pending_ppi_operation: pending_ppi_operation.0,
            in_query_ppi_operation: in_query_ppi_operation.0,
            set_ppi_operation_state,
            last_ppi_operation: last_ppi_operation.0,
            last_ppi_state,
            ppi_set_operation_arg3_integer2,
            tpm_capability_hash_alg_bitmap,
        }
        .as_bytes()
        .to_vec()
    }
}

mod save_restore {
    use super::*;
    use vmcore::save_restore::RestoreError;
    use vmcore::save_restore::SaveError;
    use vmcore::save_restore::SaveRestore;

    mod state {
        use mesh::payload::Protobuf;
        use vmcore::save_restore::SavedStateRoot;

        const RSA_2K_MODULUS_SIZE: usize = 256;
        const RSA_2K_EXPONENT_SIZE: usize = 3;

        #[derive(Protobuf, Debug, PartialEq, Eq, Clone, Copy)]
        #[mesh(package = "tpm")]
        pub enum SavedTpmVersion {
            #[mesh(1)]
            V138,
            #[mesh(2)]
            V185,
        }

        impl From<tpm_resources::TpmVersion> for SavedTpmVersion {
            fn from(version: tpm_resources::TpmVersion) -> Self {
                match version {
                    tpm_resources::TpmVersion::V138 => SavedTpmVersion::V138,
                    tpm_resources::TpmVersion::V185 => SavedTpmVersion::V185,
                }
            }
        }

        #[derive(Protobuf)]
        #[mesh(package = "tpm")]
        pub struct SavedControlArea {
            #[mesh(1)]
            pub request: u32,
            #[mesh(2)]
            pub status: u32,
            #[mesh(3)]
            pub cancel: u32,
            #[mesh(4)]
            pub start: u32,
            #[mesh(5)]
            pub command_size: u32,
            #[mesh(6)]
            pub command_pa: u64,
            #[mesh(7)]
            pub response_size: u32,
            #[mesh(8)]
            pub response_pa: u64,
        }

        #[derive(Protobuf)]
        #[mesh(package = "tpm")]
        pub struct SavedPpiState {
            #[mesh(1)]
            pub pending_ppi_operation: u32,
            #[mesh(2)]
            pub in_query_ppi_operation: u32,
            #[mesh(3)]
            pub set_ppi_operation_state: u32,
            #[mesh(4)]
            pub last_ppi_operation: u32,
            #[mesh(5)]
            pub last_ppi_state: u32,
            #[mesh(6)]
            pub ppi_set_operation_arg3_integer2: u32,
            #[mesh(7)]
            pub tpm_capability_hash_alg_bitmap: u32,
        }

        #[derive(Protobuf)]
        #[mesh(package = "tpm")]
        pub struct SavedTpmKeys {
            #[mesh(1)]
            pub ak_pub_modulus: [u8; RSA_2K_MODULUS_SIZE],
            #[mesh(2)]
            pub ak_pub_exponent: [u8; RSA_2K_EXPONENT_SIZE],
            #[mesh(3)]
            pub ek_pub_modulus: [u8; RSA_2K_MODULUS_SIZE],
            #[mesh(4)]
            pub ek_pub_exponent: [u8; RSA_2K_EXPONENT_SIZE],
        }

        #[derive(Protobuf, SavedStateRoot)]
        #[mesh(package = "tpm")]
        pub struct SavedState {
            #[mesh(1)]
            pub control_area: SavedControlArea,
            #[mesh(2)]
            pub current_io_command: Option<u32>,
            #[mesh(3)]
            pub requested_locality: bool,
            #[mesh(4)]
            pub ppi_state: SavedPpiState,
            #[mesh(5)]
            pub tpm_state_blob: Vec<u8>,
            #[mesh(6)]
            pub version: Option<SavedTpmVersion>,
            // Experimental fields to avoid breaking changes
            // TODO CVM: Remove the explicit numbering once live servicing design is finialized
            #[mesh(60)]
            pub auth_value: Option<u64>,
            #[mesh(61)]
            pub keys: Option<SavedTpmKeys>,
            #[mesh(62)]
            pub allow_ak_cert_renewal: Option<bool>,
        }
    }

    #[derive(Error, Debug)]
    pub enum TpmRestoreError {
        #[error("failed to restore tpm library runtime state")]
        TpmRuntimeLib(#[source] TpmLibraryError),
        #[error("saved TPM version {saved:?} does not match configured TPM version {configured:?}")]
        VersionMismatch {
            saved: state::SavedTpmVersion,
            configured: TpmVersion,
        },
    }

    #[derive(Error, Debug)]
    pub enum TpmSaveError {
        #[error("save is blocked when there is an outstanding AK Cert request")]
        OutstandingAkCertRequest,
    }

    impl SaveRestore for Tpm {
        type SavedState = state::SavedState;

        fn save(&mut self) -> Result<Self::SavedState, SaveError> {
            // Block save requests when there is an outstanding ak cert request.
            //
            // DEVNOTE:
            // - The device itself does not save/restore the async request, and
            // we need to think more about what it means to save the outstanding request
            // and what the API should be.
            // - The existing implementation with the GET has a host issue where leaving
            // this request in-flight during a servicing operation can lead to bad host
            // behavior on older hosts.
            if self.async_ak_cert_request.is_some() {
                return Err(SaveError::Other(
                    TpmSaveError::OutstandingAkCertRequest.into(),
                ));
            }

            let control_area = {
                let ControlArea {
                    request,
                    status,
                    cancel,
                    start,
                    command_size,
                    command_pa,
                    response_size,
                    response_pa,
                } = self.control_area;

                state::SavedControlArea {
                    request,
                    status,
                    cancel,
                    start,
                    command_size,
                    command_pa,
                    response_size,
                    response_pa,
                }
            };

            let ppi_state = {
                let PpiState {
                    pending_ppi_operation,
                    in_query_ppi_operation,
                    set_ppi_operation_state,
                    last_ppi_operation,
                    last_ppi_state,
                    ppi_set_operation_arg3_integer2,
                    tpm_capability_hash_alg_bitmap,
                } = self.ppi_state;

                state::SavedPpiState {
                    pending_ppi_operation: pending_ppi_operation.0,
                    in_query_ppi_operation: in_query_ppi_operation.0,
                    set_ppi_operation_state,
                    last_ppi_operation: last_ppi_operation.0,
                    last_ppi_state,
                    ppi_set_operation_arg3_integer2,
                    tpm_capability_hash_alg_bitmap,
                }
            };

            // TODO CVM: The design of live servicing for CVM is not finalized.
            //           This behavior is subject to change.
            let keys = self.keys.as_ref().map(|keys| state::SavedTpmKeys {
                ak_pub_modulus: keys.ak_pub.modulus,
                ak_pub_exponent: keys.ak_pub.exponent,
                ek_pub_modulus: keys.ek_pub.modulus,
                ek_pub_exponent: keys.ek_pub.exponent,
            });

            let saved_state = state::SavedState {
                control_area,
                current_io_command: self.current_io_command.map(|x| x.0),
                requested_locality: self.requested_locality,
                ppi_state,
                tpm_state_blob: self.tpm_engine_helper.tpm_engine.save_state(),
                auth_value: self.auth_value,
                keys,
                allow_ak_cert_renewal: Some(self.allow_ak_cert_renewal),
                version: Some(self.tpm_engine_helper.tpm_engine.version().into()),
            };

            Ok(saved_state)
        }

        fn restore(&mut self, state: Self::SavedState) -> Result<(), RestoreError> {
            let state::SavedState {
                control_area,
                current_io_command,
                requested_locality,
                ppi_state,
                tpm_state_blob,
                auth_value,
                keys,
                allow_ak_cert_renewal,
                version,
            } = state;

            // Default to 138 for back compat
            let saved_version = version.unwrap_or(state::SavedTpmVersion::V138);
            let configured_version = self.tpm_engine_helper.tpm_engine.version();
            if saved_version != state::SavedTpmVersion::from(configured_version) {
                tracing::error!(
                    CVM_ALLOWED,
                    saved_version = ?saved_version,
                    configured_version = ?configured_version,
                    "Saved TPM version does not match configured TPM version"
                );
                return Err(RestoreError::Other(
                    TpmRestoreError::VersionMismatch {
                        saved: saved_version,
                        configured: configured_version,
                    }
                    .into(),
                ));
            }

            self.control_area = {
                let state::SavedControlArea {
                    request,
                    status,
                    cancel,
                    start,
                    command_size,
                    command_pa,
                    response_size,
                    response_pa,
                } = control_area;

                ControlArea {
                    request,
                    status,
                    cancel,
                    start,
                    command_size,
                    command_pa,
                    response_size,
                    response_pa,
                }
            };
            self.current_io_command = current_io_command.map(TpmIoCommand);
            self.ppi_state = {
                let state::SavedPpiState {
                    pending_ppi_operation,
                    in_query_ppi_operation,
                    set_ppi_operation_state,
                    last_ppi_operation,
                    last_ppi_state,
                    ppi_set_operation_arg3_integer2,
                    tpm_capability_hash_alg_bitmap,
                } = ppi_state;

                PpiState {
                    pending_ppi_operation: PpiOperation(pending_ppi_operation),
                    in_query_ppi_operation: PpiOperation(in_query_ppi_operation),
                    set_ppi_operation_state,
                    last_ppi_operation: PpiOperation(last_ppi_operation),
                    last_ppi_state,
                    ppi_set_operation_arg3_integer2,
                    tpm_capability_hash_alg_bitmap,
                }
            };
            self.requested_locality = requested_locality;
            self.tpm_engine_helper
                .tpm_engine
                .restore_state(tpm_state_blob)
                .map_err(TpmRestoreError::TpmRuntimeLib)
                .map_err(|e| RestoreError::Other(e.into()))?;

            self.auth_value = auth_value;
            self.keys = keys.map(|keys| TpmKeys {
                ak_pub: TpmRsa2kPublic {
                    modulus: keys.ak_pub_modulus,
                    exponent: keys.ak_pub_exponent,
                },
                ek_pub: TpmRsa2kPublic {
                    modulus: keys.ek_pub_modulus,
                    exponent: keys.ek_pub_exponent,
                },
            });

            if allow_ak_cert_renewal.is_none() {
                // Whether AKCert renewal is allowed depends on the attributes of the AK
                // saved in the vTPM. It may not be safe to read it here (which requires
                // executing a readpublic command) because the vTPM may be in the middle
                // of executing another command.
                tracing::info!(
                    CVM_ALLOWED,
                    "vTPM servicing state does not include allow_ak_cert_renewal; denying renewal until reboot"
                );
            }
            self.allow_ak_cert_renewal = allow_ak_cert_renewal.unwrap_or(false);

            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ak_cert::TpmAkCertType;
    use guestmem::GuestMemory;
    use pal_async::async_test;
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;
    use std::sync::atomic::AtomicUsize;
    use std::sync::atomic::Ordering;
    use std::task::Context;
    use std::task::Wake;
    #[cfg(feature = "tpm_1_38")]
    use tpm_protocol::TPM_NV_INDEX_MITIGATED;
    use tpm_protocol::tpm20proto::AlgIdEnum;
    use tpm_protocol::tpm20proto::SessionTagEnum;
    use tpm_protocol::tpm20proto::TPM20_RH_OWNER;
    use tpm_protocol::tpm20proto::TPM20_RS_PW;
    use tpm_protocol::tpm20proto::TpmaNvBits;
    use tpm_protocol::tpm20proto::protocol::NvDefineSpaceCmd;
    use tpm_protocol::tpm20proto::protocol::TpmsNvPublic;
    use tpm_protocol::tpm20proto::protocol::common::CmdAuth;
    use tpm_protocol::tpm20proto::protocol::common::ReplyHeader;
    use tpm_resources::RequestAkCert;
    use tpm_resources::TpmRegisterLayout;
    use vmcore::non_volatile_store::EphemeralNonVolatileStore;

    /// The TPM versions enabled in this build.
    const VERSIONS: &[TpmVersion] = &[
        #[cfg(feature = "tpm_1_38")]
        TpmVersion::V138,
        #[cfg(feature = "tpm_1_85")]
        TpmVersion::V185,
    ];

    #[derive(Default)]
    struct TestRequestAkCertHelper {
        expected_input: Option<(bool, Option<Vec<u8>>)>,
    }

    #[async_trait::async_trait]
    impl RequestAkCert for TestRequestAkCertHelper {
        fn create_ak_cert_request(
            &self,
            _ak_pub_modulus: &[u8],
            _ak_pub_exponent: &[u8],
            _ek_pub_modulus: &[u8],
            _ek_pub_exponent: &[u8],
            _guest_input: &[u8],
            _is_attestation_report: bool,
            _existing_cert: Option<&[u8]>,
        ) -> Result<tpm_resources::AkCertRequest, Box<dyn std::error::Error + Send + Sync>>
        {
            if let Some((is_report, cert)) = &self.expected_input {
                assert_eq!(_is_attestation_report, *is_report);
                assert_eq!(_existing_cert, cert.as_deref());
            }
            Ok(tpm_resources::AkCertRequest {
                data: Vec::new(),
                has_cert: _existing_cert.is_some(),
            })
        }

        async fn request_ak_cert(
            &self,
            _request: Vec<u8>,
        ) -> Result<AkCertResponse, Box<dyn std::error::Error + Send + Sync + 'static>> {
            Ok(AkCertResponse::Certificate(Vec::new()))
        }
    }

    #[derive(Default)]
    struct TestTpmLogger {
        ak_cert_renewal_failures: AtomicUsize,
    }

    #[async_trait::async_trait]
    impl TpmLogger for TestTpmLogger {
        async fn log_event_and_flush(&self, event: TpmLogEvent) {
            self.log_event(event);
        }

        fn log_event(&self, event: TpmLogEvent) {
            assert!(matches!(event, TpmLogEvent::AkCertRenewalFailed));
            self.ak_cert_renewal_failures
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    #[cfg(feature = "tpm_1_38")]
    #[async_test]
    async fn test_fix_corrupted_vmgs() {
        let tpm_state_blob = include_bytes!("../../test_data/vTpmState-corrupt.blob");
        let tpm_state_vec = tpm_state_blob.to_vec();
        let mut store = EphemeralNonVolatileStore::new_boxed();
        store.persist(tpm_state_vec).await.unwrap();

        let ppi_store = EphemeralNonVolatileStore::new_boxed();
        let gm = GuestMemory::allocate(0x10000);
        let monotonic_timer = Box::new(|| std::time::Duration::new(0, 0));

        let mut tpm = Tpm::new(
            TpmVersion::V138,
            TpmRegisterLayout::IoPort,
            gm,
            ppi_store,
            store,
            None,
            monotonic_timer,
            false,
            false,
            TpmAkCertType::Trusted(Arc::new(TestRequestAkCertHelper::default()), Some(true)),
            None,
            None,
            false,
            guid::guid!("00000000-0000-0000-0000-000000000000"),
        )
        .await
        .unwrap();

        let result = tpm
            .tpm_engine_helper
            .find_nv_index(TPM_NV_INDEX_AIK_CERT)
            .expect("find_nv_index should succeed")
            .expect("AKCert NV index present");

        let nv_bits = TpmaNvBits::from(result.nv_public.nv_public.attributes.0.get());
        assert!(!nv_bits.nv_platformcreate());
        assert_eq!(result.nv_public.nv_public.data_size.get(), 1419);

        tpm.tpm_engine_helper
            .find_nv_index(TPM_NV_INDEX_MITIGATED)
            .expect("find_nv_index should succeed")
            .expect("mitigation marker NV index present");
    }

    fn complete_ak_cert_request(tpm: &mut Tpm, has_cert: bool, response: AkCertResponse) {
        // Model get_ak_cert consuming the previously registered waker.
        tpm.waker = None;
        tpm.async_ak_cert_request = Some(Box::pin(AkCertRequest {
            is_renew: true,
            start_time: std::time::SystemTime::now(),
            has_cert,
            fut: Box::pin(std::future::ready(Ok(response))),
        }));
        tpm.poll_ak_cert_request(&mut Context::from_waker(Waker::noop()));
        assert!(tpm.async_ak_cert_request.is_none());
        assert!(tpm.waker.is_some());
    }

    #[cfg(feature = "tpm_1_38")]
    #[async_test]
    async fn test_recovery_mitigation_survives_seed_refresh() {
        let mut blob = include_bytes!("../../test_data/vTpmState-corrupt.blob").to_vec();

        for refresh_tpm_seeds in [true, false, true, true] {
            let mut tpm = new_test_tpm(
                TpmVersion::V138,
                Some(LEGACY_VTPM_SIZE),
                Some(blob),
                TpmAkCertType::Trusted(Arc::new(TestRequestAkCertHelper::default()), None),
                refresh_tpm_seeds,
            )
            .await
            .unwrap();

            assert!(
                tpm.tpm_engine_helper
                    .find_nv_index(TPM_NV_INDEX_MITIGATED)
                    .unwrap()
                    .is_some()
            );
            assert!(
                tpm.tpm_engine_helper
                    .find_nv_index(TPM_NV_INDEX_AIK_CERT)
                    .unwrap()
                    .is_none()
            );
            assert!(!tpm.handle_ak_cert_renewal);

            tpm.flush_pending_nvram().await.unwrap();
            blob = tpm.idle_stores().nvram.restore().await.unwrap().unwrap();
        }
    }

    #[async_test]
    async fn test_ready_ak_cert_response_wakes_next_request() {
        #[derive(Default)]
        struct WakeCounter(AtomicUsize);

        impl Wake for WakeCounter {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }

        for &version in VERSIONS {
            let mut tpm = new_test_tpm(version, None, None, TpmAkCertType::None, false)
                .await
                .unwrap();
            let key = TpmRsa2kPublic {
                modulus: [0; 256],
                exponent: [0; 3],
            };
            tpm.keys = Some(TpmKeys {
                ak_pub: key,
                ek_pub: key,
            });
            tpm.ak_cert_type =
                TpmAkCertType::Trusted(Arc::new(TestRequestAkCertHelper::default()), Some(true));
            tpm.allow_ak_cert_renewal = true;

            for (has_cert, result) in [
                (true, Ok(AkCertResponse::NoRenewal)),
                (false, Ok(AkCertResponse::NoRenewal)),
                (false, Ok(AkCertResponse::Certificate(Vec::new()))),
                (
                    false,
                    Err(Box::<dyn std::error::Error + Send + Sync>::from(
                        std::io::Error::other("test request failure"),
                    )),
                ),
            ] {
                // Starting a request consumes the stored waker. A different
                // poll waker must replace it, including on all early returns.
                let previous = Arc::new(WakeCounter::default());
                tpm.waker = Some(Waker::from(previous.clone()));
                tpm.get_ak_cert(true).unwrap();
                assert_eq!(previous.0.load(Ordering::Relaxed), 1);
                assert!(tpm.waker.is_none());
                let request = tpm.async_ak_cert_request.as_mut().unwrap();
                request.has_cert = has_cert;
                request.fut = Box::pin(std::future::ready(result));

                let next = Arc::new(WakeCounter::default());
                let waker = Waker::from(next.clone());
                tpm.poll_ak_cert_request(&mut Context::from_waker(&waker));
                assert!(tpm.async_ak_cert_request.is_none());
                assert!(tpm.waker.as_ref().unwrap().will_wake(&waker));

                tpm.get_ak_cert(true).unwrap();
                assert!(tpm.async_ak_cert_request.is_some());
                assert_eq!(next.0.load(Ordering::Relaxed), 1);
                assert_eq!(previous.0.load(Ordering::Relaxed), 1);
                tpm.poll_ak_cert_request(&mut Context::from_waker(&waker));
                assert!(tpm.async_ak_cert_request.is_none());
            }
        }
    }

    #[async_test]
    async fn test_ak_cert_renewal_lifecycle() {
        use tpm_protocol::tpm20proto::TPM20_RH_PLATFORM;

        for &version in VERSIONS {
            let mut tpm = new_test_tpm(version, None, None, TpmAkCertType::None, false)
                .await
                .unwrap();
            assert!(tpm.read_ak_cert().unwrap().is_none());

            let old_time = std::time::UNIX_EPOCH;
            tpm.ak_cert_renew_time = Some(old_time);
            complete_ak_cert_request(&mut tpm, false, AkCertResponse::NoRenewal);
            assert_eq!(tpm.ak_cert_renew_time, Some(old_time));
            assert!(tpm.read_ak_cert().unwrap().is_none());

            // Exercise a v1.85 index larger than the legacy 4KiB buffer.
            let size = match version {
                TpmVersion::V138 => 1024,
                TpmVersion::V185 => 8192,
            };
            tpm.tpm_engine_helper
                .nv_define_space(TPM20_RH_PLATFORM, 0, TPM_NV_INDEX_AIK_CERT, size)
                .unwrap();
            assert!(tpm.read_ak_cert().unwrap().is_none());
            let original = vec![0xa5; usize::from(size)];
            tpm.tpm_engine_helper
                .write_to_nv_index(0, TPM_NV_INDEX_AIK_CERT, &original)
                .unwrap();
            assert_eq!(
                tpm.read_ak_cert().unwrap().as_deref(),
                Some(original.as_slice())
            );

            // No-renewal must not require NV write authorization or alter its bytes.
            assert!(tpm.auth_value.is_none());
            complete_ak_cert_request(&mut tpm, true, AkCertResponse::NoRenewal);
            assert!(tpm.ak_cert_renew_time.unwrap() > old_time);
            assert_eq!(tpm.read_ak_cert().unwrap().unwrap(), original);

            // Merely having bytes in NV is insufficient if metadata could not be parsed.
            tpm.ak_cert_renew_time = Some(old_time);
            complete_ak_cert_request(&mut tpm, false, AkCertResponse::NoRenewal);
            assert_eq!(tpm.ak_cert_renew_time, Some(old_time));
            assert_eq!(tpm.read_ak_cert().unwrap().unwrap(), original);

            tpm.auth_value = Some(0);
            let replacement = b"replacement certificate";
            complete_ak_cert_request(
                &mut tpm,
                true,
                AkCertResponse::Certificate(replacement.to_vec()),
            );
            assert!(tpm.ak_cert_renew_time.unwrap() > old_time);
            let current = tpm.read_ak_cert().unwrap().unwrap();
            assert!(current.starts_with(replacement));

            // Each new request reads the current NV data; guest reports omit it.
            let key = TpmRsa2kPublic {
                modulus: [0; 256],
                exponent: [0; 3],
            };
            tpm.keys = Some(TpmKeys {
                ak_pub: key,
                ek_pub: key,
            });
            for is_report in [false, true] {
                tpm.ak_cert_type = TpmAkCertType::Trusted(
                    Arc::new(TestRequestAkCertHelper {
                        expected_input: Some((is_report, (!is_report).then(|| current.clone()))),
                    }),
                    Some(true),
                );
                let request = tpm
                    .create_ak_cert_request_or_attestation_report(is_report)
                    .unwrap();
                assert_eq!(request.has_cert, !is_report);
            }

            tpm.ak_cert_renew_time = Some(old_time);
            complete_ak_cert_request(&mut tpm, false, AkCertResponse::Certificate(Vec::new()));
            assert!(tpm.ak_cert_renew_time.unwrap() > old_time);
            assert_eq!(tpm.read_ak_cert().unwrap().unwrap(), current);
        }
    }

    #[async_test]
    async fn test_nv_read_renews_attestation_report_without_rate_limit() {
        use tpm_protocol::tpm20proto::protocol::NvReadCmd;
        use tpm_protocol::tpm20proto::protocol::TpmCommand;

        #[derive(Default)]
        struct ReportHelper(AtomicUsize);

        #[async_trait::async_trait]
        impl RequestAkCert for ReportHelper {
            fn create_ak_cert_request(
                &self,
                _ak_pub_modulus: &[u8],
                _ak_pub_exponent: &[u8],
                _ek_pub_modulus: &[u8],
                _ek_pub_exponent: &[u8],
                guest_input: &[u8],
                is_attestation_report: bool,
                existing_cert: Option<&[u8]>,
            ) -> Result<tpm_resources::AkCertRequest, Box<dyn std::error::Error + Send + Sync>>
            {
                assert!(is_attestation_report);
                assert!(existing_cert.is_none());
                let generation = self.0.fetch_add(1, Ordering::Relaxed) as u64 + 1;
                let mut data = generation.to_be_bytes().to_vec();
                data.extend_from_slice(guest_input);
                Ok(tpm_resources::AkCertRequest {
                    data,
                    has_cert: false,
                })
            }

            async fn request_ak_cert(
                &self,
                _request: Vec<u8>,
            ) -> Result<AkCertResponse, Box<dyn std::error::Error + Send + Sync>> {
                panic!("NV report reads must not request an AK certificate");
            }
        }

        for &version in VERSIONS {
            let mut tpm = new_test_tpm(version, None, None, TpmAkCertType::None, false)
                .await
                .unwrap();
            let helper = Arc::new(ReportHelper::default());
            tpm.ak_cert_type = TpmAkCertType::HwAttested(helper.clone());
            tpm.allow_ak_cert_renewal = true;
            tpm.handle_ak_cert_renewal = true;
            tpm.auth_value = Some(0);
            let key = TpmRsa2kPublic {
                modulus: [0; 256],
                exponent: [0; 3],
            };
            tpm.keys = Some(TpmKeys {
                ak_pub: key,
                ek_pub: key,
            });
            const REPORT_SIZE: usize = size_of::<u64>() + ATTESTATION_REPORT_DATA_SIZE;
            tpm.tpm_engine_helper
                .nv_define_space(
                    TPM20_RH_PLATFORM,
                    0,
                    TPM_NV_INDEX_ATTESTATION_REPORT,
                    REPORT_SIZE as u16,
                )
                .unwrap();
            tpm.tpm_engine_helper
                .nv_define_space(
                    TPM20_RH_OWNER,
                    0,
                    TPM_NV_INDEX_GUEST_ATTESTATION_INPUT,
                    ATTESTATION_REPORT_DATA_SIZE as u16,
                )
                .unwrap();

            tpm.control_area.command_pa = 0x1000;
            tpm.control_area.response_pa = 0x2000;
            let command = NvReadCmd::new(
                SessionTagEnum::Sessions.into(),
                TPM20_RH_OWNER,
                TPM_NV_INDEX_ATTESTATION_REPORT,
                CmdAuth::new(TPM20_RS_PW, 0, 0, 0),
                REPORT_SIZE as u16,
                0,
            );
            for generation in 1u64..=2 {
                let input = [generation as u8; ATTESTATION_REPORT_DATA_SIZE];
                tpm.tpm_engine_helper
                    .nv_write(
                        TPM20_RH_OWNER,
                        None,
                        TPM_NV_INDEX_GUEST_ATTESTATION_INPUT,
                        &input,
                    )
                    .unwrap();
                tpm.rt
                    .mem
                    .write_at(tpm.control_area.command_pa, command.as_bytes())
                    .unwrap();
                if generation > 1 {
                    tpm.attestation_report_renew_time = Some(std::time::SystemTime::now());
                }
                let result = tpm.mmio_write(
                    TPM_DEVICE_MMIO_REGION_BASE_ADDRESS + ControlArea::OFFSET_OF_START as u64,
                    &1u32.to_le_bytes(),
                );
                if let IoResult::Defer(mut token) = result {
                    complete(&mut tpm, &mut token).await;
                } else {
                    result.unwrap();
                }

                let mut response = vec![0; tpm.tpm_engine_helper.reply_buffer.len()];
                tpm.rt
                    .mem
                    .read_at(tpm.control_area.response_pa, &mut response)
                    .unwrap();
                let (reply, success) =
                    NvReadCmd::base_validate_reply(&response, SessionTagEnum::Sessions).unwrap();
                assert!(success, "NV_Read failed: {:?}", reply.header);
                assert_eq!(usize::from(reply.data.size.get()), REPORT_SIZE);
                assert_eq!(
                    &reply.data.buffer[..size_of::<u64>()],
                    &generation.to_be_bytes()
                );
                assert_eq!(&reply.data.buffer[size_of::<u64>()..REPORT_SIZE], &input);
                assert_eq!(helper.0.load(Ordering::Relaxed), generation as usize);
            }
        }
    }

    #[async_test]
    async fn test_ak_cert_write_failure_preserves_renewal_time() {
        for &version in VERSIONS {
            let mut tpm = new_test_tpm(version, None, None, TpmAkCertType::None, false)
                .await
                .unwrap();
            let logger = Arc::new(TestTpmLogger::default());
            tpm.logger = Some(logger.clone());
            tpm.tpm_engine_helper
                .nv_define_space(TPM20_RH_PLATFORM, 0, TPM_NV_INDEX_AIK_CERT, 1024)
                .unwrap();
            let original = vec![0xa5; 1024];
            let replacement = b"replacement certificate";
            let oversized = vec![0x5a; 1025];
            let mut failures = 0;

            for old_time in [None, Some(std::time::UNIX_EPOCH)] {
                for (auth_value, data) in [(0, oversized.as_slice()), (1, replacement.as_slice())] {
                    tpm.tpm_engine_helper
                        .write_to_nv_index(0, TPM_NV_INDEX_AIK_CERT, &original)
                        .unwrap();
                    tpm.auth_value = Some(auth_value);
                    tpm.ak_cert_renew_time = old_time;
                    complete_ak_cert_request(
                        &mut tpm,
                        true,
                        AkCertResponse::Certificate(data.to_vec()),
                    );
                    failures += 1;
                    assert_eq!(tpm.ak_cert_renew_time, old_time);
                    assert_eq!(
                        logger.ak_cert_renewal_failures.load(Ordering::Relaxed),
                        failures
                    );
                    assert_eq!(tpm.read_ak_cert().unwrap().unwrap(), original);

                    tpm.auth_value = Some(0);
                    complete_ak_cert_request(
                        &mut tpm,
                        true,
                        AkCertResponse::Certificate(replacement.to_vec()),
                    );
                    assert!(tpm.ak_cert_renew_time > old_time);
                    assert_eq!(
                        logger.ak_cert_renewal_failures.load(Ordering::Relaxed),
                        failures
                    );
                    let mut expected = replacement.to_vec();
                    expected.resize(original.len(), 0);
                    assert_eq!(tpm.read_ak_cert().unwrap().unwrap(), expected);
                }
            }
        }
    }

    /// Each library validates NVRAM against its compiled-in size.
    #[cfg(feature = "tpm_1_85")]
    #[async_test]
    async fn test_legacy_nvram_size_rejected_for_v185() {
        let Err(err) = new_test_tpm(
            TpmVersion::V185,
            Some(LEGACY_VTPM_SIZE),
            None,
            TpmAkCertType::None,
            false,
        )
        .await
        else {
            panic!("legacy nvram size must be rejected");
        };

        match err.0 {
            TpmErrorKind::InstantiateTpm(ref e) if e.is_mismatched_blob_size() => {}
            other => panic!("unexpected error: {other:?}"),
        }
    }

    /// A 16kB blob can be present even when the reported NVRAM size is correct,
    /// due to a previous size-reporting bug. The library must reject it on reset.
    #[cfg(feature = "tpm_1_85")]
    #[async_test]
    async fn test_legacy_nvram_blob_rejected_for_v185() {
        let Err(err) = new_test_tpm(
            TpmVersion::V185,
            Some(default_vtpm_size(TpmVersion::V185)),
            Some(vec![0; LEGACY_VTPM_SIZE]),
            TpmAkCertType::None,
            false,
        )
        .await
        else {
            panic!("legacy nvram blob must be rejected");
        };

        match err.0 {
            TpmErrorKind::ResetTpmWithState(ref e) if e.is_mismatched_blob_size() => {}
            other => panic!("unexpected error: {other:?}"),
        }
    }

    /// The 1.38 implementation must keep accepting legacy state.
    #[cfg(feature = "tpm_1_38")]
    #[async_test]
    async fn test_legacy_nvram_size_allowed_for_v138() {
        for refresh_tpm_seeds in [false, true] {
            let mut tpm = new_test_tpm(
                TpmVersion::V138,
                Some(LEGACY_VTPM_SIZE),
                Some(vec![0; LEGACY_VTPM_SIZE]),
                TpmAkCertType::Trusted(Arc::new(TestRequestAkCertHelper::default()), None),
                refresh_tpm_seeds,
            )
            .await
            .expect("legacy nvram size is supported by 1.38");

            let result = tpm
                .tpm_engine_helper
                .find_nv_index(TPM_NV_INDEX_AIK_CERT)
                .expect("find_nv_index should succeed");
            assert_eq!(result.is_some(), refresh_tpm_seeds);
            if let Some(result) = result {
                let nv_bits = TpmaNvBits::from(result.nv_public.nv_public.attributes.0.get());
                assert!(nv_bits.nv_platformcreate());
            }
            assert_eq!(tpm.handle_ak_cert_renewal, refresh_tpm_seeds);
        }
    }

    #[cfg(feature = "tpm_1_38")]
    #[async_test]
    async fn test_ak_cert_creation_from_existing_nvram() {
        for nvram_size in [LEGACY_VTPM_SIZE, STANDARD_VTPM_SIZE] {
            for has_mitigation_marker in [false, true] {
                let mut tpm = new_test_tpm(
                    TpmVersion::V138,
                    Some(nvram_size),
                    Some(vec![0; nvram_size]),
                    TpmAkCertType::None,
                    false,
                )
                .await
                .unwrap();
                if has_mitigation_marker {
                    tpm.tpm_engine_helper
                        .nv_define_space(TPM20_RH_PLATFORM, 0, TPM_NV_INDEX_MITIGATED, 1)
                        .unwrap();
                }
                tpm.flush_pending_nvram().await.unwrap();
                let mut blob = tpm.idle_stores().nvram.restore().await.unwrap().unwrap();
                assert_eq!(blob.len(), nvram_size);

                // Drop the TPM instance to uninitialize the underlying
                // platform. Otherwise the next new_test_tpm will fail.
                drop(tpm);

                for refresh_tpm_seeds in [false, true, true] {
                    let mut tpm = new_test_tpm(
                        TpmVersion::V138,
                        Some(nvram_size),
                        Some(blob.clone()),
                        TpmAkCertType::Trusted(Arc::new(TestRequestAkCertHelper::default()), None),
                        refresh_tpm_seeds,
                    )
                    .await
                    .unwrap();

                    let expected = nvram_size != LEGACY_VTPM_SIZE
                        || (refresh_tpm_seeds && !has_mitigation_marker);
                    let index = tpm
                        .tpm_engine_helper
                        .find_nv_index(TPM_NV_INDEX_AIK_CERT)
                        .unwrap();
                    assert_eq!(
                        index.is_some(),
                        expected,
                        "size={nvram_size}, refresh={refresh_tpm_seeds}, marker={has_mitigation_marker}"
                    );
                    assert_eq!(tpm.handle_ak_cert_renewal, expected);

                    if nvram_size == LEGACY_VTPM_SIZE && has_mitigation_marker {
                        assert!(
                            tpm.tpm_engine_helper
                                .find_nv_index(TPM_NV_INDEX_MITIGATED)
                                .unwrap()
                                .is_some()
                        );
                    }

                    tpm.flush_pending_nvram().await.unwrap();
                    blob = tpm.idle_stores().nvram.restore().await.unwrap().unwrap();
                }
            }
        }
    }

    /// Each library is compiled for a fixed NVRAM size and cannot be handed a
    /// different one, so the per-version default must match the library in use.
    #[async_test]
    async fn test_default_nvram_size_initializes_both_versions() {
        for &version in VERSIONS {
            assert!(
                new_test_tpm(version, None, None, TpmAkCertType::None, false)
                    .await
                    .is_ok(),
                "default nvram size must initialize {version:?}"
            );
        }
    }

    /// The 1.85 library is compiled for a 128kB region. A 32kB one does not fail
    /// cleanly inside the library, so it must be rejected rather than used.
    #[cfg(feature = "tpm_1_85")]
    #[async_test]
    async fn test_standard_nvram_size_rejected_for_v185() {
        let Err(err) = new_test_tpm(
            TpmVersion::V185,
            Some(STANDARD_VTPM_SIZE),
            None,
            TpmAkCertType::None,
            false,
        )
        .await
        else {
            panic!("32kB nvram size must be rejected for 1.85");
        };

        match err.0 {
            TpmErrorKind::InstantiateTpm(ref e) if e.is_mismatched_blob_size() => {}
            other => panic!("unexpected error: {other:?}"),
        }
    }

    /// Requesting a TPM version that is not compiled in must fail cleanly.
    #[cfg(not(all(feature = "tpm_1_38", feature = "tpm_1_85")))]
    #[async_test]
    async fn test_disabled_version_rejected() {
        let disabled = if cfg!(feature = "tpm_1_38") {
            TpmVersion::V185
        } else {
            TpmVersion::V138
        };
        let Err(err) = new_test_tpm(disabled, None, None, TpmAkCertType::None, false).await else {
            panic!("{disabled:?} is not enabled and must be rejected");
        };

        match err.0 {
            TpmErrorKind::InstantiateTpm(TpmLibraryError::UnsupportedVersion(version))
                if version == disabled => {}
            other => panic!("unexpected error: {other:?}"),
        }
    }

    async fn new_test_tpm(
        version: TpmVersion,
        nvram_size: Option<usize>,
        nvram_blob: Option<Vec<u8>>,
        cert_type: TpmAkCertType,
        refresh_tpm_seeds: bool,
    ) -> Result<Tpm, TpmError> {
        let mut nvram_store = EphemeralNonVolatileStore::new_boxed();
        if let Some(blob) = nvram_blob {
            nvram_store.persist(blob).await.unwrap();
        }

        Tpm::new(
            version,
            TpmRegisterLayout::IoPort,
            GuestMemory::allocate(0x10000),
            EphemeralNonVolatileStore::new_boxed(),
            nvram_store,
            nvram_size,
            Box::new(|| std::time::Duration::new(0, 0)),
            refresh_tpm_seeds,
            false,
            cert_type,
            None,
            None,
            false,
            guid::guid!("00000000-0000-0000-0000-000000000000"),
        )
        .await
    }

    #[async_test]
    async fn test_versioned_command_response_buffers() {
        use tpm_protocol::tpm20proto::protocol::SelfTestCmd;
        use tpm_protocol::tpm20proto::protocol::TpmCommand;

        for (version, buffer_size) in [
            #[cfg(feature = "tpm_1_38")]
            (TpmVersion::V138, 4096),
            #[cfg(feature = "tpm_1_85")]
            (TpmVersion::V185, 8192),
        ] {
            let mut tpm = new_test_tpm(version, None, None, TpmAkCertType::None, false)
                .await
                .unwrap();
            assert_eq!(tpm.command_buffer.len(), buffer_size);
            assert_eq!(tpm.tpm_engine_helper.reply_buffer.len(), buffer_size);
            assert!(tpm.command_buffer.iter().all(|&byte| byte == 0));

            const COMMAND_ADDRESS: u32 = 0x1000;
            tpm.io_write(
                TPM_DEVICE_IO_PORT_RANGE_BEGIN + TPM_DEVICE_IO_PORT_CONTROL_OFFSET,
                &TpmIoCommand::MAP_SHARED_MEMORY.0.to_le_bytes(),
            )
            .unwrap();
            tpm.io_write(
                TPM_DEVICE_IO_PORT_RANGE_BEGIN + TPM_DEVICE_IO_PORT_DATA_OFFSET,
                &COMMAND_ADDRESS.to_le_bytes(),
            )
            .unwrap();
            assert_eq!(tpm.control_area.command_size as usize, buffer_size);
            assert_eq!(tpm.control_area.response_size as usize, buffer_size);
            assert_eq!(tpm.control_area.command_pa, u64::from(COMMAND_ADDRESS));
            assert_eq!(
                tpm.control_area.response_pa,
                u64::from(COMMAND_ADDRESS) + buffer_size as u64,
            );

            let command = SelfTestCmd::new(SessionTagEnum::NoSessions.into(), false);
            let mut command_buffer = vec![0xa5; buffer_size];
            command_buffer[..size_of::<SelfTestCmd>()].copy_from_slice(command.as_bytes());
            tpm.rt
                .mem
                .write_at(tpm.control_area.command_pa, &command_buffer)
                .unwrap();
            let mut reply_buffer = vec![0xa5; buffer_size + 1];
            tpm.rt
                .mem
                .write_at(tpm.control_area.response_pa, &reply_buffer)
                .unwrap();

            tpm.mmio_write(
                TPM_DEVICE_MMIO_REGION_BASE_ADDRESS + ControlArea::OFFSET_OF_START as u64,
                &1u32.to_le_bytes(),
            )
            .unwrap();

            assert_eq!(tpm.control_area.start, 0);
            assert_eq!(tpm.command_buffer[buffer_size - 1], 0xa5);
            tpm.rt
                .mem
                .read_at(tpm.control_area.response_pa, &mut reply_buffer)
                .unwrap();
            let (reply, succeeded) =
                SelfTestCmd::base_validate_reply(&reply_buffer, SessionTagEnum::NoSessions)
                    .unwrap();
            assert!(succeeded, "SelfTest failed: {reply:?}");
            assert_eq!(reply_buffer[buffer_size - 1], 0);
            assert_eq!(reply_buffer[buffer_size], 0xa5);
        }
    }

    #[derive(Debug, Copy, Clone, PartialEq, Eq)]
    enum StoreKind {
        Ppi,
        Nvram,
    }

    type RecordedWrites = Arc<Mutex<Vec<(StoreKind, Vec<u8>)>>>;

    /// Once armed, writes wait for permission and record successful persistence.
    struct GatedStore {
        inner: Box<dyn NonVolatileStore>,
        armed: Arc<AtomicBool>,
        permits: mesh::Receiver<()>,
        kind: StoreKind,
        writes: RecordedWrites,
    }

    #[async_trait::async_trait]
    impl NonVolatileStore for GatedStore {
        async fn persist(&mut self, data: Vec<u8>) -> Result<(), NonVolatileStoreError> {
            if self.armed.load(Ordering::SeqCst) {
                self.permits.recv().await.unwrap();
            }
            self.inner.persist(data.clone()).await?;
            if self.armed.load(Ordering::SeqCst) {
                self.writes.lock().push((self.kind, data));
            }
            Ok(())
        }

        async fn restore(&mut self) -> Result<Option<Vec<u8>>, NonVolatileStoreError> {
            self.inner.restore().await
        }
    }

    struct GatedTpm {
        tpm: Tpm,
        armed: Arc<AtomicBool>,
        ppi_permits: mesh::Sender<()>,
        nvram_permits: mesh::Sender<()>,
        gm: GuestMemory,
        writes: RecordedWrites,
    }

    async fn new_gated_tpm() -> GatedTpm {
        new_gated_tpm_with_ak_cert(TpmAkCertType::None).await
    }

    async fn new_gated_tpm_with_ak_cert(ak_cert_type: TpmAkCertType) -> GatedTpm {
        let armed = Arc::new(AtomicBool::new(false));
        let (ppi_permits, ppi_recv) = mesh::channel();
        let (nvram_permits, nvram_recv) = mesh::channel();
        let writes = Arc::new(Mutex::new(Vec::new()));
        let gated = |kind, permits| -> Box<dyn NonVolatileStore> {
            Box::new(GatedStore {
                inner: EphemeralNonVolatileStore::new_boxed(),
                armed: armed.clone(),
                permits,
                kind,
                writes: writes.clone(),
            })
        };
        let gm = GuestMemory::allocate(0x10000);

        let tpm = Tpm::new(
            VERSIONS[0],
            TpmRegisterLayout::IoPort,
            gm.clone(),
            gated(StoreKind::Ppi, ppi_recv),
            gated(StoreKind::Nvram, nvram_recv),
            None,
            Box::new(|| std::time::Duration::new(0, 0)),
            false,
            false,
            ak_cert_type,
            None,
            None,
            false,
            guid::guid!("00000000-0000-0000-0000-000000000000"),
        )
        .await
        .unwrap();

        // Creating the TPM writes to the stores; gate only what comes after.
        armed.store(true, Ordering::SeqCst);
        GatedTpm {
            tpm,
            armed,
            ppi_permits,
            nvram_permits,
            gm,
            writes,
        }
    }

    #[derive(Default)]
    struct CountingWaker(AtomicUsize);

    impl Wake for CountingWaker {
        fn wake(self: Arc<Self>) {
            self.wake_by_ref();
        }

        fn wake_by_ref(self: &Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn issue_ppi_write(tpm: &mut Tpm, operation: u32) -> DeferredToken {
        let port = TPM_DEVICE_IO_PORT_RANGE_BEGIN;
        tpm.io_write(
            port + TPM_DEVICE_IO_PORT_CONTROL_OFFSET,
            &TpmIoCommand::PPI_SET_OPERATION.0.to_le_bytes(),
        )
        .unwrap();
        match tpm.io_write(
            port + TPM_DEVICE_IO_PORT_DATA_OFFSET,
            &operation.to_le_bytes(),
        ) {
            IoResult::Defer(token) => token,
            _ => panic!("a PPI write must defer its I/O"),
        }
    }

    fn define_nv_index(tpm: &mut Tpm, gm: &GuestMemory) -> DeferredToken {
        let public = TpmsNvPublic::new(
            0x01500100,
            AlgIdEnum::SHA256.into(),
            TpmaNvBits::new()
                .with_nv_ownerread(true)
                .with_nv_ownerwrite(true),
            &[],
            8,
        )
        .unwrap();
        let command = NvDefineSpaceCmd::new(
            SessionTagEnum::Sessions.into(),
            TPM20_RH_OWNER,
            CmdAuth::new(TPM20_RS_PW, 0, 0, 0),
            0,
            public,
        )
        .unwrap();
        const COMMAND_ADDRESS: u32 = 0x1000;
        gm.write_at(COMMAND_ADDRESS.into(), &command.serialize())
            .unwrap();
        let port = TPM_DEVICE_IO_PORT_RANGE_BEGIN;
        tpm.io_write(
            port + TPM_DEVICE_IO_PORT_CONTROL_OFFSET,
            &TpmIoCommand::MAP_SHARED_MEMORY.0.to_le_bytes(),
        )
        .unwrap();
        tpm.io_write(
            port + TPM_DEVICE_IO_PORT_DATA_OFFSET,
            &COMMAND_ADDRESS.to_le_bytes(),
        )
        .unwrap();
        let result = tpm.mmio_write(
            TPM_DEVICE_MMIO_REGION_BASE_ADDRESS + ControlArea::OFFSET_OF_START as u64,
            &1u32.to_le_bytes(),
        );
        let reply: ReplyHeader = gm.read_plain(tpm.control_area.response_pa).unwrap();
        assert!(
            reply
                .base_validation(
                    SessionTagEnum::Sessions.into(),
                    size_of::<ReplyHeader>() as u32,
                )
                .unwrap(),
            "NV_DefineSpace failed: {reply:?}"
        );
        match result {
            IoResult::Defer(token) => token,
            _ => panic!("a successful NV_DefineSpace must defer until persisted"),
        }
    }

    /// Drives the TPM until `token` completes.
    async fn complete(tpm: &mut Tpm, token: &mut DeferredToken) {
        std::future::poll_fn(|cx| {
            tpm.poll_device(cx);
            token.poll_write(cx)
        })
        .await
        .unwrap();
    }

    /// A PPI write must not wait for the store inside the I/O handler: the
    /// store can depend on a thread that is itself waiting for this device's
    /// lock.
    #[async_test]
    async fn ppi_write_defers_instead_of_blocking() {
        let GatedTpm {
            mut tpm,
            armed: _armed,
            ppi_permits,
            nvram_permits: _nvram_permits,
            writes,
            ..
        } = new_gated_tpm().await;
        let waker = Arc::new(CountingWaker::default());
        tpm.poll_device(&mut Context::from_waker(&waker.clone().into()));
        let woken_before = waker.0.load(Ordering::SeqCst);

        let mut token = issue_ppi_write(&mut tpm, 5);
        assert!(
            waker.0.load(Ordering::SeqCst) > woken_before,
            "the write must be polled"
        );

        tpm.poll_device(&mut Context::from_waker(&waker.clone().into()));
        assert!(
            token
                .poll_write(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );

        assert!(writes.lock().is_empty());
        ppi_permits.send(());
        complete(&mut tpm, &mut token).await;
        let writes = writes.lock();
        assert_eq!(writes.len(), 1);
        assert_eq!(writes[0].0, StoreKind::Ppi);
        assert_eq!(
            persist_restore::deserialize_ppi_state(writes[0].1.clone())
                .unwrap()
                .pending_ppi_operation,
            PpiOperation(5)
        );
    }

    #[async_test]
    async fn ppi_write_after_empty_ak_certificate_wakes_device() {
        let GatedTpm {
            mut tpm,
            armed: _armed,
            ppi_permits,
            nvram_permits: _nvram_permits,
            ..
        } = new_gated_tpm_with_ak_cert(TpmAkCertType::Trusted(
            Arc::new(TestRequestAkCertHelper::default()),
            Some(true),
        ))
        .await;
        let waker = Arc::new(CountingWaker::default());
        let task_waker = waker.clone().into();
        let mut cx = Context::from_waker(&task_waker);

        // The certificate provider returns an empty response on the initial poll.
        tpm.poll_device(&mut cx);
        let before = waker.0.load(Ordering::SeqCst);
        let mut token = issue_ppi_write(&mut tpm, 5);
        assert!(
            waker.0.load(Ordering::SeqCst) > before,
            "a deferred write must schedule polling after an empty certificate response"
        );

        tpm.poll_device(&mut cx);
        assert!(token.poll_write(&mut cx).is_pending());
        let before = waker.0.load(Ordering::SeqCst);
        ppi_permits.send(());
        assert!(
            waker.0.load(Ordering::SeqCst) > before,
            "the store must wake the device when it can finish"
        );
        complete(&mut tpm, &mut token).await;
    }

    /// Committing NVRAM after a register write defers the I/O until the store
    /// has it, and a write with nothing to commit completes at once.
    #[async_test]
    async fn nvram_commit_defers_instead_of_blocking() {
        let GatedTpm {
            mut tpm,
            armed: _armed,
            ppi_permits: _ppi_permits,
            nvram_permits,
            gm,
            writes,
        } = new_gated_tpm().await;
        tpm.poll_device(&mut Context::from_waker(Waker::noop()));
        let cancel = TPM_DEVICE_MMIO_REGION_BASE_ADDRESS + ControlArea::OFFSET_OF_CANCEL as u64;

        assert!(matches!(
            tpm.mmio_write(cancel, &0u32.to_le_bytes()),
            IoResult::Ok
        ));

        let mut token = define_nv_index(&mut tpm, &gm);
        tpm.poll_device(&mut Context::from_waker(Waker::noop()));
        assert!(
            token
                .poll_write(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );

        assert!(writes.lock().is_empty());
        nvram_permits.send(());
        complete(&mut tpm, &mut token).await;
        let writes = writes.lock();
        assert_eq!(writes.len(), 1);
        assert_eq!(writes[0].0, StoreKind::Nvram);
        assert!(!writes[0].1.is_empty());
    }

    /// Writes issued while one is running wait for it and then run in arrival
    /// order, whichever store each one targets.
    #[async_test]
    async fn queued_store_writes_run_in_arrival_order() {
        let GatedTpm {
            mut tpm,
            armed: _armed,
            ppi_permits,
            nvram_permits,
            gm,
            writes,
        } = new_gated_tpm().await;
        tpm.poll_device(&mut Context::from_waker(Waker::noop()));
        let pending =
            |token: &mut DeferredToken| token.poll_write(&mut Context::from_waker(Waker::noop()));

        let mut first = issue_ppi_write(&mut tpm, 7);
        let mut second = define_nv_index(&mut tpm, &gm);
        let mut third = issue_ppi_write(&mut tpm, 9);

        // The NVRAM store is free to go, but its write must wait behind the
        // running PPI write.
        nvram_permits.send(());
        tpm.poll_device(&mut Context::from_waker(Waker::noop()));
        assert!(pending(&mut first).is_pending());
        assert!(pending(&mut second).is_pending());
        assert!(pending(&mut third).is_pending());
        assert!(writes.lock().is_empty());

        // Finishing the PPI write runs the NVRAM write next, which completes
        // with the permit it already has, and only then the second PPI write.
        ppi_permits.send(());
        complete(&mut tpm, &mut first).await;
        tpm.poll_device(&mut Context::from_waker(Waker::noop()));
        assert!(
            matches!(pending(&mut second), Poll::Ready(Ok(()))),
            "the NVRAM write runs second"
        );
        assert!(pending(&mut third).is_pending());
        assert!(matches!(
            writes.lock().as_slice(),
            [(StoreKind::Ppi, _), (StoreKind::Nvram, _)]
        ));

        ppi_permits.send(());
        complete(&mut tpm, &mut third).await;
        let writes = writes.lock();
        assert!(matches!(
            writes.as_slice(),
            [
                (StoreKind::Ppi, _),
                (StoreKind::Nvram, _),
                (StoreKind::Ppi, _)
            ]
        ));
        assert_eq!(
            persist_restore::deserialize_ppi_state(writes[0].1.clone())
                .unwrap()
                .pending_ppi_operation,
            PpiOperation(7)
        );
        assert!(!writes[1].1.is_empty());
        assert_eq!(
            persist_restore::deserialize_ppi_state(writes[2].1.clone())
                .unwrap()
                .pending_ppi_operation,
            PpiOperation(9)
        );
    }

    /// Stop waits for both the running write and writes queued behind it.
    #[async_test]
    async fn stop_finishes_a_running_store_write() {
        let GatedTpm {
            mut tpm,
            armed: _armed,
            ppi_permits,
            nvram_permits,
            gm,
            writes,
        } = new_gated_tpm().await;
        tpm.poll_device(&mut Context::from_waker(Waker::noop()));
        let mut first = define_nv_index(&mut tpm, &gm);
        let mut second = issue_ppi_write(&mut tpm, 9);
        let waker = Arc::new(CountingWaker::default());
        let task_waker = waker.clone().into();
        let mut cx = Context::from_waker(&task_waker);
        let mut stop = Box::pin(tpm.stop());
        assert!(stop.as_mut().poll(&mut cx).is_pending());
        assert!(first.poll_write(&mut cx).is_pending());
        assert!(second.poll_write(&mut cx).is_pending());
        assert!(writes.lock().is_empty());

        let before = waker.0.load(Ordering::SeqCst);
        nvram_permits.send(());
        assert!(waker.0.load(Ordering::SeqCst) > before);
        assert!(stop.as_mut().poll(&mut cx).is_pending());
        assert!(matches!(first.poll_write(&mut cx), Poll::Ready(Ok(()))));
        assert!(second.poll_write(&mut cx).is_pending());
        assert!(matches!(writes.lock().as_slice(), [(StoreKind::Nvram, _)]));

        ppi_permits.send(());
        stop.await;
        second.write_future().await.unwrap();
        assert!(matches!(
            writes.lock().as_slice(),
            [(StoreKind::Nvram, _), (StoreKind::Ppi, _)]
        ));
    }
}
