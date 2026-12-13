// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! State unit for managing the VM partition and associated virtual processors.

mod debug;
mod snapshot;
#[cfg(test)]
mod tests;
mod vp_set;

pub use vp_set::Halt;
pub use vp_set::RequestYield;
pub use vp_set::RunCancelled;
pub use vp_set::RunnerCanceller;
pub use vp_set::VpRunner;
pub use vp_set::block_on_vp;

#[cfg(guest_arch = "x86_64")]
pub use snapshot::TimeAbiRestore;

use self::vp_set::RegisterSetError;
#[cfg(feature = "dump")]
use anyhow::Context as _;
use async_trait::async_trait;
use futures::FutureExt;
use futures::StreamExt;
use guestmem::GuestMemory;
use hvdef::Vtl;
use inspect::InspectMut;
use mesh::Receiver;
use mesh::rpc::Rpc;
use mesh::rpc::RpcSend;
use pal_async::task::Spawn;
use state_unit::NameInUse;
use state_unit::SpawnedUnit;
use state_unit::StateRequest;
use state_unit::StateUnit;
use state_unit::UnitBuilder;
use state_unit::UnitHandle;
use std::sync::Arc;
use thiserror::Error;
use virt::InitialPageImport;
use virt::InitialRegs;
use virt::InitialVpStateSource;
#[cfg(feature = "dump")]
use virt::VpIndex;
use vm_topology::processor::ProcessorTopology;
use vmcore::save_restore::ProtobufSaveRestore;
use vmcore::save_restore::RestoreError;
use vmcore::save_restore::SaveError;
use vmcore::save_restore::SavedStateBlob;
use vmm_core_defs::HaltReason;
use vp_set::VpSet;

/// The control point for managing a partition unit.
pub struct PartitionUnit {
    handle: SpawnedUnit<PartitionUnitRunner>,
    req_send: mesh::Sender<PartitionRequest>,
}

/// Trait with the minimal methods needed to run the partition.
#[async_trait]
pub trait VmPartition: 'static + Send + Sync + InspectMut + ProtobufSaveRestore {
    /// Returns the source of the initial virtual processor state.
    fn initial_vp_state_source(&self) -> InitialVpStateSource;

    /// Freezes backend partition time, if owned and supported by this backend.
    /// All VPs have stopped before this is called.
    fn freeze_time(&mut self) {}

    /// Thaws backend partition time before VP execution can start.
    /// This must be a no-op for time that is already running.
    fn thaw_time(&mut self) {}

    /// Resets the partition.
    fn reset(&mut self) -> anyhow::Result<()>;

    /// Scrubs the VTL state for a partition.
    fn scrub_vtl(&mut self, vtl: Vtl) -> anyhow::Result<()>;

    /// Finalizes initial page imports on behalf of the loader.
    fn accept_initial_pages(&mut self, pages: Vec<InitialPageImport>) -> anyhow::Result<()>;

    /// Returns the guest OS ID (from `HV_X64_MSR_GUEST_OS_ID`).
    ///
    /// Returns 0 if the guest hasn't written the MSR (unenlightened guest)
    /// or if the backend doesn't support reading it.
    fn guest_os_id(&self) -> u64 {
        0
    }
}

/// An object to run the VM partition state unit.
struct PartitionUnitRunner {
    partition: Box<dyn VmPartition>,
    vp_set: VpSet,
    unit_started: bool,
    vp_stop_count: usize,
    needs_reset: bool,
    halt_reason: Option<HaltReason>,
    halt_request_recv: Receiver<InternalHaltReason>,
    client_notify_send: mesh::Sender<HaltReason>,
    req_recv: Receiver<PartitionRequest>,
    topology: ProcessorTopology,
    initial_regs: Option<Arc<InitialRegs>>,
    /// How restores restore the VPs' saved state for the NVX time ABI, if
    /// they do: dropping the VPs' saved TSC values and taking their LAPIC
    /// timers out of the restored state.
    #[cfg(guest_arch = "x86_64")]
    time_abi_restore: Option<TimeAbiRestore>,
    /// The LAPIC timers that the last time ABI restore took out of the VPs'
    /// restored state, which the LAPIC advance sets again.
    #[cfg(guest_arch = "x86_64")]
    restored_timers: snapshot::RestoredTimers,

    #[cfg(feature = "gdb")]
    debugger_state: debug::DebuggerState,
}

impl InspectMut for PartitionUnitRunner {
    fn inspect_mut(&mut self, req: inspect::Request<'_>) {
        req.respond()
            .field(
                "power_state",
                if self.halt_reason.is_some() || self.debugger_holds_vps() {
                    "halted"
                } else {
                    "running"
                },
            )
            .merge(&self.halt_reason)
            .merge(&self.vp_set)
            .field_mut_with("clear_halt", |clear| {
                // Clear halt if "true" is specified.
                if let Some(clear) = clear {
                    match clear.parse::<bool>() {
                        Ok(x) => {
                            if x {
                                self.clear_halt();
                            }
                            Ok(x)
                        }
                        Err(err) => Err(err),
                    }
                } else {
                    Ok(false)
                }
            })
            .field("topology", &self.topology)
            .merge(&mut self.partition);
    }
}

enum PartitionRequest {
    ClearHalt(Rpc<(), bool>), // TODO: remove this, and use DebugRequest::Resume
    SetInitialRegs(Rpc<(Vtl, Arc<InitialRegs>), Result<(), InitialRegError>>),
    AcceptInitialPages(Rpc<Vec<InitialPageImport>, Result<(), AcceptInitialPagesError>>),
    StopVps(Rpc<(), ()>),
    Snapshot(snapshot::SnapshotRequest),
    StartVps,
    /// Build the partition state blob for a dump file.
    #[cfg(feature = "dump")]
    BuildDumpPartitionState(Rpc<(), anyhow::Result<Vec<u8>>>),
}

pub struct PartitionUnitParams<'a> {
    pub vtl_guest_memory: [Option<&'a GuestMemory>; 3],
    pub processor_topology: &'a ProcessorTopology,
    /// VP prefix to instantiate. The full topology remains guest-visible.
    pub active_vp_count: Option<u32>,
    /// Tracks the halt state of VPs.
    pub halt_vps: Arc<Halt>,
    /// The receiver returned from `Halt::new()`.
    pub halt_request_recv: HaltReasonReceiver,
    /// Notified when the partition has been halted (due to a triple fault or
    /// other reason).
    pub client_notify_send: mesh::Sender<HaltReason>,
    pub debugger_rpc: Option<Receiver<vmm_core_defs::debug_rpc::DebugRequest>>,
}

/// The halt reason receiver to pass to put in [`PartitionUnitParams`].
pub struct HaltReasonReceiver(Receiver<InternalHaltReason>);

enum InternalHaltReason {
    Halt(HaltReason),
    ReplayMtrrs,
}

/// Error returned by [`PartitionUnit::new()`].
#[derive(Debug, Error)]
pub enum Error {
    #[error("debugging is not supported in this build")]
    DebuggingNotSupported,
    #[error(transparent)]
    NameInUse(NameInUse),
    #[error("missing guest memory required for gdb support")]
    MissingGuestMemory,
    #[error("active VP count {active} is outside topology capacity 1..={capacity}")]
    InvalidActiveVpCount { active: u32, capacity: u32 },
}

/// Error returned by [`PartitionUnit::set_initial_regs()`].
#[derive(Debug, Error)]
pub enum InitialRegError {
    #[error("failed to set registers")]
    RegisterSet(#[source] RegisterSetError),
    #[error("failed to scrub VTL state")]
    ScrubVtl(#[source] anyhow::Error),
}

/// Error returned by [`PartitionUnit::accept_initial_pages()`].
#[derive(Debug, Error)]
pub enum AcceptInitialPagesError {
    #[error("failed to finalize initial page imports")]
    Finalize(#[source] anyhow::Error),
}

impl PartitionUnit {
    /// Creates a new VM partition state unit.
    ///
    /// The caller is responsible for launching a thread for each VP and running
    /// the VP using the returned [`VpRunner`]s.
    pub fn new(
        spawner: impl Spawn,
        builder: UnitBuilder<'_>,
        partition: impl VmPartition,
        params: PartitionUnitParams<'_>,
    ) -> Result<(Self, Vec<VpRunner>), Error> {
        #[cfg(not(feature = "gdb"))]
        if params.debugger_rpc.is_some() {
            return Err(Error::DebuggingNotSupported);
        }

        let active_vp_count = snapshot::active_vp_count(&params)?;
        let mut vp_set = VpSet::new(
            params.vtl_guest_memory.map(|m| m.cloned()),
            params.halt_vps,
            params.processor_topology.vp_count() as usize,
        );
        let vps = params
            .processor_topology
            .vps_arch()
            .take(active_vp_count as usize)
            .map(|vp| vp_set.add(vp))
            .collect();

        let (req_send, req_recv) = mesh::channel();

        let mut runner = PartitionUnitRunner {
            partition: Box::new(partition),
            vp_set,
            unit_started: false,
            vp_stop_count: 0,
            needs_reset: false,
            halt_reason: None,
            halt_request_recv: params.halt_request_recv.0,
            client_notify_send: params.client_notify_send,
            req_recv,
            topology: params.processor_topology.clone(),
            initial_regs: None,
            #[cfg(guest_arch = "x86_64")]
            time_abi_restore: None,
            #[cfg(guest_arch = "x86_64")]
            restored_timers: Vec::new(),
            #[cfg(feature = "gdb")]
            debugger_state: debug::DebuggerState::new(
                params.vtl_guest_memory[0]
                    .ok_or(Error::MissingGuestMemory)?
                    .clone(),
                params.debugger_rpc,
            ),
        };

        let handle = builder
            .spawn(spawner, async |recv| {
                runner.run(recv).await;
                runner
            })
            .unwrap();

        Ok((Self { handle, req_send }, vps))
    }

    /// Gets the handle for the partition unit.
    pub fn unit_handle(&self) -> &UnitHandle {
        self.handle.handle()
    }

    /// Tears down the state unit, returning the `client_notify_send` sender
    /// passed to [`Self::new()`].
    pub async fn teardown(self) -> mesh::Sender<HaltReason> {
        let runner = self.handle.remove().await;
        runner.vp_set.teardown().await;
        runner.client_notify_send
    }

    /// Clears the current halt reason from the partition, and a debugger's hold
    /// on the VPs, resuming the VPs if they are stopped.
    pub async fn clear_halt(&mut self) -> bool {
        self.req_send
            .call(PartitionRequest::ClearHalt, ())
            .await
            .unwrap()
    }

    /// Temporarily stops the VPs, returning a guard that will resume them when
    /// dropped.
    pub async fn temporarily_stop_vps(&mut self) -> StopGuard {
        self.req_send
            .call(PartitionRequest::StopVps, ())
            .await
            .unwrap();

        StopGuard(self.req_send.clone())
    }

    /// Sets the register state for the VPs for initial boot.
    ///
    /// If the VM has been run before and has not been reset since it last ran,
    /// the target VTL will be scrubbed first so that the partition state is
    /// clean.
    pub async fn set_initial_regs(
        &mut self,
        vtl: Vtl,
        state: Arc<InitialRegs>,
    ) -> Result<(), InitialRegError> {
        self.req_send
            .call(PartitionRequest::SetInitialRegs, (vtl, state))
            .await
            .unwrap()
    }

    pub async fn accept_initial_pages(
        &mut self,
        initial_pages: Vec<InitialPageImport>,
    ) -> Result<(), AcceptInitialPagesError> {
        self.req_send
            .call(PartitionRequest::AcceptInitialPages, initial_pages)
            .await
            .unwrap()
    }

    /// Builds the partition state blob for a `.vmrs` dump file.
    ///
    /// Stops VPs internally for a consistent snapshot and resumes them
    /// afterward. Returns the serialized partition state (VP registers
    /// as hypervisor save/restore chunks).
    #[cfg(feature = "dump")]
    pub async fn build_dump_partition_state(&mut self) -> anyhow::Result<Vec<u8>> {
        self.req_send
            .call(PartitionRequest::BuildDumpPartitionState, ())
            .await
            .unwrap()
    }
}

impl PartitionUnitRunner {
    /// Runs the VM partition, handling state change requests from `recv`.
    async fn run(&mut self, mut recv: Receiver<StateRequest>) {
        loop {
            enum Event {
                State(Option<StateRequest>),
                Halt(InternalHaltReason),
                Request(PartitionRequest),
                #[cfg(feature = "gdb")]
                Debug(vmm_core_defs::debug_rpc::DebugRequest),
            }

            let debug = cfg_select! {
                feature = "gdb" => self.debugger_state.wait_rpc(),
                _ => std::future::pending::<std::convert::Infallible>(),
            };

            let event = futures::select! {  // merge semantics
                request = recv.next() => Event::State(request),
                request = self.halt_request_recv.select_next_some() => Event::Halt(request),
                request = self.req_recv.select_next_some() => Event::Request(request),
                request = debug.fuse() => cfg_select! {
                    feature = "gdb" => Event::Debug(request),
                    _ => match request {},
                },
            };

            match event {
                Event::State(request) => {
                    if let Some(request) = request {
                        request.apply(self).await;
                    } else {
                        break;
                    }
                }
                Event::Halt(reason) => {
                    // Wait for the VPs to stop before reporting this anywhere.
                    // This is generally good behavior, but it is especially
                    // necessary because Self::clear_halt() will call
                    // VpSet::clear_halt(), which relies on the VPs being
                    // affirmatively stopped.
                    self.vp_set.stop().await;
                    self.handle_halt(reason).await;
                }
                Event::Request(request) => match request {
                    PartitionRequest::ClearHalt(rpc) => rpc.handle_sync(|()| self.clear_halt()),
                    PartitionRequest::SetInitialRegs(rpc) => {
                        rpc.handle(async |(vtl, state)| self.set_initial_regs(vtl, state).await)
                            .await
                    }
                    PartitionRequest::AcceptInitialPages(rpc) => {
                        rpc.handle(async |initial_pages| {
                            self.accept_initial_pages(initial_pages).await
                        })
                        .await
                    }
                    PartitionRequest::StopVps(rpc) => {
                        rpc.handle(async |()| self.stop_vps().await).await
                    }
                    PartitionRequest::Snapshot(req) => self.handle_snapshot(req).await,
                    PartitionRequest::StartVps => {
                        self.resume_vps();
                    }
                    #[cfg(feature = "dump")]
                    PartitionRequest::BuildDumpPartitionState(rpc) => {
                        rpc.handle(async |()| self.build_dump_partition_state().await)
                            .await
                    }
                },
                #[cfg(feature = "gdb")]
                Event::Debug(request) => {
                    self.handle_gdb(request).await;
                }
            }
        }

        if self.unit_started {
            StateUnit::stop(self).await;
        }
    }

    async fn handle_halt(&mut self, reason: InternalHaltReason) {
        match reason {
            InternalHaltReason::Halt(reason) => {
                // Only report the first halt request per boot so that the
                // client does not have to deal with multiple halt reasons
                // due to race conditions.
                if self.halt_reason.is_none() {
                    self.record_halt(reason);
                } else {
                    // Clear this specific halt.
                    self.vp_set.clear_halt();
                }
            }
            InternalHaltReason::ReplayMtrrs => {
                if let Some(initial_regs) = self.initial_regs.clone() {
                    if let Err(err) = self
                        .vp_set
                        .set_initial_regs(
                            Vtl::Vtl0,
                            initial_regs,
                            vp_set::RegistersToSet::MtrrsOnly,
                        )
                        .await
                    {
                        tracing::error!(
                            error = &err as &dyn std::error::Error,
                            "failed to replay mtrrs, guest may see inconsistent results"
                        );
                    }
                } else {
                    tracing::warn!("no initial mtrrs to replay");
                }
                self.vp_set.clear_halt();
                self.try_start();
            }
        }
    }

    fn record_halt(&mut self, reason: HaltReason) {
        assert!(self.halt_reason.is_none());
        self.halt_reason = Some(reason.clone());

        // Report the halt to the debugger.
        let reported = cfg_select! {
            feature = "gdb" => self.debugger_state.route_halt(&reason),
            _ => false,
        };

        // If the debugger is not attached, then report the halt to the client.
        if !reported {
            self.client_notify_send.send(reason);
        }
    }

    /// Clears the halt, and a debugger's hold on the VPs, and resumes the VPs
    /// if the partition is started. Returns `false` if VPs were neither halted
    /// nor held.
    fn clear_halt(&mut self) -> bool {
        let released = cfg_select! {
            feature = "gdb" => self.debugger_state.release_vps(),
            _ => false,
        };
        if self.halt_reason.is_some() {
            self.halt_reason = None;
            self.vp_set.clear_halt();
        } else if !released {
            return false;
        }
        self.try_start();
        true
    }

    /// Returns whether a debugger holds the VPs stopped without a halt reason,
    /// as it does from a break into the stopped unit until it resumes them.
    fn debugger_holds_vps(&self) -> bool {
        cfg_select! {
            feature = "gdb" => self.debugger_state.holds_vps(),
            _ => false,
        }
    }

    async fn set_initial_regs(
        &mut self,
        vtl: Vtl,
        state: Arc<InitialRegs>,
    ) -> Result<(), InitialRegError> {
        assert!(!self.unit_started || self.vp_stop_count > 0);

        // If this VM has been run before, then automatically scrub the target
        // VTL state.
        if self.needs_reset {
            self.partition
                .scrub_vtl(vtl)
                .map_err(InitialRegError::ScrubVtl)?;
            self.vp_set
                .scrub(vtl)
                .await
                .map_err(InitialRegError::ScrubVtl)?;
            self.needs_reset = false;
        }

        match self.partition.initial_vp_state_source() {
            InitialVpStateSource::Registers => {
                self.vp_set
                    .set_initial_regs(vtl, state.clone(), vp_set::RegistersToSet::All)
                    .await
                    .map_err(InitialRegError::RegisterSet)?;
            }
            InitialVpStateSource::ImportedContext => {}
        }

        self.initial_regs = Some(state);
        Ok(())
    }

    async fn accept_initial_pages(
        &mut self,
        initial_pages: Vec<InitialPageImport>,
    ) -> Result<(), AcceptInitialPagesError> {
        assert!(!self.unit_started);

        self.partition
            .accept_initial_pages(initial_pages)
            .map_err(AcceptInitialPagesError::Finalize)
    }

    fn try_start(&mut self) {
        if self.unit_started
            && self.halt_reason.is_none()
            && !self.debugger_holds_vps()
            && self.vp_stop_count == 0
        {
            // A VTL scrub can reset its clock during a temporary VP stop.
            self.partition.thaw_time();
            self.needs_reset = true;
            self.vp_set.start();
        }
    }

    async fn stop_vps(&mut self) {
        self.vp_set.stop().await;
        self.vp_stop_count += 1;
    }

    fn resume_vps(&mut self) {
        assert!(
            self.vp_stop_count > 0,
            "resume_vps called without matching stop"
        );
        self.vp_stop_count -= 1;
        self.try_start();
    }
}

#[cfg(feature = "dump")]
impl PartitionUnitRunner {
    /// Builds the partition state blob for a `.vmrs` dump file.
    ///
    /// Collects VP register state and assembles the chunk stream.
    async fn build_dump_partition_state(&mut self) -> anyhow::Result<Vec<u8>> {
        // Stop VPs for a consistent snapshot (and to ensure guest_os_id
        // doesn't block on backends that retrieve it from a VP).
        self.stop_vps().await;
        let result = self.build_dump_partition_state_inner().await;
        self.resume_vps();
        result
    }

    async fn build_dump_partition_state_inner(&mut self) -> anyhow::Result<Vec<u8>> {
        use hyperv_dump::PartitionStateBuilder;
        use hyperv_dump::ProcessorArch;

        let arch = cfg_select! {
            guest_arch = "x86_64" => ProcessorArch::X64,
            guest_arch = "aarch64" => ProcessorArch::Aarch64,
        };

        let mut builder = PartitionStateBuilder::new(arch);
        builder.set_os_id(self.partition.guest_os_id());

        let vp_count = self.topology.vp_count();
        for vp_idx in 0..vp_count {
            let vtl = Vtl::Vtl0;
            let vp_state = self
                .vp_set
                .get_dump_vp_state(VpIndex::new(vp_idx), vtl)
                .await
                .with_context(|| format!("failed to get state for VP {vp_idx}"))?;

            builder.add_vp(vp_idx, vec![(vtl, vp_state)]);
        }

        Ok(builder.finish())
    }
}

#[must_use = "when dropped, the VPs will be resumed"]
pub struct StopGuard(mesh::Sender<PartitionRequest>);

impl Drop for StopGuard {
    fn drop(&mut self) {
        self.0.send(PartitionRequest::StartVps);
    }
}

impl StateUnit for PartitionUnitRunner {
    async fn start(&mut self) {
        self.partition.thaw_time();
        self.unit_started = true;
        self.try_start();
    }

    async fn stop(&mut self) {
        self.vp_set.stop().await;
        self.partition.freeze_time();
        self.unit_started = false;

        // Now that the VM is stopped, flush any guest-initiated
        // power state change that may have raced with this request.
        while let Ok(reason) = self.halt_request_recv.try_recv() {
            self.handle_halt(reason).await;
        }
    }

    async fn reset(&mut self) -> anyhow::Result<()> {
        self.partition.reset()?;
        self.vp_set.reset().await?;
        self.clear_halt();
        self.needs_reset = false;
        Ok(())
    }

    async fn save(&mut self) -> Result<Option<SavedStateBlob>, SaveError> {
        let state = self.save().await?;
        Ok(Some(SavedStateBlob::new(state)))
    }

    async fn restore(&mut self, buffer: SavedStateBlob) -> Result<(), RestoreError> {
        self.needs_reset = true;
        self.restore(buffer.parse()?).await?;
        Ok(())
    }
}

mod save_restore {
    use super::PartitionUnitRunner;
    use virt::VpIndex;
    use vmcore::save_restore::RestoreError;
    use vmcore::save_restore::SaveError;

    mod state {
        use mesh::payload::Protobuf;
        use vmcore::save_restore::SavedStateBlob;
        use vmcore::save_restore::SavedStateRoot;

        #[derive(Protobuf, SavedStateRoot)]
        #[mesh(package = "partition")]
        pub struct Partition {
            #[mesh(1)]
            pub(super) partition: SavedStateBlob,
            #[mesh(2)]
            pub(super) vps: Vec<Vp>,
            #[mesh(3)]
            pub(super) halt_reason: Option<Vec<u8>>,
        }

        #[derive(Protobuf)]
        #[mesh(package = "partition")]
        pub struct Vp {
            #[mesh(1)]
            pub vp_index: u32,
            #[mesh(2)]
            pub data: SavedStateBlob,
        }
    }

    /// Counts the LAPIC timer of every VP in `blob`, the partition unit's
    /// saved state, down to the capture anchor of `clock`, in place, and
    /// returns each VP's APIC state as of the anchor.
    #[cfg(guest_arch = "x86_64")]
    pub(super) fn count_down_saved_timers(
        blob: &mut vmcore::save_restore::SavedStateBlob,
        clock: &virt::x86::vp::LapicAnchorClock,
    ) -> anyhow::Result<Vec<(VpIndex, virt::x86::vp::Apic)>> {
        use anyhow::Context as _;
        let mut partition: state::Partition = blob
            .parse()
            .context("failed to decode the partition's saved state")?;
        let mut vps: Vec<_> = partition
            .vps
            .iter_mut()
            .map(|vp| (VpIndex::new(vp.vp_index), &mut vp.data))
            .collect();
        let anchored = super::snapshot::count_down_saved_timers(&mut vps, clock)?;
        *blob = vmcore::save_restore::SavedStateBlob::new(partition);
        Ok(anchored)
    }

    impl PartitionUnitRunner {
        pub async fn save(&mut self) -> Result<state::Partition, SaveError> {
            let partition = self.partition.save()?;
            let vps = self.vp_set.save().await?;
            let vps = vps
                .into_iter()
                .map(|(vp_index, data)| state::Vp {
                    vp_index: vp_index.index(),
                    data,
                })
                .collect();
            let halt_reason = self.halt_reason.clone().map(mesh::payload::encode);

            Ok(state::Partition {
                partition,
                vps,
                halt_reason,
            })
        }

        pub async fn restore(&mut self, state: state::Partition) -> Result<(), RestoreError> {
            let state::Partition {
                partition,
                vps,
                halt_reason,
            } = state;
            let halt_reason = halt_reason
                .as_deref()
                .map(mesh::payload::decode)
                .transpose()?;
            if self.halt_reason.is_some() {
                return Err(RestoreError::Other(anyhow::anyhow!(
                    "cannot restore over an existing partition halt"
                )));
            }
            self.vp_set.validate_restore_halt()?;
            self.partition.restore(partition)?;
            #[cfg(guest_arch = "x86_64")]
            let mut restored_timers = Vec::new();
            let vps = vps
                .into_iter()
                .map(|state::Vp { vp_index, data }| {
                    let vp_index = VpIndex::new(vp_index);
                    #[cfg(guest_arch = "x86_64")]
                    let data = if let Some(mode) = self.time_abi_restore {
                        let (data, timer) = super::snapshot::for_time_abi_restore(data, mode)?;
                        restored_timers.extend(timer.map(|timer| (vp_index, timer)));
                        data
                    } else {
                        data
                    };
                    Ok((vp_index, data))
                })
                .collect::<Result<Vec<_>, RestoreError>>()?;
            self.vp_set.restore(vps).await?;
            #[cfg(guest_arch = "x86_64")]
            {
                self.restored_timers = restored_timers;
            }
            self.vp_set.restore_halt(halt_reason.is_some())?;
            if let Some(reason) = halt_reason {
                self.record_halt(reason);
            }
            Ok(())
        }
    }

    #[cfg(test)]
    mod tests {
        use super::state;
        use crate::partition_unit::Halt;
        use crate::partition_unit::PartitionUnitRunner;
        use crate::partition_unit::VmPartition;
        use crate::partition_unit::VpSet;
        use async_trait::async_trait;
        use hvdef::Vtl;
        use inspect::InspectMut;
        use pal_async::local::block_on;
        use state_unit::StateUnit;
        use std::sync::Arc;
        use test_with_tracing::test;
        use virt::InitialPageImport;
        use virt::InitialVpStateSource;
        use vm_topology::processor::ProcessorTopology;
        use vm_topology::processor::TopologyBuilder;
        use vmcore::save_restore::NoSavedState;
        use vmcore::save_restore::RestoreError;
        use vmcore::save_restore::SaveError;
        use vmcore::save_restore::SaveRestore;
        use vmcore::save_restore::SavedStateBlob;
        use vmm_core_defs::HaltReason;

        /// A partition without state of its own.
        struct TestPartition;

        impl InspectMut for TestPartition {
            fn inspect_mut(&mut self, req: inspect::Request<'_>) {
                req.ignore();
            }
        }

        impl SaveRestore for TestPartition {
            type SavedState = NoSavedState;

            fn save(&mut self) -> Result<NoSavedState, SaveError> {
                Ok(NoSavedState)
            }

            fn restore(&mut self, NoSavedState: NoSavedState) -> Result<(), RestoreError> {
                Ok(())
            }
        }

        #[async_trait]
        impl VmPartition for TestPartition {
            fn initial_vp_state_source(&self) -> InitialVpStateSource {
                InitialVpStateSource::Registers
            }

            fn reset(&mut self) -> anyhow::Result<()> {
                Ok(())
            }

            fn scrub_vtl(&mut self, _vtl: Vtl) -> anyhow::Result<()> {
                Ok(())
            }

            fn accept_initial_pages(
                &mut self,
                _pages: Vec<InitialPageImport>,
            ) -> anyhow::Result<()> {
                Ok(())
            }
        }

        fn test_topology() -> ProcessorTopology {
            #[cfg(guest_arch = "x86_64")]
            let builder = TopologyBuilder::new_x86();
            #[cfg(guest_arch = "aarch64")]
            let builder = {
                use vm_topology::processor::aarch64::Aarch64PlatformConfig;
                use vm_topology::processor::aarch64::GicMsiController;
                use vm_topology::processor::aarch64::GicVersion;

                TopologyBuilder::new_aarch64(Aarch64PlatformConfig {
                    gic_distributor_base: 0xffff0000,
                    gic_version: GicVersion::V3 {
                        redistributors_base: 0xefff0000,
                    },
                    gic_msi: GicMsiController::None,
                    pmu_gsiv: None,
                    virt_timer_ppi: 20,
                    gic_nr_irqs: 992,
                })
            };
            builder.build(1).unwrap()
        }

        /// Returns a stopped runner without VPs, the halt latch of its VPs, and
        /// the receiver of the halts that it reports to its client.
        fn test_runner() -> (PartitionUnitRunner, Arc<Halt>, mesh::Receiver<HaltReason>) {
            let (halt, halt_request_recv) = Halt::new();
            let halt = Arc::new(halt);
            let (client_notify_send, client_notify_recv) = mesh::channel();
            let runner = PartitionUnitRunner {
                partition: Box::new(TestPartition),
                vp_set: VpSet::new([None, None, None], halt.clone(), 0),
                unit_started: false,
                vp_stop_count: 0,
                needs_reset: false,
                halt_reason: None,
                halt_request_recv: halt_request_recv.0,
                client_notify_send,
                req_recv: mesh::channel().1,
                topology: test_topology(),
                initial_regs: None,
                #[cfg(guest_arch = "x86_64")]
                time_abi_restore: None,
                #[cfg(guest_arch = "x86_64")]
                restored_timers: Vec::new(),
                #[cfg(feature = "gdb")]
                debugger_state: crate::partition_unit::debug::DebuggerState::new(
                    guestmem::GuestMemory::empty(),
                    None,
                ),
            };
            (runner, halt, client_notify_recv)
        }

        /// Raises `reason` as a VP does and stops `runner`, which records the
        /// halt and reports it to `client`.
        fn halt(
            runner: &mut PartitionUnitRunner,
            halt: &Halt,
            client: &mut mesh::Receiver<HaltReason>,
            reason: HaltReason,
        ) {
            halt.halt(reason.clone());
            block_on(StateUnit::stop(runner));
            assert_eq!(client.try_recv().unwrap(), reason);
        }

        fn save(runner: &mut PartitionUnitRunner) -> SavedStateBlob {
            block_on(StateUnit::save(runner)).unwrap().unwrap()
        }

        fn encoded_partition(halt_reason: Option<HaltReason>) -> SavedStateBlob {
            SavedStateBlob::new(state::Partition {
                partition: SavedStateBlob::new(NoSavedState),
                vps: Vec::new(),
                halt_reason: halt_reason.map(mesh::payload::encode),
            })
        }

        #[test]
        fn partition_state_preserves_halt_reason() {
            let decoded: state::Partition = encoded_partition(Some(HaltReason::PowerOff))
                .parse()
                .unwrap();

            assert_eq!(
                decoded
                    .halt_reason
                    .map(|reason| mesh::payload::decode(&reason).unwrap()),
                Some(HaltReason::PowerOff)
            );
        }

        #[test]
        fn partition_state_without_halt_reason_is_not_halted() {
            let decoded: state::Partition = encoded_partition(None).parse().unwrap();

            assert!(decoded.halt_reason.is_none());
        }

        #[test]
        fn restore_latches_and_reports_a_saved_halt() {
            let (mut source, source_halt, mut source_client) = test_runner();
            halt(
                &mut source,
                &source_halt,
                &mut source_client,
                HaltReason::PowerOff,
            );
            let saved = save(&mut source);

            let (mut target, _, mut target_client) = test_runner();
            block_on(StateUnit::restore(&mut target, saved)).unwrap();
            assert_eq!(target.halt_reason, Some(HaltReason::PowerOff));
            assert_eq!(target_client.try_recv().unwrap(), HaltReason::PowerOff);
            assert!(target.vp_set.validate_restore_halt().is_err());

            // Clearing the halt releases the one VP halt that the restore
            // latched.
            assert!(target.clear_halt());
            target.vp_set.validate_restore_halt().unwrap();
        }

        #[test]
        fn restore_without_a_saved_halt_reports_none() {
            let (mut source, _, _) = test_runner();
            let saved = save(&mut source);

            let (mut target, _, mut target_client) = test_runner();
            block_on(StateUnit::restore(&mut target, saved)).unwrap();
            assert!(target.halt_reason.is_none());
            assert!(target_client.try_recv().is_err());
            target.vp_set.validate_restore_halt().unwrap();
        }

        #[test]
        fn restore_refuses_a_halted_destination() {
            let (mut source, source_halt, mut source_client) = test_runner();
            halt(
                &mut source,
                &source_halt,
                &mut source_client,
                HaltReason::PowerOff,
            );
            let saved = save(&mut source);

            // A VP halt that the runner has not recorded yet refuses the
            // restore...
            let (mut target, target_halt, mut target_client) = test_runner();
            target_halt.halt(HaltReason::Reset);
            let err = block_on(StateUnit::restore(&mut target, saved.clone())).unwrap_err();
            assert_eq!(err.to_string(), "cannot restore over an existing VP halt");

            // ...and so does a recorded one, which the restore leaves alone.
            block_on(StateUnit::stop(&mut target));
            assert_eq!(target_client.try_recv().unwrap(), HaltReason::Reset);
            let err = block_on(StateUnit::restore(&mut target, saved)).unwrap_err();
            assert_eq!(
                err.to_string(),
                "cannot restore over an existing partition halt"
            );
            assert_eq!(target.halt_reason, Some(HaltReason::Reset));
            assert!(target_client.try_recv().is_err());
        }

        #[cfg(feature = "gdb")]
        mod debugger {
            use super::halt;
            use super::save;
            use super::state;
            use super::test_runner;
            use super::test_topology;
            use crate::partition_unit::PartitionUnitRunner;
            use futures::FutureExt;
            use pal_async::local::block_on;
            use state_unit::StateUnit;
            use test_with_tracing::test;
            use vmcore::save_restore::SavedStateBlob;
            use vmm_core_defs::HaltReason;
            use vmm_core_defs::debug_rpc::DebugRequest;
            use vmm_core_defs::debug_rpc::DebugStopReason;

            /// Handles `req` from the debugger, then the halts that it raised,
            /// as the run loop does.
            fn debug(runner: &mut PartitionUnitRunner, req: DebugRequest) {
                block_on(async {
                    runner.handle_gdb(req).await;
                    while let Ok(reason) = runner.halt_request_recv.try_recv() {
                        runner.vp_set.stop().await;
                        runner.handle_halt(reason).await;
                    }
                });
            }

            /// Resumes the VM for the debugger, and returns the receiver of the
            /// stop that it reports next.
            fn resume(runner: &mut PartitionUnitRunner) -> mesh::OneshotReceiver<DebugStopReason> {
                let (send, recv) = mesh::oneshot();
                debug(runner, DebugRequest::Resume { response: send });
                recv
            }

            /// Attaches a debugger as the gdb stub does, which resumes the VM
            /// and breaks into it, and returns the receiver of its stop report.
            fn attach(runner: &mut PartitionUnitRunner) -> mesh::OneshotReceiver<DebugStopReason> {
                debug(runner, DebugRequest::Attach);
                let stop = resume(runner);
                debug(runner, DebugRequest::Break);
                stop
            }

            /// Returns the stop that the VM has reported, if any.
            fn reported(stop: mesh::OneshotReceiver<DebugStopReason>) -> Option<DebugStopReason> {
                stop.now_or_never().map(Result::unwrap)
            }

            fn encoded(state: SavedStateBlob) -> Vec<u8> {
                mesh::payload::encode(state)
            }

            #[test]
            fn break_into_a_stopped_unit_leaves_its_saved_state_unchanged() {
                let (mut runner, _, mut client) = test_runner();
                block_on(StateUnit::start(&mut runner));
                block_on(StateUnit::stop(&mut runner));
                let before = save(&mut runner);

                // The debugger gets its stop report...
                let stop = attach(&mut runner);
                assert!(matches!(reported(stop), Some(DebugStopReason::Break)));
                assert!(client.try_recv().is_err());

                // ...but the VM did not run, so its saved state is the same.
                assert_eq!(encoded(save(&mut runner)), encoded(before));
            }

            #[test]
            fn break_into_a_stopped_unit_holds_the_vps_until_resumed() {
                let (mut runner, _, _) = test_runner();
                let before = save(&mut runner);
                drop(attach(&mut runner));

                // Starting the unit runs no VP, which `needs_reset` would
                // record, and a save is still the same.
                block_on(StateUnit::start(&mut runner));
                assert!(!runner.needs_reset);
                block_on(StateUnit::stop(&mut runner));
                assert_eq!(encoded(save(&mut runner)), encoded(before));

                // Once the debugger resumes them, the VPs run, and report no
                // further stop.
                let stop = resume(&mut runner);
                block_on(StateUnit::start(&mut runner));
                assert!(runner.needs_reset);
                assert!(reported(stop).is_none());
            }

            #[test]
            fn hold_ends_when_the_debugger_detaches_or_the_halt_is_cleared() {
                for detach in [false, true] {
                    let (mut runner, _, mut client) = test_runner();
                    drop(attach(&mut runner));
                    if detach {
                        debug(&mut runner, DebugRequest::Detach);
                    } else {
                        assert!(runner.clear_halt());
                    }

                    // The VPs run once the unit starts, and the client hears
                    // of no halt.
                    block_on(StateUnit::start(&mut runner));
                    assert!(runner.needs_reset);
                    assert!(client.try_recv().is_err());
                }
            }

            #[test]
            fn detach_hands_the_halt_that_the_debugger_took_to_the_client() {
                let (mut runner, vp_halt, mut client) = test_runner();
                block_on(StateUnit::start(&mut runner));

                // A break into the running VM halts it for the debugger, and
                // the client does not hear of it...
                let stop = attach(&mut runner);
                assert!(matches!(reported(stop), Some(DebugStopReason::Break)));
                assert!(client.try_recv().is_err());

                // ...until the debugger detaches without resuming the VM.
                debug(&mut runner, DebugRequest::Detach);
                assert_eq!(
                    client.try_recv().unwrap(),
                    HaltReason::DebugBreak { vp: None }
                );

                // The client resumes the VM, which powers off, and the next
                // debugger to attach is told so, without clearing the halt.
                assert!(runner.clear_halt());
                halt(&mut runner, &vp_halt, &mut client, HaltReason::PowerOff);
                let stop = attach(&mut runner);
                assert!(matches!(reported(stop), Some(DebugStopReason::PowerOff)));
                assert_eq!(runner.halt_reason, Some(HaltReason::PowerOff));
            }

            #[test]
            fn detach_leaves_the_client_a_halt_that_it_already_has() {
                let (mut runner, vp_halt, mut client) = test_runner();
                halt(&mut runner, &vp_halt, &mut client, HaltReason::PowerOff);

                // A debugger attaches to the halted VM, is told of the halt,
                // and detaches.
                let stop = attach(&mut runner);
                assert!(matches!(reported(stop), Some(DebugStopReason::PowerOff)));
                debug(&mut runner, DebugRequest::Detach);

                // The VM stays halted, and the client, which has heard of the
                // halt, does not hear of it again.
                assert_eq!(runner.halt_reason, Some(HaltReason::PowerOff));
                assert!(client.try_recv().is_err());
            }

            #[test]
            fn detach_clears_no_debug_state_that_the_debugger_did_not_set() {
                let (mut runner, _, _) = test_runner();
                // A VP whose runner does not run, so that a request to it
                // waits.
                let vp = test_topology().vps_arch().next().unwrap();
                let _vp_runner = runner.vp_set.add(vp);
                drop(attach(&mut runner));

                // The debugger set no debug state, so its detach completes at
                // once, without asking the VPs to clear any, which panics on
                // backends without debugging support.
                assert!(
                    runner
                        .handle_gdb(DebugRequest::Detach)
                        .now_or_never()
                        .is_some()
                );
            }

            #[test]
            fn break_into_a_running_unit_halts_it_with_a_saved_halt() {
                let (mut runner, _, _) = test_runner();
                block_on(StateUnit::start(&mut runner));
                let stop = attach(&mut runner);
                assert!(matches!(reported(stop), Some(DebugStopReason::Break)));

                block_on(StateUnit::stop(&mut runner));
                let saved: state::Partition = save(&mut runner).parse().unwrap();
                assert_eq!(
                    saved
                        .halt_reason
                        .map(|reason| mesh::payload::decode(&reason).unwrap()),
                    Some(HaltReason::DebugBreak { vp: None })
                );
            }
        }
    }
}
