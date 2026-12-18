// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! State unit for managing the VM partition and associated virtual processors.

mod debug;
#[cfg(test)]
mod tests;
mod vp_set;

pub use vp_set::Halt;
pub use vp_set::RequestYield;
pub use vp_set::RunCancelled;
pub use vp_set::RunnerCanceller;
pub use vp_set::VpRunner;
pub use vp_set::VpThread;
pub use vp_set::block_on_vp;

use self::vp_set::RegisterSetError;
use async_trait::async_trait;
use futures::FutureExt;
use futures::StreamExt;
use guestmem::GuestMemory;
use hvdef::Vtl;
use inspect::InspectMut;
use mesh::Receiver;
use mesh::rpc::FailableRpc;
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
    boot_vp_count: Option<u32>,
    cpu_hotplug_epoch: u64,

    #[cfg(feature = "gdb")]
    debugger_state: debug::DebuggerState,
}

impl InspectMut for PartitionUnitRunner {
    fn inspect_mut(&mut self, req: inspect::Request<'_>) {
        req.respond()
            .field(
                "power_state",
                self.halt_reason.as_ref().map_or("running", |_| "halted"),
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
    InstallVpThreads(FailableRpc<(Vec<(VpRunner, Box<dyn VpThread>)>, u32), ()>),
    ConfigureCpuHotplug(FailableRpc<(u32, u64), ()>),
    SetVpAdmitted(FailableRpc<(VpIndex, bool, u64), ()>),
    ClearHalt(Rpc<(), bool>), // TODO: remove this, and use DebugRequest::Resume
    SetInitialRegs(Rpc<(Vtl, Arc<InitialRegs>), Result<(), InitialRegError>>),
    AcceptInitialPages(Rpc<Vec<InitialPageImport>, Result<(), AcceptInitialPagesError>>),
    StopVps(Rpc<(), ()>),
    StartVps,
    /// Build the partition state blob for a dump file.
    #[cfg(feature = "dump")]
    BuildDumpPartitionState(Rpc<(), anyhow::Result<Vec<u8>>>),
}

pub struct PartitionUnitParams<'a> {
    pub vtl_guest_memory: [Option<&'a GuestMemory>; 3],
    pub processor_topology: &'a ProcessorTopology,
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

        let mut vp_set = VpSet::new(params.vtl_guest_memory.map(|m| m.cloned()), params.halt_vps);
        let vps = params
            .processor_topology
            .vps_arch()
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
            boot_vp_count: None,
            cpu_hotplug_epoch: 0,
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

    /// Installs backing-thread owners and starts the boot subset.
    pub async fn install_vp_threads(
        &self,
        threads: Vec<(VpRunner, Box<dyn VpThread>)>,
        boot_count: u32,
    ) -> anyhow::Result<()> {
        self.req_send
            .call_failable(PartitionRequest::InstallVpThreads, (threads, boot_count))
            .await?;
        Ok(())
    }

    /// Configures the boot subset of a fixed maximum processor topology.
    pub async fn configure_cpu_hotplug(&self, boot_count: u32, epoch: u64) -> anyhow::Result<()> {
        self.req_send
            .call_failable(PartitionRequest::ConfigureCpuHotplug, (boot_count, epoch))
            .await?;
        Ok(())
    }

    /// Changes a processor's execution admission in the current reset generation.
    ///
    /// The caller must pause the VM before admitting a new processor; removal
    /// stops only the selected processor.
    pub fn set_vp_admitted(
        &self,
        index: VpIndex,
        admitted: bool,
        epoch: u64,
    ) -> impl Future<Output = anyhow::Result<()>> + Send + use<> {
        let result = self
            .req_send
            .call_failable(PartitionRequest::SetVpAdmitted, (index, admitted, epoch));
        async move {
            result.await?;
            Ok(())
        }
    }

    /// Tears down the state unit, returning the `client_notify_send` sender
    /// passed to [`Self::new()`].
    pub async fn teardown(self) -> mesh::Sender<HaltReason> {
        let runner = self.handle.remove().await;
        runner.vp_set.teardown().await;
        runner.client_notify_send
    }

    /// Clears the current halt reason from the partition, resuming the VPs if
    /// they are stopped.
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
                    PartitionRequest::InstallVpThreads(rpc) => {
                        let ((threads, boot_count), rpc) = rpc.split();
                        let result = match self.vp_set.install_threads(threads) {
                            Ok(()) => self.vp_set.restore_boot_admission(boot_count).await,
                            Err(error) => Err(error),
                        };
                        rpc.handle_failable_sync(|()| result);
                    }
                    PartitionRequest::ConfigureCpuHotplug(rpc) => {
                        rpc.handle_failable(async |(count, epoch)| {
                            anyhow::ensure!(!self.unit_started, "partition already started");
                            self.vp_set.restore_boot_admission(count).await?;
                            self.boot_vp_count = Some(count);
                            self.cpu_hotplug_epoch = epoch;
                            Ok::<_, anyhow::Error>(())
                        })
                        .await;
                    }
                    PartitionRequest::SetVpAdmitted(rpc) => {
                        rpc.handle_failable(async |(index, admitted, epoch)| {
                            anyhow::ensure!(
                                self.boot_vp_count.is_some(),
                                "CPU hotplug is not configured"
                            );
                            anyhow::ensure!(
                                epoch == self.cpu_hotplug_epoch,
                                "stale CPU operation from before reset"
                            );
                            self.vp_set.set_admitted(index, admitted).await
                        })
                        .await;
                    }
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
                    self.halt_reason = Some(reason.clone());

                    // Report the halt to the debugger.
                    let reported = cfg_select! {
                        feature = "gdb" => self.debugger_state.report_halt_to_debugger(&reason),
                        _ => false,
                    };

                    // If the debugger is not attached, then report the halt
                    // to the client.
                    if !reported {
                        self.client_notify_send.send(reason);
                    }
                } else {
                    // Clear this specific halt.
                    self.vp_set.clear_halt();
                }
            }
            InternalHaltReason::ReplayMtrrs => {
                if let Some(initial_regs) = self.vp_set.initial_regs(Vtl::Vtl0).cloned() {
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

    /// Clears the halt and resumes the VPs if the partition is started. Returns
    /// `false` if VPs were not already halted.
    fn clear_halt(&mut self) -> bool {
        if self.halt_reason.is_some() {
            self.halt_reason = None;
            self.vp_set.clear_halt();
            self.try_start();
            true
        } else {
            false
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
                    .set_initial_regs(vtl, state, vp_set::RegistersToSet::All)
                    .await
                    .map_err(InitialRegError::RegisterSet)?;
            }
            InitialVpStateSource::ImportedContext => self.vp_set.remember_initial_regs(vtl, state),
        }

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
        if self.unit_started && self.halt_reason.is_none() && self.vp_stop_count == 0 {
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

        let vtl = Vtl::Vtl0;
        for (vp, state) in self.vp_set.get_dump_vp_states(vtl).await? {
            builder.add_vp(vp.index(), vec![(vtl, state)]);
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
        if let Some(count) = self.boot_vp_count {
            self.vp_set.restore_boot_admission(count).await?;
        }
        self.clear_halt();
        self.needs_reset = false;
        Ok(())
    }

    async fn save(&mut self) -> Result<Option<SavedStateBlob>, SaveError> {
        let state = self.save().await?;
        Ok(Some(SavedStateBlob::new(state)))
    }

    async fn restore(&mut self, buffer: SavedStateBlob) -> Result<(), RestoreError> {
        // TODO: restore halted state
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
            // TODO: save halted state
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

    impl PartitionUnitRunner {
        pub async fn save(&mut self) -> Result<state::Partition, SaveError> {
            if self.boot_vp_count.is_some() {
                return Err(SaveError::NotSupported);
            }
            let partition = self.partition.save()?;
            let vps = self.vp_set.save().await?;
            let vps = vps
                .into_iter()
                .map(|(vp_index, data)| state::Vp {
                    vp_index: vp_index.index(),
                    data,
                })
                .collect();

            Ok(state::Partition { partition, vps })
        }

        pub async fn restore(&mut self, state: state::Partition) -> Result<(), RestoreError> {
            if self.boot_vp_count.is_some() {
                return Err(RestoreError::SavedStateNotSupported);
            }
            let state::Partition { partition, vps } = state;
            self.partition.restore(partition)?;
            self.vp_set
                .restore(
                    vps.into_iter()
                        .map(|state::Vp { vp_index, data }| (VpIndex::new(vp_index), data)),
                )
                .await?;
            Ok(())
        }
    }
}
