// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! VM state machine unit handling.
//!
//! A state unit is a VM component (such as a device) that needs to react to
//! changes in the VM state machine. It needs to start, stop, reset, and
//! save/restore with the VM. (Save/restore is not really a state change but is
//! modeled as such since it must be synchronized with actual state changes.)
//!
//! This module contains types and functions for defining and manipulating state
//! units. It does this in three parts:
//!
//! 1. It defines an RPC enum [`StateRequest`] which is used to request that a
//!    state unit change state (start, stop, etc.). Each state unit must handle
//!    incoming state requests on a mesh receiver. This is the foundational
//!    type of this model.
//!
//! 2. It defines a type [`StateUnits`], which is a collection of mesh senders
//!    for sending `StateRequest`s. This is used to initiate and wait for state
//!    changes across all the units in the VMM, handling any required dependency
//!    ordering.
//!
//! 3. It defines a trait [`StateUnit`] that can be used to define handlers for
//!    each state request. This is an optional convenience; not all state units
//!    will have a type that implements this trait.
//!
//! This model allows for asynchronous, highly concurrent state changes, and it
//! works across process boundaries thanks to `mesh`.

#![forbid(unsafe_code)]

mod advance_time;
mod inventory;
mod quiesce;
mod start;
mod stop;

use futures::FutureExt;
use futures::StreamExt;
use futures::future::join_all;
use futures_concurrency::stream::Merge;
use inspect::Inspect;
use inspect::InspectMut;
use mesh::CancelContext;
use mesh::MeshPayload;
use mesh::Receiver;
use mesh::Sender;
use mesh::payload::Protobuf;
use mesh::rpc::FailableRpc;
use mesh::rpc::Rpc;
use mesh::rpc::RpcError;
use mesh::rpc::RpcSend;
use pal_async::task::Spawn;
use pal_async::task::Task;
use parking_lot::Mutex;
use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::collections::HashMap;
use std::fmt::Debug;
use std::fmt::Display;
use std::future::Future;
use std::pin::pin;
use std::sync::Arc;
use std::sync::Weak;
use std::sync::atomic::AtomicU32;
use std::sync::atomic::Ordering;
use std::time::Instant;
use thiserror::Error;
use tracing::Instrument;
use vmcore::save_restore::RestoreError;
use vmcore::save_restore::SaveError;
use vmcore::save_restore::SavedStateBlob;

/// A state change request.
#[derive(Debug, MeshPayload)]
pub enum StateRequest {
    /// Start asynchronous operations.
    ///
    /// Once this request is delivered, a [`StateRequest::Stop`] may follow
    /// even if its response is not observed.
    Start(Rpc<(), ()>),

    /// Confirm that the start of a just-started unit succeeded.
    ConfirmStart(FailableRpc<(), ()>),

    /// Stop asynchronous operations.
    ///
    /// The handler must be safe after any delivered start attempt.
    Stop(Rpc<(), ()>),

    /// Stop accepting new host input, such as console or network input,
    /// before a snapshot vCPU boundary.
    ///
    /// Unlike [`StateRequest::Stop`], this does not change the unit's state,
    /// and the vCPUs may run while it is handled. The input stays stopped
    /// until a [`StateRequest::ResumeInput`].
    QuiesceInput(FailableRpc<(), ()>),

    /// Resume the host input that [`StateRequest::QuiesceInput`] stopped,
    /// after a failed snapshot transaction.
    ResumeInput(FailableRpc<(), ()>),

    /// Reset a stopped unit to initial state.
    Reset(FailableRpc<(), ()>),

    /// Save state of a stopped unit.
    Save(FailableRpc<(), Option<SavedStateBlob>>),

    /// Restore state of a stopped, newly constructed or reset unit.
    Restore(FailableRpc<SavedStateBlob, ()>),

    /// Advance guest-visible time while stopped after snapshot restore.
    AdvanceTime(FailableRpc<TimeAdvance, ()>),

    /// Inspect state.
    Inspect(inspect::Deferred),
}

/// The downtime by which [`StateRequest::AdvanceTime`] advances a stopped
/// unit's guest-visible time.
#[derive(Debug, Copy, Clone, MeshPayload)]
pub struct TimeAdvance {
    /// The time that passed while the unit was stopped, until `resumed_ns`.
    pub duration: std::time::Duration,
    /// The host instant at which the guest's time resumed, as
    /// [`pal_async::timer::Instant`] nanoseconds.
    pub resumed_ns: u64,
}

/// Trait implemented by an object that can act as a state unit.
///
/// Implementing this is optional, to be used with [`UnitBuilder::spawn`] or
/// [`StateRequest::apply`]; state units can also directly process incoming
/// [`StateRequest`]s.
#[expect(async_fn_in_trait)] // Don't need Send bounds
pub trait StateUnit: InspectMut {
    /// Start asynchronous processing.
    async fn start(&mut self);

    /// Waits for the start that [`Self::start`] began to finish, and fails if
    /// the unit did not start. [`StateUnits::start`] sends this request right
    /// after each start, starts the unit's dependents only once it succeeds,
    /// and stops the started units again when it fails.
    async fn confirm_start(&mut self) -> anyhow::Result<()> {
        Ok(())
    }

    /// Stop asynchronous processing.
    async fn stop(&mut self);

    /// Stops accepting new host input while preserving runtime state.
    ///
    /// Unlike [`StateUnit::stop`], this does not change the unit's state, and
    /// the vCPUs may run meanwhile.
    async fn quiesce_input(&mut self) -> anyhow::Result<()> {
        Ok(())
    }

    /// Resumes the host input that [`StateUnit::quiesce_input`] stopped, after
    /// a failed snapshot transaction.
    async fn resume_input(&mut self) -> anyhow::Result<()> {
        Ok(())
    }

    /// Reset to initial state.
    ///
    /// Must only be called while stopped.
    async fn reset(&mut self) -> anyhow::Result<()>;

    /// Save state.
    ///
    /// Must only be called while stopped.
    async fn save(&mut self) -> Result<Option<SavedStateBlob>, SaveError>;

    /// Restore state.
    ///
    /// Must only be called while stopped, after construction or a successful
    /// reset. Starting or restoring consumes this eligibility; another restore
    /// requires a reset even if the previous restore failed.
    async fn restore(&mut self, buffer: SavedStateBlob) -> Result<(), RestoreError>;

    /// Advance guest-visible time after restore, by `duration`, the time
    /// that passed while the unit was stopped until the host instant
    /// `resumed`, at which the guest's time resumed. A unit whose time stays
    /// stopped until it starts runs it from `resumed`. Most units derive their
    /// deadlines from VM time and need no direct adjustment; only units added
    /// with [`UnitBuilder::advances_time`] receive this request.
    async fn advance_time(
        &mut self,
        _duration: std::time::Duration,
        _resumed: pal_async::timer::Instant,
    ) -> anyhow::Result<()> {
        Ok(())
    }
}

/// Runs a simple unit that only needs to respond to state requests.
pub async fn run_unit<T: StateUnit>(mut unit: T, mut recv: Receiver<StateRequest>) -> T {
    while let Some(req) = recv.next().await {
        req.apply(&mut unit).await;
    }
    unit
}

/// Runs a state unit that can handle inspect requests while there is an active
/// state transition.
pub async fn run_async_unit<T>(unit: T, mut recv: Receiver<StateRequest>) -> T
where
    for<'a> &'a T: StateUnit,
{
    while let Some(req) = recv.next().await {
        req.apply_with_concurrent_inspects(&mut &unit, &mut recv)
            .await;
    }
    unit
}

impl StateRequest {
    /// Runs this state request against `unit`, polling `recv` for incoming
    /// inspect requests and applying them while any state transition is in
    /// flight.
    ///
    /// For this to work, your state unit `T` should implement [`StateUnit`] for
    /// `&'_ T`.
    ///
    /// Panics if a state transition arrives on `recv` while this one is being
    /// processed. This would indicate a contract violation with [`StateUnits`].
    pub async fn apply_with_concurrent_inspects<'a, T>(
        self,
        unit: &mut &'a T,
        recv: &mut Receiver<StateRequest>,
    ) where
        &'a T: StateUnit,
    {
        match self {
            StateRequest::Inspect(_) => {
                // This request has no response and completes synchronously,
                // so don't wait for concurrent requests.
                self.apply(unit).await;
            }

            StateRequest::Start(_)
            | StateRequest::ConfirmStart(_)
            | StateRequest::Stop(_)
            | StateRequest::QuiesceInput(_)
            | StateRequest::ResumeInput(_)
            | StateRequest::AdvanceTime(_)
            | StateRequest::Reset(_)
            | StateRequest::Save(_)
            | StateRequest::Restore(_) => {
                // Handle for concurrent inspect requests.
                enum Event {
                    OpDone,
                    Req(StateRequest),
                }
                let mut op_unit = *unit;
                let op = pin!(self.apply(&mut op_unit).into_stream());
                let mut stream = (op.map(|()| Event::OpDone), recv.map(Event::Req)).merge();
                while let Some(Event::Req(next_req)) = stream.next().await {
                    match next_req {
                        StateRequest::Inspect(req) => req.inspect(&mut *unit),
                        _ => panic!(
                            "unexpected state transition {next_req:?} during state transition"
                        ),
                    }
                }
            }
        }
    }

    /// Runs this state request against `unit`.
    pub async fn apply(self, unit: &mut impl StateUnit) {
        match self {
            StateRequest::Start(rpc) => rpc.handle(async |()| unit.start().await).await,
            StateRequest::ConfirmStart(rpc) => {
                rpc.handle_failable(async |()| unit.confirm_start().await)
                    .await
            }
            StateRequest::Stop(rpc) => rpc.handle(async |()| unit.stop().await).await,
            StateRequest::QuiesceInput(rpc) => {
                rpc.handle_failable(async |()| unit.quiesce_input().await)
                    .await
            }
            StateRequest::ResumeInput(rpc) => {
                rpc.handle_failable(async |()| unit.resume_input().await)
                    .await
            }
            StateRequest::Reset(rpc) => rpc.handle_failable(async |()| unit.reset().await).await,
            StateRequest::Save(rpc) => rpc.handle_failable(async |()| unit.save().await).await,
            StateRequest::Restore(rpc) => {
                rpc.handle_failable(async |buffer| unit.restore(buffer).await)
                    .await
            }
            StateRequest::AdvanceTime(rpc) => {
                rpc.handle_failable(async |advance: TimeAdvance| {
                    unit.advance_time(
                        advance.duration,
                        pal_async::timer::Instant::from_nanos(advance.resumed_ns),
                    )
                    .await
                })
                .await
            }
            StateRequest::Inspect(req) => req.inspect(unit),
        }
    }
}

/// A set of state units.
#[derive(Debug, Inspect)]
#[inspect(transparent)]
pub struct StateUnits {
    inner: Arc<Mutex<Inner>>,
    #[inspect(skip)]
    running: bool,
    #[inspect(skip)]
    restore_allowed: bool,
}

#[derive(Copy, Clone, PartialEq, Eq, Debug, Inspect)]
enum State {
    Stopped,
    Starting,
    Running,
    Stopping,
    Resetting,
    Saving,
    Restoring,
    AdvancingTime,
    StartUncertain,
    StopUncertain,
    ResetUncertain,
    SaveUncertain,
    RestoreUncertain,
    AdvanceTimeUncertain,
}

impl State {
    /// Whether a unit in this state never changes state again: a request to
    /// it was not answered, so its state is unknown.
    fn is_terminal(self) -> bool {
        matches!(
            self,
            State::StartUncertain
                | State::StopUncertain
                | State::ResetUncertain
                | State::SaveUncertain
                | State::RestoreUncertain
                | State::AdvanceTimeUncertain
        )
    }
}

#[derive(Debug)]
struct Inner {
    next_id: u64,
    units: BTreeMap<u64, Unit>,
    names: HashMap<Arc<str>, u64>,
}

#[derive(Debug)]
struct Unit {
    name: Arc<str>,
    send: Sender<StateRequest>,
    dependencies: BTreeSet<u64>,
    dependents: BTreeSet<u64>,
    state: State,
    inspect_sensitivity: inspect::SensitivityLevel,
    advances_time: bool,
}

/// An error returned when a state unit cannot be added to a set.
///
/// A unit that cannot be added leaves the set unchanged.
#[derive(Debug, Error)]
pub enum UnitBuildError {
    /// Another unit in the set has the name.
    #[error("state unit name {0} is in use")]
    NameInUse(Arc<str>),
    /// A unit that the new unit depends on, or is a dependency of, has been
    /// removed from the set.
    #[error("state unit {unit} refers to removed state unit {removed}")]
    RemovedUnit {
        /// The name of the new unit.
        unit: Arc<str>,
        /// The name of the removed unit.
        removed: Arc<str>,
    },
    /// The new unit would depend, directly or through other units, on a unit
    /// that it would also be a dependency of. No state change that orders the
    /// units could complete with such a cycle.
    #[error("state unit {unit} would form a dependency cycle with state unit {dependent}")]
    DependencyCycle {
        /// The name of the new unit.
        unit: Arc<str>,
        /// The name of the unit that the new unit would both depend on and be a
        /// dependency of.
        dependent: Arc<str>,
    },
}

/// The error returned by [`UnitBuilder::build`] and [`UnitBuilder::spawn`],
/// under its name from when they only checked the unit name.
pub type NameInUse = UnitBuildError;

#[derive(Debug, Error)]
#[error("critical unit communication failure: {name}")]
struct UnitRecvError {
    name: Arc<str>,
    #[source]
    source: RpcError,
}

#[derive(Debug, Clone)]
struct UnitId {
    name: Arc<str>,
    id: u64,
}

/// A handle returned by [`StateUnits::add`], used to remove the state unit.
#[must_use]
#[derive(Debug)]
pub struct UnitHandle {
    id: UnitId,
    inner: Option<Weak<Mutex<Inner>>>,
}

impl Drop for UnitHandle {
    fn drop(&mut self) {
        self.remove_if();
    }
}

impl UnitHandle {
    /// Remove the state unit.
    pub fn remove(mut self) {
        self.remove_if();
    }

    /// Detach this handle, leaving the unit in place indefinitely.
    pub fn detach(mut self) {
        self.inner = None;
    }

    fn remove_if(&mut self) {
        if let Some(inner) = self.inner.take().and_then(|inner| inner.upgrade()) {
            let mut inner = inner.lock();
            let id = self.id.id;
            let unit = inner.units.remove(&id).expect("unit exists");
            inner.names.remove(&self.id.name).expect("unit exists");
            // The lock keeps the graph consistent while pruning the reverse
            // edges, so every referenced unit must still exist.
            for dep in unit.dependencies {
                inner
                    .units
                    .get_mut(&dep)
                    .expect("dependency exists")
                    .dependents
                    .remove(&id);
            }
            for dep in unit.dependents {
                inner
                    .units
                    .get_mut(&dep)
                    .expect("dependent exists")
                    .dependencies
                    .remove(&id);
            }
        }
    }
}

/// An object returned by [`StateUnits::inspector`] to inspect state units while
/// state transitions may be in flight.
pub struct StateUnitsInspector {
    inner: Weak<Mutex<Inner>>,
}

impl Inspect for StateUnitsInspector {
    fn inspect(&self, req: inspect::Request<'_>) {
        if let Some(inner) = self.inner.upgrade() {
            inner.lock().inspect(req);
        }
    }
}

impl Inspect for Inner {
    fn inspect(&self, req: inspect::Request<'_>) {
        let mut resp = req.respond();
        for unit in self.units.values() {
            resp.sensitivity_child(unit.name.as_ref(), unit.inspect_sensitivity, |req| {
                let mut resp = req.respond();
                if !unit.dependencies.is_empty() {
                    resp.field_with("dependencies", || {
                        unit.dependencies
                            .iter()
                            .map(|id| self.units[id].name.as_ref())
                            .collect::<Vec<_>>()
                            .join(",")
                    });
                }
                if !unit.dependents.is_empty() {
                    resp.field_with("dependents", || {
                        unit.dependents
                            .iter()
                            .map(|id| self.units[id].name.as_ref())
                            .collect::<Vec<_>>()
                            .join(",")
                    });
                }
                resp.field("unit_state", unit.state)
                    .merge(&inspect::send(&unit.send, StateRequest::Inspect));
            });
        }
    }
}

/// The saved state for an individual unit.
#[derive(Protobuf)]
#[mesh(package = "state_unit")]
pub struct SavedStateUnit {
    /// The name of the state unit.
    #[mesh(1)]
    pub name: String,
    /// The opaque saved state blob.
    #[mesh(2)]
    pub state: SavedStateBlob,
}

/// An error from a state transition.
#[derive(Debug, Error)]
#[error("{op} failed")]
pub struct StateTransitionError {
    op: &'static str,
    #[source]
    error: StateTransitionErrorKind,
}

#[derive(Debug, Error)]
enum StateTransitionErrorKind {
    #[error(transparent)]
    Units(UnitErrorSet),
    #[error("restore requires a newly constructed or successfully reset destination")]
    RestoreRequiresReset,
}

fn extract<T, E: Into<anyhow::Error>, U>(
    op: &'static str,
    iter: impl IntoIterator<Item = (Arc<str>, Result<T, E>)>,
    mut f: impl FnMut(Arc<str>, T) -> Option<U>,
) -> Result<Vec<U>, StateTransitionError> {
    let mut result = Vec::new();
    let mut errors = Vec::new();
    for (name, item) in iter {
        match item {
            Ok(t) => {
                if let Some(u) = f(name, t) {
                    result.push(u);
                }
            }
            Err(err) => errors.push((name, err.into())),
        }
    }
    if errors.is_empty() {
        Ok(result)
    } else {
        Err(StateTransitionError {
            op,
            error: StateTransitionErrorKind::Units(UnitErrorSet(errors)),
        })
    }
}

fn check<E: Into<anyhow::Error>>(
    op: &'static str,
    iter: impl IntoIterator<Item = (Arc<str>, Result<(), E>)>,
) -> Result<(), StateTransitionError> {
    extract(op, iter, |_, _| Some(()))?;
    Ok(())
}

#[derive(Debug, Error)]
struct UnitErrorSet(Vec<(Arc<str>, anyhow::Error)>);

impl Display for UnitErrorSet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut map = f.debug_map();
        for (name, err) in &self.0 {
            map.entry(&format_args!("{}", name), &format_args!("{:#}", err));
        }
        map.finish()
    }
}

impl StateUnits {
    /// Creates a new instance with no initial units.
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(Inner {
                next_id: 0,
                units: BTreeMap::new(),
                names: HashMap::new(),
            })),
            running: false,
            restore_allowed: true,
        }
    }

    /// Returns an inspector that can be used to inspect the state units while
    /// state transitions are in process.
    pub fn inspector(&self) -> StateUnitsInspector {
        StateUnitsInspector {
            inner: Arc::downgrade(&self.inner),
        }
    }

    /// Save and restore will use `name` as the save ID, so this forms part of
    /// the saved state.
    ///
    /// Note that the added unit will not be running after it is built/spawned,
    /// even if the other units are running. Call
    /// [`StateUnits::start_stopped_units`] when finished adding units.
    pub fn add(&self, name: impl Into<Arc<str>>) -> UnitBuilder<'_> {
        UnitBuilder {
            units: self,
            name: name.into(),
            dependencies: BTreeMap::new(),
            dependents: BTreeMap::new(),
            inspect_sensitivity: inspect::SensitivityLevel::Unspecified,
            advances_time: false,
        }
    }

    /// Check if state units are currently running.
    pub fn is_running(&self) -> bool {
        self.running
    }

    fn check_no_terminal_units(&self, op: &'static str) -> Result<(), StateTransitionError> {
        let inner = self.inner.lock();
        check(
            op,
            inner
                .units
                .values()
                .filter(|unit| unit.state.is_terminal())
                .map(|unit| {
                    (
                        unit.name.clone(),
                        Err::<(), _>(anyhow::anyhow!(
                            "unit is in terminal state {:?}",
                            unit.state
                        )),
                    )
                }),
        )
    }

    /// Starts any units that are individually stopped, because they were added
    /// via [`StateUnits::add`] while the VM was running.
    ///
    /// Does nothing if all units are stopped, via [`StateUnits::stop`].
    pub async fn start_stopped_units(&mut self) -> anyhow::Result<()> {
        if self.is_running() {
            self.start().await?;
        }
        Ok(())
    }

    /// Starts all the state units.
    ///
    /// If a unit's task does not answer its start request, the start fails,
    /// and the units that did start are stopped again. If a unit may still be
    /// running after that, [`StateUnits::is_running`] returns true, so that
    /// [`StateUnits::stop`] can stop it.
    pub async fn start(&mut self) -> anyhow::Result<()> {
        self.restore_allowed = false;
        self.start_with_rollback().await
    }

    /// Stops all the state units.
    ///
    /// Stops the units in reverse dependency order. A unit in a terminal state
    /// may be running, so it is sent a stop request too, and keeps its terminal
    /// marker. If a unit's task does not answer its stop request, the stop
    /// fails, the unit is left in a terminal state, and the units that it
    /// depends on keep running, since it may still use them. The units then
    /// stay running, so that a later stop can stop them.
    pub async fn stop(&mut self) -> anyhow::Result<()> {
        assert!(self.running);
        let failures = self.stop_in_order(false).await;
        if failures.is_empty() {
            self.running = false;
            Ok(())
        } else {
            anyhow::bail!("state units could not stop: {}", failures.join("; "))
        }
    }

    /// Stops all the state units before the VM is torn down.
    ///
    /// Unlike [`StateUnits::stop`], this does not fail when a unit does not
    /// answer its stop request, as when its task has exited. It logs the
    /// failure and stops the other units, including the units that such a unit
    /// depends on, since the VM is not run again.
    pub async fn stop_for_teardown(&mut self) {
        assert!(self.running);
        for failure in self.stop_in_order(true).await {
            tracing::error!(failure = %failure, "state unit did not stop for teardown");
        }
        self.running = false;
    }

    /// Resets all the state units.
    ///
    /// Fails without sending a request while a unit is in a terminal state,
    /// whether or not the units run. Otherwise panics if running. A unit whose
    /// task does not answer its reset request fails the reset, and is left in
    /// a terminal state.
    pub async fn reset(&mut self) -> Result<(), StateTransitionError> {
        self.check_no_terminal_units("reset")?;
        assert!(!self.running);
        self.restore_allowed = false;
        // Reset in dependency order so that dependants observe their
        // dependencies' reset state.
        let r = self
            .run_op(
                "reset",
                None,
                State::Stopped,
                State::Resetting,
                State::Stopped,
                State::ResetUncertain,
                StateRequest::Reset,
                |_, _| Some(()),
                |unit| Some(&unit.dependencies),
            )
            .await;

        check("reset", r)?;
        self.restore_allowed = true;
        Ok(())
    }

    /// Saves all the state units.
    ///
    /// Fails without sending a request while a unit is in a terminal state,
    /// whether or not the units run. Otherwise panics if running. A unit whose
    /// task does not answer its save request fails the save, and is left in a
    /// terminal state.
    pub async fn save(&mut self) -> Result<Vec<SavedStateUnit>, StateTransitionError> {
        self.check_no_terminal_units("save")?;
        assert!(!self.running);
        // Save can occur in any order since it will not observably mutate
        // state.
        let r = self
            .run_op(
                "save",
                None,
                State::Stopped,
                State::Saving,
                State::Stopped,
                State::SaveUncertain,
                StateRequest::Save,
                |_, _| Some(()),
                |_| None,
            )
            .await;

        let states = extract("save", r, |name, state| {
            state.map(|state| SavedStateUnit {
                name: name.to_string(),
                state,
            })
        })?;

        Ok(states)
    }

    /// Restores all the state units.
    ///
    /// Requires a newly constructed or successfully reset destination. Starting
    /// the VM or dispatching restore requests consumes this eligibility. Initial
    /// unit-name validation errors leave eligibility unchanged. Saving does not
    /// consume eligibility, and saving restored state before start is supported.
    ///
    /// Fails without sending a request while a unit is in a terminal state,
    /// whether or not the units run. Otherwise panics if running. A unit whose
    /// task does not answer its restore request fails the restore, and is left
    /// in a terminal state.
    pub async fn restore(
        &mut self,
        states: Vec<SavedStateUnit>,
    ) -> Result<(), StateTransitionError> {
        self.check_no_terminal_units("restore")?;
        assert!(!self.running);
        if !self.restore_allowed {
            return Err(StateTransitionError {
                op: "restore",
                error: StateTransitionErrorKind::RestoreRequiresReset,
            });
        }

        #[derive(Debug, Error)]
        enum RestoreUnitError {
            #[error("unknown unit name")]
            Unknown,
            #[error("duplicate unit name")]
            Duplicate,
        }

        let mut states_by_id = HashMap::new();
        let mut r = Vec::new();
        {
            let inner = self.inner.lock();
            for state in states {
                match inner.names.get_key_value(state.name.as_str()) {
                    Some((name, &id)) => {
                        if states_by_id
                            .insert(id, (name.clone(), state.state))
                            .is_some()
                        {
                            r.push((name.clone(), Err(RestoreUnitError::Duplicate)));
                        }
                    }
                    None => {
                        r.push((state.name.into(), Err(RestoreUnitError::Unknown)));
                    }
                }
            }
        }

        check("restore", r)?;

        self.restore_allowed = false;
        let r = self
            .run_op(
                "restore",
                None,
                State::Stopped,
                State::Restoring,
                State::Stopped,
                State::RestoreUncertain,
                StateRequest::Restore,
                |id, _| states_by_id.remove(&id).map(|(_, blob)| blob),
                |unit| Some(&unit.dependencies),
            )
            .await;

        // Make sure all the saved state was consumed. This could hit if a unit
        // was removed concurrently with the restore.
        check(
            "restore",
            states_by_id
                .into_iter()
                .map(|(_, (name, _))| (name, Err(RestoreUnitError::Unknown))),
        )?;

        check("restore", r)?;

        Ok(())
    }

    /// Runs a state change operation on a set of units.
    ///
    /// `op` gives the name of the operation for tracing and error reporting
    /// purposes.
    ///
    /// `unit_ids` is the set of the units whose state should be changed. If
    /// `unit_ids` is `None`, all units change states.
    ///
    /// The old state for each unit must be `old_state`. During the operation,
    /// the unit is temporarily places in `interim_state`. When complete, the
    /// unit is placed in `new_state`.
    ///
    /// Each unit waits for its dependencies to complete their state change
    /// operation before proceeding with their own state change. The
    /// dependency set is computed for a unit by calling `deps`, with `None`
    /// indicating no dependencies.
    ///
    /// To perform the state change, the unit is sent a request generated using
    /// `request`, with input generated by `input`. If `input` returns `None`,
    /// then communication with the unit is skipped, but the unit still
    /// transitions through the interim and into the new state, and its
    /// dependencies are still waited on by its dependents.
    ///
    /// A unit whose task does not answer its request, as when the task has
    /// exited, fails the operation and is left in `uncertain_state`, a terminal
    /// state, since its state is unknown. A unit that is removed during the
    /// operation does not fail it.
    async fn run_op<I: 'static, T: 'static + Send>(
        &self,
        op: &str,
        unit_ids: Option<&[u64]>,
        old_state: State,
        interim_state: State,
        new_state: State,
        uncertain_state: State,
        request: impl Copy + FnOnce(FailableRpc<I, T>) -> StateRequest,
        mut input: impl FnMut(u64, &Unit) -> Option<I>,
        mut deps: impl FnMut(&Unit) -> Option<&BTreeSet<u64>>,
    ) -> Vec<(Arc<str>, anyhow::Result<T>)> {
        let mut done = Vec::new();
        let ready_set;
        {
            let mut inner = self.inner.lock();
            ready_set = inner.ready_set(unit_ids);
            for (&id, unit) in inner
                .units
                .iter_mut()
                .filter(|(id, _)| ready_set.0.contains_key(id))
            {
                if unit.state != old_state {
                    assert_eq!(
                        unit.state, new_state,
                        "unit {} in {:?} state, should be {:?} or {:?}",
                        unit.name, unit.state, old_state, new_state
                    );
                    ready_set.done(id, true);
                } else {
                    let name = unit.name.clone();
                    let input = (input)(id, unit);
                    let ready_set = ready_set.clone();
                    let deps = deps(unit)
                        .into_iter()
                        .flatten()
                        .copied()
                        .collect::<Vec<_>>();
                    let fut = state_change(name.clone(), unit, request, input);
                    let recv = async move {
                        ready_set.wait(op, id, &deps).await;
                        let r = fut.await;
                        ready_set.done(id, true);
                        (name, id, r)
                    };
                    done.push(recv);
                    unit.state = interim_state;
                }
            }
        }

        let results = async {
            let start = Instant::now();
            let results = join_all(done).await;
            tracing::info!(duration = ?Instant::now() - start, "state change complete");
            results
        }
        .instrument(tracing::info_span!("state_change", operation = op))
        .await;

        let mut inner = self.inner.lock();
        let mut r = Vec::new();
        for (name, id, result) in results {
            match result {
                Ok(Some(result)) => r.push((name, result.map_err(anyhow::Error::from))),
                Ok(None) => {}
                Err(err) => {
                    // A unit removed during the operation does not fail it.
                    if let Some(unit) = inner.units.get_mut(&id) {
                        unit.state = uncertain_state;
                        r.push((name, Err(err.into())));
                    }
                }
            }
        }
        for (_, unit) in inner
            .units
            .iter_mut()
            .filter(|(id, _)| ready_set.0.contains_key(id))
        {
            if unit.state == interim_state {
                unit.state = new_state;
            } else {
                assert!(
                    unit.state == new_state || unit.state == uncertain_state,
                    "unit {} in {:?} state, should be {:?} or {:?}",
                    unit.name,
                    unit.state,
                    interim_state,
                    new_state
                );
            }
        }
        r
    }
}

impl Inner {
    /// Checks that a unit named `name`, with `dependencies` and `dependents`
    /// by ID and name, can be added to the set.
    fn check_new_unit(
        &self,
        name: &Arc<str>,
        dependencies: &BTreeMap<u64, Arc<str>>,
        dependents: &BTreeMap<u64, Arc<str>>,
    ) -> Result<(), UnitBuildError> {
        if self.names.contains_key(name) {
            return Err(UnitBuildError::NameInUse(name.clone()));
        }
        if let Some(removed) = dependencies
            .iter()
            .chain(dependents)
            .find_map(|(id, other)| (!self.units.contains_key(id)).then_some(other))
        {
            return Err(UnitBuildError::RemovedUnit {
                unit: name.clone(),
                removed: removed.clone(),
            });
        }
        // The units in the set form no cycle, so a new cycle would run from the
        // new unit to one of its dependencies, along existing dependency edges
        // to one of its dependents, and back to the new unit. Without
        // dependents, nothing leads back to the new unit.
        if dependents.is_empty() {
            return Ok(());
        }
        let mut pending = dependencies.keys().copied().collect::<Vec<_>>();
        let mut reached = BTreeSet::new();
        while let Some(id) = pending.pop() {
            if let Some(dependent) = dependents.get(&id) {
                return Err(UnitBuildError::DependencyCycle {
                    unit: name.clone(),
                    dependent: dependent.clone(),
                });
            }
            // A unit that is not in the set has no edges to follow.
            if reached.insert(id)
                && let Some(unit) = self.units.get(&id)
            {
                pending.extend(&unit.dependencies);
            }
        }
        Ok(())
    }

    fn ready_set(&self, unit_ids: Option<&[u64]>) -> ReadySet {
        let map = |id, unit: &Unit| {
            (
                id,
                ReadyState {
                    name: unit.name.clone(),
                    ready: Arc::new(Ready::default()),
                },
            )
        };
        let units = if let Some(unit_ids) = unit_ids {
            unit_ids
                .iter()
                .map(|id| map(*id, &self.units[id]))
                .collect()
        } else {
            self.units.iter().map(|(id, unit)| map(*id, unit)).collect()
        };
        ReadySet(Arc::new(units))
    }
}

#[derive(Clone)]
struct ReadySet(Arc<BTreeMap<u64, ReadyState>>);

#[derive(Clone)]
struct ReadyState {
    name: Arc<str>,
    ready: Arc<Ready>,
}

impl ReadySet {
    /// Waits, in turn, for each unit of `deps` in this set to finish its state
    /// change, and returns false at the first one that failed.
    ///
    /// [`UnitBuilder::build`] rejects dependency cycles, so an operation's
    /// waits all end once every unit answers its own request.
    async fn wait(&self, op: &str, id: u64, deps: &[u64]) -> bool {
        for dep in deps {
            if let Some(dep) = self.0.get(dep) {
                if !dep.ready.is_ready() {
                    tracing::debug!(
                        device = self.0[&id].name.as_ref(),
                        dependency = dep.name.as_ref(),
                        operation = op,
                        "waiting on dependency"
                    );
                }
                if !dep.ready.wait().await {
                    return false;
                }
            }
        }
        true
    }

    fn done(&self, id: u64, success: bool) {
        self.0[&id].ready.signal(success);
    }
}

/// Sends state change `request` to `unit` with `input`, wrapping the result
/// future with a span, and wrapping its error with something more informative.
///
/// `operation` and `name` are used in tracing and error construction.
fn state_change<I: 'static, R: 'static + Send, Req: FnOnce(Rpc<I, R>) -> StateRequest>(
    name: Arc<str>,
    unit: &Unit,
    request: Req,
    input: Option<I>,
) -> impl Future<Output = Result<Option<R>, UnitRecvError>> + use<I, R, Req> {
    let send = unit.send.clone();

    async move {
        let Some(input) = input else { return Ok(None) };
        let span = tracing::info_span!("device_state_change", device = name.as_ref());
        async move {
            let start = Instant::now();
            let r = log_while_unanswered(&name, start, send.call(request, input))
                .await
                .map_err(|err| UnitRecvError { name, source: err });
            tracing::debug!(duration = ?Instant::now() - start, "device state change complete");
            r.map(Some)
        }
        .instrument(span)
        .await
    }
}

/// How long a unit may take to answer a state change request before it is
/// logged, and how often it is logged again until it answers.
const SLOW_STATE_CHANGE_INTERVAL: std::time::Duration = if cfg!(test) {
    std::time::Duration::from_millis(100)
} else {
    std::time::Duration::from_secs(5)
};

/// Awaits `answer`, a unit's answer to a state change request sent at `start`,
/// and logs the unit every [`SLOW_STATE_CHANGE_INTERVAL`] until it answers.
///
/// A state change waits for every unit to answer, so a unit that never answers
/// stalls it. The log names the units that it still waits for.
async fn log_while_unanswered<T>(name: &str, start: Instant, answer: impl Future<Output = T>) -> T {
    let mut answer = pin!(answer);
    loop {
        let mut interval = CancelContext::new().with_timeout(SLOW_STATE_CHANGE_INTERVAL);
        if let Ok(answer) = interval.until_cancelled(answer.as_mut()).await {
            break answer;
        }
        tracing::warn!(
            unit = name,
            elapsed = ?start.elapsed(),
            "state unit has not answered its state change request"
        );
    }
}

/// A builder returned by [`StateUnits::add`].
#[derive(Debug)]
#[must_use]
pub struct UnitBuilder<'a> {
    units: &'a StateUnits,
    name: Arc<str>,
    // The units to order this one with, by ID, and their names, which a build
    // reports if the unit has been removed by then.
    dependencies: BTreeMap<u64, Arc<str>>,
    dependents: BTreeMap<u64, Arc<str>>,
    inspect_sensitivity: inspect::SensitivityLevel,
    advances_time: bool,
}

impl UnitBuilder<'_> {
    /// Marks this new unit as one whose [`StateUnit::advance_time`] does
    /// work, so that [`StateUnits::advance_time`] sends it the request.
    /// Other units derive their deadlines from VM time and are not contacted.
    pub fn advances_time(mut self) -> Self {
        self.advances_time = true;
        self
    }

    /// Adds `handle` as a dependency of this new unit.
    ///
    /// Operations will be ordered to ensure that a dependency will stop after
    /// its dependants, and that it will reset or restore before its dependants.
    pub fn depends_on(mut self, handle: &UnitHandle) -> Self {
        let UnitId { name, id } = self.unit_id(handle);
        self.dependencies.insert(id, name);
        self
    }

    /// Adds this new unit as a dependency of `handle`.
    ///
    /// Operations will be ordered to ensure that a dependency will stop after
    /// its dependants, and that it will reset or restore before its dependants.
    pub fn dependency_of(mut self, handle: &UnitHandle) -> Self {
        let UnitId { name, id } = self.unit_id(handle);
        self.dependents.insert(id, name);
        self
    }

    /// Sets the sensitivity level for this unit's inspect data. Defaults to Unspecified.
    pub fn inspect_sensitivity(mut self, sensitivity: inspect::SensitivityLevel) -> Self {
        self.inspect_sensitivity = sensitivity;
        self
    }

    fn unit_id(&self, handle: &UnitHandle) -> UnitId {
        // Ensure this handle is associated with this set of state units.
        assert_eq!(
            Weak::as_ptr(handle.inner.as_ref().unwrap()),
            Arc::as_ptr(&self.units.inner)
        );
        handle.id.clone()
    }

    /// Adds a new state unit sending requests to `send`.
    ///
    /// Fails, and leaves the set unchanged, if another unit has the name, if
    /// a unit passed to [`Self::depends_on`] or [`Self::dependency_of`] has
    /// been removed since, or if the new unit would form a dependency cycle.
    pub fn build(self, send: Sender<StateRequest>) -> Result<UnitHandle, UnitBuildError> {
        let id = {
            let mut inner = self.units.inner.lock();
            // Check everything before changing the set, so that a unit that
            // cannot be added leaves no name, edge, or ID behind.
            inner.check_new_unit(&self.name, &self.dependencies, &self.dependents)?;
            let id = inner.next_id;
            inner.names.insert(self.name.clone(), id);

            for &dep in self.dependencies.keys() {
                inner
                    .units
                    .get_mut(&dep)
                    .expect("dependency exists")
                    .dependents
                    .insert(id);
            }

            for &dep in self.dependents.keys() {
                inner
                    .units
                    .get_mut(&dep)
                    .expect("dependent exists")
                    .dependencies
                    .insert(id);
            }
            inner.units.insert(
                id,
                Unit {
                    name: self.name.clone(),
                    send,
                    dependencies: self.dependencies.into_keys().collect(),
                    dependents: self.dependents.into_keys().collect(),
                    state: State::Stopped,
                    inspect_sensitivity: self.inspect_sensitivity,
                    advances_time: self.advances_time,
                },
            );
            let unit_id = UnitId {
                name: self.name,
                id,
            };
            inner.next_id += 1;
            unit_id
        };
        Ok(UnitHandle {
            id,
            inner: Some(Arc::downgrade(&self.units.inner)),
        })
    }

    /// Adds a unit as in [`Self::build`], then spawns a task for running the
    /// unit.
    ///
    /// The channel to receive state change requests is passed to `f`, which
    /// should return the future to evaluate to run the unit.
    #[track_caller]
    pub fn spawn<F, Fut>(
        self,
        spawner: impl Spawn,
        f: F,
    ) -> Result<SpawnedUnit<Fut::Output>, UnitBuildError>
    where
        F: FnOnce(Receiver<StateRequest>) -> Fut,
        Fut: 'static + Send + Future,
        Fut::Output: 'static + Send,
    {
        let (send, recv) = mesh::channel();
        let task_name = format!("unit-{}", self.name);
        let handle = self.build(send)?;
        let fut = (f)(recv);
        let task = spawner.spawn(task_name, fut);
        Ok(SpawnedUnit { task, handle })
    }
}

/// A handle to a spawned unit.
#[must_use]
pub struct SpawnedUnit<T> {
    handle: UnitHandle,
    task: Task<T>,
}

impl<T> SpawnedUnit<T> {
    /// Removes the unit and returns it.
    pub async fn remove(self) -> T {
        self.handle.remove();
        self.task.await
    }

    /// Gets the unit handle for use with methods like
    /// [`UnitBuilder::depends_on`].
    pub fn handle(&self) -> &UnitHandle {
        &self.handle
    }
}

#[derive(Default)]
struct Ready {
    state: AtomicU32,
    event: event_listener::Event,
}

impl Ready {
    /// Wakes everyone with `success`.
    fn signal(&self, success: bool) {
        self.state.store(success as u32 + 1, Ordering::Release);
        self.event.notify(usize::MAX);
    }

    fn is_ready(&self) -> bool {
        self.state.load(Ordering::Acquire) != 0
    }

    /// Waits for `signal` to be called and returns its `success` parameter.
    async fn wait(&self) -> bool {
        loop {
            let listener = self.event.listen();
            let state = self.state.load(Ordering::Acquire);
            if state != 0 {
                return state - 1 != 0;
            }
            listener.await;
        }
    }
}

#[cfg(test)]
mod tests {
    mod build;
    mod inventory;
    mod lost;
    mod quiesce;
    mod slow;
    mod start;
    mod stop;
    mod terminal;

    use super::StateTransitionErrorKind;
    use super::StateUnit;
    use super::StateUnits;
    use crate::run_unit;
    use inspect::InspectMut;
    use mesh::payload::Protobuf;
    use pal_async::DefaultDriver;
    use pal_async::async_test;
    use pal_async::timer::Instant;
    use parking_lot::Mutex;
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;
    use std::sync::atomic::AtomicUsize;
    use std::sync::atomic::Ordering;
    use std::time::Duration;
    use test_with_tracing::test;
    use vmcore::save_restore::RestoreError;
    use vmcore::save_restore::SaveError;
    use vmcore::save_restore::SavedStateBlob;
    use vmcore::save_restore::SavedStateRoot;

    #[derive(Default)]
    struct TestUnit {
        value: Arc<AtomicBool>,
        dep: Option<Arc<AtomicBool>>,
        /// If we should support saved state or not.
        support_saved_state: bool,
    }

    #[derive(Protobuf, SavedStateRoot)]
    #[mesh(package = "test")]
    struct SavedState(bool);

    impl StateUnit for TestUnit {
        async fn start(&mut self) {}

        async fn stop(&mut self) {}

        async fn reset(&mut self) -> anyhow::Result<()> {
            Ok(())
        }

        async fn save(&mut self) -> Result<Option<SavedStateBlob>, SaveError> {
            if self.support_saved_state {
                let state = SavedState(self.value.load(Ordering::Relaxed));
                Ok(Some(SavedStateBlob::new(state)))
            } else {
                Ok(None)
            }
        }

        async fn restore(&mut self, state: SavedStateBlob) -> Result<(), RestoreError> {
            assert!(self.dep.as_ref().is_none_or(|v| v.load(Ordering::Relaxed)));

            if self.support_saved_state {
                let state: SavedState = state.parse()?;
                self.value.store(state.0, Ordering::Relaxed);
                Ok(())
            } else {
                Err(RestoreError::SavedStateNotSupported)
            }
        }
    }

    impl InspectMut for TestUnit {
        fn inspect_mut(&mut self, req: inspect::Request<'_>) {
            req.respond();
        }
    }

    struct TestUnitSetDep {
        dep: Arc<AtomicBool>,
        driver: DefaultDriver,
    }

    impl StateUnit for TestUnitSetDep {
        async fn start(&mut self) {}

        async fn stop(&mut self) {}

        async fn reset(&mut self) -> anyhow::Result<()> {
            Ok(())
        }

        async fn save(&mut self) -> Result<Option<SavedStateBlob>, SaveError> {
            Ok(Some(SavedStateBlob::new(SavedState(true))))
        }

        async fn restore(&mut self, _state: SavedStateBlob) -> Result<(), RestoreError> {
            pal_async::timer::PolledTimer::new(&self.driver)
                .sleep(Duration::from_millis(100))
                .await;

            self.dep.store(true, Ordering::Relaxed);

            Ok(())
        }
    }

    impl InspectMut for TestUnitSetDep {
        fn inspect_mut(&mut self, req: inspect::Request<'_>) {
            req.respond();
        }
    }

    #[derive(InspectMut)]
    struct FailingUnit {
        #[inspect(skip)]
        fail_restore: Arc<AtomicBool>,
        #[inspect(skip)]
        fail_reset: Arc<AtomicBool>,
        #[inspect(skip)]
        restore_calls: Arc<AtomicUsize>,
    }

    impl StateUnit for FailingUnit {
        async fn start(&mut self) {}
        async fn stop(&mut self) {}

        async fn reset(&mut self) -> anyhow::Result<()> {
            if self.fail_reset.load(Ordering::Relaxed) {
                anyhow::bail!("injected reset failure");
            }
            Ok(())
        }

        async fn save(&mut self) -> Result<Option<SavedStateBlob>, SaveError> {
            Ok(Some(SavedStateBlob::new(SavedState(false))))
        }

        async fn restore(&mut self, _: SavedStateBlob) -> Result<(), RestoreError> {
            self.restore_calls.fetch_add(1, Ordering::Relaxed);
            if self.fail_restore.load(Ordering::Relaxed) {
                return Err(RestoreError::Other(anyhow::anyhow!(
                    "injected restore failure"
                )));
            }
            Ok(())
        }
    }

    #[async_test]
    async fn restore_eligibility_requires_construction_or_reset(driver: DefaultDriver) {
        let mut units = StateUnits::new();
        let calls = Arc::new(AtomicUsize::new(0));
        let _unit = units
            .add("device")
            .spawn(&driver, |recv| {
                run_unit(
                    FailingUnit {
                        fail_restore: Default::default(),
                        fail_reset: Default::default(),
                        restore_calls: calls.clone(),
                    },
                    recv,
                )
            })
            .unwrap();
        let state = units.save().await.unwrap();
        units.restore(state).await.unwrap();
        assert_eq!(calls.load(Ordering::Relaxed), 1);

        let state = units.save().await.unwrap();
        let err = units.restore(state).await.unwrap_err();
        assert!(matches!(
            err.error,
            StateTransitionErrorKind::RestoreRequiresReset
        ));
        assert_eq!(calls.load(Ordering::Relaxed), 1);

        units.reset().await.unwrap();
        let state = units.save().await.unwrap();
        units.restore(state).await.unwrap();
        assert_eq!(calls.load(Ordering::Relaxed), 2);
        units.start().await.unwrap();
        units.stop().await.unwrap();
        let state = units.save().await.unwrap();
        assert!(units.restore(state).await.is_err());
        assert_eq!(calls.load(Ordering::Relaxed), 2);
    }

    #[async_test]
    async fn failed_restore_and_reset_do_not_allow_restore_retry(driver: DefaultDriver) {
        let mut units = StateUnits::new();
        let fail_restore = Arc::new(AtomicBool::new(true));
        let fail_reset = Arc::new(AtomicBool::new(false));
        let calls = Arc::new(AtomicUsize::new(0));
        let _unit = units
            .add("device")
            .spawn(&driver, |recv| {
                run_unit(
                    FailingUnit {
                        fail_restore: fail_restore.clone(),
                        fail_reset: fail_reset.clone(),
                        restore_calls: calls.clone(),
                    },
                    recv,
                )
            })
            .unwrap();
        let state = units.save().await.unwrap();
        let err = units.restore(state).await.unwrap_err();
        let StateTransitionErrorKind::Units(unit_errors) = err.error else {
            panic!("expected named unit failures");
        };
        assert_eq!(unit_errors.0.len(), 1);
        assert_eq!(unit_errors.0[0].0.as_ref(), "device");
        let state = units.save().await.unwrap();
        assert!(units.restore(state).await.is_err());
        assert_eq!(calls.load(Ordering::Relaxed), 1);

        fail_reset.store(true, Ordering::Relaxed);
        assert!(units.reset().await.is_err());
        let state = units.save().await.unwrap();
        assert!(units.restore(state).await.is_err());
        assert_eq!(calls.load(Ordering::Relaxed), 1);

        fail_reset.store(false, Ordering::Relaxed);
        fail_restore.store(false, Ordering::Relaxed);
        units.reset().await.unwrap();
        let state = units.save().await.unwrap();
        units.restore(state).await.unwrap();
        assert_eq!(calls.load(Ordering::Relaxed), 2);
    }

    /// A unit that records the time advance that it was asked for.
    struct TimeUnit(Arc<Mutex<Option<(Duration, Instant)>>>);

    impl StateUnit for TimeUnit {
        async fn start(&mut self) {}

        async fn stop(&mut self) {}

        async fn reset(&mut self) -> anyhow::Result<()> {
            Ok(())
        }

        async fn save(&mut self) -> Result<Option<SavedStateBlob>, SaveError> {
            Ok(None)
        }

        async fn restore(&mut self, _state: SavedStateBlob) -> Result<(), RestoreError> {
            Ok(())
        }

        async fn advance_time(
            &mut self,
            duration: Duration,
            resumed: Instant,
        ) -> anyhow::Result<()> {
            *self.0.lock() = Some((duration, resumed));
            Ok(())
        }
    }

    impl InspectMut for TimeUnit {
        fn inspect_mut(&mut self, req: inspect::Request<'_>) {
            req.respond();
        }
    }

    #[async_test]
    async fn advance_time_reaches_only_units_that_advance_time(driver: DefaultDriver) {
        let mut units = StateUnits::new();
        let flagged = Arc::new(Mutex::new(None));
        let unflagged = Arc::new(Mutex::new(None));
        let a = units
            .add("flagged")
            .advances_time()
            .spawn(&driver, |recv| run_unit(TimeUnit(flagged.clone()), recv))
            .unwrap();
        let _b = units
            .add("unflagged")
            .depends_on(a.handle())
            .spawn(&driver, |recv| run_unit(TimeUnit(unflagged.clone()), recv))
            .unwrap();

        // The unit receives the downtime and the instant at which it ended.
        let resumed = Instant::now();
        units
            .advance_time(Duration::from_secs(1), resumed)
            .await
            .unwrap();
        assert_eq!(*flagged.lock(), Some((Duration::from_secs(1), resumed)));
        assert_eq!(*unflagged.lock(), None);

        // Both units are stopped again and can start.
        units.start().await.unwrap();
        units.stop().await.unwrap();
    }

    #[async_test]
    async fn test_state_change(driver: DefaultDriver) {
        let mut units = StateUnits::new();

        let a_val = Arc::new(AtomicBool::new(true));

        let _a = units
            .add("a")
            .spawn(&driver, |recv| {
                run_unit(
                    TestUnit {
                        value: a_val.clone(),
                        dep: None,
                        support_saved_state: true,
                    },
                    recv,
                )
            })
            .unwrap();
        let _b = units
            .add("b")
            .spawn(&driver, |recv| run_unit(TestUnit::default(), recv))
            .unwrap();
        units.start().await.unwrap();

        let _c = units
            .add("c")
            .spawn(&driver, |recv| run_unit(TestUnit::default(), recv));
        units.stop().await.unwrap();
        units.start().await.unwrap();

        units.stop().await.unwrap();

        let state = units.save().await.unwrap();

        a_val.store(false, Ordering::Relaxed);

        units.reset().await.unwrap();
        units.restore(state).await.unwrap();

        assert!(a_val.load(Ordering::Relaxed));
    }

    #[async_test]
    async fn test_dependencies(driver: DefaultDriver) {
        let mut units = StateUnits::new();

        let a_val = Arc::new(AtomicBool::new(true));

        let a = units
            .add("zzz")
            .spawn(&driver, |recv| {
                run_unit(
                    TestUnit {
                        value: a_val.clone(),
                        dep: None,
                        support_saved_state: true,
                    },
                    recv,
                )
            })
            .unwrap();

        let _b = units
            .add("aaa")
            .depends_on(a.handle())
            .spawn(&driver, |recv| {
                run_unit(
                    TestUnit {
                        dep: Some(a_val.clone()),
                        value: Default::default(),
                        support_saved_state: true,
                    },
                    recv,
                )
            })
            .unwrap();
        units.start().await.unwrap();
        units.stop().await.unwrap();

        let state = units.save().await.unwrap();

        a_val.store(false, Ordering::Relaxed);

        units.reset().await.unwrap();
        units.restore(state).await.unwrap();
    }

    /// Asserts every dependency/dependent edge points at a unit that still
    /// exists in the set.
    fn assert_no_dangling_edges(inner: &super::Inner) {
        for unit in inner.units.values() {
            for id in unit.dependencies.iter().chain(&unit.dependents) {
                assert!(
                    inner.units.contains_key(id),
                    "dangling edge to id {id} from unit {}",
                    unit.name
                );
            }
        }
    }

    #[test]
    fn test_duplicate_dependency_edges() {
        let units = StateUnits::new();
        let a = units.add("a").build(mesh::channel().0).unwrap();
        let b = units
            .add("b")
            .depends_on(&a)
            .depends_on(&a)
            .build(mesh::channel().0)
            .unwrap();
        let c = units
            .add("c")
            .dependency_of(&a)
            .dependency_of(&a)
            .build(mesh::channel().0)
            .unwrap();

        let inner = units.inner.lock();
        assert_eq!(
            inner.units[&a.id.id].dependents,
            [b.id.id].into_iter().collect()
        );
        assert_eq!(
            inner.units[&a.id.id].dependencies,
            [c.id.id].into_iter().collect()
        );
        assert_eq!(
            inner.units[&b.id.id].dependencies,
            [a.id.id].into_iter().collect()
        );
        assert_eq!(
            inner.units[&c.id.id].dependents,
            [a.id.id].into_iter().collect()
        );
        assert_no_dangling_edges(&inner);
    }

    /// Removing a unit must prune the reverse dependency edges that `build`
    /// created, so no remaining unit references the removed unit's id.
    /// Regression test for a panic ("no entry found for key") when inspecting
    /// or transitioning state after a unit with dependency edges was removed
    /// (e.g. a surprise NVMe hot-remove).
    #[async_test]
    async fn test_remove_prunes_dependency_edges(driver: DefaultDriver) {
        let mut units = StateUnits::new();

        let a = units
            .add("a")
            .spawn(&driver, |recv| run_unit(TestUnit::default(), recv))
            .unwrap();

        let b = units
            .add("b")
            .depends_on(a.handle())
            .spawn(&driver, |recv| run_unit(TestUnit::default(), recv))
            .unwrap();

        let c = units
            .add("c")
            .depends_on(a.handle())
            .depends_on(b.handle())
            .spawn(&driver, |recv| run_unit(TestUnit::default(), recv))
            .unwrap();

        {
            let inner = units.inner.lock();
            assert!(inner.units.values().any(|u| !u.dependents.is_empty()));
            assert_no_dangling_edges(&inner);
        }

        // Remove both directions of b's edges without disturbing a -> c.
        b.remove().await;
        {
            let inner = units.inner.lock();
            assert_no_dangling_edges(&inner);
            assert_eq!(
                inner.units[&a.handle().id.id].dependents,
                [c.handle().id.id].into_iter().collect()
            );
            assert_eq!(
                inner.units[&c.handle().id.id].dependencies,
                [a.handle().id.id].into_iter().collect()
            );
        }

        units.start().await.unwrap();
        units.stop().await.unwrap();

        a.remove().await;
        {
            let inner = units.inner.lock();
            assert_no_dangling_edges(&inner);
            assert!(inner.units[&c.handle().id.id].dependencies.is_empty());
        }

        units.start().await.unwrap();
        units.stop().await.unwrap();

        // Removing the remaining unit leaves the set empty.
        c.remove().await;
        {
            let inner = units.inner.lock();
            assert!(inner.units.is_empty());
        }
    }

    #[async_test]
    async fn test_dep_no_saved_state(driver: DefaultDriver) {
        let mut units = StateUnits::new();

        let true_val = Arc::new(AtomicBool::new(true));
        let shared_val = Arc::new(AtomicBool::new(false));

        let a = units
            .add("a")
            .spawn(&driver, |recv| {
                run_unit(
                    TestUnit {
                        value: true_val.clone(),
                        dep: Some(shared_val.clone()),
                        support_saved_state: true,
                    },
                    recv,
                )
            })
            .unwrap();

        // no saved state
        // Note that restore is never called for this unit.
        let b = units
            .add("b_no_saved_state")
            .dependency_of(a.handle())
            .spawn(&driver, |recv| {
                run_unit(
                    TestUnit {
                        value: true_val.clone(),
                        dep: Some(shared_val.clone()),
                        support_saved_state: false,
                    },
                    recv,
                )
            })
            .unwrap();

        // A has a transitive dependency on C via B.
        let _c = units
            .add("c")
            .dependency_of(b.handle())
            .spawn(&driver, |recv| {
                run_unit(
                    TestUnitSetDep {
                        dep: shared_val,
                        driver: driver.clone(),
                    },
                    recv,
                )
            })
            .unwrap();

        let state = units.save().await.unwrap();

        units.restore(state).await.unwrap();
    }
}
