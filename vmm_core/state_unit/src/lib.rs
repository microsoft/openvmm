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

mod quiesce;

use futures::FutureExt;
use futures::StreamExt;
use futures::future::join_all;
use futures_concurrency::stream::Merge;
use inspect::Inspect;
use inspect::InspectMut;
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
use std::collections::hash_map;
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
    /// Start asynchronous operations, completing only once startup has finished.
    ///
    /// An error may leave the unit partially started. The caller must stop it
    /// before retrying, just as for a successfully started unit.
    Start(FailableRpc<(), ()>),

    /// Stop asynchronous operations.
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

    /// Inspect state.
    Inspect(inspect::Deferred),
}

/// Trait implemented by an object that can act as a state unit.
///
/// Implementing this is optional, to be used with [`UnitBuilder::spawn`] or
/// [`StateRequest::apply`]; state units can also directly process incoming
/// [`StateRequest`]s.
#[expect(async_fn_in_trait)] // Don't need Send bounds
pub trait StateUnit: InspectMut {
    /// Start asynchronous processing, waiting for startup to finish.
    ///
    /// On error the unit may be partially started. `stop` must be valid after
    /// either success or failure, quiescing any work without resetting valid
    /// state or undoing legitimate progress. After `stop`, startup may be retried.
    async fn start(&mut self) -> anyhow::Result<()>;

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
            | StateRequest::Stop(_)
            | StateRequest::QuiesceInput(_)
            | StateRequest::ResumeInput(_)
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
            StateRequest::Start(rpc) => rpc.handle_failable(async |()| unit.start().await).await,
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
}

/// An error returned when a state unit name is already in use.
#[derive(Debug, Error)]
#[error("state unit name {0} is in use")]
pub struct NameInUse(Arc<str>);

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
            dependencies: BTreeSet::new(),
            dependents: BTreeSet::new(),
            inspect_sensitivity: inspect::SensitivityLevel::Unspecified,
        }
    }

    /// Check if state units are currently running.
    pub fn is_running(&self) -> bool {
        self.running
    }

    /// Starts any units that are individually stopped, because they were added
    /// via [`StateUnits::add`] while the VM was running.
    ///
    /// Does nothing if all units are stopped, via [`StateUnits::stop`].
    /// On failure, only units started by this attempt are stopped; previously
    /// running units and the collection's running status are unchanged.
    pub async fn start_stopped_units(&mut self) -> Result<(), StateTransitionError> {
        if self.is_running() {
            self.start().await?;
        }
        Ok(())
    }

    /// Starts all the state units.
    ///
    /// Startup errors block dependent units. After all in-flight starts finish,
    /// units attempted by this call (including partially started failures) are
    /// stopped in reverse dependency order before returning the error. Previously
    /// running units are left running. No reset or restore is performed.
    ///
    /// Communication failures retain the fatal panic policy, including during
    /// rollback; they do not establish that retrying is safe.
    pub async fn start(&mut self) -> Result<(), StateTransitionError> {
        self.restore_allowed = false;
        let stopped = self
            .inner
            .lock()
            .units
            .iter()
            .filter_map(|(&id, unit)| (unit.state == State::Stopped).then_some(id))
            .collect::<BTreeSet<_>>();
        let r = self
            .run_op(
                "start",
                None,
                State::Stopped,
                State::Starting,
                State::Running,
                StateRequest::Start,
                |_, _| Some(()),
                |unit| Some(&unit.dependencies),
                Result::is_ok,
            )
            .await;
        if let Err(error) = check("start", r) {
            let rollback = self
                .inner
                .lock()
                .units
                .keys()
                .filter(|id| stopped.contains(id))
                .copied()
                .collect::<Vec<_>>();
            self.run_op(
                "start rollback",
                Some(&rollback),
                State::Running,
                State::Stopping,
                State::Stopped,
                StateRequest::Stop,
                |_, _| Some(()),
                |unit| Some(&unit.dependents),
                |_| true,
            )
            .await;
            return Err(error);
        }
        self.running = true;
        Ok(())
    }

    /// Stops all the state units.
    pub async fn stop(&mut self) {
        assert!(self.running);
        // Stop units in reverse dependency order so that a dependency is not
        // stopped before its dependant.
        self.run_op(
            "stop",
            None,
            State::Running,
            State::Stopping,
            State::Stopped,
            StateRequest::Stop,
            |_, _| Some(()),
            |unit| Some(&unit.dependents),
            |_| true,
        )
        .await;
        self.running = false;
    }

    /// Resets all the state units.
    ///
    /// Panics if running.
    pub async fn reset(&mut self) -> Result<(), StateTransitionError> {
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
                StateRequest::Reset,
                |_, _| Some(()),
                |unit| Some(&unit.dependencies),
                |_| true,
            )
            .await;

        check("reset", r)?;
        self.restore_allowed = true;
        Ok(())
    }

    /// Saves all the state units.
    ///
    /// Panics if running.
    pub async fn save(&mut self) -> Result<Vec<SavedStateUnit>, StateTransitionError> {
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
                StateRequest::Save,
                |_, _| Some(()),
                |_| None,
                |_| true,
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
    /// Panics if running.
    pub async fn restore(
        &mut self,
        states: Vec<SavedStateUnit>,
    ) -> Result<(), StateTransitionError> {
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
                StateRequest::Restore,
                |id, _| states_by_id.remove(&id).map(|(_, blob)| blob),
                |unit| Some(&unit.dependencies),
                |_| true,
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
    /// `succeeded` determines whether dependents may proceed. Units blocked by
    /// a failed dependency remain in `old_state`; attempted units transition to
    /// `new_state` even on failure so they can be stopped during start rollback.
    async fn run_op<I: 'static, R: 'static + Send>(
        &self,
        op: &str,
        unit_ids: Option<&[u64]>,
        old_state: State,
        interim_state: State,
        new_state: State,
        request: impl Copy + FnOnce(Rpc<I, R>) -> StateRequest,
        mut input: impl FnMut(u64, &Unit) -> Option<I>,
        mut deps: impl FnMut(&Unit) -> Option<&BTreeSet<u64>>,
        succeeded: impl Copy + Fn(&R) -> bool,
    ) -> Vec<(Arc<str>, R)> {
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
                        let attempted = ready_set.wait(op, id, &deps).await;
                        let r = if attempted { fut.await } else { Ok(None) };
                        // Communication errors are handled below, retaining the
                        // existing removal/panic policy rather than blocking stop.
                        let success = attempted
                            && match &r {
                                Ok(Some(r)) => succeeded(r),
                                Ok(None) | Err(_) => true,
                            };
                        ready_set.done(id, success);
                        (name, id, r, attempted)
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

        results
            .into_iter()
            .filter_map(|(name, id, r, attempted)| {
                if let Some(unit) = inner.units.get_mut(&id) {
                    assert_eq!(unit.state, interim_state);
                    unit.state = if attempted { new_state } else { old_state };
                }
                match r {
                    Ok(Some(r)) => Some((name, r)),
                    Ok(None) => None,
                    Err(err) => {
                        // If the unit was removed during the operation, then
                        // ignore the failure. Otherwise, panic because unit
                        // failure is not recoverable. FUTURE: reconsider this
                        // position.
                        if inner.units.contains_key(&id) {
                            panic!("{:?}", err);
                        }
                        None
                    }
                }
            })
            .collect()
    }
}

impl Inner {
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
            let r = send
                .call(request, input)
                .await
                .map_err(|err| UnitRecvError { name, source: err });
            tracing::debug!(duration = ?Instant::now() - start, "device state change complete");
            r.map(Some)
        }
        .instrument(span)
        .await
    }
}

/// A builder returned by [`StateUnits::add`].
#[derive(Debug)]
#[must_use]
pub struct UnitBuilder<'a> {
    units: &'a StateUnits,
    name: Arc<str>,
    dependencies: BTreeSet<u64>,
    dependents: BTreeSet<u64>,
    inspect_sensitivity: inspect::SensitivityLevel,
}

impl UnitBuilder<'_> {
    /// Adds `handle` as a dependency of this new unit.
    ///
    /// Operations will be ordered to ensure that a dependency will stop after
    /// its dependants, and that it will reset or restore before its dependants.
    pub fn depends_on(mut self, handle: &UnitHandle) -> Self {
        self.dependencies.insert(self.handle_id(handle));
        self
    }

    /// Adds this new unit as a dependency of `handle`.
    ///
    /// Operations will be ordered to ensure that a dependency will stop after
    /// its dependants, and that it will reset or restore before its dependants.
    pub fn dependency_of(mut self, handle: &UnitHandle) -> Self {
        self.dependents.insert(self.handle_id(handle));
        self
    }

    /// Sets the sensitivity level for this unit's inspect data. Defaults to Unspecified.
    pub fn inspect_sensitivity(mut self, sensitivity: inspect::SensitivityLevel) -> Self {
        self.inspect_sensitivity = sensitivity;
        self
    }

    fn handle_id(&self, handle: &UnitHandle) -> u64 {
        // Ensure this handle is associated with this set of state units.
        assert_eq!(
            Weak::as_ptr(handle.inner.as_ref().unwrap()),
            Arc::as_ptr(&self.units.inner)
        );
        handle.id.id
    }

    /// Adds a new state unit sending requests to `send`.
    pub fn build(self, send: Sender<StateRequest>) -> Result<UnitHandle, NameInUse> {
        let id = {
            let mut inner = self.units.inner.lock();
            let id = inner.next_id;
            let entry = match inner.names.entry(self.name.clone()) {
                hash_map::Entry::Occupied(_) => return Err(NameInUse(self.name)),
                hash_map::Entry::Vacant(e) => e,
            };
            entry.insert(id);

            for &dep in &self.dependencies {
                inner.units.get_mut(&dep).unwrap().dependents.insert(id);
            }

            for &dep in &self.dependents {
                inner.units.get_mut(&dep).unwrap().dependencies.insert(id);
            }
            inner.units.insert(
                id,
                Unit {
                    name: self.name.clone(),
                    send,
                    dependencies: self.dependencies,
                    dependents: self.dependents,
                    state: State::Stopped,
                    inspect_sensitivity: self.inspect_sensitivity,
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
    ) -> Result<SpawnedUnit<Fut::Output>, NameInUse>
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
    mod quiesce;

    use super::StateTransitionErrorKind;
    use super::StateUnit;
    use super::StateUnits;
    use crate::run_unit;
    use inspect::InspectMut;
    use mesh::payload::Protobuf;
    use pal_async::DefaultDriver;
    use pal_async::async_test;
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
    struct StartupState {
        running: std::collections::BTreeSet<&'static str>,
        progress: std::collections::BTreeMap<&'static str, usize>,
        stops: Vec<&'static str>,
        fail: Option<&'static str>,
    }

    struct StartupUnit {
        name: &'static str,
        state: Arc<parking_lot::Mutex<StartupState>>,
        gate: Option<mesh::OneshotReceiver<()>>,
        entered: Option<mesh::OneshotSender<()>>,
        finished: Option<mesh::OneshotSender<()>>,
    }

    impl InspectMut for StartupUnit {
        fn inspect_mut(&mut self, req: inspect::Request<'_>) {
            req.respond();
        }
    }

    impl StateUnit for StartupUnit {
        async fn start(&mut self) -> anyhow::Result<()> {
            {
                let mut state = self.state.lock();
                assert!(state.running.insert(self.name), "already started");
                *state.progress.entry(self.name).or_default() += 1;
            }
            if let Some(entered) = self.entered.take() {
                entered.send(());
            }
            if let Some(gate) = self.gate.take() {
                gate.await.unwrap();
            }
            if let Some(finished) = self.finished.take() {
                finished.send(());
            }
            anyhow::ensure!(
                self.state.lock().fail != Some(self.name),
                "injected start failure"
            );
            Ok(())
        }

        async fn stop(&mut self) {
            let mut state = self.state.lock();
            assert!(
                state.running.remove(self.name),
                "stop without attempted start"
            );
            state.stops.push(self.name);
        }

        async fn reset(&mut self) -> anyhow::Result<()> {
            panic!("rollback must not reset");
        }

        async fn save(&mut self) -> Result<Option<SavedStateBlob>, SaveError> {
            Ok(None)
        }

        async fn restore(&mut self, _: SavedStateBlob) -> Result<(), RestoreError> {
            panic!("rollback must not restore");
        }
    }

    #[async_test]
    async fn failed_start_rolls_back_after_inflight_starts_and_retries(driver: DefaultDriver) {
        let mut units = StateUnits::new();
        let state = Arc::new(parking_lot::Mutex::new(StartupState {
            fail: Some("partial"),
            ..Default::default()
        }));
        let (release, gate) = mesh::oneshot();
        let (entered, inflight) = mesh::oneshot();
        let (finished, failed) = mesh::oneshot();
        let make_unit = |name| StartupUnit {
            name,
            state: state.clone(),
            gate: None,
            entered: None,
            finished: None,
        };
        let root = units
            .add("root")
            .spawn(&driver, |recv| run_unit(make_unit("root"), recv))
            .unwrap();
        let partial = units
            .add("partial")
            .depends_on(root.handle())
            .spawn(&driver, |recv| {
                run_unit(
                    StartupUnit {
                        finished: Some(finished),
                        ..make_unit("partial")
                    },
                    recv,
                )
            })
            .unwrap();
        let blocked = units
            .add("blocked")
            .depends_on(partial.handle())
            .spawn(&driver, |recv| run_unit(make_unit("blocked"), recv))
            .unwrap();
        let _transitive = units
            .add("transitive")
            .depends_on(blocked.handle())
            .spawn(&driver, |recv| run_unit(make_unit("transitive"), recv))
            .unwrap();
        let _independent = units
            .add("independent")
            .spawn(&driver, |recv| {
                run_unit(
                    StartupUnit {
                        gate: Some(gate),
                        entered: Some(entered),
                        ..make_unit("independent")
                    },
                    recv,
                )
            })
            .unwrap();

        let (result, ()) = futures::join!(units.start(), async {
            inflight.await.unwrap();
            failed.await.unwrap();
            assert!(
                state.lock().stops.is_empty(),
                "rollback raced an in-flight start"
            );
            release.send(());
        });
        let error = anyhow::Error::new(result.unwrap_err());
        assert!(format!("{error:#}").contains("partial"));
        assert!(format!("{error:#}").contains("injected start failure"));
        assert!(!units.is_running());
        {
            let mut state = state.lock();
            assert!(state.running.is_empty());
            assert!(!state.progress.contains_key("blocked"));
            assert!(!state.progress.contains_key("transitive"));
            assert_eq!(state.stops.len(), 3);
            assert!(
                state.stops.iter().position(|&n| n == "partial").unwrap()
                    < state.stops.iter().position(|&n| n == "root").unwrap()
            );
            state.fail = None;
        }
        assert!(
            units
                .inner
                .lock()
                .units
                .values()
                .all(|u| u.state == super::State::Stopped)
        );

        units.start().await.unwrap();
        assert!(units.is_running());
        {
            let state = state.lock();
            assert_eq!(state.running.len(), 5);
            assert_eq!(state.progress["root"], 2);
            assert_eq!(state.progress["partial"], 2);
            assert_eq!(state.progress["independent"], 2);
            assert_eq!(state.progress["blocked"], 1);
            assert_eq!(state.progress["transitive"], 1);
        }
        units.stop().await;
        assert!(state.lock().running.is_empty());
    }

    #[async_test]
    async fn failed_hot_add_leaves_previously_running_units_running(driver: DefaultDriver) {
        let mut units = StateUnits::new();
        let state = Arc::new(parking_lot::Mutex::new(StartupState::default()));
        let make_unit = |name| StartupUnit {
            name,
            state: state.clone(),
            gate: None,
            entered: None,
            finished: None,
        };
        let existing = units
            .add("existing")
            .spawn(&driver, |recv| run_unit(make_unit("existing"), recv))
            .unwrap();
        units.start().await.unwrap();
        let _added = units
            .add("added")
            .depends_on(existing.handle())
            .spawn(&driver, |recv| run_unit(make_unit("added"), recv))
            .unwrap();
        state.lock().fail = Some("added");
        assert!(units.start_stopped_units().await.is_err());
        assert!(units.is_running());
        {
            let mut state = state.lock();
            assert_eq!(
                state.running.iter().copied().collect::<Vec<_>>(),
                ["existing"]
            );
            assert_eq!(state.stops, ["added"]);
            state.fail = None;
        }
        units.start_stopped_units().await.unwrap();
        assert_eq!(state.lock().progress["existing"], 1);
        assert_eq!(state.lock().progress["added"], 2);
        units.stop().await;
    }

    #[async_test]
    async fn dropped_start_response_panics_without_rollback(driver: DefaultDriver) {
        use futures::FutureExt;
        use futures::StreamExt;
        let mut units = StateUnits::new();
        let rolled_back = Arc::new(AtomicBool::new(false));
        let cleanup = rolled_back.clone();
        let _unit = units
            .add("broken")
            .spawn(&driver, |mut recv| async move {
                let super::StateRequest::Start(rpc) = recv.next().await.unwrap() else {
                    panic!("expected start");
                };
                drop(rpc);
                if let Some(super::StateRequest::Stop(rpc)) = recv.next().await {
                    cleanup.store(true, Ordering::SeqCst);
                    rpc.complete(());
                }
            })
            .unwrap();
        assert!(
            std::panic::AssertUnwindSafe(units.start())
                .catch_unwind()
                .await
                .is_err()
        );
        assert!(!rolled_back.load(Ordering::SeqCst));
    }

    #[async_test]
    #[should_panic(expected = "UnitRecvError")]
    async fn dropped_rollback_response_is_not_retryable(driver: DefaultDriver) {
        use futures::StreamExt;
        let mut units = StateUnits::new();
        let _unit = units
            .add("broken cleanup")
            .spawn(&driver, |mut recv| async move {
                let super::StateRequest::Start(rpc) = recv.next().await.unwrap() else {
                    panic!("expected start");
                };
                rpc.handle_failable_sync(|()| anyhow::bail!("partial start"));
                let super::StateRequest::Stop(rpc) = recv.next().await.unwrap() else {
                    panic!("expected rollback stop");
                };
                drop(rpc);
                let _ = recv.next().await;
            })
            .unwrap();
        let _ = units.start().await;
    }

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
        async fn start(&mut self) -> anyhow::Result<()> {
            Ok(())
        }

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
        async fn start(&mut self) -> anyhow::Result<()> {
            Ok(())
        }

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
        async fn start(&mut self) -> anyhow::Result<()> {
            Ok(())
        }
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
        units.stop().await;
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
        units.stop().await;
        units.start().await.unwrap();

        units.stop().await;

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
        units.stop().await;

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
        units.stop().await;

        a.remove().await;
        {
            let inner = units.inner.lock();
            assert_no_dangling_edges(&inner);
            assert!(inner.units[&c.handle().id.id].dependencies.is_empty());
        }

        units.start().await.unwrap();
        units.stop().await;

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
