// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Coordinator between queues and hot add/remove of namespaces.

use super::IoQueueEntrySizes;
use super::admin::AddNamespaceError;
use super::admin::AdminConfig;
use super::admin::AdminHandler;
use super::admin::AdminState;
use crate::queue::DoorbellMemory;
use crate::queue::InvalidDoorbell;
use disk_backend::Disk;
use futures::FutureExt;
use futures::StreamExt;
use futures_concurrency::future::Race;
use guestmem::GuestMemory;
use guid::Guid;
use inspect::Inspect;
use inspect::InspectMut;
use mesh::rpc::PendingRpc;
use mesh::rpc::Rpc;
use mesh::rpc::RpcSend;
use pal_async::task::Spawn;
use pal_async::task::Task;
use parking_lot::Mutex;
use parking_lot::RwLock;
use std::future::pending;
use std::sync::Arc;
use task_control::TaskControl;
use vmcore::interrupt::Interrupt;
use vmcore::vm_task::VmTaskDriver;
use vmcore::vm_task::VmTaskDriverSource;

#[derive(InspectMut)]
pub struct NvmeWorkers {
    #[inspect(skip)]
    task: Task<()>,
    #[inspect(flatten, send = "CoordinatorRequest::Inspect")]
    send: mesh::Sender<CoordinatorRequest>,
    #[inspect(skip)]
    doorbells: Arc<RwLock<DoorbellMemory>>,
    #[inspect(skip)]
    state: EnableState,
}

#[derive(Debug)]
enum EnableState {
    Disabled,
    Enabling(PendingRpc<()>),
    Enabled,
    Resetting(PendingRpc<()>),
}

impl NvmeWorkers {
    pub fn new(
        driver_source: &VmTaskDriverSource,
        mem: GuestMemory,
        interrupts: Vec<Interrupt>,
        max_sqs: u16,
        max_cqs: u16,
        qe_sizes: Arc<Mutex<IoQueueEntrySizes>>,
        subsystem_id: Guid,
    ) -> Self {
        let num_qids = 2 + max_sqs.max(max_cqs) * 2;
        let doorbells = Arc::new(RwLock::new(DoorbellMemory::new(num_qids)));
        let driver = driver_source.simple();
        let handler: AdminHandler = AdminHandler::new(
            driver.clone(),
            AdminConfig {
                driver_source: driver_source.clone(),
                mem,
                interrupts,
                doorbells: doorbells.clone(),
                subsystem_id,
                max_sqs,
                max_cqs,
                qe_sizes,
            },
        );
        let coordinator = Coordinator {
            driver: driver.clone(),
            admin: TaskControl::new(handler),
            reset: None,
            paused: false,
        };
        let (send, recv) = mesh::mpsc_channel();
        let task = driver.spawn("nvme-coord", coordinator.run(recv));
        Self {
            task,
            send,
            doorbells,
            state: EnableState::Disabled,
        }
    }

    pub fn client(&self) -> NvmeControllerClient {
        NvmeControllerClient {
            send: self.send.clone(),
        }
    }

    pub fn doorbell(&self, db_id: u16, value: u32) {
        if let Err(InvalidDoorbell) = self.doorbells.read().try_write(db_id, value) {
            tracelimit::error_ratelimited!(db_id, "write to invalid doorbell index");
        }
    }

    pub fn enable(&mut self, asq: u64, asqs: u16, acq: u64, acqs: u16) {
        if let EnableState::Disabled = self.state {
            self.state = EnableState::Enabling(self.send.call(
                CoordinatorRequest::EnableAdmin,
                EnableAdminParams {
                    asq,
                    asqs,
                    acq,
                    acqs,
                },
            ));
        } else {
            panic!("not disabled: {:?}", self.state);
        }
    }

    pub fn poll_enabled(&mut self) -> bool {
        if let EnableState::Enabling(recv) = &mut self.state {
            if recv.now_or_never().is_some() {
                self.state = EnableState::Enabled;
                true
            } else {
                false
            }
        } else {
            panic!("not enabling: {:?}", self.state)
        }
    }

    pub fn controller_reset(&mut self) {
        if let EnableState::Enabled = self.state {
            self.state =
                EnableState::Resetting(self.send.call(CoordinatorRequest::ControllerReset, ()));
        } else {
            panic!("not enabled: {:?}", self.state);
        }
    }

    pub fn poll_controller_reset(&mut self) -> bool {
        let Self {
            task: _,
            send: _,
            doorbells,
            state,
        } = self;
        if let EnableState::Resetting(recv) = state {
            if recv.now_or_never().is_some() {
                *state = EnableState::Disabled;
                doorbells.write().reset();
                true
            } else {
                false
            }
        } else {
            panic!("not resetting: {:?}", state)
        }
    }

    /// Waits for a guest-initiated enable to finish.
    pub async fn wait_enabled(&mut self) {
        let EnableState::Enabling(recv) = &mut self.state else {
            panic!("not enabling: {:?}", self.state)
        };
        recv.await.unwrap();
        self.state = EnableState::Enabled;
    }

    /// Resets the workers from whatever state they are in. Runs on a stopped
    /// device and leaves it stopped.
    ///
    /// Unlike a stop, this waits for in-flight I/O: a controller reset
    /// drains it. A controller reset that the stop paused is let run first;
    /// see `CoordinatorRequest::DeviceReset`.
    pub async fn reset(&mut self) {
        self.send.send(CoordinatorRequest::DeviceReset);
        loop {
            match &mut self.state {
                EnableState::Disabled => break,
                EnableState::Enabling(_) => self.wait_enabled().await,
                EnableState::Enabled => {
                    self.controller_reset();
                }
                EnableState::Resetting(recv) => {
                    recv.await.unwrap();
                    self.state = EnableState::Disabled;
                }
            }
        }
        self.doorbells.write().reset();
    }

    /// Suspends the worker tasks without waiting for in-flight I/O, which
    /// stays in flight and runs on after `start`. A controller reset in
    /// progress pauses too.
    pub async fn stop(&mut self) {
        self.send.call(CoordinatorRequest::Stop, ()).await.unwrap();
    }

    /// Resumes the worker tasks stopped by `stop`.
    pub fn start(&mut self) {
        self.send.send(CoordinatorRequest::Start);
    }

    pub async fn teardown(mut self) {
        self.reset().await;
        self.send.send(CoordinatorRequest::Teardown);
        self.task.await;
    }
}

/// Client for modifying the NVMe controller state at runtime.
#[derive(Debug)]
pub struct NvmeControllerClient {
    send: mesh::Sender<CoordinatorRequest>,
}

impl NvmeControllerClient {
    /// Adds a namespace.
    pub async fn add_namespace(&self, nsid: u32, disk: Disk) -> Result<(), AddNamespaceError> {
        self.send
            .call(CoordinatorRequest::AddNamespace, (nsid, disk))
            .await
            .map_err(AddNamespaceError::ControllerStopped)?
    }

    /// Removes a namespace.
    pub async fn remove_namespace(&self, nsid: u32) -> Result<bool, mesh::rpc::RpcError> {
        self.send
            .call(CoordinatorRequest::RemoveNamespace, nsid)
            .await
    }
}

#[derive(Inspect)]
struct Coordinator {
    driver: VmTaskDriver,
    #[inspect(flatten)]
    admin: TaskControl<AdminHandler, AdminState>,
    #[inspect(with = "Option::is_some")]
    reset: Option<Rpc<(), ()>>,
    /// Set by `Stop`, cleared by `Start` and `DeviceReset`. While set, a
    /// controller reset in progress makes no progress.
    paused: bool,
}

enum CoordinatorRequest {
    EnableAdmin(Rpc<EnableAdminParams, ()>),
    AddNamespace(Rpc<(u32, Disk), Result<(), AddNamespaceError>>),
    RemoveNamespace(Rpc<u32, bool>),
    Inspect(inspect::Deferred),
    ControllerReset(Rpc<(), ()>),
    Stop(Rpc<(), ()>),
    Start,
    /// A device reset is about to run on the stopped device.
    DeviceReset,
    Teardown,
}

struct EnableAdminParams {
    asq: u64,
    asqs: u16,
    acq: u64,
    acqs: u16,
}

impl Coordinator {
    async fn run(mut self, mut recv: mesh::Receiver<CoordinatorRequest>) {
        loop {
            enum Event {
                Request(Option<CoordinatorRequest>),
                ResetComplete,
            }

            // While stopped, a reset in progress waits here instead of
            // draining, so a stop never waits on the disk. `drain` can be
            // dropped and reissued, so it picks up again after `Start`.
            let controller_reset = async {
                if self.reset.is_some() && !self.paused {
                    self.admin.stop().await;
                    if let Some(state) = self.admin.state_mut() {
                        state.drain().await;
                    }
                } else {
                    pending().await
                }
            };

            let event = (
                recv.next().map(Event::Request),
                controller_reset.map(|_| Event::ResetComplete),
            )
                .race()
                .await;

            match event {
                Event::Request(Some(req)) => match req {
                    CoordinatorRequest::EnableAdmin(rpc) => rpc.handle_sync(
                        |EnableAdminParams {
                             asq,
                             asqs,
                             acq,
                             acqs,
                         }| {
                            if !self.admin.has_state() {
                                let state =
                                    AdminState::new(self.admin.task(), asq, asqs, acq, acqs);
                                self.admin.insert(&self.driver, "nvme-admin", state);
                                self.admin.start();
                            } else {
                                tracelimit::warn_ratelimited!("duplicate attempt to enable admin");
                            }
                        },
                    ),
                    CoordinatorRequest::AddNamespace(rpc) => {
                        rpc.handle(async |(nsid, disk)| {
                            let running = self.admin.stop().await;
                            let (admin, state) = self.admin.get_mut();
                            let r = admin.add_namespace(state, nsid, disk).await;
                            if running {
                                self.admin.start();
                            }
                            r
                        })
                        .await
                    }
                    CoordinatorRequest::RemoveNamespace(rpc) => {
                        rpc.handle(async |nsid| {
                            let running = self.admin.stop().await;
                            let (admin, state) = self.admin.get_mut();
                            let r = admin.remove_namespace(state, nsid).await;
                            if running {
                                self.admin.start();
                            }
                            r
                        })
                        .await
                    }
                    CoordinatorRequest::ControllerReset(rpc) => {
                        assert!(self.reset.is_none());
                        self.reset = Some(rpc);
                    }
                    CoordinatorRequest::Stop(rpc) => {
                        rpc.handle(async |()| {
                            // Stop admin first, since admin commands can
                            // restart I/O tasks. No admin handler waits on
                            // the disk (`AdminHandler::process_event`).
                            self.admin.stop().await;
                            if let Some(state) = self.admin.state_mut() {
                                state.stop_io().await;
                            }
                            self.paused = true;
                        })
                        .await
                    }
                    CoordinatorRequest::Start => {
                        assert!(!self.admin.is_running(), "start without stop");
                        self.paused = false;
                        // A pending controller reset owns the stopped tasks
                        // and discards whatever they would do, so only the
                        // reset resumes.
                        if self.reset.is_none() {
                            if let Some(state) = self.admin.state_mut() {
                                state.resume();
                            }
                            self.admin.start();
                        }
                    }
                    CoordinatorRequest::DeviceReset => {
                        // A device reset discards the controller, so a paused
                        // controller reset must finish first.
                        self.paused = false;
                    }
                    CoordinatorRequest::Inspect(req) => req.inspect(&self),
                    CoordinatorRequest::Teardown => break,
                },
                Event::Request(None) => break,
                Event::ResetComplete => {
                    if let Some(state) = self.admin.state_mut() {
                        state.stop_namespace_notifiers().await;
                        self.admin.remove();
                    }
                    self.reset.take().unwrap().complete(());
                }
            }
        }
    }
}
