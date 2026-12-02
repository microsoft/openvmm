// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Movable binder ownership across guest-coordinated thread removal/re-add.

use crate::partition::BindHvliteVp;
use crate::partition::HvlitePartition;
use anyhow::Context;
use async_trait::async_trait;
use parking_lot::Mutex;
use std::sync::Arc;
use std::thread::JoinHandle;
use virt::VpIndex;
use vmm_core::partition_unit::RunnerCanceller;
use vmm_core::partition_unit::VpRunner;
use vmm_core::partition_unit::VpThread;
use vmm_core::partition_unit::try_block_on_vp;
use vmm_core::vmotherboard_adapter::AdaptedChipset;

struct Running {
    cancel: RunnerCanceller,
    done: mesh::OneshotReceiver<()>,
    join: JoinHandle<(Box<dyn BindHvliteVp>, VpRunner)>,
}

pub(super) struct Thread {
    // The binder is Send, not Sync; VpThread requires a Sync owner.
    binder: Mutex<Option<Box<dyn BindHvliteVp>>>,
    running: Option<Running>,
    partition: Arc<dyn HvlitePartition>,
    chipset: AdaptedChipset,
    index: VpIndex,
}

impl Thread {
    pub(super) fn new(
        binder: Box<dyn BindHvliteVp>,
        partition: Arc<dyn HvlitePartition>,
        chipset: AdaptedChipset,
        index: VpIndex,
    ) -> Self {
        Self {
            binder: Mutex::new(Some(binder)),
            running: None,
            partition,
            chipset,
            index,
        }
    }

    async fn join(&mut self, idle: &mut Option<VpRunner>) -> anyhow::Result<()> {
        let running = self
            .running
            .take()
            .context("processor thread is not running")?;
        // Even a panic drops the sender; always join to release the host thread.
        let _ = running.done.await;
        let (binder, runner) = running
            .join
            .join()
            .map_err(|_| anyhow::anyhow!("processor thread panicked"))?;
        *self.binder.get_mut() = Some(binder);
        *idle = Some(runner);
        Ok(())
    }
}

#[async_trait]
impl VpThread for Thread {
    async fn start(&mut self, idle: &mut Option<VpRunner>) -> anyhow::Result<()> {
        anyhow::ensure!(self.running.is_none(), "processor thread already running");
        let binder = self
            .binder
            .get_mut()
            .take()
            .context("processor binder was lost")?;
        let runner = idle.take().expect("idle processor runner");
        let cancel = runner.canceller();
        // std::thread::spawn consumes its closure even on failure. Preserve the
        // binder and runner so a failed spawn cannot destroy the control channel.
        let transfer = Arc::new(Mutex::new(Some((binder, runner))));
        let child_transfer = transfer.clone();
        let partition = self.partition.clone();
        let chipset = self.chipset.clone();
        let index = self.index;
        let (ready, ready_recv) = mesh::oneshot();
        let (done, done_recv) = mesh::oneshot();
        let join = std::thread::Builder::new()
            .name(format!("vp-{}", index.index()))
            .spawn(move || {
                let (mut binder, mut runner) = child_transfer.lock().take().unwrap();
                {
                    match binder.bind() {
                        Ok(mut vp) => {
                            let mut ready = Some(ready);
                            let result = try_block_on_vp(partition, index, async {
                                ready.take().unwrap().send(Ok(()));
                                vp.run_cancellable(&mut runner, &chipset).await;
                            });
                            if let Err(error) = result {
                                ready.take().unwrap().send(Err(error.into()));
                            }
                        }
                        Err(error) => {
                            ready.send(Err(error));
                        }
                    }
                }
                done.send(());
                (binder, runner)
            });
        let join = match join {
            Ok(join) => join,
            Err(error) => {
                let (binder, runner) = transfer.lock().take().unwrap();
                *self.binder.get_mut() = Some(binder);
                *idle = Some(runner);
                return Err(error.into());
            }
        };
        self.running = Some(Running {
            cancel,
            done: done_recv,
            join,
        });
        match ready_recv
            .await
            .context("processor thread exited during binding")
            .and_then(|result| result)
        {
            Ok(()) => Ok(()),
            Err(error) => {
                self.join(idle).await?;
                Err(error)
            }
        }
    }

    async fn stop(&mut self, idle: &mut Option<VpRunner>) -> anyhow::Result<()> {
        self.running
            .as_mut()
            .context("processor thread is not running")?
            .cancel
            .cancel();
        self.join(idle).await
    }
}

impl Drop for Thread {
    fn drop(&mut self) {
        // Normal lifecycle always awaits stop/join. If construction aborts,
        // cancellation still lets the thread release its partition references.
        if let Some(running) = &mut self.running {
            running.cancel.cancel();
        }
    }
}
