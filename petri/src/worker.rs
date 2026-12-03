// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use crate::OpenHclServicingFlags;
use anyhow::Context;
use get_resources::ged::GuestServicingFlags;
use mesh::rpc::RpcError;
use mesh::rpc::RpcSend;
use mesh_worker::WorkerHandle;
use mesh_worker::WorkerHost;
use openvmm_defs::config::Config;
use openvmm_defs::rpc::PulseSaveRestoreError;
use openvmm_defs::rpc::VmRpc;
use openvmm_defs::worker::GuestRamSource;
use openvmm_defs::worker::VM_WORKER;
use openvmm_defs::worker::VmWorkerParameters;
use vmm_core_defs::HaltReason;

pub(crate) struct Worker {
    handle: WorkerHandle,
    rpc: mesh::Sender<VmRpc>,
}

impl Worker {
    pub(crate) async fn launch(
        host: &WorkerHost,
        cfg: Config,
        shared_memory: Option<openvmm_defs::worker::SharedMemoryFd>,
        saved_state: Option<mesh::payload::message::ProtobufMessage>,
    ) -> anyhow::Result<(Self, mesh::Receiver<HaltReason>)> {
        let (vm_rpc, rpc_recv) = mesh::channel();
        let (notify_send, notify_recv) = mesh::channel();

        let params = VmWorkerParameters {
            hypervisor: openvmm_helpers::hypervisor::choose_hypervisor()?,
            cfg,
            saved_state,
            guest_ram: shared_memory.map(GuestRamSource::MapShared),
            rpc: rpc_recv,
            notify: notify_send,
        };
        let vm_worker = host.launch_worker(VM_WORKER, params).await?;

        Ok((
            Self {
                handle: vm_worker,
                rpc: vm_rpc,
            },
            notify_recv,
        ))
    }

    pub(crate) async fn pause(&self) -> Result<bool, RpcError> {
        self.rpc.call(VmRpc::Pause, ()).await
    }

    pub(crate) async fn resume(&self) -> Result<bool, RpcError> {
        self.rpc.call(VmRpc::Resume, ()).await
    }

    pub(crate) async fn save(&self) -> anyhow::Result<mesh::payload::message::ProtobufMessage> {
        let msg = self.rpc.call_failable(VmRpc::Save, ()).await?;
        Ok(msg)
    }

    pub(crate) async fn reset(&self) -> anyhow::Result<()> {
        self.rpc.call(VmRpc::Reset, ()).await??;
        Ok(())
    }

    pub(crate) async fn dump_state(&self, path: &std::path::Path) -> anyhow::Result<()> {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| std::path::Path::new("."));
        let tmp_file = tempfile::NamedTempFile::new_in(parent)
            .context("failed to create temp file for dump")?;
        self.rpc
            .call_failable(VmRpc::DumpState, tmp_file.as_file().try_clone()?)
            .await
            .context("failed to dump state")?;
        tmp_file.persist(path).map_err(|e| {
            anyhow::anyhow!(
                "failed to rename temp file to {}: {}",
                path.display(),
                e.error
            )
        })?;
        Ok(())
    }

    pub(crate) async fn pulse_save_restore(&self) -> Result<(), RpcError<PulseSaveRestoreError>> {
        self.rpc.call_failable(VmRpc::PulseSaveRestore, ()).await
    }

    pub(crate) async fn save_openhcl(
        &self,
        send: &mesh::Sender<get_resources::ged::GuestEmulationRequest>,
        flags: OpenHclServicingFlags,
        file: std::fs::File,
    ) -> anyhow::Result<()> {
        openvmm_helpers::underhill::save_underhill(
            &self.rpc,
            send,
            GuestServicingFlags {
                nvme_keepalive: flags.enable_nvme_keepalive,
                mana_keepalive: flags.enable_mana_keepalive,
            },
            file,
        )
        .await
    }

    pub(crate) async fn restore_openhcl(
        &self,
        send: &mesh::Sender<get_resources::ged::GuestEmulationRequest>,
    ) -> anyhow::Result<()> {
        openvmm_helpers::underhill::restore_underhill(&self.rpc, send).await
    }

    pub(crate) async fn update_command_line(&self, command_line: &str) -> anyhow::Result<()> {
        self.rpc
            .call_failable(VmRpc::UpdateCliParams, command_line.to_string())
            .await?;
        Ok(())
    }

    pub(crate) async fn add_pcie_device(
        &self,
        port_name: String,
        resource: vm_resource::Resource<vm_resource::kind::PciDeviceHandleKind>,
    ) -> anyhow::Result<()> {
        self.rpc
            .call_failable(VmRpc::AddPcieDevice, (port_name, resource))
            .await?;
        Ok(())
    }

    pub(crate) async fn remove_pcie_device(
        &self,
        port_name: String,
        orderly: bool,
    ) -> anyhow::Result<()> {
        let (ctx, _cancel) = mesh::CancelContext::new().with_cancel();
        self.rpc
            .call_failable(VmRpc::RemovePcieDevice, (ctx, port_name, orderly))
            .await?;
        Ok(())
    }

    pub(crate) async fn add_vpci_device(
        &self,
        instance_id: guid::Guid,
        resource: vm_resource::Resource<vm_resource::kind::PciDeviceHandleKind>,
    ) -> anyhow::Result<()> {
        self.rpc
            .call_failable(VmRpc::AddVpciDevice, (instance_id, resource))
            .await?;
        Ok(())
    }

    pub(crate) async fn remove_vpci_device(&self, instance_id: guid::Guid) -> anyhow::Result<()> {
        self.rpc
            .call_failable(VmRpc::RemoveVpciDevice, instance_id)
            .await?;
        Ok(())
    }

    pub(crate) async fn inspect(&self, path: &str) -> inspect::Node {
        let mut inspection = inspect::inspect(path, &self.handle);
        inspection.resolve().await;
        inspection.results()
    }

    pub(crate) async fn shutdown(mut self) -> anyhow::Result<()> {
        self.handle.stop();
        self.handle.join().await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::FutureExt;
    use futures_concurrency::future::Race;
    use pal_async::DefaultPool;
    use pal_async::timer::PolledTimer;
    use std::time::Duration;
    use test_with_tracing::test;

    fn worker_with_rpc() -> (Worker, mesh::Receiver<VmRpc>, mesh_worker::WorkerHostRunner) {
        let (host, runner) = mesh_worker::worker_host();
        let handle = host
            .start_worker(mesh_worker::WorkerId::<()>::new("test-pcie-removal"), ())
            .unwrap();
        let (rpc, recv) = mesh::channel();
        (Worker { handle, rpc }, recv, runner)
    }

    #[test]
    fn dropping_pending_pcie_removal_notifies_worker() {
        DefaultPool::run_with(async |driver| {
            let (worker, mut recv, _runner) = worker_with_rpc();
            let mut removal = Box::pin(worker.remove_pcie_device("rp0".into(), true));
            assert!(futures::poll!(&mut removal).is_pending());
            let VmRpc::RemovePcieDevice(rpc) = recv.recv().await.unwrap() else {
                panic!("expected PCIe removal");
            };
            let ((mut ctx, port_name, orderly), _response) = rpc.split();
            assert_eq!(port_name, "rp0");
            assert!(orderly);
            assert!(ctx.deadline().is_none());
            assert!(!ctx.is_cancelled());
            drop(removal);
            let mut timer = PolledTimer::new(&driver);
            let reason = (
                ctx.cancelled().map(Some),
                timer.sleep(Duration::from_secs(1)).map(|_| None),
            )
                .race()
                .await;
            assert_eq!(reason, Some(mesh::CancelReason::Cancelled));
        });
    }

    #[test]
    fn caller_timeout_cancels_pending_pcie_removal() {
        DefaultPool::run_with(async |_driver| {
            let (worker, mut recv, _runner) = worker_with_rpc();
            let result = mesh::CancelContext::new()
                .with_timeout(Duration::ZERO)
                .until_cancelled(worker.remove_pcie_device("rp0".into(), true))
                .await;
            assert_eq!(result.unwrap_err(), mesh::CancelReason::DeadlineExceeded);
            let VmRpc::RemovePcieDevice(rpc) = recv.recv().await.unwrap() else {
                panic!("expected PCIe removal");
            };
            let ((mut ctx, _, _), _response) = rpc.split();
            assert!(ctx.is_cancelled());
        });
    }

    #[test]
    fn completed_pcie_removal_returns_worker_result() {
        DefaultPool::run_with(async |_driver| {
            let (worker, mut recv, _runner) = worker_with_rpc();
            let mut removal = Box::pin(worker.remove_pcie_device("rp0".into(), true));
            assert!(futures::poll!(&mut removal).is_pending());
            let VmRpc::RemovePcieDevice(rpc) = recv.recv().await.unwrap() else {
                panic!("expected PCIe removal");
            };
            let (_, response) = rpc.split();
            response.complete(Ok(()));
            removal.await.unwrap();
        });
    }
}
