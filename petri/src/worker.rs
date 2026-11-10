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
use openvmm_defs::rpc::PcieRemovalMode;
use openvmm_defs::rpc::PulseSaveRestoreError;
use openvmm_defs::rpc::VmRpc;
use openvmm_defs::worker::GuestRamSource;
use openvmm_defs::worker::RestoreParameters;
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
        restore: Option<RestoreParameters>,
        microvm_snapshot_boundary: Option<crate::openvmm::microvm::SnapshotBoundaryChannels>,
        restore_gate_timeout: Option<std::time::Duration>,
    ) -> anyhow::Result<(Self, mesh::Receiver<HaltReason>)> {
        let (vm_rpc, rpc_recv) = mesh::channel();
        let (notify_send, notify_recv) = mesh::channel();

        let hypervisor = crate::openvmm::microvm::choose_hypervisor(
            cfg.machine_profile,
            openvmm_helpers::hypervisor::choose_hypervisor,
            openvmm_helpers::hypervisor::microvm::choose_microvm_hypervisor,
        )?;
        let (snapshot_boundary_requests, snapshot_ready) = microvm_snapshot_boundary
            .map(|channels| (channels.requests, channels.ready))
            .unzip();
        let params = VmWorkerParameters {
            hypervisor,
            cfg,
            restore,
            guest_ram: shared_memory.map(GuestRamSource::MapShared),
            snapshot_restore_guards: None,
            snapshot_boundary_requests,
            snapshot_ready,
            restore_time: None,
            restore_ready_sink: None,
            restore_gate_timeout,
            restore_vp_count: None,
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

    pub(crate) async fn pause(&self) -> anyhow::Result<bool> {
        Ok(self.rpc.call_failable(VmRpc::Pause, ()).await?)
    }

    /// The VM worker's management RPC channel.
    pub(crate) fn rpc(&self) -> &mesh::Sender<VmRpc> {
        &self.rpc
    }

    pub(crate) async fn resume(&self) -> anyhow::Result<bool> {
        let resumed = self.rpc.call_failable(VmRpc::Resume, ()).await?;
        Ok(resumed)
    }

    pub(crate) async fn save(&self) -> anyhow::Result<mesh::payload::message::ProtobufMessage> {
        let msg = self.rpc.call_failable(VmRpc::Save, ()).await?;
        Ok(msg)
    }

    pub(crate) async fn reset(&self) -> anyhow::Result<()> {
        self.rpc.call(VmRpc::Reset, ()).await??;
        Ok(())
    }

    pub(crate) async fn resize_ram(&self, node: u32, memory_bytes: u64) -> anyhow::Result<()> {
        self.rpc
            .call_failable(VmRpc::ResizeRam, (node, memory_bytes))
            .await?;
        Ok(())
    }

    pub(crate) async fn query_memory(
        &self,
    ) -> anyhow::Result<Vec<openvmm_defs::rpc::NodeMemoryState>> {
        Ok(self.rpc.call_failable(VmRpc::QueryMemory, ()).await?)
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

    pub(crate) async fn remove_pcie_device(&self, port_name: String) -> anyhow::Result<()> {
        self.rpc
            .call_failable(
                VmRpc::RemovePcieDevice,
                (port_name, PcieRemovalMode::Legacy),
            )
            .await?;
        Ok(())
    }

    pub(crate) async fn eject_pcie_device(
        &self,
        port_name: String,
        timeout: std::time::Duration,
    ) -> anyhow::Result<()> {
        let response = self.rpc.call_failable(
            VmRpc::RemovePcieDevice,
            (port_name, PcieRemovalMode::Orderly),
        );
        mesh::CancelContext::new()
            .with_timeout(timeout)
            .until_cancelled(response)
            .await??;
        Ok(())
    }

    pub(crate) async fn force_remove_pcie_device(&self, port_name: String) -> anyhow::Result<()> {
        self.rpc
            .call_failable(
                VmRpc::RemovePcieDevice,
                (port_name, PcieRemovalMode::Surprise),
            )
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

    pub(crate) async fn inspect_update(
        &self,
        path: &str,
        value: &str,
    ) -> anyhow::Result<inspect::Value> {
        Ok(inspect::update(path, value, &self.handle).await?)
    }

    pub(crate) async fn shutdown(mut self) -> anyhow::Result<()> {
        self.handle.stop();
        self.handle.join().await?;
        Ok(())
    }
}
