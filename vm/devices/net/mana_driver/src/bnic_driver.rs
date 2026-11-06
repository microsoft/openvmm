// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Interface to BNIC (Basic NIC) MANA commands.

use crate::gdma_driver::GdmaDriver;
use crate::mana::ResourceArena;
use crate::resources::Resource;
use gdma_defs::GdmaDevId;
use gdma_defs::GdmaQueryMaxResourcesResp;
use gdma_defs::GdmaQueueType;
use gdma_defs::GdmaReqHdr;
use gdma_defs::bnic::MANA_QUERY_DEV_CONFIG_REQUEST_V1;
use gdma_defs::bnic::MANA_QUERY_DEV_CONFIG_RESPONSE_V4;
use gdma_defs::bnic::MANA_VTL2_ASSIGN_SERIAL_NUMBER_REQUEST_V1;
use gdma_defs::bnic::MANA_VTL2_ASSIGN_SERIAL_NUMBER_RESPONSE_V1;
use gdma_defs::bnic::MANA_VTL2_MOVE_FILTER_REQUEST_V2;
use gdma_defs::bnic::MANA_VTL2_MOVE_FILTER_RESPONSE_V1;
use gdma_defs::bnic::ManaCfgRxSteerReq;
use gdma_defs::bnic::ManaCommandCode;
use gdma_defs::bnic::ManaConfigVportReq;
use gdma_defs::bnic::ManaConfigVportResp;
use gdma_defs::bnic::ManaCreateWqobjReq;
use gdma_defs::bnic::ManaCreateWqobjResp;
use gdma_defs::bnic::ManaDestroyWqobjReq;
use gdma_defs::bnic::ManaMoveFilterVTL2PrivilegedReq;
use gdma_defs::bnic::ManaQueryDeviceCfgReq;
use gdma_defs::bnic::ManaQueryDeviceCfgResp;
use gdma_defs::bnic::ManaQueryFilterStateReq;
use gdma_defs::bnic::ManaQueryFilterStateResponse;
use gdma_defs::bnic::ManaQueryStatisticsRequest;
use gdma_defs::bnic::ManaQueryStatisticsResponse;
use gdma_defs::bnic::ManaQueryVportCfgReq;
use gdma_defs::bnic::ManaQueryVportCfgResp;
use gdma_defs::bnic::ManaSetVportSerialNo;
use gdma_defs::bnic::ManaStatisticsFlags;
use user_driver::DeviceBacking;
use zerocopy::FromBytes;
use zerocopy::FromZeros;
use zerocopy::Immutable;
use zerocopy::IntoBytes;
use zerocopy::KnownLayout;

pub struct BnicDriver<'a, T: DeviceBacking> {
    gdma: &'a mut GdmaDriver<T>,
    dev_id: GdmaDevId,
}

impl<'a, T: DeviceBacking> BnicDriver<'a, T> {
    pub fn new(gdma: &'a mut GdmaDriver<T>, dev_id: GdmaDevId) -> Self {
        Self { gdma, dev_id }
    }

    #[tracing::instrument(skip(self), level = "debug", err)]
    pub async fn query_dev_config(&mut self) -> anyhow::Result<ManaQueryDeviceCfgResp> {
        let (resp, _activity_id): (ManaQueryDeviceCfgResp, u32) = self
            .gdma
            .request_version(
                ManaCommandCode::MANA_QUERY_DEV_CONFIG.0,
                MANA_QUERY_DEV_CONFIG_REQUEST_V1,
                ManaCommandCode::MANA_QUERY_DEV_CONFIG.0,
                MANA_QUERY_DEV_CONFIG_RESPONSE_V4,
                self.dev_id,
                ManaQueryDeviceCfgReq {
                    mn_drv_cap_flags1: 0,
                    mn_drv_cap_flags2: 0,
                    mn_drv_cap_flags3: 0,
                    mn_drv_cap_flags4: 0,
                    proto_major_ver: 1,
                    proto_minor_ver: 0,
                    proto_micro_ver: 0,
                    reserved: 0,
                },
            )
            .await?;
        Ok(resp)
    }

    #[tracing::instrument(skip(self), level = "debug", err)]
    pub async fn config_vport_tx(
        &mut self,
        vport: u64,
        pdid: u32,
        doorbell_pageid: u32,
    ) -> anyhow::Result<ManaConfigVportResp> {
        let resp: ManaConfigVportResp = self
            .gdma
            .request(
                ManaCommandCode::MANA_CONFIG_VPORT_TX.0,
                self.dev_id,
                ManaConfigVportReq {
                    vport,
                    pdid,
                    doorbell_pageid,
                },
            )
            .await?;
        Ok(resp)
    }

    #[tracing::instrument(skip(self, arena, config), level = "debug", err)]
    pub async fn create_wq_obj(
        &mut self,
        arena: &mut ResourceArena,
        vport: u64,
        wq_type: GdmaQueueType,
        config: &WqConfig,
    ) -> anyhow::Result<ManaCreateWqobjResp> {
        let resp: ManaCreateWqobjResp = self
            .gdma
            .request(
                ManaCommandCode::MANA_CREATE_WQ_OBJ.0,
                self.dev_id,
                ManaCreateWqobjReq {
                    vport,
                    wq_type,
                    reserved: 0,
                    wq_gdma_region: config.wq_gdma_region,
                    cq_gdma_region: config.cq_gdma_region,
                    wq_size: config.wq_size,
                    cq_size: config.cq_size,
                    cq_moderation_ctx_id: config.cq_moderation_ctx_id,
                    cq_parent_qid: config.eq_id,
                },
            )
            .await?;

        // The queues take ownership of their DMA regions.
        arena.take_dma_region(config.wq_gdma_region);
        arena.take_dma_region(config.cq_gdma_region);

        arena.push(Resource::BnicQueue {
            dev_id: self.dev_id,
            wq_type,
            wq_obj: resp.wq_obj,
        });
        // The request succeeded, and WQ resources have been moved to the arena.
        // The caller should make a best-effort attempt to cleanup.
        if let Err(err) = validate_create_wq_response(&resp, wq_type, self.gdma.max_vf_resources())
        {
            tracelimit::error_ratelimited!(
                error = &err as &dyn std::error::Error,
                cq_id = resp.cq_id,
                wq_id = resp.wq_id,
                wq_obj = resp.wq_obj,
                dev_type = self.dev_id.ty.0,
                dev_instance = self.dev_id.instance,
                vport,
                wq_type = wq_type.0,
                "MANA create WQ response validation failed"
            );
            return Err(err.into());
        }
        Ok(resp)
    }

    #[tracing::instrument(skip(self), level = "debug", err)]
    pub async fn destroy_wq_obj(
        &mut self,
        wq_type: GdmaQueueType,
        wq_obj_handle: u64,
    ) -> anyhow::Result<()> {
        self.gdma
            .request(
                ManaCommandCode::MANA_DESTROY_WQ_OBJ.0,
                self.dev_id,
                ManaDestroyWqobjReq {
                    wq_type,
                    reserved: 0,
                    wq_obj_handle,
                },
            )
            .await
    }

    #[tracing::instrument(skip(self, config), level = "debug", err)]
    pub async fn config_vport_rx(
        &mut self,
        vport: u64,
        config: &RxConfig<'_>,
    ) -> anyhow::Result<()> {
        #[repr(C)]
        #[derive(IntoBytes, Immutable, KnownLayout, FromBytes)]
        struct Req {
            req: ManaCfgRxSteerReq,
            table: [u64; 128],
        }

        let mut req = Req {
            req: ManaCfgRxSteerReq {
                vport,
                num_indir_entries: config.indirection_table.map_or(0, |t| t.len() as u16),
                indir_tab_offset: (size_of::<GdmaReqHdr>() + size_of::<ManaCfgRxSteerReq>()) as u16,
                rx_enable: config.rx_enable.into(),
                rss_enable: config.rss_enable.into(),
                update_default_rxobj: config.default_rxobj.is_some().into(),
                update_hashkey: config.hash_key.is_some().into(),
                update_indir_tab: config.indirection_table.is_some().into(),
                reserved: 0,
                default_rxobj: config.default_rxobj.unwrap_or(0),
                hashkey: *config.hash_key.unwrap_or(&[0; 40]),
            },
            table: FromZeros::new_zeroed(),
        };
        if let Some(table) = config.indirection_table {
            req.table[..table.len()].copy_from_slice(table);
        }

        self.gdma
            .request(ManaCommandCode::MANA_CONFIG_VPORT_RX.0, self.dev_id, req)
            .await
    }

    #[tracing::instrument(skip(self), level = "debug", err)]
    pub async fn query_vport_config(
        &mut self,
        vport_index: u32,
    ) -> anyhow::Result<ManaQueryVportCfgResp> {
        let resp: ManaQueryVportCfgResp = self
            .gdma
            .request(
                ManaCommandCode::MANA_QUERY_VPORT_CONFIG.0,
                self.dev_id,
                ManaQueryVportCfgReq { vport_index },
            )
            .await?;
        Ok(resp)
    }

    pub async fn query_stats(
        &mut self,
        requested_statistics: ManaStatisticsFlags,
    ) -> anyhow::Result<ManaQueryStatisticsResponse> {
        let resp: ManaQueryStatisticsResponse = self
            .gdma
            .request(
                ManaCommandCode::MANA_QUERY_STATS.0,
                self.dev_id,
                ManaQueryStatisticsRequest {
                    requested_statistics,
                },
            )
            .await?;
        Ok(resp)
    }

    pub async fn query_filter_state(
        &mut self,
        vport: u64,
    ) -> anyhow::Result<ManaQueryFilterStateResponse> {
        let resp: ManaQueryFilterStateResponse = self
            .gdma
            .request(
                ManaCommandCode::MANA_VTL2_QUERY_FILTER_STATE.0,
                self.dev_id,
                ManaQueryFilterStateReq { vport },
            )
            .await?;
        Ok(resp)
    }

    #[tracing::instrument(skip(self), level = "debug", err)]
    pub async fn move_vport_filter(
        &mut self,
        vport: u64,
        direction_to_vtl0: u8,
    ) -> anyhow::Result<u32> {
        let ((), activity_id) = self
            .gdma
            .request_version(
                ManaCommandCode::MANA_VTL2_MOVE_FILTER.0,
                MANA_VTL2_MOVE_FILTER_REQUEST_V2,
                ManaCommandCode::MANA_VTL2_MOVE_FILTER.0,
                MANA_VTL2_MOVE_FILTER_RESPONSE_V1,
                self.dev_id,
                ManaMoveFilterVTL2PrivilegedReq {
                    vport,
                    direction_to_vtl0,
                    reserved: [0, 0, 0],
                    reserved2: 0,
                },
            )
            .await?;
        Ok(activity_id)
    }

    #[tracing::instrument(skip(self), level = "debug", err)]
    pub async fn set_vport_serial_no(&mut self, vport: u64, serial_no: u32) -> anyhow::Result<()> {
        let ((), _) = self
            .gdma
            .request_version(
                ManaCommandCode::MANA_VTL2_ASSIGN_SERIAL_NUMBER.0,
                MANA_VTL2_ASSIGN_SERIAL_NUMBER_REQUEST_V1,
                ManaCommandCode::MANA_VTL2_ASSIGN_SERIAL_NUMBER.0,
                MANA_VTL2_ASSIGN_SERIAL_NUMBER_RESPONSE_V1,
                self.dev_id,
                ManaSetVportSerialNo {
                    vport,
                    serial_no,
                    reserved: 0,
                },
            )
            .await?;
        Ok(())
    }
}

/// Receive configuration for a vport.
pub struct RxConfig<'a> {
    /// Enable receiving packets.
    pub rx_enable: Option<bool>,
    /// Enable RSS.
    pub rss_enable: Option<bool>,
    /// The RSS hash key to set.
    pub hash_key: Option<&'a [u8; 40]>,
    /// The default rx obj for incoming packets that cannot be hashed (I think).
    pub default_rxobj: Option<u64>,
    /// The RSS indirection table.
    pub indirection_table: Option<&'a [u64]>,
}

pub struct WqConfig {
    pub wq_gdma_region: u64,
    pub cq_gdma_region: u64,
    pub wq_size: u32,
    pub cq_size: u32,
    pub cq_moderation_ctx_id: u32,
    pub eq_id: u32,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
enum CreateWqResponseValidationError {
    #[error("MANA create WQ returned an invalid WQ object handle")]
    InvalidWqObjectHandle,
    #[error("MANA create WQ used an unsupported queue type {wq_type:?}")]
    InvalidWqType { wq_type: GdmaQueueType },
    #[error(
        "MANA create WQ returned an out-of-range queue ID, cq_id={cq_id:#x}, wq_id={wq_id:#x}, max_num_cqs={max_num_cqs:#x}, max_num_wqs={max_num_wqs:#x}"
    )]
    QueueIdOutOfRange {
        cq_id: u32,
        wq_id: u32,
        max_num_cqs: u32,
        max_num_wqs: u32,
    },
}

fn validate_create_wq_response(
    resp: &ManaCreateWqobjResp,
    wq_type: GdmaQueueType,
    max_vf_resources: &GdmaQueryMaxResourcesResp,
) -> Result<(), CreateWqResponseValidationError> {
    if resp.wq_obj == u64::MAX {
        return Err(CreateWqResponseValidationError::InvalidWqObjectHandle);
    }
    let max_num_wqs = match wq_type {
        GdmaQueueType::GDMA_SQ => max_vf_resources.max_sq,
        GdmaQueueType::GDMA_RQ => max_vf_resources.max_rq,
        _ => return Err(CreateWqResponseValidationError::InvalidWqType { wq_type }),
    };
    if resp.cq_id >= max_vf_resources.max_cq
        || resp.wq_id >= max_num_wqs
        || resp.cq_id > 0x00ff_ffff
        || resp.wq_id > 0x00ff_ffff
    {
        return Err(CreateWqResponseValidationError::QueueIdOutOfRange {
            cq_id: resp.cq_id,
            wq_id: resp.wq_id,
            max_num_cqs: max_vf_resources.max_cq,
            max_num_wqs,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use CreateWqResponseValidationError::InvalidWqObjectHandle;
    use CreateWqResponseValidationError::QueueIdOutOfRange;
    use test_with_tracing::test;

    fn check_create_wq_response(
        wq_id: u32,
        cq_id: u32,
        wq_obj: u64,
        max_num_cqs: u32,
        expected: Result<(), CreateWqResponseValidationError>,
    ) {
        let resp = ManaCreateWqobjResp {
            wq_id,
            cq_id,
            wq_obj,
        };

        let limits = GdmaQueryMaxResourcesResp {
            max_cq: max_num_cqs,
            max_sq: 1 << 24,
            max_rq: 1 << 24,
            ..GdmaQueryMaxResourcesResp::new_zeroed()
        };
        assert_eq!(
            validate_create_wq_response(&resp, GdmaQueueType::GDMA_SQ, &limits),
            expected
        );
    }

    #[test]
    fn test_create_wq_response_zero_valid() {
        check_create_wq_response(0, 0, 0, 1, Ok(()));
    }

    #[test]
    fn test_create_wq_response_max_valid() {
        check_create_wq_response(0x00ff_ffff, 0x00ff_ffff, 0, 1 << 24, Ok(()));
    }

    #[test]
    fn test_create_wq_response_first_invalid_cq() {
        check_create_wq_response(
            0,
            0x0100_0000,
            0,
            1 << 24,
            Err(QueueIdOutOfRange {
                cq_id: 0x0100_0000,
                wq_id: 0,
                max_num_cqs: 1 << 24,
                max_num_wqs: 1 << 24,
            }),
        );
    }

    #[test]
    fn test_create_wq_response_first_invalid_wq() {
        check_create_wq_response(
            0x0100_0000,
            0,
            0,
            1 << 24,
            Err(QueueIdOutOfRange {
                cq_id: 0,
                wq_id: 0x0100_0000,
                max_num_cqs: 1 << 24,
                max_num_wqs: 1 << 24,
            }),
        );
    }

    #[test]
    fn test_create_wq_response_last_valid_handle() {
        check_create_wq_response(0, 0, u64::MAX - 1, 1, Ok(()));
    }

    #[test]
    fn test_create_wq_response_invalid_handle_rejected() {
        check_create_wq_response(0, 0, u64::MAX, 1, Err(InvalidWqObjectHandle));
    }

    #[test]
    fn test_create_wq_response_last_advertised_cq_valid() {
        check_create_wq_response(0x00ff_ffff, 127, 0, 128, Ok(()));
    }

    #[test]
    fn test_create_wq_response_advertised_cq_limit_rejected() {
        check_create_wq_response(
            0,
            128,
            0,
            128,
            Err(QueueIdOutOfRange {
                cq_id: 128,
                wq_id: 0,
                max_num_cqs: 128,
                max_num_wqs: 1 << 24,
            }),
        );
    }

    #[test]
    fn test_create_wq_response_advertised_wq_limits() {
        let limits = GdmaQueryMaxResourcesResp {
            max_cq: 256,
            max_sq: 64,
            max_rq: 128,
            ..GdmaQueryMaxResourcesResp::new_zeroed()
        };
        for (wq_type, limit) in [
            (GdmaQueueType::GDMA_SQ, limits.max_sq),
            (GdmaQueueType::GDMA_RQ, limits.max_rq),
        ] {
            let mut resp = ManaCreateWqobjResp {
                wq_id: limit - 1,
                cq_id: 0,
                wq_obj: 0,
            };
            assert_eq!(validate_create_wq_response(&resp, wq_type, &limits), Ok(()));
            resp.wq_id = limit;
            assert_eq!(
                validate_create_wq_response(&resp, wq_type, &limits),
                Err(QueueIdOutOfRange {
                    cq_id: 0,
                    wq_id: limit,
                    max_num_cqs: limits.max_cq,
                    max_num_wqs: limit,
                }),
            );
        }
    }

    #[test]
    fn test_create_wq_response_invalid_queue_type_rejected() {
        let resp = ManaCreateWqobjResp {
            wq_id: 0,
            cq_id: 0,
            wq_obj: 0,
        };
        assert_eq!(
            validate_create_wq_response(
                &resp,
                GdmaQueueType::GDMA_CQ,
                &GdmaQueryMaxResourcesResp::new_zeroed(),
            ),
            Err(CreateWqResponseValidationError::InvalidWqType {
                wq_type: GdmaQueueType::GDMA_CQ,
            }),
        );
    }
}
