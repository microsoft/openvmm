// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

pub mod cmos_rtc_time_source;
pub mod fallback_mmio_device;
pub mod firmware;
pub mod framebuffer;
pub mod i440bx_host_pci_bridge;
pub mod local_clock;
pub mod netvsp;
pub mod non_volatile_store;
pub mod pm_timer_assist;
pub mod tpm;
pub mod uefi;
pub mod vga_proxy;
pub mod watchdog;

use crate::emuplat::netvsp::NetworkAdapterIndex;
use crate::servicing::EmuplatSavedState;
use parking_lot::Mutex;
use std::sync::Arc;
use vm_resource::register_static_resolvers;
use vmcore::save_restore::AsyncSaveRestore;
use vmcore::save_restore::SaveError;
use vmcore::save_restore::SaveRestore;

// These resolvers are defined in this crate and are always linked in.
register_static_resolvers! {
    tpm::resources::GetTpmRequestAkCertHelperResolver,
    tpm::resources::GetTpmLoggerResolver,
}

pub struct EmuplatServicing {
    pub rtc_local_clock: local_clock::ArcMutexUnderhillLocalClock,
    pub get_backed_adjust_gpa_range:
        Option<Arc<Mutex<i440bx_host_pci_bridge::GetBackedAdjustGpaRange>>>,
    pub netvsp_state: Vec<netvsp::RuntimeSavedState>,
    pub network_adapter_index: NetworkAdapterIndex,
}

impl EmuplatServicing {
    pub async fn flush(&mut self) -> Result<(), SaveError> {
        self.rtc_local_clock
            .flush()
            .await
            .map_err(|err| SaveError::Other(err.context("RTC skew flush failed")))
    }

    pub async fn save(&mut self) -> Result<EmuplatSavedState, SaveError> {
        self.flush().await?;
        Ok(EmuplatSavedState {
            rtc_local_clock: self.rtc_local_clock.save().await?,
            get_backed_adjust_gpa_range: {
                self.get_backed_adjust_gpa_range
                    .as_ref()
                    .map(|x| SaveRestore::save(&mut *x.lock()))
                    .transpose()?
            },
            netvsp_state: self.netvsp_state.iter().map(|x| x.into()).collect(),
            network_adapter_index: self.network_adapter_index.save(),
        })
    }
}
