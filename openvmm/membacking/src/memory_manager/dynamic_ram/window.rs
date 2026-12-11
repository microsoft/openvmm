// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::DynamicRamClient;
use memory_range::MemoryRange;
use vmcore::ram_control::RamControl;
use vmcore::ram_control::RamError;
use vmcore::ram_control::RamState;

impl DynamicRamClient {
    /// Binds RAM control to a window already placed and backed by the caller.
    pub fn window_control(
        &self,
        range: MemoryRange,
        block_size: u64,
    ) -> Result<impl RamControl + use<>, RamError> {
        if block_size == 0 || !block_size.is_multiple_of(self.plug_granule()) {
            return Err(RamError::InvalidRange);
        }
        let control = WindowControl {
            range,
            block_size,
            client: self.clone(),
        };
        control.validate(range.start(), range.len())?;
        Ok(control)
    }
}

struct WindowControl {
    range: MemoryRange,
    block_size: u64,
    client: DynamicRamClient,
}

impl inspect::Inspect for WindowControl {
    fn inspect(&self, req: inspect::Request<'_>) {
        req.respond()
            .field("base", self.base())
            .field("capacity", self.size())
            .field("block_size", self.block_size)
            .merge(inspect::adhoc(|req| {
                self.client.inspect_range(self.range, req)
            }));
    }
}
impl WindowControl {
    fn validate(&self, address: u64, len: u64) -> Result<(), RamError> {
        if len == 0
            || !address.is_multiple_of(self.block_size)
            || !len.is_multiple_of(self.block_size)
            || address < self.range.start()
            || address
                .checked_add(len)
                .is_none_or(|end| end > self.range.end())
        {
            return Err(RamError::InvalidRange);
        }
        Ok(())
    }
}

fn translate_error(error: super::RamError) -> RamError {
    match error {
        super::RamError::InvalidRange => RamError::InvalidRange,
        super::RamError::WrongState => RamError::WrongState,
        super::RamError::Busy => RamError::Busy,
        super::RamError::Failed(cause) => RamError::Failed(cause),
    }
}

#[async_trait::async_trait]
impl RamControl for WindowControl {
    fn base(&self) -> u64 {
        self.range.start()
    }

    fn size(&self) -> u64 {
        self.range.len()
    }
    fn block_size(&self) -> u64 {
        self.block_size
    }

    async fn plug(&self, address: u64, len: u64) -> Result<(), RamError> {
        self.validate(address, len)?;
        self.client
            .plug(address, len)
            .await
            .map_err(translate_error)
    }

    async fn unplug(&self, address: u64, len: u64) -> Result<(), RamError> {
        self.validate(address, len)?;
        self.client
            .unplug(address, len)
            .await
            .map_err(translate_error)
    }

    async fn unplug_all(&self) -> Result<(), RamError> {
        self.client
            .unplug_all(self.base(), self.size())
            .await
            .map_err(translate_error)
    }

    async fn state(&self, address: u64, len: u64) -> Result<RamState, RamError> {
        self.validate(address, len)?;
        Ok(
            match self
                .client
                .state(address, len)
                .await
                .map_err(translate_error)?
            {
                super::RamRangeState::Plugged => RamState::Plugged,
                super::RamRangeState::Unplugged => RamState::Unplugged,
                super::RamRangeState::Mixed => RamState::Mixed,
            },
        )
    }

    async fn plugged_size(&self) -> Result<u64, RamError> {
        self.client
            .plugged_size(self.base(), self.size())
            .await
            .map_err(translate_error)
    }
}

#[async_trait::async_trait]
impl vmcore::ram_control::RamRangeControl for DynamicRamClient {
    async fn plug(&self, address: u64, len: u64) -> Result<(), RamError> {
        DynamicRamClient::plug(self, address, len)
            .await
            .map_err(translate_error)
    }

    async fn unplug(&self, address: u64, len: u64) -> Result<(), RamError> {
        DynamicRamClient::unplug(self, address, len)
            .await
            .map_err(translate_error)
    }

    async fn state(&self, address: u64, len: u64) -> Result<RamState, RamError> {
        Ok(
            match DynamicRamClient::state(self, address, len)
                .await
                .map_err(translate_error)?
            {
                super::RamRangeState::Plugged => RamState::Plugged,
                super::RamRangeState::Unplugged => RamState::Unplugged,
                super::RamRangeState::Mixed => RamState::Mixed,
            },
        )
    }
}
