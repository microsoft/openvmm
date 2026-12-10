// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::DynamicRamClient;
use memory_range::MemoryRange;
use mesh::MeshPayload;
use std::io;
use vm_resource::ResolveResource;
use vm_resource::kind::RamControlHandle;
use vm_resource::kind::RamControlHandleKind;
use vmcore::ram_control::RamControl;
use vmcore::ram_control::RamError;
use vmcore::ram_control::RamState;
use vmcore::ram_control::ResolvedRamControl;

/// Resolves device RAM ranges against the windows configured by the VM worker.
#[derive(Debug, Clone, MeshPayload)]
pub struct DynamicRamResolver {
    client: DynamicRamClient,
    windows: Vec<(MemoryRange, u64)>,
}

impl DynamicRamResolver {
    /// Creates a resolver with the advertised GPA range and block size of each device.
    pub fn new(client: DynamicRamClient, windows: Vec<(MemoryRange, u64)>) -> Self {
        Self { client, windows }
    }
}

impl ResolveResource<RamControlHandleKind, RamControlHandle> for DynamicRamResolver {
    type Output = ResolvedRamControl;
    type Error = io::Error;

    fn resolve(&self, resource: RamControlHandle, (): ()) -> Result<Self::Output, Self::Error> {
        let &(range, block_size) = self
            .windows
            .iter()
            .find(|(range, _)| range.start() == resource.base)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("no dynamic RAM window at {:#x}", resource.base),
                )
            })?;
        Ok(WindowControl {
            range,
            block_size,
            client: self.client.clone(),
        }
        .into())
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
