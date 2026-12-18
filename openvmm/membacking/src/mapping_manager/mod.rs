// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Modules related to the mapping manager.

mod manager;
mod mappable;
mod object_cache;
mod ram_plug_state;
mod va_mapper;

pub use manager::FileMappingMode;
pub use manager::MappingBacking;
pub use manager::MappingManager;
pub use manager::MappingManagerClient;
pub use manager::MappingManagerConfig;
pub use manager::MappingParams;
pub use manager::MemoryPolicy;
pub use mappable::Mappable;
pub(crate) use ram_plug_state::RamPlugState;
pub use va_mapper::VaMapper;
pub use va_mapper::VaMapperError;
