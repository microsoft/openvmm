// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Modules related to the mapping manager.

mod manager;
mod mappable;
mod object_cache;
mod va_mapper;

pub use manager::FileMappingMode;
pub use manager::MappingBacking;
pub use manager::MappingManager;
pub use manager::MappingManagerClient;
pub use manager::MappingManagerConfig;
pub use manager::MappingParams;
pub use manager::MemoryPolicy;
pub use mappable::Mappable;
pub use va_mapper::VaMapper;
pub use va_mapper::VaMapperError;
