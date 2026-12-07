// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Virtio console spec constants and configuration types.

/// Feature bit: console size (cols, rows) is available in config space.
pub const VIRTIO_CONSOLE_F_SIZE: u64 = 0;

/// Virtio console configuration space layout.
///
/// From the virtio spec §5.3.4:
/// - cols: u16 at offset 0
/// - rows: u16 at offset 2
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, inspect::Inspect)]
pub struct VirtioConsoleConfig {
    pub cols: u16,
    pub rows: u16,
}
