// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! x86_64-specific implementation of TPM device access.

#![expect(dead_code)]

use crate::devices::tpm::TpmDevice;
use core::ops::Range;

const TPM_DEVICE_MMIO_REGION_BASE_ADDRESS: u64 = 0xfed40000;
const TPM_DEVICE_MMIO_REGION_SIZE: u64 = 0x70;

const TPM_DEVICE_IO_PORT_RANGE_BEGIN: u16 = 0x1040;
const TPM_DEVICE_IO_PORT_RANGE_END: u16 = 0x1048;

const TPM_DEVICE_IO_PORT_CONTROL_OFFSET: u16 = 0;
const TPM_DEVICE_IO_PORT_DATA_OFFSET: u16 = 4;

const TPM_DEVICE_MMIO_PORT_REGION_BASE_ADDRESS: u64 = TPM_DEVICE_MMIO_REGION_BASE_ADDRESS + 0x80;
const TPM_DEVICE_MMIO_PORT_CONTROL: u64 =
    TPM_DEVICE_MMIO_PORT_REGION_BASE_ADDRESS + TPM_DEVICE_IO_PORT_CONTROL_OFFSET as u64;
const TPM_DEVICE_MMIO_PORT_DATA: u64 =
    TPM_DEVICE_MMIO_PORT_REGION_BASE_ADDRESS + TPM_DEVICE_IO_PORT_DATA_OFFSET as u64;
const TPM_DEVICE_MMIO_PORT_REGION_SIZE: u64 = 0x8;

/// Represents a TPM device accessible via MMIO and IO ports.
/// This struct provides methods to interact with the TPM device
/// using the TpmDevice trait.
pub struct Tpm<'a> {
    command_buffer: Option<&'a mut [u8]>,
    response_buffer: Option<&'a mut [u8]>,
}

impl<'a> Tpm<'a> {
    /// Creates a new TpmDevice instance.
    pub fn new() -> Self {
        Tpm {
            command_buffer: None,
            response_buffer: None,
        }
    }

    /// Gets the command buffer's physical address range from the control area.
    pub fn get_command_buffer_range() -> Range<u64> {
        Self::get_buffer_range(0x58, 0x5c)
    }

    /// Gets the response buffer's physical address range from the control area.
    pub fn get_response_buffer_range() -> Range<u64> {
        Self::get_buffer_range(0x64, 0x68)
    }

    fn get_buffer_range(size_offset: u64, address_offset: u64) -> Range<u64> {
        let read_register = |offset| {
            // SAFETY: the offsets identify valid TPM control-area MMIO registers.
            unsafe {
                core::ptr::read_volatile(
                    (TPM_DEVICE_MMIO_REGION_BASE_ADDRESS + offset) as *const u32,
                )
            }
        };
        let size = u64::from(read_register(size_offset));
        // The command address is not aligned for a 64-bit read.
        let start = u64::from(read_register(address_offset))
            | (u64::from(read_register(address_offset + 4)) << 32);
        start..start + size
    }

    fn get_control_port(command: u32) -> u32 {
        let control_port = TPM_DEVICE_IO_PORT_RANGE_BEGIN + TPM_DEVICE_IO_PORT_CONTROL_OFFSET;
        let data_port = TPM_DEVICE_IO_PORT_RANGE_BEGIN + TPM_DEVICE_IO_PORT_DATA_OFFSET;
        unsafe {
            // SAFETY: These are the Hyper-V vTPM's control and data ports. The
            // commands that this module sends only query the device, which does
            // not affect memory.
            super::io::outl(control_port, command);
            super::io::inl(data_port)
        }
    }
}

impl<'a> TpmDevice<'a> for Tpm<'a> {
    fn set_command_buffer(&mut self, buffer: &'a mut [u8]) {
        self.command_buffer = Some(buffer);
    }

    fn set_response_buffer(&mut self, buffer: &'a mut [u8]) {
        self.response_buffer = Some(buffer);
    }

    fn get_tcg_protocol_version() -> u32 {
        Tpm::get_control_port(64)
    }

    fn get_mapped_shared_memory() -> u32 {
        let data_port = TPM_DEVICE_IO_PORT_RANGE_BEGIN + TPM_DEVICE_IO_PORT_DATA_OFFSET;
        Tpm::get_control_port(0x2);
        unsafe {
            // SAFETY: Reading the vTPM's data port does not affect memory.
            super::io::inl(data_port)
        }
    }

    fn map_shared_memory(gpa: u32) -> u32 {
        let control_port = TPM_DEVICE_IO_PORT_RANGE_BEGIN + TPM_DEVICE_IO_PORT_CONTROL_OFFSET;
        let data_port = TPM_DEVICE_IO_PORT_RANGE_BEGIN + TPM_DEVICE_IO_PORT_DATA_OFFSET;
        unsafe {
            // SAFETY: These are the vTPM's control and data ports. Note that this
            // tells the device to use `gpa` as its shared command and response
            // buffer, which it then writes when a command runs, so `gpa` must be
            // memory that nothing else uses. This safe trait method cannot
            // enforce that; its callers must.
            super::io::outl(control_port, 0x1);
            super::io::outl(data_port, gpa);
            super::io::outl(control_port, 0x2);
            super::io::inl(data_port)
        }
    }

    fn submit_command(&mut self, buffer: &[u8]) -> [u8; 4096] {
        assert!(buffer.len() <= 4096);
        self.copy_to_command_buffer(buffer);

        Self::execute_command_no_check();

        let mut response = [0; 4096];
        self.copy_from_response_buffer(&mut response);
        response
    }

    fn execute_command_no_check() {
        let command_exec_mmio_addr = TPM_DEVICE_MMIO_REGION_BASE_ADDRESS + 0x4c;
        let command_exec_mmio_ptr = command_exec_mmio_addr as *mut u32;

        // SAFETY: This is the vTPM's aligned, identity-mapped command-execute
        // MMIO register, which no Rust object occupies. The access must be
        // volatile, because the device changes the register.
        unsafe { command_exec_mmio_ptr.write_volatile(0x1) };

        // SAFETY: As above.
        while unsafe { command_exec_mmio_ptr.read_volatile() } == 0x1 {
            core::hint::spin_loop();
        }
    }

    fn copy_to_command_buffer(&mut self, buffer: &[u8]) {
        assert!(buffer.len() <= 4096);
        self.command_buffer.as_mut().unwrap()[..buffer.len()].copy_from_slice(buffer);
    }

    fn copy_from_response_buffer(&self, buffer: &mut [u8]) {
        assert!(buffer.len() <= 4096);
        buffer.copy_from_slice(&self.response_buffer.as_ref().unwrap()[..buffer.len()]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use test_with_tracing::test;

    #[test]
    fn copies_response_prefix_from_device_buffer() {
        for size in [4096, 8192] {
            let mut response_buffer = vec![0x5a; size];
            response_buffer[..4096].fill(0xa5);
            let mut tpm = Tpm::new();
            tpm.set_response_buffer(&mut response_buffer);

            let mut response = [0; 4096];
            tpm.copy_from_response_buffer(&mut response);

            assert_eq!(response, [0xa5; 4096]);
        }
    }
}
