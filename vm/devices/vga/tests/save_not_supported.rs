// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! The VGA device has no saved state: saving it is an error, not a panic.

use framebuffer::FRAMEBUFFER_SIZE;
use framebuffer::FramebufferDevice;
use guestmem::MappableGuestMemory;
use guestmem::MappedMemoryRegion;
use guestmem::MemoryMapper;
use pal_async::DefaultDriver;
use pal_async::async_test;
use sparse_mmap::alloc_shared_memory;
use std::sync::Arc;
use vga::VgaDevice;
use vmcore::save_restore::SaveError;
use vmcore::save_restore::SaveRestore;
use vmcore::vm_task::SingleDriverBackend;
use vmcore::vm_task::VmTaskDriverSource;
use vmcore::vmtime::VmTime;
use vmcore::vmtime::VmTimeKeeper;

struct NoGuestMappings;

impl MemoryMapper for NoGuestMappings {
    fn new_region(
        &self,
        _len: usize,
        _debug_name: String,
    ) -> std::io::Result<(Box<dyn MappableGuestMemory>, Arc<dyn MappedMemoryRegion>)> {
        Err(std::io::Error::other("this test does not map guest memory"))
    }
}

#[async_test]
async fn save_reports_not_supported(driver: DefaultDriver) {
    let memory = alloc_shared_memory(FRAMEBUFFER_SIZE, "vga-save-test").unwrap();
    let (framebuffer, _access) = framebuffer::framebuffer(memory, FRAMEBUFFER_SIZE, 0).unwrap();
    let framebuffer = FramebufferDevice::new(Box::new(NoGuestMappings), framebuffer, None).unwrap();
    let vmtime = VmTimeKeeper::new(&driver, VmTime::from_100ns(0));
    let source = vmtime.builder().build(&driver).await.unwrap();
    let drivers = VmTaskDriverSource::new(SingleDriverBackend::new(driver));

    let mut device =
        VgaDevice::new(&drivers.simple(), &source, framebuffer.control(), None).unwrap();

    assert!(matches!(device.save(), Err(SaveError::NotSupported)));
}
