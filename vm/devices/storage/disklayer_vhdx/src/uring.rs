// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use io_uring::opcode;
use pal_async::driver::Driver;
use std::io;

pub(crate) fn is_supported(driver: &dyn Driver) -> io::Result<bool> {
    disk_file_io::configure_ring(driver)?;
    Ok(driver.io_uring_probe(opcode::Read::CODE))
}

#[cfg(test)]
mod tests {
    use super::*;
    use pal_async::DefaultPool;
    use pal_async::async_test;
    use pal_async::local;

    #[async_test]
    async fn capability_and_capacity_follow_the_current_driver() {
        let first = DefaultPool::new();
        let first = first.driver();
        let second = DefaultPool::new();
        let second = second.driver();
        local::block_with_io(|unsupported| async move {
            assert!(!is_supported(&unsupported).unwrap());
            first.io_uring_set_entries(64).unwrap();
            if !first.io_uring_probe(opcode::Read::CODE) {
                return;
            }
            assert!(is_supported(&first).unwrap());
            assert!(is_supported(&second).unwrap());
            assert_eq!(
                second.io_uring_set_entries(64).unwrap_err().kind(),
                io::ErrorKind::AlreadyExists
            );
            assert!(!is_supported(&unsupported).unwrap());
        });
    }
}
