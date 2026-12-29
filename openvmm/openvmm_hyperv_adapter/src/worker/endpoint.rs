// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! The endpoint `openvmm.exe` listens on for `vmservice` TTRPC connections.
//!
//! Everything specific to the transport lives here. Today that is an
//! `AF_UNIX` socket in the per-launch runtime directory.

use super::RPC_RETRY_INTERVAL;
use super::launch::LaunchError;
use mesh_rpc::Client;
use mesh_rpc::client::ClientBuilder;
use mesh_rpc::client::UnixDialier;
use pal_async::DefaultDriver;
use std::fmt;
use std::path::Path;
use std::path::PathBuf;

/// Longest socket path, in bytes, that fits Win32 `SOCKADDR_UN.sun_path`
/// (108 bytes including the trailing NUL).
pub(super) const MAX_AF_UNIX_PATH_BYTES: usize = 107;

const SOCKET_FILE_NAME: &str = "rpc.sock";

/// The `AF_UNIX` socket that `openvmm.exe` serves `vmservice` on.
pub(super) struct RpcEndpoint {
    socket_path: PathBuf,
}

impl RpcEndpoint {
    /// Chooses the socket path in `runtime_dir` and checks that it fits in a
    /// `SOCKADDR_UN`.
    pub(super) fn new(runtime_dir: &Path) -> Result<Self, LaunchError> {
        let socket_path = runtime_dir.join(SOCKET_FILE_NAME);
        let len = socket_path
            .to_str()
            .ok_or(LaunchError::SocketPathNotUtf8)?
            .len();
        if len > MAX_AF_UNIX_PATH_BYTES {
            return Err(LaunchError::SocketPathTooLong(len));
        }
        Ok(Self { socket_path })
    }

    /// Wraps a socket that a test server already listens on.
    #[cfg(test)]
    pub(super) fn from_socket_path(socket_path: PathBuf) -> Self {
        Self { socket_path }
    }

    /// Returns the value of `openvmm.exe`'s `--rpc` argument.
    pub(super) fn rpc_arg(&self) -> String {
        format!("path={},transport=ttrpc", self.socket_path.display())
    }

    /// Returns a client that connects to this endpoint, retrying while
    /// `openvmm.exe` starts listening.
    pub(super) fn client(&self, driver: &DefaultDriver) -> Client {
        ClientBuilder::new()
            .retry_timeout(RPC_RETRY_INTERVAL)
            .build(driver, UnixDialier::new(driver.clone(), &self.socket_path))
    }

    /// Removes the socket file. Call before removing its directory.
    pub(super) fn remove(&self) {
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

impl fmt::Display for RpcEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.socket_path.display().fmt(f)
    }
}
