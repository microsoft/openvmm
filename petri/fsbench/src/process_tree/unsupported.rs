// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use pal_async::DefaultDriver;
use std::convert::Infallible;
use std::io;
use std::os::fd::OwnedFd;
use std::process::Command;
use std::process::ExitStatus;

pub(crate) struct ProcessTree {
    never: Infallible,
}

impl ProcessTree {
    pub(crate) fn spawn(
        _driver: &DefaultDriver,
        _command: &mut Command,
        _stdout: OwnedFd,
        _stderr: OwnedFd,
    ) -> anyhow::Result<Self> {
        anyhow::bail!("filesystem workloads support Linux and Windows hosts only")
    }

    pub(crate) async fn wait(&mut self) -> io::Result<()> {
        match self.never {}
    }

    pub(crate) async fn stop(&mut self, _driver: &DefaultDriver) -> io::Result<ExitStatus> {
        match self.never {}
    }
}
