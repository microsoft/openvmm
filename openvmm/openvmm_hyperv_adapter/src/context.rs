// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! State of one adapter context.
//!
//! `createContext` returns an [`AdapterContext`] to the host as an opaque
//! `OpenVmmHyperVContext`. Every worker, trace, and runtime thread created
//! from the context holds a reference to it. The adapter keeps no global state
//! of its own, so once `closeContext` succeeds for every context, the host can
//! unload the DLL.

use crate::magic::HandleKind;
use crate::magic::HandleMagic;
use crate::runtime::CloseError;
use crate::runtime::RuntimeTracker;
use crate::trace::HostEtw;
use crate::trace::HostProvider;
use crate::trace::VmTrace;
use std::sync::Arc;

/// State shared by every worker created from one context.
///
/// `#[repr(C)]` keeps `magic` at offset 0 of the context handle, which is the
/// `Arc::into_raw` pointer to this struct (see `into_handle`).
#[repr(C)]
pub struct AdapterContext {
    /// Checked on each host call that takes the context handle.
    pub magic: HandleMagic,
    /// The host's ETW provider, registered for this context.
    pub etw: HostEtw,
    /// The context's runtime threads and live workers.
    pub runtime: RuntimeTracker,
}

// The magic check reads offset 0 of the handle.
const _: () = assert!(std::mem::offset_of!(AdapterContext, magic) == 0);

impl AdapterContext {
    /// Creates a context and registers the host's ETW provider for it.
    /// Returns an `Arc` because the host's handle is a reference to it.
    pub fn new(host: &HostProvider) -> Arc<Self> {
        Arc::new(Self {
            magic: HandleMagic::new(HandleKind::Context),
            etw: HostEtw::new(host),
            runtime: RuntimeTracker::default(),
        })
    }

    /// Returns a trace for events that belong to no VM. Their `VmId` is
    /// empty.
    pub fn trace(self: &Arc<Self>) -> VmTrace {
        VmTrace::new(self.clone(), String::new())
    }

    /// Joins every runtime thread of the context that has terminated.
    /// Succeeds only when the context has no workers and no threads left.
    pub fn join_stopped(&self) -> Result<(), CloseError> {
        self.runtime.join_stopped(&self.etw)
    }
}

#[cfg(test)]
pub mod tests {
    use super::AdapterContext;
    use crate::trace::VmTrace;
    use std::sync::Arc;

    /// Returns a new context that writes to the test provider.
    pub fn test_context() -> Arc<AdapterContext> {
        AdapterContext::new(&crate::trace::test_host_provider())
    }

    /// Returns a trace for `vm_id` in a new test context.
    pub fn test_trace(vm_id: &str) -> Arc<VmTrace> {
        Arc::new(VmTrace::new(test_context(), vm_id.to_owned()))
    }
}
