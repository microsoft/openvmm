// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Windows DNS resolver backend implementation using DnsQueryRaw API.
//!
mod api;

use super::DnsRequestInternal;
use super::build_nxdomain_response;
use super::build_servfail_response;
use crate::dns_resolver::DnsBackend;
use crate::dns_resolver::DnsFlow;
use crate::dns_resolver::DnsRequest;
use crate::dns_resolver::DnsResponse;
use mesh_channel_core::Sender;
use parking_lot::Mutex;
use slab::Slab;
use std::cell::UnsafeCell;
use std::ptr::null_mut;
use std::sync::Arc;
use windows_sys::Win32::Foundation::DNS_ERROR_INVALID_NAME_CHAR;
use windows_sys::Win32::Foundation::DNS_REQUEST_PENDING;
use windows_sys::Win32::Foundation::NO_ERROR;
use windows_sys::Win32::NetworkManagement::Dns::DNS_PROTOCOL_TCP;
use windows_sys::Win32::NetworkManagement::Dns::DNS_PROTOCOL_UDP;
use windows_sys::Win32::NetworkManagement::Dns::DNS_QUERY_NO_MULTICAST;
use windows_sys::Win32::NetworkManagement::Dns::DNS_QUERY_RAW_CANCEL;
use windows_sys::Win32::NetworkManagement::Dns::DNS_QUERY_RAW_OPTION_BEST_EFFORT_PARSE;
use windows_sys::Win32::NetworkManagement::Dns::DNS_QUERY_RAW_REQUEST;
use windows_sys::Win32::NetworkManagement::Dns::DNS_QUERY_RAW_REQUEST_0;
use windows_sys::Win32::NetworkManagement::Dns::DNS_QUERY_RAW_REQUEST_VERSION1;
use windows_sys::Win32::NetworkManagement::Dns::DNS_QUERY_RAW_RESULT;
use windows_sys::Win32::NetworkManagement::Dns::DNS_QUERY_RAW_RESULTS_VERSION1;

fn push_servfail_response(sender: &Sender<DnsResponse>, flow: &DnsFlow, query: &[u8]) {
    let response = build_servfail_response(query);
    sender.send(DnsResponse {
        flow: flow.clone(),
        response_data: response,
    });
}

fn build_dns_error_response(status: i32, query: &[u8]) -> Vec<u8> {
    if status == DNS_ERROR_INVALID_NAME_CHAR as i32 {
        build_nxdomain_response(query)
    } else {
        build_servfail_response(query)
    }
}

fn push_dns_error_response(
    sender: &Sender<DnsResponse>,
    flow: &DnsFlow,
    query: &[u8],
    status: i32,
) {
    sender.send(DnsResponse {
        flow: flow.clone(),
        response_data: build_dns_error_response(status, query),
    });
}

fn is_dns_raw_apis_supported() -> bool {
    api::is_supported::DnsQueryRaw()
        && api::is_supported::DnsCancelQueryRaw()
        && api::is_supported::DnsQueryRawResultFree()
}

struct RawCancelHandle(UnsafeCell<DNS_QUERY_RAW_CANCEL>);

impl RawCancelHandle {
    fn new() -> Self {
        Self(UnsafeCell::new(DNS_QUERY_RAW_CANCEL::default()))
    }

    fn get(&self) -> *mut DNS_QUERY_RAW_CANCEL {
        self.0.get()
    }
}

// SAFETY: Rust never reads or writes the cell after construction. The Windows
// DNS API owns all access to it and supports cancellation from another thread.
unsafe impl Sync for RawCancelHandle {}

/// Context passed to the DNS query callback.
struct RawCallbackContext {
    slab_key: usize,
    request: DnsRequestInternal,
    pending_requests: Arc<Mutex<Slab<Arc<RawCancelHandle>>>>,
}

pub struct WindowsDnsResolverBackend {
    pending_requests: Arc<Mutex<Slab<Arc<RawCancelHandle>>>>,
}

impl WindowsDnsResolverBackend {
    pub fn new() -> Result<Self, std::io::Error> {
        if !is_dns_raw_apis_supported() {
            return Err(std::io::Error::from(std::io::ErrorKind::Unsupported));
        }

        Ok(WindowsDnsResolverBackend {
            pending_requests: Arc::new(Mutex::new(Slab::new())),
        })
    }
}

impl DnsBackend for WindowsDnsResolverBackend {
    fn query(&self, request: &DnsRequest<'_>, response_sender: Sender<DnsResponse>, query_id: u64) {
        // Clone the sender for error handling
        let response_sender_clone = response_sender.clone();

        // For TCP, DnsQueryRaw expects the 2-byte TCP length prefix in the
        // query buffer. Prepend it here so that the DnsTcpHandler can remain
        // platform-agnostic and always pass raw DNS bytes.
        let wire_query = match request.flow.transport {
            super::DnsTransport::Tcp => {
                let len = request.dns_query.len() as u16;
                let mut buf = Vec::with_capacity(2 + request.dns_query.len());
                buf.extend_from_slice(&len.to_be_bytes());
                buf.extend_from_slice(request.dns_query);
                buf
            }
            super::DnsTransport::Udp => request.dns_query.to_vec(),
        };

        // Create internal request with raw DNS bytes (no TCP prefix) so that
        // SERVFAIL generation works correctly.
        let internal_request = DnsRequestInternal {
            query_id,
            flow: request.flow.clone(),
            query: request.dns_query.to_vec(),
            response_sender,
        };

        let dns_query_size = wire_query.len() as u32;
        let dns_query = wire_query.as_ptr().cast_mut();

        // Insert the cancel handle before calling DnsQueryRaw to avoid a race
        // condition where the callback fires before we can insert it. The local
        // reference keeps the allocation alive even if the callback removes the
        // slab entry while DnsQueryRaw is still running.
        let slab_key;
        let pending_count;
        let cancel_handle = Arc::new(RawCancelHandle::new());
        {
            let mut pending_reqs = self.pending_requests.lock();
            slab_key = pending_reqs.insert(cancel_handle.clone());
            pending_count = pending_reqs.len();
        }

        tracing::trace!(
            query_id,
            pending_count,
            query_len = dns_query_size,
            src = %request.flow.src,
            dst = %request.flow.dst,
            transport = ?request.flow.transport,
            "dns_windows: submitting query to DnsQueryRaw",
        );

        // Create callback context
        let context = Box::new(RawCallbackContext {
            slab_key,
            request: internal_request,
            pending_requests: self.pending_requests.clone(),
        });
        let context_ptr = Box::into_raw(context);

        // Prepare the DNS query request structure
        let dns_request = DNS_QUERY_RAW_REQUEST {
            version: DNS_QUERY_RAW_REQUEST_VERSION1,
            resultsVersion: DNS_QUERY_RAW_RESULTS_VERSION1,
            dnsQueryRawSize: dns_query_size,
            dnsQueryRaw: dns_query,
            dnsQueryName: null_mut(),
            dnsQueryType: 0,
            queryOptions: DNS_QUERY_NO_MULTICAST as u64
                | DNS_QUERY_RAW_OPTION_BEST_EFFORT_PARSE as u64,
            interfaceIndex: 0,
            queryCompletionCallback: Some(dns_query_raw_callback),
            queryContext: context_ptr.cast::<core::ffi::c_void>(),
            queryRawOptions: 0,
            customServersSize: 0,
            customServers: null_mut(),
            protocol: match request.flow.transport {
                super::DnsTransport::Tcp => DNS_PROTOCOL_TCP,
                super::DnsTransport::Udp => DNS_PROTOCOL_UDP,
            },
            Anonymous: DNS_QUERY_RAW_REQUEST_0::default(),
        };

        // SAFETY: We're calling the Windows DNS API with properly initialized structures.
        // The query buffer is valid for the duration of the call, and the callback context
        // will remain valid until the callback executes or we cancel the request.
        // Only the Windows DNS API accesses the cancel handle, and this local Arc keeps its
        // stable heap allocation alive even if the callback removes the slab entry.
        let result = unsafe { api::DnsQueryRaw(&dns_request, cancel_handle.get()) };

        if result != DNS_REQUEST_PENDING {
            // Remove the cancel handle since the callback won't fire on error.
            self.pending_requests.lock().remove(slab_key);
            tracelimit::warn_ratelimited!(
                query_id,
                src = %request.flow.src,
                dst = %request.flow.dst,
                transport = ?request.flow.transport,
                result,
                "dns_windows: DnsQueryRaw failed",
            );
            // SAFETY: The query is not pending, so the callback will never run
            // and `context_ptr` (from `Box::into_raw` above) is still owned
            // here.
            unsafe {
                let _ = Box::from_raw(context_ptr);
            }
            push_dns_error_response(
                &response_sender_clone,
                &request.flow,
                request.dns_query,
                result,
            );
        }
    }
}

impl WindowsDnsResolverBackend {
    fn cancel_all(&mut self) {
        // Cancellation is asynchronous, so leave each owning reference in the
        // slab until its callback removes it.
        let pending: Vec<_> = self
            .pending_requests
            .lock()
            .iter()
            .map(|(_, cancel_handle)| cancel_handle.clone())
            .collect();

        for cancel_handle in pending {
            // SAFETY: Slab entries only exist for queries that DnsQueryRaw
            // accepted as pending (failed submissions are removed before
            // `query` returns), so the handle was initialized by DnsQueryRaw.
            // The cloned `Arc` keeps it allocated during this call.
            let result = unsafe { api::DnsCancelQueryRaw(cancel_handle.get()) };
            if result != NO_ERROR as i32 {
                tracelimit::warn_ratelimited!(
                    "Failed to cancel DNS request: error code {}",
                    result
                );
            }
        }
    }
}

impl Drop for WindowsDnsResolverBackend {
    fn drop(&mut self) {
        self.cancel_all();
    }
}

/// Error type for DNS query result processing failures
#[derive(Debug)]
enum DnsResultError {
    NullResults,
    QueryFailed(i32),
    NoResponseData,
}

/// Process the DNS query results and extract response data if successful.
///
/// # Safety
///
/// `query_results` must be null or point to a valid `DNS_QUERY_RAW_RESULT`
/// whose `queryRawResponse` (if non-null) points to `queryRawResponseSize`
/// readable bytes, all remaining valid for the duration of the call.
unsafe fn process_dns_results(
    query_results: *const DNS_QUERY_RAW_RESULT,
) -> Result<Vec<u8>, DnsResultError> {
    // Query results could be null if the query was cancelled
    // SAFETY: The caller guarantees `query_results` is null or valid.
    let results = unsafe { query_results.as_ref().ok_or(DnsResultError::NullResults)? };

    if results.queryRawResponseSize > 0 && !results.queryRawResponse.is_null() {
        // SAFETY: The caller guarantees the non-null response buffer holds
        // `queryRawResponseSize` readable bytes.
        let response_data = unsafe {
            std::slice::from_raw_parts(
                results.queryRawResponse,
                results.queryRawResponseSize as usize,
            )
        };
        Ok(response_data.to_vec())
    } else if results.queryStatus != NO_ERROR as i32 {
        Err(DnsResultError::QueryFailed(results.queryStatus))
    } else {
        Err(DnsResultError::NoResponseData)
    }
}

/// Callback for DnsQueryRaw completion.
///
/// # Safety
///
/// Must only be called by the Windows DNS API, exactly once per query that
/// [`WindowsDnsResolverBackend::query`] submitted as pending, with that query's
/// `query_context` (an owned `Box<RawCallbackContext>` pointer) and a results
/// pointer that is null or valid until freed here.
unsafe extern "system" fn dns_query_raw_callback(
    query_context: *const core::ffi::c_void,
    query_results: *const DNS_QUERY_RAW_RESULT,
) {
    // SAFETY: Per this function's contract, `query_context` came from
    // `Box::into_raw` in `query` and ownership is reclaimed exactly once.
    let context = unsafe { Box::from_raw(query_context.cast::<RawCallbackContext>().cast_mut()) };

    let _cancel_handle = context.pending_requests.lock().remove(context.slab_key);

    tracing::trace!(
        query_id = context.request.query_id,
        src = %context.request.flow.src,
        dst = %context.request.flow.dst,
        transport = ?context.request.flow.transport,
        "dns_windows: callback fired",
    );

    // SAFETY: query_results is provided by Windows and will be freed after processing
    let response = match unsafe { process_dns_results(query_results) } {
        Ok(mut response_data) => {
            // For TCP, DnsQueryRaw returns the response with a 2-byte TCP
            // length prefix. Strip it so the DnsTcpHandler can add its own
            // framing.
            if context.request.flow.transport == super::DnsTransport::Tcp
                && response_data.len() >= 2
            {
                response_data.drain(..2);
            }
            Some(DnsResponse {
                flow: context.request.flow.clone(),
                response_data,
            })
        }
        Err(DnsResultError::QueryFailed(status)) => {
            tracelimit::warn_ratelimited!(status, "DNS query failed");
            Some(DnsResponse {
                flow: context.request.flow.clone(),
                response_data: build_dns_error_response(status, &context.request.query),
            })
        }
        Err(e) => {
            tracelimit::warn_ratelimited!(error = ?e, "DNS query failed, returning SERVFAIL");
            None
        }
    };

    match response {
        Some(resp) => context.request.response_sender.send(resp),
        None => push_servfail_response(
            &context.request.response_sender,
            &context.request.flow,
            &context.request.query,
        ),
    }

    // Free the results if they were provided
    if !query_results.is_null() {
        // SAFETY: We're calling the Windows API to free memory it allocated
        unsafe {
            api::DnsQueryRawResultFree(query_results.cast_mut());
        }
    }
}

#[cfg(test)]
mod tests;
