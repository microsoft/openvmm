// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use crate::DropReason;
use inspect::Inspect;
use mesh_channel_core::Receiver;
use mesh_channel_core::Sender;
use smoltcp::wire::EthernetAddress;
use std::net::SocketAddr;
use std::sync::Arc;
use std::task::Context;
use std::task::Poll;

pub mod dns_tcp;
mod static_records;
#[cfg(test)]
mod tests;

pub(crate) use static_records::MAX_DNS_UDP_RESPONSE_LEN;
pub use static_records::StaticDnsRecord;
pub use static_records::StaticDnsRecordError;
use static_records::StaticDnsRecords;
#[cfg(test)]
pub(crate) use static_records::build_query;

#[cfg(unix)]
mod unix;

#[cfg(windows)]
mod windows;

cfg_select! {
    unix => {
        type PlatformDnsBackend = unix::UnixDnsResolverBackend;
    }
    windows => {
        type PlatformDnsBackend = windows::WindowsDnsResolverBackend;
    }
}

static DNS_HEADER_SIZE: usize = 12;

/// Transport protocol for a DNS query.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsTransport {
    Udp,
    Tcp,
}

#[derive(Debug, Clone)]
pub struct DnsFlow {
    pub src: SocketAddr,
    pub dst: SocketAddr,
    pub gateway_mac: EthernetAddress,
    pub client_mac: EthernetAddress,
    // Used by the glibc and Windows DNS backends. The musl resolver
    // implementation handles TCP internally, so this field is not
    // used in the musl backend.
    #[cfg_attr(target_env = "musl", expect(dead_code))]
    pub transport: DnsTransport,
}

#[derive(Debug, Clone)]
pub struct DnsRequest<'a> {
    pub flow: DnsFlow,
    pub dns_query: &'a [u8],
}

/// A queued DNS response ready to be sent to the guest.
#[derive(Debug, Clone)]
pub struct DnsResponse {
    pub flow: DnsFlow,
    pub response_data: Vec<u8>,
}

/// Backend trait for resolving DNS queries.
///
/// Both `dns_query` in [`DnsRequest`] and `response_data` in [`DnsResponse`]
/// carry **raw DNS message bytes** with no transport-layer framing (e.g. no
/// TCP 2-byte length prefix).  Transport framing is the responsibility of the
/// caller (see [`dns_tcp::DnsTcpHandler`]).
pub(crate) trait DnsBackend: Send + Sync {
    fn query(&self, request: &DnsRequest<'_>, response_sender: Sender<DnsResponse>, query_id: u64);
}

#[derive(Inspect)]
pub struct DnsResolver<B: DnsBackend = PlatformDnsBackend> {
    #[inspect(skip)]
    backend: Option<Arc<B>>,
    #[inspect(skip)]
    static_records: StaticDnsRecords,
    /// Channel receiver for UDP DNS responses. Each call to
    /// [`Self::submit_udp_query`] sends the response back through this
    /// channel so that [`Self::poll_udp_response`] can retrieve it.
    /// The TCP path uses its own per-connection channel instead.
    #[inspect(skip)]
    udp_receiver: Receiver<DnsResponse>,
    pending_requests: usize,
    max_pending_requests: usize,
    next_query_id: u64,
}

/// Default maximum number of pending DNS requests.
pub const DEFAULT_MAX_PENDING_DNS_REQUESTS: usize = 256;

impl DnsResolver {
    /// Creates a new DNS resolver with a configurable limit on pending requests.
    ///
    /// # Arguments
    /// * `max_pending_requests` - Maximum number of concurrent pending DNS requests.
    #[cfg(windows)]
    pub fn new(max_pending_requests: usize) -> Result<Self, std::io::Error> {
        use crate::dns_resolver::windows::WindowsDnsResolverBackend;

        let udp_receiver = Receiver::new();
        Ok(Self {
            backend: Some(Arc::new(WindowsDnsResolverBackend::new()?)),
            static_records: StaticDnsRecords::default(),
            udp_receiver,
            pending_requests: 0,
            max_pending_requests,
            next_query_id: 0,
        })
    }

    /// Creates a new DNS resolver with a configurable limit on pending requests.
    ///
    /// # Arguments
    /// * `max_pending_requests` - Maximum number of concurrent pending DNS requests.
    #[cfg(unix)]
    pub fn new(max_pending_requests: usize) -> Result<Self, std::io::Error> {
        use crate::dns_resolver::unix::UnixDnsResolverBackend;

        let udp_receiver = Receiver::new();
        Ok(Self {
            backend: Some(Arc::new(UnixDnsResolverBackend::new()?)),
            static_records: StaticDnsRecords::default(),
            udp_receiver,
            pending_requests: 0,
            max_pending_requests,
            next_query_id: 0,
        })
    }

    pub(crate) fn without_backend(max_pending_requests: usize) -> Self {
        let udp_receiver = Receiver::new();
        Self {
            backend: None,
            static_records: StaticDnsRecords::default(),
            udp_receiver,
            pending_requests: 0,
            max_pending_requests,
            next_query_id: 0,
        }
    }
}

impl<B: DnsBackend> DnsResolver<B> {
    // ── Shared ───────────────────────────────────────────────────────

    pub fn is_available(&self) -> bool {
        self.backend.is_some()
    }

    /// Returns whether the resolver can answer through its backend or static records.
    pub fn can_answer_queries(&self) -> bool {
        self.is_available() || !self.static_records.is_empty()
    }

    pub(crate) fn should_intercept_static_queries(&self) -> bool {
        !self.is_available() && !self.static_records.is_empty()
    }

    pub fn add_static_record(
        &mut self,
        record: StaticDnsRecord,
        name: &str,
    ) -> Result<(), StaticDnsRecordError> {
        self.static_records.add(record, name)
    }

    pub fn build_static_response(&self, query: &[u8], max_len: usize) -> Option<Vec<u8>> {
        self.static_records.build_response(query, max_len)
    }

    /// Submit a DNS query to the backend with a caller-supplied response
    /// sender.  Returns `true` if accepted, `false` if the pending-request
    /// limit has been reached.
    fn submit_query(
        &mut self,
        request: &DnsRequest<'_>,
        response_sender: Sender<DnsResponse>,
    ) -> bool {
        if self.pending_requests < self.max_pending_requests {
            let Some(backend) = &self.backend else {
                return false;
            };
            let query_id = self.next_query_id;
            self.next_query_id += 1;
            self.pending_requests += 1;
            backend.query(request, response_sender, query_id);
            true
        } else {
            tracelimit::warn_ratelimited!(
                current = self.pending_requests,
                max = self.max_pending_requests,
                "DNS request limit reached"
            );
            false
        }
    }

    /// Validate and submit a DNS query received over UDP.
    ///
    /// Returns `Ok(None)` when the query was accepted and the response will
    /// arrive via [`Self::poll_udp_response`].  Returns `Ok(Some(response))`
    /// with a synthetic SERVFAIL when no backend is available or the
    /// pending-request limit has been reached — the caller should emit this
    /// packet immediately rather than queuing it.
    pub fn submit_udp_query(
        &mut self,
        request: &DnsRequest<'_>,
    ) -> Result<Option<DnsResponse>, DropReason> {
        if request.dns_query.len() <= DNS_HEADER_SIZE {
            return Err(DropReason::Packet(smoltcp::wire::Error));
        }

        let sender = self.udp_receiver.sender();
        if !self.submit_query(request, sender) {
            // Return a SERVFAIL directly so the caller can emit it immediately
            // without going through the async channel.
            return Ok(Some(DnsResponse {
                flow: request.flow.clone(),
                response_data: build_servfail_response(request.dns_query),
            }));
        }
        Ok(None)
    }

    /// Poll for the next completed UDP DNS response.
    ///
    /// This drains `self.udp_receiver`; it must **not** be used for TCP
    /// responses (the TCP path has its own per-connection channel).
    pub fn poll_udp_response(&mut self, cx: &mut Context<'_>) -> Poll<Option<DnsResponse>> {
        match self.udp_receiver.poll_recv(cx) {
            Poll::Ready(Ok(response)) => {
                self.pending_requests -= 1;
                Poll::Ready(Some(response))
            }
            Poll::Ready(Err(_)) | Poll::Pending => Poll::Pending,
        }
    }

    /// Submit a DNS query with a caller-supplied response sender.
    ///
    /// Returns `true` if the query was accepted, or `false` if the
    /// pending-request limit has been reached.
    ///
    /// The TCP handler calls this with its own [`Sender`] so responses
    /// arrive on the per-connection channel rather than `udp_receiver`.
    pub fn submit_tcp_query(
        &mut self,
        request: &DnsRequest<'_>,
        response_sender: Sender<DnsResponse>,
    ) -> bool {
        self.submit_query(request, response_sender)
    }

    /// Decrement the pending-request counter after a TCP response has
    /// been consumed by [`dns_tcp::DnsTcpHandler`].
    pub fn complete_tcp_query(&mut self) {
        self.pending_requests = self.pending_requests.saturating_sub(1);
    }

    /// Create a resolver with a test backend (for unit tests only).
    #[cfg(test)]
    pub(crate) fn new_for_test(backend: Arc<B>) -> Self {
        let udp_receiver = Receiver::new();
        Self {
            backend: Some(backend),
            static_records: StaticDnsRecords::default(),
            udp_receiver,
            pending_requests: 0,
            max_pending_requests: DEFAULT_MAX_PENDING_DNS_REQUESTS,
            next_query_id: 0,
        }
    }
}

/// Internal DNS request structure used by backend implementations.
#[derive(Debug)]
pub(crate) struct DnsRequestInternal {
    #[cfg_attr(not(target_os = "windows"), expect(dead_code))]
    pub query_id: u64,
    pub flow: DnsFlow,
    pub query: Vec<u8>,
    pub response_sender: Sender<DnsResponse>,
}

pub(crate) fn build_servfail_response(query: &[u8]) -> Vec<u8> {
    build_dns_error_response(query, 2)
}

#[cfg(windows)]
pub(crate) fn build_nxdomain_response(query: &[u8]) -> Vec<u8> {
    build_dns_error_response(query, 3)
}

fn build_dns_error_response(query: &[u8], rcode: u8) -> Vec<u8> {
    // We need at least the DNS header (12 bytes) to build a response
    if query.len() < DNS_HEADER_SIZE {
        // Return an empty response if the query is malformed
        return Vec::new();
    }

    let mut response = Vec::with_capacity(query.len());

    // Copy transaction ID from query (bytes 0-1)
    response.extend_from_slice(&query[0..2]);

    // Build flags: QR=1 (response), OPCODE=0, AA=0, TC=0, RD=query.RD, RA=1.
    let rd = query[2] & 0x01; // Preserve RD bit from query
    let flags_byte1 = 0x80 | rd; // QR=1, RD preserved
    let flags_byte2 = 0x80 | rcode; // RA=1, with the supplied response code.
    response.push(flags_byte1);
    response.push(flags_byte2);

    // Copy QDCOUNT from query (bytes 4-5)
    response.extend_from_slice(&query[4..6]);

    // ANCOUNT = 0, NSCOUNT = 0, ARCOUNT = 0
    response.extend_from_slice(&[0, 0, 0, 0, 0, 0]);

    // Copy only the question section (QNAME + QTYPE + QCLASS per question),
    // omitting any additional/authority records (e.g. EDNS OPT) that would be
    // inconsistent with the zeroed ARCOUNT.
    let qdcount = u16::from_be_bytes([query[4], query[5]]) as usize;
    let mut offset = DNS_HEADER_SIZE;
    for _ in 0..qdcount {
        // Skip QNAME (sequence of labels terminated by a zero-length label)
        while offset < query.len() {
            let label_len = query[offset] as usize;
            offset += 1;
            if label_len == 0 {
                break;
            }
            offset += label_len;
        }
        // Skip QTYPE (2 bytes) + QCLASS (2 bytes)
        offset += 4;
    }
    let question_end = offset.min(query.len());
    if question_end > DNS_HEADER_SIZE {
        response.extend_from_slice(&query[DNS_HEADER_SIZE..question_end]);
    }

    response
}
