// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! DNS over TCP handler for consomme.
//!
//! Implements DNS TCP framing per RFC 1035 §4.2.2: each DNS message is
//! preceded by a 2-byte big-endian length prefix. This module intercepts
//! TCP connections to the gateway on port 53 and resolves queries using
//! the shared `DnsBackend`.
use super::DnsBackend;
use super::DnsFlow;
use super::DnsRequest;
use super::DnsResolver;
use super::DnsResponse;
use super::build_servfail_response;
use mesh_channel_core::Receiver;
use std::io::IoSliceMut;
use std::io::Read as _;
use std::task::Context;
use std::task::Poll;
use std::task::ready;
use thiserror::Error;

// Maximum allowed DNS message payload size over TCP. The TCP length prefix is
// a 2-byte big-endian value, so the message payload cannot exceed `u16::MAX`
// bytes without truncating the prefix. This is also a sanity check to prevent
// unbounded memory growth.
const MAX_DNS_TCP_PAYLOAD_SIZE: usize = u16::MAX as usize;
const DNS_TCP_LENGTH_PREFIX_SIZE: usize = 2;

/// Incrementally assembles one length-prefixed DNS-over-TCP frame.
#[derive(Default)]
pub(crate) struct DnsTcpFrameAssembler {
    buf: Vec<u8>,
}

impl DnsTcpFrameAssembler {
    /// Consumes bytes until one complete frame is assembled.
    pub(crate) fn ingest(&mut self, data: &[&[u8]]) -> usize {
        if self.frame().is_some() {
            return 0;
        }

        let mut consumed = 0;
        for chunk in data {
            let mut pos = 0;
            while pos < chunk.len() {
                let needed = self.bytes_needed();
                let accepted = (chunk.len() - pos).min(needed);
                self.buf.extend_from_slice(&chunk[pos..pos + accepted]);
                pos += accepted;
                consumed += accepted;

                if self.frame().is_some() {
                    return consumed;
                }
            }
        }
        consumed
    }

    pub(crate) fn frame(&self) -> Option<&[u8]> {
        let frame_len = self.frame_len()?;
        (self.buf.len() == frame_len).then_some(&self.buf)
    }

    pub(crate) fn take_frame(&mut self) -> Option<Vec<u8>> {
        self.frame()
            .is_some()
            .then(|| std::mem::take(&mut self.buf))
    }

    pub(crate) fn take_buffered(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.buf)
    }

    pub(crate) fn recycle_buffer(&mut self, mut buf: Vec<u8>) {
        buf.clear();
        self.buf = buf;
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    fn frame_len(&self) -> Option<usize> {
        let prefix: [u8; DNS_TCP_LENGTH_PREFIX_SIZE] = self
            .buf
            .get(..DNS_TCP_LENGTH_PREFIX_SIZE)?
            .try_into()
            .ok()?;
        Some(DNS_TCP_LENGTH_PREFIX_SIZE + u16::from_be_bytes(prefix) as usize)
    }

    fn bytes_needed(&self) -> usize {
        self.frame_len()
            .unwrap_or(DNS_TCP_LENGTH_PREFIX_SIZE)
            .saturating_sub(self.buf.len())
    }
}

/// Errors returned by [`DnsTcpHandler::ingest`] and [`DnsTcpHandler::poll_read`]
/// when the DNS TCP framing is invalid or the query cannot be processed.
#[derive(Debug, Error)]
pub enum DnsTcpError {
    /// The TCP length prefix specified a message size too small for a valid DNS header.
    #[error("invalid DNS TCP message length")]
    InvalidMessageLength,
    /// The query was rate-limited by the resolver backend.
    #[error("DNS TCP query rate-limited")]
    RateLimited,
    /// The DNS response exceeded the maximum allowed TCP message size.
    #[error("DNS TCP response too large")]
    ResponseTooLarge,
    /// The resolver backend dropped the query without sending a response.
    #[error("DNS TCP query cancelled")]
    QueryCancelled,
}

/// Current phase of the DNS TCP handler state machine.
enum Phase {
    /// Accumulating an incoming TCP-framed DNS request.
    Receiving,
    /// Query submitted to the backend; awaiting response.
    InFlight,
    /// Writing a TCP-framed response back to the caller.
    Responding,
}

pub struct DnsTcpHandler {
    receiver: Receiver<DnsResponse>,
    flow: DnsFlow,
    frame_assembler: DnsTcpFrameAssembler,
    /// TCP-framed response being drained to the caller.
    response_buf: Vec<u8>,
    /// Write offset into `response_buf` while draining a response to the caller.
    /// Only meaningful during [`Phase::Responding`].
    tx_offset: usize,
    phase: Phase,
    /// The guest has sent FIN; no more data will arrive.
    guest_fin: bool,
}

impl DnsTcpHandler {
    pub fn new(flow: DnsFlow) -> Self {
        let receiver = Receiver::new();
        Self {
            receiver,
            flow,
            frame_assembler: DnsTcpFrameAssembler::default(),
            response_buf: Vec::new(),
            tx_offset: 0,
            phase: Phase::Receiving,
            guest_fin: false,
        }
    }

    /// Feed data received from the guest into the handler.
    ///
    /// Consumes bytes from `data` to assemble one complete TCP-framed DNS
    /// message. When a complete message is assembled, it is submitted to the
    /// backend for resolution and no further data is accepted until the
    /// response has been fully written out by [`poll_read`].
    ///
    /// Returns the number of bytes consumed from `data`. The caller should
    /// only drain this many bytes from its receive buffer.
    ///
    /// Returns an error if the TCP framing is invalid or the query cannot be
    /// submitted, in which case the caller should reset the connection.
    ///
    pub fn ingest<B: DnsBackend>(
        &mut self,
        data: &[&[u8]],
        dns: &mut DnsResolver<B>,
    ) -> Result<usize, DnsTcpError> {
        // Don't accept data while a query is in-flight or a response is pending.
        if !matches!(self.phase, Phase::Receiving) {
            return Ok(0);
        }

        let consumed = self.frame_assembler.ingest(data);
        if let Some(frame) = self.frame_assembler.take_frame() {
            let result = self.try_submit(&frame, dns);
            self.frame_assembler.recycle_buffer(frame);
            result?;
        }
        Ok(consumed)
    }

    /// Answers one complete TCP-framed DNS message.
    ///
    /// A query matching a static record is answered locally; otherwise it is
    /// submitted to the resolver via [`DnsResolver::submit_tcp_query`].
    ///
    /// Returns an error if the framing is invalid or the query was rejected.
    fn try_submit<B: DnsBackend>(
        &mut self,
        frame: &[u8],
        dns: &mut DnsResolver<B>,
    ) -> Result<(), DnsTcpError> {
        let msg_len = frame.len() - DNS_TCP_LENGTH_PREFIX_SIZE;
        if msg_len <= super::DNS_HEADER_SIZE {
            return Err(DnsTcpError::InvalidMessageLength);
        }
        let query = &frame[DNS_TCP_LENGTH_PREFIX_SIZE..];

        // If the query matches a static record, reply with the associated response.
        if let Some(response) = dns.build_static_response(query, u16::MAX as usize) {
            tracing::trace!(
                msg_len,
                src = %self.flow.src,
                dst = %self.flow.dst,
                "dns_tcp: query answered from static records",
            );
            self.frame_response(response);
            return Ok(());
        }

        if !dns.is_available() {
            tracing::trace!(
                msg_len,
                src = %self.flow.src,
                dst = %self.flow.dst,
                "dns_tcp: no resolver backend available, returning SERVFAIL",
            );
            self.frame_response(build_servfail_response(query));
            return Ok(());
        }

        // Submit the raw DNS query (without the TCP length prefix).
        let request = DnsRequest {
            flow: self.flow.clone(),
            dns_query: query,
        };
        if !dns.submit_tcp_query(&request, self.receiver.sender()) {
            tracelimit::warn_ratelimited!(
                msg_len,
                src = %self.flow.src,
                "dns_tcp: query rate-limited, closing connection"
            );
            return Err(DnsTcpError::RateLimited);
        }
        tracing::trace!(
            msg_len,
            src = %self.flow.src,
            dst = %self.flow.dst,
            "dns_tcp: query submitted, entering in-flight",
        );
        self.phase = Phase::InFlight;
        Ok(())
    }

    /// Frame `payload` as a TCP DNS response (a 2-byte big-endian length prefix
    /// followed by the payload) and enter the responding phase.
    fn frame_response(&mut self, payload: Vec<u8>) {
        let payload_len = payload.len();
        self.response_buf.clear();
        self.response_buf.reserve(
            (DNS_TCP_LENGTH_PREFIX_SIZE + payload_len).saturating_sub(self.response_buf.capacity()),
        );
        self.response_buf
            .extend_from_slice(&(payload_len as u16).to_be_bytes());
        self.response_buf.extend(payload);
        self.tx_offset = 0;
        self.phase = Phase::Responding;
    }

    /// Poll for the next chunk of response data.
    ///
    /// Models the socket `poll_read_vectored` contract:
    /// - `Poll::Ready(Ok(n))` where `n > 0`: wrote `n` bytes of response data.
    /// - `Poll::Ready(Ok(0))`: EOF — the guest sent FIN and all responses have
    ///   been drained. The caller should close the connection.
    /// - `Poll::Ready(Err(_))`: a protocol error occurred; the caller should
    ///   reset the connection.
    /// - `Poll::Pending`: waiting for a DNS response or for [`ingest`] to
    ///   submit a new query.
    pub fn poll_read<B: DnsBackend>(
        &mut self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        dns: &mut DnsResolver<B>,
    ) -> Poll<Result<usize, DnsTcpError>> {
        match self.phase {
            Phase::InFlight => match ready!(self.receiver.poll_recv(cx)) {
                Ok(response) => {
                    dns.complete_tcp_query();
                    let payload_len = response.response_data.len();
                    tracing::trace!(
                        payload_len,
                        src = %self.flow.src,
                        "dns_tcp: response received from backend resolver",
                    );
                    if payload_len > MAX_DNS_TCP_PAYLOAD_SIZE {
                        tracelimit::warn_ratelimited!(
                            size = payload_len,
                            "dns_tcp: response exceeds maximum message size"
                        );
                        return Poll::Ready(Err(DnsTcpError::ResponseTooLarge));
                    }

                    self.frame_response(response.response_data);

                    let n = self.drain_tx(bufs);
                    return Poll::Ready(Ok(n));
                }
                Err(_) => {
                    dns.complete_tcp_query();
                    tracing::trace!(
                        src = %self.flow.src,
                        "dns_tcp: query cancelled (channel closed without response)",
                    );
                    return Poll::Ready(Err(DnsTcpError::QueryCancelled));
                }
            },
            Phase::Responding => {
                let n = self.drain_tx(bufs);
                return Poll::Ready(Ok(n));
            }
            Phase::Receiving => {}
        }

        // No in-flight query and no pending response.
        if self.guest_fin {
            Poll::Ready(Ok(0))
        } else {
            Poll::Pending
        }
    }

    /// Write as much of `response_buf[tx_offset..]` into `bufs` as possible.
    /// Clears `response_buf` when fully drained so it can be reused for the next
    /// incoming request.
    fn drain_tx(&mut self, bufs: &mut [IoSliceMut<'_>]) -> usize {
        let mut remaining = &self.response_buf[self.tx_offset..];
        let written = remaining
            .read_vectored(bufs)
            .expect("reading from a slice cannot fail");
        self.tx_offset += written;
        if self.tx_offset >= self.response_buf.len() {
            self.response_buf.clear();
            self.tx_offset = 0;
            self.phase = Phase::Receiving;
        }
        written
    }

    pub fn guest_fin(&self) -> bool {
        self.guest_fin
    }

    pub fn set_guest_fin(&mut self) {
        self.guest_fin = true;
    }

    pub fn is_in_flight(&self) -> bool {
        matches!(self.phase, Phase::InFlight)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns_resolver::DEFAULT_MAX_PENDING_DNS_REQUESTS;
    use crate::dns_resolver::DnsBackend;
    use crate::dns_resolver::DnsRequest;
    use crate::dns_resolver::DnsResponse;
    use crate::dns_resolver::StaticDnsRecord;
    use crate::dns_resolver::build_query;
    use smoltcp::wire::DnsQueryType;
    use std::sync::Arc;
    use test_with_tracing::test;

    /// A test DNS backend that echoes the query back as the response.
    struct EchoBackend;

    impl DnsBackend for EchoBackend {
        fn query(
            &self,
            request: &DnsRequest<'_>,
            response_sender: mesh_channel_core::Sender<DnsResponse>,
            _query_id: u64,
        ) {
            response_sender.send(DnsResponse {
                flow: request.flow.clone(),
                response_data: request.dns_query.to_vec(),
            });
        }
    }

    fn test_flow() -> DnsFlow {
        use smoltcp::wire::EthernetAddress;
        use std::net::SocketAddr;
        DnsFlow {
            src: SocketAddr::new([10, 0, 0, 2].into(), 12345),
            dst: SocketAddr::new([10, 0, 0, 1].into(), 53),
            gateway_mac: EthernetAddress([0x52, 0x55, 10, 0, 0, 1]),
            client_mac: EthernetAddress([0, 0, 0, 0, 1, 0]),
            transport: crate::dns_resolver::DnsTransport::Tcp,
        }
    }

    fn make_tcp_dns_message(payload: &[u8]) -> Vec<u8> {
        let len = payload.len() as u16;
        let mut msg = len.to_be_bytes().to_vec();
        msg.extend_from_slice(payload);
        msg
    }

    /// A 16-byte fake DNS query payload (>= 12-byte header minimum).
    fn sample_query() -> Vec<u8> {
        vec![
            0xAB, 0xCD, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x66,
            0x6F, 0x6F,
        ]
    }

    #[test]
    fn frame_assembler_handles_fragmented_and_coalesced_frames() {
        let first = make_tcp_dns_message(&sample_query());
        let second = make_tcp_dns_message(&[0x55; 32]);
        let mut remaining = first[1..].to_vec();
        remaining.extend_from_slice(&second);

        let mut assembler = DnsTcpFrameAssembler::default();
        assert_eq!(assembler.ingest(&[&first[..1]]), 1);
        assert!(assembler.frame().is_none());

        assert_eq!(assembler.ingest(&[&remaining]), first.len() - 1);
        assert_eq!(assembler.take_frame().as_deref(), Some(first.as_slice()));

        assert_eq!(
            assembler.ingest(&[&remaining[first.len() - 1..]]),
            second.len()
        );
        assert_eq!(assembler.take_frame().as_deref(), Some(second.as_slice()));
        assert!(assembler.is_empty());
    }

    #[test]
    fn frame_assembler_accepts_maximum_length_frame() {
        let payload = vec![0xAA; u16::MAX as usize];
        let frame = make_tcp_dns_message(&payload);
        let mut assembler = DnsTcpFrameAssembler::default();

        assert_eq!(assembler.ingest(&[&frame]), frame.len());
        assert_eq!(assembler.take_frame().as_deref(), Some(frame.as_slice()));
    }

    #[test]
    fn single_query_response() {
        let mut dns = DnsResolver::new_for_test(Arc::new(EchoBackend));
        let mut handler = DnsTcpHandler::new(test_flow());

        let query = sample_query();
        let msg = make_tcp_dns_message(&query);

        let consumed = handler.ingest(&[&msg], &mut dns).unwrap();
        assert_eq!(consumed, msg.len());

        let mut cx = Context::from_waker(std::task::Waker::noop());

        let mut buf = vec![0u8; 256];
        match handler.poll_read(&mut cx, &mut [IoSliceMut::new(&mut buf)], &mut dns) {
            Poll::Ready(Ok(n)) => {
                assert!(n > 0);
                // First 2 bytes are the TCP length prefix.
                let resp_len = u16::from_be_bytes([buf[0], buf[1]]) as usize;
                assert_eq!(resp_len, query.len());
                // Response payload should match the query (echo backend).
                assert_eq!(&buf[2..2 + resp_len], &query);
            }
            Poll::Ready(Err(e)) => panic!("unexpected error: {e}"),
            Poll::Pending => panic!("expected Ready"),
        }
    }

    #[test]
    fn response_drains_across_reused_vectored_buffers_before_eof() {
        let mut dns = DnsResolver::new_for_test(Arc::new(EchoBackend));
        let mut handler = DnsTcpHandler::new(test_flow());
        let frame = make_tcp_dns_message(&sample_query());
        assert_eq!(handler.ingest(&[&frame], &mut dns).unwrap(), frame.len());
        handler.set_guest_fin();

        let mut first = [0; 1];
        let mut second = [0; 3];
        let mut bufs = [
            IoSliceMut::new(&mut []),
            IoSliceMut::new(&mut first),
            IoSliceMut::new(&mut []),
            IoSliceMut::new(&mut second),
            IoSliceMut::new(&mut []),
        ];
        let mut cx = Context::from_waker(std::task::Waker::noop());
        for expected in frame.chunks(4) {
            match handler.poll_read(&mut cx, &mut bufs, &mut dns) {
                Poll::Ready(Ok(n)) => assert_eq!(n, expected.len()),
                other => panic!("expected response bytes, got {other:?}"),
            }
            assert_eq!(&bufs[1][..], &expected[..1]);
            assert_eq!(&bufs[3][..expected.len() - 1], &expected[1..]);
        }
        assert!(matches!(
            handler.poll_read(&mut cx, &mut bufs, &mut dns),
            Poll::Ready(Ok(0))
        ));
    }

    #[test]
    fn partial_message_buffering() {
        let mut dns = DnsResolver::new_for_test(Arc::new(EchoBackend));
        let mut handler = DnsTcpHandler::new(test_flow());

        let query = sample_query();
        let msg = make_tcp_dns_message(&query);

        // Feed just the length prefix.
        let consumed = handler.ingest(&[&msg[..2]], &mut dns).unwrap();
        assert_eq!(consumed, 2);

        let mut cx = Context::from_waker(std::task::Waker::noop());
        let mut buf = vec![0u8; 256];
        assert!(matches!(
            handler.poll_read(&mut cx, &mut [IoSliceMut::new(&mut buf)], &mut dns),
            Poll::Pending
        ));

        // Feed the rest.
        let consumed = handler.ingest(&[&msg[2..]], &mut dns).unwrap();
        assert_eq!(consumed, msg.len() - 2);

        match handler.poll_read(&mut cx, &mut [IoSliceMut::new(&mut buf)], &mut dns) {
            Poll::Ready(Ok(n)) => assert!(n > 0),
            Poll::Ready(Err(e)) => panic!("unexpected error: {e}"),
            Poll::Pending => panic!("expected Ready after completing message"),
        }
    }

    #[test]
    fn backpressure_one_at_a_time() {
        let mut dns = DnsResolver::new_for_test(Arc::new(EchoBackend));
        let mut handler = DnsTcpHandler::new(test_flow());

        let q1 = sample_query();
        let q2 = vec![
            0x00, 0x02, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x62,
            0x62, 0x62,
        ];
        let mut combined = make_tcp_dns_message(&q1);
        combined.extend(make_tcp_dns_message(&q2));

        // Only the first message should be consumed.
        let consumed = handler.ingest(&[&combined], &mut dns).unwrap();
        assert_eq!(consumed, make_tcp_dns_message(&q1).len());

        let mut cx = Context::from_waker(std::task::Waker::noop());

        // Drain the first response.
        let mut buf = vec![0u8; 256];
        match handler.poll_read(&mut cx, &mut [IoSliceMut::new(&mut buf)], &mut dns) {
            Poll::Ready(Ok(n)) => assert!(n > 0),
            Poll::Ready(Err(e)) => panic!("unexpected error: {e}"),
            Poll::Pending => panic!("expected Ready for first response"),
        }

        // Now the second message can be ingested.
        let remaining = &combined[consumed..];
        let consumed2 = handler.ingest(&[remaining], &mut dns).unwrap();
        assert_eq!(consumed2, make_tcp_dns_message(&q2).len());

        match handler.poll_read(&mut cx, &mut [IoSliceMut::new(&mut buf)], &mut dns) {
            Poll::Ready(Ok(n)) => assert!(n > 0),
            Poll::Ready(Err(e)) => panic!("unexpected error: {e}"),
            Poll::Pending => panic!("expected Ready for second response"),
        }
    }

    #[test]
    fn eof_after_fin_and_drain() {
        let mut dns = DnsResolver::new_for_test(Arc::new(EchoBackend));
        let mut handler = DnsTcpHandler::new(test_flow());

        let query = sample_query();
        handler
            .ingest(&[&make_tcp_dns_message(&query)], &mut dns)
            .unwrap();

        let mut cx = Context::from_waker(std::task::Waker::noop());

        // Drain the response.
        let mut buf = vec![0u8; 256];
        let _ = handler.poll_read(&mut cx, &mut [IoSliceMut::new(&mut buf)], &mut dns);

        handler.set_guest_fin();

        // Should now report EOF.
        assert!(matches!(
            handler.poll_read(&mut cx, &mut [IoSliceMut::new(&mut buf)], &mut dns),
            Poll::Ready(Ok(0))
        ));
    }

    #[test]
    fn protocol_error_on_invalid_length() {
        let mut dns = DnsResolver::new_for_test(Arc::new(EchoBackend));
        let mut handler = DnsTcpHandler::new(test_flow());

        // Craft a message with msg_len <= DNS_HEADER_SIZE (12).
        // Length prefix says 4 bytes, which is too small for a DNS header.
        let bad_msg = [0x00, 0x04, 0x01, 0x02, 0x03, 0x04];
        assert!(matches!(
            handler.ingest(&[&bad_msg], &mut dns),
            Err(DnsTcpError::InvalidMessageLength)
        ));
    }

    #[test]
    fn static_record_answered_over_tcp() {
        let mut dns = DnsResolver::without_backend(DEFAULT_MAX_PENDING_DNS_REQUESTS);
        let mut handler = DnsTcpHandler::new(test_flow());

        assert!(!dns.can_answer_queries());
        dns.add_static_record(StaticDnsRecord::A([10, 0, 0, 9]), "static.example")
            .unwrap();
        assert!(dns.can_answer_queries());

        let query = build_query(0x4242, "static.example", DnsQueryType::A);
        let msg = make_tcp_dns_message(&query);

        let consumed = handler.ingest(&[&msg], &mut dns).unwrap();
        assert_eq!(consumed, msg.len());

        let mut cx = Context::from_waker(std::task::Waker::noop());
        let mut buf = vec![0u8; 256];
        match handler.poll_read(&mut cx, &mut [IoSliceMut::new(&mut buf)], &mut dns) {
            Poll::Ready(Ok(n)) => {
                assert!(n > 0);
                let resp_len = u16::from_be_bytes([buf[0], buf[1]]) as usize;
                // Transaction ID preserved (first 2 bytes of the DNS message).
                assert_eq!(&buf[2..4], &[0x42, 0x42]);
                // QR bit set: this is a response.
                assert_ne!(buf[4] & 0x80, 0);
                // Exactly one answer.
                assert_eq!(u16::from_be_bytes([buf[2 + 6], buf[2 + 7]]), 1);
                // The A record RDATA appears in the response.
                assert!(
                    buf[2..2 + resp_len]
                        .array_windows::<4>()
                        .any(|w| w == &[10, 0, 0, 9])
                );
            }
            other => panic!("expected static response, got {other:?}"),
        }

        // The query was answered locally, not submitted to the backend.
        assert!(!handler.is_in_flight());
    }

    #[test]
    fn static_aaaa_query_answered_over_tcp_without_data() {
        let mut dns = DnsResolver::new_for_test(Arc::new(EchoBackend));
        let mut handler = DnsTcpHandler::new(test_flow());
        dns.add_static_record(StaticDnsRecord::A([10, 0, 0, 9]), "static.example")
            .unwrap();

        let query = build_query(0x4242, "static.example", DnsQueryType::Aaaa);
        let msg = make_tcp_dns_message(&query);
        assert_eq!(handler.ingest(&[&msg], &mut dns).unwrap(), msg.len());
        assert!(!handler.is_in_flight());

        let mut cx = Context::from_waker(std::task::Waker::noop());
        let mut buf = vec![0u8; 256];
        match handler.poll_read(&mut cx, &mut [IoSliceMut::new(&mut buf)], &mut dns) {
            Poll::Ready(Ok(n)) => {
                assert_eq!(n, query.len() + 2);
                assert_eq!(u16::from_be_bytes([buf[0], buf[1]]) as usize, query.len());
                let response = &buf[2..n];
                assert_eq!(&response[..2], &query[..2]);
                assert_eq!(&response[2..4], &[0x85, 0x80]);
                assert_eq!(&response[4..6], &[0, 1]);
                assert_eq!(&response[6..12], &[0; 6]);
                assert_eq!(&response[12..], &query[12..]);
            }
            other => panic!("expected empty NOERROR response, got {other:?}"),
        }
    }

    #[test]
    fn static_miss_falls_through_to_resolver() {
        let mut dns = DnsResolver::new_for_test(Arc::new(EchoBackend));
        let mut handler = DnsTcpHandler::new(test_flow());

        dns.add_static_record(StaticDnsRecord::A([10, 0, 0, 9]), "static.example")
            .unwrap();

        // Query for a name with no matching static record.
        let query = build_query(0x0001, "other.example", DnsQueryType::A);
        let msg = make_tcp_dns_message(&query);

        let consumed = handler.ingest(&[&msg], &mut dns).unwrap();
        assert_eq!(consumed, msg.len());

        let mut cx = Context::from_waker(std::task::Waker::noop());
        let mut buf = vec![0u8; 256];
        match handler.poll_read(&mut cx, &mut [IoSliceMut::new(&mut buf)], &mut dns) {
            Poll::Ready(Ok(n)) => {
                assert!(n > 0);
                let resp_len = u16::from_be_bytes([buf[0], buf[1]]) as usize;
                // Echo backend returns the query bytes as the response.
                assert_eq!(&buf[2..2 + resp_len], &query[..]);
            }
            other => panic!("expected resolver response, got {other:?}"),
        }
    }

    #[test]
    fn static_miss_without_backend_returns_servfail() {
        let mut dns = DnsResolver::without_backend(DEFAULT_MAX_PENDING_DNS_REQUESTS);
        let mut handler = DnsTcpHandler::new(test_flow());

        dns.add_static_record(StaticDnsRecord::A([10, 0, 0, 9]), "static.example")
            .unwrap();

        let query = build_query(0x0001, "other.example", DnsQueryType::A);
        let msg = make_tcp_dns_message(&query);

        let consumed = handler.ingest(&[&msg], &mut dns).unwrap();
        assert_eq!(consumed, msg.len());

        let mut cx = Context::from_waker(std::task::Waker::noop());
        let mut buf = vec![0u8; 256];
        match handler.poll_read(&mut cx, &mut [IoSliceMut::new(&mut buf)], &mut dns) {
            Poll::Ready(Ok(n)) => {
                let response = build_servfail_response(&query);
                assert_eq!(n, response.len() + 2);
                assert_eq!(
                    u16::from_be_bytes([buf[0], buf[1]]) as usize,
                    response.len()
                );
                assert_eq!(&buf[2..n], &response);
            }
            other => panic!("expected SERVFAIL response, got {other:?}"),
        }
    }
}
