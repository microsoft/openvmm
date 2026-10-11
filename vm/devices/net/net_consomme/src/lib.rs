// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#![expect(missing_docs)]
#![forbid(unsafe_code)]

mod egress;
mod ingress;
pub mod resolver;

#[cfg(test)]
mod tests;

use anyhow::Context as _;
use async_trait::async_trait;
use consomme::ChecksumState;
use consomme::Consomme;
use consomme::ConsommeParams;
pub use consomme::IpVersion;
pub use consomme::StaticDnsRecord;
pub use consomme::StaticDnsRecordError;
use inspect::Inspect;
use inspect::InspectMut;
use inspect_counters::Counter;
use mesh::rpc::Rpc;
use mesh::rpc::RpcError;
use mesh::rpc::RpcSend;
use net_backend::BufferAccess;
use net_backend::L4Protocol;
use net_backend::QueueConfig;
use net_backend::RssConfig;
use net_backend::RxChecksumState;
use net_backend::RxGsoProtocol;
use net_backend::RxId;
use net_backend::RxMetadata;
use net_backend::RxOffload;
use net_backend::RxOffloadSupport;
use net_backend::TxError;
use net_backend::TxId;
use net_backend::TxOffloadSupport;
use net_backend::TxSegment;
use net_backend::quiesce::QueueQuiesce;
use net_backend::quiesce::QuiesceToken;
use net_backend_resources::consomme::ConsommeRequest;
use net_backend_resources::consomme::HostPortConfig;
use net_backend_resources::consomme::HostPortProtocol;
use net_backend_resources::consomme::PrivateNetworkIngress;
use net_backend_resources::egress::EgressPolicy;
use pal_async::driver::Driver;
use parking_lot::Mutex;
use smoltcp::wire::ETHERNET_HEADER_LEN;
use smoltcp::wire::IPV4_HEADER_LEN;
use smoltcp::wire::IPV6_HEADER_LEN;
use smoltcp::wire::TcpPacket;
use std::collections::VecDeque;
use std::net::IpAddr;
use std::net::Ipv4Addr;
use std::net::SocketAddr;
use std::net::SocketAddrV4;
use std::net::SocketAddrV6;
use std::sync::Arc;
use std::task::Context;
use std::task::Poll;
use thiserror::Error;

/// Creates and binds a socket for the given protocol, address, and port.
///
/// When `ip_addr` is `None`, binds to `0.0.0.0` (IPv4 only).
pub(crate) fn create_bound_socket(
    protocol: &IpProtocol,
    ip_addr: Option<IpAddr>,
    port: u16,
) -> std::io::Result<socket2::Socket> {
    let bind_addr: SocketAddr = match ip_addr {
        Some(IpAddr::V4(ip)) => SocketAddr::V4(SocketAddrV4::new(ip, port)),
        Some(IpAddr::V6(ip)) => SocketAddr::V6(SocketAddrV6::new(ip, port, 0, 0)),
        None => SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port)),
    };
    let (domain, is_ipv6) = match bind_addr {
        SocketAddr::V4(_) => (socket2::Domain::IPV4, false),
        SocketAddr::V6(_) => (socket2::Domain::IPV6, true),
    };
    let (sock_type, sock_protocol) = match protocol {
        IpProtocol::Tcp => (socket2::Type::STREAM, socket2::Protocol::TCP),
        IpProtocol::Udp => (socket2::Type::DGRAM, socket2::Protocol::UDP),
    };
    let socket = socket2::Socket::new(domain, sock_type, Some(sock_protocol))?;
    if is_ipv6 {
        socket.set_only_v6(true)?;
    }
    socket.bind(&bind_addr.into())?;
    Ok(socket)
}

fn socket_addr(socket: &socket2::Socket) -> Result<SocketAddr, consomme::BindError> {
    socket
        .local_addr()
        .map_err(consomme::BindError::Io)?
        .as_socket()
        .ok_or_else(|| consomme::BindError::Io(std::io::Error::other("invalid socket address")))
}

fn socket_family(socket: &socket2::Socket) -> Result<IpVersion, consomme::BindError> {
    let addr = socket_addr(socket)?;
    Ok(match addr.ip() {
        IpAddr::V4(_) => IpVersion::Ipv4,
        IpAddr::V6(_) => IpVersion::Ipv6,
    })
}

pub struct ConsommeEndpoint {
    endpoint_state: Arc<Mutex<Option<EndpointState>>>,
}

/// Configuration for a port to forward from the host to the guest.
pub struct PortForwardConfig {
    /// The protocol to forward.
    pub protocol: IpProtocol,
    /// An already-bound host socket to forward traffic from.
    pub socket: socket2::Socket,
    /// The port traffic is forwarded to on the guest.
    pub guest_port: u16,
}

struct EndpointState {
    consomme: Consomme,
    recv: Option<mesh::Receiver<ConsommeMessage>>,
    port_recv: Option<mesh::Receiver<ConsommeRequest>>,
    port_forwards: Vec<PortForwardConfig>,
    egress_policy: Option<EgressPolicy>,
    publisher: Option<ingress::ListenerPublisher>,
}

impl ConsommeEndpoint {
    pub fn new(state: ConsommeParams) -> Self {
        Self {
            endpoint_state: Arc::new(Mutex::new(Some(EndpointState {
                consomme: Consomme::new(state),
                recv: None,
                port_recv: None,
                port_forwards: Vec::new(),
                egress_policy: None,
                publisher: None,
            }))),
        }
    }

    /// Creates a new endpoint with ports to forward once the queue starts.
    pub fn new_with_ports(state: ConsommeParams, ports: Vec<PortForwardConfig>) -> Self {
        Self {
            endpoint_state: Arc::new(Mutex::new(Some(EndpointState {
                consomme: Consomme::new(state),
                recv: None,
                port_recv: None,
                port_forwards: ports,
                egress_policy: None,
                publisher: None,
            }))),
        }
    }

    pub fn new_dynamic(state: ConsommeParams) -> (Self, ConsommeControl) {
        let consomme = Consomme::new(state);
        let (send, recv) = mesh::channel();
        (
            Self {
                endpoint_state: Arc::new(Mutex::new(Some(EndpointState {
                    consomme,
                    recv: Some(recv),
                    port_recv: None,
                    port_forwards: Vec::new(),
                    egress_policy: None,
                    publisher: None,
                }))),
            },
            ConsommeControl { send },
        )
    }

    /// Creates a new endpoint with initial ports and a channel for runtime
    /// port bind/unbind requests from an external source (e.g. ttrpc server).
    pub fn new_with_port_channel(
        state: ConsommeParams,
        ports: Vec<PortForwardConfig>,
        port_recv: mesh::Receiver<ConsommeRequest>,
    ) -> Self {
        Self {
            endpoint_state: Arc::new(Mutex::new(Some(EndpointState {
                consomme: Consomme::new(state),
                recv: None,
                port_recv: Some(port_recv),
                port_forwards: ports,
                egress_policy: None,
                publisher: None,
            }))),
        }
    }

    /// Publishes the ports that the guest announces to the host's private
    /// networks, in IPv6 too when `guest_has_ipv6`. See
    /// [`net_backend_resources::ingress`].
    pub fn with_private_network_ingress(
        self,
        ingress: PrivateNetworkIngress,
        guest_has_ipv6: bool,
    ) -> Self {
        self.with_publisher(ingress::ListenerPublisher::new(ingress, guest_has_ipv6))
    }

    /// Publishes the ports that the guest announces on host loopback alone,
    /// for the host itself, in IPv6 too when `guest_has_ipv6`. See
    /// [`net_backend_resources::ingress`].
    pub fn with_host_loopback_ingress(self, guest_has_ipv6: bool) -> Self {
        self.with_publisher(ingress::ListenerPublisher::host_loopback(guest_has_ipv6))
    }

    fn with_publisher(self, publisher: ingress::ListenerPublisher) -> Self {
        self.endpoint_state
            .lock()
            .as_mut()
            .expect("a new endpoint has no active queue")
            .publisher = Some(publisher);
        self
    }
}

impl InspectMut for ConsommeEndpoint {
    fn inspect_mut(&mut self, req: inspect::Request<'_>) {
        if let Some(consomme) = &mut *self.endpoint_state.lock() {
            consomme.consomme.inspect_mut(req);
        } else {
            req.respond();
        }
    }
}

/// Provide dynamic updates during runtime.
pub struct ConsommeControl {
    send: mesh::Sender<ConsommeMessage>,
}

/// Error type returned from some dynamic update functions like bind_port.
#[derive(Debug, Error)]
pub enum ConsommeMessageError {
    /// Communication error with running instance.
    #[error("communication error")]
    Mesh(RpcError),
    /// Error executing request on current network instance.
    #[error("bind error")]
    Bind(consomme::BindError),
    /// Error adding a static DNS record.
    #[error("dns record error: {0}")]
    DnsRecord(#[source] StaticDnsRecordError),
    /// The subnet's virtual address pool is exhausted, so no virtual address
    /// could be allocated.
    #[error("virtual address pool exhausted")]
    VirtualAddressPoolExhausted,
}

/// Callback to modify network state dynamically.
pub type ConsommeParamsUpdateFn = Box<dyn Fn(&mut ConsommeParams) + Send>;

#[derive(Debug, Clone, Copy)]
pub enum IpProtocol {
    Tcp,
    Udp,
}

impl From<HostPortProtocol> for IpProtocol {
    fn from(p: HostPortProtocol) -> Self {
        match p {
            HostPortProtocol::Tcp => IpProtocol::Tcp,
            HostPortProtocol::Udp => IpProtocol::Udp,
        }
    }
}

/// Configuration for unbinding a previously forwarded port.
struct PortUnbindConfig {
    /// The protocol that was forwarded.
    protocol: IpProtocol,
    /// The IP address family that was forwarded.
    family: IpVersion,
    /// The guest port that was forwarded.
    guest_port: u16,
}

struct AddDnsRecordConfig {
    /// The type and data of the record (currently only `A` is supported).
    record: StaticDnsRecord,
    /// The query name in presentation form (e.g. `"example.com"`).
    name: String,
}

enum ConsommeMessage {
    BindPort(Rpc<PortForwardConfig, Result<(), consomme::BindError>>),
    UnbindPort(Rpc<PortUnbindConfig, Result<(), consomme::BindError>>),
    UpdateState(Rpc<ConsommeParamsUpdateFn, ()>),
    AddDnsRecord(Rpc<AddDnsRecordConfig, Result<(), StaticDnsRecordError>>),
    CreateVirtualAddress(Rpc<IpAddr, Option<IpAddr>>),
}

impl ConsommeControl {
    /// Binds a port to receive incoming packets.
    pub async fn bind_port(
        &self,
        protocol: IpProtocol,
        ip_addr: Option<IpAddr>,
        host_port: u16,
        guest_port: u16,
    ) -> Result<u16, ConsommeMessageError> {
        let socket = create_bound_socket(&protocol, ip_addr, host_port)
            .map_err(|e| ConsommeMessageError::Bind(consomme::BindError::Io(e)))?;
        let host_addr = socket_addr(&socket).map_err(ConsommeMessageError::Bind)?;
        self.send
            .call(
                ConsommeMessage::BindPort,
                PortForwardConfig {
                    protocol,
                    socket,
                    guest_port,
                },
            )
            .await
            .map_err(ConsommeMessageError::Mesh)?
            .map(|()| {
                let bound_host_port = host_addr.port();
                tracing::info!(
                    ?protocol,
                    requested_host_port = host_port,
                    bound_host_addr = %host_addr,
                    bound_host_port,
                    guest_port,
                    "port forward bound"
                );
                bound_host_port
            })
            .map_err(ConsommeMessageError::Bind)
    }

    /// Unbinds a port and IP family previously reserved with bind_port().
    pub async fn unbind_port(
        &self,
        protocol: IpProtocol,
        family: IpVersion,
        guest_port: u16,
    ) -> Result<(), ConsommeMessageError> {
        self.send
            .call(
                ConsommeMessage::UnbindPort,
                PortUnbindConfig {
                    protocol,
                    family,
                    guest_port,
                },
            )
            .await
            .map_err(ConsommeMessageError::Mesh)?
            .map_err(ConsommeMessageError::Bind)
    }

    /// Updates dynamic network state
    pub async fn update_state(
        &self,
        f: ConsommeParamsUpdateFn,
    ) -> Result<(), ConsommeMessageError> {
        self.send
            .call(ConsommeMessage::UpdateState, f)
            .await
            .map_err(ConsommeMessageError::Mesh)
    }

    /// Adds a static DNS record that will be returned directly
    /// if the guest sends a matching query.
    pub async fn add_dns_record(
        &self,
        record: StaticDnsRecord,
        name: String,
    ) -> Result<(), ConsommeMessageError> {
        self.send
            .call(
                ConsommeMessage::AddDnsRecord,
                AddDnsRecordConfig { record, name },
            )
            .await
            .map_err(ConsommeMessageError::Mesh)?
            .map_err(ConsommeMessageError::DnsRecord)
    }

    /// Allocates a virtual IP address within the endpoint's subnet and routes
    /// guest traffic sent to it to `destination` on the host.
    ///
    /// Returns [`ConsommeMessageError::VirtualAddressPoolExhausted`] if the
    /// subnet's virtual address pool is exhausted.
    pub async fn create_virtual_address(
        &self,
        destination: IpAddr,
    ) -> Result<IpAddr, ConsommeMessageError> {
        self.send
            .call(ConsommeMessage::CreateVirtualAddress, destination)
            .await
            .map_err(ConsommeMessageError::Mesh)?
            .ok_or(ConsommeMessageError::VirtualAddressPoolExhausted)
    }
}

#[async_trait]
impl net_backend::Endpoint for ConsommeEndpoint {
    fn endpoint_type(&self) -> &'static str {
        "consomme"
    }

    async fn get_queues(
        &mut self,
        config: Vec<QueueConfig>,
        _rss: Option<&RssConfig<'_>>,
        queues: &mut Vec<Box<dyn net_backend::Queue>>,
    ) -> anyhow::Result<()> {
        assert_eq!(config.len(), 1);
        let config = config.into_iter().next().unwrap();
        let mut queue = Box::new(ConsommeQueue {
            slot: self.endpoint_state.clone(),
            endpoint_state: self.endpoint_state.lock().take(),
            state: QueueState {
                rx_avail: VecDeque::new(),
                rx_ready: VecDeque::new(),
                tx_avail: VecDeque::new(),
                tx_ready: VecDeque::new(),
                tx_scratch: Vec::new(),
            },
            stats: Default::default(),
            driver: config.driver,
            enabled_rx_offloads: config.enabled_rx_offloads,
            input_quiesced: false,
        });
        let port_forwards =
            std::mem::take(&mut queue.endpoint_state.as_mut().unwrap().port_forwards);
        let bind_result: Result<Vec<_>, _> = queue.with_consomme_no_pool(|c| {
            c.refresh_driver();
            let mut bound: Vec<(IpProtocol, IpVersion, u16)> = Vec::new();
            for fwd in port_forwards {
                let protocol = fwd.protocol;
                let guest_port = fwd.guest_port;
                let result = match socket_family(&fwd.socket) {
                    Ok(family) => {
                        let result = match protocol {
                            IpProtocol::Tcp => c.bind_tcp_port(fwd.socket, guest_port),
                            IpProtocol::Udp => c.bind_udp_port(fwd.socket, guest_port),
                        };
                        result.map(|()| (protocol, family, guest_port))
                    }
                    Err(err) => Err(err),
                };
                match result {
                    Ok(bound_entry) => bound.push(bound_entry),
                    Err(err) => {
                        // Roll back successful binds before returning error.
                        for (protocol, family, guest_port) in &bound {
                            let _ = match protocol {
                                IpProtocol::Tcp => c.unbind_tcp_port(*family, *guest_port),
                                IpProtocol::Udp => c.unbind_udp_port(*family, *guest_port),
                            };
                        }
                        return Err(anyhow::anyhow!(err).context("failed to bind port"));
                    }
                }
            }
            Ok(bound)
        });
        bind_result?;
        queues.push(queue);
        Ok(())
    }

    fn set_egress_policy(&mut self, policy: EgressPolicy) -> anyhow::Result<()> {
        self.install_egress_policy(policy)
    }

    async fn stop(&mut self) {
        assert!(self.endpoint_state.lock().is_some());
    }

    fn is_ordered(&self) -> bool {
        true
    }

    fn tx_offload_support(&self) -> TxOffloadSupport {
        TxOffloadSupport {
            ipv4_header: true,
            tcp: true,
            udp: true,
            tso: true,
            uso: true,
        }
    }

    fn supports_queue_quiesce(&self) -> bool {
        true
    }
}

pub struct ConsommeQueue {
    slot: Arc<Mutex<Option<EndpointState>>>,
    endpoint_state: Option<EndpointState>,
    state: QueueState,
    stats: Stats,
    driver: Box<dyn Driver>,
    enabled_rx_offloads: RxOffloadSupport,
    input_quiesced: bool,
}

impl InspectMut for ConsommeQueue {
    fn inspect_mut(&mut self, req: inspect::Request<'_>) {
        req.respond()
            .merge(&mut self.endpoint_state.as_mut().unwrap().consomme)
            .field("rx_avail", self.state.rx_avail.len())
            .field("rx_ready", self.state.rx_ready.len())
            .field("tx_avail", self.state.tx_avail.len())
            .field("tx_ready", self.state.tx_ready.len())
            .field("input_quiesced", self.input_quiesced)
            .field("stats", &self.stats);
    }
}

impl Drop for ConsommeQueue {
    fn drop(&mut self) {
        *self.slot.lock() = self.endpoint_state.take();
    }
}

impl ConsommeQueue {
    fn with_consomme_no_pool<F, R>(&mut self, f: F) -> R
    where
        F: FnOnce(&mut consomme::Access<'_, ClientNoPool<'_>>) -> R,
    {
        f(&mut self
            .endpoint_state
            .as_mut()
            .unwrap()
            .consomme
            .access(&mut ClientNoPool {
                driver: &self.driver,
            }))
    }

    fn with_consomme<F, R>(&mut self, pool: &mut dyn BufferAccess, f: F) -> R
    where
        F: FnOnce(&mut consomme::Access<'_, Client<'_>>) -> R,
    {
        f(&mut self
            .endpoint_state
            .as_mut()
            .unwrap()
            .consomme
            .access(&mut Client {
                state: &mut self.state,
                stats: &mut self.stats,
                driver: &self.driver,
                pool,
                enabled_rx_offloads: self.enabled_rx_offloads,
            }))
    }

    fn poll_message(&mut self, cx: &mut Context<'_>, pool: &mut dyn BufferAccess) {
        // process all pending messages
        let state = self.endpoint_state.as_mut().unwrap();
        while let Some(recv) = &mut state.recv {
            match recv.poll_recv(cx) {
                Poll::Ready(Err(err)) => {
                    tracing::warn!(
                        err = &err as &dyn std::error::Error,
                        "Consomme dynamic update channel failure"
                    );
                    state.recv = None;
                    break;
                }
                Poll::Ready(Ok(message)) => process_message(
                    &mut state.consomme.access(&mut Client {
                        state: &mut self.state,
                        stats: &mut self.stats,
                        driver: &self.driver,
                        pool,
                        enabled_rx_offloads: self.enabled_rx_offloads,
                    }),
                    message,
                ),
                Poll::Pending => break,
            }
        }

        // Poll cross-proc port request channel.
        while let Some(recv) = &mut state.port_recv {
            match recv.poll_recv(cx) {
                Poll::Ready(Err(err)) => {
                    tracing::warn!(
                        err = &err as &dyn std::error::Error,
                        "Consomme port request channel failure"
                    );
                    state.port_recv = None;
                    return;
                }
                Poll::Ready(Ok(request)) => process_port_request(
                    &mut state.consomme.access(&mut Client {
                        state: &mut self.state,
                        stats: &mut self.stats,
                        driver: &self.driver,
                        pool,
                        enabled_rx_offloads: self.enabled_rx_offloads,
                    }),
                    request,
                ),
                Poll::Pending => return,
            }
        }
    }
}

/// Execute a port bind: create a socket and forward it to the consomme stack.
fn execute_bind(
    consomme: &mut consomme::Access<'_, impl consomme::Client>,
    cfg: HostPortConfig,
) -> anyhow::Result<()> {
    use net_backend_resources::consomme::HostPort;

    if cfg.guest_port == 0 {
        anyhow::bail!("guest_port must be non-zero");
    }
    let (bind_port, dynamic_sender) = match cfg.host_port {
        HostPort::Fixed(port) => {
            if port == 0 {
                anyhow::bail!(
                    "host_port must be non-zero for Fixed port (ephemeral port selection is not supported)"
                );
            }
            (port, None)
        }
        HostPort::Dynamic(sender) => (0, Some(sender)),
    };
    let protocol: IpProtocol = cfg.protocol.clone().into();
    let ip_addr = cfg.host_address.as_ref().map(|a| IpAddr::from(a.clone()));
    let socket = create_bound_socket(&protocol, ip_addr, bind_port)
        .context("failed to create and bind socket")?;
    let dynamic_port = match dynamic_sender {
        Some(sender) => {
            let addr = socket_addr(&socket).context("failed to get bound address")?;
            Some((sender, addr.port()))
        }
        None => None,
    };
    let result = match protocol {
        IpProtocol::Tcp => consomme.bind_tcp_port(socket, cfg.guest_port),
        IpProtocol::Udp => consomme.bind_udp_port(socket, cfg.guest_port),
    };
    result.context("failed to bind port")?;
    if let Some((sender, port)) = dynamic_port {
        sender.send(port);
    }
    Ok(())
}

/// Execute a port unbind.
fn execute_unbind(
    consomme: &mut consomme::Access<'_, impl consomme::Client>,
    cfg: &HostPortConfig,
) -> anyhow::Result<()> {
    use net_backend_resources::consomme::HostIpAddress;

    let protocol: IpProtocol = cfg.protocol.clone().into();
    let family = match &cfg.host_address {
        Some(HostIpAddress::Ipv4(_)) | None => IpVersion::Ipv4,
        Some(HostIpAddress::Ipv6(_)) => IpVersion::Ipv6,
    };
    let result = match protocol {
        IpProtocol::Tcp => consomme.unbind_tcp_port(family, cfg.guest_port),
        IpProtocol::Udp => consomme.unbind_udp_port(family, cfg.guest_port),
    };
    result.context("failed to unbind port")
}

/// Handle a `ConsommeRequest` (shared by both in-proc and cross-proc paths).
fn process_port_request(
    consomme: &mut consomme::Access<'_, impl consomme::Client>,
    request: ConsommeRequest,
) {
    match request {
        ConsommeRequest::Bind(rpc) => {
            rpc.handle_failable_sync(
                |cfg| -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
                    let guest_port = cfg.guest_port;
                    execute_bind(consomme, cfg)?;
                    tracing::info!(guest_port, "port forward bound");
                    Ok(())
                },
            );
        }
        ConsommeRequest::Unbind(rpc) => {
            rpc.handle_failable_sync(
                |cfg| -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
                    execute_unbind(consomme, &cfg)?;
                    tracing::info!(guest_port = cfg.guest_port, "port forward unbound");
                    Ok(())
                },
            );
        }
        ConsommeRequest::AddDnsRecord(rpc) => {
            rpc.handle_failable_sync(
                |cfg| -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
                    consomme
                        .get_mut()
                        .add_dns_record(StaticDnsRecord::A(cfg.address.octets()), &cfg.name)?;
                    tracing::info!(name = %cfg.name, address = %cfg.address, "dns record added");
                    Ok(())
                },
            );
        }
        ConsommeRequest::CreateVirtualAddress(rpc) => {
            rpc.handle_failable_sync(
                |destination| -> Result<
                    net_backend_resources::consomme::HostIpAddress,
                    Box<dyn std::error::Error + Send + Sync>,
                > {
                    let destination = IpAddr::from(destination);
                    let virtual_address = consomme
                        .get_mut()
                        .create_virtual_address(destination)
                        .ok_or(ConsommeMessageError::VirtualAddressPoolExhausted)?;
                    tracing::info!(%destination, %virtual_address, "virtual address created");
                    Ok(virtual_address.into())
                },
            );
        }
    }
}

/// Handle an in-process `ConsommeMessage` from a `ConsommeControl`.
fn process_message(
    consomme: &mut consomme::Access<'_, impl consomme::Client>,
    message: ConsommeMessage,
) {
    match message {
        ConsommeMessage::BindPort(rpc) => {
            rpc.handle_sync(|bind_message| match bind_message.protocol {
                IpProtocol::Tcp => {
                    consomme.bind_tcp_port(bind_message.socket, bind_message.guest_port)
                }
                IpProtocol::Udp => {
                    consomme.bind_udp_port(bind_message.socket, bind_message.guest_port)
                }
            });
        }
        ConsommeMessage::UnbindPort(rpc) => {
            rpc.handle_sync(|unbind_message| match unbind_message.protocol {
                IpProtocol::Tcp => {
                    consomme.unbind_tcp_port(unbind_message.family, unbind_message.guest_port)
                }
                IpProtocol::Udp => {
                    consomme.unbind_udp_port(unbind_message.family, unbind_message.guest_port)
                }
            });
        }
        ConsommeMessage::UpdateState(rpc) => {
            rpc.handle_sync(|f| {
                f(consomme.get_mut().params_mut());
                consomme.get_mut().clear_local_addr_map();
                consomme.update_dns_nameservers()
            });
        }
        ConsommeMessage::AddDnsRecord(rpc) => {
            rpc.handle_sync(|cfg| consomme.get_mut().add_dns_record(cfg.record, &cfg.name));
        }
        ConsommeMessage::CreateVirtualAddress(rpc) => {
            rpc.handle_sync(|destination| consomme.get_mut().create_virtual_address(destination));
        }
    }
}

impl net_backend::Queue for ConsommeQueue {
    fn poll_ready(&mut self, cx: &mut Context<'_>, pool: &mut dyn BufferAccess) -> Poll<()> {
        self.process_tx(pool);
        if !self.input_quiesced {
            // TODO: handle messages asynchronously from any queue processing, since
            // there is no guarantee the queue will be processed at all (e.g., if
            // the guest stops processing traffic). This will probably require adding
            // a lock around the consomme state.
            self.poll_message(cx, pool);
            self.with_consomme(pool, |c| c.poll(cx));
        }

        if !self.state.tx_ready.is_empty() || !self.state.rx_ready.is_empty() {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }

    fn rx_avail(&mut self, _pool: &mut dyn BufferAccess, done: &[RxId]) {
        self.state.rx_avail.extend(done);
    }

    fn rx_poll(
        &mut self,
        _pool: &mut dyn BufferAccess,
        packets: &mut [RxId],
    ) -> anyhow::Result<usize> {
        let n = packets.len().min(self.state.rx_ready.len());
        for (x, y) in packets.iter_mut().zip(self.state.rx_ready.drain(..n)) {
            *x = y;
        }
        Ok(n)
    }

    fn tx_avail(
        &mut self,
        _pool: &mut dyn BufferAccess,
        segments: &[TxSegment],
    ) -> anyhow::Result<(bool, usize)> {
        self.state.tx_avail.extend(segments.iter().cloned());
        Ok((false, segments.len()))
    }

    fn tx_poll(
        &mut self,
        _pool: &mut dyn BufferAccess,
        done: &mut [TxId],
    ) -> Result<usize, TxError> {
        let n = done.len().min(self.state.tx_ready.len());
        for (x, y) in done.iter_mut().zip(self.state.tx_ready.drain(..n)) {
            *x = y;
        }
        Ok(n)
    }

    fn supports_quiesce(&mut self) -> Option<&mut dyn QueueQuiesce> {
        Some(self)
    }
}

#[async_trait]
impl QueueQuiesce for ConsommeQueue {
    async fn quiesce(
        &mut self,
        pool: &mut dyn BufferAccess,
        _token: QuiesceToken,
    ) -> anyhow::Result<()> {
        self.input_quiesced = true;
        self.process_tx(pool);
        self.state.rx_avail.clear();
        Ok(())
    }

    fn resume(&mut self) -> anyhow::Result<()> {
        self.input_quiesced = false;
        Ok(())
    }
}

struct QueueState {
    rx_avail: VecDeque<RxId>,
    rx_ready: VecDeque<RxId>,
    tx_avail: VecDeque<TxSegment>,
    tx_ready: VecDeque<TxId>,
    /// Reusable scratch buffer for assembling outbound packets from guest memory.
    /// The max TSO size is 64KB which limits the maximum size of the scratch buffer.
    tx_scratch: Vec<u8>,
}

#[derive(Inspect, Default)]
struct Stats {
    rx_dropped: Counter,
    tx_dropped: Counter,
    tx_errors: Counter,
    tx_unknown: Counter,
}

struct Client<'a> {
    state: &'a mut QueueState,
    stats: &'a mut Stats,
    driver: &'a dyn Driver,
    pool: &'a mut dyn BufferAccess,
    enabled_rx_offloads: RxOffloadSupport,
}

/// Minimal client for consomme operations that don't need BufferAccess
/// (e.g., refresh_driver, timer/socket management).
struct ClientNoPool<'a> {
    driver: &'a dyn Driver,
}

impl consomme::Client for ClientNoPool<'_> {
    fn driver(&self) -> &dyn Driver {
        self.driver
    }

    fn recv(&mut self, _data: &[u8], _checksum: &ChecksumState) {}

    fn rx_mtu(&mut self) -> usize {
        0
    }
}

impl consomme::Client for Client<'_> {
    fn driver(&self) -> &dyn Driver {
        self.driver
    }

    fn recv(&mut self, data: &[u8], checksum: &ChecksumState) {
        self.recv_segments(&[data], checksum);
    }

    fn recv_segments(&mut self, segments: &[&[u8]], checksum: &ChecksumState) {
        let Some(rx_id) = self.state.rx_avail.pop_front() else {
            // This should be rare, only affecting unbuffered protocols. TCP and
            // UDP are buffered and they won't indicate packets unless rx_mtu()
            // returns a non-zero value.
            self.stats.rx_dropped.increment();
            return;
        };
        let max = self.pool.capacity(rx_id) as usize;
        let len: usize = segments.iter().map(|s| s.len()).sum();
        if len <= max {
            let offload = if let Some(mss) = checksum.tso {
                // Consomme-generated TCP frames have fixed Ethernet/IP headers,
                // and the first segment contains the entire TCP header.
                let (protocol, start) = if checksum.ipv4 {
                    (RxGsoProtocol::TcpV4, ETHERNET_HEADER_LEN + IPV4_HEADER_LEN)
                } else {
                    (RxGsoProtocol::TcpV6, ETHERNET_HEADER_LEN + IPV6_HEADER_LEN)
                };
                assert!(checksum.tcp && self.rx_gso_supported(!checksum.ipv4));
                let tcp_header_len =
                    u16::from(TcpPacket::new_unchecked(&segments[0][start..]).header_len());
                RxOffload::tcp_gso(
                    protocol,
                    start as u16 + tcp_header_len,
                    mss,
                    Some(start as u16),
                )
            } else if checksum.partial {
                assert!(self.rx_checksum_supported() && (checksum.tcp != checksum.udp));
                let start = ETHERNET_HEADER_LEN
                    + if checksum.ipv4 {
                        IPV4_HEADER_LEN
                    } else {
                        IPV6_HEADER_LEN
                    };
                RxOffload::checksum(start as u16, if checksum.tcp { 16 } else { 6 })
            } else {
                RxOffload::default()
            };
            self.pool.write_packet_segments(
                rx_id,
                &RxMetadata {
                    offset: 0,
                    len,
                    ip_checksum: if checksum.ipv4 {
                        RxChecksumState::Good
                    } else {
                        RxChecksumState::Unknown
                    },
                    l4_checksum: if checksum.partial {
                        RxChecksumState::Unknown
                    } else if checksum.tcp || checksum.udp {
                        RxChecksumState::Good
                    } else {
                        RxChecksumState::Unknown
                    },
                    l4_protocol: if checksum.tcp {
                        L4Protocol::Tcp
                    } else if checksum.udp {
                        L4Protocol::Udp
                    } else {
                        L4Protocol::Unknown
                    },
                    offload,
                    vlan: None,
                },
                segments,
            );
            self.state.rx_ready.push_back(rx_id);
        } else {
            tracing::warn!(len, max, "dropping rx packet: too large");
            self.state.rx_avail.push_front(rx_id);
        }
    }

    fn rx_mtu(&mut self) -> usize {
        if let Some(&rx_id) = self.state.rx_avail.front() {
            self.pool.capacity(rx_id) as usize
        } else {
            0
        }
    }

    fn rx_checksum_supported(&self) -> bool {
        self.enabled_rx_offloads.checksum
    }

    fn rx_gso_supported(&self, ipv6: bool) -> bool {
        self.rx_checksum_supported()
            && if ipv6 {
                self.enabled_rx_offloads.tcpv6_gso
            } else {
                self.enabled_rx_offloads.tcpv4_gso
            }
    }
}
