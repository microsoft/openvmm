// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Virtual PCI device module

use crate::bus::VpciBusEject;
use async_trait::async_trait;
use chipset_device::ChipsetDevice;
use chipset_device::io::IoResult;
use chipset_device::mmio::ControlMmioIntercept;
use chipset_device::pci::ByteEnabledDwordRead;
use chipset_device::pci::ByteEnabledDwordWrite;
use chipset_device::pci::PciConfigByteEnable;
use closeable_mutex::CloseableMutex;
use guestmem::AccessError;
use guestmem::MemoryRead;
use guid::Guid;
use inspect::Inspect;
use inspect::InspectMut;
use mesh::rpc::FailableRpc;
use pal_async::task::Spawn;
use pal_async::task::Task;
use pci_core::bar_mapping::BarMappings;
use pci_core::chipset_device_ext::PciChipsetDeviceExt;
use pci_core::spec::cfg_space;
use pci_core::spec::hwid::HardwareIds;
use ring::OutgoingPacketType;
use std::fmt::Debug;
use std::future::poll_fn;
use std::pin::Pin;
use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;
use std::task::Poll;
use task_control::Cancelled;
use task_control::StopTask;
use thiserror::Error;
use tracing::Instrument;
use vmbus_async::queue;
use vmbus_async::queue::IncomingPacket;
use vmbus_async::queue::OutgoingPacket;
use vmbus_async::queue::Queue;
use vmbus_channel::RawAsyncChannel;
use vmbus_channel::bus::OfferParams;
use vmbus_channel::channel::ChannelOpenError;
use vmbus_channel::gpadl_ring::GpadlRingMem;
use vmbus_channel::simple::SaveRestoreSimpleVmbusDevice;
use vmbus_channel::simple::SimpleVmbusDevice;
use vmbus_ring as ring;
use vmbus_ring::RingMem;
use vmcore::save_restore::NoSavedState;
use vmcore::vm_task::VmTaskDriver;
use vmcore::vm_task::VmTaskDriverSource;
use vmcore::vpci_msi::MapVpciInterrupt;
use vmcore::vpci_msi::MsiAddressData;
use vmcore::vpci_msi::RegisterInterruptError;
use vmcore::vpci_msi::VpciInterruptMapper;
use vmcore::vpci_msi::VpciInterruptParameters;
use vpci_protocol as protocol;
use vpci_protocol::MAX_VPCI_TDISP_COMMAND_SIZE;
use vpci_protocol::SlotNumber;
use zerocopy::FromBytes;
use zerocopy::FromZeros;
use zerocopy::Immutable;
use zerocopy::IntoBytes;
use zerocopy::KnownLayout;
use zerocopy::Ref;

const PCI_MAX_MSI_VECTOR_COUNT: u16 = 32;

const VPCI_MESSAGE_RESOURCE_2_MAX_CPU_COUNT: u32 = 32;

#[derive(Debug, Copy, Clone, Default)]
struct MmioResource {
    address: u64,
    len: u64,
}

impl MmioResource {
    fn from_protocol(desc: &protocol::PartialResourceDescriptor) -> Result<Self, PacketError> {
        let shift = match desc.resource_type {
            protocol::ResourceType::MEMORY => 0,
            protocol::ResourceType::MEMORY_LARGE => {
                if desc.flags.large_40() {
                    8
                } else if desc.flags.large_48() {
                    16
                } else if desc.flags.large_64() {
                    32
                } else {
                    return Err(PacketError::InvalidMmio);
                }
            }
            _ => return Ok(Self { address: 0, len: 0 }),
        };
        Ok(Self {
            address: desc.address.into(),
            len: (desc.adjusted_len as u64) << shift,
        })
    }

    fn to_protocol(self) -> protocol::PartialResourceDescriptor {
        let len = self.len;
        let mut flags = protocol::ResourceFlags::new();
        let (resource_type, shift) = if len == 0 {
            return FromZeros::new_zeroed();
        } else if len < 1 << 32 {
            (protocol::ResourceType::MEMORY, 0)
        } else if len < 1 << 40 {
            flags.set_large_40(true);
            (protocol::ResourceType::MEMORY_LARGE, 8)
        } else if len < 1 << 48 {
            flags.set_large_48(true);
            (protocol::ResourceType::MEMORY_LARGE, 16)
        } else {
            flags.set_large_64(true);
            (protocol::ResourceType::MEMORY_LARGE, 32)
        };

        // Strip the low bits, rounding up if any were set.
        let adjusted_len = (((len - 1) >> shift) + 1) as u32;

        protocol::PartialResourceDescriptor {
            resource_type,
            share_disposition: 0,
            flags,
            address: self.address.into(),
            adjusted_len,
            padding: 0,
        }
    }
}

#[derive(Debug)]
struct ResourceRequests {
    mmio_ranges: [MmioResource; 6],
    interrupts: Vec<InterruptResourceRequest>,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum InterruptType {
    Fixed,
    LowestPriority,
}

#[derive(Debug)]
struct InterruptResourceRequest {
    vector: u32,
    vector_count: u8,
    delivery_mode: InterruptType,
    target_processors: Vec<u32>,
}

impl InterruptResourceRequest {
    fn from_protocol(desc: &protocol::MsiResourceDescriptor) -> Result<Self, PacketError> {
        let vector_count = desc.vector_count;
        let processor_count = desc.processor_mask.count_ones();
        if vector_count > PCI_MAX_MSI_VECTOR_COUNT
            || processor_count > VPCI_MESSAGE_RESOURCE_2_MAX_CPU_COUNT
        {
            return Err(PacketError::InvalidInterrupt);
        }
        let target_processors = (0..64)
            .filter(|x| desc.processor_mask & (1 << x) != 0)
            .collect();

        Ok(Self {
            vector: desc.vector.into(),
            vector_count: vector_count as u8,
            delivery_mode: get_interrupt_type(desc.delivery_mode)?,
            target_processors,
        })
    }

    fn from_protocol2(desc: &protocol::MsiResourceDescriptor2) -> Result<Self, PacketError> {
        let vector_count = desc.vector_count;
        let processor_count = desc.processor_count;
        if vector_count > PCI_MAX_MSI_VECTOR_COUNT {
            return Err(PacketError::InvalidInterrupt);
        }
        let target_processors = desc
            .processor_array
            .get(..processor_count as usize)
            .ok_or(PacketError::InvalidInterrupt)?
            .iter()
            .map(|&v| v.into())
            .collect();

        Ok(Self {
            vector: desc.vector.into(),
            vector_count: vector_count as u8,
            delivery_mode: get_interrupt_type(desc.delivery_mode)?,
            target_processors,
        })
    }

    fn from_protocol3(desc: &protocol::MsiResourceDescriptor3) -> Result<Self, PacketError> {
        let vector_count = desc.vector_count;
        let processor_count = desc.processor_count;
        if vector_count > PCI_MAX_MSI_VECTOR_COUNT {
            return Err(PacketError::InvalidInterrupt);
        }
        let target_processors = desc
            .processor_array
            .get(..processor_count as usize)
            .ok_or(PacketError::InvalidInterrupt)?
            .iter()
            .map(|&v| v.into())
            .collect();

        Ok(Self {
            vector: desc.vector,
            vector_count: vector_count as u8,
            delivery_mode: get_interrupt_type(desc.delivery_mode)?,
            target_processors,
        })
    }
}

#[derive(Debug, Error)]
enum PacketError {
    #[error("unknown packet type {0:?}")]
    UnknownType(protocol::MessageType),
    #[error("memory access error")]
    Access(#[source] AccessError),
    #[error("invalid interrupt type {0:?}")]
    InvalidInterruptType(vpci_protocol::DeliveryMode),
    #[error("invalid interrupt resources")]
    InvalidInterrupt,
    #[error("packet is too small: {0}")]
    PacketTooSmall(&'static str),
    #[error("packet is too large")]
    PacketTooLarge,
    #[error("invalid mmio resource")]
    InvalidMmio,
    #[error("invalid bars")]
    InvalidBars(#[source] InvalidBars),
    #[error("invalid slot {0:?}")]
    InvalidSlot(SlotNumber),
    #[error("unexpected eject completion")]
    UnexpectedEjectComplete,
    #[error("msi resource count {0} too high")]
    TooManyMsis(u32),
    #[error("failed to register interrupt")]
    RegisterInterrupt(#[source] RegisterInterruptError),
    #[error("unknown interrupt address {:#x}/data {:#x}", .0.address, .0.data)]
    UnknownInterrupt(MsiAddressData),
    #[error("invalid packet serialization")]
    InvalidSerialization(#[source] anyhow::Error),
}

#[derive(Debug)]
enum PacketData {
    QueryProtocolVersion {
        version: protocol::ProtocolVersion,
    },
    FdoD0Entry {
        mmio_start: u64,
    },
    FdoD0Exit,
    QueryRelations,
    EjectComplete {
        slot: SlotNumber,
        status: protocol::Status,
    },
    DeviceRequest {
        slot: SlotNumber,
        request: DeviceRequest,
    },
}

#[derive(Debug)]
enum DeviceRequest {
    AssignedResources {
        resources: ResourceRequests,
        reply_type: AssignedResourcesReplyType,
    },
    CreateInterrupt {
        interrupt: InterruptResourceRequest,
    },
    DeleteInterrupt {
        interrupt: protocol::MsiResourceRemapped,
    },
    QueryResources,
    GetResources,
    DevicePowerChange {
        target_state: protocol::DevicePowerState,
    },
    ReleaseResources,
    Reset,
    TdispCommand {
        data: Vec<u8>,
    },
    QueryIsolatedResources,
}

#[derive(Debug)]
enum AssignedResourcesReplyType {
    V1,
    V2,
}

fn get_interrupt_type(mode: vpci_protocol::DeliveryMode) -> Result<InterruptType, PacketError> {
    match mode {
        vpci_protocol::DeliveryMode::FIXED => Ok(InterruptType::Fixed),
        vpci_protocol::DeliveryMode::LOWEST_PRIORITY => Ok(InterruptType::LowestPriority),
        _ => Err(PacketError::InvalidInterruptType(mode)),
    }
}

fn read_packet<T: RingMem>(packet: &queue::DataPacket<'_, T>) -> Result<Vec<u8>, PacketError> {
    let mut reader = packet.reader();
    if reader.len() > protocol::MAXIMUM_PACKET_SIZE {
        return Err(PacketError::PacketTooLarge);
    }
    let mut buf = vec![0; reader.len()];
    reader.read(&mut buf).map_err(PacketError::Access)?;
    Ok(buf)
}

fn parse_packet(packet: &[u8]) -> Result<PacketData, PacketError> {
    // Copy to an aligned buffer so the messages can be referenced in place.
    let mut buf = vec![0u64; protocol::MAXIMUM_PACKET_SIZE / 8];
    let buf = buf
        .as_mut_bytes()
        .get_mut(..packet.len())
        .ok_or(PacketError::PacketTooLarge)?;
    buf.copy_from_slice(packet);
    let buf = &*buf;
    let message_type = protocol::MessageType::read_from_prefix(buf)
        .map_err(|_| PacketError::PacketTooSmall("header"))?
        .0; // TODO: zerocopy: map_err (https://github.com/microsoft/openvmm/issues/759)

    tracing::trace!(?message_type, "parsing vpci packet");

    let data = match message_type {
        protocol::MessageType::ASSIGNED_RESOURCES
        | protocol::MessageType::ASSIGNED_RESOURCES2
        | protocol::MessageType::ASSIGNED_RESOURCES3 => {
            let (msg, rest) = Ref::<_, protocol::DeviceTranslate>::from_prefix(buf)
                .map_err(|_| PacketError::PacketTooSmall("translate"))?; // TODO: zerocopy: map_err (https://github.com/microsoft/openvmm/issues/759)

            if msg.msi_resource_count > protocol::MAX_SUPPORTED_INTERRUPT_MESSAGES {
                return Err(PacketError::TooManyMsis(msg.msi_resource_count));
            }

            let mmio_ranges = msg
                .mmio_resources
                .iter()
                .map(MmioResource::from_protocol)
                .collect::<Result<Vec<_>, _>>()?;

            let (reply_type, interrupts) = match message_type {
                protocol::MessageType::ASSIGNED_RESOURCES => (
                    AssignedResourcesReplyType::V1,
                    <[protocol::MsiResource]>::ref_from_prefix_with_elems(
                        rest,
                        msg.msi_resource_count as usize,
                    )
                    .map_err(|_| PacketError::PacketTooSmall("msi"))? // TODO: zerocopy: map_err (https://github.com/microsoft/openvmm/issues/759)
                    .0
                    .iter()
                    .map(|rsrc| InterruptResourceRequest::from_protocol(rsrc.descriptor()))
                    .collect::<Result<Vec<_>, _>>()?,
                ),
                protocol::MessageType::ASSIGNED_RESOURCES2 => (
                    AssignedResourcesReplyType::V2,
                    <[protocol::MsiResource2]>::ref_from_prefix_with_elems(
                        rest,
                        msg.msi_resource_count as usize,
                    )
                    .map_err(|_| PacketError::PacketTooSmall("msi2"))? // TODO: zerocopy: map_err (https://github.com/microsoft/openvmm/issues/759)
                    .0
                    .iter()
                    .map(|rsrc| InterruptResourceRequest::from_protocol2(rsrc.descriptor()))
                    .collect::<Result<Vec<_>, _>>()?,
                ),
                protocol::MessageType::ASSIGNED_RESOURCES3 => (
                    // Weirdly enough, the reply still uses the V2 resource
                    // format even though the request has the V3 resource type.
                    // This is not lossy since the reply format is the same between
                    // V2 and V3; V3 just has more padding in order to fit the V3
                    // request format.
                    AssignedResourcesReplyType::V2,
                    <[protocol::MsiResource3]>::ref_from_prefix_with_elems(
                        rest,
                        msg.msi_resource_count as usize,
                    )
                    .map_err(|_| PacketError::PacketTooSmall("msi3"))?
                    .0
                    .iter()
                    .map(|rsrc| InterruptResourceRequest::from_protocol3(rsrc.descriptor()))
                    .collect::<Result<Vec<_>, _>>()?,
                ),
                _ => unreachable!(),
            };

            PacketData::DeviceRequest {
                slot: msg.slot,
                request: DeviceRequest::AssignedResources {
                    resources: ResourceRequests {
                        mmio_ranges: mmio_ranges.try_into().unwrap(),
                        interrupts,
                    },
                    reply_type,
                },
            }
        }
        protocol::MessageType::RELEASE_RESOURCES => {
            let msg = protocol::PdoMessage::read_from_prefix(buf)
                .map_err(|_| PacketError::PacketTooSmall("release"))?
                .0; // TODO: zerocopy: map_err (https://github.com/microsoft/openvmm/issues/759)

            PacketData::DeviceRequest {
                slot: msg.slot,
                request: DeviceRequest::ReleaseResources,
            }
        }
        protocol::MessageType::CREATE_INTERRUPT => {
            let msg = protocol::CreateInterrupt::read_from_prefix(buf)
                .map_err(|_| PacketError::PacketTooSmall("interrupt"))?
                .0; // TODO: zerocopy: map_err (https://github.com/microsoft/openvmm/issues/759)
            PacketData::DeviceRequest {
                slot: msg.slot,
                request: DeviceRequest::CreateInterrupt {
                    interrupt: InterruptResourceRequest::from_protocol(&msg.interrupt)?,
                },
            }
        }
        protocol::MessageType::CREATE_INTERRUPT2 => {
            let msg = protocol::CreateInterrupt2::read_from_prefix(buf)
                .map_err(|_| PacketError::PacketTooSmall("interrupt2"))?
                .0; // TODO: zerocopy: map_err (https://github.com/microsoft/openvmm/issues/759)
            PacketData::DeviceRequest {
                slot: msg.slot,
                request: DeviceRequest::CreateInterrupt {
                    interrupt: InterruptResourceRequest::from_protocol2(&msg.interrupt)?,
                },
            }
        }
        protocol::MessageType::CREATE_INTERRUPT3 => {
            let msg = protocol::CreateInterrupt3::read_from_prefix(buf)
                .map_err(|_| PacketError::PacketTooSmall("interrupt3"))?
                .0; // TODO: zerocopy: map_err (https://github.com/microsoft/openvmm/issues/759)
            PacketData::DeviceRequest {
                slot: msg.slot,
                request: DeviceRequest::CreateInterrupt {
                    interrupt: InterruptResourceRequest::from_protocol3(&msg.interrupt)?,
                },
            }
        }
        protocol::MessageType::DELETE_INTERRUPT | protocol::MessageType::DELETE_INTERRUPT2 => {
            let msg = protocol::DeleteInterrupt::read_from_prefix(buf)
                .map_err(|_| PacketError::PacketTooSmall("delete_interrupt"))?
                .0; // TODO: zerocopy: map_err (https://github.com/microsoft/openvmm/issues/759)
            PacketData::DeviceRequest {
                slot: msg.slot,
                request: DeviceRequest::DeleteInterrupt {
                    interrupt: msg.interrupt,
                },
            }
        }
        protocol::MessageType::CURRENT_RESOURCE_REQUIREMENTS => {
            let msg = protocol::QueryResourceRequirements::read_from_prefix(buf)
                .map_err(|_| PacketError::PacketTooSmall("query_req"))?
                .0; // TODO: zerocopy: map_err (https://github.com/microsoft/openvmm/issues/759)
            PacketData::DeviceRequest {
                slot: msg.slot,
                request: DeviceRequest::QueryResources,
            }
        }
        protocol::MessageType::GET_RESOURCES => {
            let msg = protocol::GetResources::read_from_prefix(buf)
                .map_err(|_| PacketError::PacketTooSmall("get_resources"))?
                .0; // TODO: zerocopy: map_err (https://github.com/microsoft/openvmm/issues/759)
            PacketData::DeviceRequest {
                slot: msg.slot,
                request: DeviceRequest::GetResources,
            }
        }
        protocol::MessageType::FDO_D0_ENTRY => {
            let msg = protocol::FdoD0Entry::read_from_prefix(buf)
                .map_err(|_| PacketError::PacketTooSmall("power_on"))?
                .0; // TODO: zerocopy: map_err (https://github.com/microsoft/openvmm/issues/759)
            PacketData::FdoD0Entry {
                mmio_start: msg.mmio_start,
            }
        }
        protocol::MessageType::FDO_D0_EXIT => PacketData::FdoD0Exit,
        protocol::MessageType::QUERY_BUS_RELATIONS => PacketData::QueryRelations,
        protocol::MessageType::EJECT_COMPLETE => {
            let msg = protocol::DeviceEjectComplete::read_from_prefix(buf)
                .map_err(|_| PacketError::PacketTooSmall("eject complete"))?
                .0;
            PacketData::EjectComplete {
                slot: msg.slot,
                status: msg.status,
            }
        }
        protocol::MessageType::QUERY_PROTOCOL_VERSION => {
            let msg = protocol::QueryProtocolVersion::read_from_prefix(buf)
                .map_err(|_| PacketError::PacketTooSmall("query_version"))?
                .0; // TODO: zerocopy: map_err (https://github.com/microsoft/openvmm/issues/759)
            PacketData::QueryProtocolVersion {
                version: msg.protocol_version,
            }
        }
        protocol::MessageType::DEVICE_POWER_STATE_CHANGE => {
            let msg = protocol::DevicePowerChange::read_from_prefix(buf)
                .map_err(|_| PacketError::PacketTooSmall("device_power_state"))?
                .0; // TODO: zerocopy: map_err (https://github.com/microsoft/openvmm/issues/759)
            PacketData::DeviceRequest {
                slot: msg.slot,
                request: DeviceRequest::DevicePowerChange {
                    target_state: msg.target_state,
                },
            }
        }
        protocol::MessageType::RESET_DEVICE => {
            let msg = protocol::PdoMessage::read_from_prefix(buf)
                .map_err(|_| PacketError::PacketTooSmall("reset_device"))?
                .0;
            PacketData::DeviceRequest {
                slot: msg.slot,
                request: DeviceRequest::Reset,
            }
        }
        protocol::MessageType::VPCI_TDISP_COMMAND => {
            let (header, rest) = Ref::<_, protocol::VpciTdispCommandHeader>::from_prefix(buf)
                .map_err(|_| PacketError::PacketTooSmall("tdisp_command_header"))?;

            let data_len = header.data_length as usize;
            if data_len > MAX_VPCI_TDISP_COMMAND_SIZE {
                return Err(PacketError::PacketTooLarge);
            }

            let data = rest
                .get(..data_len)
                .ok_or(PacketError::PacketTooSmall("tdisp_command_data"))?
                .to_vec();

            PacketData::DeviceRequest {
                slot: header.slot,
                request: DeviceRequest::TdispCommand { data },
            }
        }
        protocol::MessageType::VPCI_QUERY_ISOLATED_RESOURCES => {
            let msg = protocol::VpciQueryIsolatedResources::read_from_prefix(buf)
                .map_err(|_| PacketError::PacketTooSmall("query_isolated_resources"))?
                .0;
            PacketData::DeviceRequest {
                slot: msg.slot,
                request: DeviceRequest::QueryIsolatedResources,
            }
        }
        typ => return Err(PacketError::UnknownType(typ)),
    };
    Ok(data)
}

#[derive(Debug, Error)]
enum WorkerError {
    #[error("cancelled")]
    Cancelled(Cancelled),
    #[error("unexpected packet order")]
    UnexpectedPacketOrder,
    #[error("queue error")]
    Queue(#[source] queue::Error),
    #[error("unexpectedly out of ring space")]
    OutOfSpace,
    #[error("invalid packet type")]
    InvalidPacketType,
    #[error("packet handling error")]
    Packet(#[from] PacketError),
    #[error("eject control channel closed")]
    EjectControl(#[source] mesh::RecvError),
}

impl From<Cancelled> for WorkerError {
    fn from(value: Cancelled) -> Self {
        Self::Cancelled(value)
    }
}

/// Logs a failed request and completes it with `BAD_DATA`.
fn fail_request(
    conn: &mut Connection<impl RingMem>,
    dev: &VpciChannel,
    transaction_id: Option<u64>,
    err: &PacketError,
) -> Result<(), WorkerError> {
    tracelimit::warn_ratelimited!(
        error = err as &dyn std::error::Error,
        transaction_id,
        instance_id = ?dev.instance_id,
        "request failed"
    );
    conn.send_completion(transaction_id, &protocol::Status::BAD_DATA, &[])
}

impl<T: RingMem> Connection<T> {
    async fn send_packet<
        P: IntoBytes + Debug + Immutable + KnownLayout + ?Sized,
        Q: IntoBytes + Debug + Immutable + KnownLayout + ?Sized,
    >(
        &mut self,
        payload: &P,
        more_payload: &Q,
    ) -> Result<(), WorkerError> {
        tracing::trace!(?payload, "send packet");
        self.queue
            .split()
            .1
            .write(OutgoingPacket {
                transaction_id: 0,
                packet_type: OutgoingPacketType::InBandNoCompletion,
                payload: &[payload.as_bytes(), more_payload.as_bytes()],
            })
            .await
            .map_err(WorkerError::Queue)
    }

    async fn wait_for_completion_space(&mut self) -> Result<(), WorkerError> {
        let (_, mut write) = self.queue.split();
        // Not all VSCs support the full maximum packet size.
        let len = ring::PacketSize::completion(protocol::MAXIMUM_PACKET_SIZE).min(write.capacity());
        write.wait_ready(len).await.map_err(WorkerError::Queue)
    }

    fn send_completion<P: IntoBytes + Debug + Immutable + KnownLayout>(
        &mut self,
        transaction_id: Option<u64>,
        payload: &P,
        extra: &[u8],
    ) -> Result<(), WorkerError> {
        if let Some(transaction_id) = transaction_id {
            tracing::trace!(?payload, "completion");
            self.queue
                .split()
                .1
                .try_write(&OutgoingPacket {
                    transaction_id,
                    packet_type: OutgoingPacketType::Completion,
                    payload: &[payload.as_bytes(), extra],
                })
                .map_err(|err| match err {
                    queue::TryWriteError::Full(_) => WorkerError::OutOfSpace,
                    queue::TryWriteError::Queue(err) => WorkerError::Queue(err),
                })?;
        }
        Ok(())
    }
}

/// The VPCI channel state.
pub struct VpciChannelState<T: RingMem = GpadlRingMem> {
    conn: Connection<T>,
    state: ProtocolState,
    eject_recv: mesh::Receiver<FailableRpc<(), ()>>,
}

impl<T: RingMem> InspectMut for VpciChannelState<T> {
    fn inspect_mut(&mut self, req: inspect::Request<'_>) {
        let Self { conn, state, .. } = &self;
        let mut resp = req.respond();
        let state = match state {
            ProtocolState::Init => "initializing",
            ProtocolState::Ready(state) => {
                resp.display("version", &format_args!("{:x?}", state.vpci_version));
                "ready"
            }
        };
        resp.field("state", state).merge(conn);
    }
}

#[derive(Inspect)]
struct Connection<T: RingMem> {
    queue: Queue<T>,
}

enum ProtocolState {
    Init,
    Ready(ReadyState),
}

struct ReadyState {
    send_device: bool,
    send_completion: Option<u64>,
    vpci_version: protocol::ProtocolVersion,
    pending_eject: Option<FailableRpc<(), ()>>,
    in_flight: Option<InFlightRequest>,
}

/// A request taken off the ring whose completion has not been sent yet.
///
/// It stays here until it is completed, so a worker stop does not lose it:
/// the next run handles it again before reading the ring.
struct InFlightRequest {
    transaction_id: Option<u64>,
    /// The request as read off the ring.
    packet: Vec<u8>,
    /// The config space steps the request has finished: the BARs for
    /// `ASSIGNED_RESOURCES`, the power-off for `RELEASE_RESOURCES`.
    ///
    /// A resumed request skips them. A step that was cut off is not made
    /// again: the channel keeps its call, and the resumed request waits on
    /// it.
    writes_done: u32,
    /// The interrupts the request has registered. A resumed request skips
    /// them.
    registered: u32,
}

impl<T: RingMem> VpciChannelState<T> {
    async fn run(
        &mut self,
        dev: &mut VpciChannel,
        check: &task_control::StopCheck<'_>,
    ) -> Result<(), WorkerError> {
        loop {
            check.check()?;
            match &mut self.state {
                ProtocolState::Ready(state) => {
                    break state
                        .run(&mut self.conn, &mut self.eject_recv, dev, check)
                        .await;
                }
                ProtocolState::Init => {
                    self.conn.wait_for_completion_space().await?;

                    let (packet, transaction_id) = {
                        let mut queue = self.conn.queue.split().0;
                        let packet = queue.read().await.map_err(WorkerError::Queue)?;

                        let IncomingPacket::Data(data) = &*packet else {
                            return Err(WorkerError::InvalidPacketType);
                        };
                        let packet = parse_packet(&read_packet(data)?)?;
                        (packet, data.transaction_id())
                    };

                    if let PacketData::QueryProtocolVersion { version } = packet {
                        let status = match version {
                            protocol::ProtocolVersion::RS1
                            | protocol::ProtocolVersion::VB
                            | protocol::ProtocolVersion::FE
                            | protocol::ProtocolVersion::GE
                            | protocol::ProtocolVersion::DT
                            | protocol::ProtocolVersion::RB
                                if version <= dev.max_protocol_version =>
                            {
                                protocol::Status::SUCCESS
                            }
                            _ => protocol::Status::REVISION_MISMATCH,
                        };

                        // Echo `VB` for every legacy version (unchanged).
                        // Echo `RB` only when the guest requested it
                        // so it enables new tdisp interfaces without
                        // confusing downlevel consumers.
                        let reply_version = if status == protocol::Status::SUCCESS
                            && version == protocol::ProtocolVersion::RB
                        {
                            protocol::ProtocolVersion::RB
                        } else {
                            protocol::ProtocolVersion::VB
                        };

                        let reply = protocol::QueryProtocolVersionReply {
                            status,
                            protocol_version: reply_version,
                        };

                        self.conn.send_completion(transaction_id, &reply, &[])?;

                        if status == protocol::Status::SUCCESS {
                            self.state = ProtocolState::Ready(ReadyState {
                                vpci_version: version,
                                send_device: false,
                                send_completion: None,
                                pending_eject: None,
                                in_flight: None,
                            });
                        }
                    } else {
                        return Err(WorkerError::UnexpectedPacketOrder);
                    }
                }
            }
        }
    }
}

impl ReadyState {
    async fn send_child_device(
        &mut self,
        conn: &mut Connection<impl RingMem>,
        dev: &mut VpciChannel,
    ) -> Result<(), WorkerError> {
        // Enumerate the device within the guest
        let hardware_ids = &dev.hardware_ids;
        let pnp_id = protocol::PnpId {
            vendor_id: hardware_ids.vendor_id,
            device_id: hardware_ids.device_id,
            revision_id: hardware_ids.revision_id,
            prog_if: hardware_ids.prog_if.into(),
            sub_class: hardware_ids.sub_class.into(),
            base_class: hardware_ids.base_class.into(),
            sub_vendor_id: hardware_ids.type0_sub_vendor_id,
            sub_system_id: hardware_ids.type0_sub_system_id,
        };
        if self.vpci_version < protocol::ProtocolVersion::VB {
            let relations = protocol::QueryBusRelations {
                message_type: protocol::MessageType::BUS_RELATIONS,
                device_count: 1,
                device: [],
            };
            let device = protocol::DeviceDescription {
                pnp_id,
                slot: SlotNumber::new(),
                serial_num: dev.serial_num,
            };

            conn.send_packet(&relations, &device).await?;
        } else {
            let relations = protocol::QueryBusRelations2 {
                message_type: protocol::MessageType::BUS_RELATIONS2,
                device_count: 1,
                device: [],
            };
            let (flags, numa_node) = if let Some(vnode) = dev.vnode {
                (
                    protocol::DeviceDescription2Flags::new().with_numa_affinity_specified(true),
                    vnode,
                )
            } else {
                (protocol::DeviceDescription2Flags::new(), 0)
            };
            let device = protocol::DeviceDescription2 {
                pnp_id,
                slot: SlotNumber::new(),
                serial_num: dev.serial_num,
                flags,
                numa_node,
                rsvd: 0,
            };

            conn.send_packet(&relations, &device).await?;
        }

        Ok(())
    }

    async fn run(
        &mut self,
        conn: &mut Connection<impl RingMem>,
        eject_recv: &mut mesh::Receiver<FailableRpc<(), ()>>,
        dev: &mut VpciChannel,
        check: &task_control::StopCheck<'_>,
    ) -> Result<(), WorkerError> {
        loop {
            check.check()?;
            if self.in_flight.is_some() {
                self.handle_in_flight(conn, dev).await?;
                continue;
            }
            if self.send_device {
                let span =
                    tracing::trace_span!("vpci_send_child_device", instance_id = ?dev.instance_id);
                self.send_child_device(conn, dev).instrument(span).await?;
                self.send_device = false;
            }
            if let Some(transaction_id) = self.send_completion {
                conn.send_completion(Some(transaction_id), &protocol::Status::SUCCESS, &[])?;
                self.send_completion = None;
            }

            // Don't pull a packets off the ring until there is space for its completion.
            conn.wait_for_completion_space()
                .instrument(tracing::trace_span!("vpci_wait_for_completion_space", instance_id = ?dev.instance_id))
                .await?;

            enum Event {
                Packet(Result<(Result<Vec<u8>, PacketError>, Option<u64>), WorkerError>),
                Eject(Result<FailableRpc<(), ()>, mesh::RecvError>),
            }

            let event = {
                let packet = async {
                    let (mut queue, _) = conn.queue.split();
                    let packet = queue.read().await.map_err(WorkerError::Queue)?;
                    let IncomingPacket::Data(data) = packet.as_ref() else {
                        return Err(WorkerError::InvalidPacketType);
                    };
                    Ok((read_packet(data), data.transaction_id()))
                };
                let mut packet = pin!(packet);
                let mut eject = pin!(eject_recv.recv());
                poll_fn(|cx| {
                    if let Poll::Ready(request) = eject.as_mut().poll(cx) {
                        return Poll::Ready(Event::Eject(request));
                    }
                    if let Poll::Ready(packet) = packet.as_mut().poll(cx) {
                        return Poll::Ready(Event::Packet(packet));
                    }
                    Poll::Pending
                })
                .await
            };

            let (packet, transaction_id) = match event {
                Event::Packet(packet) => packet?,
                Event::Eject(Ok(request)) => {
                    if self.pending_eject.is_some() {
                        request.fail(anyhow::anyhow!("VPCI device eject already in progress"));
                        continue;
                    }
                    conn.send_packet(
                        &protocol::PdoMessage {
                            message_type: protocol::MessageType::EJECT,
                            slot: SlotNumber::new(),
                        },
                        &(),
                    )
                    .await?;
                    self.pending_eject = Some(request);
                    continue;
                }
                Event::Eject(Err(error)) => return Err(WorkerError::EjectControl(error)),
            };

            match packet {
                Ok(packet) => {
                    self.in_flight = Some(InFlightRequest {
                        transaction_id,
                        packet,
                        writes_done: 0,
                        registered: 0,
                    });
                }
                Err(err) => fail_request(conn, dev, transaction_id, &err)?,
            }
        }
    }

    /// Handles the request in flight, then clears it.
    ///
    /// The request is cleared only once it is completed, so if this future is
    /// dropped, the next call handles the same request again.
    async fn handle_in_flight(
        &mut self,
        conn: &mut Connection<impl RingMem>,
        dev: &mut VpciChannel,
    ) -> Result<(), WorkerError> {
        let request = self.in_flight.as_ref().unwrap();
        let transaction_id = request.transaction_id;
        let r = match parse_packet(&request.packet) {
            Ok(packet) => {
                tracing::trace!(?packet, instance_id = ?dev.instance_id, "vpci packet");
                let span = tracing::trace_span!("vpci_handle_packet", instance_id = ?dev.instance_id, packet = ?packet, transaction_id);
                match self
                    .handle_packet(packet, dev, conn, transaction_id)
                    .instrument(span)
                    .await
                {
                    Ok(()) => Ok(()),
                    Err(WorkerError::Packet(err)) => Err(err),
                    Err(err) => return Err(err),
                }
            }
            Err(err) => Err(err),
        };
        self.in_flight = None;
        if let Err(err) = r {
            fail_request(conn, dev, transaction_id, &err)?;
        }
        Ok(())
    }

    /// Returns the request in flight.
    fn in_flight(&mut self) -> &mut InFlightRequest {
        self.in_flight.as_mut().unwrap()
    }

    async fn handle_packet(
        &mut self,
        packet: PacketData,
        dev: &mut VpciChannel,
        conn: &mut Connection<impl RingMem>,
        transaction_id: Option<u64>,
    ) -> Result<(), WorkerError> {
        match packet {
            PacketData::QueryProtocolVersion { .. } => {
                return Err(WorkerError::UnexpectedPacketOrder);
            }
            PacketData::FdoD0Entry { mmio_start } => {
                tracing::trace!(?mmio_start, ?dev.instance_id, "FDO D0 entry");
                dev.config_space.map(mmio_start);
                self.send_device = true;
                // Send the completion after the device has been sent.
                self.send_completion = transaction_id;
            }
            PacketData::FdoD0Exit => {
                tracing::trace!(?dev.instance_id, "FDO D0 exit");
                dev.config_space.unmap();
                conn.send_completion(transaction_id, &protocol::Status::SUCCESS, &[])?;
            }
            PacketData::QueryRelations => {
                self.send_device = true;
                // The protocol does not specify a response, but a VPCI VSC
                // could have set the completion requested bit in the ring
                // buffer packet.
                conn.send_completion(transaction_id, &(), &[])?;
            }
            PacketData::EjectComplete { slot, status } => {
                if slot != SlotNumber::new() {
                    return Err(PacketError::InvalidSlot(slot).into());
                }
                if status != protocol::Status::SUCCESS {
                    tracelimit::warn_ratelimited!("VPCI eject failed with status: {:?}", status);
                }
                self.pending_eject
                    .take()
                    .ok_or(PacketError::UnexpectedEjectComplete)?
                    .complete(Ok(()));
            }
            PacketData::DeviceRequest { slot, request } => {
                if u32::from(slot) != 0 {
                    // FUTURE: support a bus with multiple devices.
                    return Err(PacketError::InvalidSlot(slot).into());
                }
                match request {
                    DeviceRequest::AssignedResources {
                        resources,
                        reply_type,
                    } => {
                        if self.in_flight().writes_done == 0 {
                            dev.set_bars(&resources.mmio_ranges)
                                .await
                                .map_err(PacketError::InvalidBars)?;
                            self.in_flight().writes_done = 1;
                        }

                        let mut tr = Vec::<u8>::new();
                        let registered = &mut self.in_flight().registered;
                        dev.map_interrupts(&resources.interrupts, registered, &mut |r| {
                            match reply_type {
                                AssignedResourcesReplyType::V1 => {
                                    tr.extend(protocol::MsiResource::from(r).as_bytes());
                                }
                                AssignedResourcesReplyType::V2 => {
                                    tr.extend(protocol::MsiResource2::from(r).as_bytes());
                                }
                            }
                        })
                        .await?;

                        let translated = protocol::DeviceTranslateReply {
                            status: protocol::Status::SUCCESS,
                            slot,
                            mmio_resources: resources.mmio_ranges.map(|r| r.to_protocol()),
                            msi_resource_count: resources.interrupts.len() as u32,
                            reserved: 0,
                        };

                        conn.send_completion(transaction_id, &translated, &tr)?;
                    }
                    DeviceRequest::ReleaseResources => {
                        dev.release_all(&mut self.in_flight().writes_done).await;
                        conn.send_completion(transaction_id, &protocol::Status::SUCCESS, &[])?;
                    }
                    DeviceRequest::CreateInterrupt { interrupt } => {
                        let mut resource = FromZeros::new_zeroed();
                        // TODO: pass failures back the guest, don't fail the channel.
                        let registered = &mut self.in_flight().registered;
                        dev.map_interrupts(&[interrupt], registered, &mut |r| resource = r)
                            .await?;
                        conn.send_completion(
                            transaction_id,
                            &(protocol::CreateInterruptReply {
                                status: protocol::Status::SUCCESS,
                                rsvd: 0,
                                interrupt: resource,
                            }),
                            &[],
                        )?;
                    }
                    DeviceRequest::DeleteInterrupt { interrupt } => {
                        dev.unmap_interrupt(MsiAddressData {
                            address: interrupt.address,
                            data: interrupt.data_payload,
                        })
                        .await?;
                        conn.send_completion(transaction_id, &protocol::Status::SUCCESS, &[])?;
                    }
                    DeviceRequest::QueryResources => {
                        let reply = protocol::QueryResourceRequirementsReply {
                            status: protocol::Status::SUCCESS,
                            bars: dev.bar_masks,
                        };
                        conn.send_completion(transaction_id, &reply, &[])?;
                    }
                    DeviceRequest::GetResources => {
                        let bars = dev.bars();
                        conn.send_completion(
                            transaction_id,
                            &protocol::PartialResourceList {
                                version: 1,
                                revision: 1,
                                count: 6,
                                descriptors: bars.map(|bar| bar.to_protocol()),
                            },
                            &[],
                        )?;
                    }
                    DeviceRequest::DevicePowerChange { target_state } => {
                        let mut status = protocol::Status::SUCCESS;
                        match target_state {
                            protocol::DevicePowerState::D0 => dev.set_power(true).await,
                            protocol::DevicePowerState::D3 => dev.set_power(false).await,
                            _ => status = protocol::Status::BAD_DATA,
                        }
                        conn.send_completion(transaction_id, &status, &[])?;
                    }
                    DeviceRequest::Reset => {
                        conn.send_completion(
                            transaction_id,
                            &protocol::Status::NOT_SUPPORTED,
                            &[],
                        )?;
                    }
                    DeviceRequest::QueryIsolatedResources => {
                        let all_invalid = [protocol::ResourceIsolation::INVALID; 6];
                        let reply = if self.vpci_version < protocol::ProtocolVersion::RB {
                            tracelimit::warn_ratelimited!(
                                instance_id = %dev.instance_id,
                                negotiated_version = ?self.vpci_version,
                                "VPCI_QUERY_ISOLATED_RESOURCES on downlevel protocol. Replying NOT_SUPPORTED."
                            );
                            protocol::VpciIsolatedResourcesReply {
                                status: protocol::Status::NOT_SUPPORTED,
                                bar_isolation: all_invalid,
                                dma_isolation: protocol::ResourceIsolation::INVALID,
                            }
                        } else {
                            let report = dev.isolation_report().await;
                            tracelimit::info_ratelimited!(
                                instance_id = %dev.instance_id,
                                ?report,
                                "VPCI_QUERY_ISOLATED_RESOURCES isolation report"
                            );
                            let reply = build_isolation_reply(report);
                            tracelimit::info_ratelimited!(
                                instance_id = %dev.instance_id,
                                status = ?reply.status,
                                bar_isolation = ?reply.bar_isolation,
                                dma_isolation = ?reply.dma_isolation,
                                "VPCI_QUERY_ISOLATED_RESOURCES reply"
                            );
                            reply
                        };
                        conn.send_completion(transaction_id, &reply, &[])?;
                    }
                    DeviceRequest::TdispCommand { data } => {
                        // TDISP commands only exist from RB onward, so a guest
                        // that negotiated an older version gets no further than
                        // this, whatever it put in the payload.
                        if self.vpci_version < protocol::ProtocolVersion::RB {
                            tracelimit::info_ratelimited!(
                                instance_id = %dev.instance_id,
                                negotiated_version = ?self.vpci_version,
                                "VPCI_TDISP_COMMAND on downlevel protocol. Replying NOT_SUPPORTED."
                            );
                            conn.send_completion(
                                transaction_id,
                                &protocol::Status::NOT_SUPPORTED,
                                &[],
                            )?;
                            return Ok(());
                        }

                        let command = match tdisp::serialize_proto::deserialize_command(&data) {
                            Ok(cmd) => cmd,
                            Err(err) => {
                                tracelimit::warn_ratelimited!(
                                    error = err.as_ref() as &dyn std::error::Error,
                                    "failed to deserialize TDISP command"
                                );
                                conn.send_completion(
                                    transaction_id,
                                    &protocol::Status::BAD_DATA,
                                    &[],
                                )?;
                                return Ok(());
                            }
                        };

                        tracing::debug!(?command, "received TDISP command over vpci channel");

                        let mut locked_dev = dev.device.lock();
                        if let Some(tdisp) = locked_dev.supports_tdisp_host() {
                            tracelimit::info_ratelimited!(
                                "chipset device supports TDISP, handing off command for processing"
                            );
                            let response = tdisp
                                .tdisp_handle_guest_command(command)
                                .map_err(PacketError::InvalidSerialization)?;

                            tracing::debug!("host interface responded successfully with payload");
                            let response_serialized =
                                tdisp::serialize_proto::serialize_response(&response);

                            let response_header = protocol::VpciTdispCommandHeaderReply {
                                status: protocol::Status::SUCCESS,
                                slot,
                                data_length: response_serialized.len() as u64,
                            };

                            tracing::debug!(?response_header, "guest response");
                            tracing::debug!(
                                response_header_len = response_header.as_bytes().len(),
                                "guest response header size"
                            );
                            tracing::debug!(
                                payload_size = response_serialized.len(),
                                "guest response payload size"
                            );

                            conn.send_completion(
                                transaction_id,
                                &response_header,
                                response_serialized.as_bytes(),
                            )?;
                        } else {
                            tracelimit::info_ratelimited!(
                                "chipset device reported that TDISP is not supported, returning NOT_SUPPORTED"
                            );
                            conn.send_completion(
                                transaction_id,
                                &protocol::Status::NOT_SUPPORTED,
                                &[],
                            )?;
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

#[derive(Debug, Error)]
enum InvalidBars {
    #[error("resource {index} was set but corresponds to the high half of a 64-bit bar")]
    ResourceHigh64 { index: usize },
    #[error("resource {index} at {address:#x} was unaligned to {mask:#x}")]
    Unaligned {
        index: usize,
        address: u64,
        mask: u64,
    },
    #[error("resource {index} sized {len:#x} was too large for {mask:#x}")]
    TooLarge { index: usize, len: u64, mask: u64 },
}

/// Convert a `TdispIsolationReport` (or `None`, when the chipset device
/// does not support the isolation reporter) into the wire reply for
/// `VPCI_QUERY_ISOLATED_RESOURCES`.
fn build_isolation_reply(
    report: Option<tdisp::TdispIsolationReport>,
) -> protocol::VpciIsolatedResourcesReply {
    use protocol::ResourceIsolation;
    use tdisp::TdispIsolationReport;
    use tdisp::TdispResourceIsolation;

    fn to_wire(r: TdispResourceIsolation) -> ResourceIsolation {
        match r {
            TdispResourceIsolation::Shared => ResourceIsolation::SHARED,
            TdispResourceIsolation::Private => ResourceIsolation::PRIVATE,
            TdispResourceIsolation::Invalid => ResourceIsolation::INVALID,
        }
    }

    let all_invalid = [ResourceIsolation::INVALID; 6];
    match report {
        None => protocol::VpciIsolatedResourcesReply {
            status: protocol::Status::NOT_SUPPORTED,
            bar_isolation: all_invalid,
            dma_isolation: ResourceIsolation::INVALID,
        },
        Some(TdispIsolationReport::NotTdispCapable) => protocol::VpciIsolatedResourcesReply {
            status: protocol::Status::SUCCESS,
            bar_isolation: [ResourceIsolation::SHARED; 6],
            dma_isolation: ResourceIsolation::SHARED,
        },
        Some(TdispIsolationReport::NotReady) => protocol::VpciIsolatedResourcesReply {
            status: protocol::Status::INVALID_DEVICE_STATE,
            bar_isolation: all_invalid,
            dma_isolation: ResourceIsolation::INVALID,
        },
        Some(TdispIsolationReport::Error) => protocol::VpciIsolatedResourcesReply {
            status: protocol::Status::UNSUCCESSFUL,
            bar_isolation: all_invalid,
            dma_isolation: ResourceIsolation::INVALID,
        },
        Some(TdispIsolationReport::Ready { bars, dma }) => protocol::VpciIsolatedResourcesReply {
            status: protocol::Status::SUCCESS,
            bar_isolation: [
                to_wire(bars[0]),
                to_wire(bars[1]),
                to_wire(bars[2]),
                to_wire(bars[3]),
                to_wire(bars[4]),
                to_wire(bars[5]),
            ],
            dma_isolation: to_wire(dma),
        },
    }
}

impl VpciChannel {
    fn bars(&mut self) -> [MmioResource; 6] {
        if !self.bars_set {
            // Don't return the default BAR state, which would look like
            // everything is mapped at 0.
            return [MmioResource::default(); 6];
        }
        let bars = {
            let mut device = self.device.lock();
            let mut buf = 0;
            [0, 1, 2, 3, 4, 5].map(|i| {
                let value = ByteEnabledDwordRead::with_all_bytes_enabled(&mut buf);
                device
                    .supports_pci()
                    .unwrap()
                    .pci_cfg_read(cfg_space::HeaderType00::BAR0.0 + 4 * i, value)
                    .now_or_never()
                    .map(|_| buf)
                    .unwrap_or(0)
            })
        };
        let mut resources = [MmioResource::default(); 6];
        for bar in BarMappings::parse(&bars, &self.bar_masks).iter() {
            resources[bar.index as usize] = MmioResource {
                address: bar.base_address,
                len: bar.len,
            };
        }
        tracing::debug!(?resources, "parsed bars");
        resources
    }

    async fn set_bars(&mut self, resources: &[MmioResource; 6]) -> Result<(), InvalidBars> {
        let mut bars = [0; 6];
        let mut high64 = false;
        for (i, resource) in resources.iter().enumerate() {
            if resource.len == 0 {
                high64 = false;
                continue;
            }
            if high64 {
                return Err(InvalidBars::ResourceHigh64 { index: i });
            }
            let mut mask = self.bar_masks[i] as u64;
            if cfg_space::BarEncodingBits::from_bits(mask as u32).type_64_bit() {
                high64 = true;
                mask |= (self.bar_masks[i + 1] as u64) << 32;
            }
            if resource.address & !(mask & !0xf) != 0 {
                return Err(InvalidBars::Unaligned {
                    index: i,
                    address: resource.address,
                    mask,
                });
            }
            let bar_len = (!mask | 0xf) + 1;
            if resource.len > bar_len {
                return Err(InvalidBars::TooLarge {
                    index: i,
                    len: resource.len,
                    mask,
                });
            }
            bars[i] = resource.address as u32;
            if high64 {
                bars[i + 1] = (resource.address >> 32) as u32;
            }
        }
        tracing::debug!(?bars, "setting bars");

        let device = self.device.clone();
        let instance_id = self.instance_id;
        self.write_config(ConfigWriteStep::Bars(bars), move || {
            Box::pin(async move {
                for (i, bar) in bars.into_iter().enumerate() {
                    let bar = ByteEnabledDwordWrite::with_all_bytes_enabled(bar);
                    let result = device
                        .lock()
                        .supports_pci()
                        .unwrap()
                        .pci_cfg_write(cfg_space::HeaderType00::BAR0.0 + 4 * i as u16, bar);
                    match result {
                        IoResult::Ok => (),
                        IoResult::Defer(token) => token
                            .write_future()
                            .await
                            .expect("deferred BAR write failed"),
                        IoResult::Err(err) => {
                            tracing::error!(
                            ?err,
                            %instance_id,
                            index = i,
                            "failed to write bar");
                            panic!("failed to write bar");
                        }
                    }
                }
            })
        })
        .await;
        self.bars_set = true;
        Ok(())
    }

    async fn set_power(&mut self, on: bool) {
        let device = self.device.clone();
        let instance_id = self.instance_id;
        self.write_config(ConfigWriteStep::Power(on), move || {
            Box::pin(async move {
                let result = {
                    let mut device = device.lock();
                    let pci = device.supports_pci().unwrap();
                    let mut command = {
                        let mut value_u32 = 0;
                        let value = ByteEnabledDwordRead::new(
                            &mut value_u32,
                            PciConfigByteEnable::LOW_WORD,
                        );
                        pci.pci_cfg_read(cfg_space::HeaderType00::STATUS_COMMAND.0, value)
                            .now_or_never()
                            .map(|_| value_u32)
                            .unwrap_or(0)
                    };
                    let mmio = cfg_space::Command::new()
                        .with_mmio_enabled(true)
                        .into_bits() as u32;
                    if on {
                        command |= mmio;
                    } else {
                        command &= !mmio;
                    }
                    let command =
                        ByteEnabledDwordWrite::new(command, PciConfigByteEnable::LOW_WORD);
                    pci.pci_cfg_write(cfg_space::HeaderType00::STATUS_COMMAND.0, command)
                };
                match result {
                    IoResult::Ok => (),
                    IoResult::Defer(token) => token
                        .write_future()
                        .await
                        .expect("deferred power state change failed"),
                    IoResult::Err(err) => {
                        tracing::error!(?err, %instance_id, "failed to change power state");
                        panic!("failed to change power state");
                    }
                }
            })
        })
        .await;

        // TODO: set power cap, too, on devices that support it.
    }

    /// Makes the config space writes of one step.
    ///
    /// If a write call is pending, waits for it instead of making a new one:
    /// it was made for this step by a run that was stopped. A deferred write
    /// is not made twice, since the device can act on each write it sees.
    async fn write_config(
        &mut self,
        step: ConfigWriteStep,
        call: impl FnOnce() -> Pin<Box<dyn Future<Output = ()> + Send>>,
    ) {
        let pending = self
            .pending_call
            .get_or_insert_with(|| PendingCall::ConfigWrite { step, call: call() });
        let PendingCall::ConfigWrite {
            step: pending,
            call,
        } = pending
        else {
            unreachable!("another call is pending");
        };
        assert_eq!(*pending, step, "config write pending for another step");
        call.as_mut().await;
        self.pending_call = None;
    }

    /// Asks the device for its isolation report. Returns `None` if the device
    /// does not report one.
    ///
    /// If a report is pending, waits for it instead of asking again: it was
    /// asked for by a run that was stopped.
    async fn isolation_report(&mut self) -> Option<tdisp::TdispIsolationReport> {
        if self.pending_call.is_none() {
            // The reporter returns a `'static` boxed future, so the sync
            // device guard is dropped before awaiting it. This avoids holding
            // the chipset device lock across attestation work.
            let call = self
                .device
                .lock()
                .supports_tdisp_relay()
                .map(|r| r.tdisp_isolation_report())?;
            // Run the report on its own task. It can hold device state, such
            // as a TDISP client lock, across round trips to the host, and a
            // stopped worker would otherwise hold it until restarted.
            let task = self.driver.spawn("vpci-isolation-report", call);
            self.pending_call = Some(PendingCall::IsolationReport(task));
        }
        let Some(PendingCall::IsolationReport(task)) = &mut self.pending_call else {
            unreachable!("another call is pending");
        };
        let report = task.await;
        self.pending_call = None;
        Some(report)
    }

    /// Registers the interrupts of one request.
    ///
    /// `registered` counts the interrupts of this request that are already
    /// registered, which are the last entries of `self.interrupts`. A resumed
    /// request continues with the next one. Once all are registered,
    /// `add_resource` is called for each, in request order.
    async fn map_interrupts(
        &mut self,
        interrupts: &[InterruptResourceRequest],
        registered: &mut u32,
        add_resource: &mut (dyn FnMut(protocol::MsiResourceRemapped) + Send),
    ) -> Result<(), PacketError> {
        let interrupts = interrupts.iter().filter(|r| r.vector_count != 0);
        let count = interrupts.clone().count();
        let done = *registered as usize;
        let new_count = self.interrupts.len() - done + count;
        if new_count > protocol::MAX_SUPPORTED_INTERRUPT_MESSAGES as usize {
            return Err(PacketError::TooManyMsis(new_count as u32));
        }

        for interrupt in interrupts.clone().skip(done) {
            let address_data = self
                .register_interrupt(interrupt)
                .await
                .map_err(PacketError::RegisterInterrupt)?;
            tracing::debug!(?address_data, "mapped interrupt");
            self.interrupts.push(address_data);
            *registered += 1;
        }

        let first = self.interrupts.len() - count;
        for (interrupt, address_data) in interrupts.zip(&self.interrupts[first..]) {
            add_resource(protocol::MsiResourceRemapped {
                reserved: 0,
                message_count: interrupt.vector_count.into(),
                data_payload: address_data.data,
                address: address_data.address,
            });
        }

        Ok(())
    }

    async fn unmap_interrupt(&mut self, interrupt: MsiAddressData) -> Result<(), PacketError> {
        let i = self
            .interrupts
            .iter()
            .position(|x| x == &interrupt)
            .ok_or(PacketError::UnknownInterrupt(interrupt))?;

        self.unregister_interrupt(interrupt).await;
        self.interrupts.swap_remove(i);
        tracing::debug!(?interrupt, "unmapped interrupt");
        Ok(())
    }

    /// Release all resources associated with the device (not the bus).
    ///
    /// `writes_done` counts the config space steps that are finished. A
    /// resumed release skips the power-off once it is done.
    async fn release_all(&mut self, writes_done: &mut u32) {
        // Power off the device.
        if *writes_done == 0 {
            self.set_power(false).await;
            *writes_done = 1;
        }

        // Unmap all interrupts. Each is removed only once it is unregistered,
        // so a release resumed after a stop skips none.
        while let Some(&interrupt) = self.interrupts.last() {
            self.unregister_interrupt(interrupt).await;
            self.interrupts.pop();
        }

        // Clear the BARs.
        self.set_bars(&[MmioResource::default(); 6]).await.unwrap();
        self.bars_set = false;
    }

    /// Registers `interrupt` with the mapper.
    ///
    /// If a register call is pending, waits for it instead of making a new
    /// one: it was made for this interrupt by a run that was stopped.
    async fn register_interrupt(
        &mut self,
        interrupt: &InterruptResourceRequest,
    ) -> Result<MsiAddressData, RegisterInterruptError> {
        let call = self.pending_call.get_or_insert_with(|| {
            let mapper = self.msi_mapper.clone();
            let vector_count = interrupt.vector_count.into();
            let vector = interrupt.vector;
            let multicast = interrupt.delivery_mode == InterruptType::Fixed
                && interrupt.target_processors.len() > 1;
            let target_processors = interrupt.target_processors.clone();
            PendingCall::Register(Box::pin(async move {
                let params = VpciInterruptParameters {
                    vector,
                    multicast,
                    target_processors: &target_processors,
                };
                mapper.register_interrupt(vector_count, &params).await
            }))
        });
        let PendingCall::Register(call) = call else {
            unreachable!("another call is pending");
        };
        let r = call.as_mut().await;
        self.pending_call = None;
        r
    }

    /// Unregisters `interrupt` with the mapper.
    ///
    /// If an unregister call is pending, waits for it instead of making a new
    /// one: it was made for this interrupt by a run that was stopped.
    async fn unregister_interrupt(&mut self, interrupt: MsiAddressData) {
        let call = self.pending_call.get_or_insert_with(|| {
            let mapper = self.msi_mapper.clone();
            PendingCall::Unregister {
                interrupt,
                call: Box::pin(async move {
                    mapper
                        .unregister_interrupt(interrupt.address, interrupt.data)
                        .await
                }),
            }
        });
        let PendingCall::Unregister {
            interrupt: pending,
            call,
        } = call
        else {
            unreachable!("another call is pending");
        };
        assert_eq!(
            *pending, interrupt,
            "unregister call pending for another interrupt"
        );
        call.as_mut().await;
        self.pending_call = None;
    }

    /// Finishes a call left by a request that the closed channel will never
    /// complete, and drops what it registered.
    async fn finish_pending_call(&mut self) {
        match &mut self.pending_call {
            None => {}
            Some(PendingCall::Register(call)) => {
                let r = call.as_mut().await;
                self.pending_call = None;
                if let Ok(interrupt) = r {
                    self.unregister_interrupt(interrupt).await;
                }
            }
            Some(PendingCall::Unregister { interrupt, .. }) => {
                let interrupt = *interrupt;
                self.unregister_interrupt(interrupt).await;
                if let Some(i) = self.interrupts.iter().position(|x| x == &interrupt) {
                    self.interrupts.swap_remove(i);
                }
            }
            Some(PendingCall::ConfigWrite { call, .. }) => {
                call.as_mut().await;
                self.pending_call = None;
            }
            Some(PendingCall::IsolationReport(task)) => {
                task.await;
                self.pending_call = None;
            }
        }
    }
}

/// A call to the mapper or the device that was made but has not finished.
///
/// It is kept on the channel rather than in the request's future, so a
/// worker stop does not drop it. The resumed request waits on the same call
/// instead of making it a second time.
enum PendingCall {
    Register(Pin<Box<dyn Future<Output = Result<MsiAddressData, RegisterInterruptError>> + Send>>),
    Unregister {
        interrupt: MsiAddressData,
        call: Pin<Box<dyn Future<Output = ()> + Send>>,
    },
    /// The config space writes of one step.
    ConfigWrite {
        step: ConfigWriteStep,
        call: Pin<Box<dyn Future<Output = ()> + Send>>,
    },
    /// The isolation report, running on its own task.
    IsolationReport(Task<tdisp::TdispIsolationReport>),
}

/// The step a [`PendingCall::ConfigWrite`] was made for.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
enum ConfigWriteStep {
    /// The BAR values written.
    Bars([u32; 6]),
    /// Whether the device is powered on or off.
    Power(bool),
}

/// Virtual PCI Channel
#[derive(InspectMut)]
pub struct VpciChannel {
    // Runtime services.
    #[inspect(skip)]
    driver: VmTaskDriver,
    #[inspect(skip)]
    msi_mapper: VpciInterruptMapper,
    #[inspect(skip)]
    config_space: VpciConfigSpace,

    // Static configuration.
    #[inspect(skip)]
    instance_id: Guid,
    serial_num: u32,
    hardware_ids: HardwareIds,
    #[inspect(hex, iter_by_index)]
    bar_masks: [u32; 6],
    /// NUMA node affinity reported to the guest in `DeviceDescription2`.
    vnode: Option<u16>,
    /// The newest protocol version the guest may negotiate.
    #[inspect(debug)]
    max_protocol_version: protocol::ProtocolVersion,

    // The underlying device.
    #[inspect(skip)]
    device: Arc<CloseableMutex<dyn ChipsetDevice>>,

    // State.
    bars_set: bool,
    #[inspect(iter_by_index)]
    interrupts: Vec<MsiAddressData>,
    #[inspect(skip)]
    pending_call: Option<PendingCall>,
    #[inspect(skip)]
    eject: VpciBusEject,
}

/// Virtual PCI Config Space
#[derive(Inspect)]
#[inspect(skip)]
pub struct VpciConfigSpace {
    offset: VpciConfigSpaceOffset,
    control_mmio: Box<dyn ControlMmioIntercept>,
    vtom: Option<VpciConfigSpaceVtom>,
}

/// The vtom info used by config space.
pub struct VpciConfigSpaceVtom {
    /// The vtom bit.
    pub vtom: u64,
    /// The mmio control region to be registered with vtom.
    pub control_mmio: Box<dyn ControlMmioIntercept>,
}

impl VpciConfigSpace {
    /// Create New PCI Config space.
    pub fn new(
        control_mmio: Box<dyn ControlMmioIntercept>,
        vtom: Option<VpciConfigSpaceVtom>,
    ) -> Self {
        Self {
            offset: VpciConfigSpaceOffset::new(),
            control_mmio,
            vtom,
        }
    }

    /// Returns the offset of the config space
    pub fn offset(&self) -> &VpciConfigSpaceOffset {
        &self.offset
    }

    fn map(&mut self, addr: u64) {
        tracing::trace!(addr, "mapping config space");

        // Remove the vtom bit if set
        let vtom_bit = self.vtom.as_ref().map(|v| v.vtom).unwrap_or(0);
        let addr = addr & !vtom_bit;

        self.offset.0.store(addr, Ordering::Relaxed);
        self.control_mmio.map(addr);

        if let Some(vtom) = self.vtom.as_mut() {
            vtom.control_mmio.map(addr | vtom_bit);
        }
    }

    fn unmap(&mut self) {
        tracing::trace!(
            addr = self.offset.0.load(Ordering::Relaxed),
            "unmapping config space"
        );
        // Note that there may be some current accessors that this will not
        // flush out synchronously. The MMIO implementation in bus.rs must be
        // careful to ignore reads/writes that are not to an expected address.
        //
        // This is idempotent. See [`impl_device_range!`].
        self.control_mmio.unmap();
        if let Some(vtom) = self.vtom.as_mut() {
            vtom.control_mmio.unmap();
        }
        self.offset
            .0
            .store(VpciConfigSpaceOffset::INVALID, Ordering::Relaxed);
    }
}

/// PCI Config space offset structure
#[derive(Debug, Clone, Inspect)]
#[inspect(transparent)]
pub struct VpciConfigSpaceOffset(#[inspect(hex)] Arc<AtomicU64>);

impl VpciConfigSpaceOffset {
    const INVALID: u64 = !0;

    fn new() -> Self {
        Self(Arc::new(Self::INVALID.into()))
    }

    /// PCI Config space offset
    pub fn get(&self) -> Option<u64> {
        let v = self.0.load(Ordering::Relaxed);
        (v != Self::INVALID).then_some(v)
    }

    /// Sets the config space base address. Used in tests to simulate the
    /// address negotiated during channel protocol.
    #[cfg(test)]
    pub(crate) fn set(&self, addr: u64) {
        self.0.store(addr, Ordering::Relaxed);
    }
}

impl VpciChannel {
    /// Create New VPCI Channel
    pub(crate) fn new(
        driver_source: &VmTaskDriverSource,
        device: &Arc<CloseableMutex<dyn ChipsetDevice>>,
        instance_id: Guid,
        config_space: VpciConfigSpace,
        msi_mapper: VpciInterruptMapper,
        vnode: Option<u16>,
    ) -> Result<Self, NotPciDevice> {
        let (hardware_ids, bar_masks);
        {
            let mut device = device.lock();
            let pci = device.supports_pci().ok_or(NotPciDevice)?;
            hardware_ids = pci.probe_hardware_ids();
            bar_masks = pci.probe_bar_masks();
        }

        Ok(VpciChannel {
            driver: driver_source.simple(),
            msi_mapper,
            config_space,
            instance_id,
            serial_num: instance_id.data1, // Use FIOV precedent of serial number from first block of GUID
            hardware_ids,
            bar_masks,
            vnode,
            max_protocol_version: protocol::ProtocolVersion::RB,
            device: device.clone(),
            bars_set: false,
            interrupts: Vec::new(),
            pending_call: None,
            eject: VpciBusEject::default(),
        })
    }

    pub(crate) fn eject_control(&self) -> VpciBusEject {
        self.eject.clone()
    }

    /// Limits the protocol versions the guest may negotiate so the bus can
    /// present as an older host. A guest that asks for a newer version is
    /// told the version is not supported.
    ///
    /// * `version` - The newest protocol version to accept.
    pub fn set_max_protocol_version(&mut self, version: protocol::ProtocolVersion) {
        self.max_protocol_version = version;
    }
}

#[async_trait]
impl<M: 'static + Send + Sync + RingMem> SimpleVmbusDevice<M> for VpciChannel {
    type SavedState = NoSavedState;
    type Runner = VpciChannelState<M>;

    fn offer(&self) -> OfferParams {
        OfferParams {
            interface_name: "vpci".to_owned(),
            instance_id: self.instance_id,
            interface_id: protocol::GUID_VPCI_VSP_CHANNEL_TYPE,
            ..Default::default()
        }
    }

    fn inspect(&mut self, req: inspect::Request<'_>, runner: Option<&mut Self::Runner>) {
        let mut resp = req.respond();
        resp.merge(runner).merge(&mut *self);
    }

    fn open(
        &mut self,
        channel: RawAsyncChannel<M>,
        _guest_memory: guestmem::GuestMemory,
    ) -> Result<Self::Runner, ChannelOpenError> {
        Ok(VpciChannelState {
            conn: Connection {
                queue: Queue::new(channel)?,
            },
            state: ProtocolState::Init,
            eject_recv: self.eject.connect(),
        })
    }

    async fn close(&mut self) {
        self.eject.disconnect();
        // Wait for a call a stopped request left, however long it takes, so no
        // interrupt mapping leaks and no device operation is cut off halfway.
        self.finish_pending_call().await;
        self.release_all(&mut 0).await;

        // Unmap the claimed config space. This can also occur if the device sends a D0 exit via the vpci protocol.
        self.config_space.unmap();
    }

    async fn run(
        &mut self,
        stop: &mut StopTask<'_>,
        worker: &mut Self::Runner,
    ) -> Result<(), Cancelled> {
        let check = stop.check_handle()?;
        let r = stop.until_stopped(worker.run(self, &check)).await?;
        if let Err(err) = r {
            if let WorkerError::Cancelled(cancelled) = err {
                return Err(cancelled);
            }
            tracing::error!(error = &err as &dyn std::error::Error, "vpci error");
        }
        Ok(())
    }

    fn supports_save_restore(
        &mut self,
    ) -> Option<
        &mut dyn SaveRestoreSimpleVmbusDevice<SavedState = Self::SavedState, Runner = Self::Runner>,
    > {
        None
    }
}

/// Not PCI Device Struct
#[derive(Debug, Error)]
#[error("provided device is not a pci device")]
pub struct NotPciDevice;

#[cfg(test)]
mod tests {
    use super::Connection;
    use super::MmioResource;
    use super::ProtocolState;
    use super::VpciChannel;
    use super::VpciChannelState;
    use super::VpciConfigSpace;
    use crate::bus::VpciBusEject;
    use crate::test_helpers::TestVpciInterruptController;
    use chipset_arc_mutex_device::services::MmioInterceptServices;
    use chipset_arc_mutex_device::test_chipset::TestChipset;
    use chipset_device::ChipsetDevice;
    use chipset_device::io::IoResult;
    use chipset_device::io::deferred::DeferredWrite;
    use chipset_device::io::deferred::defer_write;
    use chipset_device::mmio::ExternallyManagedMmioIntercepts;
    use chipset_device::mmio::MmioIntercept;
    use chipset_device::mmio::RegisterMmioIntercept;
    use chipset_device::pci::ByteEnabledDwordRead;
    use chipset_device::pci::ByteEnabledDwordWrite;
    use chipset_device::pci::PciConfigSpace;
    use closeable_mutex::CloseableMutex;
    use device_emulators::ReadWriteRequestType;
    use device_emulators::read_as_u32_chunks;
    use device_emulators::write_as_u32_chunks;
    use guestmem::AccessError;
    use guestmem::MemoryRead;
    use guid::Guid;
    use hvdef::HV_PAGE_SIZE;
    use inspect::Inspect;
    use inspect::InspectMut;
    use inspect::InspectionBuilder;
    use openhcl_tdisp::new_get_device_interface_info_command;
    use pal_async::DefaultDriver;
    use pal_async::async_test;
    use pal_async::task::Spawn;
    use pal_async::timer::PolledTimer;
    use parking_lot::Mutex;
    use pci_core::cfg_space_emu::BarMemoryKind;
    use pci_core::cfg_space_emu::ConfigSpaceType0Emulator;
    use pci_core::cfg_space_emu::DeviceBars;
    use pci_core::chipset_device_ext::PciChipsetDeviceExt;
    use pci_core::msi::MsiConnection;
    use pci_core::spec::hwid::ClassCode;
    use pci_core::spec::hwid::HardwareIds;
    use pci_core::spec::hwid::ProgrammingInterface;
    use pci_core::spec::hwid::Subclass;
    use ring::FlatRingMem;
    use ring::OutgoingPacketType;
    use std::pin::pin;
    use std::sync::Arc;
    use std::sync::atomic::AtomicU32;
    use std::sync::atomic::AtomicU64;
    use std::sync::atomic::Ordering;
    use std::task::Context;
    use std::task::Waker;
    use std::time::Duration;
    use std::time::Instant;
    use task_control::AsyncRun;
    use task_control::Cancelled;
    use task_control::InspectTaskMut;
    use task_control::StopTask;
    use task_control::TaskControl;
    use tdisp::GuestToHostResponseExt;
    use tdisp::TdispCommandResponseGetDeviceInterfaceInfo;
    use tdisp::TdispHostDeviceTargetEmulator;
    use tdisp::TdispTdiState;
    use tdisp::test_helpers::TDISP_MOCK_DEVICE_ID;
    use tdisp::test_helpers::TDISP_MOCK_GUEST_PROTOCOL;
    use tdisp::test_helpers::TDISP_MOCK_SUPPORTED_FEATURES;
    use test_with_tracing::test;
    use thiserror::Error;
    use vmbus_async::queue::IncomingPacket;
    use vmbus_async::queue::OutgoingPacket;
    use vmbus_async::queue::Queue;
    use vmbus_async::queue::connected_queues;
    use vmbus_channel::simple::SimpleVmbusDevice;
    use vmbus_ring as ring;
    use vmcore::vm_task::SingleDriverBackend;
    use vmcore::vm_task::VmTaskDriverSource;
    use vmcore::vpci_msi::MapVpciInterrupt;
    use vmcore::vpci_msi::MsiAddressData;
    use vmcore::vpci_msi::RegisterInterruptError;
    use vmcore::vpci_msi::VpciInterruptMapper;
    use vmcore::vpci_msi::VpciInterruptParameters;
    use vpci_protocol as protocol;
    use vpci_protocol::SlotNumber;
    use zerocopy::FromBytes;
    use zerocopy::FromZeros;
    use zerocopy::Immutable;
    use zerocopy::IntoBytes;
    use zerocopy::KnownLayout;

    // Helper to complete deferred write tokens if needed.
    async fn complete_write(result: IoResult) {
        match result {
            IoResult::Ok => (),
            IoResult::Err(_err) => {
                panic!("complete_write received IoResult::Err during test");
            }
            IoResult::Defer(token) => token
                .write_future()
                .await
                .expect("deferred write should complete successfully"),
        }
    }

    enum ReadPacketInfo {
        None,
        NewTransaction,
        Completion(u64),
    }

    struct MockVpciGuestDevice {
        config: HardwareIds,
        host_queue: Queue<FlatRingMem>,
        transaction_id: AtomicU64,
        protocol_version: protocol::ProtocolVersion,
        eject: VpciBusEject,
    }

    fn connected_device(
        driver: &DefaultDriver,
        device: Arc<CloseableMutex<dyn ChipsetDevice>>,
        msi_mapper: Arc<TestVpciInterruptController>,
    ) -> MockVpciGuestDevice {
        let (mut state, mut worker, guest) =
            new_channel(driver, device, VpciInterruptMapper::new(msi_mapper));
        driver
            .spawn("worker", async move {
                StopTask::run_unstoppable(async |stop| {
                    let check = stop.check_handle().unwrap();
                    worker.run(&mut state, &check).await
                })
                .await
            })
            .detach();
        guest
    }

    /// Runs the channel the way the vmbus device wrapper does, so the
    /// channel's own `run` and `inspect` are what the task control calls.
    struct ChannelTask(VpciChannel);

    impl AsyncRun<VpciChannelState<FlatRingMem>> for ChannelTask {
        async fn run(
            &mut self,
            stop: &mut StopTask<'_>,
            runner: &mut VpciChannelState<FlatRingMem>,
        ) -> Result<(), Cancelled> {
            SimpleVmbusDevice::run(&mut self.0, stop, runner).await
        }
    }

    impl InspectTaskMut<VpciChannelState<FlatRingMem>> for ChannelTask {
        fn inspect_mut(
            &mut self,
            req: inspect::Request<'_>,
            runner: Option<&mut VpciChannelState<FlatRingMem>>,
        ) {
            SimpleVmbusDevice::inspect(&mut self.0, req, runner)
        }
    }

    type ChannelControl = TaskControl<ChannelTask, VpciChannelState<FlatRingMem>>;

    /// Starts a channel under a [`TaskControl`], so a test can stop and
    /// inspect it while it runs.
    fn controlled_device(
        driver: &DefaultDriver,
        msi_mapper: Arc<GatedMapper>,
    ) -> (ChannelControl, MockVpciGuestDevice) {
        let pci = Arc::new(CloseableMutex::new(NullDevice {
            config_space: test_config_space(),
        }));
        controlled_channel(driver, pci, msi_mapper)
    }

    /// Starts a channel for a [`HoldingDevice`] under a [`TaskControl`].
    fn controlled_holding_device(
        driver: &DefaultDriver,
        msi_mapper: Arc<GatedMapper>,
    ) -> (ChannelControl, MockVpciGuestDevice, Arc<HoldingState>) {
        let state = Arc::new(HoldingState::default());
        let pci = Arc::new(CloseableMutex::new(HoldingDevice {
            config_space: test_config_space(),
            state: state.clone(),
        }));
        let (control, guest) = controlled_channel(driver, pci, msi_mapper);
        (control, guest, state)
    }

    fn test_config_space() -> ConfigSpaceType0Emulator {
        ConfigSpaceType0Emulator::new(
            HardwareIds {
                vendor_id: 0x123,
                device_id: 0x789,
                revision_id: 1,
                prog_if: ProgrammingInterface::NONE,
                base_class: ClassCode::BASE_SYSTEM_PERIPHERAL,
                sub_class: Subclass::BASE_SYSTEM_PERIPHERAL_OTHER,
                type0_sub_vendor_id: 0x456,
                type0_sub_system_id: 0x1,
            },
            Vec::new(),
            Vec::new(),
            DeviceBars::new(),
        )
    }

    fn controlled_channel(
        driver: &DefaultDriver,
        device: Arc<CloseableMutex<dyn ChipsetDevice>>,
        msi_mapper: Arc<GatedMapper>,
    ) -> (ChannelControl, MockVpciGuestDevice) {
        let (state, worker, guest) =
            new_channel(driver, device, VpciInterruptMapper::new(msi_mapper));
        let mut control = TaskControl::new(ChannelTask(state));
        control.insert(driver, "vpci", worker);
        control.start();
        (control, guest)
    }

    /// A mapper call that a [`GatedMapper`] can hold.
    #[derive(Debug, Copy, Clone, PartialEq, Eq)]
    enum GatedCall {
        /// The register call with this index, counting from zero.
        Register(u32),
        /// The unregister call with this index, counting from zero.
        Unregister(u32),
    }

    struct Gate {
        call: GatedCall,
        entered: mesh::OneshotSender<()>,
        release: mesh::OneshotReceiver<()>,
    }

    /// An interrupt mapper that can hold one chosen call until the test
    /// releases it.
    ///
    /// Each call reaches the controller before it waits, like a call relayed
    /// to another process, so a call that is made twice is visible.
    struct GatedMapper {
        controller: Arc<TestVpciInterruptController>,
        registers: AtomicU32,
        unregisters: AtomicU32,
        gate: Mutex<Option<Gate>>,
    }

    impl GatedMapper {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                controller: TestVpciInterruptController::new(),
                registers: AtomicU32::new(0),
                unregisters: AtomicU32::new(0),
                gate: Mutex::new(None),
            })
        }

        /// Holds `call` when it is made. Returns a receiver that fires when
        /// the call starts waiting, and a sender that lets it finish.
        fn hold(&self, call: GatedCall) -> (mesh::OneshotReceiver<()>, mesh::OneshotSender<()>) {
            let (entered_send, entered_recv) = mesh::oneshot();
            let (release_send, release_recv) = mesh::oneshot();
            *self.gate.lock() = Some(Gate {
                call,
                entered: entered_send,
                release: release_recv,
            });
            (entered_recv, release_send)
        }

        async fn wait(&self, call: GatedCall) {
            let gate = {
                let mut gate = self.gate.lock();
                if gate.as_ref().is_some_and(|gate| gate.call == call) {
                    gate.take()
                } else {
                    None
                }
            };
            if let Some(gate) = gate {
                gate.entered.send(());
                gate.release.await.unwrap();
            }
        }

        /// Returns true if any interrupt at `msi` is still registered.
        fn is_registered(&self, msi: MsiAddressData) -> bool {
            self.controller.deliver_interrupt(msi.address, msi.data);
            self.controller.get_next_interrupt().is_some()
        }
    }

    impl MapVpciInterrupt for GatedMapper {
        async fn register_interrupt(
            &self,
            vector_count: u32,
            params: &VpciInterruptParameters<'_>,
        ) -> Result<MsiAddressData, RegisterInterruptError> {
            let index = self.registers.fetch_add(1, Ordering::SeqCst);
            let r = self
                .controller
                .register_interrupt(vector_count, params)
                .await;
            self.wait(GatedCall::Register(index)).await;
            r
        }

        async fn unregister_interrupt(&self, address: u64, data: u32) {
            let index = self.unregisters.fetch_add(1, Ordering::SeqCst);
            self.controller.unregister_interrupt(address, data).await;
            self.wait(GatedCall::Unregister(index)).await;
        }
    }

    fn new_channel(
        driver: &DefaultDriver,
        device: Arc<CloseableMutex<dyn ChipsetDevice>>,
        msi_mapper: VpciInterruptMapper,
    ) -> (
        VpciChannel,
        VpciChannelState<FlatRingMem>,
        MockVpciGuestDevice,
    ) {
        let (host, guest) = connected_queues(16384);
        let (hardware_ids, bar_masks);
        {
            let mut device = device.lock();
            let pci = device.supports_pci().unwrap();
            hardware_ids = pci.probe_hardware_ids();
            bar_masks = pci.probe_bar_masks();
        }
        let config_space = VpciConfigSpace::new(
            ExternallyManagedMmioIntercepts.new_io_region("test", 2 * HV_PAGE_SIZE),
            None,
        );
        let state = VpciChannel {
            driver: VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone())).simple(),
            msi_mapper,
            config_space,
            instance_id: Guid::new_random(),
            serial_num: 0x1234,
            hardware_ids,
            bar_masks,
            vnode: None,
            max_protocol_version: protocol::ProtocolVersion::RB,
            device,
            bars_set: false,
            interrupts: Vec::new(),
            pending_call: None,
            eject: VpciBusEject::default(),
        };
        let eject = state.eject_control();
        let worker = VpciChannelState {
            conn: Connection { queue: host },
            state: ProtocolState::Init,
            eject_recv: eject.connect(),
        };
        (
            state,
            worker,
            MockVpciGuestDevice::new(guest, 0, hardware_ids, eject),
        )
    }

    #[derive(Debug, Error)]
    enum GuestError {
        #[error("queue error")]
        Queue(#[source] vmbus_async::queue::Error),
        #[error("guest memory access error")]
        Access(#[source] AccessError),
    }

    #[repr(C)]
    #[derive(FromBytes, IntoBytes, Immutable, KnownLayout)]
    struct Relations2 {
        header: protocol::QueryBusRelations2,
        device: protocol::DeviceDescription2,
    }

    impl MockVpciGuestDevice {
        fn new(
            queue: Queue<FlatRingMem>,
            _index: usize,
            config: HardwareIds,
            eject: VpciBusEject,
        ) -> Self {
            Self {
                config,
                host_queue: queue,
                transaction_id: AtomicU64::new(1),
                protocol_version: protocol::ProtocolVersion::VB,
                eject,
            }
        }

        async fn read_packet<T: IntoBytes + FromBytes + Immutable + KnownLayout>(
            &mut self,
            pkt_info: &mut ReadPacketInfo,
        ) -> Result<T, GuestError> {
            let mut queue = self.host_queue.split().0;
            let packet = queue.read().await.map_err(GuestError::Queue)?;
            match &*packet {
                IncomingPacket::Data(packet) => {
                    let result = packet.reader().read_plain().map_err(GuestError::Access)?;
                    *pkt_info = ReadPacketInfo::NewTransaction;
                    Ok(result)
                }
                IncomingPacket::Completion(completion) => {
                    let result: T = completion
                        .reader()
                        .read_plain()
                        .map_err(GuestError::Access)?;
                    *pkt_info = ReadPacketInfo::Completion(completion.transaction_id());
                    Ok(result)
                }
            }
        }

        async fn write_packet<T: IntoBytes + Immutable + KnownLayout>(
            &mut self,
            transaction_id: Option<u64>,
            payload: &T,
        ) -> Result<(), GuestError> {
            self.host_queue
                .split()
                .1
                .write(OutgoingPacket {
                    transaction_id: transaction_id.unwrap_or(0),
                    packet_type: if transaction_id.is_some() {
                        OutgoingPacketType::InBandWithCompletion
                    } else {
                        OutgoingPacketType::InBandNoCompletion
                    },
                    payload: &[payload.as_bytes()],
                })
                .await
                .map_err(GuestError::Queue)
        }

        async fn write_packet_with_header<T: IntoBytes + Immutable + KnownLayout>(
            &mut self,
            transaction_id: Option<u64>,
            header: &T,
            extra: &[u8],
        ) -> Result<(), GuestError> {
            self.host_queue
                .split()
                .1
                .write(OutgoingPacket {
                    transaction_id: transaction_id.unwrap_or(0),
                    packet_type: if transaction_id.is_some() {
                        OutgoingPacketType::InBandWithCompletion
                    } else {
                        OutgoingPacketType::InBandNoCompletion
                    },
                    payload: &[header.as_bytes(), extra],
                })
                .await
                .map_err(GuestError::Queue)
        }

        async fn negotiate_version(&mut self) {
            if let Err(vsp_version) = self.try_negotiate_version().await {
                self.protocol_version = vsp_version;
                self.try_negotiate_version().await.unwrap();
            }
        }

        async fn try_negotiate_version(&mut self) -> Result<(), protocol::ProtocolVersion> {
            let query_version = protocol::QueryProtocolVersion {
                message_type: protocol::MessageType::QUERY_PROTOCOL_VERSION,
                protocol_version: self.protocol_version,
            };
            let transaction_id = self.transaction_id.fetch_add(1, Ordering::Relaxed);
            self.write_packet(Some(transaction_id), &query_version)
                .await
                .unwrap();

            let mut pkt_info = ReadPacketInfo::None;
            let reply: protocol::QueryProtocolVersionReply =
                self.read_packet(&mut pkt_info).await.unwrap();
            if let ReadPacketInfo::Completion(id) = pkt_info {
                assert_eq!(id, transaction_id);
                if reply.status == protocol::Status::SUCCESS {
                    assert_eq!(reply.protocol_version, self.protocol_version);
                    Ok(())
                } else {
                    Err(reply.protocol_version)
                }
            } else {
                panic!("Unexpected version reply")
            }
        }

        async fn initiate_power_on(&mut self, base_address: u64) -> u64 {
            let power_on = protocol::FdoD0Entry {
                message_type: protocol::MessageType::FDO_D0_ENTRY,
                padding: 0,
                mmio_start: base_address,
            };
            let transaction_id = self.transaction_id.fetch_add(1, Ordering::Relaxed);
            self.write_packet(Some(transaction_id), &power_on)
                .await
                .unwrap();
            transaction_id
        }

        fn verify_device_relations2(&self, message: &Relations2) {
            let relations = &message.header;
            let device = &message.device;
            assert_eq!(relations.device_count, 1);
            assert_eq!(device.pnp_id.vendor_id, self.config.vendor_id);
            assert_eq!(device.pnp_id.device_id, self.config.device_id);
            assert_eq!(device.pnp_id.revision_id, self.config.revision_id);
            assert_eq!(device.pnp_id.prog_if, u8::from(self.config.prog_if));
            assert_eq!(device.pnp_id.sub_class, u8::from(self.config.sub_class));
            assert_eq!(device.pnp_id.base_class, u8::from(self.config.base_class));
            assert_eq!(device.pnp_id.sub_vendor_id, self.config.type0_sub_vendor_id);
            assert_eq!(device.pnp_id.sub_system_id, self.config.type0_sub_system_id);
            assert_eq!(device.slot, SlotNumber::new());
            assert_eq!(device.flags, protocol::DeviceDescription2Flags::new());
            assert_eq!(device.numa_node, 0);
            assert_eq!(device.rsvd, 0);
        }

        async fn start_device(&mut self, base_address: u64) {
            self.negotiate_version().await;
            let transaction_id = self.initiate_power_on(base_address).await;
            let mut pkt_info = ReadPacketInfo::None;
            let relations: Relations2 = self.read_packet(&mut pkt_info).await.unwrap();
            if let ReadPacketInfo::NewTransaction = pkt_info {
                assert_eq!(
                    relations.header.message_type,
                    protocol::MessageType::BUS_RELATIONS2
                );
                self.verify_device_relations2(&relations);
            } else {
                panic!("Expecting QueryBusRelations2 message in response to version.");
            }

            let mut pkt_info = ReadPacketInfo::None;
            let status: protocol::Status = self.read_packet(&mut pkt_info).await.unwrap();
            if let ReadPacketInfo::Completion(id) = pkt_info {
                assert_eq!(id, transaction_id);
                assert_eq!(status, protocol::Status::SUCCESS);
            } else {
                panic!("Unexpected D0 (power on) reply");
            }
        }

        // returns MSI address and data
        async fn register_interrupt(
            &mut self,
            vector: u8,
            target_processors: &[u16],
        ) -> (u64, u32) {
            let mut interrupt = protocol::MsiResourceDescriptor2 {
                vector,
                delivery_mode: protocol::DeliveryMode::FIXED,
                vector_count: 1,
                processor_count: target_processors.len() as u16,
                processor_array: Default::default(),
                reserved: 0,
            };
            interrupt.processor_array[..target_processors.len()].copy_from_slice(target_processors);
            let interrupt = protocol::CreateInterrupt2 {
                message_type: protocol::MessageType::CREATE_INTERRUPT2,
                slot: SlotNumber::new(),
                interrupt,
            };
            let transaction_id = self.transaction_id.fetch_add(1, Ordering::Relaxed);
            self.write_packet(Some(transaction_id), &interrupt)
                .await
                .unwrap();

            let mut pkt_info = ReadPacketInfo::None;
            let reply: protocol::CreateInterruptReply =
                self.read_packet(&mut pkt_info).await.unwrap();
            if let ReadPacketInfo::Completion(id) = pkt_info {
                assert_eq!(id, transaction_id);
                assert_eq!(reply.status, protocol::Status::SUCCESS);
            } else {
                panic!("Unexpected CreateInterrupt2 reply");
            }
            assert_eq!(reply.rsvd, 0);
            assert_eq!(reply.interrupt.message_count, 1);
            (reply.interrupt.address, reply.interrupt.data_payload)
        }

        /// Serializes `command` into a `VPCI_TDISP_COMMAND` vmbus packet for
        /// slot 0 and sends it to the server, requesting a completion.
        ///
        /// Returns the transaction id the completion will carry.
        async fn write_tdisp_command(&mut self, command: &tdisp::GuestToHostCommand) -> u64 {
            let serialized = tdisp::serialize_proto::serialize_command(command);

            let header = protocol::VpciTdispCommandHeader {
                message_type: protocol::MessageType::VPCI_TDISP_COMMAND,
                slot: SlotNumber::new(),
                data_length: serialized.len() as u64,
            };
            let transaction_id = self.transaction_id.fetch_add(1, Ordering::Relaxed);
            self.write_packet_with_header(Some(transaction_id), &header, serialized.as_bytes())
                .await
                .unwrap();
            transaction_id
        }

        /// Sends `command` and reads the completion as a bare status, for the
        /// cases where the server answers with a status alone and no TDISP
        /// payload.
        async fn send_tdisp_command_for_status(
            &mut self,
            command: tdisp::GuestToHostCommand,
        ) -> protocol::Status {
            let transaction_id = self.write_tdisp_command(&command).await;

            let mut pkt_info = ReadPacketInfo::None;
            let status: protocol::Status = self.read_packet(&mut pkt_info).await.unwrap();
            let ReadPacketInfo::Completion(id) = pkt_info else {
                panic!("unexpected TDISP command reply");
            };
            assert_eq!(id, transaction_id);
            status
        }

        /// Sends `command`, then reads the completion and deserializes the
        /// payload back to a [`tdisp::GuestToHostResponse`].
        async fn send_tdisp_command(
            &mut self,
            command: tdisp::GuestToHostCommand,
        ) -> tdisp::GuestToHostResponse {
            let transaction_id = self.write_tdisp_command(&command).await;

            let mut queue = self.host_queue.split().0;
            let packet = queue.read().await.map_err(GuestError::Queue).unwrap();
            match &*packet {
                IncomingPacket::Completion(completion) => {
                    assert_eq!(completion.transaction_id(), transaction_id);

                    // Read the entire completion payload at once before splitting it.
                    let all_bytes = completion
                        .reader()
                        .read_all()
                        .expect("reader should read entire payload");

                    let (reply_header, proto_bytes) =
                        protocol::VpciTdispCommandHeaderReply::read_from_prefix(&all_bytes)
                            .expect("completion payload too small to contain status");

                    assert_eq!(
                        reply_header.status,
                        protocol::Status::SUCCESS,
                        "tdisp command completion returned non-success status"
                    );

                    tracing::debug!(
                        reply_header_size = reply_header.as_bytes().len(),
                        "completion header size"
                    );
                    tracing::debug!(payload_size = proto_bytes.len(), "completion payload size");

                    // Read only data_length bytes from the payload.
                    let proto_bytes_shaved = &proto_bytes[..reply_header.data_length as usize];

                    tdisp::serialize_proto::deserialize_response(proto_bytes_shaved)
                        .expect("failed to deserialize GuestToHostResponse")
                }
                _ => panic!("unexpected incoming packet type"),
            }
        }

        /// Send a `VPCI_QUERY_ISOLATED_RESOURCES` packet for slot 0 and
        /// read the completion reply.
        async fn send_query_isolated_resources(&mut self) -> protocol::VpciIsolatedResourcesReply {
            let msg = protocol::VpciQueryIsolatedResources {
                message_type: protocol::MessageType::VPCI_QUERY_ISOLATED_RESOURCES,
                slot: SlotNumber::new(),
            };
            let transaction_id = self.transaction_id.fetch_add(1, Ordering::Relaxed);
            self.write_packet(Some(transaction_id), &msg).await.unwrap();

            let mut pkt_info = ReadPacketInfo::None;
            let reply: protocol::VpciIsolatedResourcesReply =
                self.read_packet(&mut pkt_info).await.unwrap();
            match pkt_info {
                ReadPacketInfo::Completion(id) => assert_eq!(id, transaction_id),
                _ => panic!("expected completion for QueryIsolatedResources"),
            }
            reply
        }

        /// Sends `header` followed by `extra` as a request that wants a
        /// completion, and returns its transaction id.
        async fn send_request<T: IntoBytes + Immutable + KnownLayout>(
            &mut self,
            header: &T,
            extra: &[u8],
        ) -> u64 {
            let transaction_id = self.transaction_id.fetch_add(1, Ordering::Relaxed);
            self.write_packet_with_header(Some(transaction_id), header, extra)
                .await
                .unwrap();
            transaction_id
        }

        /// Sends `ASSIGNED_RESOURCES2` with no BARs and one single-vector
        /// interrupt per entry of `vectors`, each targeting processor 0.
        async fn send_assigned_resources(&mut self, vectors: &[u8]) -> u64 {
            let header = protocol::DeviceTranslate {
                message_type: protocol::MessageType::ASSIGNED_RESOURCES2,
                slot: SlotNumber::new(),
                mmio_resources: FromZeros::new_zeroed(),
                msi_resource_count: vectors.len() as u32,
                reserved: 0,
            };
            let mut resources = Vec::new();
            for &vector in vectors {
                let mut descriptor = protocol::MsiResourceDescriptor2 {
                    vector,
                    delivery_mode: protocol::DeliveryMode::FIXED,
                    vector_count: 1,
                    processor_count: 1,
                    processor_array: Default::default(),
                    reserved: 0,
                };
                descriptor.processor_array[0] = 0;
                resources.extend_from_slice(protocol::MsiResource2::from(descriptor).as_bytes());
            }
            self.send_request(&header, &resources).await
        }

        /// Sends `CREATE_INTERRUPT2` for one vector targeting processor 0.
        async fn send_create_interrupt(&mut self, vector: u8) -> u64 {
            let mut interrupt = protocol::MsiResourceDescriptor2 {
                vector,
                delivery_mode: protocol::DeliveryMode::FIXED,
                vector_count: 1,
                processor_count: 1,
                processor_array: Default::default(),
                reserved: 0,
            };
            interrupt.processor_array[0] = 0;
            let message = protocol::CreateInterrupt2 {
                message_type: protocol::MessageType::CREATE_INTERRUPT2,
                slot: SlotNumber::new(),
                interrupt,
            };
            self.send_request(&message, &[]).await
        }

        /// Sends `RELEASE_RESOURCES` for slot 0.
        async fn send_release_resources(&mut self) -> u64 {
            let message = protocol::PdoMessage {
                message_type: protocol::MessageType::RELEASE_RESOURCES,
                slot: SlotNumber::new(),
            };
            self.send_request(&message, &[]).await
        }

        /// Sends `DELETE_INTERRUPT` for the interrupt at `msi`.
        async fn send_delete_interrupt(&mut self, msi: MsiAddressData) -> u64 {
            let message = protocol::DeleteInterrupt {
                message_type: protocol::MessageType::DELETE_INTERRUPT,
                slot: SlotNumber::new(),
                interrupt: protocol::MsiResourceRemapped {
                    reserved: 0,
                    message_count: 1,
                    data_payload: msi.data,
                    address: msi.address,
                },
            };
            self.send_request(&message, &[]).await
        }

        /// Sends `DEVICE_POWER_STATE_CHANGE` to `target_state` for slot 0.
        async fn send_power_change(&mut self, target_state: protocol::DevicePowerState) -> u64 {
            let message = protocol::DevicePowerChange {
                message_type: protocol::MessageType::DEVICE_POWER_STATE_CHANGE,
                slot: SlotNumber::new(),
                target_state,
            };
            self.send_request(&message, &[]).await
        }

        /// Sends `VPCI_QUERY_ISOLATED_RESOURCES` for slot 0.
        async fn send_isolated_resources_query(&mut self) -> u64 {
            let message = protocol::VpciQueryIsolatedResources {
                message_type: protocol::MessageType::VPCI_QUERY_ISOLATED_RESOURCES,
                slot: SlotNumber::new(),
            };
            self.send_request(&message, &[]).await
        }

        /// Sends `CURRENT_RESOURCE_REQUIREMENTS` for slot 0.
        async fn send_query_resources(&mut self) -> u64 {
            let message = protocol::QueryResourceRequirements {
                message_type: protocol::MessageType::CURRENT_RESOURCE_REQUIREMENTS,
                slot: SlotNumber::new(),
            };
            self.send_request(&message, &[]).await
        }

        /// Reads the next packet, which must be a completion, and returns its
        /// transaction id and payload.
        async fn read_completion(&mut self) -> (u64, Vec<u8>) {
            let mut queue = self.host_queue.split().0;
            let packet = queue.read().await.unwrap();
            let IncomingPacket::Completion(completion) = &*packet else {
                panic!("expected a completion");
            };
            (
                completion.transaction_id(),
                completion.reader().read_all().unwrap(),
            )
        }

        /// Sends a follow-up request after `transaction_id` and reads the next
        /// completion, which must be the one for `transaction_id`.
        ///
        /// The follow-up turns a request the server dropped into a failed
        /// assertion instead of a test that waits forever.
        async fn expect_completion(&mut self, transaction_id: u64) -> Vec<u8> {
            let follow_up = self.send_query_resources().await;
            let (id, payload) = self.read_completion().await;
            assert_eq!(
                id, transaction_id,
                "request {transaction_id} was never completed (next completion is for {id})"
            );
            let (id, _) = self.read_completion().await;
            assert_eq!(id, follow_up);
            payload
        }
    }

    /// Parses a `DeviceTranslateReply` with V2 interrupt resources.
    fn parse_translate_reply(payload: &[u8]) -> Vec<MsiAddressData> {
        let (reply, mut rest) = protocol::DeviceTranslateReply::read_from_prefix(payload).unwrap();
        assert_eq!(reply.status, protocol::Status::SUCCESS);
        let mut interrupts = Vec::new();
        for _ in 0..reply.msi_resource_count {
            let (resource, next) = protocol::MsiResource2::read_from_prefix(rest).unwrap();
            rest = next;
            let remapped = resource.remapped();
            assert_eq!(remapped.message_count, 1);
            interrupts.push(MsiAddressData {
                address: remapped.address,
                data: remapped.data_payload,
            });
        }
        interrupts
    }

    /// Registers one interrupt per entry of `vectors` through
    /// `ASSIGNED_RESOURCES2` and returns their address/data.
    async fn assign_interrupts(
        guest: &mut MockVpciGuestDevice,
        vectors: &[u8],
    ) -> Vec<MsiAddressData> {
        let transaction_id = guest.send_assigned_resources(vectors).await;
        parse_translate_reply(&guest.expect_completion(transaction_id).await)
    }

    /// A stop in the middle of `ASSIGNED_RESOURCES` keeps the request: after
    /// the restart it finishes from the interrupt it was waiting on, and the
    /// guest gets one completion with every interrupt, each registered once.
    #[async_test]
    async fn stop_mid_map_interrupts_completes_after_restart(driver: DefaultDriver) {
        let mapper = GatedMapper::new();
        let (mut control, mut guest) = controlled_device(&driver, mapper.clone());
        guest.start_device(0x140000000).await;

        let (entered, release) = mapper.hold(GatedCall::Register(1));
        let vectors = [0x30, 0x31, 0x32];
        let transaction_id = guest.send_assigned_resources(&vectors).await;
        entered.await.unwrap();

        control.stop().await;
        control.start();
        release.send(());

        let interrupts = parse_translate_reply(&guest.expect_completion(transaction_id).await);
        assert_eq!(interrupts.len(), vectors.len());
        assert_eq!(mapper.registers.load(Ordering::SeqCst), 3);
        for (msi, &vector) in interrupts.iter().zip(&vectors) {
            mapper.controller.deliver_interrupt(msi.address, msi.data);
            let delivered = mapper.controller.get_next_interrupt().unwrap();
            assert_eq!(delivered.vector, vector.into());
            assert_eq!(delivered.destination, 0);
        }
    }

    /// A stop in the middle of `RELEASE_RESOURCES` loses no interrupt: after
    /// the restart every interrupt is unregistered exactly once.
    #[async_test]
    async fn stop_mid_release_all_leaks_nothing(driver: DefaultDriver) {
        let mapper = GatedMapper::new();
        let (mut control, mut guest) = controlled_device(&driver, mapper.clone());
        guest.start_device(0x140000000).await;
        let interrupts = assign_interrupts(&mut guest, &[0x30, 0x31, 0x32]).await;

        let (entered, release) = mapper.hold(GatedCall::Unregister(1));
        let transaction_id = guest.send_release_resources().await;
        entered.await.unwrap();

        control.stop().await;
        control.start();
        release.send(());

        let payload = guest.expect_completion(transaction_id).await;
        let (status, _) = protocol::Status::read_from_prefix(&payload).unwrap();
        assert_eq!(status, protocol::Status::SUCCESS);
        for msi in interrupts {
            assert!(!mapper.is_registered(msi), "{msi:?} leaked");
        }
        assert_eq!(mapper.unregisters.load(Ordering::SeqCst), 3);
    }

    /// A stop in the middle of `DELETE_INTERRUPT` keeps the request: after
    /// the restart it completes and the interrupt is unregistered once.
    #[async_test]
    async fn stop_mid_delete_interrupt_completes_after_restart(driver: DefaultDriver) {
        let mapper = GatedMapper::new();
        let (mut control, mut guest) = controlled_device(&driver, mapper.clone());
        guest.start_device(0x140000000).await;
        let interrupts = assign_interrupts(&mut guest, &[0x30, 0x31]).await;

        let (entered, release) = mapper.hold(GatedCall::Unregister(0));
        let transaction_id = guest.send_delete_interrupt(interrupts[0]).await;
        entered.await.unwrap();

        control.stop().await;
        control.start();
        release.send(());

        let payload = guest.expect_completion(transaction_id).await;
        let (status, _) = protocol::Status::read_from_prefix(&payload).unwrap();
        assert_eq!(status, protocol::Status::SUCCESS);
        assert!(!mapper.is_registered(interrupts[0]));
        assert!(mapper.is_registered(interrupts[1]));
        assert_eq!(mapper.unregisters.load(Ordering::SeqCst), 1);

        // The deleted interrupt is gone from the channel too, so releasing
        // the resources unregisters only the one that is left.
        let transaction_id = guest.send_release_resources().await;
        guest.expect_completion(transaction_id).await;
        assert!(!mapper.is_registered(interrupts[1]));
        assert_eq!(mapper.unregisters.load(Ordering::SeqCst), 2);
    }

    /// Closing the channel while a request waits on the mapper finishes that
    /// call and unregisters what it registered.
    #[async_test]
    async fn close_mid_map_interrupts_leaks_nothing(driver: DefaultDriver) {
        let mapper = GatedMapper::new();
        let (mut control, mut guest) = controlled_device(&driver, mapper.clone());
        guest.start_device(0x140000000).await;

        let (entered, release) = mapper.hold(GatedCall::Register(1));
        guest.send_assigned_resources(&[0x30, 0x31]).await;
        entered.await.unwrap();

        control.stop().await;
        drop(control.remove());
        release.send(());
        SimpleVmbusDevice::<FlatRingMem>::close(&mut control.task_mut().0).await;

        assert_eq!(mapper.registers.load(Ordering::SeqCst), 2);
        assert_eq!(
            mapper.unregisters.load(Ordering::SeqCst),
            2,
            "close must unregister both interrupts"
        );
        for index in 0..2 {
            let msi = MsiAddressData {
                address: 0xfee00000 | (index << 2),
                data: 0,
            };
            assert!(!mapper.is_registered(msi), "{msi:?} leaked");
        }
    }

    /// An inspect while a request waits on the mapper does not lose the
    /// request.
    #[async_test]
    async fn inspect_during_pending_packet_does_not_wedge(driver: DefaultDriver) {
        let mapper = GatedMapper::new();
        let (mut control, mut guest) = controlled_device(&driver, mapper.clone());
        guest.start_device(0x140000000).await;

        let (entered, release) = mapper.hold(GatedCall::Register(0));
        let transaction_id = guest.send_create_interrupt(0x30).await;
        entered.await.unwrap();

        let mut inspection = InspectionBuilder::new("").inspect(&mut control);
        inspection.resolve().await;
        release.send(());

        let payload = guest.expect_completion(transaction_id).await;
        let (reply, _) = protocol::CreateInterruptReply::read_from_prefix(&payload).unwrap();
        assert_eq!(reply.status, protocol::Status::SUCCESS);
        assert_eq!(mapper.registers.load(Ordering::SeqCst), 1);
        mapper
            .controller
            .deliver_interrupt(reply.interrupt.address, reply.interrupt.data_payload);
        let delivered = mapper.controller.get_next_interrupt().unwrap();
        assert_eq!(delivered.vector, 0x30);
    }

    /// Closing the channel while a request waits on an unregister finishes
    /// that call and drops the entry, whatever its place in the list.
    #[async_test]
    async fn close_mid_delete_of_non_last_interrupt_leaks_nothing(driver: DefaultDriver) {
        let mapper = GatedMapper::new();
        let (mut control, mut guest) = controlled_device(&driver, mapper.clone());
        guest.start_device(0x140000000).await;
        let interrupts = assign_interrupts(&mut guest, &[0x30, 0x31, 0x32]).await;

        let (entered, release) = mapper.hold(GatedCall::Unregister(0));
        guest.send_delete_interrupt(interrupts[0]).await;
        entered.await.unwrap();

        control.stop().await;
        drop(control.remove());
        release.send(());
        SimpleVmbusDevice::<FlatRingMem>::close(&mut control.task_mut().0).await;

        assert_eq!(mapper.unregisters.load(Ordering::SeqCst), 3);
        for msi in interrupts {
            assert!(!mapper.is_registered(msi), "{msi:?} leaked");
        }
    }

    /// A stop while a power change waits on a deferred command register
    /// write keeps that write: the device sees one write for one request.
    #[async_test]
    async fn stop_mid_deferred_power_change_writes_command_once(driver: DefaultDriver) {
        let mapper = GatedMapper::new();
        let (mut control, mut guest, device) = controlled_holding_device(&driver, mapper);
        guest.start_device(0x140000000).await;

        device.writes.lock().clear();
        let entered = device.hold_write(COMMAND);
        let transaction_id = guest
            .send_power_change(protocol::DevicePowerState::D0)
            .await;
        entered.await.unwrap();

        control.stop().await;
        control.start();
        device.release_write();

        let payload = guest.expect_completion(transaction_id).await;
        let (status, _) = protocol::Status::read_from_prefix(&payload).unwrap();
        assert_eq!(status, protocol::Status::SUCCESS);
        let writes = device.command_writes();
        assert_eq!(
            writes, 1,
            "command register written {writes} times for one request"
        );
    }

    /// A stop while `ASSIGNED_RESOURCES` waits on a deferred BAR write
    /// resumes the BAR writes where they stopped.
    #[async_test]
    async fn stop_mid_deferred_bar_write_writes_each_bar_once(driver: DefaultDriver) {
        let mapper = GatedMapper::new();
        let (mut control, mut guest, device) = controlled_holding_device(&driver, mapper.clone());
        guest.start_device(0x140000000).await;

        device.writes.lock().clear();
        let entered = device.hold_write(BAR0 + 8);
        let transaction_id = guest.send_assigned_resources(&[0x30]).await;
        entered.await.unwrap();

        control.stop().await;
        control.start();
        device.release_write();

        let interrupts = parse_translate_reply(&guest.expect_completion(transaction_id).await);
        assert_eq!(interrupts.len(), 1);
        assert_eq!(mapper.registers.load(Ordering::SeqCst), 1);
        let writes = device.bar_writes();
        assert_eq!(writes, 6, "BARs written {writes} times for one request");
    }

    /// A stop while `RELEASE_RESOURCES` waits on a deferred BAR write skips
    /// the power-off it already did and resumes the BAR writes.
    #[async_test]
    async fn stop_mid_deferred_release_bar_write_skips_done_steps(driver: DefaultDriver) {
        let mapper = GatedMapper::new();
        let (mut control, mut guest, device) = controlled_holding_device(&driver, mapper.clone());
        guest.start_device(0x140000000).await;
        let interrupts = assign_interrupts(&mut guest, &[0x30]).await;

        device.writes.lock().clear();
        let entered = device.hold_write(BAR0);
        let transaction_id = guest.send_release_resources().await;
        entered.await.unwrap();

        control.stop().await;
        control.start();
        device.release_write();

        let payload = guest.expect_completion(transaction_id).await;
        let (status, _) = protocol::Status::read_from_prefix(&payload).unwrap();
        assert_eq!(status, protocol::Status::SUCCESS);
        let writes = device.command_writes();
        assert_eq!(
            writes, 1,
            "command register written {writes} times for one request"
        );
        let writes = device.bar_writes();
        assert_eq!(writes, 6, "BARs written {writes} times for one request");
        assert_eq!(mapper.unregisters.load(Ordering::SeqCst), 1);
        assert!(!mapper.is_registered(interrupts[0]));
    }

    /// A stop while `VPCI_QUERY_ISOLATED_RESOURCES` waits on the isolation
    /// report keeps that report: the device is asked for it once.
    #[async_test]
    async fn stop_mid_isolation_report_asks_once(driver: DefaultDriver) {
        let mapper = GatedMapper::new();
        let (mut control, mut guest, device) = controlled_holding_device(&driver, mapper);
        guest.protocol_version = protocol::ProtocolVersion::RB;
        guest.start_device(0x140000000).await;

        let (entered, release) = device.hold_report();
        let transaction_id = guest.send_isolated_resources_query().await;
        entered.await.unwrap();

        control.stop().await;
        control.start();
        release.send(());

        let payload = guest.expect_completion(transaction_id).await;
        let (reply, _) = protocol::VpciIsolatedResourcesReply::read_from_prefix(&payload).unwrap();
        assert_eq!(reply.status, protocol::Status::SUCCESS);
        let reports = device.reports.load(Ordering::SeqCst);
        assert_eq!(
            reports, 1,
            "isolation report asked {reports} times for one request"
        );
    }

    /// Closing the channel while a request waits on a deferred config space
    /// write waits for that write before writing anything else.
    #[async_test]
    async fn close_mid_deferred_write_waits_for_it(driver: DefaultDriver) {
        let mapper = GatedMapper::new();
        let (mut control, mut guest, device) = controlled_holding_device(&driver, mapper);
        guest.start_device(0x140000000).await;

        let entered = device.hold_write(COMMAND);
        guest
            .send_power_change(protocol::DevicePowerState::D0)
            .await;
        entered.await.unwrap();

        control.stop().await;
        drop(control.remove());
        device.writes.lock().clear();
        let mut close = pin!(SimpleVmbusDevice::<FlatRingMem>::close(
            &mut control.task_mut().0
        ));
        let poll = close.as_mut().poll(&mut Context::from_waker(Waker::noop()));
        assert!(poll.is_pending(), "close must wait for the deferred write");
        assert!(device.writes.lock().is_empty());
        device.release_write();
        close.await;
    }

    /// Closing the channel while a request waits on the isolation report
    /// finishes the report.
    #[async_test]
    async fn close_mid_isolation_report_finishes_it(driver: DefaultDriver) {
        let mapper = GatedMapper::new();
        let (mut control, mut guest, device) = controlled_holding_device(&driver, mapper);
        guest.protocol_version = protocol::ProtocolVersion::RB;
        guest.start_device(0x140000000).await;

        let (entered, release) = device.hold_report();
        guest.send_isolated_resources_query().await;
        entered.await.unwrap();

        control.stop().await;
        drop(control.remove());
        release.send(());
        SimpleVmbusDevice::<FlatRingMem>::close(&mut control.task_mut().0).await;

        assert_eq!(device.reports.load(Ordering::SeqCst), 1);
        assert_eq!(device.reports_finished.load(Ordering::SeqCst), 1);
    }

    /// A stopped channel keeps the isolation report it asked for running, so
    /// a report that holds a device lock does not hold it for the whole stop.
    #[async_test]
    async fn isolation_report_runs_while_stopped(driver: DefaultDriver) {
        let mapper = GatedMapper::new();
        let (mut control, mut guest, device) = controlled_holding_device(&driver, mapper);
        guest.protocol_version = protocol::ProtocolVersion::RB;
        guest.start_device(0x140000000).await;

        let (entered, release) = device.hold_report();
        let transaction_id = guest.send_isolated_resources_query().await;
        entered.await.unwrap();

        control.stop().await;
        release.send(());
        let mut timer = PolledTimer::new(&driver);
        let deadline = Instant::now() + Duration::from_secs(10);
        while device.reports_finished.load(Ordering::SeqCst) == 0 {
            assert!(
                Instant::now() < deadline,
                "isolation report did not finish while the channel was stopped"
            );
            timer.sleep(Duration::from_millis(10)).await;
        }

        control.start();
        let payload = guest.expect_completion(transaction_id).await;
        let (reply, _) = protocol::VpciIsolatedResourcesReply::read_from_prefix(&payload).unwrap();
        assert_eq!(reply.status, protocol::Status::SUCCESS);
        assert_eq!(device.reports.load(Ordering::SeqCst), 1);
    }

    /// A config space call left by a stopped request belongs to one step. A
    /// different step finding it is a bug, not a write it may skip.
    #[async_test]
    #[should_panic(expected = "config write pending for another step")]
    async fn config_write_pending_for_another_step_panics(driver: DefaultDriver) {
        let state = Arc::new(HoldingState::default());
        let pci = Arc::new(CloseableMutex::new(HoldingDevice {
            config_space: test_config_space(),
            state: state.clone(),
        }));
        let (mut dev, _runner, _guest) =
            new_channel(&driver, pci, VpciInterruptMapper::new(GatedMapper::new()));

        let entered = state.hold_write(COMMAND);
        {
            let mut power = pin!(dev.set_power(true));
            let poll = power.as_mut().poll(&mut Context::from_waker(Waker::noop()));
            assert!(poll.is_pending());
        }
        entered.await.unwrap();
        state.release_write();

        dev.set_bars(&[MmioResource::default(); 6]).await.unwrap();
    }

    const COMMAND: u16 = 0x4;
    const BAR0: u16 = 0x10;

    /// A device that can hold one config space write and its isolation report
    /// until the test releases them, and counts both.
    struct HoldingDevice {
        config_space: ConfigSpaceType0Emulator,
        state: Arc<HoldingState>,
    }

    #[derive(Default)]
    struct HoldingState {
        /// The offset of each config space write, in order.
        writes: Mutex<Vec<u16>>,
        /// The offset whose next write is held, and where to say it was.
        write_hold: Mutex<Option<(u16, mesh::OneshotSender<()>)>>,
        held_write: Mutex<Option<DeferredWrite>>,
        /// The isolation reports asked for, and the ones that finished.
        reports: AtomicU32,
        reports_finished: AtomicU32,
        report_hold: Mutex<Option<(mesh::OneshotSender<()>, mesh::OneshotReceiver<()>)>>,
    }

    impl HoldingState {
        /// Defers the next write to `offset`. Returns a receiver that fires
        /// when that write is made.
        fn hold_write(&self, offset: u16) -> mesh::OneshotReceiver<()> {
            let (send, recv) = mesh::oneshot();
            *self.write_hold.lock() = Some((offset, send));
            recv
        }

        /// Completes the deferred write.
        fn release_write(&self) {
            self.held_write
                .lock()
                .take()
                .expect("no write is held")
                .complete();
        }

        /// Holds the next isolation report. Returns a receiver that fires
        /// when it starts waiting, and a sender that lets it finish.
        fn hold_report(&self) -> (mesh::OneshotReceiver<()>, mesh::OneshotSender<()>) {
            let (entered_send, entered_recv) = mesh::oneshot();
            let (release_send, release_recv) = mesh::oneshot();
            *self.report_hold.lock() = Some((entered_send, release_recv));
            (entered_recv, release_send)
        }

        fn command_writes(&self) -> usize {
            self.writes.lock().iter().filter(|&&o| o == COMMAND).count()
        }

        fn bar_writes(&self) -> usize {
            self.writes
                .lock()
                .iter()
                .filter(|&&o| (BAR0..BAR0 + 24).contains(&o))
                .count()
        }
    }

    impl InspectMut for HoldingDevice {
        fn inspect_mut(&mut self, req: inspect::Request<'_>) {
            req.ignore();
        }
    }

    impl ChipsetDevice for HoldingDevice {
        fn supports_pci(&mut self) -> Option<&mut dyn PciConfigSpace> {
            Some(self)
        }

        fn supports_tdisp_relay(&mut self) -> Option<&mut dyn tdisp::TdispRelayedDeviceTarget> {
            Some(self)
        }
    }

    impl PciConfigSpace for HoldingDevice {
        fn pci_cfg_read(&mut self, offset: u16, value: ByteEnabledDwordRead<'_>) -> IoResult {
            self.config_space.read_byte_enabled(offset, value)
        }

        fn pci_cfg_write(&mut self, offset: u16, value: ByteEnabledDwordWrite) -> IoResult {
            self.state.writes.lock().push(offset);
            let r = self.config_space.write_byte_enabled(offset, value);
            let hold = {
                let mut hold = self.state.write_hold.lock();
                if hold.as_ref().is_some_and(|(o, _)| *o == offset) {
                    hold.take()
                } else {
                    None
                }
            };
            let Some((_, entered)) = hold else {
                return r;
            };
            let (write, token) = defer_write();
            *self.state.held_write.lock() = Some(write);
            entered.send(());
            IoResult::Defer(token)
        }
    }

    impl tdisp::TdispRelayedDeviceTarget for HoldingDevice {
        fn tdisp_isolation_report(
            &mut self,
        ) -> std::pin::Pin<Box<dyn Future<Output = tdisp::TdispIsolationReport> + Send + 'static>>
        {
            let state = self.state.clone();
            state.reports.fetch_add(1, Ordering::SeqCst);
            let hold = state.report_hold.lock().take();
            Box::pin(async move {
                if let Some((entered, release)) = hold {
                    entered.send(());
                    release.await.unwrap();
                }
                state.reports_finished.fetch_add(1, Ordering::SeqCst);
                tdisp::TdispIsolationReport::NotTdispCapable
            })
        }
    }

    #[derive(Inspect, InspectMut)]
    #[inspect(skip)]
    struct NullDevice {
        config_space: ConfigSpaceType0Emulator,
    }

    impl ChipsetDevice for NullDevice {
        fn supports_mmio(&mut self) -> Option<&mut dyn MmioIntercept> {
            Some(self)
        }

        fn supports_pci(&mut self) -> Option<&mut dyn PciConfigSpace> {
            Some(self)
        }
    }

    impl MmioIntercept for NullDevice {
        fn mmio_read(&mut self, _address: u64, _data: &mut [u8]) -> IoResult {
            IoResult::Ok
        }
        fn mmio_write(&mut self, _address: u64, _data: &[u8]) -> IoResult {
            IoResult::Ok
        }
    }

    impl PciConfigSpace for NullDevice {
        fn pci_cfg_read(&mut self, offset: u16, value: ByteEnabledDwordRead<'_>) -> IoResult {
            self.config_space.read_byte_enabled(offset, value)
        }

        fn pci_cfg_write(&mut self, offset: u16, value: ByteEnabledDwordWrite) -> IoResult {
            self.config_space.write_byte_enabled(offset, value)
        }
    }

    #[async_test]
    async fn verify_simple_device(driver: DefaultDriver) {
        let msi_controller = TestVpciInterruptController::new();
        let pci_config = HardwareIds {
            vendor_id: 0x123,
            device_id: 0x789,
            revision_id: 1,
            prog_if: ProgrammingInterface::NONE,
            base_class: ClassCode::BASE_SYSTEM_PERIPHERAL,
            sub_class: Subclass::BASE_SYSTEM_PERIPHERAL_OTHER,
            type0_sub_vendor_id: 0x456,
            type0_sub_system_id: 0x1,
        };

        let pci = Arc::new(CloseableMutex::new(NullDevice {
            config_space: ConfigSpaceType0Emulator::new(
                pci_config,
                Vec::new(),
                Vec::new(),
                DeviceBars::new(),
            ),
        }));
        let mut guest_driver = connected_device(&driver, pci.clone(), msi_controller);
        let base_address = 0x140000000;
        guest_driver.start_device(base_address).await;
    }

    #[async_test]
    async fn eject_complete_requires_status() {
        let (mut host, mut guest) = connected_queues(16384);
        let message = protocol::PdoMessage {
            message_type: protocol::MessageType::EJECT_COMPLETE,
            slot: SlotNumber::new(),
        };
        guest
            .split()
            .1
            .write(OutgoingPacket {
                transaction_id: 0,
                packet_type: OutgoingPacketType::InBandNoCompletion,
                payload: &[message.as_bytes()],
            })
            .await
            .unwrap();

        let mut reader = host.split().0;
        let packet = reader.read().await.unwrap();
        let IncomingPacket::Data(packet) = &*packet else {
            panic!("expected an in-band packet");
        };
        assert!(matches!(
            super::parse_packet(&super::read_packet(packet).unwrap()),
            Err(super::PacketError::PacketTooSmall("eject complete"))
        ));
    }

    #[async_test]
    async fn eject_waits_for_guest_completion(driver: DefaultDriver) {
        let msi_controller = TestVpciInterruptController::new();
        let pci_config = HardwareIds {
            vendor_id: 0x123,
            device_id: 0x789,
            revision_id: 1,
            prog_if: ProgrammingInterface::NONE,
            base_class: ClassCode::BASE_SYSTEM_PERIPHERAL,
            sub_class: Subclass::BASE_SYSTEM_PERIPHERAL_OTHER,
            type0_sub_vendor_id: 0x456,
            type0_sub_system_id: 0x1,
        };
        let pci = Arc::new(CloseableMutex::new(NullDevice {
            config_space: ConfigSpaceType0Emulator::new(
                pci_config,
                Vec::new(),
                Vec::new(),
                DeviceBars::new(),
            ),
        }));
        let mut guest_driver = connected_device(&driver, pci, msi_controller);
        guest_driver.start_device(0x140000000).await;

        let eject = guest_driver.eject.clone();
        let eject_task = driver.spawn("eject", async move { eject.eject().await });
        let mut packet_info = ReadPacketInfo::None;
        let request: protocol::PdoMessage =
            guest_driver.read_packet(&mut packet_info).await.unwrap();
        assert!(matches!(packet_info, ReadPacketInfo::NewTransaction));
        assert_eq!(request.message_type, protocol::MessageType::EJECT);
        assert_eq!(request.slot, SlotNumber::new());

        let error = guest_driver.eject.eject().await.unwrap_err();
        assert!(format!("{error:#}").contains("VPCI device eject already in progress"));

        guest_driver
            .write_packet(
                None,
                &protocol::DeviceEjectComplete {
                    message_type: protocol::MessageType::EJECT_COMPLETE,
                    slot: SlotNumber::new(),
                    status: protocol::Status::SUCCESS,
                },
            )
            .await
            .unwrap();
        eject_task.await.unwrap();
    }

    #[async_test]
    async fn verify_version_negotiation(driver: DefaultDriver) {
        let msi_controller = TestVpciInterruptController::new();
        let pci_config = HardwareIds {
            vendor_id: 0x123,
            device_id: 0x789,
            revision_id: 1,
            prog_if: ProgrammingInterface::NONE,
            base_class: ClassCode::BASE_SYSTEM_PERIPHERAL,
            sub_class: Subclass::BASE_SYSTEM_PERIPHERAL_OTHER,
            type0_sub_vendor_id: 0x456,
            type0_sub_system_id: 0x1,
        };
        let pci = Arc::new(CloseableMutex::new(NullDevice {
            config_space: ConfigSpaceType0Emulator::new(
                pci_config,
                Vec::new(),
                Vec::new(),
                DeviceBars::new(),
            ),
        }));
        let mut guest_driver = connected_device(&driver, pci.clone(), msi_controller);
        guest_driver.protocol_version = protocol::ProtocolVersion(0x00020000);
        let base_address = 0x140000000;
        guest_driver.start_device(base_address).await;
    }

    /// Sends a single `QueryProtocolVersion` packet with `requested` and
    /// returns the `(status, echoed_version)` from the reply without asserting
    /// anything about the echoed version (unlike `negotiate_version`, which
    /// expects the echo to match the request).
    async fn query_version_reply(
        guest: &mut MockVpciGuestDevice,
        requested: protocol::ProtocolVersion,
    ) -> (protocol::Status, protocol::ProtocolVersion) {
        let query = protocol::QueryProtocolVersion {
            message_type: protocol::MessageType::QUERY_PROTOCOL_VERSION,
            protocol_version: requested,
        };
        let transaction_id = guest.transaction_id.fetch_add(1, Ordering::Relaxed);
        guest
            .write_packet(Some(transaction_id), &query)
            .await
            .unwrap();

        let mut pkt_info = ReadPacketInfo::None;
        let reply: protocol::QueryProtocolVersionReply =
            guest.read_packet(&mut pkt_info).await.unwrap();
        match pkt_info {
            ReadPacketInfo::Completion(id) => assert_eq!(id, transaction_id),
            _ => panic!("expected completion"),
        }
        (reply.status, reply.protocol_version)
    }

    /// Verify that `QUERY_PROTOCOL_VERSION` only echoes back `RB` when
    /// the guest requested `RB`, and echoes `VB` for every other
    /// supported version. Unsupported versions still return
    /// `REVISION_MISMATCH` with `VB`.
    #[async_test]
    async fn verify_version_negotiation_rb_gated(driver: DefaultDriver) {
        let msi_controller = TestVpciInterruptController::new();
        let pci_config = HardwareIds {
            vendor_id: 0x123,
            device_id: 0x789,
            revision_id: 1,
            prog_if: ProgrammingInterface::NONE,
            base_class: ClassCode::BASE_SYSTEM_PERIPHERAL,
            sub_class: Subclass::BASE_SYSTEM_PERIPHERAL_OTHER,
            type0_sub_vendor_id: 0x456,
            type0_sub_system_id: 0x1,
        };

        // Legacy versions: server accepts them and echoes `VB`.
        for requested in [
            protocol::ProtocolVersion::RS1,
            protocol::ProtocolVersion::VB,
            protocol::ProtocolVersion::FE,
            protocol::ProtocolVersion::GE,
            protocol::ProtocolVersion::DT,
        ] {
            let pci = Arc::new(CloseableMutex::new(NullDevice {
                config_space: ConfigSpaceType0Emulator::new(
                    pci_config,
                    Vec::new(),
                    Vec::new(),
                    DeviceBars::new(),
                ),
            }));
            let mut guest = connected_device(&driver, pci, msi_controller.clone());
            let (status, echoed) = query_version_reply(&mut guest, requested).await;
            assert_eq!(
                status,
                protocol::Status::SUCCESS,
                "request {:?} should succeed",
                requested
            );
            assert_eq!(
                echoed,
                protocol::ProtocolVersion::VB,
                "request {:?} must echo VB",
                requested
            );
        }

        // RB: server accepts and echoes `RB`.
        {
            let pci = Arc::new(CloseableMutex::new(NullDevice {
                config_space: ConfigSpaceType0Emulator::new(
                    pci_config,
                    Vec::new(),
                    Vec::new(),
                    DeviceBars::new(),
                ),
            }));
            let mut guest = connected_device(&driver, pci, msi_controller.clone());
            let (status, echoed) =
                query_version_reply(&mut guest, protocol::ProtocolVersion::RB).await;
            assert_eq!(status, protocol::Status::SUCCESS);
            assert_eq!(echoed, protocol::ProtocolVersion::RB);
        }

        // Unknown version: rejected with VB.
        {
            let pci = Arc::new(CloseableMutex::new(NullDevice {
                config_space: ConfigSpaceType0Emulator::new(
                    pci_config,
                    Vec::new(),
                    Vec::new(),
                    DeviceBars::new(),
                ),
            }));
            let mut guest = connected_device(&driver, pci, msi_controller);
            let (status, echoed) =
                query_version_reply(&mut guest, protocol::ProtocolVersion(0x00020000)).await;
            assert_eq!(status, protocol::Status::REVISION_MISMATCH);
            assert_eq!(echoed, protocol::ProtocolVersion::VB);
        }
    }

    #[async_test]
    async fn verify_simple_capability(driver: DefaultDriver) {
        let msi_conn = MsiConnection::new();
        let pci_config = HardwareIds {
            vendor_id: 0x123,
            device_id: 0x789,
            revision_id: 1,
            prog_if: ProgrammingInterface::NONE,
            base_class: ClassCode::BASE_SYSTEM_PERIPHERAL,
            sub_class: Subclass::BASE_SYSTEM_PERIPHERAL_OTHER,
            type0_sub_vendor_id: 0x456,
            type0_sub_system_id: 0x1,
        };
        let (_msix, msix_capability) =
            pci_core::capabilities::msix::MsixEmulator::new(0, 64, &msi_conn.target());

        let msi_controller = TestVpciInterruptController::new();
        msi_conn.connect(msi_controller.signal_msi());

        let pci = Arc::new(CloseableMutex::new(NullDevice {
            config_space: ConfigSpaceType0Emulator::new(
                pci_config,
                vec![Box::new(msix_capability)],
                Vec::new(),
                DeviceBars::new(),
            ),
        }));
        let mut guest_driver = connected_device(&driver, pci.clone(), msi_controller);
        let base_address = 0x120000000;
        guest_driver.start_device(base_address).await;
    }

    #[async_test]
    async fn verify_mmio(driver: DefaultDriver) {
        let msi_controller = TestVpciInterruptController::new();
        let pci_config = HardwareIds {
            vendor_id: 0x123,
            device_id: 0x789,
            revision_id: 1,
            prog_if: ProgrammingInterface::NONE,
            base_class: ClassCode::BASE_SYSTEM_PERIPHERAL,
            sub_class: Subclass::BASE_SYSTEM_PERIPHERAL_OTHER,
            type0_sub_vendor_id: 0x456,
            type0_sub_system_id: 0x1,
        };

        let pci = Arc::new(CloseableMutex::new(NullDevice {
            config_space: ConfigSpaceType0Emulator::new(
                pci_config,
                Vec::new(),
                Vec::new(),
                DeviceBars::new().bar0(0x1000, BarMemoryKind::Dummy),
            ),
        }));
        let mut guest_driver = connected_device(&driver, pci.clone(), msi_controller);

        let base_address = 0x80000000;
        guest_driver.start_device(base_address).await;
        for i in 0..6 {
            let result = pci.lock().pci_cfg_write(
                0x10 + 4 * i,
                ByteEnabledDwordWrite::with_all_bytes_enabled(0xffffffff),
            );
            complete_write(result).await;
        }

        let mut value = 0;
        pci.lock()
            .pci_cfg_read(
                0x10,
                ByteEnabledDwordRead::with_all_bytes_enabled(&mut value),
            )
            .unwrap();
        assert_eq!(value & 0xfffffff0, 0xfffff000);
        assert_eq!(value & 0x4, 0x4); // 64-bit BAR
        assert_eq!(value & 0x8, 0x8); // prefetchable
        pci.lock()
            .pci_cfg_read(
                0x14,
                ByteEnabledDwordRead::with_all_bytes_enabled(&mut value),
            )
            .unwrap();
        assert_eq!(value, 0xffffffff);
        pci.lock()
            .pci_cfg_read(
                0x18,
                ByteEnabledDwordRead::with_all_bytes_enabled(&mut value),
            )
            .unwrap();
        assert_eq!(value, 0);
        pci.lock()
            .pci_cfg_read(
                0x1c,
                ByteEnabledDwordRead::with_all_bytes_enabled(&mut value),
            )
            .unwrap();
        assert_eq!(value, 0);
        pci.lock()
            .pci_cfg_read(
                0x20,
                ByteEnabledDwordRead::with_all_bytes_enabled(&mut value),
            )
            .unwrap();
        assert_eq!(value, 0);
        pci.lock()
            .pci_cfg_read(
                0x24,
                ByteEnabledDwordRead::with_all_bytes_enabled(&mut value),
            )
            .unwrap();
        assert_eq!(value, 0);

        complete_write(
            pci.lock()
                .pci_cfg_write(0x14, ByteEnabledDwordWrite::with_all_bytes_enabled(0x20)),
        )
        .await;
        complete_write(
            pci.lock()
                .pci_cfg_write(0x10, ByteEnabledDwordWrite::with_all_bytes_enabled(0x0)),
        )
        .await;
        pci.lock()
            .pci_cfg_read(
                0x10,
                ByteEnabledDwordRead::with_all_bytes_enabled(&mut value),
            )
            .unwrap();
        assert_eq!(value & 0xfffffff0, 0);
        assert_eq!(value & 0x4, 0x4); // 64-bit BAR
        assert_eq!(value & 0x8, 0x8); // prefetchable
        pci.lock()
            .pci_cfg_read(
                0x14,
                ByteEnabledDwordRead::with_all_bytes_enabled(&mut value),
            )
            .unwrap();
        assert_eq!(value, 0x20);

        complete_write(
            pci.lock().pci_cfg_write(
                0x4,
                ByteEnabledDwordWrite::with_all_bytes_enabled(
                    pci_core::spec::cfg_space::Command::new()
                        .with_mmio_enabled(true)
                        .into_bits() as u32,
                ),
            ),
        )
        .await;

        // Writes to BAR address are not allowed once MMIO is enabled.
        complete_write(pci.lock().pci_cfg_write(
            0x14,
            ByteEnabledDwordWrite::with_all_bytes_enabled(0xffffffff),
        ))
        .await;
        complete_write(pci.lock().pci_cfg_write(
            0x10,
            ByteEnabledDwordWrite::with_all_bytes_enabled(0xffffffff),
        ))
        .await;
        pci.lock()
            .pci_cfg_read(
                0x10,
                ByteEnabledDwordRead::with_all_bytes_enabled(&mut value),
            )
            .unwrap();
        assert_eq!(value & 0xfffffff0, 0);
        assert_eq!(value & 0x4, 0x4); // 64-bit BAR
        assert_eq!(value & 0x8, 0x8); // prefetchable
        pci.lock()
            .pci_cfg_read(
                0x14,
                ByteEnabledDwordRead::with_all_bytes_enabled(&mut value),
            )
            .unwrap();
        assert_eq!(value, 0x20);
    }

    #[derive(Inspect, InspectMut)]
    #[inspect(skip)]
    struct TestDevice {
        config_space: ConfigSpaceType0Emulator,
        tdisp_interface: TdispHostDeviceTargetEmulator,
        /// If `Some`, the device also advertises
        /// `TdispRelayedDeviceTarget` and returns the stored report. If `None`,
        /// the device does not relay a TDISP interface, which is the
        /// chipset-device default.
        isolation_report: Option<tdisp::TdispIsolationReport>,
    }
    impl TestDevice {
        fn new(register_mmio: &mut dyn RegisterMmioIntercept) -> Self {
            Self {
                config_space: ConfigSpaceType0Emulator::new(
                    HardwareIds {
                        vendor_id: 0x123,
                        device_id: 0x789,
                        revision_id: 1,
                        prog_if: ProgrammingInterface::NONE,
                        base_class: ClassCode::BASE_SYSTEM_PERIPHERAL,
                        sub_class: Subclass::BASE_SYSTEM_PERIPHERAL_OTHER,
                        type0_sub_vendor_id: 0x456,
                        type0_sub_system_id: 0x1,
                    },
                    Vec::new(),
                    Vec::new(),
                    DeviceBars::new()
                        .bar0(
                            0x1000,
                            BarMemoryKind::Intercept(register_mmio.new_io_region("bar0", 0x1000)),
                        )
                        .bar2(
                            0x2000,
                            BarMemoryKind::Intercept(register_mmio.new_io_region("bar2", 0x2000)),
                        ),
                ),
                tdisp_interface: tdisp::test_helpers::new_null_tdisp_interface("vpci-unit-test"),
                isolation_report: None,
            }
        }

        fn with_isolation_report(mut self, report: tdisp::TdispIsolationReport) -> Self {
            self.isolation_report = Some(report);
            self
        }

        fn read_bar_u32(&self, bar: u8, offset: u64) -> u32 {
            if bar == 0 && offset == 0 {
                1
            } else if bar == 0 && offset == 4 {
                2
            } else if bar == 2 && offset == 0 {
                3
            } else if bar == 2 && offset == HV_PAGE_SIZE {
                4
            } else {
                panic!("Unexpected address {}/{:#x}", bar, offset);
            }
        }

        fn write_bar_u32(&mut self, bar: u8, offset: u64, val: u32) {
            if bar == 0 && offset == 0 {
                assert_eq!(val, 1);
            } else if bar == 0 && offset == 4 {
                assert_eq!(val, 2);
            } else if bar == 2 && offset == 0 {
                assert_eq!(val, 3);
            } else if bar == 2 && offset == HV_PAGE_SIZE {
                assert_eq!(val, 4);
            } else {
                panic!("Unexpected address {}/{:#x}", bar, offset);
            }
        }
    }

    impl ChipsetDevice for TestDevice {
        fn supports_mmio(&mut self) -> Option<&mut dyn MmioIntercept> {
            Some(self)
        }

        fn supports_pci(&mut self) -> Option<&mut dyn PciConfigSpace> {
            Some(self)
        }

        fn supports_tdisp_host(&mut self) -> Option<&mut dyn tdisp::TdispHostDeviceTarget> {
            Some(&mut self.tdisp_interface)
        }

        fn supports_tdisp_relay(&mut self) -> Option<&mut dyn tdisp::TdispRelayedDeviceTarget> {
            if self.isolation_report.is_some() {
                Some(self)
            } else {
                None
            }
        }
    }

    impl tdisp::TdispRelayedDeviceTarget for TestDevice {
        fn tdisp_isolation_report(
            &mut self,
        ) -> std::pin::Pin<Box<dyn Future<Output = tdisp::TdispIsolationReport> + Send + 'static>>
        {
            let report = self
                .isolation_report
                .expect("isolation_report must be set when supports_tdisp_relay returns Some");
            Box::pin(async move { report })
        }
    }

    impl MmioIntercept for TestDevice {
        fn mmio_read(&mut self, address: u64, data: &mut [u8]) -> IoResult {
            if let Some((bar, offset)) = self.config_space.find_bar(address) {
                read_as_u32_chunks(offset, data, |offset| self.read_bar_u32(bar, offset))
            }
            IoResult::Ok
        }

        fn mmio_write(&mut self, address: u64, data: &[u8]) -> IoResult {
            if let Some((bar, offset)) = self.config_space.find_bar(address) {
                write_as_u32_chunks(offset, data, |offset, request_type| match request_type {
                    ReadWriteRequestType::Write(value) => {
                        self.write_bar_u32(bar, offset, value);
                        None
                    }
                    ReadWriteRequestType::Read => Some(self.read_bar_u32(bar, offset)),
                })
            }
            IoResult::Ok
        }
    }

    impl PciConfigSpace for TestDevice {
        fn pci_cfg_read(&mut self, offset: u16, value: ByteEnabledDwordRead<'_>) -> IoResult {
            self.config_space.read_byte_enabled(offset, value)
        }
        fn pci_cfg_write(&mut self, offset: u16, value: ByteEnabledDwordWrite) -> IoResult {
            self.config_space.write_byte_enabled(offset, value)
        }
    }

    #[async_test]
    async fn verify_simple_device_registers(driver: DefaultDriver) {
        let msi_controller = TestVpciInterruptController::new();

        let vm_chipset = TestChipset::default();
        let pci = vm_chipset
            .device_builder("test")
            .with_external_pci()
            .add(|services| TestDevice::new(&mut services.register_mmio()))
            .unwrap();
        let mut guest_driver = connected_device(&driver, pci.clone(), msi_controller);
        let base_address = 0x1000000;
        guest_driver.start_device(base_address).await;

        let write_u32 = |address, value: u32| {
            assert!(
                vm_chipset
                    .mmio_write(address, &value.to_ne_bytes())
                    .is_some()
            );
        };
        let read_u32 = |address| {
            let mut value = [0; 4];
            assert!(vm_chipset.mmio_read(address, &mut value).is_some());
            u32::from_ne_bytes(value)
        };

        let bar_address1 = 0x2000000000;
        complete_write(pci.lock().pci_cfg_write(
            0x14,
            ByteEnabledDwordWrite::with_all_bytes_enabled(
                u32::try_from(bar_address1 >> 32).unwrap(),
            ),
        ))
        .await;
        complete_write(pci.lock().pci_cfg_write(
            0x10,
            ByteEnabledDwordWrite::with_all_bytes_enabled(
                u32::try_from(bar_address1 & 0xffffffff).unwrap(),
            ),
        ))
        .await;

        let bar_address2: u64 = 0x4000;
        complete_write(pci.lock().pci_cfg_write(
            0x1c,
            ByteEnabledDwordWrite::with_all_bytes_enabled(
                u32::try_from(bar_address2 >> 32).unwrap(),
            ),
        ))
        .await;
        complete_write(pci.lock().pci_cfg_write(
            0x18,
            ByteEnabledDwordWrite::with_all_bytes_enabled(
                u32::try_from(bar_address2 & 0xffffffff).unwrap(),
            ),
        ))
        .await;

        complete_write(
            pci.lock().pci_cfg_write(
                0x4,
                ByteEnabledDwordWrite::with_all_bytes_enabled(
                    pci_core::spec::cfg_space::Command::new()
                        .with_mmio_enabled(true)
                        .into_bits() as u32,
                ),
            ),
        )
        .await;

        assert_eq!(read_u32(bar_address1), 1);
        assert_eq!(read_u32(bar_address1 + 4), 2);
        assert_eq!(read_u32(bar_address2), 3);
        assert_eq!(read_u32(bar_address2 + HV_PAGE_SIZE), 4);
        write_u32(bar_address1, 1);
        write_u32(bar_address1 + 4, 2);
        write_u32(bar_address2, 3);
        write_u32(bar_address2 + HV_PAGE_SIZE, 4);
    }

    /// Verifies that the TDISP guest protocol can be negotiated correctly over a hosted VMBUS channel.
    /// This test covers:
    /// - Some basic VMBUS VPCI packet serialization for VpciTdispCommand
    /// - VPCI VMBUS server interface receiving and responding to TDISP commands
    #[async_test]
    async fn verify_tdisp_get_device_interface_info(driver: DefaultDriver) {
        let msi_controller = TestVpciInterruptController::new();
        let vm_chipset = TestChipset::default();
        let pci = vm_chipset
            .device_builder("test")
            .with_external_pci()
            .add(|services| TestDevice::new(&mut services.register_mmio()))
            .unwrap();
        let mut guest_driver = connected_device(&driver, pci.clone(), msi_controller);
        guest_driver.protocol_version = protocol::ProtocolVersion::RB;
        guest_driver.start_device(0x1000000).await;

        let guest_protocol_type: tdisp::TdispGuestProtocolType = TDISP_MOCK_GUEST_PROTOCOL;
        let command = new_get_device_interface_info_command(
            SlotNumber::new().into_bits() as u64,
            TDISP_MOCK_GUEST_PROTOCOL,
        );
        let response = guest_driver.send_tdisp_command(command).await;
        let tdi_state_before = response.tdi_state_before_enum();
        let tdi_state_after = response.tdi_state_after_enum();

        let response_unpacked = response.response::<TdispCommandResponseGetDeviceInterfaceInfo>();
        match response_unpacked {
            Ok(info_resp) => {
                let interface_info = info_resp
                    .interface_info
                    .expect("interface_info must be set");

                assert_eq!(
                    interface_info.guest_protocol_type,
                    guest_protocol_type as i32
                );
                assert_eq!(
                    interface_info.supported_features,
                    TDISP_MOCK_SUPPORTED_FEATURES
                );
                assert_eq!(interface_info.tdisp_device_id, TDISP_MOCK_DEVICE_ID);
                assert_eq!(tdi_state_before, Some(TdispTdiState::Unlocked));
                assert_eq!(tdi_state_after, Some(TdispTdiState::Unlocked));
            }
            _ => panic!(
                "expected GetDeviceInterfaceInfo response, got {:?}",
                response_unpacked
            ),
        }
    }

    /// TDISP commands only exist from `RB` onward, so a guest that negotiated
    /// an older version is answered `NOT_SUPPORTED` even though the device
    /// behind the bus implements TDISP.
    #[async_test]
    async fn verify_tdisp_command_downlevel_protocol(driver: DefaultDriver) {
        let msi_controller = TestVpciInterruptController::new();
        let vm_chipset = TestChipset::default();
        let pci = vm_chipset
            .device_builder("test")
            .with_external_pci()
            .add(|services| TestDevice::new(&mut services.register_mmio()))
            .unwrap();
        let mut guest_driver = connected_device(&driver, pci.clone(), msi_controller);
        guest_driver.protocol_version = protocol::ProtocolVersion::VB;
        guest_driver.start_device(0x1000000).await;

        let command = new_get_device_interface_info_command(
            SlotNumber::new().into_bits() as u64,
            TDISP_MOCK_GUEST_PROTOCOL,
        );
        assert_eq!(
            guest_driver.send_tdisp_command_for_status(command).await,
            protocol::Status::NOT_SUPPORTED
        );
    }

    /// Verify that `VPCI_QUERY_ISOLATED_RESOURCES` is answered locally on a
    /// TDISP-isolation-capable mock device after negotiating `RB`.
    ///
    /// Exercises every branch of `build_isolation_reply`:
    /// - `Ready` → `SUCCESS` with the per-BAR/DMA classifications echoed.
    /// - `NotReady` → `INVALID_DEVICE_STATE` with all entries `INVALID`.
    /// - `NotTdispCapable` → `SUCCESS` with all entries `SHARED`.
    /// - `Error` → `UNSUCCESSFUL`.
    /// - Downlevel negotiation (no `RB`) → `NOT_SUPPORTED`.
    #[async_test]
    async fn verify_query_isolated_resources(driver: DefaultDriver) {
        use tdisp::TdispIsolationReport;
        use tdisp::TdispResourceIsolation;

        // Ready: BAR 0 PRIVATE (TEE), BAR 2 SHARED (non-TEE), BAR 4
        // SHARED (intercepted), others INVALID. DMA PRIVATE.
        let ready_bars = [
            TdispResourceIsolation::Private,
            TdispResourceIsolation::Invalid,
            TdispResourceIsolation::Shared,
            TdispResourceIsolation::Invalid,
            TdispResourceIsolation::Shared,
            TdispResourceIsolation::Invalid,
        ];

        let cases: &[(TdispIsolationReport, _, _)] = &[
            (
                TdispIsolationReport::Ready {
                    bars: ready_bars,
                    dma: TdispResourceIsolation::Private,
                },
                protocol::Status::SUCCESS,
                [
                    protocol::ResourceIsolation::PRIVATE,
                    protocol::ResourceIsolation::INVALID,
                    protocol::ResourceIsolation::SHARED,
                    protocol::ResourceIsolation::INVALID,
                    protocol::ResourceIsolation::SHARED,
                    protocol::ResourceIsolation::INVALID,
                ],
            ),
            (
                TdispIsolationReport::NotTdispCapable,
                protocol::Status::SUCCESS,
                [protocol::ResourceIsolation::SHARED; 6],
            ),
            (
                TdispIsolationReport::NotReady,
                protocol::Status::INVALID_DEVICE_STATE,
                [protocol::ResourceIsolation::INVALID; 6],
            ),
            (
                TdispIsolationReport::Error,
                protocol::Status::UNSUCCESSFUL,
                [protocol::ResourceIsolation::INVALID; 6],
            ),
        ];

        for (report, expected_status, expected_bars) in cases.iter().copied() {
            let msi_controller = TestVpciInterruptController::new();
            let vm_chipset = TestChipset::default();
            let pci = vm_chipset
                .device_builder("test")
                .with_external_pci()
                .add(|services| {
                    TestDevice::new(&mut services.register_mmio()).with_isolation_report(report)
                })
                .unwrap();
            let mut guest_driver = connected_device(&driver, pci.clone(), msi_controller);
            guest_driver.protocol_version = protocol::ProtocolVersion::RB;
            guest_driver.start_device(0x1000000).await;

            let reply = guest_driver.send_query_isolated_resources().await;
            assert_eq!(reply.status, expected_status, "report {:?}", report);
            assert_eq!(reply.bar_isolation, expected_bars, "report {:?}", report);
            let expected_dma = match (report, expected_status) {
                (TdispIsolationReport::Ready { dma, .. }, _) => match dma {
                    TdispResourceIsolation::Private => protocol::ResourceIsolation::PRIVATE,
                    TdispResourceIsolation::Shared => protocol::ResourceIsolation::SHARED,
                    TdispResourceIsolation::Invalid => protocol::ResourceIsolation::INVALID,
                },
                (TdispIsolationReport::NotTdispCapable, _) => protocol::ResourceIsolation::SHARED,
                _ => protocol::ResourceIsolation::INVALID,
            };
            assert_eq!(reply.dma_isolation, expected_dma, "report {:?}", report);
        }

        // Downlevel: negotiate `VB` instead of `RB`. A `TestDevice` that
        // exposes a valid isolation report still replies `NOT_SUPPORTED`
        // because the protocol gate is checked before consulting the device.
        let msi_controller = TestVpciInterruptController::new();
        let vm_chipset = TestChipset::default();
        let pci = vm_chipset
            .device_builder("test")
            .with_external_pci()
            .add(|services| {
                TestDevice::new(&mut services.register_mmio()).with_isolation_report(
                    TdispIsolationReport::Ready {
                        bars: ready_bars,
                        dma: TdispResourceIsolation::Private,
                    },
                )
            })
            .unwrap();
        let mut guest_driver = connected_device(&driver, pci.clone(), msi_controller);
        guest_driver.protocol_version = protocol::ProtocolVersion::VB;
        guest_driver.start_device(0x1000000).await;

        let reply = guest_driver.send_query_isolated_resources().await;
        assert_eq!(reply.status, protocol::Status::NOT_SUPPORTED);
        assert_eq!(
            reply.bar_isolation,
            [protocol::ResourceIsolation::INVALID; 6]
        );
        assert_eq!(reply.dma_isolation, protocol::ResourceIsolation::INVALID);
    }

    #[async_test]
    async fn verify_simple_device_interrupt(driver: DefaultDriver) {
        let msi_controller = TestVpciInterruptController::new();
        let pci_config = HardwareIds {
            vendor_id: 0x123,
            device_id: 0x789,
            revision_id: 1,
            prog_if: ProgrammingInterface::NONE,
            base_class: ClassCode::BASE_SYSTEM_PERIPHERAL,
            sub_class: Subclass::BASE_SYSTEM_PERIPHERAL_OTHER,
            type0_sub_vendor_id: 0x456,
            type0_sub_system_id: 0x1,
        };

        let pci = Arc::new(CloseableMutex::new(NullDevice {
            config_space: ConfigSpaceType0Emulator::new(
                pci_config,
                Vec::new(),
                Vec::new(),
                DeviceBars::new(),
            ),
        }));
        let mut guest_driver = connected_device(&driver, pci.clone(), msi_controller);
        let base_address = 0x1000000;
        guest_driver.start_device(base_address).await;
        let target_processors = vec![1];
        let (addr, data) = guest_driver
            .register_interrupt(0x13, &target_processors)
            .await;
        assert_ne!(addr, 0);
        assert_eq!(data, 0);
    }
}
