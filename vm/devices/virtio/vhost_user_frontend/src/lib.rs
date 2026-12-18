// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#![cfg_attr(not(test), forbid(unsafe_code))]
#![cfg_attr(not(target_os = "linux"), expect(missing_docs))]
#![cfg(target_os = "linux")]

//! vhost-user frontend: a [`VirtioDevice`] implementation that forwards
//! device operations to an external vhost-user backend over a Unix socket.
//!
//! This is the counterpart to the `VhostUserDeviceServer` in the
//! `vhost_user_backend` crate: the server hosts a device, while this
//! frontend connects to that server and presents it to the VMM as a
//! standard virtio device.
//!
//! Stopping the final protocol vring also drains the backend-request receiver.
//! Save can then capture notification intent without racing an unread message.

pub mod resolver;

use anyhow::Context as _;
use futures::FutureExt;
use futures::StreamExt;
use guestmem::GuestMemory;
use guestmem::ShareableRegion;
use inspect::InspectMut;
use mesh::rpc::Rpc;
use mesh::rpc::RpcSend;
use pal_async::interest::PollEvents;
use pal_async::socket::PollReadyExt as _;
use pal_async::socket::PolledSocket;
use pal_async::task::Spawn as _;
use pal_async::task::Task;
use std::os::fd::AsFd;
use std::os::fd::OwnedFd;
use std::pin::pin;
use unix_socket::ScmReceiver;
use unix_socket::UnixStream;
use vhost_user_protocol::*;
use virtio::ConfigRevision;
use virtio::DeviceTraits;
use virtio::DeviceTraitsSharedMemory;
use virtio::QueueResources;
use virtio::VirtioDevice;
use virtio::VirtioDeviceControl;
use virtio::queue::QueueState;
use virtio::spec::VirtioDeviceFeatures;
use virtio::spec::VirtioDeviceType;
use vmcore::interrupt::EventProxy;
use vmcore::vm_task::VmTaskDriver;
use zerocopy::FromBytes;
use zerocopy::IntoBytes;

/// Offset added to GPAs to produce the "userspace VA" coordinate system
/// used in the vhost-user protocol. The vhost-user spec expresses vring
/// addresses as frontend userspace VAs, and the backend translates them
/// back using the region table from SET_MEM_TABLE.
///
/// We don't actually map guest memory into our VA space, so we use GPAs
/// as the base coordinate system. This non-zero offset ensures VA != GPA,
/// so any code path that accidentally skips the translation will produce
/// obviously wrong results instead of silently working.
///
/// Set to the maximum ARM64 physical address space size (2^52) so that
/// there is no possible collision with any valid GPA.
const GPA_TO_VA_OFFSET: u64 = 1 << 52;

// Vhost dirty-page logging is a backend operation, not a guest feature.
const VHOST_F_LOG_ALL: u64 = 1 << 26;
const MAX_BACKEND_CONFIG: usize = 256;

/// Configuration for creating a `VhostUserFrontend`.
///
/// Each device-type resolver builds an appropriate `VhostUserConfig`:
/// - FS: `use_backend_config: false`, full config as a patch at offset 0
/// - BLK: `use_backend_config: true`, num_queues patched
/// - Generic: `use_backend_config: true`, no patches
pub struct VhostUserConfig {
    /// Virtio device ID (e.g., BLK, FS).
    pub device_id: VirtioDeviceType,
    /// When true, negotiate `VHOST_USER_PROTOCOL_F_CONFIG` with the
    /// backend and use GET_CONFIG/SET_CONFIG for config reads/writes.
    /// When false, config reads start from zeros (patches still apply)
    /// and writes are dropped.
    /// If supported, also negotiate a backend request channel for config notifications.
    pub use_backend_config: bool,
    /// Per-queue sizes. Length determines the queue count; must be
    /// non-empty.
    pub queue_sizes: Vec<u16>,
    /// Sparse patches applied to config reads before returning to the
    /// guest. Each entry is `(byte_offset, replacement_bytes)`. The
    /// base is either GET_CONFIG (when `use_backend_config` is true)
    /// or zeros. Writes pass through to SET_CONFIG unchanged when
    /// `use_backend_config` is true.
    pub config_patches: Vec<(u16, Vec<u8>)>,
}

/// Per-queue tracking state.
struct FrontendQueueState {
    /// The ring may have started, even if later queue setup failed.
    started: bool,
    /// Saved queue params for reading used ring index during stop.
    params: Option<virtio::queue::QueueParams>,
    /// Keeps the interrupt event proxy task alive (if one was needed).
    event_proxy: Option<EventProxy>,
}

impl FrontendQueueState {
    async fn finish_stop(&mut self) {
        if let Some(proxy) = self.event_proxy.take() {
            proxy.drain().await;
        }
        self.params = None;
        self.started = false;
    }
}

enum BackendRequestCommand {
    Drain(Rpc<(), ()>),
}

struct BackendRequests {
    commands: mesh::Sender<BackendRequestCommand>,
    _task: Task<()>,
}

impl BackendRequests {
    async fn drain(&self) -> anyhow::Result<()> {
        self.commands
            .call(BackendRequestCommand::Drain, ())
            .await
            .context("draining backend requests")
    }
}

/// A `VirtioDevice` that proxies to a vhost-user backend.
#[derive(InspectMut)]
#[inspect(skip)]
pub struct VhostUserFrontend {
    _hangup_task: Task<()>,
    backend_requests: Option<BackendRequests>,
    control: VirtioDeviceControl,
    driver: VmTaskDriver,
    device_traits: DeviceTraits,
    protocol_features: VhostUserProtocolFeatures,
    socket: VhostUserSocket,
    /// Reusable receiver holding the control buffer used for fd passing, so
    /// each recv doesn't allocate one. The socket is used strictly
    /// sequentially (request/reply), so a single receiver suffices.
    receiver: ScmReceiver,
    /// Per-queue sizes. `queue_size()` indexes into this.
    queue_sizes: Vec<u16>,
    /// Sparse patches applied to config reads. Each entry is
    /// `(byte_offset, replacement_bytes)`.
    config_patches: Vec<(u16, Vec<u8>)>,
    backend_config_len: usize,
    config_image: Vec<u8>,
    config_revision: u64,
    /// Connection-level feature on the wire, never exposed to the guest.
    backend_protocol_features: bool,
    /// The backend's accepted subset of guest features, retained across queue stops.
    accepted_features: Option<VirtioDeviceFeatures>,
    /// Whether the memory table has been sent to the backend. The memory
    /// table is sent once (on the first `start_queue`) and not resent on
    /// reset, because the guest memory backing is the same file-backed
    /// allocation for the lifetime of the socket connection.
    mem_table_sent: bool,
    queues: Vec<FrontendQueueState>,
    /// Set on the first `start_queue` call, used by `stop_queue` to read
    /// the used index from the guest-visible used ring.
    guest_memory: Option<GuestMemory>,
}

impl VhostUserFrontend {
    /// Create from an already-connected socket.
    pub async fn from_socket(
        driver: VmTaskDriver,
        socket: VhostUserSocket,
        config: VhostUserConfig,
        control: &VirtioDeviceControl,
    ) -> anyhow::Result<Self> {
        // Reused across the connection so each recv doesn't allocate a control
        // buffer for fd passing.
        let mut receiver = ScmReceiver::new(VHOST_USER_MAX_FDS);

        // 1. GET_FEATURES
        let device_features_raw = VirtioDeviceFeatures::from_bits(
            send_get_u64(&socket, &mut receiver, VhostUserRequestCode::GET_FEATURES).await?,
        );
        tracing::trace!(features = %format!("0x{:x}", device_features_raw.into_bits()), "GET_FEATURES");

        // 2. Negotiate protocol features (only if the backend advertises them).
        let negotiated_proto = if device_features_raw.vhost_user_protocol_features() {
            let proto_features_raw = send_get_u64(
                &socket,
                &mut receiver,
                VhostUserRequestCode::GET_PROTOCOL_FEATURES,
            )
            .await?;
            let wanted = VhostUserProtocolFeatures::new()
                .with_mq(true)
                .with_reply_ack(true)
                .with_config(config.use_backend_config)
                .with_backend_req(
                    config.use_backend_config
                        && VhostUserProtocolFeatures::from_bits(proto_features_raw).config(),
                )
                .with_reset_device(true);
            let negotiated =
                VhostUserProtocolFeatures::from_bits(proto_features_raw & wanted.into_bits());
            send_set_u64(
                &socket,
                &mut receiver,
                VhostUserRequestCode::SET_PROTOCOL_FEATURES,
                negotiated.into_bits(),
                false, // REPLY_ACK just negotiated — not yet active
            )
            .await?;
            negotiated
        } else {
            VhostUserProtocolFeatures::new()
        };

        // 3. SET_OWNER
        send_simple(
            &socket,
            &mut receiver,
            VhostUserRequestCode::SET_OWNER,
            false,
        )
        .await?;

        // 4. GET_QUEUE_NUM (requires MQ protocol feature)
        let backend_max_queues = if negotiated_proto.mq() {
            Some(
                send_get_u64(&socket, &mut receiver, VhostUserRequestCode::GET_QUEUE_NUM)
                    .await
                    .context("GET_QUEUE_NUM failed despite MQ being negotiated")?
                    as u16,
            )
        } else {
            None
        };
        tracing::trace!(?backend_max_queues, "GET_QUEUE_NUM");

        // Validate the requested queue count against the backend.
        anyhow::ensure!(
            !config.queue_sizes.is_empty(),
            "queue_sizes must be non-empty"
        );
        let max_queues = u16::try_from(config.queue_sizes.len()).map_err(|_| {
            anyhow::anyhow!(
                "queue_sizes has {} entries, exceeding maximum supported queue count {}",
                config.queue_sizes.len(),
                u16::MAX
            )
        })?;
        if let Some(backend_max) = backend_max_queues {
            anyhow::ensure!(
                max_queues <= backend_max,
                "requested {max_queues} queues but backend supports at most {backend_max}"
            );
        }
        let queue_sizes = config.queue_sizes;

        // Build DeviceTraits from the wire features.
        let device_features =
            VirtioDeviceFeatures::from_bits(device_features_raw.into_bits() & !VHOST_F_LOG_ALL)
                .with_vhost_user_protocol_features(false);

        let patch_limit = if negotiated_proto.config() {
            MAX_BACKEND_CONFIG
        } else {
            usize::from(u16::MAX) + 1
        };
        let mut patch_len = 0;
        for (off, bytes) in &config.config_patches {
            let end = usize::from(*off)
                .checked_add(bytes.len())
                .context("config patch end overflow")?;
            anyhow::ensure!(
                end <= patch_limit,
                "config patch exceeds guest configuration space"
            );
            patch_len = patch_len.max(end);
        }
        let backend_requests = if negotiated_proto.backend_req() {
            let (local, remote) = UnixStream::pair()?;
            let local = VhostUserSocket::new(PolledSocket::new(&driver, local)?);
            let control = control.clone();
            let (commands, recv) = mesh::channel();
            let task = driver.spawn("vhost-user-backend-requests", async move {
                if let Err(error) =
                    process_backend_requests(local, &control, negotiated_proto.reply_ack(), recv)
                        .await
                {
                    tracing::warn!(%error, "vhost-user backend request channel failed");
                    control.request_reset();
                }
            });
            let code = VhostUserRequestCode::SET_BACKEND_REQ_FD;
            socket
                .send_message(
                    &VhostUserMsgHeader {
                        request: code.0,
                        flags: request_flags(negotiated_proto.reply_ack()),
                        size: 0,
                    },
                    &[],
                    &[remote],
                )
                .await?;
            if negotiated_proto.reply_ack() {
                recv_ack(&socket, &mut receiver, code).await?;
            }
            Some(BackendRequests {
                commands,
                _task: task,
            })
        } else {
            None
        };
        let mut config_image = if negotiated_proto.config() {
            probe_config(&socket, &mut receiver).await?
        } else {
            Vec::new()
        };
        let backend_config_len = config_image.len();
        // Preserve the advertised aperture, including zero-filled bytes past the backend image.
        config_image.resize(
            if negotiated_proto.config() {
                MAX_BACKEND_CONFIG
            } else {
                patch_len
            },
            0,
        );
        apply_patches(&mut config_image, &config.config_patches);
        let device_register_length = config_image.len() as u32;
        let mut hangup = PolledSocket::new(&driver, socket.clone_for_hangup()?)?;
        let hangup_control = control.clone();
        let hangup_task = driver.spawn("vhost-user-hangup", async move {
            hangup.wait_ready(PollEvents::RDHUP).await;
            hangup_control.request_reset();
        });

        let device_traits = DeviceTraits {
            device_id: config.device_id,
            device_features,
            max_queues,
            device_register_length,
            shared_memory: DeviceTraitsSharedMemory::default(),
        };

        let queues = (0..max_queues)
            .map(|_| FrontendQueueState {
                started: false,
                params: None,
                event_proxy: None,
            })
            .collect();

        Ok(Self {
            control: control.clone(),
            _hangup_task: hangup_task,
            backend_requests,
            driver,
            device_traits,
            protocol_features: negotiated_proto,
            socket,
            receiver,
            queue_sizes,
            config_patches: config.config_patches,
            config_image,
            backend_config_len,
            config_revision: 0,
            backend_protocol_features: device_features_raw.vhost_user_protocol_features(),
            accepted_features: None,
            mem_table_sent: false,
            queues,
            guest_memory: None,
        })
    }

    async fn enable_vring(&mut self, idx: u16) -> anyhow::Result<()> {
        if self.backend_protocol_features {
            send_vring_state(
                &self.socket,
                &mut self.receiver,
                VhostUserRequestCode::SET_VRING_ENABLE,
                idx,
                1,
                self.protocol_features.reply_ack(),
            )
            .await?;
        }
        Ok(())
    }

    async fn drain_backend_requests(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            !self.queues.iter().any(|q| q.started),
            "cannot drain backend requests before all vrings stop"
        );
        if let Some(requests) = &self.backend_requests {
            requests.drain().await?;
        }
        Ok(())
    }
}

impl VirtioDevice for VhostUserFrontend {
    fn traits(&self) -> DeviceTraits {
        self.device_traits.clone()
    }

    fn queue_size(&self, queue_index: u16) -> u16 {
        self.queue_sizes[queue_index as usize]
    }

    async fn accept_features(&mut self, features: VirtioDeviceFeatures) -> anyhow::Result<()> {
        // The native transport can add features that aren't backend features.
        let negotiated = VirtioDeviceFeatures::from_bits(
            features.into_bits() & self.device_traits.device_features.into_bits(),
        );
        if self.accepted_features.map(|f| f.into_bits()) == Some(negotiated.into_bits()) {
            return Ok(());
        }
        anyhow::ensure!(
            !self.queues.iter().any(|q| q.started),
            "cannot change device features while vrings may be started"
        );
        let on_wire = negotiated.with_vhost_user_protocol_features(self.backend_protocol_features);
        send_set_u64(
            &self.socket,
            &mut self.receiver,
            VhostUserRequestCode::SET_FEATURES,
            on_wire.into_bits(),
            self.protocol_features.reply_ack(),
        )
        .await?;
        if !self.protocol_features.reply_ack() {
            // A peer without REPLY_ACK can signal failure by closing the
            // connection. Synchronize before reporting FEATURES_OK.
            send_get_u64(
                &self.socket,
                &mut self.receiver,
                VhostUserRequestCode::GET_FEATURES,
            )
            .await?;
        }
        self.accepted_features = Some(negotiated);
        Ok(())
    }

    fn config_revision(&self) -> ConfigRevision {
        if self.protocol_features.config() {
            ConfigRevision::new(self.config_revision)
        } else {
            ConfigRevision::FIXED
        }
    }

    async fn read_config(&mut self, offset: u16, dst: &mut [u8]) -> ConfigRevision {
        if self.protocol_features.config() {
            let image = send_get_config(
                &self.socket,
                &mut self.receiver,
                self.backend_config_len as u32,
            )
            .await
            .and_then(|image| image.context("backend rejected GET_CONFIG"));
            match image {
                Ok(mut image) => {
                    image.resize(self.config_image.len(), 0);
                    apply_patches(&mut image, &self.config_patches);
                    if image != self.config_image {
                        self.config_image = image;
                        self.config_revision = self.config_revision.wrapping_add(1);
                    }
                }
                Err(error) => {
                    tracelimit::warn_ratelimited!(%error, "GET_CONFIG failed; retaining last complete image");
                    self.control.request_reset();
                }
            }
        }
        virtio::device::read_config_bytes(&self.config_image, offset, dst);
        self.config_revision()
    }

    async fn write_registers_u32(&mut self, offset: u16, val: u32) {
        let len = self
            .backend_config_len
            .saturating_sub(usize::from(offset))
            .min(4);
        if len == 0 {
            return;
        }

        if let Err(e) = send_set_config(
            &self.socket,
            &mut self.receiver,
            offset,
            &val.to_le_bytes()[..len],
            self.protocol_features.reply_ack(),
        )
        .await
        {
            self.control.request_reset();
            tracelimit::warn_ratelimited!(
                error = &*e as &dyn std::error::Error,
                offset,
                "SET_CONFIG failed"
            );
        }
    }

    async fn start_queue(
        &mut self,
        idx: u16,
        resources: QueueResources,
        features: &VirtioDeviceFeatures,
        initial_state: Option<QueueState>,
    ) -> anyhow::Result<()> {
        let accepted = self
            .accepted_features
            .context("features not yet accepted")?;
        anyhow::ensure!(
            accepted.into_bits()
                == features.into_bits() & self.device_traits.device_features.into_bits(),
            "queue features differ from accepted features"
        );
        // Send SET_MEM_TABLE before the first queue is started.
        //
        // The memory table is sent once and persists across device
        // resets. The backend retains the memory mapping (it is
        // connection-scoped, not device-scoped), and the guest memory
        // backing doesn't change for the lifetime of the connection.
        if !self.mem_table_sent {
            let sharing = resources.guest_memory.sharing().ok_or_else(|| {
                anyhow::anyhow!(
                    "vhost-user requires file-backed guest memory (sharing() returned None)"
                )
            })?;
            let exported_regions = sharing
                .get_regions()
                .await
                .map_err(|e| anyhow::anyhow!(e))?;

            tracing::trace!(region_count = exported_regions.len(), "SET_MEM_TABLE");
            send_set_mem_table(
                &self.socket,
                &mut self.receiver,
                &exported_regions,
                self.protocol_features.reply_ack(),
            )
            .await?;
            self.mem_table_sent = true;
            self.guest_memory = Some(resources.guest_memory.clone());
        }

        let packed_ring = accepted.ring_packed();

        let base = initial_state.map(|s| s.avail_index).unwrap_or_else(|| {
            // For packed ring, the initial wrap counter is 1 (encoded in bit 15).
            if packed_ring { 0x8000 } else { 0 }
        });

        // For packed ring, SET_VRING_BASE packs both avail and used state:
        //   bits 0-14: last avail index
        //   bit 15: avail wrap counter
        //   bits 16-30: last used index
        //   bit 31: used wrap counter
        // For fresh start, used == avail. For save/restore, used comes from
        // the saved state.
        let vring_base = if packed_ring {
            let used = initial_state.map(|s| s.used_index).unwrap_or(0x8000);
            (base as u32) | ((used as u32) << 16)
        } else {
            base as u32
        };

        tracing::trace!(
            idx,
            size = resources.params.size,
            desc = %format!("0x{:x}", resources.params.desc_addr),
            avail = %format!("0x{:x}", resources.params.avail_addr),
            used = %format!("0x{:x}", resources.params.used_addr),
            base,
            has_event_interrupt = resources.notify.event().is_some(),
            "start_queue",
        );

        // SET_VRING_NUM
        send_vring_state(
            &self.socket,
            &mut self.receiver,
            VhostUserRequestCode::SET_VRING_NUM,
            idx,
            resources.params.size as u32,
            self.protocol_features.reply_ack(),
        )
        .await?;

        // SET_VRING_ADDR — addresses must be in the VA coordinate system
        // (GPA + GPA_TO_VA_OFFSET) matching what we sent in SET_MEM_TABLE.
        send_vring_addr(
            &self.socket,
            &mut self.receiver,
            idx,
            resources.params.desc_addr + GPA_TO_VA_OFFSET,
            resources.params.used_addr + GPA_TO_VA_OFFSET,
            resources.params.avail_addr + GPA_TO_VA_OFFSET,
            self.protocol_features.reply_ack(),
        )
        .await?;

        // SET_VRING_BASE
        tracing::trace!(idx, vring_base = %format!("0x{vring_base:x}"), "SET_VRING_BASE");
        send_vring_state(
            &self.socket,
            &mut self.receiver,
            VhostUserRequestCode::SET_VRING_BASE,
            idx,
            vring_base,
            self.protocol_features.reply_ack(),
        )
        .await?;

        // SET_VRING_CALL — pass an interrupt eventfd to the backend.
        //
        // If the transport's interrupt is already event-backed, pass it
        // directly. Otherwise, create an async proxy that bridges a new
        // event to Interrupt::deliver() (needed for e.g. MSI-X function-
        // backed interrupts where the transport has side effects like
        // updating the ISR register).
        let (call_event, event_proxy) = resources.notify.event_or_proxy(&self.driver)?;
        send_vring_fd(
            &self.socket,
            &mut self.receiver,
            VhostUserRequestCode::SET_VRING_CALL,
            idx,
            Some(&call_event),
            self.protocol_features.reply_ack(),
        )
        .await?;

        // Install CALL and enable the ring before the backend can observe a
        // kick. In particular a started but disabled net TX ring drops packets.
        self.enable_vring(idx).await?;

        // Transfer an already-signaled fd so activation can be reported in
        // the KICK reply even if the guest hasn't posted any work yet.
        resources.event.signal();
        let q = &mut self.queues[idx as usize];
        q.started = true;
        q.event_proxy = event_proxy;
        send_vring_fd(
            &self.socket,
            &mut self.receiver,
            VhostUserRequestCode::SET_VRING_KICK,
            idx,
            Some(&resources.event),
            self.protocol_features.reply_ack(),
        )
        .await?;
        // Older OpenVMM backends only attempt activation on ENABLE and
        // acknowledge the first one even though KICK is still missing.
        self.enable_vring(idx).await?;
        if !self.protocol_features.reply_ack() {
            // A peer without REPLY_ACK can report failure by disconnecting.
            send_get_u64(
                &self.socket,
                &mut self.receiver,
                VhostUserRequestCode::GET_FEATURES,
            )
            .await?;
        }

        self.queues[idx as usize].params = Some(resources.params);
        Ok(())
    }

    async fn stop_queue(&mut self, idx: u16) -> Option<QueueState> {
        let q = self.queues.get_mut(idx as usize)?;
        if !q.started {
            return None;
        }

        // GET_VRING_BASE stops the queue. Don't disable it first: a started
        // but disabled net TX ring consumes and discards available packets.
        // For packed ring, the reply packs both avail and used state:
        //   bits 0-15: avail state (index + wrap counter)
        //   bits 16-31: used state (index + wrap counter)
        // For split ring, only the low 16 bits matter (avail index),
        // and used_index is read from the guest-visible used ring.
        let vring_base = match send_get_vring_base(&self.socket, &mut self.receiver, idx).await {
            Ok(base) => base,
            Err(e) => {
                tracelimit::warn_ratelimited!(
                    error = &*e as &dyn std::error::Error,
                    idx,
                    "GET_VRING_BASE failed during stop_queue; vring may still be started"
                );
                self.control.request_reset();
                return None;
            }
        };
        let (avail_index, used_index) = if self.accepted_features.is_some_and(|f| f.ring_packed()) {
            (vring_base as u16, (vring_base >> 16) as u16)
        } else {
            let used = q
                .params
                .as_ref()
                .map(|params| {
                    read_used_index(
                        self.guest_memory
                            .as_ref()
                            .expect("memory set in start_queue"),
                        params,
                    )
                })
                .unwrap_or(0);
            (vring_base as u16, used)
        };

        q.finish_stop().await;
        if !self.queues.iter().any(|q| q.started)
            && let Err(error) = self.drain_backend_requests().await
        {
            tracelimit::warn_ratelimited!(
                %error,
                "backend request drain failed during stop_queue"
            );
            self.control.request_reset();
        }
        Some(QueueState {
            avail_index,
            used_index,
        })
    }

    async fn reset(&mut self) {
        let mut failure = None;
        // Stop every ring that may have started, including incomplete setup.
        for idx in 0..self.queues.len() {
            if self.queues[idx].started {
                match send_get_vring_base(&self.socket, &mut self.receiver, idx as u16).await {
                    Ok(_) => self.queues[idx].finish_stop().await,
                    Err(e) => {
                        failure.get_or_insert_with(|| e.context(format!("stopping queue {idx}")));
                    }
                }
            }
        }
        self.accepted_features = None;
        // Send RESET_DEVICE if negotiated.
        if self.protocol_features.reset_device() {
            let reply_ack = self.protocol_features.reply_ack();
            let reset = async {
                send_simple(
                    &self.socket,
                    &mut self.receiver,
                    VhostUserRequestCode::RESET_DEVICE,
                    reply_ack,
                )
                .await?;
                if !reply_ack {
                    // A peer without REPLY_ACK can close the connection on
                    // failure. Wait for it to process RESET_DEVICE.
                    send_get_u64(
                        &self.socket,
                        &mut self.receiver,
                        VhostUserRequestCode::GET_FEATURES,
                    )
                    .await?;
                }
                anyhow::Ok(())
            };
            if let Err(e) = reset.await {
                failure.get_or_insert_with(|| e.context("RESET_DEVICE failed"));
            } else {
                for queue in &mut self.queues {
                    queue.finish_stop().await;
                }
            }
        }
        if !self.queues.iter().any(|q| q.started)
            && let Err(error) = self.drain_backend_requests().await
        {
            failure.get_or_insert(error);
        }
        if let Some(e) = failure {
            tracelimit::warn_ratelimited!(
                error = &*e as &dyn std::error::Error,
                "vhost-user device reset failed"
            );
            self.control.request_reset();
        }
    }

    fn supports_save_restore(&self) -> bool {
        true
    }
}

// ---------------------------------------------------------------------------
// Protocol helper functions
// ---------------------------------------------------------------------------

/// Validate a reply header: check version flag, reply flag, and request code.
fn validate_reply(
    reply_hdr: &VhostUserMsgHeader,
    expected_code: VhostUserRequestCode,
) -> anyhow::Result<()> {
    anyhow::ensure!(reply_hdr.version_valid(), "reply has invalid version flag");
    anyhow::ensure!(reply_hdr.is_reply(), "expected reply flag in response");
    anyhow::ensure!(
        reply_hdr.code() == expected_code,
        "reply code {:?} does not match expected {:?}",
        reply_hdr.code(),
        expected_code,
    );
    Ok(())
}

/// Send a request and receive a validated reply.
///
/// Validates version, reply flag, and that the reply code matches.
/// Returns the reply payload and any file descriptors.
async fn send_and_recv(
    socket: &VhostUserSocket,
    receiver: &mut ScmReceiver,
    code: VhostUserRequestCode,
    payload: &[u8],
    fds: &[impl AsFd],
) -> anyhow::Result<(Vec<u8>, Vec<OwnedFd>)> {
    let hdr = VhostUserMsgHeader {
        request: code.0,
        flags: VHOST_USER_FLAG_VERSION,
        size: payload.len() as u32,
    };
    socket.send_message(&hdr, payload, fds).await?;
    let (reply_hdr, reply_payload, reply_fds) = socket.recv_message(receiver).await?;
    validate_reply(&reply_hdr, code)?;
    Ok((reply_payload, reply_fds))
}

/// Receive and validate a REPLY_ACK response.
async fn recv_ack(
    socket: &VhostUserSocket,
    receiver: &mut ScmReceiver,
    expected_code: VhostUserRequestCode,
) -> anyhow::Result<()> {
    let (reply_hdr, payload, _fds) = socket.recv_message(receiver).await?;
    validate_reply(&reply_hdr, expected_code)?;
    let msg = VhostUserU64Msg::read_from_prefix(&payload)
        .map(|(val, _)| val)
        .map_err(|_| anyhow::anyhow!("ACK reply payload too small"))?;
    anyhow::ensure!(
        msg.value == 0,
        "backend returned error in ACK: {}",
        msg.value
    );
    Ok(())
}

/// Build the flags field for a request, optionally including NEED_REPLY.
fn request_flags(reply_ack: bool) -> u32 {
    let mut flags = VHOST_USER_FLAG_VERSION;
    if reply_ack {
        flags |= VHOST_USER_FLAG_NEED_REPLY;
    }
    flags
}

/// Send a request with no payload and receive a u64 reply.
async fn send_get_u64(
    socket: &VhostUserSocket,
    receiver: &mut ScmReceiver,
    code: VhostUserRequestCode,
) -> anyhow::Result<u64> {
    tracing::trace!(code = ?code, "send_get_u64");
    let (payload, _fds) = send_and_recv(socket, receiver, code, &[], &[] as &[OwnedFd]).await?;
    let msg = VhostUserU64Msg::read_from_prefix(&payload)
        .map(|(val, _)| val)
        .map_err(|_| anyhow::anyhow!("reply payload too small for u64"))?;
    tracing::trace!(code = ?code, value = %format!("0x{:x}", msg.value), "send_get_u64 reply");
    Ok(msg.value)
}

/// Send a SET request with a u64 payload.
async fn send_set_u64(
    socket: &VhostUserSocket,
    receiver: &mut ScmReceiver,
    code: VhostUserRequestCode,
    value: u64,
    reply_ack: bool,
) -> anyhow::Result<()> {
    let hdr = VhostUserMsgHeader {
        request: code.0,
        flags: request_flags(reply_ack),
        size: size_of::<VhostUserU64Msg>() as u32,
    };
    let payload = VhostUserU64Msg { value };
    tracing::trace!(code = ?code, value = %format!("0x{value:x}"), "send_set_u64");
    socket
        .send_message(&hdr, payload.as_bytes(), &[] as &[OwnedFd])
        .await?;
    if reply_ack {
        recv_ack(socket, receiver, code).await?;
    }
    Ok(())
}

/// Send a request with no payload (e.g., SET_OWNER, RESET_DEVICE).
async fn send_simple(
    socket: &VhostUserSocket,
    receiver: &mut ScmReceiver,
    code: VhostUserRequestCode,
    reply_ack: bool,
) -> anyhow::Result<()> {
    let hdr = VhostUserMsgHeader {
        request: code.0,
        flags: request_flags(reply_ack),
        size: 0,
    };
    tracing::trace!(code = ?code, "send_simple");
    socket.send_message(&hdr, &[], &[] as &[OwnedFd]).await?;
    if reply_ack {
        recv_ack(socket, receiver, code).await?;
    }
    Ok(())
}

/// Send SET_MEM_TABLE with exported memory regions.
async fn send_set_mem_table(
    socket: &VhostUserSocket,
    receiver: &mut ScmReceiver,
    regions: &[ShareableRegion],
    reply_ack: bool,
) -> anyhow::Result<()> {
    anyhow::ensure!(
        regions.len() <= VHOST_USER_MAX_FDS,
        "too many memory regions ({}) for SET_MEM_TABLE (max {})",
        regions.len(),
        VHOST_USER_MAX_FDS,
    );

    // Payload: { nregions: u32, padding: u32, regions: [VhostUserMemoryRegion] }
    let nregions = regions.len() as u32;
    let mut payload = Vec::new();
    payload.extend_from_slice(&nregions.to_le_bytes());
    payload.extend_from_slice(&0u32.to_le_bytes()); // padding

    let mut fds = Vec::new();
    for (i, region) in regions.iter().enumerate() {
        let wire_region = VhostUserMemoryRegion {
            guest_phys_addr: region.guest_address,
            memory_size: region.size,
            userspace_addr: region.guest_address + GPA_TO_VA_OFFSET,
            mmap_offset: region.file_offset,
        };
        tracing::trace!(
            i,
            gpa = %format!("0x{:x}", region.guest_address),
            size = %format!("0x{:x}", region.size),
            userspace_addr = %format!("0x{:x}", wire_region.userspace_addr),
            mmap_offset = %format!("0x{:x}", region.file_offset),
            "SET_MEM_TABLE region",
        );
        payload.extend_from_slice(wire_region.as_bytes());
        fds.push(&region.file);
    }

    let hdr = VhostUserMsgHeader {
        request: VhostUserRequestCode::SET_MEM_TABLE.0,
        flags: request_flags(reply_ack),
        size: payload.len() as u32,
    };
    socket.send_message(&hdr, &payload, &fds).await?;
    if reply_ack {
        recv_ack(socket, receiver, VhostUserRequestCode::SET_MEM_TABLE).await?;
    }
    Ok(())
}

/// Send a VringState message (SET_VRING_NUM, SET_VRING_BASE, SET_VRING_ENABLE).
async fn send_vring_state(
    socket: &VhostUserSocket,
    receiver: &mut ScmReceiver,
    code: VhostUserRequestCode,
    index: u16,
    num: u32,
    reply_ack: bool,
) -> anyhow::Result<()> {
    let hdr = VhostUserMsgHeader {
        request: code.0,
        flags: request_flags(reply_ack),
        size: size_of::<VhostUserVringState>() as u32,
    };
    let payload = VhostUserVringState {
        index: index as u32,
        num,
    };
    tracing::trace!(code = ?code, index, num = %format!("0x{num:x}"), "send_vring_state");
    socket
        .send_message(&hdr, payload.as_bytes(), &[] as &[OwnedFd])
        .await?;
    if reply_ack {
        recv_ack(socket, receiver, code).await?;
    }
    Ok(())
}

/// Send SET_VRING_ADDR.
async fn send_vring_addr(
    socket: &VhostUserSocket,
    receiver: &mut ScmReceiver,
    index: u16,
    desc_addr: u64,
    used_addr: u64,
    avail_addr: u64,
    reply_ack: bool,
) -> anyhow::Result<()> {
    let hdr = VhostUserMsgHeader {
        request: VhostUserRequestCode::SET_VRING_ADDR.0,
        flags: request_flags(reply_ack),
        size: size_of::<VhostUserVringAddr>() as u32,
    };
    let payload = VhostUserVringAddr {
        index: index as u32,
        flags: 0,
        desc_user_addr: desc_addr,
        used_user_addr: used_addr,
        avail_user_addr: avail_addr,
        log_guest_addr: 0,
    };
    tracing::trace!(
        index,
        desc = %format!("0x{desc_addr:x}"),
        used = %format!("0x{used_addr:x}"),
        avail = %format!("0x{avail_addr:x}"),
        "SET_VRING_ADDR",
    );
    socket
        .send_message(&hdr, payload.as_bytes(), &[] as &[OwnedFd])
        .await?;
    if reply_ack {
        recv_ack(socket, receiver, VhostUserRequestCode::SET_VRING_ADDR).await?;
    }
    Ok(())
}

/// Send SET_VRING_KICK or SET_VRING_CALL with an optional fd.
async fn send_vring_fd(
    socket: &VhostUserSocket,
    receiver: &mut ScmReceiver,
    code: VhostUserRequestCode,
    index: u16,
    event: Option<&(impl AsFd + ?Sized)>,
    reply_ack: bool,
) -> anyhow::Result<()> {
    let nofd = event.is_none();
    let value = (index as u64 & VHOST_USER_VRING_INDEX_MASK)
        | if nofd { VHOST_USER_VRING_NOFD_MASK } else { 0 };

    let hdr = VhostUserMsgHeader {
        request: code.0,
        flags: request_flags(reply_ack),
        size: size_of::<VhostUserU64Msg>() as u32,
    };
    let payload = VhostUserU64Msg { value };

    tracing::trace!(code = ?code, index, nofd, "send_vring_fd");
    if let Some(event) = event {
        socket
            .send_message(&hdr, payload.as_bytes(), &[event.as_fd()])
            .await?;
    } else {
        socket
            .send_message(&hdr, payload.as_bytes(), &[] as &[OwnedFd])
            .await?;
    }
    if reply_ack {
        recv_ack(socket, receiver, code).await?;
    }
    Ok(())
}

/// Send GET_VRING_BASE — this implicitly stops the queue on the backend
/// and returns the raw vring base value.
///
/// For split ring, only the low 16 bits are meaningful (avail index).
/// For packed ring, the full u32 encodes both avail (low 16) and used
/// (high 16) state.
async fn send_get_vring_base(
    socket: &VhostUserSocket,
    receiver: &mut ScmReceiver,
    index: u16,
) -> anyhow::Result<u32> {
    let payload = VhostUserVringState {
        index: index as u32,
        num: 0,
    };
    let (reply_payload, _fds) = send_and_recv(
        socket,
        receiver,
        VhostUserRequestCode::GET_VRING_BASE,
        payload.as_bytes(),
        &[] as &[OwnedFd],
    )
    .await?;
    let reply = VhostUserVringState::read_from_prefix(&reply_payload)
        .map(|(val, _)| val)
        .map_err(|_| anyhow::anyhow!("GET_VRING_BASE reply too small"))?;
    Ok(reply.num)
}

fn apply_patches(image: &mut [u8], patches: &[(u16, Vec<u8>)]) {
    for (offset, data) in patches {
        let start = usize::from(*offset);
        image[start..start + data.len()].copy_from_slice(data);
    }
}

async fn process_backend_requests(
    socket: VhostUserSocket,
    control: &VirtioDeviceControl,
    reply_ack: bool,
    mut commands: mesh::Receiver<BackendRequestCommand>,
) -> anyhow::Result<()> {
    let mut receiver = ScmReceiver::new(VHOST_USER_MAX_FDS);
    loop {
        // Only select at a frame boundary. Once the first bytes arrive, finish
        // the frame and its reply before acknowledging a drain.
        let (message, drain) = {
            let mut start = pin!(socket.recv_message_start(&mut receiver).fuse());
            let mut command = pin!(commands.next().fuse());
            futures::select! {
                message = start => (Some(message?), None),
                command = command => {
                    let Some(BackendRequestCommand::Drain(rpc)) = command else {
                        return Ok(());
                    };
                    (None, Some(rpc))
                },
            }
        };
        if let Some(message) = message {
            handle_backend_request(&socket, &mut receiver, message, control, reply_ack).await?;
        }
        if let Some(rpc) = drain {
            // The peer is suspended before this command is sent. A pending
            // first read consumed nothing; finish any partial frame before
            // checking for the next message.
            while let Some(message) = socket.try_recv_message_start(&mut receiver)? {
                handle_backend_request(&socket, &mut receiver, message, control, reply_ack).await?;
            }
            rpc.complete(());
        }
    }
}

async fn handle_backend_request(
    socket: &VhostUserSocket,
    receiver: &mut ScmReceiver,
    message: IncomingMessage,
    control: &VirtioDeviceControl,
    reply_ack: bool,
) -> anyhow::Result<()> {
    let (header, payload, fds) = message.complete(socket, receiver).await?;
    anyhow::ensure!(
        header.flags & !VHOST_USER_FLAG_NEED_REPLY == VHOST_USER_FLAG_VERSION,
        "invalid backend request flags"
    );
    let supported = header.request == VhostUserBackendRequestCode::CONFIG_CHANGE_MSG.0
        && payload.is_empty()
        && fds.is_empty();
    if supported {
        control.notify_config();
    }
    if reply_ack && header.need_reply() {
        let ack = VhostUserU64Msg {
            value: u64::from(!supported),
        };
        socket
            .send_message(
                &VhostUserMsgHeader::reply(&header, size_of::<VhostUserU64Msg>() as u32),
                ack.as_bytes(),
                &[] as &[OwnedFd],
            )
            .await?;
    } else {
        anyhow::ensure!(supported, "unsupported backend request");
    }
    Ok(())
}

// GET_CONFIG has no size-discovery operation. Probe the largest readable
// prefix in the aperture; never assemble a snapshot from multiple replies.
async fn probe_config(
    socket: &VhostUserSocket,
    receiver: &mut ScmReceiver,
) -> anyhow::Result<Vec<u8>> {
    let mut image = Vec::new();
    let mut size = MAX_BACKEND_CONFIG;
    let mut upper = size;
    while size > image.len() {
        match send_get_config(socket, receiver, size as u32).await? {
            Some(bytes) => image = bytes,
            None => upper = size - 1,
        }
        size = image.len() + (upper - image.len()).div_ceil(2);
    }
    if image.is_empty() {
        // Distinguish a valid empty config header from a peer that rejected
        // every access (zero reply payload). Don't publish the latter as zeros.
        send_get_config(socket, receiver, 0)
            .await?
            .context("backend rejected all config accesses")?;
    }
    Ok(image)
}

/// Read a complete image, or `None` for an explicit out-of-range/error reply.
async fn send_get_config(
    socket: &VhostUserSocket,
    receiver: &mut ScmReceiver,
    size: u32,
) -> anyhow::Result<Option<Vec<u8>>> {
    let config_hdr = VhostUserConfigHeader {
        offset: 0,
        size,
        flags: 0,
    };
    // The vhost-user spec requires the payload to be the config header
    // followed by `size` bytes of buffer space (zeroed for GET).
    let mut request_payload =
        Vec::with_capacity(size_of::<VhostUserConfigHeader>() + size as usize);
    request_payload.extend_from_slice(config_hdr.as_bytes());
    request_payload.resize(size_of::<VhostUserConfigHeader>() + size as usize, 0);

    tracing::trace!(size, "GET_CONFIG");
    let (reply_payload, fds) = send_and_recv(
        socket,
        receiver,
        VhostUserRequestCode::GET_CONFIG,
        &request_payload,
        &[] as &[OwnedFd],
    )
    .await?;
    anyhow::ensure!(fds.is_empty(), "unexpected GET_CONFIG file descriptors");
    if reply_payload.is_empty() {
        return Ok(None);
    }
    let (header, data) = VhostUserConfigHeader::read_from_prefix(&reply_payload)
        .map_err(|_| anyhow::anyhow!("truncated GET_CONFIG reply"))?;
    anyhow::ensure!(
        header.offset == 0 && header.flags == 0,
        "invalid GET_CONFIG reply header"
    );
    if size != 0 && header.size == 0 && data.is_empty() {
        return Ok(None);
    }
    anyhow::ensure!(
        header.size == size && data.len() == size as usize,
        "GET_CONFIG size mismatch"
    );
    Ok(Some(data.to_vec()))
}

/// Send SET_CONFIG.
async fn send_set_config(
    socket: &VhostUserSocket,
    receiver: &mut ScmReceiver,
    offset: u16,
    data: &[u8],
    reply_ack: bool,
) -> anyhow::Result<()> {
    let config_hdr = VhostUserConfigHeader {
        offset: offset as u32,
        size: data.len() as u32,
        flags: 0,
    };
    let mut payload = Vec::with_capacity(size_of::<VhostUserConfigHeader>() + data.len());
    payload.extend_from_slice(config_hdr.as_bytes());
    payload.extend_from_slice(data);

    let hdr = VhostUserMsgHeader {
        request: VhostUserRequestCode::SET_CONFIG.0,
        flags: request_flags(reply_ack),
        size: payload.len() as u32,
    };
    tracing::trace!(offset, size = data.len(), "SET_CONFIG");
    socket
        .send_message(&hdr, &payload, &[] as &[OwnedFd])
        .await?;
    if reply_ack {
        recv_ack(socket, receiver, VhostUserRequestCode::SET_CONFIG).await?;
    }
    Ok(())
}

/// Read the used_index from the used ring in guest memory.
///
/// The used ring starts at `params.used_addr`. The `idx` field is at
/// offset 2 (after the flags field) and is a 16-bit LE value.
fn read_used_index(mem: &GuestMemory, params: &virtio::queue::QueueParams) -> u16 {
    let mut buf = [0u8; 2];
    // used ring layout: { flags: u16, idx: u16, ... }
    if mem.read_at(params.used_addr + 2, &mut buf).is_ok() {
        u16::from_le_bytes(buf)
    } else {
        0
    }
}

#[cfg(test)]
// UNSAFETY: Implementing GuestMemoryAccess for test-only ShareableGuestMemory.
#[expect(unsafe_code)]
mod tests {
    use super::*;
    use chipset_device::io::IoResult;
    use chipset_device::mmio::MmioIntercept;
    use chipset_device::poll_device::PollDevice;
    use guestmem::GuestMemorySharing;
    use guestmem::ProvideShareableRegions;
    use guestmem::ShareableRegionError;
    use pal_async::DefaultDriver;
    use pal_async::async_test;
    use pal_async::socket::PolledSocket;
    use pal_async::task::Spawn;
    use pal_event::Event;
    use sparse_mmap::SparseMapping;
    use std::sync::Arc;
    use std::sync::atomic::AtomicU32;
    use std::sync::atomic::Ordering;
    use test_with_tracing::test;
    use unix_socket::UnixStream;
    use vhost_user_backend::VhostUserDeviceServer;
    use virtio::DEFAULT_QUEUE_SIZE;
    use virtio::DeviceTraits;
    use virtio::DeviceTraitsSharedMemory;
    use virtio::QueueResources;
    use virtio::VirtioDevice;
    use virtio::VirtioMmioDevice;
    use virtio::queue::QueueParams;
    use virtio::queue::QueueState;
    use virtio::spec::VirtioDeviceFeatures;
    use virtio::spec::mmio::VirtioMmioRegister;
    use vmcore::device_state::ChangeDeviceState;
    use vmcore::interrupt::Interrupt;
    use vmcore::line_interrupt::LineInterrupt;
    use vmcore::save_restore::AsyncSaveRestore;
    use vmcore::vm_task::SingleDriverBackend;
    use vmcore::vm_task::VmTaskDriverSource;

    /// File-backed guest memory that supports `sharing()`.
    struct ShareableGuestMemory {
        mapping: SparseMapping,
        fd: Arc<sparse_mmap::Mappable>,
        size: u64,
    }

    impl ShareableGuestMemory {
        fn new(size: usize) -> Self {
            let fd = sparse_mmap::alloc_shared_memory(size, "test-guest-memory")
                .expect("alloc_shared_memory failed");
            let mapping = SparseMapping::new(size).expect("SparseMapping::new failed");
            mapping
                .map_file(0, size, fd.try_clone().unwrap(), 0, true)
                .expect("map_file failed");
            Self {
                mapping,
                fd: Arc::new(fd),
                size: size as u64,
            }
        }

        fn into_guest_memory(self) -> GuestMemory {
            GuestMemory::new("test-shareable", self)
        }
    }

    // SAFETY: SparseMapping's pointer is valid for the lifetime of the mapping
    // and the fd is a shareable file descriptor.
    unsafe impl guestmem::GuestMemoryAccess for ShareableGuestMemory {
        fn mapping(&self) -> Option<std::ptr::NonNull<u8>> {
            std::ptr::NonNull::new(self.mapping.as_ptr().cast())
        }

        fn max_address(&self) -> u64 {
            self.size
        }

        fn supports_kernel_lock(&self) -> bool {
            false
        }

        fn supports_user_lock(&self) -> bool {
            false
        }

        fn sharing(&self) -> Option<GuestMemorySharing> {
            Some(GuestMemorySharing::new(TestRegionProvider {
                fd: self.fd.clone(),
                size: self.size,
            }))
        }
    }

    struct TestRegionProvider {
        fd: Arc<sparse_mmap::Mappable>,
        size: u64,
    }

    impl ProvideShareableRegions for TestRegionProvider {
        async fn get_regions(&self) -> Result<Vec<ShareableRegion>, ShareableRegionError> {
            Ok(vec![ShareableRegion {
                guest_address: 0,
                size: self.size,
                file: self.fd.clone(),
                file_offset: 0,
            }])
        }
    }

    /// A mock VirtioDevice for the backend side of the dog-food test.
    struct MockBackendDevice {
        traits: DeviceTraits,
        started_queues: Vec<u16>,
        accepted: Option<VirtioDeviceFeatures>,
        config: Arc<AtomicU32>,
        reject_start: Option<u16>,
    }

    impl MockBackendDevice {
        fn new() -> Self {
            Self {
                traits: DeviceTraits {
                    device_id: VirtioDeviceType::BLK,
                    device_features: VirtioDeviceFeatures::new(),
                    max_queues: 2,
                    device_register_length: 0,
                    shared_memory: DeviceTraitsSharedMemory::default(),
                },
                started_queues: Vec::new(),
                accepted: None,
                config: Arc::default(),
                reject_start: None,
            }
        }
    }

    impl InspectMut for MockBackendDevice {
        fn inspect_mut(&mut self, _req: inspect::Request<'_>) {}
    }

    impl VirtioDevice for MockBackendDevice {
        fn traits(&self) -> DeviceTraits {
            self.traits.clone()
        }

        async fn accept_features(&mut self, features: VirtioDeviceFeatures) -> anyhow::Result<()> {
            assert!(!features.vhost_user_protocol_features());
            anyhow::ensure!(features.device_specific_low() != 2, "rejected combination");
            self.accepted = Some(features);
            self.config
                .store(features.device_specific_low(), Ordering::Relaxed);
            Ok(())
        }

        fn config_revision(&self) -> ConfigRevision {
            ConfigRevision::new(self.config.load(Ordering::Relaxed).into())
        }

        async fn read_config(&mut self, offset: u16, dst: &mut [u8]) -> ConfigRevision {
            let value = self.config.load(Ordering::Relaxed);
            virtio::device::read_config_bytes(&value.to_le_bytes(), offset, dst);
            ConfigRevision::new(value.into())
        }

        async fn write_registers_u32(&mut self, _offset: u16, _val: u32) {}

        async fn start_queue(
            &mut self,
            idx: u16,
            _resources: QueueResources,
            features: &VirtioDeviceFeatures,
            _initial_state: Option<QueueState>,
        ) -> anyhow::Result<()> {
            if self.reject_start == Some(idx) {
                self.reject_start = None;
                anyhow::bail!("rejected queue start");
            }
            assert_eq!(
                self.accepted.map(|f| f.into_bits()),
                Some(features.into_bits())
            );
            self.started_queues.push(idx);
            Ok(())
        }

        async fn stop_queue(&mut self, idx: u16) -> Option<QueueState> {
            if self.started_queues.contains(&idx) {
                self.started_queues.retain(|&x| x != idx);
                Some(QueueState {
                    avail_index: 42,
                    used_index: 0,
                })
            } else {
                None
            }
        }

        async fn reset(&mut self) {
            self.started_queues.clear();
            self.accepted = None;
            self.config.store(0, Ordering::Relaxed);
        }
    }

    fn socket_pair() -> (UnixStream, UnixStream) {
        let (a, b) = socket2::Socket::pair(socket2::Domain::UNIX, socket2::Type::STREAM, None)
            .expect("socketpair failed");
        (a.into(), b.into())
    }

    /// Create a frontend+backend pair over a socketpair. Returns the frontend
    /// and a handle to the backend task (drop the frontend to let it finish).
    async fn setup_frontend_backend(
        driver: &DefaultDriver,
    ) -> (VhostUserFrontend, GuestMemory, Task<()>) {
        setup_frontend_backend_with_device(driver, MockBackendDevice::new()).await
    }

    async fn read_u32(frontend: &mut VhostUserFrontend, offset: u16) -> u32 {
        let mut bytes = [0; 4];
        frontend.read_config(offset, &mut bytes).await;
        u32::from_le_bytes(bytes)
    }

    /// Build dummy QueueResources with the given interrupt.
    fn dummy_queue_resources(notify: Interrupt, guest_memory: GuestMemory) -> QueueResources {
        QueueResources {
            params: QueueParams {
                size: 16,
                enable: true,
                desc_addr: 0x0000,
                avail_addr: 0x1000,
                used_addr: 0x2000,
            },
            notify,
            event: Event::new(),
            guest_memory,
        }
    }

    #[async_test]
    async fn frontend_backend_dogfood(driver: DefaultDriver) {
        let (mut frontend, _guest_memory, backend_task) = setup_frontend_backend(&driver).await;

        // Verify traits.
        let traits = frontend.traits();
        assert_eq!(traits.device_id, VirtioDeviceType::BLK);
        assert_eq!(traits.max_queues, 2);

        // Reset.
        frontend.reset().await;
        assert!(frontend.supports_save_restore());

        drop(frontend);
        backend_task.await;
    }

    #[async_test]
    async fn feature_acceptance_precedes_config_and_queue_start(driver: DefaultDriver) {
        let mut device = MockBackendDevice::new();
        device.traits.device_register_length = 4;
        device.traits.device_features = VirtioDeviceFeatures::new().with_device_specific_low(3);
        let (mut frontend, _, backend_task) =
            setup_frontend_backend_with_device(&driver, device).await;

        assert_eq!(read_u32(&mut frontend, 0).await, 0);
        let rejected = VirtioDeviceFeatures::new().with_device_specific_low(2);
        assert!(frontend.accept_features(rejected).await.is_err());
        assert!(frontend.accepted_features.is_none());

        // VERSION_1 is supplied by the native transport, not this backend.
        let selected = VirtioDeviceFeatures::new()
            .with_version_1(true)
            .with_device_specific_low(1);
        frontend.accept_features(selected).await.unwrap();
        assert_eq!(read_u32(&mut frontend, 0).await, 1);
        assert!(!frontend.mem_table_sent);
        assert!(frontend.accept_features(rejected).await.is_err());
        assert_eq!(read_u32(&mut frontend, 0).await, 1);
        frontend.reset().await;
        assert_eq!(read_u32(&mut frontend, 0).await, 0);
        frontend.accept_features(selected).await.unwrap();
        assert_eq!(read_u32(&mut frontend, 0).await, 1);
        drop(frontend);
        backend_task.await;
    }

    #[async_test]
    async fn backend_notification_and_image_revision_are_independent(driver: DefaultDriver) {
        use virtio::transport::{DeviceControlRequest, RemoteDeviceControl};

        let mut device = MockBackendDevice::new();
        device.traits.device_register_length = 4;
        let config = device.config.clone();
        let backend_control = VirtioDeviceControl::new();
        let (mut frontend, guest_memory, backend_task) = setup_pair(
            &driver,
            device,
            VhostUserConfig {
                device_id: VirtioDeviceType::BLK,
                use_backend_config: true,
                queue_sizes: vec![DEFAULT_QUEUE_SIZE],
                config_patches: vec![(3, vec![0xaa]), (5, vec![0xbb])],
            },
            backend_control.clone(),
        )
        .await;
        let transport = RemoteDeviceControl::new(frontend.control.clone());
        let baseline = frontend.config_revision();
        assert!(!baseline.is_fixed());
        assert_eq!(frontend.backend_config_len, 4);

        let features = VirtioDeviceFeatures::new();
        frontend.accept_features(features).await.unwrap();
        frontend
            .start_queue(
                0,
                dummy_queue_resources(Interrupt::null(), guest_memory),
                &features,
                None,
            )
            .await
            .unwrap();
        backend_control.notify_config();
        assert!(matches!(
            std::future::poll_fn(|cx| transport.poll_request(cx)).await,
            DeviceControlRequest::NotifyConfig
        ));
        assert_eq!(frontend.read_config(3, &mut [0]).await, baseline);

        // A silent change confined to a patched byte is not guest-visible.
        config.store(0x11000000, Ordering::Relaxed);
        let mut tail = [0xff; 3];
        assert_eq!(frontend.read_config(3, &mut tail).await, baseline);
        assert_eq!(tail, [0xaa, 0, 0xbb]);

        // Even a read disjoint from the change observes the whole new image.
        config.store(0x11000042, Ordering::Relaxed);
        let next = frontend.read_config(3, &mut tail).await;
        assert_ne!(next, baseline);
        assert_eq!(read_u32(&mut frontend, 0).await, 0xaa000042);
        assert_eq!(frontend.config_revision(), next);

        // Losing the backend latches reset, without publishing zeroed or torn data.
        backend_task.cancel().await;
        assert!(matches!(
            std::future::poll_fn(|cx| transport.poll_request(cx)).await,
            DeviceControlRequest::NeedsReset
        ));
        assert_eq!(read_u32(&mut frontend, 0).await, 0xaa000042);
        assert_eq!(frontend.config_revision(), next);
    }

    #[async_test]
    async fn config_without_backend_requests_checks_every_reply(driver: DefaultDriver) {
        use virtio::transport::{DeviceControlRequest, RemoteDeviceControl};

        let (frontend, backend) = socket_pair();
        let frontend = VhostUserSocket::new(PolledSocket::new(&driver, frontend).unwrap());
        let backend = VhostUserSocket::new(PolledSocket::new(&driver, backend).unwrap());
        let value = Arc::new(AtomicU32::new(1));
        let remote_value = value.clone();
        let server = driver.spawn("config-only-backend", async move {
            let mut receiver = ScmReceiver::new(VHOST_USER_MAX_FDS);
            while let Ok((header, payload, _)) = backend.recv_message(&mut receiver).await {
                let reply = match header.code() {
                    VhostUserRequestCode::GET_FEATURES => VirtioDeviceFeatures::new()
                        .with_vhost_user_protocol_features(true)
                        .into_bits()
                        .to_ne_bytes()
                        .to_vec(),
                    VhostUserRequestCode::GET_PROTOCOL_FEATURES => VhostUserProtocolFeatures::new()
                        .with_config(true)
                        .into_bits()
                        .to_ne_bytes()
                        .to_vec(),
                    VhostUserRequestCode::SET_OWNER
                    | VhostUserRequestCode::SET_PROTOCOL_FEATURES => continue,
                    VhostUserRequestCode::GET_CONFIG => {
                        let (config, _) =
                            VhostUserConfigHeader::read_from_prefix(&payload).unwrap();
                        // The backend has an odd-sized configuration space.
                        if config.size > 3 {
                            Vec::new()
                        } else {
                            let mut reply = config.as_bytes().to_vec();
                            let value = remote_value.load(Ordering::Relaxed);
                            // Inject a short success reply, not an explicit error.
                            let len = if value == u32::MAX {
                                2
                            } else {
                                config.size as usize
                            };
                            reply.extend_from_slice(&value.to_le_bytes()[..len]);
                            reply
                        }
                    }
                    other => panic!("unexpected request: {other:?}"),
                };
                backend
                    .send_message(
                        &VhostUserMsgHeader::reply(&header, reply.len() as u32),
                        &reply,
                        &[] as &[OwnedFd],
                    )
                    .await
                    .unwrap();
            }
        });
        let vm_driver = VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone())).simple();
        let control = VirtioDeviceControl::new();
        let mut frontend = VhostUserFrontend::from_socket(
            vm_driver,
            frontend,
            VhostUserConfig {
                device_id: VirtioDeviceType::BLK,
                use_backend_config: true,
                queue_sizes: vec![DEFAULT_QUEUE_SIZE],
                config_patches: vec![],
            },
            &control,
        )
        .await
        .unwrap();
        let transport = RemoteDeviceControl::new(control);
        assert_eq!(frontend.backend_config_len, 3);
        let first = frontend.config_revision();
        value.store(0x030201, Ordering::Relaxed);
        let mut bytes = [0xff; 4];
        let second = frontend.read_config(1, &mut bytes).await;
        assert_ne!(second, first);
        assert_eq!(bytes, [2, 3, 0, 0]);
        value.store(u32::MAX, Ordering::Relaxed);
        assert_eq!(frontend.read_config(1, &mut bytes).await, second);
        assert_eq!(bytes, [2, 3, 0, 0]);
        assert!(matches!(
            std::future::poll_fn(|cx| transport.poll_request(cx)).await,
            DeviceControlRequest::NeedsReset
        ));
        drop(frontend);
        server.await;
    }

    #[async_test]
    async fn empty_config_requires_a_successful_empty_read(driver: DefaultDriver) {
        for valid_empty in [false, true] {
            let (frontend, backend) = socket_pair();
            let frontend = VhostUserSocket::new(PolledSocket::new(&driver, frontend).unwrap());
            let backend = VhostUserSocket::new(PolledSocket::new(&driver, backend).unwrap());
            let server = driver.spawn("empty-config", async move {
                let mut scm = ScmReceiver::new(VHOST_USER_MAX_FDS);
                loop {
                    let (req, payload, _) = backend.recv_message(&mut scm).await.unwrap();
                    let (config, _) = VhostUserConfigHeader::read_from_prefix(&payload).unwrap();
                    let data = if valid_empty && config.size == 0 {
                        config.as_bytes()
                    } else {
                        &[]
                    };
                    backend
                        .send_message(
                            &VhostUserMsgHeader::reply(&req, data.len() as u32),
                            data,
                            &[] as &[OwnedFd],
                        )
                        .await
                        .unwrap();
                    if config.size == 0 {
                        break;
                    }
                }
            });
            let mut receiver = ScmReceiver::new(VHOST_USER_MAX_FDS);
            let result = probe_config(&frontend, &mut receiver).await;
            if valid_empty {
                assert!(result.unwrap().is_empty());
            } else {
                assert!(result.is_err());
            }
            server.await;
        }
    }

    #[async_test]
    async fn backend_request_acknowledges_only_valid_config_messages(driver: DefaultDriver) {
        use virtio::transport::{DeviceControlRequest, RemoteDeviceControl};

        let (frontend, backend) = socket_pair();
        let frontend = VhostUserSocket::new(PolledSocket::new(&driver, frontend).unwrap());
        let backend = VhostUserSocket::new(PolledSocket::new(&driver, backend).unwrap());
        let control = VirtioDeviceControl::new();
        let transport = RemoteDeviceControl::new(control.clone());
        let (_commands, recv) = mesh::channel();
        let receiver = driver.spawn("backend-requests", async move {
            process_backend_requests(frontend, &control, true, recv).await
        });
        let mut scm = ScmReceiver::new(VHOST_USER_MAX_FDS);
        for (body, expected_ack) in [(&[0][..], 1), (&[][..], 0)] {
            let request = VhostUserMsgHeader {
                request: VhostUserBackendRequestCode::CONFIG_CHANGE_MSG.0,
                flags: VHOST_USER_FLAG_VERSION | VHOST_USER_FLAG_NEED_REPLY,
                size: body.len() as u32,
            };
            backend
                .send_message(&request, body, &[] as &[OwnedFd])
                .await
                .unwrap();
            let (reply, payload, _) = backend.recv_message(&mut scm).await.unwrap();
            assert!(reply.is_reply());
            assert_eq!(reply.request, request.request);
            assert_eq!(
                VhostUserU64Msg::read_from_bytes(&payload).unwrap().value,
                expected_ack
            );
            if expected_ack != 0 {
                let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
                assert!(transport.poll_request(&mut cx).is_pending());
            }
        }
        assert!(matches!(
            std::future::poll_fn(|cx| transport.poll_request(cx)).await,
            DeviceControlRequest::NotifyConfig
        ));
        drop(backend);
        assert!(receiver.await.is_err());
    }

    #[async_test]
    async fn backend_request_drain_finishes_partial_frames(driver: DefaultDriver) {
        use std::io::Write;
        use virtio::transport::{DeviceControlRequest, RemoteDeviceControl};

        let (frontend, mut backend) = socket_pair();
        let frontend = VhostUserSocket::new(PolledSocket::new(&driver, frontend).unwrap());
        let control = VirtioDeviceControl::new();
        let transport = RemoteDeviceControl::new(control.clone());
        let (commands, recv) = mesh::channel();
        let mut worker = pin!(process_backend_requests(frontend, &control, true, recv));
        let mut scm = ScmReceiver::new(VHOST_USER_MAX_FDS);
        let replies =
            VhostUserSocket::new(PolledSocket::new(&driver, backend.try_clone().unwrap()).unwrap());

        for (payload, with_fd, expected_ack) in [
            (&[][..], false, 0),
            (&[][..], true, 1),
            (&[1][..], false, 1),
        ] {
            let header = VhostUserMsgHeader {
                request: VhostUserBackendRequestCode::CONFIG_CHANGE_MSG.0,
                flags: VHOST_USER_FLAG_VERSION | VHOST_USER_FLAG_NEED_REPLY,
                size: payload.len() as u32,
            };
            let event = Event::new();
            let fds = if with_fd {
                vec![event.as_fd()]
            } else {
                Vec::new()
            };
            assert_eq!(
                unix_socket::send_with_fds(
                    backend.as_fd(),
                    &[std::io::IoSlice::new(&header.as_bytes()[..5])],
                    fds.into_iter(),
                )
                .unwrap(),
                5,
            );
            assert!(worker.as_mut().now_or_never().is_none());
            let mut drain = std::pin::pin!(commands.call(BackendRequestCommand::Drain, ()));
            assert!(worker.as_mut().now_or_never().is_none());
            assert!(drain.as_mut().now_or_never().is_none());

            backend.write_all(&header.as_bytes()[5..]).unwrap();
            if !payload.is_empty() {
                // Drain must also wait for a partial payload, not just the header.
                assert!(worker.as_mut().now_or_never().is_none());
                assert!(drain.as_mut().now_or_never().is_none());
                backend.write_all(payload).unwrap();
            }
            futures::select! {
                result = worker.as_mut().fuse() => panic!("receiver exited during drain: {result:?}"),
                result = drain.fuse() => result.unwrap(),
            }
            let (reply, payload, fds) = replies.recv_message(&mut scm).await.unwrap();
            assert!(reply.is_reply());
            assert!(fds.is_empty());
            assert_eq!(
                VhostUserU64Msg::read_from_bytes(&payload).unwrap().value,
                expected_ack
            );
            let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
            if expected_ack == 0 {
                assert!(matches!(
                    transport.poll_request(&mut cx),
                    std::task::Poll::Ready(DeviceControlRequest::NotifyConfig)
                ));
            } else {
                assert!(transport.poll_request(&mut cx).is_pending());
            }
        }
        drop(backend);
        drop(replies);
        assert!(worker.await.is_err());
        assert!(
            commands
                .call(BackendRequestCommand::Drain, ())
                .await
                .is_err()
        );
    }

    async fn delay_backend_request_receiver(
        frontend: &mut VhostUserFrontend,
        driver: &DefaultDriver,
    ) -> (mesh::Receiver<()>, mesh::Sender<()>, VhostUserSocket) {
        frontend
            .backend_requests
            .take()
            .unwrap()
            ._task
            .cancel()
            .await;
        let (local, remote) = socket_pair();
        let requests =
            VhostUserSocket::new(PolledSocket::new(driver, remote.try_clone().unwrap()).unwrap());
        frontend
            .socket
            .send_message(
                &VhostUserMsgHeader {
                    request: VhostUserRequestCode::SET_BACKEND_REQ_FD.0,
                    flags: request_flags(true),
                    size: 0,
                },
                &[],
                &[remote],
            )
            .await
            .unwrap();
        recv_ack(
            &frontend.socket,
            &mut frontend.receiver,
            VhostUserRequestCode::SET_BACKEND_REQ_FD,
        )
        .await
        .unwrap();

        let local = VhostUserSocket::new(PolledSocket::new(driver, local).unwrap());
        let control = frontend.control.clone();
        let (commands, mut recv) = mesh::channel();
        let requeue = commands.clone();
        let (reached, reached_recv) = mesh::channel();
        let (release, mut release_recv) = mesh::channel();
        let task = driver.spawn("delayed-backend-requests", async move {
            let first = recv.next().await.unwrap();
            reached.send(());
            release_recv.next().await.unwrap();
            requeue.send(first);
            drop(requeue);
            process_backend_requests(local, &control, true, recv)
                .await
                .unwrap();
        });
        frontend.backend_requests = Some(BackendRequests {
            commands,
            _task: task,
        });
        (reached_recv, release, requests)
    }

    async fn mmio_write(device: &mut VirtioMmioDevice, register: VirtioMmioRegister, value: u32) {
        match device.mmio_write(u64::from(register.0), &value.to_le_bytes()) {
            IoResult::Ok => {}
            IoResult::Defer(mut token) => {
                std::future::poll_fn(|cx| {
                    device.poll_device(cx);
                    token.poll_write(cx)
                })
                .await
                .unwrap();
            }
            result => panic!("unexpected register write: {result:?}"),
        }
    }

    fn mmio_read(device: &mut VirtioMmioDevice, register: VirtioMmioRegister) -> u32 {
        let mut data = [0; 4];
        device.mmio_read(u64::from(register.0), &mut data).unwrap();
        u32::from_le_bytes(data)
    }

    async fn start_mmio_frontend(
        driver: &DefaultDriver,
        frontend: VhostUserFrontend,
        memory: GuestMemory,
    ) -> VirtioMmioDevice {
        let control = frontend.control.clone();
        let mut source = VirtioMmioDevice::new(
            Box::new(frontend),
            control,
            driver,
            memory,
            LineInterrupt::detached(),
            None,
            0,
            4096,
        )
        .unwrap();
        source.start();
        use VirtioMmioRegister as Register;
        for (register, value) in [
            (Register::STATUS, 1),
            (Register::STATUS, 3),
            (Register::DRIVER_FEATURES_SEL, 1),
            (Register::DRIVER_FEATURES, 1),
            (Register::QUEUE_NUM, 16),
            (Register::QUEUE_DESC_LOW, 0),
            (Register::QUEUE_AVAIL_LOW, 0x1000),
            (Register::QUEUE_USED_LOW, 0x2000),
            (Register::QUEUE_READY, 1),
            (Register::QUEUE_SEL, 1),
            (Register::QUEUE_NUM, 16),
            (Register::QUEUE_DESC_LOW, 0x3000),
            (Register::QUEUE_AVAIL_LOW, 0x4000),
            (Register::QUEUE_USED_LOW, 0x5000),
            (Register::QUEUE_READY, 1),
            (Register::STATUS, 11),
            (Register::STATUS, 15),
        ] {
            mmio_write(&mut source, register, value).await;
        }
        source
    }

    #[async_test]
    async fn save_rejects_missing_progress_after_backend_disconnect(driver: DefaultDriver) {
        use virtio::spec::VirtioDeviceStatus;

        let (frontend, memory, backend) = setup_frontend_backend(&driver).await;
        let mut source = start_mmio_frontend(&driver, frontend, memory).await;
        let status = mmio_read(&mut source, VirtioMmioRegister::STATUS);
        assert!(VirtioDeviceStatus::from(status as u8).driver_ok());
        backend.cancel().await;
        source.stop().await;
        let Err(error) = source.save().await else {
            panic!("saved an unrestorable queue");
        };
        assert!(
            error
                .to_string()
                .contains("active queue 0 has no saved progress")
        );
        source.teardown().await;
    }

    #[async_test]
    async fn stop_save_waits_for_backend_notifications(driver: DefaultDriver) {
        use VirtioMmioRegister as Register;
        let (mut frontend, memory, source_backend) = setup_frontend_backend(&driver).await;
        let (mut reached, release, requests) =
            delay_backend_request_receiver(&mut frontend, &driver).await;
        let mut source = start_mmio_frontend(&driver, frontend, memory.clone()).await;
        requests
            .send_message(
                &VhostUserMsgHeader {
                    request: VhostUserBackendRequestCode::CONFIG_CHANGE_MSG.0,
                    flags: VHOST_USER_FLAG_VERSION,
                    size: 0,
                },
                &[],
                &[] as &[OwnedFd],
            )
            .await
            .unwrap();
        {
            let mut stop = pin!(source.stop().fuse());
            let mut reached = pin!(reached.next().fuse());
            futures::select! {
                () = stop => panic!("stop completed before draining backend notifications"),
                marker = reached => assert_eq!(marker, Some(())),
            }
            assert!(stop.as_mut().now_or_never().is_none());
            release.send(());
            stop.await;
        }
        let saved = source.save().await.unwrap();
        assert!(saved.common.config_notify_pending);
        source.teardown().await;
        source_backend.await;
        drop(requests);

        let (frontend, _, destination_backend) = setup_frontend_backend(&driver).await;
        let control = frontend.control.clone();
        let mut destination = VirtioMmioDevice::new(
            Box::new(frontend),
            control,
            &driver,
            memory,
            LineInterrupt::detached(),
            None,
            0,
            4096,
        )
        .unwrap();
        destination.restore(saved).await.unwrap();
        destination.start();
        destination.poll_device(&mut std::task::Context::from_waker(std::task::Waker::noop()));
        assert_eq!(mmio_read(&mut destination, Register::INTERRUPT_STATUS), 2);
        mmio_write(&mut destination, Register::INTERRUPT_ACK, 2).await;
        destination.stop().await;
        let saved = destination.save().await.unwrap();
        assert!(!saved.common.config_notify_pending);
        assert_eq!(saved.interrupt_status, 0);
        destination.start();
        destination.stop().await;
        destination.poll_device(&mut std::task::Context::from_waker(std::task::Waker::noop()));
        assert_eq!(mmio_read(&mut destination, Register::INTERRUPT_STATUS), 0);
        destination.reset().await;
        destination.teardown().await;
        destination_backend.await;
    }

    #[async_test]
    async fn reset_drains_notifications_after_failed_queue_start(driver: DefaultDriver) {
        use virtio::transport::{DeviceControlRequest, RemoteDeviceControl};

        let mut device = MockBackendDevice::new();
        device.reject_start = Some(0);
        let (mut frontend, memory, backend) =
            setup_frontend_backend_with_device(&driver, device).await;
        let (mut reached, release, requests) =
            delay_backend_request_receiver(&mut frontend, &driver).await;
        let transport = RemoteDeviceControl::new(frontend.control.clone());
        let features = VirtioDeviceFeatures::new();
        frontend.accept_features(features).await.unwrap();
        frontend
            .start_queue(
                1,
                dummy_queue_resources(Interrupt::null(), memory.clone()),
                &features,
                None,
            )
            .await
            .unwrap();
        let resources = dummy_queue_resources(Interrupt::null(), memory.clone());
        // The guest hasn't kicked. Setup must still report the start failure.
        assert!(
            frontend
                .start_queue(0, resources, &features, None)
                .await
                .is_err()
        );
        assert!(frontend.queues[0].started);
        assert!(frontend.queues[0].params.is_none());
        // The rejected ring must not disconnect the healthy sibling.
        assert_eq!(frontend.stop_queue(1).await.unwrap().avail_index, 42);
        requests
            .send_message(
                &VhostUserMsgHeader {
                    request: VhostUserBackendRequestCode::CONFIG_CHANGE_MSG.0,
                    flags: VHOST_USER_FLAG_VERSION,
                    size: 0,
                },
                &[],
                &[] as &[OwnedFd],
            )
            .await
            .unwrap();
        {
            let mut reset = pin!(frontend.reset().fuse());
            let mut reached = pin!(reached.next().fuse());
            futures::select! {
                result = reset => panic!("reset completed before receiver drain: {result:?}"),
                marker = reached => assert_eq!(marker, Some(())),
            }
            release.send(());
            reset.await;
        }
        assert!(
            frontend
                .queues
                .iter()
                .all(|q| !q.started && q.params.is_none())
        );
        assert!(frontend.accepted_features.is_none());
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(matches!(
            transport.poll_request(&mut cx),
            std::task::Poll::Ready(DeviceControlRequest::NotifyConfig)
        ));
        assert!(transport.poll_request(&mut cx).is_pending());
        frontend.accept_features(features).await.unwrap();
        frontend
            .start_queue(
                0,
                dummy_queue_resources(Interrupt::null(), memory),
                &features,
                None,
            )
            .await
            .unwrap();
        frontend.stop_queue(0).await.unwrap();
        assert!(transport.poll_request(&mut cx).is_pending());
        drop(requests);
        drop(frontend);
        backend.await;
    }

    #[async_test]
    async fn failed_stop_or_receiver_drain_requires_reset(driver: DefaultDriver) {
        use virtio::transport::RemoteDeviceControl;

        for disconnect_backend in [false, true] {
            let device = SaveRestoreMockDevice::new(false, 100, 999);
            let (mut frontend, memory, backend) =
                setup_frontend_backend_with_device(&driver, device).await;
            memory.write_at(0x2002, &77u16.to_le_bytes()).unwrap();
            let mut backend = Some(backend);
            let transport = RemoteDeviceControl::new(frontend.control.clone());
            let features = VirtioDeviceFeatures::new();
            frontend.accept_features(features).await.unwrap();
            frontend
                .start_queue(
                    0,
                    dummy_queue_resources(Interrupt::null(), memory),
                    &features,
                    None,
                )
                .await
                .unwrap();
            if disconnect_backend {
                backend.take().unwrap().cancel().await;
            } else {
                let task = std::mem::replace(
                    &mut frontend.backend_requests.as_mut().unwrap()._task,
                    driver.spawn("stopped-receiver", async {}),
                );
                task.cancel().await;
            }
            let state = frontend.stop_queue(0).await;
            if disconnect_backend {
                assert!(state.is_none());
            } else {
                let state = state.expect("failed drain must preserve stopped queue progress");
                assert_eq!(state.avail_index, 100);
                assert_eq!(state.used_index, 77);
            }
            assert!(transport.needs_reset());
            assert_eq!(frontend.queues[0].started, disconnect_backend);
            assert_eq!(frontend.queues[0].params.is_some(), disconnect_backend);
            frontend.reset().await;
            assert!(transport.needs_reset());
            assert_eq!(frontend.queues[0].started, disconnect_backend);
            assert_eq!(frontend.queues[0].params.is_some(), disconnect_backend);
            drop(frontend);
            if let Some(backend) = backend {
                backend.await;
            }
        }
    }

    #[async_test]
    async fn negotiation_and_failed_start_without_protocol_features(driver: DefaultDriver) {
        let (frontend, backend) = socket_pair();
        let frontend = VhostUserSocket::new(PolledSocket::new(&driver, frontend).unwrap());
        let backend = VhostUserSocket::new(PolledSocket::new(&driver, backend).unwrap());
        let backend_task = driver.spawn("backend", async move {
            let mut receiver = ScmReceiver::new(VHOST_USER_MAX_FDS);
            for code in [
                VhostUserRequestCode::GET_FEATURES,
                VhostUserRequestCode::SET_OWNER,
                VhostUserRequestCode::SET_FEATURES,
                VhostUserRequestCode::GET_FEATURES,
                VhostUserRequestCode::SET_FEATURES,
                VhostUserRequestCode::GET_FEATURES,
                VhostUserRequestCode::SET_MEM_TABLE,
                VhostUserRequestCode::SET_VRING_NUM,
                VhostUserRequestCode::SET_VRING_ADDR,
                VhostUserRequestCode::SET_VRING_BASE,
                VhostUserRequestCode::SET_VRING_CALL,
                VhostUserRequestCode::SET_VRING_KICK,
            ] {
                let (header, payload, _) = backend.recv_message(&mut receiver).await.unwrap();
                assert_eq!(header.code(), code);
                assert!(!header.need_reply());
                if code == VhostUserRequestCode::GET_FEATURES {
                    let features = VhostUserU64Msg {
                        value: VHOST_F_LOG_ALL | 1,
                    };
                    backend
                        .send_message(
                            &VhostUserMsgHeader::reply(
                                &header,
                                size_of::<VhostUserU64Msg>() as u32,
                            ),
                            features.as_bytes(),
                            &[] as &[OwnedFd],
                        )
                        .await
                        .unwrap();
                } else if code == VhostUserRequestCode::SET_FEATURES {
                    assert_eq!(VhostUserU64Msg::read_from_bytes(&payload).unwrap().value, 1);
                }
            }
        });
        let vm_driver = VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone())).simple();
        let mut frontend = VhostUserFrontend::from_socket(
            vm_driver,
            frontend,
            VhostUserConfig {
                device_id: VirtioDeviceType::BLK,
                use_backend_config: false,
                queue_sizes: vec![DEFAULT_QUEUE_SIZE],
                config_patches: vec![],
            },
            &VirtioDeviceControl::new(),
        )
        .await
        .unwrap();
        let features = frontend.traits().device_features;
        assert_eq!(features.into_bits(), 1);
        frontend.accept_features(features).await.unwrap();
        frontend.accept_features(features).await.unwrap();
        frontend.reset().await;
        frontend.accept_features(features).await.unwrap();
        // A legacy peer cannot NACK. It closes the connection on receiving
        // the kick fd; start must not report success before observing this.
        let memory = ShareableGuestMemory::new(65536).into_guest_memory();
        let resources = dummy_queue_resources(Interrupt::null(), memory);
        assert!(
            frontend
                .start_queue(0, resources, &features, None)
                .await
                .is_err()
        );
        drop(frontend);
        backend_task.await;
    }

    #[async_test]
    async fn unshared_memory_rejected_before_memory_table_export(driver: DefaultDriver) {
        let (mut frontend, _guest_memory, backend_task) = setup_frontend_backend(&driver).await;
        frontend
            .accept_features(VirtioDeviceFeatures::new())
            .await
            .unwrap();
        let resources = dummy_queue_resources(
            Interrupt::from_event(Event::new()),
            GuestMemory::allocate(65536),
        );
        let error = frontend
            .start_queue(0, resources, &VirtioDeviceFeatures::new(), None)
            .await
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            "vhost-user requires file-backed guest memory (sharing() returned None)"
        );
        assert!(!frontend.mem_table_sent);
        drop(frontend);
        backend_task.await;
    }

    #[async_test]
    async fn virtio_net_vhost_stop_restart_preserves_posted_rx(driver: DefaultDriver) {
        use net_backend::loopback::LoopbackEndpoint;
        use net_backend_resources::mac_address::MacAddress;
        use virtio::spec::queue::DescriptorFlags;
        use virtio::test_helpers::{make_available, wait_for_used, write_descriptor};

        let source = VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone()));
        let control = VirtioDeviceControl::new();
        let device = virtio_net::Device::builder(control.clone())
            .build(
                &source,
                Box::new(LoopbackEndpoint::new()),
                MacAddress::new([0x02, 0, 0, 0, 0, 1]),
            )
            .unwrap();
        let (mut frontend, mem, task) = setup_pair(
            &driver,
            device,
            VhostUserConfig {
                device_id: VirtioDeviceType::NET,
                use_backend_config: true,
                queue_sizes: vec![16; 2],
                config_patches: vec![],
            },
            control,
        )
        .await;
        let kicks = [Event::new(), Event::new()];
        let calls = [Event::new(), Event::new()];
        let resources = |idx: usize| QueueResources {
            params: QueueParams {
                size: 16,
                enable: true,
                desc_addr: 0x1000 + idx as u64 * 0x3000,
                avail_addr: 0x2000 + idx as u64 * 0x3000,
                used_addr: 0x3000 + idx as u64 * 0x3000,
            },
            guest_memory: mem.clone(),
            event: kicks[idx].clone(),
            notify: Interrupt::from_event(calls[idx].clone()),
        };
        let features = VirtioDeviceFeatures::new();
        frontend.accept_features(features).await.unwrap();
        frontend
            .start_queue(0, resources(0), &features, None)
            .await
            .unwrap();
        let mut rx_avail = 0;
        for (idx, addr) in [(4, 0x8000), (7, 0x8100)] {
            write_descriptor(
                &mem,
                0x1000,
                idx,
                addr,
                256,
                DescriptorFlags::new().with_write(true),
                0,
            );
            make_available(&mem, 0x2000, 16, idx, &mut rx_avail);
        }
        kicks[0].signal();
        let mut tx_avail = 0;
        let mut tx_used = 0;
        let mut rx_used = 0;
        for (tx_id, rx_id, rx_addr) in [(0, 4, 0x8000), (1, 7, 0x8100)] {
            // Twelve-byte virtio-net header followed by an Ethernet frame.
            let mut packet = [0xabu8; 44];
            packet[..12].fill(0);
            mem.write_at(0x9000, &packet).unwrap();
            write_descriptor(&mem, 0x4000, tx_id, 0x9000, 44, DescriptorFlags::new(), 0);
            make_available(&mem, 0x5000, 16, tx_id, &mut tx_avail);
            kicks[1].signal();
            if tx_id == 0 {
                // A pre-signaled TX ring must send the packet, not consume it
                // as disabled before the frontend finishes setup.
                frontend
                    .start_queue(1, resources(1), &features, None)
                    .await
                    .unwrap();
            }
            assert_eq!(
                wait_for_used(&driver, &calls[1], &mem, 0x6000, 16, &mut tx_used)
                    .await
                    .0,
                tx_id
            );
            assert_eq!(
                wait_for_used(&driver, &calls[0], &mem, 0x3000, 16, &mut rx_used).await,
                (rx_id, 44)
            );
            let mut received = [0; 32];
            mem.read_at(rx_addr + 12, &mut received).unwrap();
            assert_eq!(received, [0xab; 32]);
            if tx_id == 0 {
                let rx = frontend.stop_queue(0).await.unwrap();
                let tx = frontend.stop_queue(1).await.unwrap();
                assert_eq!(
                    rx,
                    QueueState {
                        avail_index: 1,
                        used_index: 1
                    }
                );
                assert_eq!(
                    tx,
                    QueueState {
                        avail_index: 1,
                        used_index: 1
                    }
                );
                frontend
                    .start_queue(0, resources(0), &features, Some(rx))
                    .await
                    .unwrap();
                frontend
                    .start_queue(1, resources(1), &features, Some(tx))
                    .await
                    .unwrap();
            }
        }
        frontend.reset().await;
        drop(frontend);
        task.await;
    }

    #[async_test]
    async fn packed_net_independent_stop_restart_across_wrap(driver: DefaultDriver) {
        use net_backend::loopback::LoopbackEndpoint;
        use net_backend_resources::mac_address::MacAddress;
        use pal_async::wait::PolledWait;
        use virtio::spec::queue::{DescriptorFlags, PackedDescriptor};

        fn post(mem: &GuestMemory, table: u64, slot: u16, wrap: bool, rx: bool, addr: u64) {
            mem.write_plain(
                table + u64::from(slot) * 16,
                &PackedDescriptor {
                    address: addr.into(),
                    length: (if rx { 256u32 } else { 44 }).into(),
                    buffer_id: (slot + 20).into(),
                    flags_raw: u16::from(
                        DescriptorFlags::new()
                            .with_write(rx)
                            .with_available(wrap)
                            .with_used(!wrap),
                    )
                    .into(),
                },
            )
            .unwrap();
        }
        async fn completed(
            driver: &DefaultDriver,
            mem: &GuestMemory,
            table: u64,
            slot: u16,
            wrap: bool,
            event: &Event,
        ) -> PackedDescriptor {
            let mut wait = PolledWait::new(driver, event.clone()).unwrap();
            mesh::CancelContext::new()
                .with_timeout(std::time::Duration::from_secs(5))
                .until_cancelled(async {
                    loop {
                        let desc: PackedDescriptor =
                            mem.read_plain(table + u64::from(slot) * 16).unwrap();
                        let flags = DescriptorFlags::from(desc.flags_raw.get());
                        if flags.available() == wrap && flags.used() == wrap {
                            assert_eq!(desc.buffer_id.get(), slot + 20);
                            return desc;
                        }
                        wait.wait().await.unwrap();
                    }
                })
                .await
                .expect("packed queue completion timed out")
        }
        let source = VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone()));
        let control = VirtioDeviceControl::new();
        let device = virtio_net::Device::builder(control.clone())
            .build(
                &source,
                Box::new(LoopbackEndpoint::new()),
                MacAddress::new([2, 0, 0, 0, 0, 1]),
            )
            .unwrap();
        let (mut frontend, mem, task) = setup_pair(
            &driver,
            device,
            VhostUserConfig {
                device_id: VirtioDeviceType::NET,
                use_backend_config: true,
                queue_sizes: vec![4; 2],
                config_patches: vec![],
            },
            control,
        )
        .await;
        let kicks = [Event::new(), Event::new()];
        let calls = [Event::new(), Event::new()];
        let resources = |idx: usize| QueueResources {
            params: QueueParams {
                size: 4,
                enable: true,
                desc_addr: 0x1000 + idx as u64 * 0x3000,
                avail_addr: 0x2000 + idx as u64 * 0x3000,
                used_addr: 0x3000 + idx as u64 * 0x3000,
            },
            guest_memory: mem.clone(),
            event: kicks[idx].clone(),
            notify: Interrupt::from_event(calls[idx].clone()),
        };
        let features = VirtioDeviceFeatures::new().with_ring_packed(true);
        frontend.accept_features(features).await.unwrap();
        let initial = QueueState {
            avail_index: 0x8003,
            used_index: 0x8003,
        };
        for i in 0..2 {
            frontend
                .start_queue(i as u16, resources(i), &features, Some(initial))
                .await
                .unwrap();
        }
        for (slot, wrap) in [(3, true), (0, false), (1, false), (2, false)] {
            post(
                &mem,
                0x1000,
                slot,
                wrap,
                true,
                0x8000 + u64::from(slot) * 256,
            );
        }
        kicks[0].signal();
        let packet = |value: u8| {
            let mut bytes = [value; 44];
            bytes[..12].fill(0);
            mem.write_at(0x9000, &bytes).unwrap();
        };
        packet(0xa0);
        post(&mem, 0x4000, 3, true, false, 0x9000);
        kicks[1].signal();
        completed(&driver, &mem, 0x4000, 3, true, &calls[1]).await;
        assert_eq!(
            completed(&driver, &mem, 0x1000, 3, true, &calls[0])
                .await
                .length
                .get(),
            44
        );

        // Stop RX only. TX remains started and must consume disabled TX even
        // without an RX partner (loopback cannot send without RX buffers).
        let rx_state = frontend.stop_queue(0).await.unwrap();
        assert_eq!(
            rx_state,
            QueueState {
                avail_index: 0,
                used_index: 0
            }
        );
        send_vring_state(
            &frontend.socket,
            &mut frontend.receiver,
            VhostUserRequestCode::SET_VRING_ENABLE,
            1,
            0,
            frontend.protocol_features.reply_ack(),
        )
        .await
        .unwrap();
        packet(0xa1);
        post(&mem, 0x4000, 0, false, false, 0x9000);
        kicks[1].signal();
        assert_eq!(
            completed(&driver, &mem, 0x4000, 0, false, &calls[1])
                .await
                .length
                .get(),
            0
        );
        let untouched: PackedDescriptor = mem.read_plain(0x1000).unwrap();
        assert!(DescriptorFlags::from(untouched.flags_raw.get()).used());

        // Restart RX, then stop/restart TX alone. RX's original available
        // buffers must still work without another RX start or guest repost.
        frontend
            .start_queue(0, resources(0), &features, Some(rx_state))
            .await
            .unwrap();
        let tx_state = frontend.stop_queue(1).await.unwrap();
        assert_eq!(
            tx_state,
            QueueState {
                avail_index: 1,
                used_index: 1
            }
        );
        frontend
            .start_queue(1, resources(1), &features, Some(tx_state))
            .await
            .unwrap();
        for (tx_slot, rx_slot) in [(1, 0), (2, 1), (3, 2)] {
            let value = 0xb0 + tx_slot as u8;
            packet(value);
            post(&mem, 0x4000, tx_slot, false, false, 0x9000);
            kicks[1].signal();
            completed(&driver, &mem, 0x4000, tx_slot, false, &calls[1]).await;
            assert_eq!(
                completed(&driver, &mem, 0x1000, rx_slot, false, &calls[0])
                    .await
                    .length
                    .get(),
                44
            );
            let mut received = [0; 32];
            mem.read_at(0x8000 + u64::from(rx_slot) * 256 + 12, &mut received)
                .unwrap();
            assert_eq!(received, [value; 32]);
        }
        assert_eq!(
            frontend.stop_queue(1).await.unwrap(),
            QueueState {
                avail_index: 0x8000,
                used_index: 0x8000
            }
        );
        assert_eq!(
            frontend.stop_queue(0).await.unwrap(),
            QueueState {
                avail_index: 3,
                used_index: 3
            }
        );
        frontend.reset().await;
        drop(frontend);
        task.await;
    }

    /// Test start_queue + stop_queue with an event-backed interrupt.
    /// When the interrupt is event-backed, the event is passed directly
    /// to SET_VRING_CALL with no proxy task needed.
    #[async_test]
    async fn start_stop_queue_event_interrupt(driver: DefaultDriver) {
        let (mut frontend, guest_memory, backend_task) = setup_frontend_backend(&driver).await;

        let features = VirtioDeviceFeatures::new();
        frontend.accept_features(features).await.unwrap();
        let resources =
            dummy_queue_resources(Interrupt::from_event(Event::new()), guest_memory.clone());

        frontend
            .start_queue(0, resources, &features, None)
            .await
            .expect("start_queue failed");

        // Event-backed interrupt — no proxy needed.
        assert!(frontend.queues[0].event_proxy.is_none());

        // Stop the queue and verify we get state back.
        let state = frontend.stop_queue(0).await;
        assert!(state.is_some());

        // Stopping again should return None.
        let state2 = frontend.stop_queue(0).await;
        assert!(state2.is_none());

        drop(frontend);
        backend_task.await;
    }

    /// Test start_queue + stop_queue with a function-backed interrupt.
    /// Verifies the proxy works with non-event interrupts (e.g., MSI-X).
    #[async_test]
    async fn start_stop_queue_fn_interrupt(driver: DefaultDriver) {
        let (mut frontend, guest_memory, backend_task) = setup_frontend_backend(&driver).await;

        let features = VirtioDeviceFeatures::new();
        frontend.accept_features(features).await.unwrap();
        let counter = Arc::new(AtomicU32::new(0));
        let counter_clone = counter.clone();
        let resources = dummy_queue_resources(
            Interrupt::from_fn(move || {
                counter_clone.fetch_add(1, Ordering::Relaxed);
            }),
            guest_memory.clone(),
        );

        // Verify this is NOT event-backed — will exercise the proxy path.
        assert!(resources.notify.event().is_none());

        frontend
            .start_queue(0, resources, &features, None)
            .await
            .expect("start_queue failed");

        // Stop the queue, including its proxy task.
        let state = frontend.stop_queue(0).await;
        assert!(state.is_some());

        drop(frontend);
        backend_task.await;
    }

    #[async_test]
    async fn enable_brackets_kick_and_stop_forwards_final_call(driver: DefaultDriver) {
        #[derive(InspectMut)]
        #[inspect(skip)]
        struct Device {
            enabled: bool,
            call: Option<Interrupt>,
            activated: Event,
            disabled_while_running: Arc<std::sync::atomic::AtomicBool>,
        }

        impl VirtioDevice for Device {
            fn traits(&self) -> DeviceTraits {
                MockBackendDevice::new().traits
            }
            async fn write_registers_u32(&mut self, _: u16, _: u32) {}
            fn supports_queue_enable(&self) -> bool {
                true
            }
            async fn set_queue_enabled(&mut self, _: u16, enabled: bool) -> anyhow::Result<()> {
                self.enabled = enabled;
                if self.call.is_some() {
                    if enabled {
                        // Older backends activate only on ENABLE with the KICK fd installed.
                        self.activated.signal();
                    } else {
                        self.disabled_while_running.store(true, Ordering::Relaxed);
                    }
                }
                Ok(())
            }
            async fn start_queue(
                &mut self,
                _: u16,
                resources: QueueResources,
                _: &VirtioDeviceFeatures,
                _: Option<QueueState>,
            ) -> anyhow::Result<()> {
                anyhow::ensure!(self.enabled, "KICK started a disabled TX ring");
                self.call = Some(resources.notify);
                Ok(())
            }
            async fn stop_queue(&mut self, _: u16) -> Option<QueueState> {
                self.call.take()?.deliver();
                Some(QueueState::default())
            }
        }
        let activated = Event::new();
        let disabled_while_running = Arc::default();
        let device = Device {
            enabled: false,
            call: None,
            activated: activated.clone(),
            disabled_while_running: Arc::clone(&disabled_while_running),
        };
        let (mut frontend, guest_memory, backend_task) =
            setup_frontend_backend_with_device(&driver, device).await;

        let features = VirtioDeviceFeatures::new();
        frontend.accept_features(features).await.unwrap();
        let counter = Arc::new(AtomicU32::new(0));
        let counter_clone = counter.clone();
        let resources = dummy_queue_resources(
            Interrupt::from_fn(move || {
                counter_clone.fetch_add(1, Ordering::Relaxed);
            }),
            guest_memory.clone(),
        );

        frontend
            .start_queue(0, resources, &features, None)
            .await
            .expect("start_queue failed");

        assert!(activated.try_wait(), "enable-driven backend never started");
        assert!(frontend.queues[0].event_proxy.is_some());

        let state = frontend.stop_queue(0).await;
        assert!(state.is_some());
        assert!(
            !disabled_while_running.load(Ordering::Relaxed),
            "stop entered TX discard mode"
        );
        assert_eq!(
            counter.load(Ordering::Relaxed),
            1,
            "final CALL was not forwarded before stop returned"
        );
        assert!(frontend.queues[0].event_proxy.is_none());

        drop(frontend);
        backend_task.await;
    }

    /// Reset stops all queues and permits a fresh negotiation on the same connection.
    #[async_test]
    async fn reset_clears_state(driver: DefaultDriver) {
        let (mut frontend, guest_memory, backend_task) = setup_frontend_backend(&driver).await;

        let features = VirtioDeviceFeatures::new();
        frontend.accept_features(features).await.unwrap();

        // Start queue 0.
        let resources =
            dummy_queue_resources(Interrupt::from_event(Event::new()), guest_memory.clone());
        frontend
            .start_queue(0, resources, &features, None)
            .await
            .expect("start_queue failed");

        frontend.reset().await;

        assert!(frontend.accepted_features.is_none());
        assert!(!frontend.queues[0].started);

        // Stopping a non-active queue returns None.
        assert!(frontend.stop_queue(0).await.is_none());

        frontend.accept_features(features).await.unwrap();
        let resources2 =
            dummy_queue_resources(Interrupt::from_event(Event::new()), guest_memory.clone());
        frontend
            .start_queue(0, resources2, &features, None)
            .await
            .expect("start_queue after reset failed");

        drop(frontend);
        backend_task.await;
    }

    /// Create a frontend+backend pair with a custom device. The device's
    /// traits determine feature negotiation (e.g., packed ring support).
    async fn setup_frontend_backend_with_device(
        driver: &DefaultDriver,
        device: impl VirtioDevice + 'static,
    ) -> (VhostUserFrontend, GuestMemory, Task<()>) {
        setup_frontend_backend_with_config(
            driver,
            device,
            VhostUserConfig {
                device_id: VirtioDeviceType::BLK,
                use_backend_config: true,
                queue_sizes: vec![DEFAULT_QUEUE_SIZE; 2],
                config_patches: vec![],
            },
        )
        .await
    }

    /// Create a frontend+backend pair with a custom device and config.
    async fn setup_frontend_backend_with_config(
        driver: &DefaultDriver,
        device: impl VirtioDevice + 'static,
        config: VhostUserConfig,
    ) -> (VhostUserFrontend, GuestMemory, Task<()>) {
        setup_pair(driver, device, config, VirtioDeviceControl::new()).await
    }

    async fn setup_pair(
        driver: &DefaultDriver,
        device: impl VirtioDevice + 'static,
        config: VhostUserConfig,
        backend_control: VirtioDeviceControl,
    ) -> (VhostUserFrontend, GuestMemory, Task<()>) {
        let (frontend_stream, backend_stream) = socket_pair();

        let backend_polled = PolledSocket::new(driver, backend_stream).unwrap();
        let backend_socket = VhostUserSocket::new(backend_polled);

        let server = VhostUserDeviceServer::new(Box::new(device), backend_control).unwrap();

        let server_driver = driver.clone();
        let backend_task = driver.spawn("backend", async move {
            server
                .serve_connection(&server_driver, backend_socket)
                .await
                .unwrap();
        });

        let frontend_polled = PolledSocket::new(driver, frontend_stream).unwrap();
        let frontend_socket = VhostUserSocket::new(frontend_polled);

        let guest_memory = ShareableGuestMemory::new(65536).into_guest_memory();

        let vm_driver = VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone())).simple();
        let frontend = VhostUserFrontend::from_socket(
            vm_driver,
            frontend_socket,
            config,
            &VirtioDeviceControl::new(),
        )
        .await
        .expect("frontend handshake failed");

        (frontend, guest_memory, backend_task)
    }

    /// Mock device that returns specific avail/used indices on stop and
    /// optionally advertises packed ring.
    struct SaveRestoreMockDevice {
        traits: DeviceTraits,
        started_queues: Vec<u16>,
        stop_avail: u16,
        stop_used: u16,
    }

    impl SaveRestoreMockDevice {
        fn new(packed_ring: bool, stop_avail: u16, stop_used: u16) -> Self {
            let features = VirtioDeviceFeatures::new().with_ring_packed(packed_ring);
            Self {
                traits: DeviceTraits {
                    device_id: VirtioDeviceType::BLK,
                    device_features: features,
                    max_queues: 2,
                    device_register_length: 0,
                    shared_memory: DeviceTraitsSharedMemory::default(),
                },
                started_queues: Vec::new(),
                stop_avail,
                stop_used,
            }
        }
    }

    impl InspectMut for SaveRestoreMockDevice {
        fn inspect_mut(&mut self, _req: inspect::Request<'_>) {}
    }

    impl VirtioDevice for SaveRestoreMockDevice {
        fn traits(&self) -> DeviceTraits {
            self.traits.clone()
        }

        async fn write_registers_u32(&mut self, _offset: u16, _val: u32) {}

        async fn start_queue(
            &mut self,
            idx: u16,
            _resources: QueueResources,
            _features: &VirtioDeviceFeatures,
            _initial_state: Option<QueueState>,
        ) -> anyhow::Result<()> {
            self.started_queues.push(idx);
            Ok(())
        }

        async fn stop_queue(&mut self, idx: u16) -> Option<QueueState> {
            if self.started_queues.contains(&idx) {
                self.started_queues.retain(|&x| x != idx);
                Some(QueueState {
                    avail_index: self.stop_avail,
                    used_index: self.stop_used,
                })
            } else {
                None
            }
        }

        async fn reset(&mut self) {
            self.started_queues.clear();
        }
    }

    /// Split ring: stop_queue returns avail_index from GET_VRING_BASE,
    /// used_index from the guest-visible used ring (not from the backend).
    #[async_test]
    async fn stop_queue_split_ring_state(driver: DefaultDriver) {
        let device = SaveRestoreMockDevice::new(
            false, // split ring
            100,   // avail_index the backend will return
            999,   // used_index — should NOT appear in the frontend result
        );
        let (mut frontend, guest_memory, backend_task) =
            setup_frontend_backend_with_device(&driver, device).await;

        // Write a known used_index into the guest-visible used ring.
        // used ring layout: { flags: u16, idx: u16, ... }
        let used_addr: u64 = 0x2000;
        let used_idx_value: u16 = 77;
        guest_memory
            .write_at(used_addr + 2, &used_idx_value.to_le_bytes())
            .unwrap();

        let features = VirtioDeviceFeatures::new(); // no packed ring
        frontend.accept_features(features).await.unwrap();
        let resources =
            dummy_queue_resources(Interrupt::from_event(Event::new()), guest_memory.clone());
        frontend
            .start_queue(0, resources, &features, None)
            .await
            .expect("start_queue failed");

        let state = frontend
            .stop_queue(0)
            .await
            .expect("stop_queue should return state");
        // avail_index comes from GET_VRING_BASE reply.
        assert_eq!(state.avail_index, 100);
        // used_index comes from reading the guest used ring, not the backend.
        assert_eq!(state.used_index, used_idx_value);

        drop(frontend);
        backend_task.await;
    }

    /// Packed ring: stop_queue returns both avail and used state from
    /// GET_VRING_BASE (the used ring in guest memory is not used).
    #[async_test]
    async fn stop_queue_packed_ring_state(driver: DefaultDriver) {
        let device = SaveRestoreMockDevice::new(
            true, // packed ring
            200,  // avail_index (with wrap counter bits)
            300,  // used_index (with wrap counter bits)
        );
        let (mut frontend, guest_memory, backend_task) =
            setup_frontend_backend_with_device(&driver, device).await;

        // Features must include packed ring so the frontend knows.
        let features = VirtioDeviceFeatures::new().with_ring_packed(true);
        frontend.accept_features(features).await.unwrap();
        let resources =
            dummy_queue_resources(Interrupt::from_event(Event::new()), guest_memory.clone());
        frontend
            .start_queue(0, resources, &features, None)
            .await
            .expect("start_queue failed");

        let state = frontend
            .stop_queue(0)
            .await
            .expect("stop_queue should return state");
        // Both avail and used come from GET_VRING_BASE.
        assert_eq!(state.avail_index, 200);
        assert_eq!(state.used_index, 300);

        drop(frontend);
        backend_task.await;
    }

    /// When `use_backend_config` is false with a full config patch, the
    /// frontend serves config reads from the patch and does not negotiate
    /// VHOST_USER_PROTOCOL_F_CONFIG.
    #[async_test]
    async fn frontend_owned_config_space(driver: DefaultDriver) {
        use virtio::spec::fs as virtio_fs;
        use zerocopy::IntoBytes;

        // Build a virtio-fs config with a known tag.
        let mut config = virtio_fs::Config {
            tag: [0; virtio_fs::TAG_LEN],
            num_request_queues: 1.into(),
        };
        let tag = b"myfs";
        config.tag[..tag.len()].copy_from_slice(tag);
        let config_bytes = config.as_bytes().to_vec();

        let (mut frontend, _, backend_task) = setup_frontend_backend_with_config(
            &driver,
            MockBackendDevice::new(),
            VhostUserConfig {
                device_id: VirtioDeviceType::FS,
                use_backend_config: false,
                queue_sizes: vec![1024; 2], // hiprio + 1 request queue
                config_patches: vec![(0, config_bytes.clone())],
            },
        )
        .await;

        // CONFIG should NOT be negotiated.
        assert!(!frontend.protocol_features.config());

        // Config register length should match the provided config.
        assert_eq!(
            frontend.traits().device_register_length,
            config_bytes.len() as u32
        );

        let val = read_u32(&mut frontend, 0).await;
        assert_eq!(val, u32::from_le_bytes(*b"myfs"));

        let val = read_u32(&mut frontend, 4).await;
        assert_eq!(val, 0);

        let val = read_u32(&mut frontend, virtio_fs::TAG_LEN as u16).await;
        assert_eq!(val, 1);

        // write_registers_u32 should be a no-op (no panic, no backend call).
        frontend.write_registers_u32(0, 0xdeadbeef).await;

        drop(frontend);
        backend_task.await;
    }

    /// FS with num_request_queues=2: 3 total queues (1 hiprio + 2 request),
    /// queue_size returns 1024 for all, config reads back num_request_queues=2.
    #[async_test]
    async fn fs_multi_queue_config(driver: DefaultDriver) {
        use virtio::spec::fs as virtio_fs;
        use zerocopy::IntoBytes;

        let num_request_queues: u16 = 2;
        let queue_size: u16 = 1024;
        let total_queues = 1 + num_request_queues as usize; // hiprio + request

        let mut fs_config = virtio_fs::Config {
            tag: [0; virtio_fs::TAG_LEN],
            num_request_queues: (num_request_queues as u32).into(),
        };
        let tag = b"testfs";
        fs_config.tag[..tag.len()].copy_from_slice(tag);

        let config = VhostUserConfig {
            device_id: VirtioDeviceType::FS,
            use_backend_config: false,
            queue_sizes: vec![queue_size; total_queues],
            config_patches: vec![(0, fs_config.as_bytes().to_vec())],
        };

        // Need a mock device with enough queues (3).
        let mut mock = MockBackendDevice::new();
        mock.traits.max_queues = 4;

        let (mut frontend, _guest_memory, backend_task) =
            setup_frontend_backend_with_config(&driver, mock, config).await;

        // Verify total queue count.
        assert_eq!(frontend.traits().max_queues, total_queues as u16);

        // Verify queue_size returns 1024 for all queues.
        for i in 0..total_queues {
            assert_eq!(frontend.queue_size(i as u16), queue_size);
        }

        // Verify config space reads back num_request_queues=2.
        let val = read_u32(&mut frontend, virtio_fs::TAG_LEN as u16).await;
        assert_eq!(val, num_request_queues as u32);

        drop(frontend);
        backend_task.await;
    }

    /// BLK with num_queues=2, queue_size=512: 2 queues, queue_size returns
    /// 512 for all, config patch overrides num_queues.
    #[async_test]
    async fn blk_multi_queue_config(driver: DefaultDriver) {
        use virtio::spec::blk;

        let num_queues: u16 = 2; // MockBackendDevice supports max 2
        let queue_size: u16 = 512;
        let num_queues_offset = core::mem::offset_of!(blk::VirtioBlkConfig, num_queues) as u16;

        let config = VhostUserConfig {
            device_id: VirtioDeviceType::BLK,
            use_backend_config: true,
            queue_sizes: vec![queue_size; num_queues as usize],
            config_patches: vec![(num_queues_offset, num_queues.to_le_bytes().to_vec())],
        };

        // Backend needs config space so CONFIG protocol feature is
        // negotiated and GET_CONFIG works.
        let mut mock = MockBackendDevice::new();
        mock.traits.device_register_length = 64;

        let (mut frontend, _guest_memory, backend_task) =
            setup_frontend_backend_with_config(&driver, mock, config).await;

        // Verify queue count.
        assert_eq!(frontend.traits().max_queues, num_queues);

        // Verify queue_size returns 512 for all queues.
        for i in 0..num_queues {
            assert_eq!(frontend.queue_size(i), queue_size);
        }

        // Verify the config patch is applied: reading num_queues from
        // config space should return the patched value.
        let val = read_u32(&mut frontend, num_queues_offset).await;
        assert_eq!(val, num_queues as u32);

        drop(frontend);
        backend_task.await;
    }

    /// Generic with queue_sizes=[256, 512]: 2 queues with per-queue sizes.
    #[async_test]
    async fn generic_per_queue_sizes(driver: DefaultDriver) {
        let queue_sizes = vec![256u16, 512u16];

        let config = VhostUserConfig {
            device_id: VirtioDeviceType::BLK, // device type doesn't matter for this test
            use_backend_config: true,
            queue_sizes: queue_sizes.clone(),
            config_patches: vec![],
        };

        let (frontend, _guest_memory, backend_task) =
            setup_frontend_backend_with_config(&driver, MockBackendDevice::new(), config).await;

        // Verify queue count.
        assert_eq!(frontend.traits().max_queues, 2);

        // Verify per-queue sizes.
        assert_eq!(frontend.queue_size(0), 256);
        assert_eq!(frontend.queue_size(1), 512);

        drop(frontend);
        backend_task.await;
    }

    /// Requesting more queues than the backend supports should fail.
    #[async_test]
    async fn queue_count_exceeds_backend(driver: DefaultDriver) {
        // MockBackendDevice supports max_queues=2.
        let config = VhostUserConfig {
            device_id: VirtioDeviceType::BLK,
            use_backend_config: true,
            queue_sizes: vec![256; 4], // 4 > 2
            config_patches: vec![],
        };

        let (frontend_stream, backend_stream) = socket_pair();

        let backend_polled = PolledSocket::new(&driver, backend_stream).unwrap();
        let backend_socket = VhostUserSocket::new(backend_polled);

        let server = VhostUserDeviceServer::new(
            Box::new(MockBackendDevice::new()),
            VirtioDeviceControl::new(),
        )
        .unwrap();
        let server_driver = driver.clone();
        let backend_task = driver.spawn("backend", async move {
            // The backend will see the connection drop when the frontend
            // rejects the queue count. Ignore the serve error.
            let _ = server
                .serve_connection(&server_driver, backend_socket)
                .await;
        });

        let frontend_polled = PolledSocket::new(&driver, frontend_stream).unwrap();
        let frontend_socket = VhostUserSocket::new(frontend_polled);

        let vm_driver = VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone())).simple();
        let result = VhostUserFrontend::from_socket(
            vm_driver,
            frontend_socket,
            config,
            &VirtioDeviceControl::new(),
        )
        .await;

        let err = result
            .err()
            .expect("should fail when queue count exceeds backend");
        let err_msg = format!("{err}");
        assert!(
            err_msg.contains("4 queues"),
            "error should mention requested count: {err_msg}"
        );

        backend_task.await;
    }
}
