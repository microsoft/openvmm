// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#![forbid(unsafe_code)]

//! vhost-user backend device server.
//!
//! Implements the vhost-user backend protocol, driving a
//! `VirtioDevice` implementation. The server listens on
//! a Unix domain socket, accepts one connection at a time, and translates
//! vhost-user protocol messages into `VirtioDevice` trait calls.

#![cfg(target_os = "linux")]
#![expect(missing_docs)]

pub mod memory;
pub mod queue_setup;

/// Re-export protocol types from the shared crate.
pub use vhost_user_protocol::protocol;
/// Re-export socket types from the shared crate.
pub use vhost_user_protocol::socket;

use crate::memory::VhostUserMemory;
use crate::memory::build_guest_memory;
use crate::protocol::*;
use crate::queue_setup::PreviousEvent;
use crate::queue_setup::QueueSetup;
use crate::socket::SocketError;
use crate::socket::VhostUserSocket;
use anyhow::Context as _;
use futures::FutureExt;
use pal_async::driver::SpawnDriver;
use pal_async::socket::PolledSocket;
use pal_event::Event;
use std::future::poll_fn;
use std::os::fd::AsRawFd;
use std::os::fd::OwnedFd;
use std::path::Path;
use std::pin::pin;
use unix_socket::ScmReceiver;
use unix_socket::UnixListener;
use unix_socket::UnixStream;
use vhost_user_protocol::VHOST_USER_MAX_FDS;
use virtio::DeviceTraits;
use virtio::DynVirtioDevice;
use virtio::VirtioDeviceControl;
use virtio::queue::QueueState;
use virtio::spec::VirtioDeviceFeatures;
use virtio::transport::DeviceControlRequest;
use virtio::transport::RemoteDeviceControl;
use vmcore::interrupt::Interrupt;
use zerocopy::FromBytes;
use zerocopy::IntoBytes;

/// vhost-user backend device server.
///
/// Owns a `VirtioDevice` and serves the vhost-user protocol over a Unix
/// domain socket.
pub struct VhostUserDeviceServer {
    device: Box<dyn DynVirtioDevice>,
    control: RemoteDeviceControl,
    /// The backing and address translations used together at queue start.
    memory: VhostUserMemory,
}

#[derive(Debug, thiserror::Error)]
enum FatalQueueError {
    #[error("active queue did not return stop state (queue {0})")]
    Stop(usize),
    #[error("SET_MEM_TABLE: failed to restart queue {0} on the new mappings")]
    Restart(usize),
    #[error("failed to restore queue {index} after event replacement failed: {update_error:#}")]
    Rollback {
        index: usize,
        update_error: anyhow::Error,
    },
    #[error("failed to acknowledge {0:?}")]
    Acknowledge(VhostUserRequestCode),
}

impl VhostUserDeviceServer {
    /// Create a server using the same control that was supplied to the device.
    pub fn new(
        device: Box<dyn DynVirtioDevice>,
        control: VirtioDeviceControl,
    ) -> anyhow::Result<Self> {
        anyhow::ensure!(
            device.traits().shared_memory.size == 0,
            "vhost-user backend does not support device shared memory"
        );
        Ok(Self {
            device,
            control: RemoteDeviceControl::new(control),
            memory: build_guest_memory(Vec::new())?,
        })
    }

    /// Listen on `path` and serve a single client connection.
    ///
    /// After the client disconnects, the server resets the device and
    /// returns `Ok(())`.
    pub async fn run(
        self,
        driver: &(impl SpawnDriver + ?Sized),
        path: &Path,
    ) -> anyhow::Result<()> {
        // Remove stale socket file if it exists.
        let _ = std::fs::remove_file(path);

        let std_listener = UnixListener::bind(path)?;
        let mut listener = PolledSocket::new(driver, std_listener)?;

        tracing::info!(path = %path.display(), "vhost-user server listening");

        let (stream, _addr) = listener.accept().await?;
        let polled = PolledSocket::new(driver, stream)?;
        let socket = VhostUserSocket::new(polled);

        tracing::info!("vhost-user client connected");

        self.serve_connection(driver, socket).await?;
        tracing::info!("vhost-user client disconnected");
        Ok(())
    }

    /// Serve a single connection (used for testing with socketpairs).
    pub async fn serve_connection(
        mut self,
        driver: &(impl SpawnDriver + ?Sized),
        socket: VhostUserSocket,
    ) -> anyhow::Result<()> {
        let result = self.handle_connection(driver, &socket).await;
        // EOF can be the only reply to a failed stop or remap. Keep the socket
        // open until no worker can access memory the frontend may reuse.
        self.device.stop_device().await;
        self.control.reset();
        self.stop_all_queues().await;
        self.device.reset().await;
        drop(socket);
        result
    }

    /// Handle a single client connection's message loop.
    async fn handle_connection(
        &mut self,
        driver: &(impl SpawnDriver + ?Sized),
        socket: &VhostUserSocket,
    ) -> anyhow::Result<()> {
        let mut state = ConnectionState::new(&self.device.traits());
        let process_disabled = self.device.supports_queue_enable();

        // Reused across the connection so each recv doesn't allocate a control
        // buffer for fd passing.
        let mut receiver = ScmReceiver::new(VHOST_USER_MAX_FDS);

        loop {
            // A receive may already have consumed part of a frame and its fds
            // when a device request wakes us. Retain it until it completes.
            let mut receive = pin!(socket.recv_message(&mut receiver).fuse());
            let (hdr, mut payload, fds) = loop {
                state.flush_config_notification().await?;

                futures::select_biased! {
                    idx = poll_fn(|cx| {
                        for (idx, q) in state.queues.iter_mut().enumerate() {
                            if let std::task::Poll::Ready(result) = q.poll_start(cx, process_disabled) {
                                return std::task::Poll::Ready(result.map(|()| idx));
                            }
                        }
                        std::task::Poll::Pending
                    }).fuse() => {
                        let idx = idx?;
                        let enabled = state.queues[idx].enabled;
                        self.start_queue(&mut state, idx, enabled).await?;
                    },
                    req = poll_fn(|cx| self.control.poll_request(cx)).fuse() => match req {
                        DeviceControlRequest::NotifyConfig => state.notify_pending = true,
                        // vhost-user has no backend-initiated DEVICE_NEEDS_RESET.
                        DeviceControlRequest::NeedsReset => anyhow::bail!("device requested a reset"),
                    },
                    msg = receive => match msg {
                        Ok(msg) => break msg,
                        Err(SocketError::Closed) => return Ok(()),
                        Err(e) => return Err(e.into()),
                    },
                }
            };

            if !hdr.version_valid() {
                tracelimit::warn_ratelimited!("invalid vhost-user version flag");
                continue;
            }

            if let Err(e) = self
                .dispatch_message(driver, socket, &mut state, &hdr, &mut payload, fds)
                .await
            {
                tracelimit::warn_ratelimited!(
                    error = &*e as &dyn std::error::Error,
                    request = ?hdr.code(),
                    "error handling vhost-user message"
                );
                // GET_VRING_BASE has no failure payload. A queue setup NACK
                // promises that the previously acknowledged setup is usable.
                if hdr.code() == VhostUserRequestCode::GET_VRING_BASE || e.is::<FatalQueueError>() {
                    return Err(e);
                }
                if state.protocol_features.reply_ack() && hdr.need_reply() {
                    let nack = VhostUserU64Msg { value: 1 };
                    send_reply(socket, &hdr, nack.as_bytes(), &[]).await?;
                } else if matches!(
                    hdr.code(),
                    VhostUserRequestCode::SET_FEATURES
                        | VhostUserRequestCode::SET_PROTOCOL_FEATURES
                        | VhostUserRequestCode::SET_BACKEND_REQ_FD
                        | VhostUserRequestCode::SET_MEM_TABLE
                        | VhostUserRequestCode::SET_VRING_NUM
                        | VhostUserRequestCode::SET_VRING_ADDR
                        | VhostUserRequestCode::SET_VRING_BASE
                        | VhostUserRequestCode::SET_VRING_ENABLE
                        | VhostUserRequestCode::SET_VRING_CALL
                        | VhostUserRequestCode::SET_VRING_KICK
                ) {
                    // Without a NACK the frontend would continue after a
                    // rejected negotiation or queue setup.
                    return Err(e);
                }
            }
        }
    }

    /// Dispatch a single protocol message.
    async fn dispatch_message(
        &mut self,
        driver: &(impl SpawnDriver + ?Sized),
        socket: &VhostUserSocket,
        state: &mut ConnectionState,
        hdr: &VhostUserMsgHeader,
        payload: &mut [u8],
        fds: Vec<OwnedFd>,
    ) -> anyhow::Result<()> {
        let code = hdr.code();
        let traits = self.device.traits();

        match code {
            VhostUserRequestCode::GET_FEATURES => {
                let features = traits
                    .device_features
                    .with_vhost_user_protocol_features(true);
                let reply_payload = VhostUserU64Msg {
                    value: features.into_bits(),
                };
                send_reply(socket, hdr, reply_payload.as_bytes(), &[]).await?;
            }

            VhostUserRequestCode::SET_FEATURES => {
                let msg = parse_payload::<VhostUserU64Msg>(payload)?;
                tracing::trace!(features = %format!("0x{:x}", msg.value), "SET_FEATURES");
                let features = VirtioDeviceFeatures::from_bits(msg.value);
                let uses_protocol_features = features.vhost_user_protocol_features();
                let features = features.with_vhost_user_protocol_features(false);
                anyhow::ensure!(
                    features.into_bits() & !traits.device_features.into_bits() == 0,
                    "SET_FEATURES selected unadvertised features"
                );
                if state.negotiated_features.map(|f| f.into_bits()) != Some(features.into_bits()) {
                    anyhow::ensure!(
                        !state.queues.iter().any(QueueSetup::is_active),
                        "cannot change device features while queues are active"
                    );
                    self.device.accept_features(features).await?;
                    self.device.start_device();
                    state.negotiated_features = Some(features);
                }
                if !uses_protocol_features {
                    state.protocol_negotiated = true;
                    for (idx, q) in state.queues.iter_mut().enumerate() {
                        self.device.set_queue_enabled(idx as u16, true).await?;
                        q.enabled = true;
                    }
                }
                maybe_ack(socket, hdr, state).await?
            }

            VhostUserRequestCode::GET_PROTOCOL_FEATURES => {
                let reply_payload = VhostUserU64Msg {
                    value: supported_protocol_features().into_bits(),
                };
                send_reply(socket, hdr, reply_payload.as_bytes(), &[]).await?;
            }

            VhostUserRequestCode::SET_PROTOCOL_FEATURES => {
                let msg = parse_payload::<VhostUserU64Msg>(payload)?;
                anyhow::ensure!(
                    msg.value & !supported_protocol_features().into_bits() == 0,
                    "unsupported vhost-user protocol features"
                );
                anyhow::ensure!(
                    !state.protocol_negotiated || msg.value == state.protocol_features.into_bits(),
                    "cannot renegotiate vhost-user protocol features"
                );
                state.protocol_features = VhostUserProtocolFeatures::from_bits(msg.value);
                state.protocol_negotiated = true;
                maybe_ack(socket, hdr, state).await?;
            }

            VhostUserRequestCode::SET_BACKEND_REQ_FD => {
                anyhow::ensure!(
                    state.protocol_features.backend_req(),
                    "BACKEND_REQ was not negotiated"
                );
                anyhow::ensure!(payload.is_empty(), "unexpected SET_BACKEND_REQ_FD payload");
                let [fd] = fds
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("SET_BACKEND_REQ_FD requires one fd"))?;
                state.backend_req = Some(VhostUserSocket::new(PolledSocket::new(
                    driver,
                    UnixStream::from(fd),
                )?));
                maybe_ack(socket, hdr, state).await?;
            }

            VhostUserRequestCode::GET_QUEUE_NUM => {
                let reply_payload = VhostUserU64Msg {
                    value: traits.max_queues as u64,
                };
                send_reply(socket, hdr, reply_payload.as_bytes(), &[]).await?;
            }

            VhostUserRequestCode::SET_OWNER => {
                // Required by the vhost-user spec — the frontend must send
                // SET_OWNER before using any data-path messages. For a
                // single-connection backend like this one, there is no
                // ownership state to track, so we just ACK it.
                maybe_ack(socket, hdr, state).await?;
            }

            VhostUserRequestCode::SET_MEM_TABLE => {
                self.handle_set_mem_table(state, payload, fds).await?;
                maybe_ack(socket, hdr, state)
                    .await
                    .context(FatalQueueError::Acknowledge(code))?;
            }

            VhostUserRequestCode::GET_CONFIG => {
                let Ok((config_hdr, buffer)) = VhostUserConfigHeader::read_from_prefix(payload)
                else {
                    return Ok(send_reply(socket, hdr, &[], &[]).await?);
                };
                let offset = config_hdr.offset;
                let size = config_hdr.size;
                let dev_len = traits.device_register_length;
                if !state.protocol_features.config()
                    || buffer.len() != size as usize
                    || size > dev_len
                    || offset > dev_len - size
                    || offset > u32::from(u16::MAX)
                {
                    return Ok(send_reply(socket, hdr, &[], &[]).await?);
                }
                self.device
                    .read_config(
                        offset as u16,
                        &mut payload[size_of::<VhostUserConfigHeader>()..],
                    )
                    .await;
                send_reply(socket, hdr, payload, &[]).await?;
            }

            VhostUserRequestCode::SET_CONFIG => {
                let config_hdr = parse_payload::<VhostUserConfigHeader>(payload)?;
                let dev_len = traits.device_register_length;
                if config_hdr.size > dev_len || config_hdr.offset > dev_len - config_hdr.size {
                    anyhow::bail!(
                        "SET_CONFIG out of range: offset={} size={} dev_len={dev_len}",
                        config_hdr.offset,
                        config_hdr.size,
                    );
                }
                let config_hdr_size = size_of::<VhostUserConfigHeader>();
                let config_data = payload.get(config_hdr_size..).unwrap_or(&[]);
                if config_data.len() < config_hdr.size as usize {
                    anyhow::bail!(
                        "SET_CONFIG payload too short: expected {} bytes, got {}",
                        config_hdr.size,
                        config_data.len(),
                    );
                }
                // Write device config registers 4 bytes at a time.
                let mut pos = 0u32;
                while pos < config_hdr.size {
                    let remaining = (config_hdr.size - pos) as usize;
                    let copy_len = remaining.min(4);
                    let mut bytes = [0u8; 4];
                    let data_start = pos as usize;
                    let data_end = data_start + copy_len;
                    if data_end <= config_data.len() {
                        bytes[..copy_len].copy_from_slice(&config_data[data_start..data_end]);
                    }
                    let val = u32::from_le_bytes(bytes);
                    self.device
                        .write_registers_u32((config_hdr.offset + pos) as u16, val)
                        .await;
                    pos += 4;
                }
                maybe_ack(socket, hdr, state).await?;
            }

            VhostUserRequestCode::SET_VRING_NUM => {
                let msg = parse_payload::<VhostUserVringState>(payload)?;
                let idx = msg.index as usize;
                let q = state
                    .queues
                    .get_mut(idx)
                    .context("SET_VRING_NUM: invalid queue index")?;
                q.set_num(u16::try_from(msg.num).context("SET_VRING_NUM: size out of range")?)?;
                maybe_ack(socket, hdr, state).await?;
            }

            VhostUserRequestCode::SET_VRING_ADDR => {
                let msg = parse_payload::<VhostUserVringAddr>(payload)?;
                let idx = msg.index as usize;
                tracing::trace!(
                    idx,
                    desc = %format!("0x{:x}", msg.desc_user_addr),
                    avail = %format!("0x{:x}", msg.avail_user_addr),
                    used = %format!("0x{:x}", msg.used_user_addr),
                    "SET_VRING_ADDR",
                );
                let q = state
                    .queues
                    .get_mut(idx)
                    .context("SET_VRING_ADDR: invalid queue index")?;
                q.set_addr(msg, &self.memory, state.negotiated_features)?;
                maybe_ack(socket, hdr, state).await?;
            }

            VhostUserRequestCode::SET_VRING_BASE => {
                let msg = parse_payload::<VhostUserVringState>(payload)?;
                let idx = msg.index as usize;
                tracing::trace!(idx, base = %format!("0x{:x}", msg.num), "SET_VRING_BASE");
                let q = state
                    .queues
                    .get_mut(idx)
                    .context("SET_VRING_BASE: invalid queue index")?;
                anyhow::ensure!(!q.is_active(), "cannot change base of active queue {idx}");
                q.set_base(msg.num);
                maybe_ack(socket, hdr, state).await?;
            }

            VhostUserRequestCode::GET_VRING_BASE => {
                let msg = parse_payload::<VhostUserVringState>(payload)?;
                let idx = msg.index as usize;
                let queue_state = if let Some(q) = state.queues.get_mut(idx) {
                    if q.is_active() {
                        let qs = stop_queue(&mut *self.device, idx as u16)
                            .await
                            .context("active queue did not return stop state")?;
                        q.set_inactive_with_state(qs);
                        q.stop();
                        qs
                    } else {
                        let qs = q.saved_state().unwrap_or(QueueState {
                            avail_index: q.base() as u16,
                            used_index: (q.base() >> 16) as u16,
                        });
                        q.stop();
                        qs
                    }
                } else {
                    anyhow::bail!("invalid queue index {idx}");
                };
                // For packed ring, pack both avail and used state into
                // the reply (avail in low 16, used in high 16). For split
                // ring, only the avail index matters.
                let num = if state.negotiated_features.is_some_and(|f| f.ring_packed()) {
                    (queue_state.avail_index as u32) | ((queue_state.used_index as u32) << 16)
                } else {
                    queue_state.avail_index as u32
                };
                let reply_payload = VhostUserVringState {
                    index: msg.index,
                    num,
                };
                send_reply(socket, hdr, reply_payload.as_bytes(), &[]).await?;
            }

            VhostUserRequestCode::SET_VRING_KICK => {
                let msg = parse_payload::<VhostUserU64Msg>(payload)?;
                let idx = (msg.value & VHOST_USER_VRING_INDEX_MASK) as usize;
                let nofd = msg.value & VHOST_USER_VRING_NOFD_MASK != 0;
                tracing::trace!(idx, nofd, fd_count = fds.len(), "SET_VRING_KICK");
                anyhow::ensure!(!nofd, "queue polling without a kick fd is not supported");
                let [fd] = fds
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("SET_VRING_KICK requires one fd"))?;
                let event = event_from_fd(fd).context("SET_VRING_KICK")?;
                let q = state
                    .queues
                    .get_mut(idx)
                    .context("SET_VRING_KICK: invalid queue index")?;
                let previous = q.replace_kick(driver, event)?;
                self.apply_event_update(state, idx, previous).await?;
                maybe_ack(socket, hdr, state)
                    .await
                    .context(FatalQueueError::Acknowledge(code))?;
            }

            VhostUserRequestCode::SET_VRING_CALL => {
                let msg = parse_payload::<VhostUserU64Msg>(payload)?;
                let idx = (msg.value & VHOST_USER_VRING_INDEX_MASK) as usize;
                let nofd = msg.value & VHOST_USER_VRING_NOFD_MASK != 0;
                tracing::trace!(idx, nofd, fd_count = fds.len(), "SET_VRING_CALL");
                let call = if nofd {
                    anyhow::ensure!(fds.is_empty(), "unexpected fd with SET_VRING_CALL NOFD");
                    Interrupt::null()
                } else {
                    let [fd] = fds
                        .try_into()
                        .map_err(|_| anyhow::anyhow!("SET_VRING_CALL requires one fd"))?;
                    Interrupt::from_event(event_from_fd(fd).context("SET_VRING_CALL")?)
                };
                let q = state
                    .queues
                    .get_mut(idx)
                    .context("SET_VRING_CALL: invalid queue index")?;
                let previous = PreviousEvent::Call(q.set_call(call));
                self.apply_event_update(state, idx, previous).await?;
                maybe_ack(socket, hdr, state)
                    .await
                    .context(FatalQueueError::Acknowledge(code))?;
            }

            VhostUserRequestCode::SET_VRING_ERR => {
                // TODO: store the error eventfd and signal it on device errors.
                maybe_ack(socket, hdr, state).await?;
            }

            VhostUserRequestCode::SET_VRING_ENABLE => {
                let msg = parse_payload::<VhostUserVringState>(payload)?;
                let idx = msg.index as usize;
                let enable = msg.num != 0;
                tracing::trace!(idx, enable, "SET_VRING_ENABLE");
                let process_disabled = self.device.supports_queue_enable();
                if !enable && !process_disabled {
                    self.stop_active_queue(state, idx).await?;
                }
                let q = state.queues.get(idx).context("invalid queue index")?;
                if enable && !process_disabled && q.ready_after_kick() {
                    // This ring was kicked while disabled. Report a failed
                    // activation in the enable reply; don't mark it enabled.
                    self.start_queue(state, idx, true).await?;
                } else {
                    self.device.set_queue_enabled(idx as u16, enable).await?;
                }
                state.queues[idx].enabled = enable;
                maybe_ack(socket, hdr, state).await?;
            }

            VhostUserRequestCode::RESET_DEVICE => {
                self.device.stop_device().await;
                self.control.reset();
                self.stop_all_queues().await;
                self.device.reset().await;
                state.reset(&self.device.traits());
                maybe_ack(socket, hdr, state).await?;
            }

            _ => {
                tracelimit::warn_ratelimited!(
                    code = ?code,
                    "unhandled vhost-user request"
                );
                maybe_ack(socket, hdr, state).await?;
            }
        }

        Ok(())
    }

    async fn apply_event_update(
        &mut self,
        state: &mut ConnectionState,
        idx: usize,
        previous: PreviousEvent,
    ) -> anyhow::Result<()> {
        // The running worker owns its own copies of the old events. Stop it
        // only after the incoming event and its watcher have been validated.
        let restart = self.stop_active_queue(state, idx).await?;
        let q = &state.queues[idx];
        let enabled = q.enabled;
        let ready = (enabled || self.device.supports_queue_enable()) && q.ready_after_kick();
        if !restart && !ready {
            return Ok(());
        }
        if let Err(update_error) = self.start_queue(state, idx, enabled).await {
            // Restore only the changed event, not the pre-stop cursor.
            state.queues[idx].restore_event(previous);
            if restart && let Err(err) = self.start_queue(state, idx, enabled).await {
                return Err(err.context(FatalQueueError::Rollback {
                    index: idx,
                    update_error,
                }));
            }
            return Err(update_error);
        }
        Ok(())
    }

    async fn start_queue(
        &mut self,
        state: &mut ConnectionState,
        idx: usize,
        enabled: bool,
    ) -> anyhow::Result<()> {
        let features = state
            .negotiated_features
            .context("queue start before successful SET_FEATURES")?;
        let q = &mut state.queues[idx];
        let (resources, base) = q
            .try_activate(&self.memory, features)
            .with_context(|| format!("preparing queue {idx}"))?;
        let progress = if let Some(saved) = q.saved_state() {
            saved
        } else {
            let used_index = if features.ring_packed() {
                (base >> 16) as u16
            } else {
                resources
                    .guest_memory
                    .read_plain::<virtio::spec::u16_le>(
                        resources
                            .params
                            .used_addr
                            .checked_add(virtio::spec::queue::USED_OFFSET_IDX)
                            .context("used ring address overflow")?,
                    )
                    .context("reading used index")?
                    .get()
            };
            QueueState {
                avail_index: base as u16,
                used_index,
            }
        };
        self.device.set_queue_enabled(idx as u16, enabled).await?;
        self.device
            .start_queue(idx as u16, resources, &features, Some(progress))
            .await?;
        q.set_active();
        Ok(())
    }

    async fn stop_active_queue(
        &mut self,
        state: &mut ConnectionState,
        idx: usize,
    ) -> anyhow::Result<bool> {
        let q = state.queues.get_mut(idx).context("invalid queue index")?;
        if !q.is_active() {
            return Ok(false);
        }
        let saved = self
            .device
            .stop_queue(idx as u16)
            .await
            .context(FatalQueueError::Stop(idx))?;
        q.set_inactive_with_state(saved);
        Ok(true)
    }

    /// Handle SET_MEM_TABLE: build new guest memory, stop/restart queues.
    async fn handle_set_mem_table(
        &mut self,
        state: &mut ConnectionState,
        payload: &[u8],
        fds: Vec<OwnedFd>,
    ) -> anyhow::Result<()> {
        let mem_hdr = parse_payload::<VhostUserMemoryHeader>(payload)?;
        let nregions = mem_hdr.nregions as usize;
        if nregions > VHOST_USER_MAX_FDS {
            anyhow::bail!(
                "SET_MEM_TABLE: nregions {} exceeds maximum {}",
                nregions,
                VHOST_USER_MAX_FDS
            );
        }
        let region_bytes = &payload[size_of::<VhostUserMemoryHeader>()..];
        let region_size = size_of::<VhostUserMemoryRegion>();

        if region_bytes.len() < nregions * region_size {
            anyhow::bail!(
                "SET_MEM_TABLE: expected {} region bytes, got {}",
                nregions * region_size,
                region_bytes.len()
            );
        }
        if fds.len() < nregions {
            anyhow::bail!(
                "SET_MEM_TABLE: expected {} fds, got {}",
                nregions,
                fds.len()
            );
        }

        // Parse regions and pair with fds.
        let mut regions = Vec::with_capacity(nregions);
        let mut fd_iter = fds.into_iter();
        for i in 0..nregions {
            let offset = i * region_size;
            let region =
                VhostUserMemoryRegion::read_from_bytes(&region_bytes[offset..offset + region_size])
                    .expect("region_size matches struct size");

            let fd = fd_iter.next().unwrap();
            tracing::trace!(
                idx = i,
                gpa = region.guest_phys_addr,
                size = region.memory_size,
                mmap_offset = region.mmap_offset,
                "SET_MEM_TABLE region",
            );
            regions.push((region, fd));
        }

        // Validate even rings still waiting for their first kick. A rejected
        // table must leave the old mappings and all running queues intact.
        let new_memory = build_guest_memory(regions)?;
        for (idx, queue) in state.queues.iter().enumerate() {
            queue
                .validate_memory(&new_memory, state.negotiated_features)
                .with_context(|| format!("SET_MEM_TABLE: translating queue {idx}"))?;
        }

        let mut stopped = Vec::new();
        for idx in 0..state.queues.len() {
            // A missing cursor means the old ring can no longer be assumed
            // operational, even if every sibling could be restarted.
            if self.stop_active_queue(state, idx).await? {
                stopped.push(idx);
            }
        }

        self.memory = new_memory;
        for queue in &mut state.queues {
            queue.discard_stale_addresses(&self.memory, state.negotiated_features);
        }
        for idx in stopped {
            let enabled = state.queues[idx].enabled;
            self.start_queue(state, idx, enabled)
                .await
                .context(FatalQueueError::Restart(idx))?;
        }
        Ok(())
    }

    /// Stop all active queues (cleanup).
    async fn stop_all_queues(&mut self) {
        // We don't have state.queues here, so ask the device to stop
        // all possible queues.
        let max_queues = self.device.traits().max_queues;
        for idx in 0..max_queues {
            // Try to stop; the device will return None if not active.
            let _ = stop_queue(&mut *self.device, idx).await;
        }
    }
}

/// Per-connection protocol state.
struct ConnectionState {
    negotiated_features: Option<VirtioDeviceFeatures>,
    protocol_features: VhostUserProtocolFeatures,
    protocol_negotiated: bool,
    backend_req: Option<VhostUserSocket>,
    notify_pending: bool,
    queues: Vec<QueueSetup>,
}

impl ConnectionState {
    fn new(traits: &DeviceTraits) -> Self {
        let mut queues = Vec::with_capacity(traits.max_queues as usize);
        for _ in 0..traits.max_queues {
            queues.push(QueueSetup::new());
        }
        Self {
            negotiated_features: None,
            protocol_features: VhostUserProtocolFeatures::default(),
            protocol_negotiated: false,
            backend_req: None,
            notify_pending: false,
            queues,
        }
    }

    async fn flush_config_notification(&mut self) -> anyhow::Result<()> {
        if !self.notify_pending {
            return Ok(());
        }
        if !self.protocol_negotiated {
            return Ok(());
        }
        if !(self.protocol_features.config() && self.protocol_features.backend_req()) {
            self.notify_pending = false;
            return Ok(());
        }
        // All vrings stopped means suspended: no backend-to-frontend messages.
        // SET_VRING_ENABLE and internal worker pauses do not stop protocol vrings.
        if !self.queues.iter().any(QueueSetup::is_started) {
            return Ok(());
        }
        let channel = self
            .backend_req
            .as_ref()
            .context("device requested a configuration notification before SET_BACKEND_REQ_FD")?;
        channel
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
            .context("sending configuration notification")?;
        self.notify_pending = false;
        Ok(())
    }

    /// Reset device-level state. Connection-level state (protocol_features)
    /// is preserved — it was negotiated for the connection, not the device.
    fn reset(&mut self, traits: &DeviceTraits) {
        self.negotiated_features = None;
        self.notify_pending = false;
        self.queues.clear();
        for _ in 0..traits.max_queues {
            self.queues.push(QueueSetup::new());
        }
    }
}

fn supported_protocol_features() -> VhostUserProtocolFeatures {
    VhostUserProtocolFeatures::new()
        .with_mq(true)
        .with_reply_ack(true)
        .with_config(true)
        .with_backend_req(true)
        .with_reset_device(true)
}

/// Stop a queue on the device and return its state.
async fn stop_queue(device: &mut dyn DynVirtioDevice, idx: u16) -> Option<QueueState> {
    device.stop_queue(idx).await
}

/// Send a reply for a GET_* message.
async fn send_reply(
    socket: &VhostUserSocket,
    request_hdr: &VhostUserMsgHeader,
    payload: &[u8],
    fds: &[OwnedFd],
) -> Result<(), SocketError> {
    let hdr = VhostUserMsgHeader::reply(request_hdr, payload.len() as u32);
    socket.send_message(&hdr, payload, fds).await
}

/// Send an ACK reply if REPLY_ACK was negotiated and NEED_REPLY is set.
async fn maybe_ack(
    socket: &VhostUserSocket,
    hdr: &VhostUserMsgHeader,
    state: &ConnectionState,
) -> Result<(), SocketError> {
    if state.protocol_features.reply_ack() && hdr.need_reply() {
        let reply_payload = VhostUserU64Msg { value: 0 };
        send_reply(socket, hdr, reply_payload.as_bytes(), &[]).await?;
    }
    Ok(())
}

/// Parse a payload as a zerocopy type.
fn parse_payload<T: FromBytes>(payload: &[u8]) -> anyhow::Result<T> {
    T::read_from_prefix(payload)
        .map(|(val, _rest)| val)
        .map_err(|_| {
            anyhow::anyhow!(
                "payload too small: expected >= {} bytes, got {}",
                size_of::<T>(),
                payload.len()
            )
        })
}

/// Import a Linux eventfd for use by a nonblocking queue worker.
fn event_from_fd(fd: OwnedFd) -> anyhow::Result<Event> {
    use nix::fcntl::{FcntlArg, OFlag, fcntl};

    let target = std::fs::read_link(format!("/proc/self/fd/{}", fd.as_raw_fd()))
        .context("identifying vring eventfd")?;
    anyhow::ensure!(
        target == Path::new("anon_inode:[eventfd]"),
        "expected a Linux eventfd"
    );
    let flags = OFlag::from_bits_retain(fcntl(&fd, FcntlArg::F_GETFL)?);
    anyhow::ensure!(
        flags & OFlag::O_ACCMODE == OFlag::O_RDWR,
        "expected a read/write eventfd"
    );
    if !flags.contains(OFlag::O_NONBLOCK) {
        fcntl(&fd, FcntlArg::F_SETFL(flags | OFlag::O_NONBLOCK))?;
    }
    Ok(Event::from(fd))
}

#[cfg(test)]
mod tests {
    use super::*;
    use inspect::InspectMut;
    use pal_async::DefaultDriver;
    use pal_async::async_test;
    use pal_async::socket::PolledSocket;
    use pal_async::wait::PolledWait;
    use parking_lot::Mutex;
    use std::os::fd::AsFd;
    use std::sync::Arc;

    use test_with_tracing::test;
    use unix_socket::UnixStream;
    use virtio::DeviceTraits;
    use virtio::DeviceTraitsSharedMemory;
    use virtio::QueueResources;
    use virtio::VirtioDevice;
    use virtio::queue::QueueParams;
    use virtio::queue::QueueState;
    use virtio::spec::VirtioDeviceFeatures;
    use zerocopy::IntoBytes;

    struct QueueStart {
        params: QueueParams,
        kick: Event,
        call: Interrupt,
        progress: Option<QueueState>,
    }

    /// A mock VirtioDevice for testing the protocol adapter.
    struct MockDevice {
        traits: DeviceTraits,
        last_start: Arc<Mutex<Option<QueueStart>>>,
        stopped_queues: Vec<u16>,
        reject_restarts: [usize; 2],
        stop_state: [Option<QueueState>; 2],
        reset_barrier: Option<(Event, PolledWait<Event>)>,
        revision: virtio::ConfigRevision,
    }

    impl MockDevice {
        fn new() -> Self {
            Self {
                traits: DeviceTraits {
                    device_id: virtio::spec::VirtioDeviceType::BLK,
                    device_features: VirtioDeviceFeatures::new(),
                    max_queues: 2,
                    device_register_length: 0,
                    shared_memory: DeviceTraitsSharedMemory::default(),
                },
                last_start: Default::default(),
                stopped_queues: Vec::new(),
                reject_restarts: [0; 2],
                stop_state: [Some(QueueState::default()); 2],
                reset_barrier: None,
                revision: virtio::ConfigRevision::FIXED,
            }
        }

        fn block_reset(&mut self, driver: &DefaultDriver) -> (PolledWait<Event>, Event) {
            let entered = Event::new();
            let release = Event::new();
            self.reset_barrier = Some((
                entered.clone(),
                PolledWait::new(driver, release.clone()).unwrap(),
            ));
            (PolledWait::new(driver, entered).unwrap(), release)
        }
    }

    impl InspectMut for MockDevice {
        fn inspect_mut(&mut self, _req: inspect::Request<'_>) {}
    }

    impl VirtioDevice for MockDevice {
        fn config_revision(&self) -> virtio::ConfigRevision {
            self.revision
        }

        fn traits(&self) -> DeviceTraits {
            self.traits.clone()
        }

        async fn read_config(&mut self, offset: u16, dst: &mut [u8]) -> virtio::ConfigRevision {
            virtio::read_config_bytes(b"0123456789", offset, dst);
            self.revision
        }

        async fn write_registers_u32(&mut self, _offset: u16, _val: u32) {}

        async fn start_queue(
            &mut self,
            idx: u16,
            resources: QueueResources,
            _features: &VirtioDeviceFeatures,
            initial_state: Option<QueueState>,
        ) -> anyhow::Result<()> {
            let remaining = &mut self.reject_restarts[idx as usize];
            if *remaining != 0 && self.stopped_queues.contains(&idx) {
                *remaining -= 1;
                anyhow::bail!("rejected restart");
            }
            *self.last_start.lock() = Some(QueueStart {
                params: resources.params,
                kick: resources.event,
                call: resources.notify,
                progress: initial_state,
            });
            Ok(())
        }

        async fn stop_queue(&mut self, idx: u16) -> Option<QueueState> {
            self.stopped_queues.push(idx);
            self.stop_state[idx as usize]
        }

        async fn reset(&mut self) {
            if let Some((entered, mut release)) = self.reset_barrier.take() {
                entered.signal();
                release.wait().await.unwrap();
            }
            *self.last_start.lock() = None;
            self.stopped_queues.clear();
        }
    }

    #[test]
    fn vring_notifications_require_nonblocking_event_io() {
        use nix::fcntl::{FcntlArg, OFlag, fcntl};

        assert!(event_from_fd(tempfile::tempfile().unwrap().into()).is_err());
        let event = Event::new();
        let flags = OFlag::from_bits_retain(fcntl(&event, FcntlArg::F_GETFL).unwrap());
        fcntl(&event, FcntlArg::F_SETFL(flags & !OFlag::O_NONBLOCK)).unwrap();
        event.signal();
        let imported = event_from_fd(event.into()).unwrap();
        let flags = OFlag::from_bits_retain(fcntl(&imported, FcntlArg::F_GETFL).unwrap());
        assert!(flags.contains(OFlag::O_NONBLOCK));
        assert!(
            imported.try_wait(),
            "import must not consume a pending notification"
        );
    }

    #[test]
    fn rejects_unsupported_shared_memory() {
        let mut device = MockDevice::new();
        device.traits.shared_memory.size = 4096;
        let error = VhostUserDeviceServer::new(Box::new(device), VirtioDeviceControl::new())
            .err()
            .expect("unsupported shared memory must be rejected");
        assert!(error.to_string().contains("shared memory"));
    }

    /// Helper: create a Unix socket pair for testing.
    fn socket_pair() -> (UnixStream, UnixStream) {
        let (a, b) = socket2::Socket::pair(socket2::Domain::UNIX, socket2::Type::STREAM, None)
            .expect("socketpair failed");
        let a: UnixStream = a.into();
        let b: UnixStream = b.into();
        (a, b)
    }

    /// Helper: send a vhost-user message on the frontend socket.
    async fn send_msg(
        socket: &VhostUserSocket,
        code: VhostUserRequestCode,
        payload: &[u8],
        fds: &[impl AsFd],
    ) {
        let hdr = VhostUserMsgHeader {
            request: code.0,
            flags: VHOST_USER_FLAG_VERSION,
            size: payload.len() as u32,
        };
        socket
            .send_message(&hdr, payload, fds)
            .await
            .expect("send failed");
    }

    /// Helper: send a message and expect a reply, returning reply payload.
    async fn send_and_recv(
        socket: &VhostUserSocket,
        code: VhostUserRequestCode,
        payload: &[u8],
    ) -> Vec<u8> {
        send_msg(socket, code, payload, &[] as &[OwnedFd]).await;
        let mut receiver = ScmReceiver::new(VHOST_USER_MAX_FDS);
        let (hdr, reply_payload, _fds) = socket
            .recv_message(&mut receiver)
            .await
            .expect("recv reply failed");
        assert!(hdr.is_reply(), "expected reply flag");
        reply_payload
    }

    async fn request_ack(
        socket: &VhostUserSocket,
        code: VhostUserRequestCode,
        payload: &[u8],
        fds: &[impl AsFd],
    ) -> u64 {
        send_request_with_reply(socket, code, payload, fds).await;
        let mut receiver = ScmReceiver::new(VHOST_USER_MAX_FDS);
        let (hdr, reply, _) = socket.recv_message(&mut receiver).await.unwrap();
        assert!(hdr.is_reply());
        assert_eq!(hdr.code(), code);
        parse_payload::<VhostUserU64Msg>(&reply).unwrap().value
    }

    async fn send_request_with_reply(
        socket: &VhostUserSocket,
        code: VhostUserRequestCode,
        payload: &[u8],
        fds: &[impl AsFd],
    ) {
        socket
            .send_message(
                &VhostUserMsgHeader {
                    request: code.0,
                    flags: VHOST_USER_FLAG_VERSION | VHOST_USER_FLAG_NEED_REPLY,
                    size: payload.len() as u32,
                },
                payload,
                fds,
            )
            .await
            .unwrap();
    }

    #[async_test]
    async fn config_notifications_wait_for_started_vrings(driver: DefaultDriver) {
        let device = MockDevice::new();
        let mut state = ConnectionState::new(&device.traits);
        state.negotiated_features = Some(VirtioDeviceFeatures::new());
        state.protocol_features = supported_protocol_features();
        state.protocol_negotiated = true;
        let mut server =
            VhostUserDeviceServer::new(Box::new(device), VirtioDeviceControl::new()).unwrap();

        let (frontend, backend) = socket_pair();
        let frontend = VhostUserSocket::new(PolledSocket::new(&driver, frontend).unwrap());
        let backend = VhostUserSocket::new(PolledSocket::new(&driver, backend).unwrap());
        let (requests, channel) = socket_pair();
        let requests = VhostUserSocket::new(PolledSocket::new(&driver, requests).unwrap());
        state.backend_req = Some(VhostUserSocket::new(
            PolledSocket::new(&driver, channel).unwrap(),
        ));
        let mut reply_receiver = ScmReceiver::new(VHOST_USER_MAX_FDS);
        let mut request_receiver = ScmReceiver::new(VHOST_USER_MAX_FDS);

        use VhostUserRequestCode as Request;
        for (code, index, notify, deliver) in [
            (Request::GET_FEATURES, 0u32, true, false),
            (Request::SET_VRING_KICK, 0, false, true),
            (Request::SET_VRING_ENABLE, 0, true, true),
            (Request::SET_VRING_KICK, 1, false, false),
            (Request::GET_VRING_BASE, 0, true, true),
            (Request::GET_VRING_BASE, 1, true, false),
            (Request::SET_VRING_ENABLE, 1, true, false),
            (Request::GET_FEATURES, 0, true, false),
            (Request::SET_VRING_KICK, 1, false, true),
        ] {
            state.notify_pending |= notify;
            let mut payload = match code {
                Request::GET_FEATURES => Vec::new(),
                Request::SET_VRING_KICK => VhostUserU64Msg {
                    value: u64::from(index),
                }
                .as_bytes()
                .to_vec(),
                _ => VhostUserVringState { index, num: 0 }.as_bytes().to_vec(),
            };
            server
                .dispatch_message(
                    &driver,
                    &backend,
                    &mut state,
                    &VhostUserMsgHeader {
                        request: code.0,
                        flags: VHOST_USER_FLAG_VERSION,
                        size: payload.len() as u32,
                    },
                    &mut payload,
                    if code == Request::SET_VRING_KICK {
                        vec![Event::new().into()]
                    } else {
                        Vec::new()
                    },
                )
                .await
                .unwrap();
            if matches!(code, Request::GET_FEATURES | Request::GET_VRING_BASE) {
                let (header, _, _) = frontend.recv_message(&mut reply_receiver).await.unwrap();
                assert!(header.is_reply());
            }

            let pending = state.notify_pending;
            state.flush_config_notification().await.unwrap();
            assert_eq!(state.notify_pending, pending && !deliver, "{code:?}");
            if deliver {
                let (header, payload, fds) =
                    requests.recv_message(&mut request_receiver).await.unwrap();
                assert_eq!(
                    header.request,
                    VhostUserBackendRequestCode::CONFIG_CHANGE_MSG.0
                );
                assert!(payload.is_empty() && fds.is_empty());
            }
            assert!(
                requests
                    .recv_message(&mut request_receiver)
                    .now_or_never()
                    .is_none(),
                "unexpected extra notification after {code:?}"
            );
        }
    }

    #[async_test]
    async fn test_protocol_handshake(driver: DefaultDriver) {
        let (frontend_stream, backend_stream) = socket_pair();

        let backend_polled = PolledSocket::new(&driver, backend_stream).unwrap();
        let backend_socket = VhostUserSocket::new(backend_polled);

        let mut device = MockDevice::new();
        device.traits.device_register_length = 10;
        device.revision = virtio::ConfigRevision::new(42);
        let control = VirtioDeviceControl::new();
        control.notify_config();
        let server = VhostUserDeviceServer::new(Box::new(device), control).unwrap();

        // Frontend side: drive the handshake.
        let frontend_polled = PolledSocket::new(&driver, frontend_stream).unwrap();
        let frontend = VhostUserSocket::new(frontend_polled);

        let frontend_task = async {
            // GET_FEATURES
            let reply = send_and_recv(&frontend, VhostUserRequestCode::GET_FEATURES, &[]).await;
            let features_msg = VhostUserU64Msg::read_from_bytes(&reply).unwrap();
            assert!(
                VirtioDeviceFeatures::from_bits(features_msg.value).vhost_user_protocol_features(),
                "should advertise PROTOCOL_FEATURES"
            );

            // SET_FEATURES (must include PROTOCOL_FEATURES bit)
            let set_features = VhostUserU64Msg {
                value: VirtioDeviceFeatures::new()
                    .with_vhost_user_protocol_features(true)
                    .into_bits(),
            };
            send_msg(
                &frontend,
                VhostUserRequestCode::SET_FEATURES,
                set_features.as_bytes(),
                &[] as &[OwnedFd],
            )
            .await;

            // GET_PROTOCOL_FEATURES
            let reply =
                send_and_recv(&frontend, VhostUserRequestCode::GET_PROTOCOL_FEATURES, &[]).await;
            let pf_msg = VhostUserU64Msg::read_from_bytes(&reply).unwrap();
            let pf = VhostUserProtocolFeatures::from_bits(pf_msg.value);
            assert!(pf.mq());
            assert!(pf.config());
            assert!(pf.backend_req());

            // SET_PROTOCOL_FEATURES
            let set_pf = VhostUserU64Msg {
                value: VhostUserProtocolFeatures::new()
                    .with_mq(true)
                    .with_reply_ack(true)
                    .with_config(true)
                    .with_backend_req(true)
                    .into_bits(),
            };
            send_msg(
                &frontend,
                VhostUserRequestCode::SET_PROTOCOL_FEATURES,
                set_pf.as_bytes(),
                &[] as &[OwnedFd],
            )
            .await;

            let (requests, fd) = socket_pair();
            let requests = VhostUserSocket::new(PolledSocket::new(&driver, requests).unwrap());
            send_msg(
                &frontend,
                VhostUserRequestCode::SET_BACKEND_REQ_FD,
                &[],
                &[fd],
            )
            .await;
            send_msg(
                &frontend,
                VhostUserRequestCode::SET_VRING_KICK,
                VhostUserU64Msg { value: 0 }.as_bytes(),
                &[Event::new()],
            )
            .await;
            let mut receiver = ScmReceiver::new(VHOST_USER_MAX_FDS);
            let (hdr, payload, fds) = requests.recv_message(&mut receiver).await.unwrap();
            assert_eq!(
                hdr.request,
                VhostUserBackendRequestCode::CONFIG_CHANGE_MSG.0
            );
            assert!(payload.is_empty() && fds.is_empty());

            let mut request = VhostUserConfigHeader {
                offset: 1,
                size: 7,
                flags: 0,
            }
            .as_bytes()
            .to_vec();
            request.extend([0; 7]);
            let reply = send_and_recv(&frontend, VhostUserRequestCode::GET_CONFIG, &request).await;
            assert_eq!(&reply[size_of::<VhostUserConfigHeader>()..], b"1234567");
            let mut invalid = VhostUserConfigHeader {
                offset: 9,
                size: 2,
                flags: 0,
            }
            .as_bytes()
            .to_vec();
            invalid.extend([0; 2]);
            assert!(
                send_and_recv(&frontend, VhostUserRequestCode::GET_CONFIG, &invalid)
                    .await
                    .is_empty()
            );

            // GET_QUEUE_NUM
            let reply = send_and_recv(&frontend, VhostUserRequestCode::GET_QUEUE_NUM, &[]).await;
            let qn_msg = VhostUserU64Msg::read_from_bytes(&reply).unwrap();
            assert_eq!(qn_msg.value, 2); // MockDevice has 2 queues

            // SET_OWNER
            send_msg(
                &frontend,
                VhostUserRequestCode::SET_OWNER,
                &[],
                &[] as &[OwnedFd],
            )
            .await;

            // Disconnect by dropping the frontend socket.
            drop(frontend);
        };

        let (server_result, ()) = futures::join!(
            server.serve_connection(&driver, backend_socket),
            frontend_task,
        );
        server_result.expect("server should exit cleanly");
    }

    #[async_test]
    async fn only_reset_ends_connection_without_backend_requests(driver: DefaultDriver) {
        for request_reset in [false, true] {
            let (frontend, backend) = socket_pair();
            let frontend = VhostUserSocket::new(PolledSocket::new(&driver, frontend).unwrap());
            let backend = VhostUserSocket::new(PolledSocket::new(&driver, backend).unwrap());
            let control = VirtioDeviceControl::new();
            let server =
                VhostUserDeviceServer::new(Box::new(MockDevice::new()), control.clone()).unwrap();
            let frontend_task = async {
                do_handshake(&frontend).await;
                let _ = send_and_recv(&frontend, VhostUserRequestCode::GET_FEATURES, &[]).await;
                if request_reset {
                    control.request_reset();
                    let mut receiver = ScmReceiver::new(VHOST_USER_MAX_FDS);
                    assert!(matches!(
                        frontend.recv_message(&mut receiver).await,
                        Err(SocketError::Closed)
                    ));
                } else {
                    send_mem_table(&frontend, 0x10_0000).await;
                    setup_and_enable_queue(&frontend, 0).await;
                    let _ = send_and_recv(&frontend, VhostUserRequestCode::GET_FEATURES, &[]).await;
                    control.notify_config();
                    let _ = send_and_recv(&frontend, VhostUserRequestCode::GET_FEATURES, &[]).await;
                }
                drop(frontend);
            };
            let (result, ()) =
                futures::join!(server.serve_connection(&driver, backend), frontend_task);
            if request_reset {
                let error = result.unwrap_err().to_string();
                assert!(error.contains("requested a reset"), "{error}");
            } else {
                result.expect("config changes must not disconnect an accepted frontend");
            }
        }
    }

    /// Helper: create a temp file of the given size and return it as an OwnedFd.
    fn make_memfd(size: usize) -> OwnedFd {
        use std::io::Write;

        let mut f = tempfile::tempfile().expect("tempfile failed");
        f.write_all(&vec![0u8; size]).expect("write failed");
        f.into()
    }

    /// Build a SET_MEM_TABLE payload for one region at GPA 0 of the given size.
    fn mem_table_payload(gpa: u64, size: u64, userspace_addr: u64) -> Vec<u8> {
        let nregions: u32 = 1;
        let padding: u32 = 0;
        let region = VhostUserMemoryRegion {
            guest_phys_addr: gpa,
            memory_size: size,
            userspace_addr,
            mmap_offset: 0,
        };
        let mut buf = Vec::new();
        buf.extend_from_slice(&nregions.to_le_bytes());
        buf.extend_from_slice(&padding.to_le_bytes());
        buf.extend_from_slice(region.as_bytes());
        buf
    }

    /// Helper: perform the standard handshake (no REPLY_ACK) on the frontend socket.
    async fn do_handshake(frontend: &VhostUserSocket) {
        do_handshake_with(
            frontend,
            VhostUserProtocolFeatures::new()
                .with_mq(true)
                .with_config(true),
        )
        .await;
    }

    async fn do_handshake_with(frontend: &VhostUserSocket, protocol: VhostUserProtocolFeatures) {
        // GET_FEATURES
        let reply = send_and_recv(frontend, VhostUserRequestCode::GET_FEATURES, &[]).await;
        let features_msg = VhostUserU64Msg::read_from_bytes(&reply).unwrap();
        assert!(VirtioDeviceFeatures::from_bits(features_msg.value).vhost_user_protocol_features());

        // SET_FEATURES
        let set_features = VhostUserU64Msg {
            value: VirtioDeviceFeatures::new()
                .with_vhost_user_protocol_features(true)
                .into_bits(),
        };
        send_msg(
            frontend,
            VhostUserRequestCode::SET_FEATURES,
            set_features.as_bytes(),
            &[] as &[OwnedFd],
        )
        .await;

        // GET_PROTOCOL_FEATURES
        let _reply =
            send_and_recv(frontend, VhostUserRequestCode::GET_PROTOCOL_FEATURES, &[]).await;

        // SET_PROTOCOL_FEATURES
        let set_pf = VhostUserU64Msg {
            value: protocol.into_bits(),
        };
        send_msg(
            frontend,
            VhostUserRequestCode::SET_PROTOCOL_FEATURES,
            set_pf.as_bytes(),
            &[] as &[OwnedFd],
        )
        .await;

        // SET_OWNER
        send_msg(
            frontend,
            VhostUserRequestCode::SET_OWNER,
            &[],
            &[] as &[OwnedFd],
        )
        .await;
    }

    /// Helper: send SET_MEM_TABLE with one region backed by a memfd.
    async fn send_mem_table(frontend: &VhostUserSocket, region_size: usize) {
        let fd = make_memfd(region_size);
        let payload = mem_table_payload(0, region_size as u64, 0x1000_0000);
        send_msg(
            frontend,
            VhostUserRequestCode::SET_MEM_TABLE,
            &payload,
            &[fd],
        )
        .await;
    }

    pub(super) fn ring_addr(index: u32, base: u64) -> VhostUserVringAddr {
        VhostUserVringAddr {
            index,
            flags: 0,
            desc_user_addr: base,
            avail_user_addr: base + 0x1000,
            used_user_addr: base + 0x2000,
            log_guest_addr: 0,
        }
    }

    async fn configure_ring_addr(frontend: &VhostUserSocket, addr: VhostUserVringAddr) {
        assert_eq!(
            request_ack(
                frontend,
                VhostUserRequestCode::SET_VRING_ADDR,
                addr.as_bytes(),
                &[] as &[OwnedFd],
            )
            .await,
            0
        );
    }

    /// Set up a queue with a pending kick so activation finishes during enable.
    async fn setup_and_enable_queue(frontend: &VhostUserSocket, index: u32) {
        let base = 0x1000_0000 + u64::from(index) * 0x4000;
        setup_queue_at(frontend, ring_addr(index, base)).await;
    }

    async fn setup_queue_at(frontend: &VhostUserSocket, addr: VhostUserVringAddr) {
        let index = addr.index;
        // SET_VRING_NUM
        let vring_num = VhostUserVringState { index, num: 256 };
        send_msg(
            frontend,
            VhostUserRequestCode::SET_VRING_NUM,
            vring_num.as_bytes(),
            &[] as &[OwnedFd],
        )
        .await;

        // SET_VRING_ADDR
        send_msg(
            frontend,
            VhostUserRequestCode::SET_VRING_ADDR,
            addr.as_bytes(),
            &[] as &[OwnedFd],
        )
        .await;

        // SET_VRING_BASE
        let vring_base = VhostUserVringState { index, num: 0 };
        send_msg(
            frontend,
            VhostUserRequestCode::SET_VRING_BASE,
            vring_base.as_bytes(),
            &[] as &[OwnedFd],
        )
        .await;

        install_kick_and_call(frontend, index).await;

        // SET_VRING_ENABLE
        let enable_msg = VhostUserVringState { index, num: 1 };
        send_msg(
            frontend,
            VhostUserRequestCode::SET_VRING_ENABLE,
            enable_msg.as_bytes(),
            &[] as &[OwnedFd],
        )
        .await;
    }

    async fn install_kick_and_call(frontend: &VhostUserSocket, index: u32) {
        // SET_VRING_KICK (with eventfd)
        let kick_event = Event::new();
        kick_event.signal();
        let kick_fd: OwnedFd = kick_event.into();
        let kick_msg = VhostUserU64Msg {
            value: index.into(),
        };
        send_msg(
            frontend,
            VhostUserRequestCode::SET_VRING_KICK,
            kick_msg.as_bytes(),
            &[kick_fd],
        )
        .await;

        // SET_VRING_CALL (with eventfd)
        let call_event = Event::new();
        let call_fd: OwnedFd = call_event.into();
        let call_msg = VhostUserU64Msg {
            value: index.into(),
        };
        send_msg(
            frontend,
            VhostUserRequestCode::SET_VRING_CALL,
            call_msg.as_bytes(),
            &[call_fd],
        )
        .await;
    }

    async fn expect_disconnect_after_cleanup(
        driver: &DefaultDriver,
        frontend: &VhostUserSocket,
        mut resetting: PolledWait<Event>,
        release: Event,
    ) {
        let mut receiver = ScmReceiver::new(VHOST_USER_MAX_FDS);
        let mut timer = pal_async::timer::PolledTimer::new(driver);
        let mut timeout = pin!(timer.sleep(std::time::Duration::from_secs(5)).fuse());
        futures::select_biased! {
            _ = frontend.recv_message_start(&mut receiver).fuse() => panic!("reply or disconnect before cleanup"),
            result = resetting.wait().fuse() => result.unwrap(),
            _ = timeout => panic!("cleanup did not reach reset"),
        }
        // Sample the socket itself while reset is held, even if the IO
        // driver has not dispatched a readiness notification yet.
        assert!(matches!(
            frontend.try_recv_message_start(&mut receiver),
            Ok(None)
        ));
        release.signal();
        futures::select! {
            reply = frontend.recv_message(&mut receiver).fuse() => assert!(matches!(reply, Err(SocketError::Closed))),
            _ = timeout => panic!("missing disconnect after cleanup"),
        }
    }

    async fn check_fatal_queue_update(
        driver: DefaultDriver,
        mut device: MockDevice,
        update: impl AsyncFnOnce(&VhostUserSocket),
    ) -> anyhow::Error {
        let (a, b) = socket_pair();
        let frontend = VhostUserSocket::new(PolledSocket::new(&driver, a).unwrap());
        let backend = VhostUserSocket::new(PolledSocket::new(&driver, b).unwrap());
        let (resetting, release) = device.block_reset(&driver);
        let server =
            VhostUserDeviceServer::new(Box::new(device), VirtioDeviceControl::new()).unwrap();
        let client = async {
            do_handshake_with(
                &frontend,
                VhostUserProtocolFeatures::new().with_reply_ack(true),
            )
            .await;
            send_mem_table(&frontend, 0x10000).await;
            for idx in 0..2 {
                setup_and_enable_queue(&frontend, idx).await;
            }
            update(&frontend).await;
            expect_disconnect_after_cleanup(&driver, &frontend, resetting, release).await;
        };
        let (result, ()) = futures::join!(server.serve_connection(&driver, backend), client);
        result.unwrap_err()
    }

    async fn request_remap(frontend: &VhostUserSocket) {
        send_request_with_reply(
            frontend,
            VhostUserRequestCode::SET_MEM_TABLE,
            &mem_table_payload(0, 0x10000, 0x1000_0000),
            &[make_memfd(0x10000)],
        )
        .await;
    }

    #[async_test]
    async fn committed_remap_failure_disconnects_after_cleanup(driver: DefaultDriver) {
        let mut device = MockDevice::new();
        // Queue 0 has already restarted on the new backing when queue 1 fails.
        device.reject_restarts[1] = 1;
        let err = check_fatal_queue_update(driver, device, request_remap).await;
        assert!(format!("{err:#}").contains("rejected restart"));
    }

    #[async_test]
    async fn missing_remap_cursor_disconnects_after_cleanup(driver: DefaultDriver) {
        for idx in [0, 1] {
            let mut device = MockDevice::new();
            // A missing cursor is fatal even if every sibling could restart.
            device.stop_state[idx] = None;
            let err = check_fatal_queue_update(driver.clone(), device, request_remap).await;
            assert!(format!("{err:#}").contains("active queue did not return stop state"));
        }
    }

    #[async_test]
    async fn active_ring_rejects_layout_changes_but_allows_replay(driver: DefaultDriver) {
        let (a, b) = socket_pair();
        let frontend = VhostUserSocket::new(PolledSocket::new(&driver, a).unwrap());
        let backend = VhostUserSocket::new(PolledSocket::new(&driver, b).unwrap());
        let device = MockDevice::new();
        let last_start = device.last_start.clone();
        let server =
            VhostUserDeviceServer::new(Box::new(device), VirtioDeviceControl::new()).unwrap();
        let client = async {
            do_handshake_with(
                &frontend,
                VhostUserProtocolFeatures::new().with_reply_ack(true),
            )
            .await;
            send_mem_table(&frontend, 0x10000).await;
            setup_and_enable_queue(&frontend, 0).await;
            let set_size = async |num| {
                request_ack(
                    &frontend,
                    VhostUserRequestCode::SET_VRING_NUM,
                    VhostUserVringState { index: 0, num }.as_bytes(),
                    &[] as &[OwnedFd],
                )
                .await
            };
            assert_eq!(set_size(256).await, 0);
            assert_ne!(set_size(128).await, 0);
            let original = ring_addr(0, 0x1000_0000);
            configure_ring_addr(&frontend, original).await;
            configure_ring_addr(
                &frontend,
                VhostUserVringAddr {
                    log_guest_addr: 0x7000,
                    ..original
                },
            )
            .await;
            for addr in [
                VhostUserVringAddr {
                    desc_user_addr: 0x1000_4000,
                    ..original
                },
                VhostUserVringAddr {
                    avail_user_addr: 0x1000_5000,
                    ..original
                },
                VhostUserVringAddr {
                    used_user_addr: 0x1000_6000,
                    ..original
                },
            ] {
                assert_ne!(
                    request_ack(
                        &frontend,
                        VhostUserRequestCode::SET_VRING_ADDR,
                        addr.as_bytes(),
                        &[] as &[OwnedFd],
                    )
                    .await,
                    0
                );
            }
            last_start.lock().take().unwrap();
            assert_eq!(
                request_ack(
                    &frontend,
                    VhostUserRequestCode::SET_MEM_TABLE,
                    &mem_table_payload(0, 0x10000, 0x1000_0000),
                    &[make_memfd(0x10000)],
                )
                .await,
                0
            );
            let params = last_start.lock().take().unwrap().params;
            assert_eq!(params.size, 256);
            assert_eq!(
                (params.desc_addr, params.avail_addr, params.used_addr),
                (0, 0x1000, 0x2000)
            );
            drop(frontend);
        };
        let (result, ()) = futures::join!(server.serve_connection(&driver, backend), client);
        result.unwrap();
    }

    #[async_test]
    async fn rejected_base_without_reply_disconnects_after_cleanup(driver: DefaultDriver) {
        let err = check_fatal_queue_update(driver, MockDevice::new(), async |frontend| {
            send_msg(
                frontend,
                VhostUserRequestCode::SET_VRING_BASE,
                VhostUserVringState { index: 0, num: 21 }.as_bytes(),
                &[] as &[OwnedFd],
            )
            .await;
        })
        .await;
        assert!(err.to_string().contains("base of active queue"));
    }

    #[async_test]
    async fn rejected_event_replacement_restores_worker_before_retry(driver: DefaultDriver) {
        for code in [
            VhostUserRequestCode::SET_VRING_KICK,
            VhostUserRequestCode::SET_VRING_CALL,
        ] {
            let (a, b) = socket_pair();
            let frontend = VhostUserSocket::new(PolledSocket::new(&driver, a).unwrap());
            let backend = VhostUserSocket::new(PolledSocket::new(&driver, b).unwrap());
            let mut device = MockDevice::new();
            let last_start = device.last_start.clone();
            let progress = QueueState {
                avail_index: 7,
                used_index: 5,
            };
            device.stop_state[0] = Some(progress);
            device.reject_restarts[0] = 1;
            let server =
                VhostUserDeviceServer::new(Box::new(device), VirtioDeviceControl::new()).unwrap();
            let client = async {
                do_handshake_with(
                    &frontend,
                    VhostUserProtocolFeatures::new().with_reply_ack(true),
                )
                .await;
                send_mem_table(&frontend, 0x10000).await;
                setup_and_enable_queue(&frontend, 0).await;
                send_and_recv(&frontend, VhostUserRequestCode::GET_FEATURES, &[]).await;
                let original = last_start.lock().take().unwrap();
                assert!(original.kick.try_wait());
                let replacement = Event::new();
                let replace = async || {
                    request_ack(
                        &frontend,
                        code,
                        VhostUserU64Msg { value: 0 }.as_bytes(),
                        &[OwnedFd::from(replacement.clone())],
                    )
                    .await
                };
                assert_ne!(replace().await, 0);
                let recovered = last_start.lock().take().expect("no rollback before NACK");
                assert_eq!(recovered.progress, Some(progress));
                original.kick.signal();
                assert!(recovered.kick.try_wait());
                recovered.call.deliver();
                assert!(original.call.event().unwrap().try_wait());
                assert!(!replacement.try_wait());

                assert_eq!(replace().await, 0);
                let restarted = last_start
                    .lock()
                    .take()
                    .expect("retry did not start a worker");
                assert_eq!(restarted.progress, Some(progress));
                let (kick, call) = if code == VhostUserRequestCode::SET_VRING_KICK {
                    (&replacement, original.call.event().unwrap())
                } else {
                    (&original.kick, &replacement)
                };
                kick.signal();
                assert!(restarted.kick.try_wait());
                restarted.call.deliver();
                assert!(call.try_wait());
                drop(frontend);
            };
            let (result, ()) = futures::join!(server.serve_connection(&driver, backend), client);
            result.unwrap();
        }
    }

    #[async_test]
    async fn failed_event_rollback_disconnects_after_cleanup(driver: DefaultDriver) {
        let mut device = MockDevice::new();
        device.reject_restarts[0] = 2;
        let err = check_fatal_queue_update(driver, device, async |frontend| {
            send_request_with_reply(
                frontend,
                VhostUserRequestCode::SET_VRING_CALL,
                VhostUserU64Msg {
                    value: VHOST_USER_VRING_NOFD_MASK,
                }
                .as_bytes(),
                &[] as &[OwnedFd],
            )
            .await;
        })
        .await;
        assert!(format!("{err:#}").contains("rejected restart"));
    }

    #[async_test]
    async fn failed_get_vring_base_closes_connection(driver: DefaultDriver) {
        for need_reply in [false, true] {
            let (a, b) = socket_pair();
            let frontend = VhostUserSocket::new(PolledSocket::new(&driver, a).unwrap());
            let backend = VhostUserSocket::new(PolledSocket::new(&driver, b).unwrap());
            let mut device = MockDevice::new();
            device.stop_state[0] = None;
            let (resetting, release) = device.block_reset(&driver);
            let server =
                VhostUserDeviceServer::new(Box::new(device), VirtioDeviceControl::new()).unwrap();
            let client = async {
                do_handshake_with(
                    &frontend,
                    VhostUserProtocolFeatures::new().with_reply_ack(true),
                )
                .await;
                send_mem_table(&frontend, 0x10000).await;
                setup_and_enable_queue(&frontend, 0).await;
                let req = VhostUserVringState { index: 0, num: 0 };
                frontend
                    .send_message(
                        &VhostUserMsgHeader {
                            request: VhostUserRequestCode::GET_VRING_BASE.0,
                            flags: VHOST_USER_FLAG_VERSION
                                | if need_reply {
                                    VHOST_USER_FLAG_NEED_REPLY
                                } else {
                                    0
                                },
                            size: size_of_val(&req) as u32,
                        },
                        req.as_bytes(),
                        &[] as &[OwnedFd],
                    )
                    .await
                    .unwrap();
                expect_disconnect_after_cleanup(&driver, &frontend, resetting, release).await;
            };
            let (result, ()) = futures::join!(server.serve_connection(&driver, backend), client);
            assert!(result.unwrap_err().to_string().contains("stop state"));
        }
    }

    /// Verify that sending SET_MEM_TABLE while a queue is active causes
    /// the backend to stop and restart the queue (not leave it stopped).
    #[async_test]
    async fn test_set_mem_table_restarts_active_queues(driver: DefaultDriver) {
        /// A mock that records start/stop calls behind a shared lock so
        /// we can inspect them after the server task completes.
        struct TrackingDevice {
            inner: MockDevice,
            log: Arc<Mutex<Vec<&'static str>>>,
            started: Event,
        }

        impl InspectMut for TrackingDevice {
            fn inspect_mut(&mut self, req: inspect::Request<'_>) {
                self.inner.inspect_mut(req);
            }
        }

        impl VirtioDevice for TrackingDevice {
            fn traits(&self) -> DeviceTraits {
                VirtioDevice::traits(&self.inner)
            }

            async fn accept_features(
                &mut self,
                features: VirtioDeviceFeatures,
            ) -> anyhow::Result<()> {
                assert_eq!(
                    features.into_bits(),
                    0,
                    "wire control bits aren't guest features"
                );
                self.log.lock().push("accept");
                Ok(())
            }

            async fn write_registers_u32(&mut self, offset: u16, val: u32) {
                VirtioDevice::write_registers_u32(&mut self.inner, offset, val).await;
            }

            async fn start_queue(
                &mut self,
                idx: u16,
                resources: QueueResources,
                features: &VirtioDeviceFeatures,
                initial_state: Option<QueueState>,
            ) -> anyhow::Result<()> {
                if self.inner.stopped_queues.contains(&idx) {
                    assert_eq!(
                        initial_state, self.inner.stop_state[idx as usize],
                        "restart lost the stopped cursor"
                    );
                    let params = resources.params;
                    assert_eq!(
                        (params.desc_addr, params.avail_addr, params.used_addr),
                        (0x4000, 0x5000, 0x6000),
                        "restart used stale ring addresses"
                    );
                }
                self.log.lock().push("start");
                self.started.signal();
                VirtioDevice::start_queue(&mut self.inner, idx, resources, features, initial_state)
                    .await
            }

            async fn stop_queue(&mut self, idx: u16) -> Option<QueueState> {
                self.log.lock().push("stop");
                VirtioDevice::stop_queue(&mut self.inner, idx).await
            }

            async fn reset(&mut self) {
                self.log.lock().push("reset");
                VirtioDevice::reset(&mut self.inner).await
            }
        }

        let log = Arc::new(Mutex::new(Vec::new()));
        let started = Event::new();
        let mut started_wait = PolledWait::new(&driver, started.clone()).unwrap();
        let device = TrackingDevice {
            inner: MockDevice {
                stop_state: [Some(QueueState {
                    avail_index: 7,
                    used_index: 5,
                }); 2],
                ..MockDevice::new()
            },
            log: log.clone(),
            started,
        };

        let (frontend_stream, backend_stream) = socket_pair();
        let backend_polled = PolledSocket::new(&driver, backend_stream).unwrap();
        let backend_socket = VhostUserSocket::new(backend_polled);
        let server =
            VhostUserDeviceServer::new(Box::new(device), VirtioDeviceControl::new()).unwrap();

        let frontend_polled = PolledSocket::new(&driver, frontend_stream).unwrap();
        let frontend = VhostUserSocket::new(frontend_polled);

        let frontend_task = async {
            do_handshake(&frontend).await;

            // 1. Initial SET_MEM_TABLE (before queues are started).
            send_mem_table(&frontend, 0x10_0000).await;

            // 2. Set up and enable queue 0.
            setup_and_enable_queue(&frontend, 0).await;
            started_wait.wait().await.unwrap();

            // Replaying the same guest features must not reinitialize device state.
            let features = VhostUserU64Msg {
                value: VirtioDeviceFeatures::new()
                    .with_vhost_user_protocol_features(true)
                    .into_bits(),
            };
            send_msg(
                &frontend,
                VhostUserRequestCode::SET_FEATURES,
                features.as_bytes(),
                &[] as &[OwnedFd],
            )
            .await;

            // Keep the old GPAs mapped, but move all three ring addresses
            // forward by 0x4000 in guest memory without another SET_VRING_ADDR.
            send_msg(
                &frontend,
                VhostUserRequestCode::SET_MEM_TABLE,
                &mem_table_payload(0, 0x10_0000, 0x1000_0000 - 0x4000),
                &[make_memfd(0x10_0000)],
            )
            .await;

            // Sync barrier: GET_FEATURES requires a reply, so receiving
            // the reply guarantees the backend has processed SET_MEM_TABLE.
            let _ = send_and_recv(&frontend, VhostUserRequestCode::GET_FEATURES, &[]).await;

            drop(frontend);
        };

        let (server_result, ()) = futures::join!(
            server.serve_connection(&driver, backend_socket),
            frontend_task
        );
        server_result.expect("server should exit cleanly");

        let log = log.lock();
        assert_eq!(
            &log[..],
            &["accept", "start", "stop", "start", "stop", "stop", "reset"]
        );
    }

    #[async_test]
    async fn remap_rejects_incomplete_ring_ranges_before_stopping_queues(driver: DefaultDriver) {
        let (a, b) = socket_pair();
        let frontend = VhostUserSocket::new(PolledSocket::new(&driver, a).unwrap());
        let backend = VhostUserSocket::new(PolledSocket::new(&driver, b).unwrap());
        let mut device = MockDevice::new();
        // Any attempt to stop and restart queue 0 would break the connection.
        device.reject_restarts[0] = 1;
        let server =
            VhostUserDeviceServer::new(Box::new(device), VirtioDeviceControl::new()).unwrap();
        let client = async {
            do_handshake_with(
                &frontend,
                VhostUserProtocolFeatures::new().with_reply_ack(true),
            )
            .await;
            send_mem_table(&frontend, 0x10000).await;
            let remap = async |size: usize| {
                request_ack(
                    &frontend,
                    VhostUserRequestCode::SET_MEM_TABLE,
                    &mem_table_payload(0, size as u64, 0x1000_0000),
                    &[make_memfd(size)],
                )
                .await
            };

            // All bases fit in the replacement, but the 256 descriptors need
            // 4096 bytes and only 2048 remain in the last page.
            let addr = VhostUserVringAddr {
                index: 0,
                flags: 0,
                desc_user_addr: 0x1000_2800,
                avail_user_addr: 0x1000_0000,
                used_user_addr: 0x1000_1000,
                log_guest_addr: 0,
            };
            setup_queue_at(&frontend, addr).await;
            assert_ne!(remap(0x3000).await, 0);

            // Queue 1 is configured but has not been kicked. Its used ring
            // falls outside the replacement, but must still map after a NACK.
            let pending = ring_addr(1, 0x1000_4000);
            configure_ring_addr(&frontend, pending).await;
            assert_ne!(remap(0x6000).await, 0);
            configure_ring_addr(&frontend, pending).await;

            // An active ring must still reject a change to its cursor.
            assert_ne!(
                request_ack(
                    &frontend,
                    VhostUserRequestCode::SET_VRING_BASE,
                    VhostUserVringState { index: 0, num: 5 }.as_bytes(),
                    &[] as &[OwnedFd],
                )
                .await,
                0
            );
            drop(frontend);
        };
        let (result, ()) = futures::join!(server.serve_connection(&driver, backend), client);
        result.unwrap();
    }

    #[async_test]
    async fn stopped_ring_can_move_to_a_disjoint_memory_table(driver: DefaultDriver) {
        let (a, b) = socket_pair();
        let frontend = VhostUserSocket::new(PolledSocket::new(&driver, a).unwrap());
        let backend = VhostUserSocket::new(PolledSocket::new(&driver, b).unwrap());
        let mut device = MockDevice::new();
        device.stop_state[0] = Some(QueueState {
            avail_index: 7,
            used_index: 7,
        });
        let server =
            VhostUserDeviceServer::new(Box::new(device), VirtioDeviceControl::new()).unwrap();
        let client = async {
            do_handshake_with(
                &frontend,
                VhostUserProtocolFeatures::new().with_reply_ack(true),
            )
            .await;
            let stop = async || {
                let reply = send_and_recv(
                    &frontend,
                    VhostUserRequestCode::GET_VRING_BASE,
                    VhostUserVringState { index: 0, num: 0 }.as_bytes(),
                )
                .await;
                parse_payload::<VhostUserVringState>(&reply).unwrap().num
            };
            let remap = async |base| {
                request_ack(
                    &frontend,
                    VhostUserRequestCode::SET_MEM_TABLE,
                    &mem_table_payload(0, 0x10000, base),
                    &[make_memfd(0x10000)],
                )
                .await
            };
            let old = 0x1000_0000;
            let new = 0x2000_0000;
            let restart = async || {
                send_msg(
                    &frontend,
                    VhostUserRequestCode::SET_VRING_BASE,
                    VhostUserVringState { index: 0, num: 3 }.as_bytes(),
                    &[] as &[OwnedFd],
                )
                .await;
                install_kick_and_call(&frontend, 0).await;
                stop().await
            };
            assert_eq!(remap(old).await, 0);
            setup_and_enable_queue(&frontend, 0).await;
            assert_eq!(stop().await, 7);

            // A compatible remap can reuse the retained addresses. Only an
            // active worker returns 7; an inactive ring echoes the supplied 3.
            assert_eq!(remap(old).await, 0);
            assert_eq!(restart().await, 7);

            // Remapping the old VA back must not resurrect discarded addresses.
            assert_eq!(remap(new).await, 0);
            assert_eq!(remap(old).await, 0);
            assert_eq!(restart().await, 3);

            // Once the frontend supplies new addresses, the table must
            // preserve them even before the next kick.
            assert_eq!(remap(new).await, 0);
            configure_ring_addr(&frontend, ring_addr(0, new)).await;
            assert_ne!(remap(old).await, 0);
            assert_eq!(restart().await, 7);
            drop(frontend);
        };
        let (result, ()) = futures::join!(server.serve_connection(&driver, backend), client);
        result.unwrap();
    }

    #[async_test]
    async fn enable_is_not_start_or_stop_and_get_base_is_repeatable(driver: DefaultDriver) {
        struct Device {
            log: Arc<Mutex<Vec<&'static str>>>,
            started: Event,
        }
        impl InspectMut for Device {
            fn inspect_mut(&mut self, req: inspect::Request<'_>) {
                req.ignore();
            }
        }
        impl VirtioDevice for Device {
            fn traits(&self) -> DeviceTraits {
                MockDevice::new().traits
            }
            async fn write_registers_u32(&mut self, _: u16, _: u32) {}
            async fn start_queue(
                &mut self,
                _: u16,
                _: QueueResources,
                _: &VirtioDeviceFeatures,
                _: Option<QueueState>,
            ) -> anyhow::Result<()> {
                self.log.lock().push("start");
                self.started.signal();
                Ok(())
            }
            async fn stop_queue(&mut self, _: u16) -> Option<QueueState> {
                self.log.lock().push("stop");
                Some(QueueState {
                    avail_index: 7,
                    used_index: 7,
                })
            }
            fn supports_queue_enable(&self) -> bool {
                true
            }
            async fn set_queue_enabled(&mut self, _: u16, enabled: bool) -> anyhow::Result<()> {
                self.log
                    .lock()
                    .push(if enabled { "enable" } else { "disable" });
                Ok(())
            }
        }
        let log = Arc::new(Mutex::new(Vec::new()));
        let started = Event::new();
        let mut wait = PolledWait::new(&driver, started.clone()).unwrap();
        let server = VhostUserDeviceServer::new(
            Box::new(Device {
                log: log.clone(),
                started,
            }),
            VirtioDeviceControl::new(),
        )
        .unwrap();
        let (a, b) = socket_pair();
        let frontend = VhostUserSocket::new(PolledSocket::new(&driver, a).unwrap());
        let backend = VhostUserSocket::new(PolledSocket::new(&driver, b).unwrap());
        let client = async {
            do_handshake(&frontend).await;
            send_mem_table(&frontend, 0x10_0000).await;
            setup_and_enable_queue(&frontend, 0).await;
            wait.wait().await.unwrap();
            log.lock().clear();
            for enable in [0, 1] {
                send_msg(
                    &frontend,
                    VhostUserRequestCode::SET_VRING_ENABLE,
                    VhostUserVringState {
                        index: 0,
                        num: enable,
                    }
                    .as_bytes(),
                    &[] as &[OwnedFd],
                )
                .await;
            }
            send_and_recv(&frontend, VhostUserRequestCode::GET_FEATURES, &[]).await;
            assert_eq!(*log.lock(), ["disable", "enable"]);
            for _ in 0..2 {
                let response = send_and_recv(
                    &frontend,
                    VhostUserRequestCode::GET_VRING_BASE,
                    VhostUserVringState { index: 0, num: 0 }.as_bytes(),
                )
                .await;
                let state = parse_payload::<VhostUserVringState>(&response).unwrap();
                assert_eq!(state.num, 7);
            }
            assert_eq!(*log.lock(), ["disable", "enable", "stop"]);
            drop(frontend);
        };
        let (result, ()) = futures::join!(server.serve_connection(&driver, backend), client);
        result.unwrap();
    }

    #[async_test]
    async fn qemu_net_enable_before_setup_and_stop_restart(driver: DefaultDriver) {
        use net_backend::loopback::LoopbackEndpoint;
        use net_backend_resources::mac_address::MacAddress;
        use virtio::spec::queue::DescriptorFlags;
        use virtio::test_helpers::{make_available, wait_for_used, write_descriptor};
        use vmcore::vm_task::{SingleDriverBackend, VmTaskDriverSource};

        async fn enable(socket: &VhostUserSocket, idx: u32, enabled: bool) {
            let payload = VhostUserVringState {
                index: idx,
                num: u32::from(enabled),
            };
            assert_eq!(
                request_ack(
                    socket,
                    VhostUserRequestCode::SET_VRING_ENABLE,
                    payload.as_bytes(),
                    &[] as &[OwnedFd]
                )
                .await,
                0
            );
        }

        async fn setup(socket: &VhostUserSocket, idx: u32, base: u32, kick: &Event, call: &Event) {
            // QEMU vhost_virtqueue_start: NUM, BASE, ADDR, KICK, CALL.
            for (code, num) in [
                (VhostUserRequestCode::SET_VRING_NUM, 16),
                (VhostUserRequestCode::SET_VRING_BASE, base),
            ] {
                send_msg(
                    socket,
                    code,
                    VhostUserVringState { index: idx, num }.as_bytes(),
                    &[] as &[OwnedFd],
                )
                .await;
            }
            let offset = u64::from(idx) * 0x3000;
            send_msg(
                socket,
                VhostUserRequestCode::SET_VRING_ADDR,
                VhostUserVringAddr {
                    index: idx,
                    flags: 0,
                    desc_user_addr: 0x1000_1000 + offset,
                    avail_user_addr: 0x1000_2000 + offset,
                    used_user_addr: 0x1000_3000 + offset,
                    log_guest_addr: 0,
                }
                .as_bytes(),
                &[] as &[OwnedFd],
            )
            .await;
            for (code, event) in [
                (VhostUserRequestCode::SET_VRING_KICK, kick),
                (VhostUserRequestCode::SET_VRING_CALL, call),
            ] {
                let fd: OwnedFd = event.clone().into();
                send_msg(
                    socket,
                    code,
                    VhostUserU64Msg { value: idx.into() }.as_bytes(),
                    &[fd],
                )
                .await;
            }
        }

        // vhost_net_stop_one uses GET_VRING_BASE without disabling first.
        // Also exercise do_vhost_dev_stop(vrings=true), which disables all
        // rings before stopping them individually.
        for disable_before_stop in [false, true] {
            let source = VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone()));
            let control = VirtioDeviceControl::new();
            let device = virtio_net::Device::builder(control.clone())
                .build(
                    &source,
                    Box::new(LoopbackEndpoint::new()),
                    MacAddress::new([2, 0, 0, 0, 0, 1]),
                )
                .unwrap();
            let server = VhostUserDeviceServer::new(Box::new(device), control).unwrap();
            let (a, b) = socket_pair();
            let frontend = VhostUserSocket::new(PolledSocket::new(&driver, a).unwrap());
            let backend = VhostUserSocket::new(PolledSocket::new(&driver, b).unwrap());
            let fd = make_memfd(0x10000);
            let mem = build_guest_memory(vec![(
                VhostUserMemoryRegion {
                    guest_phys_addr: 0,
                    memory_size: 0x10000,
                    userspace_addr: 0x1000_0000,
                    mmap_offset: 0,
                },
                fd.try_clone().unwrap(),
            )])
            .unwrap()
            .guest_memory;
            let kicks = [Event::new(), Event::new()];
            let calls = [Event::new(), Event::new()];
            let client = async {
                do_handshake_with(
                    &frontend,
                    VhostUserProtocolFeatures::new()
                        .with_mq(true)
                        .with_reply_ack(true),
                )
                .await;
                // vhost_net_start restores enable state before vhost_dev_start
                // sends the memory table and queue configuration.
                for i in 0..2 {
                    enable(&frontend, i, true).await;
                }
                send_msg(
                    &frontend,
                    VhostUserRequestCode::SET_MEM_TABLE,
                    &mem_table_payload(0, 0x10000, 0x1000_0000),
                    &[fd],
                )
                .await;
                for i in 0..2 {
                    setup(&frontend, i as u32, 0, &kicks[i], &calls[i]).await;
                }
                send_and_recv(&frontend, VhostUserRequestCode::GET_FEATURES, &[]).await;
                let mut rx_avail = 0;
                for (id, addr) in [(4, 0x8000), (7, 0x8100)] {
                    write_descriptor(
                        &mem,
                        0x1000,
                        id,
                        addr,
                        256,
                        DescriptorFlags::new().with_write(true),
                        0,
                    );
                    make_available(&mem, 0x2000, 16, id, &mut rx_avail);
                }
                kicks[0].signal();
                let mut tx_avail = 0;
                let mut tx_used = 0;
                let mut rx_used = 0;
                for (tx_id, rx_id, rx_addr) in [(0, 4, 0x8000), (1, 7, 0x8100)] {
                    let mut packet = [0xab + tx_id as u8; 44];
                    packet[..12].fill(0);
                    mem.write_at(0x9000, &packet).unwrap();
                    write_descriptor(&mem, 0x4000, tx_id, 0x9000, 44, DescriptorFlags::new(), 0);
                    make_available(&mem, 0x5000, 16, tx_id, &mut tx_avail);
                    kicks[1].signal();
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
                    assert_eq!(received, [0xab + tx_id as u8; 32]);
                    if tx_id == 0 {
                        if disable_before_stop {
                            for i in 0..2 {
                                enable(&frontend, i, false).await;
                            }
                        }
                        let mut bases = [0; 2];
                        for (i, base) in bases.iter_mut().enumerate() {
                            let response = send_and_recv(
                                &frontend,
                                VhostUserRequestCode::GET_VRING_BASE,
                                VhostUserVringState {
                                    index: i as u32,
                                    num: 0,
                                }
                                .as_bytes(),
                            )
                            .await;
                            *base = parse_payload::<VhostUserVringState>(&response).unwrap().num;
                            assert_eq!(*base, 1);
                        }
                        for i in 0..2 {
                            enable(&frontend, i, true).await;
                        }
                        for i in 0..2 {
                            setup(&frontend, i as u32, bases[i], &kicks[i], &calls[i]).await;
                        }
                        send_and_recv(&frontend, VhostUserRequestCode::GET_FEATURES, &[]).await;
                        kicks[0].signal();
                    }
                }
                drop(frontend);
            };
            let (result, ()) = futures::join!(server.serve_connection(&driver, backend), client);
            result.unwrap();
        }
    }
}
