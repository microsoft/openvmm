// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! VM resource definitions for virtio devices.
//!
//! Device-specific definitions are here to avoid needing to pull in a device
//! implementation crate just to construct the device's config.

#![expect(missing_docs)]
#![forbid(unsafe_code)]

use mesh::MeshPayload;
use vm_resource::Resource;
use vm_resource::ResourceId;
use vm_resource::kind::PciDeviceHandleKind;
use vm_resource::kind::VirtioDeviceHandle;

/// A resource for mapping a virtio device as a PCI device.
#[derive(MeshPayload)]
pub struct VirtioPciDeviceHandle(pub Resource<VirtioDeviceHandle>);

impl ResourceId<PciDeviceHandleKind> for VirtioPciDeviceHandle {
    const ID: &'static str = "virtio";
}

pub mod p9 {
    use mesh::MeshPayload;
    use vm_resource::ResourceId;
    use vm_resource::kind::VirtioDeviceHandle;

    #[derive(MeshPayload)]
    pub struct VirtioPlan9Handle {
        pub tag: String,
        pub root_path: String,
        pub debug: bool,
    }

    impl ResourceId<VirtioDeviceHandle> for VirtioPlan9Handle {
        const ID: &'static str = "virtio-9p";
    }
}

pub mod fs {
    use mesh::MeshPayload;
    use vm_resource::ResourceId;
    use vm_resource::kind::VirtioDeviceHandle;

    #[derive(MeshPayload)]
    pub struct VirtioFsHandle {
        pub tag: String,
        pub fs: VirtioFsBackend,
        /// Number of request queues, each served by its own worker thread.
        /// `None` uses the device default.
        pub num_request_queues: Option<u32>,
    }

    #[derive(MeshPayload, Default)]
    pub struct VirtioFsWindowsOptions {
        /// Access token to impersonate for host file system access. `None`
        /// uses the VMM process token.
        #[cfg(windows)]
        pub user_token: Option<std::os::windows::io::OwnedHandle>,
        /// Expose shared-memory section objects instead of host files. Only
        /// supported on Windows.
        pub shared_mem: bool,
    }

    #[derive(MeshPayload)]
    pub enum VirtioFsBackend {
        HostFs {
            root_path: String,
            mount_options: String,
            windows_options: Option<VirtioFsWindowsOptions>,
        },
        SectionFs {
            root_path: String,
        },
        /// Expose multiple host folders behind a single device, each as a named
        /// child of a synthetic root. Lets one virtio-fs device (one tag, one
        /// PCI/MMIO footprint) serve many shares.
        Aggregate {
            children: Vec<VirtioFsAggregateChild>,
        },
    }

    /// A single host folder exposed as a named child of a [`VirtioFsBackend::Aggregate`].
    #[derive(MeshPayload)]
    pub struct VirtioFsAggregateChild {
        /// Name of this child's directory under the aggregate's synthetic root;
        /// the guest bind-mounts `<aggregate-mount>/<name>` onto the user's
        /// target path.
        pub name: String,
        pub root_path: String,
        pub mount_options: String,
    }

    impl ResourceId<VirtioDeviceHandle> for VirtioFsHandle {
        const ID: &'static str = "virtiofs";
    }
}

pub mod pmem {
    use mesh::MeshPayload;
    use std::fs::File;
    use vm_resource::ResourceId;
    use vm_resource::kind::VirtioDeviceHandle;

    #[derive(MeshPayload)]
    pub struct VirtioPmemHandle {
        pub file: File,
        pub read_only: bool,
    }

    impl ResourceId<VirtioDeviceHandle> for VirtioPmemHandle {
        const ID: &'static str = "virtio-pmem";
    }
}

/// Memory hotplug over a capability resolved from the RAM owner.
pub mod mem {
    use mesh::MeshPayload;
    use vm_resource::Resource;
    use vm_resource::ResourceId;
    use vm_resource::kind::RamControlHandleKind;
    use vm_resource::kind::VirtioDeviceHandle;

    /// A dynamic RAM window with an initially zero host target.
    #[derive(MeshPayload)]
    pub struct VirtioMemHandle {
        /// Identifies manager-owned RAM, resolved when constructing the device.
        pub memory: Resource<RamControlHandleKind>,
    }

    impl ResourceId<VirtioDeviceHandle> for VirtioMemHandle {
        const ID: &'static str = "virtio-mem";
    }
}

pub mod rng {
    use mesh::MeshPayload;
    use vm_resource::ResourceId;
    use vm_resource::kind::VirtioDeviceHandle;

    #[derive(MeshPayload)]
    pub struct VirtioRngHandle;

    impl ResourceId<VirtioDeviceHandle> for VirtioRngHandle {
        const ID: &'static str = "virtio-rng";
    }
}

/// Boot-configured memory balloon.
pub mod balloon {
    use mesh::MeshPayload;
    use vm_resource::Resource;
    use vm_resource::ResourceId;
    use vm_resource::kind::BalloonMemoryHandleKind;
    use vm_resource::kind::VirtioDeviceHandle;

    #[derive(MeshPayload)]
    pub struct VirtioBalloonHandle {
        pub memory: Resource<BalloonMemoryHandleKind>,
        pub initial_size: u64,
        pub deflate_on_oom: bool,
        pub free_page_reporting: bool,
    }

    impl ResourceId<VirtioDeviceHandle> for VirtioBalloonHandle {
        const ID: &'static str = "virtio-balloon";
    }
}

pub mod rtc {
    use mesh::MeshPayload;
    use vm_resource::ResourceId;
    use vm_resource::kind::VirtioDeviceHandle;

    #[derive(MeshPayload)]
    pub struct VirtioRtcHandle;

    impl ResourceId<VirtioDeviceHandle> for VirtioRtcHandle {
        const ID: &'static str = "virtio-rtc";
    }
}

pub mod blk {
    use mesh::MeshPayload;
    use vm_resource::Resource;
    use vm_resource::ResourceId;
    use vm_resource::kind::DiskHandleKind;
    use vm_resource::kind::VirtioDeviceHandle;

    #[derive(MeshPayload)]
    pub struct VirtioBlkHandle {
        pub disk: Resource<DiskHandleKind>,
        pub read_only: bool,
        pub serial: Option<String>,
        pub options: VirtioBlkOptions,
    }

    /// Request queue concurrency for a native virtio-blk device.
    #[derive(Clone, Copy, MeshPayload)]
    pub struct VirtioBlkOptions {
        pub queue_count: u16,
        pub io_depth: u16,
    }

    impl Default for VirtioBlkOptions {
        fn default() -> Self {
            Self {
                queue_count: 1,
                io_depth: 64,
            }
        }
    }

    impl ResourceId<VirtioDeviceHandle> for VirtioBlkHandle {
        const ID: &'static str = "virtio-blk";
    }
}

pub mod net {
    use mesh::MeshPayload;
    use net_backend_resources::mac_address::MacAddress;
    use vm_resource::Resource;
    use vm_resource::ResourceId;
    use vm_resource::kind::NetEndpointHandleKind;
    use vm_resource::kind::VirtioDeviceHandle;

    #[derive(MeshPayload)]
    pub struct VirtioNetHandle {
        pub max_queues: Option<u16>,
        /// Advertise guest TCP segmentation offload when the backend supports it.
        pub enable_rx_gso: bool,
        pub mac_address: MacAddress,
        pub endpoint: Resource<NetEndpointHandleKind>,
    }

    impl ResourceId<VirtioDeviceHandle> for VirtioNetHandle {
        const ID: &'static str = "virtio-net";
    }
}

pub mod console {
    use mesh::MeshPayload;
    use vm_resource::Resource;
    use vm_resource::ResourceId;
    use vm_resource::kind::SerialBackendHandle;
    use vm_resource::kind::VirtioDeviceHandle;

    #[derive(MeshPayload)]
    pub struct VirtioConsoleHandle {
        pub backend: Resource<SerialBackendHandle>,
    }

    impl ResourceId<VirtioDeviceHandle> for VirtioConsoleHandle {
        const ID: &'static str = "virtio-console";
    }
}

#[cfg(unix)]
pub mod vhost_user {
    use mesh::MeshPayload;
    use std::os::fd::OwnedFd;
    use vm_resource::ResourceId;
    use vm_resource::kind::VirtioDeviceHandle;

    /// Handle for a generic vhost-user device backed by an external process.
    ///
    /// The socket must already be connected. The CLI layer connects
    /// to the backend and passes the connected fd here.
    ///
    /// For device types with specific handles (FS, BLK), use those
    /// instead. This handle is for devices identified only by their
    /// numeric virtio device ID.
    #[derive(MeshPayload)]
    pub struct VhostUserGenericHandle {
        /// Connected Unix socket fd to the vhost-user backend.
        pub socket: OwnedFd,
        /// Virtio device ID (e.g., 2 for block, 1 for net).
        pub device_id: u16,
        /// Per-queue sizes. Length determines the queue count.
        /// Required — must be non-empty.
        pub queue_sizes: Vec<u16>,
    }

    impl ResourceId<VirtioDeviceHandle> for VhostUserGenericHandle {
        const ID: &'static str = "vhost-user-generic";
    }

    /// Handle for a vhost-user virtio-fs device.
    ///
    /// The frontend owns the config space (tag + num_request_queues)
    /// and does not negotiate `VHOST_USER_PROTOCOL_F_CONFIG` with the
    /// backend. The tag is specified by the host, matching the
    /// behavior of cloud-hypervisor.
    #[derive(MeshPayload)]
    pub struct VhostUserFsHandle {
        /// Connected Unix socket fd to the vhost-user backend.
        pub socket: OwnedFd,
        /// The mount tag exposed to the guest (max 36 bytes).
        pub tag: String,
        /// Number of request queues (default 1 in resolver).
        pub num_queues: Option<u16>,
        /// Queue size for all queues (default 1024 in resolver).
        pub queue_size: Option<u16>,
    }

    impl ResourceId<VirtioDeviceHandle> for VhostUserFsHandle {
        const ID: &'static str = "vhost-user-fs";
    }

    /// Handle for a vhost-user virtio-blk device.
    #[derive(MeshPayload)]
    pub struct VhostUserBlkHandle {
        /// Connected Unix socket fd to the vhost-user backend.
        pub socket: OwnedFd,
        /// Number of queues (default 1 in resolver).
        pub num_queues: Option<u16>,
        /// Queue size for all queues (default 128 in resolver).
        pub queue_size: Option<u16>,
    }

    impl ResourceId<VirtioDeviceHandle> for VhostUserBlkHandle {
        const ID: &'static str = "vhost-user-blk";
    }
}

pub mod vsock {
    use mesh::MeshPayload;
    #[cfg(target_os = "linux")]
    use std::os::fd::OwnedFd;
    use unix_socket::UnixListener;
    use vm_resource::ResourceId;
    use vm_resource::kind::VirtioDeviceHandle;

    #[derive(MeshPayload)]
    pub struct VirtioVsockHandle {
        pub guest_cid: u64,
        pub base_path: String,
        pub listener: UnixListener,
    }

    impl ResourceId<VirtioDeviceHandle> for VirtioVsockHandle {
        const ID: &'static str = "virtio-vsock";
    }

    /// A virtio-vsock device backed by the Linux kernel's `vhost_vsock`
    /// implementation.
    #[cfg(target_os = "linux")]
    #[derive(MeshPayload)]
    pub struct VirtioVsockVhostHandle {
        /// A pre-opened `/dev/vhost-vsock` file descriptor.
        ///
        /// The device resolver takes ownership and configures the vhost owner
        /// and guest CID.
        pub vhost: OwnedFd,
        /// The CID used to address the guest from the host's `AF_VSOCK`
        /// namespace.
        pub guest_cid: u32,
    }

    #[cfg(target_os = "linux")]
    impl ResourceId<VirtioDeviceHandle> for VirtioVsockVhostHandle {
        const ID: &'static str = "virtio-vsock-vhost";
    }
}
