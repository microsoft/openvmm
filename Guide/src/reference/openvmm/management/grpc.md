# gRPC / ttrpc

To enable a gRPC or ttrpc management interface, pass `--rpc`. This spawns an
OpenVMM process acting as an RPC server on the given Unix socket:

```bash
--rpc path=/path/to/openvmm.sock[,transport=<TRANSPORT>]
```

`transport` selects which wire protocol the server accepts:

* `auto` (default) — auto-detect ttrpc vs. gRPC per connection
* `ttrpc` — accept ttrpc clients only
* `grpc` — accept gRPC clients only

For example, to accept ttrpc clients only:

```bash
--rpc path=/path/to/openvmm.sock,transport=ttrpc
```

Here is a list of supported RPCs:

```admonish note title="API reference"
The API continues to evolve, and compatibility between releases is not
guaranteed. The [`vmservice.proto`] file is the authoritative API definition.
The list below summarizes the available RPCs; some definitions may be added
before their implementation is connected end to end.
```

* CreateVM
* TeardownVM
* PauseVM
* ResumeVM
* SaveVM
* RestoreVM
* ShutdownVM
* WaitVM
* CapabilitiesVM
* PropertiesVM
* ModifyResource
* AddPcieDevice
* RemovePcieDevice
* GetPcieRemovalStatus
* AddVpciDevice
* RemoveVpciDevice
* Quit

## ACPI PCIe hotplug

Set `hotplug_mode` to `PCIE_HOTPLUG_MODE_ACPI` on an empty PCIe root port in
`CreateVM`. The host bridge cannot also have switches, CXL
ports, or native hotplug ports. Use `AddPcieDevice` to attach a device at
runtime.

On a running VM, call `RemovePcieDevice` with the port name, mode
`PCIE_REMOVAL_MODE_ORDERLY`, and a client generated GUID in `request_id`.
The reply means the service queued the request, not that the worker accepted
it or that the device was removed. Poll `GetPcieRemovalStatus` with the
same ID. Orderly removal waits for guest acknowledgment without a VMM
timeout. `OUTCOME_REMOVED` means host cleanup finished. `OUTCOME_FAILED`
includes the worker error.

To proceed without guest cooperation, call `RemovePcieDevice` with
`PCIE_REMOVAL_MODE_SURPRISE` and a new request ID. No prior orderly request
is required. If surprise removal supersedes a pending orderly request, the
orderly request reports `OUTCOME_FAILED` with an explanation. Only eligible
ACPI endpoints support surprise removal, including `virtio-blk`, emulated
NVMe, and emulated GDMA. Surprise removal can leave stale state in the guest
and does not flush writes cached by the guest.

If the connection drops, reconnect to the same VM service and poll with
the original ID. If the start reply was lost, retry with the same ID and
arguments. This does not start a second operation while the ID is retained.
The service retains up to 1024 requests per VM and keeps terminal results
for 10 minutes after it observes completion. Pending requests do not expire.
Do not retry an old start after its ID may have expired. Request tracking
does not survive VM teardown or service restart.

An RPC deadline does not stop a queued removal.
On a native hotplug port, omitting both the mode and request ID preserves
the original behavior of waiting for removal in the same RPC. Native ports
also support polled surprise removal, but not orderly removal.

## Snapshots (SaveVM and RestoreVM)

`SaveVM` is a compound operation that pauses the VM and writes `manifest.bin`,
`state.bin`, and `memory.bin` to the requested directory. That directory must
not exist yet, but its parent must; `SaveVM` checks both before it pauses the
VM. The VM must use the
`MemoryConfig.backing_file_path` setting, which the save copies into
`memory.bin`. After a successful save the VM stays paused and `ResumeVM` is
refused, so tear the VM down. Each save
generates a unique snapshot ID (a GUID string) that is stored in
`manifest.bin` and returned in `SaveVMResponse.snapshot_id`.
Cancelling `SaveVM` only stops the caller from waiting; the save may still
complete.

`RestoreVM` creates a VM from a snapshot directory and a compatible
`VMConfig`. Device configuration is not stored in the snapshot and must be
supplied by the caller. `MemoryConfig.backing_file_path` must not be set.
`NodeMemoryConfig.source` in `numa_config.nodes[].memory` selects how
`memory.bin` is used. Use `numa_config` instead of `memory_config` to select
a population mode. Snapshot restore currently supports only one
memory-bearing NUMA node, without private anonymous memory or explicit
hugepages:

* `SNAPSHOT_MEMORY_POPULATION_SHARED_IN_PLACE` (the default): `memory.bin` is
  used directly as mutable guest memory, so a snapshot can be restored only
  once.
* `SNAPSHOT_MEMORY_POPULATION_COPY_ON_WRITE`: `memory.bin` is mapped
  copy-on-write, so guest writes stay private and the snapshot can be
  restored any number of times. `memory.bin` must not change while the VM
  runs, and the VM can't be saved with `SaveVM`.

Omitting `source` keeps shared-in-place behavior, including for existing
`memory_config` callers. `source` must not be set for `CreateVM`. Node IDs
are the indices in `numa_config.nodes`; a single-node restore uses node 0.

If `expected_snapshot_id` is provided, the restore fails
unless it matches the snapshot ID in `manifest.bin`. An empty value is treated
as not provided, so the ID isn't checked. The restored snapshot's
ID is returned in `RestoreVMResponse.snapshot_id`. Set `resume` to start the
restored VM immediately; otherwise it is created paused.

`kind` is required: `RESTORE_KIND_SAME_VM` if the restored VM is the VM that
was saved, or `RESTORE_KIND_CLONE` if it is a new copy (e.g. from a template
snapshot, or a rollback).

## Virtio-console file output

`VmService` can write a virtio-console stream directly to a host file. Set the
console's `SerialBackend` to `SerialFile`:

```text
pcie {
  root_complexes {
    name: "rc0"
    root_ports {
      name: "console"
      attached { device { virtio { console {
        backend { file {
          path: "path/to/console.log"
          append: false
        } }
      } } } }
    }
  }
}
```

The file is opened while `CreateVM` processes the device configuration, so an
invalid path or permission failure causes `CreateVM` to fail. With `append`
unset or `false`, OpenVMM creates or truncates the file. With `append: true`,
OpenVMM preserves existing contents and appends new guest output.

The backend remains open for the console lifetime. OpenVMM does not rotate or
limit the file, so the management client owns retention. `SerialRelay` remains
available when the client needs an interactive or externally managed stream.
The backend writes synchronously to the file, without an intermediate socket,
named pipe, or background copy task. Successful writes complete before returning
to the serial device, so there is no background output to drain during teardown.
A slow or stalled file write can block the calling device thread. After
`TeardownVM` or `Quit` completes, the management client can read the completed
output. Writes do not force a disk synchronization and do not guarantee that the
output survives a host crash or power failure.
If a write fails, OpenVMM logs the error and disconnects the file backend.
Further console output is discarded; the backend does not automatically retry
or reopen the file.

## Passing handles on Windows

Some API fields reference OS handles by name. For example,
`VirtioFs.WindowsOptions.user_token_name` names an access token that virtio-fs
impersonates for host file access. `FileDisk.resource_name` names a disk
handle: a whole physical disk, such as `\\.\PhysicalDriveN`, opened for
synchronous (non-overlapped) I/O, or a VHD or VHDX that the client opened with
`OpenVirtualDisk` and attached for raw access, so OpenVMM accesses the image
with the client's rights rather than its own. OpenVMM identifies which kind of
disk the handle is and rejects any other handle, including regular files and
volumes. `VirtioPmem.backend.resource_name` names a pre-opened pmem
backing-file handle.

Clients register these handles over the same socket using the
[resource-passing protocol]. Because Windows Unix sockets cannot carry handles,
the client duplicates each handle into the OpenVMM process with
`DuplicateHandle`, which requires `PROCESS_DUP_HANDLE` access to it, and sends
the handle value under a name. OpenVMM makes its own duplicate; the client then
closes its copy in OpenVMM.

## Graceful guest shutdown

`ShutdownVM` requests a cooperative guest power-off, non-forced by default.

Set `operation` to `OPERATION_REBOOT` or `OPERATION_HIBERNATE` to request a
different power-state change through the Hyper-V IC. Reboot requires shutdown
protocol version 3.1 or later; hibernate requires version 3.2. Omitting
`operation`, or setting `OPERATION_UNSPECIFIED` or `OPERATION_POWER_OFF`,
preserves power-off behavior. ACPI supports only power-off. Unknown operations
and non-power-off ACPI requests are rejected without issuing a command.

Success means IC acknowledgement or ACPI event injection, not that the guest
has completed the requested power-state change. Neither mechanism falls back
to the other or forcibly powers off the VM. For a power-off request, use
`WaitVM` to observe a halt; it is not a reboot or hibernation completion signal.

See `ShutdownVM` and `ShutdownVMRequest` in [`vmservice.proto`] for prerequisites,
request fields, shutdown lifecycle.

## VPCI hotplug

`AddVpciDevice` dynamically exposes a PCI device to VTL0 over Hyper-V VPCI.
The VM must have Hyper-V enlightenments and VMBus enabled, and the host
hypervisor backend must support virtual devices. The caller supplies the
guest-visible instance ID in `AddVpciDeviceRequest.instance_id` and uses the
same ID for `RemoveVpciDevice`. The response is empty. Removing an unknown
or previously removed instance ID returns an error.

Unlike `AddPcieDevice`, VPCI does not require a root complex or a predeclared
hotplug-capable PCIe port. `AddPcieDevice` remains available when standard PCIe
hotplug semantics or a non-VPCI host backend is required.

## Hvsocket relay listeners

Use `ModifyResource` with `hvsocket_listener` to relay a host Unix socket to a
guest hvsocket service on VTL0. VMBus and hvsocket support must be available.
Specify either a `service_id` GUID or a `vsock_port`; both identify the same
service when the GUID is the vsock port's hvsocket mapping.

For example, this protobuf text-format `ModifyResourceRequest` adds a listener:

```text
type: ADD
hvsocket_listener {
    path: "path/to/service.sock"
    vsock_port: 50001
}
```

Clients send application data immediately. These listeners do not require a
hybrid-vsock `CONNECT` request and do not send an `OK` response.

Only one listener per service is supported. `ADD` fails if the path already
exists, including a stale socket file; it does not replace or remove that path.
The caller owns socket-file cleanup, including after a failed `ADD` that
successfully bound the path before failing to register the listener.

To remove a listener, send `REMOVE` with the same service selector; `path` is
ignored. Removal waits for the listening socket to close, but established relay
connections remain active. Removing an unknown service returns an error.
Remove the socket file yourself before reusing its path.

## Consomme NIC modifications

Use `ModifyResource` with `type: UPDATE` and `nic_config.nic_id` to modify
an existing Consomme NIC. Select `nic_config.consomme` and supply either
`ports`, `add_dns_record`, or `create_virtual_address`. DNS and virtual-address
operations cannot be combined with port modifications or used at VM creation.
They are not supported for other NIC backends.

For example, this protobuf text-format request adds a static DNS A record:

```text
type: UPDATE
nic_config {
    nic_id: "11111111-1111-1111-1111-111111111111"
    consomme {
        add_dns_record { name: "host.example" address: "192.0.2.1" }
    }
}
```

To allocate a guest-visible alias for a host IPv4 or IPv6 address, use
`create_virtual_address { destination: "127.0.0.1" }` instead. The allocated
address is returned in
`ModifyResourceResponse.virtual_address.virtual_address`. Repeating the
operation for the same destination returns the same alias.

DNS and port changes return a `ModifyResourceResponse` without a result.
Port forwarding retains its existing semantics: `UPDATE` binds the supplied
ports and `REMOVE` unbinds them. DNS and virtual-address operations only
support `UPDATE`.

## VFIO and accelerated SMMU

On Linux, declare named host iommufd contexts in `VMConfig.iommufds`, then
reference a context with `VfioDevice.iommufd_id`. The server opens
`/dev/iommu` and uses VFIO cdev assignment. Devices referencing the same ID
share the context and its DMA address space. The host device must already
be bound to `vfio-pci`.

Context IDs must be non-empty and unique within the VM. An empty or unknown
device reference is an error, as is unavailable iommufd support. Omitting
`iommufd_id` selects legacy VFIO group/container assignment; failures on the
iommufd path do not fall back to legacy assignment.

Contexts are declared at VM creation and retained until teardown, even when
unused or after their last device is removed. `AddPcieDevice` uses the same
`VfioDevice` message and can reference any declared context. There is no RPC
to add or remove contexts, and no client file descriptor is needed.

For AArch64 guests, configure a guest-visible SMMUv3 with
`PcieRootComplex.iommu.smmu`. This is separate from the host iommufd context.
The following protobuf text-format fragment shows PCIe configuration for an
accelerated SMMU and an assigned device; add the VM's boot, memory, and
processor configuration to form a complete `VMConfig`:

```text
iommufds { id: "iommu0" }
pcie {
	root_complexes {
		name: "rc0"
		end_bus: 255
		low_mmio: 67108864
		high_mmio: 1073741824
		iommu { smmu { accel: true } }
		root_ports {
			name: "rp0"
			hotplug: true
			attached {
				device {
					vfio {
						host_pci_address: "0000:01:00.0"
						iommufd_id: "iommu0"
					}
				}
			}
		}
	}
}
```

`accel: true` enables hardware nested translation and requires ACPI, a
nesting-capable host SMMUv3, and hypervisor support for the assigned-device
MSI IOVA reservation. VFIO devices behind the SMMU must use a single shared
iommufd context. With `accel` false, the SMMU uses software translation and
does not support VFIO assignment behind it. Omitting `iommu` leaves the root
complex without a guest-visible IOMMU.

`SmmuConfig.oas_bits` selects a fixed output address size in bits. Omit it for
the CLI's `oas=auto` policy: initially 48 bits, adopting the physical SMMU's
width when an accelerated device is available during VM construction. Later
device attachments must support the resulting advertised width. A fixed width
cannot exceed the physical SMMU's width with acceleration.

`SmmuConfig.ssid_bits` selects a fixed SubstreamID width from 0 to 20.
Explicit zero disables substreams. Omitting the field selects `ssidsize=auto`:
zero in software mode, or the cold-plug host SMMU's width under acceleration.
Later device attachments must support the resulting advertised width. A fixed
width must not exceed the host's width under acceleration.

SMMU configuration cannot be changed at runtime. See [the CLI reference](cli.md)
and [Arm SMMUv3](../../emulated/iommu/smmuv3.md) for platform requirements.

## Extending the API

When editing `vmservice.proto`, follow the
[Protocol Buffers enum conventions](../../../dev_guide/contrib/code.md#protocol-buffers-enums).

## microVM snapshots

`CreateVMRequest.microvm_snapshot` exposes the microVM capture and
restore flow over both transports:

* `destination_path` configures guest-requested capture. Supply a microVM
  configuration, including `DirectBoot` kernel/initrd files, memory, and the
  processor count. The path must not exist. Before quiescing, the source
  delivers the serial port 0 (portb) output the guest wrote before its
  request, so the endpoint receives it before the source terminates. The
  capture has no deadline, from gating host input through the commit; the
  client bounds it by ending the server.
  `memory_capacity_bytes` optionally reserves an immutable, 128-MiB-aligned
  RAM capacity while keeping the configured base memory as the exact
  `memory.bin` payload and initial Linux direct e820 map.
* `restore_path` selects manifest-authoritative restore. `config` may be
  absent, or may contain only the matching microVM profile, an optional exact
  processor-count assertion, a `cpu_profile` that the restore accepts (see
  below), serial port 0 host
  attachment, which receives portb's output and is never read, matching `DevicesConfig.virtio_consoles` and
  `DevicesConfig.virtiofs_config` attachments, and guest power actions.
  Guest-visible boot, memory, processor topology, other device, NUMA, and PCIe
  fields are rejected. A saved listener is reconstructed from the manifest; a saved
  client requires the matching path configuration.
* Every restore delivers the restore packet with fresh entropy, and every
  microVM process receives a fresh, non-serialized 16-byte generation ID
  through the fixed portb selector. On restore, the ID is the first 16 bytes
  of the restore packet's entropy.
* `restore_processor_count` requests restore-time activation of the contiguous
  VP prefix `0..count-1`. Zero requests no activation. A nonzero value is
  valid only for a snapshot that advertises processor activation, implies the
  post-restore gate, and must satisfy the snapshot's boot-online and immutable
  capacity bounds. `ProcessorConfig.processor_count`, when present, remains an
  exact capacity assertion. On MSHV, a nonzero value instantiates and binds
  only that VP prefix, as for `--restore-processors`; MSHV restores without a
  target, and all KVM and WHP restores, instantiate the full VP capacity.
* `restore_memory_bytes` selects a 128-MiB-aligned total RAM target between the
  snapshot base and immutable capacity. Zero selects the base. Expansion uses
  fresh private zeroed backing, implies the post-restore repair gate, and is
  rejected for snapshots without a RAM capacity contract. A nonzero value sets
  the memory-target flag of the restore packet, with the expansion
  ranges (none at the base size); zero leaves the flag clear.
* `restore_gate_timeout_ms` bounds gated guest repair. Zero selects the
  60-second default; a nonzero value is valid only with `restore_path`.
* `restore_ready_path` names an existing Unix domain socket on Linux or a
  `//./pipe/...` named pipe on Windows. `ResumeVM` writes and flushes exactly
  `OPENVMM_RESTORE_READY_V1\n` once the restored VM's devices have started,
  and before it releases a restored vCPU. A gated restore does so with host
  input still gated: guest repair and its acknowledgement follow the event.
  Signaling failure makes `ResumeVM` fail and tears down the managed VM. The
  peer must accept and read concurrently with `ResumeVM`; Windows flush
  completion waits until the complete frame has been consumed.

On cold boot, `DevicesConfig.virtio_consoles` may hold one entry, which
configures a microVM Unix socket or named-pipe endpoint. Listener mode
recreates the path on restore.
Client mode is required and uses a five-second connection timeout
before vCPUs start. The device uses MMIO `0xd0002000`, IRQ 18, and selects
`hvc1`; its canonical path and policy become the stable restore attachment.

`DevicesConfig.virtiofs_config` may bind one HostFs attachment to the fixed
microVM slot. Set `tag` to `microvm`, supply `root_path`, and set
`guest_mount_target` to an absolute Linux path. `read_write=false` selects the
default read-only policy. The management API cannot set an access policy, so a
cold-booted attachment has no denied, allowed, or writable paths. Restoring an
active attachment requires the exact same canonical root path, tag, guest
target, and access mode, and the live root must retain its saved identity;
the snapshot's denied, allowed, and writable paths apply again. A snapshot
captured with the slot dormant may
omit the attachment or supply a new one; after `ResumeVM`, the guest explicitly
mounts tag `microvm`. The fixed device uses MMIO `0xd0001000`, IRQ 17, one
request queue, and no DAX window. The management API binds only a single
directory: it cannot attach an aggregate of several host directories, as the
command line's `--mount-aggregate` does, and it cannot restore a snapshot of
one.

`VirtioFs.mount_options`, `windows_options`, and `num_queues` keep upstream's
protobuf fields 3, 4, and 5, and the microVM's `guest_mount_target` and
`read_write` use fields 6 and 7. Standard-machine attachments reject the microVM
mount fields, and microVM attachments reject a non-empty `mount_options` or any
`windows_options` before opening device resources. Use `read_write` to select a
microVM attachment's access mode.

Capture and restore paths are mutually exclusive. A successful capture halts
the managed source VM at the committed boundary and terminates the OpenVMM
source process; clients observe the transport closing. Restore creates a private
copy-on-write RAM view and leaves the VM paused until `ResumeVM`.
It completes the restoration of every device first, so invalid device-private
state, or a saved virtio-fs object that OpenVMM cannot reopen, fails the
restore rather than `ResumeVM`.
The readiness endpoint is a process-local orchestration attachment and is not
part of saved state. Each successful restore publishes one event; validation,
attachment, or worker-start failure publishes none. Neither `ResumeVM` nor the
event waits for the devices to start their queues: a queue that fails to start
sets `DEVICE_NEEDS_RESET` on its device instead of failing either, as
[Snapshots](../../../user_guide/openvmm/snapshots.md#restoring-a-snapshot)
describes.

`VMConfig.MICROVM` is numeric value 1 and accepts exactly 1, 2, 4, or 8
processors. RPC construction is currently blockless; role-bearing sandbox
blocks remain CLI-only. Snapshots record microVM ABI value 1 and boot layout
value 1, which identifies the Linux-direct MP-table layout, and restore
refuses a snapshot of any other value.

`VMConfig.cpu_profile` selects the microVM's CPU profile as
[`--cpu-profile`](cli.md) does, with the same values and checks: `auto`, the
default, which an empty value also selects, for the built-in profile of the
host CPU's generation; `host` for a development profile derived from this
host; or a built-in profile ID. A cold boot fails as the command line's does
for a profile that the host cannot boot, such as with
`E_PROFILE_UNSUPPORTED` where the backend cannot present the profile that
`auto` selected. A restore uses the snapshot's profile and accepts only
`auto`, the snapshot's profile ID, or, for a snapshot of a host profile,
`host`; any other value fails with `E_PROFILE_UNKNOWN`. A standard VM rejects
a nonempty `cpu_profile`.

Every upstream `VMConfig` field keeps upstream's protobuf field number. The
fork's `machine_profile` and `cpu_profile` use fields 23 and 24, after
upstream's, so bindings generated from this fork's `vmservice.proto` also
encode upstream's requests.

The API has the same KVM/MSHV/WHP backend, no-block device, artifact integrity,
and security restrictions documented under [`--snapshot-destination`].

[`vmservice.proto`]: https://github.com/microsoft/openvmm/blob/main/openvmm/openvmm_ttrpc_vmservice/src/vmservice.proto
[resource-passing protocol]: https://github.com/microsoft/openvmm/blob/main/openvmm/openvmm_ttrpc_vmservice/src/resource_passing.md
[`--snapshot-destination`]: ./cli.md
