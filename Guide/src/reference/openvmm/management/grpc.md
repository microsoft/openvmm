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
`state.bin`, and `memory.bin` to the requested directory. The VM must use the
`MemoryConfig.backing_file_path` setting. The currently supported
implementation hard-links that backing file into the snapshot, so after a
successful save the VM is terminal and can't be resumed or reused. Its state
is `Halted` with halt reason `snapshot saved`; `PropertiesVM`, `WaitVM`, and
`Quit` remain available. `TeardownVM`, `CreateVM`, `RestoreVM`, and VM-changing
operations return `FAILED_PRECONDITION`. The management client must send
`Quit` and wait for process exit. Each save generates a unique snapshot ID (a
GUID string) that is stored in
`manifest.bin` and returned in `SaveVMResponse.snapshot_id`.
Cancelling `SaveVM` only stops the caller from waiting; the save may still
complete, so the service becomes terminal before waiting and remains terminal
until `Quit`.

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

## Concurrent operations

The server rejects a VM-changing request that conflicts with one already in
flight, rather than queuing it.

| Operation | Class | While a device or resource change is in flight |
|---|---|---|
| `ModifyResource`, `AddPcieDevice`, `RemovePcieDevice`, `AddVpciDevice`, `RemoveVpciDevice` | Shared | Runs alongside it |
| `PauseVM`, `ResumeVM`, `SaveVM` | Exclusive | Rejected with `ABORTED` |
| `TeardownVM` before Save, `Quit` | Terminal | Cancels it; the change returns `CANCELLED` |

- A rejected request has no side effects, and the server never retries it.
- `PauseVM`, `ResumeVM`, `SaveVM`, and `TeardownVM` complete before the server
  reads its next request, so they never conflict with each other. A request
  sent meanwhile is read only afterwards, and is then admitted or rejected as
  above.
- Cancelling a change stops the server waiting for it. A change the VM has
  already received still completes, or is discarded when the VM stops; if the
  VM is blocked on it (for example, on an unresponsive device backend),
  stopping the VM waits for it.
- A client that cancels or disconnects does not end the operation early. If a
  `SaveVM` client cancels, the save may still be writing the snapshot, so
  the service remains terminal. Device and resource changes and lifecycle
  operations return `FAILED_PRECONDITION`. The client must send `Quit` and
  wait for process exit, even if the VM worker has already stopped.
- Once `SaveVM` commits, the VM operation gate is sealed. This prevents a
  caller from accidentally resuming, mutating, tearing down, or recreating the
  saved VM in the same process.
- `CreateVM`, `RestoreVM`, `WaitVM`, `CapabilitiesVM`, and `PropertiesVM` are
  not gated. `CreateVM` and `RestoreVM` require that no VM exists, so no change
  can be in flight. After a committed or uncertain Save, `CreateVM` and
  `RestoreVM` are rejected with `FAILED_PRECONDITION` until `Quit`.
- Consomme NIC changes (`ModifyResource` `UPDATE` or `REMOVE` of a Consomme
  NIC, including ports, DNS records, and virtual addresses) require a running
  VM and otherwise fail with `FAILED_PRECONDITION`, before the rest of the
  change is validated, because the NIC processes these changes only while the
  VM runs.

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

[`vmservice.proto`]: https://github.com/microsoft/openvmm/blob/main/openvmm/openvmm_ttrpc_vmservice/src/vmservice.proto
[resource-passing protocol]: https://github.com/microsoft/openvmm/blob/main/openvmm/openvmm_ttrpc_vmservice/src/resource_passing.md
