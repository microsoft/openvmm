# virtio-balloon

Virtio-balloon lets a Linux guest relinquish unused RAM backing without changing its physical address layout or NUMA topology.

## Configuration

Attach one balloon at VM creation on a Linux KVM or MSHV host:

```bash
openvmm --kernel path/to/Image --initrd path/to/initrd \
  --memory size=2G,shared=on \
  --virtio-balloon size=128M,bus=pci,deflate_on_oom=on,free_page_reporting=on
```

`--virtio-balloon` without parameters starts with a zero target, PCI attachment, and both optional features disabled. Statistics are always offered. Use `bus=mmio` for virtio-MMIO, or `bus=pcie:<PORT>` for an existing named PCIe port. The port's root complex must not have an IOMMU, even when the port is on a switch. The Linux balloon driver uses guest physical addresses for its queues. VPCI is not supported.

The target is balloon occupancy, not the VM's remaining RAM. It must be 4 KiB aligned, smaller than usable boot RAM, and representable as a 32-bit count of 4 KiB pages. The guest chooses which pages to relinquish. The target, guest-reported actual occupancy, and physical host-memory savings can differ. With `deflate_on_oom=on`, the guest can reduce occupancy without changing the host target.

Shared internally allocated RAM and private anonymous RAM use the existing serialized memory owner. Host NUMA placement and advisory transparent hugepages remain in effect. Discard waits for cached readers, skips pinned pages, and restores pin/cache admission before acknowledging guest requests. Free-page reporting does not change balloon occupancy; reported pages can be reused immediately after acknowledgement.

RAM growth (`max` greater than `size`), existing RAM files including copy-on-write backing, prefetch, explicit hugepages, isolation, VTL2, aliases, and permanent/external memory mappings are unsupported. Private RAM retains its single-mapper restriction. Balloon save/restore is rejected. Live migration and upgrade are not supported.

## Runtime control

In the interactive console:

```text
balloon 256M
balloon
balloon --stats
```

`balloon <SIZE>` accepts a target and notifies the guest; it does not wait for convergence. `balloon` displays cached state. `balloon --stats` also requests an asynchronous statistics refresh and requires an active, negotiated statistics queue. Repeat the query later to observe the new sample. Unsupported guest counters are omitted; `last_update` is UNIX milliseconds, or zero before the first sample. A malformed sample preserves the last valid counters.

Ttrpc clients configure `VMConfig.balloon`, explicitly selecting `TRANSPORT_PCI`, `TRANSPORT_MMIO`, or `TRANSPORT_PCIE` and supplying `pcie_port` only for PCIe. `SetBalloon.target_bytes` changes occupancy; `QueryBalloon.refresh_statistics` optionally requests a sample. Cancellation stops waiting but does not roll back an accepted target. These operations are separate from `ResizeRAM` and do not change the meanings of per-node memory counters.

Reset and reboot preserve the host target and clear guest actual/statistics state. Pause/resume preserves device state. The device is boot-only and cannot be hot-added or removed.
