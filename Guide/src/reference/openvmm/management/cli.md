# CLI

```admonish note title="CLI compatibility and reference"
The CLI is not a stable compatibility interface and may change between
releases. This page summarizes OpenVMM's command-line options. The generated
`openvmm --help` output is authoritative for the binary being run, and the
[`Options` rustdoc](https://openvmm.dev/rustdoc/linux/openvmm_entry/struct.Options.html)
describes the source definitions.
```

* `--version`, `-V`: Print the OpenVMM build identity and exit. `-V` prints
  the concise identity. `--version` also prints the upstream product version,
  full Git revision when available, and build target. An ordinary checkout
  reports `MAJOR.MINOR.PATCH+g<SHORT_REVISION>`. This includes an exact
  checkout of an `openvmm-vMAJOR.MINOR.PATCH` release tag. A checkout detected
  with tracked changes appends `.dirty`; staged changes refresh this reliably,
  while an unstaged-only transition may remain cached until another
  build-script input changes. A Git-free source tree reports
  `MAJOR.MINOR.PATCH`. On Windows, the executable's `VERSIONINFO` uses the
  product version as `MAJOR.MINOR.PATCH.0`.
* `--processors <COUNT>`: The number of processors. Defaults to 1.
* `--machine <PROFILE>`: Select the guest-visible machine contract. The
  default is `standard`. `microvm` selects the ACPI-free x86-64 Linux direct
  microVM described below. Native Windows ARM64 also supports the
  profile-owned ARM64 Linux direct-boot variant described at the end of this
  option. The x86-64 variant
  runs on KVM, MSHV, or WHP with exactly 1, 2, 4, or 8 vCPUs. On
  Linux, auto-detection prefers MSHV when `/dev/mshv` is available and falls
  back to KVM:

  ```bash
  openvmm --machine microvm --hypervisor kvm \
    --kernel vmlinux --initrd initramfs.cpio.gz
  openvmm --machine microvm --hypervisor mshv \
    --kernel vmlinux --initrd initramfs.cpio.gz
  openvmm --machine microvm --hypervisor whp \
    --kernel vmlinux --initrd initramfs.cpio.gz
  openvmm --machine microvm --processors 8 --hypervisor whp \
    --kernel vmlinux --initrd initramfs.cpio.gz
  ```

  The kernel must be an uncompressed ELF64 image. The profile owns the base command line
  (`earlycon=xe9 console=hvc0 reboot=t panic=-1`) and switches the primary
  console to `hvc1` when `--virtio-console` is present. The portb console,
  `hvc0`, takes no host input, so an interactive guest console needs
  `--virtio-console console`; without a boot console on the terminal, portb
  writes to stdout, and OpenVMM discards keystrokes until Ctrl-Q opens the
  REPL. It appends
  `nr_cpus=<capacity>` from the validated processor topology. It reserves a 1-GiB
  MMIO gap from 3 to 4 GiB and exposes only PIC/IOAPIC, PIT, a CMOS RTC
  anchored to UTC,
  the microVM portb console, lifecycle ports, and the optional fixed virtio
  devices described below. User arguments cannot override `earlycon=`,
  `console=`, `virtio_mmio.device=`, `virtnet_*=`, or `virtfs_*=`. The
  effective command line, including the tokens that the profile appends after
  the user arguments, must fit in the x86 guest kernel's 2048-byte command-line
  buffer with its terminating NUL, so it holds at most 2047 bytes. OpenVMM
  rejects a longer command line, or one with an embedded NUL, rather than let
  the guest truncate it.

  One virtio-fs slot is exposed at MMIO `0xd0001000`, IRQ 17 and remains
  dormant when neither `--mount` nor `--mount-aggregate` is given; either one
  binds HostFs to it;
  one optional `--virtio-console <BACKEND>` is exposed at MMIO `0xd0002000`,
  IRQ 18 as the boot/log console (`hvc1`); and `--microvm-sandbox-block`
  exposes the fixed `distro` slot at MMIO `0xd0003000`, IRQ 19 and the fixed
  `scratch` slot at MMIO `0xd0006000`, IRQ 22. The windows between them and
  IRQs 20 and 21 stay unassigned. The profile also reserves MMIO `0xd0007000`,
  IRQ 23 for the dedicated control console (`hvc2`), selected by the host-owned
  `nvx_control_tty=hvc2` token. Each virtio-mmio window, `0xd0000000 + n *
  0x1000`, interrupts on its own IOAPIC input, `16 + n`, with active-high edges
  on every backend; the PIC sees none of these inputs, and the ISA IRQs carry
  only the PIT (IRQ 0) and the RTC (IRQ 8). The reserved slot and resource
  identity do not expose a live control endpoint. Both consoles
  remain virtio-console devices from the guest's perspective. Ordinary
  `--virtio-blk` is rejected. All use split rings, and each offers an exact
  feature mask of virtio 1.0 features: the NIC its MAC address; the block
  roles a segment limit, block size, flush, and topology, and `distro`
  read-only; and every device but the NIC indirect descriptors and event-index
  notification suppression. No device offers `VIRTIO_F_ACCESS_PLATFORM`, since
  the microVM has no IOMMU, and no console offers its size. Firmware, ACPI,
  SMBIOS, PCI, VMBus, UARTs, graphics, isolation, nested virtualization, and
  other devices are rejected. Linux discovers contiguous APIC IDs, the IOAPIC,
  and the routing of its 24 inputs from Intel MP 1.4 tables at `0x0` and
  `0x400`; `boot_params` is at
  `0x2000`, the command line starts at `0x20000`, and no ACPI or SMBIOS data is
  exposed. Host-driven save/restore, pulse-save/restore, and worker restart
  remain unavailable.

  `microvm` may also expose a dedicated control virtio-console at MMIO
  `0xd0007000`, IRQ 23. It requires the boot virtio-console, preserves
  `console=hvc1`, and publishes `nvx_control_tty=hvc2`. The profile fixes
  boot-before-control discovery order and rejects user overrides that could
  change it.

  `microvm` uses one socket and one die,
  with one core per vCPU, no SMT, xAPIC mode, and contiguous APIC IDs from 0.
  Guest-requested snapshot capture and new-process restore are available for
  blockless and fixed-block machines on Linux/KVM, Linux/MSHV, and Windows/WHP,
  except for the RAM-backed overlay layout.

  A non-empty `--microvm-sandbox-block` topology must end with the writable
  `scratch` block unless the command line carries exactly one
  `nvx_overlay_upper=ramfs` token. That RAM-backed overlay layout, for a guest
  that keeps its overlay upper in RAM, requires exactly one read-only `distro`
  block and no other block, and it rejects `--snapshot-destination` and
  `--restore-snapshot`. Any other `nvx_overlay_upper` token, including a bare
  or repeated one, is rejected.

  Snapshots record microVM ABI value 1 and boot layout value 1, and restore
  refuses a snapshot of any other value.

  On native ARM64 Windows/WHP, `microvm` accepts an uncompressed ARM64 Linux
  `Image`, with the same 1/2/4/8 processor choices and ordinary initramfs,
  output and device backends. It uses a device tree, GICv3 and the fixed
  platform-control MMIO page instead of MP tables and PIO. The fixed
  topology has no MSI controller; explicit `--gic-msi its` or `v2m` requests
  are rejected instead of being ignored.
  The compatible guest kernel must support that platform channel (`earlycon=nvx-mmio,0xd1000000`,
  platform `hvc0`); an optional boot virtio-console is `hvc1`, and the
  control console remains `hvc2`. Device discovery comes from the device tree,
  not `virtio_mmio.device=` command-line tokens. There is no PL011 dependency.
  The approved 36-bit GPA model permits at most 63 GiB of logical RAM, before
  other layout constraints. ARM snapshot capture/restore is unavailable.
  Complete firmware cache geometry/sharing is not currently described; the
  known upstream Linux cacheinfo metadata warning is not suppressed.
* `--net <IPv4/PREFIX>`: With `--machine microvm`, attach one virtio-net NIC
  at MMIO `0xd0000000`, IRQ 16, on every backend. Prefixes
  `/1` through `/30` are accepted. The first usable subnet address becomes
  the gateway; network, broadcast, and gateway addresses cannot be assigned
  to the guest. Guest and gateway MAC addresses are derived as
  `52:54:00:<second>:<third>:<fourth>` from their IPv4 addresses. Networking
  requires the only supported capability profile, `--network-profile portable`;
  omitting it rejects the command before OpenVMM opens host resources.

  The NIC is dual-stack. Its IPv6 identity embeds the IPv4 identity in the
  unique local prefix `fd00::/96`: `10.0.0.2/24` gives the guest
  `fd00::a00:2/120` and the gateway `fd00::a00:1`. The guest receives it as
  `virtnet_ip6=` and `virtnet_gw6=` beside the IPv4 `virtnet_*` tokens, and
  configures it statically without router discovery. The guest names the IPv4
  gateway as its DNS server through `virtnet_dns=` when the egress policy
  permits DNS to it over TCP or UDP, and otherwise the IPv6 gateway when the
  policy permits DNS to that one.

  ```bash
  openvmm --machine microvm --hypervisor whp \
    --kernel vmlinux --initrd initramfs.cpio.gz \
    --net 10.0.0.2/24 --network-profile portable
  ```

  `portable` uses an in-process Consomme endpoint on Linux/KVM, Linux/MSHV,
  and Windows/WHP. It needs no TAP, root access, driver, or host network
  configuration. `--net-tap` is incompatible and is rejected before any
  endpoint or host resource is created. The gateway provides DNS over UDP and
  TCP, ICMP echo, and outbound TCP/UDP through ordinary host sockets, over IPv4
  and IPv6. The IPv6 gateway answers Neighbor Discovery and echo requests
  itself; ICMPv6 to other destinations is not relayed, and IPv6 destinations
  other than the gateway need IPv6 connectivity on the host. Consomme rejects
  IPv4 fragments deterministically and never relays IPv4-mapped IPv6
  destinations; policy filtering remains before host socket creation. Its
  per-connection TCP buffers start at 16 KiB and
  are bounded at 4 MiB; UDP bindings expire after five minutes; and at most
  256 DNS requests are pending at once. At most 128 TCP, 256 UDP, and 16 ICMP
  guest flows are active at once; excess flows are deterministically rejected
  before a host socket is created.

  `--allow-host <IPv4[/PREFIX]>`, `--block-host <IPv4[/PREFIX]>`, and
  `--allow-endpoint <IPv4:TCP-PORT>` are repeatable, mutually exclusive
  egress modes. Filtering runs before host socket creation. Active policy
  fails closed for malformed packets, non-IPv4 traffic, including all IPv6,
  and IPv4 options.
  Exact endpoint mode also rejects UDP, ICMP, VLAN, fragments, and every TCP
  destination not listed. Endpoint addresses must be usable unicast identities;
  unspecified, current-network, loopback, link-local, multicast, reserved,
  guest-self, subnet-network, and subnet-broadcast addresses are rejected before
  host resources are opened. For each endpoint, ARP may resolve the endpoint
  itself when it is on-link, or the gateway otherwise. Duplicate endpoint
  addresses share one canonical next hop. This layer-2 permission does not relax
  the independent destination, TCP, or port check. No implicit DNS exception is
  added.

  `--network-egress <allow|deny>` and `--network-ingress <allow|deny>` map
  directional network default actions onto the portable profile. Egress defaults
  to `allow`; ingress defaults to `deny`, preserving the profile's existing
  behavior when neither option is present. Egress `deny` without allow rules
  blocks every guest-originated IPv4 and IPv6 frame before Consomme opens a
  host socket. Responses belonging to a guest-initiated flow remain permitted
  when ingress is denied; unsolicited connections toward the guest remain
  unavailable.

  `--network-ingress allow` publishes every TCP and UDP port on which the guest
  listens to the host's private networks, without a port list. OpenVMM
  appends `virtnet_ingress=allow` to the command line, the guest announces its
  listeners to the IPv4 gateway, and Consomme listens on every host address at
  each announced port, relaying only peers whose addresses are not globally
  reachable. Globally reachable peers are refused, and so is the host itself
  unless `--host-loopback allow` admits it. Replies to admitted peers pass
  regardless of the egress policy. Snapshot capture rejects ingress `allow`,
  because its listeners are live host attachments, and so does a restore,
  unless it installs a new policy with `--restore-network-policy`.

  Egress `allow` may accompany `--block-host`; egress `deny` may accompany
  `--allow-host` or `--allow-endpoint`. Contradictory default and rule
  combinations are rejected at the same validation boundary.

  `--network-egress-allow <RULE>` and `--network-egress-deny <RULE>` provide
  the generic L3/L4 policy form. A rule names a `CIDR`, an IPv4 or IPv6
  address with an optional `/PREFIX`, such as `192.0.2.0/24`,
  `2001:db8:1::/64`, or the wildcards `0.0.0.0/0` and `::/0`. A rule is
  `CIDR`, which matches every protocol; `CIDR:tcp` or `CIDR:udp`, which match
  every destination port of one protocol; `CIDR:icmp`, which matches every
  ICMP message, or for an IPv6 network every ICMPv6 message;
  `CIDR:tcp:PORT` / `CIDR:udp:PORT`, which match one TCP or UDP destination
  port, as in `2001:db8:1::/64:tcp:443`; or `CIDR:tcp:FIRST-LAST` /
  `CIDR:udp:FIRST-LAST`, which match the inclusive range of TCP or UDP
  destination ports from `FIRST` through `LAST`. Ports are `1` through
  `65535`, and a range whose `LAST` is below its `FIRST` is rejected. ICMP
  rules take no port. Each rule matches only packets of its own address
  family, while the `--network-egress` default applies to both. These flags
  require an explicit `--network-egress` default, accept at most 256 rules in
  each list,
  and cannot be mixed with the legacy `--allow-host`, `--block-host`, or
  `--allow-endpoint` forms. Deny rules are evaluated before allow rules.
  Address-only rules apply to every protocol, and IPv4 protocol rules apply to
  every fragment of their protocol; policies with a port-specific IPv4 rule
  reject fragmented IPv4 traffic because later fragments do not carry a
  verifiable transport header. IPv6 packets with extension headers, including
  fragments, and IPv6 packets to IPv4-mapped destinations are rejected. The
  guest may resolve the IPv6 gateway with Neighbor Discovery when the policy
  may permit IPv6, and other on-link neighbors as the rules permit them, as for
  ARP. Parsing, canonicalization, and contradictory option checks
  complete before VM resources are opened.

  `--host-loopback <allow|deny>` controls host-local access. Explicit `allow`
  provides generic bidirectional host-loopback connectivity without a port
  list: the guest reaches host loopback through its gateway subject to the
  egress policy, which applies the gateway's rules also at the addresses at
  which Consomme presents host-loopback peers, and every TCP and UDP port on
  which the guest listens is published on host loopback for the host alone.
  Without `--network-ingress allow`, OpenVMM appends
  `virtnet_ingress=host-loopback` to the command line, the guest announces its
  listeners to the IPv4 gateway, and Consomme listens on host IPv4 or IPv6
  loopback at each announced port, never displacing a host listener that
  already holds the port. Replies to the host pass regardless of the egress
  policy. With `--network-ingress allow`, the listeners published to the
  host's private networks admit the host instead. Explicit `allow` requires an
  IPv4 network of `/29` or larger: Consomme presents host peers to the guest
  at addresses of the guest's subnet, which a `/30`, holding only the gateway
  and the guest, cannot spare. OpenVMM rejects explicit `allow` on a `/30`
  before it opens host resources, and at a restore with
  `--restore-network-policy` of a NIC captured on one, before any vCPU runs.
  Snapshot capture rejects explicit `allow`, because its listeners are live
  host attachments, and so does a restore, unless it installs a new policy
  with `--restore-network-policy`.
  Omitting the option preserves the existing guest-gateway-to-host-loopback
  mapping, from the IPv4 gateway to host IPv4 loopback and from the IPv6
  gateway to host IPv6 loopback, without publishing guest ports. The guest
  then reaches every host-loopback listener that its egress policy permits,
  which is why microVM consoles take no TCP endpoint; see `--virtio-console`.
  `deny` blocks general gateway and host-local destinations and rejects every
  `--host-loopback-forward`.

  `--network-proxy <IPv4:TCP-PORT>` preserves one exact proxy endpoint when
  host loopback is denied. The guest-visible address must equal the derived
  IPv4 gateway, and only that TCP port is translated to host loopback. UDP on
  the same port and the IPv6 gateway are not exempt, even with ordinary egress
  allowed. The exception is included in the snapshot policy digest.

  `--host-loopback-forward <tcp|udp:HOST-PORT:GUEST-PORT>` binds one localhost
  port and forwards it into the guest, possibly to another guest port. It
  requires explicit `--host-loopback allow`; duplicate bindings and more than
  64 forwards are rejected before resources are opened. A port that OpenVMM
  cannot bind, such as one that another socket holds, fails the VM's launch
  with the stable code `E_PORT_FORWARD_BIND`, which leads OpenVMM's fatal
  error. Live forwards are process-local attachments: snapshot capture rejects
  them, and so does a restore, unless it installs a new policy with
  `--restore-network-policy`.

  Networked snapshots record the `portable` profile, drain accepted TX and
  endpoint-ready RX at the capture boundary, rewind unused guest RX
  descriptors, and recreate a fresh Consomme endpoint generation on restore.
  Restore of a networked snapshot requires `--network-profile portable` and,
  unless `--restore-network-policy` replaces the complete deny-all of a
  platform snapshot or of a snapshot without a tier, the same active egress
  policy rules. The policy digest binds the
  saved static identity, including the IPv6 identity, and its derived ARP
  next hops, which are reconstructed before vCPUs start. Native
  sockets and NAT flow tables are not serialized. The capture
  protocol does not retain pre-capture endpoint completions; restored guest
  software must establish new host-side flows.
* `--mount <GUEST_TARGET,HOST_PATH[,ro|rw]>`: With `--machine microvm`, attach
  one no-DAX HostFs device at MMIO `0xd0001000`, IRQ 17, with tag `microvm`.
  `--mount` may appear once. The default mode is read-only; `rw` must be
  explicit. The guest target ends at the first comma, and the mode follows
  the last comma, so a host path may contain commas when the mode is given.
  The guest target must be an absolute, non-root Linux path without
  dot, parent, empty, whitespace, backslash, or `=` components.

  ```bash
  openvmm --machine microvm --hypervisor kvm \
    --kernel path/to/vmlinux --initrd path/to/initramfs.cpio.gz \
    --mount /mnt/share,path/to/share,ro
  ```

  The device has one high-priority queue, one request queue, direct-I/O file
  behavior, zero entry and attribute cache lifetimes, and no shared-memory
  window. `--mount` conflicts with `--virtio-fs` and
  `--virtio-fs-shmem`; those standard-machine options cannot select the
  microVM filesystem profile. A read-write attachment accepts guest-created
  symbolic links, stores their targets exactly, and never follows them on the
  host; a read-only attachment rejects them with `EROFS`. On Windows, the
  links are WSL-style reparse points.

  `--mount-aggregate <GUEST_TARGET>` attaches several host directories or
  files to the same device instead, and each repeatable
  `--mount-child <NAME,HOST_PATH[,ro|rw][,file]>` adds one, with its own
  access mode and policy, as the entry `NAME` of the aggregate's read-only
  root: a directory, or, with `file`, a regular host file alone, without
  anything else of its host directory. The host path must be of the kind
  that the flag requests. Only the guest's root user may enter that root.
  A name is 1 to 64 ASCII letters, digits, `.`, `_`, or `-`; the mode and
  the flag follow the last commas, so a host path may contain commas when
  the mode is given.
  Host paths must not equal or contain one another, so a file must not lie
  inside a directory child; on Linux, a bind mount or nested mount that
  reaches the files of another child counts as containing it. A file child
  has no policy paths, and the guest cannot remove or rename it. A rename
  between children fails with `EXDEV`, and so does a hard link, unless its
  destination is read-only, which fails with `EROFS` first. The bootstrap
  tokens add `virtfs_aggregate=1`, and `virtfs_mode` is `rw` when any child
  is. `--mount-aggregate` conflicts with `--mount`, which shares only a
  directory.

  ```bash
  openvmm --machine microvm --hypervisor kvm \
    --kernel path/to/vmlinux --initrd path/to/initramfs.cpio.gz \
    --mount-aggregate /run/shares \
    --mount-child workspace,path/to/workspace,rw \
    --mount-child toolcache,path/to/toolcache,ro \
    --mount-child settings,path/to/settings.json,ro,file
  ```

  `--mount-deny <HOST_PATH>` is repeatable and hides an existing file or
  directory inside an exported root. Paths are canonicalized to
  host-relative policy entries before resources are opened. A relative path
  is relative to the `--mount` root; with `--mount-aggregate`, each path must
  be absolute and applies to the child whose root contains it.
  A root may be denied only when `--mount-allow` paths expose parts of it,
  which leaves the root traverse-only. Other roots,
  paths outside the roots, duplicates, overlaps, symlink/reparse components,
  and nested-mount crossings are rejected. The virtio-fs server blocks the
  denied subtree and its root object identity, so `..`, a second mount of the
  same device, hard-link aliases, symlinks, junctions, and bind-mount aliases
  cannot re-expose it.

  `--mount-allow <HOST_PATH>` is repeatable and exposes an existing file or
  directory inside a `--mount-deny` path again. The hidden directories on the
  way to it become traverse-only: the guest can look them up and list the
  entries that lead to allowed paths, but sees nothing else in them and cannot
  modify them. The nearest denied or allowed path that contains an allowed
  path must be a denied path; a denied path may nest inside an allowed path.

  `--mount-write <HOST_PATH>` is repeatable and limits the guest's writes in a
  read-write share to existing files or directories and everything below
  them. The rest of the share is read-only, and the guest's modifications
  there fail with `EROFS`; a hard link to a read-only file from a writable
  path fails with `EXDEV`. Writable paths must not overlap or be hidden by a
  denied path, and a read-only share rejects them. `--mount-allow` and
  `--mount-write` paths follow the same canonicalization and share
  attribution rules as `--mount-deny`.
  See [virtio-fs](../../devices/virtio/virtio-fs.md#access-policy).

  `--mount-owner <vmm|caller>` selects the host identity of the guest's
  operations. `vmm`, the default, runs them all as OpenVMM. `caller` runs
  each one as its guest caller's UID and GID, without supplementary groups or
  capabilities, and squashes guest UID 0 and GID 0 to the owner of the export
  root, which must not be root. `caller` requires a Linux host. It also
  requires `CAP_SETUID` and `CAP_SETGID` unless every caller has OpenVMM's
  own UID and GID and OpenVMM has no other supplementary groups; an
  operation that cannot run as its caller fails with `EPERM`. The mode applies
  to every `--mount-child`, whose roots, directories or files, must then have
  the same owner.
  See [virtio-fs](../../devices/virtio/virtio-fs.md#host-identity-of-guest-operations).

  Filesystem snapshots contain guest-visible FUSE and queue state, not host
  directory contents or native handles. An active snapshot requires the
  captured `--mount` again, with the exact canonical host path, guest target,
  access mode, denied, allowed, and writable paths, and `--mount-owner` mode;
  the live root and every saved object identity are also revalidated before
  vCPUs start. A snapshot of `--mount-aggregate` requires it again, with the
  same guest target and the same `--mount-child` options, in the same order,
  with the same canonical host paths, kinds, modes, and policy paths.
  A snapshot captured without a filesystem may remain dormant or bind one new
  `--mount` to the slot; a platform snapshot may instead bind a new
  `--mount-aggregate` with its `--mount-child`, `--mount-deny`,
  `--mount-allow`, `--mount-write`, and `--mount-owner` options, which
  OpenVMM validates as it would at a cold boot. Either keeps the slot's device
  and the captured command line, which has no `virtfs_*` token, so the resumed
  guest must learn the guest target from its host and explicitly run
  `mount -t virtiofs microvm <GUEST_TARGET>`, because its cold-boot mount hook
  has already completed.
  See [virtio-fs](../../devices/virtio/virtio-fs.md).
* `--snapshot-destination <DIR>`: Publish a microVM snapshot when the guest
  writes to PMIO port `0x605`. The destination must not exist and its parent
  must already be a directory. OpenVMM automatically creates file-backed RAM
  in that parent when no memory backing file was supplied, delivers the portb
  console output that the guest wrote before its request, quiesces the VM,
  writes and flushes a sibling staging directory, and atomically renames it to
  `DIR`. After a successful commit, the source VM terminates without executing
  the instruction after the snapshot `out`.

  The capture has no deadline, from gating host input at the snapshot boundary
  through the commit: the process that launches OpenVMM bounds it by ending
  OpenVMM, which logs each state unit that has not answered after five seconds.
  If a device fails to stop its host input, OpenVMM resumes host input and the
  guest continues without a snapshot, unless resuming fails too, which ends the
  VM. Delivering portb output waits for a connected peer to read it; output
  that portb has not delivered, because no peer is connected or a write to the
  endpoint failed, is saved in the snapshot and written by the restored VM.
  A request with no configured destination is ignored and the guest
  continues. Capture requires 1, 2, 4, or 8 vCPUs,
  KVM, MSHV, or WHP, and shared file-backed RAM. Sandbox block media must
  be cached regular raw files with nonzero 512-byte-aligned geometry. An
  attached virtio console saves accepted but undelivered input and the offset
  of a partially forwarded guest transmit descriptor. An attached microVM
  virtio-net device saves its static identity, queue progress, drained packet
  ownership, endpoint generation, and policy requirement.
  The fixed microVM virtio-fs slot saves either an explicit dormant state or,
  when attached, its negotiated FUSE policy, namespace and handle identifiers,
  aliases, and directory cookies. The host tree remains external live state.

  `--memory-capacity <SIZE>` opts the snapshot into restore-time memory
  expansion. `SIZE` is an immutable 128-MiB-aligned upper bound, must be at
  least the base `--memory` size, and reserves the complete canonical GPA
  aperture without adding it to the initial Linux direct e820 RAM map or
  `memory.bin`.

  ```bash
  openvmm --machine microvm --hypervisor kvm --memory 128M \
    --kernel vmlinux --initrd initramfs.cpio.gz \
    --snapshot-destination snapshot
  ```

  `/sbin/nvx-snapshot` requests a paired capture by default. When scratch is
  mounted, it freezes the workload cgroup with a bounded wait, syncs, freezes
  the scratch filesystem, and asks OpenVMM to drain queues and atomically
  publish `scratch.img`. `/sbin/nvx-snapshot --fresh-scratch` is for a
  pre-mount boundary and records that restore must supply a fresh scratch,
  or declare it absent with `--restore-absent-scratch`.
* `--microvm-workload-identity <UID:GID>`: Add a fixed non-root numeric
  workload identity to the host-owned microVM command line. UID and GID zero
  are rejected. The guest workload supervisor must resolve both values in the
  workload root before launch and fail closed when either identity is
  unavailable. Workload requests cannot replace this identity. Snapshot
  restore takes the captured identity from the authoritative command line and
  rejects an override.
* `--microvm-lifecycle <one-shot|managed>`: Select the host-owned workload
  lifecycle written into the initial microVM command line. `one-shot` starts
  one workload and expects the guest to terminate the VM when it completes.
  `managed` keeps the guest supervisor resident for multiple sequential
  workload requests and requires a fixed workload identity plus a live,
  authenticated `--microvm-control-console`. Snapshot restore takes the
  captured lifecycle and rejects an override.
* `--microvm-report <PATH>`: Atomically create one bounded local JSON outcome
  report after the microVM controller and worker mesh finish teardown. The
  report contains a schema version, opaque instance ID, backend category,
  workload operation/category and numeric status, network-policy
  applied/rejected state with rule counts, and explicit resource-release
  booleans. Worker join failures produce a `teardown-failure` outcome and a
  nonzero process status.

  The destination must not exist and its parent must be a plain directory.
  Reports never contain commands, environment values, paths, network
  destinations, proxy details, workload output, credentials, or free-form
  errors. OpenVMM writes the file only to the requested local destination and
  does not upload it.
* `--restore-snapshot <DIR>`: Restore a microVM from a committed snapshot.
  The manifest supplies the authoritative RAM size, topology, ABI,
  fixed device inventory, effective kernel command line, source backend, time
  contract, and CPU profile. Kernel, initrd, command-line, ordinary
  `--memory`, processor, device, and topology overrides are not accepted;
  expansion-capable snapshots use only `--restore-memory`. Repeat the
  snapshot's exact `--processors` count; a mismatch is rejected before any VP
  starts. Restore requires the same backend kind as capture.

  When the snapshot contains a virtio console, its attachment policy comes
  from the manifest. OpenVMM recreates listeners, reconnects required clients,
  or requires an inherited replacement before creating the partition. Restore
  fails before any vCPU starts when a required attachment cannot be rebuilt.
  A listener peer may connect after restore; guest transmit descriptors remain
  pending while no peer is connected.

  When the snapshot contains an active virtio-fs attachment, restore requires
  a fresh `--mount`, or `--mount-aggregate` with the same `--mount-child`
  options in the same order. It must reproduce the manifest's exact canonical
  host paths, guest target, and `ro`/`rw` modes while also supplying live
  roots with the same saved identities. A snapshot advertising the dormant
  slot may instead accept one new `--mount`, and a platform snapshot also a
  new `--mount-aggregate`; snapshots without that capability reject additive
  attachment.

  Restore completes the restoration of every device while the VM is stopped,
  before any vCPU starts, even when the VM stays paused: invalid
  device-private state, or a saved virtio-fs object that OpenVMM cannot
  reopen, fails the restore itself rather than a later resume. The resume
  waits for the devices to start their queues before any vCPU runs: a queue
  that fails to start fails the resume, as
  [Snapshots](../../../user_guide/openvmm/snapshots.md#restoring-a-snapshot)
  describes.

  When the snapshot contains virtio-net, restore also requires
  `--network-profile portable`; the snapshot's profile and canonical egress
  policy must match the supplied portable configuration, unless
  `--restore-network-policy` installs a new policy on a platform snapshot or
  a snapshot without a tier.

  For sandbox-block snapshots, restore repeats the read-only `distro`
  `--microvm-sandbox-block` argument. Its role, access, and geometry must
  match the manifest, and a `workload-start` or `instance-checkpoint`
  snapshot, which binds its blocks to a storage generation, also requires that
  generation through `--restore-generation-id`; OpenVMM never reads a block to
  identify it. A platform snapshot has two exceptions: its `distro` layer is
  unbound, and it keeps the captured capacity over an image that may be
  shorter. Such an image must have the
  captured logical and physical block sizes, reads past its end return zeros,
  and OpenVMM never resizes, pads, or writes it; a longer image is rejected.
  A paired snapshot supplies scratch internally from
  a process-private copy of `scratch.img`; passing another scratch is
  rejected. A fresh-scratch snapshot instead requires a writable scratch
  argument with matching geometry, or `--restore-absent-scratch`.

  `--restore-memory <SIZE>` selects the total RAM for this launch. It requires
  an expansion-capable snapshot and a 128-MiB-aligned value from the exact
  captured base through the immutable capacity. Base RAM remains a private
  copy-on-write mapping of `memory.bin`; selected expansion ranges use fresh
  zeroed private backing. Expansion implies the post-restore repair gate.

  Every microVM restore makes the restore packet available on the private
  portb restore channel. The packet carries 64 bytes of fresh entropy, the
  online-VP target, the memory-expansion ranges, the downtime, the TSC rate
  deviation, at a restore that replaces the network policy of a snapshot
  without a tier, the network settings of the restore's policy, and, at a
  platform restore with `--restore-activation-record`, the clone's activation
  record; the guest must consume it and explicitly reseed its RNG.
  [Snapshots](../../../user_guide/openvmm/snapshots.md) documents its format,
  the portb status bits, and the time sample.
  Every microVM portb device also reports generation-ID support in status bit
  5. Writing `0xa6` to the status port and reading 16 bytes from the data port
  returns an opaque ID that is stable for that VM process and may be selected
  repeatedly. OpenVMM creates it before vCPU entry and does not serialize it.
  On restore, it is the first 16 bytes of the restore packet's fresh entropy,
  allowing the guest repair path to update clone identity without additional
  port I/O.

  ```bash
  openvmm --machine microvm --hypervisor kvm \
    --restore-snapshot snapshot
  ```
* `--restore-ready-path <PATH>`: Connect to an existing Unix domain socket on
  Linux or a `//./pipe/...` named pipe on Windows and write exactly
  `OPENVMM_RESTORE_READY_V1\n` once all restored state, required attachments,
  and execution-owned workers are ready, and flush it before releasing a
  restored vCPU. Gated microVM restores flush it while host input is still
  gated: the guest's post-restore repair and its acknowledgement follow the
  event.
  It is valid only with `--restore-snapshot` and is process-local; it is not
  saved in the snapshot. A connection, write, or flush failure aborts startup
  and stops the VM. The peer must accept and read the event while startup is
  in progress; Windows flush completion waits for the named-pipe peer to
  consume the complete frame.
* `--restore-processors <COUNT>`: For an opt-in microVM snapshot, have the
  guest's post-restore repair bring the contiguous VP prefix `0..COUNT-1`
  online. The snapshot's manifest VP count remains immutable capacity and must
  still match `--processors`. The target must be 1, 2, 4, or 8 and satisfy
  `boot-online <= target <= capacity`. This option sets the restore packet's
  online-VP target and implies the post-restore gate. Snapshots without
  activation metadata reject it; platform snapshots opt in as untiered
  snapshots do, with a canonical `maxcpus=` at capture. An
  explicit MSHV restore instantiates and binds only the requested prefix while
  validating the full saved VP inventory; that reduced-prefix process cannot
  be saved again. MSHV restores without this option, and KVM and WHP restores,
  instantiate the full VP capacity.
* `--restore-absent-scratch`: Restore a platform snapshot's fresh scratch
  without a file. OpenVMM attaches the scratch device at the length and block
  sizes that the manifest records. The device stays writable, as the guest
  negotiated it and as the restore contract requires, but has nowhere to keep
  data: reads return zeros, and every write fails with an I/O error, so no
  write is dropped or kept in host memory. Only a platform snapshot's fresh
  scratch may be absent. OpenVMM rejects the option before any vCPU starts
  for a cold boot, for a paired snapshot or one without sandbox blocks, and
  together with a scratch `--microvm-sandbox-block`. A scratch file, when given
  instead, keeps the exact captured length.
* `--restore-network-policy`: Restore the NIC of a platform snapshot, or of a
  snapshot without a tier, with the network policy of this restore's options
  rather than the captured one. The snapshot must be a NIC template: one whose
  NIC was captured with a complete deny-all policy, `--network-egress deny`
  and `--host-loopback deny` without egress rules, `--network-proxy`, or
  ingress. Its guest learned no DNS server and announces no listeners, and its
  endpoint held no flows, listeners, or forwards, so its restores may each
  install their own policy, including `--network-ingress allow`, explicit
  `--host-loopback allow`, and `--host-loopback-forward`. A snapshot without a
  tier may hold a workload that has already run, but under the complete
  deny-all that workload had no connectivity, so nothing in the snapshot
  depends on the policy, and such a restore grants the workload connectivity
  that it never had. OpenVMM validates the policy as at a cold boot, binds it
  to the captured identity, which the NIC keeps, and installs it, with its
  forwards bound, before any vCPU runs; a policy that fails validation, or a
  forward that cannot bind its port (`E_PORT_FORWARD_BIND`), fails the restore.
  A restore that wants no connectivity passes the template's own deny-all. The
  restore cannot readdress the NIC. OpenVMM rejects the option before any vCPU
  starts for a cold boot, for a `workload-start` or `instance-checkpoint`
  snapshot, for a snapshot without a NIC, and for a NIC captured with any
  other policy. The guest keeps its captured command line, so it learns its DNS
  server and whether to announce its listeners after the restore: a platform
  clone from its host, and the guest of a snapshot without a tier from the
  restore packet, which carries them, and whose restore gates host input until
  the guest acknowledges that it applied them.
* `--restore-activation-record <PATH>`: End the restore packet of a platform
  snapshot's clone with the bytes of this file, the clone's activation record,
  which gives the clone the settings of its own launch. The file holds 1 to
  1024 bytes, which OpenVMM reads before any vCPU runs and passes to the guest
  without interpreting them, so they must carry no secret. The restore gates
  host input until the guest acknowledges it, which the guest does once it has
  read the packet. OpenVMM rejects the option before any vCPU starts for a
  cold boot, for a snapshot of another tier or without a tier, and for a file
  that is empty or longer than 1024 bytes.
* `--restore-generation-id <32-HEX-DIGITS>`: State the immutable storage
  generation of this restore's sandbox blocks. A `workload-start` or
  `instance-checkpoint` snapshot binds its read-only layers and paired scratch
  to the generation that its capture recorded, and its restore requires the
  same one: OpenVMM rejects a missing or different generation before it
  materializes scratch or starts a vCPU. A platform snapshot binds no block, so
  its restore checks no generation. OpenVMM rejects the option for a cold boot
  and for a snapshot without sandbox blocks.
* `--restore-gate-timeout-ms <MILLISECONDS>`: Bound microVM guest repair and
  gate acknowledgement after restore. The default is 60000 milliseconds.
* `--cpu-profile <ID>`: Select the microVM's pinned CPU profile, `auto`
  (the default) for the profile of the host's CPU generation, or `host` to
  derive a development profile from this host's backend fingerprint. Where no
  pinned profile serves an Intel or AMD host's CPU, `auto` falls back to that
  host profile and logs a warning at the default log level at every such cold
  boot. The warning starts with `NVX-CPU-PROFILE-FALLBACK:`, names the CPU and
  the host profile with its digest, says what that cold boot's fingerprint
  took, and asks for the CPU's fingerprint
  (`--cpu-fingerprint`) so that a pinned profile can serve it. A CPU of
  another vendor that no pinned profile serves (`E_PROFILE_HOST_UNKNOWN`), or
  a profile of another generation (`E_CPU_GENERATION`), fails before the
  partition is created. On an Intel or AMD host, `auto`'s error names
  `--cpu-profile host` when the backend does not support the pinned profile
  of the host's generation (`E_PROFILE_UNSUPPORTED`), and says that `auto`
  fell back when the host cannot boot the host profile instead. A
  restore uses the snapshot's profile and rejects any
  other; `host` also names a host profile that the snapshot recorded. See
  [Time and CPU compatibility](../../../user_guide/openvmm/snapshots.md#time-and-cpu-compatibility).
  On ARM64/WHP, `auto` selects the latest matching pinned profile, currently
  `qualcomm.oryon-x1.v1` for the Oryon X1 guest model class. If no pinned
  profile matches, it derives a canonical, policy-filtered native host
  profile and logs a warning, as `host` does explicitly. The native-host
  policy currently covers Qualcomm guest-visible CPUs with architectural
  MIDR identification; it does not admit arbitrary vendors or unsupported
  CPU state. Pinned and host profiles use the same support, programming and actual readback
  gates before any processor runs. Neither mode is native passthrough or
  silently drops unavailable requirements. Native PAC is retained; PMU and
  nested virtualization are withheld. SVE, SME and MTE are not supported by
  this policy. The actual counter frequency is a separate time contract,
  not part of the CPU-profile digest. CPUs outside the supported CPU policies
  and providers that cannot enforce the selected contract fail admission.
* `--x-time-abi-verify`: Build the microVM partition and run the time ABI
  checks (CPU profile support, effective CPUID, rates) without starting the
  guest, print one `NVX-TIME-ABI-VERIFY:` line, and exit with status 0 or 1.
  Host qualification uses it; it cannot be combined with snapshot capture or
  restore. On ARM64/WHP, this uses the normal cold-boot inputs and admission
  gates, but exits before running the Linux guest. Its architecture-specific
  report identifies the selected profile and digest, actual counter frequency,
  backend address/feature-bank readbacks and completed effective CPU-register
  checks; it does not report x86 TSC, LAPIC or MSR fields. Missing or failed
  evidence fails verification. This is not a UTC synchronization or clock
  authority check. For cold-boot tests, ARM accepts only
  `--x-time-abi-test-hook host-rate-offset-ppm=<PPM>`, with an integer from
  -10000 to 10000. It skews the test VM's published UTC and matching
  correction, not the host system clock or architectural counter frequency.
  All other ARM hook names are rejected, including zero-valued hooks;
  snapshot capture and restore remain unavailable.
* `--snapshot-tier <TIER>`: Required for snapshot capture with sandbox blocks. Choose
  `platform`, `workload-start`, or `instance-checkpoint`. The first two are
  reusable clone policies; instance checkpoints use single-use resume policy.
  A `platform` capture's kernel command line may hold only the tokens that all
  its clones share: those that OpenVMM writes, `nvx_sandbox=1`, a canonical
  `maxcpus=`, and these guest kernel tuning parameters, each at most once:
  `mitigations=off`, `mitigations=auto`, or `mitigations=auto,nosmt`,
  `no_timer_check`, `quiet`, and `loglevel=0` to `loglevel=7`. Capture and
  every restore refuse any other token.
* `--snapshot-generation-id <32-HEX-DIGITS>`: Supply the immutable storage
  generation of the capture's sandbox blocks. A `workload-start` or
  `instance-checkpoint` capture requires it and records it as the identity of
  every read-only layer and of the paired scratch, instead of reading them; a
  restore must state it again with `--restore-generation-id`. A platform
  capture binds no block and records none. The storage owner must keep the
  generation bound to the exact immutable artifacts supplied at restore.
* `--snapshot-scratch-restore-mode <MODE>`: Record `private-copy`,
  `copy-on-write`, or `direct-claimed` for paired scratch. Private copy is the
  default and may fall back to sparse copying. Copy-on-write is available only
  on Linux, is valid only for workload-start clones, and fails if the
  destination filesystem cannot reflink. Direct-claimed is valid only for
  single-use instance checkpoints: the restore attaches the snapshot's own
  `scratch.img` in place, without copying it or giving it another name, and
  the guest writes it only after the restore's claim.

A committed snapshot contains `manifest.bin`, `state.bin`, `memory.bin`, and
optionally the manifest-declared `scratch.img`. Restore rejects unknown files,
symlinks, malformed or oversized data, length mismatches, a missing or
different storage generation, the `sha256` block identity of earlier releases,
and incompatible machine contracts before starting a vCPU.
`memory.bin` uses a private writable copy-on-write mapping. Paired scratch uses
the materialization policy recorded at capture; clone-policy snapshots never
attach the source artifact writable, while direct attachment requires an
atomic single-use resume claim.

The format embeds no checksums of `state.bin`, `memory.bin`, `scratch.img`, or
the read-only layers, and OpenVMM never reads them to verify their contents.
This format does not detect same-length payload changes,
authenticate, or encrypt a snapshot. Treat all three artifacts as sensitive
guest state and protect the directory with host access controls.
* `--memory <SPEC>`: Configure guest RAM. Defaults to `size=1G`.
  `SPEC` can be a size-only shorthand, such as `--memory 4G`, or a
  comma-separated key/value list:

  ```bash
  --memory size=4G,shared=on,prefetch=off
  ```

  The keys below select the guest RAM **memory backing**. For an explanation
  of shared vs. private memory, prefetch, huge pages, and file-backed RAM —
  and how to choose between them — see
  [Memory Backing](../../architecture/openvmm/memory-backing.md).

  Supported keys:
  * `size=<SIZE>` - guest RAM size. Sizes accept `K`, `M`, `G`, and
    `T` suffixes, optionally followed by `B`.
  * `shared[=on|off]` - use shared file-backed guest RAM. The default is
    `on`; `off` uses private anonymous memory.
  * `prefetch[=on|off]` - pre-populate guest RAM mappings up front.
    Only has an effect under WHP; a no-op on KVM/mshv.
  * `thp[=on|off]` - mark guest RAM (shared or private) as Transparent Huge
    Page eligible. Linux-only, best-effort, and on by default; pass `thp=off` to
    opt out.
  * `hugepages[=on|off]` - allocate guest RAM from explicit large/huge pages
    (Linux hugetlb pages or a Windows `SEC_LARGE_PAGES` section). Requires
    shared memory.
  * `hugepage_size=<SIZE>` - request a specific large-page size, such
    as `2MB` or `1GB`. Requires `hugepages=on`; defaults to 2 MB. On
    Windows only 2 MB is supported.
  * `file=<PATH>` - use an existing file as the guest RAM backing file.
    This is used by snapshots.

  Examples:

  ```bash
  --memory 4G
  --memory size=64GB,hugepages=on,hugepage_size=2MB
  --memory size=4G,file=path/to/memory.bin
  --memory size=4G,thp=off
  ```
* `--force-guest-memory-bounce`: Disable guest-memory locking and backing
  exports, using copying paths where supported. Intended for testing; defaults
  to off. MSHV SNP applies this restriction automatically. This option does not
  provide kernel memory isolation.
* `--restore-snapshot <DIR>`: Restore RAM and device state from a snapshot.
  Pass the same boot and device flags used at save time. Uses
  `<DIR>/memory.bin` and conflicts with explicit memory backing files.
* `--hv`: Exposes Hyper-V enlightenments. VMBus is enabled by default
  when `--hv` is active; pass `--no-vmbus` to suppress VMBus while keeping
  enlightenments.
* `--no-hv`: Boots AArch64 UEFI without exposing Hyper-V enlightenments.
  By default, UEFI exposes the enlightenments. This option requires
  `--no-vmbus`, is not supported for x86_64 UEFI, and conflicts with `--hv`,
  `--vtl2`, `--get`, and `--pcat`.
* `--no-vmbus`: Disables the VMBus server and all VMBus devices, even when
  `--hv` or `--uefi` is active. The guest boots using only standard PCIe
  devices and virtio transports. Incompatible with `--disk`, `--pcat`,
  `--vtl2`, and VMBus serial options.
* `--hypervisor <SPEC>`: Select a specific hypervisor backend, optionally with
  backend-specific parameters. The format is `name` or `name:key=val,key,...`.
  Available backends: `whp` (Windows), `kvm` (Linux), `mshv` (Linux,
  `x86_64` guests only), `hvf` (macOS). When omitted, OpenVMM
  auto-detects the best available backend.

  WHP accepts the following parameters (x86_64 guests only):
  * `user_mode_apic` — use the user-mode APIC emulator instead of WHP's
    in-hypervisor APIC
  * `no_enlightenments` — disable in-hypervisor Hyper-V enlightenment support

  Examples:
  ```bash
  --hypervisor whp
  --hypervisor whp:user_mode_apic
  --hypervisor whp:user_mode_apic,no_enlightenments
  --hypervisor kvm
  ```
* `--cpu-fingerprint <PATH>`: Write a CPU fingerprint of the host for the
  backend selected by `--hypervisor` (or the auto-detected one) to `PATH`, or
  to standard output for `-`, and exit without starting a VM. Backend
  parameters are rejected.

  The fingerprint records the guest CPU surface that the backend supports on
  this host: every CPUID leaf and subleaf, the XSAVE features and layout, the
  feature MSRs, and the processor feature banks. It also records the time
  capabilities (TSC and LAPIC timer rates, invariant TSC, TSC-deadline,
  `TSC_ADJUST`, TSC offset control and scaling, time freezing, and MSR
  interception) and the host CPU, OS, and hypervisor identity. KVM reports its
  surface through `KVM_GET_SUPPORTED_CPUID` and its MSR-based features; MSHV
  and WHP report the CPUID of a transient probe partition that is destroyed
  before OpenVMM exits. No guest runs.

  The output is deterministic, sorted JSON (schema
  `openvmm-cpu-fingerprint/v1`). CPUID fields that depend on the executing
  processor or on the virtual processor state, such as APIC IDs and the
  enabled XSAVE size, are normalized. `surface_digest` is the SHA-256 of the
  guest CPU surface, so hosts that offer guests the same CPU share it, and
  `digest` covers the whole document.

  OpenVMM then checks the fingerprint against the pinned CPU profile of the
  host's generation (the pinned profile that `--cpu-profile auto` selects;
  the check never falls back to a host profile) and prints one line to
  standard error, for example:

  ```text
  NVX-CPU-PROFILE: status=pass backend=kvm generation=icelake-sp profile=intel.icelake-sp.v1 profile_digest=sha256:… surface_digest=sha256:… host_invariant_tsc=yes
  ```

  If no pinned profile serves the host, or the backend does not support every
  feature, limit, XSAVE layout, and MSR value of the profile, the line has
  `status=fail`, `code`, and `detail`, and OpenVMM exits with status 1 and the
  same code (`E_PROFILE_HOST_UNKNOWN` or `E_PROFILE_UNSUPPORTED`). On MSHV and
  WHP, which present the hypervisor's own guest view at every CPUID entry that
  the profile does not list, a partition that reads non-zero at such an entry
  fails with `E_CPU_UNLISTED`, so that no such entry carries host data; the
  identity range `0x40000000` to `0x4fffffff` and the topology leaves `0xb`
  and `0x1f` are exempt. Both read VP 0 of a second probe partition
  configured from the profile, as a cold boot configures its partition, at
  the host's CPUID entries outside the profile, rather than the
  fingerprint's probe partition, which enables every feature the backend
  offers, such as the XSAVE components of CET, which no profile enables. KVM
  installs the profile as the guest's whole CPUID table and answers every
  other entry from it (zero, or the architecture's out-of-range and topology
  results), so the check does not apply. The fingerprint is still written, so
  hosts of new generations can be fingerprinted to derive their profiles: the
  warning of `--cpu-profile auto`'s fallback asks for it.

  ```bash
  openvmm --hypervisor kvm --cpu-fingerprint host.json
  openvmm --hypervisor whp --cpu-fingerprint -
  ```
* `--isolation <MODE>`: Enable a confidential or isolated VM mode.
  Supported modes include `vbs` and, for `x86_64` guests on KVM or MSHV,
  `snp`.

  SNP support is currently limited to Linux direct boot and is intended for
  bring-up. It supports either loader-based kernel/initrd boot or an SNP IGVM
  selected with `--igvm firmware=<FILE>,personality=linux-direct`.
  MSHV SNP can expose Hyper-V
  enlightenments with `--hv --no-vmbus`; VMBus devices remain unsupported.
  KVM SNP does not support Hyper-V enlightenments.
  The IGVM must use VTL0, no shared GPA boundary, and no relocation metadata.

  For SNP Linux-direct IGVM images, see
  [SEV-SNP IGVM Boot](../../devices/firmware/linux_direct.md#sev-snp-igvm-boot).

  SNP does not support UEFI, VTL2, or hugetlb-backed memory. In addition to
  the minimal emulated chipset and serial console, optional devices are
  limited to virtio devices attached through PCIe.

  A minimal MSHV IGVM invocation is:

  ```bash
  openvmm --hypervisor mshv --isolation snp \
    --igvm firmware=path/to/snp-linux-direct.bin,personality=linux-direct \
    --com1 console \
    --hv --no-vmbus -m 160MB -p 1
  ```
* `--snp-restricted-injection`: Enable restricted interrupt injection in the
  MSHV partition and loader-generated SNP VMSA. This is only supported on mshv
  today.
* `--hypervisor mshv:snp_disable_cpuid_offload=true`: Disable MSHV handling of
  SNP GHCB CPUID requests so they are forwarded to OpenVMM. The default is
  offloading enabled. This diagnostic parameter is meaningful only with
  `--isolation snp`.
* `--nested-virt`: Expose hardware virtualization (VMX/SVM) to the guest so it
  can run its own hypervisor (Hyper-V, KVM, etc.). Only supported on `x86_64`,
  and only by backends that support nested virtualization (currently WHP,
  KVM, and MSHV); requesting it with a backend that does not support it fails
  early.
  The host must expose virtualization extensions to the VM running OpenVMM.
  When enabled, a guest may detect nested virtualization and turn on features
  such as Virtual Secure Mode (VSM), which can hurt performance and interfere
  with VMBus devices; nested virt cannot currently be combined with
  `--hv`/VMBus or
  `--hypervisor whp:user_mode_apic`.
* `--uefi [OPTIONS]`: Boot using `mu_msvm` UEFI. Options are comma-separated:
  * `firmware=<FILE>`: Path to the UEFI firmware file (`MSVM.fd`). If omitted, the default is read from `OPENVMM_UEFI_FIRMWARE`, then from `X86_64_OPENVMM_UEFI_FIRMWARE` or `AARCH64_OPENVMM_UEFI_FIRMWARE`.
  * `debug`: Enable UEFI debugging on COM1.
  * `enable_memory_protections`: Enable UEFI memory protections.
  * `force_dma_bounce`: Force UEFI to bounce-buffer all DMA traffic.
  * `force_firmware_version`: Continue when a present version record is malformed or declares an incompatible interface version. A missing record only produces a warning.
  * `disable_frontpage`: Shut down instead of showing the UEFI front page.
  * `console=<default|com1|com2|none>`: Select the UEFI console.
  * `diagnostics=<default|info|full>`: Select the EFI diagnostics log level.
  * `default_boot_always_attempt`: Attempt the default boot path even if configured boot entries exist and fail.

  With IGVM `personality=openhcl`, `--uefi` configures the UEFI firmware
  that OpenHCL loads into VTL0. All options except `firmware` and
  `force_firmware_version` are supported in this mode. Those options apply
  only when OpenVMM loads an external firmware image and are rejected with
  `--igvm`. Explicit non-VTL2 IGVM personalities do not accept `--uefi`.

  The previous standalone UEFI options remain accepted but are deprecated.
* `--pcat`: Boot using the Microsoft Hyper-V PCAT BIOS
* `--igvm <OPTIONS>`: Boot from an IGVM file. Options are comma-separated:
  * `firmware=<FILE>`: Path to the IGVM file.
  * `personality=<openhcl|uefi|linux-direct>`: Select the chipset and device
    shape for the IGVM boot.

  Both options are required; neither has a default. For example:

  ```bash
  openvmm --hv --vtl2 \
    --igvm firmware=path/to/openhcl.igvm,personality=openhcl
  ```

  The personality does not select the isolation platform. Use `--isolation`
  separately when required by the IGVM.

  The `uefi` personality uses the Gen2 device shape, but firmware is loaded
  from the IGVM. It does not select the normal external-UEFI load path. The
  `linux-direct` personality enables Hyper-V enlightenments only when `--hv`
  is also specified. The UEFI personality requires Hyper-V enlightenments and
  fails explicitly on backend and isolation combinations that cannot provide
  them.

  The `openhcl` personality hosts the OpenHCL paravisor in VTL2 and requires
  explicit `--hv --vtl2`. OpenHCL loads the VTL0 firmware; OpenVMM does not
  add a host UEFI device. You can pass `--uefi` settings for the firmware
  loaded by OpenHCL.

  On x86, the IGVM device tree describes only some COM ports. See
  [Device Tree](../../architecture/openvmm/device-tree.md).
* `--tpm [VERSION]`: Add a vTPM device. Supported versions are `138` and
  `185`; a bare `--tpm` uses version `185`. The dotted forms `1.38` and `1.85`
  are also accepted.
* `--vmbus-scsi id=<name>[,sub_channels=<N>][,vtl2]`: Creates a
  named VMBus SCSI controller. Use with `--disk ...,on=<name>` to
  attach disks.
* `--disk file:<DISK>,on=<name>`: Attaches a disk to the named
  controller. The `DISK` argument can be:
  * A flat binary disk image
  * A fixed VHD1 file with a `.vhd` extension on any supported host
  * A dynamic or differencing VHD1 file with a `.vhd` extension on Windows
  * A VHDX file with a `.vhdx` extension

  On Linux, raw files and block devices use the `disk_blockdevice` backend
  (io_uring-based async I/O) by default. Append `;direct` to the path to
  bypass the OS page cache, e.g. `--disk file:/dev/sdb;direct,on=scsi0`.
  OpenVMM selects VHD handling from the file extension. Fixed VHD1 disks
  require the default cached I/O mode on every host. VHDX disks also require
  cached I/O on Linux.
* `--numa <PARAMS>`: Configure a guest NUMA node (repeatable, one per
  node). Mutually exclusive with `--memory`. Each `--numa` specifies one
  guest NUMA node with its own memory backing and optional VP assignment.

  Supported keys (in addition to all `--memory` keys except `file`):
  * `host_numa_node=<N>` - bind memory allocation to host NUMA node N
  * `vps=<LIST>` - explicit VP indices for this node. Uses bracket syntax
    with comma-separated indices and dash ranges: `vps=[0,1]`,
    `vps=[0-3]`, `vps=[0,1,4-5]`. When omitted, VPs are assigned by
    round-robin sockets across nodes. An empty list, `vps=[]`, declares a
    CPU-less node (e.g. a generic-initiator target); unlike a non-empty
    list, it may be combined with nodes that omit `vps`.

  Examples:

  ```bash
  --numa size=2G --numa size=2G
  --numa size=2G,host_numa_node=0 --numa size=2G,host_numa_node=1
  --numa size=2G,hugepages=on,vps=[0,1] --numa size=2G,vps=[2,3]
  --numa size=2G,vps=[0-3] --numa size=2G,vps=[4-7]
  ```

  See [NUMA Topology](../../architecture/openvmm/numa.md) for details.

* `--numa-distance <SRC:DST:DIST>`: Specify inter-node NUMA distance
  (repeatable). `SRC` and `DST` are 0-based node indices, `DIST` is
  10–255 (10 = local, 255 = unreachable). Each direction must be specified
  explicitly.

  ```bash
  --numa-distance 0:1:30 --numa-distance 1:0:30
  ```

* `--private-memory`, `--prefetch`, `--thp`, and
  `--memory-backing-file <PATH>`: Deprecated aliases for `--memory`
  parameters. Prefer `shared=off`, `prefetch=on`, `thp=on`, and
  `file=<PATH>`.
* `--smbios <PARAMS>`: Override the SMBIOS (DMI) identity reported to the
  guest (repeatable), using `type=N,key=value[,key=value...]`.
  Type 0 supports `vendor`, `version`, `date`, and `release`; Type 1 supports
  `manufacturer`, `product`, `version`, `serial`, `uuid`, `sku`, and `family`.
  Use `uuid=random` to generate a per-VM system UUID.

  OpenVMM Linux direct boot supports both types. OpenHCL Linux direct and UEFI
  support Type 1 only. PCAT supports only Type 1 `serial` and `uuid`.
  Unsupported fields are rejected.

  ```bash
  --smbios type=1,manufacturer=Contoso,product="Virtual Machine"
  ```
* `--pidfile <PATH>`: Write the process ID to the specified file on startup,
  and remove it on clean exit. If the process is killed with `SIGKILL` or
  crashes, the pidfile is not removed — consumers should verify the PID is
  still alive. No file locking is performed; concurrent launches with the same
  pidfile path will overwrite each other. Not written for short-lived utility
  modes such as `--write-saved-state-proto`.
* `--nic`: Exposes a NIC using the Consomme user-mode NAT.
* `--gfx`: Enable a graphical console over VNC (see below)
* `--vnc-port <PORT>`: VNC server port (default: 5900)
* `--vnc-listen <ADDRESS>`: VNC server bind address (default: `127.0.0.1`).
  Use `0.0.0.0` for all IPv4 interfaces, or `::` for dual-stack IPv4+IPv6.
* `--vnc-max-clients <COUNT>`: Maximum concurrent VNC clients (default: 16).
  Each client uses ~8MB for framebuffer buffers.
* `--vnc-evict-oldest`: When the client limit is reached, disconnect the oldest
  client instead of rejecting the new connection. Useful for admin takeover.
* `--virtio-9p`: Expose a virtio 9p file system. Uses the format `tag,root_path`, e.g. `myfs,C:\\`.
  The file system can be mounted in a Linux guest using `mount -t 9p  -o trans=virtio tag /mnt/point`.
  You can specify this argument multiple times to create multiple file systems.
* `--virtio-fs`: Expose a virtio-fs file system. The format is the same as `--virtio-9p`. The
  file system can be mounted in a Linux guest using `mount -t virtiofs tag /mnt/point`.
  You can specify this argument multiple times to create multiple file systems.
* `--virtio-fs-bus <BUS>`: Select the bus for `--virtio-fs` and
  `--virtio-fs-shmem` devices. Accepted values are `auto`, `mmio`, `pci`,
  `pcie:PORT`, and `vpci`. Defaults to `auto`. A `pcie_port` prefix on either
  device option overrides this setting. Each PCIe port may be assigned to only
  one device, whether selected by `pcie:PORT` or a `pcie_port` prefix.
* `--virtio-rng`: Add a virtio entropy (RNG) device, exposing `/dev/hwrng` in the Linux guest.
  The guest kernel must have `CONFIG_HW_RANDOM_VIRTIO` enabled.
* `--virtio-rng-bus <BUS>`: Select the bus for the virtio-rng device. Accepted
  values are `auto`, `mmio`, `pci`, `pcie:PORT`, and `vpci`. Defaults to
  `auto`. `--virtio-rng-pcie-port` overrides this option.
* `--virtio-rtc [bus=BUS]`: Add a Virtio 1.4 RTC device with one read-only
  `UTC_SMEARED` clock backed by host wall time. Readings use nanosecond
  units; cross-timestamping and alarms are not supported. The guest needs a
  Virtio RTC driver. The optional `bus` accepts `auto`, `mmio`, `pci`,
  `pcie:PORT`, or `vpci`; bare `--virtio-rtc` uses `auto`. No device is added
  unless the option is supplied. For example, use
  `--virtio-rtc bus=pcie:rp0` to attach it to the named PCIe port `rp0`.
* `--virtio-vsock-path <PATH>`: Add a virtio-vsock device using the OpenVMM
  hybrid Unix socket relay.
* `--virtio-vsock-bus <mmio|pci|pcie[:PORT]>`: Select the bus for a
  virtio-vsock device created by `--virtio-vsock-path` or
  `--virtio-vsock-vhost-cid`. When omitted, OpenVMM selects the bus
  automatically. The `pcie` value uses the root port named `vsock`. Use
  `pcie:PORT` to select another root port.
* `--virtio-vsock-vhost-cid <CID>`: Add a virtio-vsock device backed by the
  Linux kernel's `vhost_vsock` implementation. This makes the guest reachable
  from host applications through `AF_VSOCK` at `CID`, which must be between 3
  and 4294967294 (CIDs 0-2 are reserved for the hypervisor, loopback, and host,
  respectively, and u32::MAX is the ANY wildcard). This option requires
  `/dev/vhost-vsock`, the `vhost_vsock` kernel module, and shared file-backed
  guest RAM (the default memory backing). It uses identity-mapped DMA and
  does not support a non-identity virtual IOMMU. It conflicts with
  `--virtio-vsock-path`.
* `--vhost-user <SOCKET_PATH>,type=<TYPE>[,tag=<NAME>][,num_queues=<N>][,queue_size=<N>][,pcie_port=<PORT>]`: Attach a
  vhost-user device backed by an external process over a Unix socket (Linux
  only). The backend process must already be listening on `SOCKET_PATH`.
  Supported `type` values: `blk`, `fs`. For `type=fs`, `tag=<NAME>` is required
  and specifies the mount tag exposed to the guest (max 36 bytes).
  `num_queues` and `queue_size` control the queue layout (defaults: blk
  num_queues=1/queue_size=128, fs num_queues=1/queue_size=1024).
  Alternatively, use `device_id=<N>` instead of `type=` to specify the numeric
  virtio device ID directly, with `queue_sizes=[N,N,N]` for per-queue sizes.
  Examples:
  ```sh
  --vhost-user /tmp/vhost-blk.sock,type=blk
  --vhost-user /tmp/vhost-blk.sock,type=blk,num_queues=4,queue_size=512
  --vhost-user /tmp/vhost-blk.sock,type=blk,pcie_port=rp0
  --vhost-user /tmp/virtiofsd.sock,type=fs,tag=myfs
  --vhost-user /tmp/virtiofsd.sock,type=fs,tag=myfs,num_queues=2,queue_size=1024
  --vhost-user /tmp/vhost.sock,device_id=26,queue_sizes=[256,256]
  ```

Serial devices can be configured to appear as different devices inside the guest:

* `--com1/com2 <BACKEND>`: Configure a COM port serial device.
* `--com1 debugger-mode:<BACKEND>`: Prefix any COM port binding with
  `debugger-mode:` to run that port in debugger mode for WinDbg kernel
  debugging over serial (KD), e.g. `--com1 debugger-mode:listen=<PATH>` or
  `--com1 debugger-mode:listen=tcp:<IP>:<PORT>`. In this mode OpenVMM keeps that
  port's backend drained and may drop bytes instead of applying backpressure, so
  the KD transport does not deadlock across guest resets or reboots; KD recovers
  dropped bytes with its own retransmission. Debugger mode is chosen
  independently per COM port, so one port can talk to WinDbg while another
  behaves normally.
* `--virtio-console <BACKEND>`: Expose a virtio console device. It normally
  appears as `/dev/hvc0`. Under `--machine microvm`, it occupies fixed MMIO
  `0xd0002000`, IRQ 18, and is selected as `/dev/hvc1`; the raw portb path
  remains available as `hvc0` for early output and failure reports, and takes
  no host input.

  A microVM accepts these explicit attachment policies:

  * `listen=PATH`: save the canonical endpoint and recreate the optional
    listener on restore. Unix sockets must be beside the snapshot directory.
    Windows pipes use the `//./pipe/openvmm-microvm-<NAME>` namespace. A
    restore caller can resupply `--virtio-console listen=<FRESH-ENDPOINT>` with
    `--restore-snapshot` to replace the saved listener identity while
    preserving the attachment contract. Omitting the option recreates the
    saved listener endpoint.
  * `connect=PATH`: require a client connection before vCPUs start. Cold boot
    and restore use a five-second timeout. The restore command must explicitly
    resupply the matching client attachment.
  * `console`: require the restore caller to supply the same inherited terminal
    attachment. Portb recovery output moves to stderr while the terminal is
    attached to `hvc1`. A guest-requested exit writes the boot console output
    that the device accepted before OpenVMM exits.
  * `none`: keep the device present and explicitly discard guest TX while
    disconnected. A restore caller can supply
    `--virtio-console listen=<FRESH-ENDPOINT>`, a Unix socket beside the
    snapshot directory or a `//./pipe/openvmm-microvm-<NAME>` pipe, to read the
    restored guest's console. The listener keeps discarding guest TX while no
    client is connected, so the guest never waits for a client. A restore
    refuses every other replacement of a disconnected console.

  A microVM refuses TCP endpoints, `listen=tcp:IP:PORT` and
  `connect=tcp:IP:PORT`, and a snapshot whose boot console has one. Unless
  `--host-loopback deny` is given, a guest's gateway maps the guest's TCP flows
  onto host loopback, so any guest on the host whose egress policy permits the
  port could connect to a loopback TCP listener, its own console's or another
  VM's, or to the listener that a client endpoint connects to. The boot console
  does not authenticate its client, so such a guest would drive the console.

  A generic byte stream guarantees no replay up to OpenVMM's backend write
  boundary; it cannot prove that the remote application consumed bytes without
  its own acknowledgment protocol.

* `--microvm-control-console <BACKEND>`: With `--machine microvm`, expose a
  second independent single-port virtio console at fixed MMIO `0xd0007000`, IRQ
  23. `--virtio-console` is required on a fresh boot and remains the only kernel
  console. The control device normally appears as the profile-owned
  `nvx_control_tty=hvc2`.

  On Linux, the only live backend is `listen=PATH`, and PATH is always an
  AF_UNIX socket. Its parent must already be an owned, non-symlink directory
  with mode `0700`; OpenVMM exclusively binds the socket, sets and verifies
  mode `0600`, and verifies `SO_PEERCRED` before accepting the protocol
  attachment.

  On Windows, `listen=//./pipe/openvmm-microvm-<NAME>` creates one byte-mode
  named pipe with a protected DACL granting access only to LocalSystem and the
  OpenVMM process user. OpenVMM obtains the connecting process ID from the pipe,
  resolves its token user SID, and requires it to match the OpenVMM process
  user before capability authentication. TCP, client-connect, terminal, file,
  stdout/stderr, and inherited control backends are rejected on every platform.

  A live endpoint also requires the hidden launcher option
  `--microvm-control-auth-stdin`. The launcher must attach a prepared readable
  one-way pipe to standard input, containing exactly 32 random capability
  bytes, and close every writer before starting OpenVMM. OpenVMM safely
  duplicates stdin into an owned file, performs one bounded nonblocking read
  through EOF, and closes the duplicate. An all-zero capability is rejected.
  Standard input remains at EOF and is reserved for authentication: the stdin
  REPL is disabled, the boot console must use a socket or `none`, and portb
  recovery output goes to stderr. This option cannot be combined with the
  management RPC server, console relay, or `--paused`. Capability
  bytes must never appear in arguments, environment variables, endpoint names,
  logs, snapshots, or attachment identities. The first host record must prove
  that capability. Peer identity is checked first. Authentication must complete
  within `--microvm-control-auth-timeout-ms` (default 5000, range 1 to 60000).
  The timeout counts only while OpenVMM reads host input: while a snapshot
  boundary or a gated microVM restore holds host input, it is suspended, and
  it starts over when the input is released.
  A stalled or failed authentication attempt closes the connection without a
  protocol Error record and without changing the broker epoch.

  The outer protocol uses byte-counted guest receive credits so host DATA is
  backpressured before the guest's bounded ingress storage is exhausted. See
  [Control-session Protocol](./control_session_protocol.md).

  `none` does not consume stdin and rejects `--microvm-control-auth-stdin`.
  OpenVMM generates an unreachable random capability so disconnected process
  tests remain supported.

  The numeric `--microvm-control-auth-handle` interface is not supported.
  Launchers must explicitly select the stdin contract; there is no fallback
  to an unauthenticated endpoint.

  Boot and control endpoints must be distinct. Snapshot capture records only
  the separate `console:microvm-control0` endpoint and broker-authenticated
  reconnect policy. It never records a capability or UID/SID. Restore validates
  the saved endpoint contract, requires a fresh launcher-provided capability
  for a live endpoint, and generates a fresh VMM instance ID; saved credentials
  and stale capabilities are never reused. Restore callers resupply
  `--microvm-control-console listen=<FRESH-ENDPOINT>` together with
  `--microvm-control-auth-stdin`; the endpoint may change, but the saved stable
  attachment ID, attachment kind, backend kind, reconnect policy, required
  flag, length, and timeout remain exact.

  Restore snapshots containing this device through the CLI. The OpenVMM
  management RPC does not expose control-console restore attachments and
  rejects these snapshots explicitly.

The `BACKEND` argument is the same for all serial devices:

  * `none`: No serial backend is configured. Depending on the chipset, the
      serial device is either omitted or present with a disconnected backend.
  * `null`: A connected serial backend accepts and discards all output and
      never provides input.
  * `console`: Serial input is read and output is written to the console.
  * `stderr`: Serial output is written to stderr.
  * `listen=PATH`: A named pipe (on Windows) or Unix socket (on Linux) is set
      up to listen on the given path. Serial input and output is relayed to this
      pipe/socket.
  * `listen=tcp:IP:PORT`: As with `listen=PATH`, but listen for TCP
      connections on the given IP address and port. A microVM's consoles
      refuse it and `connect=tcp:IP:PORT`; see `--virtio-console`.
  * `connect=PATH`: Connect to an existing named pipe or Unix socket.
  * `connect=tcp:IP:PORT`: Connect to an existing TCP listener.

## Guest power events

By default OpenVMM keeps running when the guest powers itself off, hibernates,
or triple-faults: the virtual processors stop, but the VMM process stays up so
you can inspect the VM or restart it from the
[interactive console](./interactive_console.md). A guest-requested reset reboots
the VM in place, as does a guest watchdog timeout when `--guest-watchdog` is
enabled.

Four flags override what happens on each guest power event, so a supervising
process can treat the OpenVMM process lifetime as the VM lifetime. Each takes a
`reset` (reboot in place), `halt` (stop the processors but keep the VMM process,
as above), or `exit` (exit the VMM process) action. The `exit` action may carry a
status code as `exit:<code>` (0-255); a bare `exit` uses 0:

* `--guest-reset-action <reset|halt|exit[:<code>]>` (default `reset`): the guest requested
  a reset.
* `--guest-shutdown-action <reset|halt|exit[:<code>]>` (default `halt`): the guest powered
  off or hibernated.
* `--guest-crash-action <reset|halt|exit[:<code>]>` (default `halt`): the guest
  triple-faulted. The fault registers are written to the trace log.
* `--guest-watchdog-action <reset|halt|exit[:<code>]>` (default `reset`): the guest
  watchdog timer expired without being petted (requires `--guest-watchdog`).

A bare `exit` exits with status 0; `exit:<code>` exits with that code instead, so
a supervisor can tell the exit reasons apart.

For microVMs, a process-status shutdown through port `0x604`, or a power event
configured to exit, drains previously accepted portb console output before the
process exits. This includes the host stdout/stderr relay, not just the device's
transmit buffer. When `--virtio-console console` attaches the boot console to
the terminal, the drain also writes the boot console output that the device
accepted before the shutdown, which the host relay has yet to write to stdout.
Draining is bounded to five seconds; an output error or timeout
is reported as a failure rather than a successful exit with truncated output.
In RPC-server mode, a drain failure also fails pending `WaitVm` requests and
terminates the server with an error instead of leaving it uninitialized.
A guest-requested snapshot capture instead flushes accepted portb output to its
endpoint, and the boot console's terminal output, before quiescing, without
closing them because the capture can still roll back; see
`--snapshot-destination`.

* `--crash-dump-path <PATH>`: when the guest triple-faults, write a
  WinDbg-compatible `.vmrs` dump of the VM's processor state and guest memory to
  `PATH` before the `--guest-crash-action` is applied (see
  [VM Memory Dumps](../../../user_guide/openvmm/vm_memory_dumps.md)). This is a
  host-side, whole-VM dump, distinct from `--openhcl-dump-path` (OpenHCL's
  in-guest crash dump device driven by the guest OS).

The `--uefi disable_frontpage` option powers the VM off instead of showing the
firmware frontpage when there is no bootable device. Combined with
`--guest-shutdown-action exit`, a guest with no boot device exits the VMM.

## PCIe Device Support

OpenVMM can emulate a PCI Express topology using `--pcie-root-complex` and
`--pcie-root-port`. Devices that support the `pcie_port=` option can be
attached to a root port to appear as PCIe devices in the guest.

### Setting up a PCIe topology

```sh
# Create a root complex and root port
--pcie-root-complex rc0 --pcie-root-port rc0:rp0
```

`--pcie-root-complex` accepts optional comma-separated options after the root
complex name:

```sh
--pcie-root-complex rc0,segment=0,start_bus=0,end_bus=255
```

- `segment=<N>`: PCIe segment number for the root complex.
- `start_bus=<N>` and `end_bus=<N>`: inclusive bus range assigned to that
  root complex.
- `low_mmio=<SIZE>` and `high_mmio=<SIZE>`: low/high MMIO window sizes.
- `low_mmio_base=<ADDR>` and `high_mmio_base=<ADDR>`: pin the low/high
  MMIO window to a fixed base address instead of letting the VM topology
  allocate it dynamically. Used with `preserve_bars` for P2P DMA.
- `preserve_bars`: treat non-zero BAR values found during PCI probing as
  pinned addresses (GPA = HPA). Required for peer-to-peer DMA between
  VFIO passthrough devices without ATS.
- `hdm=<SIZE>`: CXL HDM decoder MMIO window size (CFMWS window). Default
  is `1G`.
- `hdm_window_restrictions=<MASK>`: CFMWS window restrictions bitmask
  (`u16`, decimal or `0x`-prefixed hex). Default is `0x1`
  (`DEVICE_COHERENT`, bit 0 set).
  Defined bits:
  0: device coherent
  1: host-only coherent
  2: volatile
  3: persistent
  4: fixed device configuration
  5: BI
  Bits 15:6 are reserved and rejected.
- `node=<N>`: NUMA node affinity for this root complex. The guest sees
  this via the ACPI `_PXM` object. When omitted, no `_PXM` is emitted
  and the guest uses its default allocation policy.

By default, PCIe ECAM is placed above 4 GiB to preserve low MMIO space for
device BARs. Use `--pcie-ecam-below-4gb` to place every PCI segment's ECAM in
32-bit MMIO instead. This compatibility workaround is intended for direct-boot
guest kernels that cannot discover high ECAM without firmware interfaces
available during a conventional boot. The flag defaults to off and requires
`--pcie-root-complex`.

### Root port and switch options

`--pcie-root-port` accepts optional comma-separated options after the port
name:

```sh
--pcie-root-port rc0:rp0,hotplug,acs=0x005f,cxl
```

- `addr=<dev>[.<fn>]`: places the root port at a fixed device/function on
  its bus. `dev` is 0-31 and the optional `fn` is 0-7 (both decimal or
  `0x`-prefixed hex). When omitted, the port is assigned the lowest
  available devfn. Ports are assigned in order, so an explicit `addr` that
  collides with an already-assigned port is an error.
- `hotplug`: enables hotplug support for that root port.
- `acs=<mask>`: sets the Access Control Services capability mask for the
  root port. The value can be decimal or hexadecimal. Default is `0x005f`.
  Use `acs=0` to disable ACS for a root port.
- `cxl`: marks the root port as CXL-capable.
- `pasid`: advertises support for TLP prefixing (such as for guest PASID
  behind a virtual IOMMU)

`--pcie-switch` accepts optional comma-separated options as well:

```sh
--pcie-switch rp0:switch0,num_downstream_ports=4,acs=0x005f
```

- `num_downstream_ports=<N>`: number of downstream ports for the switch.
- `hotplug`: enables hotplug support on all downstream switch ports.
- `acs=<mask>`: ACS capability mask requested for downstream switch ports.
  The upstream switch port does not expose ACS. Default is `0x005f`.
  Use `acs=0` to disable ACS for switch downstream ports.
- `pasid`: advertises support for TLP prefixing (such as for guest PASID
  behind a virtual IOMMU)

### Generic initiators

A generic initiator is a device that originates memory accesses but has no
CPUs of its own — for example a GPU or accelerator with its own coherent
memory. Declaring one emits an SRAT Generic Initiator Affinity structure that
tells the guest which NUMA node the device belongs to, so the guest can
account for access latency and online the device's memory on the right
proximity domain.

Use `--pcie-generic-initiator` to mark the device directly behind a PCIe port
as a generic initiator for a NUMA node:

```sh
# Create a CPU-less, memory-less NUMA node and a root port, then declare the
# device behind the root port as a generic initiator for that node.
--numa size=2G --numa size=0,vps=[] \
  --pcie-root-complex rc0 --pcie-root-port rc0:rp0 \
  --pcie-generic-initiator port=rp0,node=1
```

- Syntax: `port=<port_name>,node=<node>`.
- `port=<port_name>` may be a root port name or a switch downstream port name
  (e.g. `switch0-downstream-1`); it is resolved against the live topology.
- `node=<node>` is the NUMA node the device is a generic initiator for, and
  should typically be a CPU-less and memory-less node created via `--numa`.


### Attaching devices to PCIe

Several device types support the `pcie_port=<name>` option to attach to a
PCIe root port. The syntax varies slightly between device types:

**Disks** (comma-separated option): `--nvme-pci` + `--disk`, `--virtio-blk`

```sh
--virtio-blk file:/path/to/disk.raw,pcie_port=rp0,serial=DATA-DISK
--nvme-pci id=nvme0,pcie_port=rp0 --disk file:/path/to/disk.raw,on=nvme0
```

The optional `serial` value accepts 1-20 printable ASCII bytes except commas
and brackets. If omitted, OpenVMM uses the disk ID or `openvmm-virtio-blk`.

Native virtio-blk concurrency is opt-in. Each disk accepts `num_queues=<COUNT>`
to select 1-256 request queues. When omitted, `--virtio-blk-queues <COUNT>`
supplies the default (1). `--virtio-blk-io-depth <COUNT>` limits in-flight
requests per queue (default 64). Additional queues require the guest to negotiate
`VIRTIO_BLK_F_MQ`; guests without it use queue 0. Queues use the default shared
executor. These options apply to native `--virtio-blk` disks, not vhost-user
devices.

For example, four queues with the same aggregate 64-request limit per disk
as the default configuration:

```sh
--virtio-blk-queues 4 --virtio-blk-io-depth 16
```

Different disks can override the default independently, including selecting
a single queue:

```sh
--virtio-blk-queues 4 \
  --virtio-blk file:/path/to/boot.raw,num_queues=1 \
  --virtio-blk file:/path/to/data.raw,num_queues=8
```

The in-flight limit is per queue: eight queues at the default depth 64 allow
512 concurrent requests per disk. This limit is separate from the virtqueue
descriptor-ring size.

**CXL test endpoint** (comma-separated option): `--cxl-test`

```sh
--cxl-test mem:1G,pcie_port=rp0
```

`--cxl-test` creates a CXL Type-3 test endpoint with one component-register
BAR.
The `mem:<len>` value sets the emulated HDM size and allocates backing memory.

**NICs** (colon-prefixed): `--net`, `--virtio-net`, `--mana`

```sh
--net mac=00-15-5d-12-12-13:consomme
--virtio-net pcie_port=rp0:tap:tap0  # TAP is Linux-only
--net pcie_port=rp0:consomme
--mana pcie_port=rp0:tap:tap0        # TAP is Linux-only
```

Use `mac=<XX-XX-XX-XX-XX-XX>:` to set the MAC address exposed to the guest.
If it is omitted, OpenVMM generates a random MAC address. This prefix can be
combined with the other NIC prefixes.

**Filesystems and other virtio devices** (colon-prefixed):
`--virtio-fs`, `--virtio-fs-shmem`, `--virtio-9p`, `--virtio-pmem`

```sh
--virtio-fs pcie_port=rp0:myfs,/path/to/share
--virtio-fs-shmem pcie_port=rp0:myfs,/path/to/share
--virtio-9p pcie_port=rp0:myfs,/path/to/share
--virtio-pmem pcie_port=rp0:/path/to/file
```

For `--virtio-rng` and `--virtio-console`, use their separate PCIe port flags:

```sh
--virtio-rng --virtio-rng-pcie-port rp0
--virtio-console console --virtio-console-pcie-port rp0
```

For `--virtio-rtc`, select the named PCIe port in its options:

```sh
--virtio-rtc bus=pcie:rp0
```

**vhost-user devices** (comma-separated option, Linux only): `--vhost-user`

```sh
--vhost-user /tmp/vhost-blk.sock,type=blk,pcie_port=rp0
--vhost-user /tmp/virtiofsd.sock,type=fs,tag=myfs,pcie_port=rp0
```

**VFIO device assignment** (Linux only): `--vfio` (and optional `--iommu`)

```sh
# Legacy VFIO group/container path:
--vfio host=0000:01:00.0,port=rp0

# Modern VFIO cdev + iommufd path (Linux >= 6.6):
--iommu id=iommu0 --vfio host=0000:01:00.0,port=rp0,iommu=iommu0

# Pin BAR0 to its physical address for P2P DMA:
--vfio host=0000:01:00.0,port=rp0,bar0=host
```

### SMMU (aarch64 only)

`--smmu` enables an emulated Arm SMMUv3 IOMMU for a named PCIe root
complex. The flag is repeatable — use one `--smmu` per root complex that
should have an SMMU. Devices behind a covered root complex get IOVA→GPA
translation for DMA and MSI addresses. See
[Arm SMMUv3](../../emulated/iommu/smmuv3.md) for the device reference.

The syntax is a comma-separated key/value list:

```bash
--smmu rc=<name>[,accel][,oas=auto|N][,ssidsize=auto|N]
```

- `rc=<name>` (required): the PCIe root complex this SMMU covers.
- `accel` (optional): delegate stage-1 translation to the host IOMMU via
  iommufd nesting, so VFIO-assigned devices behind this root complex are
  translated in hardware. Requires ACPI, a nesting-capable host SMMUv3, and
  that the devices use the `--iommu` cdev path with a single shared context.
  Without it, assigning a VFIO device behind an SMMU is rejected.
- `oas=auto|N` (optional): the SMMU's output address size (OAS) in bits.
  `auto` (the default) starts at 48 bits, which covers typical configurations.
  Under `accel`, a cold-plug device changes it to the physical SMMU's OAS.
  Device start freezes the value, so later hotplug validates against it rather
  than changing it. Very large RAM or an explicitly pinned
  high MMIO/ECAM base can exceed 48 bits, requiring an explicit larger `oas=`
  (e.g. `oas=52`). A fixed `N` must be one of the SMMUv3-legal encodings: `32`,
  `36`, `40`, `42`, `44`, `48`, or `52`, and cannot exceed the physical
  SMMU's OAS under `accel`.
- `ssidsize=auto|N` (optional): the SMMU's SubstreamID width in bits,
  advertised in `IDR1.SSIDSIZE`. `auto` (the default) uses 0 in software mode
  or the cold-plug host SMMU's width under `accel`. A fixed `N` is 0–20,
  where 0 disables substreams, and must not exceed the host's width under
  `accel`. The advertised width is fixed at device start.

```bash
# Enable an emulated SMMU on root complex rc0
--smmu rc=rc0

# Multiple root complexes
--smmu rc=rc0 --smmu rc=rc1

# Pin the output address size to 48 bits
--smmu rc=rc0,oas=48

# Disable substreams even when the host supports them
--smmu rc=rc0,accel,ssidsize=0

# Assign a VFIO device behind an accelerated SMMU
--smmu rc=rc0,accel --iommu id=iommu0 \
  --vfio host=0000:01:00.0,port=rp0,iommu=iommu0
```

### AMD IOMMU (x86_64 only)

`--amd-iommu <RC_NAME>` enables an emulated AMD-Vi IOMMU for the named
root complex. The flag is repeatable — use one `--amd-iommu` per root
complex that should have an IOMMU. Devices behind a covered root complex
get software IOVA→GPA translation for DMA and interrupt remapping.

```sh
# Enable AMD IOMMU on root complex rc0
--amd-iommu rc0
```

Mutually exclusive with `--intel-vtd` within the same VM (only one x86
IOMMU type can be active).

### Intel VT-d (x86_64 only)

`--intel-vtd <RC_NAME>` enables an emulated Intel VT-d IOMMU for the
named root complex. The flag is repeatable — use one `--intel-vtd` per
root complex that should have an IOMMU. The guest discovers VT-d units
via the ACPI DMAR table (not PCI config space).

```bash
# Enable Intel VT-d on root complex rc0
--intel-vtd rc0

# Multiple root complexes
--intel-vtd rc0 --intel-vtd rc1
```

Mutually exclusive with `--amd-iommu` within the same VM (only one x86
IOMMU type can be active).

VT-d advertises legacy and scalable second-stage translation by default;
there is no separate scalable-mode or accessed/dirty CLI flag. Both modes
support 39-bit (3-level) and 48-bit (4-level) addresses, 4KB/2MB/1GB pages,
pass-through, and interrupt remapping for MSI and IOAPIC routes. Legacy mode
accepts 128-bit or 256-bit queued invalidations; scalable mode requires
256-bit descriptors.

The scalable profile advertises SMTS, SSTS, SMPWCS, SSADS, and RPS. Requests
without a PASID use the context entry's implied `RID_PASID`, including
nonzero values. Explicitly PASID-tagged requests, first-stage and nested
translation, ATS, PRI, and supervisor requests are not supported. The
implementation version remains 1.0; use CAP/ECAP, not VER, for discovery.

Accessed/dirty tracking is optional and controlled by each PASID table
entry's `SSADE` bit. With tracking enabled, translation atomically sets
accessed (bit 8) on visited second-stage entries and dirty (bit 9) on an
accepted write's leaf, before performing DMA. A later DMA operation failure
does not undo those flags. Legacy translation and pass-through never set
them. Updates require coherent page-table access (`PWSNP=1`); a required
non-snooping update faults with reason `0x7c`, and an atomic-update failure
faults with `0x7d`.

Flags are sticky until guest software clears them. Quiesce relevant DMA,
clear the flags, perform the required translation-cache invalidations, and
wait for completion before resuming DMA. The emulator does not cache page
walks, but software must still follow the architectural invalidation
protocol. Unsynchronized clearing or reading does not provide a race-free
dirty snapshot, and no migration bitmap API is provided.

Linux 6.18 and Ubuntu 24.04's 6.8 kernel document `intel_iommu=on,sm_on`
to request scalable mode and `intel_iommu=on,sm_off` to force legacy mode.
These are guest kernel options, not OpenVMM options. For UEFI boots, configure
them in the guest bootloader; a direct-boot kernel command line does not
configure the disk's kernel. Scalable mode alone does not enable `SSADE`.
OpenVMM inspection exposes the SRTP-latched `translation_table_mode` (0 for
legacy, 1 for scalable), rather than just the pending RTADDR value.

See the [`intel_vtd` crate documentation][intel-vtd-rustdoc] for implementation
details.

[intel-vtd-rustdoc]: https://openvmm.dev/rustdoc/linux/intel_vtd/index.html
