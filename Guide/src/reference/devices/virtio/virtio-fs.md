# virtio-fs

OpenVMM can expose a host directory to a Linux guest through `virtio-fs`.

## Standard machine

For the standard machine, `--virtio-fs` creates a HostFs device with a
caller-selected tag and host path:

```bash
openvmm --virtio-fs myfs,path/to/share
```

Mount it in the guest with the same tag:

```bash
mount -t virtiofs myfs /mnt/share
```

Standard-machine virtio-fs may use the normal PCI, VPCI, or MMIO placement
rules. It does not support snapshot and restore.

## microVM

The microVM profile reserves one fixed virtio-fs slot. Without `--mount`, the
slot is guest-discoverable but dormant and has no HostFs backend or filesystem
policy. Configure an active attachment with:

```bash
openvmm --machine microvm \
  --mount /mnt/share,path/to/share,ro \
  --mount-deny path/to/share/secrets \
  --kernel path/to/vmlinux --initrd path/to/initramfs.cpio.gz
```

The format is `GUEST_TARGET,HOST_PATH[,ro|rw]`. The default mode is `ro`;
read-write access must be explicit. The profile fixes the remaining
guest-visible configuration:

| Property | Value |
|---|---|
| Stable ID | `fs:microvm0` |
| Tag | `microvm` |
| Transport | virtio-mmio at `0xd0001000` |
| Interrupt | IRQ 6 |
| Queues | One high-priority and one request queue |
| Features | Indirect descriptors, event index, version 1 |
| DAX window | None |
| Cache policy | Zero entry and attribute lifetimes |
| File policy | Direct I/O |
| Maximum write | 1 MiB payload plus protocol headers |
| Symbolic links | `rw`: created with the exact target; `ro`: `EROFS` |
| Device nodes | `rw`: `mknod` of a character or block device fails with `EPERM`; `ro`: `EROFS` |

For an active cold-boot attachment, the profile adds `virtfs_dir`,
`virtfs_tag`, and `virtfs_mode` bootstrap tokens to the kernel command line.
The fixed transport is always discoverable. Active attachment policy and the
canonical absolute host path become snapshot-authoritative.
Repeat `--mount-deny` to hide existing host files or directories. OpenVMM
canonicalizes each entry relative to the export and rejects paths outside the
root, the root itself, overlapping entries, symlink/reparse components, and
nested-mount crossings before opening the device.

A read-write attachment lets the guest create symbolic links, so ordinary
build tools (package managers, virtual environments, and language
toolchains) work in a live share. HostFs stores each target byte for byte and
never follows a link while resolving a host path; the guest kernel resolves
links in its own namespace. A target that names an absolute host path, a
location above the export, or a denied path therefore cannot reach host data
outside the policy. Opening a link object fails with `ELOOP`, and on Linux
changing its mode fails with `EOPNOTSUPP`. On Windows, HostFs always creates
WSL-style links, which Windows path resolution never follows, so Windows tools
see guest-created links as inaccessible files. Host software that later reads
the exported directory must treat guest-created links as untrusted.

`SectionFs`, aggregate roots, alternate tags, PCI transport, DAX, and extra
queues are not part of the microVM profile.

## Snapshot attachments

A microVM snapshot stores FUSE negotiation, namespace identifiers, lookup
counts, reopenable handles, directory cookies, and virtqueue progress. It
does not copy the host directory or serialize native file descriptors and
Windows handles.

An open directory continues from its bounded captured entry snapshot, so
later host additions do not appear midway through that enumeration. New
lookups and newly opened directories still observe the live host tree.

Restoring a snapshot captured with an active attachment requires a fresh
`--mount` argument and the exact same denied-path set, canonical host path,
guest target, and mode. Identity validation remains independent: before any vCPU starts,
OpenVMM pins the supplied root and validates its saved root and object
identities. Missing, moved, replaced, ambiguous, or no-longer-reopenable
objects fail restore. A saved symbolic link is revalidated as the link itself,
without being followed, and an alias whose ancestor has become a link fails
restore.
Capture checks those identities first, rather than save a snapshot that
cannot restore: it fails while the guest holds an object whose name the host
has given to another object, as host software does when it renames a new file
over a file that the guest holds open, until the guest kernel releases that
object, as it does once the guest closes the file.


A snapshot captured without `--mount` records the fixed slot as dormant. It
may restore without an attachment, or bind a new `--mount` attachment. Because
execution resumes after the cold-boot mount hook, the guest must mount the
newly attached backend explicitly:

```bash
mkdir -p /mnt/share
mount -t virtiofs microvm /mnt/share
```

A tiered restore starts the device behind the post-restore input gate that
[Snapshots](../../../user_guide/openvmm/snapshots.md) describes. Requests that
the guest sends before it acknowledges the restore stay on their virtqueues,
and OpenVMM serves them once it releases device input, so post-restore repair
must not wait for a virtio-fs reply.

Snapshots created before the dormant-slot capability cannot add a restore-time
attachment and fail with a compatibility error.

```admonish warning
An ordinary host directory is live external state. Host changes after capture
can be visible after restore or make identity validation fail. Restoring the
same read-write VM snapshot does not roll the host directory back.
Quiesce external host writers when deterministic replay is required.
```

The snapshot contract uses the `live-revalidate` policy. Immutable filesystem
generations and private writable clones are not currently exposed.

Snapshot destinations, restore directories, and explicit guest-memory backing
files must be outside the exported host tree. OpenVMM rejects configurations
that would expose guest RAM or snapshot files through virtio-fs.

## Security model

Guest FUSE requests, paths, and saved aliases are untrusted. HostFs rejects
absolute and parent-relative aliases, does not follow symbolic links or
Windows reparse points while resolving guest or saved objects, and enforces
read-only mode before invoking a host mutation.

The guest cannot make a device node in a microVM share. Linux lets even an
unprivileged process make a whiteout, character device 0:0, which host
overlay mounts and tools treat as a deleted file, and a privileged OpenVMM
could make any device node. HostFs therefore refuses `mknod` of a character
or block device with `EPERM`, and a rename with `RENAME_WHITEOUT`, which
leaves a whiteout at the old name, with `EINVAL`, before it asks the host.
The standard machine's HostFs passes both to the host.

On Linux, every host operation opens the parent directory of its path with
`openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` and applies the operation to
the final component without following it, so a share fails to open on a host
without `openat2`, such as Linux before 5.6. Extended attributes and file
system statistics are resolved the same way rather than through an absolute
host path. Neither a guest-created link nor a concurrent rename can therefore
redirect an operation outside the export. On Windows, the guest
can only create WSL-style links, which are never followed, and HostFs rejects
any ancestor that is a symbolic link or reparse point before each operation.

Denied paths are enforced in the server namespace rather than by guest mount
layout. Lookup and mutation operations reject denied prefixes, directory
enumeration omits their names, and denied root object identities reject
hard-link, junction, and bind-mount aliases. A guest-created link cannot reach
a denied path because the guest resolves it and every resulting host lookup
applies the same policy. Mounting the same virtio-fs tag at another guest path
does not change the policy.

```admonish warning
On Windows, the check for host-created NT symbolic links and junctions in
ancestor components is not handle-relative. Do not let an untrusted host
process create reparse points or replace directories inside a Windows export
while a VM runs. On every host, quiesce external namespace mutation during
capture and restore.
```

Host filesystem behavior differs where Windows cannot represent a POSIX
operation. Unsupported operations return a Linux error rather than reporting
false success.

## Code references

- Device implementation:
  `vm/devices/virtio/virtiofs/`
- FUSE session implementation:
  `vm/devices/support/fs/fuse/`
- Resource contract:
  `vm/devices/virtio/virtio_resources/src/lib.rs` and
  `vm/devices/virtio/virtio_resources/src/fs/microvm.rs`
- microVM composition and restore attachment validation:
  `openvmm/openvmm_entry/src/microvm/filesystem.rs` and
  `openvmm/openvmm_entry/src/ttrpc/microvm.rs`
- Snapshot manifest and microVM filesystem contract:
  `openvmm/openvmm_helpers/src/snapshot.rs` and
  `openvmm/openvmm_helpers/src/snapshot/microvm.rs`
- [`virtiofs` rustdoc](https://openvmm.dev/rustdoc/linux/virtiofs/index.html)
