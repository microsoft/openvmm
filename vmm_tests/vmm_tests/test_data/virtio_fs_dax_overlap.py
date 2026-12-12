# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

"""Exercise overlapping virtio-fs DAX mappings (READ -> RW upgrades and concurrent access)."""

import mmap
import os
from pathlib import Path
import threading

SLOT_SIZE = 2 * 1024 * 1024
FILE_SIZE = 2 * SLOT_SIZE
PAGE_SIZE = 4096

MOUNT = Path("/mnt/dax")


def create_section_file(path: Path, size: int) -> int:
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.posix_fallocate(fd, 0, size)
    except Exception:
        os.close(fd)
        raise
    return fd


def main() -> None:
    file1 = MOUNT / "file1"
    file2 = MOUNT / "file2"

    fd1 = create_section_file(file1, FILE_SIZE)
    fd2 = create_section_file(file2, FILE_SIZE)
    try:
        # Step 1: fault both 2 MiB slots of file1 via a read-only mmap so Linux
        # establishes read-only DAX mappings (FUSE_SETUPMAPPING without WRITE).
        with mmap.mmap(fd1, FILE_SIZE, mmap.MAP_SHARED, mmap.PROT_READ) as ro1:
            assert ro1[0:16] == b"\x00" * 16
            assert ro1[SLOT_SIZE : SLOT_SIZE + 16] == b"\x00" * 16

            # Step 2: write through a read-write mmap over the same slots to
            # trigger in-place overlapping FUSE_SETUPMAPPING (READ -> RW)
            # upgrades while the read-only view remains mapped.
            with mmap.mmap(
                fd1, FILE_SIZE, mmap.MAP_SHARED, mmap.PROT_READ | mmap.PROT_WRITE
            ) as rw1:
                rw1[0:16] = b"dax_file1_slot0!"
                rw1[PAGE_SIZE : PAGE_SIZE + 16] = b"dax_file1_page1!"
                rw1[SLOT_SIZE : SLOT_SIZE + 16] = b"dax_file1_slot1!"

                assert ro1[0:16] == b"dax_file1_slot0!"
                assert ro1[PAGE_SIZE : PAGE_SIZE + 16] == b"dax_file1_page1!"
                assert ro1[SLOT_SIZE : SLOT_SIZE + 16] == b"dax_file1_slot1!"

                # Step 3: continuously read file1 on a second thread/vCPU while
                # file2 undergoes READ -> RW overlapping DAX upgrades.
                stop = threading.Event()
                errors: list[BaseException] = []

                def reader() -> None:
                    try:
                        while not stop.is_set():
                            assert ro1[0:16] == b"dax_file1_slot0!"
                            assert ro1[SLOT_SIZE : SLOT_SIZE + 16] == b"dax_file1_slot1!"
                    except BaseException as exc:  # noqa: BLE001
                        errors.append(exc)

                thread = threading.Thread(target=reader)
                thread.start()
                try:
                    with mmap.mmap(
                        fd2, FILE_SIZE, mmap.MAP_SHARED, mmap.PROT_READ
                    ) as ro2:
                        assert ro2[0:16] == b"\x00" * 16
                        assert ro2[SLOT_SIZE : SLOT_SIZE + 16] == b"\x00" * 16

                        with mmap.mmap(
                            fd2,
                            FILE_SIZE,
                            mmap.MAP_SHARED,
                            mmap.PROT_READ | mmap.PROT_WRITE,
                        ) as rw2:
                            rw2[0:16] = b"dax_file2_slot0!"
                            rw2[SLOT_SIZE : SLOT_SIZE + 16] = b"dax_file2_slot1!"
                            assert ro2[0:16] == b"dax_file2_slot0!"
                            assert (
                                ro2[SLOT_SIZE : SLOT_SIZE + 16]
                                == b"dax_file2_slot1!"
                            )
                finally:
                    stop.set()
                    thread.join()

                if errors:
                    raise errors[0]
    finally:
        os.close(fd1)
        os.close(fd2)

    # Step 4: re-open both files fresh and verify all markers persist.
    for path, expected in [
        (
            file1,
            [
                (0, b"dax_file1_slot0!"),
                (PAGE_SIZE, b"dax_file1_page1!"),
                (SLOT_SIZE, b"dax_file1_slot1!"),
            ],
        ),
        (
            file2,
            [
                (0, b"dax_file2_slot0!"),
                (SLOT_SIZE, b"dax_file2_slot1!"),
            ],
        ),
    ]:
        fd = os.open(path, os.O_RDONLY)
        try:
            with mmap.mmap(fd, FILE_SIZE, mmap.MAP_SHARED, mmap.PROT_READ) as view:
                for offset, marker in expected:
                    actual = view[offset : offset + len(marker)]
                    assert actual == marker, (
                        f"{path} at {offset:#x}: expected {marker!r}, got {actual!r}"
                    )
        finally:
            os.close(fd)


if __name__ == "__main__":
    main()
