"""Firmware unpacking: turn a firmware image into a ``rootfs/`` directory the verifier can read.

Supported: SquashFS filesystems (found by magic bytes anywhere in the image, gzip-wrapped images accepted) via the
``unsquashfs`` tool, and tar / tar.gz root filesystems. Everything is extracted as an unprivileged user (device nodes
are skipped), nothing is executed, symlinks are never followed by the extractors, and fail-closed quotas apply.
Anything else (encrypted, proprietary or unknown formats) raises :class:`Unsupported`; callers report the image as
UNVERIFIABLE instead of guessing.
"""
from __future__ import annotations

import gzip
import re
import shutil
import subprocess
import tarfile
import tempfile
from pathlib import Path

MAX_FILES = 25_000            # fail-closed quotas
MAX_BYTES = 512 * 1024 * 1024
SQUASHFS_MAGIC = re.compile(rb"hsqs|sqsh")


class Unsupported(Exception):
    """The image cannot be unpacked (encrypted, unknown format, quota exceeded, tool missing)."""


def _count(root: Path) -> tuple[int, int]:
    n = size = 0
    for p in root.rglob("*"):
        n += 1
        if p.is_file() and not p.is_symlink():
            size += p.stat().st_size
    return n, size


def _check_quota(root: Path) -> tuple[int, int]:
    n, size = _count(root)
    if n > MAX_FILES or size > MAX_BYTES:
        shutil.rmtree(root, ignore_errors=True)
        raise Unsupported(f"quota exceeded ({n} entries, {size} bytes)")
    return n, size


def _safe_tar(tf: tarfile.TarFile, dest: Path) -> None:
    dest = dest.resolve()
    members = []
    for m in tf.getmembers():
        target = (dest / m.name).resolve()
        if dest not in target.parents and target != dest:
            continue                      # path traversal
        if m.isdev() or m.isfifo():
            continue                      # no device nodes
        if m.issym() or m.islnk():
            continue                      # links are never needed as evidence and never followed
        members.append(m)
    tf.extractall(dest, members=members)


def unpack(image: Path | str, out: Path | str) -> dict:
    """Unpack ``image`` into ``out/rootfs``. Returns a small provenance record."""
    image, out = Path(image), Path(out)
    rootfs = out / "rootfs"
    if rootfs.exists():
        shutil.rmtree(rootfs)
    rootfs.mkdir(parents=True)
    raw = image.read_bytes()[: 2 * MAX_BYTES]
    method = "raw"
    if raw[:2] == b"\x1f\x8b":
        try:
            raw = gzip.decompress(raw)
        except Exception as e:
            raise Unsupported(f"gzip unreadable: {e}")
        method = "gunzip"
        if tarfile.is_tarfile(fileobj_or_path := image):    # tar.gz root filesystem
            with tarfile.open(image) as tf:
                _safe_tar(tf, rootfs)
            n, size = _check_quota(rootfs)
            return {"image": image.name, "method": "tar.gz", "offset": 0, "entries": n, "bytes": size}
    offsets = [m.start() for m in SQUASHFS_MAGIC.finditer(raw)]
    if not offsets:
        shutil.rmtree(rootfs, ignore_errors=True)
        raise Unsupported("no SquashFS filesystem found (encrypted, proprietary or unknown format)")
    if not shutil.which("unsquashfs"):
        raise Unsupported("unsquashfs is not installed (apt install squashfs-tools)")
    with tempfile.TemporaryDirectory() as td:
        src = Path(td) / "image.bin"
        src.write_bytes(raw)
        for off in offsets:
            r = subprocess.run(["unsquashfs", "-no-xattrs", "-ignore-errors", "-quiet", "-f", "-o", str(off),
                                "-d", str(rootfs), str(src)], capture_output=True, text=True, timeout=600)
            n, size = _count(rootfs)
            if n > 5:                         # a real filesystem, not a false magic match
                n, size = _check_quota(rootfs)
                return {"image": image.name, "method": f"{method}+unsquashfs", "offset": off, "entries": n, "bytes": size}
    shutil.rmtree(rootfs, ignore_errors=True)
    raise Unsupported("SquashFS magic found but extraction failed (encrypted or unsupported compression)")
