"""Read-only inode allocation and explicit local QCOW2 backing inventory."""

from __future__ import annotations

import argparse
import json
import math
import os
import stat
import subprocess
from dataclasses import dataclass, field
from pathlib import Path


# Linux stat(2) reports st_blocks in 512-byte units, independent of block size.
STAT_BLOCK_BYTES = 512


def inode_identity(info):
    return info.st_dev, info.st_ino


def inode_allocated_bytes(info):
    return info.st_blocks * STAT_BLOCK_BYTES


def physical_bytes(paths):
    """Count allocated blocks once for each inode in a set of known paths."""
    allocations = {}
    for path in paths:
        info = path.stat()
        allocations.setdefault(inode_identity(info), inode_allocated_bytes(info))
    return sum(allocations.values())


@dataclass
class Inode:
    info: os.stat_result
    paths: set[Path] = field(default_factory=set)

    def observe(self, path, info):
        measured = (info.st_mode, info.st_size, info.st_blocks, info.st_mtime_ns)
        prior = (self.info.st_mode, self.info.st_size, self.info.st_blocks, self.info.st_mtime_ns)
        if measured != prior:
            raise RuntimeError(f"inode measurements changed during inventory: {path}")
        self.paths.add(path)

    def record(self):
        device, inode = inode_identity(self.info)
        return {
            "device": device,
            "inode": inode,
            "mode": stat.filemode(self.info.st_mode),
            "paths": sorted(map(str, self.paths)),
            "link_count": self.info.st_nlink,
            "apparent_bytes": self.info.st_size,
            "allocated_bytes": inode_allocated_bytes(self.info),
        }


def _descendants(path, info, parent_fd=None):
    yield path, info
    if not stat.S_ISDIR(info.st_mode):
        return
    name = path if parent_fd is None else path.name
    fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent_fd)
    try:
        if inode_identity(os.fstat(fd)) != inode_identity(info):
            raise RuntimeError(f"inventory directory changed: {path}")
        with os.scandir(fd) as entries:
            for entry in entries:
                child = path / entry.name
                yield from _descendants(child, entry.stat(follow_symlinks=False), fd)
    finally:
        os.close(fd)


def read_qcow2_info(path, *, timeout):
    """Read one header. Backing paths are visited explicitly by the inventory."""
    if not stat.S_ISREG(path.lstat().st_mode):
        raise RuntimeError(f"QCOW2 inventory requires a local regular file: {path}")
    result = subprocess.run(
        ["qemu-img", "info", "-f", "qcow2", "--output=json", str(path)],
        check=True, capture_output=True, timeout=timeout,
    )
    return json.loads(result.stdout)


def _image_chain(root, timeout, observe, inspected):
    path = root
    chain_inodes = set()
    while path is not None:
        info = path.lstat()
        identity = inode_identity(info)
        if not stat.S_ISREG(info.st_mode) or identity in chain_inodes:
            raise RuntimeError(f"non-regular QCOW2 layer or backing cycle: {path}")
        chain_inodes.add(identity)
        observe(path, info)
        layer = inspected.get(path)
        if layer is None:
            header = read_qcow2_info(path, timeout=timeout)
            if not isinstance(header, dict) or header.get("format") != "qcow2":
                raise RuntimeError(f"QCOW2 format differs: {path}")
            if header.get("format-specific", {}).get("data", {}).get("data-file"):
                raise RuntimeError(f"QCOW2 external data file cannot be inventoried as a backing layer: {path}")
            virtual = header.get("virtual-size")
            if type(virtual) is not int or virtual < 0:
                raise RuntimeError(f"QCOW2 virtual size is unavailable: {path}")
            backing = None
            if "backing-filename" in header:
                name = header["backing-filename"]
                if not isinstance(name, str) or not name or ':' in name.partition('/')[0]:
                    raise RuntimeError(f"QCOW2 backing path is not a local filename: {path}")
                if header.get("backing-filename-format") != "qcow2":
                    raise RuntimeError(f"QCOW2 backing format is unverified: {path}")
                backing = path.parent / name
            observe(path, path.lstat())
            layer = inspected[path] = {"path": str(path), "virtual_bytes": virtual,
                                       "backing_path": str(backing) if backing is not None else None}
        path = Path(layer["backing_path"]) if layer["backing_path"] is not None else None


def inventory(roots, image_paths, *, image_timeout=None):
    """Observe supplied paths and their declared image chains without modifying them."""
    roots = [Path(path).absolute() for path in roots]
    image_paths = [Path(path).absolute() for path in image_paths]
    if image_paths and (image_timeout is None or not math.isfinite(image_timeout) or image_timeout <= 0):
        raise ValueError("a finite positive image timeout is required")
    inodes = {}
    paths = {}

    def observe(path, info):
        key = inode_identity(info)
        if paths.setdefault(path, key) != key:
            raise RuntimeError(f"inventory path was replaced: {path}")
        entry = inodes.get(key)
        if entry is None:
            entry = inodes[key] = Inode(info)
        entry.observe(path, info)

    for root in roots:
        for path, info in _descendants(root, root.lstat()):
            observe(path, info)
    images = {}
    for path in image_paths:
        _image_chain(path, image_timeout, observe, images)
    records = [inodes[key].record() for key in sorted(inodes)]
    return {
        "roots": sorted(map(str, roots)),
        "image_roots": sorted(map(str, image_paths)),
        "inode_allocated_bytes": sum(record["allocated_bytes"] for record in records),
        "inodes": records,
        "images": [images[path] for path in sorted(images)],
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", nargs="*", type=Path, help="file or directory to observe")
    parser.add_argument("--image", action="append", type=Path, default=[],
                        help="local QCOW2 image whose backing chain should be observed")
    parser.add_argument("--image-timeout", type=float, help="qemu-img deadline in seconds per layer")
    args = parser.parse_args(argv)
    if not args.root and not args.image:
        parser.error("at least one root or image is required")
    try:
        result = inventory(args.root, args.image, image_timeout=args.image_timeout)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        parser.exit(1, f"resource inventory: {exc}\n")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
