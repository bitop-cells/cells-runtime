#!/usr/bin/env python3
"""Build an offline Go drive without executing inputs or unpacking guest paths on the host."""

import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import tarfile


BASE = "ubuntu-base-24.04.5-base-arm64.tar.gz"
TOOLS = "go1.27.4.linux-arm64.tar.gz"
INPUTS = {
    BASE: (29936675, "a91d5a93010193712d346d761372b7c9db6dfcf093893161c64ca107f05914f2"),
    TOOLS: (67129258, "3392582988a273a87ab5043ee1b2c9c17a2c3c00580bf9326c47a2e0aaaeac92"),
}
# Pin the intermediate tar and the filesystem that will actually boot.
ARCHIVE = (96055205, "c6dd0728065b32ad740ef3dc550d4d9b8fad56de44fa83942d706930214fecc0")
SCRATCH = (110406908, "04b9f0c1640cc4f31ac5969d2289e6fb2691addabad52648d18afc49542ffd06")
BUILDER = "python@sha256:f0fa218d5b06f9b9235024fa061cde2cb141f726de52134471053d2d9b5324a3"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def checked_file(path, pin):
    size, digest = pin
    if not stat.S_ISREG(path.lstat().st_mode):
        raise ValueError(f"expected a regular file for {path.name}")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size != size:
            raise ValueError(f"wrong type or size for {path.name}")
        data = f.read(size + 1)
    if len(data) != size or sha(data) != digest:
        raise ValueError(f"invalid bytes for {path.name}")
    return data


def unpack(data, limit):
    with gzip.GzipFile(fileobj=io.BytesIO(data), mode="rb") as f:
        raw = f.read(limit + 1)
    if len(raw) > limit:
        raise ValueError("uncompressed input too large")
    return raw


def end_of_tar(raw, offset):
    # The offset is the end of the last parsed record. Reject concatenated
    # archives and anything after it except full zero blocks.
    if len(raw) % 512 or len(raw) < offset + 1024 or any(raw[offset:]):
        raise ValueError("invalid tar terminator")


def base_records(raw):
    """Preserve the authenticated Ubuntu metadata, including links and owners."""
    parents = {"usr", "usr/local", "usr/local/bin"}
    occupied = set()
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as src:
        for entry in src:
            name = entry.name
            if not name or any(x in ("", ".", "..") for x in name.split("/")) or name in occupied:
                raise ValueError("invalid or duplicate base path")
            occupied.add(name)
            if name in parents and entry.isdir():
                parents.remove(name)
            if any(name == p or name.startswith(p + "/") for p in
                   ("usr/local/go", "usr/local/bin/go", "usr/local/bin/gofmt")):
                raise ValueError("base already contains a toolchain path")
        end_of_tar(raw, src.offset)
        if parents:
            raise ValueError("toolchain requires real parent directories")
        return memoryview(raw)[:src.offset]


def append_tools(raw, dst):
    """Keep the pinned archive's order and normalize metadata. Refuse tool links."""
    dirs, seen = set(), set()
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:", encoding="utf-8") as src:
        for member in src:
            name = member.name
            parts = name.split("/")
            if (parts[0] != "go" or len(name.encode("utf-8")) > 256
                    or any(x in ("", ".", "..") for x in parts)
                    or any(ord(c) < 32 or ord(c) == 127 or c == "\\" for c in name)
                    or name in seen or len(seen) >= 20000
                    or (name != "go" and name.rpartition("/")[0] not in dirs)):
                raise ValueError("invalid, duplicate or misplaced tool path")
            seen.add(name)
            out = tarfile.TarInfo("usr/local/" + name)
            if member.isdir() and member.size == 0:
                dirs.add(name)
                out.type, out.mode = tarfile.DIRTYPE, 0o755
                dst.addfile(out)
            elif (member.type in (tarfile.REGTYPE, tarfile.AREGTYPE)
                  and member.mode in (0o644, 0o755) and not member.sparse
                  and 0 <= member.size <= 32 * 1024 * 1024):
                out.mode, out.size = member.mode, member.size
                if name in ("go/bin/go", "go/bin/gofmt") and member.mode != 0o755:
                    raise ValueError("tool is not executable")
                with src.extractfile(member) as stream:
                    dst.addfile(out, stream)
            else:
                raise ValueError("unsupported toolchain entry")
        end_of_tar(raw, src.offset)
    if not {"go/LICENSE", "go/VERSION", "go/bin/go", "go/bin/gofmt"} <= seen - dirs:
        raise ValueError("incomplete toolchain")
    for tool in ("go", "gofmt"):
        link = tarfile.TarInfo("usr/local/bin/" + tool)
        link.type, link.mode, link.linkname = tarfile.SYMTYPE, 0o777, "../go/bin/" + tool
        dst.addfile(link)


def pad(data):
    return data + bytes(-len(data) % 512)


def assemble(ubuntu, tools):
    image = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=image, compresslevel=6, mtime=0) as packed:
        packed.write(base_records(unpack(ubuntu, 128 << 20)))
        with tarfile.open(fileobj=packed, mode="w|", format=tarfile.GNU_FORMAT,
                          encoding="utf-8") as dst:
            append_tools(unpack(tools, 260 << 20), dst)
    return image.getvalue()


def metadata(data):
    return {"size": len(data), "sha256": sha(data)}


def recipe_hashes():
    return {name: sha(Path(__file__).with_name(name).read_bytes()) for name in ("build.py", "seed.py")}


RECIPE = recipe_hashes()


def receipt(base_drive):
    size, expected = INPUTS[BASE]
    base = base_drive[:size]
    if sha(base) != expected or pad(base) != base_drive:
        raise ValueError("unexpected Ubuntu boot asset")
    if recipe_hashes() != RECIPE:
        raise ValueError("recipe changed during build or verification")
    manifest = {
        "recipe": "ubuntu-arm64-go-v1", "recipe_sha256": RECIPE,
        "builder_image": BUILDER,
        "inputs": {name: {"size": n, "sha256": h} for name, (n, h) in INPUTS.items()},
        "base_drive": metadata(base_drive),
        "root_archive": {"size": ARCHIVE[0], "sha256": ARCHIVE[1]},
        "scratch.ext4.gz": {"size": SCRATCH[0], "sha256": SCRATCH[1]},
    }
    return (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("ascii")


def verified(directory, base_drive):
    """Check against the trusted recipe and the independently verified base."""
    proof = receipt(base_drive)
    checked_file(directory / "manifest.json", (len(proof), sha(proof)))
    return checked_file(directory / "scratch.ext4.gz", SCRATCH)


def build(inputs, output):
    from seed import scratch

    base, tools = (checked_file(inputs / name, INPUTS[name]) for name in (BASE, TOOLS))
    archive = assemble(base, tools)
    if (len(archive), sha(archive)) != ARCHIVE:
        raise ValueError("development archive mismatch. Use the pinned builder")
    image = scratch(archive)
    if (len(image), sha(image)) != SCRATCH:
        raise ValueError("scratch image mismatch. Use the pinned builder")
    proof = receipt(pad(base))
    output.mkdir(mode=0o700)
    with (output / "scratch.ext4.gz").open("xb") as f:
        f.write(image)
    with (output / "manifest.json").open("xb") as f:
        f.write(proof)
    print("Verified", sha(image), "scratch.ext4.gz")


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inputs", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    build(args.inputs, args.output)
