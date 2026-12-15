"""Populate a new regular scratch image in the pinned offline builder."""

import gzip
import io
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tarfile
import tempfile


# Both UUIDs are private to the isolated fixture. No filesystem is mounted here.
_UUID = "ba685610-869c-4301-9146-134dfb72f440"
_SEED = "4be31d24-9a23-484e-9883-9749c3b30530"
_CLOCK = "1700000000"


def checked_name(name):
    # Only the two pinned archives are accepted. No whitespace, quoting or
    # debugfs arguments. Never create guest paths, links or devices on the host.
    if not re.fullmatch(r"[\w./:@!+\[\]-]+", name):
        raise ValueError("unsupported name in development archive")
    return name


def entries(archive, tmp):
    yield "mkdir /root"
    yield "sif /root uid 0"
    yield "sif /root gid 0"
    yield "sif /root mode 040755"
    parents = {""}
    files = {}
    seen = set()
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r|gz") as tar:
        for n, member in enumerate(tar):
            name = checked_name(member.name)
            if (name in seen or name.rpartition("/")[0] not in parents
                    or any(x in ("", ".", "..") for x in name.split("/"))):
                raise ValueError("invalid guest tree")
            seen.add(name)
            target = "/root/" + name
            if member.isdir():
                yield f"mkdir {target}"
                parents.add(name)
                mode = stat.S_IFDIR
            elif member.isfile():
                source = tmp / str(n)
                with source.open("xb") as f, tar.extractfile(member) as data:
                    shutil.copyfileobj(data, f)
                yield f"write {source} {target}"
                files[name] = 1
                mode = stat.S_IFREG
            elif member.issym():
                link = checked_name(member.linkname)
                if link.startswith("-"):
                    raise ValueError("unsupported link target")
                yield f"symlink {target} {link}"
                mode = stat.S_IFLNK
            elif member.islnk() and member.linkname in files:
                original = member.linkname
                files[original] += 1
                yield f"ln /root/{original} {target}"
                yield f"sif /root/{original} links_count {files[original]}"
                continue
            else:
                raise ValueError("unsupported guest entry")
            yield f"sif {target} mode 0{mode | member.mode:o}"
            yield f"sif {target} uid {member.uid}"
            yield f"sif {target} gid {member.gid}"


def scratch(archive):
    with tempfile.TemporaryDirectory() as work:
        tmp = Path(work)
        disk = tmp / "scratch.ext4"
        env = {"PATH": "/usr/sbin:/usr/bin", "E2FSPROGS_FAKE_TIME": _CLOCK, "LC_ALL": "C"}
        with disk.open("xb") as f:
            f.truncate(1 << 30)
        subprocess.run([
            "/usr/sbin/mke2fs", "-Fq", "-t", "ext4", "-m", "0", "-U", _UUID, "-E",
            "lazy_itable_init=0,lazy_journal_init=0,root_owner=0:0,hash_seed=" + _SEED,
            disk,
        ], check=True, timeout=30, env=env)
        commands = "\n".join(entries(archive, tmp)) + "\n"
        result = subprocess.run(
            ["/usr/sbin/debugfs", "-w", "-f", "-", disk], input=commands.encode(),
            env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=90, check=True,
        )
        # debugfs can return success even after individual command errors.
        if not re.fullmatch(rb"debugfs [0-9.]+ \([^)]+\)\n", result.stderr):
            raise ValueError("image population failed")
        subprocess.run(["/usr/sbin/e2fsck", "-fn", disk], env=env, check=True,
                       timeout=30, stdout=subprocess.DEVNULL)
        image = io.BytesIO()
        with disk.open("rb") as f, gzip.GzipFile(filename="", mode="wb", fileobj=image,
                                                compresslevel=1, mtime=0) as dest:
            shutil.copyfileobj(f, dest, 1024 * 1024)
        return image.getvalue()
