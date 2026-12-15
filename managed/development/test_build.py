"""Synthetic archive and file checks for the offline development drive."""

import gzip
import hashlib
import io
import os
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest import mock

import build
import seed


def regular(name, data=b"x", mode=0o644):
    return name, tarfile.REGTYPE, mode, data


def directory(name):
    return name, tarfile.DIRTYPE, 0o700, b""


PARENTS = ("usr", "usr/local", "usr/local/bin")
BASE = [directory(p) for p in PARENTS] + [regular("usr/base", b"B" * 513, 0o640)]
LONG = "go/" + "é" * 126 + "z"  # Exactly 256 UTF-8 bytes.
TOOLS = [
    directory("go"),
    regular("go/LICENSE", b"license"),
    regular("go/VERSION", b"version"),
    directory("go/bin"),
    regular("go/bin/go", b"G" * 512, 0o755),
    regular("go/bin/gofmt", b"F" * 511, 0o755),
    regular(LONG, b"long"),
    regular("go/日本語.go", b"unicode"),
]
ALIASES = {"usr/local/bin/go": "../go/bin/go", "usr/local/bin/gofmt": "../go/bin/gofmt"}


def raw_tar(entries, uid=42):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:", format=tarfile.PAX_FORMAT) as dst:
        for name, kind, mode, data in entries:
            info = tarfile.TarInfo(name)
            info.type, info.mode, info.size = kind, mode, len(data)
            info.uid, info.gid, info.mtime = uid, uid + 1, 12345 + uid
            info.uname, info.gname = f"user{uid}", f"group{uid}"
            if info.issym() or info.islnk():
                info.linkname = "go/LICENSE"
            dst.addfile(info, io.BytesIO(data))
        end = dst.offset
    return buf.getvalue()[:end + 1024]  # Keep just the two end blocks.


def assemble(base=BASE, tools=TOOLS, uid=42):
    return build.assemble(gzip.compress(raw_tar(base), mtime=0),
                          gzip.compress(raw_tar(tools, uid), mtime=0))


class ArchiveTests(unittest.TestCase):
    def test_preserves_base_and_normalizes_sorted_tools(self):
        archive = assemble()
        self.assertEqual(archive, assemble(uid=91))
        self.assertEqual(archive[4:8], bytes(4))  # gzip mtime
        raw = gzip.decompress(archive)
        records = raw_tar(BASE)[:-1024]
        self.assertEqual(raw[:len(records)], records)
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:", encoding="utf-8") as src:
            members = src.getmembers()
            appended = members[len(BASE):]
            paths = ["usr/local/" + name for name, *_ in sorted(TOOLS)]
            self.assertEqual([m.name for m in appended], paths + list(ALIASES))
            for m in appended:
                self.assertEqual((m.uid, m.gid, m.uname, m.gname, m.mtime), (0, 0, "", "", 0))
                self.assertEqual(m.offset_data % 512, 0)
            for m, (_, kind, mode, data) in zip(appended, sorted(TOOLS)):
                self.assertEqual(m.type, kind)
                self.assertEqual(m.mode, 0o755 if m.isdir() else mode)
                if m.isfile():
                    self.assertEqual(src.extractfile(m).read(), data)
            for name, target in ALIASES.items():
                link = src.getmember(name)
                self.assertTrue(link.issym())
                self.assertEqual((link.mode, link.linkname), (0o777, target))

    def test_drive_padding(self):
        for data in (b"x" * 511, b"x" * 512, b"x" * 513, assemble()):
            with self.subTest(size=len(data)):
                padded = build.pad(data)
                self.assertEqual(len(padded) % 512, 0)
                self.assertLess(len(padded) - len(data), 512)
                self.assertEqual(padded, data.ljust(len(padded), b"\0"))

    def test_invalid_tool_paths_and_misplaced_children(self):
        for name in ("other", "/go/x", "go/../x", "go/./x", "go//x", "go/a\\b", "go/a\nb",
                     LONG + "x", "go/LICENSE", "go/LICENSE/child", "go/missing/child"):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "tool path"):
                assemble(tools=TOOLS + [regular(name)])
        with self.assertRaisesRegex(ValueError, "tool path"):
            assemble(tools=TOOLS + [regular("go/doc/file"), directory("go/doc")])

    def test_unsafe_tools(self):
        for kind in (tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.FIFOTYPE, tarfile.CHRTYPE,
                     tarfile.BLKTYPE, tarfile.CONTTYPE):
            with self.subTest(kind=kind), self.assertRaisesRegex(ValueError, "unsupported"):
                assemble(tools=TOOLS + [("go/extra", kind, 0o644, b"")])
        with self.assertRaisesRegex(ValueError, "unsupported"):
            assemble(tools=TOOLS + [regular("go/extra", mode=0o4755)])

    def test_required_files_and_executables(self):
        for name in ("go/LICENSE", "go/VERSION", "go/bin/go", "go/bin/gofmt"):
            others = [e for e in TOOLS if e[0] != name]
            with self.subTest(missing=name), self.assertRaisesRegex(ValueError, "incomplete"):
                assemble(tools=others)
            with self.subTest(directory=name), self.assertRaisesRegex(ValueError, "incomplete"):
                assemble(tools=others + [directory(name)])
            if name.startswith("go/bin/"):
                with self.subTest(mode=name), self.assertRaisesRegex(ValueError, "executable"):
                    assemble(tools=others + [regular(name)])

    def test_base_paths_and_collisions(self):
        for name in ("usr/base", "/usr/x", "./usr/local/go", "usr//local/go", "usr/../go"):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "base path"):
                assemble(base=BASE + [regular(name)])
        for path in ("usr/local/go", *ALIASES):
            for name in (path, path + "/child"):
                with self.subTest(name=name), self.assertRaisesRegex(ValueError, "already contains"):
                    assemble(base=BASE + [directory(name)])

    def test_requires_real_parent_directories(self):
        for name in PARENTS:
            others = [e for e in BASE if e[0] != name]
            for replacement in ([], [regular(name)], [(name, tarfile.SYMTYPE, 0o777, b"")]):
                with self.subTest(name=name, replacement=replacement):
                    with self.assertRaisesRegex(ValueError, "parent directories"):
                        assemble(base=others + replacement)

    def test_bad_terminators_and_truncated_gzip(self):
        inputs = (raw_tar(BASE), raw_tar(TOOLS))
        for i, raw in enumerate(inputs):
            args = [gzip.compress(data) for data in inputs]
            args[i] = args[i][:-1]
            with self.subTest(truncated=i), self.assertRaises(EOFError):
                build.assemble(*args)
            for bad in (raw[:-512], raw + b"\0", raw + b"!" * 512, raw + raw):
                args[i] = gzip.compress(bad)
                with self.subTest(input=i, size=len(bad)):
                    with self.assertRaisesRegex(ValueError, "terminator"):
                        build.assemble(*args)


class CheckedFileTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(dir=Path(__file__).parent)
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "input"
        self.data = b"pinned"
        self.pin = len(self.data), hashlib.sha256(self.data).hexdigest()
        self.path.write_bytes(self.data)

    def test_only_matching_regular_file(self):
        self.assertEqual(build.checked_file(self.path, self.pin), self.data)
        link = self.path.with_name("link")
        link.symlink_to(self.path.name)
        for path in (link, self.path.parent):
            with self.subTest(path=path), self.assertRaisesRegex(ValueError, "regular file"):
                build.checked_file(path, self.pin)
        for data in (self.data[:-1], self.data + b"x", b"edited"):
            self.path.write_bytes(data)
            with self.subTest(data=data), self.assertRaises(ValueError):
                build.checked_file(self.path, self.pin)

    def test_changes_between_stat_and_read(self):
        fstat = os.fstat

        def change_after_stat(fd):
            before = fstat(fd)
            self.path.write_bytes(changed)
            return before

        for changed in (self.data[:-1], self.data + b"x", b"edited"):
            self.path.write_bytes(self.data)
            with self.subTest(changed=changed), mock.patch.object(os, "fstat", change_after_stat):
                with self.assertRaisesRegex(ValueError, "invalid bytes"):
                    build.checked_file(self.path, self.pin)


class ImageBinding(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.image = Path(temp.name)
        ubuntu, scratch = b"base", b"pinned scratch"
        self.base = build.pad(ubuntu)
        self.scratch = self.image / "scratch.ext4.gz"
        self.scratch.write_bytes(scratch)
        self.manifest = self.image / "manifest.json"
        for attr, value in (
            ("INPUTS", {build.BASE: (len(ubuntu), build.sha(ubuntu))}),
            ("SCRATCH", (len(scratch), build.sha(scratch))),
        ):
            patch = mock.patch.object(build, attr, value)
            patch.start()
            self.addCleanup(patch.stop)
        self.proof = build.receipt(self.base)
        self.manifest.write_bytes(self.proof)

    def test_only_exact_base_and_sector_padding(self):
        self.assertEqual(build.verified(self.image, self.base), b"pinned scratch")
        for wrong in (b"base", self.base[:-1], self.base + bytes(512), self.base[:-1] + b"x",
                      b"X" + self.base[1:]):
            with self.assertRaisesRegex(ValueError, "Ubuntu"):
                build.verified(self.image, wrong)

    def test_receipt_does_not_authorize_a_different_image(self):
        replacement = b"forged scratch"
        self.scratch.write_bytes(replacement)
        with self.assertRaisesRegex(ValueError, "scratch.ext4.gz"):
            build.verified(self.image, self.base)
        self.manifest.write_bytes(self.proof.replace(build.SCRATCH[1].encode(),
                                                     build.sha(replacement).encode()))
        with self.assertRaisesRegex(ValueError, "manifest.json"):
            build.verified(self.image, self.base)

    def test_change_during_build_or_stale_manifest(self):
        with mock.patch.object(build, "recipe_hashes", return_value={"seed.py": "stale"}):
            with self.assertRaisesRegex(ValueError, "recipe changed"):
                build.verified(self.image, self.base)
        for name in ("seed.py", "build.py"):
            self.manifest.write_bytes(self.proof.replace(build.RECIPE[name].encode(), b"0" * 64))
            with self.assertRaisesRegex(ValueError, "manifest.json"):
                build.verified(self.image, self.base)

    def test_image_population_never_creates_guest_links_on_the_host(self):
        entries = [directory("usr"), regular("usr/plain"),
                   ("usr/alias", tarfile.SYMTYPE, 0o777, b""),
                   ("usr/alias/write", tarfile.REGTYPE, 0o644, b"x")]
        for path in ("a b", "a\nb", 'a"b', "a\\b"):
            with self.subTest(path=path), self.assertRaises(ValueError):
                seed.checked_name(path)
        with self.assertRaises(ValueError):
            list(seed.entries(gzip.compress(raw_tar(entries)), self.image))
        self.assertFalse((self.image / "usr").exists())


if __name__ == "__main__":
    unittest.main()
