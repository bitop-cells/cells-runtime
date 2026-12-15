"""Exercise seed command generation with in-memory archives only."""

import io
from pathlib import Path
import stat
import tarfile
import tempfile
import unittest

import seed


def member(name, kind=tarfile.REGTYPE, link="", *, data=b"", mode=0o644, uid=0, gid=0):
    info = tarfile.TarInfo(name)
    info.type, info.linkname, info.size = kind, link, len(data)
    info.mode, info.uid, info.gid = mode, uid, gid
    return info, data


def archive(*members):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for info, data in members:
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


class SeedTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.tmp = Path(work.name)

    def assert_rejected(self, *members):
        data = archive(*members)
        with tempfile.TemporaryDirectory(dir=self.tmp) as work:
            tmp = Path(work)
            with self.assertRaises(ValueError):
                list(seed.entries(data, tmp))
            for path in tmp.iterdir():
                self.assertTrue(path.name.isdecimal() and stat.S_ISREG(path.lstat().st_mode))

    def test_only_numbered_inert_payloads_on_host(self):
        payload = b"\x00\xff\nhello"
        data = archive(member("bin", tarfile.DIRTYPE, mode=0o755),
                       member("bin/tool", data=payload, mode=0o755),
                       member("bin/alias", tarfile.SYMTYPE, "../bin/tool", mode=0o777),
                       member("empty"))
        commands = list(seed.entries(data, self.tmp))
        self.assertEqual([c for c in commands if " uid " not in c and " gid " not in c], [
            "mkdir /root", "sif /root mode 040755",
            "mkdir /root/bin", "sif /root/bin mode 040755",
            f"write {self.tmp}/1 /root/bin/tool", "sif /root/bin/tool mode 0100755",
            "symlink /root/bin/alias ../bin/tool", "sif /root/bin/alias mode 0120777",
            f"write {self.tmp}/3 /root/empty", "sif /root/empty mode 0100644",
        ])
        self.assertEqual({p.name for p in self.tmp.iterdir()}, {"1", "3"})
        for name, expected in (("1", payload), ("3", b"")):
            path = self.tmp / name
            mode = path.lstat().st_mode
            self.assertTrue(stat.S_ISREG(mode))
            self.assertEqual(mode & 0o111, 0)
            self.assertEqual(path.read_bytes(), expected)

    def test_restores_ownership_including_zero(self):
        data = archive(member("d", tarfile.DIRTYPE, gid=17), member("d/file", uid=23),
                       member("link", tarfile.SYMTYPE, "d/file"), member("plain"))
        commands = list(seed.entries(data, self.tmp))
        self.assertCountEqual([c for c in commands if " uid " in c or " gid " in c], [
            "sif /root uid 0", "sif /root gid 0",
            "sif /root/d uid 0", "sif /root/d gid 17",
            "sif /root/d/file uid 23", "sif /root/d/file gid 0",
            "sif /root/link uid 0", "sif /root/link gid 0",
            "sif /root/plain uid 0", "sif /root/plain gid 0",
        ])

    def test_hard_links_increment_original_count_without_host_links(self):
        data = archive(member("file", data=b"x"), member("a", tarfile.LNKTYPE, "file"),
                       member("b", tarfile.LNKTYPE, "file"))
        commands = list(seed.entries(data, self.tmp))
        self.assertEqual([c for c in commands if c.startswith("ln ") or " links_count " in c], [
            "ln /root/file /root/a", "sif /root/file links_count 2",
            "ln /root/file /root/b", "sif /root/file links_count 3",
        ])
        self.assertEqual(list(self.tmp.iterdir()), [self.tmp / "0"])
        self.assertEqual((self.tmp / "0").lstat().st_nlink, 1)

    def test_hard_links_require_an_earlier_regular_file(self):
        link = member("alias", tarfile.LNKTYPE, "target")
        self.assert_rejected(link)
        self.assert_rejected(link, member("target"))
        self.assert_rejected(member("target", tarfile.DIRTYPE), link)
        self.assert_rejected(member("target", tarfile.SYMTYPE, "elsewhere"), link)

    def test_invalid_trees_and_duplicates(self):
        directory = member("d", tarfile.DIRTYPE)
        for name in ("/abs", ".", "..", "d/.", "d/..", "d/../x", "d/./x", "d//x", "d/"):
            with self.subTest(name=name):
                self.assert_rejected(directory, member(name))
        self.assert_rejected(member("d/file"), directory)
        self.assert_rejected(member("file"), member("file/child"))
        self.assert_rejected(directory, directory)
        self.assert_rejected(directory, member("d"))
        self.assert_rejected(member("file"), member("file"))

    def test_symlink_cannot_be_a_parent(self):
        tmp = self.tmp / "payloads"
        tmp.mkdir(mode=0o700)
        data = archive(member("out", tarfile.SYMTYPE, ".."), member("out/child", data=b"x"))
        with self.assertRaisesRegex(ValueError, "invalid guest tree"):
            list(seed.entries(data, tmp))
        self.assertEqual(list(tmp.iterdir()), [])
        self.assertEqual(list(self.tmp.iterdir()), [tmp])

    def test_special_entries(self):
        for kind in (tarfile.FIFOTYPE, tarfile.CHRTYPE, tarfile.BLKTYPE, b"?"):
            with self.subTest(kind=kind):
                self.assert_rejected(member("special", kind))

    def test_command_tokens(self):
        safe = "dir/é_1.2:@!+[]-"
        self.assertEqual(seed.checked_name(safe), safe)
        for name in ("", "a b", "a\tb", "a\nb", "a\rb", 'a"b', "a'b", "a\\b", "a;b", "a\0b"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                seed.checked_name(name)
        self.assert_rejected(member("a\nmkdir"))
        for link in ("-option", "a b", "a\nmkdir"):
            with self.subTest(link=link):
                self.assert_rejected(member("link", tarfile.SYMTYPE, link))


if __name__ == "__main__":
    unittest.main()
