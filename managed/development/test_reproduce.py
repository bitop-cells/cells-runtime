"""Exercise the offline build wrapper without starting any external processes."""

import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

import reproduce

CLIENT = ["docker", "--host", "unix:///var/run/docker.sock"]
ENV = {"PATH": "/bin", "HOME": "/home/test"}
TOKEN, CID = "ab" * 16, "12ef" * 16


class ReproduceTests(unittest.TestCase):
    def setUp(self):
        self.docker = mock.Mock(spec=subprocess, DEVNULL=subprocess.DEVNULL)
        for patch in (mock.patch.object(reproduce, "subprocess", self.docker),
                      mock.patch.object(reproduce.time, "sleep"),
                      mock.patch.object(reproduce.secrets, "token_hex", return_value=TOKEN)):
            patch.start()
            self.addCleanup(patch.stop)
        self.timeout = subprocess.TimeoutExpired("docker run", 3)

    def test_local_context_and_clean_environment(self):
        env = dict(ENV, DOCKER_HOST="tcp://remote", DOCKER_CONTEXT="other",
                   DOCKER_CONFIG="/other", CELLS_BUILDER="other", CELLS_TEST="1")
        for system, context in (("Darwin", "desktop-linux"), ("Linux", "default")):
            with self.subTest(system=system), mock.patch.dict(os.environ, env, clear=True), \
                    mock.patch.object(os, "uname") as uname:
                uname.return_value.sysname = system
                self.docker.check_output.return_value = CLIENT[-1] + "\n"
                self.assertEqual(reproduce.docker_client(), (CLIENT, ENV))
                self.docker.check_output.assert_called_with(
                    ["docker", "context", "inspect", context, "--format", "{{.Endpoints.docker.Host}}"],
                    env=ENV, text=True, timeout=10)

    def test_reject_nonlocal_context(self):
        for host in ("tcp://remote", "ssh://remote", "unix://relative", ""):
            with self.subTest(host=host), self.assertRaisesRegex(ValueError, "local Docker"):
                self.docker.check_output.return_value = host
                reproduce.docker_client()

    def timed_out_build(self, replies, rm_status=0):
        self.docker.reset_mock()
        result = subprocess.CompletedProcess("docker rm", rm_status)
        self.docker.run.side_effect = [self.timeout] + [result] * 6
        self.docker.check_output.side_effect = replies
        reproduce.builder(CLIENT, ENV, ["image"], timeout=3)

    def test_cleanup_racing_auto_remove_and_delayed_create(self):
        name, label = "cells-dev-" + TOKEN, "cells.development=" + TOKEN
        start = [*CLIENT, "run", "--rm", "--name", name, "--label", label, "image"]
        query = [*CLIENT, "ps", "-aq", "--no-trunc", "--filter", f"name=^/{name}$",
                 "--filter", "label=" + label]
        run = mock.call.run(start, env=ENV, check=True, timeout=3)
        poll = mock.call.check_output(query, env=ENV, timeout=5, text=True)
        remove = mock.call.run([*CLIENT, "rm", "-fv", CID], env=ENV, timeout=8,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        final = mock.call.check_output(query, env=ENV, timeout=5)
        for delay, status in ((None, 0), (0, 1), (5, 0)):
            with self.subTest(delay=delay):
                replies = [""] * 6 + [b""]
                calls = [run] + [poll] * 6 + [final]
                if delay is not None:
                    replies[delay] = CID + "\n"
                    calls.insert(delay + 2, remove)
                with self.assertRaises(subprocess.TimeoutExpired) as error:
                    self.timed_out_build(replies, status)
                self.assertIs(error.exception, self.timeout)
                self.assertEqual(self.docker.method_calls, calls)

    def test_never_remove_unexpected_or_ambiguous_ids(self):
        for reply in (CID[:12], "z" * 64, CID + "\n" + "a" * 64):
            with self.subTest(reply=reply):
                with self.assertRaisesRegex(RuntimeError, "ambiguous"):
                    self.timed_out_build([reply])
                self.docker.run.assert_called_once()

    def test_cleanup_must_confirm_absence(self):
        with self.assertRaisesRegex(RuntimeError, "still present"):
            self.timed_out_build([CID] * 6 + [CID.encode()], rm_status=1)
        failure = subprocess.CalledProcessError(1, "docker ps")
        for replies in ([failure], [""] * 6 + [failure]):
            with self.assertRaises(subprocess.CalledProcessError) as error:
                self.timed_out_build(replies)
            self.assertIs(error.exception, failure)

    def test_replacement_after_first_removal_is_never_removed(self):
        with self.assertRaisesRegex(RuntimeError, "ambiguous"):
            self.timed_out_build([CID, "", "a" * 64])
        self.assertEqual(self.docker.run.call_count, 2)
        self.assertEqual(self.docker.run.call_args.args[0][-1], CID)

    @mock.patch.object(os, "getuid", return_value=501)
    def test_existing_output_untouched(self, _uid):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "image"
            output.mkdir()
            drive = output / "scratch.ext4.gz"
            drive.write_bytes(b"original")
            with self.assertRaisesRegex(ValueError, "new output"):
                reproduce.reproduce(Path(tmp), output)
            self.assertEqual(self.docker.method_calls, [])
            with self.assertRaises(FileExistsError):
                reproduce.publish(output, b"new", b"proof")
            self.assertEqual(list(output.iterdir()), [drive])
            self.assertEqual(drive.read_bytes(), b"original")

    def test_partial_publication_removed(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "image"
            with self.assertRaises(TypeError):  # Fail the second write after both files exist.
                reproduce.publish(output, b"drive", None)
            self.assertEqual(list(Path(tmp).iterdir()), [])


if __name__ == "__main__":
    unittest.main()
