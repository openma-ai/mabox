import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
import unittest

from mabox.apple_shim import APPLE_TOOLS, SHIM


@unittest.skipUnless(os.name == "posix", "the guest shim runs under a POSIX shell")
class AppleShimTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.mailbox = Path(tmp.name).resolve() / "job"
        self.queue = self.mailbox / "queue"
        self.queue.mkdir(parents=True)
        bin_dir = self.mailbox / "bin"
        bin_dir.mkdir()
        for tool in APPLE_TOOLS:
            shim = bin_dir / tool
            shim.write_text(SHIM)
            shim.chmod(0o755)
        self.env = dict(os.environ, MABOX_APPLE_MAILBOX=str(self.mailbox))
        self.env["PATH"] = str(bin_dir) + os.pathsep + self.env["PATH"]
        self.cwd = self.mailbox.parent / "build with spaces\n"
        self.cwd.mkdir()

    def invoke(self, tool, *args):
        # Let the nested shell resolve the executable through the injected PATH.
        proc = subprocess.Popen(
            ["sh", "-c", '"$@"', "build-step", tool, *args],
            env=self.env,
            cwd=self.cwd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )

        def reap():
            if proc.poll() is None:
                proc.kill()
            proc.communicate(timeout=5)

        self.addCleanup(reap)
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            for request in self.queue.glob("call.*/request"):
                return proc, request
            if proc.poll() is not None:
                self.fail(f"shim exited before publishing its request: {proc.communicate()!r}")
            time.sleep(0.01)
        self.fail("timed out waiting for the shim to publish its request")

    def test_nested_command_preserves_argv_cwd_output_and_status(self):
        args = ("-scheme", "My App", "", '"quoted"\nline two', "$(printf unsafe)")
        proc, request = self.invoke("xcodebuild", *args)
        fields = ("xcodebuild", str(self.cwd), *args)
        self.assertEqual(request.read_bytes(), b"\0".join(os.fsencode(f) for f in fields) + b"\0")

        call = request.parent
        stdout, stderr = b"out\0\xff", b"err\xfe\n"
        (call / "stdout").write_bytes(stdout)
        (call / "stderr").write_bytes(stderr)
        (call / "done.tmp").write_text("42\n")
        (call / "done.tmp").rename(call / "done")
        self.assertEqual(proc.communicate(timeout=5), (stdout, stderr))
        self.assertEqual(proc.returncode, 42)

    def test_mailbox_removal_releases_waiting_command(self):
        proc, request = self.invoke("simctl")
        self.assertEqual(request.read_bytes(), b"simctl\0" + os.fsencode(self.cwd) + b"\0")
        shutil.rmtree(self.mailbox)
        stdout, stderr = proc.communicate(timeout=5)
        self.assertEqual(stdout, b"")
        self.assertIn(b"Apple routing mailbox closed", stderr)
        self.assertEqual(proc.returncode, 125)

    def test_empty_done_file_does_not_prematurely_release_and_forwards_env(self):
        self.env["MABOX_APPLE_FORWARD_ENV"] = "CONFIGURATION,UNSET_VAR,BAD-KEY"
        self.env["CONFIGURATION"] = "Release"
        proc, request = self.invoke("xcodebuild", "-scheme", "Demo")
        call = request.parent
        self.assertEqual((call / "env").read_bytes(), b"CONFIGURATION=Release\x00")
        # Simulate open(O_CREAT) creating an empty `done` file before bytes are written.
        (call / "done").write_bytes(b"")
        time.sleep(0.15)
        self.assertIsNone(proc.poll())
        (call / "stdout").write_bytes(b"ok\n")
        (call / "stderr").write_bytes(b"")
        (call / "done").write_bytes(b"0\n")
        self.assertEqual(proc.communicate(timeout=5), (b"ok\n", b""))
        self.assertEqual(proc.returncode, 0)
