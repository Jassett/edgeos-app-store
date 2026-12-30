"""Opt-in native smoke test. TERMINAL_BUILD_DIR points to the host build."""
import os
from pathlib import Path
import pty
import select
import subprocess
import tempfile
import termios
import time
import unittest


@unittest.skipUnless(os.environ.get("TERMINAL_BUILD_DIR"), "Set TERMINAL_BUILD_DIR to a native game build")
class TerminalGame(unittest.TestCase):
    def play(self, quit_key, *, debug=False, answer=True):
        root = Path(os.environ["TERMINAL_BUILD_DIR"]).resolve()
        with tempfile.TemporaryDirectory() as work:
            master, slave = pty.openpty()
            self.addCleanup(os.close, master)
            self.addCleanup(os.close, slave)
            termios.tcsetwinsize(slave, (0, 0) if debug else (30, 120))
            initial = termios.tcgetattr(slave)
            data = bytearray()

            def pump(seconds):
                until = time.monotonic() + seconds
                while (left := until - time.monotonic()) > 0:
                    if select.select([master], [], [], min(.03, left))[0]:
                        data.extend(os.read(master, 65536))
                    elif proc.poll() is not None:
                        return

            def until(marker, timeout=4.0):
                deadline = time.monotonic() + timeout
                while marker not in data and time.monotonic() < deadline and proc.poll() is None:
                    pump(.05)
                self.assertTrue(marker in data, f"Missing {marker!r} after {len(data)} bytes")

            with subprocess.Popen([root / "engine", "-iwad", root / "phase1.wad",
                                   "-nosound", "-skill", "2", "-warp", "1", "1"],
                                  cwd=work, env=dict(os.environ, HOME=work, TERM="xterm-256color"),
                                  stdin=slave, stdout=slave, stderr=slave) as proc:
                try:
                    if debug:
                        until(b"\x1b[6n")
                        if answer:
                            os.write(master, b"\x1b[20;")
                            pump(.015)
                            os.write(master, b"100R")
                    until(b"FREEDOOM")
                    # Count from the actual first frame. The first cold start on macOS
                    # can take longer and the engine ignores fire during the initial wipe.
                    pump(1.85)
                    if debug:
                        self.assertIn(b"Q Exit", data)
                        self.assertIn(b"\x1b[20;24H" if answer else b"\x1b[20;14H", data)
                        self.assertNotRegex(bytes(data), rb"\x1b\[(2[1-9]|[3-9][0-9]);[0-9]+H")
                    else:
                        self.assertNotIn(b"\x1b[6n", data)
                    self.assertIn(b"FREEDOOM", data)
                    self.assertIn(b"AMMO  50", data)
                    self.assertIn(b"\x1b[?1049h", data)
                    os.write(master, b" ")
                    until(b"AMMO  49", timeout=1.5)
                    os.write(master, b"\x1b[")
                    pump(.025)
                    os.write(master, b"A")
                    pump(.20)
                    termios.tcsetwinsize(slave, (10, 28))
                    pump(.22)
                    self.assertIn(b"Resize to 36", data)
                    before = len(data)
                    termios.tcsetwinsize(slave, (44, 146))
                    pump(.30)
                    self.assertIn(b"FREEDOOM", data[before:])
                    os.write(master, quit_key)
                    pump(.40)
                    self.assertEqual(proc.poll(), 0)
                    self.assertIn(b"\x1b[?1049l", data)
                    self.assertEqual(termios.tcgetattr(slave), initial)
                finally:
                    if proc.poll() is None:
                        proc.kill()

    def test_unifi_debug_geometry(self):
        self.play(b"q", debug=True)

    def test_unifi_debug_no_response(self):
        self.play(b"q", debug=True, answer=False)

    def test_quit(self):
        self.play(b"q")

    def test_interrupt(self):
        self.play(b"\x03")


if __name__ == "__main__":
    unittest.main()
