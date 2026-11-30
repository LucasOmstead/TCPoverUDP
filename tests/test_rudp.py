import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

import rudp

ROOT = Path(__file__).resolve().parents[1]
PROGRAM = ROOT / "rudp.py"


class PacketTests(unittest.TestCase):
    def test_round_trip(self):
        packet = rudp.Packet(8, seq=1234, ack=456, payload=b"hello\0")
        self.assertEqual(rudp.Packet.deserialize(packet.serialize()), packet)

    def test_rejects_corruption_and_truncation(self):
        packet = rudp.Packet(8, payload=b"hello").serialize()
        with self.assertRaises(ValueError):
            rudp.Packet.deserialize(packet[:-1])
        damaged = packet[:-1] + bytes([packet[-1] ^ 1])
        with self.assertRaises(ValueError):
            rudp.Packet.deserialize(damaged)


class TransferTests(unittest.TestCase):
    def test_local_file_transfer(self):
        probe_receiver = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        probe_sender = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        probe_receiver.bind(("127.0.0.1", 0))
        probe_receiver.settimeout(0.25)
        probe_sender.sendto(b"probe", probe_receiver.getsockname())
        try:
            self.assertEqual(probe_receiver.recvfrom(16)[0], b"probe")
        except socket.timeout:
            self.skipTest("this environment blocks localhost UDP")
        finally:
            probe_receiver.close()
            probe_sender.close()
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "source.bin"
            target = Path(directory) / "target.bin"
            source.write_bytes(bytes(range(256)) * 777)
            probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
            probe.close()
            receiver = subprocess.Popen(
                [sys.executable, str(PROGRAM), "recv", str(port), str(target)],
                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
            )
            try:
                time.sleep(0.1)
                subprocess.run(
                    [sys.executable, str(PROGRAM), "send", "127.0.0.1", str(port), str(source)],
                    check=True, timeout=20, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                )
                _, error = receiver.communicate(timeout=5)
                self.assertEqual(receiver.returncode, 0, error.decode(errors="replace"))
                self.assertEqual(target.read_bytes(), source.read_bytes())
            finally:
                if receiver.poll() is None:
                    receiver.terminate()
                    receiver.wait(timeout=2)


if __name__ == "__main__":
    unittest.main()
