import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from queue import Queue

from packet import Packet
from server import ConnectionState, MessageServer

ROOT = Path(__file__).resolve().parents[1]
PROGRAM = ROOT / "rudp.py"


def free_udp_port():
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()
    return port


class PacketTests(unittest.TestCase):
    def test_round_trip(self):
        packet = Packet(8, seq=1234, ack=456, payload=b"hello\0")
        self.assertEqual(Packet.deserialize(packet.serialize()), packet)

    def test_rejects_corruption_and_truncation(self):
        packet = Packet(8, payload=b"hello").serialize()
        with self.assertRaises(ValueError):
            Packet.deserialize(packet[:-1])
        damaged = packet[:-1] + bytes([packet[-1] ^ 1])
        with self.assertRaises(ValueError):
            Packet.deserialize(damaged)


class TransferTests(unittest.TestCase):
    def test_two_message_servers_exchange_text_and_file(self):
        received_by_a = Queue()
        received_by_b = Queue()
        port_a = free_udp_port()
        port_b = free_udp_port()
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "sample.bin"
            source.write_bytes(bytes(range(256)) * 50)
            receive_directory = Path(directory) / "received"
            receive_directory.mkdir()
            server_b = MessageServer(
                port_b, "listen", received_by_b.put,
                receive_directory=str(receive_directory),
            )
            listen_errors = []

            def listen_for_peer():
                try:
                    server_b.start()
                except Exception as error:
                    listen_errors.append(error)

            listener = threading.Thread(target=listen_for_peer)
            listener.start()
            time.sleep(0.05)
            server_a = MessageServer(
                port_a, "connect", received_by_a.put, "127.0.0.1", port_b,
            )
            try:
                server_a.start()
                listener.join(timeout=3)
                self.assertFalse(listener.is_alive(), "listener handshake did not finish")
                self.assertEqual(listen_errors, [])
                self.assertEqual(server_a.state, ConnectionState.ESTABLISHED)
                self.assertEqual(server_b.state, ConnectionState.ESTABLISHED)
                server_a.send_message("hello from A")
                self.assertEqual(received_by_b.get(timeout=3), "hello from A")
                server_b.send_message("reply from B")
                self.assertEqual(received_by_a.get(timeout=3), "reply from B")

                server_a.send_file(str(source))
                self.assertEqual(
                    received_by_b.get(timeout=5), "Received file: sample.bin_received",
                )
                saved_file = receive_directory / "sample.bin_received"
                self.assertEqual(saved_file.read_bytes(), source.read_bytes())
            finally:
                server_a.close()
                server_b.close()
                listener.join(timeout=1)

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
