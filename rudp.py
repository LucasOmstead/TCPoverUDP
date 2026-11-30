"""Small reliable file transfer protocol built on UDP."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import os
import socket
import struct
import sys
import time
import zlib


MAGIC = 0x52554450  # RUDP
VERSION = 1
HEADER = struct.Struct("!IBBHIIHHI")
MAX_PAYLOAD = 1000
WINDOW = 32
RTO = 0.3
RETRIES = 30
SYN, ACK, FIN, DATA = 1, 2, 4, 8
MAX_FILE_SIZE = 0xFFFFFFFF


@dataclass
class Packet:
    flags: int
    seq: int = 0
    ack: int = 0
    window: int = WINDOW
    payload: bytes = b""

    def serialize(self) -> bytes:
        if len(self.payload) > MAX_PAYLOAD:
            raise ValueError("payload exceeds maximum packet size")
        head = HEADER.pack(
            MAGIC, VERSION, self.flags, self.window, self.seq, self.ack,
            len(self.payload), 0, 0,
        )
        checksum = zlib.crc32(head + self.payload) & 0xFFFFFFFF
        return head[:20] + struct.pack("!I", checksum) + self.payload

    @classmethod
    def deserialize(cls, data: bytes) -> "Packet":
        if len(data) < HEADER.size:
            raise ValueError("packet is shorter than its header")
        magic, version, flags, window, seq, ack, length, reserved, checksum = HEADER.unpack_from(data)
        if magic != MAGIC or version != VERSION or reserved != 0:
            raise ValueError("invalid packet header")
        if length > MAX_PAYLOAD or len(data) != HEADER.size + length:
            raise ValueError("invalid payload length")
        zeroed = data[:20] + b"\0\0\0\0" + data[HEADER.size:]
        if zlib.crc32(zeroed) & 0xFFFFFFFF != checksum:
            raise ValueError("packet checksum mismatch")
        return cls(flags, seq, ack, window, data[HEADER.size:])


def send_packet(sock: socket.socket, peer, packet: Packet) -> None:
    data = packet.serialize()
    if peer is None:
        sock.send(data)
    else:
        sock.sendto(data, peer)


def receive_packet(sock: socket.socket, timeout: float):
    sock.settimeout(timeout)
    try:
        try:
            sock.getpeername()
            connected = True
        except OSError:
            connected = False
        if connected:
            data = sock.recv(HEADER.size + MAX_PAYLOAD + 1)
            peer = None
        else:
            data, peer = sock.recvfrom(HEADER.size + MAX_PAYLOAD + 1)
        return Packet.deserialize(data), peer
    except socket.timeout:
        return None, None
    except (ValueError, OSError):
        return None, None


def ack_packet(sock: socket.socket, peer, ack: int, flags: int = ACK) -> None:
    send_packet(sock, peer, Packet(flags, ack=ack, window=WINDOW))


def receive_file(port: int, output_path: str) -> None:
    address = ("0.0.0.0", port)
    temp_path = output_path + ".part"
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(address)
    print(f"Waiting for a sender on UDP port {port}...", file=sys.stderr)

    peer = None
    for _ in range(RETRIES):
        packet, source = receive_packet(sock, RTO)
        if packet and packet.flags == SYN:
            peer = source
            ack_packet(sock, peer, 0, ACK | SYN)
            break
    if peer is None:
        sock.close()
        raise TimeoutError("sender handshake timed out")

    expected = 0
    buffered: dict[int, bytes] = {}
    try:
        with open(temp_path, "wb+") as output:
            while True:
                packet, source = receive_packet(sock, 1.0)
                if packet is None or source != peer:
                    continue
                if packet.flags == SYN:
                    ack_packet(sock, peer, 0, ACK | SYN)
                    continue
                if packet.flags == DATA:
                    end = packet.seq + len(packet.payload)
                    if (
                        packet.payload
                        and end <= MAX_FILE_SIZE
                        and expected <= packet.seq
                        and end - expected <= WINDOW * MAX_PAYLOAD
                    ):
                        buffered.setdefault(packet.seq, packet.payload)
                        while expected in buffered:
                            chunk = buffered.pop(expected)
                            output.seek(expected)
                            output.write(chunk)
                            expected += len(chunk)
                    ack_packet(sock, peer, expected)
                    continue
                if packet.flags == FIN and packet.seq == expected:
                    output.flush()
                    break

        # Repeat FIN-ACK in case it was lost; the sender's final ACK ends the wait.
        for _ in range(RETRIES):
            ack_packet(sock, peer, expected, ACK | FIN)
            packet, source = receive_packet(sock, RTO)
            if packet and source == peer and packet.flags == ACK and packet.ack == expected:
                break
        os.replace(temp_path, output_path)
        print(f"Received {expected} bytes -> {output_path}", file=sys.stderr)
    finally:
        sock.close()


def send_file(host: str, port: int, input_path: str) -> None:
    size = os.path.getsize(input_path)
    if size > MAX_FILE_SIZE:
        raise ValueError("file is too large for the 32-bit sequence space")

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.connect((host, port))
    peer_window = WINDOW
    try:
        established = False
        for _ in range(RETRIES):
            send_packet(sock, None, Packet(SYN))
            packet, _ = receive_packet(sock, RTO)
            if packet and packet.flags & (SYN | ACK) == (SYN | ACK):
                peer_window = max(1, min(packet.window, WINDOW))
                ack_packet(sock, None, 0)
                established = True
                break
        if not established:
            raise TimeoutError("sender handshake timed out")

        base = next_seq = 0
        eof = False
        outstanding: dict[int, bytes] = {}
        retries = 0
        with open(input_path, "rb") as source:
            while not eof or outstanding:
                while (
                    not eof
                    and len(outstanding) < peer_window
                    and next_seq - base < peer_window * MAX_PAYLOAD
                ):
                    payload = source.read(MAX_PAYLOAD)
                    if not payload:
                        eof = True
                        break
                    outstanding[next_seq] = payload
                    send_packet(sock, None, Packet(DATA, seq=next_seq, payload=payload))
                    next_seq += len(payload)

                packet, _ = receive_packet(sock, RTO)
                if packet and packet.flags & ACK and base <= packet.ack <= next_seq:
                    if packet.ack > base:
                        base = packet.ack
                        retries = 0
                        outstanding = {
                            seq: payload for seq, payload in outstanding.items()
                            if seq + len(payload) > base
                        }
                    peer_window = max(1, min(packet.window, WINDOW))
                    continue

                if packet is None and outstanding:
                    for seq, payload in outstanding.items():
                        send_packet(sock, None, Packet(DATA, seq=seq, payload=payload))
                    retries += 1
                    if retries >= RETRIES:
                        raise TimeoutError("data transfer timed out")

        for _ in range(RETRIES):
            send_packet(sock, None, Packet(FIN, seq=next_seq))
            packet, _ = receive_packet(sock, RTO)
            if packet and packet.flags & (ACK | FIN) == (ACK | FIN) and packet.ack == next_seq:
                ack_packet(sock, None, next_seq)
                print(f"Sent {next_seq} bytes from {input_path}", file=sys.stderr)
                return
        raise TimeoutError("file transfer close timed out")
    finally:
        sock.close()


def main() -> int:
    parser = argparse.ArgumentParser(description="Reliable file transfer over UDP")
    commands = parser.add_subparsers(dest="command", required=True)
    recv = commands.add_parser("recv", help="receive a file")
    recv.add_argument("port", type=int)
    recv.add_argument("output")
    send = commands.add_parser("send", help="send a file")
    send.add_argument("host")
    send.add_argument("port", type=int)
    send.add_argument("input")
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("port must be between 1 and 65535")
    try:
        if args.command == "recv":
            receive_file(args.port, args.output)
        else:
            send_file(args.host, args.port, args.input)
    except (OSError, ValueError, TimeoutError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
