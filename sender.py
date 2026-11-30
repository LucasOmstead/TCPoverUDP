"""Sender side: handshake, windowed file data, retransmission, and close."""

import os
from queue import Empty, Queue
import socket
import sys
from threading import Condition, Event

from packet import ACK, DATA, FIN, MAX_PAYLOAD, SYN, WINDOW, Packet
from settings import MAX_FILE_SIZE, RETRIES, RTO
from transport import receive_packet, send_ack, send_packet


class MessageSender:
    """Queue short messages and reliably send them one packet at a time."""

    def __init__(self, sock: socket.socket, peer, stopping: Event, on_error,
                 initial_seq: int = 0):
        self.socket = sock
        self.peer = peer
        self.stopping = stopping
        self.on_error = on_error
        self.initial_seq = initial_seq
        self.outgoing: Queue = Queue()
        self.ack_condition = Condition()
        self.acknowledged = 0
        self.waiting_end = 0

    def send_message(self, message: str) -> None:
        payload = message.encode("utf-8")
        if not payload:
            raise ValueError("message cannot be empty")
        if len(payload) > MAX_PAYLOAD:
            raise ValueError(f"message must be at most {MAX_PAYLOAD} UTF-8 bytes")
        if self.stopping.is_set():
            raise RuntimeError("message server is stopped")
        self.outgoing.put(payload)

    def acknowledge(self, ack: int) -> None:
        """Wake the send loop when the peer advances its cumulative ACK."""
        with self.ack_condition:
            if self.acknowledged <= ack <= self.waiting_end:
                self.acknowledged = ack
                self.ack_condition.notify_all()

    def wake(self) -> None:
        """Unblock the thread during shutdown."""
        self.outgoing.put(None)
        with self.ack_condition:
            self.ack_condition.notify_all()

    def run(self) -> None:
        """Read queued messages and retransmit each until it is acknowledged."""
        next_seq = self.initial_seq
        while not self.stopping.is_set():
            try:
                payload = self.outgoing.get(timeout=0.2)
            except Empty:
                continue
            if payload is None:
                return

            end = next_seq + len(payload)
            if end > MAX_FILE_SIZE:
                self.on_error(ValueError("message connection sequence space exhausted"))
                self.stopping.set()
                return
            with self.ack_condition:
                self.waiting_end = end
            packet = Packet(DATA, seq=next_seq, payload=payload)

            for _ in range(RETRIES):
                if self.stopping.is_set():
                    return
                try:
                    send_packet(self.socket, packet, self.peer)
                except OSError as error:
                    self.on_error(error)
                    self.stopping.set()
                    return

                with self.ack_condition:
                    if self.acknowledged >= end:
                        next_seq = end
                        break
                    self.ack_condition.wait(timeout=RTO)
                    if self.acknowledged >= end:
                        next_seq = end
                        break
            else:
                self.on_error(TimeoutError("message delivery timed out"))
                self.stopping.set()
                return


def send_file(host: str, port: int, input_path: str) -> None:
    """Send one file reliably to the receiver listening at host:port."""
    if os.path.getsize(input_path) > MAX_FILE_SIZE:
        raise ValueError("file is too large for the 32-bit sequence space")

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.connect((host, port))
    peer_window = WINDOW
    try:
        # Establish the connection and learn how many packets the receiver can accept.
        established = False
        for _ in range(RETRIES):
            send_packet(sock, Packet(SYN))
            packet, _ = receive_packet(sock, RTO, connected=True)
            if packet and packet.flags & (SYN | ACK) == (SYN | ACK):
                peer_window = max(1, min(packet.window, WINDOW))
                send_ack(sock, 0)
                established = True
                break
        if not established:
            raise TimeoutError("sender handshake timed out")

        # Keep a bounded set of unacknowledged chunks and resend it after a timeout.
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
                    send_packet(sock, Packet(DATA, seq=next_seq, payload=payload))
                    next_seq += len(payload)

                packet, _ = receive_packet(sock, RTO, connected=True)
                if packet and packet.flags & ACK and base <= packet.ack <= next_seq:
                    if packet.ack > base:
                        base = packet.ack
                        retries = 0
                        outstanding = {
                            seq: data for seq, data in outstanding.items()
                            if seq + len(data) > base
                        }
                    peer_window = max(1, min(packet.window, WINDOW))
                    continue

                if packet is None and outstanding:
                    for seq, data in outstanding.items():
                        send_packet(sock, Packet(DATA, seq=seq, payload=data))
                    retries += 1
                    if retries >= RETRIES:
                        raise TimeoutError("data transfer timed out")

        # FIN is retried until the receiver confirms the complete byte count.
        for _ in range(RETRIES):
            send_packet(sock, Packet(FIN, seq=next_seq))
            packet, _ = receive_packet(sock, RTO, connected=True)
            if packet and packet.flags & (ACK | FIN) == (ACK | FIN) and packet.ack == next_seq:
                send_ack(sock, next_seq)
                print(f"Sent {next_seq} bytes from {input_path}", file=sys.stderr)
                return
        raise TimeoutError("file transfer close timed out")
    finally:
        sock.close()
