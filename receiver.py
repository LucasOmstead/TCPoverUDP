"""Receiver side: handshake, reorder buffering, file writing, and close."""

import os
import socket
import sys
from threading import Event

from packet import ACK, DATA, FIN, MAX_PAYLOAD, SYN, WINDOW, Packet
from settings import MAX_FILE_SIZE, RETRIES, RTO
from transport import receive_packet, send_ack, send_packet


class MessageReceiver:
    """Listen for peer DATA/ACK packets and deliver each message once."""

    def __init__(self, sock: socket.socket, peer, stopping: Event,
                 on_ack, on_message, on_error, expected_seq: int = 0,
                 local_next_seq: int = 0, reack_synack: bool = False):
        self.socket = sock
        self.peer = peer
        self.stopping = stopping
        self.on_ack = on_ack
        self.on_message = on_message
        self.on_error = on_error
        self.expected = expected_seq
        self.local_next_seq = local_next_seq
        self.reack_synack = reack_synack

    def run(self) -> None:
        """Receive packets until shutdown, acknowledging messages in order."""
        while not self.stopping.is_set():
            try:
                packet, source = receive_packet(self.socket, 0.2)
            except OSError as error:
                if not self.stopping.is_set():
                    self.on_error(error)
                    self.stopping.set()
                return

            if packet is None or source != self.peer:
                continue
            if packet.flags == (SYN | ACK) and self.reack_synack:
                # The peer may retransmit SYN-ACK if our handshake ACK was lost.
                send_packet(
                    self.socket,
                    Packet(ACK, seq=self.local_next_seq, ack=packet.seq + 1),
                    self.peer,
                )
            elif packet.flags == ACK:
                self.on_ack(packet.ack)
            elif packet.flags == DATA:
                message = None
                if (
                    packet.seq == self.expected
                    and packet.payload
                    and self.expected + len(packet.payload) <= MAX_FILE_SIZE
                ):
                    self.expected += len(packet.payload)
                    message = packet.payload.decode("utf-8", errors="replace")
                # ACK duplicates too, so a lost ACK does not cause duplicate display.
                send_ack(self.socket, self.expected, self.peer)
                if message is not None:
                    self.on_message(message)


def receive_file(port: int, output_path: str) -> None:
    """Receive one file on the given UDP port and save it at output_path."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("0.0.0.0", port))
    temp_path = output_path + ".part"
    print(f"Waiting for a sender on UDP port {port}...", file=sys.stderr)

    # Remember the first sender and answer its SYN to establish this transfer.
    peer = None
    for _ in range(RETRIES):
        packet, source = receive_packet(sock, RTO)
        if packet and packet.flags == SYN:
            peer = source
            send_ack(sock, 0, peer, SYN)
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
                    send_ack(sock, 0, peer, SYN)
                    continue

                # Store packets within the receive window, then write contiguous bytes.
                if packet.flags == DATA:
                    end = packet.seq + len(packet.payload)
                    in_window = (
                        packet.payload
                        and end <= MAX_FILE_SIZE
                        and expected <= packet.seq
                        and end - expected <= WINDOW * MAX_PAYLOAD
                    )
                    if in_window:
                        buffered.setdefault(packet.seq, packet.payload)
                        while expected in buffered:
                            chunk = buffered.pop(expected)
                            output.seek(expected)
                            output.write(chunk)
                            expected += len(chunk)
                    send_ack(sock, expected, peer)
                    continue

                # FIN is accepted only when all file bytes are already in order.
                if packet.flags == FIN and packet.seq == expected:
                    output.flush()
                    break

        # Repeat FIN-ACK in case it was lost; the sender's final ACK ends the wait.
        for _ in range(RETRIES):
            send_ack(sock, expected, peer, FIN)
            packet, source = receive_packet(sock, RTO)
            if packet and source == peer and packet.flags == ACK and packet.ack == expected:
                break

        os.replace(temp_path, output_path)
        print(f"Received {expected} bytes -> {output_path}", file=sys.stderr)
    finally:
        sock.close()
