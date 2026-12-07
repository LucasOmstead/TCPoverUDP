"""Receiver side: handshake, reorder buffering, file writing, and close."""

import os
import socket
import sys
from threading import Event

from packet import ACK, DATA, FILE_DATA, FILE_END, FILE_START, FIN, MAX_PAYLOAD, SYN, WINDOW, Packet
from settings import FILE_METADATA, FILE_SIZE, MAX_FILE_SIZE, RETRIES, RTO
from transport import receive_packet, send_ack, send_packet


class MessageReceiver:
    """Listen for peer DATA/ACK packets and deliver each message once."""

    def __init__(self, sock: socket.socket, peer, stopping: Event,
                 on_ack, on_message, on_error, expected_seq: int = 0,
                 local_next_seq: int = 0, reack_synack: bool = False,
                 receive_directory: str | None = None, on_file=None):
        self.socket = sock
        self.peer = peer
        self.stopping = stopping
        self.on_ack = on_ack
        self.on_message = on_message
        self.on_error = on_error
        self.expected = expected_seq
        self.local_next_seq = local_next_seq
        self.reack_synack = reack_synack
        self.receive_directory = receive_directory or os.getcwd()
        self.on_file = on_file or (lambda name: self.on_message(f"Received file: {name}"))
        self.incoming_file = None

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
            elif packet.flags == FILE_START:
                self._start_file(packet)
                send_ack(self.socket, self.expected, self.peer)
            elif packet.flags == FILE_DATA:
                self._write_file_chunk(packet)
                send_ack(self.socket, self.expected, self.peer)
            elif packet.flags == FILE_END:
                received_name = self._finish_file(packet)
                send_ack(self.socket, self.expected, self.peer)
                if received_name is not None:
                    self.on_file(received_name)

    def _start_file(self, packet: Packet) -> None:
        """Validate the announced name and open a temporary destination file."""
        if packet.seq != self.expected or self.incoming_file is not None:
            return
        if len(packet.payload) < FILE_METADATA.size:
            return
        size, name_length = FILE_METADATA.unpack_from(packet.payload)
        if size > MAX_FILE_SIZE or len(packet.payload) != FILE_METADATA.size + name_length:
            return
        try:
            name = packet.payload[FILE_METADATA.size:].decode("utf-8")
        except UnicodeDecodeError:
            return
        name = os.path.basename(name.replace("\\", "/"))
        if not name or name in (".", ".."):
            return

        final_path = os.path.join(self.receive_directory, name + "_received")
        temp_path = final_path + ".part"
        try:
            output = open(temp_path, "wb")
        except OSError as error:
            self.on_error(error)
            return

        self.incoming_file = {
            "name": name,
            "size": size,
            "received": 0,
            "output": output,
            "temp_path": temp_path,
            "final_path": final_path,
        }
        self.expected += len(packet.payload)

    def _write_file_chunk(self, packet: Packet) -> None:
        """Write only the next expected file bytes, then advance the cumulative ACK."""
        current = self.incoming_file
        if current is None or packet.seq != self.expected:
            return
        if current["received"] + len(packet.payload) > current["size"]:
            return
        current["output"].write(packet.payload)
        current["received"] += len(packet.payload)
        self.expected += len(packet.payload)

    def _finish_file(self, packet: Packet):
        """Rename the temporary file only after the advertised byte count matches."""
        current = self.incoming_file
        if current is None or packet.seq != self.expected or len(packet.payload) != FILE_SIZE.size:
            return None
        (declared_size,) = FILE_SIZE.unpack(packet.payload)
        if declared_size != current["size"] or current["received"] != current["size"]:
            return None

        try:
            current["output"].flush()
            current["output"].close()
            os.replace(current["temp_path"], current["final_path"])
        except OSError as error:
            self.incoming_file = None
            self.on_error(error)
            return None

        self.incoming_file = None
        self.expected += len(packet.payload)
        return os.path.basename(current["final_path"])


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
