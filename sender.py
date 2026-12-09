# Sender class to handle sending messages and files

import os
from queue import Empty, Queue
# import socket
import sys
from threading import Condition, Event

from packet import ACK, DATA, FILE_DATA, FILE_END, FILE_START, FIN, MAX_PAYLOAD, SYN, Packet
from settings import FILE_METADATA, FILE_SIZE, MAX_FILE_SIZE, RETRIES, RTO, WINDOW_PACKETS
from transport import receive_packet, send_ack, send_packet

# Send messages.  Will retry until an ACK packet is received.
class MessageSender:

    def __init__(self, sock, peer=None, stopping = None,
                 initial_seq = 0,
                 external_acks = True):
        self.socket = sock
        self.peer = peer
        self.stopping = stopping or Event()
        self.next_seq = initial_seq
        self.external_acks = external_acks
        self.outgoing = Queue()
        self.ack_condition = Condition()
        self.acknowledged = initial_seq
        self.waiting_end = initial_seq

    # Keep a fixed number of packets in flight; cumulative ACKs open slots in the window.
    def send_data(self, data, packet_type=DATA):
        if self.next_seq + len(data) > MAX_FILE_SIZE:
            raise ValueError("data exceeds the 32-bit sequence space")

        base = self.next_seq
        offset = 0
        outstanding = {}
        retries = 0
        while offset < len(data) or outstanding:
            while offset < len(data) and len(outstanding) < WINDOW_PACKETS:
                chunk = data[offset:offset + MAX_PAYLOAD]
                end = self.next_seq + len(chunk)
                with self.ack_condition:
                    self.waiting_end = end
                outstanding[self.next_seq] = (packet_type, chunk)
                send_packet(self.socket, Packet(packet_type, seq=self.next_seq, payload=chunk), self.peer)
                self.next_seq = end
                offset += len(chunk)

            if not outstanding:
                break

            ack = self._next_ack(base)
            if ack is not None and base < ack <= self.next_seq:
                if ack > base:
                    base = ack
                    retries = 0
                    outstanding = {seq: item for seq, item in outstanding.items() if seq + len(item[1]) > base}
                continue

            # On timeout, resend all packets that remain unacknowledged.
            if outstanding:
                for seq, (flags, chunk) in outstanding.items():
                    send_packet(self.socket, Packet(flags, seq=seq, payload=chunk), self.peer)
                retries += 1
                if retries >= RETRIES:
                    raise TimeoutError("data transfer timed out")

        return self.next_seq

    def _next_ack(self, base):
        # In chat mode, the receiver thread owns the socket and notifies the sender of ACKs.
        if self.external_acks:
            with self.ack_condition:
                if self.acknowledged > base:
                    return self.acknowledged
                self.ack_condition.wait(timeout=RTO)
                return self.acknowledged if self.acknowledged > base else None

        # File mode has no inbound data stream, so this call can read ACKs directly.
        packet, _ = receive_packet(self.socket, RTO, connected=True)
        if packet and packet.flags & ACK and base <= packet.ack <= self.next_seq:
            return packet.ack
        return None

    # Adds message to the queue to be sent
    def send_message(self, message):
        payload = message.encode()
        if not payload:
            raise ValueError("message cannot be empty")
        if len(payload) > MAX_PAYLOAD:
            raise ValueError(f"message must be at most {MAX_PAYLOAD} UTF-8 bytes")
        if self.stopping.is_set():
            raise RuntimeError("message server is stopped")
        self.outgoing.put(("message", payload))

    # Adds a file's name to the queue so it knows to be sent
    def send_file(self, path):
        size = os.path.getsize(path)
        name = os.path.basename(path).encode()
        if size > MAX_FILE_SIZE:
            raise ValueError("file is too large for the 32-bit sequence space")
        if not name or FILE_METADATA.size + len(name) > MAX_PAYLOAD:
            raise ValueError("filename is too long to send")
        if self.stopping.is_set():
            raise RuntimeError("message server is stopped")
        self.outgoing.put(("file", path))

    # Used by the receiver to tell the sender when the ACK has updated so it knows which packets it needs to keep resending.
    def acknowledge(self, ack):
        with self.ack_condition:
            if self.acknowledged < ack <= self.waiting_end:
                self.acknowledged = ack
                self.ack_condition.notify_all()

    # Used during shutdown to unblock the sending thread
    def wake(self):
        self.outgoing.put(None)
        with self.ack_condition:
            self.ack_condition.notify_all()

    # Primary function that will repeatedly send messages and files in the outgoing queue.
    def run(self):
        while not self.stopping.is_set():
            try:
                item = self.outgoing.get(timeout=0.2)
            except Empty:
                continue
            if item is None:
                return
            try:
                kind, payload = item
                if kind == "message":
                    self.send_data(payload)
                else:
                    self._send_file(payload)
            except (OSError, TimeoutError, ValueError):
                self.stopping.set()
                return

    # Gets bytes for the file and sends it with send_data
    def _send_file(self, path):
        data = file_to_bytes(path)
        name = os.path.basename(path).encode()
        metadata = FILE_METADATA.pack(len(data), len(name)) + name
        self.send_data(metadata, FILE_START)
        self.send_data(data, FILE_DATA)
        self.send_data(FILE_SIZE.pack(len(data)), FILE_END)
        print(f"Sent file: {path}", file=sys.stderr)


# def send_file(host: str, port: int, input_path: str) -> None:
#     """Handshake, then send file bytes through the shared sender class."""
#     if os.path.getsize(input_path) > MAX_FILE_SIZE:
#         raise ValueError("file is too large for the 32-bit sequence space")

#     sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
#     sock.connect((host, port))
#     peer_window = WINDOW
#     try:
#         # Establish the connection and learn how many packets the receiver can accept.
#         established = False
#         for _ in range(RETRIES):
#             send_packet(sock, Packet(SYN))
#             packet, _ = receive_packet(sock, RTO, connected=True)
#             if packet and packet.flags & (SYN | ACK) == (SYN | ACK):
#                 peer_window = max(1, min(packet.window, WINDOW))
#                 send_ack(sock, 0)
#                 established = True
#                 break
#         if not established:
#             raise TimeoutError("sender handshake timed out")

#         # File transfer uses the same sender with a sliding window and direct ACK reads.
#         sender = MessageSender(sock, window=peer_window, external_acks=False)
#         next_seq = sender.send_data(file_to_bytes(input_path))

#         # FIN is retried until the receiver confirms the complete byte count.
#         for _ in range(RETRIES):
#             send_packet(sock, Packet(FIN, seq=next_seq))
#             packet, _ = receive_packet(sock, RTO, connected=True)
#             if packet and packet.flags & (ACK | FIN) == (ACK | FIN) and packet.ack == next_seq:
#                 send_ack(sock, next_seq)
#                 print(f"Sent {next_seq} bytes from {input_path}", file=sys.stderr)
#                 return
#         raise TimeoutError("file transfer close timed out")
#     finally:
#         sock.close()

# Gives the bytes of the file for the input file
def file_to_bytes(path):
    with open(path, "rb") as source:
        return source.read()
