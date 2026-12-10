# Class for receiving and acknowledging packets

import os

from packet import ACK, DATA, FILE_DATA, FILE_END, FILE_START, MAX_PAYLOAD, SYN, Packet
from settings import FILE_METADATA, FILE_SIZE, MAX_FILE_SIZE, WINDOW_PACKETS
from transport import receive_packet, send_ack, send_packet


class MessageReceiver:

    def __init__(self, sock, peer, stopping,
                 on_ack, on_message, expected_seq = 0,
                 local_next_seq = 0, reack_synack = False,
                 receive_directory = None, on_file=None):
        self.socket = sock
        self.peer = peer
        self.stopping = stopping
        self.on_ack = on_ack
        self.on_message = on_message
        self.expected = expected_seq
        self.local_next_seq = local_next_seq
        self.reack_synack = reack_synack
        self.receive_directory = receive_directory or os.getcwd()
        self.on_file = on_file or (lambda name: self.on_message(f"Received file: {name}"))
        self.incoming_file = None
        self.buffered = {}


    # Buffer packets that arrive ahead, then deliver the contiguous sequence in order.
    def _receive_data(self, packet):
        messages = []
        received_files = []
        window_end = self.expected + WINDOW_PACKETS * MAX_PAYLOAD

        if packet.seq == self.expected:
            next_packet = packet
        elif (self.expected < packet.seq and packet.payload and packet.seq + len(packet.payload) <= window_end and len(self.buffered) < WINDOW_PACKETS - 1):
            self.buffered.setdefault(packet.seq, packet)
            next_packet = None
        else:
            next_packet = None

        while next_packet is not None:
            previous_expected = self.expected
            if next_packet.flags == DATA and next_packet.payload and self.expected + len(next_packet.payload) <= MAX_FILE_SIZE:
                self.expected += len(next_packet.payload)
                messages.append(next_packet.payload.decode(errors="replace"))
            elif next_packet.flags == FILE_START:
                self._start_file(next_packet)
            elif next_packet.flags == FILE_DATA:
                self._write_file_chunk(next_packet)
            elif next_packet.flags == FILE_END:
                name = self._finish_file(next_packet)
                if name is not None:
                    received_files.append(name)

            if self.expected == previous_expected:
                break
            next_packet = self.buffered.pop(self.expected, None)

        # ACK even duplicates and out-of-window packets so the sender learns the next missing byte.
        send_ack(self.socket, self.expected, self.peer)
        for message in messages:
            self.on_message(message)
        for name in received_files:
            self.on_file(name)

    # Prepare for the incoming file by making a temporary file to copy the bytes into
    def _start_file(self, packet):
        if packet.seq != self.expected or self.incoming_file is not None:
            return
        if len(packet.payload) < FILE_METADATA.size:
            return
        size, name_length = FILE_METADATA.unpack_from(packet.payload)
        if size > MAX_FILE_SIZE or len(packet.payload) != FILE_METADATA.size + name_length:
            return
        try:
            name = packet.payload[FILE_METADATA.size:].decode()
        except UnicodeDecodeError:
            return
        name = os.path.basename(name.replace("\\", "/"))
        if not name or name in (".", ".."):
            return

        final_path = os.path.join(self.receive_directory, name)
        temp_path = final_path + ".part"
        try:
            output = open(temp_path, "wb")
        except OSError:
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

    # Write the expected number of bytes to the file, then advance the ACK
    def _write_file_chunk(self, packet):
        current = self.incoming_file
        if current is None or packet.seq != self.expected:
            return
        if current["received"] + len(packet.payload) > current["size"]:
            return
        current["output"].write(packet.payload)
        current["received"] += len(packet.payload)
        self.expected += len(packet.payload)

    # Set the temporary file to the permanent file once the byte count is correct
    def _finish_file(self, packet):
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
        except OSError:
            self.incoming_file = None
            return None

        self.incoming_file = None
        self.expected += len(packet.payload)
        return os.path.basename(current["final_path"])
    
    # Continuously receive packets and send the ACK packets back in order
    def run(self):
        while not self.stopping.is_set():
            try:
                packet, source = receive_packet(self.socket, 0.2)
            except OSError:
                if not self.stopping.is_set():
                    self.stopping.set()
                return

            if packet is None or source != self.peer:
                continue
            # The peer may retransmit SYN-ACK if our handshake ACK was lost.
            if packet.flags == (SYN | ACK) and self.reack_synack:
                send_packet(self.socket, Packet(ACK, seq=self.local_next_seq, ack=packet.seq + 1), self.peer)
            elif packet.flags == ACK:
                self.on_ack(packet.ack)
            elif packet.flags in (DATA, FILE_START, FILE_DATA, FILE_END):
                self._receive_data(packet)