# Information contained in a packet along with how the data is converted between bytes and a packet object

from dataclasses import dataclass
import struct
import zlib

MAX_PAYLOAD = 1000

SYN, ACK, FIN, DATA = 1, 2, 4, 8
FILE_START, FILE_DATA, FILE_END = 16, 32, 64

# flags, sequence, acknowledgment, length, reserved, CRC
HEADER = struct.Struct("!BIIHHI")
MAX_DATAGRAM_SIZE = HEADER.size + MAX_PAYLOAD + 1

# Defines how the packets behave
@dataclass
class Packet:
    flags: int
    seq: int = 0
    ack: int = 0
    payload: bytes = b""

    # Converts a packet from an object to bytes
    def serialize(self):
        if len(self.payload) > MAX_PAYLOAD:
            raise ValueError("payload exceeds maximum packet size")

        header = HEADER.pack(self.flags, self.seq, self.ack, len(self.payload), 0, 0)
        checksum = zlib.crc32(header + self.payload) & 0xFFFFFFFF
        header = HEADER.pack(self.flags, self.seq, self.ack, len(self.payload), 0, checksum)
        return header + self.payload

    # Converts a valid sequence of bytes to a packet object and returns it
    @classmethod
    def deserialize(cls, data):
        if len(data) < HEADER.size:
            raise ValueError("packet is shorter than its header")

        flags, seq, ack, length, reserved, checksum = HEADER.unpack_from(data)
        if length > MAX_PAYLOAD or len(data) != HEADER.size + length:
            raise ValueError("invalid payload length")

        header_with_zeroed_checksum = data[:13] + b"\0\0\0\0" + data[HEADER.size:]
        if zlib.crc32(header_with_zeroed_checksum) & 0xFFFFFFFF != checksum:
            raise ValueError("packet checksum mismatch")

        return cls(flags, seq, ack, data[HEADER.size:])
