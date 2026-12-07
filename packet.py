"""Packet fields and their network-byte-order wire representation."""

from dataclasses import dataclass
import struct
import zlib


MAGIC = 0x52554450  # "RUDP" identifies this protocol's packets.
VERSION = 1
MAX_PAYLOAD = 1000
WINDOW = 32

SYN, ACK, FIN, DATA = 1, 2, 4, 8
FILE_START, FILE_DATA, FILE_END = 16, 32, 64

# magic, version, flags, window, sequence, acknowledgment, length, reserved, CRC
HEADER = struct.Struct("!IBBHIIHHI")
MAX_DATAGRAM_SIZE = HEADER.size + MAX_PAYLOAD + 1


@dataclass
class Packet:
    """One protocol message, before it is encoded as a UDP datagram."""

    flags: int
    seq: int = 0
    ack: int = 0
    window: int = WINDOW
    payload: bytes = b""

    def serialize(self) -> bytes:
        """Pack the header, then checksum the header and optional payload."""
        if len(self.payload) > MAX_PAYLOAD:
            raise ValueError("payload exceeds maximum packet size")

        header = HEADER.pack(
            MAGIC, VERSION, self.flags, self.window, self.seq, self.ack,
            len(self.payload), 0, 0,
        )
        checksum = zlib.crc32(header + self.payload) & 0xFFFFFFFF
        return header[:20] + struct.pack("!I", checksum) + self.payload

    @classmethod
    def deserialize(cls, data: bytes) -> "Packet":
        """Validate and unpack one complete protocol datagram."""
        if len(data) < HEADER.size:
            raise ValueError("packet is shorter than its header")

        magic, version, flags, window, seq, ack, length, reserved, checksum = HEADER.unpack_from(data)
        if magic != MAGIC or version != VERSION or reserved != 0:
            raise ValueError("invalid packet header")
        if length > MAX_PAYLOAD or len(data) != HEADER.size + length:
            raise ValueError("invalid payload length")

        header_with_zeroed_checksum = data[:20] + b"\0\0\0\0" + data[HEADER.size:]
        if zlib.crc32(header_with_zeroed_checksum) & 0xFFFFFFFF != checksum:
            raise ValueError("packet checksum mismatch")

        return cls(flags, seq, ack, window, data[HEADER.size:])
