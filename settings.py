"""Shared retry and transfer limits for the MVP protocol."""

import struct

RTO = 0.3
RETRIES = 30
MAX_FILE_SIZE = 0xFFFFFFFF
# Bound in-flight data and the receiver's reorder buffer to the same packet count.
WINDOW_PACKETS = 16
FILE_METADATA = struct.Struct("!QH")
FILE_SIZE = struct.Struct("!Q")
