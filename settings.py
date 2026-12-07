"""Shared retry and transfer limits for the MVP protocol."""

import struct

RTO = 0.3
RETRIES = 30
MAX_FILE_SIZE = 0xFFFFFFFF
FILE_METADATA = struct.Struct("!QH")
FILE_SIZE = struct.Struct("!Q")
