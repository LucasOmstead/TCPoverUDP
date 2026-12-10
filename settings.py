# Constants to define how packet/file transfer happen

import struct

RTO = 0.3
RETRIES = 30
MAX_FILE_SIZE = 0xFFFFFFFF
WINDOW_PACKETS = 16
FILE_METADATA = struct.Struct("!QH")
FILE_SIZE = struct.Struct("!Q")
