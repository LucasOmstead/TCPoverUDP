# Reliable file transfer over UDP

An educational, connection-oriented file transfer MVP using Python UDP sockets. It shows how a small application protocol can add ordering and retransmission; it is not a replacement for TCP.

## Create and activate the virtual environment

Windows PowerShell:

```powershell
py -m venv .venv
.venv\Scripts\Activate.ps1
```

Windows Command Prompt:

```bat
py -m venv .venv
.venv\Scripts\activate.bat
```

The project uses only Python's standard library, so no package installation is needed.

## Run

Start the receiver:

```text
python rudp.py recv 9000 received.bin
```

Send a file from another terminal:

```text
python rudp.py send 127.0.0.1 9000 input.bin
```

The receiver writes to `received.bin.part` while the transfer is in progress, then renames it when complete. Do not run concurrent transfers to the same output path.

## Protocol outline

Every datagram contains a 24-byte header packed with Python's `struct` library in network byte order, followed by up to 1,000 payload bytes. The header has a magic value, version, flags, advertised window, byte sequence number, cumulative acknowledgment, payload length, and CRC-32 checksum.

The sender and receiver use a SYN / SYN-ACK / ACK handshake. File data uses byte offsets as sequence numbers. The sender keeps a bounded sliding window of unacknowledged packets; the receiver buffers packets that arrive early and acknowledges the next missing byte. On timeout, the sender retransmits outstanding packets. FIN and FIN-ACK close the transfer.

This MVP has a fixed retransmission timeout and no congestion control, authentication, encryption, or path MTU discovery. Sequence numbers limit one file to less than 4 GiB. Use it on a trusted lab network.

## Tests

```text
python -m unittest discover -s tests -v
```

The tests cover packet packing, malformed/corrupt packet rejection, and a localhost file transfer. They do not claim network performance results.
