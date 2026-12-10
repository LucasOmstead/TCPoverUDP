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

## Two-way messaging

One peer listens; the other connects. For two terminals on one machine:

```text
python server.py listen 9002
python server.py connect 9001 127.0.0.1 9002
```

The peers establish a three-way SYN / SYN-ACK / ACK handshake before starting the message threads. At either prompt, type `message Hello there` to send text or `file .\sample.bin` to send a file. Incoming messages appear as they arrive. Received files are written in the receiver's current directory as `sample.bin_received` after all bytes arrive. Type `quit` to stop. Messages fit in one packet; file chunks and messages are retransmitted until acknowledged. Both peers must be able to send UDP datagrams to each other's configured ports.

The receiver writes to `received.bin.part` while the transfer is in progress, then renames it when complete. Do not run concurrent transfers to the same output path.

## Protocol outline

Every datagram contains a header packed with Python's `struct` library in network byte order, followed by up to 1,000 payload bytes. The header carries flags, a byte sequence number, a cumulative acknowledgment, payload length, a reserved field, and a CRC-32 checksum.

The sender and receiver use a SYN / SYN-ACK / ACK handshake. File data uses byte offsets as sequence numbers. The sender keeps up to 16 packets in flight; the receiver buffers up to 15 early packets and acknowledges the next missing byte. On timeout, the sender retransmits packets that remain unacknowledged. This fixed window provides basic pacing, but it is not adaptive congestion control or an advertised receive window.

This MVP has a fixed retransmission timeout and no congestion control, authentication, encryption, or path MTU discovery. Sequence numbers limit one file to less than 4 GiB. The file helper reads the whole file into memory, so use files that fit comfortably in available RAM. Use it on a trusted lab network.

## Tests

```text
python -m unittest discover -s tests -v
```

The tests cover packet packing, malformed/corrupt packet rejection, and a localhost file transfer. They do not claim network performance results.

## Code layout

- `packet.py` defines the packet class and `struct` wire format.
- `transport.py` sends and receives UDP packets.
- `sender.py` provides `MessageSender.send_data()` for chat and file bytes; `file_to_bytes()` is the file helper.
- `receiver.py` implements the file-transfer receiver and the message/file receive loop.
- `settings.py` holds shared timing and transfer limits.
- `rudp.py` contains the file-transfer command-line interface.
- `server.py` wires the sender and receiver loops into two threads and handles the message prompt.
