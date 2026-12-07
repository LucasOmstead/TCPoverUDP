"""CLI and three-way connection handshake for two-way UDP messaging."""

import argparse
from enum import Enum, auto
import secrets
import socket
import sys
from threading import Event, Thread

from packet import ACK, SYN, Packet
from receiver import MessageReceiver
from sender import MessageSender
from settings import RETRIES, RTO
from transport import receive_packet, send_packet


class ConnectionState(Enum):
    CLOSED = auto()
    LISTEN = auto()
    SYN_SENT = auto()
    SYN_RECEIVED = auto()
    ESTABLISHED = auto()


class MessageServer:
    """Coordinate a client or listening peer and its message worker threads."""

    def __init__(self, local_port: int, role: str, on_message,
                 peer_host=None, peer_port=None, on_error=None,
                 receive_directory=None):
        if role not in ("listen", "connect"):
            raise ValueError("role must be 'listen' or 'connect'")
        if role == "connect" and (peer_host is None or peer_port is None):
            raise ValueError("connect role requires a peer host and port")

        self.role = role
        self.peer = (socket.gethostbyname(peer_host), peer_port) if role == "connect" else None
        self.on_message = on_message
        self.on_error = on_error or (lambda error: print(f"Error: {error}", file=sys.stderr))
        self.receive_directory = receive_directory
        self.state = ConnectionState.CLOSED
        self.initial_sequence = secrets.randbelow(1 << 31)
        self.stopping = Event()
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.socket.bind(("0.0.0.0", local_port))
        self.sender = None
        self.receiver = None
        self.sender_thread = None
        self.receiver_thread = None
        self.local_next_seq = self.initial_sequence + 1
        self.peer_next_seq = 0

    def start(self) -> None:
        """Complete the handshake first, then start the message worker threads."""
        try:
            if self.role == "connect":
                self._connect_handshake()
            else:
                self._listen_handshake()
        except Exception:
            self.state = ConnectionState.CLOSED
            self.socket.close()
            raise

        # Connect the established sequence spaces to the reusable protocol loops.
        self.sender = MessageSender(
            self.socket, self.peer, self.stopping, self.on_error, self.local_next_seq,
        )
        self.receiver = MessageReceiver(
            self.socket, self.peer, self.stopping,
            self.sender.acknowledge, self.on_message, self.on_error,
            expected_seq=self.peer_next_seq,
            local_next_seq=self.local_next_seq,
            reack_synack=self.role == "connect",
            receive_directory=self.receive_directory,
        )
        self.sender_thread = Thread(target=self.sender.run, name="rudp-sender", daemon=True)
        self.receiver_thread = Thread(target=self.receiver.run, name="rudp-receiver", daemon=True)
        self.receiver_thread.start()
        self.sender_thread.start()

    def _connect_handshake(self) -> None:
        """Send SYN, accept a matching SYN-ACK, and confirm with the third ACK."""
        self.state = ConnectionState.SYN_SENT
        syn = Packet(SYN, seq=self.initial_sequence)
        for _ in range(RETRIES):
            send_packet(self.socket, syn, self.peer)
            packet, source = receive_packet(self.socket, RTO)
            if (
                packet
                and source == self.peer
                and packet.flags == (SYN | ACK)
                and packet.ack == self.local_next_seq
            ):
                self.state = ConnectionState.SYN_RECEIVED
                self.peer_next_seq = packet.seq + 1
                final_ack = Packet(
                    ACK,
                    seq=self.local_next_seq,
                    ack=self.peer_next_seq,
                )
                send_packet(self.socket, final_ack, self.peer)
                self.state = ConnectionState.ESTABLISHED
                return
        raise TimeoutError("connection handshake timed out")

    def _listen_handshake(self) -> None:
        """Wait for SYN, retry SYN-ACK, and establish after the final ACK."""
        self.state = ConnectionState.LISTEN
        client_initial_seq = None
        for _ in range(RETRIES):
            packet, source = receive_packet(self.socket, RTO)
            if packet and packet.flags == SYN:
                self.peer = source
                client_initial_seq = packet.seq
                self.state = ConnectionState.SYN_RECEIVED
                break
        if client_initial_seq is None:
            raise TimeoutError("no client connected before handshake timeout")

        syn_ack = Packet(
            SYN | ACK,
            seq=self.initial_sequence,
            ack=client_initial_seq + 1,
        )
        for _ in range(RETRIES):
            send_packet(self.socket, syn_ack, self.peer)
            packet, source = receive_packet(self.socket, RTO)
            if source != self.peer or packet is None:
                continue
            if packet.flags == ACK and packet.seq == client_initial_seq + 1 and packet.ack == self.local_next_seq:
                self.peer_next_seq = client_initial_seq + 1
                self.state = ConnectionState.ESTABLISHED
                return
            # A repeated SYN means the previous SYN-ACK may have been lost.
            if packet.flags == SYN and packet.seq == client_initial_seq:
                continue
        raise TimeoutError("connection handshake timed out")

    def send_message(self, message: str) -> None:
        if self.state != ConnectionState.ESTABLISHED or self.sender is None:
            raise RuntimeError("connection is not established")
        self.sender.send_message(message)

    def send_file(self, path: str) -> None:
        if self.state != ConnectionState.ESTABLISHED or self.sender is None:
            raise RuntimeError("connection is not established")
        self.sender.send_file(path)

    def close(self) -> None:
        self.stopping.set()
        if self.sender is not None:
            self.sender.wake()
        if self.sender_thread is not None:
            self.sender_thread.join(timeout=1)
        if self.receiver_thread is not None:
            self.receiver_thread.join(timeout=1)
        self.socket.close()
        self.state = ConnectionState.CLOSED


def main() -> int:
    parser = argparse.ArgumentParser(description="Two-way reliable UDP text messaging")
    roles = parser.add_subparsers(dest="role", required=True)
    listener = roles.add_parser("listen", help="wait for a connecting peer")
    listener.add_argument("local_port", type=int)
    connector = roles.add_parser("connect", help="connect to a listening peer")
    connector.add_argument("local_port", type=int)
    connector.add_argument("peer_host")
    connector.add_argument("peer_port", type=int)
    args = parser.parse_args()
    if not 1 <= args.local_port <= 65535:
        parser.error("local port must be between 1 and 65535")
    if args.role == "connect" and not 1 <= args.peer_port <= 65535:
        parser.error("peer port must be between 1 and 65535")

    def show_message(message: str) -> None:
        print(f"\n[peer] {message}\n> ", end="", flush=True)

    peer = None
    try:
        peer = MessageServer(
            args.local_port, args.role, show_message,
            getattr(args, "peer_host", None), getattr(args, "peer_port", None),
        )
        if args.role == "listen":
            print(f"Listening for a peer on UDP port {args.local_port}...", file=sys.stderr)
        else:
            print(f"Connecting to {peer.peer[0]}:{peer.peer[1]}...", file=sys.stderr)
        peer.start()
    except (OSError, TimeoutError) as error:
        print(f"Error: {error}", file=sys.stderr)
        if peer is not None:
            peer.close()
        return 1

    print('Connected. Type "message <text>" to send, or "quit" to exit.')
    try:
        while True:
            try:
                line = input("> ")
            except EOFError:
                break
            if line in ("quit", "exit"):
                break
            if line.startswith("message "):
                try:
                    peer.send_message(line[len("message "):])
                except ValueError as error:
                    print(error)
            elif line.startswith("file "):
                try:
                    peer.send_file(line[len("file "):])
                except (OSError, ValueError) as error:
                    print(error)
            else:
                print('Use "message <text>", "file <path>", or "quit".')
    except KeyboardInterrupt:
        print()
    finally:
        peer.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
