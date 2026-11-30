"""Small helpers that move encoded packets through UDP sockets."""

import socket

from packet import ACK, MAX_DATAGRAM_SIZE, Packet, WINDOW


def send_packet(sock: socket.socket, packet: Packet, peer=None) -> None:
    """Send on a connected sender socket or to a receiver's remembered peer."""
    encoded = packet.serialize()
    if peer is None:
        sock.send(encoded)
    else:
        sock.sendto(encoded, peer)


def receive_packet(sock: socket.socket, timeout: float, connected: bool = False):
    """Receive and decode one datagram; return (None, None) on timeout/bad data."""
    sock.settimeout(timeout)
    try:
        if connected:
            encoded = sock.recv(MAX_DATAGRAM_SIZE)
            peer = None
        else:
            encoded, peer = sock.recvfrom(MAX_DATAGRAM_SIZE)
        return Packet.deserialize(encoded), peer
    except socket.timeout:
        return None, None
    except ValueError:
        return None, None


def send_ack(sock: socket.socket, ack: int, peer=None, extra_flags: int = 0) -> None:
    """Send a cumulative acknowledgment, optionally combined with SYN or FIN."""
    send_packet(sock, Packet(ACK | extra_flags, ack=ack, window=WINDOW), peer)
