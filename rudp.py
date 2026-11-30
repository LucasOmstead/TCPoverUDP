"""Command-line entry point for the reliable UDP file transfer."""

import argparse
import sys

from receiver import receive_file
from sender import send_file


def main() -> int:
    # Keep CLI parsing here so the protocol modules can be imported and tested directly.
    parser = argparse.ArgumentParser(description="Reliable file transfer over UDP")
    commands = parser.add_subparsers(dest="command", required=True)

    receiver = commands.add_parser("recv", help="receive a file")
    receiver.add_argument("port", type=int)
    receiver.add_argument("output")

    sender = commands.add_parser("send", help="send a file")
    sender.add_argument("host")
    sender.add_argument("port", type=int)
    sender.add_argument("input")

    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("port must be between 1 and 65535")

    try:
        if args.command == "recv":
            receive_file(args.port, args.output)
        else:
            send_file(args.host, args.port, args.input)
    except (OSError, ValueError, TimeoutError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
