#!/usr/bin/env python3
"""
UDP Ping Server (Python, UDP).

Receives "Ping sequence: <n> ..." messages and replies with the same
message in upper case.  To simulate packet loss on the Internet, each
incoming ping is dropped (no reply) with a configurable probability
(default 30%).

Run:
    python3 src/udp_pinger_server.py
    python3 src/udp_pinger_server.py --port 12000 --loss 0.3 --seed 42
"""

import argparse
import random
import socket
from datetime import datetime


def log(message: str) -> None:
    now = datetime.now().strftime("%H:%M:%S.%f")[:-3]
    print(f"[{now}] {message}", flush=True)


def main() -> None:
    parser = argparse.ArgumentParser(description="UDP ping server with simulated packet loss")
    parser.add_argument("--host", default="127.0.0.1", help="bind address (default 127.0.0.1)")
    parser.add_argument("--port", type=int, default=12000, help="listen UDP port (default 12000)")
    parser.add_argument("--loss", type=float, default=0.3,
                        help="packet-loss probability 0.0-1.0 (default 0.3 = 30%%)")
    parser.add_argument("--seed", type=int, default=None,
                        help="random seed for reproducible loss pattern (optional)")
    args = parser.parse_args()

    if not 0.0 <= args.loss <= 1.0:
        raise SystemExit("--loss must be between 0.0 and 1.0")

    if args.seed is not None:
        random.seed(args.seed)

    # --- Step 1: create a UDP socket --------------------------------------
    server_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)

    # --- Step 2: bind to host/port ----------------------------------------
    server_socket.bind((args.host, args.port))
    log(f"UDP server listening on {args.host}:{args.port}  (loss probability = {args.loss:.0%})")
    if args.seed is not None:
        log(f"Random seed = {args.seed} (reproducible run)")
    log("Press Ctrl+C to stop.")
    print(flush=True)

    received = 0
    dropped = 0
    try:
        while True:
            # --- Step 3: receive a datagram (no handshake - UDP is connectionless)
            message, client_addr = server_socket.recvfrom(2048)
            received += 1
            text = message.decode("utf-8", errors="replace")
            roll = random.random()

            # --- Step 4: simulate loss - drop this packet with probability `loss`
            if roll < args.loss:
                dropped += 1
                log(f"Received #{received}: {text!r} from {client_addr}  ->  DROPPED (simulated loss, roll={roll:.3f})")
                continue  # no reply sent - the client will time out

            # --- Step 5: reply with the capitalised message ---------------
            reply = text.upper().encode("utf-8")
            server_socket.sendto(reply, client_addr)
            log(f"Received #{received}: {text!r} from {client_addr}  ->  replied (roll={roll:.3f})")
    except KeyboardInterrupt:
        print("\nServer stopped by user (Ctrl+C).")
    finally:
        log(f"Summary: received={received}  dropped={dropped}  replied={received - dropped}")
        server_socket.close()


if __name__ == "__main__":
    main()
