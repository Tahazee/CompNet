#!/usr/bin/env python3
"""
UDP Ping Client (Python, UDP).

Sends 10 Ping messages to the server, measures the Round-Trip Time (RTT)
for each one, and reports a timeout if no reply arrives within 1 second.
An average RTT is calculated over the replies that were received.

Run (after starting udp_pinger_server.py):
    python3 src/udp_pinger_client.py
    python3 src/udp_pinger_client.py --count 10 --timeout 1.0
"""

import argparse
import socket
import time


def main() -> None:
    parser = argparse.ArgumentParser(description="UDP ping client")
    parser.add_argument("--host", default="127.0.0.1", help="server address (default 127.0.0.1)")
    parser.add_argument("--port", type=int, default=12000, help="server UDP port (default 12000)")
    parser.add_argument("--count", type=int, default=10, help="number of pings to send (default 10)")
    parser.add_argument("--timeout", type=float, default=1.0,
                        help="timeout per ping in seconds (default 1.0)")
    args = parser.parse_args()

    server_addr = (args.host, args.port)

    # --- Step 1: create a UDP socket and set the receive timeout ---------
    client_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    client_socket.settimeout(args.timeout)

    rtts_ms: list[float] = []
    received = 0

    print(f"Pinging {args.host}:{args.port} with 10 bytes of data (timeout = {args.timeout:.1f} s):\n")

    for seq in range(1, args.count + 1):
        message = f"Ping sequence: {seq} time: {time.time():.6f}"
        # --- Step 2: record send time, then send the datagram -------------
        start = time.time()
        client_socket.sendto(message.encode("utf-8"), server_addr)

        try:
            # --- Step 3: wait for the reply (raises socket.timeout after 1 s)
            reply, server = client_socket.recvfrom(2048)
        except socket.timeout:
            print(f"Request timed out  (seq={seq})  -- no reply within {args.timeout:.1f} s")
            continue

        # --- Step 4: RTT = receive time - send time ------------------------
        end = time.time()
        rtt_ms = (end - start) * 1000.0
        rtts_ms.append(rtt_ms)
        received += 1
        print(f"Reply from {server[0]}:{server[1]}: seq={seq}  time={rtt_ms:.3f} ms  data={reply.decode('utf-8', errors='replace')!r}")

        if seq < args.count:
            time.sleep(0.1)  # small pause between pings, as in classic ping tools

    client_socket.close()

    # --- Step 5: summary statistics (average RTT as required) ------------
    print()
    print("--- Ping statistics ---")
    print(f"Packets: sent = {args.count}, received = {received}, lost = {args.count - received} "
          f"({(args.count - received) / args.count * 100:.1f}% loss)")
    if rtts_ms:
        avg = sum(rtts_ms) / len(rtts_ms)
        print(f"RTT:  min = {min(rtts_ms):.3f} ms,  avg = {avg:.3f} ms,  max = {max(rtts_ms):.3f} ms")
        # Classic textbook-style line as well, for easy checking:
        print(f"Average RTT = {avg:.3f} ms  over {len(rtts_ms)} replies")
    else:
        print("RTT:  no replies received - average RTT cannot be calculated")


if __name__ == "__main__":
    main()
