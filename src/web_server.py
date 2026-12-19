#!/usr/bin/env python3
"""
Simple HTTP Web Server over TCP (Python sockets).

Receives HTTP GET requests, reads the requested HTML file from the
www/ directory, and sends an HTTP response back to the client.
Returns "404 Not Found" when the file cannot be found.

Run:
    python3 src/web_server.py                  # http://127.0.0.1:6789/
    python3 src/web_server.py --port 8080
    python3 src/web_server.py --host 0.0.0.0 --port 6789
"""

import argparse
import os
import socket
import threading
from datetime import datetime
from pathlib import Path


def log(message: str) -> None:
    now = datetime.now().strftime("%H:%M:%S")
    print(f"[{now}] {message}", flush=True)


def build_response(status: str, body: bytes, content_type: str = "text/html; charset=utf-8") -> bytes:
    """Build a complete HTTP response (status line + headers + body)."""
    header = (
        f"HTTP/1.1 {status}\r\n"
        f"Content-Type: {content_type}\r\n"
        f"Content-Length: {len(body)}\r\n"
        f"Connection: close\r\n"
        f"\r\n"
    )
    return header.encode("utf-8") + body


NOT_FOUND_BODY = b"""<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>404 Not Found</title>
<style>body{font-family:Arial,sans-serif;text-align:center;margin-top:80px;color:#333}
h1{color:#c0392b;font-size:48px}.code{font-size:72px;font-weight:bold;color:#c0392b}</style></head>
<body><div class="code">404</div><h1>404 Not Found</h1>
<p>The requested file could not be found on this server.</p>
<p><a href="/">Go to the home page</a></p></body></html>"""

BAD_REQUEST_BODY = b"""<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>400 Bad Request</title></head>
<body style="font-family:Arial;text-align:center;margin-top:80px">
<h1 style="color:#c0392b">400 Bad Request</h1>
<p>The server could not understand the request.</p></body></html>"""

METHOD_NOT_ALLOWED_BODY = b"""<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>405 Method Not Allowed</title></head>
<body style="font-family:Arial;text-align:center;margin-top:80px">
<h1 style="color:#c0392b">405 Method Not Allowed</h1>
<p>This server implements HTTP GET only.</p></body></html>"""


def resolve_file(www_dir: Path, request_path: str) -> Path:
    """Map a URL path to a file inside www_dir safely.

    - '/'            -> index.html
    - '/hello.html'  -> www/hello.html
    - query string and URL-encoding are stripped / decoded
    - any '..' path traversal outside www_dir is blocked
    """
    # Strip query string / fragment, and leading slash
    path = request_path.split("?", 1)[0].split("#", 1)[0]
    # URL-decode (%20 etc.) without importing urllib for clarity of the lab,
    # but use the standard decoder so encoded names work.
    from urllib.parse import unquote

    path = unquote(path).lstrip("/")
    if path in ("", "/"):
        path = "index.html"

    candidate = (www_dir / path).resolve()
    www_resolved = www_dir.resolve()
    # Block directory traversal: candidate must stay inside www_dir
    if www_resolved not in candidate.parents and candidate != www_resolved:
        raise ValueError("path traversal outside www directory")
    return candidate


def handle_client(conn: socket.socket, addr, www_dir: Path) -> None:
    """Handle one TCP connection: read request, send response, close."""
    client_ip, client_port = addr
    try:
        request = conn.recv(4096)
        if not request:
            return

        # Decode as latin-1 so any byte sequence is safe; HTTP headers are ASCII.
        text = request.decode("iso-8859-1")
        request_line = text.splitlines()[0] if text.splitlines() else ""
        parts = request_line.split()
        log(f"{client_ip}:{client_port}  ->  {request_line!r}")

        if len(parts) < 2:
            conn.sendall(build_response("400 Bad Request", BAD_REQUEST_BODY))
            log(f"{client_ip}:{client_port}  <-  400 Bad Request (malformed request line)")
            return

        method, raw_path = parts[0], parts[1]

        if method != "GET":
            conn.sendall(build_response("405 Method Not Allowed", METHOD_NOT_ALLOWED_BODY))
            log(f"{client_ip}:{client_port}  <-  405 Method Not Allowed ({method} {raw_path})")
            return

        try:
            file_path = resolve_file(www_dir, raw_path)
        except ValueError:
            conn.sendall(build_response("404 Not Found", NOT_FOUND_BODY))
            log(f"{client_ip}:{client_port}  <-  404 Not Found ({raw_path} - blocked traversal)")
            return

        if file_path.is_file():
            body = file_path.read_bytes()
            # Basic content-type by extension
            ctype = "text/html; charset=utf-8" if file_path.suffix.lower() in (".html", ".htm") else "application/octet-stream"
            conn.sendall(build_response("200 OK", body, ctype))
            log(f"{client_ip}:{client_port}  <-  200 OK  {file_path.name} ({len(body)} bytes)")
        else:
            conn.sendall(build_response("404 Not Found", NOT_FOUND_BODY))
            log(f"{client_ip}:{client_port}  <-  404 Not Found ({raw_path})")

    except (ConnectionResetError, BrokenPipeError) as exc:
        log(f"{client_ip}:{client_port}  connection closed by peer ({exc})")
    except OSError as exc:
        log(f"{client_ip}:{client_port}  socket error: {exc}")
    finally:
        try:
            conn.close()
        except OSError:
            pass


def main() -> None:
    parser = argparse.ArgumentParser(description="Simple HTTP web server (TCP)")
    parser.add_argument("--host", default="127.0.0.1", help="bind address (default 127.0.0.1)")
    parser.add_argument("--port", type=int, default=6789, help="listen port (default 6789)")
    parser.add_argument(
        "--www",
        default=str(Path(__file__).resolve().parent / "www"),
        help="directory containing HTML files (default src/www)",
    )
    args = parser.parse_args()

    www_dir = Path(args.www)
    if not www_dir.is_dir():
        raise SystemExit(f"www directory not found: {www_dir}")

    # --- Step 1: create the TCP socket -----------------------------------
    server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)

    # --- Step 2: bind to host/port ----------------------------------------
    server_socket.bind((args.host, args.port))

    # --- Step 3: listen for incoming connections --------------------------
    server_socket.listen(5)
    log(f"Listening on http://{args.host}:{args.port}/  (serving {www_dir})")
    log("Press Ctrl+C to stop.")
    print()

    try:
        while True:
            # --- Step 4: accept a connection (completes TCP 3-way handshake)
            conn, addr = server_socket.accept()
            # Handle each client in its own thread so a slow browser
            # connection does not block the next request. Close in handler.
            thread = threading.Thread(target=handle_client, args=(conn, addr, www_dir), daemon=True)
            thread.start()
    except KeyboardInterrupt:
        print("\nServer stopped by user (Ctrl+C).")
    finally:
        server_socket.close()


if __name__ == "__main__":
    main()
