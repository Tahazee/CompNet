#!/usr/bin/env python3
"""Automated checks for the web server and the UDP pinger.

Run:  python3 tests/test_project.py        (or: python3 -m unittest discover -s tests)
Uses only the Python standard library. Starts both servers on
ephemeral test ports, makes real TCP/UDP requests, and asserts
on the HTTP status lines and UDP replies/RTT behaviour.
"""

import socket
import subprocess
import sys
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WEB_PORT = 16789
UDP_PORT = 112000 - 100000  # 12000
UDP_PORT = 12001          # avoid clashing with a manually running demo


def wait_for_port(port, proto="tcp", timeout=5.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            if proto == "tcp":
                s = socket.create_connection(("127.0.0.1", port), timeout=0.5)
                s.close()
            else:
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                s.settimeout(0.5)
                s.sendto(b"Ping sequence: 0 time: 0", ("127.0.0.1", port))
                s.recvfrom(2048)
                s.close()
            return True
        except OSError:
            time.sleep(0.1)
    return False


def http_get(port, path):
    with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
        req = f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
        s.sendall(req.encode())
        data = b""
        while True:
            chunk = s.recv(4096)
            if not chunk:
                break
            data += chunk
    return data.decode("iso-8859-1", errors="replace")


class TestProject(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.web = subprocess.Popen(
            [sys.executable, str(ROOT / "src/web_server.py"), "--port", str(WEB_PORT)],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        cls.udp = subprocess.Popen(
            [sys.executable, str(ROOT / "src/udp_pinger_server.py"),
             "--port", str(UDP_PORT), "--loss", "0.0"],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        cls.web_ok = wait_for_port(WEB_PORT, "tcp")
        cls.udp_ok = wait_for_port(UDP_PORT, "udp")

    @classmethod
    def tearDownClass(cls):
        for proc in (getattr(cls, "web", None), getattr(cls, "udp", None)):
            if proc:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()

    # ---- TCP web server -------------------------------------------------
    def test_web_server_started(self):
        self.assertTrue(self.web_ok, "web server did not start on test port")

    def test_get_index_200(self):
        resp = http_get(WEB_PORT, "/index.html")
        self.assertIn("200 OK", resp.splitlines()[0])
        self.assertIn("Hello World!", resp)
        self.assertIn("Content-Length:", resp)

    def test_get_root_maps_to_index(self):
        resp = http_get(WEB_PORT, "/")
        self.assertIn("200 OK", resp.splitlines()[0])
        self.assertIn("Hello World!", resp)

    def test_get_hello_200(self):
        resp = http_get(WEB_PORT, "/hello.html")
        self.assertIn("200 OK", resp.splitlines()[0])
        self.assertIn("Hello from hello.html!", resp)

    def test_missing_file_404(self):
        resp = http_get(WEB_PORT, "/missing.html")
        self.assertIn("404 Not Found", resp.splitlines()[0])
        self.assertIn("404", resp)

    # ---- UDP pinger ------------------------------------------------------
    def test_udp_server_started(self):
        self.assertTrue(self.udp_ok, "UDP server did not start on test port")

    def test_udp_echo_uppercase(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(2)
            s.sendto(b"Ping sequence: 1 time: 123.5", ("127.0.0.1", UDP_PORT))
            data, _ = s.recvfrom(2048)
        self.assertEqual(data.decode(), "PING SEQUENCE: 1 TIME: 123.5")

    def test_udp_pinger_client_runs_and_reports_average(self):
        out = subprocess.run(
            [sys.executable, str(ROOT / "src/udp_pinger_client.py"),
             "--port", str(UDP_PORT), "--count", "3", "--timeout", "1.0"],
            capture_output=True, text=True, timeout=20)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn("Average RTT", out.stdout)
        self.assertIn("sent = 3", out.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)
