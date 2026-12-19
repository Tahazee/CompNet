#!/usr/bin/env python3
"""
Canonical demonstration + packet-capture run used for the report.

1. Starts the TCP web server (6789) and the UDP pinger server (12000, seed 9).
2. Starts `tshark` on the loopback interface with a BPF filter for both ports.
3. Generates clean traffic:  curl GET / , GET /hello.html , GET /missing.html
   and one 10-ping UDP client run.
4. Stops tshark (SIGINT, so the pcap is flushed), stops the servers, and
   writes all terminal output to report/outputs/.

Run:  python3 report/run_capture_demo.py
Requires tshark + passwordless sudo (used only for the capture step).
The resulting file captures/udp_and_tcp_capture.pcap can be opened
directly in Wireshark to reproduce every packet number quoted in the PDF.
"""

import signal
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "report" / "outputs"
CAP = ROOT / "captures"
OUT.mkdir(parents=True, exist_ok=True)
CAP.mkdir(parents=True, exist_ok=True)
PCAP = CAP / "udp_and_tcp_capture.pcap"


def run_to_file(cmd, path, **kw):
    print(f"$ {' '.join(cmd)}")
    result = subprocess.run(cmd, capture_output=True, text=True, **kw)
    text = (result.stdout or "") + (result.stderr or "")
    path.write_text(text)
    print(text)
    return text


def main():
    web_log = open(OUT / "web_server.log", "w")
    udp_server_log = open(OUT / "udp_server.log", "w")

    web = subprocess.Popen(
        [sys.executable, str(ROOT / "src/web_server.py"), "--port", "6789"],
        stdout=web_log, stderr=subprocess.STDOUT)
    udp = subprocess.Popen(
        [sys.executable, str(ROOT / "src/udp_pinger_server.py"),
         "--port", "12000", "--loss", "0.3", "--seed", "9"],
        stdout=udp_server_log, stderr=subprocess.STDOUT)

    # tshark capture on loopback, only our two lab ports
    if PCAP.exists():
        PCAP.unlink()
    # NOTE: use a *relative* -w path with cwd=ROOT. On this machine an
    # absolute path under /home/ubuntu fails ("Permission denied") because
    # dumpcap drops privileges and cannot traverse the 750 /home/ubuntu dir.
    tshark = subprocess.Popen(
        ["sudo", "tshark", "-i", "lo",
         "-f", "port 6789 or port 12000",
         "-w", "captures/udp_and_tcp_capture.pcap", "-F", "pcap"],
        stdout=open(OUT / "tshark_capture.log", "w"), stderr=subprocess.STDOUT,
        cwd=str(ROOT))

    try:
        time.sleep(1.5)  # let servers + capture start

        run_to_file(["curl", "-s", "-i", "http://127.0.0.1:6789/"],
                    OUT / "curl_200_index.txt")
        run_to_file(["curl", "-s", "-i", "http://127.0.0.1:6789/hello.html"],
                    OUT / "curl_200_hello.txt")
        run_to_file(["curl", "-s", "-i", "http://127.0.0.1:6789/missing.html"],
                    OUT / "curl_404.txt")

        # UDP pinger: 10 pings, seed 9 -> drops seq 3, 5, 8 (see report)
        run_to_file([sys.executable, str(ROOT / "src/udp_pinger_client.py")],
                    OUT / "udp_pinger_client.txt")

        time.sleep(0.5)
    finally:
        # SIGINT tshark so it flushes/closes the pcap cleanly
        tshark.send_signal(signal.SIGINT)
        try:
            tshark.wait(timeout=10)
        except subprocess.TimeoutExpired:
            tshark.kill()
        for proc in (web, udp):
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
        web_log.close()
        udp_server_log.close()

    # tshark ran under sudo/dumpcap -> fix ownership/permissions for the user
    subprocess.run(["sudo", "chmod", "644", str(PCAP)], check=False)
    subprocess.run(["sudo", "chown", "ubuntu:ubuntu", str(PCAP)], check=False)
    print(f"\nCapture written to {PCAP}")
    print(f"Web server log:    {OUT/'web_server.log'}")
    print(f"UDP server log:    {OUT/'udp_server.log'}")
    print(f"UDP client output: {OUT/'udp_pinger_client.txt'}")
    print("\n--- web_server.log ---")
    print((OUT / "web_server.log").read_text())
    print("--- udp_server.log ---")
    print((OUT / "udp_server.log").read_text())


if __name__ == "__main__":
    main()
