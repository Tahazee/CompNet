# Network Programming Lab — TCP Web Server, UDP Pinger & Wireshark Analysis

A complete, runnable project plus a PDF report documenting every step.

## Contents

| Path | What it is |
|---|---|
| `src/web_server.py` | Part 1 — simple HTTP web server over **TCP** (port 6789) |
| `src/www/` | HTML files served by the web server (`index.html`, `hello.html`, `about.html`) |
| `src/udp_pinger_server.py` | Part 2 — UDP ping server with simulated random packet loss (port 12000) |
| `src/udp_pinger_client.py` | Part 2 — UDP ping client: 10 pings, RTT per ping, 1 s timeout, average RTT |
| `tests/test_project.py` | Automated tests (standard library only, 8 tests) |
| `captures/udp_and_tcp_capture.pcap` | Real packet capture of the demo (47 packets) — open it in Wireshark |
| `captures/tshark_*.txt` | tshark field/detail extractions used in the report |
| `screenshots/` | Terminal, browser (real Chrome headless), Wireshark-style and chart images |
| `report/outputs/` | Raw outputs of the canonical run (server logs, curl, ping client) |
| `report/run_capture_demo.py` | Re-runs the demo under `tshark` and regenerates the `.pcap` |
| `report/analyze_capture.py` | Extracts packet fields from the `.pcap` into text/JSON |
| `report/make_screenshots.py` | Regenerates terminal/Wireshark/chart screenshots from the outputs |
| `report/generate_report.py` | Builds the PDF report |
| **`Network_Programming_Report.pdf`** | **The submitted PDF report (in this folder)** |

## Requirements

- Python 3.9+ (the three lab programs use **only the standard library** — nothing to install)
- `curl` (Part 1 checking) and a web browser
- Wireshark/`tshark` for Part 3 (packet capture/analysis)
- Only for regenerating the PDF: `pip install reportlab pillow`

## Running Part 1 — Web Server (TCP)

```bash
python3 src/web_server.py                     # http://127.0.0.1:6789/
# in another terminal / browser:
curl -i http://127.0.0.1:6789/                # 200 OK, index.html
curl -i http://127.0.0.1:6789/hello.html      # 200 OK, hello.html
curl -i http://127.0.0.1:6789/missing.html    # 404 Not Found
```

Options: `--port 8080`, `--host 0.0.0.0`, `--www <dir>`. Stop with `Ctrl+C`.

## Running Part 2 — UDP Pinger

```bash
# terminal 1 (30% simulated loss; --seed makes the loss pattern reproducible)
python3 src/udp_pinger_server.py --loss 0.3 --seed 9

# terminal 2 (10 pings, 1 s timeout each, prints RTT + average RTT)
python3 src/udp_pinger_client.py
```

## Running the tests

```bash
python3 tests/test_project.py
```

## Part 3 — Wireshark analysis

Open `captures/udp_and_tcp_capture.pcap` in Wireshark, or from the command line:

```bash
tshark -r captures/udp_and_tcp_capture.pcap --disable-protocol llc -Y udp
tshark -r captures/udp_and_tcp_capture.pcap -Y tcp.port==6789
tshark -r captures/udp_and_tcp_capture.pcap -Y udp.port==12000 -V   # dissect one packet
```

> Why `--disable-protocol llc`? The payload `Ping sequence: …` begins with
> `P` (0x50), which Wireshark's LLC heuristic dissector claims, so the
> protocol column reads “LLC”. The IP/UDP layers are present either way;
> disabling LLC makes the column read “UDP”. See §5.4 of the report.

To make a fresh capture of your own run:

```bash
sudo tshark -i lo -f "port 6789 or port 12000" -w captures/udp_and_tcp_capture.pcap
# … run the web server + curl + UDP pinger, then press Ctrl+C in tshark
```

Or simply run `python3 report/run_capture_demo.py`, which does the whole
sequence (servers, curl, pinger, tshark) for you.

## Regenerating the report

```bash
pip install reportlab pillow   # only needed for this step
python3 report/analyze_capture.py
python3 report/make_screenshots.py
python3 report/generate_report.py   # writes Network_Programming_Report.pdf
```

`./run_all.sh` runs the tests and a live demo of both parts (writing to
`demo_output/`, so it does not overwrite the report's canonical outputs).

## Expected headline results (canonical run in the PDF)

- `GET /` → `HTTP/1.1 200 OK` (index.html, 2008 bytes); `GET /missing.html` → `404 Not Found`
- UDP pinger: 7 of 10 replied, seq 3/5/8 timed out (30 % simulated loss),
  **average RTT = 0.605 ms** on loopback (min 0.204 ms, max 1.277 ms)
- Capture: 47 packets = 30 TCP (3 HTTP streams, ports 59880/59882/59894 → 6789)
  + 17 UDP (10 requests 35455 → 12000, 7 replies); UDP length 48/49 bytes,
  frame length 82/83 bytes
