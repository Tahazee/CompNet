#!/usr/bin/env python3
"""
Analyse captures/udp_and_tcp_capture.pcap with tshark and write
machine-readable + human-readable summaries used by the PDF report.

Outputs:
  captures/tshark_udp_fields.txt     - one row per UDP packet
  captures/tshark_tcp_fields.txt     - one row per TCP packet
  captures/tshark_udp_packet_detail.txt  - `tshark -V` for a UDP request+reply
  captures/tshark_tcp_packet_detail.txt  - `tshark -V` for SYN / GET / 200 OK
  report/outputs/capture_summary.json    - parsed numbers for the report

Notes on this machine:
  * `tshark` is setgid, so reading a file under /home/ubuntu (750) fails
    with "Permission denied" unless run via sudo or from /tmp.  This
    script therefore calls `sudo tshark`.
  * UDP payloads starting with 'P' ("Ping ...") trigger Wireshark's LLC
    heuristic dissector, so the protocol column reads "LLC".  Passing
    --disable-protocol llc makes the column read "UDP" (the IP/UDP layers
    are present either way - see the -V detail output).
"""

import json
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PCAP = ROOT / "captures" / "udp_and_tcp_capture.pcap"
CAP = ROOT / "captures"
OUT = ROOT / "report" / "outputs"


def tshark(args, disable_llc=True):
    # tshark is setgid 'wireshark' on this machine, so it cannot traverse
    # /home/ubuntu (750) to read the pcap in place - even via sudo, since it
    # drops privileges.  Analyse a copy under /tmp (world-traversable) instead.
    import shutil

    tmp_copy = Path("/tmp/opencode/udp_and_tcp_capture.pcap")
    tmp_copy.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(PCAP, tmp_copy)
    cmd = ["tshark", "-r", str(tmp_copy)]
    if disable_llc:
        cmd.append("--disable-protocol")
        cmd.append("llc")
    cmd += args
    return subprocess.run(cmd, capture_output=True, text=True, check=True).stdout


def fields(display_filter, es):
    out = tshark(["-Y", display_filter, "-T", "fields",
                  "-E", "separator=|", "-E", "header=y"] +
                 [f"-e{e}" for e in es])
    lines = [l for l in out.splitlines() if l.strip()]
    header = lines[0].split("|")
    rows = [dict(zip(header, l.split("|"))) for l in lines[1:]]
    return header, rows


def main():
    CAP.mkdir(exist_ok=True)
    OUT.mkdir(parents=True, exist_ok=True)

    udp_header, udp_rows = fields("udp", [
        "frame.number", "frame.time_relative", "ip.src", "udp.srcport",
        "ip.dst", "udp.dstport", "udp.length", "frame.len", "udp.checksum",
    ])
    tcp_header, tcp_rows = fields("tcp", [
        "frame.number", "frame.time_relative", "tcp.stream", "ip.src",
        "tcp.srcport", "ip.dst", "tcp.dstport", "tcp.flags",
        "tcp.len", "frame.len", "_ws.col.Info",
    ])

    (CAP / "tshark_udp_fields.txt").write_text(
        "UDP packets (tshark --disable-protocol llc -Y udp -T fields)\n"
        + "\t".join(udp_header) + "\n"
        + "\n".join("\t".join(r[h] for h in udp_header) for r in udp_rows) + "\n")

    (CAP / "tshark_tcp_fields.txt").write_text(
        "TCP packets (tshark -Y tcp -T fields)\n"
        + "\t".join(tcp_header) + "\n"
        + "\n".join("\t".join(r[h] for h in tcp_header) for r in tcp_rows) + "\n")

    first_udp = udp_rows[0]["frame.number"] if udp_rows else "31"
    second_udp = udp_rows[1]["frame.number"] if len(udp_rows) > 1 else "32"
    udp_detail = tshark(["-Y", f"frame.number=={first_udp} || frame.number=={second_udp}", "-V"])
    (CAP / "tshark_udp_packet_detail.txt").write_text(udp_detail)

    tcp_detail = tshark(["-Y", "frame.number>=1 && frame.number<=8", "-V"], disable_llc=False)
    (CAP / "tshark_tcp_packet_detail.txt").write_text(tcp_detail)

    # Payload of the first UDP request (data-text-lines via -x is messy; use -V substring)
    payload = ""
    for line in udp_detail.splitlines():
        if "UDP payload" in line:
            continue
    # Extract printable payload from the hex dump section if present
    summary = {
        "total_packets": len(udp_rows) + len(tcp_rows),
        "udp_packets": len(udp_rows),
        "tcp_packets": len(tcp_rows),
        "udp_rows": udp_rows,
        "tcp_rows": tcp_rows,
        "first_udp_frame": first_udp,
        "first_udp_reply_frame": second_udp,
        "udp_client_port": udp_rows[0]["udp.srcport"] if udp_rows else "",
        "udp_server_port": udp_rows[0]["udp.dstport"] if udp_rows else "",
        "udp_lengths": sorted({r["udp.length"] for r in udp_rows}),
        "udp_frame_lengths": sorted({r["frame.len"] for r in udp_rows}),
        "tcp_streams": sorted({r["tcp.stream"] for r in tcp_rows}),
    }
    (OUT / "capture_summary.json").write_text(json.dumps(summary, indent=2))
    print(json.dumps({k: v for k, v in summary.items() if k not in ("udp_rows", "tcp_rows")}, indent=2))
    print(f"\nUDP rows: {len(udp_rows)}  TCP rows: {len(tcp_rows)}")
    print("Wrote:", CAP / "tshark_udp_fields.txt", CAP / "tshark_tcp_fields.txt")


if __name__ == "__main__":
    main()
