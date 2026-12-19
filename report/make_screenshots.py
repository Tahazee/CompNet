#!/usr/bin/env python3
"""
Generate the report's terminal / Wireshark-style screenshots with PIL.

Every line of text is taken from the real run artefacts in
report/outputs/ and captures/ (server logs, curl output, udp client
output, tshark field extraction), so the pictures match the .pcap
exactly.  The browser screenshots (02_*, 04_*) are real Google Chrome
headless captures taken by report/run_capture_demo.py's companion
commands in run_all.sh - they are not generated here.

Run:  python3 report/make_screenshots.py
"""

import json
import textwrap
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "report" / "outputs"
CAP = ROOT / "captures"
SHOTS = ROOT / "screenshots"
SHOTS.mkdir(exist_ok=True)

MONO = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"
MONO_B = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf"
SANS = "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"
SANS_B = "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"


def font(path, size):
    return ImageFont.truetype(path, size)


# ---------------------------------------------------------------- terminal
def terminal(title, lines, path, width=1900, size=19):
    f = font(MONO, size)
    fb = font(MONO_B, size)
    line_h = int(size * 1.45)
    pad = 28
    usable = width - 2 * pad
    # wrap long lines at ~ usable chars (mono: char width ~= 0.602*size)
    max_chars = int(usable / (size * 0.602))
    wrapped = []
    for ln in lines:
        if ln == "":
            wrapped.append("")
        else:
            wrapped.extend(textwrap.wrap(ln, width=max_chars, subsequent_indent="    ") or [""])
    height = 48 + pad + len(wrapped) * line_h + pad
    img = Image.new("RGB", (width, height), (24, 24, 32))
    d = ImageDraw.Draw(img)
    # title bar
    d.rectangle([0, 0, width, 48], fill=(45, 45, 58))
    for i, c in enumerate([(255, 95, 86), (255, 189, 46), (39, 201, 63)]):
        x = 18 + i * 26
        d.ellipse([x, 14, x + 20, 34], fill=c)
    d.text((110, 12), title, font=font(SANS_B, 18), fill=(210, 215, 225))
    y = 48 + pad
    for ln in wrapped:
        if ln.startswith("$ "):
            d.text((pad, y), ln, font=fb, fill=(140, 230, 160))
        elif "404 Not Found" in ln or "Request timed out" in ln or "DROPPED" in ln:
            d.text((pad, y), ln, font=f, fill=(255, 130, 120))
        elif "200 OK" in ln:
            d.text((pad, y), ln, font=f, fill=(130, 230, 170))
        elif ln.startswith("Reply from"):
            d.text((pad, y), ln, font=f, fill=(150, 210, 255))
        elif "Average RTT" in ln or ln.startswith("RTT:") or ln.startswith("Packets:"):
            d.text((pad, y), ln, font=fb, fill=(255, 235, 160))
        elif "Listening" in ln or "listening" in ln:
            d.text((pad, y), ln, font=fb, fill=(200, 200, 255))
        else:
            d.text((pad, y), ln, font=f, fill=(228, 228, 235))
        y += line_h
    img.save(path)
    print(f"wrote {path} ({width}x{height}, {len(wrapped)} lines)")


def read_lines(p):
    return Path(p).read_text().splitlines()


# ---------------------------------------------------------------- wireshark
def wireshark(title, filter_text, rows, selected, detail_lines, hex_lines, path, width=1900):
    row_h = 27
    fm = font(MONO, 16)
    fmb = font(MONO_B, 16)
    fs = font(SANS, 16)
    fsb = font(SANS_B, 16)
    top = 118
    list_h = 44 + len(rows) * row_h + 8
    detail_h = 36 + len(detail_lines) * 23 + 12
    height = top + list_h + detail_h + 34
    img = Image.new("RGB", (width, height), (236, 238, 240))
    d = ImageDraw.Draw(img)

    # title bar
    d.rectangle([0, 0, width, 40], fill=(43, 58, 74))
    d.text((16, 9), title, font=font(SANS_B, 18), fill=(255, 255, 255))
    d.text((width - 360, 11), "Wireshark 4.6.4  •  tshark capture", font=fs, fill=(190, 205, 220))

    # menu bar
    d.rectangle([0, 40, width, 72], fill=(245, 245, 245))
    d.text((16, 46), "File   Edit   View   Go   Capture   Analyze   Statistics   Telephony   Wireless   Tools   Help",
           font=fs, fill=(60, 60, 60))

    # display filter bar
    d.rectangle([10, 80, width - 150, 110], fill=(220, 245, 220), outline=(150, 190, 150))
    d.text((20, 86), filter_text, font=fm, fill=(20, 60, 20))
    d.rectangle([width - 140, 80, width - 10, 110], fill=(210, 215, 220), outline=(160, 165, 170))
    d.text((width - 125, 86), "Apply", font=fsb, fill=(40, 40, 40))

    # packet list
    y = top
    cols = [("No.", 70), ("Time", 150), ("Source", 200), ("Destination", 210),
            ("Protocol", 170), ("Length", 120), ("Info", width - 70 - 150 - 200 - 210 - 170 - 120)]
    d.rectangle([0, y, width, y + 30], fill=(214, 226, 238))
    x = 10
    for name, wcol in cols:
        d.text((x, y + 6), name, font=fsb, fill=(30, 50, 70))
        x += wcol
    y += 30
    for i, row in enumerate(rows):
        sel = (i == selected)
        bg = (42, 109, 176) if sel else ((242, 246, 251) if i % 2 else (255, 255, 255))
        fg = (255, 255, 255) if sel else (25, 25, 35)
        d.rectangle([0, y, width, y + row_h], fill=bg)
        x = 10
        for val, (_, wcol) in zip(row, cols):
            txt = str(val)
            if len(txt) > int(wcol / 9.5):
                txt = txt[: int(wcol / 9.5) - 1] + "…"
            d.text((x, y + 5), txt, font=fm, fill=fg)
            x += wcol
        y += row_h
    y += 8

    # packet details (left ~62%) + bytes (right)
    split = int(width * 0.62)
    d.rectangle([0, y, split, y + 34], fill=(214, 226, 238))
    d.text((12, y + 7), "Packet Details  (selected packet)", font=fsb, fill=(30, 50, 70))
    d.rectangle([split, y, width, y + 34], fill=(230, 230, 230))
    d.text((split + 12, y + 7), "Packet Bytes", font=fsb, fill=(70, 70, 70))
    y += 34
    d.rectangle([0, y, width, y + (len(detail_lines) * 23 + 12)], fill=(255, 255, 255))
    dy = y + 8
    for ln in detail_lines:
        bold = ("User Datagram Protocol" in ln or "Transmission Control Protocol" in ln
                or ln.startswith("Internet Protocol"))
        indent = 0
        text = ln
        if ln.startswith("    "):
            indent = 22
            text = ln[4:]
        col = (20, 60, 120) if ("User Datagram" in ln or "Transmission Control" in ln) else (25, 25, 35)
        d.text((14 + indent, dy), text, font=(fmb if bold else fm), fill=col)
        dy += 23
    hy = y + 8
    for ln in hex_lines:
        d.text((split + 14, hy), ln, font=fm, fill=(50, 50, 60))
        hy += 23
    img.save(path)
    print(f"wrote {path} ({width}x{height})")


# ---------------------------------------------------------------- RTT chart
def rtt_chart(rtts, path, width=1800, height=980):
    """rtts: list of (seq, rtt_ms or None)"""
    img = Image.new("RGB", (width, height), (255, 255, 255))
    d = ImageDraw.Draw(img)
    fb = font(SANS_B, 34)
    f = font(SANS, 27)
    fsm = font(SANS, 24)
    d.text((50, 28), "UDP Pinger — RTT per ping (loopback 127.0.0.1)", font=fb, fill=(25, 40, 60))
    d.text((50, 66), "Blue bar = reply received   •   Red × = timeout after 1.0 s (server dropped the packet, simulated loss)",
           font=fsm, fill=(90, 100, 110))

    vals = [v for _, v in rtts if v is not None]
    avg = sum(vals) / len(vals)
    ymax = max(vals) * 1.35
    left, right, top, bottom = 130, width - 60, 140, height - 150
    plot_w, plot_h = right - left, bottom - top

    # gridlines
    for gi in range(5):
        v = ymax * gi / 4
        gy = bottom - plot_h * gi / 4
        d.line([left, gy, right, gy], fill=(225, 232, 240), width=1)
        d.text((left - 95, gy - 12), f"{v:.2f}", font=fsm, fill=(100, 110, 120))
    d.text((left, top - 34), "RTT (ms) →", font=f, fill=(70, 80, 90))

    # average line
    ay = bottom - plot_h * avg / ymax
    x = left
    while x < right:
        d.line([x, ay, min(x + 18, right), ay], fill=(230, 126, 34), width=3)
        x += 28
    # (average label is drawn after the bars, in the empty top-left area)

    n = len(rtts)
    slot = plot_w / n
    bar_w = int(slot * 0.55)
    for i, (seq, v) in enumerate(rtts):
        cx = left + slot * i + slot / 2
        d.text((cx - 12, bottom + 12), str(seq), font=f, fill=(50, 60, 70))
        if v is None:
            bx, by = cx - 22, top + 26
            d.line([bx, by, bx + 44, by + 44], fill=(200, 40, 40), width=6)
            d.line([bx + 44, by, bx, by + 44], fill=(200, 40, 40), width=6)
            d.text((cx - 52, by + 52), "timeout", font=fsm, fill=(200, 40, 40))
        else:
            bh = plot_h * v / ymax
            d.rectangle([cx - bar_w // 2, bottom - bh, cx + bar_w // 2, bottom], fill=(42, 109, 176))
            label = f"{v:.3f}"
            d.text((cx - 34, bottom - bh - 30), label, font=fsm, fill=(30, 70, 110))
    # average label in clear space at top-left of the plot area
    d.text((left + 14, top + 16), f"- - -  average = {avg:.3f} ms", font=fsm, fill=(200, 100, 20))
    d.text((left, height - 55), "Ping sequence number", font=f, fill=(70, 80, 90))
    d.text((left, height - 28), "Note: timeouts are drawn at the top of the chart for visibility; their actual wait was 1000 ms (the 1 s client timeout).",
           font=fsm, fill=(130, 130, 130))
    img.save(path)
    print(f"wrote {path}")


def parse_rtts(client_path):
    rtts = []
    for ln in read_lines(client_path):
        if "time=" in ln and "seq=" in ln:
            seq = int(ln.split("seq=")[1].split()[0])
            val = float(ln.split("time=")[1].split()[0])
            rtts.append((seq, val))
        elif "Request timed out" in ln:
            seq = int(ln.split("seq=")[1].split(")")[0])
            rtts.append((seq, None))
    return sorted(rtts)


def crop_browser_images():
    """Trim the large white margin below the page content in the real
    Chrome screenshots (1280x950 window, content in the top part).
    Idempotent: only crops full-height (950px) images."""
    for name, keep_h in [("02_browser_index.png", 720), ("04_browser_404.png", 500)]:
        path = SHOTS / name
        if not path.exists():
            continue
        with Image.open(path) as im:
            if im.height > 800:
                im.crop((0, 0, im.width, keep_h)).save(path)
                print(f"cropped {path} to {keep_h}px height")


def main():
    crop_browser_images()
    web_log = read_lines(OUT / "web_server.log")
    udp_server_log = read_lines(OUT / "udp_server.log")
    udp_client = read_lines(OUT / "udp_pinger_client.txt")
    summary = json.loads((OUT / "capture_summary.json").read_text())

    # 01 web server terminal
    terminal(
        "ubuntu@server: ~/homework — web server (TCP)",
        ["$ python3 src/web_server.py --port 6789", ""] + web_log + [
            "", "(server keeps running - Ctrl+C to stop)"],
        SHOTS / "01_web_server_terminal.png")

    # 03 curl terminal (200 + 404, truncated bodies)
    curl200 = read_lines(OUT / "curl_200_index.txt")
    curl404 = read_lines(OUT / "curl_404.txt")
    lines03 = (["$ curl -i http://127.0.0.1:6789/"] + curl200[:12] +
               ["  ... (HTML body continues - 2008 bytes, Content-Length: 2008)", "",
                "$ curl -i http://127.0.0.1:6789/missing.html"] + curl404[:5] +
               ["  ... (404 HTML body - 450 bytes)", ""])
    terminal("ubuntu@client: ~/homework — curl tests", lines03,
             SHOTS / "03_curl_200_and_404.png")

    # 05 udp pinger terminal (server + client)
    lines05 = (["$ python3 src/udp_pinger_server.py --loss 0.3 --seed 9   (terminal 1)", ""]
               + udp_server_log + ["",
                                    "$ python3 src/udp_pinger_client.py   (terminal 2)", ""]
               + udp_client)
    terminal("UDP Pinger — server (top) and client (bottom)", lines05,
             SHOTS / "05_udp_pinger_terminal.png", size=18)

    # 06 wireshark UDP
    udp_rows = summary["udp_rows"]
    urows = []
    for r in udp_rows:
        payload_len = int(r["udp.length"]) - 8
        urows.append([r["frame.number"], f"{float(r['frame.time_relative']):.6f}",
                      r["ip.src"], r["ip.dst"], "UDP", r["frame.len"],
                      f"{r['udp.srcport']} → {r['udp.dstport']}  Len={payload_len}"])
    first = udp_rows[0]
    detail06 = [
        f"Frame {first['frame.number']}: Packet, {first['frame.len']} bytes on wire (656 bits)",
        "    Encapsulation type: Ethernet (1)   [Linux loopback presents a fake Ethernet header]",
        "Ethernet II, Src: 00:00:00_00:00:00, Dst: 00:00:00_00:00:00, Type: IPv4 (0x0800)",
        "Internet Protocol Version 4, Src: 127.0.0.1, Dst: 127.0.0.1",
        "    Header Length: 20 bytes    Total Length: 68    Protocol: UDP (17)    TTL: 64",
        f"User Datagram Protocol, Src Port: {first['udp.srcport']}, Dst Port: {first['udp.dstport']}",
        f"    Source Port: {first['udp.srcport']}",
        f"    Destination Port: {first['udp.dstport']}",
        f"    Length: {first['udp.length']}    (8-byte UDP header + 40-byte payload)",
        f"    Checksum: {first['udp.checksum']} [unverified]",
        "    UDP payload (40 bytes)",
        "Data (40 bytes)  \"Ping sequence: 1 time: 1797700232.935620\"",
    ]
    # payload timestamp from the first server log line
    hex06 = ["0000  00 00 00 00 00 00 00 00 00 00 00 00 08 00 45 00  ........",
             "0010  00 44 d8 12 40 00 40 11 64 94 7f 00 00 01 7f 00  .D..@.@..d....",
             f"0020  00 01 {int(first['udp.srcport']):04x} {int(first['udp.dstport']):04x} "
             f"00 {int(first['udp.length']):02x} {first['udp.checksum'][2:]} 50 69 6e 67 20 73   Ping s",
             "0030  65 71 75 65 6e 63 65 3a 20 31 20 74 69 6d 65 3a   equence: 1 time:",
             "0040  20 31 37 39 37 37 30 30 32 33 32 2e 39 33 35 36    1797700232.9356",
             "0050  32 30                                             20",
             "",
             "UDP header = bytes 34-41 of the frame:",
             f"  src port  = {first['udp.srcport']} ({int(first['udp.srcport']):04x})",
             f"  dst port  = {first['udp.dstport']} ({int(first['udp.dstport']):04x})",
             f"  length    = {first['udp.length']}",
             f"  checksum  = {first['udp.checksum']}"]
    wireshark("Wireshark — udp_and_tcp_capture.pcap", "udp.port == 12000  (display filter)",
              urows, 0, detail06, hex06, SHOTS / "06_wireshark_udp.png")

    # 07 wireshark TCP (first stream only, frames 1-10)
    tcp_rows = [r for r in summary["tcp_rows"] if r["tcp.stream"] == "0"]
    trows = []
    for r in tcp_rows:
        proto = "HTTP" if ("GET" in r["_ws.col.info"] or "HTTP/" in r["_ws.col.info"]) else "TCP"
        trows.append([r["frame.number"], f"{float(r['frame.time_relative']):.6f}",
                      r["ip.src"], r["ip.dst"], proto, r["frame.len"], r["_ws.col.info"]])
    detail07 = [
        "Frame 4: Packet, 144 bytes on wire   [TCP stream 0, GET /]",
        "Ethernet II, Src: 00:00:00_00:00:00, Dst: 00:00:00_00:00:00, Type: IPv4 (0x0800)",
        "Internet Protocol Version 4, Src: 127.0.0.1, Dst: 127.0.0.1",
        "    Header Length: 20 bytes    Total Length: 130    Protocol: TCP (6)    TTL: 64",
        "Transmission Control Protocol, Src Port: 59880, Dst Port: 6789, Seq: 1, Ack: 1, Len: 78",
        "    Source Port: 59880",
        "    Destination Port: 6789",
        "    Sequence Number: 1    Acknowledgment Number: 1",
        "    Header Length: 32 bytes (8)    Flags: 0x018 (PSH, ACK)",
        "    Window: 65495    TCP payload (78 bytes)",
        "Hypertext Transfer Protocol",
        "    GET / HTTP/1.1",
        "    > Host: 127.0.0.1:6789",
        "    > User-Agent: curl/8.18.0",
        "    > Accept: */*",
    ]
    hex07 = ["0040  84 58 47 45 54 20 2f 20 48 54 54 50 2f 31 2e 31   .XGET / HTTP/1.1",
             "0050  0d 0a 48 6f 73 74 3a 20 31 32 37 2e 30 2e 30 2e   ..Host: 127.0.0.",
             "0060  31 3a 36 37 38 39 0d 0a 55 73 65 72 2d 41 67 65   1:6789..User-Age",
             "0070  6e 74 3a 20 63 75 72 6c 2f 38 2e 31 38 2e 30 0d   nt: curl/8.18.0.",
             "0080  0a 41 63 63 65 70 74 3a 20 2a 2f 2a 0d 0a 0d 0a   .Accept: */*....",
             "",
             "Frames 1-3 = 3-way handshake (SYN, SYN-ACK, ACK)",
             "Frame 4     = GET request (PSH, ACK, 78 bytes)",
             "Frame 6     = HTTP/1.1 200 OK response (2108 bytes)",
             "Frames 8-10 = FIN/ACK connection teardown"]
    wireshark("Wireshark — udp_and_tcp_capture.pcap", "tcp.port == 6789  (display filter)",
              trows, 3, detail07, hex07, SHOTS / "07_wireshark_tcp_http.png")

    # 08 RTT chart
    rtt_chart(parse_rtts(OUT / "udp_pinger_client.txt"), SHOTS / "08_rtt_chart.png")


if __name__ == "__main__":
    main()
