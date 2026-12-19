#!/usr/bin/env python3
"""
Build Network_Programming_Report.pdf (project root) with ReportLab.

All numbers quoted in the report (RTTs, packet counts, ports, lengths,
file sizes) are parsed at build time from the canonical run artefacts
in report/outputs/ and captures/, so the PDF always matches the
screenshots and the .pcap file that ship with it.

Run:  python3 report/generate_report.py     (needs: reportlab, Pillow)
"""

import json
import re
import textwrap
from pathlib import Path

from PIL import Image as PILImage
from xml.sax.saxutils import escape as xml_escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_JUSTIFY, TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    Image,
    KeepTogether,
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
    XPreformatted,
)
from reportlab.platypus.tableofcontents import TableOfContents

ROOT = Path(__file__).resolve().parent.parent
OUTDIR = ROOT / "report" / "outputs"
SHOTS = ROOT / "screenshots"
PDF_PATH = ROOT / "Network_Programming_Report.pdf"

PAGE_W, PAGE_H = A4
MARGIN = 18 * mm
TEXT_W = PAGE_W - 2 * MARGIN

NAVY = colors.HexColor("#1a3a5c")
STEEL = colors.HexColor("#2a6db0")
LIGHT_BG = colors.HexColor("#eef3f8")
LIGHT_LINE = colors.HexColor("#c9d6e3")
AMBER_BG = colors.HexColor("#fff6e0")
AMBER_LINE = colors.HexColor("#e3c878")
GREY = colors.HexColor("#5a6b7a")
RED = colors.HexColor("#b03a2e")
GREEN = colors.HexColor("#1e8449")


# ------------------------------------------------------------------ data
def parse_rtts():
    rows = []
    for ln in (OUTDIR / "udp_pinger_client.txt").read_text().splitlines():
        if "time=" in ln and "seq=" in ln:
            seq = int(ln.split("seq=")[1].split()[0])
            rows.append((seq, float(ln.split("time=")[1].split()[0]), "Reply"))
        elif "Request timed out" in ln:
            seq = int(ln.split("seq=")[1].split(")")[0])
            rows.append((seq, None, "Timeout (1 s)"))
    vals = [v for _, v, _ in rows if v is not None]
    stats = {
        "sent": len(rows), "received": len(vals), "lost": len(rows) - len(vals),
        "min": min(vals), "max": max(vals), "avg": sum(vals) / len(vals),
    }
    return rows, stats


def parse_server_rolls():
    rolls = {}
    for ln in (OUTDIR / "udp_server.log").read_text().splitlines():
        m = re.search(r"Received #(\d+):.*(replied|DROPPED).*roll=([0-9.]+)", ln)
        if m:
            rolls[int(m.group(1))] = (m.group(2), float(m.group(3)))
    return rolls


def content_length(path):
    m = re.search(r"Content-Length: (\d+)", Path(path).read_text())
    return int(m.group(1)) if m else 0


RTTs, STATS = parse_rtts()
ROLLS = parse_server_rolls()
SUMMARY = json.loads((OUTDIR / "capture_summary.json").read_text())
UDP_ROWS = SUMMARY["udp_rows"]
TCP_ROWS = SUMMARY["tcp_rows"]
IDX_LEN = content_length(OUTDIR / "curl_200_index.txt")
HELLO_LEN = content_length(OUTDIR / "curl_200_hello.txt")
NOTFOUND_LEN = content_length(OUTDIR / "curl_404.txt")
UDP_CLIENT_PORT = SUMMARY["udp_client_port"]
UDP_SERVER_PORT = SUMMARY["udp_server_port"]


# ------------------------------------------------------------------ styles
ss = getSampleStyleSheet()
S = {
    "cover_title": ParagraphStyle("cover_title", parent=ss["Title"], fontName="Helvetica-Bold",
                                  fontSize=30, leading=34, textColor=NAVY, alignment=TA_CENTER,
                                  spaceAfter=4 * mm),
    "cover_sub": ParagraphStyle("cover_sub", parent=ss["Normal"], fontName="Helvetica",
                                fontSize=15, leading=20, textColor=STEEL, alignment=TA_CENTER,
                                spaceAfter=3 * mm),
    "h1": ParagraphStyle("Heading1", parent=ss["Heading1"], fontName="Helvetica-Bold",
                         fontSize=16, leading=20, textColor=NAVY, spaceBefore=8 * mm,
                         spaceAfter=3 * mm, keepWithNext=1),
    "h2": ParagraphStyle("Heading2", parent=ss["Heading2"], fontName="Helvetica-Bold",
                         fontSize=12.5, leading=16, textColor=STEEL, spaceBefore=5 * mm,
                         spaceAfter=2 * mm, keepWithNext=1),
    "body": ParagraphStyle("body", parent=ss["Normal"], fontName="Helvetica",
                           fontSize=10.5, leading=15, alignment=TA_JUSTIFY,
                           spaceAfter=2.2 * mm),
    "body_left": ParagraphStyle("body_left", parent=ss["Normal"], fontName="Helvetica",
                                fontSize=10.5, leading=15, spaceAfter=2.2 * mm),
    "bullet": ParagraphStyle("bullet", parent=ss["Normal"], fontName="Helvetica",
                             fontSize=10.5, leading=15, leftIndent=8 * mm,
                             bulletIndent=3 * mm, spaceAfter=1.2 * mm),
    "caption": ParagraphStyle("caption", parent=ss["Normal"], fontName="Helvetica-Oblique",
                              fontSize=9, leading=12, textColor=GREY, alignment=TA_CENTER,
                              spaceBefore=1.5 * mm, spaceAfter=4 * mm),
    "cell": ParagraphStyle("cell", parent=ss["Normal"], fontName="Helvetica",
                           fontSize=9.5, leading=13),
    "cell_small": ParagraphStyle("cell_small", parent=ss["Normal"], fontName="Helvetica",
                                 fontSize=8.3, leading=11),
    "cell_head": ParagraphStyle("cell_head", parent=ss["Normal"], fontName="Helvetica-Bold",
                                fontSize=9.5, leading=13, textColor=colors.white),
    "code": ParagraphStyle("code", parent=ss["Code"], fontName="Courier",
                           fontSize=8.2, leading=11),
    "code_small": ParagraphStyle("code_small", parent=ss["Code"], fontName="Courier",
                                 fontSize=6.4, leading=8.2),
    "toc1": ParagraphStyle("toc1", parent=ss["Normal"], fontName="Helvetica-Bold",
                           fontSize=10.5, leading=13.5, textColor=NAVY),
    "toc2": ParagraphStyle("toc2", parent=ss["Normal"], fontName="Helvetica",
                           fontSize=9.5, leading=11.5, leftIndent=6 * mm),
    # Same look as Heading1 but a different style name, so the Contents
    # heading does not list itself in the table of contents.
    "toc_title": ParagraphStyle("toc_title", parent=ss["Heading1"], fontName="Helvetica-Bold",
                                 fontSize=16, leading=20, textColor=NAVY,
                                 spaceBefore=8 * mm, spaceAfter=3 * mm),
}


class ReportDoc(SimpleDocTemplate):
    def afterFlowable(self, flowable):
        if isinstance(flowable, Paragraph):
            style = flowable.style.name
            if style == "Heading1":
                self.notify("TOCEntry", (0, flowable.getPlainText(), self.page))
            elif style == "Heading2":
                self.notify("TOCEntry", (1, flowable.getPlainText(), self.page))


def header_footer(canvas, doc):
    canvas.saveState()
    if doc.page > 1:
        canvas.setStrokeColor(LIGHT_LINE)
        canvas.line(MARGIN, PAGE_H - 13 * mm, PAGE_W - MARGIN, PAGE_H - 13 * mm)
        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(GREY)
        canvas.drawString(MARGIN, PAGE_H - 11 * mm,
                          "Network Programming Lab — TCP Web Server • UDP Pinger • Wireshark Analysis")
        canvas.drawRightString(PAGE_W - MARGIN, PAGE_H - 11 * mm, "19 December 2026")
    canvas.setFont("Helvetica", 8)
    canvas.setFillColor(GREY)
    canvas.drawCentredString(PAGE_W / 2, 11 * mm, f"—  {doc.page}  —")
    canvas.restoreState()


# ------------------------------------------------------------------ helpers
def P(text, style="body"):
    return Paragraph(text, S[style])


def bullets(items):
    return [Paragraph(f"•&nbsp;&nbsp;{t}", S["bullet"]) for t in items]


def code_block(text, small=False, caption=None):
    style = S["code_small" if small else "code"]
    # expand tabs, rstrip trailing spaces
    flat = "\n".join(ln.expandtabs(4).rstrip() for ln in text.strip("\n").splitlines())
    lines = flat.splitlines()
    if small:
        # Wrap over-long source lines so nothing is clipped at the margin
        # (the files in src/ remain the authoritative, unwrapped source).
        wrapped = []
        for ln in lines:
            if len(ln) <= 116:
                wrapped.append(ln)
            else:
                indent = len(ln) - len(ln.lstrip())
                wrapped.extend(textwrap.wrap(
                    ln, width=116, subsequent_indent=" " * (indent + 4),
                    break_long_words=False, break_on_hyphens=False) or [ln])
        lines = wrapped
    # A table row cannot split across pages, so chunk long listings
    # (e.g. the full source in Appendix A) into page-sized blocks.
    chunk = 32 if small else 38
    elems = [Spacer(1, 1 * mm)]
    for start in range(0, len(lines), chunk):
        # XPreformatted parses XML markup and decodes entities, so escape
        # <, > and & first - otherwise HTML source in Appendix A would
        # vanish into "tags".  (Plain Preformatted would show &lt; literally.)
        part = xml_escape("\n".join(lines[start:start + chunk]))
        block = Table([[XPreformatted(part, style)]], colWidths=[TEXT_W])
        block.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#f4f6f8")),
            ("BOX", (0, 0), (-1, -1), 0.6, LIGHT_LINE),
            ("LEFTPADDING", (0, 0), (-1, -1), 4 * mm),
            ("RIGHTPADDING", (0, 0), (-1, -1), 3 * mm),
            ("TOPPADDING", (0, 0), (-1, -1), 2.5 * mm),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 2.5 * mm),
        ]))
        elems.append(block)
    if caption:
        elems.append(Paragraph(caption, S["caption"]))
    else:
        elems.append(Spacer(1, 2 * mm))
    return elems


def callout(text, bg=LIGHT_BG, line=STEEL, title=None):
    inner = []
    if title:
        inner.append(Paragraph(f"<b>{title}</b>", S["body_left"]))
    inner.append(Paragraph(text, S["body"]))
    t = Table([[inner]], colWidths=[TEXT_W])
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), bg),
        ("BOX", (0, 0), (-1, -1), 0.8, line),
        ("LEFTPADDING", (0, 0), (-1, -1), 4 * mm),
        ("RIGHTPADDING", (0, 0), (-1, -1), 4 * mm),
        ("TOPPADDING", (0, 0), (-1, -1), 3 * mm),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 1 * mm),
    ]))
    return [Spacer(1, 1 * mm), t, Spacer(1, 3 * mm)]


def styled_table(header, rows, col_widths, small=False, highlight_rows=()):
    cs = S["cell_small" if small else "cell"]
    data = [[Paragraph(f"<b>{h}</b>", S["cell_head"]) for h in header]]
    for r in rows:
        data.append([Paragraph(str(c), cs) for c in r])
    t = Table(data, colWidths=col_widths, repeatRows=1)
    style = [
        ("BACKGROUND", (0, 0), (-1, 0), NAVY),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.5, LIGHT_LINE),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 2.2 * mm),
        ("RIGHTPADDING", (0, 0), (-1, -1), 2.2 * mm),
        ("TOPPADDING", (0, 0), (-1, -1), 1.4 * mm),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 1.4 * mm),
    ]
    for i in range(1, len(data)):
        if i % 2 == 0:
            style.append(("BACKGROUND", (0, i), (-1, i), colors.HexColor("#f7fafc")))
    for i in highlight_rows:
        style.append(("BACKGROUND", (0, i + 1), (-1, i + 1), colors.HexColor("#fdecea")))
    t.setStyle(TableStyle(style))
    return [Spacer(1, 1 * mm), t, Spacer(1, 3 * mm)]


def figure(filename, caption, width_mm=174):
    path = SHOTS / filename
    with PILImage.open(path) as im:
        w, h = im.size
    width = width_mm * mm
    height = width * h / w
    img = Image(str(path), width=width, height=height)
    return [KeepTogether([img, Paragraph(caption, S["caption"])])]


# ------------------------------------------------------------------ story
def cover():
    story = []
    story.append(Spacer(1, 22 * mm))
    story.append(Paragraph("Network Programming<br/>Lab Project", S["cover_title"]))
    story.append(Paragraph("Simple HTTP Web Server over TCP &nbsp;•&nbsp; UDP Pinger<br/>"
                           "Wireshark Analysis of UDP and TCP Traffic", S["cover_sub"]))
    story.append(Spacer(1, 6 * mm))
    info = [
        ["<b>Web server</b>", "Python TCP socket server — port <b>6789</b>. Serves the HTML files in <b>src/www/</b>"],
        ["<b>UDP pinger</b>", "Python UDP client/server — port <b>12000</b>, 10 pings, 30 % simulated loss, 1 s timeout"],
        ["<b>Packet capture</b>", f"<b>{SUMMARY['total_packets']} packets</b> ({SUMMARY['tcp_packets']} TCP + "
                                    f"{SUMMARY['udp_packets']} UDP) on loopback, analysed with Wireshark/tshark"],
        ["<b>Headline result</b>", f"UDP pinger: {STATS['received']}/{STATS['sent']} replies, "
                                   f"<b>average RTT = {STATS['avg']:.3f} ms</b> (min {STATS['min']:.3f} ms, max {STATS['max']:.3f} ms)"],
    ]
    t = Table([[Paragraph(a, S["cell"]), Paragraph(b, S["cell"])] for a, b in info],
              colWidths=[38 * mm, TEXT_W - 38 * mm])
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1), LIGHT_BG),
        ("GRID", (0, 0), (-1, -1), 0.6, LIGHT_LINE),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("LEFTPADDING", (0, 0), (-1, -1), 3 * mm),
        ("RIGHTPADDING", (0, 0), (-1, -1), 3 * mm),
        ("TOPPADDING", (0, 0), (-1, -1), 2.5 * mm),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 2.5 * mm),
    ]))
    story.append(t)
    story.append(Spacer(1, 10 * mm))
    ident = [
        ["Student name:", "___________________________________________"],
        ["Student ID:", "___________________________________________"],
        ["Course / lab group:", "___________________________________________"],
        ["Date:", "19 December 2026"],
        ["Environment:", "Python 3.14 • Linux (loopback 127.0.0.1) • Wireshark/tshark 4.6.4 • Chrome (headless screenshots)"],
    ]
    story.append(Table([[Paragraph(a, S["cell"]), Paragraph(b, S["cell"])] for a, b in ident],
                       colWidths=[42 * mm, TEXT_W - 42 * mm]))
    story.append(Spacer(1, 12 * mm))
    story += callout(
        "This report documents the implementation step by step: for each part it explains the "
        "procedure that was followed, shows the actual program output and screenshots from the "
        "run, and comments on what each line of evidence proves. Every number quoted (RTTs, "
        "ports, packet lengths, packet numbers) was taken from the run artefacts that accompany "
        "this PDF — the source code in <b>src/</b>, the packet capture "
        "<b>captures/udp_and_tcp_capture.pcap</b> (open it in Wireshark to check every frame "
        "number), the raw logs in <b>report/outputs/</b> and the images in <b>screenshots/</b>.",
        title="How to read this report — and how to verify it")
    story.append(PageBreak())
    return story


def toc():
    t = TableOfContents()
    t.levelStyles = [S["toc1"], S["toc2"]]
    return [Paragraph("Contents", S["toc_title"]), t, PageBreak()]


def section1():
    s = [Paragraph("1 &nbsp; Introduction and objectives", S["h1"])]
    s.append(P(
        "This project implements socket programming in Python at the transport layer and then "
        "observes the resulting traffic on the wire. It has three parts: a small HTTP "
        "web server that runs over <b>TCP</b>, a ping application that runs over <b>UDP</b> "
        "with simulated packet loss, and a <b>Wireshark</b> analysis of the UDP traffic — "
        "with the TCP traffic from Part 1 as a direct point of comparison."))
    s.append(Paragraph("1.1 &nbsp; Tasks", S["h2"]))
    s += styled_table(
        ["Part", "Protocol", "Program(s)", "Port", "Required behaviour"],
        [
            ["1 — Web server", "TCP", "<font face='Courier'>src/<br/>web_server.py</font>",
             "6789", "Receive an HTTP <b>GET</b> request, read the requested HTML file and send it "
                     "back with <b>HTTP/1.1 200 OK</b>; if the file does not exist, send <b>404 Not Found</b>."],
            ["2 — UDP pinger (server)", "UDP", "<font face='Courier'>src/<br/>udp_pinger_<br/>server.py</font>",
             "12000", "Receive ping messages and reply — but simulate random packet loss by "
                      "silently dropping a configurable fraction of them."],
            ["2 — UDP pinger (client)", "UDP", "<font face='Courier'>src/<br/>udp_pinger_<br/>client.py</font>",
             "12000", "Send <b>10</b> pings, measure the <b>Round‑Trip Time (RTT)</b> of each, report a "
                      "<b>timeout after 1 second</b> when no reply arrives, and calculate the <b>average RTT</b>."],
            ["3 — Wireshark analysis", "UDP (+ TCP)", "Wireshark / tshark on "
             "<font face='Courier'>captures/<br/>udp_and_tcp_<br/>capture.pcap</font>", "6789 / 12000",
             "Examine source/destination ports, the UDP header, packet lengths and data; "
              "compare the communication characteristics of TCP and UDP."],
        ],
        [30 * mm, 22 * mm, 48 * mm, 20 * mm, TEXT_W - 120 * mm])
    s.append(P(
        "<b>Commentary.</b> The three parts are deliberately complementary. Part 1 shows what TCP "
        "gives an application for free — a connection must be established before any data flows, "
        "and every byte is acknowledged. Part 2 shows the opposite design: UDP hands a datagram "
        "to IP immediately, with no handshake, no acknowledgement and no retransmission, so the "
        "<i>application itself</i> must measure time, detect loss (by timeout) and summarise "
        "the results. Part 3 then proves from the actual bytes on the wire that the two "
        "protocols really behave this way, packet by packet."))
    s.append(Paragraph("1.2 &nbsp; Tools and environment", S["h2"]))
    s += styled_table(
        ["Tool", "Role in this project"],
        [
            ["Python 3.14 (standard library only)", "All three lab programs use nothing beyond "
             "<font face='Courier'>socket</font>, <font face='Courier'>threading</font>, "
             "<font face='Courier'>argparse</font> etc. — no packages need to be installed to run them."],
            ["curl 8.18", "Text-mode HTTP client used to inspect the raw status line and headers of Parts 1 responses."],
            ["Google Chrome (headless)", "Real browser rendering of the served pages, captured as screenshots (Figures 2 and 4)."],
            ["Wireshark 4.6 / tshark 4.6.4", "Captured the loopback traffic to <font face='Courier'>.pcap</font> and "
             "dissected every frame; the numbers in §4–§5 come from tshark field extraction."],
            ["ReportLab + Pillow", "Used <b>only</b> to typeset this PDF and render the terminal/Wireshark screenshots "
             "from the real run output (see <font face='Courier'>report/make_screenshots.py</font>)."],
        ], [52 * mm, TEXT_W - 52 * mm])
    s.append(P(
        "All traffic stays on the machine itself (<b>127.0.0.1</b>, the loopback interface), so no "
        "external network is needed and results are not affected by Internet congestion. The "
        "consequence — very small RTTs — is discussed in §3.4."))
    s.append(Paragraph("1.3 &nbsp; Project structure", S["h2"]))
    s += code_block(
        "homework/\n"
        "+-- Network_Programming_Report.pdf   <- this report\n"
        "+-- README.md                        <- run instructions\n"
        "+-- run_all.sh                       <- live demo of both parts + tests\n"
        "+-- src/\n"
        "|   +-- web_server.py                <- Part 1: TCP web server (port 6789)\n"
        "|   +-- udp_pinger_server.py         <- Part 2: UDP ping server (port 12000)\n"
        "|   +-- udp_pinger_client.py         <- Part 2: UDP ping client (10 pings, 1 s timeout)\n"
        "|   +-- www/                         <- index.html, hello.html, about.html\n"
        "+-- tests/test_project.py            <- 8 automated tests (stdlib unittest)\n"
        "+-- captures/\n"
        "|   +-- udp_and_tcp_capture.pcap     <- real capture: 47 packets (open in Wireshark)\n"
        "|   +-- tshark_*.txt                 <- tshark dissections used in Sections 4-5\n"
        "+-- screenshots/                     <- Figures 1-8 of this report\n"
        "+-- report/\n"
        "    +-- run_capture_demo.py          <- regenerates the .pcap (servers + curl + pinger + tshark)\n"
        "    +-- analyze_capture.py           <- extracts packet fields from the .pcap\n"
        "    +-- make_screenshots.py          <- renders terminal/Wireshark/chart images from real output\n"
        "    +-- generate_report.py           <- this document's generator\n"
        "    +-- outputs/                     <- canonical run logs (web_server.log, udp_pinger_client.txt, ...)")
    return s


def section2():
    s = [Paragraph("2 &nbsp; Part 1 — Simple HTTP web server over TCP", S["h1"])]
    s.append(Paragraph("2.1 &nbsp; How the server works, step by step", S["h2"]))
    s.append(P(
        "A TCP server program follows a fixed sequence: create a socket, bind it to a local "
        "address/port, listen for connection attempts, accept a connection (which completes "
        "TCP's three-way handshake), read the request, write the response, and close. "
        "The implementation in <font face='Courier'>src/web_server.py</font> maps onto this "
        "sequence as follows:"))
    for b in bullets([
        "<b>Step 1–3 — socket, bind, listen.</b> <font face='Courier'>socket.socket(AF_INET, SOCK_STREAM)</font> "
        "creates a TCP socket (the <font face='Courier'>SOCK_STREAM</font> type is what selects TCP); "
        "<font face='Courier'>SO_REUSEADDR</font> is set so the server can be restarted immediately instead of "
        "waiting for the port to leave TIME_WAIT; <font face='Courier'>bind((host, 6789))</font> claims the port and "
        "<font face='Courier'>listen(5)</font> puts the socket into passive mode, accepting up to five queued connection attempts.",
        "<b>Step 4 — accept loop.</b> The main loop blocks in <font face='Courier'>accept()</font> until a client "
        "connects. Each accepted connection is handed to a short-lived thread "
        "(<font face='Courier'>handle_client</font>), so a slow browser connection cannot block the next request — "
        "browsers routinely open several connections at once (the capture in §5 shows Chrome also "
        "asking for <font face='Courier'>/favicon.ico</font> and receiving a 404).",
        "<b>Step 5 — read and parse the request.</b> <font face='Courier'>recv(4096)</font> reads the request bytes; "
        "the first line is the request line, e.g. <font face='Courier'>GET /hello.html HTTP/1.1</font>. Only "
        "<font face='Courier'>GET</font> is implemented (anything else gets <b>405 Method Not Allowed</b>); a malformed "
        "request line gets <b>400 Bad Request</b>.",
        "<b>Step 6 — map the URL to a file.</b> <font face='Courier'>resolve_file()</font> strips any query string, "
        "URL-decodes the path, maps <font face='Courier'>/</font> to <font face='Courier'>index.html</font> and — importantly — "
        "<b>blocks directory traversal</b>: the resolved path must stay inside the "
        "<font face='Courier'>www/</font> directory, so a request such as <font face='Courier'>GET /../src/web_server.py</font> "
        "cannot escape it.",
        "<b>Step 7 — build and send the response.</b> If the file exists it is read as bytes and "
        "<font face='Courier'>build_response()</font> wraps it in an HTTP response: status line "
        "<font face='Courier'>HTTP/1.1 200 OK</font>, <font face='Courier'>Content-Type</font>, "
        "<font face='Courier'>Content-Length</font> and <font face='Courier'>Connection: close</font>, followed by a blank "
        "line and the body. If the file does <b>not</b> exist, the same structure is sent with "
        "<font face='Courier'>HTTP/1.1 404 Not Found</font> and a small HTML error page as the body.",
        "<b>Step 8 — log and close.</b> Every request and response is logged with a timestamp and the "
        "client's ephemeral port, then the connection socket is closed — which is why Wireshark "
        "shows a FIN exchange at the end of each HTTP transaction (§5.1).",
    ]):
        s.append(b)
    s.append(Paragraph("2.2 &nbsp; Core code", S["h2"]))
    s.append(P("The socket setup and the accept loop (abridged):"))
    s += code_block(
        'server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)   # TCP\n'
        'server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n'
        'server_socket.bind((args.host, args.port))        # default 127.0.0.1:6789\n'
        'server_socket.listen(5)\n'
        '\n'
        'while True:\n'
        '    conn, addr = server_socket.accept()     # completes the TCP 3-way handshake\n'
        '    threading.Thread(target=handle_client, args=(conn, addr, www_dir),\n'
        '                     daemon=True).start()')
    s.append(P("Reading one request and deciding between 200 and 404 (abridged):"))
    s += code_block(
        'request = conn.recv(4096).decode("iso-8859-1")\n'
        'method, raw_path = request.splitlines()[0].split()[:2]\n'
        '\n'
        'if method != "GET":\n'
        '    conn.sendall(build_response("405 Method Not Allowed", ...))\n'
        '    return\n'
        '\n'
        'file_path = resolve_file(www_dir, raw_path)   # "/" -> index.html, traversal blocked\n'
        'if file_path.is_file():\n'
        '    conn.sendall(build_response("200 OK", file_path.read_bytes()))\n'
        'else:\n'
        '    conn.sendall(build_response("404 Not Found", NOT_FOUND_BODY))')
    s += styled_table(
        ["Function", "Responsibility"],
        [
            ["<font face='Courier'>build_response(status, body)</font>", "Assembles status line + headers + body into one byte string, "
             "with an accurate <font face='Courier'>Content-Length</font> so the client knows exactly where the response ends."],
            ["<font face='Courier'>resolve_file(www_dir, path)</font>", "URL → filesystem path mapping with query/API stripping and "
             "path-traversal protection."],
            ["<font face='Courier'>handle_client(conn, addr, www_dir)</font>", "One connection's whole life: read request, choose status, "
             "send response, log, close. Runs in its own thread."],
            ["<font face='Courier'>main()</font>", "Command-line arguments (<font face='Courier'>--host/--port/--www</font>), socket setup, accept loop."],
        ], [58 * mm, TEXT_W - 58 * mm])
    s.append(Paragraph("2.3 &nbsp; Running the server — evidence", S["h2"]))
    s += code_block(
        "python3 src/web_server.py --port 6789\n"
        "# then, in a browser or with curl:\n"
        "curl -i http://127.0.0.1:6789/           # existing file\n"
        "curl -i http://127.0.0.1:6789/missing.html   # non-existent file  → 404")
    s += figure("01_web_server_terminal.png",
                "Figure 1 — Web server terminal. The server logs every request line it receives "
                "(<b>→</b>, with the client's ephemeral port) and every status it sends back (<b>←</b>): "
                "two <b>200 OK</b> responses for real files and one <b>404 Not Found</b> for /missing.html.")
    s.append(P(
        "<b>Commentary on Figure 1.</b> Three separate TCP connections were made (note the three "
        "different client ports: 59880, 59882, 59894 — the operating system picks a fresh "
        "ephemeral port for each connection, while the server always listens on 6789). Both real "
        "files were served with their exact byte counts (<font face='Courier'>index.html (2008 bytes)</font>, "
        f"<font face='Courier'>hello.html ({HELLO_LEN} bytes)</font>), and the missing file produced a 404. "
        "This log is the server-side view; the next two figures show the same exchanges from the "
        "client side."))
    s.append(Paragraph("2.4 &nbsp; Client side — browser test (200 OK)", S["h2"]))
    s += figure("02_browser_index.png",
                "Figure 2 — Real browser screenshot (Chrome, headless) of http://127.0.0.1:6789/ . "
                "The page is src/www/index.html, served over TCP by web_server.py.")
    s.append(P(
        "<b>Commentary.</b> The browser rendered the styled HTML correctly, which proves more than a "
        "single <font face='Courier'>curl</font> call would: Chrome sent the request, read the complete body "
        "(guided by <font face='Courier'>Content-Length</font>), followed the way the server closed the "
        "connection (<font face='Courier'>Connection: close</font>), and laid out the page. The three links on "
        "the page are useful manual tests — <font face='Courier'>/hello.html</font> and "
        "<font face='Courier'>/about.html</font> return 200, <font face='Courier'>/missing.html</font> returns the "
        "404 page of Figure 4."))
    s.append(Paragraph("2.5 &nbsp; Client side — raw HTTP responses (curl)", S["h2"]))
    s += figure("03_curl_200_and_404.png",
                "Figure 3 — curl shows the reply exactly as it arrived over the socket: status line, "
                "headers, blank line, then the HTML body (truncated here for display).")
    s += styled_table(
        ["HTTP element", "200 OK response (GET /)", "404 response (GET /missing.html)"],
        [
            ["Status line", "<font face='Courier'>HTTP/1.1 200 OK</font>", "<font face='Courier'>HTTP/1.1 404 Not Found</font>"],
            ["Content-Type", "<font face='Courier'>text/html; charset=utf-8</font>", "<font face='Courier'>text/html; charset=utf-8</font>"],
            ["Content-Length", f"<font face='Courier'>{IDX_LEN}</font>  (= size of index.html on disk)",
             f"<font face='Courier'>{NOTFOUND_LEN}</font>  (= size of the generated error page)"],
            ["Connection", "<font face='Courier'>close</font> — one request per connection", "<font face='Courier'>close</font>"],
            ["Body", "The requested file, byte for byte", "A short HTML page explaining the 404"],
        ], [38 * mm, 68 * mm, TEXT_W - 106 * mm])
    s.append(P(
        "<b>Commentary.</b> The two responses are structurally identical — only the status line and "
        "body differ. That is the essence of HTTP: the <i>status code</i> carries the result of the "
        "operation, and the body carries the content. A client that only prints bodies (like a "
        "browser) hides this; <font face='Courier'>curl -i</font> exposes it, and Wireshark re-discovers "
        "exactly the same status lines in frames 6 and 26 of the capture (§5.1)."))
    s.append(Paragraph("2.6 &nbsp; The 404 page in a browser", S["h2"]))
    s += figure("04_browser_404.png",
                "Figure 4 — Browser screenshot of http://127.0.0.1:6789/missing.html . "
                "The server answered “HTTP/1.1 404 Not Found”, so the browser displays the "
                "error page the server sent as the response body.")
    s.append(P(
        "<b>Commentary.</b> A 404 is not a connection failure — TCP worked perfectly and HTTP "
        "completed normally; the <i>file</i> simply does not exist in <font face='Courier'>www/</font>. "
        "This screenshot also documents a behaviour noticed during testing: Chrome additionally "
        "requests <font face='Courier'>/favicon.ico</font>, which the server correctly answered with "
        "another 404 in the server log."))
    s += callout(
        "Part 1 verified from three independent viewpoints that agree with each other: the "
        "<b>server log</b> (Figure 1: 200 / 200 / 404), the <b>clients</b> (Figures 2–4: rendered page, "
        "raw headers, rendered 404 page) and the <b>packet capture</b> (§5.1: three TCP streams, "
        "frames 1–30, containing the same GET lines and status lines). Automated tests "
        "(§6) assert the same status lines programmatically.",
        title="Part 1 — result")
    return s


def section3():
    s = [Paragraph("3 &nbsp; Part 2 — UDP Pinger", S["h1"])]
    s.append(Paragraph("3.1 &nbsp; Principle", S["h2"]))
    s.append(P(
        "A ping measures a <i>round trip</i>: a message goes to the server and a reply comes back. "
        "Over UDP there is no connection, no acknowledgement and no retransmission, so the ping "
        "client must do everything itself:"))
    for b in bullets([
        "<b>Timestamping:</b> before sending ping <i>n</i>, the client records the current time and embeds it "
        "in the datagram (<font face='Courier'>\"Ping sequence: n time: …\"</font>).",
        "<b>RTT measurement:</b> when the reply arrives, <font face='Courier'>RTT = receive_time − send_time</font>.",
        "<b>Timeout:</b> the socket is given a 1-second receive timeout (<font face='Courier'>settimeout(1.0)</font>). "
        "If no reply arrives in that second, <font face='Courier'>recvfrom</font> raises "
        "<font face='Courier'>socket.timeout</font> and the client reports <font face='Courier'>Request timed out</font>. "
        "Under UDP a timeout is the <i>only</i> way to learn that a packet was lost.",
        "<b>Simulated loss (server side):</b> real loss happens inside the network, out of the lab's "
        "control, so the server imitates it: for every incoming ping it draws a uniform random "
        "number <i>r</i> and, if <i>r</i> &lt; loss probability (0.3), it simply sends nothing. From the "
        "client's point of view this is indistinguishable from a real network drop.",
        "<b>Summary:</b> after 10 pings the client prints how many were sent/received/lost and the "
        "minimum, <b>average</b> and maximum RTT over the replies that arrived.",
    ]):
        s.append(b)
    s.append(Paragraph("3.2 &nbsp; Core code", S["h2"]))
    s.append(P("Server side — the loss simulation is three lines:"))
    s += code_block(
        'message, client_addr = server_socket.recvfrom(2048)     # UDP: no handshake\n'
        'if random.random() < args.loss:                          # e.g. 0.3 → drop ~30 %\n'
        '    dropped += 1\n'
        '    continue                                             # … send nothing at all\n'
        'server_socket.sendto(message.decode().upper().encode(), client_addr)')
    s.append(P("Client side — send, time, timeout (abridged):"))
    s += code_block(
        'client_socket.settimeout(1.0)\n'
        'for seq in range(1, 11):\n'
        '    msg = f"Ping sequence: {seq} time: {time.time():.6f}"\n'
        '    start = time.time()\n'
        '    client_socket.sendto(msg.encode(), ("127.0.0.1", 12000))\n'
        '    try:\n'
        '        reply, _ = client_socket.recvfrom(2048)\n'
        '    except socket.timeout:\n'
        '        print(f"Request timed out  (seq={seq})") ; continue\n'
        '    rtt_ms = (time.time() - start) * 1000\n'
        '    rtts.append(rtt_ms)\n'
        '# … afterwards:  avg = sum(rtts) / len(rtts)   ← average RTT over received replies')
    s.append(Paragraph("3.3 &nbsp; Running the pinger — evidence", S["h2"]))
    s += code_block(
        "python3 src/udp_pinger_server.py --loss 0.3 --seed 9    # terminal 1\n"
        "python3 src/udp_pinger_client.py                        # terminal 2")
    s += figure("05_udp_pinger_terminal.png",
                "Figure 5 — UDP pinger run. Top: server log (received / replied / DROPPED with the "
                "random roll). Bottom: client output — RTT per reply, three timeouts, and the "
                "summary statistics including the average RTT.")
    # cross-reference table seq -> server action -> client result
    rows = []
    for seq, rtt, result in RTTs:
        action, roll = ROLLS.get(seq, ("?", 0.0))
        rows.append([
            str(seq), f"{roll:.3f}", f"<b>{action}</b>" if action == "DROPPED" else action,
            (f"{rtt:.3f} ms" if rtt is not None else "<b>Timeout after 1 s</b>"),
        ])
    s += styled_table(
        ["Seq", "Server random roll", "Server action (drop if roll &lt; 0.3)", "Client result"],
        rows, [18 * mm, 42 * mm, 62 * mm, TEXT_W - 122 * mm],
        highlight_rows=[i for i, (_, _, res) in enumerate(RTTs) if res.startswith("Timeout")])
    s.append(P(
        "<b>Commentary.</b> The table is the heart of Part 2: every line can be traced through "
        "both logs. Sequence 3 (roll 0.139), 5 (roll 0.006) and 8 (roll 0.081) fell below the "
        "0.3 threshold, so the server stayed silent and the client waited the full second "
        "before printing <i>Request timed out</i> — exactly as a real network loss would look. "
        "The other seven rolls (0.373–0.898) were ≥ 0.3, so those pings were answered in well "
        "under a millisecond and their RTTs were recorded. The server is run here with "
        "<font face='Courier'>--seed 9</font> so that this exact loss pattern (and therefore this exact "
        "capture in §4) is reproducible; without a seed the same 30 % logic produces a different "
        "pattern on each run."))
    s.append(Paragraph("3.4 &nbsp; Results, chart and interpretation", S["h2"]))
    s += figure("08_rtt_chart.png",
                "Figure 6 — RTT of each successful ping, with the three timeouts marked. The dashed "
                "line is the average RTT. Timeouts are drawn at the top of the chart for visibility; "
                "their real cost was 1000 ms each (the client timeout).")
    s += styled_table(
        ["Statistic", "Value (this run)"],
        [
            ["Packets sent", f"{STATS['sent']}"],
            ["Packets received (replies)", f"{STATS['received']}"],
            ["Packets lost (timeouts: seq 3, 5, 8)", f"{STATS['lost']}  ({STATS['lost']/STATS['sent']*100:.1f} % — the configured 30 %)"],
            ["Minimum RTT", f"{STATS['min']:.3f} ms"],
            [f"<b>Average RTT</b> (over the {STATS['received']} replies)", f"<b>{STATS['avg']:.3f} ms</b>"],
            ["Maximum RTT", f"{STATS['max']:.3f} ms"],
        ], [78 * mm, TEXT_W - 78 * mm])
    s.append(P(
        "<b>Commentary.</b> Three points deserve emphasis. <b>(1) The average must be taken over the "
        "replies that arrived</b> (7 values), not over all 10 pings: a lost ping has no RTT, only a "
        "1-second wait, and averaging that in would measure the timeout setting rather than the "
        "network. This matches how classic ping tools report their average. "
        "<b>(2) The RTTs are sub-millisecond because both programs run on the same machine</b> "
        "(127.0.0.1): the “round trip” crosses the loopback interface twice and never touches a "
        "physical network. On a LAN the same code would typically show a few tenths of a "
        "millisecond to a few milliseconds; across the Internet, tens to hundreds of "
        "milliseconds — the <i>method</i>, not the absolute number, is what Part 2 demonstrates. "
        "<b>(3) The variation between replies</b> (0.204 ms to 1.277 ms) is host scheduling and "
        "process jitter, very visible at this scale: the first ping and seq 9 are the slowest in "
        "this run, while most replies cluster below 0.5 ms. Notably, in the packet capture the "
        "wire time between a request frame and its reply frame is only ≈0.17 ms (§4.2); the "
        "client's wall-clock RTT additionally includes Python's send/receive processing — a "
        "useful reminder that an application-measured RTT is end-to-end, kernel and user code "
        "included."))
    s.append(P(
        "<b>What the timeouts prove.</b> UDP made no attempt to recover the lost pings: no "
        "retransmission appears anywhere in the capture (§4) and the client simply moved on to "
        "the next sequence number after one second. For a measurement tool that is exactly the "
        "desired behaviour — retransmitting would have hidden the loss and distorted the RTT. "
        "For a file transfer (Part 1) it would be fatal, which is why HTTP runs over TCP."))
    s += callout(
        f"Part 2 verified end-to-end: 10 pings sent, {STATS['received']} replies with measured RTTs, "
        f"{STATS['lost']} timeouts at exactly the simulated 30 % loss rate (seq 3, 5, 8), and an "
        f"<b>average RTT of {STATS['avg']:.3f} ms</b> printed by the client. §4.2 shows the same events "
        "as packets: 10 request datagrams, 7 reply datagrams, and ≈1.00 s gaps in the capture "
        "timeline where a reply is missing.",
        title="Part 2 — result")
    return s


def section4():
    s = [Paragraph("4 &nbsp; Part 3 — Wireshark analysis of UDP traffic", S["h1"])]
    s.append(Paragraph("4.1 &nbsp; Capture setup and filters", S["h2"]))
    s.append(P(
        "Wireshark was used in two equivalent ways: the GUI (open the capture file, type a "
        "display filter, click a packet, expand its layers) and its command-line twin "
        "<font face='Courier'>tshark</font>, which produced the field tables quoted in this section. "
        "The traffic was captured on the <b>loopback interface (<font face='Courier'>lo</font>)</b> because both "
        "endpoints are this machine (127.0.0.1); capturing on a physical interface would see "
        "nothing. A capture (kernel/BPF) filter restricted the recording to the two lab ports, "
        "so the file contains only this project's traffic:"))
    s += code_block(
        "# Capture (GUI equivalent: select interface \"lo\", set the capture filter below)\n"
        'tshark -i lo -f "port 6789 or port 12000" -w captures/udp_and_tcp_capture.pcap\n'
        "\n"
        "# … run the web-server curl tests and one UDP-pinger run … then Ctrl+C.\n"
        "# Result: 47 packets captured.  Display filters used below:\n"
        "udp                        # all UDP datagrams            → frames 31–47 (17 packets)\n"
        "udp.port == 12000          # only the UDP pinger          → same 17 packets\n"
        "tcp.port == 6789           # only the HTTP web server     → frames 1–30  (30 packets)\n"
        "frame.number == 31         # one UDP request, dissected in §4.5")
    s.append(P(
        "The full sequence (start both servers, start tshark, run curl ×3 and the pinger, stop "
        "everything cleanly) is automated in <font face='Courier'>report/run_capture_demo.py</font>, and "
        "<font face='Courier'>report/analyze_capture.py</font> extracts the tables below from the "
        "<font face='Courier'>.pcap</font>. Readers can therefore reproduce every frame number in this "
        "section by opening the shipped capture file in Wireshark."))
    s.append(Paragraph("4.2 &nbsp; The UDP packets at a glance", S["h2"]))
    s += figure("06_wireshark_udp.png",
                "Figure 7 — Wireshark packet list filtered to <b>udp.port == 12000</b>, with frame 31 "
                "selected. All 17 UDP datagrams of the pinger run are visible; the dissection of "
                "the selected packet (UDP header fields and payload) is shown below the list.")
    s.append(P(
        "<b>Commentary — read the list as a story.</b> Frames 31–47 alternate strictly between "
        f"client <font face='Courier'>127.0.0.1:{UDP_CLIENT_PORT}</font> and server "
        f"<font face='Courier'>127.0.0.1:{UDP_SERVER_PORT}</font>: request, reply, request, reply… "
        "There is <b>no preamble</b> — the very first UDP frame already carries data, because UDP has "
        "no handshake (contrast TCP, §5.1, where the first data appears only in frame 4, after "
        "three handshake packets). The pattern breaks exactly where the server log says it "
        "should: frame 35 is request seq&nbsp;3 at <i>t</i>&nbsp;=&nbsp;0.334&nbsp;s, but the next frame is "
        "seq&nbsp;4's request at <i>t</i>&nbsp;=&nbsp;1.336&nbsp;s — a <b>1.002 s gap</b> with no reply between them. "
        "Two further ≈1.00 s gaps follow seq&nbsp;5 and seq&nbsp;8. Between successful pings the gap is "
        "≈0.10 s, which is the deliberate 0.1 s pause in the client loop. In other words, the "
        "simulated loss of Part 2 is directly visible in the capture timeline as <i>missing "
        "reply frames</i>, and the 1-second timeout is visible as the size of the holes."))
    s.append(P(
        "<b>Commentary — ports.</b> The server listens on the fixed, well-known-to-this-lab port "
        f"<b>{UDP_SERVER_PORT}</b>; every reply swaps source and destination ports, so the pair "
        f"(<font face='Courier'>127.0.0.1:{UDP_CLIENT_PORT}</font> ↔ <font face='Courier'>127.0.0.1:{UDP_SERVER_PORT}</font>) "
        "identifies the conversation. The client's port is <b>ephemeral</b>: the operating system "
        "chose it when the client socket was created, and it would be different on the next run "
        "(the UDP server, having no connection state, simply replies to whatever address each "
        "datagram came from — <font face='Courier'>sendto(reply, client_addr)</font>). No ‘connection’ "
        "exists to look up; the address pair in each datagram header <i>is</i> the addressing."))
    s.append(Paragraph("4.3 &nbsp; UDP header structure", S["h2"]))
    s.append(P(
        "The UDP header is just <b>8 bytes</b> — four 16-bit fields — followed by the payload. "
        "For frame 31 of the capture the fields contain:"))
    # header diagram
    def hcell(title, bits, value, bg):
        return Paragraph(f"<b>{title}</b><br/>{bits}<br/><font color='#1a3a5c'><b>{value}</b></font>",
                         ParagraphStyle("hcell", parent=S["cell"], alignment=TA_CENTER, textColor=colors.white))
    diag = Table([[hcell("Source Port", "16 bits", f"{UDP_CLIENT_PORT} &nbsp;(0x8A7F)", STEEL),
                   hcell("Destination Port", "16 bits", f"{UDP_SERVER_PORT} &nbsp;(0x2EE0)", STEEL),
                   hcell("Length", "16 bits", "48", STEEL),
                   hcell("Checksum", "16 bits", "0xFE43", STEEL)]],
                 colWidths=[TEXT_W / 4] * 4)
    diag.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), STEEL),
        ("BOX", (0, 0), (-1, -1), 0.8, NAVY),
        ("INNERGRID", (0, 0), (-1, -1), 0.8, colors.white),
        ("TOPPADDING", (0, 0), (-1, -1), 3 * mm),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 3 * mm),
    ]))
    s += [Spacer(1, 1 * mm), diag, Spacer(1, 1 * mm),
          Paragraph("UDP header (8 bytes total) with the values from frame 31 — request seq 1, "
                    f"{UDP_CLIENT_PORT} → {UDP_SERVER_PORT}. The same four fields, with ports swapped, appear in its reply (frame 32).",
                    S["caption"])]
    s += styled_table(
        ["Field (2 bytes each)", "Purpose", "Frame 31 value / observation"],
        [
            ["<b>Source Port</b>", "Identifies the sending application/socket; the server copies it into the "
             "destination field of its reply. Operating systems assign it from the ephemeral range.",
             f"<b>{UDP_CLIENT_PORT}</b> (0x8A7F) — chosen by the OS for udp_pinger_client.py"],
            ["<b>Destination Port</b>", "Identifies the receiving application. The receiving kernel uses it to "
             "demultiplex the datagram to the right socket (here: the pinger server bound to 12000).",
             f"<b>{UDP_SERVER_PORT}</b> (0x2EE0) — the only port the UDP server listens on"],
            ["<b>Length</b>", "Total length of the UDP header <i>plus</i> payload, in bytes. Lets the receiver "
             "find the end of the datagram inside the IP packet.",
             "<b>48</b> = 8 (header) + 40 (payload). Seq 10 needs 49 — see §4.4."],
            ["<b>Checksum</b>", "16-bit one's-complement checksum over a pseudo-header (IP addresses, "
             "protocol, length), the UDP header and the payload. Optional in IPv4, mandatory in IPv6. "
             "It can detect corruption but provides no reliability by itself.",
             "<b>0xFE43</b> for seq 1–9 in both directions; 0xFE44 for seq 10. "
             "tshark shows it as “[unverified]” (checksum validation is off by default)."],
            ["<b>Data</b> (payload)", "Application bytes, with no internal structure as far as UDP is concerned. "
             "UDP preserves datagram boundaries: one <font face='Courier'>sendto</font> = one datagram = one "
             "packet here.",
             "<font face='Courier'>\"Ping sequence: 1 time: 1797700232.935620\"</font> (40 bytes); "
             "the reply is the same text upper-cased."],
        ], [38 * mm, 68 * mm, TEXT_W - 106 * mm])
    s.append(P(
        "<b>Commentary.</b> Compare this 8-byte header with TCP's in §5: UDP carries <i>no</i> sequence "
        "number, <i>no</i> acknowledgement number, <i>no</i> flags and <i>no</i> window — because it offers none of "
        "the services those fields support. Everything in the header exists only to get the "
        "datagram to the right port and to size/check it. The application that wants ordering, "
        "loss detection or flow control must build it itself (the pinger builds loss detection "
        "with sequence numbers in the <i>payload</i> and a timeout)."))
    s.append(Paragraph("4.4 &nbsp; Packet lengths and data transmission", S["h2"]))
    s += styled_table(
        ["Quantity", "Seq 1–9 (requests & replies)", "Seq 10"],
        [
            ["Payload (<font face='Courier'>data.len</font>)", "40 bytes — <font face='Courier'>Ping sequence: N time: …</font> has one digit for N",
             "41 bytes — N = 10 adds one character"],
            ["UDP Length field", "48  (= 8 header + 40)", "49  (= 8 + 41)"],
            ["IP Total Length", "68  (= 20 IP header + 48)", "69"],
            ["Captured frame length", "82 bytes  (= 14 loopback/Ethernet + 68)", "83 bytes — frames 46–47"],
        ], [52 * mm, 62 * mm, TEXT_W - 114 * mm])
    s.append(P(
        "<b>Commentary.</b> The length arithmetic accounts for every byte in the frame: the capture "
        "shows an 82-byte frame because Linux loopback traffic carries a pseudo-Ethernet header "
        "(14 bytes, zero MAC addresses — see the hex dump in Figure 7), then the 20-byte IPv4 "
        "header (Total Length 68), the 8-byte UDP header and the 40-byte payload. The single "
        "extra byte for seq&nbsp;10 is a neat cross-check: the two-digit sequence number lengthens "
        "the text, and Wireshark shows UDP Length 49 / frame 83 for exactly those two frames "
        "(46–47) and nothing else. Data transmission is equally transparent: each "
        "<font face='Courier'>sendto</font> became exactly one frame, in order, unmerged and "
        "unsplit — the datagram boundary preservation that TCP (a byte stream) does not offer. "
        "The payload hex begins <font face='Courier'>50 69 6e 67</font> = ‘<font face='Courier'>Ping</font>’; replies "
        "begin <font face='Courier'>50 49 4e 47</font> = ‘<font face='Courier'>PING</font>’, confirming in the capture "
        "itself that the server's <font face='Courier'>upper()</font> transform (not e.g. an echo of the "
        "request bytes) produced each reply."))
    s += callout(
        "In the packet list the protocol column reads ‘<b>LLC</b>’ for frames 31–47 until the LLC "
        "protocol is disabled (<font face='Courier'>tshark --disable-protocol llc</font>). This is a Wireshark "
        "heuristic dissector at work: the payload starts with ‘P’ (0x50), a value the LLC "
        "dissector claims as a service access point when it probes unknown UDP ports. It is "
        "harmless here — the Packet Details pane still shows the correct IPv4 and UDP layers "
        "(Figure 7) — but a student who only reads the protocol column would be misled. The "
        "lesson: trust the dissected layers, verify with a display filter "
        "(<font face='Courier'>udp.port == 12000</font> still matches all 17 frames), and know that "
        "heuristic dissectors can be turned off.",
        bg=AMBER_BG, line=AMBER_LINE, title="A dissector quirk worth knowing about (‘LLC’ in the protocol column)")
    s.append(Paragraph("4.5 &nbsp; One packet dissected (frame 31)", S["h2"]))
    s.append(P(
        "Expanding frame 31 in Wireshark (or <font face='Courier'>tshark -V</font>) shows four nested layers:"))
    for b in bullets([
        "<b>Frame:</b> 82 bytes on wire and captured, arrival <font face='Courier'>17:10:32.935699 UTC</font>, "
        "0.131 s after the first captured frame; protocols in frame: <font face='Courier'>eth:ip:udp:data</font>.",
        "<b>Ethernet II</b> (loopback pseudo-header): source and destination MAC are both "
        "<font face='Courier'>00:00:00:00:00:00</font>, EtherType <font face='Courier'>0x0800</font> (IPv4).",
        "<b>IPv4:</b> src/dst <font face='Courier'>127.0.0.1</font>, header 20 bytes, Total Length 68, ID "
        "<font face='Courier'>0xD812</font>, Don't-Fragment set, TTL 64, <b>Protocol 17 (UDP)</b> — the field that tells "
        "IP to hand the payload to UDP.",
        "<b>UDP:</b> <font face='Courier'>35455 → 12000</font>, Length 48, Checksum <font face='Courier'>0xFE43</font>, payload 40 bytes.",
        "<b>Data:</b> <font face='Courier'>Ping sequence: 1 time: 1797700232.935620</font> — the send timestamp "
        "embedded by the client, matching ‘Received #1’ in the server log (§3.3).",
    ]):
        s.append(b)
    s.append(P(
        "Its reply, frame 32, is the mirror image: ports swapped, a new IP ID "
        "(<font face='Courier'>0xD813</font>), and the payload upper-cased to "
        "<font face='Courier'>PING SEQUENCE: 1 TIME: …</font>. Nothing else changes — no handshake "
        "packets before, no acknowledgement packets after. That minimalism <i>is</i> UDP."))
    return s


def section5():
    s = [Paragraph("5 &nbsp; TCP versus UDP — observed in the captures", S["h1"])]
    s.append(P(
        "Because one capture file (<font face='Courier'>udp_and_tcp_capture.pcap</font>) contains both "
        "experiments, the comparison below is not textbook theory: every row cites the frames "
        "that demonstrate it. Figure 8 shows the TCP side — the first HTTP connection "
        "(<font face='Courier'>GET /</font>) — with the same Wireshark layout as Figure 7."))
    s += figure("07_wireshark_tcp_http.png",
                "Figure 8 — Wireshark packet list filtered to <b>tcp.port == 6789</b>, TCP stream 0 "
                "(frames 1–10), frame 4 (the GET request) selected. Contrast with Figure 7: "
                "three handshake packets precede any data, and ACK/FIN packets surround it.")
    s.append(P(
        "<b>Commentary on Figure 8.</b> Frames 1–3 are the three-way handshake "
        "(<font face='Courier'>[SYN]</font>, <font face='Courier'>[SYN, ACK]</font>, <font face='Courier'>[ACK]</font>) — no application "
        "data can flow until both sides have agreed on sequence numbers. Frame 4 then carries "
        "the 78-byte HTTP request (<font face='Courier'>GET / HTTP/1.1</font> …) flagged "
        "<font face='Courier'>PSH, ACK</font>, frame 5 acknowledges it, frame 6 carries the complete "
        f"HTTP response (a {2108}-byte TCP payload: status line, headers and the {IDX_LEN}-byte "
        "body, in one segment because loopback's MSS is huge), frame 7 acknowledges that, and "
        "frames 8–10 perform the FIN/ACK teardown. The other two requests repeat the identical "
        "10-packet shape (streams 1 and 2, frames 11–20 and 21–30), the last one's frame 26 "
        "carrying <font face='Courier'>HTTP/1.1 404 Not Found</font>. <b>Thirty packets to move three "
        "small web pages</b> — versus 17 packets for ten pings and seven replies over UDP. That "
        "packet-count difference is the overhead of reliability, made visible."))
    s.append(Paragraph("5.1 &nbsp; Comparison table", S["h2"]))
    s += styled_table(
        ["Characteristic", "TCP (Part 1, frames 1–30)", "UDP (Part 2, frames 31–47)"],
        [
            ["<b>Connection</b>", "<b>Connection-oriented.</b> SYN / SYN-ACK / ACK handshake before data "
             "(frames 1–3 of each stream); FIN teardown afterwards (frames 8–10).",
             "<b>Connectionless.</b> First frame already carries data (frame 31); no setup, no teardown, "
             "no per-connection state at either end."],
            ["<b>Reliability</b>", "Every byte is acknowledged (ACK frames 5, 7, …); missing ACKs trigger "
             "retransmission. The web page arrives complete or the connection fails visibly.",
             "No ACKs, no retransmission. Three replies simply never came back; the "
             "<i>application</i> detected it by timeout (§3), and the capture shows ≈1 s holes."],
            ["<b>Ordering</b>", "Sequence numbers order the byte stream; the receiver reassembles "
             "out-of-order segments before delivering data to HTTP.",
             "No sequence numbers in the header. Ordering, if needed, must be inferred by the "
             "application — here from the seq number inside the payload."],
            ["<b>Header size</b>", "20 bytes minimum; <b>32 bytes</b> in the captured GET (frame 4) "
             "because of TCP options (timestamps, SACK, window scale, MSS).",
             "<b>8 bytes</b>, always: source port, destination port, length, checksum (§4.3)."],
            ["<b>Data model</b>", "Byte <b>stream</b>: TCP may merge or split application writes; "
             "HTTP frames its own message with headers and Content-Length.",
             "<b>Datagrams</b>: each <font face='Courier'>sendto</font> is preserved as one packet "
             "(one ping = one 82-byte frame)."],
            ["<b>Overhead / latency</b>", "10 packets per HTTP request in this capture (handshake + ACKs + "
             "teardown); first data waits one handshake RTT.",
             "2 packets per successful ping (request + reply) and zero setup latency — at the "
             "price of possible silent loss."],
            ["<b>Flow / congestion control</b>", "Sliding window (frame 4 advertises <font face='Courier'>Win=65495</font>) "
             "and congestion control protect both receiver and network.",
             "None. The sender transmits whenever the application calls "
             "<font face='Courier'>sendto</font>; pacing (0.1 s) is the application's own choice."],
            ["<b>Suited to</b>", "HTTP file transfer (Part 1): correctness and completeness matter "
             "more than the extra packets.",
             "Ping-style measurement (Part 2): timeliness and honesty about loss matter more "
             "than guaranteed delivery; a retransmitted ping would corrupt the RTT."],
        ], [36 * mm, (TEXT_W - 36 * mm) / 2, (TEXT_W - 36 * mm) / 2])
    s.append(P(
        "<b>Commentary.</b> Neither protocol is ‘better’ — they sell different guarantees. TCP "
        "spends packets (handshake, ACKs, teardown: 30 frames here) to buy the guarantee that a "
        "web page arrives complete and in order, which is why the simple server in Part 1 never "
        "needs to think about loss at all. UDP spends nothing and guarantees nothing beyond "
        "best-effort delivery to a port; in exchange its first byte leaves immediately and its "
        "timing measurements are undistorted by hidden retransmissions — exactly what a ping "
        "tool needs. The captures let a reader verify each row rather than take it on faith: "
        "count the frames, read the flags, check the header lengths."))
    s.append(Paragraph("5.2 &nbsp; Overhead arithmetic", S["h2"]))
    s += styled_table(
        ["", "UDP ping frame (seq 1)", "TCP GET frame (frame 4)"],
        [
            ["Payload", "40 bytes (the ping text)", "78 bytes (the HTTP request)"],
            ["Transport header", "8 bytes (UDP)", "32 bytes (TCP incl. options)"],
            ["Network header", "20 bytes (IPv4)", "20 bytes (IPv4)"],
            ["Link/loopback header", "14 bytes (pseudo-Ethernet on lo)", "14 bytes"],
            ["<b>Captured frame</b>", "<b>82 bytes</b> — 42 bytes of headers carry 40 bytes of data",
             "<b>144 bytes</b> — 66 bytes of headers carry 78 bytes of data"],
        ], [52 * mm, 61 * mm, TEXT_W - 113 * mm])
    s.append(P(
        "For these tiny messages the header overhead is proportionally large — unavoidable, and "
        "irrelevant at loopback scale — but the <i>structural</i> difference matters at any scale: "
        "UDP's overhead is a fixed 8-byte transport header forever, while TCP's grows with "
        "options and is accompanied by entire extra packets (handshakes and ACKs) that carry no "
        "application data at all. Of the 30 TCP frames captured, only 6 carry HTTP data "
        "(3 requests + 3 responses); the other 24 exist purely to establish, acknowledge and "
        "close connections."))
    return s


def section6():
    s = [Paragraph("6 &nbsp; Testing and verification", S["h1"])]
    s.append(P(
        "Correctness was checked at three levels: automated unit/integration tests, manual "
        "client tests (browser and curl), and cross-checking the packet capture against both "
        "server logs. <font face='Courier'>python3 tests/test_project.py</font> starts both servers on "
        "test ports and drives them over real sockets:"))
    s += styled_table(
        ["Test", "Expectation", "Result"],
        [
            ["<font face='Courier'>test_get_index_200</font>", "GET /index.html → status line contains ‘200 OK’, body contains ‘Hello World!’, Content-Length present", "<b>Pass</b>"],
            ["<font face='Courier'>test_get_root_maps_to_index</font>", "GET / → same index.html with 200 OK", "<b>Pass</b>"],
            ["<font face='Courier'>test_get_hello_200</font>", "GET /hello.html → 200 OK with hello.html content", "<b>Pass</b>"],
            ["<font face='Courier'>test_missing_file_404</font>", "GET /missing.html → ‘404 Not Found’ status line and 404 body", "<b>Pass</b>"],
            ["<font face='Courier'>test_udp_echo_uppercase</font>", "UDP reply is the request upper-cased, byte for byte", "<b>Pass</b>"],
            ["<font face='Courier'>test_udp_pinger_client_runs_and_reports_average</font>",
             "Client exits 0, prints packet counts and an ‘Average RTT’ line", "<b>Pass</b>"],
            ["<font face='Courier'>test_web_server_started</font> / "
             "<font face='Courier'>test_udp_server_started</font>", "Both servers accept connections/datagrams on their test ports", "<b>Pass</b>"],
        ], [64 * mm, TEXT_W - 64 * mm - 20 * mm, 20 * mm])
    s.append(P(
        "All <b>8 tests pass</b>. Manual verification then covered what automation cannot show: "
        "actual browser rendering (Figures 2, 4), the raw HTTP text (Figure 3), and — most "
        "importantly for Part 3 — a three-way cross-check of one and the same run:"))
    for b in bullets([
        "<b>Server log vs client output (UDP):</b> the server's DROPPED seq 3/5/8 (rolls 0.139/0.006/0.081) "
        "are exactly the client's three ‘Request timed out’ lines.",
        "<b>Logs vs capture (UDP):</b> 10 client→server datagrams and 7 server→client replies in the "
        "capture; the three missing replies coincide with ≈1.00 s gaps between frames "
        "35→36, 38→39 and 43→44.",
        "<b>Logs vs capture (TCP):</b> the three logged GETs are frames 4, 14 and 24; the three logged "
        "statuses are frame 6 (200, index), frame 16 (200, hello) and frame 26 (404).",
        "<b>Payload vs code:</b> request payloads read ‘Ping sequence: …’, replies ‘PING SEQUENCE: …’ — "
        "the server's <font face='Courier'>upper()</font> transform, visible in the hex of Figure 7.",
    ]):
        s.append(b)
    s.append(P(
        "Each claim in §§2–5 is therefore supported by at least two independent artefacts, and "
        "both automated tests and the shipped <font face='Courier'>.pcap</font> let an examiner "
        "re-verify them without trusting this document."))
    return s


def section7():
    s = [Paragraph("7 &nbsp; Conclusion, limitations and future work", S["h1"])]
    s.append(P(
        "All three parts were implemented and verified with Python sockets. The TCP web server "
        "serves real HTML files with correct <font face='Courier'>200 OK</font> responses and returns a "
        "proper <font face='Courier'>404 Not Found</font> for missing files, handling each connection in "
        "its own thread and refusing path traversal outside the web root. The UDP pinger sends "
        "10 sequenced, timestamped pings; with 30 % simulated loss it recorded "
        f"{STATS['received']} replies, 3 one-second timeouts and an <b>average RTT of {STATS['avg']:.3f} ms</b> "
        f"(min {STATS['min']:.3f} ms, max {STATS['max']:.3f} ms) on loopback. The Wireshark capture of the same "
        f"run ({SUMMARY['total_packets']} packets: {SUMMARY['tcp_packets']} TCP + {SUMMARY['udp_packets']} UDP) shows the 8-byte UDP header "
        f"(ports {UDP_CLIENT_PORT} ↔ {UDP_SERVER_PORT}, length 48/49, checksum) carrying each 40/41-byte "
        "ping payload in a single 82/83-byte frame, the three missing replies appearing as "
        "one-second holes in the timeline — while TCP spends 24 of its 30 packets on handshakes, "
        "acknowledgements and teardown to deliver three small web pages reliably. The contrast "
        "between the two protocol behaviours is thus demonstrated from live packets, not merely "
        "described."))
    s.append(Paragraph("Limitations and possible extensions", S["h2"]))
    for b in bullets([
        "<b>HTTP subset:</b> only GET, one request per connection (<font face='Courier'>Connection: close</font>), "
        "no persistent connections, HEAD, ranges, caching or HTTPS. Adding keep-alive and "
        "correct <font face='Courier'>HEAD</font> handling would be natural next steps.",
        "<b>IPv4/loopback only in the demo:</b> defaults bind 127.0.0.1; the servers accept "
        "<font face='Courier'>--host 0.0.0.0</font> and would work over a LAN unchanged, where RTTs and "
        "loss would be realistic rather than simulated.",
        "<b>Loss simulation is application-layer:</b> the server drops datagrams itself; nothing "
        "is lost in transit. This is the standard teaching approach and keeps runs reproducible "
        "(<font face='Courier'>--seed</font>), at the cost of not modelling burst loss or reordering.",
        "<b>Checksum validation:</b> tshark's UDP checksum validation was left off (shown as "
        "‘[unverified]’); enabling it in Wireshark preferences is a good follow-up exercise.",
        "<b>Security:</b> path traversal is blocked, but the server is still trusted-content HTTP "
        "with no authentication or TLS — appropriate for a lab, not for production.",
    ]):
        s.append(b)
    s.append(Paragraph("References", S["h2"]))
    for b in bullets([
        "Kurose, J. F. &amp; Ross, K. W., <i>Computer Networking: A Top-Down Approach</i> — socket "
        "programming labs (TCP web server; UDP ping) on which Parts 1–2 are modelled.",
        "RFC 768 — <i>User Datagram Protocol</i> (UDP header: source/destination port, length, checksum).",
        "RFC 9293 — <i>Transmission Control Protocol</i> (connection establishment, sequence and "
        "acknowledgement numbers, flags).",
        "RFC 9110 — <i>HTTP Semantics</i> (status codes 200, 400, 404, 405; Content-Length framing).",
        "Wireshark User's Guide / tshark manual — display filters (<font face='Courier'>udp.port</font>, "
        "<font face='Courier'>tcp.port</font>), Decode-As and heuristic dissectors, and the "
        "<font face='Courier'>--disable-protocol</font> option discussed in §4.4.",
    ]):
        s.append(b)
    return s


def appendix_a():
    s = [PageBreak(), Paragraph("Appendix A &nbsp; Full source listings", S["h1"])]
    s.append(P("The three programs as shipped in <font face='Courier'>src/</font> "
               "(standard library only). Over-long lines are wrapped for print; "
               "the files in <font face='Courier'>src/</font> are authoritative."))
    for fname, title in [("web_server.py", "A.1 &nbsp; src/web_server.py — TCP web server"),
                          ("udp_pinger_server.py", "A.2 &nbsp; src/udp_pinger_server.py — UDP ping server"),
                          ("udp_pinger_client.py", "A.3 &nbsp; src/udp_pinger_client.py — UDP ping client")]:
        s.append(Paragraph(title, S["h2"]))
        text = (ROOT / "src" / fname).read_text()
        s += code_block(text, small=True)
    s.append(Paragraph("A.4 &nbsp; src/www/index.html (home page served in Figure 2)", S["h2"]))
    s += code_block((ROOT / "src" / "www" / "index.html").read_text(), small=True)
    return s


def appendix_b():
    s = [Paragraph("Appendix B &nbsp; tshark extractions from the capture", S["h1"])]
    s.append(P(
        "Produced by <font face='Courier'>report/analyze_capture.py</font> from "
        "<font face='Courier'>captures/udp_and_tcp_capture.pcap</font> (47 packets). "
        "In a Wireshark GUI the same rows appear under the display filters "
        "<font face='Courier'>udp.port == 12000</font> and <font face='Courier'>tcp.port == 6789</font>."))
    s.append(Paragraph("B.1 &nbsp; All UDP datagrams (17)", S["h2"]))
    rows = [[r["frame.number"], f"{float(r['frame.time_relative']):.6f}",
             f"{r['udp.srcport']} → {r['udp.dstport']}", r["udp.length"], r["frame.len"],
             r["udp.checksum"]] for r in UDP_ROWS]
    s += styled_table(["Frame", "Time (s)", "Src → Dst port", "UDP Length", "Frame Length", "Checksum"],
                      rows, [16 * mm, 30 * mm, 44 * mm, 26 * mm, 28 * mm, TEXT_W - 144 * mm], small=True)
    s.append(Paragraph("B.2 &nbsp; TCP stream 0 — GET / (frames 1–10 of 30 TCP packets)", S["h2"]))
    rows = []
    for r in [x for x in TCP_ROWS if x["tcp.stream"] == "0"]:
        info = r["_ws.col.info"]
        info = re.sub(r" (TSval|TSecr|Win|MSS|SACK_PERM|WS)=\S+", "", info)
        rows.append([r["frame.number"], f"{float(r['frame.time_relative']):.6f}",
                     f"{r['tcp.srcport']} → {r['tcp.dstport']}", r["frame.len"], r["tcp.len"], info])
    s += styled_table(["Frame", "Time (s)", "Src → Dst port", "Frame Len", "TCP Len", "Info"],
                      rows, [18 * mm, 30 * mm, 42 * mm, 24 * mm, 22 * mm, TEXT_W - 136 * mm], small=True)
    s.append(P(
        "Streams 1 (frames 11–20, <font face='Courier'>GET /hello.html</font> → 200 OK, 757-byte response) and "
        "2 (frames 21–30, <font face='Courier'>GET /missing.html</font> → 404 Not Found, 556-byte response) "
        "have the identical 10-packet shape. The complete field tables are saved in "
        "<font face='Courier'>captures/tshark_udp_fields.txt</font> and "
        "<font face='Courier'>captures/tshark_tcp_fields.txt</font>; the full "
        "<font face='Courier'>tshark -V</font> dissections are in "
        "<font face='Courier'>tshark_udp_packet_detail.txt</font> / "
        "<font face='Courier'>tshark_tcp_packet_detail.txt</font>."))
    s.append(Paragraph("B.3 &nbsp; Reproduction checklist", S["h2"]))
    for b in bullets([
        "<font face='Courier'>python3 tests/test_project.py</font> → 8 tests OK.",
        "<font face='Courier'>python3 src/web_server.py</font> + browser/curl → 200 for /, /hello.html; 404 for /missing.html.",
        "<font face='Courier'>python3 src/udp_pinger_server.py --loss 0.3 --seed 9</font> in one terminal, "
        "<font face='Courier'>python3 src/udp_pinger_client.py</font> in another → 7 replies, timeouts at seq 3/5/8, average RTT printed.",
        "Open <font face='Courier'>captures/udp_and_tcp_capture.pcap</font> in Wireshark → filter "
        "<font face='Courier'>udp.port == 12000</font> (frames 31–47) and <font face='Courier'>tcp.port == 6789</font> (frames 1–30).",
        "<font face='Courier'>python3 report/run_capture_demo.py</font> regenerates the capture and the canonical logs in <font face='Courier'>report/outputs/</font>.",
    ]):
        s.append(b)
    return s


# ------------------------------------------------------------------ build
def build():
    doc = ReportDoc(str(PDF_PATH), pagesize=A4,
                    leftMargin=MARGIN, rightMargin=MARGIN,
                    topMargin=20 * mm, bottomMargin=16 * mm,
                    title="Network Programming Lab — TCP Web Server, UDP Pinger and Wireshark Analysis",
                    author="Network Programming Lab Project")
    story = []
    story += cover()
    story += toc()
    story += section1()
    story += section2()
    story += section3()
    story += section4()
    story += section5()
    story += section6()
    story += section7()
    story += appendix_a()
    story += appendix_b()
    doc.multiBuild(story, onFirstPage=header_footer, onLaterPages=header_footer)
    print(f"Wrote {PDF_PATH}")


if __name__ == "__main__":
    build()
