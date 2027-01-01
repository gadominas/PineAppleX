#!/usr/bin/env python
"""Capture web destinations through the Pineapple (Python 2.7).

It reads the packets on the bridge that carries the client traffic. For
unencrypted HTTP (port 80 and 8080) it records the request line (with the full
path) and the Host and User-Agent headers. For HTTPS (port 443) it reads only
the host name from the TLS handshake (the SNI field); it cannot see the path,
because that part is encrypted. It never stores the body of a request. All data
stays in RAM, in /tmp/httpmonitor.

  sniff.py [interface]      default interface: br-lan
"""
import codecs
import json
import os
import re
import select
import signal
import struct
import subprocess
import sys
import time
from collections import deque
from itertools import islice

FOLDER = "/tmp/httpmonitor"
STATE = os.path.join(FOLDER, "state.json")
DEFAULT_INTERFACE = "br-lan"
# Port 80 and 8080 carry plaintext HTTP. For HTTPS (port 443) the filter keeps
# only the first TLS handshake record (type 22) of type client_hello (1), which
# holds the host name in the clear; it drops the encrypted data that follows.
HELLO = "tcp[((tcp[12]&0xf0)>>2)]=22 and tcp[((tcp[12]&0xf0)>>2)+5]=1"
CAPTURE_FILTER = ("(tcp dst port 80 or tcp dst port 8080) or "
                  "(tcp dst port 443 and " + HELLO + ")")
COLLAPSE_SCAN = 60
SNAPLEN = 1600
HISTORY = 500
WRITE_INTERVAL = 1.0
MAX_PATH, MAX_HOST, MAX_UA = 512, 128, 200
METHODS = ("GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH", "TRACE", "CONNECT")
# The quiet time of a client before a request that a person probably started.
QUIET = 2.0
# Advertisement, measurement, content delivery and system services.
SERVICES = frozenset("""
    2mdn.net 33across.com 3lift.com adform.net adnxs.com adobedtm.com adsafeprotected.com adsrvr.org
    agkn.com akamaihd.net akamaized.net akadns.net amazon-adsystem.com app-measurement.com appsflyer.com
    azureedge.net bidswitch.net bluekai.com bugsnag.com casalemedia.com chartbeat.com chartbeat.net
    clarity.ms cloudflareinsights.com cloudfront.net contentsquare.net cookielaw.org crashlytics.com
    criteo.com criteo.net demdex.net digicert.com doubleclick.net doubleverify.com edgekey.net
    everesttech.net fastly.net fbcdn.net firebaseio.com fontawesome.com ggpht.com google-analytics.com
    googleadservices.com googleapis.com googlesyndication.com googletagmanager.com
    googletagservices.com googleusercontent.com googlevideo.com gstatic.com gvt1.com gvt2.com
    hotjar.com hotjar.io imrworldwide.com indexww.com jsdelivr.net krxd.net m.stripe.com lencr.org liadm.com
    mathtag.com moatads.com mxpnl.com newrelic.com nr-data.net omtrdc.net onetrust.com openx.net
    optimizely.com outbrain.com permutive.com polyfill.io pubmatic.com quantcount.com quantserve.com
    rlcdn.com rubiconproject.com scorecardresearch.com segment.com segment.io sentry.io sharethrough.com
    smartadserver.com stripe.network taboola.com tapad.com teads.tv tiqcdn.com twimg.com typekit.net
    unpkg.com yimg.com ytimg.com zqtk.net""".split())
# The names below these domains are services of an operating system, not pages.
SYSTEMS = frozenset("""
    aaplimg.com apple.com icloud.com apple-dns.net cdn-apple.com mzstatic.com microsoft.com msftncsi.com
    msftconnecttest.com windows.com windowsupdate.com mozilla.com mozilla.net firefox.com
    android.com samsung.com""".split())
SERVICE_WORDS = frozenset("""
    ad ads adservice analytics api apis app assets beacon bolt cache captive cdn collect collector config
    connectivitycheck crl edge event events fonts gateway graph image images img js log logs media
    metrics ocsp pixel push registry rules rum sb sdk segment static stats sync tag tags telemetry
    thumbs time tracker tracking update updates upload ws""".split())
# Pages of other sites frequently include content of these hosts.
EMBEDDED = frozenset("""
    www.google.com accounts.google.com www.facebook.com www.youtube.com www.linkedin.com
    www.instagram.com www.apple.com www.paypal.com""".split())
COUNTRY_PARTS = frozenset("ac co com edu gov net org".split())
REQUEST = re.compile(r"^(%s) (\S+) HTTP/1\.[01]$" % "|".join(METHODS))


def to_text(data):
    """The Python of the Pineapple has no codec for bytes.decode()."""
    return codecs.utf_8_decode(data, "replace", True)[0]


# ------------------------------------------------------ packet parsing

def ip_offset(linktype, packet):
    """Return where the IPv4 header starts, or None for other packets."""
    if linktype == 1:                                # Ethernet
        if len(packet) < 14:
            return None
        etype = struct.unpack_from("!H", packet, 12)[0]
        offset = 14
        while etype == 0x8100 and len(packet) >= offset + 4:    # VLAN tag
            etype = struct.unpack_from("!H", packet, offset + 2)[0]
            offset += 4
        return offset if etype == 0x0800 else None
    if linktype == 113:                              # Linux cooked capture
        if len(packet) < 16:
            return None
        return 16 if struct.unpack_from("!H", packet, 14)[0] == 0x0800 else None
    if linktype in (12, 101):                        # raw IP
        return 0
    return None


def header(text, name):
    match = re.search(r"(?im)^" + name + r":[ \t]*(.*?)\s*$", text)
    return match.group(1) if match else ""


def dissect(packet, linktype):
    """Return (source address, destination port, TCP payload), or None."""
    start = ip_offset(linktype, packet)
    data = bytearray(packet)
    if start is None or len(data) < start + 20 or data[start] >> 4 != 4:
        return None
    if data[start + 9] != 6:                          # not TCP
        return None
    ip_header = (data[start] & 0x0F) * 4
    source = "%d.%d.%d.%d" % tuple(data[start + 12:start + 16])
    tcp = start + ip_header
    if len(data) < tcp + 20:
        return None
    port = (data[tcp + 2] << 8) | data[tcp + 3]
    return source, port, packet[tcp + (data[tcp + 12] >> 4) * 4:]


def parse_http(packet, linktype):
    """Return a request dictionary, or None if the packet is not an HTTP request."""
    parts = dissect(packet, linktype)
    if parts is None or not parts[2]:
        return None
    source, _, payload = parts
    text = to_text(payload)
    match = REQUEST.match(text.split("\n", 1)[0].rstrip("\r"))
    if not match:
        return None
    return {"ip": source, "scheme": "http", "method": match.group(1), "path": match.group(2)[:MAX_PATH],
            "host": header(text, "host")[:MAX_HOST], "ua": header(text, "user-agent")[:MAX_UA],
            "page": match.group(1) == "GET" and "text/html" in header(text, "accept").lower()}


def server_name(payload):
    """Read the host name from a TLS ClientHello (the SNI field), or return ''."""
    data = bytearray(payload)
    # TLS record type 22 (handshake), handshake type 1 (client_hello).
    if len(data) < 44 or data[0] != 0x16 or data[5] != 0x01:
        return ""
    point = 43                                   # record(5) + handshake(4) + version(2) + random(32)
    point += 1 + data[point]                     # skip the session id
    if point + 2 > len(data):
        return ""
    point += 2 + ((data[point] << 8) | data[point + 1])      # skip the cipher suites
    if point + 1 > len(data):
        return ""
    point += 1 + data[point]                     # skip the compression methods
    if point + 2 > len(data):
        return ""
    point += 2                                   # skip the length of the extensions block
    while point + 4 <= len(data):
        kind = (data[point] << 8) | data[point + 1]
        size = (data[point + 2] << 8) | data[point + 3]
        point += 4
        if kind == 0x0000:                       # server_name extension
            # server_name_list: list length(2), entry type(1), name length(2), name.
            if point + 5 <= len(data) and data[point + 2] == 0:
                length = (data[point + 3] << 8) | data[point + 4]
                if point + 5 + length <= len(data):
                    return to_text(bytes(data[point + 5:point + 5 + length]))
            return ""
        point += size
    return ""


def parse_tls(packet, linktype):
    """Return a record for a TLS ClientHello (HTTPS), with the host but no path."""
    parts = dissect(packet, linktype)
    if parts is None:
        return None
    source, _, payload = parts
    name = server_name(payload)
    if not name:
        return None
    return {"ip": source, "scheme": "https", "method": "", "path": "",
            "host": name[:MAX_HOST], "ua": "", "page": False}


# --------------------------------------------- pages that a person opened

def split_host(host):
    """Return (labels before the domain, domain): news.bbc.co.uk -> (["news"], "bbc.co.uk")."""
    labels = host.lower().split(":")[0].rstrip(".").split(".")
    size = 3 if len(labels) > 2 and len(labels[-1]) == 2 and labels[-2] in COUNTRY_PARTS else 2
    return labels[:-size], ".".join(labels[-size:])


def is_service(host):
    names, domain = split_host(host)
    if domain in SERVICES or host.lower() in SERVICES:
        return True
    if names in ([], ["www"]):
        return False
    words = re.split(r"[.-]", ".".join(names))
    return domain in SYSTEMS or any(word.rstrip("0123456789") in SERVICE_WORDS for word in words)


class PageGuess(object):
    """Estimate if a person opened a page, or if the request is background traffic.

    HTTP tells it: a browser asks for "text/html". HTTPS hides it. The estimate
    then uses the host name, and the quiet time of the client before the request.
    """

    def __init__(self):
        self.last = {}

    def check(self, record, now):
        quiet = now - self.last.get(record["ip"], 0) >= QUIET
        self.last[record["ip"]] = now
        host = record["host"].lower()
        if not host or is_service(host):
            return False
        if record["scheme"] == "http":
            return record["page"]
        if host in EMBEDDED:
            return quiet
        return split_host(host)[0] in ([], ["www"]) or quiet


class PcapStream(object):
    """Turn the byte stream from 'tcpdump -w -' into packets as they arrive."""

    def __init__(self):
        self.buffer, self.order, self.linktype = b"", None, None

    def feed(self, data):
        """Yield (linktype, packet) for each complete packet in the new data."""
        self.buffer += data
        if self.order is None:
            if len(self.buffer) < 24:
                return
            magic = self.buffer[:4]
            orders = {b"\xd4\xc3\xb2\xa1": "<", b"\xa1\xb2\xc3\xd4": ">",
                      b"\x4d\x3c\xb2\xa1": "<", b"\xa1\xb2\x3c\x4d": ">"}
            if magic not in orders:
                raise ValueError("the capture data is not valid")
            self.order = orders[magic]
            self.linktype = struct.unpack_from(self.order + "I", self.buffer, 20)[0] & 0xFFFF
            self.buffer = self.buffer[24:]
        while len(self.buffer) >= 16:
            caplen = struct.unpack_from(self.order + "I", self.buffer, 8)[0]
            if caplen > 262144:
                raise ValueError("the capture data is damaged")
            if len(self.buffer) < 16 + caplen:
                return
            packet = self.buffer[16:16 + caplen]
            self.buffer = self.buffer[16 + caplen:]
            yield self.linktype, packet


# ------------------------------------------------------------- client names

def leases(path="/tmp/dhcp.leases"):
    names = {}
    try:
        with open(path, "rb") as source:
            for line in to_text(source.read()).splitlines():
                words = line.split()
                if len(words) >= 4:
                    names[words[2]] = ("" if words[3] == "*" else words[3], words[1].lower())
    except IOError:
        pass
    return names


# ------------------------------------------------------------------- records

def add_record(requests, record):
    """Add a request, or fold it into a recent identical one and raise its count.

    A single page open makes many parallel TLS connections to the same host, so
    without this the list fills with repeats of one host name.
    """
    for recent in islice(requests, 0, COLLAPSE_SCAN):
        if all(recent[field] == record[field] for field in ("ip", "host", "path", "method")):
            recent["time"] = time.time()
            recent["hits"] += 1
            recent["page"] = recent["page"] or record["page"]
            return
    record["time"], record["hits"] = time.time(), 1
    requests.appendleft(record)


# ------------------------------------------------------------------- output

def write_state(requests, count, names, error=None):
    try:                                              # survive if the folder is removed
        if not os.path.isdir(FOLDER):
            os.mkdir(FOLDER, 0o700)
    except OSError:
        pass

    def export(record):
        host, mac = names.get(record["ip"], ("", ""))
        item = dict(record, device=host, mac=mac)
        item["ago"] = int(max(0, time.time() - item.pop("time")))
        return item
    items = sorted((export(r) for r in requests), key=lambda item: item["ago"])
    data = {"error": error, "count": count, "requests": items}
    with open(STATE + ".new", "w") as target:
        json.dump(data, target)
    os.rename(STATE + ".new", STATE)


def main():
    os.umask(0o077)
    if not os.path.isdir(FOLDER):
        os.mkdir(FOLDER)
    interface = sys.argv[1] if len(sys.argv) == 2 else DEFAULT_INTERFACE
    requests, count, flags = deque(maxlen=HISTORY), [0], {"stop": False, "clear": False}
    signal.signal(signal.SIGTERM, lambda *_: flags.update(stop=True))
    signal.signal(signal.SIGHUP, lambda *_: flags.update(clear=True))
    capture, error, names, last_write = None, None, {}, 0.0
    try:
        with open(os.devnull, "w") as null:
            capture = subprocess.Popen(
                ["tcpdump", "-i", interface, "-s", str(SNAPLEN), "-U", "-n", "-w", "-",
                 CAPTURE_FILTER], stdout=subprocess.PIPE, stderr=null)
        stream, guess = PcapStream(), PageGuess()
        while not flags["stop"]:
            try:
                ready = select.select([capture.stdout], [], [], 0.5)[0]
                data = os.read(capture.stdout.fileno(), 65536) if ready else b""
            except (OSError, select.error) as problem:
                if getattr(problem, "args", [0])[0] == 4:       # a signal arrived
                    continue
                raise
            if ready and not data:
                raise RuntimeError("the capture stopped")
            if flags["clear"]:
                flags["clear"] = False
                requests.clear()
                count[0] = 0
            for linktype, packet in stream.feed(data):
                record = parse_http(packet, linktype) or parse_tls(packet, linktype)
                if record:
                    count[0] += 1
                    record["page"] = guess.check(record, time.time())
                    add_record(requests, record)
            now = time.time()
            if now - last_write >= WRITE_INTERVAL:
                names = leases()
                write_state(requests, count[0], names)
                last_write = now
    except Exception as problem:
        error = str(problem)
    finally:
        if capture is not None and capture.poll() is None:
            capture.terminate()
            capture.wait()
        write_state(requests, count[0], names or leases(), error)


if __name__ == "__main__":
    main()
