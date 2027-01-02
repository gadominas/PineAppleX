#!/usr/bin/env python3
"""Passive Wi-Fi deauthentication monitor for a lab network.

The WiFi Pineapple receives the frames. This program runs on the computer,
reads the frames through SSH, and does the analysis. It never transmits
802.11 frames.

  scan                       list the access points on the current channel
  clients                    list the stations on the air, to pick a target
  watch --bssid AA:BB:..     log deauthentication frames for your access points
  replay FILE --bssid ...    do the same analysis on a saved pcap file
"""
import argparse
import json
import os
import re
import signal
import struct
import subprocess
import sys
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone

BROADCAST = "ff:ff:ff:ff:ff:ff"
DLT_RADIOTAP = 127
MON_IF = "dmon0"
SCAN_FILTER = "type mgt subtype beacon"
WATCH_FILTER = ("type mgt subtype deauth or type mgt subtype disassoc "
                "or type mgt subtype beacon")
CLIENTS_FILTER = ("type mgt subtype deauth or type mgt subtype disassoc "
                  "or type mgt subtype beacon or type mgt subtype probe-req "
                  "or type mgt subtype assoc-req or type mgt subtype reassoc-req "
                  "or type mgt subtype authentication or type data")

REASONS = {
    1: "unspecified", 2: "previous authentication not valid",
    3: "station is leaving the network", 4: "inactivity",
    5: "access point is overloaded", 6: "class 2 frame, not authenticated",
    7: "class 3 frame, not associated", 8: "station is leaving the BSS",
    9: "association without authentication", 14: "MIC failure",
    15: "4-way handshake timeout", 16: "group key handshake timeout",
    23: "802.1X authentication failed", 34: "poor channel conditions",
}

MITIGATIONS = {
    "none": "Management frame protection (802.11w) is off. Set it to "
            "'required', or use WPA3, if all clients support it.",
    "capable": "Management frame protection is optional. Set it to 'required', "
               "because clients that do not use it are still vulnerable.",
    "required": "Management frame protection is required. Clients ignore forged "
                "frames, so look for radio interference or a client fault.",
    "unknown": "No beacon was received yet. Make sure that 802.11w is 'required' "
               "on the access point.",
}
GENERAL_MITIGATION = ("Connect critical devices by cable. Use the signal level "
                      "to find the transmitter.")


# ---------------------------------------------------------------- parsing

@dataclass
class Frame:
    kind: str                  # deauth, disassoc, beacon, probe, assoc,
                               # reassoc, auth, or data
    dst: str
    src: str                   # can be forged: this is only a claim
    bssid: str
    signal: int | None = None
    channel: int | None = None
    retry: bool = False
    protected: bool = False
    reason: int | None = None
    ssid: str | None = None
    pmf: str = "unknown"


MGMT_KINDS = {12: "deauth", 10: "disassoc", 8: "beacon", 4: "probe",
              0: "assoc", 2: "reassoc", 11: "auth"}


def read_pcap(stream):
    """Yield (timestamp, packet bytes) from a classic pcap stream."""
    def exactly(count):
        data = b""
        while len(data) < count:
            part = stream.read(count - len(data))
            if not part:
                return None
            data += part
        return data

    header = exactly(24)
    if header is None:
        raise ValueError("no capture data received")
    orders = {b"\xa1\xb2\xc3\xd4": (">", 1e6), b"\xd4\xc3\xb2\xa1": ("<", 1e6),
              b"\xa1\xb2\x3c\x4d": (">", 1e9), b"\x4d\x3c\xb2\xa1": ("<", 1e9)}
    if header[:4] not in orders:
        raise ValueError("not a classic pcap file (convert pcapng files first)")
    order, fraction = orders[header[:4]]
    linktype = struct.unpack(order + "I", header[20:24])[0] & 0xFFFF
    if linktype != DLT_RADIOTAP:
        raise ValueError(f"link type {linktype} is not radiotap ({DLT_RADIOTAP})")
    while (record := exactly(16)) is not None:
        seconds, part, caplen, _ = struct.unpack(order + "IIII", record)
        if caplen > 262144:
            raise ValueError("capture data is corrupt")
        packet = exactly(caplen)
        if packet is None:
            return
        yield seconds + part / fraction, packet


def parse_radiotap(packet):
    """Return (header length, flags, channel, signal). Radiotap is little-endian."""
    if len(packet) < 8 or packet[0] != 0:
        raise ValueError("bad radiotap header")
    length = struct.unpack_from("<H", packet, 2)[0]
    if length < 8 or length > len(packet):
        raise ValueError("bad radiotap length")
    present = struct.unpack_from("<I", packet, 4)[0]
    offset, word = 8, present
    while word & 0x80000000:
        if offset + 4 > length:
            raise ValueError("bad radiotap present words")
        word = struct.unpack_from("<I", packet, offset)[0]
        offset += 4
    flags, channel, signal_dbm = 0, None, None
    # bit: (alignment, size) for the fields up to the antenna signal
    for bit, (align, size) in enumerate([(8, 8), (1, 1), (1, 1), (2, 4), (2, 2), (1, 1)]):
        if not present & (1 << bit):
            continue
        offset = (offset + align - 1) // align * align
        if offset + size > length:
            raise ValueError("short radiotap header")
        if bit == 1:
            flags = packet[offset]
        elif bit == 3:
            channel = mhz_to_channel(struct.unpack_from("<H", packet, offset)[0])
        elif bit == 5:
            signal_dbm = struct.unpack_from("<b", packet, offset)[0]
        offset += size
    return length, flags, channel, signal_dbm


def mhz_to_channel(mhz):
    if mhz == 2484:
        return 14
    if 2412 <= mhz <= 2472:
        return (mhz - 2407) // 5
    if 5000 < mhz < 5900:
        return (mhz - 5000) // 5
    return None


def mac(data):
    return ":".join(f"{byte:02x}" for byte in data)


def is_group(address):
    """True for a multicast or broadcast address: the least significant bit
    of the first octet is set. A station address is never a group address,
    so the client list skips them."""
    return int(address[:2], 16) & 1 == 1


def parse_rsn_pmf(body):
    """Return the 802.11w state from the body of an RSN element."""
    try:
        offset = 6                                   # version, group cipher
        for _ in range(2):                           # pairwise and AKM lists
            offset += 2 + 4 * struct.unpack_from("<H", body, offset)[0]
        capabilities = struct.unpack_from("<H", body, offset)[0]
    except struct.error:
        return "none"                                # optional fields are absent
    if capabilities & 0x40:
        return "required"
    return "capable" if capabilities & 0x80 else "none"


def ssid_tag(body, offset):
    """Read the SSID tag at the offset, or None when it is not there."""
    while offset + 2 <= len(body):
        tag, size = body[offset], body[offset + 1]
        value = body[offset + 2:offset + 2 + size]
        if len(value) < size:
            return None
        if tag == 0:
            return value.decode("utf-8", "replace") if value.strip(b"\0") else ""
        offset += 2 + size
    return None


def parse_frame(packet):
    """Return a Frame, or None if the packet is not useful."""
    try:
        length, flags, channel, signal_dbm = parse_radiotap(packet)
    except ValueError:
        return None
    if flags & 0x40:                                 # bad checksum
        return None
    data = packet[length:-4] if flags & 0x10 else packet[length:]
    if len(data) < 24:
        return None
    frame_type = data[0] & 0x0C
    if frame_type == 0x00:
        kind = MGMT_KINDS.get(data[0] >> 4)
    elif frame_type == 0x08:
        kind = "data"
    else:
        kind = None
    if kind is None:
        return None
    # A real BSSID is not zero and is not a group address. A probe request
    # names no access point, so it keeps the broadcast address.
    if kind in ("beacon", "deauth", "disassoc"):
        if not any(data[16:22]) or data[16] & 0x01:
            return None
    frame = Frame(kind, mac(data[4:10]), mac(data[10:16]), mac(data[16:22]),
                  signal_dbm, channel, bool(data[1] & 0x08), bool(data[1] & 0x40))
    body = data[28 if data[1] & 0x80 else 24:]       # skip the HT control field
    if kind in ("deauth", "disassoc"):
        if not frame.protected and len(body) >= 2:
            frame.reason = struct.unpack_from("<H", body)[0]
        return frame
    if kind == "beacon":
        if len(body) < 12:
            return None
        frame.pmf = "none"
        offset = 12
        while offset + 2 <= len(body):
            tag, size = body[offset], body[offset + 1]
            value = body[offset + 2:offset + 2 + size]
            if len(value) < size:
                break
            if tag == 0:
                frame.ssid = value.decode("utf-8", "replace") if value.strip(b"\0") else ""
            elif tag == 3 and size == 1:
                frame.channel = value[0]
            elif tag == 48:
                frame.pmf = parse_rsn_pmf(value)
            offset += 2 + size
        return frame
    if kind in ("probe", "assoc", "reassoc"):
        frame.ssid = ssid_tag(body, 0 if kind == "probe" else 4)
    return frame


# --------------------------------------------------------------- analysis

@dataclass
class Window:
    frames: deque = field(default_factory=deque)     # (time, Frame)
    last_alert: float | None = None


class Detector:
    """Count frames for each access point in a sliding time window."""

    def __init__(self, bssids, threshold=10, window=10.0, cooldown=30.0):
        self.bssids = {address.lower() for address in bssids}
        self.threshold, self.window, self.cooldown = threshold, window, cooldown
        self.access_points = {}
        self.windows = {}

    def process(self, now, frame):
        """Return the list of events (dictionaries) that this frame causes."""
        if frame.bssid not in self.bssids:
            return []
        if frame.kind == "beacon":
            self.access_points[frame.bssid] = frame
            return []
        if frame.kind not in ("deauth", "disassoc"):
            return []                               # the client frames are not events
        beacon = self.access_points.get(frame.bssid)
        ssid = beacon.ssid if beacon else None
        client = frame.dst if frame.src == frame.bssid else frame.src
        events = [{
            "event": frame.kind, "time": iso(now), "bssid": frame.bssid, "ssid": ssid,
            "claimed_source": frame.src, "destination": frame.dst,
            "client": "all clients" if client == BROADCAST else client,
            "reason": frame.reason,
            "reason_text": "encrypted" if frame.protected
                           else REASONS.get(frame.reason, "other"),
            "signal_dbm": frame.signal, "channel": frame.channel,
            "retry": frame.retry, "protected": frame.protected,
        }]
        state = self.windows.setdefault(frame.bssid, Window())
        # Retries repeat one frame, and protected frames cannot be forged.
        if frame.retry or frame.protected:
            return events
        state.frames.append((now, frame))
        while state.frames and now - state.frames[0][0] > self.window:
            state.frames.popleft()
        quiet = state.last_alert is None or now - state.last_alert >= self.cooldown
        if len(state.frames) >= self.threshold and quiet:
            state.last_alert = now
            events.append(self.alert(now, frame.bssid, ssid, beacon, state.frames))
        return events

    def alert(self, now, bssid, ssid, beacon, frames):
        recent = [frame for _, frame in frames]
        clients = {f.dst if f.src == bssid else f.src for f in recent}
        levels = [f.signal for f in recent if f.signal is not None]
        pmf = beacon.pmf if beacon else "unknown"
        return {
            "event": "alert", "time": iso(now), "bssid": bssid, "ssid": ssid,
            "frames": len(recent), "window_seconds": self.window,
            "broadcast": BROADCAST in clients,
            "clients": sorted(clients - {BROADCAST}),
            "signal_dbm_min": min(levels, default=None),
            "signal_dbm_max": max(levels, default=None),
            "beacon_signal_dbm": beacon.signal if beacon else None,
            "pmf": pmf, "mitigations": [MITIGATIONS[pmf], GENERAL_MITIGATION],
        }


def iso(timestamp):
    return datetime.fromtimestamp(timestamp, timezone.utc).isoformat(timespec="milliseconds")


class ClientTracker:
    """The stations that the capture hears. A probe request names a client
    that is not yet associated; a data frame names one that is on the air.
    The addresses can be forged, so this is a list of who is on the air, not
    a list of who is really there."""

    def __init__(self):
        self.clients = {}
        self.aps = {}

    def process(self, now, frame):
        kind = frame.kind
        if kind == "beacon":
            self.aps[frame.bssid] = frame
            return
        if kind == "probe":
            self.track(now, frame.src, None, frame.ssid, "probe", frame.signal)
            return
        if kind in ("assoc", "reassoc"):
            self.track(now, frame.src, frame.bssid, frame.ssid, kind,
                       frame.signal, associated=True)
            return
        if kind == "auth":
            self.track(now, frame.src, frame.bssid, None, "auth", frame.signal)
            return
        if kind == "data":
            client = self.data_client(frame)
            if client:
                self.track(now, client, frame.bssid, None, "data",
                           frame.signal, associated=True)

    def data_client(self, frame):
        """The station of a data frame: the address that is not the access
        point. The beacon table tells the access points apart."""
        dst, src = frame.dst, frame.src
        if src in self.aps:
            return None if dst in self.aps else dst
        if dst in self.aps:
            return None if src in self.aps else src
        return None

    def track(self, now, address, bssid, ssid, kind, signal, associated=False):
        if not address or address == BROADCAST or is_group(address):
            return
        entry = self.clients.get(address)
        if entry is None:
            entry = {"mac": address, "first_seen": now, "frames": 0}
            self.clients[address] = entry
        entry.update(last_seen=now, frames=entry["frames"] + 1,
                     signal=signal, kind=kind)
        if bssid:
            entry["bssid"] = bssid
        if ssid:
            entry["ssid"] = ssid
        if associated:
            entry["associated"] = True


def printable(text):
    """Remove control characters: an SSID is data from an unknown transmitter."""
    return "".join(c if c.isprintable() else "?" for c in text)


def describe(event):
    name = printable(event["ssid"] or "unknown SSID")
    if event["event"] != "alert":
        return (f"{event['time']}  {event['event']:<8} {name} ({event['bssid']})  "
                f"client: {event['client']}  reason: {event['reason']} "
                f"({event['reason_text']})  signal: {event['signal_dbm']} dBm")
    targets = (["all clients"] if event["broadcast"] else []) + event["clients"]
    lines = [f"\n*** ALERT {event['time']}  {name} ({event['bssid']})",
             f"    {event['frames']} frames in {event['window_seconds']:g} s",
             f"    affected: {', '.join(targets)}",
             f"    signal: {event['signal_dbm_min']} to {event['signal_dbm_max']} dBm "
             f"(access point beacon: {event['beacon_signal_dbm']} dBm)"]
    return "\n".join(lines + [f"    - {text}" for text in event["mitigations"]]) + "\n"


def warn_if_deaf(received):
    """Frames that the Pineapple itself transmits have no signal level."""
    if not received:
        print("warning: no management frames were received from the air. The channel "
              "is quiet, or the radio does not receive. Zero alerts is thus not "
              "proof that the network is safe.", file=sys.stderr)


# ---------------------------------------------------------------- capture

def filter_for(command):
    """The capture filter of a command. A scan needs only the beacons, and a
    watch only the deauth frames; the data frames of the clients command are
    heavy, so they stay out of the other two."""
    return {"scan": SCAN_FILTER, "clients": CLIENTS_FILTER}.get(command, WATCH_FILTER)


def remote_script(phy, channel=None, capture_filter=CLIENTS_FILTER):
    """Add a receive-only interface, capture, and always remove the interface.
    When a channel is given, the access point moves to it first, and the
    monitor interface follows the radio."""
    move = ""
    if channel:
        move = ("iw dev wlan0 set channel %d\n"
                "for i in 1 2 3 4 5 6 7 8 9 10; do\n"
                "    iw dev wlan0 info 2>/dev/null | grep -q 'channel %d' && break\n"
                "    sleep 1\n"
                "done\n" % (channel, channel))
    return f"""
iw dev {MON_IF} del 2>/dev/null
{move}iw phy {phy} interface add {MON_IF} type monitor || exit 1
ifconfig {MON_IF} up || {{ iw dev {MON_IF} del; exit 1; }}
exec 3<&0
tcpdump -i {MON_IF} -s 512 -U -w - '{capture_filter}' &
capture=$!
( cat <&3; kill $capture ) >/dev/null 2>&1 &
wait $capture
ifconfig {MON_IF} down
iw dev {MON_IF} del
"""


def radio_channel(host, args):
    """The channel the radio is on now, read over SSH."""
    command = ["ssh", "-o", "ConnectTimeout=10", "-o", "HostKeyAlgorithms=+ssh-rsa"]
    for option in args.ssh_option:
        command += ["-o", option]
    command += [args.host, "iw dev wlan0 info 2>/dev/null | sed -n 's/.*channel \\([0-9]*\\).*/\\1/p'"]
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=15)
        return int(result.stdout.strip()) if result.stdout.strip().isdigit() else None
    except (OSError, subprocess.SubprocessError):
        return None


class LiveCapture:
    """Run the capture on the Pineapple. It stops when its input closes."""

    def __init__(self, args):
        command = ["ssh", "-o", "ConnectTimeout=10", "-o", "ServerAliveInterval=5",
                   "-o", "ServerAliveCountMax=3", "-o", "HostKeyAlgorithms=+ssh-rsa"]
        for option in args.ssh_option:
            command += ["-o", option]
        # SSH ignores Ctrl-C, so that the remote cleanup can finish.
        self.process = subprocess.Popen(
            command + [args.host,
                       remote_script(args.phy, getattr(args, "channel", None),
                                     filter_for(args.command))],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            preexec_fn=lambda: signal.signal(signal.SIGINT, signal.SIG_IGN))

    def packets(self):
        # The Pineapple clock can be wrong, so use the time of this computer.
        for _, packet in read_pcap(self.process.stdout):
            yield time.time(), packet

    def stop(self):
        try:
            self.process.stdin.close()
        except OSError:
            pass

    def close(self):
        self.stop()
        # Empty the pipe so that the remote side can finish.
        threading.Thread(target=self.process.stdout.read, daemon=True).start()
        try:
            return self.process.wait(timeout=15)
        except subprocess.TimeoutExpired:
            self.process.terminate()
            print(f"warning: cleanup did not finish. Interface {MON_IF} can still "
                  "be on the Pineapple.", file=sys.stderr)
            return 1


def run_scan(packets, channel=None):
    found, received = {}, 0
    for _, packet in packets:
        frame = parse_frame(packet)
        received += bool(frame and frame.signal is not None)
        if frame and frame.kind == "beacon":
            found[frame.bssid] = frame
    if channel:
        print(f"listening on channel {channel}")
    print(f"{'BSSID':<18} {'CH':>3} {'dBm':>5}  {'802.11w':<9} SSID")
    for frame in sorted(found.values(), key=lambda f: -(f.signal or -999)):
        print(f"{frame.bssid:<18} {frame.channel or '?':>3} {frame.signal or '?':>5}  "
              f"{frame.pmf:<9} {printable(frame.ssid or '<hidden>')}")
    print(f"{len(found)} access points")
    warn_if_deaf(received)


def run_clients(packets, channel=None):
    """List the stations that the capture hears, the newest first. Pick one
    of them as the target of the dashboard module's attack."""
    tracker, received = ClientTracker(), 0
    for now, packet in packets:
        frame = parse_frame(packet)
        received += bool(frame and frame.signal is not None)
        if frame:
            tracker.process(now, frame)
    if channel:
        print(f"listening on channel {channel}")
    newest = max((entry["last_seen"] for entry in tracker.clients.values()),
                 default=0)
    print(f"{'MAC':<18} {'AP':<18} {'SSID':<16} {'KIND':<7} "
          f"{'FRAMES':>6} {'LAST SEEN':>9} {'dBm':>5}")
    for entry in sorted(tracker.clients.values(), key=lambda c: -c["last_seen"]):
        signal = entry["signal"] if entry["signal"] is not None else "?"
        print(f"{entry['mac']:<18} {entry.get('bssid') or '-':<18} "
              f"{printable(entry.get('ssid') or '-'):<16} {entry['kind']:<7} "
              f"{entry['frames']:>6} {newest - entry['last_seen']:>7.0f}s {signal:>5}")
    print(f"{len(tracker.clients)} clients, {len(tracker.aps)} access points")
    warn_if_deaf(received)


def run_monitor(packets, detector, log_path, channel=None):
    counts = {"deauth": 0, "disassoc": 0, "alert": 0}
    received = 0
    if channel:
        print(f"monitor restarted on channel {channel}", flush=True)
    # The log contains device addresses: only the owner can read it.
    descriptor = os.open(log_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    with os.fdopen(descriptor, "a", encoding="utf-8") as log:
        try:
            for now, packet in packets:
                frame = parse_frame(packet)
                if frame is None:
                    continue
                received += frame.signal is not None
                first = frame.kind == "beacon" and frame.bssid not in detector.access_points
                for event in detector.process(now, frame):
                    counts[event["event"]] += 1
                    log.write(json.dumps(event) + "\n")
                    log.flush()
                    print(describe(event), flush=True)
                if first and frame.bssid in detector.access_points:
                    print(f"access point found: {printable(frame.ssid or '<hidden>')} "
                          f"({frame.bssid}), channel {frame.channel}, "
                          f"802.11w: {frame.pmf}", flush=True)
        except KeyboardInterrupt:
            pass
    warn_if_deaf(received)
    for bssid in sorted(detector.bssids - set(detector.access_points)):
        print(f"warning: no beacon from {bssid}. Is it on this channel?", file=sys.stderr)
    where = f" on channel {channel}" if channel else ""
    print(f"{counts['deauth']} deauth, {counts['disassoc']} disassoc, "
          f"{counts['alert']} alerts{where}. Log: {log_path}")


def bssid_type(text):
    if not re.fullmatch(r"([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}", text):
        raise argparse.ArgumentTypeError("use the format aa:bb:cc:dd:ee:ff")
    return text.lower()


def phy_type(text):
    if not re.fullmatch(r"phy\d+", text):
        raise argparse.ArgumentTypeError("use the format phy0")
    return text


def channel_type(text):
    value = int(text)
    if not 1 <= value <= 14:
        raise argparse.ArgumentTypeError("use a channel from 1 to 14")
    return value


def positive(kind):
    def convert(text):
        value = kind(text)
        if value <= 0:
            raise argparse.ArgumentTypeError("must be more than 0")
        return value
    return convert


def build_parser():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    live = argparse.ArgumentParser(add_help=False)
    live.add_argument("--host", default="root@172.16.42.1")
    live.add_argument("--phy", type=phy_type, default="phy0", help="radio (default: phy0)")
    live.add_argument("--channel", type=channel_type,
                      help="move the radio to this channel before capturing "
                           "(default: the channel of the Pineapple's own Wi-Fi)")
    live.add_argument("--ssh-option", action="append", default=[], metavar="NAME=VALUE")
    rules = argparse.ArgumentParser(add_help=False)
    rules.add_argument("--bssid", type=bssid_type, action="append", required=True,
                       help="an access point that you own (can be used more than once)")
    rules.add_argument("--threshold", type=positive(int), default=10,
                       help="frames that cause an alert (default: 10)")
    rules.add_argument("--window", type=positive(float), default=10.0,
                       help="time window in seconds (default: 10)")
    rules.add_argument("--log", default="deauth-log.jsonl")
    scan = commands.add_parser("scan", parents=[live])
    scan.add_argument("--seconds", type=positive(float), default=10.0)
    clients = commands.add_parser("clients", parents=[live])
    clients.add_argument("--seconds", type=positive(float), default=10.0)
    watch = commands.add_parser("watch", parents=[live, rules])
    watch.add_argument("--seconds", type=positive(float), help="stop after this time")
    replay = commands.add_parser("replay", parents=[rules])
    replay.add_argument("file")
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    detector = None
    if args.command not in ("scan", "clients"):
        detector = Detector(args.bssid, args.threshold, args.window)
    try:
        if args.command == "replay":
            with open(args.file, "rb") as stream:
                run_monitor(read_pcap(stream), detector, args.log)
            return 0
        capture = LiveCapture(args)
        channel = radio_channel(args.host, args)
        timer = threading.Timer(args.seconds, capture.stop) if args.seconds else None
        try:
            if timer:
                timer.start()
            if detector:
                run_monitor(capture.packets(), detector, args.log, channel)
            elif args.command == "clients":
                run_clients(capture.packets(), channel)
            else:
                run_scan(capture.packets(), channel)
        except KeyboardInterrupt:
            pass
        finally:
            if timer:
                timer.cancel()
            status = capture.close()
        return 1 if status else 0
    except (ValueError, OSError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
