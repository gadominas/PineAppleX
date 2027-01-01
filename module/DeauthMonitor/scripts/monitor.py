#!/usr/bin/env python
"""Passive deauthentication monitor. Runs on the Pineapple (Python 2.7).

It only receives. It writes its state to /tmp/deauthmon/state.json once per
second, and the web interface reads that file.
"""
import codecs
import errno
import json
import os
import re
import select
import signal
import struct
import subprocess
import time
from collections import deque

FOLDER = "/tmp/deauthmon"
CONFIG, STATE, LOG = [os.path.join(FOLDER, n) for n in ("config.json", "state.json", "log.jsonl")]
INTERFACE = "dmon1"
FILTER = "type mgt subtype deauth or type mgt subtype disassoc or type mgt subtype beacon"
BROADCAST = "ff:ff:ff:ff:ff:ff"
WINDOW, COOLDOWN = 10.0, 30.0
LOG_LIMIT = 512 * 1024
AP_LIMIT, AP_MAX_AGE = 200, 300
CHANNEL_SOURCE = "wlan0"                 # the access point sets the one radio channel


def mac(data):
    return ":".join("%02x" % b for b in bytearray(data))


def pmf_state(body):
    try:
        offset = 6
        for _ in range(2):
            offset += 2 + 4 * struct.unpack_from("<H", body, offset)[0]
        capabilities = struct.unpack_from("<H", body, offset)[0]
    except struct.error:
        return "none"
    return "required" if capabilities & 0x40 else "capable" if capabilities & 0x80 else "none"


def parse(packet):
    """Return a dictionary for one radiotap packet, or None."""
    if len(packet) < 8:
        return None
    version, _, length, present = struct.unpack_from("<BBHI", packet)
    if version or length < 8 or length > len(packet):
        return None
    offset, word = 8, present
    while word & 0x80000000:
        if offset + 4 > length:
            return None
        word = struct.unpack_from("<I", packet, offset)[0]
        offset += 4
    flags, channel, level = 0, None, None
    for bit, (align, size) in enumerate([(8, 8), (1, 1), (1, 1), (2, 4), (2, 2), (1, 1)]):
        if not present & (1 << bit):
            continue
        offset = (offset + align - 1) // align * align
        if offset + size > length:
            return None
        if bit == 1:
            flags = struct.unpack_from("<B", packet, offset)[0]
        elif bit == 3:
            mhz = struct.unpack_from("<H", packet, offset)[0]
            channel = 14 if mhz == 2484 else (mhz - 2407) // 5 if 2412 <= mhz <= 2472 else None
        elif bit == 5:
            level = struct.unpack_from("<b", packet, offset)[0]
        offset += size
    data = packet[length:-4] if flags & 0x10 else packet[length:]
    if flags & 0x40 or len(data) < 24:
        return None
    control, control2 = struct.unpack_from("<BB", data)
    kind = {0xC0: "deauth", 0xA0: "disassoc", 0x80: "beacon"}.get(control)
    bssid = bytearray(data[16:22])
    if kind is None or not any(bssid) or bssid[0] & 1:
        return None
    frame = {"kind": kind, "dst": mac(data[4:10]), "src": mac(data[10:16]),
             "bssid": mac(bssid), "signal": level, "channel": channel,
             "retry": bool(control2 & 0x08), "protected": bool(control2 & 0x40)}
    body = data[28 if control2 & 0x80 else 24:]
    if kind != "beacon":
        readable = not frame["protected"] and len(body) >= 2
        frame["reason"] = struct.unpack_from("<H", body)[0] if readable else None
        return frame
    frame.update(ssid="", pmf="none")
    offset = 12
    while offset + 2 <= len(body):
        tag, size = struct.unpack_from("<BB", body, offset)
        value = body[offset + 2:offset + 2 + size]
        if len(value) < size:
            break
        if tag == 0:
            frame["ssid"] = codecs.utf_8_decode(value, "replace", True)[0] if any(bytearray(value)) else u""
        elif tag == 3 and size == 1:
            frame["channel"] = bytearray(value)[0]
        elif tag == 48:
            frame["pmf"] = pmf_state(value)
        offset += 2 + size
    return frame


class PcapReader(object):
    """Split a pcap stream into packets as the data arrives."""

    def __init__(self):
        self.data, self.order = b"", None

    def feed(self, data):
        self.data += data
        if self.order is None:
            if len(self.data) < 24:
                return
            orders = {b"\xa1\xb2\xc3\xd4": ">", b"\xd4\xc3\xb2\xa1": "<"}
            self.order = orders.get(self.data[:4])
            if self.order is None:
                raise ValueError("the capture data is not valid")
            self.data = self.data[24:]
        while len(self.data) >= 16:
            size = struct.unpack_from(self.order + "I", self.data, 8)[0]
            if size > 65535:
                raise ValueError("the capture data is damaged")
            if len(self.data) < 16 + size:
                return
            packet, self.data = self.data[16:16 + size], self.data[16 + size:]
            yield packet


class Monitor(object):
    def __init__(self):
        self.bssids, self.threshold = set(), 10
        self.mode, self.target = "scan", ""
        self.signature, self.current_channel = None, None
        self.clear()

    def clear(self):
        self.started = None
        self.captured = self.received = 0
        self.counts = {"deauth": 0, "disassoc": 0, "alert": 0}
        self.aps, self.windows, self.last_alert = {}, {}, {}
        self.events, self.alerts = deque(maxlen=50), deque(maxlen=20)

    def configure(self, config):
        """Read the config. Return True if the mode or the target changed."""
        target = str(config.get("bssid", "")).lower()
        signature = (config.get("mode"), target, config.get("nonce"))
        changed = signature != self.signature
        self.signature = signature
        self.mode = "watch" if config.get("mode") == "watch" and target else "scan"
        self.target = target if self.mode == "watch" else ""
        self.bssids = set([self.target]) if self.target else set()
        self.threshold = max(1, min(1000, int(config.get("threshold", 10))))
        if changed and self.mode == "watch":                # a new target starts a clean count
            self.events.clear()
            self.alerts.clear()
            self.counts = {"deauth": 0, "disassoc": 0, "alert": 0}
        return changed

    def process(self, now, frame):
        """Return the new log records for this frame."""
        self.captured += 1
        self.received += frame["signal"] is not None
        bssid = frame["bssid"]
        if frame["kind"] == "beacon":
            if bssid in self.aps or len(self.aps) < AP_LIMIT:
                self.aps[bssid] = dict(frame, seen=now)
            return []
        if bssid not in self.bssids:
            return []
        ap = self.aps.get(bssid, {})
        client = frame["dst"] if frame["src"] == bssid else frame["src"]
        event = dict(frame, seen=now, ssid=ap.get("ssid"), client=client)
        self.counts[frame["kind"]] += 1
        self.events.appendleft(event)
        records = [event]
        # Retries repeat one frame, and protected frames cannot be forged.
        if frame["retry"] or frame["protected"]:
            return records
        window = self.windows.setdefault(bssid, deque(maxlen=5000))
        window.append((now, client, frame["signal"]))
        while now - window[0][0] > WINDOW:
            window.popleft()
        last = self.last_alert.get(bssid)
        if len(window) >= self.threshold and (last is None or now - last >= COOLDOWN):
            self.last_alert[bssid] = now
            self.counts["alert"] += 1
            clients = set(item[1] for item in window)
            levels = [item[2] for item in window if item[2] is not None]
            alert = {"kind": "alert", "seen": now, "bssid": bssid, "ssid": ap.get("ssid"),
                     "frames": len(window), "broadcast": BROADCAST in clients,
                     "clients": sorted(clients - set([BROADCAST]))[:20],
                     "signal_min": min(levels) if levels else None,
                     "signal_max": max(levels) if levels else None,
                     "beacon_signal": ap.get("signal"), "pmf": ap.get("pmf", "unknown")}
            self.alerts.appendleft(alert)
            records.append(alert)
        return records

    def state(self, now, error=None):
        for bssid in [b for b, ap in self.aps.items() if now - ap["seen"] > AP_MAX_AGE]:
            del self.aps[bssid]

        def aged(item):
            result = dict(item, age=int(max(0, now - item["seen"])))
            del result["seen"]
            return result
        if self.started is None:
            self.started = now
        return {"error": error, "seconds": int(now - self.started),
                "mode": self.mode, "target": self.target, "channel": self.current_channel,
                "scanning": self.mode == "scan",
                "captured": self.captured, "received": self.received, "counts": self.counts,
                "aps": [aged(ap) for ap in self.aps.values()],
                "events": [aged(e) for e in self.events],
                "alerts": [aged(a) for a in self.alerts]}


def uptime():
    """A clock that does not jump when the login page sets the time."""
    with open("/proc/uptime") as source:
        return float(source.read().split()[0])


def write_state(state):
    with open(STATE + ".new", "w") as target:
        json.dump(state, target)
    os.rename(STATE + ".new", STATE)


def write_log(records):
    if os.path.exists(LOG) and os.path.getsize(LOG) > LOG_LIMIT:
        os.rename(LOG, LOG + ".1")
    with open(LOG, "a") as target:
        for record in records:
            item = dict(record, time=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
            del item["seen"]
            target.write(json.dumps(item, sort_keys=True) + "\n")


def run(command):
    with open(os.devnull, "w") as null:
        return subprocess.call(command, stdout=null, stderr=null)


def output(command):
    with open(os.devnull, "w") as null:
        process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=null)
        return codecs.utf_8_decode(process.communicate()[0], "replace", True)[0]


def current_channel(interface):
    """The channel of the radio, read from the access point interface."""
    match = re.search(r"channel (\d+)", output(["iw", "dev", interface, "info"]))
    return int(match.group(1)) if match else None


def main():
    os.umask(0o077)
    if not os.path.isdir(FOLDER):
        os.mkdir(FOLDER)
    monitor, flags = Monitor(), {"stop": False, "clear": False}
    signal.signal(signal.SIGTERM, lambda *_: flags.update(stop=True))
    signal.signal(signal.SIGHUP, lambda *_: flags.update(clear=True))
    capture, error, config_text = None, None, None
    try:
        run(["iw", "dev", INTERFACE, "del"])
        if run(["iw", "phy", "phy0", "interface", "add", INTERFACE, "type", "monitor"]) \
                or run(["ifconfig", INTERFACE, "up"]):
            raise RuntimeError("the monitor interface did not start")
        with open(os.devnull, "w") as null:
            capture = subprocess.Popen(
                ["tcpdump", "-i", INTERFACE, "-s", "512", "-U", "-w", "-", FILTER],
                stdout=subprocess.PIPE, stderr=null)
        reader, next_write = PcapReader(), 0
        monitor.current_channel = current_channel(CHANNEL_SOURCE)
        while not flags["stop"]:
            try:
                ready = select.select([capture.stdout], [], [], 0.5)[0]
                data = os.read(capture.stdout.fileno(), 65536) if ready else None
            except (OSError, select.error) as problem:
                if problem.args[0] == errno.EINTR:
                    continue
                raise
            now = uptime()
            if data == b"":
                raise RuntimeError("the capture stopped")
            if flags["clear"]:
                flags["clear"] = False
                monitor.clear()
            for packet in reader.feed(data or b""):
                frame = parse(packet)
                records = monitor.process(now, frame) if frame else []
                if records:
                    write_log(records)
            if now >= next_write:
                next_write = now + 1
                monitor.current_channel = current_channel(CHANNEL_SOURCE)
                if os.path.exists(CONFIG):
                    with open(CONFIG) as source:
                        text = source.read()
                    if text != config_text:
                        try:
                            monitor.configure(json.loads(text))
                            config_text = text
                        except ValueError:
                            pass                     # try again in one second
                write_state(monitor.state(now))
    except Exception as problem:
        error = str(problem)
    finally:
        if capture is not None and capture.poll() is None:
            capture.terminate()
            capture.wait()
        run(["iw", "dev", INTERFACE, "del"])
        write_state(monitor.state(uptime(), error))


if __name__ == "__main__":
    main()
