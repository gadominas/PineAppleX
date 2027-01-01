#!/usr/bin/env python
"""Record the client sessions of the Pineapple's access points (Python 2.7).

It reads the counters of the Wi-Fi driver. It does not capture traffic.
All data stays in RAM, in /tmp/wifisessions.
"""
import codecs
import json
import os
import re
import signal
import subprocess
import time
from collections import deque

FOLDER = "/tmp/wifisessions"
STATE = os.path.join(FOLDER, "state.json")
# dnsmasq runs as a different user, so its log is in the shared /tmp folder.
DNS_LOG = "/tmp/wifisessions-dns.log"
DNS_LIMIT = 262144
SITES_PER_SESSION = 5
INTERVAL = 3
HISTORY = 200
MAC = re.compile(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$")


def to_text(data):
    """Decode UTF-8. The Python of the Pineapple has no codec for bytes.decode()."""
    return codecs.utf_8_decode(data, "replace", True)[0]


def unescape(ssid):
    """Change the codes that 'iw' prints, such as \\xe2, back to characters."""
    parts = re.findall(r"\\x([0-9a-f]{2})|(.)", ssid)
    return to_text(bytes(bytearray(int(code, 16) if code else ord(char) & 0xFF
                                   for code, char in parts)))


def parse_interfaces(text):
    """Return {interface: SSID} for the access points in the output of 'iw dev'."""
    found, name, ssid = {}, None, ""
    for line in text.splitlines():
        words = line.strip().split(" ", 1)
        value = words[1] if len(words) > 1 else ""
        if words[0] == "Interface":
            name, ssid = value, ""
        elif words[0] == "ssid":
            ssid = unescape(value)
        elif words[0] == "type" and value == "AP" and name:
            found[name] = ssid
    return found


def parse_stations(text):
    """Return {MAC: counters} from the output of 'iw dev X station dump'."""
    stations, current = {}, None
    fields = {"rx bytes": "up", "tx bytes": "down", "signal": "signal",
              "connected time": "connected", "inactive time": "idle_ms"}
    for line in text.splitlines():
        if line.startswith("Station "):
            mac = line.split()[1].lower()
            current = {"up": 0, "down": 0, "signal": None, "connected": 0, "idle_ms": 0}
            if MAC.match(mac):
                stations[mac] = current
        elif current is not None and ":" in line:
            name, value = line.strip().split(":", 1)
            number = re.match(r"\s*(-?\d+)", value)
            if name in fields and number:
                current[fields[name]] = int(number.group(1))
    return stations


def parse_leases(text):
    """Return {MAC: (IP address, host name)} from the DHCP lease file."""
    leases = {}
    for line in text.splitlines():
        words = line.split()
        if len(words) >= 4:
            leases[words[1].lower()] = (words[2], "" if words[3] == "*" else words[3])
    return leases


def parse_arp(text):
    rows = [line.split() for line in text.splitlines()[1:]]
    return dict((row[3].lower(), row[0]) for row in rows if len(row) >= 4)


class DnsLog(object):
    """Read the domains that clients look up, from the dnsmasq query log.

    This records only the domain names that the Pineapple resolves. It does not
    read the content of the traffic, and it does not see names that a browser
    resolves with its own encrypted DNS (DoH or DoT).
    """
    QUERY = re.compile(r"query\[[A-Z0-9]+\] (\S+) from (\d{1,3}(?:\.\d{1,3}){3})")

    def __init__(self, path=DNS_LOG):
        self.path = path
        self.offset = 0

    def read(self):
        """Yield (IP address, domain) for the new queries since the last read."""
        try:
            size = os.path.getsize(self.path)
        except OSError:
            self.offset = 0
            return
        if size < self.offset:                       # the file was truncated
            self.offset = 0
        try:
            source = open(self.path, "rb")
        except IOError:
            return
        try:
            source.seek(self.offset)
            data = source.read()
            self.offset += len(data)
        finally:
            source.close()
        # dnsmasq opens the log with O_APPEND, so after truncation it writes
        # from the start again. The log stays in RAM, so keep it small.
        if size > DNS_LIMIT:
            try:
                open(self.path, "r+b").truncate(0)
                self.offset = 0
            except IOError:
                pass
        for line in to_text(data).splitlines():
            match = self.QUERY.search(line)
            if match:
                yield match.group(2), match.group(1)


class Sessions(object):
    def __init__(self):
        self.active, self.ended = {}, deque(maxlen=HISTORY)
        self.totals = {"up": 0, "down": 0, "sessions": 0}

    def clear(self):
        """Forget the ended sessions. Connected clients stay in the list."""
        self.ended.clear()
        self.totals = {"up": 0, "down": 0, "sessions": len(self.active)}

    def close(self, key, now):
        session = self.active.pop(key)
        self.totals["up"] += session["up"]
        self.totals["down"] += session["down"]
        session.update(ended=now, up_rate=0, down_rate=0)
        self.ended.appendleft(session)

    def update(self, now, seen, names):
        """seen: {(interface, MAC): (SSID, counters)}, names: {MAC: (IP, host)}."""
        for key in [k for k in self.active if k not in seen]:
            self.close(key, now)
        for key, (ssid, item) in seen.items():
            session = self.active.get(key)
            # The driver counts from zero after each new connection.
            if session and item["connected"] < session["connected"]:
                self.close(key, now)
                session = None
            if session is None:
                session = {"mac": key[1], "interface": key[0], "ssid": ssid, "ip": "", "host": "",
                           "started": now - item["connected"], "updated": None,
                           "up": 0, "down": 0, "up_rate": 0, "down_rate": 0,
                           "sites": deque(maxlen=SITES_PER_SESSION)}
                self.active[key] = session
                self.totals["sessions"] += 1
            elapsed = now - session["updated"] if session["updated"] is not None else 0
            for name in ("up", "down"):
                change = max(0, item[name] - session[name])
                session[name + "_rate"] = int(change / elapsed) if elapsed > 0 else 0
                session[name] = max(session[name], item[name])
            session.update(updated=now, connected=item["connected"],
                           signal=item["signal"], idle=item["idle_ms"] // 1000)
            ip, host = names.get(key[1], ("", ""))
            session["ip"], session["host"] = ip or session["ip"], host or session["host"]

    def record_site(self, ip, domain):
        """Add a domain to the session of the client with this IP address."""
        domain = domain.lower().rstrip(".")
        if ip == "127.0.0.1" or "." not in domain:
            return
        if domain.endswith(".arpa") or domain.endswith(".lan"):
            return
        for session in self.active.values():
            if session["ip"] == ip:
                sites = session["sites"]
                if domain in sites:
                    sites.remove(domain)         # move it to the front
                sites.appendleft(domain)
                return

    def state(self, now, error=None):
        def export(session):
            finish = session.get("ended", now)
            return {"mac": session["mac"], "ssid": session["ssid"], "ip": session["ip"],
                    "host": session["host"], "up": session["up"], "down": session["down"],
                    "up_rate": session["up_rate"], "down_rate": session["down_rate"],
                    "signal": session["signal"], "idle": session["idle"],
                    "sites": list(session["sites"]),
                    "seconds": int(finish - session["started"]),
                    "ended_ago": int(now - finish)}
        active = [export(s) for s in self.active.values()]
        return {"error": error, "active": active, "ended": [export(s) for s in self.ended],
                "sessions": self.totals["sessions"],
                "up": self.totals["up"] + sum(s["up"] for s in active),
                "down": self.totals["down"] + sum(s["down"] for s in active)}


def output(command):
    with open(os.devnull, "w") as null:
        process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=null)
        return to_text(process.communicate()[0])


def run(*command):
    with open(os.devnull, "w") as null:
        return subprocess.call(list(command), stdout=null, stderr=null)


def enable_dns_log():
    """Tell dnsmasq to log the client queries to DNS_LOG."""
    try:
        os.unlink(DNS_LOG)                           # dnsmasq recreates it as its own user
    except OSError:
        pass
    run("uci", "set", "dhcp.@dnsmasq[0].logqueries=1")
    run("uci", "set", "dhcp.@dnsmasq[0].logfacility=" + DNS_LOG)
    run("uci", "commit", "dhcp")
    run("/etc/init.d/dnsmasq", "restart")


def disable_dns_log():
    run("uci", "-q", "delete", "dhcp.@dnsmasq[0].logqueries")
    run("uci", "-q", "delete", "dhcp.@dnsmasq[0].logfacility")
    run("uci", "commit", "dhcp")
    run("/etc/init.d/dnsmasq", "restart")
    try:
        os.unlink(DNS_LOG)
    except OSError:
        pass


def read(path):
    try:
        with open(path, "rb") as source:
            return to_text(source.read())
    except IOError:
        return ""


def uptime():
    """A clock that does not jump when the login page sets the time."""
    return float(read("/proc/uptime").split()[0])


def write_state(state):
    with open(STATE + ".new", "w") as target:
        json.dump(state, target)
    os.rename(STATE + ".new", STATE)


def collect():
    seen = {}
    for interface, ssid in parse_interfaces(output(["iw", "dev"])).items():
        stations = parse_stations(output(["iw", "dev", interface, "station", "dump"]))
        for mac, item in stations.items():
            seen[(interface, mac)] = (ssid, item)
    leases, arp = parse_leases(read("/tmp/dhcp.leases")), parse_arp(read("/proc/net/arp"))
    names = dict((mac, leases.get(mac, (arp.get(mac, ""), ""))) for mac in set(leases) | set(arp))
    return seen, names


def main():
    os.umask(0o077)
    if not os.path.isdir(FOLDER):
        os.mkdir(FOLDER)
    sessions, dns, flags = Sessions(), DnsLog(), {"stop": False, "clear": False}
    signal.signal(signal.SIGTERM, lambda *_: flags.update(stop=True))
    signal.signal(signal.SIGHUP, lambda *_: flags.update(clear=True))
    enable_dns_log()
    try:
        while not flags["stop"]:
            error = None
            try:
                if flags["clear"]:
                    flags["clear"] = False
                    sessions.clear()
                seen, names = collect()
                sessions.update(uptime(), seen, names)
                for ip, domain in dns.read():
                    sessions.record_site(ip, domain)
            except (OSError, IOError, ValueError) as problem:
                if flags["stop"] or getattr(problem, "errno", None) == 4:   # a signal arrived
                    continue
                error = str(problem)
            write_state(sessions.state(uptime(), error))
            for _ in range(INTERVAL * 4):
                if flags["stop"] or flags["clear"]:
                    break
                time.sleep(0.25)
    finally:
        disable_dns_log()


if __name__ == "__main__":
    main()
