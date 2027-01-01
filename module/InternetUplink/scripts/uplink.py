#!/usr/bin/env python
"""Connect the Pineapple to a Wi-Fi network (Python 2.7).

  uplink.py scan         print the networks as JSON
  uplink.py connect      connect with the data in request.json
  uplink.py disconnect   remove the connection
  uplink.py suspend      pause the connection, but keep its settings (see guard.sh)
  uplink.py reconnect    start a paused connection again
  uplink.py check        test the internet connection

If a connection fails, the earlier configuration is restored.
"""
import codecs
import json
import os
import re
import socket
import subprocess
import sys
import time

FOLDER = "/tmp/wifiuplink"
REQUEST, STATE = os.path.join(FOLDER, "request.json"), os.path.join(FOLDER, "state.json")
RADIO, INTERFACE = "radio0", "wlan0-sta"
SUPPLICANT = "/var/run/wpa_supplicant/" + INTERFACE
# Without a fixed name, the system gives this access point the name of the next
# one when a client interface exists, and then no access point starts.
FIRST_AP = "wireless.@wifi-iface[0]"
CONNECT_TIME, ADDRESS_TIME = 40, 20
TEST_HOST = "connectivitycheck.gstatic.com"
CRONTAB = "/etc/crontabs/root"
GUARD = "* * * * * /bin/sh /pineapple/modules/InternetUplink/scripts/guard.sh\n"


def to_text(data):
    """The Python of the Pineapple has no codec for bytes.decode()."""
    return codecs.utf_8_decode(data, "replace", True)[0]


def to_bytes(text):
    return codecs.utf_8_encode(text)[0]


# ------------------------------------------------------- functions without I/O

def encryption_of(text):
    """Change the iwinfo description to a UCI value, or None if not supported."""
    if text == "none":
        return "none"
    if "PSK" not in text or "WEP" in text:
        return None
    if "WPA/WPA2" in text:
        return "psk-mixed"
    return "psk" if text.startswith("WPA PSK") else "psk2"


def parse_scan(text):
    """Return the strongest access point of each network."""
    best = {}
    for cell in re.split(r"(?m)^Cell \d+ - ", text)[1:]:
        ssid = re.search(r'ESSID: "(.*)"\s*$', cell, re.M)
        channel = re.search(r"Channel: (\d+)", cell)
        level = re.search(r"Signal: (-?\d+) dBm", cell)
        security = re.search(r"Encryption: (.*?)\s*$", cell, re.M)
        if not (ssid and ssid.group(1) and channel and level and security):
            continue
        item = {"ssid": ssid.group(1), "channel": int(channel.group(1)),
                "signal": int(level.group(1)), "security": security.group(1),
                "encryption": encryption_of(security.group(1))}
        key = (item["ssid"], item["encryption"])
        if key not in best or item["signal"] > best[key]["signal"]:
            best[key] = item
    return sorted(best.values(), key=lambda item: -item["signal"])


def validate(request):
    """Return an error message, or None if the request is correct."""
    ssid, key = request.get("ssid"), request.get("key")
    text = type(u"")
    if not isinstance(ssid, text) or not 1 <= len(to_bytes(ssid)) <= 32:
        return "The network name is not valid"
    if request.get("encryption") not in ("none", "psk", "psk2", "psk-mixed"):
        return "This type of security is not supported"
    if request.get("channel") not in range(1, 15):
        return "The channel is not valid"
    if request["encryption"] != "none":
        if not isinstance(key, text) or not (8 <= len(to_bytes(key)) <= 63
                                             or re.match(r"^[0-9a-fA-F]{64}$", key)):
            return "The password must have 8 to 63 characters"
    if re.search(u"[\x00-\x1f\x7f]", ssid + (key or u"")):
        return "Control characters are not permitted"
    return None


def connect_settings(request, old_channel):
    """Return the UCI settings for the connection."""
    settings = [
        ("wireless.uplink", "wifi-iface"), ("wireless.uplink.device", RADIO),
        ("wireless.uplink.ifname", INTERFACE), ("wireless.uplink.mode", "sta"),
        ("wireless.uplink.network", "wwan"), ("wireless.uplink.ssid", request["ssid"]),
        ("wireless.uplink.encryption", request["encryption"]),
        ("wireless.uplink.old_channel", old_channel),
        # One radio can use only one channel, so the access point must follow.
        ("wireless.%s.channel" % RADIO, str(request["channel"])),
        # The default route to the USB computer must not replace the new route.
        ("network.lan.metric", "50"),
        ("firewall.uplink_admin", "rule"),
        ("firewall.uplink_admin.name", "Block-Admin-From-Uplink"),
        ("firewall.uplink_admin.src", "wwan"), ("firewall.uplink_admin.proto", "tcp"),
        ("firewall.uplink_admin.dest_port", "22 80 443 1471"),
        ("firewall.uplink_admin.target", "REJECT"),
    ]
    if request["encryption"] != "none":
        settings.append(("wireless.uplink.key", request["key"]))
    return settings


def failure_reason(log, events, associated):
    """log: system log. events: messages of the Wi-Fi client (wpa_supplicant)."""
    if "HOSTAPD_START_FAILED" in log or "WPA_SUPPLICANT_FAILED" in log or not events:
        return "The Wi-Fi of the Pineapple did not start. This is not a password problem"
    if associated:
        return "Connected to the network, but it gave no IP address"
    if "WRONG_KEY" in events:
        return "The password is not correct"
    if "ASSOC-REJECT" in events or "AUTH-REJECT" in events:
        return "The network refused the connection. It can have a list of permitted devices"
    if "Trying to" in events:
        return "The network was found, but the connection was not completed. The signal can be too weak"
    return "The network was not found. It can be too far away"


# ------------------------------------------------------------------- system

def run(*command):
    """Return (exit code, output). The arguments do not go through a shell."""
    with open(os.devnull, "r+") as null:
        process = subprocess.Popen([to_bytes(u"" + c) for c in command],
                                   stdin=null, stdout=subprocess.PIPE, stderr=null)
        output = process.communicate()[0]
    return process.returncode, to_text(output)


def uci_get(name):
    code, value = run("uci", "-q", "get", name)
    return value.rstrip("\n") if code == 0 else None


def apply_changes():
    for name in ("wireless", "network", "firewall"):
        run("uci", "commit", name)
    run("wifi", "reload")
    run("/etc/init.d/firewall", "reload")


def write_state(phase, message="", ssid="", internet=None):
    with open(STATE + ".new", "w") as target:
        json.dump({"phase": phase, "message": message, "ssid": ssid, "internet": internet}, target)
    os.rename(STATE + ".new", STATE)


def set_guard(enabled):
    """Add the check to cron, or remove it. Other cron lines do not change."""
    lines = []
    if os.path.exists(CRONTAB):
        with open(CRONTAB) as source:
            lines = source.readlines()
    wanted = [line for line in lines if line != GUARD] + ([GUARD] if enabled else [])
    if wanted != lines:
        with open(CRONTAB, "w") as target:
            target.writelines(wanted)
        run("/etc/init.d/cron", "restart")


def remove_uplink(keep_settings=False):
    """Restore the earlier configuration."""
    channel = uci_get("wireless.uplink.old_channel")
    if channel:
        run("uci", "set", "wireless.%s.channel=%s" % (RADIO, channel))
    if uci_get("wireless.uplink.named_ap"):
        run("uci", "-q", "delete", FIRST_AP + ".ifname")
        run("uci", "-q", "delete", "wireless.uplink.named_ap")
    if keep_settings:
        run("uci", "set", "wireless.uplink.disabled=1")
    else:
        run("uci", "-q", "delete", "wireless.uplink")
    for name in ("network.lan.metric", "firewall.uplink_admin"):
        run("uci", "-q", "delete", name)
    apply_changes()
    set_guard(False)


class Supplicant(object):
    """Read the messages of wpa_supplicant from its control socket."""

    def __init__(self):
        self.socket, self.events, self.complete = None, "", False
        self.path = os.path.join(FOLDER, "control")

    def poll(self):
        """Return True if the connection, with the password check, is complete."""
        try:
            if self.socket is None:
                if not os.path.exists(SUPPLICANT):
                    return False
                self.close()
                self.socket = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
                self.socket.bind(self.path)
                self.socket.connect(SUPPLICANT)
                self.socket.setblocking(False)
                self.socket.send(b"ATTACH")
            self.socket.send(b"STATUS")
            time.sleep(0.2)
            while True:
                text = to_text(self.socket.recv(4096))
                if "wpa_state=" in text:
                    self.complete = "wpa_state=COMPLETED" in text
                self.events += text + "\n"
        except socket.error as problem:
            if problem.errno not in (11, 35):        # 11 and 35: no more messages
                self.close()                         # the program restarted
        return self.complete

    def finished(self):
        """A wrong password stops the attempt early, but only if it occurs twice."""
        return self.poll() or self.events.count("WRONG_KEY") >= 2

    def close(self):
        if self.socket is not None:
            self.socket.close()
            self.socket = None
        if os.path.exists(self.path):
            os.unlink(self.path)


def has_address():
    try:
        status = json.loads(run("ubus", "call", "network.interface.wwan", "status")[1])
    except ValueError:
        return False
    return bool(status.get("up") and status.get("ipv4-address"))


def wait_for(test, seconds):
    for _ in range(seconds):
        if test():
            return True
        time.sleep(1)
    return False


def check_internet():
    """Return yes, portal (the network shows a login page) or no."""
    for _ in range(3):
        connection = None
        try:
            connection = socket.create_connection((TEST_HOST, 80), 5)
            connection.sendall(to_bytes(u"GET /generate_204 HTTP/1.0\r\nHost: " + TEST_HOST + "\r\n\r\n"))
            reply = connection.recv(64)
            if reply:
                return "yes" if b" 204" in reply[:16] else "portal"
        except (socket.error, socket.timeout):
            time.sleep(2)
        finally:
            if connection is not None:
                connection.close()
    return "no"


def read_request():
    try:
        with open(REQUEST, "rb") as source:
            return json.loads(to_text(source.read()))
    finally:
        os.unlink(REQUEST)                       # it contains the password


def reconnect():
    request = dict((name, uci_get("wireless.uplink." + name)) for name in ("ssid", "encryption", "key"))
    # The access point can use a different channel now, so search for it.
    for network in parse_scan(run("iwinfo", "wlan0", "scan")[1]):
        if (network["ssid"], network["encryption"]) == (request["ssid"], request["encryption"]):
            request["channel"] = network["channel"]
            connect(request, keep_settings=True)
            return
    write_state("failed", "The network was not found", request["ssid"] or "")


def connect(request, keep_settings=False):
    error = validate(request)
    if error:
        write_state("failed", error)
        return
    ssid = request["ssid"]
    write_state("connecting", ssid=ssid)
    old_channel = (uci_get("wireless.uplink.old_channel")
                   or uci_get("wireless.%s.channel" % RADIO) or "11")
    marker = "uplink-start-%d-%d" % (os.getpid(), int(time.time()))
    run("logger", "-t", "wifiuplink", marker)
    associated, supplicant = False, Supplicant()
    name_ap = uci_get("wireless.uplink.named_ap") or uci_get(FIRST_AP + ".ifname") is None
    try:
        run("uci", "-q", "delete", "wireless.uplink")
        for name, value in connect_settings(request, old_channel):
            if run("uci", "set", u"%s=%s" % (name, value))[0]:
                raise RuntimeError("The setting %s was not accepted" % name)
        if name_ap:
            run("uci", "set", FIRST_AP + ".ifname=wlan0")
            run("uci", "set", "wireless.uplink.named_ap=1")
        apply_changes()
        wait_for(supplicant.finished, CONNECT_TIME)
        associated = supplicant.complete
        if not associated or not wait_for(has_address, ADDRESS_TIME):
            log = run("logread")[1].split(marker)[-1]
            raise RuntimeError(failure_reason(log, supplicant.events, associated))
    except Exception as problem:
        write_state("restoring", ssid=ssid)
        remove_uplink(keep_settings)
        write_state("failed", str(problem), ssid)
        return
    finally:
        supplicant.close()
    set_guard(True)
    write_state("connected", ssid=ssid, internet=check_internet())


def main():
    os.umask(0o077)
    if not os.path.isdir(FOLDER):
        os.mkdir(FOLDER)
    command = sys.argv[1] if len(sys.argv) == 2 else ""
    if command == "scan":
        print(json.dumps(parse_scan(run("iwinfo", "wlan0", "scan")[1])))
    elif command == "connect":
        connect(read_request())
    elif command == "reconnect":
        reconnect()
    elif command == "suspend":
        ssid = uci_get("wireless.uplink.ssid") or ""
        write_state("restoring", ssid=ssid)
        remove_uplink(keep_settings=True)
        write_state("failed", "The connection was lost for some minutes", ssid)
    elif command == "disconnect":
        write_state("disconnecting")
        remove_uplink()
        write_state("idle")
    elif command == "check":
        write_state("connected", ssid=uci_get("wireless.uplink.ssid") or "", internet=check_internet())
    else:
        sys.exit("use: scan, connect, reconnect, suspend, disconnect or check")


if __name__ == "__main__":
    main()
