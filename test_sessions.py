"""Offline tests for the WiFi Sessions module."""
import importlib.util
import json
import pathlib
import unittest

PATH = pathlib.Path(__file__).parent / "module/WifiSessions/scripts/collector.py"
spec = importlib.util.spec_from_file_location("collector", PATH)
collector = importlib.util.module_from_spec(spec)
spec.loader.exec_module(collector)

MAC = "02:00:00:00:00:02"
KEY = ("wlan0", MAC)
IW_DEV = """phy#0
\tInterface wlan0-1
\t\taddr 02:c0:00:00:00:01
\t\tssid my lab
\t\ttype AP
\tInterface wlan0
\t\ttype AP
\tInterface wlan1
\t\tssid other
\t\ttype managed
"""
DUMP = """Station 02:00:00:00:00:02 (on wlan0)
\tinactive time:\t2500 ms
\trx bytes:\t1000
\trx packets:\t10
\ttx bytes:\t5000000000
\ttx failed:\t0
\tsignal:  \t-41 [-41] dBm
\tsignal avg:\t-60 [-60] dBm
\ttx bitrate:\t65.0 MBit/s MCS 7
\tconnected time:\t90 seconds
"""


def item(connected, up=0, down=0):
    return {KEY: ("lab", {"up": up, "down": down, "signal": -40,
                          "connected": connected, "idle_ms": 0})}


class ParseTests(unittest.TestCase):
    def test_interfaces(self):
        self.assertEqual(collector.parse_interfaces(IW_DEV), {"wlan0-1": "my lab", "wlan0": ""})

    def test_special_characters_in_ssid(self):
        text = "Interface wlan0\n\tssid Wi\\xe2\\x80\\x91Fi \\x5c\n\ttype AP\n"
        self.assertEqual(collector.parse_interfaces(text), {"wlan0": "Wi\u2011Fi \\"})

    def test_stations(self):
        self.assertEqual(collector.parse_stations(DUMP), {MAC: {
            "up": 1000, "down": 5000000000, "signal": -41, "connected": 90, "idle_ms": 2500}})
        self.assertEqual(collector.parse_stations(""), {})

    def test_names(self):
        leases = "1 %s 172.16.42.10 phone *\n2 02:00:00:00:00:03 172.16.42.11 * *\nbad\n" % MAC
        self.assertEqual(collector.parse_leases(leases), {
            MAC: ("172.16.42.10", "phone"), "02:00:00:00:00:03": ("172.16.42.11", "")})
        arp = "IP address HW type Flags HW address\n172.16.42.10 0x1 0x2 %s * br-lan\n" % MAC
        self.assertEqual(collector.parse_arp(arp), {MAC: "172.16.42.10"})


class SessionTests(unittest.TestCase):
    def setUp(self):
        self.sessions = collector.Sessions()

    def state(self, now):
        return json.loads(json.dumps(self.sessions.state(now)))

    def test_time_and_rates(self):
        self.sessions.update(1000, item(600, 100, 1000), {MAC: ("172.16.42.10", "phone")})
        first = self.state(1000)["active"][0]
        self.assertEqual((first["seconds"], first["down_rate"], first["host"]), (600, 0, "phone"))
        self.sessions.update(1010, item(610, 200, 6000), {})
        second = self.state(1010)["active"][0]
        self.assertEqual((second["seconds"], second["up_rate"], second["down_rate"]), (610, 10, 500))
        self.assertEqual(second["host"], "phone")

    def test_disconnect_keeps_the_totals(self):
        self.sessions.update(100, item(10, 5, 50), {})
        self.sessions.update(103, {}, {})
        state = self.state(200)
        self.assertEqual((state["active"], state["up"], state["down"], state["sessions"]), ([], 5, 50, 1))
        self.assertEqual((state["ended"][0]["seconds"], state["ended"][0]["ended_ago"]), (13, 97))

    def test_fast_reconnect_is_a_new_session(self):
        self.sessions.update(100, item(50, 500, 500), {})
        self.sessions.update(103, item(1, 20, 20), {})
        state = self.state(103)
        self.assertEqual((state["sessions"], len(state["ended"]), state["up"]), (2, 1, 520))
        self.assertEqual(state["active"][0]["seconds"], 1)

    def test_clear_keeps_connected_clients(self):
        self.sessions.update(100, item(50, 500, 500), {})
        self.sessions.update(103, item(1, 20, 20), {})
        self.sessions.clear()
        state = self.state(103)
        self.assertEqual((state["sessions"], state["ended"], state["up"]), (1, [], 20))

    def test_sites_are_recorded_per_client(self):
        self.sessions.update(100, item(10), {MAC: ("172.16.42.10", "phone")})
        for domain in ("a.com", "b.com", "A.com", "c.com", "d.com", "e.com", "f.com"):
            self.sessions.record_site("172.16.42.10", domain)
        # The newest five, each only once, most recent first. The repeat of
        # "a.com" (as "A.com") makes it newer than "b.com", so "b.com" drops.
        self.assertEqual(self.state(100)["active"][0]["sites"],
                         ["f.com", "e.com", "d.com", "c.com", "a.com"])

    def test_sites_skip_noise_and_unknown_clients(self):
        self.sessions.update(100, item(10), {MAC: ("172.16.42.10", "phone")})
        for ip, domain in [("127.0.0.1", "local.test"), ("172.16.42.10", "10.42.16.172.in-addr.arpa"),
                           ("172.16.42.10", "router.lan"), ("172.16.42.10", "noდot"),
                           ("172.16.42.99", "other.com")]:
            self.sessions.record_site(ip, domain)
        self.assertEqual(self.state(100)["active"][0]["sites"], [])

    def test_sites_move_to_ended_session(self):
        self.sessions.update(100, item(10), {MAC: ("172.16.42.10", "phone")})
        self.sessions.record_site("172.16.42.10", "bank.example")
        self.sessions.update(103, {}, {})
        self.assertEqual(self.state(200)["ended"][0]["sites"], ["bank.example"])


class DnsLogTests(unittest.TestCase):
    LINE = "Jan  1 17:39:21 dnsmasq[11754]: 3 172.16.42.10/35868 query[%s] %s from %s\n"

    def test_parse(self):
        import os
        import tempfile
        handle, path = tempfile.mkstemp()
        with os.fdopen(handle, "w") as target:
            target.write(self.LINE % ("A", "example.com", "172.16.42.10"))
            target.write("Jan  1 17:39:21 dnsmasq[1]: 3 127.0.0.1/1 forwarded example.com to 8.8.8.8\n")
            target.write(self.LINE % ("AAAA", "openwrt.org", "172.16.42.11"))
        try:
            log = collector.DnsLog(path)
            self.assertEqual(list(log.read()),
                             [("172.16.42.10", "example.com"), ("172.16.42.11", "openwrt.org")])
            self.assertEqual(list(log.read()), [])          # nothing new
            with open(path, "a") as target:
                target.write(self.LINE % ("A", "late.com", "172.16.42.10"))
            self.assertEqual(list(log.read()), [("172.16.42.10", "late.com")])
        finally:
            os.unlink(path)

    def test_missing_file(self):
        self.assertEqual(list(collector.DnsLog("/tmp/does-not-exist-xyz").read()), [])


if __name__ == "__main__":
    unittest.main()
