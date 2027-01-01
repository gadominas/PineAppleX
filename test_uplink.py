"""Offline tests for the Internet Uplink module."""
import importlib.util
import pathlib
import unittest

PATH = pathlib.Path(__file__).parent / "module/InternetUplink/scripts/uplink.py"
spec = importlib.util.spec_from_file_location("uplink", PATH)
uplink = importlib.util.module_from_spec(spec)
spec.loader.exec_module(uplink)

CELL = """Cell %02d - Address: 02:00:00:00:00:%02d
          ESSID: %s
          Mode: Master  Channel: %d
          Signal: %d dBm  Quality: 22/70
          Encryption: %s

"""


def request(**changes):
    return dict({"ssid": "Home", "key": "correct horse", "encryption": "psk2", "channel": 6}, **changes)


class UplinkTests(unittest.TestCase):
    def test_scan(self):
        text = (CELL % (1, 1, '"Home"', 1, -80, "WPA2 PSK (CCMP)")
                + CELL % (2, 2, '"Home"', 6, -50, "WPA2 PSK (CCMP)")
                + CELL % (3, 3, 'unknown', 6, -40, "WPA2 PSK (CCMP)")
                + CELL % (4, 4, '"a "b" c"', 11, -60, "none"))
        found = [(n["ssid"], n["channel"], n["encryption"]) for n in uplink.parse_scan(text)]
        self.assertEqual(found, [("Home", 6, "psk2"), ('a "b" c', 11, "none")])
        self.assertEqual(uplink.parse_scan("No scan results\n"), [])

    def test_security_types(self):
        for text, expected in (("none", "none"), ("WPA PSK (TKIP)", "psk"), ("WPA2 PSK (CCMP)", "psk2"),
                               ("mixed WPA/WPA2 PSK (TKIP, CCMP)", "psk-mixed"),
                               ("mixed WPA2/WPA3 PSK/SAE (CCMP)", "psk2"), ("WPA3 SAE (CCMP)", None),
                               ("WPA2 802.1X (CCMP)", None), ("WEP Open/Shared (WEP-40)", None)):
            self.assertEqual(uplink.encryption_of(text), expected, text)

    def test_validation(self):
        good = [request(), request(key="a" * 63), request(key="f" * 64), request(encryption="none", key=None)]
        bad = [request(ssid=""), request(ssid="a" * 33), request(ssid="\u00e9" * 17), request(ssid=None),
               request(key="short"), request(key="g" * 64), request(key=None), request(key="a\nb" * 5),
               request(ssid="a\nb"), request(encryption="wep"), request(encryption=None),
               request(channel=36), request(channel="6"), {}]
        for item in good:
            self.assertIsNone(uplink.validate(item), item)
        for item in bad:
            self.assertIsNotNone(uplink.validate(item), item)

    def test_settings(self):
        settings = dict(uplink.connect_settings(request(), "11"))
        self.assertEqual(settings["wireless.radio0.channel"], "6")
        self.assertEqual(settings["wireless.uplink.old_channel"], "11")
        self.assertEqual(settings["wireless.uplink.key"], "correct horse")
        open_network = dict(uplink.connect_settings(request(encryption="none"), "11"))
        self.assertNotIn("wireless.uplink.key", open_network)

    def test_failure_reasons(self):
        for log, events, associated, expected in (
                ("HOSTAPD_START_FAILED", "", False, "not a password problem"),
                ("", "", False, "not a password problem"),
                ("", "reason=WRONG_KEY", False, "password is not correct"),
                ("", "CTRL-EVENT-CONNECTED", True, "no IP address"),
                ("", "CTRL-EVENT-ASSOC-REJECT", False, "refused"),
                ("", "Trying to associate", False, "not completed"),
                ("", "CTRL-EVENT-NETWORK-NOT-FOUND", False, "not found")):
            self.assertIn(expected, uplink.failure_reason(log, events, associated))


if __name__ == "__main__":
    unittest.main()
