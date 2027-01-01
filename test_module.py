"""Offline tests for the module. The frames exist only in memory."""
import importlib.util
import json
import pathlib
import unittest

from test_deauth_monitor import AP, CLIENT, OTHER, beacon, deauth, pcap

PATH = pathlib.Path(__file__).parent / "module/DeauthMonitor/scripts/monitor.py"
spec = importlib.util.spec_from_file_location("monitor", PATH)
monitor = importlib.util.module_from_spec(spec)
spec.loader.exec_module(monitor)


class ModuleTests(unittest.TestCase):
    def setUp(self):
        self.monitor = monitor.Monitor()
        self.monitor.configure({"mode": "watch", "bssid": AP.upper(), "threshold": 10})

    def feed(self, now, packet):
        return self.monitor.process(now, monitor.parse(packet))

    def test_stream_in_small_parts(self):
        data, reader, found = pcap([(1, deauth()), (2, beacon())]), monitor.PcapReader(), []
        for index in range(0, len(data), 7):
            found += reader.feed(data[index:index + 7])
        self.assertEqual(found, [deauth(), beacon()])

    def test_alert_and_state(self):
        self.feed(0, beacon(capabilities=0x80))
        for index in range(30):
            self.feed(1 + index / 10, deauth(signal=-50))
        state = json.loads(json.dumps(self.monitor.state(10)))
        self.assertEqual(state["counts"], {"deauth": 30, "disassoc": 0, "alert": 1})
        alert = state["alerts"][0]
        self.assertEqual((alert["ssid"], alert["pmf"], alert["clients"]), ("lab", "capable", [CLIENT]))
        self.assertEqual(state["aps"][0]["age"], 10)

    def test_slow_retry_protected_and_other_frames_cause_no_alert(self):
        for index in range(30):
            self.feed(index * 5, deauth())
            self.feed(index * 5, deauth(fc1=0x08))
            self.feed(index * 5, deauth(fc1=0x40))
            self.feed(index * 5, deauth(src=OTHER, bssid=OTHER))
        self.assertEqual(self.monitor.counts, {"deauth": 90, "disassoc": 0, "alert": 0})

    def test_truncated_packets_do_not_crash(self):
        for packet in (deauth(), beacon(capabilities=0x80)):
            for size in range(len(packet)):
                monitor.parse(packet[:size])

    def test_old_access_points_are_removed(self):
        self.feed(0, beacon())
        self.assertEqual(self.monitor.state(400)["aps"], [])

    def test_scan_mode_collects_access_points_without_alerts(self):
        scanner = monitor.Monitor()
        scanner.configure({"mode": "scan", "nonce": 1})
        self.assertEqual(scanner.mode, "scan")
        self.assertEqual(scanner.bssids, set())
        scanner.process(0, monitor.parse(beacon()))
        for index in range(30):                      # deauth frames cause no alert while scanning
            scanner.process(1 + index / 10.0, monitor.parse(deauth()))
        state = scanner.state(5)
        self.assertEqual(state["counts"]["alert"], 0)
        self.assertEqual(state["mode"], "scan")
        self.assertEqual(len(state["aps"]), 1)

    def test_configure_reports_a_change_and_clamps_the_threshold(self):
        m = monitor.Monitor()
        self.assertTrue(m.configure({"mode": "watch", "bssid": AP, "threshold": 5}))
        self.assertEqual((m.mode, m.target, m.threshold), ("watch", AP, 5))
        self.assertFalse(m.configure({"mode": "watch", "bssid": AP, "threshold": 5}))
        self.assertTrue(m.configure({"mode": "watch", "bssid": AP, "nonce": 2, "threshold": 9000}))
        self.assertEqual(m.threshold, 1000)          # the threshold is clamped to the range
        self.assertTrue(m.configure({"mode": "watch", "bssid": ""}))
        self.assertEqual(m.mode, "scan")             # a watch with no target falls back to scan

    def test_state_reports_channel_and_mode(self):
        self.monitor.current_channel = 9
        state = json.loads(json.dumps(self.monitor.state(1)))
        self.assertEqual(state["channel"], 9)
        self.assertEqual(state["mode"], "watch")
        self.assertEqual(state["target"], AP)
        self.assertFalse(state["scanning"])          # watch mode is not scanning


if __name__ == "__main__":
    unittest.main()
