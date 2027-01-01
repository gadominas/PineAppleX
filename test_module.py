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
        self.monitor.configure({"bssids": [AP.upper()], "threshold": 10})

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


if __name__ == "__main__":
    unittest.main()
