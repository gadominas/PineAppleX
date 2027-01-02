"""Offline tests. The frames exist only in memory: nothing is transmitted."""
import io
import json
import os
import struct
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

import deauth_monitor as dm

AP = "02:00:00:00:00:01"
CLIENT = "02:00:00:00:00:02"
OTHER = "02:00:00:00:00:99"


def raw(address):
    return bytes.fromhex(address.replace(":", ""))


def radiotap(flags=0, signal=-40):
    # Present: TSFT, flags, rate, channel, antenna signal
    fields = struct.pack("<QBBHHb", 1, flags, 2, 2462, 0xA0, signal)
    return struct.pack("<BBHI", 0, 0, 8 + len(fields), 0b101111) + fields


def deauth(src=AP, dst=CLIENT, bssid=AP, reason=7, subtype=12, fc1=0, **tap):
    header = bytes([subtype << 4, fc1, 0, 0]) + raw(dst) + raw(src) + raw(bssid) + b"\0\0"
    return radiotap(**tap) + header + struct.pack("<H", reason)


def rsn(capabilities):
    suite = b"\x00\x0f\xac\x04"
    body = b"\x01\0" + suite + b"\x01\0" + suite + b"\x01\0" + suite
    return body + struct.pack("<H", capabilities)


def beacon(bssid=AP, ssid=b"lab", capabilities=0):
    header = bytes([0x80, 0, 0, 0]) + raw(dm.BROADCAST) + raw(bssid) + raw(bssid) + b"\0\0"
    security = rsn(capabilities)
    tags = (bytes([0, len(ssid)]) + ssid + b"\x03\x01\x0b"
            + bytes([48, len(security)]) + security)
    return radiotap() + header + b"\0" * 12 + tags


def probe_req(client=CLIENT, ssid=b"lab", **tap):
    header = bytes([0x40, 0, 0, 0]) + raw(dm.BROADCAST) + raw(client) + raw(dm.BROADCAST) + b"\0\0"
    return radiotap(**tap) + header + bytes([0, len(ssid)]) + ssid


def assoc_req(client=CLIENT, bssid=AP, ssid=b"lab", **tap):
    header = bytes([0x00, 0, 0, 0]) + raw(bssid) + raw(client) + raw(bssid) + b"\0\0"
    body = struct.pack("<HH", 0x0004, 1) + bytes([0, len(ssid)]) + ssid
    return radiotap(**tap) + header + body


def auth(client=CLIENT, bssid=AP, **tap):
    header = bytes([0xB0, 0, 0, 0]) + raw(client) + raw(client) + raw(bssid) + b"\0\0"
    return radiotap(**tap) + header + struct.pack("<HH", 0, 1)


def data_frame(dst=AP, src=CLIENT, bssid=AP, subtype=0x08, **tap):
    header = bytes([subtype, 0, 0, 0]) + raw(dst) + raw(src) + raw(bssid) + b"\0\0"
    return radiotap(**tap) + header + b"\xaa\xaa\x03\x00\x00\x00\x08\x00" + b"payload" * 4


def pcap(packets, order=">"):
    data = struct.pack(order + "IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 512, 127)
    for when, packet in packets:
        data += struct.pack(order + "IIII", int(when), 0, len(packet), len(packet)) + packet
    return data


class ParseTests(unittest.TestCase):
    def test_deauth_fields(self):
        frame = dm.parse_frame(deauth(signal=-61))
        self.assertEqual((frame.kind, frame.src, frame.dst, frame.bssid),
                         ("deauth", AP, CLIENT, AP))
        self.assertEqual((frame.reason, frame.signal, frame.channel), (7, -61, 11))

    def test_disassoc(self):
        self.assertEqual(dm.parse_frame(deauth(subtype=10)).kind, "disassoc")

    def test_beacon_and_pmf(self):
        for capabilities, expected in ((0, "none"), (0x80, "capable"), (0xC0, "required")):
            frame = dm.parse_frame(beacon(capabilities=capabilities))
            self.assertEqual((frame.ssid, frame.channel, frame.pmf), ("lab", 11, expected))

    def test_checksum_flags(self):
        self.assertIsNone(dm.parse_frame(deauth(flags=0x40)))
        self.assertEqual(dm.parse_frame(deauth(flags=0x10) + b"abcd").reason, 7)

    def test_protected_reason_is_not_read(self):
        self.assertIsNone(dm.parse_frame(deauth(fc1=0x40)).reason)

    def test_truncated_packets_do_not_crash(self):
        for packet in (deauth(), beacon(capabilities=0x80)):
            for size in range(len(packet)):
                dm.parse_frame(packet[:size])

    def test_damaged_bssid_is_ignored(self):
        for address in ("00:00:00:00:00:00", dm.BROADCAST):
            self.assertIsNone(dm.parse_frame(beacon(bssid=address)))

    def test_warning_when_nothing_is_received(self):
        for received, expected in ((0, True), (1, False)):
            output = io.StringIO()
            with redirect_stderr(output):
                dm.warn_if_deaf(received)
            self.assertEqual("warning" in output.getvalue(), expected)

    def test_both_byte_orders(self):
        for order in "<>":
            packets = list(dm.read_pcap(io.BytesIO(pcap([(5, b"abc")], order))))
            self.assertEqual(packets, [(5.0, b"abc")])

    def test_bad_capture(self):
        for data in (b"", b"x" * 24):
            with self.assertRaises(ValueError):
                list(dm.read_pcap(io.BytesIO(data)))


class DetectorTests(unittest.TestCase):
    def feed(self, detector, packets):
        events = []
        for when, packet in packets:
            events += detector.process(when, dm.parse_frame(packet))
        return events

    def alerts(self, packets, **options):
        detector = dm.Detector([AP], **options)
        return [e for e in self.feed(detector, packets) if e["event"] == "alert"]

    def test_burst_causes_one_alert(self):
        packets = [(0, beacon(capabilities=0x80))]
        packets += [(1 + i / 10, deauth(dst=dm.BROADCAST)) for i in range(50)]
        alerts = self.alerts(packets)
        self.assertEqual(len(alerts), 1)
        self.assertTrue(alerts[0]["broadcast"])
        self.assertEqual((alerts[0]["ssid"], alerts[0]["pmf"]), ("lab", "capable"))

    def test_slow_frames_cause_no_alert(self):
        self.assertEqual(self.alerts([(i * 5, deauth()) for i in range(50)]), [])

    def test_new_alert_after_cooldown(self):
        packets = [(i, deauth()) for i in range(45)]
        self.assertEqual(len(self.alerts(packets)), 2)

    def test_retries_and_protected_frames_are_logged_only(self):
        for fc1 in (0x08, 0x40):
            detector = dm.Detector([AP], threshold=2)
            events = self.feed(detector, [(0, deauth(fc1=fc1))] * 5)
            self.assertEqual([e["event"] for e in events], ["deauth"] * 5)

    def test_other_networks_are_ignored(self):
        detector = dm.Detector([AP], threshold=1)
        self.assertEqual(self.feed(detector, [(0, deauth(src=OTHER, bssid=OTHER))]), [])

    def test_client_is_found_in_both_directions(self):
        detector = dm.Detector([AP])
        events = self.feed(detector, [(0, deauth()), (0, deauth(src=CLIENT, dst=AP))])
        self.assertEqual([e["client"] for e in events], [CLIENT, CLIENT])

    def test_client_frames_are_not_events(self):
        detector = dm.Detector([AP], threshold=1)
        events = self.feed(detector, [(0, probe_req()), (0, assoc_req()),
                                      (0, auth()), (0, data_frame())])
        self.assertEqual(events, [])


class ClientFrameTests(unittest.TestCase):
    def test_probe_request(self):
        frame = dm.parse_frame(probe_req(client=CLIENT, ssid=b"lab", signal=-50))
        self.assertEqual((frame.kind, frame.src, frame.ssid, frame.signal),
                         ("probe", CLIENT, "lab", -50))
        self.assertEqual(frame.bssid, dm.BROADCAST)   # a probe names no access point

    def test_assoc_request(self):
        frame = dm.parse_frame(assoc_req(client=CLIENT, bssid=AP, ssid=b"lab"))
        self.assertEqual((frame.kind, frame.src, frame.bssid, frame.ssid),
                         ("assoc", CLIENT, AP, "lab"))

    def test_auth_request(self):
        frame = dm.parse_frame(auth())
        self.assertEqual((frame.kind, frame.src, frame.bssid), ("auth", CLIENT, AP))

    def test_data_frame(self):
        frame = dm.parse_frame(data_frame(dst=AP, src=CLIENT, bssid=AP, signal=-40))
        self.assertEqual((frame.kind, frame.dst, frame.src, frame.bssid, frame.signal),
                         ("data", AP, CLIENT, AP, -40))

    def test_qos_data_frame(self):
        self.assertEqual(dm.parse_frame(data_frame(subtype=0x88)).kind, "data")

    def test_control_frame_is_ignored(self):
        packet = radiotap() + bytes([0xD4, 0, 0, 0]) + raw(CLIENT) * 3 + b"\0\0"
        self.assertIsNone(dm.parse_frame(packet))

    def test_truncated_client_frames_do_not_crash(self):
        for packet in (probe_req(), assoc_req(), auth(), data_frame()):
            for size in range(len(packet)):
                dm.parse_frame(packet[:size])


class ClientTrackerTests(unittest.TestCase):
    def tracker(self, packets):
        tracker = dm.ClientTracker()
        for when, packet in packets:
            tracker.process(when, dm.parse_frame(packet))
        return tracker

    def test_probe_names_a_client_with_its_ssid(self):
        tracker = self.tracker([(0, probe_req(client=CLIENT, ssid=b"lab"))])
        entry = tracker.clients[CLIENT]
        self.assertEqual((entry["kind"], entry["ssid"], entry["frames"]),
                         ("probe", "lab", 1))
        self.assertNotIn("bssid", entry)

    def test_data_frame_in_both_directions(self):
        tracker = self.tracker([(0, beacon()), (1, data_frame(dst=AP, src=CLIENT)),
                                (2, data_frame(dst=CLIENT, src=AP))])
        entry = tracker.clients[CLIENT]
        self.assertTrue(entry["associated"])
        self.assertEqual((entry["frames"], entry["bssid"]), (2, AP))

    def test_data_between_two_access_points_is_skipped(self):
        tracker = self.tracker([(0, beacon()), (1, beacon(bssid=OTHER)),
                                (2, data_frame(dst=AP, src=OTHER, bssid=OTHER))])
        self.assertEqual(tracker.clients, {})

    def test_broadcast_is_not_a_client(self):
        tracker = self.tracker([(0, data_frame(dst=dm.BROADCAST, src=CLIENT))])
        self.assertEqual(tracker.clients, {})

    def test_multicast_groups_are_not_clients(self):
        tracker = self.tracker([(0, beacon()),
                                (1, data_frame(dst="01:00:5e:7f:ff:fa", src=AP)),
                                (2, data_frame(dst=AP, src="01:00:5e:7f:ff:fb"))])
        self.assertEqual(tracker.clients, {})


class RunClientsTests(unittest.TestCase):
    def test_clients_are_listed_newest_first(self):
        packets = [(0, beacon()), (1, probe_req(client=CLIENT, ssid=b"lab")),
                   (2, data_frame(dst=AP, src=CLIENT)),
                   (3, probe_req(client=OTHER, ssid=b"guest"))]
        output = io.StringIO()
        with redirect_stdout(output):
            dm.run_clients(iter(packets), channel=6)
        text = output.getvalue()
        self.assertIn("listening on channel 6", text)
        self.assertIn(CLIENT, text)
        self.assertIn(OTHER, text)
        self.assertIn("2 clients, 1 access points", text)
        self.assertLess(text.index(OTHER), text.index(CLIENT))

    def test_parser_accepts_clients(self):
        args = dm.build_parser().parse_args(["clients", "--seconds", "5"])
        self.assertEqual((args.command, args.seconds), ("clients", 5.0))


class ReplayTests(unittest.TestCase):
    def test_replay_writes_private_log(self):
        with tempfile.TemporaryDirectory() as folder:
            source, log = os.path.join(folder, "a.pcap"), os.path.join(folder, "a.jsonl")
            with open(source, "wb") as stream:
                stream.write(pcap([(0, beacon(ssid=b"a\x1b[2J"))] + [(1, deauth())] * 10))
            output = io.StringIO()
            with redirect_stdout(output), redirect_stderr(output):
                status = dm.main(["replay", source, "--bssid", AP.upper(), "--log", log])
            with open(log, encoding="utf-8") as stream:
                events = [json.loads(line)["event"] for line in stream]
            self.assertEqual(status, 0)
            self.assertEqual(events, ["deauth"] * 10 + ["alert"])
            self.assertEqual(os.stat(log).st_mode & 0o777, 0o600)
            self.assertNotIn("\x1b", output.getvalue())


class ChannelTests(unittest.TestCase):
    def test_remote_script_moves_the_radio(self):
        script = dm.remote_script("phy0", 6)
        self.assertIn("iw dev wlan0 set channel 6", script)
        self.assertIn("interface add dmon0", script)

    def test_remote_script_without_a_channel(self):
        self.assertNotIn("set channel", dm.remote_script("phy0"))

    def test_each_command_has_its_own_filter(self):
        self.assertEqual(dm.filter_for("scan"), dm.SCAN_FILTER)
        self.assertEqual(dm.filter_for("clients"), dm.CLIENTS_FILTER)
        self.assertEqual(dm.filter_for("watch"), dm.WATCH_FILTER)
        self.assertIn("type data", dm.CLIENTS_FILTER)
        self.assertNotIn("type data", dm.WATCH_FILTER)
        self.assertIn("type data", dm.remote_script("phy0"))
        self.assertIn("type mgt subtype beacon",
                      dm.remote_script("phy0", None, dm.SCAN_FILTER))

    def test_parser_accepts_a_channel(self):
        args = dm.build_parser().parse_args(["watch", "--bssid", AP, "--channel", "6"])
        self.assertEqual(args.channel, 6)

    def test_parser_rejects_a_bad_channel(self):
        for value in ("0", "15"):
            with self.assertRaises(SystemExit):
                with redirect_stderr(io.StringIO()):
                    dm.build_parser().parse_args(["watch", "--bssid", AP, "--channel", value])

    def test_summary_shows_the_channel(self):
        detector = dm.Detector([AP])
        packets = [(0, beacon()), (1, deauth())]
        output = io.StringIO()
        with tempfile.TemporaryDirectory() as folder:
            log = os.path.join(folder, "log.jsonl")
            with redirect_stdout(output):
                dm.run_monitor(iter(packets), detector, log, channel=6)
        self.assertIn("monitor restarted on channel 6", output.getvalue())
        self.assertIn("1 deauth", output.getvalue())
        self.assertIn("on channel 6", output.getvalue())


if __name__ == "__main__":
    unittest.main()
