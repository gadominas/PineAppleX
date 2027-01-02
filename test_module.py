"""Offline tests for the module. The frames exist only in memory."""
import importlib.util
import json
import os
import pathlib
import struct
import tempfile
import unittest

from test_deauth_monitor import (AP, CLIENT, OTHER, assoc_req, auth, beacon,
                                 data_frame, deauth, pcap, probe_req, raw, radiotap)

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

    def test_scan_with_a_channel_keeps_scan_mode(self):
        m = monitor.Monitor()
        m.configure({"mode": "scan", "channel": 6, "nonce": 1})
        self.assertEqual(m.mode, "scan")
        self.assertEqual(m.wanted_channel, 6)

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


class ClientTrackingTests(unittest.TestCase):
    """The client list: the stations the monitor hears on the air."""

    def setUp(self):
        self.monitor = monitor.Monitor()
        self.monitor.configure({"mode": "watch", "bssid": AP, "threshold": 10})

    def feed(self, now, packet):
        return self.monitor.process(now, monitor.parse(packet))

    def test_probe_request_names_a_client(self):
        self.feed(0, probe_req(client=CLIENT, ssid=b"lab", signal=-50))
        state = json.loads(json.dumps(self.monitor.state(1)))
        client = state["clients"][0]
        self.assertEqual((client["mac"], client["ssid"], client["kind"], client["signal"]),
                         (CLIENT, "lab", "probe", -50))
        self.assertNotIn("bssid", client)             # a probe names no access point
        self.assertEqual(client["age"], 1)

    def test_data_frame_marks_the_client_associated(self):
        self.feed(0, beacon())
        self.feed(1, data_frame(dst=AP, src=CLIENT))
        self.feed(2, data_frame(dst=CLIENT, src=AP))
        state = json.loads(json.dumps(self.monitor.state(3)))
        client = state["clients"][0]
        self.assertTrue(client["associated"])
        self.assertEqual((client["frames"], client["bssid"]), (2, AP))

    def test_assoc_request(self):
        self.feed(0, assoc_req(client=CLIENT, bssid=AP, ssid=b"lab"))
        client = self.monitor.state(1)["clients"][0]
        self.assertEqual((client["mac"], client["bssid"], client["associated"]),
                         (CLIENT, AP, True))

    def test_auth_request(self):
        self.feed(0, auth(client=CLIENT, bssid=AP))
        client = self.monitor.state(1)["clients"][0]
        self.assertEqual((client["mac"], client["kind"]), (CLIENT, "auth"))

    def test_client_frames_cause_no_alerts(self):
        for index in range(30):
            self.feed(index / 10, probe_req())
            self.feed(index / 10, data_frame())
        state = self.monitor.state(5)
        self.assertEqual(state["counts"], {"deauth": 0, "disassoc": 0, "alert": 0})
        self.assertEqual(state["clients"][0]["frames"], 60)

    def test_data_of_another_network_is_ignored(self):
        self.feed(0, beacon())
        self.feed(0, data_frame(dst=OTHER, src=OTHER, bssid=OTHER))
        self.assertEqual(self.monitor.state(1)["clients"], [])

    def test_scan_mode_tracks_clients_of_known_aps(self):
        scanner = monitor.Monitor()
        scanner.configure({"mode": "scan", "nonce": 1})
        scanner.process(0, monitor.parse(beacon()))
        scanner.process(1, monitor.parse(data_frame(dst=AP, src=CLIENT)))
        state = scanner.state(2)
        self.assertEqual(state["clients"][0]["mac"], CLIENT)
        self.assertEqual(state["clients"][0]["bssid"], AP)

    def test_scan_mode_skips_data_of_unknown_aps(self):
        scanner = monitor.Monitor()
        scanner.configure({"mode": "scan", "nonce": 1})
        scanner.process(0, monitor.parse(data_frame(dst=OTHER, src=OTHER, bssid=OTHER)))
        self.assertEqual(scanner.state(1)["clients"], [])

    def test_multicast_groups_are_not_clients(self):
        self.feed(0, beacon())
        self.feed(1, data_frame(dst="01:00:5e:7f:ff:fa", src=AP))
        self.feed(2, data_frame(dst=AP, src="01:00:5e:7f:ff:fb"))
        self.assertEqual(self.monitor.state(3)["clients"], [])

    def test_old_clients_are_removed(self):
        self.feed(0, probe_req())
        self.assertEqual(self.monitor.state(400)["clients"], [])

    def test_a_new_target_clears_the_clients(self):
        self.feed(0, probe_req())
        self.monitor.configure({"mode": "watch", "bssid": AP, "nonce": 2})
        self.assertEqual(self.monitor.clients, {})

    def test_the_client_limit_keeps_the_newest(self):
        def mac(index):                              # two octets, so it holds 256 or more
            return "02:00:00:00:%02x:%02x" % (index // 256, index % 256)
        for index in range(monitor.CLIENT_LIMIT + 10):
            self.feed(index, probe_req(client=mac(index)))
        self.assertEqual(len(self.monitor.clients), monitor.CLIENT_LIMIT)
        self.assertEqual(self.monitor.clients[mac(monitor.CLIENT_LIMIT + 9)]["frames"], 1)

    def test_state_lists_at_most_the_state_limit(self):
        for index in range(monitor.CLIENT_STATE_LIMIT + 10):
            self.feed(index, probe_req(client="02:00:00:00:00:%02x" % index))
        self.assertEqual(len(self.monitor.state(60)["clients"]), monitor.CLIENT_STATE_LIMIT)

    def test_truncated_client_frames_do_not_crash(self):
        for packet in (probe_req(), assoc_req(), auth(), data_frame()):
            for size in range(len(packet)):
                monitor.parse(packet[:size])

    def test_control_frame_is_ignored(self):
        packet = radiotap() + bytes([0xD4, 0, 0, 0]) + raw(CLIENT) * 3 + b"\0\0"
        self.assertIsNone(monitor.parse(packet))


class CaptureFilterTests(unittest.TestCase):
    def test_without_a_bssid_every_data_frame_is_captured(self):
        expression = monitor.capture_filter()
        self.assertTrue(expression.endswith("or type data"))
        self.assertIn("type mgt subtype probe-req", expression)

    def test_with_a_bssid_the_data_frames_narrow_to_the_network(self):
        expression = monitor.capture_filter(AP)
        self.assertIn("type data and (wlan addr1 %s or wlan addr2 %s)" % (AP, AP),
                      expression)
        self.assertIn("type mgt subtype beacon", expression)


class AttackConfigTests(unittest.TestCase):
    def test_attack_mode_keeps_the_target_mac(self):
        m = monitor.Monitor()
        self.assertTrue(m.configure({"mode": "attack", "target_mac": CLIENT.upper(),
                                     "burst": 50, "rate": 30, "reason": 3}))
        self.assertEqual(m.mode, "attack")
        self.assertEqual(m.target_mac, CLIENT)
        self.assertEqual((m.burst, m.send_rate, m.reason), (50, 30, 3))
        self.assertIsNone(m.bssids)                  # no BSSID: every AP on the channel

    def test_attack_with_a_bssid_counts_only_that_network(self):
        m = monitor.Monitor()
        m.configure({"mode": "attack", "bssid": AP, "target_mac": CLIENT})
        self.assertEqual(m.bssids, set([AP]))

    def test_attack_with_no_target_falls_back_to_scan(self):
        m = monitor.Monitor()
        m.configure({"mode": "attack", "nonce": 1})
        self.assertEqual(m.mode, "scan")

    def test_attack_options_are_clamped(self):
        m = monitor.Monitor()
        m.configure({"mode": "attack", "target_mac": CLIENT,
                     "burst": -5, "rate": 9000, "reason": 99999})
        self.assertEqual((m.burst, m.send_rate, m.reason), (0, 500, 65535))

    def test_state_reports_the_attack_options(self):
        m = monitor.Monitor()
        m.configure({"mode": "attack", "target_mac": CLIENT, "burst": 50,
                     "rate": 30, "reason": 3})
        state = json.loads(json.dumps(m.state(1)))
        self.assertEqual(state["target_mac"], CLIENT)
        self.assertEqual(state["burst"], 50)
        self.assertEqual(state["send_rate"], 30)
        self.assertEqual(state["reason"], 3)


class FrameTests(unittest.TestCase):
    def test_deauth_frame_layout(self):
        frame = monitor.deauth_frame(CLIENT, AP, AP, reason=3, seq=257)
        self.assertEqual(len(frame), 26)
        self.assertEqual(frame[:2], b"\xc0\x00")             # management, deauth
        self.assertEqual(frame[2:4], b"\xff\xff")            # duration
        self.assertEqual(frame[4:10], raw(CLIENT))           # address 1: dst
        self.assertEqual(frame[10:16], raw(AP))              # address 2: src
        self.assertEqual(frame[16:22], raw(AP))              # address 3: bssid
        self.assertEqual(struct.unpack_from("<H", frame, 22)[0], 257)
        self.assertEqual(struct.unpack_from("<H", frame, 24)[0], 3)

    def test_deauth_frame_round_trips_through_the_parser(self):
        raw_frame = monitor.deauth_frame(CLIENT, AP, AP, reason=7, seq=1)
        frame = monitor.parse(radiotap(signal=-40) + raw_frame)
        self.assertEqual(frame["kind"], "deauth")
        self.assertEqual(frame["dst"], CLIENT)     # address 1 is the destination
        self.assertEqual(frame["src"], AP)         # address 2 is the sender
        self.assertEqual(frame["bssid"], AP)
        self.assertEqual(frame["reason"], 7)


class FakeRadio(object):
    def __init__(self, channel=11):
        self.value, self.channels, self.stations, self.fail = channel, [], set(), False
        self.ap_bssid = AP

    def channel(self):
        return self.value

    def set_channel(self, channel):
        self.channels.append(channel)
        if not self.fail:
            self.value = channel
        return not self.fail

    def station(self, address):
        return address in self.stations

    def bssid(self):
        return self.ap_bssid


class FakeCapture(object):
    def __init__(self):
        self.process, self.by_channel, self.radio = None, {}, None
        self.starts, self.stops = 0, 0

    def start(self):
        self.process, self.starts = object(), self.starts + 1
        return True

    def stop(self):
        self.process, self.stops = None, self.stops + 1

    def packets(self, timeout):
        """The packets the fake radio hears on its current channel."""
        if self.process is None or self.radio is None:
            return []
        return self.by_channel.get(self.radio.channel(), [])


class FakeInjector(object):
    """Replaces the raw packet socket. The frames are recorded, not sent."""

    frames = []

    def __init__(self, interface):
        self.interface, self.closed = interface, False

    def send(self, frame):
        FakeInjector.frames.append(frame)

    def close(self):
        self.closed = True


class SessionTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.mkdtemp()
        self.config = os.path.join(self.folder, "config.json")
        self.old_config, self.old_listen = monitor.CONFIG, monitor.LISTEN_SECONDS
        self.old_injector, self.old_survey = monitor.Injector, monitor.SURVEY_SECONDS
        monitor.CONFIG, monitor.LISTEN_SECONDS = self.config, 0.001
        monitor.Injector, monitor.SURVEY_SECONDS = FakeInjector, 0.001
        FakeInjector.frames = []
        self.resolve = monitor.resolve_target
        self.resolved = None

    def tearDown(self):
        monitor.CONFIG, monitor.LISTEN_SECONDS = self.old_config, self.old_listen
        monitor.Injector, monitor.SURVEY_SECONDS = self.old_injector, self.old_survey
        monitor.resolve_target = self.resolve

    def session(self, channel=11):
        self.radio, self.capture = FakeRadio(channel), FakeCapture()
        self.capture.radio = self.radio
        return monitor.Session(monitor.Monitor(), self.radio, self.capture)

    def write_config(self, **fields):
        fields.setdefault("nonce", 1)
        with open(self.config, "w") as target:
            target.write(json.dumps(fields))

    def tick(self, session, now=1.0):
        return session.tick(now)

    def test_watch_a_bssid_restarts_on_the_current_channel(self):
        self.write_config(mode="watch", bssid=AP)
        session = self.session()
        self.tick(session)
        self.assertEqual(session.phase, "restarting")      # the plan is ready
        self.tick(session)
        self.assertEqual(session.phase, "watching")
        self.assertEqual(session.restarts, 1)
        self.assertEqual(self.capture.starts, 1)
        self.assertEqual(self.radio.channels, [])          # no channel change

    def test_watch_a_channel_moves_the_radio(self):
        self.write_config(mode="watch", channel=6)
        session = self.session(channel=11)
        self.tick(session)
        self.assertEqual(session.phase, "restarting")      # the plan is ready
        self.tick(session)
        self.assertEqual(session.phase, "watching")
        self.assertEqual(self.radio.channels, [6])
        self.assertEqual(self.radio.channel(), 6)
        self.assertEqual(session.restarts, 1)

    def test_watch_a_channel_that_is_already_current(self):
        self.write_config(mode="watch", channel=11)
        session = self.session(channel=11)
        self.tick(session)
        self.tick(session)
        self.assertEqual(session.phase, "watching")
        self.assertEqual(self.radio.channels, [])
        self.assertEqual(session.restarts, 1)

    def test_a_channel_outside_the_range_is_ignored(self):
        self.write_config(mode="watch", channel=99)
        session = self.session()
        self.tick(session)
        self.assertIsNone(session.monitor.wanted_channel)

    def test_scan_on_a_channel_moves_the_radio(self):
        self.write_config(mode="scan", channel=6)
        session = self.session(channel=11)
        self.tick(session)
        self.assertEqual(session.phase, "restarting")      # the plan is ready
        self.tick(session)
        self.assertEqual(session.phase, "scanning")        # still a scan, not a watch
        self.assertEqual(session.monitor.mode, "scan")
        self.assertEqual(self.radio.channels, [6])
        self.assertEqual(self.radio.channel(), 6)

    def test_scan_without_a_channel_stays_on_the_current_channel(self):
        self.write_config(mode="scan")
        session = self.session(channel=11)
        self.tick(session)
        self.tick(session)
        self.assertEqual(session.phase, "scanning")
        self.assertEqual(self.radio.channels, [])          # no channel change

    def test_target_ip_of_a_station_of_the_pineapple(self):
        monitor.resolve_target = lambda ip: CLIENT
        self.write_config(mode="watch", target_ip="172.16.42.77")
        session = self.session(channel=11)
        self.radio.stations = set([CLIENT])
        self.tick(session)
        self.tick(session)
        self.assertEqual(session.phase, "watching")
        self.assertEqual(session.target, {"ip": "172.16.42.77", "mac": CLIENT, "bssid": None})
        self.assertEqual(self.radio.channels, [])

    def radio_stations(self, *addresses):
        self.radio.stations = set(addresses)

    def test_target_ip_is_located_on_another_channel(self):
        monitor.resolve_target = lambda ip: CLIENT
        self.write_config(mode="watch", target_ip="172.16.42.77")
        session = self.session(channel=11)
        self.radio.stations = set()
        self.tick(session)
        self.assertEqual(session.phase, "locating")
        self.assertEqual(session.locate["total"], 13)
        # The target is heard on channel 6, the sixth channel of the survey.
        self.capture.by_channel = {6: [deauth(src=CLIENT)]}
        for index in range(6):
            self.tick(session, now=1.0 + index)
        self.assertEqual(session.phase, "restarting")
        self.assertEqual(session.wanted, 6)
        self.tick(session, now=20.0)
        self.assertEqual(session.phase, "watching")
        self.assertEqual(self.radio.channel(), 6)

    def test_locating_gives_up_after_all_channels(self):
        monitor.resolve_target = lambda ip: CLIENT
        self.write_config(mode="watch", target_ip="172.16.42.77")
        session = self.session(channel=11)
        self.radio.stations = set()
        self.tick(session)
        for index in range(13):
            self.tick(session, now=1.0 + index)
        self.assertEqual(session.phase, "failed")
        self.assertIn("not heard", session.error)

    def test_target_ip_without_an_entry_fails(self):
        monitor.resolve_target = lambda ip: None
        self.write_config(mode="watch", target_ip="10.9.8.7")
        session = self.session()
        self.tick(session)
        self.assertEqual(session.phase, "failed")
        self.assertIn("no ARP or DHCP entry", session.error)

    def test_scan_mode_starts_the_capture(self):
        self.write_config(mode="scan")
        session = self.session()
        self.tick(session)
        self.tick(session)
        self.assertEqual(session.phase, "scanning")
        self.assertEqual(self.capture.starts, 1)

    def test_the_capture_filter_follows_the_target(self):
        self.write_config(mode="watch", bssid=AP)
        session = self.session()
        self.tick(session)
        self.tick(session)
        self.assertIn("wlan addr1 %s" % AP, self.capture.filter)
        self.write_config(mode="watch", channel=6)
        session = self.session()
        self.tick(session)
        self.tick(session)
        self.assertTrue(self.capture.filter.endswith("or type data"))

    def test_a_radio_that_does_not_move_reports_an_error(self):
        self.write_config(mode="watch", channel=6)
        session = self.session(channel=11)
        self.radio.fail = True
        self.tick(session)
        self.tick(session)
        self.assertEqual(session.phase, "watching")
        self.assertIn("did not move to channel 6", session.error)

    def test_state_carries_the_indicators(self):
        self.write_config(mode="watch", channel=6)
        session = self.session(channel=11)
        self.tick(session)
        self.tick(session)
        state = json.loads(json.dumps(session.state(5.0)))
        self.assertEqual(state["phase"], "watching")
        self.assertEqual(state["channel"], 6)
        self.assertEqual(state["wanted_channel"], 6)
        self.assertEqual(state["restarts"], 1)
        self.assertEqual(state["target"], {"ip": None, "mac": None, "bssid": None})
        self.assertIsNone(state["locate"])

    # ---- the attack ----

    def test_attack_sends_at_the_configured_rate(self):
        self.write_config(mode="attack", channel=6, target_mac=CLIENT, rate=20)
        session = self.session(channel=11)
        self.capture.by_channel = {6: [beacon(bssid=AP)]}
        self.tick(session, now=1.0)                       # the plan is ready
        self.assertEqual(session.phase, "restarting")
        self.tick(session, now=2.0)                       # move, restart, attack
        self.assertEqual(session.phase, "attacking")
        self.assertEqual(len(FakeInjector.frames), 20)    # 20 frames in one second
        self.assertEqual(session.sent, 20)
        frame = FakeInjector.frames[0]
        self.assertEqual(frame[4:10], raw(CLIENT))        # the target is the dst
        self.assertEqual(frame[10:16], raw(AP))           # the AP is the src
        self.assertEqual(frame[16:22], raw(AP))           # and the bssid
        state = json.loads(json.dumps(session.state(2.0)))
        self.assertEqual(state["sent"], 20)
        self.assertEqual(state["attack"]["dst"], CLIENT)
        self.assertEqual(state["attack"]["bssid"], AP)

    def test_a_burst_ends_and_the_monitor_keeps_watching(self):
        self.write_config(mode="attack", channel=6, target_mac=CLIENT, burst=5, rate=2)
        session = self.session(channel=11)
        self.capture.by_channel = {6: [beacon(bssid=AP)]}
        self.tick(session, now=1.0)
        self.tick(session, now=2.0)
        self.assertEqual(session.phase, "attacking")
        self.assertEqual(session.sent, 2)
        self.tick(session, now=3.0)
        self.assertEqual(session.phase, "attacking")
        self.assertEqual(session.sent, 4)
        self.tick(session, now=4.0)                       # the burst is over
        self.assertEqual(session.phase, "watching")
        self.assertEqual(session.sent, 5)
        self.assertTrue(session.injector is None)         # the injector is closed

    def test_attack_locates_the_target_mac_and_attacks_its_bssid(self):
        monitor.resolve_target = lambda ip: CLIENT
        self.write_config(mode="attack", target_ip="172.16.42.77", burst=3, rate=2)
        session = self.session(channel=11)
        self.radio.stations = set()
        self.capture.by_channel = {6: [deauth(src=CLIENT, bssid=AP)]}
        self.tick(session, now=1.0)
        self.assertEqual(session.phase, "locating")
        for index in range(6):
            self.tick(session, now=1.0 + index)
        self.assertEqual(session.phase, "restarting")
        self.assertEqual(session.wanted, 6)
        self.tick(session, now=7.0)                # the restart: the attack begins
        self.assertEqual(session.phase, "attacking")
        self.assertEqual(session.attack["dst"], CLIENT)
        self.assertEqual(session.attack["bssid"], AP)
        self.assertEqual(session.sent, 2)
        self.tick(session, now=8.0)                # the burst is over
        self.assertEqual(session.phase, "watching")
        self.assertEqual(session.sent, 3)

    def test_attack_of_a_station_uses_the_pineapple_bssid(self):
        monitor.resolve_target = lambda ip: CLIENT
        self.write_config(mode="attack", target_ip="172.16.42.77", burst=2, rate=2)
        session = self.session(channel=11)
        self.radio.stations = set([CLIENT])
        self.capture.by_channel = {11: [beacon(bssid=AP)]}
        self.tick(session, now=1.0)
        self.assertEqual(session.phase, "restarting")
        self.assertEqual(session.attack_bssid, AP)        # the Pineapple's own AP
        self.tick(session, now=2.0)
        self.assertEqual(session.phase, "attacking")
        self.assertEqual(session.attack["dst"], CLIENT)
        self.assertEqual(session.attack["bssid"], AP)
        self.assertEqual(session.sent, 2)
        self.tick(session, now=3.0)
        self.assertEqual(session.phase, "watching")

    def test_attack_without_a_heard_access_point_fails(self):
        self.write_config(mode="attack", channel=6, target_mac=CLIENT)
        session = self.session(channel=11)
        self.capture.by_channel = {6: []}                 # no beacons on the channel
        self.tick(session, now=1.0)
        self.tick(session, now=2.0)
        self.assertEqual(session.phase, "failed")
        self.assertIn("no access point was heard", session.error)


class RadioTests(unittest.TestCase):
    """The real Radio, with the system commands replaced."""

    def setUp(self):
        self.commands, self.channel = [], 11
        self.iw_works, self.wifi_channel = True, 11
        self.old_run, self.old_output = monitor.run, monitor.output
        self.old_settle, self.old_sleep = monitor.SETTLE_SECONDS, monitor.time.sleep
        monitor.SETTLE_SECONDS, monitor.time.sleep = 1, lambda seconds: None
        monitor.run = self.fake_run
        monitor.output = lambda command: "channel %d (2462 MHz)" % self.channel

    def tearDown(self):
        monitor.run, monitor.output = self.old_run, self.old_output
        monitor.SETTLE_SECONDS, monitor.time.sleep = self.old_settle, self.old_sleep

    def fake_run(self, command):
        """Every command is one list, as subprocess.call needs."""
        self.assertIsInstance(command, list)
        self.commands.append(command)
        if command[:4] == ["iw", "dev", "wlan0", "set"] and self.iw_works:
            self.channel = int(command[-1])
        if command[0] == "wifi":
            self.channel = self.wifi_channel
        return 0

    def test_iw_moves_the_radio(self):
        self.assertTrue(monitor.Radio().set_channel(6))
        self.assertEqual(self.channel, 6)
        self.assertNotIn("uci", [command[0] for command in self.commands])

    def test_the_uci_fallback_runs_when_iw_does_not_move_the_radio(self):
        self.iw_works, self.wifi_channel = False, 6
        self.assertTrue(monitor.Radio().set_channel(6))
        self.assertEqual(
            [command for command in self.commands if command[0] in ("uci", "wifi")],
            [["uci", "set", "wireless.radio0.channel=6"],
             ["uci", "commit", "wireless"], ["wifi", "reload"]])

    def test_a_radio_that_does_not_move_returns_false(self):
        self.iw_works, self.wifi_channel = False, 11
        self.assertFalse(monitor.Radio().set_channel(6))


class ExitTests(unittest.TestCase):
    """The daemon must write a last state, with the error, when it stops."""

    def setUp(self):
        self.written = []
        self.folder = tempfile.mkdtemp()
        self.old = {name: getattr(monitor, name) for name in
                    ("write_state", "Radio", "Capture", "FOLDER", "uptime")}
        monitor.write_state = self.written.append
        monitor.Radio, monitor.Capture = FakeRadio, FakeCapture
        monitor.FOLDER, monitor.uptime = self.folder, lambda: 1.0

    def tearDown(self):
        for name, value in self.old.items():
            setattr(monitor, name, value)

    def test_a_capture_that_dies_reaches_the_state_file(self):
        def tick(self, now):
            raise RuntimeError("the capture stopped")
        old_tick, monitor.Session.tick = monitor.Session.tick, tick
        try:
            monitor.main()
        finally:
            monitor.Session.tick = old_tick
        self.assertTrue(self.written, "the daemon wrote no last state")
        self.assertEqual(self.written[-1]["error"], "the capture stopped")


class ResolveTests(unittest.TestCase):
    def test_arp_and_lease_lines(self):
        arp = ["IP address  HW type  Flags  HW address  Mask  Device",
               "172.16.42.77  0x1  0x2  aa:bb:cc:dd:ee:ff  0.0.0.0  br-lan"]
        leases = ["1234567890  02:00:00:00:00:02  172.16.42.77  phone  *"]
        self.assertEqual(monitor.mac_for_ip(arp, "172.16.42.77"), "aa:bb:cc:dd:ee:ff")
        self.assertEqual(monitor.mac_for_ip(leases, "172.16.42.77"), "02:00:00:00:00:02")
        self.assertIsNone(monitor.mac_for_ip(arp + leases, "172.16.42.99"))

    def test_a_bad_ip_is_rejected(self):
        self.assertIsNone(monitor.resolve_target("not an ip"))

    def test_rate_and_last_deauth(self):
        m = monitor.Monitor()
        m.configure({"mode": "watch", "bssid": AP})
        for index in range(5):
            m.process(100 + index, monitor.parse(deauth()))
        state = m.state(108)
        self.assertEqual(state["rate"], 0.5)               # 5 frames in a 10 s window
        self.assertEqual(state["last_deauth_age"], 4)
        self.assertEqual(m.state(200)["rate"], 0)          # the window has passed


if __name__ == "__main__":
    unittest.main()
