"""Offline tests for the HttpMonitor module."""
import importlib.util
import os
import struct
import tempfile
import unittest

spec = importlib.util.spec_from_file_location(
    "sniff", os.path.join(os.path.dirname(__file__), "module/HttpMonitor/scripts/sniff.py"))
sniff = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sniff)


def ethernet_http(src, payload, dport=80):
    """Build an Ethernet/IPv4/TCP packet that carries the given payload."""
    eth = b"\x02\x00\x00\x00\x00\x01\x02\x00\x00\x00\x00\x02\x08\x00"
    parts = [int(n) for n in src.split(".")]
    ip = struct.pack("!BBHHHBBH", 0x45, 0, 0, 1, 0, 64, 6, 0) + \
        bytes(bytearray(parts)) + b"\x0a\x00\x00\x01"       # source, then destination
    tcp = struct.pack("!HHIIBBHHH", 51000, dport, 0, 0, 0x50, 0x18, 0, 0, 0)
    return eth + ip + tcp + payload


def client_hello(sni):
    """Build a minimal TLS ClientHello record that advertises the given host."""
    name = sni.encode("utf-8") if not isinstance(sni, bytes) else sni
    entry = b"\x00" + struct.pack("!H", len(name)) + name            # host_name type + name
    name_list = struct.pack("!H", len(entry)) + entry
    sni_ext = b"\x00\x00" + struct.pack("!H", len(name_list)) + name_list
    body = b"\x03\x03" + b"\x00" * 32 + b"\x00" + b"\x00\x02\x00\x2f" + b"\x01\x00" + \
        struct.pack("!H", len(sni_ext)) + sni_ext
    handshake = b"\x01" + struct.pack("!I", len(body))[1:] + body    # client_hello + 3-byte length
    return b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake


def pcap(packets, linktype=1):
    header = struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, linktype)
    body = b""
    for packet in packets:
        body += struct.pack("<IIII", 0, 0, len(packet), len(packet)) + packet
    return header + body


class ParseTests(unittest.TestCase):
    def test_get_request(self):
        payload = b"GET /search?q=secret HTTP/1.1\r\nHost: example.com\r\n" \
                  b"User-Agent: TestBrowser/1.0\r\n\r\n"
        record = sniff.parse_http(ethernet_http("172.16.42.20", payload), 1)
        self.assertEqual(record, {"ip": "172.16.42.20", "scheme": "http", "method": "GET",
                                  "path": "/search?q=secret", "host": "example.com",
                                  "ua": "TestBrowser/1.0", "page": False})

    def test_post_without_user_agent(self):
        payload = b"POST /login HTTP/1.0\r\nHost: site.test\r\n\r\nuser=a&pass=b"
        record = sniff.parse_http(ethernet_http("10.0.0.5", payload), 1)
        self.assertEqual((record["method"], record["path"], record["host"], record["ua"]),
                         ("POST", "/login", "site.test", ""))

    def test_not_http_is_ignored(self):
        self.assertIsNone(sniff.parse_http(ethernet_http("1.2.3.4", b"\x16\x03\x01some-tls"), 1))
        self.assertIsNone(sniff.parse_http(ethernet_http("1.2.3.4", b""), 1))
        self.assertIsNone(sniff.parse_http(b"\x00" * 10, 1))

    def test_long_fields_are_cut(self):
        payload = b"GET /" + b"a" * 1000 + b" HTTP/1.1\r\nHost: h\r\n\r\n"
        record = sniff.parse_http(ethernet_http("1.1.1.1", payload), 1)
        self.assertEqual(len(record["path"]), sniff.MAX_PATH)

    def test_header_is_case_insensitive(self):
        payload = b"GET / HTTP/1.1\r\nHOST: UPPER.test\r\n\r\n"
        self.assertEqual(sniff.parse_http(ethernet_http("1.1.1.1", payload), 1)["host"], "UPPER.test")


class TlsTests(unittest.TestCase):
    def test_sni_from_client_hello(self):
        packet = ethernet_http("172.16.42.40", client_hello("www.bank.com"), dport=443)
        record = sniff.parse_tls(packet, 1)
        self.assertEqual(record, {"ip": "172.16.42.40", "scheme": "https", "method": "",
                                  "path": "", "host": "www.bank.com", "ua": "", "page": False})

    def test_http_parser_ignores_tls(self):
        packet = ethernet_http("1.1.1.1", client_hello("a.test"), dport=443)
        self.assertIsNone(sniff.parse_http(packet, 1))

    def test_tls_parser_ignores_http_and_junk(self):
        self.assertIsNone(sniff.parse_tls(ethernet_http("1.1.1.1", b"GET / HTTP/1.1\r\n\r\n"), 1))
        self.assertIsNone(sniff.parse_tls(ethernet_http("1.1.1.1", b"\x16\x03\x01\x00\x05junk"), 1))

    def test_server_name_handles_a_truncated_hello(self):
        self.assertEqual(sniff.server_name(client_hello("x.test")[:30]), "")


class PageTests(unittest.TestCase):
    def check(self, guess, host, now, scheme="https", page=False):
        return guess.check({"ip": "172.16.42.40", "scheme": scheme, "host": host, "page": page}, now)

    def test_https_page_and_its_background_requests(self):
        guess = sniff.PageGuess()
        self.assertTrue(self.check(guess, "www.news.example", 100))
        for host in ("cdn.news.example", "ib.adnxs.com", "www.google.com", "default.prd.api.news.example"):
            self.assertFalse(self.check(guess, host, 100.5), host)
        self.assertTrue(self.check(guess, "shop.co.uk", 100.6))         # a page while another one loads
        self.assertFalse(self.check(guess, "mail.site.example", 100.7))
        self.assertTrue(self.check(guess, "mail.site.example", 110))    # after quiet time
        self.assertTrue(self.check(guess, "www.google.com", 120))
        self.assertFalse(self.check(guess, "gsp-ssl.ls.apple.com", 130))

    def test_http_uses_the_accept_header(self):
        payload = b"GET / HTTP/1.1\r\nHost: a.example\r\nAccept: text/html,*/*\r\n\r\n"
        record = sniff.parse_http(ethernet_http("1.1.1.1", payload), 1)
        self.assertTrue(sniff.PageGuess().check(record, 100))
        self.assertFalse(self.check(sniff.PageGuess(), "a.example", 100, "http", False))


class CollapseTests(unittest.TestCase):
    def test_repeats_fold_into_one_line(self):
        from collections import deque
        requests = deque(maxlen=sniff.HISTORY)
        https = {"ip": "172.16.42.40", "scheme": "https", "method": "HTTPS", "path": "", "host": "cdn.x", "ua": "", "page": False}
        for _ in range(4):
            sniff.add_record(requests, dict(https))
        sniff.add_record(requests, {"ip": "172.16.42.40", "scheme": "https", "method": "HTTPS",
                                    "path": "", "host": "other.x", "ua": "", "page": False})
        self.assertEqual(len(requests), 2)
        folded = [r for r in requests if r["host"] == "cdn.x"][0]
        self.assertEqual(folded["hits"], 4)


class StreamTests(unittest.TestCase):
    def test_reads_packets_split_across_chunks(self):
        payload = b"GET /a HTTP/1.1\r\nHost: x\r\n\r\n"
        packet = ethernet_http("172.16.42.30", payload)
        blob = pcap([packet, packet])
        stream = sniff.PcapStream()
        records = []
        # Feed the bytes one at a time to prove the reader rejoins them.
        for i in range(len(blob)):
            for linktype, pkt in stream.feed(blob[i:i + 1]):
                records.append(sniff.parse_http(pkt, linktype))
        self.assertEqual(len(records), 2)
        self.assertEqual(records[0]["path"], "/a")

    def test_bad_magic_is_rejected(self):
        self.assertRaises(ValueError, lambda: list(sniff.PcapStream().feed(b"\x00\x01\x02\x03" + b"\x00" * 20)))


class LeaseTests(unittest.TestCase):
    def test_lookup(self):
        handle, path = tempfile.mkstemp()
        with os.fdopen(handle, "w") as target:
            target.write("1 02:00:00:00:00:01 172.16.42.20 phone *\n")
            target.write("2 02:00:00:00:00:02 172.16.42.21 * *\n")
        try:
            names = sniff.leases(path)
            self.assertEqual(names["172.16.42.20"], ("phone", "02:00:00:00:00:01"))
            self.assertEqual(names["172.16.42.21"], ("", "02:00:00:00:00:02"))
        finally:
            os.unlink(path)
        self.assertEqual(sniff.leases("/tmp/does-not-exist-xyz"), {})


if __name__ == "__main__":
    unittest.main()
