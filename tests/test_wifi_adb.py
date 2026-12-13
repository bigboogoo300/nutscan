# -*- coding: utf-8 -*-
"""ทดสอบ QR จับคู่ WiFi และตัวอ่าน adb mdns services"""

import hashlib
import os
import random
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT))

from nutscan.adb import Adb, AdbError  # noqa: E402
from nutscan.errors import friendly_error  # noqa: E402
from nutscan.qrcode import (QUIET_ZONE, encode, new_pairing_credentials, pairing_payload,  # noqa: E402
                            to_ascii)
from nutscan.wifi_adb import (MDNS_UNAVAILABLE, STATUS_CONNECTING, STATUS_DONE, STATUS_PAIRING,  # noqa: E402
                              STATUS_WAIT, MdnsUnavailable, PairingCancelled, connect_discovered,
                              connect_target, discover_connect_targets, fetch_mdns, host_key,
                              mdns_unsupported, normalize_endpoint, parse_mdns_services,
                              pick_connect_service, run_qr_pairing, service_name_matches)

FINDER = (
    "1111111",
    "1000001",
    "1011101",
    "1011101",
    "1011101",
    "1000001",
    "1111111",
)
# เทียบกับตัวสร้าง QR ของ Project Nayuki (โหมดไบต์, ไม่เร่ง ECC) แล้วล็อกค่าไว้
HELLO_MASK0 = "d642c53f6aac6f63d4ea61fbc0f062a0ff4b567e9819575b1926a66f0546d73d"
ADB_PAYLOAD = "WIFI:T:ADB;S:nutscan-TESTNAME01;P:password12AB;;"
ADB_AUTO = "65c78f981792e2ca3379c0d7d871f05d621c2e0244bfb8d9ff390026218a84ec"

AOSP_SAMPLE = """List of discovered mdns services
adb-14141FDF600081         _adb._tcp	          192.168.86.38:5555
adb-14141FDF600081-QXjCrW  _adb-tls-pairing._tcp  192.168.86.38:33861
adb-14141FDF600081-TnSdi9  _adb-tls-connect._tcp  192.168.86.38:33015
studio-g@<xeYnap/          _adb-tls-pairing._tcp  192.168.86.39:55861
"""


def _digest(symbol):
    rows = "".join("".join(str(cell) for cell in row) for row in symbol.modules)
    raw = "%d:%d:%s:%s" % (symbol.version, symbol.mask, symbol.ecl, rows)
    return hashlib.sha256(raw.encode("ascii")).hexdigest()


def _assert_finder(test, matrix, top, left):
    for dy, pattern in enumerate(FINDER):
        for dx, bit in enumerate(pattern):
            test.assertEqual(matrix[top + dy][left + dx], int(bit), "finder ที่ (%d,%d)" % (left + dx, top + dy))


class Clock(object):
    def __init__(self):
        self.t = 0.0

    def __call__(self):
        return self.t

    def sleep(self, seconds):
        self.t += seconds
        if self.t > 500:
            raise AssertionError("ลูป mdns ไม่จบ")


class ScriptedAdb(object):
    """ADB จำลองที่เปลี่ยนคำตอบ mdns ตามขั้นจับคู่"""

    def __init__(self):
        self.mdns_n = 0
        self.paired = False
        self.connected = []
        self.pair_args = None
        self.fail_pair = False
        self.fail_connect_times = 0
        self.auto_serial = None
        self.mdns_error = None
        self.before = []
        self.pairing_line = "nutscan-TESTNAME01\t_adb-tls-pairing._tcp\t192.168.1.50:37123"
        self.connect_line = "adb-PHONE\t_adb-tls-connect._tcp\t192.168.1.50:41234"
        self.other_line = "adb-OTHER\t_adb-tls-connect._tcp\t10.0.0.9:40000"
        self.show_pairing_after = 1
        self.password = "secretpass12"

    def mdns_services(self):
        self.mdns_n += 1
        if self.mdns_error is not None:
            raise self.mdns_error
        lines = ["List of discovered mdns services"]
        if self.paired:
            if self.connect_line:
                lines.append(self.connect_line)
            if self.other_line:
                lines.append(self.other_line)
        elif self.mdns_n >= self.show_pairing_after:
            if self.pairing_line:
                lines.append(self.pairing_line)
            if self.other_line:
                lines.append(self.other_line)
        return "\n".join(lines) + "\n"

    def devices(self):
        found = list(self.before)
        if self.paired and self.auto_serial:
            found.append({"serial": self.auto_serial, "state": "device", "model": "Pixel"})
        for address in self.connected:
            found.append({"serial": address, "state": "device", "model": "Pixel"})
        return found

    def pair(self, address, code):
        if self.fail_pair:
            raise AdbError("จับคู่ไม่สำเร็จ: Failed: wrong code")
        self.pair_args = (address, code)
        self.paired = True
        return "Successfully paired to %s [guid=adb-x]" % address

    def connect(self, address):
        if self.fail_connect_times:
            self.fail_connect_times -= 1
            raise AdbError("เชื่อมต่อไม่สำเร็จ: failed to connect to %s" % address)
        self.connected.append(address)
        return "connected to %s" % address


class FixedAdb(object):
    def __init__(self, mdns, devices=None):
        self.mdns = mdns
        self._devices = devices or []
        self.connected = []

    def mdns_services(self):
        if isinstance(self.mdns, Exception):
            raise self.mdns
        return self.mdns

    def devices(self):
        found = list(self._devices)
        for address in self.connected:
            found.append({"serial": address, "state": "device", "model": "Pixel"})
        return found

    def connect(self, address):
        self.connected.append(address)
        return "connected to %s" % address


def _run(adb, service="nutscan-TESTNAME01", password="secretpass12", timeout=30, connect_wait=5, **kw):
    clock = kw.pop("clock", None) or Clock()
    statuses = kw.pop("statuses", [])

    def on_status(text):
        statuses.append(text)

    result = run_qr_pairing(adb, service, password, timeout=timeout, poll_interval=1, connect_wait=connect_wait,
                            sleep=clock.sleep, now=clock, on_status=on_status, **kw)
    return result, statuses


class QrCodeTests(unittest.TestCase):
    def test_pairing_payload_format(self):
        text = pairing_payload("nutscan-TESTNAME01", "password12AB")
        self.assertEqual(text, ADB_PAYLOAD)
        self.assertTrue(text.startswith("WIFI:T:ADB;S:"))
        self.assertTrue(text.endswith(";;"))
        self.assertIn(";P:password12AB;;", text)

    def test_payload_rejects_semicolon_and_empty(self):
        with self.assertRaises(ValueError):
            pairing_payload("nut;scan", "password")
        with self.assertRaises(ValueError):
            pairing_payload("nutscan", "pa;ss")
        with self.assertRaises(ValueError):
            pairing_payload("", "password")

    def test_credentials_are_safe_and_unique(self):
        class Seq(object):
            def __init__(self):
                self.n = 0

            def choice(self, alphabet):
                self.n += 1
                return alphabet[self.n % len(alphabet)]

        service, password = new_pairing_credentials(Seq())
        self.assertRegex(service, r"^nutscan-[A-Za-z0-9]{10}$")
        self.assertRegex(password, r"^[A-Za-z0-9]{12}$")
        payload = pairing_payload(service, password)
        self.assertNotIn(";", service)
        self.assertNotIn(";", password)
        self.assertEqual(payload, "WIFI:T:ADB;S:%s;P:%s;;" % (service, password))
        self.assertNotEqual(new_pairing_credentials(), new_pairing_credentials())

    def test_matrix_dimensions_finders_and_quiet_zone(self):
        symbol = encode("A")
        self.assertEqual(symbol.version, 1)
        self.assertEqual(symbol.size, 21)
        raw = symbol.matrix(quiet=0)
        self.assertEqual(len(raw), 21)
        self.assertTrue(all(len(row) == 21 for row in raw))
        _assert_finder(self, raw, 0, 0)
        _assert_finder(self, raw, 0, 21 - 7)
        _assert_finder(self, raw, 21 - 7, 0)
        self.assertEqual(raw[7][7], 0)  # เส้นคั่นรอบ finder เป็นช่องว่าง
        self.assertEqual([raw[6][col] for col in range(8, 13)], [1, 0, 1, 0, 1])
        quiet = symbol.matrix()
        self.assertEqual(len(quiet), 21 + 2 * QUIET_ZONE)
        self.assertTrue(all(len(row) == len(quiet) for row in quiet))
        for row in quiet[:QUIET_ZONE] + quiet[-QUIET_ZONE:]:
            self.assertTrue(all(cell == 0 for cell in row))
        for row in quiet:
            self.assertTrue(all(cell == 0 for cell in row[:QUIET_ZONE] + row[-QUIET_ZONE:]))
        _assert_finder(self, quiet, QUIET_ZONE, QUIET_ZONE)

    def test_edge_lengths_follow_version_size(self):
        seen = {}
        for length in (0, 1, 10, 20, 30, 47, 70):
            symbol = encode(b"B" * length)
            seen[symbol.version] = symbol.size
            self.assertEqual(symbol.size, 17 + 4 * symbol.version)
            matrix = symbol.matrix(quiet=2)
            self.assertEqual(len(matrix), symbol.size + 4)
            self.assertTrue(all(len(row) == len(matrix) and set(row) <= {0, 1} for row in matrix))
        self.assertEqual(seen[1], 21)
        self.assertEqual(seen[5], 37)
        self.assertGreater(max(seen.values()), 21)

    def test_adb_payload_version_and_known_matrix(self):
        symbol = encode(ADB_PAYLOAD)
        self.assertEqual((symbol.version, symbol.size, symbol.mask), (4, 33, 6))
        self.assertEqual(_digest(symbol), ADB_AUTO)
        self.assertEqual(_digest(encode(b"HELLO", mask=0)), HELLO_MASK0)
        matrix = symbol.matrix()
        _assert_finder(self, matrix, QUIET_ZONE, QUIET_ZONE)
        _assert_finder(self, matrix, QUIET_ZONE, QUIET_ZONE + symbol.size - 7)
        _assert_finder(self, matrix, QUIET_ZONE + symbol.size - 7, QUIET_ZONE)

    def test_ascii_qr_keeps_shape(self):
        matrix = encode(ADB_PAYLOAD).matrix()
        art = to_ascii(matrix)
        lines = art.split("\n")
        self.assertEqual(len(lines), len(matrix))
        self.assertTrue(all(len(line) == 2 * len(matrix) for line in lines))
        self.assertTrue(lines[0].strip() == "")
        self.assertIn("██", art)

    def test_too_long_and_bad_mask(self):
        with self.assertRaises(ValueError):
            encode(b"Z" * 200)
        with self.assertRaises(ValueError):
            encode("A", mask=8)

    def test_fuzz_short_payloads_stay_square(self):
        rng = random.Random(2026)
        for _ in range(12):
            payload = bytes(rng.getrandbits(8) for _ in range(rng.randint(0, 50)))
            symbol = encode(payload, ecl=rng.choice("LMQH"))
            self.assertEqual(symbol.size, 17 + 4 * symbol.version)
            self.assertLessEqual(symbol.version, 6)
            matrix = symbol.matrix()
            self.assertEqual(len(matrix), symbol.size + 8)
            _assert_finder(self, matrix, 4, 4)


class MdnsParseTests(unittest.TestCase):
    def test_aosp_sample_ipv4_tabs_and_special_name(self):
        services = parse_mdns_services(AOSP_SAMPLE)
        self.assertEqual([item.kind for item in services], ["legacy", "pairing", "connect", "pairing"])
        self.assertEqual(services[1].name, "adb-14141FDF600081-QXjCrW")
        self.assertEqual(services[1].address, "192.168.86.38:33861")
        self.assertEqual(services[2].service_type, "_adb-tls-connect._tcp")
        self.assertEqual(services[3].name, "studio-g@<xeYnap/")
        self.assertEqual(services[3].address, "192.168.86.39:55861")
        connects = [item for item in services if item.kind == "connect"]
        self.assertEqual(len(connects), 1)

    def test_ipv6_bracket_zone_and_unbracketed(self):
        text = "\r\n".join([
            "List of discovered mdns services",
            "phone   _adb-tls-connect._tcp.   [fe80::1a2b%wlan0]:44501",
            "pair    _adb-tls-pairing._tcp    fe80::1a2b:37123",
        ])
        services = parse_mdns_services(text)
        self.assertEqual(services[0].address, "[fe80::1a2b%wlan0]:44501")
        self.assertEqual(services[0].kind, "connect")
        self.assertEqual(services[1].address, "[fe80::1a2b]:37123")
        self.assertEqual(host_key(services[0].host), host_key("fe80::1a2b%en0"))

    def test_collision_suffix_and_case(self):
        text = "Nutscan-AbCd (2)    _adb-tls-pairing._tcp    192.168.0.5:9\n"
        services = parse_mdns_services(text)
        self.assertEqual(services[0].name, "Nutscan-AbCd (2)")
        self.assertTrue(service_name_matches(services[0].name, "nutscan-abcd"))
        self.assertFalse(service_name_matches("nutscan-abcdEXTRA", "nutscan-abcd"))
        self.assertFalse(service_name_matches("nutscan-abc", "nutscan-abcd"))

    def test_empty_unsupported_and_garbage(self):
        self.assertEqual(parse_mdns_services(""), [])
        self.assertEqual(parse_mdns_services("List of discovered mdns services\n"), [])
        self.assertEqual(parse_mdns_services("List of discovered mdns services\r\n\r\n"), [])
        noisy = "\n".join([
            "* daemon not running; starting now at tcp:5037",
            "adb: no mdns services found",
            "garbage",
            "only-name _adb-tls-pairing._tcp",
            "only-name _adb-tls-pairing._tcp 192.168.1.1",
            "only-name _adb-tls-pairing._tcp 192.168.1.1:notaport",
            "only-name _adb-tls-pairing._tcp 192.168.1.1:99999",
            "only-name _adb-tls-pairing._tcp :37123",
            "good _adb-tls-connect._tcp 192.168.1.8:1",
        ])
        services = parse_mdns_services(noisy)
        self.assertEqual([(item.kind, item.address) for item in services], [("connect", "192.168.1.8:1")])
        self.assertTrue(mdns_unsupported("adb: unknown command mdns"))
        self.assertTrue(mdns_unsupported("ERROR: mdns discovery not available"))
        self.assertFalse(mdns_unsupported("List of discovered mdns services"))
        self.assertFalse(mdns_unsupported(""))

    def test_normalize_manual_endpoint(self):
        self.assertEqual(normalize_endpoint(" 192.168.1.50:41234 "), "192.168.1.50:41234")
        self.assertEqual(normalize_endpoint("[fe80::1%eth0]:5555"), "[fe80::1%eth0]:5555")
        self.assertEqual(normalize_endpoint("fe80::1:5555"), "[fe80::1]:5555")
        self.assertIsNone(normalize_endpoint("192.168.1.50"))
        self.assertIsNone(normalize_endpoint("192.168.1.50:0"))
        self.assertIsNone(normalize_endpoint("192.168.1.50:99999"))
        self.assertIsNone(normalize_endpoint(""))

    def test_fuzz_parser_never_raises(self):
        rng = random.Random(7)
        for _ in range(40):
            blob = "".join(chr(rng.randint(0, 127)) for _ in range(rng.randint(0, 180)))
            self.assertIsInstance(parse_mdns_services(blob), list)
        parse_mdns_services("ชื่อไทย\x00\n" + "ก" * 300)


class QrPairFlowTests(unittest.TestCase):
    def test_pair_then_connect_same_ip_not_the_other_phone(self):
        adb = ScriptedAdb()
        adb.show_pairing_after = 3
        result, statuses = _run(adb)
        self.assertEqual(statuses, [STATUS_WAIT, STATUS_PAIRING, STATUS_CONNECTING, STATUS_DONE])
        self.assertEqual(adb.pair_args, ("192.168.1.50:37123", "secretpass12"))
        self.assertEqual(adb.connected, ["192.168.1.50:41234"])
        self.assertEqual(result["address"], "192.168.1.50:41234")
        self.assertEqual(result["status"], STATUS_DONE)

    def test_auto_connected_serial_skips_second_connect(self):
        adb = ScriptedAdb()
        adb.auto_serial = "192.168.1.50:41234"
        result, _statuses = _run(adb)
        self.assertEqual(result["address"], "192.168.1.50:41234")
        self.assertEqual(adb.connected, [])

    def test_tls_serial_without_ip_when_no_other_phone(self):
        adb = ScriptedAdb()
        adb.other_line = ""
        adb.auto_serial = "adb-PHONE._adb-tls-connect._tcp"
        result, _statuses = _run(adb)
        self.assertEqual(result["address"], "adb-PHONE._adb-tls-connect._tcp")
        self.assertEqual(adb.connected, [])

    def test_does_not_steal_a_different_new_phone(self):
        adb = ScriptedAdb()
        adb.auto_serial = "adb-OTHER._adb-tls-connect._tcp"
        _result, _statuses = _run(adb)
        self.assertEqual(adb.connected, ["192.168.1.50:41234"])

    def test_ipv6_zone_still_matches(self):
        adb = ScriptedAdb()
        adb.pairing_line = "nutscan-TESTNAME01  _adb-tls-pairing._tcp  [fe80::abcd%wlan0]:37123"
        adb.connect_line = "phone  _adb-tls-connect._tcp  [fe80::abcd%en0]:41234"
        adb.other_line = ""
        _result, _statuses = _run(adb)
        self.assertEqual(adb.pair_args[0], "[fe80::abcd%wlan0]:37123")
        self.assertEqual(adb.connected, ["[fe80::abcd%en0]:41234"])

    def test_pairing_name_suffix_is_accepted(self):
        adb = ScriptedAdb()
        adb.pairing_line = "nutscan-TESTNAME01 (2)\t_adb-tls-pairing._tcp\t192.168.1.50:37123"
        _run(adb, service="nutscan-testname01")
        self.assertEqual(adb.pair_args, ("192.168.1.50:37123", "secretpass12"))

    def test_cancel_while_waiting_does_not_pair(self):
        adb = ScriptedAdb()
        adb.show_pairing_after = 99
        calls = {"n": 0}

        def cancelled():
            calls["n"] += 1
            return calls["n"] >= 2

        with self.assertRaises(PairingCancelled):
            _run(adb, is_cancelled=cancelled, timeout=30)
        self.assertIsNone(adb.pair_args)

    def test_cancel_after_pair_does_not_connect(self):
        adb = ScriptedAdb()
        with self.assertRaises(PairingCancelled):
            _run(adb, is_cancelled=lambda: adb.paired)
        self.assertIsNotNone(adb.pair_args)
        self.assertEqual(adb.connected, [])

    def test_timeout_and_wrong_service_name(self):
        adb = ScriptedAdb()
        adb.show_pairing_after = 99
        with self.assertRaises(AdbError) as ctx:
            _run(adb, timeout=3)
        self.assertIn("หมดเวลา", str(ctx.exception))
        self.assertIsNone(adb.pair_args)

        adb2 = ScriptedAdb()
        with self.assertRaises(AdbError) as ctx2:
            _run(adb2, service="nutscan-SOMEONEELSE", timeout=2)
        self.assertIn("หมดเวลา", str(ctx2.exception))
        self.assertIsNone(adb2.pair_args)

    def test_mdns_unavailable_fails_immediately(self):
        adb = ScriptedAdb()
        adb.mdns_error = AdbError("adb: unknown command mdns\n")
        statuses = []
        with self.assertRaises(MdnsUnavailable) as ctx:
            _run(adb, statuses=statuses, timeout=30)
        self.assertEqual(statuses, [STATUS_WAIT])
        self.assertIn("mDNS", str(ctx.exception))
        self.assertIn("กรอก IP", str(ctx.exception))
        self.assertEqual(friendly_error(ctx.exception), str(ctx.exception))
        self.assertEqual(adb.mdns_n, 1)

    def test_transient_mdns_error_then_timeout(self):
        adb = ScriptedAdb()
        adb.mdns_error = AdbError("ADB ไม่ตอบสนอง (หมดเวลา)")
        with self.assertRaises(AdbError) as ctx:
            _run(adb, timeout=2)
        self.assertIn("หมดเวลา", str(ctx.exception))
        self.assertGreater(adb.mdns_n, 1)

    def test_pair_failure_stops_before_connect(self):
        adb = ScriptedAdb()
        adb.fail_pair = True
        statuses = []
        with self.assertRaises(AdbError) as ctx:
            _run(adb, statuses=statuses)
        self.assertIn("จับคู่ไม่สำเร็จ", str(ctx.exception))
        self.assertEqual(statuses, [STATUS_WAIT, STATUS_PAIRING])
        self.assertEqual(adb.connected, [])

    def test_connect_retries_then_succeeds_and_hard_failure(self):
        adb = ScriptedAdb()
        adb.fail_connect_times = 1
        _run(adb, connect_wait=5)
        self.assertEqual(adb.connected, ["192.168.1.50:41234"])

        adb2 = ScriptedAdb()
        adb2.fail_connect_times = 99
        with self.assertRaises(AdbError) as ctx:
            _run(adb2, connect_wait=2)
        self.assertIn("จับคู่แล้ว", str(ctx.exception))
        self.assertEqual(adb2.connected, [])

    def test_pick_connect_requires_same_host(self):
        services = parse_mdns_services(AOSP_SAMPLE)
        self.assertEqual(pick_connect_service(services, "192.168.86.38").port, 33015)
        self.assertIsNone(pick_connect_service(services, "10.1.1.1"))


class DiscoverTests(unittest.TestCase):
    BODY = (
        "List of discovered mdns services\n"
        "adb-ONE\t_adb-tls-connect._tcp\t192.168.1.20:41000\n"
        "legacy\t_adb._tcp\t192.168.1.20:5555\n"
    )

    def test_single_device_connects_without_typing(self):
        adb = FixedAdb(self.BODY)
        message, targets = connect_discovered(adb)
        self.assertEqual(len(targets), 1)
        self.assertEqual(targets[0].kind, "connect")
        self.assertEqual(adb.connected, ["192.168.1.20:41000"])
        self.assertIn("เชื่อมต่อสำเร็จ", message)

    def test_already_connected_and_several_devices(self):
        adb = FixedAdb(self.BODY, devices=[{"serial": "192.168.1.20:41000", "state": "device", "model": "A15"}])
        message, _targets = connect_discovered(adb)
        self.assertIn("เชื่อมต่ออยู่แล้ว", message)
        self.assertEqual(adb.connected, [])

        two = self.BODY + "adb-TWO\t_adb-tls-connect._tcp\t192.168.1.21:41001\n"
        adb2 = FixedAdb(two)
        message, targets = connect_discovered(adb2)
        self.assertIsNone(message)
        self.assertEqual(len(targets), 2)
        self.assertEqual(adb2.connected, [])
        message, _targets = connect_discovered(adb2, index=2)
        self.assertEqual(adb2.connected, [targets[1].address])
        with self.assertRaises(AdbError):
            connect_discovered(adb2, index=9)

    def test_none_and_legacy_only(self):
        adb = FixedAdb("List of discovered mdns services\nlegacy\t_adb._tcp\t192.168.1.20:5555\n")
        self.assertEqual(discover_connect_targets(adb), [])
        with self.assertRaises(AdbError) as ctx:
            connect_discovered(adb)
        self.assertIn("ไม่พบมือถือ", str(ctx.exception))

    def test_unavailable_message_from_real_fake_adb(self):
        os.environ["FAKE_MDNS"] = "unavailable"
        try:
            adb = Adb(path=sys.executable, prefix_args=[str(HERE / "fake_adb.py")])
            with self.assertRaises(MdnsUnavailable) as ctx:
                fetch_mdns(adb)
            self.assertEqual(str(ctx.exception), MDNS_UNAVAILABLE)
        finally:
            os.environ.pop("FAKE_MDNS", None)

    def test_fake_adb_list_roundtrip(self):
        os.environ["FAKE_MDNS"] = "list"
        os.environ["FAKE_MDNS_BODY"] = "nutscan-ABC\t_adb-tls-connect._tcp\t192.168.1.9:40001\n"
        try:
            adb = Adb(path=sys.executable, prefix_args=[str(HERE / "fake_adb.py")])
            services = fetch_mdns(adb)
            self.assertEqual(services[0].address, "192.168.1.9:40001")
            self.assertIn("Successfully paired", adb.pair("192.168.1.9:37123", "123456"))
            self.assertIn("connected", adb.connect("192.168.1.9:40001"))
        finally:
            os.environ.pop("FAKE_MDNS", None)
            os.environ.pop("FAKE_MDNS_BODY", None)


class QrCanvasTests(unittest.TestCase):
    def setUp(self):
        try:
            import tkinter as tk
        except Exception as exc:  # noqa: BLE001
            self.skipTest("ไม่มีจอสำหรับ Tkinter: %s" % exc)
        self.tk = tk
        try:
            self.root = tk.Tk()
        except tk.TclError as exc:
            self.skipTest("เปิดหน้าต่างไม่ได้: %s" % exc)
        self.root.withdraw()

    def tearDown(self):
        if getattr(self, "_find_adb", None) is not None:
            import nutscan.adb as adbmod
            adbmod.find_adb = self._find_adb
            showerror, showinfo, askyesno = self._dialogs
            self._gui.messagebox.showerror = showerror
            self._gui.messagebox.showinfo = showinfo
            self._gui.messagebox.askyesno = askyesno
        if getattr(self, "_creds", None) is not None:
            self._gui.new_pairing_credentials = self._creds
        if getattr(self, "root", None) is not None:
            self.root.destroy()

    def test_canvas_draws_every_dark_module(self):
        from nutscan.gui import paint_qr_canvas
        matrix = encode(ADB_PAYLOAD).matrix()
        canvas = self.tk.Canvas(self.root)
        dark = sum(sum(row) for row in matrix)
        size = paint_qr_canvas(canvas, matrix, "#000000", "#ffffff", module_px=4)
        self.assertEqual(size, len(matrix) * 4)
        self.assertEqual(len(canvas.find_all()), dark)
        self.assertEqual(int(canvas.cget("width")), size)

    def _app(self, adb):
        import nutscan.adb as adbmod
        import nutscan.gui as gui
        if not hasattr(self, "_find_adb"):
            self._find_adb = adbmod.find_adb
            self._gui = gui
            self._dialogs = (gui.messagebox.showerror, gui.messagebox.showinfo, gui.messagebox.askyesno)
        gui.messagebox.showerror = lambda *args, **kwargs: None
        gui.messagebox.showinfo = lambda *args, **kwargs: None
        gui.messagebox.askyesno = lambda *args, **kwargs: False
        adbmod.find_adb = lambda: None
        app = gui.NutScanApp(self.root)
        adb.path = "fake-adb"
        app.adb = adb
        return app

    def _pump(self, start, seconds=4):
        """รัน mainloop จริง เพราะเธรดพื้นหลังเรียก root.after ได้เฉพาะตอนลูปหลักทำงาน"""
        self.root.after(50, start)
        self.root.after(int(seconds * 1000), self.root.quit)
        self.root.mainloop()

    def test_qr_dialog_pairs_and_connects_without_typing(self):
        import nutscan.gui as gui
        adb = ScriptedAdb()
        app = self._app(adb)
        seen = {}

        def start():
            self._creds = gui.new_pairing_credentials
            gui.new_pairing_credentials = lambda: ("nutscan-TESTNAME01", "secretpass12")
            app.do_qr_pair()
            texts = [w.cget("text") for w in app._qr_win.winfo_children() if w.winfo_class() == "Label"]
            seen["help"] = any("จับคู่อุปกรณ์ด้วยคิวอาร์โค้ด" in text for text in texts)
            seen["drawn"] = sum(len(child.find_all()) for frame in app._qr_win.winfo_children()
                                if frame.winfo_class() == "Frame" for child in frame.winfo_children()
                                if child.winfo_class() == "Canvas")

        self._pump(start)
        self.assertTrue(seen["help"])
        self.assertGreater(seen["drawn"], 100)
        self.assertEqual(adb.pair_args, ("192.168.1.50:37123", "secretpass12"))
        self.assertEqual(adb.connected, ["192.168.1.50:41234"])
        self.assertIn("เชื่อมต่อสำเร็จ", app.logbox.get("1.0", "end"))
        self.assertIn("192.168.1.50:41234", app.device_var.get())

    def test_discover_one_device_connects_from_the_dialog(self):
        adb = FixedAdb(
            "List of discovered mdns services\n"
            "adb-ONE\t_adb-tls-connect._tcp\t192.168.1.20:41000\n")
        app = self._app(adb)
        self._pump(app.do_wifi_discover)
        self.assertEqual(adb.connected, ["192.168.1.20:41000"])
        self.assertIn("เชื่อมต่อสำเร็จ", app.logbox.get("1.0", "end"))
        self.assertIn("192.168.1.20:41000", app.device_var.get())


if __name__ == "__main__":
    unittest.main(verbosity=2)
