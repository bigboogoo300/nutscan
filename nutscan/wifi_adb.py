# -*- coding: utf-8 -*-
"""จับคู่และเชื่อมต่อ Wireless debugging แบบไม่ต้องพิมพ์ IP / รหัส

ช่างสแกน QR (เหมือน Android Studio) หรือให้โปรแกรมหาเครื่องที่เปิด
การแก้ไขข้อบกพร่องแบบไร้สายอยู่ในวง WiFi เดียวกัน ผ่าน `adb mdns services`
ที่มากับ platform-tools — ไม่ต้องติดตั้งไลบรารีค้นหาเครือข่ายเพิ่ม

กรอก IP:พอร์ต เองยังใช้ได้ เมื่อเครือข่ายบล็อก mDNS หรือมือถือเก่ากว่า Android 11
"""

import re
import time

from .adb import AdbError

PAIRING_TYPE = "_adb-tls-pairing._tcp"
CONNECT_TYPE = "_adb-tls-connect._tcp"

STATUS_WAIT = "รอสแกน QR"
STATUS_PAIRING = "กำลังจับคู่"
STATUS_CONNECTING = "กำลังเชื่อมต่อ"
STATUS_DONE = "เชื่อมต่อสำเร็จ!"

MDNS_UNAVAILABLE = (
    "ค้นหาเครื่องผ่าน WiFi ไม่ได้ — ADB รุ่นนี้ไม่รองรับ mDNS หรือถูกปิดไว้\n"
    "ใช้ช่องกรอก IP:พอร์ต และรหัสด้านล่างแทน"
)

_LINE = re.compile(
    r"^(?P<name>.+?)\s+"
    r"(?P<type>_adb(?:-tls-(?:pairing|connect))?\._tcp\.?)\s+"
    r"(?P<addr>\S+)\s*$"
)
_HOST_PORT = re.compile(r"^([A-Za-z0-9._-]+):(\d+)$")
_BRACKET_PORT = re.compile(r"^\[([^\]]+)\]:(\d+)$")


class MdnsUnavailable(AdbError):
    def __init__(self, message=None):
        AdbError.__init__(self, message or MDNS_UNAVAILABLE)


class PairingCancelled(Exception):
    """ผู้ใช้ปิดหน้าต่างหรือกดยกเลิก ระหว่างรอสแกน QR"""


class MdnsService(object):
    """บริการหนึ่งรายการจาก `adb mdns services`"""

    def __init__(self, name, service_type, address, host, port):
        self.name = name
        self.service_type = service_type
        self.address = address
        self.host = host
        self.port = port

    @property
    def kind(self):
        if self.service_type == PAIRING_TYPE:
            return "pairing"
        if self.service_type == CONNECT_TYPE:
            return "connect"
        if self.service_type == "_adb._tcp":
            return "legacy"
        return "other"

    def __repr__(self):
        return "MdnsService(%r, %r, %r)" % (self.name, self.service_type, self.address)


def mdns_unsupported(text):
    """ข้อความจาก adb แปลว่าคำสั่ง mdns ใช้ไม่ได้ (คนละเรื่องกับ 'ยังไม่พบเครื่อง')"""
    low = (text or "").lower()
    if "unknown command" in low or "unrecognized" in low or "invalid command" in low:
        return True
    if "not implemented" in low:
        return True
    if "mdns" in low and any(word in low for word in ("unavailable", "not available", "not supported", "disabled")):
        return True
    return False


def normalize_endpoint(text):
    """แปลงสิ่งที่ช่างพิมพ์ให้เป็น host:port ที่ `adb pair` / `adb connect` รับ หรือ None ถ้ารูปแบบไม่ถูก

    รองรับ IPv4, ชื่อโฮสต์, IPv6 ในวงเล็บ และ IPv6 ที่ไม่มีวงเล็บ (ใช้โคลอนสุดท้ายเป็นพอร์ต)
    """
    text = (text or "").strip()
    if not text or any(ch.isspace() for ch in text):
        return None
    bracket = _BRACKET_PORT.match(text)
    if bracket:
        host, port = bracket.group(1), int(bracket.group(2))
        if host and 1 <= port <= 65535:
            return "[%s]:%d" % (host, port)
        return None
    if text.count(":") >= 2:
        host, port_s = text.rsplit(":", 1)
        if host and port_s.isdigit():
            port = int(port_s)
            if 1 <= port <= 65535:
                return "[%s]:%d" % (host, port)
        return None
    plain = _HOST_PORT.match(text)
    if not plain:
        return None
    port = int(plain.group(2))
    if not 1 <= port <= 65535:
        return None
    return "%s:%d" % (plain.group(1), port)


def host_key(host):
    """ใช้เทียบว่าสองที่อยู่เป็นเครื่องเดียวกัน (ไม่สนตัวพิมพ์และ zone id ของ IPv6)"""
    text = (host or "").strip().lower()
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    return text.split("%", 1)[0]


def parse_mdns_services(text):
    """อ่านผล `adb mdns services` ได้หลายรูปแบบที่เจอบน platform-tools จริง

    บรรทัดเสีย / หัวตาราง / บรรทัดว่างถูกข้าม ไม่โยน exception
    ที่อยู่ IPv6 ถูกใส่วงเล็บให้พร้อมส่งต่อให้ adb
    """
    found = []
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line or line.lower().startswith("list of discovered"):
            continue
        match = _LINE.match(line)
        if not match:
            continue
        address = normalize_endpoint(match.group("addr"))
        if not address:
            continue
        host, port_s = _split_host_port(address)
        service_type = match.group("type").strip().rstrip(".").lower()
        if not service_type.startswith("_adb"):
            continue
        name = " ".join(match.group("name").strip().rstrip(".").split())
        if not name:
            continue
        found.append(MdnsService(name, service_type, address, host, int(port_s)))
    return found


def _split_host_port(address):
    if address.startswith("["):
        host, port_s = address[1:].split("]:", 1)
        return host, port_s
    host, port_s = address.rsplit(":", 1)
    return host, port_s


def service_name_matches(instance, wanted):
    """ชื่อ mDNS ตรงกับชื่อใน QR หรือไม่ (ไม่สนตัวพิมพ์, ยอมรับ suffix ' (2)' ตอนชื่อซ้ำ)"""
    inst = " ".join((instance or "").strip().lower().split())
    want = " ".join((wanted or "").strip().lower().split())
    if not inst or not want:
        return False
    if inst == want:
        return True
    return inst.startswith(want + " (") and inst.endswith(")")


def fetch_mdns(adb):
    """เรียก adb แล้วคืนรายการบริการ โยน MdnsUnavailable ถ้าคำสั่ง mdns ใช้ไม่ได้"""
    try:
        text = adb.mdns_services()
    except AdbError as err:
        if mdns_unsupported(str(err)):
            raise MdnsUnavailable()
        raise
    if mdns_unsupported(text):
        raise MdnsUnavailable()
    return parse_mdns_services(text)


def discover_connect_targets(adb):
    """มือถือที่เปิด Wireless debugging และพร้อมเชื่อม (บริการ _adb-tls-connect)"""
    seen = set()
    found = []
    for service in fetch_mdns(adb):
        if service.kind != "connect" or service.address in seen:
            continue
        seen.add(service.address)
        found.append(service)
    found.sort(key=lambda item: (item.name.lower(), item.address))
    return found


def connect_target(adb, service):
    """เชื่อมต่อปลายทางที่หาเจอ ถ้า adb ต่อไว้อยู่แล้วไม่สั่ง connect ซ้ำ"""
    try:
        devices = adb.devices()
    except AdbError:
        devices = []
    for device in devices:
        if device.get("state") == "device" and _same_endpoint(device.get("serial", ""), service):
            return "เชื่อมต่ออยู่แล้ว: %s" % device["serial"]
    adb.connect(service.address)
    return "เชื่อมต่อสำเร็จ! %s" % service.address


def connect_discovered(adb, index=None):
    """หาเครื่องในวง WiFi

    ไม่ระบุ index และเจอเครื่องเดียว → เชื่อมให้เลย คืน (ข้อความ, รายการ)
    เจอหลายเครื่องและไม่ระบุ index → คืน (None, รายการ) ให้ผู้เรียกเลือก
    index เริ่มที่ 1
    """
    targets = discover_connect_targets(adb)
    if not targets:
        raise AdbError(
            "ไม่พบมือถือที่เปิดการแก้ไขข้อบกพร่องแบบไร้สายในวง WiFi นี้\n"
            "เปิดบนมือถือ หรือกรอก IP:พอร์ต เอง")
    if index is None:
        if len(targets) != 1:
            return None, targets
        return connect_target(adb, targets[0]), targets
    if index < 1 or index > len(targets):
        raise AdbError("ไม่มีเครื่องลำดับที่ %d (พบ %d เครื่อง)" % (index, len(targets)))
    return connect_target(adb, targets[index - 1]), targets


def pick_connect_service(services, host):
    """เลือกบริการเชื่อมต่อที่อยู่ไอพีเดียวกับตอนจับคู่ ไม่เดาเครื่องอื่นในร้าน"""
    same = [item for item in services if item.kind == "connect" and host_key(item.host) == host_key(host)]
    return same[0] if same else None


def run_qr_pairing(adb, service_name, password, timeout=90, poll_interval=1.0, connect_wait=20,
                   sleep=None, now=None, is_cancelled=None, on_status=None):
    """รอให้มือถือสแกน QR แล้วจับคู่และเชื่อมต่อให้จนจบ

    on_status ถูกเรียกจากเธรดนี้ตามขั้น: รอสแกน QR → กำลังจับคู่ → กำลังเชื่อมต่อ → เชื่อมต่อสำเร็จ!
    ผู้เรียกฝั่ง Tkinter ต้องส่งต่อขึ้นเธรดหลักเอง
    is_cancelled คืน True = หยุด (ระหว่างรอสแกน หรือระหว่างหาพอร์ตเชื่อมต่อ)
    sleep/now แยกออกมาเพื่อให้เทสเดินเวลาเองโดยไม่รอจริง
    """
    sleep = sleep or time.sleep
    now = now or time.monotonic
    is_cancelled = is_cancelled or (lambda: False)

    def status(text):
        if on_status:
            on_status(text)

    def cancelled():
        if is_cancelled():
            raise PairingCancelled()

    status(STATUS_WAIT)
    deadline = now() + timeout
    pairing = None
    while pairing is None:
        cancelled()
        pairing = _find_pairing(_poll(adb), service_name)
        if pairing is not None:
            break
        if now() >= deadline:
            raise AdbError(
                "หมดเวลารอสแกน QR — เปิดการแก้ไขข้อบกพร่องแบบไร้สาย แล้วสแกนใหม่\n"
                "หรือกรอก IP:พอร์ต เอง")
        sleep(poll_interval)

    cancelled()
    status(STATUS_PAIRING)
    before = _ready_serials(adb)
    adb.pair(pairing.address, password)

    status(STATUS_CONNECTING)
    connect_deadline = now() + connect_wait
    last_error = None
    while True:
        cancelled()
        services = _poll(adb)
        serial = _newly_connected(adb, before, pairing.host, services)
        if serial:
            status(STATUS_DONE)
            return {"address": serial, "status": STATUS_DONE, "service": pairing.name}
        target = pick_connect_service(services, pairing.host)
        if target is not None:
            try:
                adb.connect(target.address)
            except AdbError as err:
                last_error = err
            else:
                status(STATUS_DONE)
                return {"address": target.address, "status": STATUS_DONE, "service": pairing.name}
        if now() >= connect_deadline:
            break
        sleep(poll_interval)
    if last_error is not None:
        raise AdbError("จับคู่แล้ว แต่เชื่อมต่อไม่สำเร็จ: %s" % last_error)
    raise AdbError(
        "จับคู่แล้ว แต่ยังหาพอร์ตเชื่อมต่อไม่เจอ — กด 'ค้นหาใน WiFi'\n"
        "หรือกรอก IP:พอร์ต จากหน้าหลักของการแก้ไขข้อบกพร่องแบบไร้สาย (คนละพอร์ตกับตอนจับคู่)")


def _poll(adb):
    try:
        return fetch_mdns(adb)
    except MdnsUnavailable:
        raise
    except AdbError:
        return []


def _find_pairing(services, service_name):
    for service in services:
        if service.kind == "pairing" and service_name_matches(service.name, service_name):
            return service
    return None


def _ready_serials(adb):
    try:
        devices = adb.devices()
    except AdbError:
        return set()
    return set(device["serial"] for device in devices if device.get("state") == "device")


def _is_wireless_serial(serial):
    serial = serial or ""
    return ":" in serial or "adb-tls-connect" in serial


def _newly_connected(adb, before, host, services):
    """adb รุ่นใหม่เชื่อมต่อให้เองหลัง pair — ใช้เครื่องที่โผล่มาใหม่ถ้าเป็นไอพีที่จับคู่

    ถ้ามีเครื่องไร้สายใหม่เครื่องเดียว และ mDNS ไม่ได้โฆษณาเครื่องคนละไอพี จะรับเครื่องนั้น
    (serial แบบ adb-...._adb-tls-connect ไม่มีเลขไอพี)
    """
    try:
        devices = adb.devices()
    except AdbError:
        return None
    fresh = []
    for device in devices:
        serial = device.get("serial") or ""
        if device.get("state") != "device" or serial in before or not _is_wireless_serial(serial):
            continue
        fresh.append(serial)
    key = host_key(host)
    for serial in fresh:
        if key and key in serial.lower():
            return serial
    if len(fresh) == 1:
        others = [item for item in services if item.kind == "connect" and host_key(item.host) != key]
        if not others:
            return fresh[0]
    return None


def _same_endpoint(serial, service):
    serial = serial or ""
    if serial == service.address:
        return True
    key = host_key(service.host)
    return bool(key) and key in serial.lower() and (":%d" % service.port) in serial
