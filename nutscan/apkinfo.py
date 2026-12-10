# -*- coding: utf-8 -*-
"""
อ่านลายเซ็นและไลบรารีจากไฟล์ APK โดยไม่ต้องใช้ apksigner/Java

- APK Signature Scheme v2/v3 (APK Signing Block)
- v1 (JAR signing: META-INF/*.RSA|DSA|EC ที่เป็น PKCS#7)
- รายชื่อไลบรารี native (.so) และหาไลบรารี hook (Frida/Dobby/Pine)
"""

import hashlib
import re
import struct
import zipfile
import zlib
from pathlib import Path
from dataclasses import dataclass, field

from .config import AOSP_TEST_KEYS, HOOK_LIB_PATTERN

APK_SIG_MAGIC = b"APK Sig Block 42"
SCHEME_IDS = {0x7109871A: "v2", 0xF05368C0: "v3", 0x1B93AD61: "v3.1"}


class ApkError(Exception):
    pass


# --------------------------------------------------------------------------- #
#  DER (ASN.1) แบบย่อ
# --------------------------------------------------------------------------- #
def _der_header(buf, off):
    """คืน (tag, เริ่มค่า, จบค่า) ของ element ที่ off"""
    if off + 2 > len(buf):
        raise ApkError("DER สั้นเกินไป")
    tag = buf[off]
    length = buf[off + 1]
    off += 2
    if length & 0x80:
        n = length & 0x7F
        if n == 0 or n > 4:
            raise ApkError("ไม่รองรับความยาว DER แบบนี้")
        length = int.from_bytes(buf[off:off + n], "big")
        off += n
    end = off + length
    if end > len(buf):
        raise ApkError("DER เกินขอบข้อมูล")
    return tag, off, end


def _der_children(buf, start, end):
    off = start
    while off < end:
        tag, vs, ve = _der_header(buf, off)
        yield tag, off, vs, ve
        off = ve


NAME_OIDS = {
    bytes.fromhex("550403"): "CN", bytes.fromhex("55040a"): "O", bytes.fromhex("55040b"): "OU",
    bytes.fromhex("550406"): "C", bytes.fromhex("550407"): "L", bytes.fromhex("550408"): "ST",
    bytes.fromhex("2a864886f70d010901"): "emailAddress",
}


def _parse_name(buf, start, end):
    parts = []
    for _t, _o, svs, sve in _der_children(buf, start, end):          # SET
        for _t2, _o2, avs, ave in _der_children(buf, svs, sve):      # SEQ {oid, value}
            items = list(_der_children(buf, avs, ave))
            if len(items) < 2:
                continue
            _, _, ovs, ove = items[0]
            _, _, vvs, vve = items[1]
            key = NAME_OIDS.get(bytes(buf[ovs:ove]), "OID")
            raw = bytes(buf[vvs:vve])
            try:
                val = raw.decode("utf-16-be") if items[1][0] == 0x1E else raw.decode("utf-8")
            except UnicodeDecodeError:
                val = raw.decode("latin-1")
            parts.append("%s=%s" % (key, val))
    return ", ".join(parts)


def cert_subject(der):
    """ดึง subject ของใบรับรอง X.509 (DER)"""
    try:
        _, vs, ve = _der_header(der, 0)                     # Certificate
        _, tvs, tve = _der_header(der, vs)                  # tbsCertificate
        fields = list(_der_children(der, tvs, tve))
        if fields and fields[0][0] == 0xA0:                 # [0] version
            fields = fields[1:]
        # serial, signature, issuer, validity, subject
        _, _, svs, sve = fields[4]
        return _parse_name(der, svs, sve)
    except (ApkError, IndexError):
        return ""


def java_hashcode(data):
    """Arrays.hashCode(byte[]) แบบ Java — ค่าที่ dumpsys แสดงใน signatures:[...]"""
    h = 1
    for b in data:
        h = (31 * h + (b - 256 if b > 127 else b)) & 0xFFFFFFFF
    return "%x" % h


# --------------------------------------------------------------------------- #
#  ลายเซ็น v2/v3
# --------------------------------------------------------------------------- #
def _lp(buf, off):
    if off + 4 > len(buf):
        raise ApkError("ข้อมูลลายเซ็นไม่ครบ")
    n = struct.unpack_from("<I", buf, off)[0]
    if off + 4 + n > len(buf):
        raise ApkError("ข้อมูลลายเซ็นเกินขอบ")
    return buf[off + 4:off + 4 + n], off + 4 + n


def _signing_block(f, size):
    tail_len = min(size, 65535 + 22)
    f.seek(size - tail_len)
    tail = f.read(tail_len)
    i = tail.rfind(b"PK\x05\x06")
    if i < 0:
        raise ApkError("ไม่ใช่ไฟล์ ZIP/APK")
    cd_offset = struct.unpack_from("<I", tail, i + 16)[0]
    if cd_offset < 32:
        return None
    f.seek(cd_offset - 24)
    footer = f.read(24)
    if footer[8:] != APK_SIG_MAGIC:
        return None
    block_size = struct.unpack_from("<Q", footer, 0)[0]
    start = cd_offset - block_size - 8
    if start < 0:
        raise ApkError("APK Signing Block เสีย")
    f.seek(start)
    block = f.read(block_size + 8)
    if struct.unpack_from("<Q", block, 0)[0] != block_size:
        raise ApkError("ขนาด APK Signing Block ไม่ตรงกัน")
    return block[8:-24]


def _v2v3_certs(pairs):
    found = {}
    off = 0
    while off + 12 <= len(pairs):
        plen = struct.unpack_from("<Q", pairs, off)[0]
        pid = struct.unpack_from("<I", pairs, off + 8)[0]
        value = pairs[off + 12:off + 8 + plen]
        off += 8 + plen
        scheme = SCHEME_IDS.get(pid)
        if not scheme:
            continue
        certs = []
        signers, _ = _lp(value, 0)
        so = 0
        while so < len(signers):
            signer, so = _lp(signers, so)
            signed_data, _ = _lp(signer, 0)
            _digests, o = _lp(signed_data, 0)
            cert_seq, _ = _lp(signed_data, o)
            co = 0
            while co < len(cert_seq):
                c, co = _lp(cert_seq, co)
                certs.append(bytes(c))
        found[scheme] = certs
    return found


# --------------------------------------------------------------------------- #
#  ลายเซ็น v1 (PKCS#7)
# --------------------------------------------------------------------------- #
def pkcs7_certs(der):
    _, vs, ve = _der_header(der, 0)                         # ContentInfo
    kids = list(_der_children(der, vs, ve))
    if len(kids) < 2 or kids[1][0] != 0xA0:
        raise ApkError("PKCS#7 ไม่ถูกต้อง")
    _, _, evs, eve = kids[1]
    _, sds, sde = _der_header(der, evs)                     # SignedData
    certs = []
    for tag, hs, cvs, cve in _der_children(der, sds, sde):
        if tag == 0xA0:                                     # [0] IMPLICIT certificates
            for _t, chs, _cvs, cce in _der_children(der, cvs, cve):
                certs.append(bytes(der[chs:cce]))
    return certs


# --------------------------------------------------------------------------- #
#  ผลการวิเคราะห์
# --------------------------------------------------------------------------- #
@dataclass
class CertInfo:
    sha256: str
    subject: str
    hashcode: str
    aosp_key: str = ""      # ชื่อ test key ของ AOSP ถ้าตรง

    @property
    def is_debug(self):
        return "CN=Android Debug" in self.subject

    @property
    def weak_key_label(self):
        if self.aosp_key:
            return "test key สาธารณะของ AOSP (%s)" % self.aosp_key
        if self.is_debug:
            return "debug key ของนักพัฒนา (Android Debug)"
        return ""


@dataclass
class ApkInfo:
    schemes: list = field(default_factory=list)
    certs: list = field(default_factory=list)          # CertInfo ของผู้เซ็นหลัก
    native_libs: list = field(default_factory=list)
    hook_libs: list = field(default_factory=list)
    errors: list = field(default_factory=list)

    @property
    def cert_sha256(self):
        return [c.sha256 for c in self.certs]

    @property
    def weak_keys(self):
        return [c.weak_key_label for c in self.certs if c.weak_key_label]


def make_cert_info(der):
    sha = hashlib.sha256(der).hexdigest()
    return CertInfo(sha256=sha, subject=cert_subject(der), hashcode=java_hashcode(der),
                    aosp_key=AOSP_TEST_KEYS.get(sha, ("",))[0])


def analyze_apk(path, extra_paths=()):
    """วิเคราะห์ base APK (+ split APK สำหรับหาไลบรารี)"""
    info = ApkInfo()
    with open(path, "rb") as f:
        f.seek(0, 2)
        size = f.tell()
        try:
            pairs = _signing_block(f, size)
            if pairs is not None:
                by_scheme = _v2v3_certs(pairs)
                info.schemes = sorted(by_scheme)
                # v3 มาก่อน (รองรับการหมุนคีย์) แล้วค่อย v2
                for s in ("v3.1", "v3", "v2"):
                    if by_scheme.get(s):
                        info.certs = [make_cert_info(c) for c in by_scheme[s]]
                        break
        except (ApkError, struct.error, ValueError, OSError) as e:
            info.errors.append("อ่าน APK Signing Block ไม่ได้: %s" % e)
    hook_re = re.compile(HOOK_LIB_PATTERN, re.I)
    for p in [path, *extra_paths]:
        try:
            with zipfile.ZipFile(p) as z:
                names = z.namelist()
                if p == path:
                    sig_files = [n for n in names if re.match(r"^META-INF/[^/]+\.(RSA|DSA|EC)$", n, re.I)]
                    if sig_files:
                        info.schemes.insert(0, "v1")
                        if not info.certs:
                            try:
                                info.certs = [make_cert_info(c) for c in pkcs7_certs(z.read(sig_files[0]))]
                            except (ApkError, IndexError, ValueError) as e:
                                info.errors.append("อ่านลายเซ็น v1 ไม่ได้: %s" % e)
                for n in names:
                    if n.startswith("lib/") and n.endswith(".so"):
                        info.native_libs.append(n)
                        if hook_re.search(n.rsplit("/", 1)[-1]):
                            info.hook_libs.append(n)
                    elif n.startswith("assets/") and hook_re.search(n.rsplit("/", 1)[-1]):
                        info.hook_libs.append(n)
        except (zipfile.BadZipFile, zlib.error, NotImplementedError, UnicodeDecodeError, ValueError,
                OSError, EOFError, struct.error):
            # มัลแวร์บางตัวแก้ ZIP ให้เครื่องมือเปิดไม่ได้ แต่ Android ยังติดตั้งได้ → นับเป็นสัญญาณ ไม่ใช่ล่ม
            info.errors.append("ไฟล์ ZIP ผิดรูปแบบ (เทคนิคกันการวิเคราะห์): %s" % Path(p).name)
    if not info.certs and not info.errors:
        info.errors.append("ไม่พบลายเซ็นในไฟล์")
    return info
