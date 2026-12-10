# -*- coding: utf-8 -*-
"""
สร้างไฟล์ APK สำหรับทดสอบ: ZIP + APK Signing Block (v2/v3) ตามโครงสร้างจริง
ลายเซ็นข้างในเป็นค่าหลอก (NutScan อ่านแค่ใบรับรอง ไม่ได้ตรวจความถูกต้องของลายเซ็น)
"""

import io
import struct
import zipfile

V2_ID = 0x7109871A
V3_ID = 0xF05368C0


def _lp(b):
    return struct.pack("<I", len(b)) + b


def _signer(cert_der):
    digests = _lp(_lp(struct.pack("<I", 0x0103) + _lp(b"\x00" * 32)))
    certs = _lp(_lp(cert_der))
    signed_data = digests + certs + _lp(b"")
    sigs = _lp(_lp(struct.pack("<I", 0x0103) + _lp(b"\x01" * 256)))
    return _lp(signed_data) + sigs + _lp(b"\x30\x00")


def build_apk(path, cert_der, files=None, scheme_ids=(V2_ID,)):
    files = files or {"AndroidManifest.xml": b"<manifest/>", "classes.dex": b"dex\n035"}
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_STORED) as z:
        for name, data in files.items():
            z.writestr(name, data)
    raw = buf.getvalue()
    eocd = raw.rfind(b"PK\x05\x06")
    cd_offset = struct.unpack_from("<I", raw, eocd + 16)[0]

    pairs = b""
    for sid in scheme_ids:
        value = _lp(_lp(_signer(cert_der)))
        pairs += struct.pack("<Q", len(value) + 4) + struct.pack("<I", sid) + value
    size = len(pairs) + 8 + 16
    block = struct.pack("<Q", size) + pairs + struct.pack("<Q", size) + b"APK Sig Block 42"

    new_cd_offset = cd_offset + len(block)
    out = raw[:cd_offset] + block + raw[cd_offset:]
    e = eocd + len(block)
    out = out[:e + 16] + struct.pack("<I", new_cd_offset) + out[e + 20:]
    with open(path, "wb") as f:
        f.write(out)
    return path
