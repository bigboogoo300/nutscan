# -*- coding: utf-8 -*-
"""ตัวสร้าง QR Code แบบ pure Python (ไม่ใช้ไลบรารีภายนอก)

รองรับ QR Model 2 โหมดไบต์ เวอร์ชัน 1–6 ทุกระดับ ECC
ใช้วาด QR จับคู่ Wireless debugging บน Canvas ของ Tkinter
และพิมพ์เป็นข้อความในโหมดคำสั่ง

รูปแบบที่มือถือ Android 11+ อ่านตอนกด "จับคู่อุปกรณ์ด้วยคิวอาร์โค้ด":
    WIFI:T:ADB;S:<ชื่อบริการ>;P:<รหัสผ่าน>;;
ชื่อบริการจะไปโผล่เป็นชื่อ mDNS ของ _adb-tls-pairing._tcp
"""

import random

QUIET_ZONE = 4
MAX_VERSION = 6
_ECL_BITS = {"L": 1, "M": 0, "Q": 3, "H": 2}  # 2 บิตใน format information

# จำนวนรหัสแก้ผิดต่อบล็อก / จำนวนบล็อก — ตาม ISO/IEC 18004 เวอร์ชัน 1–6
# ดัชนี 0 ไม่ใช้ เพื่อให้เลขเวอร์ชันตรงกับตำแหน่งในตาราง
_EC_LEN = {
    "L": (None, 7, 10, 15, 20, 26, 18),
    "M": (None, 10, 16, 26, 18, 24, 16),
    "Q": (None, 13, 22, 18, 26, 18, 24),
    "H": (None, 17, 28, 22, 16, 22, 28),
}
_BLOCKS = {
    "L": (None, 1, 1, 1, 1, 1, 2),
    "M": (None, 1, 1, 1, 2, 2, 4),
    "Q": (None, 1, 1, 2, 2, 4, 4),
    "H": (None, 1, 1, 2, 4, 4, 4),
}

_NAME_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"


class QrSymbol(object):
    """ตารางโมดูลของ QR (1 = เข้ม, 0 = อ่อน) ไม่รวมขอบว่าง"""

    def __init__(self, version, modules, mask, ecl):
        self.version = version
        self.modules = modules
        self.mask = mask
        self.ecl = ecl
        self.size = len(modules)

    def matrix(self, quiet=QUIET_ZONE):
        """คืนตารางสี่เหลี่ยมรวมขอบว่าง (quiet zone) กว้างเท่าสูง"""
        if quiet < 0:
            raise ValueError("quiet zone ติดลบ")
        n = self.size + 2 * quiet
        out = [[0] * n for _ in range(n)]
        for y, row in enumerate(self.modules):
            for x, bit in enumerate(row):
                out[y + quiet][x + quiet] = 1 if bit else 0
        return out


def pairing_payload(service_name, password):
    """ข้อความใน QR ตามที่ Android อ่าน: WIFI:T:ADB;S:...;P:...;;"""
    service_name = service_name or ""
    password = password or ""
    if not service_name or not password:
        raise ValueError("ชื่อบริการและรหัสผ่านต้องไม่ว่าง")
    if any(ch in ";\r\n" for ch in service_name + password):
        raise ValueError("ชื่อบริการและรหัสผ่านต้องไม่มีอัฒภาคหรือขึ้นบรรทัดใหม่")
    return "WIFI:T:ADB;S:%s;P:%s;;" % (service_name, password)


def new_pairing_credentials(rng=None):
    """สุ่มชื่อบริการและรหัสผ่านสำหรับ QR จับคู่หนึ่งครั้ง

    ชื่อขึ้นต้น nutscan- เพื่อให้ช่างเห็นใน `adb mdns services` ว่าเป็นของร้าน
    แล้วตามด้วยตัวอักษร 10 ตัว แบบที่ Android Studio ใช้ความยาวใกล้เคียงกัน
    """
    rng = rng or random.SystemRandom()
    service = "nutscan-" + "".join(rng.choice(_NAME_ALPHABET) for _ in range(10))
    password = "".join(rng.choice(_NAME_ALPHABET) for _ in range(12))
    return service, password


def encode(data, ecl="M", mask=None):
    """สร้าง QR จากข้อความหรือไบต์ คืน QrSymbol (ยังไม่ใส่ quiet zone)"""
    if ecl not in _ECL_BITS:
        raise ValueError("ระดับ ECC ไม่รู้จัก: %r" % ecl)
    if mask is not None and not (0 <= mask <= 7):
        raise ValueError("mask ต้องอยู่ระหว่าง 0 ถึง 7")
    if isinstance(data, str):
        payload = data.encode("utf-8")
    else:
        payload = bytes(data)
    version = _choose_version(len(payload), ecl)
    codewords = _pack_codewords(payload, version, ecl)
    full = _add_ecc(codewords, version, ecl)
    size = 17 + 4 * version
    modules = [[0] * size for _ in range(size)]
    function = [[False] * size for _ in range(size)]
    _draw_function_patterns(modules, function, version)
    _draw_codewords(modules, function, full)
    chosen = _choose_mask(modules, function, ecl, mask)
    return QrSymbol(version, modules, chosen, ecl)


def to_ascii(matrix):
    """วาดตาราง QR เป็นตัวอักษรเต็มบล็อก สองช่องต่อหนึ่งโมดูล (สแกนจากเทอร์มินัลได้บางเครื่อง)"""
    lines = []
    for row in matrix:
        lines.append("".join("██" if cell else "  " for cell in row))
    return "\n".join(lines)


# --------------------------------------------------------------------------- #
#  จัดบิตข้อมูล + Reed-Solomon
# --------------------------------------------------------------------------- #

def _choose_version(nbytes, ecl):
    for version in range(1, MAX_VERSION + 1):
        capacity = _data_codewords(version, ecl) * 8
        used = 4 + 8 + 8 * nbytes  # โหมดไบต์ 4 บิต + ความยาว 8 บิต (เวอร์ชัน 1–9)
        if used <= capacity:
            return version
    raise ValueError("ข้อความยาวเกิน QR ที่รองรับ (%d ไบต์)" % nbytes)


def _data_codewords(version, ecl):
    return _raw_codewords(version) - _EC_LEN[ecl][version] * _BLOCKS[ecl][version]


def _raw_modules(version):
    """จำนวนโมดูลข้อมูลรวมบิตเศษ หลังหัก finder/timing/alignment"""
    result = (16 * version + 128) * version + 64
    if version >= 2:
        count = version // 7 + 2
        result -= (25 * count - 10) * count - 55
    if version >= 7:
        result -= 36
    return result


def _raw_codewords(version):
    return _raw_modules(version) // 8


def _pack_codewords(payload, version, ecl):
    bits = []

    def add(value, n):
        for i in range(n - 1, -1, -1):
            bits.append((value >> i) & 1)

    add(0x4, 4)
    add(len(payload), 8)
    for byte in payload:
        add(byte, 8)
    capacity = _data_codewords(version, ecl) * 8
    bits.extend([0] * min(4, capacity - len(bits)))
    while len(bits) % 8:
        bits.append(0)
    pad = 0
    while len(bits) + 8 <= capacity:
        add((0xEC, 0x11)[pad % 2], 8)
        pad += 1
    out = []
    for i in range(0, len(bits), 8):
        value = 0
        for bit in bits[i:i + 8]:
            value = (value << 1) | bit
        out.append(value)
    return out


def _gf_mul(x, y):
    """คูณใน GF(256) พหุนาม 0x11D"""
    z = 0
    for i in range(7, -1, -1):
        z = (z << 1) ^ ((z >> 7) * 0x11D)
        if (y >> i) & 1:
            z ^= x
    return z


def _rs_divisor(degree):
    """ตัวหาร Reed-Solomon ไม่รวมพจน์นำ 1"""
    result = [0] * (degree - 1) + [1]
    root = 1
    for _ in range(degree):
        for j in range(degree):
            result[j] = _gf_mul(result[j], root)
            if j + 1 < degree:
                result[j] ^= result[j + 1]
        root = _gf_mul(root, 0x02)
    return result


def _rs_remainder(data, divisor):
    result = [0] * len(divisor)
    for byte in data:
        factor = byte ^ result.pop(0)
        result.append(0)
        for i, coef in enumerate(divisor):
            result[i] ^= _gf_mul(coef, factor)
    return result


def _add_ecc(data, version, ecl):
    ec_len = _EC_LEN[ecl][version]
    blocks_n = _BLOCKS[ecl][version]
    raw = _raw_codewords(version)
    short_n = blocks_n - (raw % blocks_n)
    short_len = raw // blocks_n
    divisor = _rs_divisor(ec_len)
    blocks = []
    offset = 0
    for i in range(blocks_n):
        take = short_len - ec_len + (0 if i < short_n else 1)
        chunk = list(data[offset:offset + take])
        offset += take
        ecc = _rs_remainder(chunk, divisor)
        if i < short_n:
            chunk.append(0)
        blocks.append(chunk + ecc)
    if offset != len(data):
        raise RuntimeError("แบ่งบล็อก QR ไม่ครบ")
    out = []
    for i in range(len(blocks[0])):
        for j, block in enumerate(blocks):
            if i != short_len - ec_len or j >= short_n:
                out.append(block[i])
    if len(out) != raw:
        raise RuntimeError("รหัส QR ได้ %d ไบต์ จากที่ต้องเป็น %d" % (len(out), raw))
    return out


# --------------------------------------------------------------------------- #
#  วาดลายฟังก์ชัน วางข้อมูล เลือก mask
# --------------------------------------------------------------------------- #

def _set_func(modules, function, x, y, dark):
    modules[y][x] = 1 if dark else 0
    function[y][x] = True


def _draw_function_patterns(modules, function, version):
    size = len(modules)
    for i in range(size):
        _set_func(modules, function, 6, i, i % 2 == 0)
        _set_func(modules, function, i, 6, i % 2 == 0)
    _draw_finder(modules, function, 3, 3)
    _draw_finder(modules, function, size - 4, 3)
    _draw_finder(modules, function, 3, size - 4)
    centers = _alignment_centers(version, size)
    last = len(centers) - 1
    for i, x in enumerate(centers):
        for j, y in enumerate(centers):
            if (i, j) in ((0, 0), (0, last), (last, 0)):
                continue
            _draw_alignment(modules, function, x, y)
    _draw_format(modules, function, 0, "M")  # จองที่ format ไว้ก่อน เดี๋ยวเขียนทับตาม mask จริง


def _draw_finder(modules, function, cx, cy):
    size = len(modules)
    for dy in range(-4, 5):
        for dx in range(-4, 5):
            x, y = cx + dx, cy + dy
            if 0 <= x < size and 0 <= y < size:
                _set_func(modules, function, x, y, max(abs(dx), abs(dy)) not in (2, 4))


def _draw_alignment(modules, function, cx, cy):
    for dy in range(-2, 3):
        for dx in range(-2, 3):
            _set_func(modules, function, cx + dx, cy + dy, max(abs(dx), abs(dy)) != 1)


def _alignment_centers(version, size):
    if version == 1:
        return []
    count = version // 7 + 2
    step = (version * 8 + count * 3 + 5) // (count * 4 - 4) * 2
    return list(reversed([(size - 7 - i * step) for i in range(count - 1)] + [6]))


def _format_bits(ecl, mask):
    data = (_ECL_BITS[ecl] << 3) | mask
    rem = data
    for _ in range(10):
        rem = (rem << 1) ^ ((rem >> 9) * 0x537)
    return ((data << 10) | rem) ^ 0x5412


def _draw_format(modules, function, mask, ecl):
    bits = _format_bits(ecl, mask)
    size = len(modules)

    def bit(i):
        return (bits >> i) & 1

    for i in range(6):
        _set_func(modules, function, 8, i, bit(i))
    _set_func(modules, function, 8, 7, bit(6))
    _set_func(modules, function, 8, 8, bit(7))
    _set_func(modules, function, 7, 8, bit(8))
    for i in range(9, 15):
        _set_func(modules, function, 14 - i, 8, bit(i))
    for i in range(8):
        _set_func(modules, function, size - 1 - i, 8, bit(i))
    for i in range(8, 15):
        _set_func(modules, function, 8, size - 15 + i, bit(i))
    _set_func(modules, function, 8, size - 8, True)


def _draw_codewords(modules, function, data):
    size = len(modules)
    bits = []
    for byte in data:
        for shift in range(7, -1, -1):
            bits.append((byte >> shift) & 1)
    index = 0
    total = len(bits)
    for right in range(size - 1, 0, -2):
        if right <= 6:
            right -= 1
        upward = (right + 1) & 2 == 0
        for vert in range(size):
            y = (size - 1 - vert) if upward else vert
            for shift in range(2):
                x = right - shift
                if not function[y][x] and index < total:
                    modules[y][x] = bits[index]
                    index += 1
    if index != total:
        raise RuntimeError("วางบิต QR ไม่ครบ (%d/%d)" % (index, total))


def _mask_flips(mask, x, y):
    if mask == 0:
        return (x + y) % 2 == 0
    if mask == 1:
        return y % 2 == 0
    if mask == 2:
        return x % 3 == 0
    if mask == 3:
        return (x + y) % 3 == 0
    if mask == 4:
        return (x // 3 + y // 2) % 2 == 0
    if mask == 5:
        return (x * y) % 2 + (x * y) % 3 == 0
    if mask == 6:
        return ((x * y) % 2 + (x * y) % 3) % 2 == 0
    return ((x + y) % 2 + (x * y) % 3) % 2 == 0


def _apply_mask(modules, function, mask):
    size = len(modules)
    for y in range(size):
        for x in range(size):
            if not function[y][x] and _mask_flips(mask, x, y):
                modules[y][x] ^= 1


def _penalty(modules):
    """คะแนน mask ตามสเปก (ยิ่งน้อยยิ่งอ่านง่าย) ใช้เลือก mask อัตโนมัติ"""
    size = len(modules)
    score = 0
    for horizontal in (True, False):
        for i in range(size):
            run_color, run = None, 0
            for j in range(size):
                bit = modules[i][j] if horizontal else modules[j][i]
                if bit == run_color:
                    run += 1
                    continue
                if run >= 5:
                    score += 3 + (run - 5)
                run_color, run = bit, 1
            if run >= 5:
                score += 3 + (run - 5)
        for i in range(size):
            line = [modules[i][j] if horizontal else modules[j][i] for j in range(size)]
            text = "".join(str(bit) for bit in line)
            score += 40 * (text.count("10111010000") + text.count("00001011101"))
    for y in range(size - 1):
        for x in range(size - 1):
            if modules[y][x] == modules[y][x + 1] == modules[y + 1][x] == modules[y + 1][x + 1]:
                score += 3
    dark = sum(sum(row) for row in modules)
    total = size * size
    balance = (abs(dark * 20 - total * 10) + total - 1) // total - 1
    if balance > 0:
        score += balance * 10
    return score


def _choose_mask(modules, function, ecl, forced):
    best_mask, best_score = 0, None
    masks = (forced,) if forced is not None else range(8)
    for mask in masks:
        _apply_mask(modules, function, mask)
        _draw_format(modules, function, mask, ecl)
        score = _penalty(modules)
        _apply_mask(modules, function, mask)
        if best_score is None or score < best_score:
            best_score, best_mask = score, mask
    _apply_mask(modules, function, best_mask)
    _draw_format(modules, function, best_mask, ecl)
    return best_mask
