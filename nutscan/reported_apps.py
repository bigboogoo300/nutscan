# -*- coding: utf-8 -*-
# นำมาจาก NutScan ตัวเดิม (NutScan_project, พ.ย. 2026) — ข้อมูลอ้างอิงของร้าน
"""ชื่อแอปบังหน้า (ล้างขยะ/PDF/จัดการไฟล์/เครื่องคิดเลข) ที่นักวิจัยเคยรายงานว่าเป็นมัลแวร์บน Play Store (ราวปี 2020–2025)

สำคัญ: นี่คือ "ชื่อที่แสดง" ไม่ใช่ package ID และ ADB อ่านชื่อที่แสดงของแอปไม่ได้ จึงเอาไปใส่รายชื่อแพ็กเกจอันตราย
(ซึ่งจับด้วย package ID) ไม่ได้ และห้ามลบเพราะชื่อตรงอย่างเดียว — ชื่อเช่น "PDF Reader" มีแอปสุจริตใช้เหมือนกันมาก
ใช้ 2 อย่าง: (1) ค้นเทียบกับชื่อที่เห็นบนมือถือ (2) ความรู้ว่าแอปประเภทไหนถูกใช้บังหน้า -> ตรวจพฤติกรรมในเครื่องแทน
(แอปเครื่องมือ + ขอสิทธิ์ติดตั้งแอปอื่น/Accessibility/SMS/วาดทับ ดู android.analyze)
ที่มา: เอกสารที่ผู้ใช้ส่งมา (BleepingComputer, Bitdefender, gHacks, Tom's Guide, IBTimes ฯลฯ) — ยังไม่ได้ตรวจซ้ำกับต้นทางทีละรายการ
"""
import re

SOURCE = "เอกสารที่ผู้ใช้รวบรวม (อ้างอิงข่าว BleepingComputer/Bitdefender/gHacks/Tom's Guide/IBTimes) ยังไม่ได้ตรวจซ้ำรายตัว"
CAUTION = ("Google ลบแอปเหล่านี้ออกจากสโตร์แล้ว แต่ถ้าเคยติดตั้งไว้อาจยังอยู่ในเครื่อง · ชื่อซ้ำกับแอปสุจริตได้ — "
           "ดูผู้พัฒนาและพฤติกรรมประกอบ ไม่ใช่ลบเพราะชื่อตรงอย่างเดียว · กลุ่ม Anatsa ออกแอปบังหน้าตัวใหม่ทุกรอบ ลิสต์ไม่มีวันครบ")

# หมวด -> (ตระกูลในตาราง families สำหรับวิธีกำจัด)
KIND_GROUP = {"ล้างขยะ/เร่งเครื่อง": None, "PDF/เอกสาร/จัดการไฟล์": None, "เครื่องคิดเลข": None}

# (ชื่อที่แสดง, หมวด, มัลแวร์ที่ปล่อย, กลุ่มวิธีกำจัด, หมายเหตุ, ชื่อทั่วไปเกินไปจนจับด้วยชื่ออย่างเดียวไม่ได้)
_ROWS = [
    ("Phone Cleaner - File Explorer", "ล้างขยะ/เร่งเครื่อง", "Anatsa", "bank", "", False),
    ("Phone Cleaner: File Explorer", "ล้างขยะ/เร่งเครื่อง", "Anatsa", "bank", "", False),
    ("Atom Clean-Booster, Antivirus", "ล้างขยะ/เร่งเครื่อง", "SharkBot", "bank", "", False),
    ("Antivirus, Super Cleaner", "ล้างขยะ/เร่งเครื่อง", "SharkBot", "bank", "", False),
    ("Alpha Antivirus, Cleaner", "ล้างขยะ/เร่งเครื่อง", "SharkBot", "bank", "", False),
    ("Powerful Cleaner, Antivirus", "ล้างขยะ/เร่งเครื่อง", "SharkBot", "bank", "", False),
    ("Center Security - Antivirus", "ล้างขยะ/เร่งเครื่อง", "SharkBot", "bank", "", False),
    ("LiteCleaner M", "ล้างขยะ/เร่งเครื่อง", "SharkBot", "bank", "", False),
    ("Junk Cleaner", "ล้างขยะ/เร่งเครื่อง", "HiddenAds", "adware", "ซ่อนไอคอนแล้วเด้งโฆษณา · ชื่อทั่วไป", True),
    ("EasyCleaner", "ล้างขยะ/เร่งเครื่อง", "HiddenAds", "adware", "ซ่อนไอคอนแล้วเด้งโฆษณา", False),
    ("Power Doctor", "ล้างขยะ/เร่งเครื่อง", "HiddenAds", "adware", "ซ่อนไอคอนแล้วเด้งโฆษณา", False),
    ("Super Clean", "ล้างขยะ/เร่งเครื่อง", "HiddenAds", "adware", "ซ่อนไอคอนแล้วเด้งโฆษณา · ชื่อทั่วไป", True),
    ("Full Clean", "ล้างขยะ/เร่งเครื่อง", "HiddenAds", "adware", "ซ่อนไอคอนแล้วเด้งโฆษณา · ชื่อทั่วไป", True),
    ("Fingertip Cleaner", "ล้างขยะ/เร่งเครื่อง", "HiddenAds", "adware", "ซ่อนไอคอนแล้วเด้งโฆษณา", False),
    ("Quick Cleaner", "ล้างขยะ/เร่งเครื่อง", "HiddenAds", "adware", "ซ่อนไอคอนแล้วเด้งโฆษณา · ชื่อทั่วไป", True),
    ("Keep Clean", "ล้างขยะ/เร่งเครื่อง", "HiddenAds", "adware", "ซ่อนไอคอนแล้วเด้งโฆษณา · ชื่อทั่วไป", True),
    ("Windy Clean", "ล้างขยะ/เร่งเครื่อง", "HiddenAds", "adware", "ซ่อนไอคอนแล้วเด้งโฆษณา", False),
    ("Carpet Clean", "ล้างขยะ/เร่งเครื่อง", "HiddenAds", "adware", "ซ่อนไอคอนแล้วเด้งโฆษณา", False),
    ("Cool Clean", "ล้างขยะ/เร่งเครื่อง", "HiddenAds", "adware", "ซ่อนไอคอนแล้วเด้งโฆษณา · ชื่อทั่วไป", True),
    ("Strong Clean", "ล้างขยะ/เร่งเครื่อง", "HiddenAds", "adware", "ซ่อนไอคอนแล้วเด้งโฆษณา", False),
    ("Meteor Clean", "ล้างขยะ/เร่งเครื่อง", "HiddenAds", "adware", "ซ่อนไอคอนแล้วเด้งโฆษณา", False),
    ("PDF Reader - Edit & View PDF", "PDF/เอกสาร/จัดการไฟล์", "Anatsa (ชุดแรก)", "bank", "ชื่อทั่วไป", True),
    ("PDF Reader & Editor", "PDF/เอกสาร/จัดการไฟล์", "Anatsa (ชุดแรก)", "bank", "ชื่อทั่วไป", True),
    ("All Document Reader & Editor", "PDF/เอกสาร/จัดการไฟล์", "Anatsa (ชุดแรก)", "bank", "ชื่อทั่วไป", True),
    ("All Document Reader and Viewer", "PDF/เอกสาร/จัดการไฟล์", "Anatsa (ชุดแรก)", "bank", "ชื่อทั่วไป", True),
    ("PDF Viewer - File Explorer", "PDF/เอกสาร/จัดการไฟล์", "Anatsa (ชุดถัดมา)", "bank", "ชื่อทั่วไป", True),
    ("PDF Reader - Viewer & Editor", "PDF/เอกสาร/จัดการไฟล์", "Anatsa (ชุดถัดมา)", "bank", "ชื่อทั่วไป", True),
    ("PDF Reader: File Manager", "PDF/เอกสาร/จัดการไฟล์", "Anatsa (ชุดถัดมา)", "bank", "ชื่อทั่วไป", True),
    ("PDF Reader & File Manager", "PDF/เอกสาร/จัดการไฟล์", "Anatsa (ชุดถัดมา)", "bank", "ชื่อทั่วไป", True),
    ("QR Reader & File Manager", "PDF/เอกสาร/จัดการไฟล์", "Anatsa (ชุดถัดมา)", "bank", "ชื่อทั่วไป", True),
    ("Document Viewer – File Reader", "PDF/เอกสาร/จัดการไฟล์", "Anatsa (ปี 2025)", "bank", "ชื่อทั่วไป", True),
    ("Document Reader – File Manager", "PDF/เอกสาร/จัดการไฟล์", "Anatsa (ปี 2025)", "bank", "ชื่อทั่วไป", True),
    ("X-File Manager", "PDF/เอกสาร/จัดการไฟล์", "SharkBot", "bank", "", False),
    ("FileVoyager", "PDF/เอกสาร/จัดการไฟล์", "SharkBot", "bank", "", False),
    ("File Recovery & Data Recovery", "PDF/เอกสาร/จัดการไฟล์", "สปายแวร์ดูดข้อมูล", "spy", "ชื่อทั่วไป", True),
    ("File Manager (ผู้พัฒนา Wang Tom)", "PDF/เอกสาร/จัดการไฟล์", "สปายแวร์ดูดข้อมูล", "spy",
     "เฉพาะตัวที่ผู้พัฒนาชื่อ Wang Tom — ชื่อ File Manager เฉยๆ มีแอปสุจริตมาก", True),
    ("Mestox Calculator", "เครื่องคิดเลข", "Mestox (ดูดคริปโต)", "bank",
     "ภายหลังเปลี่ยนชื่อเป็น WalletConnect – Crypto Wallet · ดูดเงินคริปโตเหยื่อกว่า 150 ราย รวมราว 70,000 ดอลลาร์", False),
    ("WalletConnect – Crypto Wallet", "เครื่องคิดเลข", "Mestox (ดูดคริปโต)", "bank",
     "ชื่อใหม่ของ Mestox Calculator (ไม่ใช่ WalletConnect ตัวจริง)", False),
    ("계산기 (Calculator)", "เครื่องคิดเลข", "Clicker (ชุด 16 แอป)", "adware", "ชื่อทั่วไป", True),
    ("Mcmccalculator Free", "เครื่องคิดเลข", "Tekya", "adware", "", False),
    ("Calculatepro", "เครื่องคิดเลข", "Tekya", "adware", "", False),
]


def _norm(text):
    return re.sub(r"[^0-9a-z฀-๿가-힯]+", "", (text or "").lower())


def _build():
    out = []
    for name, kind, fam, grp, note, generic in _ROWS:
        out.append({"name": name, "kind": kind, "family": fam, "group": grp, "note": note, "generic": generic,
                    "key": _norm(name), "source": SOURCE})
    return out


REPORTED = _build()


def count():
    return len(REPORTED)


def search(query=""):
    q = _norm(query)
    raw = (query or "").strip().lower()
    return [r for r in REPORTED if not q or q in r["key"] or raw in (r["family"] + r["kind"] + r["note"]).lower()]


def match(label):
    """เทียบชื่อที่เห็นบนมือถือ: คืนรายการที่ชื่อตรง (ไม่สนตัวพิมพ์/เครื่องหมาย) พร้อมธง generic
    generic=True คือชื่อที่แอปสุจริตใช้ซ้ำได้มาก — ต้องดูผู้พัฒนา/พฤติกรรมประกอบ"""
    k = _norm(label)
    if not k:
        return []
    return [r for r in REPORTED if r["key"] == k]
