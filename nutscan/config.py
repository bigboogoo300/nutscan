# -*- coding: utf-8 -*-
"""ค่าคงที่ น้ำหนักคะแนน และรายการอ้างอิงของ NutScan"""

import os
import platform
import sys
from pathlib import Path

APP_NAME = "NutScan"
APP_VERSION = "2.3.6"
USER_AGENT = "nutscan/" + APP_VERSION

if getattr(sys, "frozen", False):          # รันจากไฟล์ .exe (PyInstaller) → เก็บข้อมูลข้างไฟล์ .exe
    BASE_DIR = Path(sys.executable).resolve().parent
    BUNDLE_DIR = Path(getattr(sys, "_MEIPASS", BASE_DIR))
else:
    BASE_DIR = Path(__file__).resolve().parent.parent
    BUNDLE_DIR = BASE_DIR


def _is_writable_dir(path):
    try:
        path.mkdir(parents=True, exist_ok=True)
        probe = path / ".nutscan_write_test"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink(missing_ok=True)
        return True
    except OSError:
        return False


def _resolve_home_dir():
    env_home = os.environ.get("NUTSCAN_HOME")
    if env_home:
        return Path(env_home)
    if _is_writable_dir(BASE_DIR):
        return BASE_DIR
    return Path(os.environ.get("LOCALAPPDATA") or Path.home()) / "NutScan"


HOME_DIR = _resolve_home_dir()                # ที่เก็บข้อมูล (เปลี่ยนได้ด้วย NUTSCAN_HOME)
ASSETS_DIR = BUNDLE_DIR / "assets"
ICON_ICO = ASSETS_DIR / "nutscan.ico"
ICON_PNG = ASSETS_DIR / "nutscan.png"
IOC_SEED = ASSETS_DIR / "ioc_seed.yaml"
KNOWN_ADWARE = ASSETS_DIR / "known_adware.txt"
DATA_DIR = HOME_DIR / "data"
REPORT_DIR = HOME_DIR / "reports"
EVIDENCE_DIR = HOME_DIR / "evidence"          # ไฟล์ APK ที่ดึงมาเป็นหลักฐาน
CACHE_DIR = DATA_DIR / "apk_cache"            # APK ชั่วคราวระหว่างตรวจเชิงลึก
LOCAL_PT_DIR = HOME_DIR / "platform-tools"      # อยู่กับข้อมูล ไม่หายเมื่ออัปเดตโปรแกรม
OFFICIAL_DB = DATA_DIR / "official_apps.json"
BASELINE_DIR = DATA_DIR / "system_baselines"
SETTINGS_FILE = DATA_DIR / "settings.json"
IOC_CACHE = DATA_DIR / "ioc.yaml"
IOC_URL = "https://raw.githubusercontent.com/AssoEchap/stalkerware-indicators/master/ioc.yaml"

IS_WINDOWS = platform.system() == "Windows"

PLATFORM_TOOLS_URL = {
    "Windows": "https://dl.google.com/android/repository/platform-tools-latest-windows.zip",
    "Darwin": "https://dl.google.com/android/repository/platform-tools-latest-darwin.zip",
    "Linux": "https://dl.google.com/android/repository/platform-tools-latest-linux.zip",
}

# --------------------------------------------------------------------------- #
#  น้ำหนักคะแนน (ตามตารางในรายงาน "ไวรัสและมัลแวร์บนมือถือ 2026" — ปรับได้)
# --------------------------------------------------------------------------- #
WEIGHTS = {
    "ioc": 100,                  # ตรงฐานข้อมูล stalkerware
    "official_modified": 6,      # แอปธนาคาร/ทางการ ลายเซ็นไม่ตรงของจริง
    "hook_lib": 5,               # มีไลบรารี hook (Frida/Dobby/Pine)
    "accessibility": 4,
    "impersonation": 4,          # ชื่อแพ็กเกจเลียนแบบธนาคาร/หน่วยงาน
    "official_not_store": 4,     # แพ็กเกจแอปทางการ แต่ไม่ได้ลงจากสโตร์
    "test_key": 3,               # แอปทั่วไปเซ็นด้วย test/debug key
    "anti_analysis": 3,          # ไฟล์ APK ถูกแก้ให้เครื่องมือวิเคราะห์เปิดไม่ได้
    "device_admin": 3,
    "sms_default": 3,
    "sideload": 2,
    "notif_listener": 2,
    "sms_perm": 2,
    "install_packages": 2,
    "hidden_icon": 2,
    "restricted_settings": 2,
    "keyboard_sideload": 2,      # คีย์บอร์ดที่ลงจากนอกสโตร์ (keylogger)
    "overlay": 1,
    "battery_whitelist": 1,
    # กฎที่นำมาจาก NutScan ตัวเดิม
    "tool_overreach": 3,         # แอปเครื่องมือ (ไฟฉาย/QR/PDF/ล้างเครื่อง) ใช้สิทธิ์ควบคุมเครื่อง
    "fake_system": 4,            # ชื่อขึ้นต้นแบบแอประบบ แต่ลงนอกสโตร์
    "random_name": 2,            # ชื่อแพ็กเกจเป็นตัวอักษรสุ่ม (นอกสโตร์)
    "loan_data": 3,              # แอปเงินกู้ที่ได้สิทธิ์อ่านรายชื่อ/ประวัติโทร
    "popup_overlay": 4,          # เห็นหน้าต่างแสดงทับหน้าจอขณะเฝ้าดู
    "popup_focus": 3,            # ขึ้นมาอยู่หน้าจอเองขณะเฝ้าดู
    "popup_caller": 4,           # หลักฐานจาก logcat/ระบบ: สั่งเปิดหน้าจอ/เบราว์เซอร์โฆษณาเอง
    "popup_history": 2,          # ประวัติระบบ: ขึ้นหน้าจอทั้งที่ไม่มีไอคอน หรือเด้งซ้ำผิดปกติ
    # กฎเพิ่มเติม v2.3 (จับแอดแวร์เด้งจาก Play Store / Dual App / OEM)
    "usage_stats": 2,            # อ่านได้ว่าเปิดแอปอะไรอยู่ (แอดแวร์/โทรจันธนาคารใช้ดักจังหวะ)
    "full_screen_intent": 2,     # สิทธิ์เด้งหน้าจอเต็มจออัตโนมัติ (Full-Screen Intent)
    "adware_combo": 3,           # ชุดพฤติกรรมแอดแวร์ (ซ่อนไอคอน/แอปเครื่องมือ + สิทธิ์เด้ง/รันเบื้องหลัง)
    "secondary_user": 3,         # ติดตั้งซ่อนในผู้ใช้ที่ 2 (Dual App / Second Space / โปรไฟล์งาน)
    "oem_adware": 4,             # แอประบบโฆษณาแถมจากเครื่อง/ค่ายมือถือ
    # กฎเพิ่มเติม v2.3.3 (แอปขยะ/PDF แปลก ๆ ที่เห็นบนจอแต่ไม่ขึ้นในรายชื่อ)
    "sideload_junk_tool": 2,     # แอป PDF/อ่านเอกสาร/ล้างเครื่อง/บูสต์ ที่ลงนอกสโตร์ (รวมกับ sideload = น่าสงสัย)
    "store_junk_signals": 0,     # แอปเครื่องมือจากสโตร์ที่มีสัญญาณแอดแวร์ — เติมให้ถึงระดับน่าสงสัย
    "webapk": 4,                 # เว็บแอป/ไอคอนลัดที่เบราว์เซอร์ติดตั้ง (WebAPK)
    "extra_system": 4,           # แอประบบที่ไม่มีในเครื่องสะอาดรุ่นเดียวกัน
    "known_adware": 4,           # ชื่อแพ็กเกจเคยถูกรายงานในแคมเปญแอดแวร์ (Vapor/IconAds/Anatsa)
    "burst_install": 2,          # แอป PDF/ล้างเครื่องหลายตัวลงวันเดียวกัน
    "junk_tool": 0,
    "signal_tool": 0,           # แอประบบที่ไม่มีในเครื่องสะอาดรุ่นเดียวกัน
}

LEVEL_DANGER = "อันตราย"
LEVEL_HIGH = "เสี่ยงสูง"
LEVEL_SUSPECT = "น่าสงสัย"
LEVEL_OK = "ปกติ"
LEVEL_ORDER = {LEVEL_DANGER: 0, LEVEL_HIGH: 1, LEVEL_SUSPECT: 2, LEVEL_OK: 3}
THRESHOLD_SUSPECT = 4   # 4–7 = น่าสงสัย ให้ช่างดูเอง
THRESHOLD_HIGH = 8      # 8 ขึ้นไป = เสี่ยงสูง
DEEP_CHECK_MIN_SCORE = 4
DEEP_CHECK_MAX_APPS = 15

# ร้านค้าแอปและตัวอัปเดตทางการของผู้ผลิตที่เชื่อถือได้ (ลดการจับผิดแอปแท้ของเครื่อง)
TRUSTED_INSTALLERS = {
    "com.android.vending": "Google Play",
    "com.google.android.setupwizard": "Android Setup",
    "com.google.android.apps.restore": "Google Restore",
    "com.google.android.gms": "Google Play Services",
    "com.sec.android.app.samsungapps": "Galaxy Store",
    "com.samsung.android.app.updatecenter": "Samsung Update",
    "com.samsung.android.app.omcagent": "Samsung OMC Setup",
    "com.sec.android.preloadinstaller": "Samsung Preload",
    "com.samsung.android.scloud": "Samsung Cloud",
    "com.samsung.android.mateagent": "Samsung Setup",
    "com.sec.android.easyMover": "Samsung Smart Switch",
    "com.facebook.system": "Meta App Installer",
    "com.facebook.appmanager": "Meta App Manager",
    "com.huawei.appmarket": "Huawei AppGallery",
    "com.hihonor.appmarket": "HONOR App Market",
    "com.xiaomi.market": "Xiaomi GetApps",
    "com.xiaomi.mipicks": "Xiaomi GetApps",
    "com.miui.mipicks": "Xiaomi GetApps",
    "com.xiaomi.discover": "Xiaomi System Updater",
    "com.heytap.market": "OPPO/realme App Market",
    "com.heytap.appmarket": "OPPO/realme App Market",
    "com.oppo.market": "OPPO App Market",
    "com.oplus.appdetail": "OPPO/OnePlus Installer",
    "com.bbk.appstore": "vivo App Store",
    "com.vivo.appstore": "vivo App Store",
    "com.transsion.palmstore": "Palm Store",
    "com.amazon.venezia": "Amazon Appstore",
    "org.fdroid.fdroid": "F-Droid",
    "com.aurora.store": "Aurora Store",
}

# แอปทั่วไปที่ผู้ใช้มักใช้เปิดไฟล์ APK (ห้ามไปแจ้งว่าแอปเหล่านี้เป็น "ดรอปเปอร์มัลแวร์" เสียเอง)
COMMON_FILE_SOURCES = {
    "com.android.chrome", "com.sec.android.app.sbrowser", "org.mozilla.firefox", "com.brave.browser",
    "com.microsoft.emmx", "com.opera.browser", "com.google.android.apps.docs",
    "jp.naver.line.android", "com.facebook.orca", "org.telegram.messenger", "com.whatsapp",
    "com.google.android.apps.nbu.files", "com.sec.android.app.myfiles",
    "com.mi.android.globalFileexplorer", "com.android.documentsui", "com.coloros.filemanager",
    "com.oneplus.filemanager", "com.vivo.filemanager", "com.huawei.hidisk",
}

# แอปอ่านเอกสาร/จัดการไฟล์/ออฟฟิศตัวจริงจากสโตร์ (ไม่ถือเป็นแอป PDF/เครื่องมือขยะ)
KNOWN_LEGIT_UTILITY_APPS = {
    "com.piriform.ccleaner", "com.google.android.apps.fitness", "com.sec.android.app.shealth",
    "com.adobe.reader", "com.adobe.scan.android", "com.google.android.apps.docs",
    "com.google.android.apps.docs.editors.docs", "com.google.android.apps.docs.editors.sheets",
    "com.google.android.apps.docs.editors.slides", "com.google.android.apps.nbu.files",
    "com.microsoft.office.officehubrow", "com.microsoft.office.word", "com.microsoft.office.excel",
    "com.microsoft.office.powerpoint", "com.microsoft.office.outlook", "com.microsoft.skydrive",
    "cn.wps.moffice_eng", "com.sec.android.app.myfiles", "com.samsung.android.app.notes",
    "com.samsung.android.app.notes.addons", "com.google.android.keep",
}

# แอประบบ/แอปแถมจากโรงงานของ OPPO / OnePlus / realme (ColorOS) ที่โผล่ใน pm list -3 หลังอัปเดต
# และมักไม่มีไอคอนหรือได้สิทธิ์พิเศษตามปกติ — ยกเว้นให้เฉพาะชื่อแพ็กเกจที่รู้แน่ (ตัวปลอมชื่ออื่นยังโดนตรวจ)
OEM_FACTORY_APPS = {
    "com.coloros.backuprestore", "com.oneplus.brickmode", "com.coloros.relax", "com.coloros.note",
    "com.coloros.onekeylockscreen", "com.coloros.filemanager", "com.coloros.calculator",
    "com.coloros.compass", "com.coloros.soundrecorder", "com.coloros.weather2", "com.coloros.alarmclock",
    "com.oplus.backuprestore", "com.oplus.note", "com.oplus.filemanager", "com.oneplus.filemanager",
    "com.oneplus.note", "com.oplus.games", "com.coloros.gamespace", "com.heytap.themestore",
}

# คำนำหน้าแพ็กเกจของผู้ผลิต — ใช้ยกเว้นเฉพาะเมื่อแอปมาจากสโตร์/ตัวติดตั้งทางการของผู้ผลิต
OEM_PACKAGE_PREFIXES = ("com.coloros.", "com.oneplus.", "com.oplus.", "com.heytap.", "com.oppo.", "com.realme.",
                        "com.miui.", "com.xiaomi.", "com.vivo.", "com.iqoo.", "com.huawei.", "com.hihonor.",
                        "com.transsion.", "com.samsung.", "com.sec.android.")

# ผู้พัฒนาแอปอ่าน PDF/ความปลอดภัยตัวจริง
KNOWN_SECURITY_VENDORS = ("kaspersky", "eset", "bitdefender", "malwarebytes", "avast", "avg.", "norton", "mcafee",
                          "foxit", "wps", "xodo")

# แอปบริการหลักของ Google/ระบบที่ปกติไม่มีไอคอนบนหน้าจอ (ไม่ต้องเตือนว่าซ่อนตัวเมื่อลงจากสโตร์)
SAFE_HIDDEN_HELPERS = {
    "com.google.android.safetycore", "com.google.android.contactkeys", "com.google.ar.core",
    "com.google.android.webview", "com.google.android.trichromelibrary", "com.google.android.gms",
    "com.android.vending", "com.google.android.as", "com.google.android.tts",
    "com.samsung.android.app.reminder", "com.sec.android.app.kidshome",
    "com.samsung.android.carriermatching", "com.samsung.sree",
}

# แอปยอดนิยมจากสโตร์ที่ปกติขอสิทธิ์แจ้งเตือน/แสดงทับ/ไม่จำกัดแบตได้ (ไม่ลดคะแนนให้แอปแปลกหน้าจาก Play Store!)
WELL_KNOWN_STORE_APPS = {
    "jp.naver.line.android", "com.facebook.katana", "com.facebook.orca", "com.facebook.lite",
    "com.instagram.android", "com.whatsapp", "org.telegram.messenger", "com.ss.android.ugc.trill",
    "com.zhiliaoapp.musically", "com.google.android.youtube", "com.google.android.apps.youtube.music",
    "com.google.android.apps.maps", "com.google.android.apps.photos", "com.google.android.apps.docs",
    "com.google.android.gm", "com.android.chrome", "com.sec.android.app.sbrowser", "com.brave.browser",
    "com.shopee.th", "com.lazada.android", "com.grabtaxi.passenger", "com.linecorp.linemanth",
    "com.spotify.music", "com.netflix.mediaclient", "com.openai.chatgpt", "com.anthropic.claude",
    "com.microsoft.teams", "com.microsoft.office.outlook", "us.zoom.videomeetings",
    "com.discord", "com.twitter.android", "com.truecaller",
    "gogolook.callgogolook2",   # Whoscall (แอปเช็กเบอร์ที่คนไทยใช้ทั่วไป)
}

# แอประบบโฆษณาแถมจากเครื่อง/ค่ายมือถือที่มักยิงโฆษณาหรือแอบลงแอปเอง
OEM_ADWARE_PREFIXES = (
    "com.aura.oobe.", "com.dti.", "com.ironsource.aura", "com.ironsource.appcloud",
    "com.miui.msa.global", "com.glance.internet", "com.cootek.", "com.apusapps.",
    "com.cleanmaster.", "com.cheetahmobile.", "com.duapps.",
)

# ตัวติดตั้งของระบบ (ผู้ใช้กดไฟล์ APK) — ตัวดรอปเปอร์จริงอยู่ใน initiating/originating
GENERIC_INSTALLERS = {
    "com.google.android.packageinstaller",
    "com.android.packageinstaller",
    "com.miui.packageinstaller",
    "com.samsung.android.packageinstaller",
    "com.android.shell",
}

# ชื่ออ่านง่ายของแหล่งติดตั้งที่ไม่ใช่สโตร์
INSTALLER_LABELS = {
    "com.google.android.packageinstaller": "ติดตั้งจากไฟล์ APK",
    "com.android.packageinstaller": "ติดตั้งจากไฟล์ APK",
    "com.android.chrome": "ดาวน์โหลดผ่าน Chrome",
    "com.sec.android.app.sbrowser": "ดาวน์โหลดผ่าน Samsung Internet",
    "jp.naver.line.android": "ส่งมาทาง LINE",
    "com.facebook.orca": "ส่งมาทาง Messenger",
    "org.telegram.messenger": "ส่งมาทาง Telegram",
    "com.whatsapp": "ส่งมาทาง WhatsApp",
    "com.google.android.apps.nbu.files": "เปิดจากแอป Files",
    "com.sec.android.app.myfiles": "เปิดจากแอป My Files",
    "com.mi.android.globalFileexplorer": "เปิดจากแอปจัดการไฟล์ Xiaomi",
    "com.android.documentsui": "เปิดจากตัวจัดการไฟล์",
    "com.android.shell": "ติดตั้งผ่าน ADB",
}

# แอปข้อความที่รู้จัก (ตั้งเป็นแอป SMS หลักได้ตามปกติ)
KNOWN_SMS_APPS = {
    "com.google.android.apps.messaging", "com.samsung.android.messaging", "com.android.mms",
    "com.android.messaging", "com.oneplus.mms", "org.thoughtcrime.securesms", "com.textra",
    "com.truecaller", "com.microsoft.android.smsorganizer",
}

# บริการช่วยเหลือพิเศษตัวจริง (ยกเว้นคะแนน Accessibility เมื่อลงจากสโตร์)
ACCESSIBILITY_TOOLS = {
    "com.google.android.marvin.talkback", "com.samsung.android.accessibility.talkback",
    "com.google.android.apps.accessibility.voiceaccess",
    "com.google.android.accessibility.soundamplifier",
    "com.google.audio.hearing.visualization.accessibility.scribe",
    "com.google.android.apps.accessibility.maui.actionblocks",
    "com.samsung.accessibility",
}

# สิทธิ์ runtime ที่แสดงในรายงาน (SMS ได้คะแนนตามตาราง ที่เหลือแสดงประกอบ)
SMS_PERMS = {"android.permission.READ_SMS", "android.permission.RECEIVE_SMS"}
SHOWN_PERMS = {
    "android.permission.READ_SMS": "อ่าน SMS",
    "android.permission.RECEIVE_SMS": "ดักรับ SMS",
    "android.permission.SEND_SMS": "ส่ง SMS",
    "android.permission.READ_CALL_LOG": "อ่านประวัติการโทร",
    "android.permission.RECORD_AUDIO": "ไมโครโฟน",
    "android.permission.CAMERA": "กล้อง",
    "android.permission.ACCESS_FINE_LOCATION": "ตำแหน่ง GPS",
    "android.permission.ACCESS_BACKGROUND_LOCATION": "ตำแหน่งเบื้องหลัง",
    "android.permission.READ_CONTACTS": "รายชื่อติดต่อ",
}

APPOPS_CHECKED = (
    "SYSTEM_ALERT_WINDOW",
    "REQUEST_INSTALL_PACKAGES",
    "ACCESS_RESTRICTED_SETTINGS",
    "GET_USAGE_STATS",
    "USE_FULL_SCREEN_INTENT",
)

# คำในชื่อแพ็กเกจที่บ่งว่าเลียนแบบธนาคาร/หน่วยงานไทย (ใช้กับแอปที่ไม่ได้มาจากสโตร์เท่านั้น)
IMPERSONATION_EXACT = {
    "scb", "ktb", "bbl", "kma", "ttb", "tmb", "gsb", "baac", "kkp", "uob", "cimb", "ghb",
    "pea", "mea", "pwa", "mwa", "dsi", "sso", "dopa", "dol", "rd", "thaid",
}
IMPERSONATION_SUBSTR = {
    "kbank", "kasikorn", "kplus", "krungthai", "paotang", "bualuang", "bangkokbank", "krungsri",
    "mymo", "ghbank", "kiatnakin", "lhbank", "revenue", "police", "socialsecurity", "egov",
    "landsdept", "electric", "waterworks", "bank", "wallet",
}

# ไลบรารีที่ใช้ hook/ดัดแปลงแอป (GoldFactory: FriHook / SkyHook / PineHook)
HOOK_LIB_PATTERN = r"frida|gadget|dobby|libpine|lsplant|sandhook|xposed|substrate|libepic|libwhale"

# ใบรับรอง test key สาธารณะของ AOSP (ใครก็เซ็นได้ — แอปทางการไม่ควรใช้)
# ค่า: (ชื่อ, Java hashCode ของใบรับรองที่ dumpsys แสดงใน "signatures:[...]")
AOSP_TEST_KEYS = {
    "a40da80a59d170caa950cf15c18c454d47a39b26989d8b640ecd745ba71bf5dc": ("testkey", "d7f1f224"),
    "c8a2e9bccf597c2fb6dc66bee293fc13f2fc47ec77bc6b2b0d52c11f51192ab8": ("platform", "b4addb29"),
    "28bbfe4a7b97e74681dc55c2fbb6ccb8d6c74963733f6af6ae74d8c3a6e879fd": ("shared", "9542d9b9"),
    "465983f7791f2abeb43ea2cbdc7f21a8260b72bc08a55c839fc1a43bc741a81e": ("media", "aa7e44b2"),
    "e1dbadce60dc080d15b58a014b0dcf9400e24de23fa00b287a5a982bfebda2ee": ("networkstack", "e708811f"),
    "abf21f9e2af1d881cc673fddcefa6ed9c269a437bd64b279cf45844cfd589126": ("sdk_sandbox", "fc01139a"),
    "a6ccc500ff0e7421200eb66a7fe174ef1b00e52ca91727070cbedf061ff76c35": ("bluetooth", "d77294ce"),
    "fae9122a8721d6e2a196d2224dffcf773c9127e2bb956cbddb40b009192ffdfd": ("nfc", "27387c38"),
}
AOSP_TEST_KEY_HASHCODES = {v[1]: v[0] for v in AOSP_TEST_KEYS.values()}

PATCH_MAX_AGE_DAYS = 365
MIN_SUPPORTED_SDK = 33   # Android 12L (32) ลงไป = ไม่ได้รับแพตช์แล้ว
