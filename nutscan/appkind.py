# -*- coding: utf-8 -*-
# นำมาจาก NutScan ตัวเดิม (NutScan_project, พ.ย. 2026) — ข้อมูลอ้างอิงของร้าน
"""จัดประเภทแอปจากชื่อแพ็กเกจ เพื่อแสดงไอคอนประเภท + ชื่อที่อ่านง่ายในตาราง

หมายเหตุ: ADB ให้มาแค่ชื่อแพ็กเกจ ไม่มีรูปไอคอนจริงของแอป จึงใช้ "ไอคอนประเภท" แทน
(เดาจากคำในชื่อแพ็กเกจ — เป็นแค่ตัวช่วยกวาดตา ไม่ได้ยืนยันว่าแอปทำอะไรจริง)
"""
import re

# (รหัส, ไอคอน, ชื่อไทย, สีของแถบสี, คำที่พบในชื่อแพ็กเกจ)
KINDS = [
    ("bank",    "🏦", "ธนาคาร/เงิน",   "#2E9E5B", ("bank", "kbank", "kplus", "scb", "ktb", "krungsri", "bbl", "ttb", "gsb",
                                                 "truemoney", "paotang", "promptpay", "wallet", "rabbit", "payment", "mymo")),
    ("chat",    "💬", "แชท/โซเชียล",    "#3B82F6", ("line", "facebook", "messenger", "instagram", "whatsapp", "telegram", "twitter",
                                                 "tiktok", "snapchat", "discord", "wechat", "viber", "threads")),
    ("browser", "🌐", "เบราว์เซอร์",     "#06B6D4", ("chrome", "browser", "firefox", "opera", "brave", "edge")),
    ("phone",   "📞", "โทรศัพท์/SMS",   "#14B8A6", ("dialer", "contacts", "telecom", "telephony", "mms", "sms", "incallui")),
    ("game",    "🎮", "เกม",           "#A855F7", ("game", "games", "casino", "slot", "supercell", "garena", "roblox", "mojang")),
    ("media",   "🎵", "เพลง/วิดีโอ",    "#EC4899", ("music", "video", "player", "youtube", "spotify", "netflix", "podcast")),
    ("camera",  "📷", "กล้อง/รูป",      "#F59E0B", ("camera", "photo", "gallery", "selfie", "beauty", "wallpaper")),
    ("shop",    "🛒", "ช้อปปิ้ง/เดินทาง", "#F97316", ("shopee", "lazada", "grab", "bolt", "uber", "maps", "taxi", "foodpanda", "lineman")),
    ("calc",    "🧮", "เครื่องคิดเลข",   "#64748B", ("calculator", "calc")),
    ("docs",    "📄", "เอกสาร/ไฟล์",    "#64748B", ("pdf", "pdfviewer", "pdfeditor", "pdfreader", "fileexplorer", "filemanager", "documents", "document", "office",
                                                 "reader", "scanner", "docs", "excel", "word")),
    ("tool",    "🧰", "เครื่องมือ/ล้างเครื่อง", "#EAB308", ("clean", "cleaner", "booster", "cache", "optimiz", "junk", "battery",
                                                       "flashlight", "torch", "powerdoctor", "phonecleaner")),
    ("secure",  "🔐", "ความปลอดภัย/VPN", "#22C55E", ("authenticator", "vpn", "security", "antivirus", "applock", "lock", "password")),
]
SYSTEM = ("system", "⚙", "ระบบเครื่อง", "#475569")
HIDDEN = ("hidden", "👻", "ซ่อนไอคอน", "#DC2626")
OTHER = ("other", "📦", "แอปทั่วไป", "#6B7280")

# ชื่อที่อ่านง่ายของแอปที่รู้จักดี (ชื่อแพ็กเกจจริงที่เป็นที่รู้จักทั่วไป)
FRIENDLY = {
    "jp.naver.line.android": "LINE", "com.facebook.katana": "Facebook", "com.facebook.orca": "Messenger",
    "com.instagram.android": "Instagram", "com.whatsapp": "WhatsApp", "org.telegram.messenger": "Telegram",
    "com.twitter.android": "X (Twitter)", "com.zhiliaoapp.musically": "TikTok", "com.snapchat.android": "Snapchat",
    "com.google.android.youtube": "YouTube", "com.android.chrome": "Chrome", "com.google.android.gm": "Gmail",
    "com.google.android.apps.maps": "Google Maps", "com.android.vending": "Google Play Store",
    "com.google.android.gms": "Google Play Services", "com.shopee.th": "Shopee", "com.lazada.android": "Lazada",
    "com.grabtaxi.passenger": "Grab", "com.kasikorn.retail.mbanking.wap": "K PLUS",
    "com.scb.phone": "SCB Easy", "com.ktb.customer.qr": "Krungthai NEXT",
    "com.google.android.apps.authenticator2": "Google Authenticator",
    "com.netflix.mediaclient": "Netflix", "com.spotify.music": "Spotify",
}

_SPLIT = re.compile(r"[._\-]")


def _hit(pkg, words):
    low = pkg.lower()
    parts = set(_SPLIT.split(low))
    for w in words:
        if w in parts or (len(w) >= 5 and w in low):     # คำสั้นต้องตรงทั้งคำ กันเดาผิด (เช่น "line" ใน "timeline")
            return True
    return False


def kind_of(pkg, system=False, hidden=False):
    """คืน (รหัส, ไอคอน, ชื่อไทย, สี)"""
    if hidden:
        return HIDDEN
    if system:
        return SYSTEM
    for code, icon, th, color, words in KINDS:
        if _hit(pkg, words):
            return (code, icon, th, color)
    return OTHER


def describe(result):
    """รับผลวิเคราะห์ 1 แอป → (ข้อความคอลัมน์ประเภท, สี)"""
    k = kind_of(result["package"], bool(result.get("system")), bool(result.get("hidden")))
    return f"{k[1]} {k[2]}", k[3]


def friendly(pkg):
    return FRIENDLY.get(pkg, "")


LEGEND = [f"{icon}  {th}" for _c, icon, th, _col, _w in KINDS] + \
         [f"{SYSTEM[1]}  {SYSTEM[2]}", f"{HIDDEN[1]}  {HIDDEN[2]} (ไม่มีไอคอนบนหน้าจอ — สัญญาณที่ควรดู)",
          f"{OTHER[1]}  {OTHER[2]} / ไม่ทราบประเภท"]
