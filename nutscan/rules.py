# -*- coding: utf-8 -*-
"""
กฎตรวจจากชื่อแพ็กเกจและรูปแบบสิทธิ์ — นำมาจาก NutScan ตัวเดิม (android.py) แล้วปรับให้เข้ากับระบบคะแนนใหม่

ADB ให้แค่ชื่อแพ็กเกจ ไม่ใช่ชื่อที่เห็นบนจอ ผลของกฎเหล่านี้จึงเป็น "สัญญาณให้ตรวจ" ไม่ใช่คำตัดสิน
"""

import re

# (id, คำในชื่อแพ็กเกจ, คะแนน, ได้คะแนนแม้ลงจากสโตร์, คำอธิบาย)
CATEGORY_RULES = [
    ("remote", ("anydesk", "teamviewer", "airdroid", "airmirror", "rustdesk", "supremo", "awesun", "quicksupport"),
     4, True, "แอปควบคุมหน้าจอระยะไกล — แก๊งคอลเซ็นเตอร์ใช้หลอกให้โหลดแล้วโอนเงินแทนเจ้าของ "
              "(เก็บไว้เฉพาะถ้าเจ้าของติดตั้งเองเพื่อใช้งานจริง)"),
    ("stalker", ("mspy", "flexispy", "hoverwatch", "cocospy", "spyic", "kidsguard", "thetruthspy",
                 "spynote", "spymax", "ahmyth"),
     5, True, "ชื่อตรงกับแอปติดตามตัว/แอบส่อง/RAT — ถ้าเจ้าของไม่ได้ติดตั้งเอง ให้ถอนทันที"),
    ("callscam", ("callhistory", "call.history", "calldetails", "call.details"),
     4, True, "แอปหลอกเช็กประวัติการโทรของเบอร์อื่น (Call History Scam) — มักหลอกให้เสียเงิน"),
    ("dropper", ("com.groundstation", "documentreader", "document.reader", "docreader", "filehorizon",
                 "stellargrid", "cleanova"),
     4, True, "ชื่อตรงกับกลุ่มแอปอ่านเอกสาร/จัดการไฟล์ปลอมที่หลอกให้กด 'อัปเดต' เพื่อโหลดโทรจัน "
              "(ตามรายงานที่ร้านรวบรวม — ยังไม่ได้ตรวจยืนยัน)"),
    ("joker", ("showlounge", "crosshair", "truecargo", "battery3d", "pixstudio"),
     3, True, "ชื่อตรงกับแอปที่มีรายงานว่าแอบสมัครบริการเสียเงินผ่าน SMS (กลุ่ม Joker)"),
    ("hiddenads", ("timeshiftcam", "fusioncollage", "chickenroad", "zeusjackpot", "pinobounce",
                   "coinnews", "ziicam", "eoolii", "eyeplus"),
     3, True, "ชื่อตรงกับแอปที่มีรายงานว่าซ่อนไอคอนและยิงโฆษณาเต็มจอ (HiddenAds)"),
    ("novoice", ("storagecleaner", "wififinder", "universalassistant", "dynamicpuzzle", "blendphoto",
                 "lifetoolbox"),
     2, True, "ชื่อตรงกับแอปที่มีรายงานเรื่องรูทคิตฝังลึก (Operation NoVoice)"),
    ("fakesys", ("systembackup", "system.backup", "systemupdate", "system.update", "batterysaver",
                 "battery.saver", "superclean"),
     3, False, "ชื่อเลียนแบบแอประบบ (Backup/Update/ประหยัดแบต) — แอปจริงของระบบไม่ได้ลงจากนอกสโตร์"),
    ("reward", ("luckywheel", "spinwheel", "cashreward", "rewardvideo", "earnmoney", "playandearn", "realmoney",
                "scratchwin", "winmoney", "stepcash", "walkearn"),
     3, True, "เกมแจกเงิน/ดูคลิปรับรางวัล — มักยิงโฆษณาเต็มจอและหลอกให้กดลิงก์"),
    ("gambling", ("pgslot", "ufabet", "baccarat", "slotxo", "jokerslot", "thailotto", "huay", "sagaming", "g2gbet"),
     3, False, "แอปเว็บพนัน/สล็อต/หวยที่ติดตั้งนอกสโตร์ — เสี่ยงแฝงโทรจันดูดเงินหรือยิงโฆษณา"),
    ("fleece", ("gokeyboard", "jb.gosms", "facelab", "pixomatic", "toonapp", "dazzcam", "scanguru", "astroline",
                "palmistry"),
     2, False, "กลุ่มเสี่ยงแอบหักเงินสมาชิก (Fleeceware) — ให้ลูกค้าตรวจรายการสมัครใช้บริการใน Play Store"),
    ("scanedit", ("pdfscanner", "docscanner", "documentscanner", "photoeditor", "beautyfilter", "beautycamera",
                  "barcode", "wallpaper", "ringtone", "horoscope", "tarot", "launcher"),
     2, False, "แอปแต่งภาพ/สแกน/วอลเปเปอร์/ลอนเชอร์ — กลุ่มที่พบแอดแวร์เด้งโฆษณาบ่อย"),
    ("generic", ("cleaner", "booster", "junkclean", "ramboost", "cpucooler", "batterysaver", "antivirus",
                 "securitymaster", "applock", "vpn", "callrecorder", "qrscan", "flashlight", "torch"),
     2, False, "ประเภทแอปที่พบแอดแวร์เด้งโฆษณา/มัลแวร์แฝงบ่อย (ล้างเครื่อง/เพิ่มความเร็ว/ไฟฉาย/VPN ฟรี)"),
    ("loan", ("loan", "fastcash", "cashnow", "speedycash"),
     2, False, "แอปเงินกู้ — ให้ลูกค้าเช็กใบอนุญาตที่เว็บ ธปท. (bot.or.th) ก่อนใช้"),
]

# แอปเครื่องมือง่ายๆ ที่ไม่ควรต้องใช้สิทธิ์ควบคุมเครื่องหรือเด้งทับหน้าจอ
SIMPLE_TOOL_WORDS = ("flashlight", "torch", "calculator", "qrcode", "qrscan", "barcode", "scanner", "photoeditor",
                     "beauty", "documentreader", "docreader", "filemanager", "filereader", "pdfreader", "cleaner",
                     "pdfviewer", "pdfeditor", "fileexplorer", "documentviewer", "qrreader", "filerecovery",
                     "datarecovery", "phonecleaner", "junkcleaner", "powerdoctor", "fullclean", "quickclean",
                     "keepclean", "booster", "ramboost", "cpucooler", "batterysaver", "batterydoctor",
                     "wallpaper", "ringtone", "horoscope", "tarot", "pedometer", "stepcounter", "weather",
                     "applock", "antivirus", "superclean", "fastclean", "maxclean", "speedclean")

# ขึ้นต้นเหมือนแอประบบ — ถ้าลงนอกสโตร์ น่าจะปลอม
SYSTEM_PREFIXES = ("com.android.", "com.google.android.", "com.samsung.android.", "android.")


def category_hits(pkg):
    """คืนรายการกฎหมวดที่ชื่อแพ็กเกจเข้าข่าย"""
    low = pkg.lower()
    return [r for r in CATEGORY_RULES if any(w in low for w in r[1])]


def is_simple_tool(pkg):
    low = pkg.lower()
    return any(w in low for w in SIMPLE_TOOL_WORDS)


def looks_random(pkg):
    """ชื่อแพ็กเกจมีส่วนที่เป็นชุดตัวอักษรสุ่ม (ไม่มีสระ หรือเป็น hex ปนตัวเลข)"""
    for seg in pkg.lower().split("."):
        if len(seg) < 7:
            continue
        vowels = sum(c in "aeiou" for c in seg)
        if vowels == 0 and seg.isalpha():
            return True
        if len(seg) >= 10 and vowels / len(seg) < 0.15:
            return True
        if len(seg) >= 8 and re.fullmatch(r"[0-9a-f]+", seg) and any(c.isdigit() for c in seg) \
                and any(c.isalpha() for c in seg):
            return True
    return False


# จับคู่ "พฤติกรรม" กับกลุ่มในฐานข้อมูลตระกูลมัลแวร์ (families.GROUP_TH) เพื่อแสดงวิธีจัดการ
CATEGORY_TO_GROUP = {"remote": "remote", "stalker": "stalker", "callscam": "sub", "joker": "sub", "fleece": "sub",
                     "dropper": "adware", "hiddenads": "adware", "loan": "loan", "reward": "adware"}
