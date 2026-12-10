# -*- coding: utf-8 -*-
"""
ADB จำลองสำหรับทดสอบ — ตอบเหมือนมือถือจริง 2 สถานการณ์ (ตัวแปร FAKE_SCENARIO)
  clean    : เครื่องสะอาด มีแอปธนาคารของจริงจาก Play Store
  infected : เครื่องลูกค้าที่ติดแอปดูดเงิน (แอปธนาคารถูกสลับเป็นตัวดัดแปลงแบบ Hirudo)
ไฟล์ APK ที่ 'pull' ได้ อยู่ในโฟลเดอร์ FAKE_APK_DIR ชื่อ <scenario>__<package>.apk
"""

import os
import shutil
import sys

SCENARIO = os.environ.get("FAKE_SCENARIO", "infected")
APK_DIR = os.environ.get("FAKE_APK_DIR", ".")
BANK = "com.examplebank.mobile"

if SCENARIO == "empty":                               # เครื่องใหม่ ไม่มีแอปที่ลงเอง
    APPS, SIGS, ACC, NOTIF, ADMIN, IME, LAUNCHER = {}, {}, "", "", "", "", ["com.android.settings", "a.b", "c.d"]
    WIFI, CONSENT, PATCH, SDK, OPS = "0", "1", "2026-10-01", "35", {}
    SYSTEM = ["android", "com.android.systemui", "com.android.settings"]
elif SCENARIO == "clean":
    APPS = {BANK: "com.android.vending", "com.whatsapp": "com.android.vending"}
    SIGS = {BANK: "63a05253", "com.whatsapp": "11111111"}
    ACC, NOTIF, ADMIN, IME = "", "com.whatsapp/com.whatsapp.Notif", "", ""
    LAUNCHER = [BANK, "com.whatsapp"]
    WIFI, CONSENT, PATCH, SDK = "0", "1", "2026-10-01", "35"
    OPS = {}
    SYSTEM = ["android", "com.android.systemui", "com.android.settings"]
else:
    APPS = {
        BANK: "null",                                 # แอปธนาคารที่ถูกสลับ (Hirudo)
        "com.thetruth": "null",                       # stalkerware ในฐานข้อมูล
        "com.pea.billpay": "jp.naver.line.android",   # แอปการไฟฟ้าปลอม ส่งมาทาง LINE
        "com.whatsapp": "com.android.vending",
        "com.google.android.marvin.talkback": "com.android.vending",
        "com.fun.game": "com.google.android.packageinstaller",
        "com.evil.keyboard": "null",
    }
    SIGS = {BANK: "d7f1f224", "com.pea.billpay": "5e5e5e5e", "com.thetruth": "22222222",
            "com.whatsapp": "11111111", "com.google.android.marvin.talkback": "33333333",
            "com.fun.game": "44444444", "com.evil.keyboard": "55555555"}
    ACC = ("com.pea.billpay/com.pea.billpay.Svc:com.google.android.marvin.talkback/"
           "com.google.android.marvin.talkback.TalkBackService")
    NOTIF = "com.whatsapp/com.whatsapp.Notif:com.pea.billpay/.N"
    ADMIN = "com.pea.billpay"
    IME = "com.evil.keyboard/.Ime"
    LAUNCHER = [BANK, "com.thetruth", "com.whatsapp", "com.google.android.marvin.talkback", "com.fun.game",
                "com.evil.keyboard"]
    WIFI, CONSENT, PATCH, SDK = "1", "-1", "2024-03-05", "31"
    OPS = {"com.pea.billpay": {"SYSTEM_ALERT_WINDOW": "allow", "REQUEST_INSTALL_PACKAGES": "allow",
                               "ACCESS_RESTRICTED_SETTINGS": "allow"},
           "com.whatsapp": {"SYSTEM_ALERT_WINDOW": "allow"}}
    SYSTEM = ["android", "com.android.systemui", "com.android.settings", "com.adups.fota.sysoper"]

if os.environ.get("FAKE_MANY"):                        # เครื่องที่มีแอปเยอะ (ทดสอบการแบ่งคำสั่งเป็นชุด)
    for i in range(int(os.environ["FAKE_MANY"])):
        p = "com.filler%03d.app" % i
        APPS[p], SIGS[p] = "com.android.vending", "abcdef%02x" % (i % 256)
        LAUNCHER = LAUNCHER + [p]
        OPS[p] = {"SYSTEM_ALERT_WINDOW": "allow"}
CALLS = os.environ.get("FAKE_CALL_LOG")

PERMS = {"com.pea.billpay": ["android.permission.READ_SMS", "android.permission.RECEIVE_SMS",
                             "android.permission.CAMERA"],
         "com.whatsapp": ["android.permission.CAMERA", "android.permission.READ_CONTACTS"]}


def out(s=""):
    sys.stdout.write(s + "\n")
    sys.exit(0)


def dumpsys_packages():
    lines = ["Packages:"]
    for p in APPS:
        lines += ["  Package [%s] (abc%d):" % (p, len(p)), "    versionName=1.%d" % len(p),
                  "    firstInstallTime=2026-11-2%d 21:14:00" % (len(p) % 9),
                  "    signatures=PackageSignatures{9a3b2c1 version:2, signatures:[%s], past signatures:[]}" % SIGS[p],
                  "    runtime permissions:"]
        lines += ["      %s: granted=true, flags=[ USER_SET ]" % perm for perm in PERMS.get(p, [])]
    return "\n".join(lines)


def shell(c):
    if c.startswith("getprop "):
        out({"ro.product.brand": "samsung", "ro.product.manufacturer": "samsung", "ro.product.model": "SM-A156E",
             "ro.build.version.release": "12" if SDK == "31" else "15", "ro.build.version.sdk": SDK,
             "ro.build.version.security_patch": PATCH, "ro.build.fingerprint": "samsung/a15/test"}.get(c.split()[1], ""))
    if c == "pm list packages -3 -i":
        out("\n".join("package:%s  installer=%s" % kv for kv in APPS.items()))
    if c.startswith("pm list packages -i "):
        p = c.split()[-1]
        out("package:%s  installer=%s" % (p, APPS[p]) if p in APPS else "")
    if c == "pm list packages":
        out("\n".join("package:" + p for p in SYSTEM + list(APPS)))
    if c == "pm list packages -s":
        out("\n".join("package:" + p for p in SYSTEM))
    if c == "dumpsys package packages":
        out(dumpsys_packages())
    if c == "dumpsys device_policy":   # รูปแบบจริงของ ActiveAdmin.dump()
        out("Current Device Policy Manager state:\n  Immutable state:\n    mHasFeature=true\n"
            "  Enabled Device Admins (User 0, provisioningState: 0):\n"
            + ("    %s/.AdminReceiver:\n      uid=10234\n      testOnlyAdmin=false\n      policies:\n"
               "        force-lock\n" % ADMIN if ADMIN else "")
            + "  Device Owner:\n    admin=null\n")
    if c.startswith("settings get"):
        key = c.split()[-1]
        out({"enabled_accessibility_services": ACC, "enabled_notification_listeners": NOTIF,
             "sms_default_application": "com.samsung.android.messaging", "enabled_input_methods": IME,
             "default_input_method": IME, "adb_wifi_enabled": WIFI, "package_verifier_user_consent": CONSENT,
             "package_verifier_enable": "null"}.get(key, "null") or "null")
    if c.startswith("settings put"):
        out()
    if c.startswith("cmd package query-activities"):
        out("%d activities found:\n" % len(LAUNCHER) + "\n".join("  Activity #%d:\n    %s/.Main" % (i, p)
                                                                 for i, p in enumerate(LAUNCHER)))
    if c.startswith("for p in "):
        if CALLS:
            with open(CALLS, "a") as f:
                f.write("%d\n" % len(c))
        res = []
        for p in c.split(" in ", 1)[1].split(";")[0].split():
            res.append("@@" + p)
            for op in ("SYSTEM_ALERT_WINDOW", "REQUEST_INSTALL_PACKAGES", "ACCESS_RESTRICTED_SETTINGS"):
                mode = OPS.get(p, {}).get(op)
                if mode and op == "REQUEST_INSTALL_PACKAGES":   # ระบบเก็บสิทธิ์นี้ระดับ uid
                    res.append("Uid mode: %s: %s" % (op, mode))
                else:
                    res.append("%s: %s; time=+1d ago" % (op, mode) if mode else "No operations.")
        out("\n".join(res))
    if c == "dumpsys deviceidle whitelist":
        out("system-excidle,com.android.shell,2000\nuser,com.pea.billpay,10234\nuser,com.whatsapp,10180")
    if c.startswith("pm path "):
        p = c.split()[-1]
        out("package:/data/app/~~x==/%s-1/base.apk" % p if p in APPS else "")
    if c.startswith("pm revoke") or c.startswith("appops set") or c.startswith("am "):
        out("Starting: Intent" if c.startswith("am ") else "")
    if c.startswith("pm disable-user"):
        out("Package %s new state: disabled-user" % c.split()[-1])
    if c.startswith("pm uninstall"):
        out("Failure [not installed for 0]")
    if c.startswith("sha256sum"):
        out("ab" * 32 + "  " + c.split()[-1])
    sys.stderr.write("fake adb: unknown shell command: %s\n" % c)
    sys.exit(1)


def main(argv):
    if argv[:1] == ["-s"]:
        argv = argv[2:]
    cmd = argv[0]
    fail = os.environ.get("FAKE_FAIL_ON")               # จำลองมือถือหลุดเมื่อเจอคำสั่งนี้
    if fail and fail in " ".join(argv):
        sys.stderr.write("error: device offline\n")
        sys.exit(1)
    if cmd == "devices" and os.environ.get("FAKE_STATE"):
        out("List of devices attached\nR58W12ABCDE            %s usb:1-1 transport_id:1\n" % os.environ["FAKE_STATE"])
    if cmd == "devices":
        out("List of devices attached\nR58W12ABCDE            device usb:1-1 product:a15 model:SM_A156E device:a15\n")
    if cmd == "pair":
        out("Successfully paired to %s [guid=adb-x]" % argv[1])
    if cmd == "connect":
        out("connected to %s" % argv[1])
    if cmd == "disconnect":
        out("disconnected everything")
    if cmd == "uninstall":
        if argv[1] == ADMIN:
            out("Failure [DELETE_FAILED_DEVICE_POLICY_MANAGER]")
        out("Success")
    if cmd == "pull":
        pkg = argv[1].split("/")[-2].rsplit("-", 1)[0]
        src = os.path.join(APK_DIR, "%s__%s.apk" % (SCENARIO, pkg))
        if not os.path.isfile(src):
            src = os.path.join(APK_DIR, "any__%s.apk" % pkg)
        if not os.path.isfile(src):
            sys.stderr.write("adb: error: remote object '%s' does not exist\n" % argv[1])
            sys.exit(1)
        shutil.copy(src, argv[2])
        out("%s: 1 file pulled" % argv[1])
    if cmd == "shell":
        shell(argv[1])
    sys.stderr.write("fake adb: unknown command %s\n" % argv)
    sys.exit(1)


if __name__ == "__main__":
    main(sys.argv[1:])
