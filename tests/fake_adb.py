# -*- coding: utf-8 -*-
"""
ADB จำลองสำหรับทดสอบ — ตอบเหมือนมือถือจริง (ตัวแปร FAKE_SCENARIO)
  clean    : เครื่องสะอาด มีแอปธนาคารของจริงจาก Play Store
  infected : เครื่องลูกค้าที่ติดแอปดูดเงิน (แอปธนาคารถูกสลับเป็นตัวดัดแปลงแบบ Hirudo)
  shop     : แอปรีโมต, ไฟฉายขอสิทธิ์เกินตัว, แอปเลียนแบบระบบ, ชื่อสุ่ม, เงินกู้, แอปเด้งโฆษณา, รอม test-keys
  empty    : เครื่องใหม่ ไม่มีแอปที่ลงเอง
ไฟล์ APK ที่ 'pull' ได้ อยู่ในโฟลเดอร์ FAKE_APK_DIR ชื่อ <scenario>__<package>.apk
สถานะ (ถอน/ปิดใช้งาน/ปลดผู้ดูแล) จำไว้ใน FAKE_STATE_FILE (ค่าเริ่มต้น <FAKE_APK_DIR>/.fakestate_<scenario>.json)
FAKE_DUAL=<pkg> มีสำเนาในพื้นที่ที่สอง (ผู้ใช้ 999) · FAKE_STICKY=<pkg> ถูกติดตั้งกลับทันที · FAKE_DPM_OK=1 ปลดผู้ดูแลได้
FAKE_PM_SUFFIX=uid:10123 ต่อท้ายบรรทัด pm -i · FAKE_PM_I_GARBAGE=1 บรรทัด -i อ่านไม่ได้
FAKE_PM_PATH_ERROR=1 pm path โยน SecurityException · FAKE_LIST_USERS_BAD=1 รูปแบบ pm list users ไม่รู้จัก
FAKE_UNINSTALL_ERROR=CODE ถอนแอปแอดมินล้มด้วยรหัสนี้จนกว่าจะปลด dpm · FAKE_LAUNCHER_TEXT=... แทนผล query-activities
FAKE_SYS_FAIL=1 pm list packages -s พัง · FAKE_SETTING_FAIL=key,key settings get พัง · FAKE_TRACE=path บันทึกคำสั่ง shell
FAKE_INITIATING=pkg / FAKE_ORIGINATING=pkg ใส่ใน dumpsys package ของแอปเดียว
FAKE_MDNS=list ตอบ adb mdns services ด้วย FAKE_MDNS_BODY · unsupported / unavailable จำลอง ADB ที่ใช้ mDNS ไม่ได้
"""

import json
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
elif SCENARIO == "shop":
    APPS = {
        "com.anydesk.anydeskandroid": "com.android.vending",            # แอปรีโมตจากสโตร์
        "com.flash.light.torch": "com.google.android.packageinstaller",  # ไฟฉาย + Accessibility + แสดงทับ
        "com.android.systemupdate.service": "null",                     # เลียนแบบแอประบบ
        "com.xkqzvbnmrt.app": "null",                                   # ชื่อสุ่ม
        "com.quickloan.fastcash": "com.google.android.packageinstaller",  # เงินกู้ + รายชื่อติดต่อ
        "com.ads.popper": "null",                                       # ซ่อนไอคอน + เด้งโฆษณา
        "com.whatsapp": "com.android.vending",
        "com.vpn.free.master": "com.android.vending",                   # หมวดสัญญาณอ่อน จากสโตร์
    }
    SIGS = {p: "%08x" % (i + 1) for i, p in enumerate(APPS)}
    ACC, NOTIF, ADMIN, IME = "com.flash.light.torch/.TorchService", "", "", ""
    LAUNCHER = [p for p in APPS if p not in ("com.ads.popper", "com.android.systemupdate.service")]
    WIFI, CONSENT, PATCH, SDK = "0", "1", "2026-09-01", "34"
    OPS = {"com.flash.light.torch": {"SYSTEM_ALERT_WINDOW": "allow"},
           "com.ads.popper": {"SYSTEM_ALERT_WINDOW": "allow"}}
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
FAKE_DATES = {}
if os.environ.get("FAKE_3P_EXTRA"):                 # v2.3.3: เพิ่มแอปบุคคลที่สาม pkg@YYYY-MM-DD คั่นด้วยจุลภาค
    for item in os.environ["FAKE_3P_EXTRA"].split(","):
        if item:
            p, _, d = item.partition("@")
            APPS[p], SIGS[p] = "com.android.vending", "abcdef01"
            LAUNCHER = LAUNCHER + [p]
            if d:
                FAKE_DATES[p] = d
CALLS = os.environ.get("FAKE_CALL_LOG")

PERMS = {"com.pea.billpay": ["android.permission.READ_SMS", "android.permission.RECEIVE_SMS",
                             "android.permission.CAMERA"],
         "com.whatsapp": ["android.permission.CAMERA", "android.permission.READ_CONTACTS"],
         "com.quickloan.fastcash": ["android.permission.READ_CONTACTS"]}
TAGS, VBOOT = ("test-keys", "orange") if SCENARIO == "shop" else ("release-keys", "green")

# ---- สถานะที่จำข้ามคำสั่ง (ถอน/ปิดใช้งาน/ปลดผู้ดูแล) ----
STATE_FILE = os.environ.get("FAKE_STATE_FILE") or os.path.join(APK_DIR, ".fakestate_%s.json" % SCENARIO)
try:
    STATE = json.load(open(STATE_FILE))
except (OSError, ValueError):
    STATE = {"removed": {}, "disabled": [], "admin_removed": False}
STICKY = os.environ.get("FAKE_STICKY", "")
DUAL = os.environ.get("FAKE_DUAL", "")
USERS = [(0, "Owner")] + ([(999, "XSpace")] if DUAL else [])
if os.environ.get("FAKE_USER11"):                     # v2.3.5: มีผู้ใช้ 11 (พื้นที่ที่สองแบบ ColorOS)
    USERS = USERS + [(11, "User11")]
ALL_APPS = dict(APPS)


def save_state():
    with open(STATE_FILE, "w") as f:
        json.dump(STATE, f)


def installed(p, uid=0):
    return p in ALL_APPS and uid in ([0, 999] if p == DUAL else [0]) and \
        (p == STICKY or uid not in STATE["removed"].get(p, []))


def remove(p, uid):
    if not installed(p, uid):
        return "Failure [not installed for %d]" % uid
    if p != STICKY:
        STATE["removed"].setdefault(p, []).append(uid)
        save_state()
    return "Success"


APPS = {p: v for p, v in APPS.items() if installed(p, 0)}
if STATE.get("admin_removed"):
    ADMIN = ""
POPUP_APP = "com.ads.popper" if SCENARIO == "shop" else ""


def admin_block(pkg):
    """แอปที่เป็น device admin ถอนไม่ได้จนกว่า dpm จะปลด — รหัสเริ่มต้นคือ DEVICE_POLICY"""
    if STATE.get("admin_removed") or pkg != ADMIN:
        return None
    code = os.environ.get("FAKE_UNINSTALL_ERROR") or "DELETE_FAILED_DEVICE_POLICY_MANAGER"
    return "Failure [%s]" % code


def out(s=""):
    sys.stdout.write(s + "\n")
    sys.exit(0)


def java_error(cmd, exc):
    """แบบมือถือจริง: exception ของคำสั่ง pm/dpm ออกทาง stderr และ exit 255"""
    sys.stderr.write("\nException occurred while executing '%s':\n%s\n\tat com.android.server.Foo(Foo.java:1)\n"
                     % (cmd, exc))
    sys.exit(255)


def failure(s):
    """FAKE_ERR_STDERR=1: ข้อความ Failure ออกทาง stderr และ exit 1 (บางรุ่น/บาง adb)"""
    if os.environ.get("FAKE_ERR_STDERR") and s.startswith("Failure"):
        sys.stderr.write(s + "\n")
        sys.exit(1)
    out(s)


def dumpsys_packages():
    lines = ["Packages:"]
    for p in APPS:
        lines += ["  Package [%s] (abc%d):" % (p, len(p)), "    versionName=1.%d" % len(p),
                  "    firstInstallTime=%s 21:14:00" % FAKE_DATES[p] if p in FAKE_DATES else
                  "    firstInstallTime=2026-11-2%d 21:14:00" % (len(p) % 9),
                  "    signatures=PackageSignatures{9a3b2c1 version:2, signatures:[%s], past signatures:[]}" % SIGS[p],
                  "    runtime permissions:"]
        lines += ["      %s: granted=true, flags=[ USER_SET ]" % perm for perm in PERMS.get(p, [])]
    return "\n".join(lines)


def shell(c):
    trace = os.environ.get("FAKE_TRACE")
    if trace:
        with open(trace, "a") as f:
            f.write(c + "\n")
    if c.startswith("getprop "):
        out({"ro.product.brand": "samsung", "ro.product.manufacturer": "samsung", "ro.product.model": "SM-A156E",
             "ro.build.version.release": "12" if SDK == "31" else "15", "ro.build.version.sdk": SDK,
             "ro.build.version.security_patch": PATCH, "ro.build.fingerprint": "samsung/a15/test",
             "ro.build.tags": TAGS, "ro.boot.verifiedbootstate": VBOOT,
             "ro.serialno": os.environ.get("FAKE_HWSERIAL", "R58W12ABCDE")}.get(c.split()[1], ""))
    if c == "pm list packages -3":
        out("\n".join("package:" + p for p in APPS))
    if c.startswith("pm list packages -3 --user "):
        if os.environ.get("FAKE_SEC_FAIL"):
            sys.stderr.write("Error: could not access user\n")
            sys.exit(1)
        _u = int(c.split("--user ")[1].split()[0])
        _ps = [p for p in ALL_APPS if installed(p, _u)]
        out("\n".join("package:%s  installer=%s" % (p, ALL_APPS[p]) for p in _ps))
    if c == "pm list packages -3 -i":
        if os.environ.get("FAKE_PM_I_GARBAGE"):
            out("warning: extended installer metadata is not available on this device")
        suffix = os.environ.get("FAKE_PM_SUFFIX", "")
        out("\n".join("package:%s  installer=%s%s" % (k, v, (" " + suffix) if suffix else "") for k, v in APPS.items()))
    if c.startswith("pm list packages -i "):
        p = c.split()[-1]
        out("package:%s  installer=%s" % (p, APPS[p]) if p in APPS else "")
    if c == "pm list packages":
        out("\n".join("package:" + p for p in SYSTEM + list(APPS)))
    if c == "pm list packages -s":
        if os.environ.get("FAKE_SYS_FAIL"):
            sys.stderr.write("java.lang.SecurityException: Shell does not have permission to list system packages\n")
            sys.exit(255)
        extra = [x for x in os.environ.get("FAKE_SYS_EXTRA", "").split(",") if x]
        out("\n".join("package:" + p for p in SYSTEM + extra))
    if c == "dumpsys package packages":
        out(dumpsys_packages())
    if c.startswith("dumpsys package "):
        p = c.split()[-1]
        inst = ALL_APPS.get(p) or "null"
        initiating = os.environ.get("FAKE_INITIATING", "")
        body = "  Package [%s] (1):\n    installerPackageName=%s\n" % (p, inst)
        if initiating:
            body += ("    installSource: installerPackageName=%s initiatingPackageName=%s originatingPackageName=%s\n"
                     % (inst, initiating, os.environ.get("FAKE_ORIGINATING") or "null"))
        out(body)
    if c == "dumpsys device_policy":   # รูปแบบจริงของ ActiveAdmin.dump()
        out("Current Device Policy Manager state:\n  Immutable state:\n    mHasFeature=true\n"
            "  Enabled Device Admins (User 0, provisioningState: 0):\n"
            + ("    %s/.AdminReceiver:\n      uid=10234\n      testOnlyAdmin=false\n      policies:\n"
               "        force-lock\n" % ADMIN if ADMIN else "")
            + "  Device Owner:\n    admin=null\n")
    if c.startswith("settings "):
        parts = c.split()
        if "put" in parts:
            out()
        if "get" in parts:
            key = parts[-1]
            fail_keys = {x for x in os.environ.get("FAKE_SETTING_FAIL", "").split(",") if x}
            if key in fail_keys:
                sys.stderr.write("Error: settings provider died reading %s\n" % key)
                sys.exit(1)
            out({"enabled_accessibility_services": ACC, "enabled_notification_listeners": NOTIF,
                 "sms_default_application": "com.samsung.android.messaging", "enabled_input_methods": IME,
                 "default_input_method": IME, "adb_wifi_enabled": WIFI, "package_verifier_user_consent": CONSENT,
                 "package_verifier_enable": "null"}.get(key, "null") or "null")
    if c.startswith("cmd package query-activities"):
        custom = os.environ.get("FAKE_LAUNCHER_TEXT")
        if custom is not None:
            out(custom.replace("\\n", "\n"))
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
    if c.startswith("pm list packages -U"):
        p = c.split()[-1]
        out("package:%s uid:%d" % (p, 10000 + (sum(ord(ch) for ch in p) % 10000)))
    if c.startswith("pm list packages --user "):
        parts = c.split()
        _u = int(parts[4])
        if os.environ.get("FAKE_LIST_USER_ERROR") == str(_u):
            sys.stderr.write("java.lang.SecurityException: Shell does not have permission to access user %d\n" % _u)
            sys.exit(1)
        want = parts[5] if len(parts) > 5 else ""
        pool = list(SYSTEM) + list(ALL_APPS) if "SYSTEM" in globals() else list(ALL_APPS)
        out("\n".join("package:" + p for p in pool if installed(p, _u) and (not want or want in p)))
    if c.startswith("pm path "):
        if os.environ.get("FAKE_PM_PATH_ERROR"):
            sys.stderr.write("Exception occurred while executing 'path':\njava.lang.SecurityException: query users\n")
            sys.exit(255)
        parts = c.split()
        p, uid = parts[-1], int(parts[3]) if "--user" in parts else 0
        if installed(p, uid):
            out("package:/data/app/~~x==/%s-1/base.apk" % p)
        if os.environ.get("FAKE_PM_PATH_EXIT1"):      # Android 10-16 / ColorOS: ไม่มีแอป → exit 1 ไม่มีข้อความ
            sys.exit(1)
        out("")
    if c == "pm list users":
        if os.environ.get("FAKE_LIST_USERS_BAD"):
            out("Users:\n\t(not available on this OEM)\n")
        out("Users:\n" + "\n".join("\tUserInfo{%d:%s:c13} running" % u for u in USERS))
    if c.startswith("pm uninstall --user ") or c.startswith("cmd package uninstall --user "):
        parts = c.split()
        blocked = admin_block(parts[-1])
        if blocked:
            failure(blocked)
        failure(remove(parts[-1], int(parts[parts.index("--user") + 1])))
    if c.startswith("dpm remove-active-admin"):
        if os.environ.get("FAKE_DPM_OK"):
            STATE["admin_removed"] = True
            save_state()
            out("Success: Active admin removed")
        java_error("remove-active-admin",
                   "java.lang.SecurityException: Attempt to remove non-test admin ComponentInfo{%s}" % c.split()[-1])
    if c.startswith("pm list packages -d --user "):
        _u = int(c.split("--user ")[1].split()[0])
        out("\n".join("package:" + p for p in STATE["disabled"] if installed(p, _u)))
    if c == "pm list packages -d -3":
        out("\n".join("package:" + p for p in STATE["disabled"]))
    if c.startswith("pm enable "):
        p = c.split()[-1]
        if p in STATE["disabled"]:
            STATE["disabled"].remove(p)
            save_state()
        out("Package %s new state: enabled" % p)
    if c == "dumpsys window windows":
        lines = ["WINDOW MANAGER WINDOWS (dumpsys window windows)",
                 "  Window #0 Window{1a2b3c u0 com.sec.android.app.launcher/.activities.LauncherActivity}:",
                 "    mAttrs={(0,0)(fillxfill) ty=BASE_APPLICATION fmt=TRANSLUCENT}", "    isVisible=true"]
        if POPUP_APP:
            lines += ["  Window #1 Window{4d5e6f u0 %s}:" % POPUP_APP,
                      "    mAttrs={(0,0)(fillxfill) ty=APPLICATION_OVERLAY fmt=TRANSLUCENT}",
                      "    mHasSurface=true isVisible=true"]
        focus = (POPUP_APP + "/" + POPUP_APP + ".AdActivity") if POPUP_APP else \
            "com.sec.android.app.launcher/.activities.LauncherActivity"
        out("\n".join(lines) + "\n  mCurrentFocus=Window{4d5e6f u0 %s}" % focus)
    if c == "dumpsys usagestats":
        ev = ['    time="2026-12-11 09:%02d:00" type=ACTIVITY_RESUMED package=%s class=%s.Ad' % (i, POPUP_APP, POPUP_APP)
              for i in range(5)] if POPUP_APP else []
        ev += ['    time="2026-12-11 08:00:00" type=ACTIVITY_RESUMED package=com.whatsapp class=com.whatsapp.Main']
        out("Last 24 hour events (timeRange=...)\n" + "\n".join(ev))
    if c.startswith("cmd package resolve-activity"):
        out("priority=0 preferredOrder=0 match=0x108000 specificIndex=-1 isDefault=true\n"
            "com.sec.android.app.launcher/.activities.LauncherActivity")
    if c.startswith("pm revoke") and os.environ.get("FAKE_REVOKE_FAIL") and c.split()[-1] == os.environ["FAKE_REVOKE_FAIL"]:
        java_error("revoke", "java.lang.SecurityException: Permission %s requested by %s is not a changeable "
                             "permission type" % (c.split()[-1], c.split()[-2]))
    if c.startswith("pm revoke") or c.startswith("appops set") or c.startswith("am "):
        out("Starting: Intent" if c.startswith("am ") else "")
    if c.startswith("pm disable-user"):
        p = c.split()[-1]
        if p not in STATE["disabled"]:
            STATE["disabled"].append(p)
            save_state()
        out("Package %s new state: disabled-user" % p)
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
    if cmd == "mdns":
        mode = os.environ.get("FAKE_MDNS", "")
        if mode == "unsupported":
            sys.stderr.write("adb: unknown command mdns\n")
            sys.exit(1)
        if mode == "unavailable":
            sys.stderr.write("ERROR: mdns discovery not available\n")
            sys.exit(1)
        if mode == "list":
            out("List of discovered mdns services\n" + os.environ.get("FAKE_MDNS_BODY", ""))
        sys.stderr.write("fake adb: unknown command mdns\n")
        sys.exit(1)
    if cmd == "pair":
        out("Successfully paired to %s [guid=adb-x]" % argv[1])
    if cmd == "connect":
        out("connected to %s" % argv[1])
    if cmd == "disconnect":
        out("disconnected everything")
    if cmd == "uninstall":
        blocked = admin_block(argv[1])
        if blocked:
            failure(blocked)
        failure(remove(argv[1], 0) if installed(argv[1], 0) else "Failure [DELETE_FAILED_INTERNAL_ERROR]")
    if cmd == "pull":
        if os.environ.get("FAKE_PULL_FAIL"):          # ดึงไม่ได้ แต่มือถือยังต่ออยู่
            sys.stderr.write("adb: error: failed to stat remote object '%s': Permission denied\n" % argv[1])
            sys.exit(1)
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
