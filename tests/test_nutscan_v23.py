# -*- coding: utf-8 -*-
"""ชุดทดสอบ NutScan v2.3.0 — รวม Regression Test จากเครื่อง Samsung จริง, แอดแวร์ Play Store และ Live Culprit Catcher"""

import io
import tempfile
import unittest
import zipfile
from pathlib import Path

from nutscan import actions, apkinfo, config, families, ioc, popups, qrcode, report, reported_apps, scanner, screen_mirror, wifi_adb


class FakeAdb:
    """ADB จำลองสำหรับทดสอบ capture_live_culprit และ watch"""

    def __init__(self, responses):
        self.responses = responses
        self.path = "fake-adb"
        self.serial = "FAKE123"

    def shell(self, cmd, timeout=30):
        for prefix, out in self.responses.items():
            if cmd.startswith(prefix):
                return out
        return ""

    def setting(self, ns, key):
        return self.shell("settings get %s %s" % (ns, key))

    def prop(self, name):
        return self.shell("getprop " + name).strip()


class TestNutScanV23(unittest.TestCase):
    def test_config_assets_and_offline_ioc(self):
        self.assertEqual(config.APP_VERSION, "2.3.6")
        self.assertNotIn("WRITE_SETTINGS", config.APPOPS_CHECKED)
        self.assertTrue(config.ICON_ICO.is_file())
        self.assertTrue(config.ICON_PNG.is_file())
        self.assertTrue(config.IOC_SEED.is_file())
        repo_root = Path(__file__).resolve().parent.parent
        self.assertTrue((repo_root / "NutScan.spec").is_file())
        keep_file = repo_root / "launcher" / "stdlib_keep.txt"
        if keep_file.is_file():
            self.assertIn("queue", keep_file.read_text(encoding="utf-8").splitlines())
        db = ioc.load_ioc(auto_download=False, log=lambda *_: None)
        self.assertGreater(len(db), 100)

    def test_multiline_browser_notification_spam_parser(self):
        """dumpsys notification จริงแบ่ง NotificationRecord หลายบรรทัด — ต้องจับสแปม Chrome/Samsung Internet ได้"""
        dump = """
    NotificationRecord(0x111: pkg=com.android.chrome user=UserHandle{0} id=1 tag=p#https://slot888.bad#1):
      uid=10105 userId=0
      mChannel=NotificationChannel{mId='sites_slot888', mName=slot888.bad}
    NotificationRecord(0x222: pkg=com.sec.android.app.sbrowser user=UserHandle{0} id=2):
      uid=10120 userId=0
      mChannel=NotificationChannel{mId='sites', mName=Websites}
    NotificationRecord(0x333: pkg=jp.naver.line.android user=UserHandle{0} id=3):
      mChannel=NotificationChannel{mId='chat'}
"""
        self.assertEqual(popups.parse_browser_notifications(dump), 2)

    def test_samsung_real_scan_no_false_positives(self):
        """แอปแท้ Samsung ที่อัปเดตผ่าน updatecenter / omcagent และ Facebook จาก com.facebook.system ต้องไม่โดนแจ้งเป็นเสี่ยงสูง"""
        notes = scanner.AppResult(
            package="com.samsung.android.app.notes",
            installer="com.samsung.android.app.updatecenter",
            initiating="com.samsung.android.app.updatecenter",
            appops={"ACCESS_RESTRICTED_SETTINGS": "allow"},
        )
        reminder = scanner.AppResult(
            package="com.samsung.android.app.reminder",
            installer="com.samsung.android.app.updatecenter",
        )
        fb = scanner.AppResult(
            package="com.facebook.katana",
            installer="com.facebook.system",
            initiating="com.facebook.system",
        )
        drive = scanner.AppResult(
            package="com.google.android.apps.docs",
            installer="com.android.vending",
            appops={"REQUEST_INSTALL_PACKAGES": "allow"},
        )
        sideloaded = scanner.AppResult(
            package="app.phoneclone",
            installer="com.google.android.packageinstaller",
            initiating="com.google.android.apps.docs",
        )
        launcher = {"com.samsung.android.app.notes", "com.facebook.katana", "com.google.android.apps.docs", "app.phoneclone"}
        for a in (notes, reminder, fb, drive, sideloaded):
            scanner.score_app(a, {}, {}, set(), set(), set(), "", set(), launcher, {"com.samsung.android.app.notes"})
        scanner.attach_dropper_reasons([notes, reminder, fb, drive, sideloaded])

        self.assertEqual(notes.level, config.LEVEL_OK, f"Samsung Notes false positive: {notes.reasons}")
        self.assertEqual(reminder.level, config.LEVEL_OK, f"Samsung Reminder false positive: {reminder.reasons}")
        self.assertEqual(fb.level, config.LEVEL_OK, f"Facebook false positive: {fb.reasons}")
        self.assertFalse(drive.has("dropper_host"), "Google Drive should not be flagged as dropper_host")
        self.assertEqual(drive.level, config.LEVEL_OK)

    def test_play_store_adware_is_now_caught(self):
        """แอดแวร์ที่โหลดจาก Play Store (ซ่อนไอคอน + overlay หรือ cleaner + usage stats + overlay) ต้องโดนจับ ไม่ใช่ปกติ!"""
        hidden_ad = scanner.AppResult(
            package="com.unknown.hiddenads.app",
            installer="com.android.vending",
            appops={"SYSTEM_ALERT_WINDOW": "allow"},
        )
        cleaner_ad = scanner.AppResult(
            package="com.super.junkcleaner.pro",
            installer="com.android.vending",
            appops={"SYSTEM_ALERT_WINDOW": "allow", "GET_USAGE_STATS": "allow"},
        )
        line_ok = scanner.AppResult(
            package="jp.naver.line.android",
            installer="com.android.vending",
            appops={"SYSTEM_ALERT_WINDOW": "allow"},
        )
        launcher = {"com.super.junkcleaner.pro", "jp.naver.line.android"}
        for a in (hidden_ad, cleaner_ad, line_ok):
            scanner.score_app(a, {}, {}, set(), set(), set(), "", set(), launcher, {"jp.naver.line.android"})

        self.assertIn(hidden_ad.level, (config.LEVEL_SUSPECT, config.LEVEL_HIGH))
        self.assertIn(cleaner_ad.level, (config.LEVEL_SUSPECT, config.LEVEL_HIGH))
        self.assertEqual(line_ok.level, config.LEVEL_OK)

    def test_android16_real_install_timestamp_and_launcher_fix(self):
        dump = """
  Package [com.test.adware] (abc):
    versionName=1.2.0
    firstInstallTime=1970-01-01 07:00:00
    lastUpdateTime=2026-12-18 14:22:10
    User 0: ceDataInode=123 installed=true
      firstInstallTime=2026-12-18 14:20:05
"""
        parsed = scanner.parse_dumpsys_packages(dump, {"com.test.adware"})
        self.assertEqual(parsed["com.test.adware"]["first_install"], "2026-12-18 14:20:05")

        # Multi-activity package (2 launcher entries in 1 pkg) must NOT fail launcher_is_untrusted
        launcher_text = "com.example.cam/.Camera\ncom.example.cam/.Gallery\ncom.example.two/.Main\n"
        pkgs = scanner.parse_launcher(launcher_text)
        self.assertFalse(scanner.launcher_is_untrusted(launcher_text, pkgs))

    def test_live_culprit_catches_chrome_redirect_and_overlay(self):
        """จำลองแอดแวร์ซ่อนตัว (uid 10299) สั่งเปิดเว็บพนันใน Chrome แล้วหนี — capture_live_culprit ต้องจับตัวการได้!"""
        adb = FakeAdb({
            "cmd package resolve-activity": "com.sec.android.app.launcher/.Launcher",
            "settings get secure default_input_method": "com.samsung.android.honeyboard/.HoneyBoard",
            "pm list packages -3": "package:com.hidden.adpopup\npackage:com.normal.app\n",
            "pm list packages -U": "package:com.hidden.adpopup uid:10299\npackage:com.android.chrome uid:10105\n",
            "dumpsys activity activities": """
  topResumedActivity=ActivityRecord{123 u0 com.android.chrome/org.chromium.chrome.browser.ChromeTabbedActivity t99}
    launchedFromPackage=com.hidden.adpopup
""",
            "dumpsys window windows": """
  mCurrentFocus=Window{000 u0 null}
  mCurrentFocus=Window{aaa u0 com.android.chrome/org.chromium.chrome.browser.ChromeTabbedActivity}
  Window #1 Window{bbb u0 AdOverlay}:
    package=com.hidden.adpopup ty=APPLICATION_OVERLAY isVisible=true
""",
            "logcat -d": """
12-19 22:50:01.123 I/ActivityTaskManager: START u0 {act=android.intent.action.VIEW dat=https://slot888.bad/ad cmp=com.android.chrome/com.google.android.apps.chrome.Main} from uid 10299
""",
            "dumpsys usagestats": """
  time="2026-12-19 22:50:01" type=ACTIVITY_RESUMED package=com.hidden.adpopup
  time="2026-12-19 22:50:02" type=ACTIVITY_RESUMED package=com.android.chrome
""",
            "dumpsys notification": "NotificationRecord(0x1 pkg=com.android.chrome channel=sites_https://slot888.bad)",
        })
        snap = popups.capture_live_culprit(adb)
        self.assertEqual(snap.top_pkg, "com.android.chrome")
        self.assertIn("com.hidden.adpopup", snap.overlays)
        self.assertGreaterEqual(snap.browser_spam_count, 1)
        self.assertTrue(snap.candidates)
        self.assertEqual(snap.candidates[0].package, "com.hidden.adpopup")

    def test_apk_inspector_and_reports(self):
        with tempfile.TemporaryDirectory() as td:
            apk_path = Path(td) / "hook.apk"
            with zipfile.ZipFile(apk_path, "w") as z:
                z.writestr("AndroidManifest.xml", b"dummy")
                z.writestr("lib/arm64-v8a/libfrida-gadget.so", b"\x7fELF")
            info = apkinfo.analyze_apk(apk_path)
            self.assertTrue(info.hook_libs)
            self.assertEqual(len(actions.sha256_file(apk_path)), 64)

            app_ad = scanner.AppResult(package="com.hidden.adpopup", installer="", first_install="2026-12-19 21:00:00")
            app_ad.add("popup_caller", "สั่งเปิดเบราว์เซอร์โฆษณาเอง")
            res = scanner.ScanResult(
                device={"brand": "Samsung", "model": "SM-A155F", "android": "16", "patch": "2026-08-05"},
                flags=[scanner.DeviceFlag("warn", "พบแจ้งเตือนสแปม")],
                apps=[app_ad], extra_system=[], has_baseline=False, deep_enabled=True,
            )
            tech = Path(report.export_technician(res, folder=Path(td)))
            self.assertTrue(tech.is_file())
            cust = Path(report.export_customer(res, {"name": "ลูกค้า", "phone": "081"}, {"shop": "ร้าน"}, folder=Path(td)))
            self.assertTrue(cust.is_file())

    def test_gui_smoke_and_live_window(self):
        import tkinter as tk
        from nutscan import gui

        root = tk.Tk()
        root.withdraw()
        try:
            app = gui.NutScanApp(root)
            a1 = scanner.AppResult(package="com.older.app", installer="com.android.vending", first_install="2025-01-01 10:00:00")
            a2 = scanner.AppResult(package="com.newer.adware", installer="", first_install="2026-12-19 22:00:00")
            a2.add("adware_combo", "ชุดพฤติกรรมแอดแวร์")
            a2.add("sideload", "ลงนอกสโตร์")
            app.result = scanner.ScanResult(
                device={"brand": "Samsung", "model": "A15", "android": "16", "patch": "2026-08-05"},
                flags=[scanner.DeviceFlag("ok", "ปกติ")],
                apps=[a1, a2], extra_system=[], has_baseline=False, deep_enabled=True,
            )
            app.only_risky.set(False)
            app.fill_tree()
            self.assertEqual(len(app.tree.get_children()), 2)
            app._sort_by("ติดตั้งเมื่อ")
            self.assertEqual(app.tree.item(app.tree.get_children()[0], "values")[3], "com.newer.adware")

            snap = popups.LiveSnapshot(
                top_pkg="com.android.chrome",
                overlays=["com.hidden.adpopup"],
                browser_spam_count=2,
                candidates=[popups.LiveCandidate("com.hidden.adpopup", "🎯 ตัวการใน Logcat", "สั่งเปิดเว็บพนัน", 1, True)],
            )
            app._show_live_culprit_window(snap)
            app.about_window()
            # สร้าง PNG ด้วยไลบรารีมาตรฐาน (ไม่ต้องใช้ Pillow ซึ่งเป็นตัวเลือกเสริม)
            photo = screen_mirror.make_photo(_png_bytes(1080, 2400), 5, tk.PhotoImage, box=(220, 430))
            self.assertLessEqual(photo.width(), 220)
            root.update_idletasks()
            app._on_close()
        finally:
            try:
                root.destroy()
            except tk.TclError:
                pass



def _png_bytes(width, height, rgb=(11, 110, 79)):
    import struct
    import zlib

    def chunk(tag, data):
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)

    raw = b"".join(b"\x00" + bytes(rgb) * width for _ in range(height))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b""))

if __name__ == "__main__":
    unittest.main()
