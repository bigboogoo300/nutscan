
# -*- coding: utf-8 -*-
"""เทสต์ v2.3.3: แอปขยะ/PDF ที่เห็นบนจอแต่หายไปใน 'ปกติ' + แอปโรงงาน OPPO/OnePlus ต้องไม่โดนแจ้งผิด"""
import os
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(HERE))

from nutscan import popups, scanner  # noqa: E402
from nutscan.config import LEVEL_OK, LEVEL_SUSPECT, THRESHOLD_SUSPECT  # noqa: E402
from test_nutscan import IOCS, fake_adb, reset_fake_state  # noqa: E402

STORE = "com.android.vending"
SIDE = "com.android.shell"


def score(pkg, installer=STORE, ops=None, hidden=False, battery=False):
    app = scanner.AppResult(package=pkg, installer=installer, appops=ops or {})
    scanner.score_app(app, {}, {}, set(), set(), set(), "", set(), set() if hidden else None, {pkg} if battery else set())
    return app


class JunkPdfScoringTests(unittest.TestCase):
    def test_sideloaded_pdf_cleaner_booster_surface(self):
        for pkg in ("com.fast.pdfreader.viewer", "com.super.cleaner", "com.phone.booster.speed", "com.junk.broom"):
            app = score(pkg, SIDE)
            self.assertGreaterEqual(app.score, THRESHOLD_SUSPECT, pkg)
            self.assertNotEqual(app.level, LEVEL_OK, pkg)

    def test_store_unknown_cleaner_pdf_surface_even_without_signals(self):
        for pkg in ("com.fast.pdfreader.viewer", "com.pdf.converter.editor", "com.clean.booster.junk",
                    "com.broom.sweep.master", "com.super.cleaner"):
            app = score(pkg, STORE)
            self.assertGreaterEqual(app.score, THRESHOLD_SUSPECT, pkg)
            self.assertEqual(app.level, LEVEL_SUSPECT, pkg)
            self.assertTrue(any("แอดแวร์" in r.text for r in app.reasons), pkg)

    def test_store_pdf_with_adware_signals_surfaces(self):
        app = score("com.fast.pdfreader.viewer", STORE, {"USE_FULL_SCREEN_INTENT": "allow"}, battery=True)
        self.assertGreaterEqual(app.score, THRESHOLD_SUSPECT)

    def test_legit_apps_stay_ok(self):
        for pkg in ("com.adobe.reader", "com.google.android.apps.docs", "com.google.android.apps.nbu.files",
                    "com.microsoft.office.word", "com.sec.android.app.myfiles", "com.samsung.android.app.notes",
                    "jp.naver.line.android", "com.whatsapp", "com.truecaller", "gogolook.callgogolook2",
                    "com.kasikorn.retail.mbanking.wap", "com.scb.phone"):
            for hidden in (False,):
                app = score(pkg, STORE, {"SYSTEM_ALERT_WINDOW": "allow"}, hidden=hidden, battery=True)
                self.assertEqual(app.level, LEVEL_OK, (pkg, hidden, app.score, [(r.key, r.points) for r in app.reasons]))

    def test_oppo_oneplus_factory_apps_stay_ok(self):
        for pkg in ("com.coloros.backuprestore", "com.oneplus.brickmode", "com.coloros.relax",
                    "com.coloros.note", "com.coloros.onekeylockscreen"):
            for inst in ("null", STORE):
                app = score(pkg, inst, {"GET_USAGE_STATS": "allow", "REQUEST_INSTALL_PACKAGES": "allow"},
                            hidden=True, battery=True)
                self.assertEqual(app.level, LEVEL_OK, (pkg, inst, app.score, [(r.key, r.points) for r in app.reasons]))

    def test_sideloaded_coloros_spoof_still_flagged(self):
        app = score("com.coloros.fakeupdate", SIDE, hidden=True)
        self.assertGreaterEqual(app.score, THRESHOLD_SUSPECT)

    def test_webapk_flagged_and_labeled(self):
        app = score("org.chromium.webapk.a1b2c3d4", "com.android.chrome")
        self.assertGreaterEqual(app.score, THRESHOLD_SUSPECT)
        self.assertTrue(any("WebAPK" in r.text for r in app.reasons))


class SystemAdwareVisibilityTests(unittest.TestCase):
    def setUp(self):
        os.environ["FAKE_APK_DIR"] = tempfile.mkdtemp()

    def tearDown(self):
        os.environ.pop("FAKE_SYS_EXTRA", None)

    def test_oem_adware_system_package_is_a_row(self):
        os.environ["FAKE_SYS_EXTRA"] = "com.aura.oobe.samsung,com.android.systemui.fake"
        reset_fake_state("shop")
        res = scanner.scan_device(fake_adb("shop"), IOCS, {}, deep=False, log=lambda *_: None)
        row = res.find("com.aura.oobe.samsung")
        self.assertIsNotNone(row)
        self.assertGreaterEqual(row.score, THRESHOLD_SUSPECT)
        self.assertTrue(any("ปิดใช้งาน" in r.text for r in row.reasons))
        self.assertIsNone(res.find("com.android.systemui"))


class ForegroundAppTests(unittest.TestCase):
    def test_foreground_app_is_actionable_candidate(self):
        snap = popups.LiveSnapshot(top_pkg="com.fast.pdfreader.viewer",
                                   candidates=[popups.LiveCandidate("com.fast.pdfreader.viewer", "📱 กำลังอยู่บนหน้าจอตอนนี้", "", 3, True)])
        self.assertEqual(snap.candidates[0].package, snap.top_pkg)
        src = (ROOT / "nutscan" / "popups.py").read_text(encoding="utf-8")
        self.assertIn("กำลังอยู่บนหน้าจอตอนนี้", src)
        gui = (ROOT / "nutscan" / "gui.py").read_text(encoding="utf-8")
        self.assertIn("เช็กแอปบนจอตอนนี้", gui)
        self.assertIn("def pinned_device", gui)
        self.assertGreaterEqual(gui.count("pinned_device()"), 4)


class ThreatIntelTests(unittest.TestCase):
    ANATSA = ("com.railforge.footplate.documentreader_pdfviewer",
              "com.westhorizont.appsforge.filehorizon_explorereaddocuments",
              "com.groundstation.informationcontrol.filestation_browsefiles_readdocs")

    def test_known_adware_list_loaded_with_attribution(self):
        known = scanner.load_known_adware()
        self.assertGreaterEqual(len(known), 470)
        text = (ROOT / "assets" / "known_adware.txt").read_text(encoding="utf-8")
        for credit in ("stoppopups.app", "Bitdefender", "HUMAN"):
            self.assertIn(credit, text)
        for pkg in self.ANATSA:
            self.assertIn("Anatsa", known[pkg])

    def test_campaign_adware_is_suspect_not_stalkerware(self):
        app = score("artistic.wall.magic.background", STORE)
        self.assertGreaterEqual(app.score, THRESHOLD_SUSPECT)
        self.assertEqual(app.level, LEVEL_SUSPECT)
        self.assertTrue(any("เคยถูกรายงานในแคมเปญแอดแวร์" in r.text for r in app.reasons))

    def test_anatsa_droppers_are_high(self):
        for pkg in self.ANATSA:
            app = score(pkg, STORE)
            self.assertGreaterEqual(app.score, 8, pkg)
            self.assertTrue(any("Anatsa" in r.text for r in app.reasons), pkg)

    def test_qr_scanners_surface(self):
        for pkg in ("com.qrscan.barcode.tool", "com.translatescan.app", "com.scanhawk.qr", "com.filestation.browse"):
            self.assertGreaterEqual(score(pkg, STORE).score, THRESHOLD_SUSPECT, pkg)

    def test_personalization_and_health_only_with_signals(self):
        plain = ("com.theme.launcher.icon", "com.water.reminder.drink", "com.expense.diary.money",
                 "com.step.pedometer.counter")
        for pkg in plain:
            self.assertEqual(score(pkg, STORE).level, LEVEL_OK, pkg)
            self.assertGreaterEqual(score(pkg, STORE, {"SYSTEM_ALERT_WINDOW": "allow"}).score, THRESHOLD_SUSPECT, pkg)
            self.assertGreaterEqual(score(pkg, "null").score, THRESHOLD_SUSPECT, pkg)
        for pkg in ("com.google.android.apps.fitness", "com.sec.android.app.shealth", "com.google.android.apps.wallpaper"):
            self.assertEqual(score(pkg, STORE, {"SYSTEM_ALERT_WINDOW": "allow"}).level, LEVEL_OK, pkg)

    def test_ccleaner_from_store_stays_ok(self):
        self.assertEqual(score("com.piriform.ccleaner", STORE).level, LEVEL_OK)


class BurstInstallTests(unittest.TestCase):
    def setUp(self):
        os.environ["FAKE_APK_DIR"] = tempfile.mkdtemp()

    def tearDown(self):
        os.environ.pop("FAKE_3P_EXTRA", None)

    def test_same_day_junk_apps_get_burst_reason(self):
        os.environ["FAKE_3P_EXTRA"] = (
            "com.broom.clean.master@2026-12-20,com.sweep.cleaner.pro@2026-12-20,com.fast.pdfreader.viewer@2026-12-20,"
            "com.doc.pdf.reader.plus@2026-12-20,com.lonely.pdf.tool@2026-12-10,com.adobe.reader@2026-12-20")
        reset_fake_state("shop")
        res = scanner.scan_device(fake_adb("shop"), IOCS, {}, deep=False, log=lambda *_: None)
        for pkg in ("com.broom.clean.master", "com.sweep.cleaner.pro", "com.fast.pdfreader.viewer", "com.doc.pdf.reader.plus"):
            row = res.find(pkg)
            self.assertIsNotNone(row, pkg)
            self.assertTrue(any("ลงพร้อมกันหลายตัวในวันเดียวกัน" in r.text for r in row.reasons), pkg)
        lonely = res.find("com.lonely.pdf.tool")
        self.assertFalse(any(r.key == "burst_install" for r in lonely.reasons))
        adobe = res.find("com.adobe.reader")
        if adobe is not None:
            self.assertFalse(any(r.key == "burst_install" for r in adobe.reasons))
            self.assertEqual(adobe.level, LEVEL_OK)


class HiddenCountGuiTests(unittest.TestCase):
    def test_hidden_count_label_updates(self):
        try:
            import tkinter as tk
            root = tk.Tk()
        except Exception:  # noqa: BLE001
            self.skipTest("ไม่มีจอ/Tk")
        from nutscan import gui
        root.withdraw()
        try:
            app = gui.NutScanApp(root)
            ok1 = scanner.AppResult(package="com.ok.one", installer=STORE)
            ok2 = scanner.AppResult(package="com.ok.two", installer=STORE)
            bad = scanner.AppResult(package="com.fast.pdfreader.viewer", installer=STORE)
            bad.add("junk_tool", "แอปเครื่องมือ", 4)
            app.result = scanner.ScanResult(device={}, flags=[], apps=[ok1, ok2, bad], extra_system=[],
                                            has_baseline=False, deep_enabled=False)
            app.only_risky.set(True)
            app.fill_tree()
            self.assertIn("ซ่อน 2", app.only_risky_cb.cget("text"))
            self.assertEqual(len(app.tree.get_children()), 1)
            app._show_all_apps()
            self.assertEqual(len(app.tree.get_children()), 3)
            self.assertNotIn("ซ่อนอยู่", app.only_risky_cb.cget("text"))
        finally:
            root.destroy()


if __name__ == "__main__":
    unittest.main()
