# -*- coding: utf-8 -*-
"""เทสต์ v2.3.5: ตรวจซ้ำหลังถอนเมื่อ pm path จบด้วย exit 1 (ColorOS) + ช่องติ๊กเลือกแอป"""
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(HERE))

from nutscan import actions  # noqa: E402
from nutscan.adb import AdbError  # noqa: E402
from test_nutscan import IOCS, fake_adb, reset_fake_state  # noqa: E402

ENVS = ("FAKE_PM_PATH_EXIT1", "FAKE_USER11", "FAKE_PM_PATH_ERROR", "FAKE_LIST_USER_ERROR", "FAKE_STATE",
        "FAKE_STICKY", "FAKE_3P_EXTRA")


class InstalledCheckTests(unittest.TestCase):
    def setUp(self):
        os.environ["FAKE_APK_DIR"] = tempfile.mkdtemp()
        os.environ["FAKE_PM_PATH_EXIT1"] = "1"
        os.environ["FAKE_USER11"] = "1"
        os.environ["FAKE_3P_EXTRA"] = "com.step.now.app"
        reset_fake_state("shop")
        self.adb = fake_adb("shop")

    def tearDown(self):
        for k in ENVS:
            os.environ.pop(k, None)

    def test_uninstall_succeeds_when_pm_path_exits_1_for_absent_package(self):
        msg = actions.uninstall_app(self.adb, "com.step.now.app")
        self.assertIn("ถอนการติดตั้ง com.step.now.app สำเร็จ", msg)
        self.assertFalse(actions.is_installed(self.adb, "com.step.now.app", 0))
        self.assertFalse(actions.is_installed(self.adb, "com.step.now.app", 11))

    def test_pm_path_exit1_but_listed_means_still_installed(self):
        self.assertTrue(actions.is_installed(self.adb, "com.step.now.app", 0))

    def test_sticky_reinstall_is_caught(self):
        os.environ["FAKE_STICKY"] = "com.step.now.app"
        reset_fake_state("shop")
        adb = fake_adb("shop")
        with self.assertRaises(AdbError) as cm:
            actions.uninstall_app(adb, "com.step.now.app")
        self.assertIn("ยังอยู่", str(cm.exception))

    def test_security_exception_still_raises(self):
        os.environ["FAKE_PM_PATH_ERROR"] = "1"
        with self.assertRaises(AdbError) as cm:
            actions.is_installed(self.adb, "com.step.now.app", 0)
        self.assertIn("ตรวจไม่ได้ว่า", str(cm.exception))
        self.assertNotIn("ตรวจไม่ไดว่า", str(cm.exception))

    def test_list_packages_security_exception_raises(self):
        os.environ["FAKE_LIST_USER_ERROR"] = "11"
        # ผู้ใช้ 0 ยังอ่าน pm path ได้ตามปกติ (ติดตั้งอยู่) แต่ผู้ใช้ที่ไม่มีแอปจะไปตรวจรายชื่อ
        with self.assertRaises(AdbError):
            actions.is_installed(self.adb, "com.not.here.app", 11)

    def test_offline_propagates(self):
        os.environ["FAKE_STATE"] = "offline"
        adb = fake_adb("shop")
        # fake adb ตอบ offline เมื่อมีสถานะนี้เฉพาะ devices; ใช้ FAKE_FAIL_ON แทน
        os.environ.pop("FAKE_STATE")
        os.environ["FAKE_FAIL_ON"] = "pm path"
        try:
            with self.assertRaises(AdbError) as cm:
                actions.is_installed(adb, "com.step.now.app", 0)
            self.assertIn("offline", str(cm.exception))
        finally:
            os.environ.pop("FAKE_FAIL_ON", None)

    def test_disable_still_works(self):
        msg = actions.disable_app(self.adb, "com.step.now.app")
        self.assertIn("com.step.now.app", msg)


def _pump(root, app, timeout=30):
    end = time.time() + timeout
    while app.busy and time.time() < end:
        root.update()
        time.sleep(0.02)
    for _ in range(5):
        root.update()


class CheckboxGuiTests(unittest.TestCase):
    PKGS = ("com.junk.cleaner.a", "com.junk.cleaner.b", "com.junk.pdf.reader")

    def setUp(self):
        try:
            import tkinter as tk
            self.root = tk.Tk()
        except Exception:  # noqa: BLE001
            self.skipTest("ไม่มีจอ/Tk")
        self.root.geometry("1220x740+0+0")
        os.environ["FAKE_APK_DIR"] = tempfile.mkdtemp()
        os.environ["FAKE_3P_EXTRA"] = ",".join(self.PKGS)
        os.environ["FAKE_PM_PATH_EXIT1"] = "1"
        from nutscan import gui, scanner
        self.gui = gui
        reset_fake_state("shop")
        self.app = gui.NutScanApp(self.root)
        self.app.adb = fake_adb("shop")
        self.app.device_var.set("R58W12ABCDE  [device] SM-A156E")
        self.app.result = scanner.scan_device(self.app.adb, IOCS, {}, deep=False, log=lambda *_: None)
        self.app.only_risky.set(False)
        self.app.fill_tree()
        self.root.update()
        self.dialogs = []
        self._orig = {n: getattr(gui.messagebox, n) for n in ("askyesno", "showinfo", "showwarning", "showerror")}
        for n in self._orig:
            setattr(gui.messagebox, n, lambda title, msg="", _n=n, **kw: (self.dialogs.append((_n, msg)), True)[1])

    def tearDown(self):
        if hasattr(self, "gui"):
            for n, f in self._orig.items():
                setattr(self.gui.messagebox, n, f)
            try:
                self.app._on_close()
            except Exception:  # noqa: BLE001
                pass
            try:
                self.root.destroy()
            except Exception:  # noqa: BLE001
                pass
        for k in ("FAKE_3P_EXTRA", "FAKE_PM_PATH_EXIT1"):
            os.environ.pop(k, None)

    def iid(self, pkg):
        for iid in self.app.tree.get_children():
            if self.app._row_pkg(iid) == pkg:
                return iid
        raise AssertionError(pkg)

    def mark(self, pkg):
        return self.app.tree.item(self.iid(pkg), "values")[0]

    def test_checkbox_column_and_click_toggle(self):
        self.assertEqual(self.app.tree.cget("columns")[0], "sel")
        self.assertEqual(self.mark(self.PKGS[0]), "☐")
        self.app._toggle_pkg(self.PKGS[0])
        self.assertEqual(self.mark(self.PKGS[0]), "☑")
        self.app._toggle_pkg(self.PKGS[1])
        self.assertEqual(self.mark(self.PKGS[0]), "☑")
        self.assertEqual({a.package for a in self.app.visible_checked_apps()}, set(self.PKGS[:2]))
        self.assertEqual(self.app.uninstall_btn.cget("text"), "🗑 ถอนแอป (2)")
        self.app._toggle_pkg(self.PKGS[0])
        self.assertEqual(self.mark(self.PKGS[0]), "☐")

    def test_space_toggles_selected_rows(self):
        self.app.tree.selection_set([self.iid(self.PKGS[2])])
        self.app.tree.focus(self.iid(self.PKGS[2]))
        self.app._on_tree_space()
        self.assertEqual(self.mark(self.PKGS[2]), "☑")
        self.app._on_tree_space()
        self.assertEqual(self.mark(self.PKGS[2]), "☐")

    def test_select_all_clear_and_header(self):
        visible = [self.app._row_pkg(i) for i in self.app.tree.get_children()]
        self.app._check_all_visible()
        self.assertEqual(len(self.app.visible_checked_apps()), len(visible))
        self.assertEqual(self.app.tree.heading("sel", "text"), "☑")
        self.assertEqual(self.app.uninstall_btn.cget("text"), "🗑 ถอนแอป (%d)" % len(visible))
        self.app._clear_checks()
        self.assertEqual(self.app.visible_checked_apps(), [])
        self.assertEqual(self.app.tree.heading("sel", "text"), "☐")
        self.app._toggle_all_visible()
        self.assertEqual(len(self.app.visible_checked_apps()), len(visible))
        self.app._toggle_all_visible()
        self.assertEqual(self.app.visible_checked_apps(), [])

    def test_filtered_out_checked_app_is_not_targeted(self):
        self.app._check_all_visible()
        self.app.search_var.set("pdf.reader")
        self.root.update()
        targets = [a.package for a in self.app.checked_or_selected_apps()]
        self.assertEqual(targets, ["com.junk.pdf.reader"])

    def test_batch_uninstall_checked_rows_clears_checks(self):
        for p in self.PKGS[:2]:
            self.app._toggle_pkg(p)
        self.app.tree.selection_set([])
        self.app.act_uninstall()
        _pump(self.root, self.app)
        for p in self.PKGS[:2]:
            self.assertIsNone(self.app.result.find(p), p)
            self.assertNotIn(p, self.app._checked)
        self.assertIsNotNone(self.app.result.find(self.PKGS[2]))
        summary = [m for n, m in self.dialogs if n in ("showinfo", "showwarning")]
        self.assertTrue(any("สำเร็จ 2" in m for m in summary), summary)


if __name__ == "__main__":
    unittest.main()
