# -*- coding: utf-8 -*-
"""ชุดทดสอบ NutScan — รัน: python -m unittest discover -s tests -v"""

import json
import os
import shutil
import sys
import tempfile
import unittest
from datetime import date
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
FIX = HERE / "fixtures"
TMP_HOME = tempfile.mkdtemp(prefix="nutscan-test-")
os.environ["NUTSCAN_HOME"] = TMP_HOME          # ต้องตั้งก่อน import nutscan
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(HERE))

from apkbuild import V2_ID, V3_ID, build_apk  # noqa: E402
from nutscan import actions, apkinfo, reference, report, scanner  # noqa: E402
from nutscan import ioc as scanner_ioc  # noqa: E402
from nutscan import appkind, families, popups, reported_apps, rules  # noqa: E402
from nutscan.adb import Adb, AdbError  # noqa: E402
from nutscan.config import BASELINE_DIR, LEVEL_DANGER, LEVEL_HIGH, LEVEL_OK, LEVEL_SUSPECT  # noqa: E402

BANK = "com.examplebank.mobile"
BANK_SHA = "ea430e4669aabac9e0278e1281d949faa43c2d54cb570dc20de6c5cd10363ca8"
DEBUG_SHA = "a7b7a30e7a96d55686b283affb58cc4d99c7315e3fa1713bec40adfe51c94fdb"
IOCS = {"com.thetruth": "TheTruthSpy"}


def fake_adb(scenario):
    os.environ["FAKE_SCENARIO"] = scenario
    return Adb(path=sys.executable, serial="R58W12ABCDE", prefix_args=[str(HERE / "fake_adb.py")])


def setUpModule():
    apk_dir = Path(TMP_HOME) / "fake_apks"
    apk_dir.mkdir(parents=True, exist_ok=True)
    os.environ["FAKE_APK_DIR"] = str(apk_dir)
    bank = (FIX / "bank_cert.der").read_bytes()
    crook = (FIX / "crook_cert.der").read_bytes()
    build_apk(apk_dir / ("clean__%s.apk" % BANK), bank)
    build_apk(apk_dir / ("infected__%s.apk" % BANK), (FIX / "aosp_testkey_cert.der").read_bytes())
    shutil.copy(FIX / "debug_v1.apk", apk_dir / "any__com.pea.billpay.apk")
    for p in ("com.thetruth", "com.evil.keyboard", "com.fun.game", "com.whatsapp"):
        build_apk(apk_dir / ("any__%s.apk" % p), crook)


def tearDownModule():
    shutil.rmtree(TMP_HOME, ignore_errors=True)


class ApkInfoTests(unittest.TestCase):
    def test_v1_debug_key_and_hook_lib(self):
        info = apkinfo.analyze_apk(FIX / "debug_v1.apk")
        self.assertEqual(info.schemes, ["v1"])
        self.assertEqual(info.cert_sha256, [DEBUG_SHA])          # ค่าเดียวกับ keytool -printcert
        self.assertTrue(info.certs[0].is_debug)
        self.assertEqual(info.hook_libs, ["lib/arm64-v8a/libfrida-gadget.so"])
        self.assertEqual(len(info.native_libs), 2)

    def test_v2_cert_and_subject(self):
        p = Path(TMP_HOME) / "b.apk"
        build_apk(p, (FIX / "bank_cert.der").read_bytes())
        info = apkinfo.analyze_apk(p)
        self.assertEqual(info.schemes, ["v2"])
        self.assertEqual(info.cert_sha256, [BANK_SHA])           # ค่าเดียวกับ apksigtool / openssl
        self.assertIn("CN=Example Bank Mobile", info.certs[0].subject)
        self.assertEqual(info.weak_keys, [])

    def test_v3_preferred_and_aosp_testkey(self):
        p = Path(TMP_HOME) / "t.apk"
        build_apk(p, (FIX / "aosp_testkey_cert.der").read_bytes(), scheme_ids=(V2_ID, V3_ID))
        info = apkinfo.analyze_apk(p)
        self.assertEqual(info.schemes, ["v2", "v3"])
        self.assertEqual(info.certs[0].aosp_key, "testkey")
        self.assertIn("test key", info.weak_keys[0])

    def test_broken_zip_reported(self):
        p = Path(TMP_HOME) / "broken.apk"
        p.write_bytes(b"PK\x03\x04garbage" + b"\x00" * 64)
        info = apkinfo.analyze_apk(p)
        self.assertTrue(info.errors)

    def test_java_hashcode_matches_java(self):
        # ค่าอ้างอิงคำนวณด้วย java.util.Arrays.hashCode จริง
        self.assertEqual(apkinfo.java_hashcode((FIX / "bank_cert.der").read_bytes()), "63a05253")
        self.assertEqual(apkinfo.java_hashcode((FIX / "aosp_testkey_cert.der").read_bytes()), "d7f1f224")


class ParserTests(unittest.TestCase):
    def test_dumpsys_signatures(self):
        text = ("  Package [a.b] (x):\n    versionName=2.0\n"
                "    signatures=PackageSignatures{1 version:3, signatures:[D7F1F224, 12ab], past signatures:[9]}\n"
                "      android.permission.READ_SMS: granted=true, flags=[]\n"
                "      android.permission.CAMERA: granted=false, flags=[]\n")
        d = scanner.parse_dumpsys_packages(text, {"a.b"})["a.b"]
        self.assertEqual(d["sigs"], ["d7f1f224", "12ab"])
        self.assertEqual(d["granted"], {"android.permission.READ_SMS"})

    def test_appops_and_idle(self):
        ops = scanner.parse_appops("@@a.b\nSYSTEM_ALERT_WINDOW: allow; time=+1d\nNo operations.\n@@c.d\n"
                                   "REQUEST_INSTALL_PACKAGES: deny\n")
        self.assertEqual(ops, {"a.b": {"SYSTEM_ALERT_WINDOW": "allow"}, "c.d": {"REQUEST_INSTALL_PACKAGES": "deny"}})
        self.assertEqual(scanner.parse_deviceidle_user("system,x.y,1\nuser,a.b,10\n"), {"a.b"})

    def test_ioc_name_with_space_before_colon(self):
        # ฐานข้อมูลจริงมีรายการเขียนแบบ "- name : jjspy"
        text = "- name: RealtimeSpy\n  packages:\n  - a.b\n- name : jjspy\n  packages:\n  - c.d\n"
        self.assertEqual(scanner_ioc.parse_ioc_yaml(text), {"a.b": "RealtimeSpy", "c.d": "jjspy"})

    def test_impersonation(self):
        self.assertEqual(scanner.impersonation_keyword("com.pea.billpay"), "pea")
        self.assertEqual(scanner.impersonation_keyword("th.go.revenue.refund"), "revenue")
        self.assertEqual(scanner.impersonation_keyword("com.peach.game"), "")

    def test_patch_age(self):
        self.assertEqual(scanner.patch_age_days("2025-11-29", date(2026, 11, 29)), 365)
        self.assertIsNone(scanner.patch_age_days(""))


class RealFormatTests(unittest.TestCase):
    """รูปแบบผลลัพธ์จากมือถือจริงที่เคยทำให้ตรวจพลาด"""

    def test_device_admin_real_dump(self):
        dump = ("Current Device Policy Manager state:\n  Enabled Device Admins (User 0, provisioningState: 0):\n"
                "    com.pea.billpay/.AdminReceiver:\n      uid=10234\n      policies:\n        force-lock\n"
                "    com.google.android.gms/com.google.android.gms.mdm.receivers.MdmDeviceAdminReceiver:\n"
                "      uid=10120\n  Device Owner:\n    something/.NotAnAdmin:\n")
        self.assertEqual(scanner.parse_device_admins(dump), {"com.pea.billpay", "com.google.android.gms"})
        self.assertEqual(scanner.parse_device_admins("admin=ComponentInfo{a.b/a.b.R}"), {"a.b"})

    def test_appops_uid_mode(self):
        ops = scanner.parse_appops("@@a.b\nUid mode: REQUEST_INSTALL_PACKAGES: allow\n"
                                   "REQUEST_INSTALL_PACKAGES: default\n")
        self.assertEqual(ops["a.b"]["REQUEST_INSTALL_PACKAGES"], "allow")

    def test_appops_split_into_chunks(self):
        log = Path(TMP_HOME) / "calls.txt"
        os.environ.update(FAKE_MANY="100", FAKE_CALL_LOG=str(log))
        try:
            res = scanner.scan_device(fake_adb("infected"), IOCS, {}, deep=False, log=lambda *_: None)
        finally:
            del os.environ["FAKE_MANY"], os.environ["FAKE_CALL_LOG"]
        sizes = [int(x) for x in log.read_text().split()]
        self.assertEqual(len(sizes), 3)                       # 107 แอป → 3 ชุด
        self.assertTrue(all(s < 4000 for s in sizes))
        fillers = [a for a in res.apps if a.package.startswith("com.filler")]
        self.assertEqual(len(fillers), 100)
        self.assertTrue(all(a.appops.get("SYSTEM_ALERT_WINDOW") == "allow" for a in fillers))

    def test_corrupt_zip_does_not_stop_scan(self):
        """มัลแวร์ที่แก้ ZIP ให้เครื่องมือเปิดไม่ได้ ต้องถูกนับเป็นสัญญาณ ไม่ใช่ทำให้สแกนล่ม"""
        apk_dir = Path(os.environ["FAKE_APK_DIR"])
        bad = apk_dir / "any__com.evil.keyboard.apk"
        keep = bad.read_bytes()
        raw = bytearray(keep)
        raw[raw.find(b"PK\x01\x02") + 6] = 0x48          # 'version needed' = 7.2 → NotImplementedError ใน zipfile
        bad.write_bytes(bytes(raw))
        try:
            res = scanner.scan_device(fake_adb("infected"), IOCS, {}, log=lambda *_: None)
        finally:
            bad.write_bytes(keep)
        kb = res.find("com.evil.keyboard")
        self.assertTrue(kb.has("anti_analysis"))
        self.assertFalse(res.incomplete)

    def test_unplugged_mid_scan_is_flagged(self):
        os.environ["FAKE_FAIL_ON"] = "settings get secure enabled_accessibility_services"
        try:
            res = scanner.scan_device(fake_adb("infected"), IOCS, {}, deep=False, log=lambda *_: None)
        finally:
            del os.environ["FAKE_FAIL_ON"]
        self.assertTrue(res.incomplete)
        self.assertEqual(res.failed_checks, ["ตรวจ Accessibility"])
        self.assertEqual(res.flags[0].severity, "high")
        self.assertIn("สแกนไม่ครบ", res.flags[0].text)

    def test_unpullable_apk_is_not_an_incomplete_scan(self):
        os.environ["FAKE_PULL_FAIL"] = "1"         # ดึงไฟล์ไม่ได้ (Permission denied) แต่มือถือยังต่ออยู่
        try:
            res = scanner.scan_device(fake_adb("infected"), IOCS, {}, log=lambda *_: None)
        finally:
            del os.environ["FAKE_PULL_FAIL"]
        self.assertFalse(res.incomplete)
        self.assertTrue(res.find("com.pea.billpay").has("deep_failed"))
        os.environ["FAKE_FAIL_ON"] = "pull"        # มือถือหลุดระหว่างดึงไฟล์ = สแกนไม่ครบ
        try:
            res = scanner.scan_device(fake_adb("infected"), IOCS, {}, log=lambda *_: None)
        finally:
            del os.environ["FAKE_FAIL_ON"]
        self.assertTrue(res.incomplete)

    def test_phone_without_user_apps(self):
        res = scanner.scan_device(fake_adb("empty"), IOCS, {}, log=lambda *_: None)
        self.assertEqual(res.apps, [])


def reset_fake_state(scenario):
    f = Path(os.environ["FAKE_APK_DIR"]) / (".fakestate_%s.json" % scenario)
    if f.exists():
        f.unlink()


class OldNutScanFeatureTests(unittest.TestCase):
    """ฟีเจอร์ที่นำมาจาก NutScan ตัวเดิม (ข้อ 1–8)"""

    @classmethod
    def setUpClass(cls):
        reset_fake_state("shop")
        cls.adb = fake_adb("shop")
        cls.res = scanner.scan_device(cls.adb, IOCS, {}, deep=False, log=lambda *_: None)

    def setUp(self):
        for k in ("FAKE_DUAL", "FAKE_STICKY", "FAKE_DPM_OK", "FAKE_ERR_STDERR", "FAKE_REVOKE_FAIL", "FAKE_HWSERIAL"):
            os.environ.pop(k, None)

    def app(self, pkg):
        return self.res.find(pkg)

    # ข้อ 3–4: กฎจากชื่อแพ็กเกจ
    def test_remote_access_app_flagged_even_from_store(self):
        a = self.app("com.anydesk.anydeskandroid")
        self.assertTrue(a.from_store)
        self.assertEqual([r.points for r in a.reasons if r.key == "cat_remote"], [4])
        self.assertEqual(a.level, LEVEL_SUSPECT)
        self.assertEqual(a.behaviour_group, "remote")

    def test_flashlight_with_accessibility_is_dropper_pattern(self):
        a = self.app("com.flash.light.torch")
        self.assertTrue(a.has("tool_overreach"))
        self.assertTrue(a.has("accessibility"))
        self.assertEqual(a.behaviour_group, "bank")
        self.assertIn("ตัดอินเทอร์เน็ต", a.profile["steps"][0])

    def test_fake_system_random_and_loan(self):
        self.assertTrue(self.app("com.android.systemupdate.service").has("fake_system"))
        self.assertTrue(self.app("com.android.systemupdate.service").has("cat_fakesys"))
        self.assertTrue(self.app("com.xkqzvbnmrt.app").has("random_name"))
        loan = self.app("com.quickloan.fastcash")
        self.assertTrue(loan.has("cat_loan") and loan.has("loan_data"))

    def test_weak_category_from_store_is_only_a_note(self):
        vpn = self.app("com.vpn.free.master")
        self.assertEqual([r.points for r in vpn.reasons if r.key == "cat_generic"], [0])
        self.assertEqual(vpn.level, LEVEL_OK)
        self.assertEqual(self.app("com.whatsapp").level, LEVEL_OK)

    def test_random_name_detector(self):
        self.assertTrue(rules.looks_random("com.xkqzvbnmrt.app"))
        self.assertTrue(rules.looks_random("com.a1b2c3d4e5.x"))
        self.assertFalse(rules.looks_random("com.facebook.katana"))

    # ข้อ 5: เฟิร์มแวร์
    def test_test_keys_and_unlocked_bootloader_flags(self):
        warn = " ".join(f.text for f in self.res.flags if f.severity == "warn")
        self.assertIn("test-keys", warn)
        self.assertIn("Bootloader", warn)

    # ข้อ 2: แอปเด้งโฆษณา
    def test_popup_watch_finds_adware(self):
        ev = popups.watch(self.adb, seconds=6, interval=2, sleep=lambda s: None)
        self.assertEqual(ev.samples, 3)
        self.assertIn("com.sec.android.app.launcher", ev.skip)
        hits = popups.apply_evidence(self.res, ev)
        self.assertEqual([a.package for a in hits], ["com.ads.popper"])
        a = self.app("com.ads.popper")
        for key in ("popup_overlay", "popup_focus", "popup_history"):
            self.assertTrue(a.has(key), key)
        self.assertEqual(a.behaviour_group, "adware")
        self.assertIn(a.level, (LEVEL_DANGER, LEVEL_HIGH))

    def test_popup_parsers(self):
        w = popups.parse_windows("  Window #1 Window{4d u0 a.b}:\n    ty=APPLICATION_OVERLAY\n    isOnScreen=true\n"
                                 "  mCurrentFocus=Window{9 u0 c.d/c.d.Main}")
        self.assertEqual(w, {"overlay": {"a.b"}, "focus": "c.d"})
        h = popups.parse_usage_events('time="2026-12-11 09:00:00" type=MOVE_TO_FOREGROUND package=a.b\n'
                                      'time="2026-12-11 09:05:00" type=ACTIVITY_RESUMED package=a.b')
        self.assertEqual(h, {"a.b": {"count": 2, "last": "2026-12-11 09:05:00"}})

    # ข้อ 1: ถอนแบบตรวจซ้ำ
    def test_uninstall_verifies_and_removes_second_space_copy(self):
        os.environ["FAKE_DUAL"] = "com.xkqzvbnmrt.app"
        msg = actions.uninstall_app(fake_adb("shop"), "com.xkqzvbnmrt.app")
        self.assertIn("ตรวจซ้ำแล้วว่าหายจริง", msg)
        self.assertIn("XSpace", msg)
        self.assertFalse(actions.is_installed(fake_adb("shop"), "com.xkqzvbnmrt.app", 999))

    def test_uninstall_reports_reinstalled_app_and_its_installer(self):
        os.environ["FAKE_STICKY"] = "com.quickloan.fastcash"
        with self.assertRaises(AdbError) as cm:
            actions.uninstall_app(fake_adb("shop"), "com.quickloan.fastcash")
        self.assertIn("ยังอยู่", str(cm.exception))
        self.assertIn("ติดตั้งจากไฟล์ APK", str(cm.exception))

    def test_uninstall_device_admin_removed_with_dpm(self):
        reset_fake_state("infected")
        os.environ["FAKE_DPM_OK"] = "1"
        try:
            self.assertIn("สำเร็จ", actions.uninstall_app(fake_adb("infected"), "com.pea.billpay"))
        finally:
            reset_fake_state("infected")

    # ---- บั๊กรอบตรวจ v2.1 ----
    def test_uninstall_falls_back_when_failure_goes_to_stderr(self):
        """บางเครื่อง 'Failure [...]' ออกทาง stderr + exit 1 → ต้องลองวิธีถัดไป ไม่ใช่หยุดทันที"""
        reset_fake_state("infected")
        os.environ["FAKE_ERR_STDERR"] = "1"
        os.environ["FAKE_DPM_OK"] = "1"
        try:
            self.assertIn("สำเร็จ", actions.uninstall_app(fake_adb("infected"), "com.pea.billpay"))
        finally:
            reset_fake_state("infected")

    def test_revoke_continues_after_one_permission_fails(self):
        """มือถือจริงส่ง SecurityException ทาง stderr → สิทธิ์ที่เหลือต้องถูกถอนต่อ"""
        a = scanner.AppResult(package="com.flash.light.torch", installer="", version="", first_install="",
                              granted=["android.permission.CAMERA", "android.permission.READ_SMS"], sig_hashcodes=[],
                              appops={"SYSTEM_ALERT_WINDOW": "allow"})
        os.environ["FAKE_REVOKE_FAIL"] = "android.permission.CAMERA"
        msg = actions.revoke_risky(fake_adb("shop"), a)
        self.assertIn("อ่าน SMS", msg.splitlines()[0])
        self.assertIn("แสดงทับแอปอื่น", msg.splitlines()[0])
        self.assertIn("ถอนไม่ได้: กล้อง", msg)

    def test_action_refused_on_a_different_phone(self):
        """สแกนเครื่อง A แล้วเสียบเครื่อง B → ห้ามถอนแอปบนเครื่อง B ด้วยผลของเครื่อง A"""
        self.assertEqual(self.res.device.get("hwserial"), "R58W12ABCDE")
        other = Adb(path=sys.executable, serial="RF8N30XYZ", prefix_args=[str(HERE / "fake_adb.py")])
        os.environ["FAKE_HWSERIAL"] = "RF8N30XYZ"
        with self.assertRaises(AdbError) as cm:
            actions.ensure_same_phone(other, self.res.device)
        self.assertIn("ไม่ใช่เครื่องที่สแกน", str(cm.exception))
        os.environ["FAKE_HWSERIAL"] = "R58W12ABCDE"          # เครื่องเดิม ต่อ WiFi ใหม่ (พอร์ตเปลี่ยน)
        same = Adb(path=sys.executable, serial="192.168.1.50:41234", prefix_args=[str(HERE / "fake_adb.py")])
        self.assertIs(actions.ensure_same_phone(same, self.res.device), same)
        self.assertIs(actions.ensure_same_phone(self.adb, self.res.device), self.adb)

    def test_store_cleaner_with_notification_access_is_not_a_bank_trojan(self):
        def mk(pkg, inst, notif=(), ops=None, granted=()):
            a = scanner.AppResult(package=pkg, installer=inst, version="1", first_install="", granted=list(granted),
                                  sig_hashcodes=[], appops=ops or {})
            scanner.score_app(a, {}, {}, set(), set(), set(notif), "", set(), None, set())
            return a
        cc = mk("com.piriform.ccleaner", "com.android.vending", notif=["com.piriform.ccleaner"],
                ops={"SYSTEM_ALERT_WINDOW": "allow"})
        self.assertFalse(cc.has("tool_overreach"))
        self.assertEqual(cc.level, LEVEL_OK)
        # ไฟฉายจากสโตร์ที่ขอ SMS หรือแอปเครื่องมือนอกสโตร์ที่แสดงทับ ยังต้องโดน
        self.assertTrue(mk("com.best.flashlight", "com.android.vending",
                           granted=["android.permission.READ_SMS"]).has("tool_overreach"))
        self.assertTrue(mk("com.best.flashlight", "", ops={"SYSTEM_ALERT_WINDOW": "allow"}).has("tool_overreach"))

    def test_popup_overlay_owner_from_package_field(self):
        """หน้าต่างแสดงทับที่ไม่มีชื่อ (title ว่าง) ต้องอ่านเจ้าของจาก package= / appop="""
        text = ("  Window #2 Window{77aa u0 }:\n"
                "    mDisplayId=0 rootTaskId=1 mSession=Session{1 2:u0a10234} mClient=android.os.BinderProxy@1\n"
                "    mOwnerUid=10234 showForAllUsers=false package=com.ads.hidden appop=SYSTEM_ALERT_WINDOW\n"
                "    mAttrs={(0,0)(wrapxwrap) gr=TOP fl=NOT_FOCUSABLE fmt=TRANSLUCENT}\n"
                "    isOnScreen=true\n"
                "    isVisible=true\n")
        self.assertEqual(popups.parse_windows(text)["overlay"], {"com.ads.hidden"})

    def test_customer_report_drops_disable_that_was_undone(self):
        log = actions.ActionLog()
        log.add("ปิดใช้งาน", "com.ads.popper", "ok")
        log.add("ปิดใช้งาน", "com.flash.light.torch", "ok")
        log.add("เปิดใช้งานคืน", "com.ads.popper", "ok")
        log.add("ถอนการติดตั้ง", "com.xkqzvbnmrt.app", "ok")
        path = report.export_customer(self.res, {"name": "ก"}, {}, log.items, folder=Path(TMP_HOME) / "rep")
        page = Path(path).read_text(encoding="utf-8")
        self.assertNotIn("<code>com.ads.popper</code></td></tr>", page)
        self.assertIn("<code>com.flash.light.torch</code></td></tr>", page)
        self.assertIn("<code>com.xkqzvbnmrt.app</code></td></tr>", page)

    def test_same_phone_after_wifi_reconnect(self):
        a = {"serial": "192.168.1.50:41234", "hwserial": "R58W12ABCDE"}
        self.assertTrue(actions.same_phone(a, {"serial": "192.168.1.50:37001", "hwserial": "R58W12ABCDE"}))
        self.assertFalse(actions.same_phone(a, {"serial": "192.168.1.51:41000", "hwserial": "RF8N30XYZ"}))
        self.assertTrue(actions.same_phone({"serial": "X1", "hwserial": ""}, {"serial": "X1", "hwserial": ""}))
        self.assertFalse(actions.same_phone({"serial": "X1", "hwserial": ""}, {"serial": "X2", "hwserial": ""}))

    def test_firmware_tag_and_boot_state_wording(self):
        def warns(**dev):
            base = {"brand": "x", "android": "15", "sdk": "35", "patch": date.today().isoformat()}
            base.update(dev)
            return [f.text for f in scanner.device_flags(self.adb, base, True, []) if f.severity == "warn"]
        self.assertTrue(any("dev-keys" in w for w in warns(tags="release-keys,dev-keys")))
        self.assertFalse(any("keys" in w for w in warns(tags="release-keys")))
        self.assertTrue(any("ไม่ใช่ของผู้ผลิต" in w for w in warns(verifiedboot="yellow")))
        self.assertFalse(any("Bootloader" in w for w in warns(verifiedboot="yellow")))
        self.assertTrue(any("Bootloader" in w for w in warns(verifiedboot="orange")))
        self.assertFalse(warns(verifiedboot="green", tags="release-keys"))

    # ข้อ 6: แอปที่ปิดใช้งาน
    def test_disable_list_and_enable(self):
        adb = fake_adb("shop")
        actions.disable_app(adb, "com.ads.popper")
        self.assertEqual(actions.list_disabled(adb), ["com.ads.popper"])
        self.assertIn("คืนแล้ว", actions.enable_app(adb, "com.ads.popper"))
        self.assertEqual(actions.list_disabled(adb), [])

    # ข้อ 7–8: ข้อมูลอ้างอิงและประเภทแอป
    def test_knowledge_modules(self):
        self.assertEqual(families.count(), 48)
        self.assertEqual(reported_apps.count(), 41)
        self.assertTrue(families.search("anatsa"))
        self.assertEqual(appkind.kind_of("com.x.flashlight")[1], "🧰")
        self.assertEqual(appkind.kind_of("a.b", hidden=True)[1], "👻")


class ScenarioTests(unittest.TestCase):
    """เครื่องสะอาด → บันทึกค่าอ้างอิง → ตรวจเครื่องที่ติดมัลแวร์"""

    @classmethod
    def setUpClass(cls):
        reset_fake_state("clean")
        reset_fake_state("infected")
        clean = fake_adb("clean")
        cls.record_msg = reference.record_official(clean, BANK, "Example Bank")
        cls.clean = scanner.scan_device(clean, IOCS, reference.load_official(), log=lambda *_: None)
        # รายการแอประบบของรุ่นเดียวกัน (Android 12) จากเครื่องสะอาด
        info = {"brand": "samsung", "model": "SM-A156E", "sdk": "31"}
        BASELINE_DIR.mkdir(parents=True, exist_ok=True)
        (BASELINE_DIR / (reference.baseline_key(info) + ".json")).write_text(json.dumps(
            {"packages": ["android", "com.android.systemui", "com.android.settings"]}), encoding="utf-8")
        cls.adb = fake_adb("infected")
        cls.res = scanner.scan_device(cls.adb, IOCS, reference.load_official(), log=lambda *_: None)

    def app(self, pkg):
        return self.res.find(pkg)

    def test_official_recorded(self):
        db = reference.load_official()
        self.assertEqual(db[BANK]["cert_sha256"], [BANK_SHA])
        self.assertEqual(db[BANK]["sig_hashcodes"], ["63a05253"])

    def test_clean_device(self):
        self.assertEqual(self.clean.counts()[LEVEL_DANGER], 0)
        bank = self.clean.find(BANK)
        self.assertEqual(bank.level, LEVEL_OK)
        self.assertTrue(bank.has("official_ok"))
        self.assertEqual(self.clean.find("com.whatsapp").level, LEVEL_OK)   # แอปแชทจากสโตร์ไม่โดนเตือน
        self.assertFalse([f for f in self.clean.flags if f.severity == "high"])

    def test_modified_bank_app(self):
        bank = self.app(BANK)
        self.assertEqual(bank.level, LEVEL_DANGER)
        self.assertTrue(bank.has("official_modified"))
        self.assertTrue(bank.has("official_not_store"))
        self.assertEqual(bank.deep["certs"][0]["weak_key"], "test key สาธารณะของ AOSP (testkey)")

    def test_stalkerware_ioc(self):
        self.assertEqual(self.app("com.thetruth").level, LEVEL_DANGER)
        self.assertEqual(self.app("com.thetruth").ioc_name, "TheTruthSpy")

    def test_fake_utility_app(self):
        a = self.app("com.pea.billpay")
        for key in ("impersonation", "accessibility", "device_admin", "sideload", "notif_listener", "sms_perm",
                    "install_packages", "overlay", "battery_whitelist", "restricted_settings", "hook_lib"):
            self.assertTrue(a.has(key), key)
        self.assertEqual(a.level, LEVEL_DANGER)    # เลียนแบบหน่วยงาน + เซ็นด้วย debug key
        self.assertGreaterEqual(a.score, 30)

    def test_real_accessibility_tool_exempt(self):
        tb = self.app("com.google.android.marvin.talkback")
        self.assertFalse(tb.has("accessibility"))
        self.assertTrue(tb.has("accessibility_tool"))
        self.assertEqual(tb.level, LEVEL_OK)

    def test_levels(self):
        self.assertEqual(self.app("com.evil.keyboard").level, LEVEL_SUSPECT)
        self.assertEqual(self.app("com.fun.game").level, LEVEL_OK)
        self.assertEqual(self.app("com.whatsapp").level, LEVEL_OK)
        self.assertEqual([a.level for a in self.res.apps][:3], [LEVEL_DANGER] * 3)

    def test_device_flags(self):
        high = " ".join(f.text for f in self.res.flags if f.severity == "high")
        warn = " ".join(f.text for f in self.res.flags if f.severity == "warn")
        self.assertIn("Wireless debugging เปิดค้าง", high)
        self.assertIn("Play Protect ถูกปิด", high)
        self.assertIn("com.adups.fota.sysoper", high)
        self.assertIn("แพตช์ความปลอดภัยเก่า", warn)
        self.assertIn("Android 12", warn)
        self.assertEqual(self.res.extra_system, ["com.adups.fota.sysoper"])

    def test_uninstall_device_admin_explains(self):
        with self.assertRaises(AdbError) as cm:
            actions.uninstall_app(self.adb, "com.pea.billpay")
        self.assertIn("ผู้ดูแลอุปกรณ์", str(cm.exception))
        self.assertIn("สำเร็จ", actions.uninstall_app(self.adb, "com.thetruth"))

    def test_record_official_refuses_sideloaded(self):
        with self.assertRaises(AdbError):
            reference.record_official(self.adb, BANK, "Example Bank")

    def test_reports(self):
        log = actions.ActionLog()
        log.add("ถอนการติดตั้ง", "com.thetruth", "สำเร็จ")
        tech = report.export_technician(self.res, log.items)
        cust = report.export_customer(self.res, {"name": "คุณสมชาย", "phone": "081-000-0000"},
                                      {"shop": "ร้านทดสอบ", "technician": "ช่างเอ"}, log.items)
        t, c = Path(tech).read_text(encoding="utf-8"), Path(cust).read_text(encoding="utf-8")
        self.assertIn("test key สาธารณะของ AOSP", t)
        self.assertTrue(Path(tech.replace(".html", ".csv")).is_file())
        self.assertIn("คุณสมชาย", c)
        self.assertIn("พบแอปอันตราย", c)
        self.assertIn("com.thetruth", c)

    def test_bad_package_name_rejected(self):
        with self.assertRaises(AdbError):
            actions.force_stop(self.adb, "x; rm -rf /")


_AUDIT_ENV = (
    "FAKE_PM_SUFFIX", "FAKE_PM_I_GARBAGE", "FAKE_PM_PATH_ERROR", "FAKE_LIST_USERS_BAD",
    "FAKE_UNINSTALL_ERROR", "FAKE_LAUNCHER_TEXT", "FAKE_SYS_FAIL", "FAKE_SETTING_FAIL",
    "FAKE_TRACE", "FAKE_INITIATING", "FAKE_ORIGINATING", "FAKE_DUAL", "FAKE_DPM_OK",
    "FAKE_STICKY", "FAKE_ERR_STDERR", "FAKE_HWSERIAL", "FAKE_REVOKE_FAIL",
)


class RealDeviceAuditTests(unittest.TestCase):
    """บั๊ก 9 จุดจากเครื่องจริง — ข้อความ ADB ไม่ตรงกับที่ตัวจำลองเดิมพิมพ์"""

    def setUp(self):
        for key in _AUDIT_ENV:
            os.environ.pop(key, None)
        reset_fake_state("infected")
        reset_fake_state("shop")

    def tearDown(self):
        self.setUp()

    def test_pm_list_keeps_apps_when_installer_line_has_uid(self):
        parsed = scanner.parse_pm_list(
            "package:com.hidden.ads  installer=com.android.vending uid:10199\n"
            "package:com.evil.app  installer=null uid:10200\n")
        self.assertEqual(parsed, {"com.hidden.ads": "com.android.vending", "com.evil.app": ""})
        os.environ["FAKE_PM_SUFFIX"] = "uid:10123"
        res = scanner.scan_device(fake_adb("infected"), IOCS, {}, deep=False, log=lambda *_: None)
        self.assertIsNotNone(res.find("com.pea.billpay"))
        self.assertTrue(res.find("com.whatsapp").from_store)
        self.assertNotIn("อ่านแหล่งติดตั้งแอป", res.failed_checks)
        self.assertFalse(res.incomplete)

    def test_unreadable_installer_list_falls_back_and_marks_incomplete(self):
        os.environ["FAKE_PM_I_GARBAGE"] = "1"
        res = scanner.scan_device(fake_adb("infected"), IOCS, {}, deep=False, log=lambda *_: None)
        self.assertIsNotNone(res.find("com.pea.billpay"))
        self.assertIn("อ่านแหล่งติดตั้งแอป", res.failed_checks)
        self.assertTrue(res.incomplete)
        self.assertIn("สแกนไม่ครบ", res.flags[0].text)

    def test_pm_path_error_is_not_a_successful_uninstall(self):
        os.environ["FAKE_PM_PATH_ERROR"] = "1"
        with self.assertRaises(AdbError) as cm:
            actions.uninstall_app(fake_adb("infected"), "com.thetruth")
        self.assertNotIn("หายจริง", str(cm.exception))
        self.assertIn("ห้ามสรุปว่าถอนสำเร็จ", str(cm.exception))

    def test_unknown_user_list_is_not_a_successful_uninstall(self):
        os.environ["FAKE_LIST_USERS_BAD"] = "1"
        with self.assertRaises(AdbError) as cm:
            actions.uninstall_app(fake_adb("infected"), "com.thetruth")
        self.assertNotIn("หายจริง", str(cm.exception))
        self.assertIn("ห้ามสรุปว่าถอนสำเร็จ", str(cm.exception))

    def test_uninstall_clears_accessibility_and_tries_dpm_on_any_error(self):
        trace = Path(TMP_HOME) / "trace.txt"
        if trace.exists():
            trace.unlink()
        os.environ["FAKE_TRACE"] = str(trace)
        os.environ["FAKE_DUAL"] = "com.pea.billpay"
        os.environ["FAKE_UNINSTALL_ERROR"] = "DELETE_FAILED_INTERNAL_ERROR"
        os.environ["FAKE_DPM_OK"] = "1"
        msg = actions.uninstall_app(fake_adb("infected"), "com.pea.billpay")
        self.assertIn("หายจริง", msg)
        logged = trace.read_text(encoding="utf-8")
        self.assertIn("dpm remove-active-admin --user 0 ", logged)
        self.assertIn("dpm remove-active-admin --user 999 ", logged)
        puts = [ln for ln in logged.splitlines() if "put secure enabled_accessibility_services" in ln]
        self.assertTrue(puts)
        self.assertNotIn("com.pea.billpay/", puts[0])
        self.assertIn("com.google.android.marvin.talkback/", puts[0])

    def test_window_focus_real_formats_and_store_fullscreen_score(self):
        self.assertIsNone(popups.parse_windows("mCurrentFocus=Window{9abc u0 AdPopup}")["focus"])
        self.assertEqual(popups.parse_windows("mCurrentFocus=Window{9abc u0 d0 com.evil/.Ad}")["focus"], "com.evil")
        self.assertEqual(
            popups.parse_windows("mCurrentFocus=Window{9abc u0 com.evil/.Ad EXITING}")["focus"], "com.evil")
        owned = ("  Window #2 Window{77aa u0 AdPopup}:\n"
                 "    mOwnerUid=10234 package=com.real.ads appop=SYSTEM_ALERT_WINDOW\n"
                 "    isOnScreen=true\n"
                 "  mCurrentFocus=Window{77aa u0 AdPopup}")
        parsed = popups.parse_windows(owned)
        self.assertEqual(parsed["focus"], "com.real.ads")
        self.assertEqual(parsed["overlay"], {"com.real.ads"})

        store = scanner.AppResult(package="com.store.ads", installer="com.android.vending")
        res = scanner.ScanResult(device={}, flags=[], apps=[store], extra_system=[],
                                  has_baseline=False, deep_enabled=False)
        ev = popups.Evidence(seconds=6, samples=3)
        ev.focus["com.store.ads"] = 2
        ev.focus["com.android.chrome"] = 3
        hits = popups.apply_evidence(res, ev)
        names = {a.package for a in hits}
        self.assertIn("com.store.ads", names)
        self.assertIn("com.android.chrome", names)
        focus = next(r for r in store.reasons if r.key == "popup_focus")
        self.assertGreaterEqual(focus.points, 4)
        chrome = res.find("com.android.chrome")
        self.assertIsNotNone(chrome)
        self.assertGreaterEqual(chrome.score, 4)
        self.assertTrue(chrome.has("outside_user_list"))
        once = scanner.AppResult(package="com.store.once", installer="com.android.vending")
        res.apps.append(once)
        ev.focus["com.store.once"] = 1
        popups.apply_evidence(res, ev)
        self.assertEqual(next(r.points for r in once.reasons if r.key == "popup_focus"), 3)

    def test_legacy_signatures_multiline_permissions_and_appops_opcodes(self):
        text = ("  Package [com.evil] (x):\n"
                "    signatures=PackageSignatures{5c4e8a1\n"
                "    [d7f1f224]}\n"
                "    runtime permissions:\n"
                "      android.permission.READ_SMS:\n"
                "        granted=true\n"
                "        flags=[ USER_SET ]\n"
                "      android.permission.CAMERA:\n"
                "        granted=false\n"
                "    installSource: installerPackageName=com.google.android.packageinstaller "
                "initiatingPackageName=com.dropper.pdf originatingPackageName=com.android.chrome\n")
        info = scanner.parse_dumpsys_packages(text, {"com.evil"})["com.evil"]
        self.assertEqual(info["sigs"], ["d7f1f224"])
        self.assertEqual(info["granted"], {"android.permission.READ_SMS"})
        self.assertEqual(info["installer"], "com.google.android.packageinstaller")
        self.assertEqual(info["initiating"], "com.dropper.pdf")
        self.assertEqual(info["originating"], "com.android.chrome")
        legacy = scanner.parse_dumpsys_packages(
            "  Package [com.old] (x):\n    signatures=PackageSignatures{5c4e8a1 [aabbccdd]}\n",
            {"com.old"})
        self.assertEqual(legacy["com.old"]["sigs"], ["aabbccdd"])
        ops = scanner.parse_appops(
            "@@com.evil\nSYSTEM_ALERT_WINDOW (24): allow; time=+1s ago\n"
            "Uid mode: REQUEST_INSTALL_PACKAGES (66): mode=allow\n"
            "ACCESS_RESTRICTED_SETTINGS (95): deny\n")
        self.assertEqual(ops["com.evil"]["SYSTEM_ALERT_WINDOW"], "allow")
        self.assertEqual(ops["com.evil"]["REQUEST_INSTALL_PACKAGES"], "allow")
        self.assertEqual(ops["com.evil"]["ACCESS_RESTRICTED_SETTINGS"], "deny")

    def test_launcher_formats_and_failed_check_when_unreadable(self):
        text = "activity: com.evil/.Main:\ncom.ok.app/.Main priority=0\n    com.keep/.Home\n"
        self.assertEqual(scanner.parse_launcher(text), {"com.evil", "com.ok.app", "com.keep"})
        self.assertFalse(scanner.launcher_is_untrusted(text, scanner.parse_launcher(text)))
        self.assertTrue(scanner.launcher_is_untrusted("error: unknown command query-activities", set()))
        os.environ["FAKE_LAUNCHER_TEXT"] = "error: unknown command query-activities"
        res = scanner.scan_device(fake_adb("empty"), IOCS, {}, deep=False, log=lambda *_: None)
        self.assertEqual(res.apps, [])
        self.assertIn("ตรวจไอคอน", res.failed_checks)
        self.assertTrue(res.incomplete)

    def test_system_list_and_settings_failures_mark_scan_incomplete(self):
        os.environ["FAKE_SYS_FAIL"] = "1"
        res = scanner.scan_device(fake_adb("infected"), IOCS, {}, deep=False, log=lambda *_: None)
        self.assertIn("ตรวจแอประบบ", res.failed_checks)
        self.assertTrue(res.incomplete)
        joined = " ".join(f.text for f in res.flags)
        self.assertNotIn("ยังไม่มีรายการแอประบบอ้างอิง", joined)
        os.environ.pop("FAKE_SYS_FAIL")
        os.environ["FAKE_SETTING_FAIL"] = "adb_wifi_enabled"
        res = scanner.scan_device(fake_adb("infected"), IOCS, {}, deep=False, log=lambda *_: None)
        self.assertIn("ตรวจ Wireless debugging", res.failed_checks)
        self.assertTrue(res.incomplete)
        self.assertNotIn("Wireless debugging เปิดค้าง", " ".join(f.text for f in res.flags))
        os.environ["FAKE_SETTING_FAIL"] = "package_verifier_user_consent"
        res = scanner.scan_device(fake_adb("infected"), IOCS, {}, deep=False, log=lambda *_: None)
        self.assertIn("ตรวจ Play Protect", res.failed_checks)
        self.assertTrue(res.incomplete)
        self.assertNotIn("Play Protect ถูกปิด", " ".join(f.text for f in res.flags))

    def test_revoke_install_permission_uses_uid_and_accessibility_screen_checks_errors(self):
        trace = Path(TMP_HOME) / "revoke-trace.txt"
        if trace.exists():
            trace.unlink()
        os.environ["FAKE_TRACE"] = str(trace)
        app = scanner.AppResult(package="com.dropper.pdf", installer="",
                                appops={"REQUEST_INSTALL_PACKAGES": "allow", "SYSTEM_ALERT_WINDOW": "allow"})
        msg = actions.revoke_risky(fake_adb("shop"), app)
        self.assertIn("ติดตั้งแอปอื่น", msg.splitlines()[0])
        logged = trace.read_text(encoding="utf-8")
        self.assertIn("appops set --uid ", logged)
        self.assertIn("REQUEST_INSTALL_PACKAGES deny", logged)

        class Seq:
            def __init__(self, outs):
                self.outs = list(outs)

            def shell(self, command, timeout=90):
                return self.outs.pop(0)

        self.assertIn("ตั้งค่า", actions.open_accessibility_settings(Seq([
            "Error: Activity not started", "Starting: Intent { act=android.settings.SETTINGS }"])))
        with self.assertRaises(AdbError) as cm:
            actions.open_accessibility_settings(Seq([
                "Error type 3", "Error: Activity class does not exist"]))
        self.assertIn("ไม่สำเร็จ", str(cm.exception))

    def test_dropper_is_named_from_install_source(self):
        payload = scanner.AppResult(package="com.payload.bank", installer="com.google.android.packageinstaller",
                                     initiating="com.dropper.pdf", originating="com.android.chrome")
        dropper = scanner.AppResult(package="com.dropper.pdf", installer="com.android.vending")
        scanner.attach_dropper_reasons([payload, dropper])
        self.assertTrue(payload.has("installed_by"))
        self.assertIn("com.dropper.pdf", next(r.text for r in payload.reasons if r.key == "installed_by"))
        self.assertTrue(dropper.has("dropper_host"))
        self.assertIn("com.payload.bank", next(r.text for r in dropper.reasons if r.key == "dropper_host"))
        os.environ["FAKE_INITIATING"] = "com.dropper.pdf"
        os.environ["FAKE_ORIGINATING"] = "com.android.chrome"
        self.assertEqual(actions.installer_of(fake_adb("shop"), "com.quickloan.fastcash"), "com.dropper.pdf")


if __name__ == "__main__":
    unittest.main(verbosity=2)
