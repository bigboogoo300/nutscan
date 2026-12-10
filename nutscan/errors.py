# -*- coding: utf-8 -*-
"""แปลง error ทางเทคนิคเป็นข้อความภาษาไทยที่บอกวิธีแก้ (ใช้ทั้งหน้าจอและโหมดคำสั่ง)"""


def friendly_error(err):
    """แปลง error ทางเทคนิคเป็นข้อความที่ช่างอ่านแล้วรู้ว่าต้องทำอะไร"""
    import socket
    import urllib.error
    from .adb import AdbError
    if isinstance(err, AdbError):
        return str(err)
    if isinstance(err, (urllib.error.URLError, socket.timeout, ConnectionError)):
        return ("เชื่อมต่ออินเทอร์เน็ตไม่ได้ — ตรวจสาย LAN/WiFi ของคอม หรือไฟร์วอลล์ แล้วลองใหม่\n\n(%s)"
                % getattr(err, "reason", err))
    if isinstance(err, PermissionError):
        return ("บันทึกไฟล์ไม่ได้ (ไม่มีสิทธิ์เขียนโฟลเดอร์) — ย้ายโฟลเดอร์ NutScan ไปไว้ที่ C:\\NutScan "
                "หรือ Desktop แล้วเปิดใหม่\n\n(%s)" % err)
    if isinstance(err, OSError):
        return "เกิดข้อผิดพลาดกับไฟล์หรือดิสก์: %s" % err
    return "เกิดข้อผิดพลาด: %s: %s" % (type(err).__name__, err)
