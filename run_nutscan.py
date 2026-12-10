#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""เปิด NutScan: python run_nutscan.py  (โหมดคำสั่ง: python run_nutscan.py --cli --help)"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

if sys.version_info < (3, 8):
    sys.exit("NutScan ต้องใช้ Python 3.8 ขึ้นไป")

from nutscan.__main__ import main

main()
