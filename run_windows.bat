@echo off
chcp 65001 >nul
cd /d "%~dp0"
where py >nul 2>nul && (py -3 run_nutscan.py & goto :eof)
where python >nul 2>nul && (python run_nutscan.py & goto :eof)
echo ไม่พบ Python - ดาวน์โหลดที่ https://www.python.org/downloads/ (ติ๊ก "Add python.exe to PATH" ตอนติดตั้ง)
pause
