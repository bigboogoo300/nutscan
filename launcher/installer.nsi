; ตัวติดตั้ง NutScan สำหรับ Windows (NSIS 3)
; สร้างด้วย: makensis -DAPPDIR=<โฟลเดอร์ NutScan ที่ประกอบแล้ว> -DICON=<ไฟล์ .ico> -DOUTFILE=<NutScan-Setup.exe> installer.nsi
;
; - ติดตั้งแบบผู้ใช้คนเดียว ไม่ต้องใช้สิทธิ์ admin (%LOCALAPPDATA%\Programs\NutScan)
;   เพื่อให้โปรแกรมเขียนข้อมูลร้าน/รายงานในโฟลเดอร์ของตัวเองได้
; - สร้างไอคอนบนหน้าจอหลัก + เมนู Start และตัวถอนการติดตั้ง
; - ถอนการติดตั้งแล้วยังเก็บข้อมูลร้าน รายงาน และหลักฐานไว้ (ลูกค้าอาจต้องใช้แจ้งความ)

Unicode true
SetCompressor /SOLID lzma
SetCompressorDictSize 64
RequestExecutionLevel user
ManifestDPIAware true

!define APPNAME "NutScan"
!define VERSION "2.1.0"
!define UNINST_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\NutScan"

Name "${APPNAME} ${VERSION}"
OutFile "${OUTFILE}"
InstallDir "$LOCALAPPDATA\Programs\NutScan"
InstallDirRegKey HKCU "Software\NutScan" "InstallDir"
BrandingText "NutScan ${VERSION}"

!include "MUI2.nsh"
!define MUI_ICON "${ICON}"
!define MUI_UNICON "${ICON}"
!define MUI_ABORTWARNING
!define MUI_FINISHPAGE_RUN "$INSTDIR\NutScan.exe"
!define MUI_FINISHPAGE_RUN_TEXT "เปิด NutScan เลย"
!define MUI_WELCOMEPAGE_TITLE "ติดตั้ง NutScan ${VERSION}"
!define MUI_WELCOMEPAGE_TEXT "โปรแกรมตรวจแอปดูดเงินและมัลแวร์บนมือถือ Android สำหรับช่างหน้าร้าน$\r$\n$\r$\nไม่ต้องติดตั้ง Python หรือโปรแกรมอื่นเพิ่ม ติดตั้งเสร็จจะมีไอคอน NutScan บนหน้าจอหลัก$\r$\n$\r$\nกด ถัดไป เพื่อเริ่มติดตั้ง"

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "Thai"

VIProductVersion "${VERSION}.0"
VIAddVersionKey /LANG=${LANG_THAI} "ProductName" "${APPNAME}"
VIAddVersionKey /LANG=${LANG_THAI} "FileDescription" "ตัวติดตั้ง NutScan"
VIAddVersionKey /LANG=${LANG_THAI} "FileVersion" "${VERSION}"
VIAddVersionKey /LANG=${LANG_THAI} "LegalCopyright" "NutScan"

Section "NutScan" SecMain
  SectionIn RO
  SetOutPath "$INSTDIR"
  ; ลบไฟล์โปรแกรมรุ่นเก่า (ไม่แตะ data / reports / evidence)
  RMDir /r "$INSTDIR\runtime"
  RMDir /r "$INSTDIR\app"
  File "${APPDIR}\NutScan.exe"
  File "${APPDIR}\README.md"
  File /r "${APPDIR}\runtime"
  File /r "${APPDIR}\app"
  CreateDirectory "$INSTDIR\data"
  CreateDirectory "$INSTDIR\reports"

  ; ไอคอนบนหน้าจอหลัก + บอก NutScan.exe ว่าสร้างแล้ว (ถ้าผู้ใช้ลบเอง จะไม่สร้างซ้ำ)
  CreateShortcut "$DESKTOP\NutScan.lnk" "$INSTDIR\NutScan.exe" "" "$INSTDIR\NutScan.exe" 0
  FileOpen $0 "$INSTDIR\data\.desktop_shortcut" w
  FileClose $0
  SetFileAttributes "$INSTDIR\data\.desktop_shortcut" HIDDEN

  CreateDirectory "$SMPROGRAMS\NutScan"
  CreateShortcut "$SMPROGRAMS\NutScan\NutScan.lnk" "$INSTDIR\NutScan.exe" "" "$INSTDIR\NutScan.exe" 0
  CreateShortcut "$SMPROGRAMS\NutScan\รายงานและใบผลตรวจ.lnk" "$INSTDIR\reports"
  CreateShortcut "$SMPROGRAMS\NutScan\ถอนการติดตั้ง NutScan.lnk" "$INSTDIR\Uninstall.exe"

  WriteUninstaller "$INSTDIR\Uninstall.exe"
  WriteRegStr HKCU "Software\NutScan" "InstallDir" "$INSTDIR"
  WriteRegStr HKCU "${UNINST_KEY}" "DisplayName" "NutScan"
  WriteRegStr HKCU "${UNINST_KEY}" "DisplayVersion" "${VERSION}"
  WriteRegStr HKCU "${UNINST_KEY}" "Publisher" "NutScan"
  WriteRegStr HKCU "${UNINST_KEY}" "DisplayIcon" "$INSTDIR\NutScan.exe"
  WriteRegStr HKCU "${UNINST_KEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKCU "${UNINST_KEY}" "UninstallString" '"$INSTDIR\Uninstall.exe"'
  WriteRegDWORD HKCU "${UNINST_KEY}" "NoModify" 1
  WriteRegDWORD HKCU "${UNINST_KEY}" "NoRepair" 1
SectionEnd

Section "Uninstall"
  Delete "$DESKTOP\NutScan.lnk"
  RMDir /r "$SMPROGRAMS\NutScan"
  RMDir /r "$INSTDIR\runtime"
  RMDir /r "$INSTDIR\app"
  RMDir /r "$INSTDIR\platform-tools"
  Delete "$INSTDIR\NutScan.exe"
  Delete "$INSTDIR\README.md"
  Delete "$INSTDIR\nutscan-error.log"
  Delete "$INSTDIR\Uninstall.exe"
  Delete "$INSTDIR\data\.desktop_shortcut"
  RMDir "$INSTDIR"   ; ลบโฟลเดอร์เฉพาะเมื่อว่าง — ข้อมูลร้าน/รายงานยังอยู่
  DeleteRegKey HKCU "${UNINST_KEY}"
  DeleteRegKey HKCU "Software\NutScan"
  IfFileExists "$INSTDIR\*.*" 0 +2
    MessageBox MB_OK|MB_ICONINFORMATION "ถอน NutScan แล้ว$\r$\n$\r$\nข้อมูลร้าน รายงาน และไฟล์หลักฐาน ยังเก็บไว้ที่:$\r$\n$INSTDIR$\r$\n(ลบเองได้ถ้าไม่ต้องการแล้ว)"
SectionEnd
