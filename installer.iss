; ======================================================
;  ตัวติดตั้ง NutScan Antivirus v2.3.6 (Inno Setup 6)
; ======================================================

#define MyAppName "NutScan"
#define MyAppDisplay "NutScan Antivirus"
#define MyAppVersion "2.3.6"
#define MyAppExe "NutScan.exe"

[Setup]
AppId={{B7F3A2C1-9D4E-4A5B-8C6F-NUTSCAN220}}
AppName={#MyAppDisplay}
AppVersion={#MyAppVersion}
AppVerName={#MyAppDisplay} {#MyAppVersion}
AppPublisher=NutScan
DefaultDirName={localappdata}\Programs\NutScan
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
OutputDir=installer_out
OutputBaseFilename=NutScan-Setup-v2.3.6
SetupIconFile=assets\nutscan.ico
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
UninstallDisplayIcon={app}\{#MyAppExe}
UninstallDisplayName={#MyAppDisplay} {#MyAppVersion}
CloseApplications=yes

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "สร้างไอคอนบนเดสก์ท็อป (Create a desktop shortcut)"; GroupDescription: "ทางลัด:"; Flags: checkedonce

[Dirs]
Name: "{app}\data"
Name: "{app}\reports"
Name: "{app}\evidence"

[Files]
Source: "dist\NutScan\NutScan.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "dist\NutScan\_internal\*"; DestDir: "{app}\_internal"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "วิธีใช้งาน.txt"; DestDir: "{app}"; Flags: ignoreversion isreadme
Source: "README.md"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\{#MyAppDisplay}"; Filename: "{app}\{#MyAppExe}"; IconFilename: "{app}\{#MyAppExe}"
Name: "{group}\โฟลเดอร์รายงาน (Reports)"; Filename: "{app}\reports"
Name: "{group}\ถอนการติดตั้ง {#MyAppDisplay}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExe}"; IconFilename: "{app}\{#MyAppExe}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#MyAppExe}"; Description: "เปิด {#MyAppDisplay} ทันที (Launch now)"; Flags: nowait postinstall skipifsilent
