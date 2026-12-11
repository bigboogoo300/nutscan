---
name: android-adb-security
description: Inspect an Android phone for banking trojans, stalkerware and other malware over ADB (USB or Wireless debugging) — the commands to run, what real devices actually print, how NutScan scores apps, and the shop-counter workflow. Use when writing or changing NutScan's scanner/parsers, interpreting a scan report, debugging a "missed detection", or advising a technician on checking or cleaning a customer's phone.
---

# Android malware triage over ADB

NutScan (this repo) scans the **user-installed** apps (`pm list packages -3`) and scores
**behaviour and permissions**, with hash/IOC matching as a supplement. 2026-era Android
malware changes files constantly but still needs the Accessibility service, so permissions
are the stable signal.

## Commands and the output real phones print

Always parse defensively: formats differ by Android version and OEM. These are the formats
that caused real bugs — keep the parsers handling all of them.

| Check | Command | Output to expect |
|---|---|---|
| User apps + installer | `pm list packages -3 -i` | `package:com.x  installer=com.android.vending` (`installer=null` = sideloaded/ADB). An **empty** result is valid on a new phone — confirm with `pm list packages` before calling it an error |
| Permissions, version, signer | `dumpsys package packages` (10–20 MB on big phones) | blocks start `  Package [com.x] (hash):`; `versionName=`, `firstInstallTime=`, `NAME: granted=true`; signer line `signatures=PackageSignatures{… signatures:[d7f1f224], past signatures:[]}` — the hex is **Java `Arrays.hashCode` of the signing cert DER** (see `apkinfo.java_hashcode`). Skip duplicate `Package [x]` blocks (hidden system packages) |
| Device admins | `dumpsys device_policy` | **Real format:** under `  Enabled Device Admins (User 0, …):` each admin is a line `    com.x/.AdminReceiver:` (indent 4). Older/other builds print `admin=ComponentInfo{com.x/…}` — accept both. Missing this once made every device admin go undetected |
| Accessibility | `settings get secure enabled_accessibility_services` | `pkg/cls:pkg2/.Cls` or `null` |
| Notification listeners | `settings get secure enabled_notification_listeners` | same component list |
| Keyboards | `settings get secure enabled_input_methods` / `default_input_method` | components, may carry `;-921088104` subtype suffixes |
| Default SMS | `settings get secure sms_default_application` | package name |
| Hidden launcher icon | `cmd package query-activities --brief -a android.intent.action.MAIN -c android.intent.category.LAUNCHER` | lines `    com.x/.Main` between `priority=` lines. If < 3 results the command is unsupported — don't flag icons |
| Special access | `appops get <pkg> SYSTEM_ALERT_WINDOW` / `REQUEST_INSTALL_PACKAGES` / `ACCESS_RESTRICTED_SETTINGS` | `OP: allow; time=…`, **or `Uid mode: OP: allow`** (REQUEST_INSTALL_PACKAGES is usually uid-level), `No operations.`, or an error on old Android. Batch many packages in one `for p in …` shell loop, **≤ 40 packages per call** (old phones reject long commands) |
| Battery exemption | `dumpsys deviceidle whitelist` | `user,com.x,10234` lines = user-added |
| Wireless debugging on | `settings get global adb_wifi_enabled` | `1` = on. Only suspicious if the shop isn't connected over WiFi (RatHat turns it on silently) |
| Play Protect | `settings get global package_verifier_user_consent` | `1` on, `-1` off |
| Patch level | `getprop ro.build.version.security_patch` | `YYYY-MM-DD`; > 12 months old or SDK < 33 → warn |
| System apps (firmware malware) | `pm list packages -s` | compare with a baseline recorded from a clean phone of the same model+SDK |
| Pull APK | `pm path <pkg>` → `adb pull` every path (base + splits) | needed for signature / hook-library checks |

`settings get` returns the literal string `null` for unset keys.

## Scoring (nutscan/config.py `WEIGHTS`)

Danger outright: stalkerware IOC match, or an official/bank app whose signer doesn't match the
one recorded from a clean phone (or that is signed with the public AOSP test key — Hirudo).
Then: hook library (Frida/Dobby/Pine) +5 · Accessibility +4 (exempt TalkBack etc. from a store) ·
package name imitates a bank/agency and not from a store +4 · official package not from a store +4 ·
device admin +3 · non-messaging default SMS app +3 · test/debug key +3 · anti-analysis ZIP +3 ·
sideloaded, notification listener, SMS permissions, install-packages, hidden icon,
restricted-settings allowed, sideloaded keyboard +2 · overlay, battery exemption +1.
Store-installed apps get notification listener +1, overlay/battery 0 (chat apps do this).
Levels: 0–3 normal · 4–7 suspicious · ≥ 8 high.

Never guess official bank package names or certificate hashes — the shop records them from a
clean phone with "บันทึกเป็นแอปทางการ".

## Robustness rules learned the hard way

- **A failed check is not a clean result.** If any core command fails mid-scan (phone unplugged,
  unauthorized), record it in `failed_checks` and raise a red "สแกนไม่ครบ" flag; the customer
  certificate must never say "no dangerous apps" for an incomplete scan.
- Malware ships deliberately broken ZIPs. APK parsing must catch *every* exception
  (zlib.error, NotImplementedError, UnicodeDecodeError, OSError…) and turn it into the
  anti-analysis signal, never abort the scan.
- Validate package names (`adb.check_pkg`) before putting them into any shell command.
- On Android 7+ (`adb shell` protocol v2) a Java exception from `pm`/`dpm`/`appops`
  ("Exception occurred while executing 'revoke': java.lang.SecurityException…") goes to
  **stderr with exit 255 and empty stdout**, so `Adb.run` raises. Per-item loops (revoke each
  permission, try each uninstall method) must catch non-offline `AdbError` per item
  (`actions._try`) or one refusal aborts everything after it.
- **Never act on a stale result.** The adb serial changes when Wireless debugging reconnects
  (new port), and the technician may plug in the next customer's phone without rescanning.
  Every action on an app from the result table goes through `actions.ensure_same_phone`
  (adb serial, else `ro.serialno`).
- In `dumpsys window windows` the window title (`Window{… u0 TITLE}`) is set by the app and
  may be empty; the owner is `package=` on the `mOwnerUid=` line, and `appop=SYSTEM_ALERT_WINDOW`
  marks an overlay.
- The Echap stalkerware IOC file has entries written `- name : jjspy` (space before colon) —
  parse keys with `\s*:`; verify against PyYAML when changing the parser.

## Shop workflow (what the technician does)

A. Before touching anything: ask what was installed and when, airplane mode, customer calls the
bank from another phone if money moved (AOC 1441 / thaipoliceonline.go.th), photograph the
chat/link, get consent. B. Connect ADB (Samsung: disable Auto Blocker first; Xiaomi: enable
"USB debugging (Security settings)"). C. Scan with deep check; apps installed near the time
the customer describes are prime suspects. D. Pull APK as evidence before removing; disable
Accessibility → uninstall; device admin blocks uninstall → remove admin / Safe Mode; modified
bank app → reinstall from Play only; firmware malware → reflash, factory reset won't help;
rescan, print the customer certificate, then turn off USB/Wireless debugging and Developer
options.
