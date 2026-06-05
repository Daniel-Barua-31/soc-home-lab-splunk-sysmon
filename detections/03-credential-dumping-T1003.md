# Detection 3 — Credential-Dumping Tool on Disk

| | |
|---|---|
| **MITRE ATT&CK** | [T1003 — OS Credential Dumping](https://attack.mitre.org/techniques/T1003/) |
| **Data source** | Sysmon EventID 11 (FileCreate) |
| **Log channel** | `Microsoft-Windows-Sysmon/Operational` |
| **Index** | `main` |

## What it detects
Credential-dumping tools (Mimikatz, ProcDump against LSASS, LaZagne, pwdump, etc.) must
land on disk before use. Sysmon logs every file creation as EventID 11. This detection
matches a watchlist of known credential-tool filenames appearing on a host — an early
indicator of credential theft.

## Test attack (run in the victim VM)
```powershell
New-Item -Path "C:\Users\Admin\Downloads\mimikatz.exe" -ItemType File -Force
```
Safe simulation — creates an empty file named `mimikatz.exe` to trigger the FileCreate
event without using real malware.

## Detection (SPL)
```spl
index=main host=DESKTOP-93L0I6A sourcetype=xmlwineventlog "<EventID>11</EventID>"
| rex field=_raw "<Data Name='TargetFilename'>(?<TargetFilename>[^<]+)"
| rex field=_raw "<Data Name='Image'>(?<Image>[^<]+)"
| rex field=_raw "<Data Name='User'>(?<UserName>[^<]+)"
| search TargetFilename IN ("*mimikatz*", "*procdump*", "*lazagne*", "*pwdump*", "*wce.exe*", "*gsecdump*")
| table _time, host, UserName, Image, TargetFilename
```

## Tuning notes
- This is a filename-based indicator (easily evaded by renaming). In production, pair it
  with a behavioural detection: Sysmon **EventID 10 (ProcessAccess)** where
  `TargetImage` is `lsass.exe` and `GrantedAccess` is a suspicious mask (e.g. `0x1010`).
- Extend the watchlist to your organisation's threat profile.

## Status
✅ Validated: `C:\Users\Admin\Downloads\mimikatz.exe` detected via FileCreate.
