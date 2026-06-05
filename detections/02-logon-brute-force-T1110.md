# Detection 2 — Logon Brute Force

| | |
|---|---|
| **MITRE ATT&CK** | [T1110 — Brute Force](https://attack.mitre.org/techniques/T1110/) |
| **Data source** | Windows Security Event ID 4625 (failed logon) |
| **Log channel** | `Security` |
| **Index** | `main` |

## What it detects
A brute-force attack produces a burst of **failed logons (4625)** for one account in a
short window. We group failures per target username and alert when a single account
crosses a threshold (5+) — the classic brute-force signature, while tolerating the odd
normal mistyped password.

## Prerequisite
The Security channel must be forwarded. Added to the VM's `inputs.conf`:
```ini
[WinEventLog://Security]
disabled = false
index = main
renderXml = true
```

## Test attack (run in the victim VM)
```powershell
$user = "hacker_admin"
$pass = ConvertTo-SecureString "WrongPassw0rd!" -AsPlainText -Force
1..20 | ForEach-Object {
    $cred = New-Object System.Management.Automation.PSCredential($user, $pass)
    try { Start-Process cmd.exe -Credential $cred -ErrorAction Stop } catch {}
    Start-Sleep -Milliseconds 300
}
```
Generates 20 failed logons for the fake account `hacker_admin`.

## Detection (SPL)
```spl
index=main source="WinEventLog:Security" "<EventID>4625</EventID>"
| rex field=_raw "<Data Name='TargetUserName'>(?<TargetUserName>[^<]+)"
| rex field=_raw "<Data Name='LogonType'>(?<LogonType>[^<]+)"
| rex field=_raw "<Data Name='WorkstationName'>(?<WorkstationName>[^<]+)"
| stats count AS failed_attempts, min(_time) AS first_seen, max(_time) AS last_seen by TargetUserName, LogonType
| where failed_attempts >= 5
| convert ctime(first_seen) ctime(last_seen)
| sort - failed_attempts
```

## Tuning notes
- Threshold `>= 5` is a starting point; tune to your environment's normal failure rate.
- For a production alert, add a time window (e.g. `bin _time span=5m`) so the count is
  "5 failures within 5 minutes" rather than all-time.

## Status
✅ Validated: 20 failed logons for `hacker_admin` detected as a brute-force spike.
