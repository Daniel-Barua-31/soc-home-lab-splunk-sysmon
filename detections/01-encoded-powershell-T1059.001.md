# Detection 1 — Encoded PowerShell

| | |
|---|---|
| **MITRE ATT&CK** | [T1059.001 — Command and Scripting Interpreter: PowerShell](https://attack.mitre.org/techniques/T1059/001/) |
| **Data source** | Sysmon EventID 1 (Process Create) |
| **Log channel** | `Microsoft-Windows-Sysmon/Operational` |
| **Index** | `main` |

## What it detects
Adversaries Base64-encode PowerShell and run it with `-EncodedCommand` (`-enc`) to hide
their intent from log-based detection. The decoded command never appears in the logs —
only the encoded blob does — so we detect the **encoding flag itself** and extract the
Base64 payload for the analyst to decode.

## Test attack (run in the victim VM)
```powershell
powershell -enc VwByAGkAdABlAC0ASABvAHMAdAAgACIAUwBPAEMAIABMAGEAYgAgAFQAMQAwADUAOQAuADAAMAAxACAAdABlAHMAdAAiAA==
```
(Decodes to a harmless `Write-Host "SOC Lab T1059.001 test"`.)

## Detection (SPL)
```spl
index=main host=DESKTOP-93L0I6A sourcetype=xmlwineventlog "<EventID>1</EventID>" "-enc"
| rex field=_raw "<Data Name='CommandLine'>(?<CommandLine>[^<]+)"
| rex field=_raw "<Data Name='User'>(?<UserName>[^<]+)"
| rex field=_raw "<Data Name='ParentImage'>(?<ParentImage>[^<]+)"
| rex field=CommandLine "(?i)-enc(?:odedcommand)?\s+(?<b64>[A-Za-z0-9+/=]{20,})"
| table _time, host, UserName, ParentImage, CommandLine, b64
```

> **Note on field extraction:** Sysmon data is indexed under the generic `xmlwineventlog`
> sourcetype (because `renderXml=true` forces it), so fields are pulled at search time
> with `rex` straight from the raw XML rather than relying on an add-on. See
> `TROUBLESHOOTING.md` #8.

## Analyst follow-up — decode the payload
Take the `b64` value from the result and decode it (host PowerShell):
```powershell
[Text.Encoding]::Unicode.GetString([Convert]::FromBase64String("PASTE_B64_HERE"))
```
This reveals the attacker's real command — confirming intent.

## Status
✅ Validated end-to-end: VM → Sysmon → Universal Forwarder → Splunk → detection fires.
