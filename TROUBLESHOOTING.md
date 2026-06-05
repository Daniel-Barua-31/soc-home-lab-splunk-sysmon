# Troubleshooting Log — SOC Home Lab (Splunk + Sysmon)

A running log of problems hit during the build and how they were solved.
Newest entries at the top. (Also great material for the GitHub README "Lessons Learned" section.)

---

## How to use this file
When something breaks: add a new entry with **Symptom → Cause → Fix → Lesson**. Keep it short and concrete.

---

## #8 — Sysmon fields not auto-extracting; sourcetype stuck on `xmlwineventlog`
- **Step:** 5/6 (detections)
- **Symptom:** Sysmon events indexed fine but no fields (`CommandLine`, `EventCode`, `User`) auto-extracted. Data arrived under sourcetype `xmlwineventlog` instead of `XmlWinEventLog:Microsoft-Windows-Sysmon/Operational`, so the **Splunk Add-on for Microsoft Sysmon** field extractions never fired.
- **Cause:** The forwarder input uses `renderXml = true`, which makes Splunk **force** the generic `xmlwineventlog` sourcetype and **ignore** the `sourcetype =` set in `inputs.conf`.
- **Attempted fix (did NOT work):** Host-side `props.conf`/`transforms.conf` index-time rewrite — `[xmlwineventlog]` → `TRANSFORMS-sysmonst = sysmon_st_rewrite` with `DEST_KEY = MetaData:Sourcetype`, keyed off `MetaData:Source` matching `Microsoft-Windows-Sysmon/Operational`. `btool` confirmed the transform loaded correctly, but new events kept arriving as `xmlwineventlog` even after a full stop/start. (Left the conf files in place — harmless.)
- **Fix actually used:** **Pivoted to search-time `rex`** — extract the needed fields directly from the raw XML in each detection (e.g. `| rex field=_raw "<Data Name='CommandLine'>(?<CommandLine>[^<]+)"`). 100% reliable, no add-on dependency, and demonstrates stronger SPL skill for interviews.
- **Lesson:** Don't over-invest in index-time config when a search-time extraction unblocks you. For Sysmon XML, `rex field=_raw "<Data Name='FIELD'>(?<FIELD>[^<]+)"` reliably pulls any field. (Reusable pattern for all detections.)

## #7 — Detection search for encoded PowerShell returned 0 results even though the attack ran
- **Step:** 5 (test attacks) / 6 (detections)
- **Symptom:** Ran `powershell -enc <base64>` in the VM — it printed `SOC Lab T1059.001 test` successfully — but searching Splunk for `index=main "SOC Lab T1059.001"` returned **0 events**.
- **Cause:** Sysmon EventID 1 logs the command line **exactly as typed** — i.e. the Base64 blob `powershell -enc VwByAGkA...`. The decoded plaintext (`SOC Lab T1059.001 test`) only ever existed in PowerShell's runtime output; it was **never written to the logged command line**. So searching for the decoded text can't match.
- **Fix:** Search for the encoding artifact instead: `index=main host=DESKTOP-93L0I6A "-enc"` — hit immediately.
- **Lesson:** The whole point of `-EncodedCommand` is to hide intent from log-based detection. As the defender you detect the **encoding flag** (`-enc` / `-EncodedCommand`) and then decode the Base64 yourself in SPL. Don't hunt for the decoded payload in the logs — it isn't there.

## #6 — Can't copy/paste between host and VM (Guest Additions)
- **Step:** 5 (test attacks)
- **Symptom:** Pasting the attack command from host into the VM didn't work even after setting **Devices → Shared Clipboard → Bidirectional**.
- **Cause:** The Bidirectional setting only *permits* clipboard sharing; the actual sync is done by a driver inside **VirtualBox Guest Additions**, which wasn't installed. Also, "Insert Guest Additions CD image" appeared to do nothing because the **Windows 10 install ISO (ESD-ISO)** was still mounted in the D: drive, so the Guest Additions disc never swapped in (no `VBoxWindowsAdditions.exe` visible).
- **Fix:** Devices → Insert Guest Additions CD image → **Force Unmount** the Windows ISO if prompted → refresh This PC → D: now shows "VirtualBox Guest Additions" → run `VBoxWindowsAdditions.exe` → reboot. (Or just **type the one-line command manually** to keep moving — clipboard sharing is convenience, not required.)
- **Lesson:** Host↔VM clipboard needs **both** the Bidirectional setting **and** Guest Additions installed. If the GA disc "isn't there," check that another ISO isn't still occupying the virtual CD drive.

## #5 — Universal Forwarder connected but ZERO Sysmon events in Splunk *(the big one)*
- **Step:** 4 (forwarding)
- **Symptom:** Forwarder showed `Active forwards: 192.168.56.1:9997`, `Test-NetConnection ... 9997` returned `True`, and `btool` confirmed the `[WinEventLog://Microsoft-Windows-Sysmon/Operational]` input was loaded — yet `index=main` returned 0 Sysmon events.
- **Cause:** The Universal Forwarder was installed to **"Run as Splunk virtual account"**. That restricted service account does **not** have permission to read the access-restricted **Sysmon Operational** event channel. So the input was configured and connected, but read nothing.
- **Fix:** `services.msc` → **SplunkForwarder Service** → **Log On** tab → select **"Local System account"** → OK → restart the service. (Local System can read all event logs.)
- **Gotcha within the fix:** Stopping via services.msc threw **Error 1053 ("service did not respond in a timely fashion")** — Splunk takes longer than Windows' 30s timeout. Solution: restart cleanly from the CLI instead: `splunk.exe restart` in `C:\Program Files\SplunkUniversalForwarder\bin`.
- **Result:** 1,175+ Sysmon events immediately appeared in `index=main`.
- **Lesson:** When a forwarder is *connected* but no data arrives, suspect **read permissions on the source**, not the network. Verify the chain in order: input loaded (`btool`) → port reachable (`Test-NetConnection`) → forwarder active (`list forward-server`) → **source readable** (service account).

## #4 — `splunk add monitor -winevent:...` failed
- **Step:** 4 (forwarding)
- **Symptom:** `splunk.exe add monitor -winevent:Microsoft-Windows-Sysmon/Operational` returned *"Cannot perform action POST without a target name to act on."*
- **Cause:** The `-winevent:` CLI flag is unreliable for Windows Event Log inputs; the target wasn't registering.
- **Fix:** Abandoned the CLI approach. Created an **`inputs.conf`** file directly at
  `C:\Program Files\SplunkUniversalForwarder\etc\system\local\inputs.conf` with a
  `[WinEventLog://Microsoft-Windows-Sysmon/Operational]` stanza, then `splunk.exe restart`.
- **Lesson:** For event-log inputs, editing `inputs.conf` is the reliable, production-standard method.

## #3 — Ping between host and VM timed out
- **Step:** Networking setup (before Step 4)
- **Symptom:** `ping 192.168.56.1` (VM→host) and `ping 192.168.56.101` (host→VM) both timed out.
- **Cause:** Windows Firewall blocks inbound ICMP (ping) by default on both machines. The host-only network itself was fine.
- **Fix:** On the host, in admin PowerShell:
  `netsh advfirewall firewall add rule name="Allow ICMP In" protocol=icmpv4:8,any dir=in action=allow`
  Ping then succeeded.
- **Lesson:** A failed ping does NOT mean no connectivity. ICMP and the actual app traffic (TCP 9997) use different firewall rules — test the real port with `Test-NetConnection`, don't rely on ping.

## #2 — Sysmon config saved as an HTML webpage instead of XML
- **Step:** 3 (Sysmon)
- **Symptom:** Saved `sysmonconfig` file showed Type *"Microsoft Edge HTML Document"* (~121 KB).
- **Cause:** Saved from the **github.com/.../blob/...** pretty page (HTML), not the raw file.
- **Fix:** Re-download from the **raw** URL:
  `https://raw.githubusercontent.com/SwiftOnSecurity/sysmon-config/master/sysmonconfig-export.xml`
  Ctrl+S → **Save as type: All Files** → `sysmonconfig.xml`. Tick **Unblock** in file Properties.
- **Note:** A correct `.xml` may still display Type *"Microsoft Edge HTML Document (.xml)"* — that's just the default-app association; the `.xml` extension is what matters.
- **Lesson:** Always grab raw config files from `raw.githubusercontent.com`, not the GitHub web page.

## #1 — Microsoft's pre-built VirtualBox VM no longer available
- **Step:** 1 (VM)
- **Symptom:** The developer.microsoft.com "download a VM" page just redirected — no VirtualBox image.
- **Cause:** Microsoft discontinued the ready-made evaluation VMs.
- **Fix:** Went the ISO route — downloaded the Windows 10 ISO via the Media Creation Tool, created a new VM in VirtualBox, and installed Windows manually (chose "Set up for an organisation" → "Domain join instead" to create a local account and skip the Microsoft-account requirement).
- **Lesson:** Pre-built dev VMs are gone; build from the ISO. Manual install also lets you pick **Windows 10 Pro** (needed for RDP later) and a known password.
