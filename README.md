# SOC Home Lab — Splunk + Sysmon Detection Environment

A self-built home Security Operations Centre (SOC) lab that simulates a Tier 1 analyst's
core workflow: collecting Windows endpoint telemetry with **Sysmon**, centralising it in
**Splunk**, and writing **MITRE ATT&CK–mapped detections** for common attacker behaviours.

> Built from scratch as a hands-on learning project. Every detection below was generated
> by a simulated attack and validated end-to-end in Splunk.

---

## Architecture

```
   ┌─────────────────────────┐                 ┌──────────────────────────┐
   │  Windows 10 VM          │                 │  Host (Windows 11)       │
   │  (VirtualBox)           │                 │                          │
   │                         │    TCP 9997     │                          │
   │  • Sysmon (SwiftOn-     │  ──────────────►│  • Splunk Enterprise     │
   │    Security config)     │   Sysmon +      │    (Free mode)           │
   │  • Universal Forwarder  │   Security logs │    web UI :8000          │
   │                         │                 │                          │
   │  Generates attack       │                 │  Indexes events &        │
   │  telemetry              │                 │  runs detections         │
   └─────────────────────────┘                 └──────────────────────────┘
        Host-Only network 192.168.56.0/24  (VM .101  ◄──►  Host .1)
```

- **VM** runs Sysmon for rich process/file telemetry and a Splunk **Universal Forwarder**
  shipping the `Microsoft-Windows-Sysmon/Operational` and `Security` event channels.
- **Host** runs full Splunk, receiving on TCP 9997, indexing into `index=main`.
- A **Host-Only adapter** gives a stable private link independent of whatever Wi-Fi the
  laptop is on.

---

## Detections Implemented

| # | Detection | MITRE Technique | Data Source | Logic |
|---|-----------|-----------------|-------------|-------|
| 1 | [Encoded PowerShell](detections/01-encoded-powershell-T1059.001.md) | [T1059.001](https://attack.mitre.org/techniques/T1059/001/) | Sysmon EID 1 | Flags `-enc`/`-EncodedCommand` and extracts the Base64 payload |
| 2 | [Logon Brute Force](detections/02-logon-brute-force-T1110.md) | [T1110](https://attack.mitre.org/techniques/T1110/) | Security EID 4625 | ≥5 failed logons for a single account |
| 3 | [Credential-Dump Tool on Disk](detections/03-credential-dumping-T1003.md) | [T1003](https://attack.mitre.org/techniques/T1003/) | Sysmon EID 11 | Known credential-tool filenames written to disk |

Each detection file contains the **attack used to generate it**, the **full SPL**, tuning
notes, and validation status.

---

## Screenshots

**Detection 1 — Encoded PowerShell (T1059.001)** — the search flags the `-enc` usage and
extracts the Base64 blob (shown across two views because of the column width):

![Encoded PowerShell detection - part 1](screenshots/01-encoded-powershell-1.png)
![Encoded PowerShell detection - part 2](screenshots/01-encoded-powershell-2.png)

**Detection 2 — Logon Brute Force (T1110)** — 20 failed logons for `hacker_admin` surfaced
as a single brute-force spike:

![Brute force detection](screenshots/02-brute-force.png)

**Detection 3 — Credential-Dump Tool on Disk (T1003)** — `mimikatz.exe` file-create caught
via Sysmon EventID 11:

![Credential-dump detection](screenshots/03-credential-dump.png)

---

## A real engineering problem I solved

Sysmon events arrived under Splunk's generic `xmlwineventlog` sourcetype (because the
forwarder input uses `renderXml=true`, which overrides the configured sourcetype). This
meant the Sysmon add-on's field extractions never fired — `CommandLine`, `EventCode`,
etc. didn't exist as fields.

I attempted the documented index-time `transforms.conf` sourcetype-rewrite on the indexer;
`btool` confirmed it loaded but it never took effect. Rather than burn the lab on a config
edge case, I **pivoted to search-time field extraction with `rex`** against the raw XML:

```spl
| rex field=_raw "<Data Name='CommandLine'>(?<CommandLine>[^<]+)"
```

Reliable, add-on independent, and a reusable pattern across all three detections. The full
debugging trail is in [TROUBLESHOOTING.md](TROUBLESHOOTING.md).

---

## Lessons Learned

- **A connected forwarder ≠ a working forwarder.** My biggest blocker was zero events
  despite a healthy connection — the forwarder service couldn't *read* the restricted
  Sysmon channel until switched to the Local System account. Diagnose data-flow problems
  in order: input loaded → port reachable → forwarder active → **source readable**.
- **Detection follows the data, not the intent.** Encoded PowerShell never logs the
  decoded command — only the Base64. You detect the *encoding*, then decode it yourself.
- **Know when to stop polishing.** The sourcetype rewrite was "correct" but unproductive;
  a search-time `rex` unblocked everything and arguably shows stronger SPL skill.
- **MITRE mapping turns noise into a narrative** — each detection ties a concrete log
  artefact to a named adversary technique.

See [TROUBLESHOOTING.md](TROUBLESHOOTING.md) for all 8 problems hit and how I solved them.

---

## Repo Contents

```
.
├── README.md
├── TROUBLESHOOTING.md          # 8 real problems → root cause → fix → lesson
├── detections/                 # the 3 detections (attack + SPL + notes)
│   ├── 01-encoded-powershell-T1059.001.md
│   ├── 02-logon-brute-force-T1110.md
│   └── 03-credential-dumping-T1003.md
└── screenshots/                # Splunk evidence
```

---

## Future Work

- Add behavioural LSASS-access detection (Sysmon EID 10, `GrantedAccess` masks)
- Time-windowed brute-force alerting (`bin _time span=5m`)
- Build a Splunk dashboard summarising all detections
- Compare against an open-source stack (Wazuh / ELK)

---

*Built by Daniel Barua — MSc Applied Cyber Security, Queen's University Belfast.*
