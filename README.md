# Investigating with Splunk — TryHackMe

**Difficulty:** Medium  
**Platform:** TryHackMe  
**Category:** SIEM Investigation | Threat Detection | Windows Forensics  
**Status:** Completed ✅

---

## Scenario

SOC Analyst Johny observed anomalous behaviour across several Windows machines. Evidence suggested the adversary had already gained access to multiple hosts and successfully established persistence mechanisms. Logs from the suspected hosts were pulled and ingested into Splunk for investigation.

**Task:** Examine the ingested logs, identify the adversary's actions, and surface all anomalies.

---

## Tools Used

| Tool | Purpose |
|------|---------|
| **Splunk Enterprise** | Log ingestion, SPL querying, event correlation and threat hunting |

---

## Investigation Process

### Step 1 — Establish Baseline Event Count
I ran a broad query against the main index to establish total event scope:

```spl
index=main
```

**Result: 12,256 events** — all subsequent queries and filtering run against this pool.

<img width="1916" height="678" alt="Screenshot 2026-03-09 020419" src="https://github.com/user-attachments/assets/993e7bf2-491e-4d2b-a6e5-ce20ee0a7993" />

*Screenshot evidence: `index=main` returning 12,256 events, earliest event timestamped 11/05/2022 22:32:19*

---

### Step 2 — Identify Backdoor Account Creation
To hunt for new local account creation, I queried for Windows Security Event ID 4720 (A user account was created):

```spl
index=main EventID=4720
```
<img width="1911" height="686" alt="Screenshot 2026-03-09 022701" src="https://github.com/user-attachments/assets/7dae24dc-805b-4ebf-9360-6207612691c2" />

**Result: 1 event** — Category: User Account Management, Channel: Security

This single event confirmed a backdoor account had been created on one of the infected hosts. The new username was identified as:

> **alberto**

---

### Step 3 — Registry Key Modification (SAM Hive)
Reviewing the registry write activity, the SAM hive modification was captured with the following details:
<img width="1909" height="689" alt="Screenshot 2026-03-09 024535" src="https://github.com/user-attachments/assets/4f449dae-369f-4351-9635-d35fe8f06d44" />

| Field | Value |
|-------|-------|
| **Hostname** | `Micheal.Beaven` |
| **Image** | `C:\windows\system32\lsass.exe` |
| **EventType** | `CreateKey` |
| **TargetObject** | `HKLM\SAM\SAM\Domains\Account\Users\Names\A1berto` |
| **Message** | Registry object added or deleted |
| **UTC Time** | 2022-02-14 12:06:02.420 |

**Full registry key path:**
```
HKLM\SAM\SAM\Domains\Account\Users\Names\A1berto
```

The SAM hive stores local user account credentials. The write was performed by `lsass.exe` confirming the account was successfully registered at the OS level on host `Micheal.Beaven`.

---

### Step 4 — Masquerading: Impersonation Target Identified
Comparing the registry key against existing accounts revealed a deliberate character substitution:

| Account | Character Used |
|---------|---------------|
| `alberto` (legitimate) | lowercase letter **l** |
| `A1berto` (backdoor) | number **1** |

The adversary created `A1berto` to visually impersonate the legitimate user `alberto`. At a glance during a quick user list review these are indistinguishable — a classic masquerading technique targeting analyst fatigue.

**User being impersonated: `alberto`**

---

### Step 5 — Remote Execution via WMIC
Querying for process creation events (EventID 4688) surfaced the exact command used to create the backdoor account remotely:

```spl
index=main EventID=4688
```
<img width="1903" height="685" alt="Screenshot 2026-03-09 032539" src="https://github.com/user-attachments/assets/7696dec8-3f47-4c3a-985d-969de1f89168" />

The event on page 2 of results revealed the full command line:

```
"C:\windows\System32\Wbem\WMIC.exe" /node:WORKSTATION6 process call create "net user /add A1berto paw0rd1"
```

| Field | Value |
|-------|-------|
| **EventID** | 4688 (Process Creation) |
| **EventType** | AUDIT_SUCCESS |
| **Hostname** | `James.browne` |
| **EventTime** | 2022-02-14 08:06:01 |
| **EventReceivedTime** | 2022-02-14 08:06:03 |

**Key observations:**
- **WMIC** used to execute a process on a remote machine — lateral movement confirmed
- **`/node:WORKSTATION6`** — command targeted a separate remote host, meaning the adversary was already operating from `James.browne`
- **`process call create`** — spawns the process on the remote target without an interactive login session
- **`net user /add A1berto`** — silently creates the local account
- **Password `paw0rd1`** — same leet-speak substitution pattern as the username (`o` → `0`)

---

### Step 6 — Login Attempts from Backdoor Account
I searched for any successful (4624) or failed (4625) logins associated with the backdoor account:

```spl
index=main EventID in (4624, 4625) *alberto
```
<img width="1910" height="679" alt="Screenshot 2026-03-09 033326" src="https://github.com/user-attachments/assets/3ba6bfd5-f300-459d-9fbe-219486d71dc3" />

**Result: 0 events**

The backdoor account `A1berto` was created but never used to authenticate. The SOC detected the threat before the adversary could leverage their persistence mechanism.

---

### Step 7 — Infected Host with Suspicious PowerShell Activity
From the process creation event in Step 5, host `James.browne` was identified as the origin of the WMIC lateral movement command and confirmed as the host where malicious PowerShell was executed.

**Infected host: `James.browne`**

---

### Step 8 — PowerShell Module Logging Events
I queried for PowerShell Module Logging events (EventID 4103) to surface the malicious execution session:

<img width="1910" height="571" alt="Screenshot 2026-03-09 034803" src="https://github.com/user-attachments/assets/b6658d03-ce00-4474-a167-db86581aadb9" />

```spl
index=main EventID=4103
```

**Result: 79 events**

79 events confirms an extended adversary PowerShell session on `James.browne` — not a single isolated command but a sustained hands-on-keyboard session fully captured by Module Logging.

---

### Step 9 — Encoded PowerShell C2 Callback URL
Reviewing the 79 PowerShell events revealed an encoded script initiating an outbound web request. The decoded callback URL:

```
hxxp[://]10[.]10[.]10[.]5/news[.]php
```
*(Defanged for safe documentation)*

**Key observations:**
- Encoded PowerShell initiating an outbound web request is a confirmed C2 callback pattern
- **`10.10.10.5`** is an internal RFC 1918 address — the C2 server is hosted *inside* the network, indicating a previously compromised internal machine repurposed as C2 infrastructure
- **`news.php`** is a common C2 endpoint naming convention designed to blend with legitimate web traffic
- The script was encoded prior to execution to evade string-based detection rules and PowerShell logging bypass

---

## Key Findings Summary

| # | Question | Answer |
|---|---------|--------|
| 1 | Total events in index main | `12,256` |
| 2 | Backdoor username created | `alberto` |
| 3 | Registry key path (backdoor user) | `HKLM\SAM\SAM\Domains\Account\Users\Names\A1berto` |
| 4 | Legitimate user being impersonated | `alberto` |
| 5 | Remote command used to add backdoor user | `"C:\windows\System32\Wbem\WMIC.exe" /node:WORKSTATION6 process call create "net user /add A1berto paw0rd1"` |
| 6 | Login attempts from backdoor account | `0` |
| 7 | Host with suspicious PowerShell activity | `James.browne` |
| 8 | PowerShell events logged | `79` |
| 9 | C2 callback URL | `hxxp[://]10[.]10[.]10[.]5/news[.]php` |

**Verdict: ✅ CONFIRMED COMPROMISE — Backdoor account created, lateral movement via WMIC, active internal C2 callback**

---

## Attack Flow Reconstruction

```
Adversary
    │
    ▼
[Foothold — Host: James.browne]
    │
    ├──▶ WMIC remote execution → /node:WORKSTATION6
    │         └──▶ net user /add A1berto paw0rd1
    │                   └──▶ SAM registry write on Micheal.Beaven
    │                             HKLM\SAM\SAM\Domains\Account\Users\Names\A1berto
    │
    └──▶ Encoded PowerShell session (79 events logged)
              └──▶ Outbound web request to internal C2
                        └──▶ hxxp[://]10[.]10[.]10[.]5/news[.]php
```

---

## MITRE ATT&CK Mapping

| Tactic | Technique | ID | Evidence |
|--------|-----------|-----|---------|
| Persistence | Create Account: Local Account | T1136.001 | `A1berto` created via `net user /add` on WORKSTATION6 |
| Defense Evasion | Masquerading | T1036 | `A1berto` impersonating `alberto` via character substitution (l → 1) |
| Lateral Movement | Windows Management Instrumentation | T1047 | WMIC `/node:WORKSTATION6` remote process execution from `James.browne` |
| Execution | Command & Scripting Interpreter: PowerShell | T1059.001 | 79 PowerShell Module Logging events on `James.browne` |
| Defense Evasion | Obfuscated Files or Information | T1027 | PowerShell script encoded before execution |
| Command & Control | Application Layer Protocol: HTTP | T1071.001 | Encoded script calling back to internal C2 over HTTP |

---

## Indicators of Compromise (IOCs)

| Type | Value |
|------|-------|
| Username | `A1berto` |
| Registry Key | `HKLM\SAM\SAM\Domains\Account\Users\Names\A1berto` |
| Host | `James.browne` |
| Host | `Micheal.Beaven` |
| Host | `WORKSTATION6` |
| C2 URL | `hxxp[://]10[.]10[.]10[.]5/news[.]php` |
| C2 IP | `10[.]10[.]10[.]5` |

---

## SPL Queries Used

| Query | Purpose |
|-------|---------|
| `index=main` | Baseline event count |
| `index=main EventID=4720` | Hunt for new local account creation |
| `index=main EventID=4688` | Process creation — WMIC command discovery |
| `index=main EventID in (4624, 4625) *alberto` | Login attempts from backdoor account |
| `index=main EventID=4103` | PowerShell Module Logging — malicious execution session |

---

## Lessons Learned

- **EventID 4720** (Account Created) is a high-priority alert in any Windows environment — a single unexpected occurrence warrants immediate investigation.
- **Character substitution masquerading** (`l` → `1`) is simple but effective. Always inspect new account names character by character — never rely on visual scanning alone.
- **WMIC remote process execution** is a strong lateral movement indicator. If the target hostname in the command doesn't match the logging host, you have at minimum two compromised machines.
- **Internal C2 infrastructure** (RFC 1918 callback) signals deep adversary access — an internal host was already repurposed as command and control before this stage of the attack.
- **0 login attempts** from the backdoor account does not mean the threat is neutralised. The account remains a valid persistence mechanism until explicitly removed.
- **PowerShell Module Logging (EventID 4103)** provides a complete execution trail. 79 events gave a full picture of the adversary session — ensure Module Logging is enabled across all Windows endpoints.

---
