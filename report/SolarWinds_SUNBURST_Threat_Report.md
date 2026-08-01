# SolarWinds Orion Supply Chain Attack — Threat Intelligence Report

**Report name:** SolarWinds SUNBURST Attack Analysis
**Report type:** Threat Report
**Confidence level:** High
**TLP:** TLP:CLEAR (adjust per your org's policy)

---

## Executive Summary

The SolarWinds Orion supply chain attack was publicly disclosed on **December 8, 2020**, when FireEye (now Mandiant) reported the theft of its own Red Team tools and traced the intrusion back to a trojanized update of the SolarWinds Orion Platform. Forensic evidence indicates the attackers had access to SolarWinds' build environment as early as **September–October 2019**, meaning the operation ran undetected for over a year.

The intrusion was attributed to **APT29** (also tracked as Cozy Bear, Nobelium, UNC2452, The Dukes, Midnight Blizzard), a threat actor assessed with high confidence to operate on behalf of Russia's Foreign Intelligence Service (SVR). The primary objective of the campaign was **cyber-espionage** — targeted, long-term access to specific high-value government, technology, and defense-sector networks rather than mass exploitation or destructive impact.

Approximately **18,000 organizations** downloaded the trojanized Orion update, but the attackers deliberately narrowed their focus to a small number of strategically valuable targets, including multiple U.S. federal agencies (Treasury, Commerce, State, Homeland Security, and others), and private-sector companies such as Microsoft, FireEye, and Cisco.

In **January 2021**, a joint U.S. government statement (FBI, CISA, ODNI, NSA) formally attributed the campaign to an actor "likely Russian in origin." In **April 2021**, the U.S. government imposed sanctions on Russia's Foreign Intelligence Service (SVR) directly in response to this campaign.

---

## Attack Timeline

| Date | Event |
|---|---|
| **Sep–Oct 2019** | Estimated initial access to SolarWinds build environment (test injections observed) |
| **March 2020** | Trojanized SUNBURST code confirmed present in Orion build; first weaponized updates compiled |
| **March–June 2020** | Trojanized Orion updates distributed to ~18,000 customers via official update channel |
| **December 8, 2020** | FireEye discloses the compromise after detecting theft of its own Red Team tooling |
| **December 13, 2020** | SolarWinds issues security advisory; CISA issues Emergency Directive 21-01 |
| **December 2020** | Microsoft, working with industry partners, sinkholes the `avsvmcloud[.]com` domain, neutralizing active SUNBURST implants via a killswitch |
| **January 2021** | U.S. government (FBI/CISA/ODNI/NSA) formally attributes the campaign to an actor "likely Russian in origin" — later confirmed as APT29 |
| **April 2021** | U.S. imposes sanctions on Russia's Foreign Intelligence Service (SVR) in direct response to the campaign |

---

## Threat Actor Profile

**Name:** APT29
**Aliases:** Cozy Bear, The Dukes, Nobelium, UNC2452, Midnight Blizzard
**Attribution:** Russian Foreign Intelligence Service (SVR)
**Active since:** At least 2008
**Sophistication:** Strategic / Nation-state
**Resource level:** Government
**Primary motivation:** Organizational gain (intelligence collection / cyber-espionage)

### Typical Targets

**Government:**
- Ministries of Foreign Affairs
- Defense departments
- Intelligence services
- Regulatory authorities

**Political and diplomatic organizations:**
- Political parties
- Diplomatic missions and embassies
- Think tanks / analytical centers

**Technology & telecommunications:**
- Software providers
- Cloud service providers
- Telecommunications operators

**Energy and defense sector:**
- Energy companies
- Defense industrial base

### Known Capabilities
- Development of proprietary, custom malware
- Exploitation of zero-day vulnerabilities
- Operation of complex, segmented C2 infrastructure
- Long-term, low-and-slow operational tradecraft optimized for stealth over speed

### Previous Notable Attacks
- Compromise of the U.S. Democratic National Committee (DNC), 2015–2016
- Exploitation campaigns against Microsoft Exchange infrastructure

---

## Technical Analysis

### SUNBURST Backdoor

**Aliases:** Solorigate (Microsoft's name for the broader campaign)

**File details:**
- **Filename:** `SolarWinds.Orion.Core.BusinessLayer.dll`
- **File type:** .NET DLL
- **Distribution method:** Trojanized, digitally-signed software update
- **Version affected:** Orion Platform 2019.4 HF5 through 2020.2.1

**Known file hashes (SHA-256) — vary by trojanized Orion build:**
```
32519b85c0b422e4656de6e6c41878e95fd95026267daab4215ee59c107d6c77
b91ce2fa41029f6955bff8f549bae1f45657817a5c55b0b1d9ff9da56c171d62
ce77d116a074dab7a22a0fd4f2c1ab475f16eec42e1ded3c0b0aa8211fe858d
eb17e13708945e264f62f3b0cdaa93b44a398c2f8953ce09feaafd041717ae23
e6c190e1ac4666402c5ff1714e0e65b1e6df1b1914b1a18c1f36a8205ca62a8a
```
> ⚠️ Note: hash lengths and exact values should be independently verified against your threat intel feed / VirusTotal before use in blocking rules — hashes differ per Orion build and some collated lists in circulation contain transcription errors.

**Capabilities:**
- System reconnaissance: hostname, username, network configuration, domain information
- Remote command execution: read/write/delete files, restart the system, kill processes — tasked by the operator via C2
- Masquerading as legitimate traffic: mimicked the Orion Improvement Program (OIP) protocol so its network requests blended in with normal SolarWinds telemetry
- Defense-aware operation: maintained lists of antivirus and forensic-tool process names to avoid detection, and stored its operational state inside legitimate SolarWinds plugin configuration files
- Modular extensibility: capable of downloading and executing additional malicious modules after initial activation

**Evasion techniques:**
- **Process-name verification** — only executes when loaded by `SolarWinds.BusinessLayerHost.exe`
- **Dormancy period** — waits 12–14 days after installation before any C2 activity, to defeat automated sandbox analysis
- **Domain verification** — refuses to run if it detects it is inside a SolarWinds internal domain
- **Internet connectivity check** — attempts a connection to `api.solarwinds.com` before proceeding
- **Security-tool blocking** — checks a list of ~137 hashed process names associated with AV/EDR/forensic tools (e.g., CrowdStrike, Carbon Black, Microsoft Defender) and halts if any are found running
- **Code obfuscation** — strings hashed via FNV-1a (+XOR) and Base64-encoded to defeat YARA/string-based detection
- **Traffic masking** — network requests disguised as the legitimate Orion Improvement Program protocol
- **DGA-based C2** — command-and-control subdomains generated dynamically via a DNS-based domain generation algorithm
- **Killswitch** — could be permanently disabled remotely via a specific DNS response
- **Data hiding** — persisted its operational state inside legitimate SolarWinds configuration files rather than creating new artifacts
- **Single-instance guarantee** — used a named pipe to prevent multiple concurrent executions

**Command and control (C2):**
- **Primary C2 domain:** `avsvmcloud[.]com`
- **Observed C2 subdomains:**
  - `6a57jk2ba1d9keg15cbg.appsync-api.eu-west-1.avsvmcloud[.]com`
  - `7dbsr3nvvknslf8g14f.appsync-api.us-west-2.avsvmcloud[.]com`
  - `sdf9jksd8f7h32.appsync-api.sa-east-1.avsvmcloud[.]com`
- **Protocol:** HTTPS
- **Characteristics:** dynamic User-Agent strings; dual operating modes; DNS used as an out-of-band command channel; remote killswitch; hidden on-disk state storage

---

## Attack Chain (Cyber Kill Chain Mapping)

### Phase 1 — Initial Access

- Compromise of the SolarWinds Orion build environment, most likely via stolen or weak credentials used against VPN/remote-desktop access, or an initial phishing foothold against a SolarWinds employee (exact initial vector never publicly confirmed by SolarWinds/Mandiant)
- MITRE: **T1195.002 – Compromise Software Supply Chain**

### Phase 2 — Execution: Activation & Dormancy

- The trojanized `SolarWinds.Orion.Core.BusinessLayer.dll` was legitimately loaded by `SolarWinds.BusinessLayerHost.exe`
- On first load, SUNBURST checked the file's creation timestamp; if younger than 12–14 days, it exited immediately — specifically to defeat automated post-build analysis systems

### Phase 3 — Environment Verification

- Confirmed it was running under the expected parent process (`SolarWinds.BusinessLayerHost.exe`)
- Verified it was **not** on a SolarWinds-internal domain (to avoid detonating during SolarWinds' own testing)
- Verified outbound internet access via a connection attempt to `api.solarwinds.com`
- Enumerated running security tools and antivirus products before proceeding

### Phase 4 — Persistence

- No new services, scheduled tasks, or standalone processes were created — the attackers relied entirely on the legitimate SolarWinds process lifecycle for persistence
- Because the DLL is part of signed SolarWinds software, it loads automatically on every system start with no additional footprint
- Backdoor state was tracked via the `ReportWatcherRetry` key inside the legitimate config file `SolarWinds.Orion.Core.BusinessLayer.dll.config`:
  - `4` (New) — first run after installation
  - `5` (Append) — normal/active operation
  - `3` (Truncate) — immediate stop (killswitch triggered)

### Phase 5 — Defense Evasion (Detailed)

- **Timing/process gating** — as above (12–14 day dormancy, parent-process check)
- **String/code obfuscation** — process and service names referenced only via FNV-1a+XOR hashes rather than plaintext, plus Base64 encoding, to defeat static string-matching detection
- **Security-tool suppression** — checked against ~137 known hashes of AV/EDR/forensic-tool processes (e.g., Wireshark, Process Hacker, VirtualBox); halted execution if any were detected
- **Security-service disabling** — where no blocking process was found, attempted to disable relevant security services and blocked ~17 known security drivers
- **Traffic and artifact masking** — network requests disguised as OIP telemetry; state changes hidden inside legitimate config files
- **Killswitch** — attackers could send a specific DNS response to permanently disable the backdoor on a chosen host (this mechanism was later used defensively by Microsoft/FireEye/GoDaddy to neutralize live implants after disclosure)

### Phase 6 — Discovery

1. System information gathering (hostname, OS, domain membership)
2. Network configuration collection (IP, MAC address, DHCP settings)
3. Enumeration of running processes and installed services

### Phase 7 — Lateral Movement

- **TEARDROP** and **RAINDROP** were used as second-stage, memory-only loaders to deploy **Cobalt Strike Beacon** on selected high-value hosts
- Cobalt Strike was used to:
  1. Run reconnaissance commands to map the internal network
  2. Harvest and use credentials to move laterally via WMI, WinRM, or RDP
  3. Use a distinct set of credentials for each lateral movement step, to avoid pattern-based detection
- **Operational security before "noisy" actions:**
  - Disabled event logging via `AUDITPOL` and created temporary firewall rules to reduce outbound telemetry before brute-force/scanning activity, then reverted these changes afterward to remove evidence
  - Used advanced Active Directory / federation attacks — including forging a rogue AD FS token-signing setup and spoofing SAML tokens ("Golden SAML") — to pivot into cloud resources (Microsoft 365 / Azure AD) while bypassing multi-factor authentication

### Phase 8 — Collection Targets

| Target | Collection method |
|---|---|
| Email | Accounts with access to Exchange / Microsoft 365, harvested directly via Graph API |
| Authentication data | Extraction of password hashes, theft of AD FS token-signing certificate, `ntds.dit` dumping |
| Files & documents | Bulk collection and archiving of configuration/sensitive data using built-in administrative tools |

### Phase 9 — Exfiltration

- Standard SUNBURST C2 traffic (DNS + HTTPS) was used for command delivery and low-volume data exfiltration, disguised as legitimate Orion Improvement Program telemetry to DGA-generated subdomains of `avsvmcloud[.]com`
- For higher-value cloud data, attackers used the **"Golden SAML"** technique: forged SAML tokens were used to mint legitimate OAuth tokens for the Microsoft Graph API, allowing bulk, API-driven exfiltration of mailbox contents and tenant user data without triggering typical authentication alerts
- Confirmed and suspected victim organizations include multiple U.S. federal agencies and private-sector companies such as Cisco, Chevron, Microsoft, FireEye, and the U.S. Army, among others

---

## MITRE ATT&CK Techniques

### Initial Access
| Technique | Description | Score | Severity |
|---|---|:---:|:---:|
| **T1195.002** – Compromise Software Supply Chain | Backdoor inserted into the Orion build; signed and distributed to ~18,000 customers | 100 | Critical |

### Execution
| Technique | Description | Score | Severity |
|---|---|:---:|:---:|
| **T1059.001** – PowerShell | Used for follow-on commands; hard to detect since SolarWinds processes acted as the parent | 75 | High |
| **T1059.003** – Windows Command Shell | Same rationale as above, via `cmd.exe` | 70 | High |

### Persistence / Privilege Escalation
| Technique | Description | Score | Severity |
|---|---|:---:|:---:|
| **T1543.003** – Windows Service | TEARDROP's loader executed its payload in memory via a service | 100 | Critical |
| **T1574.002** – DLL Side-Loading | Malicious DLL loaded by a trusted, legitimately-signed process | 100 | Critical |

### Defense Evasion
| Technique | Description | Score | Severity |
|---|---|:---:|:---:|
| **T1562.001** – Impair Defenses: Disable or Modify Tools | Disabled targeted antivirus/EDR drivers and services | 90 | Critical |
| **T1036.005** – Masquerading: Match Legitimate Name or Location | Malicious code embedded in a legitimately signed SolarWinds binary | 100 | Critical |
| **T1070.004** – Indicator Removal: File Deletion | SUNSPOT deleted its own temporary build-injection artifact (`InventoryManager.bk`) after use | 80 | High |
| **T1497.003** – Time-Based Evasion | RAINDROP performed a delay/computation task before activating, to defeat sandbox timeouts | 65 | Medium |
| **T1574.002** – DLL Side-Loading | (see above — also classified under Defense Evasion) | 100 | Critical |
| **T1027** – Obfuscated Files or Information | FNV-1a string hashing, XOR, and Base64 encoding throughout | 85 | High |

### Discovery
| Technique | Description | Score | Severity |
|---|---|:---:|:---:|
| **T1033** – System Owner/User Discovery | — | 50 | Medium |
| **T1007** – System Service Discovery | — | 50 | Medium |
| **T1082** – System Information Discovery | — | 60 | Medium |
| **T1016** – System Network Configuration Discovery | — | 50 | Medium |
| **T1497.003** – Time-Based Evasion | (also appears under Defense Evasion) | 65 | Medium |
| **T1057** – Process Discovery | — | 60 | Medium |

### Collection
| Technique | Description | Score | Severity |
|---|---|:---:|:---:|
| **T1114** – Email Collection | Parent technique; see sub-techniques used via Graph API | — | — |
| **T1005** – Data from Local System | — | 90 | Critical |
| **T1074.001** – Local Data Staging | Preparation for exfiltration | 60 | Medium |
| **T1039** – Data from Network Shared Drive | — | 90 | Critical |

### Command and Control
| Technique | Description | Score | Severity |
|---|---|:---:|:---:|
| **T1071.001** – Web Protocols | Traffic disguised as the legitimate OIP protocol | 80 | High |
| **T1568.002** – Domain Generation Algorithms | DGA-generated subdomains of `avsvmcloud[.]com` | 85 | High |
| **T1573.002** – Asymmetric Cryptography | HTTPS to a C2 host resolved via DNS CNAME; commands hidden in GUID strings inside XML responses | 85 | High |

### Lateral Movement
| Technique | Description | Score | Severity |
|---|---|:---:|:---:|
| **T1021.002** – SMB/Windows Admin Shares | — | 90 | Critical |
| **T1021.001** – Remote Desktop Protocol | — | 90 | Critical |

### Exfiltration
| Technique | Description | Score | Severity |
|---|---|:---:|:---:|
| **T1567.002** – Exfiltration to Cloud Storage | Data staged/uploaded via OneDrive and Dropbox APIs | 95 | Critical |
| **T1041** – Exfiltration Over C2 Channel | Data sent via the same DGA-subdomain HTTPS channel as C2 commands | 90 | Critical |

*A machine-readable ATT&CK Navigator layer for this campaign can be attached separately as `SolarWinds-Attack.json`.*

### Summary Statistics

| Tactic | Techniques | Average Score |
|---|:---:|:---:|
| Initial Access | 1 | 100 |
| Execution | 2 | 72.5 |
| Persistence | 2 | 100 |
| Privilege Escalation | 2 | 100 |
| Defense Evasion | 6 | 86.7 |
| Discovery | 6 | 55.8 |
| Collection | 4 | 80 |
| Command and Control | 3 | 83.3 |
| Lateral Movement | 2 | 90 |
| Exfiltration | 2 | 92.5 |

---

## Indicators of Compromise (IOCs)

### File Hashes (SHA-256)

**SUNBURST** (trojanized `SolarWinds.Orion.Core.BusinessLayer.dll`):
```
32519b85c0b422e4656de6e6c41878e95fd95026267daab4215ee59c107d6c77
ce77d116a074dab7a22a0fd4f2c1ab475f16eec42e1ded3c0b0aa8211fe858d
```

**"Buddy Drop" hotfix variants:**
```
019085a76ba7126fff22770d71bd901c325fc68ac55aa743327984e89f4b013
ac1b2b89e60707a20e9eb1ca480bc3410ead40643b386d624c5d21b47c02917
c09040d35630d75dfef0f804f320f8b3d16a481071076918e9b236a321c1ea7
dab758bf98d9b36fa057a66cd0284737abf89857b73ca89280267ee7caf62f3
eb6fab5a2964c5817fb239a7a5079cabca0a00464fb3e07155f28b0a57a2c0e
```

**TEARDROP** (memory-only dropper, second stage):
```
b820e8a2057112d0ed73bd7995201dbed79a79e8598b0999cb32bee36ca0ba3
1817a0af959df4fcfa2fa17c2c68362534eff35a76e6dd5d3bb4ed09a8ba7962
```

**SUPERNOVA** (webshell):
```
c15abaf51e78ca56c0376522d699c978217bf041a3bd3c71d09193efa5717c6
```

**RAINDROP** (Cobalt Strike loader):
```
c8b7a2e5f4a4b937bacb0e1af1abd4b0da77a663a3d1d29c5866c6a4e6a5d0f
```

> ⚠️ Recommend re-validating all hashes above against a current threat intel feed before use in production detection rules; some public hash lists for this campaign contain minor transcription inconsistencies (extra/missing characters). SUPERNOVA and RAINDROP are **not currently modeled in the OpenCTI bundle** built earlier in this engagement — add them as separate Malware objects if you want full IOC coverage in the platform.

### Network IOCs

**C2 domains:**
```
avsvmcloud[.]com
digitalcollege[.]org
freescanonline[.]com
deftsecurity[.]com
thedoccloud[.]com
websitetheme[.]com
highdatabase[.]com
incomeupdate[.]com
zupertech[.]com
databasegalore[.]com
panhardware[.]com
virtualdataserver[.]com
dependnew[.]com
```

**IP addresses:**
```
13.59.205.66
54.193.127.66
34.203.203.23
139.99.115.204
5.252.177.25
5.252.177.21
204.188.205.176
51.89.125.18
167.114.213.199
```

### Registry Keys
```
HKEY_LOCAL_MACHINE\SOFTWARE\SolarWinds\Orion\ReportWatcher
HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SvcHost
HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\<random_service_name>
```

### File Paths
```
C:\Program Files (x86)\SolarWinds\Orion\SolarWinds.Orion.Core.BusinessLayer.dll
C:\Windows\System32\<random>.jpg
C:\Windows\SysWOW64\NetSetupSvc.dll
%WINDIR%\inf\<random>.pnf
C:\inetpub\wwwroot\aspnet_client\system_web\<version>\...ashx
```

---

## Detection Strategies

### Network-Based Detection

1. **Monitor for suspicious C2 domains**
   - Track resolution of subdomains under `avsvmcloud[.]com` and the other domains listed above
   - SUNBURST's DGA encodes the victim's hostname (Base32 + XOR); flag high-entropy subdomains of 20+ characters preceding a known TLD
   - Flag connections to cloud-service-style domains (avsvmcloud, appsync-api, etc.) originating from non-browser processes

2. **Analyze DNS queries**
   - Watch for CNAME/A record resolutions to known sinkhole/killswitch IP ranges (e.g., `20.140.0.0/15`, reserved by Microsoft to neutralize SUNBURST)
   - Monitor for abnormal query intervals — SUNBURST had a 12–14 day dormancy before its first C2 query
   - Alert on DNS queries from any host with the SolarWinds Orion Server role to an external domain not seen in baseline

3. **Inspect HTTPS traffic**
   - Flag HTTPS connections from `SolarWinds.BusinessLayerHost.exe` / `SolarWinds.BusinessLayerHostx64.exe` to external IPs not on the SolarWinds API allowlist
   - Track JA3/JA3S TLS client fingerprints to detect a non-standard TLS stack embedded inside a legitimate process
   - Look for low-and-slow exfiltration: small, periodic POST/GET requests disguised as OIP telemetry with intervals that don't match the real OIP schedule

### Host-Based Detection

1. **Monitor SolarWinds processes**
   - Alert on any child process spawned by `SolarWinds.BusinessLayerHost.exe` — legitimately, it should never spawn `cmd.exe`, `powershell.exe`, `wscript.exe`, or `rundll32.exe`
   - Track process creation from `%TEMP%` or `%WINDIR%\SysWOW64` followed by subsequent network activity

2. **File integrity monitoring (FIM)**
   - Hash-check `SolarWinds.Orion.Core.BusinessLayer.dll` against a known-good baseline / VirusTotal
   - Verify digital signatures on all DLLs under `C:\Program Files (x86)\SolarWinds\Orion\` — note that SUNBURST carried a *valid* SolarWinds signature, so signature checks alone are insufficient; hash validation is required
   - Watch for new `.jpg` files appearing in system directories alongside new service creation (TEARDROP indicator)

3. **Registry monitoring**
   - Alert on changes to `HKLM\SOFTWARE\SolarWinds\Orion\ReportWatcher`
   - Monitor for new service entries under `HKLM\SYSTEM\CurrentControlSet\Services\` not present in baseline (TEARDROP registers as a service)
   - Track changes to `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SvcHost`

### Log Analysis

1. **Windows Event Logs**
   - **Event ID 7045** (New Service Installed) — especially with an ImagePath pointing to non-standard or temp directories
   - **Event ID 4688** (Process Creation) — `rundll32.exe`, `powershell.exe`, `cmd.exe` with `SolarWinds.BusinessLayerHost.exe` as parent
   - **Event ID 4624/4625** (Logon Events) — abnormal service/admin account logons outside normal working hours
   - **Event ID 4672** (Special Privileges Assigned) — privilege escalation following Orion server compromise
   - **AD FS / SAML logs** — signs of "Golden SAML" (forged SAML tokens using a stolen AD FS token-signing certificate)

2. **Firewall / proxy logs**
   - Match against the C2 domain/IP IOC list above
   - Abnormally low outbound traffic volume with high periodicity (low-and-slow C2 pattern)
   - Outbound connections from Orion servers that had never previously initiated external connections

3. **Sysmon (recommended configuration)**
   - Event IDs 1 (Process Create), 3 (Network Connect), 7 (Image/DLL Load), 11 (File Create), 13 (Registry Modify) — filtered on SolarWinds processes

---

## Mitigation and Remediation

### Immediate Actions

1. **Isolate affected systems**
   - Disconnect hosts running vulnerable Orion versions (2019.4 HF5 – 2020.2.1) from the network
   - Fully isolate the host rather than just stopping the service — the backdoor may retain persistence through other means

2. **Reset credentials**
   - Rotate all credentials accessible from the Orion server, including service and delegated accounts
   - Enforce MFA on all administrative and remote-access accounts
   - Rotate the AD FS token-signing certificate if Golden SAML abuse is suspected

3. **Apply patches**
   - Update Orion to version 2020.2.1 HF2 or later
   - Independently verify the integrity of all binaries post-update rather than trusting the automatic patch alone

### Long-Term Recommendations

1. **Supply chain security**
   - Verify software update integrity through independent channels (hash pinning, signature plus build-source verification)
   - Implement Software Composition Analysis (SCA) and a Software Bill of Materials (SBOM) for critical software
   - Segment vendor build infrastructure from production environments

2. **Enhanced monitoring**
   - Deploy EDR on all endpoints, including infrastructure management servers (Orion, SCCM, etc.)
   - Implement Network Traffic Analysis (NTA) baselining for "trusted" management systems
   - Enforce least privilege for management-software service accounts (Orion should never run with Domain Admin rights)

3. **Proactive threat hunting**
   - Regularly hunt for the IOCs/TTPs in this report across historical logs (retrospective hunting)
   - Hunt for anomalous SAML/AD FS usage independent of known IOC matches
   - Conduct periodic pentests / red team exercises targeting supply-chain scenarios

---

## Appendix A — Linked OpenCTI Entities

This report corresponds to the following objects already modeled in OpenCTI (see Diamond Model view on the SUNBURST malware card):

- **Threat Actor:** APT29 *(aliases: Cozy Bear, Nobelium, UNC2452, The Dukes, Midnight Blizzard, tracked in OpenCTI as Threat Actor Group)*
- **Malware:** SUNBURST *(alias: Solorigate)*, TEARDROP
- **Tool:** Cobalt Strike
- **Attack Pattern:** T1027 – Obfuscated Files or Information *(T1195.002 also linked — see Capabilities panel)*
- **Infrastructure:** SUNBURST C2 Infrastructure
- **Indicators:** SHA-256 hash of the trojanized DLL, `avsvmcloud[.]com`, `13.59.205.66`
- **Targeted:** United States (country), Government / Technology (sectors), SolarWinds (organization)

Not yet modeled in OpenCTI and recommended for a follow-up import: SUPERNOVA (webshell), RAINDROP (loader), the additional C2 domains/IPs and registry/file-path IOCs listed above, and the full MITRE ATT&CK technique set beyond T1027/T1195.002.
