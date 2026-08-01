# SolarWinds SUNBURST — Threat Intelligence Case Study

![Diamond Model — SUNBURST](docs/screenshots/screen_diamond_1.png)

A full threat-intelligence workup of the 2020 SolarWinds Orion supply chain attack (SUNBURST / Solorigate), attributed to **APT29 (Cozy Bear / Nobelium / Midnight Blizzard)**. Built as an end-to-end exercise: STIX 2.1 modeling for OpenCTI, a Diamond Model analysis, a full written threat report, and a MITRE ATT&CK Navigator heatmap.

> 🎓 Portfolio / learning project — data is sourced from public reporting on the campaign (FireEye/Mandiant, Microsoft, CISA, MITRE ATT&CK). Not affiliated with SolarWinds, Microsoft, or Mandiant.

---

## 📁 Repository Structure

```
.
├── stix/
│   └── solarwinds-bundle.json        # STIX 2.1 bundle (OpenCTI-ready) — Threat Actor, Malware,
│                                      # Tool, Attack Patterns, Indicators, Infrastructure, Report
├── report/
│   └── SolarWinds_SUNBURST_Threat_Report.md   # Full written threat intel report
├── mitre-navigator/
│   └── SolarWinds-Attack.json        # ATT&CK Navigator layer (30 technique/tactic mappings)
├── docs/
│   └── screenshots/                  # (add your OpenCTI Diamond Model screenshots here)
└── README.md
```

---

## 🧩 What's inside

### 1. STIX 2.1 Bundle (`stix/solarwinds-bundle.json`)
A complete, importable STIX bundle modeling the campaign as a graph:

- **Threat Actor:** APT29 (aliases: Cozy Bear, Nobelium, UNC2452, The Dukes, Midnight Blizzard)
- **Malware:** SUNBURST (alias: Solorigate), TEARDROP
- **Tool:** Cobalt Strike
- **Attack Patterns:** T1195.002 (Compromise Software Supply Chain), T1027 (Obfuscated Files or Information)
- **Infrastructure & Indicators:** C2 domain (`avsvmcloud[.]com`), C2 IP, SHA-256 hash of the trojanized DLL
- **Victimology:** SolarWinds (organization), Government / Technology (sectors), United States (country)

Designed and iteratively debugged against a live **OpenCTI** instance — including working around a custom Diamond Model widget's specific relationship-type/direction requirements (`uses` vs `related-to` vs `communicates-with`, and edge direction) to get every field (Aliases, Used By, Capabilities, Infrastructure, Victimology) populated correctly.

**Import:** OpenCTI → Data → Import → upload the bundle (STIX 2.1 import connector).

### 2. Threat Report (`report/SolarWinds_SUNBURST_Threat_Report.md`)
A full analyst-style report covering:
- Executive summary & attack timeline
- Threat actor profile (APT29)
- Technical analysis of the SUNBURST backdoor (evasion techniques, C2 characteristics)
- 9-phase attack chain (Initial Access → Exfiltration)
- Full MITRE ATT&CK technique table (30 techniques across 10 tactics)
- Indicators of Compromise (hashes, domains, IPs, registry keys, file paths)
- Detection strategies (network, host, log-based)
- Mitigation & remediation guidance

### 3. ATT&CK Navigator Layer (`mitre-navigator/SolarWinds-Attack.json`)
A ready-to-load heatmap layer for [MITRE ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/), scored 0–100 per technique to visualize severity across the kill chain.

![SolarWinds SUNBURST ATT&CK Heatmap](docs/screenshots/SolarWinds_SUNBURST_Attack.svg)

**Load it:** Navigator → *Open Existing Layer* → *Upload from local* → select `SolarWinds-Attack.json`.

---

## 🛠️ Tools & Standards Used

- **STIX 2.1** — threat intel data modeling
- **OpenCTI** — threat intel platform (Diamond Model, Knowledge graph)
- **MITRE ATT&CK Navigator** — technique heatmapping
- **Diamond Model of Intrusion Analysis** — Adversary / Capability / Infrastructure / Victim framework

---

## ⚠️ Disclaimer

This is a self-directed learning/portfolio project reconstructing public knowledge about the SolarWinds/SUNBURST campaign. IOC values (hashes, domains, IPs) should be independently re-verified against a live threat intel feed before any production use — some public lists for this campaign contain minor transcription inconsistencies, noted inline in the report.

## 📄 License

MIT — see [LICENSE](LICENSE). Feel free to fork and adapt for your own threat-intel portfolio.
