---
name: sector-intel-reference
doc_id: sector-intel-reference
capability_id: sector-intel-reference
category: reference
vuln_class: recon
impact_tier: 3
description: "Per-industry attack-surface baselines — protocols, ports, vendor/product tells, sector google-dorks, and severity-escalation rules for healthcare, finance, ICS/SCADA, IoT/SOHO, government, and maritime/aviation/automotive targets. Consulted on demand when triage detects a sector. Conditional enrichment, not a sweep."
sources:
  - "recon-skills (MIT) — redteam/offensive-osint/references/sector-notes.md"
  - recon-skills/meta/sector-recon-methodology
tags: [idor]
---

# Sector Intel Reference

> Sector intel is **additive** — most recon generalizes; these are the extra,
> vertical-specific surface elements worth flagging. Consult when triage reports a
> detected sector (`rag_search "<sector> sector baseline"`). Do not sweep these
> against unrelated targets.

---

## Healthcare

**Protocols / Ports**

| Protocol | Port | Notes |
|---|---|---|
| DICOM | 11112 (prod), 4242 (test) | Medical imaging; unauth access = PHI leak |
| HL7 v2 | 2575/TCP | Clinical messaging; often plaintext |
| HL7 FHIR | 443 (REST `/fhir/R4/<resource>`) | SMART-on-FHIR OAuth posture varies wildly |

**Vendor tells** (each has known CVE history):
- Epic (`*.epic.com` SaaS), Cerner/Oracle Health, Allscripts/Veradigm
- Athenahealth, NextGen, Meditech, eClinicalWorks
- PACS / RIS systems served via vendor-specific subdomains

**Google dorks:**
- `site:{domain} ("EHR" OR "PACS" OR "PHI" OR "HIPAA")`
- `intitle:"Epic Systems" "{target}"`
- `site:{domain} inurl:/fhir/R4`

**Severity escalation:**
- Any PHI exposure → CRITICAL (regulatory + reputational)
- HL7/DICOM endpoint open without auth → CRITICAL
- SMART-on-FHIR misconfigured scope → HIGH (token escalation to full patient record)

---

## Finance

**Protocols / Ports**

| Protocol | Port | Notes |
|---|---|---|
| FIX protocol | 9876 (common) | Electronic trading; cleartext |
| SWIFT Alliance Web Platform | 443 | External-facing = CRITICAL |
| Bloomberg VDI surfaces | 443 | Check `bloomberg.com`-related auth flows |

**Vendor/platform tells:**
- Trading: Fidessa, Charles River, Eze Software, Aladdin (BlackRock)
- Core banking middleware: Temenos T24, Finacle (Infosys), FIS, Jack Henry, Fiserv
- Each has published CVE history — match version strings from headers/JS

**Google dorks:**
- `site:{domain} ("PCI" OR "SOX" OR "GLBA" OR "MAS")`
- `intitle:"Temenos" "{target}"`
- `site:{domain} inurl:swift OR inurl:trading`

**Severity escalation:**
- Account/balance data exposure → CRITICAL
- SWIFT external-facing surface → CRITICAL
- Trade-execution API without auth → CRITICAL
- PCI-scope endpoint without TLS → HIGH

---

## ICS / SCADA / OT

> **RoE required — no active ICS/SCADA probing without explicit rules of engagement
> (RoE) coverage and operator coordination with the OT team.** Even passive scanning
> can disrupt legacy PLCs. Passive/OSINT techniques only unless OT team confirms safe
> test window.

**Protocols / Ports**

| Protocol | Port | Notes |
|---|---|---|
| Modbus | 502/TCP | Unauthenticated register read common |
| BACnet | 47808/UDP | Point-list enumeration without auth |
| Siemens S7 | 102/TCP (ISO-TSAP) | S7comm; known Shodan filters |
| DNP3 | 20000/TCP | SCADA serial-over-IP |
| EtherNet/IP | 44818/TCP | Rockwell/Allen-Bradley |
| Niagara Framework | 1911, 4911, 5011, 502 | Tridium; web UI often exposed |

**Vendor tells:**
- Honeywell EBI / Tridium Niagara
- GE Proficy / iFIX HMI
- Siemens WinCC, Schneider EcoStruxure

**OSINT sources:** Shodan (`port:502`, `tag:ics`), Censys, Onyphe

**Common findings:**
- Unauthenticated BACnet point-list read or Modbus register read
- Default credentials on HMI web panels
- Public-facing engineering workstations with RDP/VNC

**Detectability:** Medium-to-high — ICS networks have low background traffic and are often heavily monitored.

---

## IoT / Consumer / SOHO

**Protocols / Ports**

| Protocol | Port | Notes |
|---|---|---|
| MQTT | 1883/TCP (clear), 8883/TCP (TLS) | Topics often readable without auth |
| CoAP | 5683/UDP | Constrained device messaging |
| UPnP / SSDP | 1900/UDP | Discloses internal device map |

**Common router admin patterns:**
- `/cgi-bin/`, `/setup.cgi`, `/admin/index.html`
- Default credentials are the norm; check vendor defaults first

**Device vendor tells:**
- Camera DVRs/NVRs: Hikvision, Dahua, Axis (multiple CVEs each)
- Smart-home hubs: SmartThings, Hubitat, Home Assistant (exposed API = token leak)
- SOHO routers: Netgear, TP-Link, Asus — firmware admin interfaces

**Findings:**
- Unauthenticated MQTT broker → full topic dump
- Smart-home API leaking auth tokens via unauthenticated endpoint
- Factory-default admin credentials on management interfaces

---

## Government

**Scope discipline:** `.gov` and `.mil` domains require special engagement-scope sign-off before any active recon.

**Compliance posture:** FedRAMP / FISMA / DoD CMMC — generally above baseline hardening; expect WAF, MFA on portals.

**OSINT sources:**
- USAspending.gov — contract awards disclose vendors and system names
- SAM.gov / FBO.gov — procurement notices reveal software in use
- Adjacent-vendor pivot: vendor-of-record in public contracts → target vendor's shared infrastructure

**Common findings:**
- Vendor disclosed in public contract award → pivot to vendor's bug bounty or shared instance
- Legacy subdomains on `.gov` hosting outdated CMS (Drupal, WordPress)

**Severity:** Equal to or higher than commercial; political sensitivity amplifies reputational impact on top of technical severity.

---

## Maritime / Aviation / Automotive

**Maritime:**
- AIS (Automatic Identification System) — vessel positions publicly queryable via MarineTraffic, VesselFinder
- VSAT uplinks sometimes expose engine telemetry or ship management interfaces
- Common finding: unauthenticated NMEA/AIS feed on fleet-management backend

**Aviation:**
- ADS-B data publicly available (FlightAware, FlightRadar24)
- Operator/airline OPS data sometimes exposed via poorly scoped API endpoints
- Check airline-specific mobile-app backends for unauthenticated flight-ops data

**Automotive:**
- OEM telematics backends: Tesla, GM OnStar, Ford Connected Vehicle
- APIs typically authenticated, but mobile-app reverse engineering surfaces hidden endpoints
- Common finding: IDOR on vehicle ID (VIN) → cross-owner location/trip history

---

## Universal Caveat

Most external recon techniques apply to any sector. Sector-specific protocols add attack surface area; sector-specific compliance regimes (HIPAA, PCI-DSS, SOX, CMMC) increase severity classification. The OSINT methodology is the same — the targeted services differ.

**Confirm each sector tell before acting on it.** A port match is a hypothesis, not a confirmed exposure.

**Non-regulated SMB sectors** (landscaping, HVAC, roofing, auto repair, etc.) are covered in a companion reference (`sector-discovery-mass-recon`). They are NOT a mass-recon target list here and are explicitly low-priority in scope-constrained engagements.

---

## Non-Regulated SMB Sector Yield Reference (empirical, 600+ targets / 28 sectors)

Distinct from the regulated verticals above — this is the inverse signal: **non-regulated SMB sectors ranked by empirical WordPress/CORS/XMLRPC vulnerability rate.** Useful for triage when a target turns out to be an SMB site rather than an enterprise/regulated one. Full sector-selection methodology and batch-recon procedure lives in the dedicated sector-recon skill; this is the condensed baseline.

| Tier | Sectors | Vulnerability rate | Dominant pattern |
|------|---------|---------------------|-------------------|
| 1 — high yield | Law firms, landscaping, pool services, pest control, roofing, dental, gyms, real estate, HVAC/plumbing, property management, auto repair, photography | 15–25% | WordPress user enum (WP-01) + CORS credential reflection (P-02) |
| 2 — medium yield | Cleaning, moving, accounting/CPA, septic, window cleaning, car washes, bakeries, locksmiths, chimney sweeps, fire restoration, pet grooming | 5–14% | Source leaks, CORS wildcard |
| 3 — zero/low yield | Car dealerships, furniture retail, insurance, travel agencies, banks/credit unions, major healthcare, home-services SaaS platforms | 0–3% | N/A — enterprise WAF, regulated, or non-WordPress SaaS |

**Key pattern:** shared hosting + no WAF + self-managed WordPress is the epidemic; regulated sectors (GLBA banks, HIPAA healthcare) sit at Tier 3 regardless of size because compliance forces baseline hardening. Match a target's tier before deciding recon depth — Tier 3 targets rarely reward mass-recon time.
