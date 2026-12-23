---
title: "Penetration Testing Process"
description: "CPTS field notes for HTB Academy module 01, Penetration Testing Process: condensed concepts, exact commands and a cheat sheet."
---

## Overview
Foundational module for the whole CPTS path. Covers what a pentest is, the legal/contractual framework around it, and the end-to-end process (pre-engagement -> info gathering -> vuln assessment -> exploitation -> post-exploitation -> lateral movement -> PoC/reporting -> post-engagement). Exam-relevant for process/terminology questions and report-writing judgment calls, not commands.

## Key Concepts

### Pentest vs. related assessment types
- **Vulnerability Assessment**: automated tooling (Nessus, Qualys, OpenVAS) against known issues; no manual exploitation/adaptation.
- **Penetration Test**: automated + manual, tailored to the target, tries to find and often exploit **all** vulnerabilities.
- **Red Team**: scenario/goal-based (e.g. reach the CEO's inbox), not exhaustive; may include phishing/physical.
- **Purple Team**: combined with any of the above, works closely with defenders (blue team).

### Testing perspective
- **External pentest**: from the internet / anonymous perspective, against the perimeter.
- **Internal pentest**: from inside the corporate network (post-breach assumption or after external foothold); may require physical presence for air-gapped systems.

### Information disclosure levels
| Type | Info provided |
|---|---|
| Blackbox | Minimal: IPs/domains only |
| Greybox | Extended: URLs, hostnames, subnets, etc. |
| Whitebox | Maximum: configs, creds, source code |

### Evasiveness levels
- **Non-evasive**: go loud, maximize coverage/depth.
- **Hybrid-evasive**: start quiet, get progressively "louder" to see at what point the client's defenses detect you.
- **Evasive**: stay under the radar throughout (tests detection capability).

### Testing environment categories (what's in scope)
Network, Web App, Mobile, API, Thick Client, IoT, Cloud, Source Code, Physical Security, Employees (social engineering), Hosts, Server, Security Policies, Firewalls, IDS/IPS. These mix and match depending on engagement type.

### The Penetration Testing Process (stages)
1. **Pre-Engagement**: contracts, scoping, NDA, RoE.
2. **Information Gathering**: OSINT, infrastructure/service/host enumeration.
3. **Vulnerability Assessment**: analyze gathered info for known/exploitable weaknesses.
4. **Exploitation**: weaponize and execute against targets for initial access.
5. **Post-Exploitation**: persistence, local info gathering, pillaging, privesc, data exfil (careful re: PII/sensitive data handling).
6. **Lateral Movement**: pivoting/tunneling, repeat info-gathering/vuln-assessment/exploitation inside the network.
7. **Proof-of-Concept**: document/automate reproduction of the attack chain.
8. **Post-Engagement**: cleanup, reporting, report review meeting, deliverable acceptance, post-remediation testing, data retention/destruction.

Note: these stages are **iterative/circular**, not a strict linear checklist: you bounce between Info Gathering ⇄ Vuln Assessment ⇄ Exploitation ⇄ Post-Exploitation ⇄ Lateral Movement constantly as you learn more.

### Pre-Engagement details
- **NDA types**: Unilateral (one-way), Bilateral (both parties, most common for pentest work), Multilateral (3+ parties, e.g. shared/cooperative networks).
- **Who can authorize a test**: typically CEO/CTO/CISO/CSO/CRO/CIO, VP/Director of IT or InfoSec, Audit Manager: must confirm signatory authority before testing.
- **Key documents** (in creation order): NDA -> Scoping Questionnaire -> Scoping Document -> Pentest Proposal / Contract / **SoW** (Scope of Work) -> **RoE** (Rules of Engagement) -> Contractor's Agreement (physical assessments) -> Reports. All should be reviewed by a lawyer.
- **Scoping questionnaire** should capture: assessment type(s) wanted, # live hosts/IPs/CIDRs, # domains/subdomains, # wireless SSIDs, # web/mobile apps + auth roles, phishing target count/source, physical site count, red-team objective/exclusions, AD assessment needed?, anonymous vs. standard domain user start, NAC bypass needed?, info-disclosure level (black/grey/white box), evasiveness level.
- **Contract checklist items**: NDA, Goals, Scope, Penetration Testing Type, Methodologies (OSSTMM/OWASP/etc.), Testing Locations, Time Estimation, Third Parties (need their written consent too, e.g. cloud/hosting providers), Evasive Testing, Risks, Scope Limitations & Restrictions, Information Handling (HIPAA/PCI/etc.), Contact Information, Lines of Communication, Reporting, Payment Terms.
- **RoE (Rules of Engagement) checklist**: Introduction, Contractor, Penetration Testers, Contact Info, Purpose, Goals, Scope (IPs/domains/URLs/CIDRs), Lines of Communication, Time Estimation, Time of Day to Test, Pentest Type, Pentest Locations, Methodologies, Objectives/Flags, Evidence Handling, System Backups, Information Handling, Incident Handling & Reporting, Status Meetings, Reporting, Retesting, Disclaimers & Limitation of Liability, Permission to Test.
- **Contractor's Agreement checklist (physical assessments only)**: Introduction, Contractor, Purpose, Goal, Penetration Testers, Contact Info, Physical Addresses, Building Name, Floors, Room IDs, Physical Components, Timeline, Notarization, Permission to Test: this is effectively a "get out of jail free card" if security/employees catch you mid-physical-test and call the police.
- **Kick-off meeting**: happens after all docs are signed; explains the test to client POCs/technical staff. Usually no DoS testing. Critical externally-facing findings (unauth RCE, SQLi, major data disclosure) trigger a vulnerability notification report + pausing testing so the client can triage immediately: internal tests are usually only paused for system instability, evidence of a real breach/prior compromise, or illegal content found on a share.

### Information Gathering: 4 categories (all performed every engagement)
1. **OSINT**: public sources only (search engines, social media, GitHub leaks, job postings, Shodan, etc.); passive, no interaction with client infra.
2. **Infrastructure Enumeration**: map DNS, servers, cloud instances, firewalls/WAFs; internal vs. external perspective.
3. **Service Enumeration**: identify services + versions running on hosts.
4. **Host Enumeration**: OS, services, ports per host; internal host enum usually happens post-exploitation (local files, configs, etc.) and overlaps with **Pillaging**.

### Why there's no dedicated "Pillaging" module
HTB deliberately doesn't have one: pillaging (hunting local sensitive data after exploitation) is treated as an integral, recurring part of Information Gathering + Post-Exploitation, not a standalone stage. It's taught across many modules instead: Network Enumeration with Nmap, Getting Started, Password Attacks, Active Directory Enumeration & Attacks, Linux/Windows Privilege Escalation, Attacking Common Services/Applications/Enterprise Networks.

### Vulnerability Assessment: 4 types of analysis
| Type | Purpose |
|---|---|
| Descriptive | Characterizes the dataset (what do we have) |
| Diagnostic | Why/how did this happen (root cause) |
| Predictive | What's likely to work, based on past+current data |
| Prescriptive | What action to take to fix/exploit |

- Vuln research sources: CVEDetails, ExploitDB, Vulners, Packet Storm Security, NIST (NVD).
- Key reminder: **a real pentest is not a CTF**: speed is not the goal, thoroughness/quality is.
- Nmap tactical note: a slow/odd response on a non-standard port can be a clue (e.g. FTP found on TCP/2121 due to long connect delay); `--min-rtt-timeout` can help confirm slow-responding services.

### Exploitation: prioritizing attacks
Score by: **Probability of Success**, **Complexity** (effort/research needed), **Probability of Damage** (avoid DoS/crashes unless explicitly in scope). Example weighted scoring system shown in the module (points for each factor, pick the highest-scoring/least-risky vector). If unsure an exploit is safe, loop in the client before running it.

### Post-Exploitation: components
Evasive Testing, Information Gathering (redo from internal view), **Pillaging** (hunting creds/sensitive data: shares, scripts, configs, vaults, documents, email, includes network/service/interface/routing/DNS/ARP/share enumeration), **Persistence**, Vulnerability Assessment (internal), **Privilege Escalation** (root / Domain Admin / local admin / SYSTEM, also achievable by using harvested creds of a higher-privileged user, not just local exploits), **Data Exfiltration** (mind contractual rules on handling sensitive/PII data).

### Lateral Movement
Stages repeated per new host: **Pivoting/Tunneling** (route traffic through a compromised host to reach non-routable internal networks), Evasive Testing, Information Gathering, Vulnerability Assessment, (Privilege) Exploitation, Post-Exploitation. Mentions **Responder** (capture NTLMv2 hashes) + **Pass-the-Hash** as a common lateral movement technique.

### Proof-of-Concept (PoC)
Documents/scripts proving a vuln is real and reproducible. Prefer explaining the **underlying flaw** (e.g., weak password policy) over just the specific instance (one user's weak password): fixing the instance without fixing the root cause leaves the door open elsewhere. Include attack-chain walkthroughs for full compromises.

### Post-Engagement
- **Cleanup**: remove uploaded tools/scripts, revert config changes; document anything that *can't* be cleaned up (in report appendices) so client can correlate with their own alerts.
- **Report structure** should include: attack chain narrative, executive summary, detailed findings (risk rating, impact, remediation, references), reproduction steps, short/medium/long-term recommendations, appendices (scope, OSINT, cracked passwords, ports/services, compromised hosts/accounts, file transfers, AD analysis, supplementary scan data).
- **Report Review Meeting**: walk through findings with client, not a read-aloud of the whole doc.
- **Deliverable Acceptance**: DRAFT report -> client feedback -> FINAL report.
- **Post-Remediation Testing**: retest findings, issue before/after status table (Remediated / Not Remediated).
- **Role boundaries**: testers give remediation *advice*, never implement fixes/patches themselves (maintains independence/avoids conflict of interest).
- **Data Retention**: encrypt at rest, follow contract/RoE terms, wipe tester systems after close-out; PCI DSS guidance says retain evidence per local law / client request terms.

### Legal & Ethical
- Acting without signed, written authorization (NDA + SoW + RoE) is illegal: can be criminal, not just civil.
- Stay strictly within scope even if other juicy targets are visible; get it in writing if scope needs to expand.
- Key laws by region (exam trivia-level, know the *names*):
  - **USA**: CFAA (unauthorized access), DMCA (anti-circumvention), ECPA (interception of comms), HIPAA (health data), COPPA (children's data under 13).
  - **EU**: GDPR (personal data, fines up to 4% global revenue / €20M), NISD (critical infra/digital services), Cybercrime Convention (international cooperation), E-Privacy Directive.
  - **UK**: Computer Misuse Act 1990, Data Protection Act 2018, RIPA 2000, IPA 2016, Police and Justice Act 2006, Human Rights Act 1998.
  - **India**: Information Technology Act 2000 (criminalizes hacking/unauthorized access), Digital Personal Data Protection Act, Indian Evidence Act 1872 / Indian Penal Code 1860 (can apply to cybercrime cases).
  - **China**: Cyber Security Law (critical infrastructure/personal data), National Security Law, Anti-Terrorism Law, Measures for Security Assessment of Cross-border Data Transfer, State Council Regulation on Critical Information Infrastructure Security.
- Bug bounty programs (HackerOne, Bugcrowd) are a legal way to practice on real targets: mind each program's scope/rules (usually no automated scanning).
- **Precautionary measures checklist** (practical, exam-relevant): get written consent; stay strictly within the consented scope; avoid causing damage; never access/use/disclose personal data beyond what's needed; never intercept comms without consent; never test HIPAA-covered systems without proper authorization.

## Tools & Commands
```
(none - this module is process/methodology only, no hands-on tooling)
```

## Enumeration
Not applicable: covered conceptually here; hands-on technique in later modules (Nmap, Footprinting, Info Gathering - Web Edition, etc.).

## Exploitation / Technique Walkthrough
Not applicable: conceptual only.

## Privilege Escalation Notes
Not applicable: conceptual only (see Post-Exploitation section above for where privesc fits in the overall process).

## Cheat Sheet / Quick Reference
- Pentest stages: **Pre-Engagement -> Info Gathering -> Vuln Assessment -> Exploitation -> Post-Exploitation -> Lateral Movement -> PoC -> Post-Engagement** (iterative, not linear).
- Document order: NDA -> Scoping Questionnaire -> Scoping Doc -> SoW/Contract -> RoE -> Reports.
- Black/Grey/White box = info given. Evasive/Hybrid/Non-evasive = stealth required.
- Never patch/fix anything yourself as the tester: advice only.
- Report = Exec Summary + Findings (risk, impact, repro steps, remediation) + Appendices.

## Related HTB Machines / Labs
- Not applicable (theory module, no associated lab machines).

## Gotchas & Lessons Learned
- Don't treat CPTS exam like a CTF speedrun for process/report questions: the exam cares about doing things the "real pentest" way (documentation, not strying from scope, proper methodology).
- Remember the distinction between fixing a *symptom* (one bad password) vs. the *root cause* (weak password policy): this shows up in how findings should be written.
