---
title: "Documentation & Reporting"
description: "CPTS field notes for HTB Academy module 27, Documentation & Reporting: condensed concepts, exact commands and a cheat sheet."
---

## Overview
Soft-skill module on notetaking, evidence organization, and report writing: the deliverable the client is actually paying for. Covers: why documentation matters (3 real-world cautionary scenarios), notetaking structure and tools (Obsidian), Tmux logging, evidence/screenshot handling and redaction, folder structure for an engagement, the different types of reports/assessments, the components of a penetration test report (attack chain, executive summary, findings, appendices), how to write a single finding well, and practical reporting tips (MS Word tricks, QA process, client communication). No exploitation techniques here; this is the module that turns technical work into a usable, defensible client deliverable.

## Key Concepts
- A penetration test report is a **snapshot in time**: always state the testing window and disclaim that findings outside it aren't captured.
- Good documentation protects the tester: logs/notes are the evidence that proves what was (and wasn't) done when a client blames testing for an outage or asks "did you test X on day Y?"
- No universal notetaking structure exists: adapt the suggested categories (Attack Path, Credentials, Findings, Activity Log, Payload Log, Scoping Info, etc.) to the engagement and your own workflow.
- Tmux logging + the tmux-logging plugin captures every typed command/output automatically: set `history-limit 50000` to avoid losing scrollback for retroactive logging.
- Evidence must be **defensible**: a screenshot alone (e.g., a basic-auth login prompt) doesn't prove cleartext transmission: pair it with a packet capture showing the actual cleartext request.
- Redact with **solid black shapes burned into the image**, never pixelation/blurring (reversible via tools like Unredacter) and never HTML/CSS text-over-text tricks.
- The Executive Summary is written for a **non-technical** reader: no acronyms, no vendor names, specific numbers not vague words ("several"), describe impact in terms of what data/access was obtained, not technical jargon like "Domain Admin."
- Every finding needs: description, impact, affected systems, recommendation, references, and reproduction steps/evidence: optionally CVE/CVSS/OWASP IDs.
- Remediation recommendations should be **specific and actionable** (exact registry keys/values to change), not generic ("harden your registry").
- Report QA (ideally 2 independent reviewers) and a Draft -> client review -> Final workflow are standard; some auditors only accept a "Final" labeled report.
- Client communication cadence: start notification, stop notification (daily), immediate out-of-band notification for critical/RCE findings, and a final report review meeting.

## Tools & Commands
### Tmux logging setup

```
git clone https://github.com/tmux-plugins/tpm ~/.tmux/plugins/tpm
touch ~/.tmux.conf
# ~/.tmux.conf contents:
#   set -g @plugin 'tmux-plugins/tpm'
#   set -g @plugin 'tmux-plugins/tmux-sensible'
#   set -g @plugin 'tmux-plugins/tmux-logging'
#   set -g history-limit 50000
#   run '~/.tmux/plugins/tpm/tpm'
tmux source ~/.tmux.conf
tmux new -s setup
# Install plugins:        prefix + Shift+I
# Start/stop logging:     prefix + Shift+P
# Retroactive save:       prefix + Alt+Shift+P
# Screen capture (pane):  prefix + Alt+P
# Split vertical/horiz:   prefix + Shift+% / Shift+"
# Switch panes:           prefix + O
# Clear pane history:     prefix + Alt+C
```

### Suggested engagement folder structure

```
mkdir -p ACME-IPT/{Admin,Deliverables,Evidence/{Findings,Scans/{Vuln,Service,Web,'AD Enumeration'},Notes,OSINT,Wireless,'Logging output','Misc Files'},Retest}
tree ACME-IPT/
```

### Sample attack-chain commands referenced in the report walkthrough

```
sudo responder -I eth0 -wrfv
hashcat -m 5600 bsmith_hash /usr/share/wordlists/rockyou.txt
GetUserSPNs.py INLANEFREIGHT.LOCAL/bsmith -dc-ip <dc-ip> -request-user mssqlsvc
hashcat -m 13100 mssqlsvc_tgs /usr/share/wordlists/rockyou.txt
sudo bloodhound-python -u 'bsmith' -p '<pass>' -d inlanefreight.local -ns <dc-ip> -c All
crackmapexec smb <ip> -u mssqlsvc -p <pass> --lsa
Rubeus.exe triage
Rubeus.exe dump /luid:<luid> /service:krbtgt
Rubeus.exe ptt /ticket:<b64ticket>
mimikatz # lsadump::dcsync /user:<domain>\administrator
secretsdump.py <domain>/<user>@<dc-ip> -hashes <lm>:<nt> -just-dc-ntlm
```

## Enumeration
Not applicable (no technical enumeration content): this module's "enumeration" is organizational: gathering notes, logs, and evidence systematically during an assessment so nothing has to be redone later.

## Exploitation / Technique Walkthrough

### The Notetaking/Folder Structure
Recommended Markdown categories (Obsidian works well since folders + notes combine): Attack Path, Credentials, Findings (subfolder per finding), Vulnerability Scan Research, Service Enumeration Research, Web Application Research, AD Enumeration Research, OSINT, Administrative Information (contacts/RoE/to-do), Scoping Information, Activity Log, Payload Log. Folder structure: Admin / Deliverables / Evidence (Findings, Scans [Vuln/Service/Web/AD Enumeration], Notes, OSINT, Wireless, Logging output, Misc Files) / Retest.

### Evidence & Redaction
Prefer terminal/text output over screenshots where possible (easier to redact/highlight, copy-pasteable for the client to reproduce). Only credentials/PII typically need redaction from terminal output: truncate hashes to first/last 3-4 chars, use `<REDACTED>` placeholders for cleartext. Never alter command output except to shorten with `<SNIP>` or to remove profanity/crude cracked passwords (the two acceptable exceptions to "never alter evidence"). Track payloads (path, hash, host, cleanup status) and any account creation/system modification (host, timestamp, description, location, credentials) in a payload log / activity log for accountability. Never collect or exfiltrate actual sensitive PII; screenshot the directory listing of a sensitive file share rather than opening files.

### The Sample Attack Chain (INLANEFREIGHT.LOCAL Internal Pentest)
Demonstrates how to narrate a multi-step compromise for a report: Responder captures an NTLMv2 hash for user `bsmith` -> cracked offline with Hashcat -> BloodHound.py enumeration reveals SPN accounts -> targeted Kerberoasting (`GetUserSPNs.py -request-user`) against `mssqlsvc` (local admin on SQL01) -> hash cracked -> CrackMapExec `--lsa` dumps `srvadmin` autologon creds from SQL01's registry (srvadmin is local admin domain-wide) -> RDP to MS01 where `pramirez` (Tier I Server Admins, has DCSync rights) is logged in -> Rubeus extracts/imports `pramirez`'s TGT (pass-the-ticket) -> Mimikatz `lsadump::dcsync` against Administrator -> full domain compromise, confirmed via CrackMapExec pass-the-hash and NTDS dump via secretsdump.

### Writing the Executive Summary
Target reader: the budget holder, zero technical background, short attention span. **Do**: use specific numbers, keep it to 1.5-2 pages, describe what data/access was reached in plain terms, describe the general process failure behind each finding category, optionally estimate remediation effort. **Don't**: name/recommend specific vendors, use acronyms, dwell on low-impact findings, use obscure vocabulary, or reference technical report sections. Map findings to themes (e.g., eight findings -> "immature configuration management process") rather than listing them flatly. Word choice matters: "review configuration management processes" instead of "begin documenting" (which implies they've done nothing, risking insult).

### Report Structure (full anatomy)
1. **Executive Summary** (see above).
2. **Summary of Recommendations**: short/medium/long-term, each tied back to a specific finding; long-term items can be catch-all best-practice recommendations.
3. **Findings** (see below).
4. **Static appendices**: Scope, Methodology, Severity Ratings (criteria if not pure CVSS), Biographies (esp. for PCI-driven assessments).
5. **Dynamic appendices**: Exploitation Attempts/Payloads, Compromised Credentials, Configuration Changes made in the environment, Additional Affected Scope tables, Information Gathering/OSINT data (external assessments), Domain Password Analysis (via DPAT after cracking NTDS hashes, crack stats, top passwords, privileged-account cracks).
6. Report type affects which sections apply: External-only reports skip attack chain/compromised creds/config changes appendices and lean on OSINT/info-gathering; WASA reports focus on Exec Summary + Findings and emphasize OWASP Top 10; red team/social engineering reports are more narrative.

### Writing a Finding
Required elements: description + affected platform, impact if unresolved, affected systems, recommendation, references, reproduction steps/evidence. Optional: CVE, OWASP/MITRE ID, CVSS score, exploitation ease/probability. Reproduction best practice: one step per figure, narrate between figures (don't rely on captions alone), show full exploit/module config before showing it run, offer (don't re-demonstrate) alternative validation tools. Evidence must be defensible: prove the finding is actually on the client's host (show URL bar, `ipconfig`/`ifconfig` output) and prove the actual impact claimed (e.g., a packet capture for cleartext-transmission claims, not just a login-prompt screenshot). Good remediation example: cite the exact registry hive/value to change plus a caution about testing changes first, rather than "harden your registry." Pick vendor-agnostic, thorough, ad-free references; write your own blog content where possible instead of sending clients to competitors.

### Reporting Tips & Client Communication
Build the report as you go (don't leave it to the end). Maintain blank templates per assessment type (never reuse/edit a prior client's report, risk of leftover client-identifying data). MS Word hygiene: use font/table **styles** (not direct formatting) for global consistency, built-in **Captions** (auto-renumbering), Table of Contents, bookmarks, a custom dictionary, language settings to skip spellcheck on code-styled text, and macros (.dotm templates) to auto-insert client name/dates/scope via popups. Useful hotkeys: F4 (repeat last action), Ctrl+A then F9 (update all fields/ToC), Shift+F5 (jump to last edit). Maintain a findings database/template library (free: Ghostwriter, Dradis, WriteHat, Security Risk Advisors VECTR; paid: AttackForge, PlexTrac, Rootshell Prism) to avoid rewriting the same content and to keep team-wide consistency. Redact tool output that could look unprofessional (e.g., CrackMapExec's `(Pwn3d!)` string) and check Hashcat-cracked passwords for crude language before including them. Client communication: send a start notification (tester name, scope, source IP, dates, contacts) at kickoff, a stop/daily summary notification, immediate out-of-band notice for critical/internet-facing RCE or similarly severe findings, and notify immediately on reaching Domain Admin/Enterprise Admin so the client isn't blindsided by alerts. QA: at least one independent reviewer (ideally two, technical accuracy + style/grammar); author should never be the only reviewer of their own report; use Track Changes; issue Draft first, let the client review/ask questions, then issue Final (some auditors require a "Final"-labeled document).

## Privilege Escalation Notes
Not applicable: this module is reporting/process, not technical exploitation.

## Cheat Sheet / Quick Reference
- Report disclaimer line: *"All testing activities were performed between [date] and [date]... this report represents a snapshot in time."*
- Suggested folder scaffold: `mkdir -p ENGAGEMENT/{Admin,Deliverables,Evidence/{Findings,Scans/{Vuln,Service,Web,'AD Enumeration'},Notes,OSINT,Wireless,'Logging output','Misc Files'},Retest}`
- Tmux logging: `prefix+Shift+I` install plugins, `prefix+Shift+P` start/stop log, `prefix+Alt+Shift+P` retroactive save, `prefix+Alt+P` pane screen capture; set `history-limit 50000`.
- Redaction: solid black shapes burned into the image file: never pixelate/blur, never rely on CSS/HTML hiding.
- Finding checklist: Description, Impact, Affected Systems, Recommendation, References, Reproduction Steps/Evidence (+ optional CVE/CVSS/OWASP).
- Executive Summary checklist: specific numbers, ≤2 pages, plain-language impact, no vendor names/acronyms/jargon, no references to technical sections.
- Report lifecycle: Draft -> client review/call -> Final; retest only previously reported findings within a defined time window for post-remediation reports.
- Free reporting tools: Ghostwriter, Dradis, WriteHat, VECTR. Paid: AttackForge, PlexTrac, Rootshell Prism.
- Client comms cadence: start notification -> daily stop notification -> immediate out-of-band for critical findings/DA -> report review meeting -> Final delivery.

## Related HTB Machines / Labs
- Module's own Documentation & Reporting Practice Lab (mock Inlanefreight internal pentest, 13 findings to enumerate/exploit/document, using the sample Obsidian notebook + WriteHat/report template).
- Sample Obsidian notebook + sample Internal Penetration Test report (Word/PDF, zip password `hackthebox`): downloadable from Resources.
- WriteHat (Black Lantern Security) findings-database/report-generation practice target.
- Recommended follow-on: Penetration Testing Process module, then Attacking Enterprise Networks (capstone): practice full reporting there too.

## Gotchas & Lessons Learned
- Detailed documentation is what protects the tester when a client wrongly blames testing for an outage or disputes scope: always keep raw scan/log output, not just notes.
- Never reuse a previous client's report as a template without starting from a blank one: risk of leaving another client's name/data in the document (looks amateur, breaches confidentiality).
- Pixelation/blurring redaction is NOT secure: can be reversed (e.g., with Unredacter); always use solid-shape redaction burned into the image.
- Don't alter command output to misrepresent results: the only acceptable edits are `<SNIP>` truncation and swapping out accidentally crude cracked-password/tool-output strings.
- Avoid cloud-based grammar tools (Grammarly, etc.) on confidential report drafts unless their data-retention behavior is confirmed safe: they may ship text to the cloud "to learn."
- Use Word for Windows, not Word for Mac, for report writing: Mac Word lacks the VB Editor (no macros) and mangles PDF export (trimmed margins, broken ToC hyperlinks).
- Post-remediation/retest scope should be time-boxed and limited strictly to originally reported findings/hosts: unbounded retesting risks scope creep and non-comparable results.
- An Attestation Report/Letter should omit specific technical details, credentials, or secrets: it's meant for third parties (vendors/customers), not internal remediation teams.
