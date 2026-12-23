---
title: "Information Gathering - Web Edition"
description: "CPTS field notes for HTB Academy module 05, Information Gathering - Web Edition: condensed concepts, exact commands and a cheat sheet."
---

## Overview
Web reconnaissance = systematically collecting information about a target website/web app before deeper analysis or exploitation; part of the "Information Gathering" phase of the Pentest Process. Four primary goals: **identify assets** (pages, subdomains, IPs, tech stack), **discover hidden info** (backups, configs, internal docs), **analyze the attack surface** (tech + config weaknesses), **gather intelligence** (personnel, emails, patterns for social engineering).

### Active vs Passive recon (exam-relevant distinction)
| | Interacts with target? | Risk of detection | Examples |
|---|---|---|---|
| **Active** | Yes, directly | Higher (can trigger IDS/WAF) | Port scanning, vuln scanning, network mapping, banner grabbing, OS fingerprinting, service enum, web spidering |
| **Passive** | No: uses public 3rd-party data | Very low | Search engine queries, WHOIS, DNS analysis, web archive analysis, social media, code repos |

## Key Concepts

### WHOIS
Query/response protocol for registered internet resources (domains, IP blocks, ASNs): "the internet's phonebook." Invented in the 1970s by Elizabeth Feinler's team at Stanford Research Institute for ARPANET. Returns: registrar, registrant/admin/tech contacts, creation/expiry dates, name servers, domain status flags (`clientDeleteProhibited` etc. = anti-hijacking protections). Useful for: identifying key personnel (social-engineering targets), discovering infra clues (name servers -> hosting provider), and historical analysis (ownership/contact changes over time via services like WhoisFreaks). **Real-world triage value**: a domain registered days ago + privacy-shielded registrant + name servers tied to known bulletproof hosting = strong phishing/C2 indicator; this exact pattern is how analysts triage suspicious domains in phishing/malware investigations.

### DNS (recon-focused, builds on Module 4's DNS section)
DNS = the internet's "GPS": resolver -> root server -> TLD server -> authoritative server -> answer, cached back down the chain. The **hosts file** (`/etc/hosts` Linux/Mac, `C:\Windows\System32\drivers\etc\hosts` Windows) provides manual, local-only overrides that bypass DNS entirely: essential for accessing vhosts that have no public DNS record (format: `<IP> <hostname> [<alias>...]`). A **zone** = the portion of namespace one entity administers (e.g. `example.com` + all its subdomains); the **zone file** on the authoritative server holds all its resource records and must contain exactly one SOA + at least one NS record.

### `dig` quick reference
```bash
dig domain.com             # Default A record lookup
dig domain.com MX/NS/TXT/CNAME/SOA/AAAA
dig @1.1.1.1 domain.com    # Query a specific nameserver
dig +trace domain.com      # Show full resolution path root->TLD->authoritative
dig -x 192.168.1.1         # Reverse lookup
dig +short domain.com      # Concise answer only
dig +noall +answer domain.com   # Only the answer section
dig domain.com ANY         # All records (many servers now ignore ANY per RFC 8482)
```
`dig` output sections: Header (opcode/status/flags, `qr`=is-a-response, `rd`=recursion-desired, `ad`=authentic-data) -> Question -> Answer -> (Authority/Additional) -> Footer (query time, server, timestamp, msg size). An `OPT` pseudosection appears when EDNS (larger messages / DNSSEC) is in play. **Caution**: excessive DNS queries can be rate-limited/detected: always have authorization.

### Subdomains & enumeration
Subdomains often host dev/staging environments (relaxed security), hidden login portals, legacy/forgotten apps, and leaked sensitive files: high-value recon targets precisely because they're not linked from the main site.

**Active enumeration** (direct DNS interaction):
- Zone transfer attempt (rarely succeeds today, but worth trying, free win if misconfigured)
- Brute-forcing: `dnsenum`, `ffuf`, `gobuster` against wordlists (general-purpose, targeted, or custom)
```bash
dnsenum --enum inlanefreight.com -f /usr/share/seclists/Discovery/DNS/subdomains-top1million-20000.txt -r
# -r = recursive: also brute-force subdomains OF found subdomains
```
Other brute-force tools: `fierce` (recursive + wildcard detection), `dnsrecon` (combines techniques), `amass` (actively maintained, many data sources), `assetfinder` (lightweight), `puredns` (fast resolving+filtering).

**Passive enumeration** (no direct target interaction): Certificate Transparency logs, search engine queries (`site:`), aggregator databases.

### DNS Zone Transfers (AXFR): mechanics
1. Secondary sends AXFR request to primary.
2. Primary responds with its SOA record (serial number tells the secondary if its copy is stale).
3. Primary streams every record (A/AAAA/MX/CNAME/NS/etc.) in the zone.
4. Transfer-complete signal.
5. Secondary ACKs.

If misconfigured to allow transfers to anyone (a legacy-era default), this leaks the **entire** subdomain list + IPs + NS records in one shot.
```bash
dig axfr @ns1.example.com example.com
dig axfr @nsztm1.digi.ninja zonetransfer.me   # zonetransfer.me = purpose-built demo target for this exact vuln
```
Modern DNS servers restrict AXFR to trusted secondaries: but human error/legacy configs still make this worth always attempting.

### Virtual Hosts (VHosts)
Multiple sites sharing one IP, distinguished by the **HTTP Host header** (not DNS): the web server (Apache/Nginx/IIS) checks its vhost config to pick which document root to serve. Key distinction from subdomains: a subdomain is a DNS concept (has its own record); a vhost is a *web-server config* concept and may have **no DNS record at all**: reachable only by setting the hosts file manually or sending a crafted Host header.

Three vhosting types:
| Type | Mechanism | Trade-off |
|---|---|---|
| Name-based | HTTP Host header only | Cheapest/most common; needs server support; some SSL/TLS limitations |
| IP-based | Unique IP per site | Best isolation, works with any protocol; needs many IPs (costly) |
| Port-based | Different port per site | Useful when IPs are scarce; clunky (user must specify port in URL) |

```bash
gobuster vhost -u http://<target_IP> -w <wordlist> --append-domain   # --append-domain required in newer Gobuster versions
gobuster vhost -u http://inlanefreight.htb:81 -w /usr/share/seclists/Discovery/DNS/subdomains-top1million-110000.txt --append-domain
```
`-t` = more threads (speed), `-k` = ignore TLS cert errors, `-o` = save output. VHost fuzzing (via Gobuster/Feroxbuster/ffuf, which fuzzes the Host header) can reveal **internal-only** vhosts never published in DNS: can generate heavy traffic and trip IDS/WAF, so get authorization.

### Certificate Transparency (CT) Logs
Public, append-only ledgers (RFC 6962) that every CA must submit newly issued SSL/TLS certs to: created to catch rogue/mis-issued certificates and hold CAs accountable. For recon, CT logs beat brute-forcing because they give a **definitive historical record** of every subdomain a cert was ever issued for (including old/expired ones that may run outdated, vulnerable software); not limited by wordlist completeness.
```bash
curl -s "https://crt.sh/?q=facebook.com&output=json" | jq -r '.[] | select(.name_value | contains("dev")) | .name_value' | sort -u
```
Alternative: **Censys** (more powerful filtering, needs free registration, API access) vs **crt.sh** (simpler, no registration, limited filtering).

### Fingerprinting (tech stack identification)
Goal: identify exact server software/versions/frameworks/CMS to target known exploits and spot misconfigs/outdated software. Techniques: banner grabbing, HTTP header analysis (`Server`, `X-Powered-By`), probing for distinctive error responses, page-content analysis (copyright footers, generator meta tags).
```bash
curl -I <target>                     # Headers only - reveals Server banner, redirects, X-Redirect-By, wp-json links (= WordPress tell)
wafw00f <target>                     # Detect WAF presence/vendor BEFORE further probing (e.g. "behind Wordfence (Defiant) WAF")
nikto -h <target> -Tuning b          # -Tuning b = Software Identification modules only (fast fingerprint pass)
```
Real example walkthrough (inlanefreight.com): `curl -I` showed `Server: Apache/2.4.41 (Ubuntu)`, a redirect chain revealing `X-Redirect-By: WordPress`, and a `wp-json` Link header confirming WordPress. Nikto then flagged: outdated Apache version, missing `Strict-Transport-Security`/`X-Content-Type-Options` headers, BREACH-attack risk (deflate content-encoding), `/license.txt` disclosure, confirmed WordPress install + `/wp-login.php`, `httponly` flag missing on `wordpress_test_cookie`. Other fingerprinting tools: Wappalyzer (browser ext), BuiltWith, WhatWeb, Nmap (NSE), Netcraft.

### Crawling / Spidering
Automated systematic link-following (distinguishes it from fuzzing, which *guesses* paths rather than following real discovered links). Two strategies: **breadth-first** (explore width first, broad site overview) vs **depth-first** (follow one path as deep as possible, good for finding specific buried content). Extracted data types: internal/external links, HTML **comments** (can leak internal details), **metadata** (titles/descriptions/authors/dates), **sensitive files** (`.bak`, `.old`, `web.config`, `settings.php`, log files). Key lesson: **context matters**: a `/files/` pattern across multiple crawled links, cross-referenced with a comment mentioning "file server," becomes a significant finding only when connected; isolated data points are easy to miss.

### robots.txt
Lives at site root (`/robots.txt`), follows the Robots Exclusion Standard: tells crawlers what NOT to index. Not an access-control mechanism (a rogue bot can ignore it entirely) but a **recon goldmine**: `Disallow:` entries directly point at directories the owner wants hidden (admin panels, private data); which is exactly where to look first.
```txt
User-agent: *
Disallow: /admin/
Disallow: /private/
Allow: /public/

User-agent: Googlebot
Crawl-delay: 10

Sitemap: https://www.example.com/sitemap.xml
```
Directives: `Disallow`, `Allow` (overrides a broader Disallow), `Crawl-delay` (seconds between requests), `Sitemap` (points to XML sitemap). Also watch for intentional **honeypot directories** planted as a trap for bots that ignore the rules: a signal of a security-aware target.

### `.well-known/` URIs (RFC 8615)
Standardized metadata/config directory at a site's root (`/.well-known/<name>`), registered with IANA. Recon-relevant entries:
| URI | Purpose |
|---|---|
| `security.txt` | Vulnerability-disclosure contact info (RFC 9116) |
| `change-password` | Standard password-change URL |
| `openid-configuration` | OpenID Connect Discovery: JSON metadata revealing `authorization_endpoint`, `token_endpoint`, `userinfo_endpoint`, `jwks_uri` (signing keys), supported scopes/response types/algorithms |
| `assetlinks.json` | App-domain ownership verification |
| `mta-sts.txt` | Mail transport security policy |

`openid-configuration` in particular is a direct map of an OAuth2/OIDC implementation's attack surface: endpoint discovery alone can shortcut a lot of manual probing.

### Search Engine Discovery / Google Dorking
Search engines index far more than a site's visible nav: operators let you mine that index directly.
| Operator | Use |
|---|---|
| `site:` | Restrict to one domain |
| `inurl:` | Term in URL |
| `filetype:` | File extension |
| `intitle:` | Term in page title |
| `intext:`/`inbody:` | Term in body |
| `cache:` | Cached version |
| `link:` / `related:` | Inbound links / similar sites |
| `allintext:`/`allinurl:`/`allintitle:` | All terms must appear in that field |
| `AND`/`OR`/`NOT`/`-` | Boolean logic |
| `*` | Wildcard |
| `".."` | Numeric range |
| `" "` | Exact phrase |

Classic dorks: `site:example.com inurl:login`, `site:example.com filetype:pdf`, `site:example.com inurl:config.php`, `site:example.com inurl:backup` / `filetype:sql` (DB backup hunting). Full catalog: **Google Hacking Database (GHDB)**.

### Web Archives (Wayback Machine)
Internet Archive project, archiving since 1996 via automated crawl->archive->access cycle. Archive frequency varies by site popularity/change-rate; **does not capture everything** (prioritizes culturally/historically "valuable" sites) and owners can request exclusion (not guaranteed). Recon value: uncovers **old pages/directories/subdomains no longer linked** (potential leftover vulnerabilities), tracks structural/content changes over time, is a passive/stealthy technique (no direct target interaction). First-ever HTB Academy archive snapshot example: 2017-06-10 @ 04:23:01.

### Automation frameworks
- **ReconSpider** (custom HTB Scrapy spider): outputs `results.json` with keys: `emails`, `links`, `external_files`, `js_files`, `form_fields`, `images`, `videos`, `audio`, `comments`.
  ```bash
  pip3 install scrapy
  wget -O ReconSpider.zip https://cdn.services-k8s.prod.aws.htb.systems/content/modules/144/ReconSpider.v1.2.zip
  unzip ReconSpider.zip
  python3 ReconSpider.py http://inlanefreight.com
  ```
- **FinalRecon**: all-in-one Python recon tool: headers, WHOIS, SSL cert info, crawling (incl. links in JS, robots.txt, sitemap.xml), DNS enum (40+ record types incl. DMARC), subdomain enum (crt.sh/AnubisDB/ThreatMiner/CertSpotter/Facebook/VirusTotal/Shodan/BeVigil APIs), directory enum, Wayback URL retrieval, fast port scan.
  ```bash
  git clone https://github.com/thewhiteh4t/FinalRecon.git && cd FinalRecon
  pip3 install -r requirements.txt && chmod +x ./finalrecon.py
  ./finalrecon.py --headers --whois --url http://inlanefreight.com
  ./finalrecon.py --full --url http://inlanefreight.com   # everything at once
  ```
- Other named frameworks (conceptual, not deep-dived): **Recon-ng** (modular Python framework, DNS/subdomain/port/crawl/exploit modules), **theHarvester** (emails/subdomains/hosts/employees/ports/banners from search engines, PGP servers, Shodan), **SpiderFoot** (OSINT automation across many data sources), **OSINT Framework** (curated resource index, not a tool itself).

## Tools & Commands (Official Cheatsheet, consolidated)
```bash
# WHOIS
whois example.com

# DNS
dig example.com
dig @1.1.1.1 example.com
dig +trace example.com

# Subdomain brute-forcing
dnsenum --enum example.com -f subdomains.txt -r

# Zone transfer
dig axfr @ns1.example.com example.com

# Virtual host brute-forcing
gobuster vhost -u http://192.0.2.1 -w hostnames.txt --append-domain

# Certificate Transparency
curl -s "https://crt.sh/?q=%.example.com&output=json" | jq -r '.[].name_value' | sed 's/\*\.//g' | sort -u

# Web crawling (Scrapy spider - extracts links, filters interesting extensions, skips mailto:)
# see cheatsheet's ExampleSpider class pattern: response.css('a::attr(href)').getall(), response.follow(link, callback=self.parse)

# Analyzing scraped JSON output for file types of interest
jq '.[] | select(.file != null) | .file' example_data.json | awk -F. '{print $NF}' | sort | uniq -c | sort -rn
```

## Enumeration (recon workflow order, as taught)
1. WHOIS -> registrar/registrant/name servers
2. DNS (`dig` all record types) -> mail/infra clues
3. Subdomain enumeration (active brute-force + passive CT logs) -> expand attack surface
4. Zone transfer attempt -> free win if misconfigured
5. Virtual host discovery (gobuster vhost) -> hidden sites behind the same IP
6. Fingerprinting (headers, wafw00f, Nikto) -> tech stack + WAF awareness
7. Crawling (Scrapy/ReconSpider/Burp Spider/ZAP) -> site map + leaked files/comments/metadata
8. robots.txt + .well-known -> owner-revealed hidden paths + standardized config endpoints
9. Search engine discovery / Google Dorking -> indexed leaks outside the site's own crawl
10. Web Archives (Wayback Machine) -> historical content no longer live
11. Automate the whole pipeline (FinalRecon / ReconSpider / Recon-ng) once comfortable manually

## Exploitation / Technique Walkthrough
No single guided "pwn a box" lab in this module: it's a recon-technique module, reinforced through a **Skills Assessment** at the end requiring: WHOIS lookup, robots.txt analysis, subdomain brute-forcing, and crawling + result analysis, explicitly noting to "add subdomains to your hosts file as you discover them" (ties back to the hosts-file-as-vhost-access-method concept taught earlier). The closest thing to a walkthrough is the running `inlanefreight.com` fingerprinting example: `curl -I` chain -> WordPress redirect discovery -> `wafw00f` (Wordfence detected) -> `nikto -Tuning b` (outdated Apache, missing security headers, WP login page, license.txt disclosure) -> `ReconSpider`/`FinalRecon` to extract emails/links/files/JS/comments at scale.

## Privilege Escalation Notes
Not applicable: this module is purely reconnaissance/information-gathering, upstream of any exploitation or privesc work (those are covered in dedicated later modules: SQL Injection, XSS, File Inclusion, Command Injection, etc., all of which this recon phase feeds into by revealing the tech stack and hidden endpoints to target).

## Cheat Sheet / Quick Reference
See **Tools & Commands** above: mirrors the official cheatsheet with the DNS record-type table, Google Dork operator table, and CT-log curl/jq one-liner all reproduced in full.

## Related HTB Machines / Labs
- Module's own Skills Assessment (WHOIS + robots.txt + subdomain brute-force + crawling against a live target)
- `zonetransfer.me`: purpose-built public demo target for AXFR zone transfer practice
- Deeper follow-on modules that build directly on this recon foundation: Attacking Web Applications with Ffuf, Using Web Proxies (explicitly cross-referenced for crawling/spidering techniques), SQL Injection Fundamentals, Cross-Site Scripting (XSS), File Inclusion.

## Gotchas & Lessons Learned
- `dig domain.com ANY` is increasingly useless: many DNS servers now ignore `ANY` queries per RFC 8482; don't rely on it as your main technique.
- Zone transfers rarely succeed today due to tightened defaults, but always attempt one anyway (`dig axfr`): a free, near-zero-cost win when it does work, and even a failed attempt reveals info about the server's security posture.
- VHosts are a **web-server config concept**, not a DNS concept: a vhost can be completely invisible in DNS and only reachable by manually editing your hosts file or crafting the Host header directly (this is why `gobuster vhost` fuzzes the Host header rather than doing DNS lookups).
- Always run `wafw00f` (or equivalent) **before** aggressive fingerprinting/crawling: knowing a WAF (e.g. Wordfence) is in front of the target changes how you pace/craft subsequent requests.
- CT logs reveal subdomains **wordlists can't**: including old/expired-cert subdomains that may still be running outdated, vulnerable software; always check CT logs even when brute-forcing has already run.
- robots.txt `Disallow` entries are literally the site owner telling you where not to look: which in a pentest context makes them one of the first places to look.
- Context matters more than any single data point when crawling: an isolated link or comment means little, but patterns across crawled data (e.g. repeated `/files/` references + a comment mentioning a "file server") can expose real misconfigurations like directory listing being enabled.
- Virtual host and subdomain brute-forcing can generate significant traffic and get flagged by IDS/WAF: always have explicit authorization before running large wordlist-based scans against a target.
