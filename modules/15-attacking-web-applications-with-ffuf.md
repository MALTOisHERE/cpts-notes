---
title: "Attacking Web Applications with Ffuf"
description: "CPTS field notes for HTB Academy module 15, Attacking Web Applications with Ffuf: condensed concepts, exact commands and a cheat sheet."
---

## Overview
Covers `ffuf` (Fuzz Faster U Fool), the standard fast web fuzzer, and its many fuzzing modes: directory/page discovery, file-extension discovery, recursive fuzzing, subdomain/vhost discovery, and GET/POST parameter + value fuzzing. The core technique for discovering content and attack surface that isn't linked anywhere in a web app. Walked through end-to-end against a single running lab target (`academy.htb`): found `/blog` via directory fuzzing -> discovered it runs PHP via extension fuzzing on `index.*` -> found a hint pointing at `academy.htb` -> since it's a private lab domain, had to manually add it to `/etc/hosts` -> subdomain fuzzing (DNS-based) found nothing because there's no public DNS record -> vhost fuzzing (`Host:` header against the one known IP) found a hidden `admin` vhost -> recursive fuzzing on that vhost found `admin/admin.php` -> GET then POST parameter fuzzing found the working `id` parameter -> value-fuzzing a custom sequential wordlist against `id` found the valid record and the flag.

## Key Concepts
- **Fuzzing, generally**: sending many crafted inputs to an interface and studying the response: same concept whether fuzzing for SQLi payloads, buffer-overflow lengths, or (here) web content. For content discovery, a wordlist of commonly-used directory/file names stands in for "every possible word"; not exhaustive (some apps use unique/random names) but reaches up to ~90% hit rate on typical sites. SecLists (bundled at `/opt/useful/seclists` on PwnBox/Parrot) is the standard source for these wordlists; its directory-list-2.3 files intentionally contain leading copyright-comment lines that should be filtered out of results with ffuf's `-ic` flag (ignore comments) rather than edited out of the wordlist itself.
- **FUZZ keyword**: ffuf replaces the literal placeholder `FUZZ` (attached to a wordlist via `-w wordlist.txt:FUZZ`) in the URL, a header value, or the POST body with each line of the wordlist in turn: it can be placed anywhere in the request, not just the path. Multiple distinct keywords can be used together (e.g., `FUZZ_1`/`FUZZ_2`) to fuzz two positions independently in the same run.
- **Directory vs extension vs page fuzzing**: directory fuzzing finds hidden paths (`FUZZ` as the path segment); extension fuzzing identifies the backend language by fuzzing the extension on a near-universal file like `index.*` (`indexFUZZ`, using `web-extensions.txt` which already includes the leading dot): a quick way to confirm PHP/ASP/etc. before guessing blindly from server headers; page fuzzing then targets filenames within a known directory and extension (`FUZZ.php`).
- **Recursive fuzzing** (`-recursion`, paired with `-recursion-depth N` and `-e .ext` to keep applying the known extension, `-v` for full URLs in output): automatically queues a new fuzzing job inside any newly-discovered directory, up to the depth limit: turns one scan into a full site-tree crawl, at the cost of a large multiplier in requests (easily 6x+ volume for one extra extension). Depth should be set deliberately; a depth-1 scan only fuzzes the main directories and their direct children, not grandchildren.
- **Why a lab/private domain needs `/etc/hosts`**: browsers (and ffuf) resolve a hostname by checking the local `/etc/hosts` file first, then falling back to public DNS (e.g., 8.8.8.8); a private/non-public domain like `academy.htb` exists in neither by default, so connections fail until a line like `SERVER_IP academy.htb` is appended to `/etc/hosts`. This matters because it explains why subdomain fuzzing against such a domain returns nothing (every lookup errors out, not because no subdomains exist, just that there's no public DNS to confirm them), forcing the vhost-fuzzing approach instead.
- **Subdomain fuzzing vs VHost fuzzing**: subdomain fuzzing (`-u https://FUZZ.target.com/`) relies on *public DNS* resolving each candidate subdomain to a real server: works great against real internet domains (e.g., `inlanefreight.com`) but is useless against a domain with no public DNS records. VHost fuzzing instead targets one already-known IP/domain and fuzzes the **`Host:` header** itself (`-H 'Host: FUZZ.academy.htb'`); since the webserver (not DNS) decides which site to serve based on that header, this uncovers hidden virtual hosts regardless of whether they have any DNS record at all. A VHost is effectively a "sub-domain" served from the same IP as the main site.
- **Filtering false positives** (critical for both subdomain and vhost fuzzing): every miss still returns HTTP 200 with the *same* default page, so the response is useless without filtering by its distinctive size. Match options: `-mc` (status code, default `200,204,301,302,307,401,403`), `-ms` (response size), `-mw` (word count), `-ml` (line count), `-mr` (regex). Filter options (the inverse, to exclude noise): `-fc`, `-fs`, `-fw`, `-fl`, `-fr`. In practice: run once with no filter to observe the "miss" response's size (e.g. 900 bytes), then re-run with `-fs 900` so only the genuinely different (real) hit remains.
- **Parameter and value fuzzing**: once a page accepts input but shows no obvious form (e.g., an admin page with no visible login that still appears to check *something*), fuzz for an unpublished GET (`?FUZZ=key`) or POST (`-X POST -d 'FUZZ=key' -H 'Content-Type: application/x-www-form-urlencoded'`) parameter name using `burp-parameter-names.txt`: unpublished parameters tend to be less tested/secured and are a common hit. Once a working parameter name is found (e.g. `id`), fuzz its *value* next; if no pre-made wordlist fits (e.g. it looks like a sequential numeric ID), generate a custom one (`for i in $(seq 1 1000); do echo $i >> ids.txt; done`) and fuzz that against the parameter, filtering out the "invalid id" response size to surface the one that returns real data.
- **Wordlist choice matters**: SecLists' curated lists (`directory-list-2.3-small.txt`, `web-extensions.txt`, `subdomains-top1million-5000.txt`, `burp-parameter-names.txt`) are the standard go-to starting points before reaching for something more targeted or hand-built.
- **Speed/safety tradeoff**: ffuf defaults to 40 threads and can comfortably hit thousands of req/sec; cranking threads higher (`-t 200`) finishes faster but risks disrupting a real target or causing a denial of service: avoid on production/client systems without explicit agreement on acceptable load.

## Tools & Commands
Official module cheatsheet, reproduced in full for exam reference:

### Ffuf core usage

```
ffuf -h
```

### Directory fuzzing

```
ffuf -w wordlist.txt:FUZZ -u http://SERVER_IP:PORT/FUZZ
ffuf -w wordlist.txt:FUZZ -u http://SERVER_IP:PORT/FUZZ -ic                 # -ic = ignore wordlist's own comment lines (e.g. directory-list-2.3's copyright header)
```

### Extension fuzzing (identify backend language via a near-universal file, e.g. index.*)

```
ffuf -w wordlist.txt:FUZZ -u http://SERVER_IP:PORT/indexFUZZ
```

### Page fuzzing

```
ffuf -w wordlist.txt:FUZZ -u http://SERVER_IP:PORT/blog/FUZZ.php
```

### Recursive fuzzing

```
ffuf -w wordlist.txt:FUZZ -u http://SERVER_IP:PORT/FUZZ -recursion -recursion-depth 1 -e .php -v
```

### Sub-domain fuzzing

```
ffuf -w wordlist.txt:FUZZ -u https://FUZZ.hackthebox.eu/
```

### VHost fuzzing (Host header, not URL)

```
ffuf -w wordlist.txt:FUZZ -u http://academy.htb:PORT/ -H 'Host: FUZZ.academy.htb' -fs xxx   # -fs filters out the default vhost's response size
```

### Parameter fuzzing - GET

```
ffuf -w wordlist.txt:FUZZ -u http://admin.academy.htb:PORT/admin/admin.php?FUZZ=key -fs xxx
```

### Parameter fuzzing - POST

```
ffuf -w wordlist.txt:FUZZ -u http://admin.academy.htb:PORT/admin/admin.php -X POST -d 'FUZZ=key' -H 'Content-Type: application/x-www-form-urlencoded' -fs xxx
```

### Value fuzzing (fuzz a known parameter's value, e.g. sequential IDs)

```
ffuf -w ids.txt:FUZZ -u http://admin.academy.htb:PORT/admin/admin.php -X POST -d 'id=FUZZ' -H 'Content-Type: application/x-www-form-urlencoded' -fs xxx
```

### Standard wordlists (SecLists, bundled on PwnBox/Parrot)

```
/opt/useful/seclists/Discovery/Web-Content/directory-list-2.3-small.txt     # directory/page wordlist
/opt/useful/seclists/Discovery/Web-Content/web-extensions.txt              # extensions wordlist
/opt/useful/seclists/Discovery/DNS/subdomains-top1million-5000.txt         # subdomain wordlist
/opt/useful/seclists/Discovery/Web-Content/burp-parameter-names.txt        # parameter-name wordlist
```

### Misc helpers

```
sudo sh -c 'echo "SERVER_IP academy.htb" >> /etc/hosts'          # add a DNS entry locally for vhost testing
for i in $(seq 1 1000); do echo $i >> ids.txt; done               # generate a sequential-number wordlist for value fuzzing
curl http://admin.academy.htb:PORT/admin/admin.php -X POST -d 'id=key' -H 'Content-Type: application/x-www-form-urlencoded'   # manually confirm a POST request before automating it with ffuf
```

## Enumeration
This entire module IS enumeration: content discovery (directories/files/extensions), host discovery (subdomains/vhosts), and parameter discovery: all precede actual exploitation (covered in later modules: SQLi, XSS, File Inclusion, etc.).

## Exploitation / Technique Walkthrough
Standard flow: confirm the target responds normally (baseline response size) -> directory fuzz -> extension fuzz on interesting hits -> recursive fuzz to map the full tree -> vhost/subdomain fuzz to find hidden sites on the same IP -> parameter fuzz on discovered pages -> value fuzz on discovered parameters (feeds into IDOR/auth-bypass/injection testing in later modules).

## Privilege Escalation Notes
Not applicable: pure web content/attack-surface discovery module.

## Cheat Sheet / Quick Reference
- Always set a response-size filter (`-fs`) after the first run once you see the "not found" page's size: otherwise results are drowned in false positives.
- VHost fuzzing targets the `Host:` header; subdomain fuzzing targets DNS/URL: don't confuse the two when a target seems to have "hidden" sites.
- `-recursion -recursion-depth 1` turns a flat scan into a tree crawl: use carefully, it multiplies request volume fast.

## Related HTB Machines / Labs
- Module's own Skills Assessment exercises directory, vhost, and parameter fuzzing together against a single target app (academy.htb-style lab).

## Gotchas & Lessons Learned
- Forgetting `-fs`/`-fc` filtering makes large wordlist runs unreadable: always baseline the "miss" response first.
- Recursive fuzzing can take a very long time and generate huge request volumes: scope depth and wordlist size deliberately, especially on a real engagement where noise/rate matters.
