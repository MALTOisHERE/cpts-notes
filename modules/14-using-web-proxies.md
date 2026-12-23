---
title: "Using Web Proxies"
description: "CPTS field notes for HTB Academy module 14, Using Web Proxies: condensed concepts, exact commands and a cheat sheet."
---

## Overview
Introduces the two essential web-pentesting proxy tools: **Burp Suite** (PortSwigger, industry standard, free Community edition + paid Pro) and **OWASP ZAP** (free/open-source, community-maintained); covering install/setup, intercepting and modifying requests and responses, automatic rule-based modification, the Repeater/Request Editor workflow, encoding/decoding utilities, proxying non-browser tools (proxychains, Metasploit), fuzzing (Burp Intruder / ZAP Fuzzer), and automated scanning (Burp Scanner / ZAP Scanner) plus extensions (BApp Store / Marketplace). This module is tool-mechanics focused; specific web vulnerability classes are covered in the later dedicated modules (Ffuf, SQLi, XSS, File Inclusion, etc.); the running example throughout is a simple "ping an IP" web page vulnerable to OS command injection once front-end input restrictions are bypassed.

## Key Concepts
- **Web proxy = MITM tool** sitting between browser/app and backend. Unlike a packet sniffer (Wireshark) which passively analyzes all local traffic, a web proxy works specifically at the HTTP(S) layer and can actively intercept, hold, and modify requests/responses before they continue.
- **Burp vs ZAP licensing**: Burp Community is free but Intruder is throttled to ~1 req/sec and the Active Scanner + loading external BApp Store extensions are Pro-only. ZAP is fully free/open-source with no throttling anywhere: its Fuzzer and Active Scanner are ZAP's biggest practical edge over unlicensed Burp.
- **Pre-configured browser**: both tools ship a ready-to-go Chromium/Firefox browser with the proxy and CA cert already configured (Burp: Proxy > Intercept > Open Browser; ZAP: Firefox icon in the top bar): fastest way to start testing.
- **Manual proxy setup**: for using your own Firefox, set its HTTP(S) proxy to 127.0.0.1:8080 (default for both tools): either manually in Firefox Settings or via the **FoxyProxy** extension (pre-installed/pre-configured in PwnBox) for one-click switching. Must also import the tool's **CA certificate** into Firefox (Authorities tab, trust for websites + email) or HTTPS traffic throws cert errors or fails to decrypt.
- **Intercept**: pause a request in-flight before it reaches the server (Burp: Proxy > Intercept, default ON; ZAP: red circle button top bar or `CTRL+B`, default OFF), edit headers/body/method/URL, then forward. Used to bypass client-side-only validation (e.g., an `<input type="number">` field blocking non-numeric chars) by editing the raw POST body directly: e.g. changing `ip=1` to `ip=;ls;` to smuggle a command injection payload past front-end JS restrictions.
- **Intercepting responses**: just as useful as requests: e.g. edit a disabled/number-only HTML input's attributes in the server's response before it renders in the browser (`type="number"` -> `type="text"`, bump `maxlength`) to persistently unlock a field for the rest of that page view. ZAP HUD has a dedicated "Show/Enable" (light bulb) button that auto-unhides/enables all disabled/hidden fields without manually editing the response; Burp has an equivalent under Proxy > Proxy settings > Response modification rules ("Unhide hidden form fields"). ZAP HUD's "Comments" button also flags positions in the page where HTML comments exist (common place to find leftover dev notes).
- **Automatic modification** (Burp "Match and Replace" under Proxy > Proxy settings / ZAP "Replacer", `CTRL+R`): define a standing rule once: match type (request header / response body / etc.), a match string or regex, and a replacement; so every future request/response is silently rewritten without re-intercepting each time. Classic uses: spoofing a User-Agent globally, or permanently patching a form field's `type`/`maxlength` so repeated page refreshes stay exploitable.
- **Repeater** (Burp, `CTRL+I` to send / `CTRL+SHIFT+I` to open) / **Request Editor** (ZAP, right-click a history item -> "Open/Resend with Request Editor") / **ZAP HUD inline replay**: resend a captured request repeatedly with manual edits, see the response instantly: the main manual-testing loop once a candidate request is found, so you don't have to re-intercept from scratch for each payload variant. Burp uniquely keeps both the Original and the Edited request viewable side by side if a request was modified before send.
- **Encoding/decoding**: URL-encoding matters most for spaces, `&`, and `#` in request bodies. Burp Decoder (or the newer Burp Inspector panel) and ZAP's Encoder/Decoder/Hash (`CTRL+E`) both support quick base64/HTML/Unicode/ASCII-hex encode and decode, chainable (decode once, then re-encode the edited value with a different scheme): e.g. decoding a base64 cookie `eyJ1c2VybmFtZSI6Imd1ZXN0IiwgImlzX2FkbWluIjpmYWxzZX0=` to `{"username":"guest","is_admin":false}`, editing it to `is_admin:true`, and re-encoding to paste back into Repeater.
- **Proxying non-browser tools**: `proxychains` (edit `/etc/proxychains.conf`, replace the default SOCKS line with `http 127.0.0.1 8080`, run with `-q` for quiet mode) routes any CLI tool's traffic through Burp/ZAP for inspection: e.g. `proxychains -q curl http://target`. Metasploit modules can be proxied directly with `set PROXIES HTTP:127.0.0.1:8080` on the module, no proxychains needed. Only proxy a tool while actively debugging its requests; it meaningfully slows things down.
- **Burp Intruder** (fuzzer/brute-forcer): workflow is Target (auto-filled from the sent request) -> Positions (wrap the value to mutate with `§...§` markers; attack type **Sniper** = one payload set cycled through one position at a time, **Cluster bomb** = full cross-product across multiple positions) -> Payloads (Payload Type: Simple List for a static wordlist, Runtime file to stream a huge wordlist without loading it all into memory, Character Substitution for permutation attacks; Payload Processing to add rules like "skip if matches regex" e.g. skip dotfiles `^\..*$`; Payload Encoding toggle for auto-URL-encoding) -> Settings (Grep-Match to flag responses containing a string like "200 OK"; Grep-Extract to pull out just a response snippet; Resource Pool to throttle concurrency) -> Start Attack. Community edition throttles to ~1 req/sec, so it's best for short/targeted wordlists only; can also drive AD-authenticated password spraying against OWA/VPN portals/RDS/Citrix/custom login forms.
- **ZAP Fuzzer** (unthrottled free equivalent): right-click a history request -> Attack > Fuzz -> select the fuzz Location (highlight the token, click Add, gets a green marker) -> Payloads (Type options include File for your own wordlist, **File Fuzzers** for ZAP's bundled wordlist databases like dirbuster lists, no need to supply your own, **Numberzz** for numeric sequences) -> Processors (Base64/MD5/SHA/URL encode-decode, Prefix/Postfix String, or a custom Script run per-payload) -> Options (Concurrent Scanning Threads to speed it up; **Depth first** = exhaust all payloads on one position before moving to the next position, like trying every password for one user before moving on; **Breadth first** = try every position once per payload value, like trying one password across all users before moving to the next password) -> Start Fuzzer. Sort results by response code/size/RTT to spot hits (RTT spikes are the tell for time-based blind SQLi).
- **Burp Scanner** (Pro-only): Target Scope (Target > Site map, right-click items to Add/Remove from scope, restrict Burp to in-scope only to save resources) -> **Crawler** (maps the site by following links/forms, does NOT brute-force unlinked pages, pair with Intruder/Content Discovery for that) -> **Passive Scan** (analyzes already-captured traffic without sending new requests; flags things like missing security headers or likely DOM XSS, each with a confidence level) -> **Active Scan** (full pipeline: crawl + fuzzer to find more pages -> passive scan -> sends real payloads to verify every passive finding -> JS analysis -> fuzzes identified parameters for XSS/SQLi/command injection/etc.) -> filter Issue activity by severity/confidence (High severity + Certain/Firm confidence = priority) -> Target > Site map > right-click > Report issues for this host, exportable as an HTML report. A tool-generated report is supplementary appendix data, never the final client deliverable on its own.
- **ZAP Scanner** (fully free equivalent): **Spider** (link crawler, HUD's Spider Start button; builds the Sites tree) + **Ajax Spider** (also follows JS/AJAX-generated links, run after the normal Spider for broader coverage, slower) -> Passive Scanner runs continuously in the background on every response the Spider touches, populating Alerts in real time -> **Active Scanner** (auto-runs Spider first if not already done, then attacks every identified page/parameter, takes longest) -> Alerts tab, filter to High for the highest-impact findings -> Report > Generate HTML Report (also supports XML/Markdown export).
- **Extensions**: Burp's **BApp Store** (Extensions tab) lists community/official plugins sortable by popularity: e.g. Decoder Improved (adds more hash/encoding options beyond stock Decoder), Active Scan++, Autorize (authorization testing), J2EEScan, Software Vulnerability Scanner, CSP Auditor, JS Link Finder, and more; some require Jython/other runtimes first, some are Pro-only. ZAP's **Marketplace** (Manage Add-ons) offers Release/Beta/Alpha-tier add-ons; e.g. **FuzzDB Files/FuzzDB Offensive** inject ready-made attack wordlists (including an OS Command Injection list under `fuzzdb>attack>os-cmd-execution`) directly into ZAP Fuzzer's File Fuzzers payload options, handy against WAF-protected targets.

## Tools & Commands
### Burp Suite shortcuts

```
CTRL+R           # send to Repeater
CTRL+SHIFT+R     # go to Repeater
CTRL+I           # send to Intruder
CTRL+SHIFT+I     # go to Intruder
CTRL+U           # URL encode selected text
CTRL+SHIFT+U     # URL decode selected text
```

### ZAP shortcuts

```
CTRL+B           # toggle intercept on/off
CTRL+R           # go to Replacer
CTRL+E           # go to Encode/Decode/Hash
```

### Firefox shortcut (useful when proxying through the browser)

```
CTRL+SHIFT+R     # force refresh page (bypass cache, needed after a response-modification rule change)
```

### Launching the tools

```
burpsuite                                   # or from the app menu / PwnBox dock
java -jar /path/to/burpsuite.jar            # cross-platform JAR launch
zaproxy                                     # or from the app menu
java -jar /path/to/zap.jar
```

### Proxying CLI tools through Burp/ZAP

```
# /etc/proxychains.conf -- comment the default line, add:
http 127.0.0.1 8080
proxychains -q curl http://SERVER_IP:PORT   # -q = quiet mode, suppresses proxychains' own console noise

# Metasploit -- set a module's proxy directly, no proxychains needed:
msfconsole
msf6 > use auxiliary/scanner/http/robots_txt
msf6 auxiliary(scanner/http/robots_txt) > set PROXIES HTTP:127.0.0.1:8080
msf6 auxiliary(scanner/http/robots_txt) > set RHOST SERVER_IP
msf6 auxiliary(scanner/http/robots_txt) > set RPORT PORT
msf6 auxiliary(scanner/http/robots_txt) > run
```

### Burp Match and Replace example (Proxy > Proxy settings > HTTP match and replace rules)

```
# Type: Request header | Match: ^User-Agent.*$ (regex) | Replace: User-Agent: HackTheBox Agent 1.0
# Type: Response body   | Match: type="number"  | Replace: type="text"   (literal, no regex needed)
# Type: Response body   | Match: maxlength="3"  | Replace: maxlength="100"
```

### Burp Intruder quick recipe (directory fuzzing, Sniper attack type)

```
# Positions: wrap target word with section markers, e.g. GET /§DIRECTORY§/ HTTP/1.1
# Payloads: Simple List, Load /opt/useful/seclists/Discovery/Web-Content/common.txt
# Payload Processing: Add > Skip if matches regex > ^\..*$   (skip dotfiles)
# Settings > Grep - Match: clear list, add "200 OK", disable "Exclude HTTP headers"
# Start Attack -> sort by the 200 OK match column or by Length/Status
```

### ZAP Fuzzer quick recipe (same goal, unthrottled)

```
# Right-click request in History > Attack > Fuzz
# Select "test" (or target token) in the URL, click Add -> green marker set
# Payloads: Add > Type: File Fuzzers > pick a dirbuster wordlist
# Processors: Add > URL Encode > Generate Preview to confirm > Add
# Options: Concurrent Scanning Threads: 20; choose Depth first or Breadth first
# Start Fuzzer -> sort results by Response Code (look for 200), Size Resp. Body, or RTT (time-based hints)
```

## Enumeration
Passive scanning (ZAP, continuous in background) and manual browsing-while-intercepting build up the site map / proxy history automatically as you navigate the target app: this IS the enumeration step for subsequent manual/automated testing. `Target > Site map` (Burp) and the `Sites` tree (ZAP) give the running structural map; Spider/Ajax Spider (ZAP) and Crawler (Burp) formalize that into a full link-following pass, but neither brute-forces unlinked content; that needs Intruder/Fuzzer or a dedicated tool like ffuf.

## Exploitation / Technique Walkthrough
Standard workflow demonstrated throughout: set up proxy + CA cert (pre-configured browser, or Firefox + FoxyProxy + imported cert) -> browse target normally to populate proxy history/site map -> intercept a request of interest and manipulate it directly (e.g. break a numeric-only field with `;ls;` to reach OS command injection) -> if the restriction is client-side-rendered rather than request-side, intercept and edit the *response* instead (or use ZAP HUD's Show/Enable) to permanently relax the front-end constraint -> send the interesting request to Repeater/Request Editor to iterate payloads quickly -> set up Match-and-Replace/Replacer for anything you want applied to every request/response automatically (headers, persistent field fixes) -> use Decoder/Encoder for any encoded tokens (cookies, hidden params) spotted along the way -> escalate to Intruder/Fuzzer once you need to brute-force a wordlist against a position -> run the site's full Crawler/Spider + Active Scanner pass for a broad automated sweep once manual testing has mapped the interesting areas -> export a report as supplementary scan-data appendix, never as the whole deliverable.

## Privilege Escalation Notes
Not applicable: this is a tooling/workflow module, not an attack-technique module. The command-injection example used throughout is illustrative of how proxies *enable* exploitation of vulnerabilities covered elsewhere (Command Injections module, etc.), not a technique taught here.

## Cheat Sheet / Quick Reference
- Burp Community throttles Intruder to ~1 req/sec and gates the Active Scanner + external BApp extensions behind Pro; ZAP's Fuzzer and Active/Passive Scanner are free and unthrottled: default to ZAP for anything at scale without a Pro license.
- `CTRL+R` sends to Repeater in Burp but is "go to Replacer" in ZAP, and `CTRL+I`/`CTRL+SHIFT+I` are Burp-only (send/go to Intruder): don't cross the muscle memory between tools.
- Always install the proxy's CA cert in the browser being tested, or HTTPS traffic throws cert-trust errors or silently fails to intercept.
- If a form field rejects your payload client-side, try editing the *response* (or ZAP HUD's Show/Enable / Burp's Unhide hidden form fields) before assuming the backend itself validates: often it doesn't.
- Match-and-Replace / Replacer rules persist across refreshes: use them instead of re-intercepting the same edit over and over for repeated testing of one field.
- ZAP Marketplace's FuzzDB add-ons (`fuzzdb>attack>...`) are a fast way to get purpose-built attack wordlists (command injection, LFI, SQLi, etc.) without hunting for SecLists paths manually.

## Related HTB Machines / Labs
- Module's own Skills Assessment: a simulated internal pentest scenario: read each situation, decide which Burp/ZAP feature (intercept, Repeater, Intruder/Fuzzer, scanner) fits best, and use it to reach the stated goal.
- Explicitly recommended follow-up: web-attack-focused HTB machines and the other HTB Academy web modules (Ffuf, SQLi, XSS, File Inclusion) to apply these tools against real vulnerability classes.

## Gotchas & Lessons Learned
- Forgetting to re-enable "forward all traffic" (turn intercept back off) after a manual intercept session leaves the proxy silently holding every subsequent browser request: a very common beginner snag.
- Intruder/Fuzzer payload position markers must be placed carefully (exactly around the value to mutate, and Burp needs the request's trailing blank lines left intact) or the attack mutates the wrong part of the request or errors out.
- Burp's free version only shows the final/edited request in history, while Burp specifically (not ZAP) lets you toggle between "Original Request" and "Edited Request" views: useful for remembering what you actually changed.
- Exploit-fork tools or proxied scanners slow everything down noticeably: only route a CLI tool/exploit through the proxy while actively debugging its requests, not for routine runs.
- A Crawler/Spider pass only follows *linked* pages: it will miss orphaned/unlinked admin panels or backup files that only brute-force fuzzing (Intruder/Fuzzer/ffuf) would find.
