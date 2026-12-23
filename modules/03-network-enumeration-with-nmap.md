---
title: "Network Enumeration with Nmap"
description: "CPTS field notes for HTB Academy module 03, Network Enumeration with Nmap: condensed concepts, exact commands and a cheat sheet."
---

## Overview
Teaches Nmap in depth: host discovery, port scanning (TCP/UDP, SYN/connect/ACK), service/version detection, the Nmap Scripting Engine (NSE), saving output, performance tuning, and firewall/IDS/IPS evasion techniques (decoys, fragmentation, spoofing, timing). Enumeration is framed as THE critical skill of a pentest -- tools only help if you understand what the target services actually do and why a scan result looks the way it does (e.g. a "closed" vs "filtered" port can hide an opportunity if you don't dig deeper manually).

## Key Concepts
- Enumeration > blind tool-running: understand protocols/services, don't just trust default scan output. A port a scanner calls "closed" might still be interesting; "filtered"/"open|filtered" need manual follow-up.
- TCP 3-way handshake (SYN/SYN-ACK/ACK) underlies `-sS` (SYN "half-open" scan, stealthier, needs root) vs `-sT` (full TCP connect scan, no root needed) vs `-sA` (ACK scan -- used to map firewall rulesets, not to find open ports directly).
- UDP scanning (`-sU`) is slow and unreliable (no handshake, relies on ICMP port-unreachable to infer closed ports) -- combine with `-sV` and patience, and reduce port scope.
- Host discovery methods: ICMP Echo (`-PE`), ARP ping (local networks, default when scanning same subnet), TCP SYN/ACK ping, UDP ping. `-sn` = ping sweep only (no port scan). `-Pn` = skip host discovery entirely (treat all hosts as up) -- useful when ICMP is blocked.
- NSE (Nmap Scripting Engine): categories include `default`, `safe`, `intrusive`, `vuln`, `exploit`, `auth`, `discovery`, `brute`. Scripts live under `/usr/share/nmap/scripts/`; find more with `locate scripts/<name>` or `nmap --script-help <name>`.
- Firewall/IDS evasion: fragmentation, decoys, spoofed source IP/port, choosing slow timing templates, custom MTU -- a real-world engagement decision, not "cheating."
- Scan timing templates `-T0`(paranoid) through `-T5`(insane) trade stealth for speed.

### The 6 possible port states (exam-relevant, know all of them)
| State | Meaning |
|---|---|
| open | Connection established (TCP/UDP/SCTP). |
| closed | TCP RST received: port reachable but nothing listening. |
| filtered | No response or an error from target: Nmap can't tell open vs closed (firewall likely dropping/rejecting). |
| unfiltered | ACK scan only: port is reachable but open/closed can't be determined. |
| open\|filtered | No response at all for that port: could be an open port behind a silent firewall. |
| closed\|filtered | IP ID idle-scan only: can't tell closed vs filtered. |

### Default host-discovery mechanics (important nuance)
On the **same subnet**, Nmap's `-sn` (ping sweep) actually uses **ARP** requests/replies by default: not ICMP; even though it looks like a "ping scan." Confirm with `--packet-trace`. To force real ICMP Echo behavior for testing/comparison, combine `-PE` with `--disable-arp-ping`.

### NSE: all 14 script categories
`auth`, `broadcast`, `brute`, `default` (= `-sC`), `discovery`, `dos`, `exploit`, `external`, `fuzzer`, `intrusive`, `malware`, `safe`, `version`, `vuln`.

### Dropped vs rejected packets (how to tell a firewall is there)
- **Dropped**: no response at all -> Nmap reports `filtered` (after `--max-retries`, default 10, times out).
- **Rejected**: explicit response -> TCP gets back an RST; ICMP gets an error code such as Net/Host/Port/Proto Unreachable or *Prohibited variants.
- **ACK scan (`-sA`) trick**: sends only an ACK (no full handshake attempt), which many stateless/simple firewalls pass through since it looks like an established connection's reply. If you get RST back, the port is **unfiltered** (reachable, but can't tell open/closed); no response/ICMP error = filtered. Very useful for mapping firewall rules even when you can't tell real port state.
- **Source port trick**: some firewalls trust specific source ports (e.g. 53/DNS) more than others: `nmap --source-port 53 -p<port> <target>` (or `ncat --source-port 53 <target> <port>` to manually confirm) can slip past weak rulesets that don't filter traffic appearing to originate from DNS.
- **Decoys (`-D RND:5`)**: inserts N randomized source IPs around your real one in the packet headers sent, to obscure which one is the real attacker among a noisy set: only works well if the decoy IPs are actually alive (dead decoys can trigger SYN-flood protections and block the real host's traffic too). Combine with `-S <spoofed-ip> -e <iface>` to manually set a specific source IP instead of random ones.
- **IDS vs IPS**: IDS is passive: detects and alerts only; IPS is active; automatically blocks/drops based on configured rules. Testing from multiple VPS/IPs helps determine if you've been blocked (IPS-style) vs just logged (IDS-style).

## Tools & Commands
Official module cheatsheet, plus common flags (noted where inferred from standard Nmap docs because the cheatsheet UI truncated the flag label):

### Target specification

```
nmap 10.10.10.0/24                        # scan a network range
```

### Host discovery / ping scans

```
nmap -sn <target>                         # disable port scan, ping sweep only
nmap -Pn <target>                         # disable host discovery (skip ping), assume host is up
nmap -PE <target>                         # ICMP Echo Request ping scan
nmap --packet-trace <target>              # show every packet sent/received
nmap --reason <target>                    # show why Nmap concluded a given port state
nmap --disable-arp-ping <target>          # disable ARP ping requests (local-subnet scans)
nmap --dns-server <ns> <target>           # use a specific DNS server for resolution
nmap -n <target>                          # disable DNS resolution entirely (standard flag, speeds up scans)
```

### Port selection

```
nmap --top-ports=<num> <target>           # scan the N most common ports
nmap -p- <target>                         # scan all 65535 ports
nmap -p22-110 <target>                    # scan a port range
nmap -p22,25 <target>                     # scan specific ports
nmap -F <target>                          # fast scan, top 100 ports
```

### Scan types

```
nmap -sS <target>                         # TCP SYN ("half-open") scan -- default if run as root
nmap -sT <target>                         # TCP connect scan -- default if not root
nmap -sA <target>                         # TCP ACK scan -- used to map firewall filtering
nmap -sU <target>                         # UDP scan
```

### Service / version / script detection

```
nmap -sV <target>                         # service/version detection
nmap -sC <target>                         # run default NSE scripts
nmap --script <script> <target>           # run specific NSE script(s), comma-separated or glob
nmap -O <target>                          # OS detection
nmap -A <target>                          # OS detection + version detection + script scan + traceroute
locate scripts/<name>                     # find available NSE scripts by keyword
```

### Evasion / spoofing

```
nmap -D RND:5 <target>                    # use 5 random decoy IPs
nmap -e <iface> <target>                  # specify network interface
nmap -S 10.10.10.200 <target>             # spoof source IP
nmap -g <port> <target>                   # (or --source-port) spoof source port
nmap -f <target>                          # fragment packets (standard evasion flag)
nmap --mtu <size> <target>                # set custom MTU for fragmentation
```

### Output

```
nmap -oA filename <target>                # all formats
nmap -oN filename <target>                # normal format
nmap -oG filename <target>                # grepable format
nmap -oX filename <target>                # XML format
```

### Performance / timing

```
nmap --max-retries <num> <target>
nmap --stats-every=5s <target>
nmap -v / -vv <target>                    # verbose / very verbose
nmap --initial-rtt-timeout 50ms <target>
nmap --max-rtt-timeout 100ms <target>
nmap --min-rate 300 <target>              # min packets sent per second
nmap -T<0-5> <target>                     # timing template, 0=paranoid .. 5=insane
```

### Common full-scan combo used throughout the path

```
nmap -sC -sV -oA nmap/initial <target>                 # quick default scripts + versions, saved to file
nmap -p- --min-rate=1000 -T4 <target>                  # fast full port scan first, then target found ports with -sC -sV
```

## Enumeration
Typical two-pass workflow used throughout the whole CPTS path:
1. `nmap -p- --min-rate=1000 -T4 -oN allports.txt <target>` -- find every open port fast.
2. `nmap -sC -sV -p<found-ports> -oN targeted.txt <target>` -- deep dive only on what's open (scripts + versions).
3. Manually interact with interesting services (banner grab via `nc`/`openssl s_client`, browse web ports, etc.) -- don't stop at automated output.

## Exploitation / Technique Walkthrough
Not directly applicable: this module is pure recon/enumeration. Found services feed into Footprinting (04), Attacking Common Services (11), and the web modules.

## Privilege Escalation Notes
Not applicable to this module.

## Cheat Sheet / Quick Reference
- Default scan without root = `-sT` (connect scan); with root = `-sS` (SYN scan).
- `-Pn` when ICMP/ping seems blocked but you suspect the host is up.
- Always sanity check UDP results (`-sU`) with more time/retries -- false "closed" is common.
- `-A` is "give me everything" (OS + version + scripts + traceroute) but noisy/slow -- good for a single confirmed interesting host, not a whole /24.
- Save every scan (`-oA`) -- you'll want to grep/diff them later and reference them in your report.

## Related HTB Machines / Labs
- Module includes dedicated Firewall/IDS-IPS Evasion labs (Easy/Medium/Hard) -- practice evasion flags (`-D`, `-S`, `-f`, `--mtu`, source port spoofing) against a simulated filtered target.

## Gotchas & Lessons Learned
- A tool saying a port is "closed" is not proof there's nothing there -- revisit with different timing/retries/evasion options before ruling a port out.
- UDP scans need patience; don't skip them just because they're slow -- SNMP/DNS/TFTP misconfigs live here.
- Evasion techniques are a real engagement skill (stealthy/hybrid-evasive assessments from Module 1), not just a lab gimmick.
