---
title: "Footprinting"
description: "CPTS field notes for HTB Academy module 04, Footprinting: condensed concepts, exact commands and a cheat sheet."
---

## Overview
Footprinting = active + passive enumeration of a target's infrastructure, hosts, and services to build a complete picture before attacking anything. HTB's **Enumeration Methodology** divides the whole pentest into 6 nested layers (exam-relevant):

| Layer | Focus | Info categories |
|---|---|---|
| 1. Internet Presence | Find all externally reachable infra | Domains, subdomains, vHosts, ASN, netblocks, IPs, cloud instances, security measures |
| 2. Gateway | Identify protections | Firewalls, DMZ, IPS/IDS, EDR, proxies, NAC, segmentation, VPN, Cloudflare |
| 3. Accessible Services | Understand each exposed service | Type, functionality, config, port, version, interface |
| 4. Processes | Understand data flow | PID, processed data, tasks, source, destination |
| 5. Privileges | Understand access rights | Groups, users, permissions, restrictions, environment |
| 6. OS Setup | Understand internal system config | OS type, patch level, network config, config files, sensitive files |

This module focuses mainly on **Layer 3 (Accessible Services)**. Key enumeration principles (from the "Enumeration Principles" section): (1) there is more than meets the eye: consider all viewpoints; (2) distinguish between what you see and don't see; (3) there are always ways to gain more info; understand the target, don't just smash blindly through "the wall" looking for one gap.

## Key Concepts

### Passive / OSINT-style Internet Presence recon
- **Certificate Transparency (crt.sh)**: `curl -s https://crt.sh/?q=<domain>&output=json | jq .`: RFC 6962 CT logs reveal subdomains from every cert ever issued (Let's Encrypt etc.), including ones a company forgot about.
- Resolve discovered subdomains to IPs with `host`, then note which belong to the company itself vs third-party-hosted (cannot test the latter without separate permission).
- **Shodan**: `shodan host <ip>` for each discovered IP: shows open ports/banners for internet-facing devices without touching them directly.
- **DNS records as recon**: `dig any <domain>`: A/AAAA (IP), MX (mail provider, e.g. Google Workspace), NS (hosting/DNS provider, often reveals registrar), TXT (SPF/DKIM/DMARC + third-party verification strings like `atlassian-domain-verification=`, `google-site-verification=`, `logmein-verification-code=`, each verification string tells you what third-party SaaS the company uses, e.g. Atlassian ⇒ Jira/Confluence, LogMeIn ⇒ centralized remote access = juicy target if compromised, Mailgun ⇒ SMTP/API relay worth testing for SSRF/IDOR).
- **Cloud resources**: look for S3 buckets/Azure blobs/GCP storage tied to the domain; Google dorks (`inurl:`, `intext:`) + company name/abbreviations; **GrayHatWarfare**: searches/filters public cloud storage by file type across AWS/Azure/GCP; **domain.glass**: shows Cloudflare/WAF status and more; leaked SSH private keys in buckets are a real, recurring finding.
- **Staff/OSINT**: LinkedIn job postings reveal the tech stack (languages, frameworks, DBs) a company uses, which narrows what vulnerabilities to look for later (e.g. a job post listing Flask/Django ⇒ look up Django security misconfig guides). Personal GitHub repos of employees can leak hardcoded secrets/JWTs/emails.

### Default vs dangerous settings pattern (applies to every service below)
HTB teaches each service the same way: show the **default config file**, then show which specific settings become **dangerous** when flipped (anonymous access, world-writable, no auth, verbose/debug logging, relaxed source restrictions). Memorize this pattern: it's the mental model the exam expects you to apply to any unfamiliar service.

## Tools & Commands (Official Cheatsheet, organized by service)

### Infrastructure-based (passive OSINT)
```bash
curl -s https://crt.sh/?q=<target-domain>&output=json | jq .      # Certificate transparency / subdomain discovery
for i in $(cat ip-addresses.txt); do shodan host $i; done          # Shodan scan each IP in a list
```

### FTP (TCP 21 control / 20 data)
```bash
ftp <FQDN/IP>                                    # Interactive FTP client
nc -nv <FQDN/IP> 21                              # Raw banner-grab / interact
telnet <FQDN/IP> 21                              # Same, via telnet
openssl s_client -connect <FQDN/IP>:21 -starttls ftp   # Encrypted FTPS interaction, also dumps the SSL cert (CN/org/email)
wget -m --no-passive ftp://anonymous:anonymous@<target>  # Mirror/download entire anonymous FTP tree
```
Active vs passive FTP: active = server connects back to client's announced port (breaks if client firewalled); passive = server announces a port for the client to connect to (firewall-friendly, now the default). vsftpd config at `/etc/vsftpd.conf`; `/etc/ftpusers` denies specific users FTP login even if they exist on the box. Dangerous: `anonymous_enable=YES`, `anon_upload_enable=YES`, `write_enable=YES`, `no_anon_password=YES`. `hide_ids=YES` masks real UID/GID as `ftp:ftp` in listings (hides who really owns files). `ls_recurse_enable=YES` lets `ls -R` dump the whole tree at once. Nmap: `ftp-anon` (anon login test + listing), `ftp-syst` (STAT command, banner/version/config). TFTP is the UDP, auth-less cousin: only `get`/`put`/`connect`/`status`, no directory listing, trusts only filesystem read/write perms.

### SMB (TCP 139 NetBIOS-SSN / 445 CIFS direct)
```bash
smbclient -N -L //<FQDN/IP>                      # Null-session share listing
smbclient //<FQDN/IP>/<share>                    # Connect to a share (get/put/!<local cmd>/ls -R etc.)
rpcclient -U "" <FQDN/IP>                        # MS-RPC interaction (srvinfo, enumdomains, querydominfo,
                                                  #   netshareenumall, netsharegetinfo <share>, enumdomusers,
                                                  #   queryuser <RID>, querygroup <RID>)
samrdump.py <FQDN/IP>                            # Impacket: dump users via SAMR
smbmap -H <FQDN/IP>                              # Share + permission overview
crackmapexec smb <FQDN/IP> --shares -u '' -p ''  # Null-session share enum (alias: netexec/nxc now)
enum4linux-ng.py <FQDN/IP> -A                    # All-in-one: shares, users, groups, policies, OS, dialects
```
SMB versions: CIFS≈SMB1 (NetBIOS, ports 137/138/139), SMB2 (Vista/2008, perf+signing+caching), SMB2.1 (locking), SMB3 (2012, multichannel, e2e encryption), SMB3.0.2/3.1.1 (2016/2019, integrity check, AES-128). Samba = Linux/Unix SMB/CIFS implementation (`smbd` = SMB daemon, `nmbd` = NetBIOS daemon); Samba v3+ can join AD, v4+ can *be* a DC. Config at `/etc/samba/smb.conf` (`[global]` + per-share sections). Dangerous share settings: `browseable=yes`, `read only=no`, `writable=yes`, `guest ok=yes`, `enable privileges=yes`, `create mask=0777`, `logon script=`/`magic script=` (RCE-adjacent). **RID brute-forcing** when `enumdomusers` is blocked but `queryuser <RID>` isn't: `for i in $(seq 500 1100); do rpcclient -N -U "" <IP> -c "queryuser 0x$(printf '%x\n' $i)" | grep "User Name\|user_rid\|group_rid" && echo ""; done`. `smbstatus` (server-side) shows who's connected to which share from where.

### NFS (TCP/UDP 111 rpcbind, 2049 NFS; NFSv4 collapses to a single port 2049)
```bash
showmount -e <FQDN/IP>                           # List exported shares
mount -t nfs <FQDN/IP>:/<share> ./target-NFS/ -o nolock   # Mount
umount ./target-NFS                              # Unmount
sudo nmap -p111,2049 -sV -sC <IP>                # rpcinfo NSE shows all registered RPC programs/ports
sudo nmap --script nfs* -p111,2049 <IP>          # nfs-ls (perms/listing), nfs-showmount, nfs-statfs
```
NFSv2 = old, UDP-only; NFSv3 = variable file size, better errors, not fully v2-compatible; NFSv4 = stateful, Kerberos, ACLs, single port, no portmapper needed. **No built-in auth**: trusts client-asserted UID/GID (UNIX-style), so UID/GID must line up between attacker and target for file access; only safe on trusted networks. Config: `/etc/exports` (`rw`/`ro`, `sync`/`async`, `secure`/`insecure`, `no_subtree_check`, `root_squash` vs dangerous `no_root_squash`, the latter lets root-owned uploaded files keep UID/GID 0, a privesc path). `nohide` + `insecure` are the other two dangerous flags. Privesc trick: if NFS share allows writing but SSH access is to a restricted user, upload a SUID shell to the share (if `no_root_squash`/writable as another user) then execute it through the already-authenticated SSH session.

### DNS (TCP/UDP 53; zone transfer = TCP only)
```bash
dig ns <domain> @<nameserver>                    # List nameservers
dig any <domain> @<nameserver>                   # Dump all visible records
dig axfr <domain> @<nameserver>                  # Zone transfer (misconfigured allow-transfer leaks EVERYTHING incl. internal hosts)
dig CH TXT version.bind <IP>                     # Server version banner (chaos-class query)
dnsenum --dnsserver <ns> --enum -p 0 -s 0 -o out.txt -f subdomains.list <domain>  # Subdomain brute-force
for sub in $(cat subdomains.txt); do dig $sub.<domain> @<ns> | grep -v ';\|SOA'; done  # Manual brute-force loop
```
Record types: A/AAAA (IP), MX (mail), NS (nameserver, reveals hosting provider), TXT (SPF/DKIM/DMARC/verification), CNAME (alias), PTR (reverse lookup), SOA (zone authority + admin email, `.` replaces `@`). DNS server roles: root server (ICANN, 13 globally, TLD authority) -> authoritative NS (binding answers for its zone) -> non-authoritative NS (caches/relays) -> caching server -> forwarding server -> resolver (local, non-authoritative). Config files: `named.conf` (+`.local`/`.options`/`.log`), zone file (`db.<domain>`, needs exactly 1 SOA + ≥1 NS record, a syntax error makes the WHOLE zone SERVFAIL), reverse zone file (`db.<reversed-octets>`, PTR records, `$ORIGIN x.x.x.in-addr.arpa`). Master = authoritative source; slave = pulls zone from master, compares SOA serial on a refresh timer. Dangerous: `allow-query`/`allow-recursion`/`allow-transfer` set too broadly (e.g. `any`): this is what makes AXFR zone transfer possible to anyone, often leaking **internal-only subdomains/IPs** not visible externally.

### SMTP (TCP 25 plain / 587 STARTTLS submission / 465 implicit TLS)
```bash
telnet <FQDN/IP> 25
HELO/EHLO <name>                                 # Session init; EHLO lists ESMTP extensions
VRFY <user>                                      # Enumerate valid mailbox/users (code 252 = "exists", if enabled)
MAIL FROM: <addr>  /  RCPT TO: <addr>  /  DATA   # Manually compose+send an email over telnet
sudo nmap -sC -sV -p25 <IP>                      # smtp-commands NSE (EHLO capability dump)
sudo nmap -p25 --script smtp-open-relay -v <IP>  # 16 different open-relay tests
```
Flow: MUA (client) -> MSA (submission/validation, often = relay) -> MTA (open relay = vulnerability) -> MDA (delivers to mailbox) -> POP3/IMAP (user reads it). SMTP has **no built-in delivery confirmation** and **no sender authentication**, which is why email spoofing/open-relay abuse exists; ESMTP/STARTTLS + SPF/DKIM/DMARC mitigate this. Config example: Postfix `/etc/postfix/main.cf`: dangerous: `mynetworks = 0.0.0.0/0` (open relay to the whole internet). Commands table: `AUTH PLAIN`, `HELO`/`RCPT TO`/`MAIL FROM`/`DATA`/`RSET`/`VRFY`/`EXPN`/`NOOP`/`QUIT`.

### IMAP (143 / 993 TLS) / POP3 (110 / 995 TLS)
```bash
curl -k 'imaps://<FQDN/IP>' --user <user>:<password>
openssl s_client -connect <FQDN/IP>:imaps
openssl s_client -connect <FQDN/IP>:pop3s
sudo nmap -sV -p110,143,993,995 -sC <IP>         # imap-capabilities / pop3-capabilities + embedded SSL cert info
```
IMAP = online/server-side mailbox management with folder sync across multiple clients (mail stays on server until deleted); POP3 = simpler, just list/retrieve/delete, typically downloads-and-removes. IMAP commands: `LOGIN`, `LIST "" *`, `CREATE`/`DELETE`/`RENAME` mailbox, `SELECT`/`UNSELECT`, `FETCH <id> all`, `CLOSE`, `LOGOUT`. POP3 commands: `USER`/`PASS`, `STAT`, `LIST`, `RETR <id>`, `DELE <id>`, `CAPA`, `RSET`, `QUIT`. Dovecot config options of interest: `auth_debug`/`auth_debug_passwords`/`auth_verbose_passwords` (if enabled, leak creds into logs), `auth_anonymous_username`.

### SNMP (UDP 161 queries / UDP 162 traps)
```bash
snmpwalk -v2c -c <community> <FQDN/IP>           # Walk the whole visible MIB tree
onesixtyone -c community-strings.list <FQDN/IP>  # Brute-force community string names
braa <community>@<IP>:.1.3.6.*                   # Fast OID brute-force once community string known
```
MIB = standardized tree-structured text format describing queryable OIDs (type/access/description) per device; OIDs are dot-separated integers, more dots = more specific. SNMPv1: no auth, no encryption. SNMPv2c: "community-based" (a plaintext shared secret acting like a password, `public`/`private` defaults) still no encryption. SNMPv3: real username/password auth + encryption, much more complex to configure (which is *why* v1/v2c linger in the wild). Config `/etc/snmp/snmpd.conf`: `rocommunity public default -V systemonly` etc. Dangerous: `rwuser noauth` (full read-write OID tree, no auth), `rwcommunity`/`rwcommunity6 <string> <addr>` (full RW access scoped to source). A misconfigured SNMP walk can leak OS version, installed package lists, contact email, sysLocation: a goldmine for further recon.

### MySQL/MariaDB (TCP 3306)
```bash
mysql -u <user> -p<password> -h <FQDN/IP>        # No space after -p!
show databases; use <db>; show tables; show columns from <table>; select * from <table> where <col>="<x>";
sudo nmap -sV -sC -p3306 --script mysql* <IP>    # mysql-info/mysql-enum/mysql-empty-password/mysql-brute etc.
```
LAMP/LEMP-stack central DB (WordPress etc. store headers/texts/users/passwords/links here). Config `/etc/mysql/mysql.conf.d/mysqld.cnf`. Dangerous settings: `user`/`password`/`admin_address` left in a world-readable config file; `debug`/`sql_warnings` on in production (verbose error leakage useful for SQLi chaining); `secure_file_priv` misconfigured (affects file read/write via SQL). **Always manually verify Nmap's `mysql-empty-password`/`mysql-brute` output**: false positives are common; confirm with a direct `mysql` login attempt. Default DBs: `information_schema`, `mysql`, `performance_schema`, `sys`.

### MSSQL (TCP 1433)
```bash
python3 mssqlclient.py <user>@<IP> -windows-auth    # Impacket client; SQL> select name from sys.databases
sudo nmap --script ms-sql-info,ms-sql-empty-password,ms-sql-xp-cmdshell,ms-sql-config,ms-sql-ntlm-info,ms-sql-tables,ms-sql-hasdbaccess,ms-sql-dac,ms-sql-dump-hashes --script-args mssql.instance-port=1433,mssql.username=sa,mssql.password= -sV -p1433 <IP>
```
Closed-source, Windows-native, strong .NET integration. Default system DBs: `master` (tracks all instance info), `model` (template for new DBs), `msdb` (SQL Agent jobs/alerts), `tempdb` (temp objects), `resource` (read-only system objects). Default auth = Windows Authentication (delegates to local SAM or AD, compromise of one domain account can cascade). Dangerous: unencrypted client connections, self-signed certs (spoofable), named pipes enabled, weak/default `sa` credentials left active. Other clients: SSMS (often has saved creds on an admin's workstation, a juicy lateral-movement target even off the DB server itself), mssql-cli, SQL Server PowerShell, HeidiSQL, SQLPro.

### Oracle TNS (TCP 1521)
```bash
sudo nmap -p1521 -sV --open <IP>                           # oracle-tns fingerprint
sudo nmap -p1521 -sV --open --script oracle-sid-brute <IP>  # Guess the SID
./odat.py all -s <IP>                                       # ODAT: brute-force creds + enumerate everything
sqlplus <user>/<pass>@<IP>/<SID>                             # Connect
sqlplus <user>/<pass>@<IP>/<SID> as sysdba                   # Elevated connection if account has the grant
./odat.py utlfile -s <IP> -d <SID> -U <user> -P <pass> --sysdba --putFile <remote-dir> <local-file> # Upload to webroot via PL/SQL
```
TNS = Oracle's networking layer (name resolution, connection mgmt, load balancing, security) built on top of TCP/IP. Config files: `tnsnames.ora` (client-side, maps service names -> host:port + SID), `listener.ora` (server-side, defines what the TNS listener serves and where). SID = unique instance identifier a client must specify to connect. Known default creds: Oracle 9 `CHANGE_ON_INSTALL`, `DBSNMP`/`dbsnmp`, famous test account `scott/tiger`. Password hashes live in `sys.user$` (`select name, password from sys.user$;`): crackable offline. File upload via `odat.py utlfile --putFile` into a known webroot (`/var/www/html` Linux, `C:\inetpub\wwwroot` Windows) is a direct path to a web shell if the DB and web server share a host.

### IPMI (UDP 623)
```bash
sudo nmap -sU --script ipmi-version -p623 <IP>
msf6 > use auxiliary/scanner/ipmi/ipmi_version
msf6 > use auxiliary/scanner/ipmi/ipmi_dumphashes   # Exploits a flaw in RAKP auth: server sends salted SHA1/MD5 hash of ANY valid user's password pre-auth
hashcat -m 7300 ipmi.txt -a 3 ?1?1?1?1?1?1?1?1 -1 ?d?u   # Crack dumped hash (mask = 8-char upper+digit, matches HP iLO factory default pattern)
```
BMC (Baseboard Management Controller) = out-of-band hardware management, works even if host OS is off/crashed: equivalent to physical access if compromised. Common BMCs: HP iLO, Dell iDRAC, Supermicro IPMI. **Default creds**: Dell iDRAC `root:calvin`; HP iLO `Administrator:<8-char random upper+digit string printed on a tag>`; Supermicro `ADMIN:ADMIN`. The IPMI 2.0 RAKP auth flaw is unfixable at the protocol level; mitigation is only long passwords + network segmentation. Real-world note from HTB: IPMI hash cracked once has repeatedly unlocked root SSH across many other boxes in the same environment due to password reuse.

### Linux Remote Management: SSH / Rsync / R-Services
```bash
ssh-audit.py <FQDN/IP>                                       # Protocol/cipher/key weaknesses, OpenSSH version
ssh <user>@<IP> -o PreferredAuthentications=password          # Force password-auth path (useful for scripted brute-force)
nc -nv <IP> 873 ; #list                                       # Rsync: list shares manually
rsync -av --list-only rsync://<IP>/<share>                    # Enumerate a share
rsync -av rsync://<IP>/<share> ./loot/                         # Pull all files; add -e ssh (or -e "ssh -p2222") if tunneled over SSH
rlogin <IP> -l <user>                                          # R-services: login w/ no password if trusted via .rhosts/hosts.equiv
rwho ; rusers -al <IP>                                          # List authenticated users network-wide
```
SSH auth methods: password, public-key, host-based, keyboard-interactive, challenge-response, GSSAPI. Public-key flow: server sends host key (client verifies/pins it) -> client proves identity by solving a crypto challenge with its private key -> session established; passphrase unlocks the private key once per session, not per server. Config `/etc/ssh/sshd_config` dangerous settings: `PasswordAuthentication yes` (brute-forceable), `PermitEmptyPasswords yes`, `PermitRootLogin yes`, `Protocol 1` (deprecated/MITM-able), `X11Forwarding yes` (had a 2016 CVE, OpenSSH 7.2p1 command injection), `AllowTcpForwarding`/`PermitTunnel` (pivoting risk). Banner format `SSH-<protoVer>-<softwareVer>` tells you both protocol compat and exact daemon build. **Rsync** (TCP 873, delta-transfer algorithm, often unauthenticated) exposes named "modules"/shares; always worth probing even without creds. **R-Services** (rcp/rexec/rlogin/rsh on ports 512/513/514, legacy pre-SSH Unix remote access): trust is based solely on `/etc/hosts.equiv` (global) and per-user `~/.rhosts` entries of `<user> <host>` pairs: the `+` wildcard (`+ +` = trust anyone from anywhere) is a classic total-bypass misconfiguration enabling password-less login as that user.

### Windows Remote Management: RDP / WinRM / WMI
```bash
sudo nmap -sV -sC -p3389 --script rdp* <IP>                    # rdp-enum-encryption (NLA/CredSSP support), rdp-ntlm-info (hostname/domain/build via NTLM leak)
./rdp-sec-check.pl <IP>                                         # Perl tool: detailed protocol/encryption support matrix
xfreerdp /u:<user> /p:"<password>" /v:<IP>                      # Linux RDP client (also rdesktop, Remmina)
sudo nmap -sV -sC -p5985,5986 <IP>                               # WinRM HTTP/HTTPS fingerprint
evil-winrm -i <IP> -u <user> -p <password>                       # WinRM shell
wmiexec.py <user>:"<password>"@<IP> "<command>"                 # Impacket: execute via WMI over DCOM (init on TCP135, then random port)
```
RDP = GUI remote access, TCP 3389 (UDP 3389 also possible), TLS since Vista but many hosts still accept weaker RDP-native encryption or present self-signed certs (spoofable/no identity guarantee). NLA (Network Level Authentication) requires creds before a full session is even established: good security practice when enabled. `--packet-trace` reveals Nmap's own RDP cookie (`mstshash=nmap`); a known IOC that can get a pentester's scan noticed/blocked by EDR, so be aware when stealth matters. WinRM = SOAP-based remote mgmt, TCP 5985 (HTTP)/5986 (HTTPS), must be explicitly enabled pre-Server2012 (enabled by default from 2012 on); pairs with WinRS for literal remote command execution. WMI = Microsoft's CIM/WBEM implementation, read/write access to nearly all OS settings, init over TCP135 then hands off to a dynamic high port; `wmiexec.py` is the classic Impacket tool for this once you have valid creds.

## Enumeration (quick reference, ports to always check in a footprinting pass)
FTP 21 · SSH 22 · Telnet 23 · SMTP 25/587/465 · DNS 53 · TFTP 69(UDP) · HTTP/S 80/443 · Kerberos 88 · POP3 110/995 · RPC 111(UDP/TCP) · NetBIOS 139 · IMAP 143/993 · SNMP 161/162(UDP) · LDAP/S 389/636 · SMB 445 · Rsync 873 · R-services 512/513/514 · MSSQL 1433 · Oracle TNS 1521 · NFS 2049 · MySQL 3306 · RDP 3389 · WinRM 5985/5986 · IPMI 623(UDP)

## Exploitation / Technique Walkthrough
No single guided machine walkthrough in this module (it's organized as one deep-dive section per service instead): but each service section above IS effectively a mini-walkthrough with real example output against `inlanefreight.htb`/`10.129.x.x` lab hosts. The three closing labs put it all together:
- **Easy lab**: internal DNS server; given creds `ceil:qwer1234` + a hint that employees discussed SSH keys on a forum: implies DNS zone transfer/AXFR to map internal hosts, then SSH key hunting (possibly via another footprinted service like an open share) to pivot onto the target and retrieve `flag.txt`.
- **Medium lab**: a server "everyone on the internal network has access to" (implies a broadly-shared service like SMB/NFS or a shared mail/file server): goal is to obtain credentials for a planted user `HTB`.
- **Hard lab**: an MX (mail) + internal backup/account management server: again retrieve creds for user `HTB`; mail server angle suggests SMTP/IMAP enumeration plus whatever backup-related service (possibly rsync/NFS/SMB) is exposed for account backups.

## Privilege Escalation Notes
This module is about *service-level* footprinting, not full privesc: but several service misconfigs documented here directly become privesc/initial-access vectors covered in depth elsewhere:
- NFS `no_root_squash` + writable share -> upload a SUID root shell, execute via an already-owned limited SSH session (classic NFS-to-root chain, detailed further in Linux Privilege Escalation module).
- SMB `writable` + `guest ok=yes` shares reachable from a web server's content root -> direct web shell upload path.
- Oracle TNS `odat.py utlfile --putFile` into a known webroot -> web shell if DB host doubles as web host.
- IPMI RAKP hash dump -> offline crack -> frequently reused on SSH/other services across the whole environment (password-reuse pivot).
- R-services `.rhosts`/`hosts.equiv` `+` wildcard -> direct unauthenticated login as a trusted user.

## Cheat Sheet / Quick Reference
See the **Tools & Commands** section above: it already mirrors and expands the official per-service cheatsheet with context. Keep in mind: a false-positive from an automated script (e.g. Nmap's `mysql-empty-password` or `mysql-brute`) must always be manually re-verified with a direct connection attempt before being trusted/reported.

## Related HTB Machines / Labs
- Footprinting Lab: Easy (internal DNS server; creds `ceil:qwer1234`; SSH-key hint)
- Footprinting Lab: Medium (broadly-shared internal server; retrieve `HTB` user creds)
- Footprinting Lab: Hard (MX + internal backup/account server; retrieve `HTB` user creds)
- Deep dives on specific services return later in: Attacking Common Services, Password Attacks, Active Directory Enumeration & Attacks, Linux/Windows Privilege Escalation.

## Gotchas & Lessons Learned
- Never trust a single automated tool's output blindly (Nmap NSE false positives on MySQL empty-password/brute are explicitly called out): always manually confirm with a direct client connection.
- `mysql -u root -p<password> -h <IP>`: **no space** after `-p`, or it's parsed as "prompt for password" instead.
- `hide_ids=YES` on vsFTPd masks real UID/GID ownership as `ftp:ftp`: don't assume anonymous listing always shows true ownership.
- Nmap's default RDP/other scan cookies (e.g. `mstshash=nmap`) are a known IOC: can flag you to EDR/threat hunters on a stealth-sensitive engagement; use `--packet-trace` to understand exactly what Nmap sends if you need to blend in.
- `dig axfr` zone transfer is one of the single highest-value quick wins in this whole module when `allow-transfer` is misconfigured: it can leak an entire **internal** subdomain list (DCs, workstations, backup servers) that would otherwise require a foothold to discover.
- Community strings (SNMP) and community-based auth have **zero encryption** even on v2c: assume any sniffed network traffic containing them is fully compromised.
- Always treat IPMI/BMC default creds and resulting cracked hashes as a password-reuse starting point for the rest of the internal network, not just the BMC itself.
