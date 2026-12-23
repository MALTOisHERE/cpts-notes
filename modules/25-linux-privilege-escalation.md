---
title: "Linux Privilege Escalation"
description: "CPTS field notes for HTB Academy module 25, Linux Privilege Escalation: condensed concepts, exact commands and a cheat sheet."
---

## Overview
Linux privesc is mostly about **thorough enumeration first, exploitation second**. Almost every path below is found by systematically checking: kernel/OS version, running services, user/group context, sudo rights, SUID/SGID binaries, cron jobs, writable files/paths, credentials lying around, and container/orchestration group memberships. Manual enumeration should always be paired with automated tools (LinPEAS, LinEnum, pspy, lynis) but understanding the manual commands is what the exam tests.

## Key Concepts
- Enumeration categories: OS/kernel, running services, processes, users/groups, sudo rights, SUID/SGID, cron, unmounted filesystems, writable dirs/files, credentials in configs/history/SSH keys.
- `/etc/passwd` fields: `username:password:UID:GID:comment:home:shell`. Hash prefixes: `$1$` MD5, `$5$` SHA-256, `$6$` SHA-512, `$2a$` BCrypt, `$7$` Scrypt, `$argon2i$` Argon2.
- Privileged groups that grant effective root: `lxd`/`lxc`, `docker`, `disk`, `adm` (log read only, not root).
- PATH abuse, wildcard abuse, shared library/RUNPATH hijacking, LD_PRELOAD, Python library hijacking: all abuse "something trusted loads attacker-controlled code/config".
- Capabilities (`setcap`/`getcap`) are a finer-grained alternative to full root that can still be abused (`cap_setuid`, `cap_dac_override`, `cap_sys_admin`, etc.).
- Container tech (LXD/LXC, Docker, Kubernetes) frequently provides a direct root/host-mount path once in the right group or with API access.
- Kernel exploits (Dirty COW, Dirty Pipe, netfilter CVEs) and sudo/polkit CVEs (Baron Samedit, Pwnkit) are "weaponized" 1-day bugs: identify version, find PoC, compile, run with caution (can crash the box).

## Tools & Commands
### Kernel / OS

```
uname -a
cat /etc/lsb-release /etc/os-release
lscpu
```

### Users / environment

```
whoami; id; hostname; ip a
sudo -l
env | grep PATH ; echo $PATH
cat /etc/passwd /etc/group
getent group sudo
lastlog
w
history
```

### Processes / services

```
ps aux | grep root
find /proc -name cmdline -exec cat {} \; 2>/dev/null | tr " " "\n"
netstat -rn ; route ; arp -a
apt list --installed
./pspy64 -pf -i 1000
```

### Credential hunting

```
grep 'DB_USER\|DB_PASSWORD' wp-config.php
find / ! -path "*/proc/*" -iname "*config*" -type f 2>/dev/null
ls ~/.ssh ; cat ~/.ssh/known_hosts
find / -type f \( -name "*_hist" -o -name "*_history" \) -exec ls -l {} \; 2>/dev/null
```

### SUID / SGID / capabilities

```
find / -user root -perm -4000 -exec ls -ldb {} \; 2>/dev/null
find / -user root -perm -6000 -exec ls -ldb {} \; 2>/dev/null
find /usr/bin /usr/sbin /usr/local/bin /usr/local/sbin -type f -exec getcap {} \;
sudo setcap cap_net_bind_service=+ep /usr/bin/vim.basic
```

### Writable files / cron

```
find / -path /proc -prune -o -type f -perm -o+w -print 2>/dev/null
ls -la /etc/cron.daily/ /etc/cron.d/
```

### Shared libraries

```
ldd /bin/ls
readelf -d payroll | grep PATH
gcc -fPIC -shared -o /development/libshared.so src.c
```

### GTFOBins cross-check

```
for i in $(curl -s https://gtfobins.org/api.json | jq -r '.executables | keys[]'); do
  if grep -q "$i" installed_pkgs.list; then echo "Check GTFO: $i"; fi
done
```

### NFS

```
showmount -e <target>
cat /etc/exports        # look for no_root_squash
```

### Kernel exploit hunt

```
searchsploit <kernel version>
```

## Enumeration
1. **Environment**: `whoami`/`id`/`hostname`/`ip a`, `/etc/os-release`, `$PATH`/`env`, `/etc/shells`, defenses (AppArmor/SELinux/iptables/ufw/Fail2ban), `/etc/passwd` + hash algo table, `/etc/group`, mounted (`df -h`) vs unmounted (`/etc/fstab`) filesystems, hidden files (`find / -type f -name ".*"`), `/tmp` vs `/var/tmp` retention.
2. **Services & internals**: network interfaces (`ip a`), `/etc/hosts`, `lastlog`/`w`/`history`, `/proc/*/cmdline` dump, installed packages + GTFOBins cross-reference, sudo version, binaries inventory, `strace` on commands, config file (`*.conf`) and script (`*.sh`) hunting, `ps aux | grep root`.
3. **Credential hunting**: webroot configs (WordPress `wp-config.php` style), `find -iname "*config*"`, SSH keys + `known_hosts` for lateral movement.
4. **Permissions**: SUID (`-perm -4000`)/SGID (`-perm -6000`) binaries, GTFOBins lookups, sudo rights (`sudo -l`, NOPASSWD entries), privileged group membership (`lxd`, `docker`, `disk`, `adm`).
5. **Scheduled tasks**: `/etc/cron.d`, `/etc/cron.daily`, world-writable scripts referenced by cron, confirm with `pspy64`.

## Exploitation / Technique Walkthrough

**PATH abuse**: if a directory in `$PATH` (or `.` added via `PATH=.:${PATH}`) is writable, drop a malicious script named after a common binary (e.g. `ls`) to hijack execution when a privileged process/script calls it by name instead of absolute path.

**Wildcard abuse (tar)**: a root cron job running `tar -zcf backup.tar.gz *` in a writable dir can be abused: create files literally named `--checkpoint=1` and `--checkpoint-action=exec=sh root.sh` plus a `root.sh` payload (e.g. appends a NOPASSWD sudoers line). When tar expands the wildcard, it parses these filenames as flags and executes the payload as root.

**Escaping restricted shells (rbash/rksh/rzsh)**: command injection (`ls -l \`pwd\``), command substitution (backticks), command chaining (`;`, `|`), env var manipulation, or defining shell functions that call unrestricted binaries.

**SUID/SGID + GTFOBins**: enumerate with `find / -user root -perm -4000/-6000`, cross-reference each binary against GTFOBins. Example: `sudo apt-get update -o APT::Update::Pre-Invoke::=/bin/sh` spawns a root shell via a Pre-Invoke hook.

**Sudo rights abuse**: `sudo -l` reveals NOPASSWD entries. Loosely-specified commands can be abused via built-in features, e.g. `sudo tcpdump ... -z /tmp/.test -Z root` runs `.test` (a reverse-shell script) as root via the `postrotate-command` option. **Always use absolute paths in sudoers** to prevent PATH abuse.

**Privileged groups**:
- `lxd`/`lxc`: import an Alpine/Ubuntu image, `lxc init <image> r00t -c security.privileged=true`, mount host `/` into the container (`lxc config device add r00t mydev disk source=/ path=/mnt/root recursive=true`), `lxc exec r00t /bin/sh` -> root on host via `/mnt/root`. Can also abuse an existing unsecured container template left on disk.
- `docker`: `docker run -v /root:/mnt -it ubuntu` mounts host dir, retrieve/add SSH keys. If the docker socket (`/var/run/docker.sock` or inside a container at a custom path) is writable even without group membership: `docker -H unix:///var/run/docker.sock run -v /:/mnt --rm -it ubuntu chroot /mnt bash`.
- `disk`: full `/dev` access -> `debugfs` to read the filesystem as root.
- `adm`: read-only access to `/var/log`: info gathering, not direct root.

**Capabilities**: `getcap` enumerates set capabilities; `cap_dac_override` on `/usr/bin/vim.basic` lets you bypass file permission checks: `echo -e ':%s/^root:[^:]*:/root::/\nwq!' | /usr/bin/vim.basic -es /etc/passwd` clears root's password field, then `su` with no password.

**Vulnerable services (Screen 4.5.0)**: `screen_exploit.sh` abuses missing permission checks on log files to overwrite `/etc/ld.so.preload`, loading a malicious shared object that chowns/chmods a rootshell binary to SUID root.

**Cron job abuse**: find world-writable scripts run by cron (`find / -perm -o+w -type f`), confirm execution with `pspy64`, append a reverse-shell one-liner to the end of the script (preserve original functionality, keep a backup).

**LXD (detailed)**: containers (OS-level, share kernel) vs VMs (hardware-level). Check `id` for `lxd`/`lxc` group. Import an existing unsecured template image if present, or your own; `lxc init ... -c security.privileged=true` disables isolation; mount host `/` at `/mnt/root` inside the container for full host read/write as root.

**Docker (detailed)**: client/daemon architecture; Docker Compose for multi-container orchestration. Shared/volume-mounted directories bridge host and container; check container filesystem for unusual non-standard mount paths and grab SSH keys (`cat /hostsystem/home/user/.ssh/id_rsa`). A writable/reachable `docker.sock` lets you enumerate running containers (`docker -H unix:///app/docker.sock ps`) and launch a new privileged container with the host root mounted in, then exec into it to read `/hostsystem/root/.ssh/id_rsa`. docker group membership, Docker SUID, or sudo rights over docker all grant equivalent root-level control.

**Logrotate**: if you have write access to a log file and logrotate (vulnerable versions: 3.8.6/3.11.0/3.15.0/3.18.0) runs as root, use the `logrotten` exploit: compile it, check whether `/etc/logrotate.conf` uses `create` or `compress` (determines which logrotten mode to use), prepare a reverse-shell payload file, run `./logrotten -p ./payload /tmp/tmp.log` while a listener waits.

**Miscellaneous**:
- Passive traffic capture via `tcpdump`/net-creds/PCredz if unprivileged users can sniff: may catch cleartext creds or crackable Net-NTLMv2/Kerberos hashes.
- NFS `no_root_squash` in `/etc/exports`: mount the share locally as root, copy over a SUID `/bin/sh`-spawning binary, `chmod u+s`, execute from the low-priv side for instant root.
- tmux shared session hijack: if a root-owned tmux socket (`tmux -S /shareds new -s debugsess`) is group-readable/writable by a group you belong to, simply `tmux -S /shareds` to attach and inherit root's session.

**Kubernetes**: K8s architecture: Control Plane (etcd 2379/2380, API server 6443, scheduler 10251, controller manager 10252, kubelet API 10250, read-only kubelet API 10255) + worker nodes/minions running pods. Anonymous/unauthenticated access to the Kubelet API (port 10250) can leak pod lists (`curl https://IP:10250/pods -k`) and, via `kubeletctl`, let you `exec` commands inside containers running as root, extract the pod's service-account token and `ca.crt` from `/var/run/secrets/kubernetes.io/serviceaccount/`, then use `kubectl --token=... --certificate-authority=ca.crt auth can-i --list` to check granted verbs. If you can create pods, craft a YAML that mounts the host's `/` into a new pod (`hostPath` volume) to read root's SSH key from the host filesystem.

**Kernel exploits**: identify kernel/distro via `uname -a` + `/etc/lsb-release`, search for a matching public PoC, compile with `gcc`, run (`chmod +x` first). Classic example: Dirty COW (CVE-2016-5195). Caution: can cause system instability on production systems.

**Shared libraries / LD_PRELOAD**: static (`.a`, compiled in) vs dynamic (`.so`, loaded at runtime) libraries. `ldd` shows a binary's dependencies. If sudoers has `env_keep+=LD_PRELOAD` for an entry, compile a malicious `.so` with an `_init()` function that `setuid(0)`/`system("/bin/bash")`, then `sudo LD_PRELOAD=/tmp/root.so <allowed command>` to get root.

**Shared object hijacking (RUNPATH)**: `ldd payroll` reveals a non-standard library path; `readelf -d payroll | grep PATH` confirms a writable RUNPATH directory. Identify the missing/expected symbol via the error message (e.g. `undefined symbol: dbquery`), write a `.so` defining that function to `setuid(0)` + spawn a shell, compile into the RUNPATH dir, re-run the SUID binary.

**Python library hijacking**: three vectors:
1. *Insecure write permissions*: if a sudo-runnable script imports a world-writable module (e.g. `psutil`), inject `os.system('id')` directly into the module's function body.
2. *Python library search path (`sys.path` order)*: if a higher-priority path (e.g. `/usr/lib/python3.8`) is writable and the real module lives in a lower-priority path, create your own module of the same name there with a matching function signature: Python imports the fake one first.
3. *PYTHONPATH env var*: if sudoers grants `SETENV` on the Python binary, run `sudo PYTHONPATH=/tmp/ /usr/bin/python3 script.py` pointing PYTHONPATH at a directory containing your malicious same-named module.

**Sudo CVEs**:
- **CVE-2021-3156 (Baron Samedit)**: heap-based buffer overflow in sudo 1.8.31 (Ubuntu 20.04), 1.8.27 (Debian 10), 1.9.2 (Fedora 33), etc. PoC (`blasty/CVE-2021-3156`) select target OS by number, run for root shell.
- **CVE-2019-14287**: sudo `<1.8.28` policy bypass: if sudoers allows running a command as a specific non-root user/ALL, `sudo -u#-1 <command>` resolves UID -1 to 0 (root) due to improper validation.

**Polkit**: `pkexec`/`pkaction`/`pkcheck` are polkit's sudo-equivalent tools; local authority rules live in `/etc/polkit-1/localauthority/50-local.d/*.pkla`. **CVE-2021-4034 (Pwnkit)**: memory corruption in `pkexec`, hidden 12+ years; compile the public PoC and run directly for instant root; no special prerequisites.

**Dirty Pipe (CVE-2022-0847)**: kernels 5.8–5.17, lets an unprivileged user with read access to a file overwrite its contents via a pipe-splicing bug (even root-owned files). `exploit-1` rewrites `/etc/passwd` to drop root's password requirement; `exploit-2 <suid-binary>` hijacks any SUID binary to spawn a root shell.

**Netfilter CVEs**: kernel packet-filtering subsystem (`iptables`/`arptables`); `CVE-2021-22555` (kernels 2.6–5.11, out-of-bounds write via message queue spraying), `CVE-2022-25636` (kernels 5.4–5.6.10, heap OOB write in `nf_dup_netdev.c`, can corrupt kernel, reboot required), `CVE-2023-32233` (use-after-free in nf_tables anonymous sets, up to kernel 6.3.1). All have public PoCs requiring compilation; treat as unstable/last-resort.

## Privilege Escalation Notes
Priority order when landing on a box: (1) `sudo -l` and SUID/GTFOBins: fastest, safest; (2) cron jobs and writable scripts/paths; (3) privileged group membership (lxd/docker/disk); (4) credential reuse from configs/history/SSH keys; (5) kernel/service/sudo/polkit CVEs as a last resort; these can crash the host, so confirm nothing faster exists first.

## Cheat Sheet / Quick Reference
```
uname -a ; cat /etc/lsb-release
sudo -l
find / -user root -perm -4000/-6000 -exec ls -ldb {} \; 2>/dev/null
find / -perm -o+w -type f 2>/dev/null
getcap -r / 2>/dev/null
id   # check lxd, lxc, docker, disk, adm groups
cat /etc/exports   # NFS no_root_squash
./pspy64 -pf -i 1000
./lynis audit system
PATH=.:${PATH} ; export PATH   # path hijack
sudo LD_PRELOAD=/tmp/root.so <cmd>
```

## Related HTB Machines / Labs
- Module's own Skills Assessment: INLANEFREIGHT public-facing web server, SSH access as low-priv user, 5 flags from htb-student up to root.

## Gotchas & Lessons Learned
- SUID bit on an *interpreted script* (Python/Bash) is ignored by Linux by default: it must be set on the interpreter binary itself to matter; rely on sudo rights instead for scripts.
- Kernel/netfilter exploits can crash or destabilize production systems: always confirm no safer path (sudo/SUID/cron/groups) exists first, and warn before running on anything but a lab/CTF box.
- Always back up a script before appending a payload to a cron-run file, and preserve its original functionality so the job doesn't visibly break.
- Sudoers entries without absolute paths are vulnerable to PATH abuse: a real hardening checkpoint, not just an attacker trick.
- `adm` group membership looks privileged but only grants log-reading, not direct root: don't assume every "security-sounding" group is an instant win.
