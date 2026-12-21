# KaliPrevSec | Linux application launch guard

Check a selected application from the filesystem root to its executable and
back. The guard refuses to start the program if a component fails the
ownership, permissions or identity checks. Only launches made through
`run` are covered. Existing processes and direct launches are unaffected.

### Try the guard

Run these from the repository root as a regular Linux user with Python 3.8+
and a mounted `/proc`. Use the Python entry point. The original compiled
binary does not contain the guard.

```sh
python3 -I privesc_scanner.py check /usr/bin/true
python3 -I privesc_scanner.py check --json /usr/bin/true
python3 -I privesc_scanner.py run /usr/bin/echo "Guarded launch"
```

The policy is conservative. Every component must be owned by root and
must deny group and other writes. Symbolic links and set-ID files are
rejected. Use `check` to see the reason for a refusal. An ALLOW decision
covers the path only. It cannot certify the program's behavior.

[Read the policy, limits and tests](prevention/README.md)

### Compatibility

The Python command displays help when started without arguments. An
unknown command exits with an error. The original scan modes remain
separate and require an explicit mode. Their reports can contain private
data. Keep those reports private and redact any sensitive values before
sharing. The legacy documentation below applies only to that scanner.

---

# KaliPrivEsc — Linux Privilege Escalation Scanner

A terminal-based security auditing tool built for Linux systems. It scans the local machine for privilege escalation risks — misconfigurations, weak permissions, exposed credentials, dangerous group memberships, and more. Designed for penetration testers, security researchers, and system administrators who want a fast, accurate, and actionable report.

---

## Requirements

- Linux (Kali, Ubuntu, Debian, or any derivative)
- Python 3.8+ **or** the compiled binary (no Python needed)
- `sudo` access recommended for full scan depth

---

## Getting Started

Navigate to the project folder:

```bash
cd ~/Kali\ Project
```

### Option A — Run the compiled binary (recommended)

```bash
sudo ./kaliprivesc full
```

### Option B — Run the Python script directly

```bash
sudo python3 privesc_scanner.py full
```

---

## Scan Modes

| Mode | Command | What it does |
|------|---------|--------------|
| `quick` | `sudo ./kaliprivesc quick` | Fast scan — sudo rules, groups, shadow file, cron, NFS, credentials |
| `full` | `sudo ./kaliprivesc full` | Deep scan — entire filesystem, all SUID binaries, all config files |
| `creds` | `./kaliprivesc creds` | Credential hunt only — passwords, API keys, SSH keys, `.env` files |
| `sudo` | `./kaliprivesc sudo` | Sudo and capability checks only |

---

## Saving Output

To keep a copy of the scan results:

```bash
sudo ./kaliprivesc full 2>&1 | tee scan_results.txt
```

A JSON report is also automatically saved to your home directory after every scan:

```
~/privesc_report_YYYYMMDD_HHMMSS.json
```

---

## What It Checks

### System & Kernel
- Kernel version detection with known CVE matching
- Sudo version checked against published vulnerabilities
- OS and distribution fingerprinting

### Users & Permissions
- `/etc/shadow` readability and empty password detection
- `/etc/passwd` write access
- World-writable files and directories owned by root
- SSH server configuration (root login, empty passwords, password auth)
- Readable SSH private keys in user home directories

### Sudo Rules
- Full `sudo -l` output analysis
- Detection of dangerous binaries allowed via sudo with exact exploitation steps
- NOPASSWD entries
- `LD_PRELOAD` and `PYTHONPATH` kept across sudo (library injection vector)
- Writable sudoers files

### SUID / SGID Binaries
- Scans the entire filesystem for SUID and SGID binaries
- Maps each binary against a database of known exploitable binaries
- Provides the exact command to exploit each finding

### File Capabilities
- Scans all binaries for Linux capabilities using `getcap`
- Covers 18 capability types including `cap_setuid`, `cap_dac_override`, `cap_sys_ptrace`, and `cap_sys_module`
- Each finding includes a description of the risk and exploitation path

### Group Membership
- Checks current user's groups against a list of dangerous ones
- Covers: `docker`, `lxd`, `disk`, `shadow`, `adm`, `kvm`, `ssl-cert`, `mysql`, `postgres`, and more
- Each dangerous group comes with the exact privilege escalation technique

### Credentials & Secrets
- Searches shell history files for sensitive commands
- Scans known credential locations: `.aws/credentials`, `.netrc`, `.git-credentials`, `wp-config.php`, and others
- Detects AWS access keys, database connection strings, private key headers, API tokens
- Checks environment variables for exposed secrets

### Cron Jobs
- Reads all system and user crontabs
- Checks whether scripts called from cron are writable by the current user
- Flags missing scripts that could be created and executed as root

### Systemd Services
- Scans `.service` files for writable permissions
- Checks if the binary pointed to by `ExecStart` is writable

### Network & SSH
- Lists open TCP ports
- Parses `sshd_config` for dangerous settings
- Checks root's `authorized_keys` for readability

### NFS
- Reads `/etc/exports` and flags `no_root_squash`, `no_all_squash`, and insecure share configurations

### Docker & Containers
- Detects if the tool is running inside a Docker or LXC container
- Checks for privileged container mode
- Flags accessible Docker socket (`/var/run/docker.sock`)

### PATH Hijacking
- Checks every directory in `$PATH` for world-writable or group-writable permissions
- Detects relative entries like `.` in PATH

### Library Hijacking
- Checks `ld.so.conf` and drop-in config files for writability
- Flags writable system library directories
- Checks Python `site-packages` directories for write access

### Live Download Monitor
- Runs in the background throughout the scan
- Watches `/tmp`, `/var/tmp`, `/dev/shm`, and `~/Downloads` for new or modified files
- Analyzes every new file for ELF binaries, credentials, and dangerous permissions in real time

---

## How Linux is Handled

The scanner works entirely through native Linux interfaces — no third-party dependencies are required at runtime:

- **Filesystem traversal** is done with `os.walk` respecting symlinks and skipping virtual filesystems like `/proc`, `/sys`, and `/dev` to avoid false results and hangs.
- **Permission checks** use `os.stat` and `stat` bitmasks directly against the kernel's inode data — the same method the kernel uses when enforcing access control.
- **Process inspection** reads from `/proc/<pid>/status`, `/proc/<pid>/exe`, and `/proc/<pid>/cmdline` — live data straight from the kernel, not from unreliable CLI tools.
- **Capabilities** are queried via `getcap` which reads `xattr` data from the filesystem, the same source the kernel checks before granting elevated privileges.
- **Group membership** is resolved using the `grp` and `pwd` modules against `/etc/passwd` and `/etc/group`, capturing both primary and supplementary groups.
- **Kernel CVE matching** parses the version string from `uname -a` and compares it against known vulnerable version ranges — no internet connection required.
- **Cron analysis** reads both system-wide crontabs (`/etc/cron*`) and per-user crontabs from `/var/spool/cron/crontabs`.
- **NFS** is checked by parsing `/etc/exports` directly, flagging unsafe export options that allow remote users to write as root.
- **Docker detection** checks for `/.dockerenv` and `/proc/1/cgroup` entries — reliable methods that work regardless of how the container was started.

All checks are run without modifying any system state. The tool is read-only.

---

## Output Color Guide

| Color | Meaning |
|-------|---------|
| 🔴 Red + Bold | CRITICAL — direct path to root |
| 🔴 Red | HIGH — significant risk |
| 🟡 Yellow | MEDIUM — worth investigating |
| 🔵 Cyan | LOW — informational risk |
| Grey | INFO — context only |

---

## Disclaimer

This tool is intended for use on systems you own or have explicit written permission to audit. Unauthorized use against systems you do not own is illegal. The authors are not responsible for misuse.
