# KaliPrevSec | Linux execution protection

KaliPrevSec provides a guarded launcher for individual applications and an
optional host service for direct launches across accounts. Neither tool
changes file modes or stops existing processes.

| Component | What it checks | When it acts |
| --- | --- | --- |
| [kaliprevsec](prevention/README.md) | Ownership, permissions and identity of the executable and its parents in both directions | `check` reports a decision. `run` refuses unsafe launches and enables no_new_privs before executing an approved file. |
| [kaliprevsecd](prevention/host/README.md) | The file Linux opens for execution on a watched filesystem | Audit mode logs decisions. Enforcement mode blocks group-writable, other-writable and non-root-owned set-user-ID executables for all accounts. |

## Run the standalone guard

The [Linux x86-64 binaries](bin/linux-x86_64) were built and tested on
Ubuntu 24.04. Run from the repository root as a normal user. The guard
bundles Python and expects a mounted `/proc`.

```sh
(cd bin/linux-x86_64 && sha256sum -c SHA256SUMS)
bin/linux-x86_64/kaliprevsec check /usr/bin/true
bin/linux-x86_64/kaliprevsec run /usr/bin/echo "Guarded launch"
```

If you prefer source, use `python3 -I privesc_scanner.py check --json /usr/bin/true`
or `python3 -I privesc_scanner.py run /usr/bin/echo "Guarded launch"` with
Python 3.8+. The guard requires root-owned paths and rejects symlinks,
group or other writes and set-ID targets. Passing the path policy cannot
certify the application's behavior.

## Activate host protection

The service is **off until installed and started** by a Linux administrator.
From `bin/linux-x86_64`, follow the [audit, enforcement and rollback guide](prevention/host/README.md).
Check for false positives in audit mode first. The host policy covers direct
execution on marked filesystems. It does not inspect files supplied as
interpreter arguments. Use the launcher for the stricter parent checks.

## Build and verify

On Ubuntu 24.04 with a C compiler, Linux headers and python3-venv, run the
following from the repository root. The build writes to `dist/`.

```sh
python3 -B -m unittest discover -s prevention -v
python3 -m venv .build-env
. .build-env/bin/activate
python3 -m pip install pyinstaller==6.22.3
sh prevention/host/build.sh
```

The [Linux workflow](.github/workflows/prevention.yml) also verifies the
packaged command, validates the service unit, and tests both audit and
enforcement on a private temporary filesystem as root and a regular user.

## Legacy scanner

The original `kaliprivesc` scanner remains separate from the new
`kaliprevsec` launcher. The Python entry point shows help without arguments
and requires an explicit scan mode. Legacy reports can contain private data.
Keep reports private and redact sensitive values before sharing.
The following documentation applies only to the original scanner.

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
