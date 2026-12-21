# KaliPrevSec | Guarded application launch

Use this command to check one installed Linux application before starting it.
The guard bypasses the legacy scan routines. It never changes permissions,
kills processes, or intercepts applications started elsewhere.

## Getting started

Use an ordinary account on Kali or Debian with Python 3.8+, a mounted
`/proc`, and file-descriptor execution support. No pip packages are required.
Run from the repository root using a trusted copy of Python and this tool.

```sh
python3 -I privesc_scanner.py check /usr/bin/true
python3 -I privesc_scanner.py check --json /usr/bin/true
python3 -I privesc_scanner.py run /usr/bin/echo "Guarded launch"
```

On a standard installation, the first command checks four components in
order and verifies them in reverse. The last command prints `Guarded launch`
if all launch requirements pass. To see a blocked check without modifying
the machine, try `python3 -I privesc_scanner.py check /usr/bin`.
The final component is a directory.

| Command | Result |
| --- | --- |
| `check` | Shows the path decision, ownership, mode, return pass and reasons. Exits 0 for ALLOW or 1 for BLOCK. No execution. |
| `check --json` | Same check with a JSON object suitable for logs. Treat the paths as private. |
| `run` | Performs a fresh check. A refusal prints a report on stderr and exits 126. Successful execution replaces the launcher and returns the program's own status. |

## How the decision works

1. Start at `/`. Open each component relative to its open parent using Linux
   `O_PATH` and `O_NOFOLLOW`. Reject symlinks, ambiguous paths, non-directory
   parents, special files and unreadable metadata. Report the portion inspected
   when a check cannot continue.
2. Require UID 0 ownership at every level. Reject group or other write access,
   even for sticky directories. Require a regular target with at least one
   execute bit and neither set-user-ID nor set-group-ID. A program under a
   user-owned home directory will normally be blocked by design.
3. Walk back to root, comparing both the retained file descriptors and
   directory entries against the original device, inode, owner, group, mode
   and change time. Block any discrepancy or failed recheck.
4. For `run`, refuse root or group 0 and mismatched user/group IDs, set and verify Linux
   `no_new_privs`, and execute the checked descriptor. The launcher passes
   the arguments directly with only `PATH=/usr/bin:/bin` and `LANG=C`.
   There is no fallback to a new lookup of the target pathname.

An ALLOW decision covers the path policy only. The kernel still checks
execution permissions. Launch also requires a readable ELF program or a
script with an exact first line of `#!/bin/sh`, `#!/bin/bash`,
`#!/usr/bin/bash` or `#!/usr/bin/dash`. A supported script inherits its
descriptor so its interpreter can open it. Script names may appear as
descriptor paths, which can affect scripts that locate files relative to $0.

## Security boundary

Use this for trusted applications on trusted local filesystems. The policy
assumes trusted administrators, mounts, system interpreters, runtime libraries,
working directory and input arguments. It cannot detect malicious program
logic, validate file contents, audit every access-control mechanism, or make
the entire directory tree immutable. It does not inspect files passed as
arguments. A generic interpreter can still read other files.

Linux `no_new_privs` restricts privilege gains during execution. Existing
privileges and access rights remain. Do not use this as a privileged service,
as a sandbox for untrusted code, or as a substitute for system-wide controls.
For launches outside this command, see the separate [host service](host/README.md).

## Verification

```sh
python3 -B -m unittest discover -s prevention -v
```

The portable tests simulate file metadata and launch operations. The seven
Linux tests use real filesystem checks, verify that a rejected script produces
no output, reject a symbolic link and check `NoNewPrivs` inside a launched
process. Run them as a non-root user on a standard Kali or Debian installation
with `/usr/bin/true` and standard coreutils installed as regular files.

### References

- [Linux open(2) and O_PATH](https://man7.org/linux/man-pages/man2/open.2.html)
- [Linux PR_SET_NO_NEW_PRIVS](https://man7.org/linux/man-pages/man2/PR_SET_NO_NEW_PRIVS.2const.html)
- [File descriptor execution and scripts](https://man7.org/linux/man-pages/man3/fexecve.3.html)
