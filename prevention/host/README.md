# KaliPrevSec for Linux x86-64

Run `sha256sum -c SHA256SUMS` from this directory before installation.
The standalone guard bundles Python. The host service is a separate native
program. Neither is a set-ID executable.

## Check one application

As an ordinary user, run `./kaliprevsec check /usr/bin/true` for a path
report or `./kaliprevsec run /usr/bin/echo "Guarded launch"` to enforce the
two-pass path policy and Linux no_new_privs. Do not run this command as root.

## Monitor direct launches across accounts

The optional service uses fanotify on Linux 5.0+ with
`CONFIG_FANOTIFY_ACCESS_PERMISSIONS` and CAP_SYS_ADMIN. Use a test host
first. A system administrator must install and start it. It never starts
automatically when the repository is cloned or when the guard is used.

From the binary directory, install only on a machine you administer.
Review pre-existing files before replacing them.

```sh
sudo install -o root -g root -m 0755 kaliprevsecd /usr/local/sbin/kaliprevsecd
sudo install -o root -g root -m 0644 kaliprevsec@.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl start kaliprevsec@audit.service
sudo journalctl -u kaliprevsec@audit.service -b
```

Check the journal for the watched filesystems and `READY audit`. Review
`WOULD_BLOCK` records during a normal workload. These records show the
process ID, device, inode, owner and mode. Group-writable executables in
shared development directories may be legitimate.

After review, switch modes while retaining an administrator session for
recovery. Confirm `READY enforce` and check the journal for refusals.

```sh
sudo systemctl stop kaliprevsec@audit.service
sudo systemctl start kaliprevsec@enforce.service
sudo journalctl -u kaliprevsec@enforce.service -b
```

To persist the tested mode across reboots, use
`sudo systemctl enable kaliprevsec@enforce.service`. To stop and disable
both modes, run the following command.

```sh
sudo systemctl disable --now kaliprevsec@enforce.service kaliprevsec@audit.service
```

## Coverage

- Enforcement denies direct execution of group-writable or other-writable
  files and non-root-owned set-user-ID files. It also denies non-regular
  files or unavailable metadata when the kernel supplies a file descriptor.
  Audit mode only reports policy matches. Normal root-owned set-ID utilities
  remain available if their permissions pass.
- The service checks the file opened by the kernel. The interactive guard
  adds parent directory checks, a root ownership requirement and stricter
  set-ID restrictions. Neither establishes whether application logic is safe.
- Each mark covers the entire filesystem containing a listed directory,
  including other users' processes. Defaults are `/`, `/usr`, `/usr/local`,
  `/home`, `/opt`, `/srv`, `/tmp`, `/var`, `/var/tmp` and `/dev/shm` when
  present. To choose a different list, use a systemd override replacing
  ExecStart with the daemon, mode and absolute mount paths. Restart after
  mounting additional filesystems. Check the journal after restart.
- Existing processes, interpreted input files, anonymous memory and unmarked
  filesystems are outside the service's scope. A stopped service or kernel
  event overflow can leave gaps. Check for overflow warnings. No file
  permissions or running applications are modified.

See the Linux [fanotify documentation](https://man7.org/linux/man-pages/man2/fanotify_mark.2.html).
