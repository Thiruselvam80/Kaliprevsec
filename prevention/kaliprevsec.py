"""KaliPrevSec: check a single Linux application path or guard its launch."""

import argparse
import ctypes
import json
import os
import stat
import sys
from contextlib import ExitStack, contextmanager
from dataclasses import asdict, dataclass, field


@dataclass
class Report:
    target: str
    forward: list = field(default_factory=list)
    backward: list = field(default_factory=list)
    issues: list = field(default_factory=list)
    complete: bool = False

    def reset(self):
        self.forward.clear()
        self.backward.clear()
        self.issues.clear()
        self.complete = False

    def deny(self, path, reason):
        self.issues.append({"path": path, "reason": reason})

    @property
    def allowed(self):
        return self.complete and not self.issues

    def render(self, machine=False):
        decision = "ALLOW" if self.allowed else "BLOCK"
        if machine:
            return json.dumps(dict(asdict(self), decision=decision), indent=2)
        lines = [f"KaliPrevSec  |  {decision}  |  {ascii(self.target)}"]
        for row in self.forward:
            lines.append(
                f"  {row['mode']}  uid={row['uid']} gid={row['gid']}  {ascii(row['path'])}"
            )
        if self.backward:
            lines.append("Rechecked: " + " -> ".join(map(ascii, self.backward)))
        for issue in self.issues:
            lines.append(f"  ! {ascii(issue['path'])}  {issue['reason']}")
        return "\n".join(lines)


def components(path):
    if not path.startswith("/") or "\0" in path:
        raise ValueError("Use an absolute Linux file path.")
    parts = path[1:].split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise ValueError("Use a file path without empty, '.' or '..' components.")
    return ["/"] + parts


def check_node(report, path, info, final):
    """Apply the installation policy. Return whether traversal can continue."""
    mode = info.st_mode
    report.forward.append(
        dict(path=path, mode=stat.filemode(mode), uid=info.st_uid, gid=info.st_gid)
    )
    if stat.S_ISLNK(mode):
        report.deny(path, "Symbolic links are not accepted.")
        return False
    if final and not stat.S_ISREG(mode):
        report.deny(path, "The application must be a regular file.")
        return False
    if not final and not stat.S_ISDIR(mode):
        report.deny(path, "Expected a parent directory.")
        return False
    if info.st_uid != 0:
        report.deny(path, "Owner is not root.")
    if mode & stat.S_IWGRP:
        report.deny(path, "Group write permission is enabled.")
    if mode & stat.S_IWOTH:
        report.deny(path, "Write permission for others is enabled.")
    if final:
        if not mode & 0o111:
            report.deny(path, "No execute bit is set.")
        if mode & (stat.S_ISUID | stat.S_ISGID):
            report.deny(path, "Set-ID applications are outside the launch policy.")
    return True


def identity(info):
    return (
        info.st_dev,
        info.st_ino,
        info.st_mode,
        info.st_uid,
        info.st_gid,
        info.st_ctime_ns,
    )


@contextmanager
def inspect_path(report):
    """Keep descriptors alive through the decision and any guarded exec."""
    report.reset()
    with ExitStack() as files:
        nodes = []
        current = "/"
        try:
            names = components(report.target)
            if sys.platform != "linux" or not hasattr(os, "O_PATH"):
                raise ValueError("Live checks require Linux with O_PATH support.")
            flags = os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC
            parent = None
            for index, name in enumerate(names):
                current = "/" if not index else current.rstrip("/") + "/" + name
                fd = os.open(name, flags, dir_fd=parent)
                files.callback(os.close, fd)
                info = os.fstat(fd)
                nodes.append((current, parent, name, fd, identity(info)))
                if not check_node(report, current, info, index == len(names) - 1):
                    break
                parent = fd
            else:
                report.complete = True
        except ValueError as exc:
            report.deny(report.target, str(exc))
        except (OSError, NotImplementedError) as exc:
            report.deny(current, f"Cannot inspect component ({type(exc).__name__}).")

        # Verify both the pinned object and its name in the pinned parent.
        for path, parent, name, fd, original in reversed(nodes):
            try:
                linked = os.stat(name, dir_fd=parent, follow_symlinks=False)
                if identity(os.fstat(fd)) != original or identity(linked) != original:
                    report.deny(path, "Identity or metadata changed during inspection.")
                report.backward.append(path)
            except (OSError, NotImplementedError):
                report.complete = False
                report.deny(path, "Cannot verify component on the return pass.")
        yield nodes[-1][3] if report.allowed else None


def lock_privileges():
    """Set and verify Linux no_new_privs on this single-threaded launcher."""
    set_nnp, get_nnp = 38, 39  # PR_SET_NO_NEW_PRIVS, PR_GET_NO_NEW_PRIVS
    prctl = ctypes.CDLL(None, use_errno=True).prctl
    prctl.argtypes = [ctypes.c_int] + [ctypes.c_ulong] * 4
    prctl.restype = ctypes.c_int
    if prctl(set_nnp, 1, 0, 0, 0) != 0 or prctl(get_nnp, 0, 0, 0, 0) != 1:
        raise OSError("Cannot confirm no_new_privs.")


def launch(fd, target, args):
    uids = os.getresuid()
    gids = os.getresgid()
    if (
        0 in uids
        or 0 in gids
        or 0 in os.getgroups()
        or len(set(uids)) != 1
        or len(set(gids)) != 1
    ):
        raise ValueError(
            "Run as a regular user with matching real, effective and saved IDs."
        )
    if os.execve not in os.supports_fd:
        raise ValueError("Python cannot execute by file descriptor on this host.")
    lock_privileges()
    # A shebang interpreter must be able to reopen the pinned script after exec.
    # Only inspect a regular file that already passed both checks.
    with open(f"/proc/self/fd/{fd}", "rb", buffering=0) as stream:
        header = stream.read(64)
    if header.startswith(b"#!"):
        if header.partition(b"\n")[0] not in (
            b"#!/bin/sh",
            b"#!/bin/bash",
            b"#!/usr/bin/bash",
            b"#!/usr/bin/dash",
        ):
            raise ValueError("Unsupported script interpreter or shebang options.")
        os.set_inheritable(fd, True)
    elif not header.startswith(b"\x7fELF"):
        raise ValueError("Expected an ELF program or a supported shell script.")
    os.execve(fd, [target, *args], {"PATH": "/usr/bin:/bin", "LANG": "C"})
    raise OSError("Execution unexpectedly returned.")


def main(argv=None):
    parser = argparse.ArgumentParser(
        description=__doc__,
        epilog="Use an absolute path. Only applications started with run are guarded.",
    )
    actions = parser.add_subparsers(dest="action", required=True)
    check = actions.add_parser("check", help="Check the path without executing it")
    check.add_argument("--json", action="store_true")
    check.add_argument("path")
    run = actions.add_parser("run", help="Check again and launch only on approval")
    run.add_argument("path")
    run.add_argument("args", nargs=argparse.REMAINDER)
    argv = sys.argv[1:] if argv is None else argv
    if not argv:
        parser.print_help()
        return 0
    options = parser.parse_args(argv)
    report = Report(options.path)
    with inspect_path(report) as fd:
        if options.action == "check":
            print(report.render(options.json))
            return 0 if report.allowed else 1
        if fd is not None:
            try:
                launch(fd, options.path, options.args)
            except ValueError as exc:
                report.deny(options.path, str(exc))
            except (AttributeError, NotImplementedError, OSError) as exc:
                report.deny(options.path, f"Guarded launch failed ({ascii(str(exc))}).")
        print(report.render(), file=sys.stderr)
        return 126


if __name__ == "__main__":
    sys.exit(main())
