"""Run only in the CI job's private mount namespace with a new tmpfs."""

import errno
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time


def attempt(target, uid, denied):
    try:
        subprocess.run(
            [str(target)],
            user=uid,
            group=uid,
            extra_groups=[],
            timeout=5,
            check=True,
            capture_output=True,
        )
    except PermissionError as exc:
        if not denied or exc.errno not in (errno.EPERM, errno.EACCES):
            raise
    else:
        if denied:
            raise AssertionError("The service allowed a prohibited launch")


def exercise(binary, root, mode):
    with tempfile.TemporaryFile(mode="w+b") as log:
        proc = subprocess.Popen([binary, mode, str(root)], stderr=log)
        try:
            deadline = time.monotonic() + 5
            while b"READY " not in os.pread(log.fileno(), 8192, 0):
                if proc.poll() is not None or time.monotonic() > deadline:
                    raise RuntimeError(os.pread(log.fileno(), 8192, 0))
                time.sleep(0.02)
            # Audit events are asynchronous. Keep each file's permissions
            # stable until the listener has recorded the matching event.
            for uid in (0, 65534):
                for name in ("normal", "group", "other", "setid", "normal"):
                    attempt(root / name, uid, mode == "enforce" and name != "normal")
            deadline = time.monotonic() + 3
            prefix = b"BLOCK " if mode == "enforce" else b"WOULD_BLOCK "
            while True:
                data = os.pread(log.fileno(), 8192, 0)
                if all(
                    prefix + b"reason=" + r in data
                    for r in (b"group-writable", b"other-writable", b"non-root-setuid")
                ):
                    break
                if time.monotonic() > deadline:
                    raise AssertionError(data)
                time.sleep(0.02)
            if proc.poll() is not None:
                raise RuntimeError("Listener exited early")
            print(mode, "passed for root and an ordinary account")
        finally:
            proc.terminate()
            proc.wait(timeout=5)
    attempt(root / "group", 65534, False)


def main(binary):
    if (
        os.getuid()
        or os.stat("/proc/self/ns/mnt").st_ino == os.stat("/proc/1/ns/mnt").st_ino
    ):
        raise SystemExit("Requires a separate, private mount namespace")
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        subprocess.run(
            [
                "mount",
                "-t",
                "tmpfs",
                "-o",
                "size=4m,mode=0755,nosuid,nodev",
                "tmpfs",
                folder,
            ],
            check=True,
        )
        try:
            for name, bits in (
                ("normal", 0o755),
                ("group", 0o775),
                ("other", 0o757),
                ("setid", 0o4755),
            ):
                target = root / name
                shutil.copyfile("/usr/bin/true", target)
                if name == "setid":
                    os.chown(target, 65534, 65534)
                target.chmod(bits)
            for mode in ("audit", "enforce"):
                exercise(binary, root, mode)
        finally:
            subprocess.run(["umount", folder], check=True)


if __name__ == "__main__":
    main(sys.argv[1])
