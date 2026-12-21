"""Run with python3 -m unittest discover -s prevention -v."""

import contextlib
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, mock_open, patch

import kaliprevsec as guard

ENTRY = Path(__file__).resolve().parents[1] / "privesc_scanner.py"


def invoke(*args):
    return subprocess.run(
        [sys.executable, "-I", str(ENTRY), *args],
        timeout=10,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )


class CommandTests(unittest.TestCase):
    def test_help_by_default(self):
        result = invoke()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("KaliPrevSec", result.stdout)
        self.assertIn("check", result.stdout)
        self.assertIn("run", result.stdout)
        self.assertNotIn("[LIVE]", result.stdout)

    def test_typo_does_not_scan(self):
        result = invoke("chek", "/usr/bin/true")
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertEqual(result.stdout, "")

    def test_check_json_stdout(self):
        result = invoke("check", "--json", "../untrusted")
        self.assertEqual(result.returncode, 1, result.stderr)
        data = json.loads(result.stdout)
        self.assertEqual(data["decision"], "BLOCK")
        self.assertFalse(data["complete"])

    def test_failed_launch_stays_blocked(self):
        result = invoke("run", "relative")
        self.assertEqual(result.returncode, 126)
        self.assertEqual(result.stdout, "")
        self.assertIn("BLOCK", result.stderr)

    def test_missing_argument(self):
        self.assertEqual(invoke("run").returncode, 2)


class ExecReplaced(Exception):
    """Stand in for successful execve, which never returns to Python."""


def node(ino, mode=stat.S_IFDIR | 0o755, owner=0):
    return SimpleNamespace(
        st_dev=1, st_ino=ino, st_mode=mode, st_uid=owner, st_gid=0, st_ctime_ns=123
    )


class PathTests(unittest.TestCase):
    def setUp(self):
        self.path = "/opt/app"
        self.nodes = {10: node(1), 11: node(2), 12: node(3, stat.S_IFREG | 0o755)}
        self.fs = Mock(O_PATH=1, O_NOFOLLOW=2, O_CLOEXEC=4)
        self.fs.open.side_effect = [10, 11, 12]
        self.fs.fstat.side_effect = self.nodes.__getitem__
        self.fs.stat.side_effect = lambda name, **kw: self.nodes[
            {"/": 10, "opt": 11, "app": 12}[name]
        ]
        self.fs.getresuid.return_value = self.fs.getresgid.return_value = (1000,) * 3
        self.fs.getgroups.return_value = [1000]
        self.fs.execve.side_effect = ExecReplaced
        self.fs.supports_fd = {self.fs.execve}
        mocks = (
            patch.object(guard, "os", self.fs),
            patch.object(guard, "sys", Mock(platform="linux")),
        )
        for item in mocks:
            item.start()
            self.addCleanup(item.stop)

    def inspect(self, allowed=False):
        report = guard.Report(self.path)
        with guard.inspect_path(report) as fd:
            self.assertEqual(fd, 12 if allowed else None)
            self.fs.close.assert_not_called()
        self.assertEqual(report.allowed, allowed)
        self.assertEqual(self.fs.close.call_count, len(report.forward))
        return report

    def test_both_directions_and_pinned_parents(self):
        result = self.inspect(True)
        self.assertEqual(
            [row["path"] for row in result.forward], ["/", "/opt", self.path]
        )
        self.assertEqual(result.backward, [self.path, "/opt", "/"])
        self.fs.open.assert_any_call("app", 7, dir_fd=11)
        self.fs.stat.assert_any_call("opt", dir_fd=10, follow_symlinks=False)
        self.assertEqual(json.loads(result.render(True))["decision"], "ALLOW")

    def test_invalid_paths(self):
        for path in ("", "/", "app", "//app", "/a/../app", "/./app", "/app/", "/x\0"):
            with self.subTest(path=path), self.assertRaises(ValueError):
                guard.components(path)

    def test_mode_policy(self):
        for mode, uid, final in (
            (stat.S_IFDIR | 0o775, 0, False),
            (stat.S_IFDIR | 0o1777, 0, False),
            (stat.S_IFDIR | 0o755, 1000, False),
            (stat.S_IFREG | 0o755, 1000, True),
            (stat.S_IFREG | 0o757, 0, True),
            (stat.S_IFREG | 0o644, 0, True),
            (stat.S_IFREG | 0o4755, 0, True),
            (stat.S_IFREG | 0o2755, 0, True),
            (stat.S_IFIFO, 0, True),
            (stat.S_IFDIR, 0, True),
            (stat.S_IFREG, 0, False),
            (stat.S_IFLNK, 0, True),
        ):
            with self.subTest(mode=mode, uid=uid):
                report = guard.Report(self.path)
                guard.check_node(report, self.path, node(5, mode, uid), final)
                self.assertTrue(report.issues)

    def test_symlink_stops_descent(self):
        self.nodes[11] = node(2, stat.S_IFLNK | 0o777)
        self.assertFalse(self.inspect().complete)
        self.assertEqual(self.fs.open.call_count, 2)

    def test_missing_file(self):
        self.fs.open.side_effect = [10, 11, FileNotFoundError()]
        self.assertEqual(self.inspect().backward, ["/opt", "/"])

    def test_replaced_target(self):
        self.fs.stat.side_effect = [
            node(99, stat.S_IFREG | 0o755),
            self.nodes[11],
            self.nodes[10],
        ]
        self.assertIn("changed", self.inspect().issues[0]["reason"])

    def test_metadata_change(self):
        self.fs.fstat.side_effect = [
            *self.nodes.values(),
            self.nodes[12],
            node(2, stat.S_IFDIR | 0o777),
            self.nodes[10],
        ]
        self.assertEqual(self.inspect().issues[0]["path"], "/opt")

    def test_recheck_failure(self):
        self.fs.stat.side_effect = PermissionError()
        self.assertFalse(self.inspect().complete)

    def test_check_never_executes(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), patch.object(guard, "launch") as launch:
            self.assertEqual(guard.main(["check", "--json", self.path]), 0)
            self.assertEqual(json.loads(out.getvalue())["decision"], "ALLOW")
            launch.assert_not_called()

    def test_writable_parent_prevents_run(self):
        self.nodes[11].st_mode |= 0o002
        with patch.object(guard, "launch") as launch:
            self.assertEqual(guard.main(["run", self.path]), 126)
            launch.assert_not_called()

    def test_root_refused(self):
        self.fs.getresuid.return_value = (0, 0, 0)
        with self.assertRaises(ValueError):
            guard.launch(12, self.path, [])
        self.fs.execve.assert_not_called()

    def test_mixed_ids_refused(self):
        self.fs.getresuid.return_value = (1001, 1000, 1001)
        with self.assertRaises(ValueError):
            guard.launch(12, self.path, [])
        self.fs.execve.assert_not_called()

    def test_root_group_refused(self):
        self.fs.getgroups.return_value = [1000, 0]
        with self.assertRaises(ValueError):
            guard.launch(12, self.path, [])
        self.fs.execve.assert_not_called()

    def test_no_fallback_to_path(self):
        self.fs.supports_fd = set()
        with self.assertRaises(ValueError):
            guard.launch(12, self.path, [])
        self.fs.execve.assert_not_called()

    @contextlib.contextmanager
    def mock_target(self, header):
        with patch.object(guard, "lock_privileges") as lock:
            with patch("builtins.open", mock_open(read_data=header)):
                yield lock

    def test_exec_failure_reports_block(self):
        self.fs.execve.side_effect = PermissionError()
        with self.mock_target(b"\x7fELF"):
            self.assertEqual(guard.main(["run", self.path]), 126)
        self.fs.execve.assert_called_once()
        self.assertEqual(self.fs.close.call_count, 3)

    def test_stale_approval_cleared(self):
        report = guard.Report("/opt", complete=True)
        with guard.inspect_path(report) as fd:
            self.assertIsNone(fd)
        self.assertFalse(report.complete)

    def test_no_privilege_lock_no_execution(self):
        with patch.object(guard, "lock_privileges", side_effect=OSError()):
            self.assertEqual(guard.main(["run", self.path]), 126)
        self.fs.execve.assert_not_called()

    def test_pinned_exec_with_literal_arguments(self):
        with self.mock_target(b"\x7fELF") as lock:
            with self.assertRaises(ExecReplaced):
                guard.launch(12, self.path, ["two words", "$HOME"])
        lock.assert_called_once()
        self.fs.execve.assert_called_once_with(
            12,
            [self.path, "two words", "$HOME"],
            {"PATH": "/usr/bin:/bin", "LANG": "C"},
        )
        self.fs.set_inheritable.assert_not_called()

    def test_shell_script_descriptor(self):
        with self.mock_target(b"#!/bin/sh\nexit 0\n"):
            with self.assertRaises(ExecReplaced):
                guard.launch(12, self.path, [])
        self.fs.set_inheritable.assert_called_once_with(12, True)
        self.fs.execve.assert_called_once()

    def test_unsupported_interpreter(self):
        with self.mock_target(b"#!/usr/bin/env something\n"), self.assertRaises(
            ValueError
        ):
            guard.launch(12, self.path, [])
        self.fs.execve.assert_not_called()

    def test_verify_kernel_setting(self):
        with patch.object(guard.ctypes, "CDLL") as libc:
            libc.return_value.prctl.side_effect = [0, 0]
            with self.assertRaises(OSError):
                guard.lock_privileges()


@unittest.skipUnless(sys.platform == "linux", "Linux integration test")
class LinuxTests(unittest.TestCase):
    command = staticmethod(invoke)

    def test_directory_is_not_application(self):
        result = invoke("run", "/usr/bin")
        self.assertEqual(result.returncode, 126)
        self.assertIn("regular file", result.stderr)

    def test_launch_preserves_literal_args(self):
        if os.geteuid() == 0:
            self.skipTest("Requires a regular user")
        result = invoke("run", "/usr/bin/printf", "%s|%s", "two words", "$HOME")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "two words|$HOME")

    def test_child_exit_status(self):
        if os.geteuid() == 0:
            self.skipTest("Requires a regular user")
        result = invoke("run", "/usr/bin/false")
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(result.stderr, "")

    def test_real_path(self):
        result = self.command("check", "--json", "/usr/bin/true")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(json.loads(result.stdout)["backward"][-1], "/")

    def test_untrusted_script_never_runs(self):
        with tempfile.TemporaryDirectory() as folder:
            script = Path(folder) / "app"
            script.write_text("#!/bin/sh\necho executed\n")
            script.chmod(0o777)
            result = self.command("run", str(script))
            self.assertEqual(result.returncode, 126)
            self.assertEqual(result.stdout, "")
            self.assertIn("BLOCK", result.stderr)

    def test_symlink(self):
        with tempfile.TemporaryDirectory() as folder:
            link = Path(folder) / "link"
            link.symlink_to("/usr/bin/true")
            result = self.command("check", "--json", str(link))
            self.assertEqual(result.returncode, 1)
            self.assertIn("Symbolic links", result.stdout)

    def test_guarded_launch(self):
        if os.geteuid() == 0:
            self.skipTest("Run as an ordinary user to test an approved launch")
        result = self.command("run", "/usr/bin/cat", "/proc/self/status")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertRegex(result.stdout, r"(?m)^NoNewPrivs:\s+1$")


if __name__ == "__main__":
    unittest.main()
