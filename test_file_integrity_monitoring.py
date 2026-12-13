import errno
import io
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import File_integrity_monitoring as fim


class ScanTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.workspace = Path(temporary.name)
        self.root = self.workspace / "monitored files"
        self.root.mkdir()
        self.baseline = self.workspace / "hashes.json"

    def test_unreadable_file_does_not_look_deleted_or_replace_baseline(self):
        blocked = self.root / "blocked.txt"
        deleted = self.root / "deleted.txt"
        for path in (blocked, deleted):
            path.write_text("original", encoding="utf-8")
        _, code = fim.run_scan("baseline", self.root, self.baseline)
        self.assertEqual(code, 0)
        original_baseline = self.baseline.read_bytes()
        deleted.unlink()

        with patch.object(fim, "file_hash_calc", side_effect=PermissionError("denied")):
            result, code = fim.run_scan("check", self.root, self.baseline)
            self.assertEqual(code, 2)
            self.assertEqual(result["deleted"], [deleted.name])
            self.assertEqual(result["errors"][0]["path"], blocked.name)

            _, code = fim.run_scan("baseline", self.root, self.baseline)
            self.assertEqual(code, 2)
            self.assertEqual(self.baseline.read_bytes(), original_baseline)

    def test_unreadable_directory_does_not_look_deleted(self):
        blocked = self.root / "blocked"
        blocked.mkdir()
        (blocked / "child.txt").write_text("original", encoding="utf-8")
        _, code = fim.run_scan("baseline", self.root, self.baseline)
        self.assertEqual(code, 0)

        def partial_walk(root, onerror):
            yield root, [blocked.name], []
            onerror(PermissionError(errno.EACCES, "denied", str(blocked)))

        with patch.object(fim.os, "walk", side_effect=partial_walk):
            result, code = fim.run_scan("check", self.root, self.baseline)
        self.assertEqual(code, 2)
        self.assertEqual(result["deleted"], [])
        self.assertEqual(result["errors"][0]["scope"], "directory")

    def test_cli_reports_timestamps_and_exit_codes(self):
        script = self.workspace / Path(fim.__file__).name
        shutil.copyfile(fim.__file__, script)
        monitored = self.root / "monitored.txt"
        monitored.write_text("original", encoding="utf-8")

        def cli(command):
            return subprocess.run(
                [sys.executable, str(script), command, str(self.root)],
                capture_output=True,
                text=True,
            )

        self.assertEqual(cli("check").returncode, 2)
        self.assertEqual(cli("baseline").returncode, 0)
        self.assertEqual(cli("check").returncode, 0)
        monitored.unlink()
        completed = cli("check")
        self.assertEqual(completed.returncode, 1)
        self.assertEqual(completed.stderr, "")
        result = json.loads(completed.stdout)
        self.assertEqual(result["deleted"], [monitored.name])
        self.assertEqual(result["status"], "changes")
        self.assertTrue(result["finished_at"].endswith("+00:00"))

    def test_terminal_counter_updates_before_scan_finishes(self):
        for name in ("first.txt", "second.txt"):
            (self.root / name).write_text("original", encoding="utf-8")
        terminal = io.StringIO()

        with patch.object(fim.sys, "stderr", terminal), patch.object(
            terminal, "isatty", return_value=True
        ):
            with patch.object(fim.time, "monotonic", side_effect=[0, 1, 1.5]), patch.object(
                fim, "file_hash_calc", side_effect=["digest", PermissionError()]
            ):
                _, code = fim.run_scan("baseline", self.root, self.baseline)

        self.assertEqual(code, 2)
        self.assertEqual(
            terminal.getvalue(),
            "\rFiles scanned: 0 (0 hashed)"
            "\rFiles scanned: 1 (1 hashed)"
            "\rFiles scanned: 2 (1 hashed)\n",
        )


if __name__ == "__main__":
    unittest.main()
