# File Integrity Monitor (FIM)

A command-line File Integrity Monitoring tool written in Python. It takes a SHA-256 baseline snapshot of a directory tree and later compares a fresh scan against that baseline to detect new, deleted, or modified files — the same core concept behind blue team tools like Tripwire or OSSEC's file integrity checks.

## Why I built this

File integrity monitoring is a core detective control in a SOC — it's how you catch unauthorized changes to critical files (config files, binaries, web server directories, etc.) after the fact. I built this as a hands-on way to understand how FIM actually works under the hood before relying on production tools like Wazuh's built-in FIM module.

## Features

- **Baseline scanning** — recursively walks a target directory and records a SHA-256 hash for every file.
- **Multi-directory support** — baselines for different directories are stored side by side in the same file. Baselining a new directory doesn't erase the baseline for a previous one.
- **Scheduled scans** — the `baseline` and `check` commands emit JSON and exit codes suitable for Windows Task Scheduler.
- **Live progress** — terminal scans show how many files have been scanned and how many were hashed successfully.
- **Integrity checking** — re-scans a directory and compares it against its own saved baseline to report:
  - Deleted files
  - New files
  - Modified files (hash mismatch)
- **Timestamps** — command results include the scan start, finish, and applicable baseline time in UTC.
- **Error handling** — unreadable files and directories are reported as scan errors. A baseline is saved only after a complete scan.
- **Input validation** — rejects invalid menu choices and non-existent directory paths instead of failing silently.
- **Self-exclusion** — the tool excludes its own baseline file (`hashes.json`) from scans, so it never flags itself as a change.

## How it works

Baselines are stored in `hashes.json`, keyed by the absolute path of the directory they belong to:

```json
{
  "/home/user/ProjectA": {
    "timestamp": "2026-07-24T14:00:00+00:00",
    "path_format": "relative",
    "hashes": {
      "file1.txt": "abc123...",
      "file2.txt": "def456..."
    }
  }
}
```

1. **Baseline scan** walks the target directory, hashes every file with SHA-256, and saves that directory's entry in `hashes.json` beside the script. A successful run replaces that directory's previous baseline.
2. **Integrity check** hashes the current files and compares them with the saved baseline. A partial scan can report changes it confirmed in readable paths, along with the paths it could not check.

If an older baseline was created by entering a relative path in the menu, run checks from the original working directory until you create a new baseline. A newly created baseline can be checked from any working directory by passing the monitored directory's absolute path.

## Requirements

- Python 3.8 or later
- No external dependencies

## Usage

```bash
python File_integrity_monitoring.py
```

You'll see a simple menu:

```
File Integrity Monitoring

1. Baseline scan.
2. Integrity Check
3. Exit
```

- **Option 1**: Enter a directory path to create/update its baseline. Baselines for other directories are preserved.
- **Option 2**: Enter a directory path to check it against its own stored baseline. No need to re-baseline first — as long as that directory has been baselined at least once before.
- **Option 3**: Exit the tool.

### Command-line scans

```powershell
py -3 .\File_integrity_monitoring.py baseline 'C:\Data\Critical'
py -3 .\File_integrity_monitoring.py check 'C:\Data\Critical'
```

Each command prints one JSON record. Change paths and file or directory error paths are relative to the monitored directory. Use `finished_at` from the latest check with status `ok` or `changes` to see when the last complete check finished.

When stderr is a terminal, the progress counter refreshes about once a second as files finish. Stdout carries the JSON result.

| Exit code | Status | Meaning |
| --- | --- | --- |
| `0` | `ok` | Baseline saved or check completed with no changes |
| `1` | `changes` | Check completed and detected changes |
| `2` | `error` | Scan incomplete or a required baseline could not be loaded or saved |

### Schedule a check on Windows

Run `baseline` once against the trusted directory. Then create a Windows Task Scheduler task with your preferred trigger and a **Start a program** action. Enter `powershell.exe` as the program and paste the following into **Add arguments**, replacing the example paths with your own.

```text
-NoProfile -NonInteractive -Command "& 'C:\Path\To\python.exe' 'C:\Path\To\File_integrity_monitoring.py' check 'C:\Data\Critical' | Add-Content -LiteralPath 'C:\Logs\fim-checks.jsonl' -Encoding ASCII -ErrorAction Stop; exit $LASTEXITCODE"
```

Create the log directory before the first run and place it outside the monitored directory. Give the task account read access to the script, baseline, and monitored directory, and write access to the log. The task appends each JSON result and returns the Python exit code. Task Scheduler can show `0x1` for a complete check that found changes.

## Known limitations

This is a learning project, not a production-grade FIM tool. Some honest limitations:

- No real-time monitoring; it's scan-based, not event-driven (no `inotify`/filesystem watcher).
- No built-in alert delivery. Scheduled checks can append JSON results for a log collector.
- Baseline file (`hashes.json`) is stored in plaintext with no integrity protection of its own — in a real deployment, the baseline itself needs to be protected from tampering (e.g., stored off-host or signed).
- No history of past baselines per directory — each new baseline for a directory replaces that directory's previous one (by design, so you consciously "accept" a new trusted state, but it does mean no built-in audit trail of baseline changes over time).

## Roadmap / possible next steps

- Add a config file for excluding specific paths/extensions.
- Add logging (Python's `logging` module) instead of `print()` for better auditability.
- Support multiple hash algorithms as a configurable option.
- Explore real-time monitoring using `watchdog` or OS-level file system events.

## Author

Built by [SecOpsAli](https://github.com/mirzaspam) as part of an ongoing blue team portfolio.
