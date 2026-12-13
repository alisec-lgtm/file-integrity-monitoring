import argparse
import hashlib
import json
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path


BASELINE_FILE = Path(__file__).resolve().with_name("hashes.json")


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def path_key(path):
    return os.path.normcase(os.path.abspath(path))


def state_paths(baseline_file):
    return (
        baseline_file,
        baseline_file.with_name(baseline_file.name + ".lock"),
        baseline_file.with_name(baseline_file.name + ".tmp"),
    )


def file_hash_calc(file_path):
    hasher = hashlib.sha256()
    with open(file_path, "rb") as file:
        for chunk in iter(lambda: file.read(65536), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def build_file_hashes(root, baseline_file, show_progress=False):
    hashes = {}
    errors = []
    unreadable_paths = set()
    excluded = {path_key(path) for path in state_paths(baseline_file)}
    files_scanned = 0

    def print_progress(end):
        print(
            f"\rFiles scanned: {files_scanned} ({len(hashes)} hashed)",
            file=sys.stderr,
            end=end,
            flush=True,
        )

    def directory_error(error):
        path = os.path.relpath(path_key(error.filename or root), root)
        unreadable_paths.add(path)
        errors.append({"path": path, "scope": "directory", "message": str(error)})

    if show_progress:
        print_progress("")
        next_update = time.monotonic() + 1

    for directory, _, files in os.walk(root, onerror=directory_error):
        for name in files:
            full_path = os.path.join(directory, name)
            key = path_key(full_path)
            if key in excluded:
                continue
            path = os.path.relpath(key, root)
            try:
                hashes[path] = file_hash_calc(full_path)
            except OSError as error:
                unreadable_paths.add(path)
                errors.append({"path": path, "scope": "file", "message": str(error)})
            files_scanned += 1
            if show_progress:
                now = time.monotonic()
                if now >= next_update:
                    print_progress("")
                    next_update = now + 1

    if show_progress:
        print_progress("\n")
    return hashes, errors, unreadable_paths


def load_all_baselines(baseline_file):
    try:
        with baseline_file.open(encoding="utf-8") as file:
            baselines = json.load(file)
    except FileNotFoundError:
        return {}
    if not isinstance(baselines, dict):
        raise ValueError("Expected a JSON object in the baseline store.")
    return baselines


def find_baseline(baselines, root):
    for stored_root, entry in baselines.items():
        if path_key(stored_root) == root:
            return entry
    raise ValueError("No baseline for this directory. Run the baseline command first.")


def load_baseline(baselines, root):
    entry = find_baseline(baselines, root)
    if (
        not isinstance(entry, dict)
        or not isinstance(entry.get("hashes"), dict)
        or not isinstance(entry.get("timestamp"), str)
    ):
        raise ValueError("Invalid baseline entry.")
    path_format = entry.get("path_format")
    if path_format not in (None, "relative"):
        raise ValueError("Unsupported baseline path format.")
    hashes = {}

    for stored_path, digest in entry["hashes"].items():
        if path_format == "relative" and not os.path.isabs(stored_path):
            full_path = path_key(os.path.join(root, stored_path))
        else:
            # Older baselines recorded paths as supplied to the menu.
            full_path = path_key(stored_path)
        if not full_path.startswith(os.path.join(root, "")) or full_path == root:
            raise ValueError(
                "Baseline path is outside this directory. If the baseline was "
                "created using a relative path, run the check from the original "
                "working directory or create a new baseline."
            )
        hashes[os.path.relpath(full_path, root)] = digest
    return hashes, entry["timestamp"]


def lock_baseline_store(file):
    # Closing the file releases the lock, including when a writer exits early.
    if os.name == "nt":
        import msvcrt

        file.seek(0)
        msvcrt.locking(file.fileno(), msvcrt.LK_LOCK, 1)
    else:
        import fcntl

        fcntl.flock(file, fcntl.LOCK_EX)


def save_baseline(root, hashes, timestamp, baseline_file):
    baseline_file, lock_path, temporary_path = state_paths(baseline_file)
    with lock_path.open("a+b") as lock_file:
        lock_baseline_store(lock_file)
        baselines = load_all_baselines(baseline_file)
        baselines = {
            stored_root: entry
            for stored_root, entry in baselines.items()
            if path_key(stored_root) != root
        }
        baselines[root] = {
            "timestamp": timestamp,
            "path_format": "relative",
            "hashes": hashes,
        }
        try:
            with temporary_path.open("w", encoding="utf-8") as file:
                json.dump(baselines, file, indent=2)
                file.flush()
                os.fsync(file.fileno())
            os.replace(temporary_path, baseline_file)
        finally:
            temporary_path.unlink(missing_ok=True)


def deletion_is_confirmed(path, unreadable_paths):
    if "." in unreadable_paths:
        return False
    while path:
        if path in unreadable_paths:
            return False
        path = os.path.dirname(path)
    return True


def run_scan(command, directory, baseline_file):
    root = path_key(directory)
    result = {
        "command": command,
        "root": root,
        "started_at": utc_now(),
        "errors": [],
    }
    exit_code = 0
    try:
        if command == "check":
            old_hashes, result["baseline_at"] = load_baseline(
                load_all_baselines(baseline_file), root
            )

        hashes, errors, unreadable_paths = build_file_hashes(
            root, baseline_file, show_progress=sys.stderr.isatty()
        )
        result["errors"] = errors
        result["files_hashed"] = len(hashes)
        if command == "baseline":
            if not errors:
                timestamp = utc_now()
                save_baseline(root, hashes, timestamp, baseline_file)
                result["baseline_at"] = timestamp
        else:
            result["added"] = sorted(hashes.keys() - old_hashes.keys())
            result["modified"] = sorted(
                path for path in hashes.keys() & old_hashes.keys()
                if hashes[path] != old_hashes[path]
            )
            result["deleted"] = sorted(
                path for path in old_hashes.keys() - hashes.keys()
                if deletion_is_confirmed(path, unreadable_paths)
            )
            if result["added"] or result["modified"] or result["deleted"]:
                exit_code = 1

        if errors:
            exit_code = 2
    except (OSError, ValueError) as error:
        result["errors"].append({
            "path": str(baseline_file),
            "scope": "baseline",
            "message": str(error),
        })
        exit_code = 2

    result["status"] = {0: "ok", 1: "changes", 2: "error"}[exit_code]
    result["finished_at"] = utc_now()
    return result, exit_code


def print_result(result):
    if result["command"] == "baseline" and result["status"] == "ok":
        print(f'[+] Baseline saved. {result["files_hashed"]} file(s) recorded.')
    if "baseline_at" in result:
        print(f'[i] Baseline taken at {result["baseline_at"]}')
    print(f'[i] Scan finished at {result["finished_at"]}')

    for category in ("deleted", "added", "modified"):
        if category in result:
            paths = result[category]
            print(f'{category.upper()}: {len(paths)}')
            for path in paths:
                print(f"    {path}")
    for error in result["errors"]:
        print(f'[x] {error["path"]} ({error["message"]})')


def interactive_menu():
    commands = {"1": "baseline", "2": "check"}
    while True:
        os.system("cls" if os.name == "nt" else "clear")
        print("\nFile Integrity Monitoring\n")
        print("1. Baseline scan\n2. Integrity check\n3. Exit\n")
        choice = input("Enter your choice: ").strip()
        if choice == "3":
            return 0
        if choice in commands:
            directory = input("Enter the root directory path: ").strip()
            if directory:
                result, _ = run_scan(commands[choice], directory, BASELINE_FILE)
                print_result(result)
            else:
                print("[x] Enter a directory path.")
        else:
            print("[x] Invalid choice. Please enter 1, 2, or 3.")
        input("Press Enter to continue...")


def main():
    parser = argparse.ArgumentParser(description="Monitor file integrity with SHA-256.")
    commands = parser.add_subparsers(dest="command")
    for command, description in (
        ("baseline", "Create or replace a directory baseline."),
        ("check", "Compare a directory with its saved baseline."),
    ):
        subparser = commands.add_parser(command, help=description)
        subparser.add_argument("directory", help="Directory to scan.")
    args = parser.parse_args()
    if args.command is None:
        return interactive_menu()
    if not args.directory:
        parser.error("a directory path is required")

    result, exit_code = run_scan(args.command, args.directory, BASELINE_FILE)
    print(json.dumps(result))
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
