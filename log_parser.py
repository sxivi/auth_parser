#!/usr/bin/env python3
"""
Linux Authentication Log Parser & Anomaly Reporter
Parses systemd journal (journalctl) or syslog auth files for failed SSH/auth attempts
and summarizes top offending IPs and targeted usernames.
"""

import argparse
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

# Matches standard OpenSSH failed password/publickey lines in journalctl or auth.log
FAILED_SSH_PATTERN = re.compile(
    r"Failed (?:password|publickey) for (?P<invalid>invalid user )?"
    r"(?P<user>\S+) from (?P<ip>\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F:]+) port (?P<port>\d+)"
)

# Matches PAM authentication failure lines (su, sudo, sshd, login)
PAM_FAILURE_PATTERN = re.compile(
    r"pam_unix\((?P<service>[^:]+):auth\): authentication failure;.*?"
    r"(?:rhost=(?P<rhost>\S*))?.*?(?:user=(?P<user>\S+))?"
)


def read_journal_logs(since: str) -> list[str]:
    """Query systemd journal for SSH and PAM authentication events."""
    cmd = ["journalctl", "--no-pager", "-o", "short-iso", "--since", since]
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, check=True)
        return result.stdout.splitlines()
    except FileNotFoundError:
        sys.exit("Error: 'journalctl' not found on this system.")
    except subprocess.CalledProcessError as exc:
        sys.exit(f"Error running journalctl: {exc.stderr.strip()}")


def read_file_logs(filepath: Path) -> list[str]:
    """Read authentication logs from a flat file (e.g., /var/log/auth.log)."""
    if not filepath.is_file():
        sys.exit(f"Error: Log file not found: {filepath}")
    try:
        return filepath.read_text(encoding="utf-8", errors="replace").splitlines()
    except PermissionError:
        sys.exit(f"Error: Permission denied reading {filepath}. Try running with sudo.")


def analyze_lines(lines: list[str], threshold: int) -> None:
    """Parse log lines and print an aggregated security triage report."""
    ip_counts: Counter[str] = Counter()
    user_counts: Counter[str] = Counter()
    invalid_user_counts: Counter[str] = Counter()
    pam_service_counts: Counter[str] = Counter()
    total_ssh_failures = 0

    for line in lines:
        ssh_match = FAILED_SSH_PATTERN.search(line)
        if ssh_match:
            total_ssh_failures += 1
            ip = ssh_match.group("ip")
            user = ssh_match.group("user")
            is_invalid = bool(ssh_match.group("invalid"))

            ip_counts[ip] += 1
            user_counts[user] += 1
            if is_invalid:
                invalid_user_counts[user] += 1
            continue

        pam_match = PAM_FAILURE_PATTERN.search(line)
        if pam_match:
            service = pam_match.group("service")
            user = pam_match.group("user") or "unknown"
            rhost = pam_match.group("rhost")
            pam_service_counts[f"{service} (user={user})"] += 1
            if rhost:
                ip_counts[rhost] += 1

    print("=" * 60)
    print("LINUX AUTHENTICATION ANOMALY REPORT")
    print("=" * 60)
    print(f"Total log lines scanned : {len(lines)}")
    print(f"Failed SSH attempts     : {total_ssh_failures}")
    print(f"Unique source IPs       : {len(ip_counts)}")
    print("-" * 60)

    print("\n[Top Source IPs]")
    if ip_counts:
        for ip, count in ip_counts.most_common(10):
            flag = "  <-- [ALERT: THRESHOLD EXCEEDED]" if count >= threshold else ""
            print(f"  {ip:<22} {count:>4} failed attempts{flag}")
    else:
        print("  No failed remote IP attempts found.")

    print("\n[Top Targeted Usernames (SSH)]")
    if user_counts:
        for user, count in user_counts.most_common(10):
            inv_note = f" ({invalid_user_counts[user]} non-existent)" if user in invalid_user_counts else ""
            print(f"  {user:<22} {count:>4} attempts{inv_note}")
    else:
        print("  No failed SSH username attempts found.")

    if pam_service_counts:
        print("\n[Local / PAM Authentication Failures]")
        for entry, count in pam_service_counts.most_common(10):
            print(f"  {entry:<30} {count:>4} failures")

    print("=" * 60)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Parse Ubuntu journalctl or auth.log for failed authentication attempts."
    )
    parser.add_argument(
        "-f", "--file",
        type=Path,
        help="Path to an auth log file (defaults to live journalctl query if omitted)."
    )
    parser.add_argument(
        "--since",
        default="24 hours ago",
        help="Time window for journalctl (default: '24 hours ago')."
    )
    parser.add_argument(
        "-t", "--threshold",
        type=int,
        default=5,
        help="Failed attempt threshold to flag an IP as anomalous (default: 5)."
    )
    args = parser.parse_args()

    lines = read_file_logs(args.file) if args.file else read_journal_logs(args.since)
    analyze_lines(lines, args.threshold)


if __name__ == "__main__":
    main()