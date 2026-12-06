# Linux Authentication Log Parser & Anomaly Reporter

A Python CLI utility that parses Ubuntu `systemd` journal (`journalctl`) or `/var/log/auth.log` files to detect failed SSH and PAM authentication attempts, aggregate counts by source IP and targeted username, and flag brute-force threshold anomalies.

## Features
- Reads live system logs via `journalctl` or flat syslog files (`--file`)
- Extracts source IPs, targeted usernames, and non-existent (`invalid user`) probes via regex
- Detects local PAM authentication failures (`sudo`, `su`, `sshd`)
- Flags source IPs exceeding a configurable failure threshold (`--threshold`)

## Usage
```bash
# Scan live systemd journal (last 24 hours)
./log_parser.py

# Scan /var/log/auth.log with a custom threshold
./log_parser.py --file /var/log/auth.log --threshold 5

# Run against included synthetic brute-force sample log
./log_parser.py --file sample_auth.log --threshold 5
