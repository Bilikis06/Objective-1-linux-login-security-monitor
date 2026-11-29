import json
import re
import ipaddress
import gzip
import sys
from pathlib import Path
from datetime import datetime, timedelta
from collections import defaultdict

with open("data/config.json") as f:
    config = json.load(f)

with open("data/assets.json") as f:
    assets = json.load(f)

WINDOW_MINUTES = config["window_minutes"]
LOG_YEAR = config["log_year"]

THRESHOLDS = {
    "High": 3,
    "Medium": 5,
    "Low": 10
}

DEFAULT_THRESHOLD = 3

if WINDOW_MINUTES <= 0:
    raise ValueError("Window must be positive.")

# Accept explicitly supplied files, or use all supported log files.
if len(sys.argv) > 1:
    log_files = [Path(name) for name in sys.argv[1:]]
else:
    log_files = sorted(
        path for path in Path("logs").glob("*")
        if path.is_file()
        and (
            path.name.endswith(".log")
            or path.name.endswith(".log.gz")
        )
    )

if not log_files:
    raise SystemExit("No supported authentication log files found.")

iso_pattern = re.compile(
    r"^(?P<time>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}) "
    r"(?P<host>\S+) sshd(?:\[\d+\])?:? (?P<message>.*)$"
)

ubuntu_pattern = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+"
    r"(?P<day>\d{1,2})\s+"
    r"(?P<time>\d{2}:\d{2}:\d{2}) "
    r"(?P<host>\S+) sshd(?:\[\d+\])?: "
    r"(?P<message>.*)$"
)

failed_pattern = re.compile(
    r"Failed password for (?:invalid user )?"
    r"(\S+) from ([0-9a-fA-F:.]+)"
)

success_pattern = re.compile(
    r"Accepted password for (\S+) from ([0-9a-fA-F:.]+)"
)

grouped_events = defaultdict(
    lambda: {
        "failed": 0,
        "successful": 0,
        "usernames": set()
    }
)

total_lines = 0
recognised_events = 0
ignored_lines = 0
malformed_lines = 0

Path("output").mkdir(exist_ok=True)

for log_path in log_files:
    try:
        opener = gzip.open if log_path.name.endswith(".gz") else open

        with opener(log_path, "rt", encoding="utf-8", errors="replace") as log:
            for line in log:
                total_lines += 1
                line = line.strip()

                if not line:
                    ignored_lines += 1
                    continue

                match = iso_pattern.match(line)

                try:
                    if match:
                        timestamp = datetime.strptime(
                            match.group("time"), "%Y-%m-%dT%H:%M:%S"
                        )
                    else:
                        match = ubuntu_pattern.match(line)

                        if not match:
                            if "sshd" in line and (
                                "Failed password" in line
                                or "Accepted password" in line
                            ):
                                malformed_lines += 1
                            else:
                                ignored_lines += 1
                            continue

                        timestamp = datetime.strptime(
                            f"{LOG_YEAR} {match.group('month')} "
                            f"{match.group('day')} {match.group('time')}",
                            "%Y %b %d %H:%M:%S"
                        )

                except ValueError:
                    malformed_lines += 1
                    continue

                host = match.group("host")
                message = match.group("message")

                failed = failed_pattern.search(message)
                successful = success_pattern.search(message)

                if failed:
                    outcome = "failed"
                    username, ip_address = failed.groups()
                elif successful:
                    outcome = "successful"
                    username, ip_address = successful.groups()
                else:
                    ignored_lines += 1
                    continue

                try:
                    ipaddress.ip_address(ip_address)
                except ValueError:
                    malformed_lines += 1
                    continue

                recognised_events += 1

                window_start = timestamp.replace(
                    minute=(timestamp.minute // WINDOW_MINUTES)
                    * WINDOW_MINUTES,
                    second=0,
                    microsecond=0
                )

                key = (host, ip_address, window_start)
                grouped_events[key][outcome] += 1
                grouped_events[key]["usernames"].add(username)

    except (OSError, EOFError) as error:
        print(f"Could not read {log_path}: {error}")
        raise SystemExit(1)

with open("output/aggregated_events.jsonl", "w") as output:
    for (host, ip, start), event in sorted(
        grouped_events.items(), key=lambda item: item[0][2]
    ):
        asset = assets.get(host, {
            "asset_id": "Unknown",
            "asset_type": "Unknown",
            "primary_address": "Unknown",
            "environment": "Unknown",
            "owner": "Unknown",
            "function": "Unknown",
            "criticality": "Unknown"
        })

        criticality = asset.get("criticality", "Unknown")
        threshold = THRESHOLDS.get(
            criticality, DEFAULT_THRESHOLD
        )

        failed_count = event["failed"]

        summary = {
            "host": host,
            "source_ip": ip,
            "window_start": start.isoformat(),
            "window_end": (
                start + timedelta(minutes=WINDOW_MINUTES)
            ).isoformat(),
            "failed_attempt_count": failed_count,
            "successful_attempt_count": event["successful"],
            "threshold": threshold,
            "alert": failed_count >= threshold,
            "usernames": sorted(event["usernames"]),
            "asset": asset
        }

        output.write(json.dumps(summary) + "\n")

with open("output/login_security_report.txt", "w") as report:
    report.write("LINUX LOGIN SECURITY REPORT\n")
    report.write("===========================\n\n")
    report.write(f"Log files processed: {len(log_files)}\n")
    report.write(f"Total log lines: {total_lines}\n")
    report.write(f"Recognised authentication events: {recognised_events}\n")
    report.write(f"Ignored lines: {ignored_lines}\n")
    report.write(f"Malformed records: {malformed_lines}\n")
    report.write(f"Time window: {WINDOW_MINUTES} minutes\n\n")

    for (host, ip, start), event in sorted(
        grouped_events.items(), key=lambda item: item[0][2]
    ):
        asset = assets.get(host, {})
        criticality = asset.get("criticality", "Unknown")
        threshold = THRESHOLDS.get(
            criticality, DEFAULT_THRESHOLD
        )

        status = (
            "SUSPICIOUS ACTIVITY"
            if event["failed"] >= threshold
            else "BELOW DETECTION THRESHOLD"
        )

        report.write(f"Host: {host}\n")
        report.write(f"Source IP: {ip}\n")
        report.write(f"Failed attempts: {event['failed']}\n")
        report.write(f"Successful attempts: {event['successful']}\n")
        report.write(f"Asset criticality: {criticality}\n")
        report.write(f"Detection threshold: {threshold}\n")
        report.write(f"Classification: {status}\n")
        report.write("---------------------------\n")

print("Authentication log analysis completed.")
print("Log files processed:", len(log_files))
print("Total lines:", total_lines)
print("Recognised events:", recognised_events)
print("Ignored lines:", ignored_lines)
print("Malformed records:", malformed_lines)
print("Aggregated output: output/aggregated_events.jsonl")
print("Security report: output/login_security_report.txt")
