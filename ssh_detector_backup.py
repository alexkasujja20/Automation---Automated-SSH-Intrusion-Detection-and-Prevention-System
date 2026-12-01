
import re
import json
import argparse
import ipaddress

from collections import defaultdict, deque
from datetime import datetime, timezone


# Identify failed SSH password authentication
PATTERN = re.compile(
    r"Failed password for (?:invalid user )?\S+ "
    r"from (\S+) port \d+"
)


# Extract timestamp and IP address
def parse_log(line):
    match = PATTERN.search(line)

    if not match:
        return None

    try:
        timestamp = datetime.fromisoformat(
            line.split()[0].replace("Z", "+00:00")
        )

        if timestamp.tzinfo is None:
            timestamp = timestamp.replace(
                tzinfo=timezone.utc
            )

        ip = str(ipaddress.ip_address(match.group(1)))

        return timestamp, ip

    except (ValueError, IndexError):
        return None


# Analyse authentication failures
def analyse_logs(filename, threshold, window):

    attempts = defaultdict(deque)
    totals = defaultdict(int)
    alerts = []

    with open(filename, "r") as file:
        events = [
            event for line in file
            if (event := parse_log(line)) is not None
        ]

    for timestamp, ip in sorted(events):

        queue = attempts[ip]

        while queue and (
            timestamp - queue[0]
        ).total_seconds() >= window:
            queue.popleft()

        queue.append(timestamp)
        totals[ip] += 1

        if len(queue) == threshold:

            alert = {
                "ip_address": ip,
                "failed_attempts": len(queue),
                "detected_at": timestamp.isoformat(),
                "status": "Suspicious activity"
            }

            alerts.append(alert)

            print(
                f"[ALERT] Suspicious activity from {ip}"
            )
            print(f"Failed attempts: {len(queue)}")
            print(f"Detected at: {timestamp}")
            print("-" * 50)

    return {
        "threshold": threshold,
        "window_seconds": window,
        "total_failed_attempts": sum(totals.values()),
        "attempts_by_ip": dict(totals),
        "alerts": alerts
    }


# Save results to JSON
def save_report(report):

    with open("results/security_report.json", "w") as file:
        json.dump(report, file, indent=4)

    print("[+] Security report saved successfully.")


# Main program
def main():

    parser = argparse.ArgumentParser(
        description="SSH Intrusion Detection System"
    )

    parser.add_argument("logfile")

    parser.add_argument(
        "--threshold", type=int, default=5
    )

    parser.add_argument(
        "--window", type=int, default=60
    )

    args = parser.parse_args()

    if args.threshold < 1 or args.window < 1:
        parser.error("Threshold and window must be positive.")

    print("=" * 50)
    print("AUTOMATED SSH INTRUSION DETECTION SYSTEM")
    print("=" * 50)

    report = analyse_logs(
        args.logfile,
        args.threshold,
        args.window
    )

    print("Total failed attempts:",
          report["total_failed_attempts"])

    print("Suspicious activity alerts:",
          len(report["alerts"]))

    save_report(report)


if __name__ == "__main__":
    main()
