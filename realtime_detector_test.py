import os
import time
import json
from collections import defaultdict, deque
from datetime import datetime, timezone
from ssh_detector import parse_log

LOG_FILE = "logs/experiment_c_live.log"
ALERT_FILE = "results/experiment_c_alerts.jsonl"
os.makedirs("results", exist_ok=True)

with open(ALERT_FILE, "a"):
    pass

THRESHOLD = 5
WINDOW = 60

attempts = defaultdict(deque)

print("=" * 50)
print("REAL-TIME SSH INTRUSION DETECTION SYSTEM")
print("=" * 50)
print(f"Monitoring: {LOG_FILE}")
print(f"Threshold: {THRESHOLD} failed attempts")
print(f"Time window: {WINDOW} seconds")
print("Waiting for authentication events...")
print("-" * 50)

try:
    with open(LOG_FILE, "r") as logfile:

        # Start monitoring new log entries
        logfile.seek(0, 2)

        while True:
            line = logfile.readline()

            if not line:
                time.sleep(0.5)
                continue

            event = parse_log(line)

            if event is None:
                continue

            timestamp, ip = event

            queue = attempts[ip]

            while queue and (
                timestamp - queue[0]
            ).total_seconds() >= WINDOW:
                queue.popleft()

            queue.append(timestamp)

            print(
                f"[FAILED LOGIN] {ip} | "
                f"Attempts: {len(queue)}"
            )

            if len(queue) == THRESHOLD:

                alert = {
                    "ip_address": ip,
                    "failed_attempts": len(queue),
                    "event_timestamp": timestamp.isoformat(),
                    "alert_timestamp": datetime.now(
                        timezone.utc
                    ).isoformat(),
                    "status": "Suspicious activity"
                }

                print("-" * 50)
                print(f"[ALERT] Suspicious activity from {ip}")
                print(f"Failed attempts: {len(queue)}")
                print("-" * 50)

                with open(ALERT_FILE, "a") as output:
                    output.write(json.dumps(alert) + "\n")

except KeyboardInterrupt:
    print("\n[+] Monitoring stopped.")
