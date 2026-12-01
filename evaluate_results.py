
import json
from datetime import datetime
from pathlib import Path
from statistics import mean

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

RESULTS = Path("results")
GRAPHS = Path("graphs")
GRAPHS.mkdir(exist_ok=True)


def load_report(filename):
    with open(RESULTS / filename) as file:
        return json.load(file)


a1 = load_report("experiment_a1_report.json")
a2 = load_report("experiment_a2_report.json")
c = load_report("experiment_c_batch_report.json")

# Read real-time alerts
with open(RESULTS / "experiment_c_alerts.jsonl") as file:
    alerts = [
        json.loads(line)
        for line in file
        if line.strip()
    ]

# Calculate detection latency
latencies = []

for alert in alerts:
    event_time = datetime.fromisoformat(
        alert["event_timestamp"]
    )

    alert_time = datetime.fromisoformat(
        alert["alert_timestamp"]
    )

    latency = (alert_time - event_time).total_seconds()
    latencies.append(latency)

# Display results
print("=" * 55)
print("SSH SECURITY SYSTEM - PERFORMANCE EVALUATION")
print("=" * 55)

for name, report in [
    ("Experiment A1", a1),
    ("Experiment A2", a2),
    ("Experiment C Batch", c)
]:
    print(f"\n{name}")
    print(f"Threshold: {report['threshold']}")
    print(f"Window: {report['window_seconds']} seconds")
    print(f"Failed attempts: {report['total_failed_attempts']}")
    print(f"Alerts: {len(report['alerts'])}")

print("\nExperiment C Real-Time")
print(f"Alerts generated: {len(alerts)}")

if latencies:
    print(f"Average latency: {mean(latencies):.6f} seconds")
    print(f"Minimum latency: {min(latencies):.6f} seconds")
    print(f"Maximum latency: {max(latencies):.6f} seconds")

# Graph 1 - Failed authentication attempts
names = ["A1", "A2", "C Batch"]

attempts = [
    a1["total_failed_attempts"],
    a2["total_failed_attempts"],
    c["total_failed_attempts"]
]

plt.figure(figsize=(8, 5))
plt.bar(names, attempts)
plt.title("Failed SSH Authentication Attempts")
plt.xlabel("Experiment")
plt.ylabel("Failed Attempts")
plt.tight_layout()
plt.savefig(GRAPHS / "failed_attempts.png", dpi=300)
plt.close()

# Graph 2 - Alert comparison
alert_counts = [
    len(a1["alerts"]),
    len(a2["alerts"]),
    len(c["alerts"]),
    len(alerts)
]

plt.figure(figsize=(8, 5))
plt.bar(
    ["A1", "A2", "C Batch", "C Live"],
    alert_counts
)
plt.title("Security Alerts by Experiment")
plt.xlabel("Experiment")
plt.ylabel("Number of Alerts")
plt.tight_layout()
plt.savefig(GRAPHS / "alert_comparison.png", dpi=300)
plt.close()

# Graph 3 - Detection latency
if latencies:
    plt.figure(figsize=(8, 5))
    plt.bar(
        [f"Alert {i + 1}" for i in range(len(latencies))],
        [value * 1000 for value in latencies]
    )
    plt.title("Real-Time Detection Latency")
    plt.ylabel("Latency (milliseconds)")
    plt.tight_layout()
    plt.savefig(GRAPHS / "detection_latency.png", dpi=300)
    plt.close()

# Save evaluation report
summary = {
    "experiment_a1": a1,
    "experiment_a2": a2,
    "experiment_c_batch": c,
    "realtime_alerts": len(alerts),
    "latency_seconds": latencies,
    "average_latency_seconds": (
        mean(latencies) if latencies else None
    )
}

with open(RESULTS / "performance_summary.json", "w") as file:
    json.dump(summary, file, indent=4)

print("\n[+] Performance report saved.")
print("[+] Graphs generated successfully.")
