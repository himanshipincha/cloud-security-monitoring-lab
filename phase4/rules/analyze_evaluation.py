import csv
import json
from pathlib import Path
from collections import Counter

ROOT = Path(__file__).resolve().parents[2]

GROUND_TRUTH = ROOT / "phase2/cloud_soc_synthetic_dataset/ground_truth.csv"

ALERT_FILES = [
    ROOT / "phase4/alerts/iam_alerts.json",
    ROOT / "phase4/alerts/auth_alerts.json",
    ROOT / "phase4/alerts/s3_alerts.json",
    ROOT / "phase4/alerts/correlation_alerts.json"
]

# Load expected classifications
with open(GROUND_TRUTH, newline="") as f:
    rows = list(csv.DictReader(f))

# Collect event IDs found in alerts
detected_ids = set()

for filename in ALERT_FILES:
    with open(filename) as f:
        alerts = json.load(f)

    for alert in alerts:
        for key, value in alert.items():
            if "event" in key.lower() and "id" in key.lower():
                if isinstance(value, str):
                    detected_ids.add(value)
                elif isinstance(value, list):
                    detected_ids.update(
                        item for item in value
                        if isinstance(item, str)
                    )

false_negatives = []
false_positives = []

for row in rows:
    event_id = row["eventID"]
    expected = row["expected_detection"].strip().lower() == "true"
    detected = event_id in detected_ids

    if expected and not detected:
        false_negatives.append(row)

    elif not expected and detected:
        false_positives.append(row)

print("\n===== FALSE NEGATIVES =====")
print("Events expected to be detected but missed:")

for row in false_negatives:
    print(
        row["eventID"],
        "| Scenario:", row["scenario"],
        "| Severity:", row["expected_severity"]
    )

print("\n===== FALSE POSITIVES =====")
print("Events detected but not expected:")

for row in false_positives:
    print(
        row["eventID"],
        "| Scenario:", row["scenario"],
        "| Severity:", row["expected_severity"]
    )

print("\n===== MISSED EVENTS BY SCENARIO =====")

for scenario, count in Counter(
    row["scenario"] for row in false_negatives
).items():
    print(scenario, ":", count)

