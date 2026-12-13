import json
from pathlib import Path

ALERT_DIR = Path("phase4/alerts")

SOURCE_FILES = [
    "iam_alerts.json",
    "auth_alerts.json",
    "s3_alerts.json",
    "correlation_alerts.json",
]

OUTPUT_FILE = ALERT_DIR / "wazuh_alerts.jsonl"

all_alerts = []

for filename in SOURCE_FILES:
    source_path = ALERT_DIR / filename

    with source_path.open("r", encoding="utf-8") as file:
        alerts = json.load(file)

    if not isinstance(alerts, list):
        raise ValueError(f"{filename} must contain a JSON array")

    for alert in alerts:
        if not isinstance(alert, dict):
            raise ValueError(f"Invalid alert object in {filename}")

        record = alert.copy()
        record["integration_source"] = filename
        all_alerts.append(record)

with OUTPUT_FILE.open("w", encoding="utf-8") as file:
    for alert in all_alerts:
        file.write(json.dumps(alert) + "\n")

print(f"Exported {len(all_alerts)} alerts to {OUTPUT_FILE}")
