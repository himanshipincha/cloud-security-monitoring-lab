import json
from datetime import datetime
from pathlib import Path

# Project paths
PROJECT_DIR = Path(__file__).resolve().parents[2]

LOG_FILE = (
    PROJECT_DIR
    / "phase2/cloud_soc_synthetic_dataset/cloudtrail_synthetic.jsonl"
)

ALERT_FILE = PROJECT_DIR / "phase4/alerts/iam_alerts.json"

WINDOW_SECONDS = 300

RULE_ID = "CLOUD-IAM-001"


def load_events():
    with LOG_FILE.open() as file:
        return [
            json.loads(line)
            for line in file
            if line.strip()
        ]


def succeeded(event):
    return not event.get("errorCode")


def target_user(event):
    resource = (
        event.get("requestParameters", {})
        .get("resource", "")
    )

    marker = ":user/"

    if marker in resource:
        return resource.split(marker, 1)[1]

    return None


def parse_time(event):
    return datetime.fromisoformat(
        event["eventTime"].replace("Z", "+00:00")
    )


def detect(events):
    alerts = []

    policy_events = [
        event for event in events
        if event.get("eventName") == "AttachUserPolicy"
        and succeeded(event)
    ]

    key_events = [
        event for event in events
        if event.get("eventName") == "CreateAccessKey"
        and succeeded(event)
    ]

    for policy in policy_events:
        user = target_user(policy)

        if not user:
            continue

        policy_time = parse_time(policy)

        for key in key_events:
            if target_user(key) != user:
                continue

            key_time = parse_time(key)

            elapsed = (key_time - policy_time).total_seconds()

            if 0 <= elapsed <= WINDOW_SECONDS:

                alerts.append({
                    "rule_id": RULE_ID,
                    "alert_name": "Potential IAM Privilege Escalation",
                    "severity": "MEDIUM",
                    "target_user": user,
                    "policy_actor": (
                        policy.get("userIdentity", {})
                        .get("userName", "unknown")
                    ),
                    "key_creation_actor": (
                        key.get("userIdentity", {})
                        .get("userName", "unknown")
                    ),
                    "elapsed_seconds": int(elapsed),
                    "policy_event_id": policy.get(
                        "eventID", "unknown"
                    ),
                    "key_event_id": key.get(
                        "eventID", "unknown"
                    ),
                    "policy_timestamp": policy.get("eventTime"),
                    "key_timestamp": key.get("eventTime"),
                    "description": (
                        "A successful IAM policy attachment was "
                        "followed by access key creation for the "
                        "same user within five minutes."
                    )
                })

    return alerts


def main():
    events = load_events()
    alerts = detect(events)

    ALERT_FILE.parent.mkdir(parents=True, exist_ok=True)

    with ALERT_FILE.open("w") as file:
        json.dump(alerts, file, indent=4)

    print("Events analyzed:", len(events))
    print("Alerts generated:", len(alerts))
    print("Rule ID:", RULE_ID)
    print("Alert output:", ALERT_FILE)

    for alert in alerts:
        print(
            f"[{alert['severity']}] "
            f"{alert['alert_name']} | "
            f"User: {alert['target_user']} | "
            f"Elapsed: {alert['elapsed_seconds']} seconds"
        )


if __name__ == "__main__":
    main()
