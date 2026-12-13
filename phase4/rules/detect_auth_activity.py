import json
from datetime import datetime, timedelta
from pathlib import Path
from collections import defaultdict

PROJECT_DIR = Path(__file__).resolve().parents[2]

LOG_FILE = (
    PROJECT_DIR
    / "phase2/cloud_soc_synthetic_dataset/cloudtrail_synthetic.jsonl"
)

ALERT_FILE = PROJECT_DIR / "phase4/alerts/auth_alerts.json"

WINDOW_MINUTES = 5
FAILED_LOGIN_THRESHOLD = 5


def load_events():
    with LOG_FILE.open() as file:
        return [
            json.loads(line)
            for line in file
            if line.strip()
        ]


def parse_time(event):
    return datetime.fromisoformat(
        event["eventTime"].replace("Z", "+00:00")
    )


def detect_failed_logins(events):
    alerts = []

    failed_logins = [
        event for event in events
        if event.get("eventName") == "ConsoleLogin"
        and event.get("errorCode") == "FailedAuthentication"
    ]

    grouped = defaultdict(list)

    for event in failed_logins:
        user = event.get("userIdentity", {}).get(
            "userName", "unknown"
        )

        ip = event.get("sourceIPAddress", "unknown")

        grouped[(user, ip)].append(event)

    for (user, ip), user_events in grouped.items():

        user_events.sort(key=parse_time)

        for start_index in range(len(user_events)):

            window_start = parse_time(user_events[start_index])
            window_end = window_start + timedelta(
                minutes=WINDOW_MINUTES
            )

            matching_events = [
                event for event in user_events
                if window_start <= parse_time(event) <= window_end
            ]

            if len(matching_events) >= FAILED_LOGIN_THRESHOLD:

                alerts.append({
                    "rule_id": "CLOUD-AUTH-001",
                    "alert_name": "Repeated Failed Login Attempts",
                    "severity": "HIGH",
                    "target_user": user,
                    "source_ip": ip,
                    "failed_attempts": len(matching_events),
                    "event_ids": [
                        event.get("eventID")
                        for event in matching_events
                    ], 
                    "description": (
                        "Multiple failed console login attempts "
                        "from the same source IP within five minutes."
                    )
                })

                break

    return alerts


def detect_mfa_deactivation(events):
    alerts = []

    for event in events:

        if (
            event.get("eventName") == "DeactivateMFADevice"
            and not event.get("errorCode")
        ):

            alerts.append({
                "rule_id": "CLOUD-AUTH-002",
                "alert_name": "MFA Device Deactivated",
                "severity": "HIGH",
                "actor": event.get(
                    "userIdentity", {}
                ).get("userName", "unknown"),
                "target_resource": event.get(
                    "requestParameters", {}
                ).get("resource", "unknown"),
                "source_ip": event.get(
                    "sourceIPAddress", "unknown"
                ),
                "event_id": event.get("eventID"),
                "timestamp": event.get("eventTime"),
                "description": (
                    "An MFA device was successfully deactivated. "
                    "Verify whether this action was authorized."
                )
            })

    return alerts


def main():

    events = load_events()

    alerts = (
        detect_failed_logins(events)
        + detect_mfa_deactivation(events)
    )

    ALERT_FILE.parent.mkdir(parents=True, exist_ok=True)

    with ALERT_FILE.open("w") as file:
        json.dump(alerts, file, indent=4)

    print("Events analyzed:", len(events))
    print("Alerts generated:", len(alerts))

    for alert in alerts:
        print(
            f"[{alert['severity']}] "
            f"{alert['alert_name']} | "
            f"Rule: {alert['rule_id']}"
        )

    print("Alert output:", ALERT_FILE)


if __name__ == "__main__":
    main()
