import json
from datetime import datetime
from pathlib import Path

LOG_FILE = Path("cloud_soc_synthetic_dataset/cloudtrail_synthetic.jsonl")
WINDOW_SECONDS = 300


def load_events():
    with LOG_FILE.open() as file:
        return [json.loads(line) for line in file if line.strip()]


def succeeded(event):
    return not event.get("errorCode")


def target_user(event):
    resource = event.get("requestParameters", {}).get("resource", "")
    marker = ":user/"

    if marker in resource:
        return resource.split(marker, 1)[1]

    return None


def detect(events):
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

        policy_time = datetime.fromisoformat(
            policy["eventTime"].replace("Z", "+00:00")
        )

        for key in key_events:
            if target_user(key) != user:
                continue

            key_time = datetime.fromisoformat(
                key["eventTime"].replace("Z", "+00:00")
            )

            elapsed = (key_time - policy_time).total_seconds()

            if 0 <= elapsed <= WINDOW_SECONDS:
                print(
                    "POTENTIAL IAM ALERT",
                    "| target:", user,
                    "| policy actor:",
                    policy.get("userIdentity", {}).get("userName", "unknown"),
                    "| key actor:",
                    key.get("userIdentity", {}).get("userName", "unknown"),
                    "| elapsed seconds:", int(elapsed),
                    "| policy event:", policy.get("eventID", "unknown"),
                    "| key event:", key.get("eventID", "unknown"),
                )


if __name__ == "__main__":
    events = load_events()
    print("Events loaded:", len(events))
    detect(events)
