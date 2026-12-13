import json
from datetime import datetime, timedelta
from pathlib import Path
from collections import defaultdict

PROJECT_DIR = Path(__file__).resolve().parents[2]

LOG_FILE = (
    PROJECT_DIR
    / "phase2/cloud_soc_synthetic_dataset/cloudtrail_synthetic.jsonl"
)

ALERT_FILE = PROJECT_DIR / "phase4/alerts/s3_alerts.json"

WINDOW_MINUTES = 10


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


def succeeded(event):
    return not event.get("errorCode")


def get_resource(event):
    return (
        event.get("requestParameters", {})
        .get("resource", "unknown")
    )


def get_bucket(resource):
    parts = resource.split("/")

    if resource.startswith("arn:aws:s3:::"):
        return parts[0].replace("arn:aws:s3:::", "")

    return None


def detect_public_policy_changes(events):
    alerts = []

    for event in events:

        description = (
            event.get("requestParameters", {})
            .get("description", "")
        )

        if (
            event.get("eventName") == "PutBucketPolicy"
            and succeeded(event)
            and "public read" in description.lower()
        ):

            alerts.append({
                "rule_id": "CLOUD-S3-001",
                "alert_name": "Potential Public S3 Exposure",
                "severity": "HIGH",
                "actor": event.get(
                    "userIdentity", {}
                ).get("userName", "unknown"),
                "bucket": get_bucket(get_resource(event)),
                "source_ip": event.get("sourceIPAddress"),
                "event_id": event.get("eventID"),
                "timestamp": event.get("eventTime"),
                "description": (
                    "A successful bucket policy change indicates "
                    "that public read access was permitted."
                )
            })

    return alerts


def detect_external_access_after_exposure(events):
    alerts = []

    policy_events = [
        event for event in events
        if event.get("eventName") == "PutBucketPolicy"
        and succeeded(event)
        and "public read" in (
            event.get("requestParameters", {})
            .get("description", "").lower()
        )
    ]

    object_reads = [
        event for event in events
        if event.get("eventName") == "GetObject"
        and succeeded(event)
    ]

    for policy in policy_events:

        policy_time = parse_time(policy)
        bucket = get_bucket(get_resource(policy))

        for read in object_reads:

            read_resource = get_resource(read)
            read_bucket = get_bucket(read_resource)

            read_actor = (
                read.get("userIdentity", {})
                .get("userName", "unknown")
            )

            elapsed = (
                parse_time(read) - policy_time
            ).total_seconds()

            if (
                read_bucket == bucket
                and read_actor == "unknown-external"
                and 0 <= elapsed <= WINDOW_MINUTES * 60
            ):

                alerts.append({
                    "rule_id": "CLOUD-S3-002",
                    "alert_name": "External Object Access After Exposure",
                    "severity": "CRITICAL",
                    "actor": read_actor,
                    "bucket": bucket,
                    "object_resource": read_resource,
                    "source_ip": read.get("sourceIPAddress"),
                    "policy_event_id": policy.get("eventID"),
                    "access_event_id": read.get("eventID"),
                    "elapsed_seconds": int(elapsed),
                    "description": (
                        "An external actor accessed an object "
                        "after a public-read bucket policy change."
                    )
                })

    return alerts


def detect_backup_deletions(events):
    alerts = []

    deletion_groups = defaultdict(list)

    for event in events:

        if event.get("eventName") != "DeleteObject":
            continue

        resource = get_resource(event)

        if (
            "finance-archive/" not in resource
            or "/backup-" not in resource
        ):
            continue

        actor = (
            event.get("userIdentity", {})
            .get("userName", "unknown")
        )

        deletion_groups[actor].append(event)

    for actor, group in deletion_groups.items():

        group.sort(key=parse_time)

        for start_index in range(len(group)):

            start_time = parse_time(group[start_index])

            matching = [
                event for event in group
                if start_time <= parse_time(event)
                <= start_time + timedelta(minutes=5)
            ]

            if len(matching) >= 2:

                successful = [
                    event for event in matching
                    if succeeded(event)
                ]

                failed = [
                    event for event in matching
                    if not succeeded(event)
                ]

                alerts.append({
                    "rule_id": "CLOUD-S3-003",
                    "alert_name": "Suspicious Backup Deletion Activity",
                    "severity": "HIGH",
                    "actor": actor,
                    "bucket": "finance-archive",
                    "total_attempts": len(matching),
                    "successful_deletions": len(successful),
                    "failed_deletions": len(failed),
                    "event_ids": [
                        event.get("eventID")
                        for event in matching
                    ],
                    "description": (
                        "Multiple backup deletion operations "
                        "were detected within five minutes."
                    )
                })

                break

    return alerts


def main():

    events = load_events()

    alerts = []

    alerts.extend(detect_public_policy_changes(events))
    alerts.extend(detect_external_access_after_exposure(events))
    alerts.extend(detect_backup_deletions(events))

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
