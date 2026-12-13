
import json
from pathlib import Path
from datetime import datetime

ROOT = Path(__file__).resolve().parents[2]

LOG_FILE = (
    ROOT / "phase2/cloud_soc_synthetic_dataset/cloudtrail_synthetic.jsonl"
)

OUTPUT_FILE = ROOT / "phase4/alerts/correlation_alerts.json"

WINDOW_MINUTES = 10


def parse_time(value):
    return datetime.fromisoformat(
        value.replace("Z", "+00:00")
    )


def get_status(event):
    response = event.get("responseElements") or {}

    return (
        response.get("status") == "Success"
        and not event.get("errorCode")
    )


def get_actor(event):
    identity = event.get("userIdentity") or {}
    return identity.get("userName", "unknown")


def get_target(event):
    params = event.get("requestParameters") or {}
    resource = params.get("resource", "")

    if ":user/" in resource:
        return resource.split(":user/")[-1]

    return None


def get_resource(event):
    params = event.get("requestParameters") or {}
    return params.get("resource", "")


def is_sensitive_object(event):
    resource = get_resource(event).lower()

    sensitive_terms = [
        "payroll",
        "salary",
        "financial",
        "customer",
        "confidential",
    ]

    return any(term in resource for term in sensitive_terms)


def detect_iam_sensitive_access(events):
    """CLOUD-CORR-001: IAM privilege change followed by sensitive S3 access."""

    alerts = []
    seen_sequences = set()

    policy_events = [
        event for event in events
        if event.get("eventName") == "AttachUserPolicy"
        and get_status(event)
    ]

    for policy in policy_events:
        target = get_target(policy)

        if not target:
            continue

        start_time = parse_time(policy["eventTime"])
        end_time = start_time.timestamp() + WINDOW_MINUTES * 60
        actor = get_actor(policy)

        access_keys = [
            event for event in events
            if event.get("eventName") == "CreateAccessKey"
            and get_status(event)
            and get_target(event) == target
            and start_time <= parse_time(event["eventTime"])
            and parse_time(event["eventTime"]).timestamp() <= end_time
        ]

        for key_event in access_keys:
            key_time = parse_time(key_event["eventTime"])

            bucket_events = [
                event for event in events
                if event.get("eventName") == "ListBuckets"
                and get_status(event)
                and get_actor(event) == target
                and key_time <= parse_time(event["eventTime"])
                and parse_time(event["eventTime"]).timestamp() <= end_time
            ]

            object_events = [
                event for event in events
                if event.get("eventName") == "GetObject"
                and get_status(event)
                and get_actor(event) == target
                and is_sensitive_object(event)
                and key_time <= parse_time(event["eventTime"])
                and parse_time(event["eventTime"]).timestamp() <= end_time
            ]

            for obj in object_events:
                related_events = [
                    policy,
                    key_event,
                    *[
                        event for event in bucket_events
                        if parse_time(event["eventTime"])
                        <= parse_time(obj["eventTime"])
                    ],
                    obj,
                ]

                sequence = tuple(
                    event["eventID"] for event in related_events
                )

                if sequence in seen_sequences:
                    continue

                seen_sequences.add(sequence)

                alerts.append({
                    "rule_id": "CLOUD-CORR-001",
                    "alert_name": (
                        "IAM Privilege Change Followed by Sensitive S3 Access"
                    ),
                    "severity": "HIGH",
                    "actor": actor,
                    "target_user": target,
                    "actor_differs_from_target": actor != target,
                    "event_ids": [
                        event["eventID"] for event in related_events
                    ],
                    "event_sequence": [
                        {
                            "event_id": event["eventID"],
                            "event_name": event["eventName"],
                            "timestamp": event["eventTime"],
                            "actor": get_actor(event),
                            "resource": get_resource(event),
                        }
                        for event in related_events
                    ],
                    "description": (
                        "Successful IAM privilege modification and "
                        "access-key creation were followed by sensitive "
                        "S3 object access by the target user."
                    ),
                })

    return alerts


def detect_backup_policy_deletion(events):
    """CLOUD-CORR-002: IAM policy change followed by backup deletion."""

    alerts = []
    seen_sequences = set()

    policy_events = [
        event for event in events
        if event.get("eventName") == "PutUserPolicy"
        and get_status(event)
        and "allow deletion of backup objects"
        in (
            event.get("requestParameters", {})
            .get("description", "").lower()
        )
    ]

    for policy in policy_events:
        target = get_target(policy)

        if not target:
            continue

        start_time = parse_time(policy["eventTime"])
        end_time = start_time.timestamp() + WINDOW_MINUTES * 60

        deletion_events = [
            event for event in events
            if event.get("eventName") == "DeleteObject"
            and get_actor(event) == target
            and "finance-archive" in get_resource(event).lower()
            and start_time <= parse_time(event["eventTime"])
            and parse_time(event["eventTime"]).timestamp() <= end_time
        ]

        if not deletion_events:
            continue

        deletion_events.sort(key=lambda event: parse_time(event["eventTime"]))

        related_events = [policy] + deletion_events

        sequence = tuple(
            event["eventID"] for event in related_events
        )

        if sequence in seen_sequences:
            continue

        seen_sequences.add(sequence)

        successful_deletions = [
            event for event in deletion_events
            if get_status(event)
        ]

        denied_deletions = [
            event for event in deletion_events
            if event.get("errorCode")
        ]

        severity = (
            "CRITICAL" if successful_deletions else "HIGH"
        )

        alerts.append({
            "rule_id": "CLOUD-CORR-002",
            "alert_name": (
                "IAM Policy Change Followed by Backup Object Deletion"
            ),
            "severity": severity,
            "actor": get_actor(policy),
            "target_user": target,
            "target_bucket": "finance-archive",
            "successful_deletions": len(successful_deletions),
            "denied_deletions": len(denied_deletions),
            "event_ids": [
                event["eventID"] for event in related_events
            ],
            "event_sequence": [
                {
                    "event_id": event["eventID"],
                    "event_name": event["eventName"],
                    "timestamp": event["eventTime"],
                    "actor": get_actor(event),
                    "resource": get_resource(event),
                    "result": (
                        "SUCCESS" if get_status(event)
                        else "DENIED" if event.get("errorCode")
                        else "UNKNOWN"
                    ),
                }
                for event in related_events
            ],
            "description": (
                "A successful IAM inline policy modification allowing "
                "backup object deletion was followed by backup deletion "
                "activity by the target user."
            ),
        })

    return alerts

def detect_mfa_policy_correlation(events):
    """
    CLOUD-CORR-003:
    Detect successful MFA deactivation followed by a broad
    IAM inline policy change for the same user by the same actor.
    """

    alerts = []
    window_minutes = 10

    mfa_events = [
        event for event in events
        if event.get("eventName") == "DeactivateMFADevice"
        and event.get("eventSource") == "iam.amazonaws.com"
        and get_status(event)
    ]

    policy_events = [
        event for event in events
        if event.get("eventName") == "PutUserPolicy"
        and event.get("eventSource") == "iam.amazonaws.com"
        and get_status(event)
        and "broad resource permissions" in (
            event.get("requestParameters") or {}
        ).get("description", "").lower()
    ]

    for mfa_event in mfa_events:
        mfa_actor = get_actor(mfa_event)
        mfa_target = get_target(mfa_event)

        mfa_time = datetime.fromisoformat(
            mfa_event["eventTime"].replace("Z", "+00:00")
        )

        for policy_event in policy_events:
            policy_actor = get_actor(policy_event)
            policy_target = get_target(policy_event)

            policy_time = datetime.fromisoformat(
                policy_event["eventTime"].replace("Z", "+00:00")
            )

            elapsed = (policy_time - mfa_time).total_seconds()

            if (
                mfa_actor == policy_actor
                and mfa_target == policy_target
                and 0 <= elapsed <= window_minutes * 60
            ):
                alerts.append({
                    "rule_id": "CLOUD-CORR-003",
                    "alert_name": (
                        "MFA Deactivation Followed by Broad IAM Policy Change"
                    ),
                    "severity": "HIGH",
                    "actor": mfa_actor,
                    "target": mfa_target,
                    "time_window_minutes": window_minutes,
                    "elapsed_seconds": elapsed,
                    "event_ids": [
                        mfa_event.get("eventID"),
                        policy_event.get("eventID")
                    ],
                    "event_sequence": [
                        {
                            "event_id": mfa_event.get("eventID"),
                            "event_name": "DeactivateMFADevice",
                            "timestamp": mfa_event.get("eventTime"),
                            "status": "SUCCESS"
                        },
                        {
                            "event_id": policy_event.get("eventID"),
                            "event_name": "PutUserPolicy",
                            "timestamp": policy_event.get("eventTime"),
                            "status": "SUCCESS"
                        }
                    ],
                    "description": (
                        "The same actor successfully deactivated MFA "
                        "and then applied an inline policy described as "
                        "granting broad resource permissions to the same user."
                    )
                })

    return alerts


def detect_role_discovery(events, window_minutes=5):
    """CLOUD-CORR-004: Role assumption followed by multi-service discovery."""

    alerts = []

    discovery_services = {
        "DescribeInstances": "EC2",
        "DescribeDBInstances": "RDS"
    }

    assume_events = [
        event for event in events
        if event.get("eventName") == "AssumeRole"
        and get_status(event)
    ]

    discovery_events = [
        event for event in events
        if event.get("eventName") in discovery_services
        and get_status(event)
    ]

    for assume_event in assume_events:
        actor = get_actor(assume_event)
        source_ip = assume_event.get("sourceIPAddress")
        start_time = parse_time(assume_event["eventTime"])
        end_time = start_time.timestamp() + window_minutes * 60

        related_discoveries = []

        for event in discovery_events:
            event_time = parse_time(event["eventTime"])

            if (
                get_actor(event) == actor
                and event.get("sourceIPAddress") == source_ip
                and start_time <= event_time
                and event_time.timestamp() <= end_time
            ):
                related_discoveries.append(event)

        discovered_services = {
            discovery_services[event.get("eventName")]
            for event in related_discoveries
        }

        # Require discovery across at least two distinct services.
        if len(discovered_services) < 2:
            continue

        related_events = [assume_event] + related_discoveries

        alerts.append({
            "rule_id": "CLOUD-CORR-004",
            "alert_name": (
                "Potential Role Assumption Followed by Multi-Service Discovery"
            ),
            "severity": "HIGH",
            "actor": actor,
            "target_role": get_resource(assume_event),
            "source_ip": source_ip,
            "time_window_minutes": window_minutes,
            "discovery_services": sorted(discovered_services),
            "event_ids": [
                event.get("eventID") for event in related_events
            ],
            "event_sequence": [
                {
                    "event_id": event.get("eventID"),
                    "event_name": event.get("eventName"),
                    "timestamp": event.get("eventTime"),
                    "service": discovery_services.get(
                        event.get("eventName"),
                        "STS"
                    ),
                    "actor": get_actor(event),
                    "resource": get_resource(event),
                    "status": "SUCCESS"
                }
                for event in related_events
            ],
            "description": (
                "A successful role assumption was followed by successful "
                "resource discovery across multiple cloud services using "
                "the same actor and source IP within the configured time window."
            )
        })

    return alerts



def main():
    with open(LOG_FILE) as file:
        events = [
            json.loads(line)
            for line in file
            if line.strip()
        ]

    events.sort(
        key=lambda event: parse_time(event["eventTime"])
    )

    alerts = (
        detect_iam_sensitive_access(events)
        + detect_backup_policy_deletion(events)
        + detect_mfa_policy_correlation(events)
        + detect_role_discovery(events)
    )

    OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)

    with open(OUTPUT_FILE, "w") as file:
        json.dump(alerts, file, indent=4)

    print("Events analyzed:", len(events))
    print("Correlation alerts:", len(alerts))

    for alert in alerts:
        print(
            f"[{alert['severity']}] {alert['alert_name']} "
            f"| Rule: {alert['rule_id']} "
            f"| Target: {alert.get('target_user', alert.get('target','Unknown'))}"
        )

    print("Output:", OUTPUT_FILE)


if __name__ == "__main__":
    main()
