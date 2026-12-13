import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

LOG_FILE = (
    ROOT / "phase2/cloud_soc_synthetic_dataset/cloudtrail_synthetic.jsonl"
)


def extract_target(resource):
    if not resource:
        return "unknown"

    return resource.split("/")[-1]


def main():
    total_events = 0
    policy_events = 0
    successful_events = 0

    with open(LOG_FILE) as file:
        for line in file:
            event = json.loads(line)
            total_events += 1

            if event.get("eventName") != "AttachUserPolicy":
                continue

            policy_events += 1

            identity = event.get("userIdentity") or {}
            params = event.get("requestParameters") or {}
            response = event.get("responseElements") or {}

            actor = identity.get("userName", "unknown")
            target = extract_target(params.get("resource"))
            description = params.get("description", "unknown")

            success = (
                response.get("status") == "Success"
                and not event.get("errorCode")
            )

            if success:
                successful_events += 1

            relationship = (
                "DIFFERENT IDENTITIES"
                if actor != target
                else "SAME IDENTITY"
            )

            print("\nEvent ID:", event.get("eventID"))
            print("Time:", event.get("eventTime"))
            print("Actor:", actor)
            print("Target:", target)
            print("Relationship:", relationship)
            print("Policy details:", description)
            print("Successful:", success)

    print("\n===== SUMMARY =====")
    print("Total events:", total_events)
    print("Policy attachment events:", policy_events)
    print("Successful attachments:", successful_events)


if __name__ == "__main__":
    main()
