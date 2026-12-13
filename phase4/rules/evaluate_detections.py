import csv
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

GROUND_TRUTH = (
    ROOT / "phase2/cloud_soc_synthetic_dataset/ground_truth.csv"
)

ALERT_FILES = [
    ROOT / "phase4/alerts/iam_alerts.json",
    ROOT / "phase4/alerts/auth_alerts.json",
    ROOT / "phase4/alerts/s3_alerts.json",
    ROOT / "phase4/alerts/correlation_alerts.json"
]


def load_ground_truth():
    with open(GROUND_TRUTH, newline="") as file:
        return list(csv.DictReader(file))


def load_detected_events():
    detected = set()

    for alert_file in ALERT_FILES:
        with open(alert_file) as file:
            alerts = json.load(file)

        for alert in alerts:
            for key, value in alert.items():
                if "event" not in key.lower() or "id" not in key.lower():
                    continue

                if isinstance(value, str):
                    detected.add(value)

                elif isinstance(value, list):
                    detected.update(
                        item for item in value
                        if isinstance(item, str)
                    )

    return detected


def main():
    expected_events = load_ground_truth()
    detected_events = load_detected_events()

    tp = fp = fn = tn = 0

    for event in expected_events:
        event_id = event["eventID"]
        expected = event["expected_detection"].strip().lower() == "true"
        detected = event_id in detected_events

        if expected and detected:
            tp += 1
        elif not expected and detected:
            fp += 1
        elif expected and not detected:
            fn += 1
        else:
            tn += 1

    precision = tp / (tp + fp) if tp + fp else 0
    recall = tp / (tp + fn) if tp + fn else 0

    print("\n===== DETECTION EVALUATION =====")
    print("Events evaluated:", len(expected_events))
    print("Detected event IDs:", len(detected_events))
    print("True Positives (TP):", tp)
    print("False Positives (FP):", fp)
    print("False Negatives (FN):", fn)
    print("True Negatives (TN):", tn)
    print(f"Precision: {precision:.2%}")
    print(f"Recall: {recall:.2%}")


if __name__ == "__main__":
    main()
