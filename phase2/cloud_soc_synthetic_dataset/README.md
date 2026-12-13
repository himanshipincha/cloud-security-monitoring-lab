# Synthetic Cloud Audit Dataset

## Purpose
Training data for a free Cloud Security Analyst lab focused on IAM, authentication, storage exposure, backup integrity, and AI-assisted triage.

## Files
- `cloudtrail_synthetic.jsonl`: one JSON event per line, useful for streaming/log analysis.
- `cloudtrail_synthetic.json`: the same events as a JSON array.
- `ground_truth.csv`: expected scenario labels and evaluation hints. Keep separate from the event stream during detection testing to avoid label leakage.

## Data notes
- All events, identities, resources, and account IDs are synthetic.
- IP addresses use documentation-only ranges.
- This is AWS CloudTrail-style training data, not a guaranteed schema-valid export from a real AWS account.
- `synthetic: true` marks generated events.
- Events are sorted chronologically.
- Scenario labels are expected training classifications, not proof of malicious intent.

## Suggested workflow
1. Validate JSON/JSONL parsing.
2. Count event names and identities.
3. Build deterministic detection rules.
4. Compare detections with `ground_truth.csv`.
5. Document false positives, missed detections, and limitations.

## Limitations
This dataset is suitable for learning and testing detection logic, not for claiming production detection performance. Some fields are simplified and may differ from raw provider logs.
