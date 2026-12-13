
# Phase 4: Cloud Security Detection Architecture

## Overview

The lab implements multiple detection capabilities across three logical detection layers. Rules analyze synthetic CloudTrail-style events in batch mode.

## Layer 1: Standalone Detection

### CLOUD-IAM-001: Potential IAM Privilege Escalation
- Detects successful AttachUserPolicy followed by CreateAccessKey.
- Matches events against the same target IAM user.
- Correlation window: 300 seconds.
- Output: iam_alerts.json.

Additional standalone detection rules:
- CLOUD-AUTH-001: Repeated failed console login attempts.
- CLOUD-AUTH-002: MFA device deactivation.
- CLOUD-S3-001: Potential public S3 exposure.
- CLOUD-S3-002: External object access following exposure.
- CLOUD-S3-003: Suspicious backup object deletion activity.

## Layer 2: Cross-Service Correlation

### CLOUD-CORR-001: IAM Privilege Change Followed by Sensitive S3 Access
- Correlates IAM privilege changes with subsequent sensitive S3 access.
- Checks for activity involving the affected IAM user.
- Output: correlation_alerts.json.

## Layer 3: Backup Policy Correlation

### CLOUD-CORR-002: IAM Policy Change Followed by Backup Object Deletion
- Detects a successful IAM PutUserPolicy event targeting the backup service.
- Correlates the policy change with subsequent DeleteObject events.
- Tracks both denied and successful deletion attempts.
- Raises CRITICAL severity when successful deletions are present.
- Output: correlation_alerts.json.

## Current Execution Results

- Synthetic events analyzed: 179.
- Cross-service correlation rules: 2.
- Cross-service correlation alerts: 2.
- CLOUD-CORR-001: 1 alert.
- CLOUD-CORR-002: 1 alert.

The standalone IAM detection script is executed separately. Its alerts must not be counted as cross-service correlation alerts.

## Evidence

- phase4-iam-alerts.json
- phase4-auth-alerts.json
- phase4-s3-alerts.json
- phase4-correlation-alerts.json

## Scope and Limitations

- All events are synthetic.
- Detection runs as offline batch analysis, not live cloud monitoring.
- Detection logic and severity labels are lab-defined.
- Correlation indicates a suspicious event sequence, not proof of malicious intent.
- No real AWS account or infrastructure was assessed.
