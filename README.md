# Cloud Security Monitoring and Detection Lab

A hands-on cybersecurity project focused on cloud security posture assessment, synthetic CloudTrail log analysis, Python-based threat detection, event correlation, and Wazuh SIEM integration.

## Project Overview

This lab demonstrates how cloud security risks can be assessed, suspicious activity can be identified through detection rules, and security alerts can be centralized and investigated using a SIEM platform.

The environment uses synthetic cloud audit logs and static Terraform configurations to simulate cloud security scenarios without requiring an active AWS account or deploying real infrastructure.

## Objectives

- Analyze synthetic AWS CloudTrail-style audit logs.
- Identify suspicious IAM, authentication, and S3 activity.
- Assess Terraform configurations for cloud security misconfigurations.
- Develop Python-based security detection rules.
- Correlate suspicious events across cloud services.
- Integrate custom JSON alerts with Wazuh.
- Evaluate detection performance using known synthetic ground-truth labels.

## Project Architecture

```text
Synthetic CloudTrail Dataset
          |
          v
   Python Log Analysis
          |
          v
   Security Detection Rules
          |
          v
     JSON Alert Output
          |
          v
      Wazuh Manager
          |
          v
   Wazuh Indexer
          |
          v
   Wazuh Dashboard
```

Terraform security assessment is performed separately using Prowler's infrastructure-as-code scanning capability.

## Project Phases

### Phase 1: Lab Environment Setup

- Configured Kali Linux and Ubuntu virtual machines.
- Established the local virtual lab environment.
- Prepared the environment for security analysis and testing.

### Phase 2: Cloud Fundamentals and Log Analysis

- Worked with a synthetic CloudTrail-style dataset.
- Analyzed IAM, authentication, and storage-related events.
- Developed an initial Python detection script for suspicious IAM activity.
- Used synthetic ground-truth labels for detection evaluation.

Dataset size: 179 synthetic events.

### Phase 3: Cloud Security Posture Assessment

- Created insecure and remediated Terraform examples.
- Assessed infrastructure-as-code configurations using Prowler.
- Examined security controls related to:
  - S3 public access restrictions
  - Server-side encryption
  - Bucket versioning
  - KMS key rotation
  - Logging configuration
- Compared assessment results before and after remediation.

Final recorded compatibility scan: 62 passed, 0 failed.

**Scope:** Static Terraform assessment only. No AWS infrastructure was deployed, and no live AWS account was assessed.

### Phase 4: Security Detection and SIEM Integration

Developed Python detection rules for:

- IAM privilege escalation patterns.
- Repeated authentication failures.
- MFA deactivation.
- Potential public S3 exposure.
- Suspicious backup deletion activity.
- Cross-service activity correlation.
- Role assumption followed by service discovery.

Integrated generated JSON alerts with Wazuh using custom detection rules.

**Detection evaluation:**

| Metric | Result |
|---|---:|
| Events evaluated | 179 |
| True positives | 24 |
| False positives | 2 |
| False negatives | 2 |
| True negatives | 151 |
| Precision | 92.31% |
| Recall | 92.31% |

These are event-level results measured against manually authored synthetic ground truth. They are not production detection-performance measurements.

### Phase 5: Exploratory Alert Preparation

Explored alert normalization and preparation using the existing Phase 4 JSON alerts.

This phase did not result in a completed AI integration and is not presented as an implemented AI-powered triage system.

## Technologies and Tools

- Kali Linux
- Ubuntu Server
- Python 3
- Terraform
- Prowler
- Wazuh SIEM
- Docker and Docker Compose
- JSON and JSONL
- VMware Workstation
- Git and GitHub

## Repository Structure

```text
cloud-security-monitoring-lab/
│
├── README.md
├── phase2/
│   ├── cloud_soc_synthetic_dataset/
│   └── detect_iam_activity.py
│
├── phase3/
│   ├── iac-samples/
│   └── reports/
│
├── phase4/
│   ├── rules/
│   ├── alerts/
│   ├── replay/
│   └── reports/
│
├── phase5/
│   ├── input/
│   ├── normalizer/
│   └── triage/
│
├── docs/
└── screenshots/
```

## Important Limitations

- All cloud audit events are synthetic.
- The project does not connect to live AWS accounts.
- No cloud resources were deployed.
- TEST-NET IP addresses in the dataset are documentation-only addresses.
- Detection rules are designed for the supplied synthetic scenarios.
- Detection metrics reflect the synthetic dataset and its manually defined labels.
- Wazuh integration demonstrates local JSON alert collection and custom rule matching, not live AWS monitoring.
- AI-powered triage was not implemented.

## Project Outcomes

This project provided practical experience in:

- Cloud security assessment.
- Infrastructure-as-code security.
- Security event analysis.
- Python detection engineering.
- Cross-service event correlation.
- SIEM integration.
- Detection evaluation and false-positive analysis.

## Disclaimer

This repository is intended for educational and portfolio purposes. It uses synthetic security data and a local lab environment. It does not represent a production cloud security deployment.

