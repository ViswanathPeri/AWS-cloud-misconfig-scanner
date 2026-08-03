# AWS Cloud Misconfiguration Scanner

A Python tool that audits an AWS account for common cloud security misconfigurations using boto3, producing a consolidated, severity-ranked findings report.

## What it checks

- **S3 Public Access** — flags buckets with Block Public Access disabled or unconfigured
- **IAM Policies** — flags customer-managed policies with wildcard `Action: *` and `Resource: *` (unrestricted access)
- **IAM Access Keys** — flags access keys that are unused or older than 90 days

## Why

AWS defaults have improved over time (e.g., S3 buckets now block public access by default), but misconfigurations still happen — through legacy resources, Infrastructure-as-Code overrides, or manual changes. This tool provides a repeatable way to verify an account's actual security posture rather than assuming defaults hold.

## Setup

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
aws configure   # requires valid AWS credentials with read access to S3 and IAM
```

## Usage

```bash
python3 scanner_report.py
```

## Sample Output

**Misconfiguration detected:**
![Finding](screenshot-finding.png)

**After remediation:**
![Clean](screenshot-clean.png)

## Example Finding

[HIGH] Public access block not fully enabled
bucket: vish-scanner-demo-xxxxx
details: {'BlockPublicAcls': False, 'IgnorePublicAcls': False, 'BlockPublicPolicy': False, 'RestrictPublicBuckets': False

## Tech Stack

Python, boto3, AWS IAM, AWS S3