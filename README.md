# AWS IAM Least-Privilege Auditor & GRC Evidence Generator

A read-only Python (`boto3`) compliance-as-code utility that evaluates AWS IAM posture against CIS AWS Foundations Benchmark v3.0 and SOC 2 CC6 controls, ranks findings by risk, masks sensitive identifiers automatically, and generates auditor-ready JSON and Markdown evidence plus a dry-run remediation plan.

![AWS IAM Least-Privilege Auditor CI run log and sample findings summary](evidence/iam-auditor-overview.jpg)

## What It Checks

| Severity | Control Mapping | Check |
| --- | --- | --- |
| CRITICAL | CIS AWS 1.16 / SOC 2 CC6.1 | Customer-managed policies granting `Action: *` on `Resource: *` |
| HIGH | CIS AWS 1.10 / SOC 2 CC6.1 | Console-enabled IAM users without an MFA device |
| HIGH | CIS AWS 1.14 / SOC 2 CC6.1 | Active IAM access keys older than 90 days |
| MEDIUM | CIS AWS 1.12 / SOC 2 CC6.2 | Active IAM access keys never used or unused for more than 45 days |
| MEDIUM | CIS AWS 1.15 / SOC 2 CC6.1 | Policies attached directly to IAM users instead of groups or roles |

## Design Highlights

- **Read-only by design:** Uses only AWS IAM read APIs (`list_users`, `get_login_profile`, `list_mfa_devices`, `list_access_keys`, `get_access_key_last_used`, `list_policies`, `get_policy_version`). Zero write calls and $0 AWS cost.
- **Privacy-safe evidence redaction:** Masks 12-digit AWS account IDs to `REDACTED_ACCOUNT_ID` and anonymizes IAM user names (`iam-user-01`, etc.) by default so reports can be shared with GRC and auditors without exposing internal identifiers.
- **Dry-run remediation plan:** Outputs a prioritized Markdown cleanup plan without mutating live infrastructure.
- **Keyless CI verification:** GitHub Actions runs `pytest` and generates sample GRC evidence artifacts on every push using an offline IAM snapshot fixture (zero static AWS credentials stored in GitHub).

## Quick Start

    python -m venv .venv

Windows (PowerShell):

    .venv/Scripts/python.exe -m pip install -r requirements.txt
    .venv/Scripts/python.exe -m pytest -v
    .venv/Scripts/python.exe audit_iam.py --mode fixture --out-prefix evidence/sample

macOS and Linux:

    .venv/bin/python -m pip install -r requirements.txt
    .venv/bin/python -m pytest -v
    .venv/bin/python audit_iam.py --mode fixture --out-prefix evidence/sample

To run read-only against your own AWS account (local output is excluded by `.gitignore`):

    .venv/Scripts/python.exe audit_iam.py --mode live --out-prefix evidence/live

On macOS and Linux, use `.venv/bin/python` in place of `.venv/Scripts/python.exe`.

## Sample Output

- [Sample JSON Evidence](evidence/sample_report.json)
- [Sample Auditor Summary (Markdown)](evidence/sample_summary.md)
- [Sample Dry-Run Remediation Plan](evidence/sample_remediation_plan.md)

## Verified Runs (Dec 12, 2026)

- `pytest -v`: 3 passed (`test_redact_text_masks_account_id`, `test_wildcard_detection`, `test_evaluate_sample_fixture_and_redaction`).
- `--mode fixture`: 6 findings (`CRITICAL=1, HIGH=2, MEDIUM=3`).
- `--mode live`: Read-only scan against live AWS account (2 users, 17 customer-managed policies evaluated; `CRITICAL=0, HIGH=2, MEDIUM=3`; live report kept local and excluded from git).