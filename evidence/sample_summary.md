# AWS IAM Least-Privilege Audit Evidence

- **Generated (UTC):** `2026-12-12T14:17:51.677128+00:00`
- **Source:** `sample-fixture`
- **Principals redacted:** `True`
- **Users evaluated:** 3
- **Customer-managed policies evaluated:** 2
- **Total findings:** 6 (CRITICAL: 1, HIGH: 2, MEDIUM: 3, LOW: 0)

## Prioritized Findings

| ID | Severity | Control | Resource | Finding |
| --- | --- | --- | --- | --- |
| IAM-001 | CRITICAL | CIS AWS 1.16 / SOC 2 CC6.1 | `dev-admin-wildcard-policy` | Customer-managed policy 'dev-admin-wildcard-policy' allows Action:* on Resource:* (attached to 1 principal(s)). |
| IAM-002 | HIGH | CIS AWS 1.10 / SOC 2 CC6.1 | `iam-user-01` | Console-enabled user 'iam-user-01' has no MFA device. |
| IAM-003 | HIGH | CIS AWS 1.14 / SOC 2 CC6.1 | `iam-user-01/key-1` | Active access key for 'iam-user-01' is 194 days old (limit: 90 days). |
| IAM-004 | MEDIUM | CIS AWS 1.15 / SOC 2 CC6.1 | `iam-user-01` | User 'iam-user-01' has 1 policy(ies) attached directly instead of through an IAM group or role. |
| IAM-005 | MEDIUM | CIS AWS 1.12 / SOC 2 CC6.2 | `iam-user-01/key-1` | Active access key for 'iam-user-01' has been unused for 133 days (limit: 45 days). |
| IAM-006 | MEDIUM | CIS AWS 1.12 / SOC 2 CC6.2 | `iam-user-02/key-1` | Active access key for 'iam-user-02' has never been used. |
