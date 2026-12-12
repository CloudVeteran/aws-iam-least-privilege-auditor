# Dry-Run Remediation Plan (No Live Changes Executed)

Generated from `sample-fixture` at `2026-12-12T14:17:51.677128+00:00`.

## IAM-001 [CRITICAL] dev-admin-wildcard-policy
- **Control:** CIS AWS 1.16 / SOC 2 CC6.1
- **Issue:** Customer-managed policy 'dev-admin-wildcard-policy' allows Action:* on Resource:* (attached to 1 principal(s)).
- **Planned Action (Dry Run):** Replace 'dev-admin-wildcard-policy' with a scoped least-privilege policy and detach it from all principals before deleting unused versions.

## IAM-002 [HIGH] iam-user-01
- **Control:** CIS AWS 1.10 / SOC 2 CC6.1
- **Issue:** Console-enabled user 'iam-user-01' has no MFA device.
- **Planned Action (Dry Run):** Require MFA registration for 'iam-user-01' or disable console login via 'aws iam delete-login-profile --user-name iam-user-01'.

## IAM-003 [HIGH] iam-user-01/key-1
- **Control:** CIS AWS 1.14 / SOC 2 CC6.1
- **Issue:** Active access key for 'iam-user-01' is 194 days old (limit: 90 days).
- **Planned Action (Dry Run):** Rotate or migrate 'iam-user-01' to short-lived IAM role/OIDC credentials, then deactivate and delete the aged key.

## IAM-004 [MEDIUM] iam-user-01
- **Control:** CIS AWS 1.15 / SOC 2 CC6.1
- **Issue:** User 'iam-user-01' has 1 policy(ies) attached directly instead of through an IAM group or role.
- **Planned Action (Dry Run):** Move direct policies for 'iam-user-01' to a least-privilege IAM group or federated role, then detach user-level policies.

## IAM-005 [MEDIUM] iam-user-01/key-1
- **Control:** CIS AWS 1.12 / SOC 2 CC6.2
- **Issue:** Active access key for 'iam-user-01' has been unused for 133 days (limit: 45 days).
- **Planned Action (Dry Run):** Confirm with owner of 'iam-user-01', deactivate stale key, and remove after verifying no automated dependency breaks.

## IAM-006 [MEDIUM] iam-user-02/key-1
- **Control:** CIS AWS 1.12 / SOC 2 CC6.2
- **Issue:** Active access key for 'iam-user-02' has never been used.
- **Planned Action (Dry Run):** Deactivate unused access key for 'iam-user-02' after owner confirmation, then delete it after a 7-day soak window.
