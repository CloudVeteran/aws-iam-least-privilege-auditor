"""AWS IAM Least-Privilege Auditor and GRC Evidence Generator.

Read-only compliance-as-code utility that evaluates AWS IAM posture against
CIS AWS Foundations Benchmark v3.0 and SOC 2 CC6 controls, ranks findings by
risk, redacts account IDs and optional principal names, and outputs JSON and
Markdown evidence plus a dry-run remediation plan.
"""

from __future__ import annotations

import argparse
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
ACCOUNT_ID_RE = re.compile(r"\b\d{12}\b")


def redact_text(value: str) -> str:
    """Replace any 12-digit AWS account ID with a safe placeholder."""
    return ACCOUNT_ID_RE.sub("REDACTED_ACCOUNT_ID", value)


def _as_list(item: Any) -> list[Any]:
    if item is None:
        return []
    return item if isinstance(item, list) else [item]


def has_wildcard_admin(policy_doc: dict[str, Any]) -> bool:
    """Return True if any Allow statement grants Action:* on Resource:*."""
    for stmt in _as_list(policy_doc.get("Statement")):
        if not isinstance(stmt, dict):
            continue
        if stmt.get("Effect") != "Allow":
            continue
        actions = _as_list(stmt.get("Action"))
        resources = _as_list(stmt.get("Resource"))
        if "*" in actions and "*" in resources:
            return True
    return False


def collect_live_snapshot() -> dict[str, Any]:
    """Collect a read-only IAM snapshot from the active AWS account."""
    import boto3
    from botocore.exceptions import ClientError

    iam = boto3.client("iam")
    users_out: list[dict[str, Any]] = []

    for page in iam.get_paginator("list_users").paginate():
        for user in page.get("Users", []):
            uname = user["UserName"]
            has_console = True
            try:
                iam.get_login_profile(UserName=uname)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "NoSuchEntity":
                    has_console = False
                else:
                    raise

            mfa_devices = iam.list_mfa_devices(UserName=uname).get("MFADevices", [])
            attached = iam.list_attached_user_policies(UserName=uname).get(
                "AttachedPolicies", []
            )
            keys_out: list[dict[str, Any]] = []
            for key in iam.list_access_keys(UserName=uname).get(
                "AccessKeyMetadata", []
            ):
                last_used_resp = iam.get_access_key_last_used(
                    AccessKeyId=key["AccessKeyId"]
                ).get("AccessKeyLastUsed", {})
                last_used = last_used_resp.get("LastUsedDate")
                keys_out.append(
                    {
                        "status": key["Status"],
                        "created_at": key["CreateDate"].astimezone(timezone.utc).isoformat(),
                        "last_used_at": (
                            last_used.astimezone(timezone.utc).isoformat()
                            if last_used
                            else None
                        ),
                    }
                )

            users_out.append(
                {
                    "user_name": uname,
                    "has_console_access": has_console,
                    "mfa_enabled": len(mfa_devices) > 0,
                    "direct_attached_policies": [p["PolicyName"] for p in attached],
                    "access_keys": keys_out,
                }
            )

    policies_out: list[dict[str, Any]] = []
    for page in iam.get_paginator("list_policies").paginate(Scope="Local"):
        for pol in page.get("Policies", []):
            ver = iam.get_policy_version(
                PolicyArn=pol["Arn"], VersionId=pol["DefaultVersionId"]
            )
            policies_out.append(
                {
                    "policy_name": pol["PolicyName"],
                    "arn": redact_text(pol["Arn"]),
                    "attachment_count": pol.get("AttachmentCount", 0),
                    "document": ver["PolicyVersion"]["Document"],
                }
            )

    return {
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "source": "live-aws-iam",
        "users": users_out,
        "customer_policies": policies_out,
    }


def evaluate_snapshot(
    snapshot: dict[str, Any],
    max_key_age_days: int = 90,
    stale_key_days: int = 45,
    redact_principals: bool = True,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Evaluate an IAM snapshot and return ranked findings and remediation steps."""
    ref_time = now or datetime.now(timezone.utc)
    findings: list[dict[str, Any]] = []

    for pol in snapshot.get("customer_policies", []):
        if has_wildcard_admin(pol.get("document", {})):
            pname = pol["policy_name"]
            attached = pol.get("attachment_count", 0)
            findings.append(
                {
                    "severity": "CRITICAL",
                    "control": "CIS AWS 1.16 / SOC 2 CC6.1",
                    "resource_type": "IAMPolicy",
                    "resource": pname,
                    "summary": (
                        f"Customer-managed policy '{pname}' allows Action:* on Resource:* "
                        f"(attached to {attached} principal(s))."
                    ),
                    "dry_run_remediation": (
                        f"Replace '{pname}' with a scoped least-privilege policy and "
                        f"detach it from all principals before deleting unused versions."
                    ),
                }
            )

    for idx, user in enumerate(snapshot.get("users", []), start=1):
        display_user = f"iam-user-{idx:02d}" if redact_principals else user["user_name"]

        if user.get("has_console_access") and not user.get("mfa_enabled"):
            findings.append(
                {
                    "severity": "HIGH",
                    "control": "CIS AWS 1.10 / SOC 2 CC6.1",
                    "resource_type": "IAMUser",
                    "resource": display_user,
                    "summary": f"Console-enabled user '{display_user}' has no MFA device.",
                    "dry_run_remediation": (
                        f"Require MFA registration for '{display_user}' or disable console "
                        f"login via 'aws iam delete-login-profile --user-name {display_user}'."
                    ),
                }
            )

        for key_idx, key in enumerate(user.get("access_keys", []), start=1):
            if key.get("status") != "Active":
                continue
            created = datetime.fromisoformat(key["created_at"])
            age_days = (ref_time - created).days
            if age_days > max_key_age_days:
                findings.append(
                    {
                        "severity": "HIGH",
                        "control": "CIS AWS 1.14 / SOC 2 CC6.1",
                        "resource_type": "IAMAccessKey",
                        "resource": f"{display_user}/key-{key_idx}",
                        "summary": (
                            f"Active access key for '{display_user}' is {age_days} days old "
                            f"(limit: {max_key_age_days} days)."
                        ),
                        "dry_run_remediation": (
                            f"Rotate or migrate '{display_user}' to short-lived IAM role/OIDC "
                            f"credentials, then deactivate and delete the aged key."
                        ),
                    }
                )

            last_used_raw = key.get("last_used_at")
            if last_used_raw is None:
                findings.append(
                    {
                        "severity": "MEDIUM",
                        "control": "CIS AWS 1.12 / SOC 2 CC6.2",
                        "resource_type": "IAMAccessKey",
                        "resource": f"{display_user}/key-{key_idx}",
                        "summary": f"Active access key for '{display_user}' has never been used.",
                        "dry_run_remediation": (
                            f"Deactivate unused access key for '{display_user}' after owner "
                            f"confirmation, then delete it after a 7-day soak window."
                        ),
                    }
                )
            else:
                last_used = datetime.fromisoformat(last_used_raw)
                unused_days = (ref_time - last_used).days
                if unused_days > stale_key_days:
                    findings.append(
                        {
                            "severity": "MEDIUM",
                            "control": "CIS AWS 1.12 / SOC 2 CC6.2",
                            "resource_type": "IAMAccessKey",
                            "resource": f"{display_user}/key-{key_idx}",
                            "summary": (
                                f"Active access key for '{display_user}' has been unused for "
                                f"{unused_days} days (limit: {stale_key_days} days)."
                            ),
                            "dry_run_remediation": (
                                f"Confirm with owner of '{display_user}', deactivate stale key, "
                                f"and remove after verifying no automated dependency breaks."
                            ),
                        }
                    )

        direct_policies = user.get("direct_attached_policies", [])
        if direct_policies:
            findings.append(
                {
                    "severity": "MEDIUM",
                    "control": "CIS AWS 1.15 / SOC 2 CC6.1",
                    "resource_type": "IAMUser",
                    "resource": display_user,
                    "summary": (
                        f"User '{display_user}' has {len(direct_policies)} policy(ies) "
                        f"attached directly instead of through an IAM group or role."
                    ),
                    "dry_run_remediation": (
                        f"Move direct policies for '{display_user}' to a least-privilege "
                        f"IAM group or federated role, then detach user-level policies."
                    ),
                }
            )

    findings.sort(key=lambda f: (SEVERITY_ORDER[f["severity"]], f["resource"]))
    for i, item in enumerate(findings, start=1):
        item["finding_id"] = f"IAM-{i:03d}"

    counts = {lvl: 0 for lvl in SEVERITY_ORDER}
    for item in findings:
        counts[item["severity"]] += 1

    return {
        "generated_at": ref_time.isoformat(),
        "source": snapshot.get("source", "unknown"),
        "principals_redacted": redact_principals,
        "summary": {
            "users_evaluated": len(snapshot.get("users", [])),
            "customer_policies_evaluated": len(snapshot.get("customer_policies", [])),
            "total_findings": len(findings),
            "by_severity": counts,
        },
        "findings": findings,
    }


def render_markdown_summary(report: dict[str, Any]) -> str:
    """Render an auditor-ready Markdown compliance evidence report."""
    s = report["summary"]
    lines = [
        "# AWS IAM Least-Privilege Audit Evidence",
        "",
        f"- **Generated (UTC):** `{report['generated_at']}`",
        f"- **Source:** `{report['source']}`",
        f"- **Principals redacted:** `{report['principals_redacted']}`",
        f"- **Users evaluated:** {s['users_evaluated']}",
        f"- **Customer-managed policies evaluated:** {s['customer_policies_evaluated']}",
        f"- **Total findings:** {s['total_findings']} "
        f"(CRITICAL: {s['by_severity']['CRITICAL']}, HIGH: {s['by_severity']['HIGH']}, "
        f"MEDIUM: {s['by_severity']['MEDIUM']}, LOW: {s['by_severity']['LOW']})",
        "",
        "## Prioritized Findings",
        "",
    ]
    if not report["findings"]:
        lines.append("No IAM least-privilege findings detected.")
    else:
        lines.extend(
            [
                "| ID | Severity | Control | Resource | Finding |",
                "| --- | --- | --- | --- | --- |",
            ]
        )
        for f in report["findings"]:
            lines.append(
                f"| {f['finding_id']} | {f['severity']} | {f['control']} | "
                f"`{f['resource']}` | {f['summary']} |"
            )
    lines.append("")
    return "\n".join(lines)


def render_remediation_plan(report: dict[str, Any]) -> str:
    """Render a dry-run remediation plan ordered by risk priority."""
    lines = [
        "# Dry-Run Remediation Plan (No Live Changes Executed)",
        "",
        f"Generated from `{report['source']}` at `{report['generated_at']}`.",
        "",
    ]
    if not report["findings"]:
        lines.append("No remediation actions required.")
    else:
        for f in report["findings"]:
            lines.extend(
                [
                    f"## {f['finding_id']} [{f['severity']}] {f['resource']}",
                    f"- **Control:** {f['control']}",
                    f"- **Issue:** {f['summary']}",
                    f"- **Planned Action (Dry Run):** {f['dry_run_remediation']}",
                    "",
                ]
            )
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Read-only AWS IAM least-privilege auditor and GRC evidence generator."
    )
    parser.add_argument(
        "--mode",
        choices=["fixture", "live"],
        default="fixture",
        help="Run against a local JSON fixture (default) or live AWS IAM.",
    )
    parser.add_argument(
        "--fixture",
        default="fixtures/sample_iam_snapshot.json",
        help="Path to snapshot JSON when using --mode fixture.",
    )
    parser.add_argument(
        "--out-prefix",
        default="evidence/sample",
        help="Output path prefix for JSON and Markdown artifacts.",
    )
    parser.add_argument("--max-key-age", type=int, default=90)
    parser.add_argument("--stale-key-days", type=int, default=45)
    parser.add_argument(
        "--no-redact-principals",
        action="store_true",
        help="Keep original IAM user names (off by default for privacy-safe evidence).",
    )
    args = parser.parse_args()

    if args.mode == "live":
        snapshot = collect_live_snapshot()
    else:
        snapshot = json.loads(Path(args.fixture).read_text(encoding="utf-8"))

    report = evaluate_snapshot(
        snapshot,
        max_key_age_days=args.max_key_age,
        stale_key_days=args.stale_key_days,
        redact_principals=not args.no_redact_principals,
    )

    out_prefix = Path(args.out_prefix)
    out_prefix.parent.mkdir(parents=True, exist_ok=True)

    json_path = Path(f"{out_prefix}_report.json")
    md_path = Path(f"{out_prefix}_summary.md")
    plan_path = Path(f"{out_prefix}_remediation_plan.md")

    json_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    md_path.write_text(render_markdown_summary(report), encoding="utf-8")
    plan_path.write_text(render_remediation_plan(report), encoding="utf-8")

    s = report["summary"]
    print(
        f"Audit complete ({report['source']}): {s['total_findings']} findings "
        f"[CRITICAL={s['by_severity']['CRITICAL']}, HIGH={s['by_severity']['HIGH']}, "
        f"MEDIUM={s['by_severity']['MEDIUM']}]"
    )
    print(f"Evidence written: {json_path}, {md_path}, {plan_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
