import json
from datetime import datetime, timezone
from pathlib import Path

from audit_iam import evaluate_snapshot, has_wildcard_admin, redact_text


def test_redact_text_masks_account_id():
    raw = "arn:aws:iam::123456789012:policy/example"
    assert redact_text(raw) == "arn:aws:iam::REDACTED_ACCOUNT_ID:policy/example"


def test_wildcard_detection():
    bad = {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
    good = {
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["secretsmanager:GetSecretValue"],
                "Resource": "arn:aws:secretsmanager:us-east-1:123456789012:secret:app",
            }
        ]
    }
    assert has_wildcard_admin(bad) is True
    assert has_wildcard_admin(good) is False


def test_evaluate_sample_fixture_and_redaction():
    fixture = json.loads(
        Path("fixtures/sample_iam_snapshot.json").read_text(encoding="utf-8")
    )
    fixed_now = datetime(2026, 12, 12, 12, 0, tzinfo=timezone.utc)
    report = evaluate_snapshot(fixture, redact_principals=True, now=fixed_now)

    assert report["summary"]["total_findings"] == 6
    assert report["summary"]["by_severity"] == {
        "CRITICAL": 1,
        "HIGH": 2,
        "MEDIUM": 3,
        "LOW": 0,
    }
    serialized = json.dumps(report)
    assert "ci-legacy-user" not in serialized
    assert "iam-user-01" in serialized