"""Unit and CLI tests for iam_rbac_auditor."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from iam_rbac_auditor import AuditConfig, audit_accounts, load_accounts
from iam_rbac_auditor.cli import main

REF_NOW = datetime(2026, 12, 16, 12, 0, tzinfo=timezone.utc)


def test_clean_account_scores_100() -> None:
    accounts = [
        {
            "account_id": "ID-1",
            "username": "clean.user@example.internal",
            "department": "IT",
            "account_type": "human",
            "enabled": True,
            "mfa_enabled": True,
            "last_login": "2026-12-15T10:00:00Z",
            "roles": ["reader"],
            "groups": ["it-staff"],
        }
    ]
    report = audit_accounts(accounts, AuditConfig(reference_time=REF_NOW))
    assert report.hygiene_score == 100
    assert len(report.findings) == 0


def test_privileged_human_without_mfa_triggers_critical() -> None:
    accounts = [
        {
            "account_id": "ID-2",
            "username": "admin.nomfa@example.internal",
            "department": "IT",
            "account_type": "human",
            "enabled": True,
            "mfa_enabled": False,
            "last_login": "2026-12-15T10:00:00Z",
            "roles": ["Global Admin"],
        }
    ]
    report = audit_accounts(accounts, AuditConfig(reference_time=REF_NOW))
    assert any(f.rule_id == "IAM-001" and f.severity == "CRITICAL" for f in report.findings)


def test_stale_enabled_account_detected() -> None:
    accounts = [
        {
            "account_id": "ID-3",
            "username": "dormant@example.internal",
            "account_type": "human",
            "enabled": True,
            "mfa_enabled": True,
            "last_login": "2026-08-01T00:00:00Z",
            "roles": ["viewer"],
        }
    ]
    report = audit_accounts(accounts, AuditConfig(stale_days=90, reference_time=REF_NOW))
    assert any(f.rule_id == "IAM-002" for f in report.findings)


def test_disabled_account_ignored() -> None:
    accounts = [
        {
            "account_id": "ID-4",
            "username": "offboarded@example.internal",
            "account_type": "human",
            "enabled": False,
            "mfa_enabled": False,
            "last_login": "2024-01-01T00:00:00Z",
            "roles": ["Domain Admins", "*"],
        }
    ]
    report = audit_accounts(accounts, AuditConfig(reference_time=REF_NOW))
    assert report.findings == ()
    assert report.hygiene_score == 100


def test_sod_conflict_detection() -> None:
    accounts = [
        {
            "account_id": "ID-5",
            "username": "sod.violation@example.internal",
            "account_type": "human",
            "enabled": True,
            "mfa_enabled": True,
            "last_login": "2026-12-15T00:00:00Z",
            "roles": ["prod-deployer", "audit-approver"],
        }
    ]
    report = audit_accounts(accounts, AuditConfig(reference_time=REF_NOW))
    assert any(f.rule_id == "IAM-003" and f.nist_control == "AC-5" for f in report.findings)


def test_wildcard_and_unscoped_domain_admin() -> None:
    accounts = [
        {
            "account_id": "ID-6",
            "username": "marketing.da@example.internal",
            "department": "Marketing",
            "account_type": "human",
            "enabled": True,
            "mfa_enabled": True,
            "last_login": "2026-12-15T00:00:00Z",
            "roles": ["Domain Admins"],
        },
        {
            "account_id": "ID-7",
            "username": "wildcard@example.internal",
            "department": "IT",
            "account_type": "human",
            "enabled": True,
            "mfa_enabled": True,
            "last_login": "2026-12-15T00:00:00Z",
            "roles": ["s3:*"],
        },
    ]
    report = audit_accounts(accounts, AuditConfig(reference_time=REF_NOW))
    iam004 = [f for f in report.findings if f.rule_id == "IAM-004"]
    assert len(iam004) == 2


def test_service_account_interactive_and_non_expiring() -> None:
    accounts = [
        {
            "account_id": "ID-8",
            "username": "svc-bad@example.internal",
            "account_type": "service",
            "enabled": True,
            "mfa_enabled": False,
            "interactive_login": True,
            "password_never_expires": True,
            "last_login": "2026-12-16T00:00:00Z",
            "roles": ["db-admin"],
        }
    ]
    report = audit_accounts(accounts, AuditConfig(reference_time=REF_NOW))
    ids = {f.rule_id for f in report.findings}
    assert "IAM-005" in ids
    assert "IAM-001" not in ids  # Service accounts are evaluated under IAM-005


def test_expired_and_unbounded_contractor_accounts() -> None:
    accounts = [
        {
            "account_id": "ID-9",
            "username": "noexp.ext@example.internal",
            "account_type": "contractor",
            "enabled": True,
            "mfa_enabled": True,
            "last_login": "2026-12-15T00:00:00Z",
            "roles": ["reader"],
        },
        {
            "account_id": "ID-10",
            "username": "expired.ext@example.internal",
            "account_type": "vendor",
            "enabled": True,
            "mfa_enabled": True,
            "expires_at": "2026-12-01T00:00:00Z",
            "last_login": "2026-12-15T00:00:00Z",
            "roles": ["reader"],
        },
    ]
    report = audit_accounts(accounts, AuditConfig(reference_time=REF_NOW))
    iam006 = [f for f in report.findings if f.rule_id == "IAM-006"]
    assert len(iam006) == 2
    assert any(f.severity == "HIGH" for f in iam006)


def test_direct_permission_flags_low_finding() -> None:
    accounts = [
        {
            "account_id": "ID-11",
            "username": "direct@example.internal",
            "account_type": "human",
            "enabled": True,
            "mfa_enabled": True,
            "last_login": "2026-12-15T00:00:00Z",
            "direct_permissions": ["reports:read"],
        }
    ]
    report = audit_accounts(accounts, AuditConfig(reference_time=REF_NOW))
    assert any(f.rule_id == "IAM-007" and f.severity == "LOW" for f in report.findings)


def test_cli_json_and_fail_on_gate(tmp_path: Path) -> None:
    sample = Path(__file__).resolve().parent.parent / "samples" / "enterprise_iam_export.json"
    out_file = tmp_path / "report.json"
    rc = main([str(sample), "--as-of", "2026-12-16T12:00:00Z", "--format", "json", "--out", str(out_file), "--fail-on", "critical"])
    assert rc == 2
    data = json.loads(out_file.read_text(encoding="utf-8"))
    assert data["accounts_scanned"] == len(load_accounts(sample))
    assert data["severity_counts"]["CRITICAL"] >= 1
    assert data["hygiene_score"] < 100
