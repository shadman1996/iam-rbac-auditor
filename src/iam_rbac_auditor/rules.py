"""Rule definitions and evaluators for IAM & RBAC posture checks mapped to NIST 800-53."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable

SEVERITY_RANK: dict[str, int] = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
SEVERITY_PENALTY: dict[str, int] = {"CRITICAL": 20, "HIGH": 12, "MEDIUM": 6, "LOW": 2}

DEFAULT_PRIVILEGED_ROLES: frozenset[str] = frozenset({
    "domain admins",
    "enterprise admins",
    "global admin",
    "security admin",
    "billing admin",
    "prod-deployer",
    "iam-admin",
    "db-admin",
    "*",
    "admin:*",
})

DEFAULT_SOD_PAIRS: tuple[tuple[str, str], ...] = (
    ("prod-deployer", "audit-approver"),
    ("vendor-admin", "finance-approver"),
    ("iam-admin", "audit-log-admin"),
)

DEFAULT_ADMIN_DEPARTMENTS: frozenset[str] = frozenset({"it", "security", "secops", "infosec", "iam"})


@dataclass(frozen=True)
class Finding:
    """Single policy violation detected on an identity principal."""

    rule_id: str
    severity: str
    nist_control: str
    account_id: str
    username: str
    summary: str
    remediation: str

    def to_dict(self) -> dict[str, str]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "nist_control": self.nist_control,
            "account_id": self.account_id,
            "username": self.username,
            "summary": self.summary,
            "remediation": self.remediation,
        }


@dataclass(frozen=True)
class AuditConfig:
    """Threshold and policy configuration for IAM auditing."""

    stale_days: int = 90
    reference_time: datetime | None = None
    sod_pairs: tuple[tuple[str, str], ...] = DEFAULT_SOD_PAIRS
    privileged_roles: frozenset[str] = DEFAULT_PRIVILEGED_ROLES
    admin_departments: frozenset[str] = DEFAULT_ADMIN_DEPARTMENTS


def parse_iso_utc(raw: str | None) -> datetime | None:
    """Parse an ISO-8601 timestamp string into a UTC-aware datetime."""
    if not raw or not isinstance(raw, str):
        return None
    normalized = raw.strip().replace("Z", "+00:00")
    dt = datetime.fromisoformat(normalized)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _norm_set(values: Any) -> set[str]:
    if not values:
        return set()
    return {str(v).strip().lower() for v in values if str(v).strip()}


def _has_privileged_role(acct: dict[str, Any], cfg: AuditConfig) -> bool:
    roles = _norm_set(acct.get("roles")) | _norm_set(acct.get("groups")) | _norm_set(acct.get("direct_permissions"))
    return bool(roles & cfg.privileged_roles) or any(r.endswith(":*") or r == "*" for r in roles)


def _make_finding(
    acct: dict[str, Any],
    rule_id: str,
    severity: str,
    nist_control: str,
    summary: str,
    remediation: str,
) -> Finding:
    return Finding(
        rule_id=rule_id,
        severity=severity,
        nist_control=nist_control,
        account_id=str(acct.get("account_id", "unknown")),
        username=str(acct.get("username", "unknown")),
        summary=summary,
        remediation=remediation,
    )


def check_privileged_without_mfa(acct: dict[str, Any], cfg: AuditConfig) -> list[Finding]:
    """IAM-001 (IA-2): Flag enabled privileged human or admin accounts lacking MFA."""
    if not acct.get("enabled", True):
        return []
    acct_type = str(acct.get("account_type", "human")).lower()
    if acct_type == "service":
        return []
    if _has_privileged_role(acct, cfg) and not bool(acct.get("mfa_enabled", False)):
        return [
            _make_finding(
                acct,
                "IAM-001",
                "CRITICAL",
                "IA-2",
                "Enabled privileged account lacks phishing-resistant MFA.",
                "Enforce FIDO2/authenticator MFA immediately or revoke privileged roles.",
            )
        ]
    return []


def check_stale_account(acct: dict[str, Any], cfg: AuditConfig) -> list[Finding]:
    """IAM-002 (AC-2(3)): Flag enabled accounts inactive longer than stale_days."""
    if not acct.get("enabled", True):
        return []
    ref = cfg.reference_time or datetime.now(timezone.utc)
    last_login = parse_iso_utc(acct.get("last_login"))
    if last_login is None:
        return [
            _make_finding(
                acct,
                "IAM-002",
                "HIGH",
                "AC-2(3)",
                "Enabled account has no recorded login timestamp.",
                "Confirm provisioning necessity or disable dormant account.",
            )
        ]
    age_days = (ref - last_login).days
    if age_days > cfg.stale_days:
        return [
            _make_finding(
                acct,
                "IAM-002",
                "HIGH",
                "AC-2(3)",
                f"Enabled account inactive for {age_days} days (threshold: {cfg.stale_days}).",
                "Disable account, revoke active tokens, and notify manager for deprovisioning.",
            )
        ]
    return []


def check_sod_conflicts(acct: dict[str, Any], cfg: AuditConfig) -> list[Finding]:
    """IAM-003 (AC-5): Flag incompatible Separation of Duties role combinations."""
    if not acct.get("enabled", True):
        return []
    assigned = _norm_set(acct.get("roles")) | _norm_set(acct.get("groups")) | _norm_set(acct.get("direct_permissions"))
    findings: list[Finding] = []
    for left, right in cfg.sod_pairs:
        if left.lower() in assigned and right.lower() in assigned:
            findings.append(
                _make_finding(
                    acct,
                    "IAM-003",
                    "HIGH",
                    "AC-5",
                    f"Separation of Duties conflict: holds both '{left}' and '{right}'.",
                    f"Split responsibilities so '{left}' and '{right}' reside in separate principals.",
                )
            )
    return findings


def check_wildcard_or_unscoped_admin(acct: dict[str, Any], cfg: AuditConfig) -> list[Finding]:
    """IAM-004 (AC-6): Flag wildcard grants or Domain Admin outside IT/Security."""
    if not acct.get("enabled", True):
        return []
    assigned = _norm_set(acct.get("roles")) | _norm_set(acct.get("groups")) | _norm_set(acct.get("direct_permissions"))
    dept = str(acct.get("department", "")).strip().lower()
    wildcards = sorted(r for r in assigned if r == "*" or r.endswith(":*"))
    if wildcards:
        return [
            _make_finding(
                acct,
                "IAM-004",
                "HIGH",
                "AC-6",
                f"Over-privileged wildcard assignment detected: {', '.join(wildcards)}.",
                "Replace wildcard grants with scoped least-privilege RBAC policies.",
            )
        ]
    if "domain admins" in assigned and dept not in cfg.admin_departments:
        return [
            _make_finding(
                acct,
                "IAM-004",
                "HIGH",
                "AC-6",
                f"Non-administrative department '{acct.get('department', 'unknown')}' holds Domain Admins.",
                "Remove Domain Admins membership and delegate scoped OU permissions.",
            )
        ]
    return []


def check_service_account_hygiene(acct: dict[str, Any], cfg: AuditConfig) -> list[Finding]:
    """IAM-005 (IA-5): Flag privileged service accounts allowing interactive logon or non-expiring secrets."""
    if not acct.get("enabled", True) or str(acct.get("account_type", "")).lower() != "service":
        return []
    issues: list[str] = []
    if acct.get("interactive_login", False):
        issues.append("interactive logon permitted")
    if _has_privileged_role(acct, cfg) and acct.get("password_never_expires", False):
        issues.append("non-expiring privileged credential")
    if not issues:
        return []
    return [
        _make_finding(
            acct,
            "IAM-005",
            "MEDIUM",
            "IA-5",
            f"Service account hygiene risk: {', '.join(issues)}.",
            "Disable interactive sign-in (gMSA/managed identity) and enforce credential rotation.",
        )
    ]


def check_contractor_expiry(acct: dict[str, Any], cfg: AuditConfig) -> list[Finding]:
    """IAM-006 (AC-2): Flag contractor/vendor accounts missing or past expiration date."""
    if not acct.get("enabled", True):
        return []
    if str(acct.get("account_type", "")).lower() not in {"contractor", "vendor", "temp"}:
        return []
    ref = cfg.reference_time or datetime.now(timezone.utc)
    expires_at = parse_iso_utc(acct.get("expires_at"))
    if expires_at is None:
        return [
            _make_finding(
                acct,
                "IAM-006",
                "MEDIUM",
                "AC-2",
                "Contractor/vendor account has no expiration date configured.",
                "Set a mandatory contract end date in Active Directory / IdP.",
            )
        ]
    if expires_at < ref:
        return [
            _make_finding(
                acct,
                "IAM-006",
                "HIGH",
                "AC-2",
                f"Enabled contractor account passed expiration date ({expires_at.date()}).",
                "Disable expired external identity and archive access records immediately.",
            )
        ]
    return []


def check_direct_permissions(acct: dict[str, Any], _cfg: AuditConfig) -> list[Finding]:
    """IAM-007 (AC-6(1)): Flag direct user grants instead of group-based RBAC."""
    if not acct.get("enabled", True):
        return []
    direct = sorted(str(x).strip() for x in (acct.get("direct_permissions") or []) if str(x).strip())
    if not direct:
        return []
    return [
        _make_finding(
            acct,
            "IAM-007",
            "LOW",
            "AC-6(1)",
            f"Direct permissions assigned outside RBAC groups: {', '.join(direct)}.",
            "Migrate direct permissions into audited security groups for centralized lifecycle review.",
        )
    ]


ALL_CHECKS: tuple[Callable[[dict[str, Any], AuditConfig], list[Finding]], ...] = (
    check_privileged_without_mfa,
    check_stale_account,
    check_sod_conflicts,
    check_wildcard_or_unscoped_admin,
    check_service_account_hygiene,
    check_contractor_expiry,
    check_direct_permissions,
)
