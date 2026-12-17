"""Core audit engine for loading IAM exports and computing posture scores."""

from __future__ import annotations

import json
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .rules import ALL_CHECKS, AuditConfig, Finding, SEVERITY_PENALTY, SEVERITY_RANK


@dataclass(frozen=True)
class AuditReport:
    """Aggregated audit output across all evaluated identity accounts."""

    generated_at: str
    accounts_scanned: int
    findings: tuple[Finding, ...]
    severity_counts: dict[str, int]
    hygiene_score: int

    def max_severity_rank(self) -> int:
        if not self.findings:
            return 0
        return max(SEVERITY_RANK.get(f.severity, 0) for f in self.findings)

    def to_dict(self) -> dict[str, Any]:
        return {
            "generated_at": self.generated_at,
            "accounts_scanned": self.accounts_scanned,
            "hygiene_score": self.hygiene_score,
            "severity_counts": self.severity_counts,
            "findings": [f.to_dict() for f in self.findings],
        }


def load_accounts(path: str | Path) -> list[dict[str, Any]]:
    """Load IAM account records from a JSON file (list or {'accounts': [...]})."""
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    if isinstance(raw, dict) and "accounts" in raw:
        accounts = raw["accounts"]
    elif isinstance(raw, list):
        accounts = raw
    else:
        raise ValueError("Input JSON must be a list of accounts or an object with an 'accounts' array.")
    if not isinstance(accounts, list):
        raise ValueError("'accounts' must be a list.")
    return [dict(a) for a in accounts]


def audit_accounts(accounts: list[dict[str, Any]], config: AuditConfig | None = None) -> AuditReport:
    """Run all RBAC/IAM checks and calculate a bounded hygiene score (0-100)."""
    cfg = config or AuditConfig()
    findings: list[Finding] = []
    for acct in accounts:
        for check in ALL_CHECKS:
            findings.extend(check(acct, cfg))

    findings.sort(key=lambda f: (-SEVERITY_RANK.get(f.severity, 0), f.rule_id, f.username))
    counts = Counter(f.severity for f in findings)
    severity_counts = {sev: counts.get(sev, 0) for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW")}

    penalty = sum(SEVERITY_PENALTY.get(f.severity, 0) for f in findings)
    score = max(0, 100 - penalty)

    ref_time = cfg.reference_time or datetime.now(timezone.utc)
    return AuditReport(
        generated_at=ref_time.isoformat(),
        accounts_scanned=len(accounts),
        findings=tuple(findings),
        severity_counts=severity_counts,
        hygiene_score=score,
    )
