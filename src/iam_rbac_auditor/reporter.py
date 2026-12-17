"""Formatters for text, JSON, and Markdown IAM audit reports."""

from __future__ import annotations

import json

from .auditor import AuditReport


def format_text(report: AuditReport) -> str:
    """Render a concise terminal-friendly posture report."""
    c = report.severity_counts
    lines = [
        "=== IAM & RBAC Least-Privilege Audit ===",
        f"Accounts Scanned : {report.accounts_scanned}",
        f"Hygiene Score    : {report.hygiene_score}/100",
        f"Findings         : CRITICAL={c['CRITICAL']} HIGH={c['HIGH']} MEDIUM={c['MEDIUM']} LOW={c['LOW']}",
        "",
    ]
    if not report.findings:
        lines.append("No policy violations detected.")
        return "\n".join(lines)

    for f in report.findings:
        lines.append(f"[{f.severity:<8}] {f.rule_id} ({f.nist_control}) | {f.username} ({f.account_id})")
        lines.append(f"  Issue      : {f.summary}")
        lines.append(f"  Remediation: {f.remediation}")
    return "\n".join(lines)


def format_markdown(report: AuditReport) -> str:
    """Render a GitHub-ready Markdown audit summary."""
    c = report.severity_counts
    lines = [
        "# IAM & RBAC Posture Audit Report",
        "",
        f"- **Accounts Scanned:** {report.accounts_scanned}",
        f"- **Hygiene Score:** `{report.hygiene_score}/100`",
        f"- **Severity Breakdown:** CRITICAL: {c['CRITICAL']} | HIGH: {c['HIGH']} | MEDIUM: {c['MEDIUM']} | LOW: {c['LOW']}",
        "",
        "| Severity | Rule | NIST 800-53 | Principal | Finding | Remediation |",
        "| :--- | :--- | :--- | :--- | :--- | :--- |",
    ]
    for f in report.findings:
        lines.append(
            f"| **{f.severity}** | `{f.rule_id}` | `{f.nist_control}` | `{f.username}` | {f.summary} | {f.remediation} |"
        )
    if not report.findings:
        lines.append("| PASS | - | - | All | No policy violations detected | - |")
    return "\n".join(lines)


def format_json(report: AuditReport) -> str:
    """Render structured JSON output for SIEM or CI pipelines."""
    return json.dumps(report.to_dict(), indent=2)
