# 🛡️ IAM & RBAC Least-Privilege Auditor

**Defensive Identity & Access Management (IAM), Active Directory, and RBAC posture analyzer mapped to NIST SP 800-53 controls.**

`iam-rbac-auditor` evaluates exported identity inventories (JSON) against least-privilege, Separation of Duties (SoD), MFA enforcement, service-account hygiene, and lifecycle expiration controls using zero external runtime dependencies.

---

## 🧭 Architecture

```mermaid
flowchart LR
    Export["IAM / AD JSON Export"] --> Loader["load_accounts()"]
    Loader --> Engine["audit_accounts()"]
    Config["AuditConfig (--stale-days, --as-of, SoD pairs)"] --> Engine
    Engine --> Rules["NIST 800-53 Controls\n(IAM-001 to IAM-007)"]
    Rules --> Score["Hygiene Score (0-100)\n& Severity Counts"]
    Score --> Output["Text / JSON / Markdown\n+ CI --fail-on Gate"]
```

---

## 🔍 Implemented Controls

| Rule ID | Severity | NIST 800-53 | What It Detects |
| :--- | :--- | :--- | :--- |
| `IAM-001` | **CRITICAL** | `IA-2` | Enabled privileged human accounts missing MFA |
| `IAM-002` | **HIGH** | `AC-2(3)` | Enabled accounts inactive past `--stale-days` (default `90`) or missing `last_login` |
| `IAM-003` | **HIGH** | `AC-5` | Separation of Duties (SoD) conflicts (e.g., `prod-deployer` + `audit-approver`) |
| `IAM-004` | **HIGH** | `AC-6` | Wildcard privileges (`*`, `admin:*`) or `Domain Admins` outside IT/Security |
| `IAM-005` | **MEDIUM** | `IA-5` | Privileged service accounts allowing interactive logon or non-expiring credentials |
| `IAM-006` | **MEDIUM / HIGH** | `AC-2` | Contractor/vendor accounts missing or past `expires_at` |
| `IAM-007` | **LOW** | `AC-6(1)` | Direct permissions assigned outside RBAC groups |

---

## 🚀 Quick Start

```bash
git clone https://github.com/shadman1996/iam-rbac-auditor.git
cd iam-rbac-auditor

# Run against synthetic sample export (uses RFC 2606 @example.internal data)
PYTHONPATH=src python -m iam_rbac_auditor.cli samples/enterprise_iam_export.json --as-of 2026-12-16T12:00:00Z
```

### CLI Options
```bash
# Generate Markdown report for governance review
PYTHONPATH=src python -m iam_rbac_auditor.cli samples/enterprise_iam_export.json --format markdown --out audit_report.md

# Enforce CI/CD policy gate (exit code 2 on HIGH or CRITICAL findings)
PYTHONPATH=src python -m iam_rbac_auditor.cli samples/enterprise_iam_export.json --format json --fail-on high
```

### Sample Output
```text
=== IAM & RBAC Least-Privilege Audit ===
Accounts Scanned : 7
Hygiene Score    : 0/100
Findings         : CRITICAL=1 HIGH=6 MEDIUM=1 LOW=1

[CRITICAL] IAM-001 (IA-2) | j.keller@example.internal (ID-1002)
  Issue      : Enabled privileged account lacks phishing-resistant MFA.
  Remediation: Enforce FIDO2/authenticator MFA immediately or revoke privileged roles.
```

---

## 🧪 Running Tests

```bash
PYTHONPATH=src pytest -v
```

---

## 🛡️ Ethics & Scope Notice
All sample identities use synthetic `@example.internal` addresses and non-production identifiers. This tool analyzes exported configuration JSON defensively and performs no active directory enumeration or network probing.
