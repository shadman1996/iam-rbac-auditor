"""Defensive IAM, Active Directory & RBAC least-privilege posture auditor."""

from .auditor import AuditReport, AuditConfig, audit_accounts, load_accounts

__all__ = ["AuditConfig", "AuditReport", "audit_accounts", "load_accounts"]
__version__ = "0.1.0"
