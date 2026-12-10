"""Shared data models and security detection helpers for Docker Security Auditor."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
import re
from typing import Any


class Severity(str, Enum):
    """Severity classification aligned with security impact."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        """Numeric rank for ordering and threshold comparisons (higher is worse)."""
        return _SEVERITY_RANK[self]

    @property
    def penalty(self) -> int:
        """Compliance score deduction associated with this severity."""
        return _SEVERITY_PENALTY[self]


_SEVERITY_RANK: dict[Severity, int] = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}

_SEVERITY_PENALTY: dict[Severity, int] = {
    Severity.INFO: 0,
    Severity.LOW: 3,
    Severity.MEDIUM: 8,
    Severity.HIGH: 15,
    Severity.CRITICAL: 25,
}

SEVERITY_ORDER: tuple[Severity, ...] = (
    Severity.CRITICAL,
    Severity.HIGH,
    Severity.MEDIUM,
    Severity.LOW,
    Severity.INFO,
)


@dataclass(slots=True)
class Finding:
    """Represents a single security audit finding."""

    rule_id: str
    title: str
    severity: Severity
    cis_reference: str
    description: str
    remediation: str
    file_path: str
    line: int | None = None
    service: str | None = None
    evidence: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize the finding into a JSON-compatible dictionary."""
        data = asdict(self)
        data["severity"] = self.severity.value
        return data


@dataclass(slots=True)
class AuditResult:
    """Aggregated security audit result and compliance score."""

    target: str
    audited_files: list[str]
    findings: list[Finding] = field(default_factory=list)
    score: int = 100
    grade: str = "A"
    summary: dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Serialize the audit result into a JSON-compatible dictionary."""
        return {
            "target": self.target,
            "audited_files": self.audited_files,
            "score": self.score,
            "grade": self.grade,
            "summary": self.summary,
            "findings": [finding.to_dict() for finding in self.findings],
        }


_SAFE_KEY_SUFFIXES: tuple[str, ...] = (
    "_FILE",
    "_PATH",
    "_DIR",
    "_ENABLED",
    "_ENABLE",
    "_DISABLED",
    "_TIMEOUT",
    "_LENGTH",
    "_MIN_LENGTH",
    "_MAX_LENGTH",
    "_TTL",
    "_EXPIRY",
    "_HEADER",
    "_ALGO",
    "_ALGORITHM",
    "_TYPE",
    "_MODE",
    "_FORMAT",
    "_COUNT",
    "_RETRY",
    "_RETRIES",
)

_SENSITIVE_KEY_PATTERN = re.compile(
    r"(?:"
    r"PASS(?:WORD|WD)?|"
    r"DB_PASS|"
    r"SECRET|"
    r"TOKEN|"
    r"API[_-]?KEY|"
    r"PRIVATE[_-]?KEY|"
    r"ACCESS[_-]?KEY|"
    r"AUTH[_-]?KEY|"
    r"SIGNING[_-]?KEY|"
    r"ENCRYPTION[_-]?KEY|"
    r"CREDENTIAL(?:S)?|"
    r"PASSPHRASE|"
    r"CONN(?:ECTION)?[_-]?STR(?:ING)?|"
    r"SASL[_-]?PASS"
    r")",
    re.IGNORECASE,
)

_ENV_INTERPOLATION_PATTERN = re.compile(
    r"^\$\{[A-Za-z_][A-Za-z0-9_]*(?::?\?[^}]*)?\}$|^\$[A-Za-z_][A-Za-z0-9_]*$"
)

_SENSITIVE_VALUE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("private key material", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("embedded URL credentials", re.compile(r"[a-zA-Z][a-zA-Z0-9+.-]*://[^:\s/@]+:[^@\s/@]+@")),
    ("GitHub-style token", re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{16,}\b")),
    ("AWS access key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Stripe-style secret key", re.compile(r"\bsk_(?:live|test)_[A-Za-z0-9]{16,}\b")),
)


def mask_secret_value(value: str | None) -> str:
    """Return a redacted representation of a secret value for safe reporting."""
    if value is None or value == "":
        return "<unset>"
    cleaned = value.strip()
    if len(cleaned) <= 4:
        return "****"
    return f"{cleaned[:2]}{'*' * min(8, len(cleaned) - 2)}"


def detect_sensitive_key_value(
    key: str,
    value: str | None = None,
    *,
    flag_empty_sensitive_key: bool = False,
) -> tuple[bool, str]:
    """Check whether an environment/ARG key-value pair appears to expose a secret.

    Args:
        key: Variable name.
        value: Variable value, if assigned.
        flag_empty_sensitive_key: When True, flag sensitive key names even without
            an explicit value (useful for Dockerfile ``ARG``/``ENV`` declarations).

    Returns:
        Tuple of ``(is_sensitive, reason)``.
    """
    normalized_key = key.strip().upper()
    cleaned_val = value.strip() if isinstance(value, str) else ("" if value is None else str(value))

    # Variable substitution like ${DB_PASSWORD} or $API_TOKEN is safe.
    if cleaned_val and _ENV_INTERPOLATION_PATTERN.match(cleaned_val):
        return False, ""

    for label, pattern in _SENSITIVE_VALUE_PATTERNS:
        if cleaned_val and pattern.search(cleaned_val):
            return True, f"value contains {label}"

    if normalized_key.endswith(_SAFE_KEY_SUFFIXES):
        return False, ""

    if _SENSITIVE_KEY_PATTERN.search(normalized_key):
        if cleaned_val or flag_empty_sensitive_key:
            return True, f"sensitive variable name '{key}'"

    return False, ""
