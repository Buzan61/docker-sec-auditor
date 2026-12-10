"""Compliance scoring and JSON/Markdown report generation for Docker Security Auditor."""

from __future__ import annotations

from datetime import datetime, timezone
import json
from typing import Iterable

from docker_auditor.models import (
    SEVERITY_ORDER,
    AuditResult,
    Finding,
    Severity,
)

TOOL_NAME = "docker-sec-auditor"
TOOL_VERSION = "1.0.0"


def compute_grade(score: int) -> str:
    """Map a 0-100 compliance score to a letter grade."""
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"


def score_findings(
    findings: Iterable[Finding],
    target: str,
    audited_files: list[str],
) -> AuditResult:
    """Compute compliance score (0-100), grade, and severity summary from findings."""
    ordered = sorted(
        findings,
        key=lambda item: (
            -item.severity.rank,
            item.file_path,
            item.line if item.line is not None else 0,
            item.rule_id,
        ),
    )

    summary: dict[str, int] = {sev.value: 0 for sev in SEVERITY_ORDER}
    total_penalty = 0
    for finding in ordered:
        summary[finding.severity.value] += 1
        total_penalty += finding.severity.penalty

    score = max(0, min(100, 100 - total_penalty))
    grade = compute_grade(score)

    return AuditResult(
        target=target,
        audited_files=list(audited_files),
        findings=ordered,
        score=score,
        grade=grade,
        summary=summary,
    )


def generate_json_report(result: AuditResult) -> str:
    """Render an ``AuditResult`` as a formatted JSON report string."""
    payload = {
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        **result.to_dict(),
    }
    return json.dumps(payload, indent=2)


def _format_location(finding: Finding) -> str:
    """Format file, line, and service/stage context for Markdown output."""
    location = f"`{finding.file_path}`"
    if finding.line is not None:
        location += f" (line {finding.line})"
    if finding.service:
        location += f" — `{finding.service}`"
    return location


def generate_markdown_report(result: AuditResult) -> str:
    """Render an ``AuditResult`` as a human-readable Markdown security report."""
    lines: list[str] = [
        "# Docker Security Audit Report",
        "",
        f"- **Target:** `{result.target}`",
        f"- **Compliance Score:** **{result.score}/100** (Grade **{result.grade}**)",
        f"- **Files Audited:** {len(result.audited_files)}",
        f"- **Total Findings:** {len(result.findings)}",
        "",
        "## Severity Summary",
        "",
        "| Severity | Count |",
        "| --- | ---: |",
    ]

    for sev in SEVERITY_ORDER:
        lines.append(f"| {sev.value.upper()} | {result.summary.get(sev.value, 0)} |")

    lines.extend(["", "## Audited Files", ""])
    if result.audited_files:
        for file_path in result.audited_files:
            lines.append(f"- `{file_path}`")
    else:
        lines.append("- _None_")

    lines.extend(["", "## Findings", ""])
    if not result.findings:
        lines.append("No security findings detected. All audited checks passed.")
        return "\n".join(lines) + "\n"

    for idx, finding in enumerate(result.findings, start=1):
        lines.extend(
            [
                f"### {idx}. [{finding.severity.value.upper()}] {finding.rule_id}: {finding.title}",
                "",
                f"- **CIS Reference:** {finding.cis_reference}",
                f"- **Location:** {_format_location(finding)}",
            ]
        )
        if finding.evidence:
            lines.append(f"- **Evidence:** `{finding.evidence}`")
        lines.extend(
            [
                "",
                finding.description,
                "",
                "**Remediation:**",
                "",
                "```dockerfile" if finding.rule_id.startswith("CIS-DI-") else "```yaml",
                finding.remediation,
                "```",
                "",
            ]
        )

    return "\n".join(lines)


def has_blocking_findings(findings: Iterable[Finding], fail_on: Severity | None) -> bool:
    """Return True if any finding meets or exceeds ``fail_on`` severity."""
    if fail_on is None:
        return False
    return any(finding.severity.rank >= fail_on.rank for finding in findings)
