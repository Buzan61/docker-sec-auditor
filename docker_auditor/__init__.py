"""Docker Security Auditor — CIS Docker Benchmark-aligned static analyzer."""

from docker_auditor.compose_audit import audit_compose, audit_compose_content
from docker_auditor.dockerfile_audit import (
    DockerfileInstruction,
    DockerfileStage,
    audit_dockerfile,
    audit_dockerfile_content,
    parse_dockerfile,
)
from docker_auditor.models import AuditResult, Finding, Severity
from docker_auditor.scorer import (
    TOOL_VERSION,
    generate_json_report,
    generate_markdown_report,
    has_blocking_findings,
    score_findings,
)

__version__ = TOOL_VERSION

__all__ = [
    "AuditResult",
    "DockerfileInstruction",
    "DockerfileStage",
    "Finding",
    "Severity",
    "__version__",
    "audit_compose",
    "audit_compose_content",
    "audit_dockerfile",
    "audit_dockerfile_content",
    "generate_json_report",
    "generate_markdown_report",
    "has_blocking_findings",
    "parse_dockerfile",
    "score_findings",
]
