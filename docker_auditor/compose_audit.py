"""Docker Compose parser (PyYAML) and CIS Docker Benchmark-aligned security auditor."""

from __future__ import annotations

from pathlib import Path
import re
from typing import Any

import yaml

from docker_auditor.models import (
    Finding,
    Severity,
    detect_sensitive_key_value,
    mask_secret_value,
)

_DOCKER_SOCK_PATTERN = re.compile(r"(?:^|/)(?:var/)?run/docker\.sock(?::|$)", re.IGNORECASE)

_HOST_NAMESPACE_RULES: tuple[tuple[str, str, str, str, str], ...] = (
    (
        "network_mode",
        "CIS-DC-002",
        "Service uses host network namespace (network_mode: host)",
        "CIS Docker Benchmark 5.9",
        "Use a dedicated user-defined bridge network instead of 'network_mode: host'.",
    ),
    (
        "pid",
        "CIS-DC-003",
        "Service uses host PID namespace (pid: host)",
        "CIS Docker Benchmark 5.15",
        "Remove 'pid: host' so container processes remain isolated from host PIDs.",
    ),
    (
        "ipc",
        "CIS-DC-004",
        "Service uses host IPC namespace (ipc: host)",
        "CIS Docker Benchmark 5.16",
        "Remove 'ipc: host' so shared memory segments are isolated from the host.",
    ),
)


def _find_service_line_numbers(content: str, service_names: list[str]) -> dict[str, int]:
    """Best-effort lookup of YAML line numbers for Compose service definitions."""
    lines = content.splitlines()
    found: dict[str, int] = {}
    targets = set(service_names)
    in_services = False
    services_indent: int | None = None

    for idx, raw_line in enumerate(lines, start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))
        if stripped.startswith("services:"):
            in_services = True
            services_indent = indent
            continue
        if in_services:
            if services_indent is not None and indent <= services_indent:
                in_services = False
                continue
            match = re.match(r"^([A-Za-z0-9_.-]+)\s*:", stripped)
            if match:
                name = match.group(1)
                if name in targets and name not in found:
                    found[name] = idx
    return found


def _extract_volume_sources(volumes: Any) -> list[str]:
    """Extract volume source paths from short-form or long-form Compose volume entries."""
    if not isinstance(volumes, list):
        return []
    sources: list[str] = []
    for entry in volumes:
        if isinstance(entry, str):
            sources.append(entry.strip())
        elif isinstance(entry, dict):
            src = entry.get("source")
            if isinstance(src, str):
                sources.append(src.strip())
    return sources


def _has_cap_drop_all(cap_drop: Any) -> bool:
    """Return True if ``cap_drop`` includes ``ALL`` (case-insensitive)."""
    if isinstance(cap_drop, str):
        return cap_drop.strip().upper() == "ALL"
    if isinstance(cap_drop, list):
        return any(isinstance(item, str) and item.strip().upper() == "ALL" for item in cap_drop)
    return False


def _has_no_new_privileges(security_opt: Any) -> bool:
    """Return True if ``security_opt`` enables ``no-new-privileges:true``."""
    if not isinstance(security_opt, list):
        return False
    for opt in security_opt:
        if not isinstance(opt, str):
            continue
        normalized = re.sub(r"\s+", "", opt.strip().lower())
        if normalized in {"no-new-privileges:true", "no-new-privileges=true"}:
            return True
    return False


def _extract_environment_items(env: Any) -> list[tuple[str, str | None]]:
    """Normalize Compose ``environment`` (dict or list) into ``(key, value)`` pairs."""
    pairs: list[tuple[str, str | None]] = []
    if isinstance(env, dict):
        for key, value in env.items():
            pairs.append((str(key), None if value is None else str(value)))
    elif isinstance(env, list):
        for item in env:
            if not isinstance(item, str):
                continue
            if "=" in item:
                key, value = item.split("=", 1)
                pairs.append((key.strip(), value))
    return pairs


def _audit_service(
    service_name: str,
    cfg: dict[str, Any],
    file_path: str,
    line: int | None,
) -> list[Finding]:
    """Run all Compose security checks against a single service configuration."""
    findings: list[Finding] = []

    if cfg.get("privileged") is True:
        findings.append(
            Finding(
                rule_id="CIS-DC-001",
                title="Privileged container enabled (privileged: true)",
                severity=Severity.CRITICAL,
                cis_reference="CIS Docker Benchmark 5.4",
                description=(
                    f"Service '{service_name}' runs with 'privileged: true', granting "
                    "nearly all host kernel capabilities and device access."
                ),
                remediation=(
                    f"services:\n  {service_name}:\n    privileged: false\n"
                    "    cap_drop:\n      - ALL"
                ),
                file_path=file_path,
                line=line,
                service=service_name,
                evidence="privileged: true",
            )
        )

    for field_name, rule_id, title, cis_ref, remediation_text in _HOST_NAMESPACE_RULES:
        val = cfg.get(field_name)
        if isinstance(val, str) and val.strip().lower() == "host":
            findings.append(
                Finding(
                    rule_id=rule_id,
                    title=title,
                    severity=Severity.HIGH,
                    cis_reference=cis_ref,
                    description=(
                        f"Service '{service_name}' shares the host namespace via "
                        f"'{field_name}: host', weakening container isolation."
                    ),
                    remediation=f"# {remediation_text}",
                    file_path=file_path,
                    line=line,
                    service=service_name,
                    evidence=f"{field_name}: host",
                )
            )

    for source in _extract_volume_sources(cfg.get("volumes")):
        if _DOCKER_SOCK_PATTERN.search(source):
            findings.append(
                Finding(
                    rule_id="CIS-DC-005",
                    title="Docker socket mounted into container",
                    severity=Severity.CRITICAL,
                    cis_reference="CIS Docker Benchmark 5.31",
                    description=(
                        f"Service '{service_name}' mounts the Docker daemon socket "
                        f"('{source}'), effectively granting root-equivalent control over the host."
                    ),
                    remediation=(
                        "# Avoid mounting /var/run/docker.sock into application containers.\n"
                        "# If strictly required, use a scoped socket proxy with least privilege."
                    ),
                    file_path=file_path,
                    line=line,
                    service=service_name,
                    evidence=f"volume: {source}",
                )
            )

    if cfg.get("read_only") is not True:
        findings.append(
            Finding(
                rule_id="CIS-DC-006",
                title="Container root filesystem is not read-only",
                severity=Severity.MEDIUM,
                cis_reference="CIS Docker Benchmark 5.12",
                description=(
                    f"Service '{service_name}' does not set 'read_only: true', allowing "
                    "runtime processes to modify container filesystem binaries and configs."
                ),
                remediation=(
                    f"services:\n  {service_name}:\n    read_only: true\n"
                    "    tmpfs:\n      - /tmp"
                ),
                file_path=file_path,
                line=line,
                service=service_name,
                evidence="read_only: not set to true",
            )
        )

    if not _has_cap_drop_all(cfg.get("cap_drop")):
        findings.append(
            Finding(
                rule_id="CIS-DC-007",
                title="Linux capabilities not dropped (missing cap_drop: [ALL])",
                severity=Severity.MEDIUM,
                cis_reference="CIS Docker Benchmark 5.3",
                description=(
                    f"Service '{service_name}' does not drop all Linux capabilities via "
                    "'cap_drop: [ALL]', retaining unnecessary default kernel privileges."
                ),
                remediation=(
                    f"services:\n  {service_name}:\n    cap_drop:\n      - ALL"
                ),
                file_path=file_path,
                line=line,
                service=service_name,
                evidence="cap_drop: missing ALL",
            )
        )

    if not _has_no_new_privileges(cfg.get("security_opt")):
        findings.append(
            Finding(
                rule_id="CIS-DC-008",
                title="Missing 'no-new-privileges:true' security option",
                severity=Severity.MEDIUM,
                cis_reference="CIS Docker Benchmark 5.25",
                description=(
                    f"Service '{service_name}' does not configure "
                    "'security_opt: [no-new-privileges:true]', leaving processes able "
                    "to gain elevated privileges via setuid/setgid binaries."
                ),
                remediation=(
                    f"services:\n  {service_name}:\n    security_opt:\n"
                    "      - no-new-privileges:true"
                ),
                file_path=file_path,
                line=line,
                service=service_name,
                evidence="security_opt: missing no-new-privileges:true",
            )
        )

    for key, val in _extract_environment_items(cfg.get("environment")):
        is_sensitive, reason = detect_sensitive_key_value(
            key,
            val,
            flag_empty_sensitive_key=False,
        )
        if is_sensitive:
            masked = mask_secret_value(val)
            findings.append(
                Finding(
                    rule_id="CIS-DC-009",
                    title="Hardcoded credential in Compose environment",
                    severity=Severity.HIGH,
                    cis_reference="CIS Docker Benchmark 5.10",
                    description=(
                        f"Service '{service_name}' sets environment variable '{key}' "
                        f"with a literal value ({reason}) instead of using Docker secrets "
                        "or runtime variable substitution."
                    ),
                    remediation=(
                        f"services:\n  {service_name}:\n    environment:\n"
                        f"      {key}: ${{{key}}}\n"
                        "    # Or use top-level Docker 'secrets:'"
                    ),
                    file_path=file_path,
                    line=line,
                    service=service_name,
                    evidence=f"{key}={masked}",
                )
            )

    return findings


def audit_compose_content(content: str, file_path: str = "docker-compose.yml") -> list[Finding]:
    """Audit Docker Compose YAML text and return all security findings."""
    try:
        parsed = yaml.safe_load(content)
    except yaml.YAMLError as exc:
        return [
            Finding(
                rule_id="CIS-DC-000",
                title="Invalid Docker Compose YAML syntax",
                severity=Severity.INFO,
                cis_reference="Docker Compose Specification",
                description=f"Failed to parse YAML file: {exc}",
                remediation="# Fix YAML syntax errors and re-run the audit.",
                file_path=file_path,
                line=None,
                evidence=str(exc),
            )
        ]

    if not isinstance(parsed, dict):
        return []

    services = parsed.get("services")
    if not isinstance(services, dict) or not services:
        return []

    service_names = [str(name) for name in services.keys()]
    line_map = _find_service_line_numbers(content, service_names)

    findings: list[Finding] = []
    for raw_name, raw_cfg in services.items():
        service_name = str(raw_name)
        if not isinstance(raw_cfg, dict):
            continue
        findings.extend(
            _audit_service(
                service_name=service_name,
                cfg=raw_cfg,
                file_path=file_path,
                line=line_map.get(service_name),
            )
        )

    return findings


def audit_compose(path: str | Path) -> list[Finding]:
    """Read and audit a Docker Compose file on disk."""
    target = Path(path)
    content = target.read_text(encoding="utf-8")
    return audit_compose_content(content, file_path=str(target))
