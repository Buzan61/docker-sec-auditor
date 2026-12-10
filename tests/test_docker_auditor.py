"""Comprehensive unit and integration tests for docker-sec-auditor."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys

import pytest

from docker_auditor import (
    Severity,
    audit_compose,
    audit_compose_content,
    audit_dockerfile,
    audit_dockerfile_content,
    generate_json_report,
    generate_markdown_report,
    parse_dockerfile,
    score_findings,
)
from docker_auditor.cli import main as cli_main

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SAMPLES_DIR = PROJECT_ROOT / "samples"


# ---------------------------------------------------------------------------
# Dockerfile parser & rule tests
# ---------------------------------------------------------------------------


def test_parse_dockerfile_multistage_continuations_and_comments() -> None:
    content = """
    # Leading comment
    ARG BASE_TAG=3.12-slim

    FROM python:${BASE_TAG} AS builder
    # Build step with line continuations and interspersed comment
    RUN pip install \\
        # comment inside continuation
        --no-cache-dir \\
        pytest

    FROM python:3.12-slim@sha256:0123456789abcdef AS runtime
    COPY --from=builder /usr/local /usr/local
    USER appuser
    HEALTHCHECK CMD true
    """
    global_instrs, stages = parse_dockerfile(content)
    assert len(global_instrs) == 1
    assert global_instrs[0].instruction == "ARG"
    assert len(stages) == 2
    assert stages[0].alias == "builder"
    assert stages[1].alias == "runtime"
    run_instr = next(i for i in stages[0].instructions if i.instruction == "RUN")
    assert "--no-cache-dir" in run_instr.arguments
    assert "pytest" in run_instr.arguments
    assert "comment inside continuation" not in run_instr.arguments


def test_dockerfile_missing_user_and_explicit_root() -> None:
    missing_user = "FROM python:3.12-slim\nHEALTHCHECK CMD true\n"
    findings = audit_dockerfile_content(missing_user)
    assert any(f.rule_id == "CIS-DI-001" and f.severity == Severity.HIGH for f in findings)

    explicit_root = "FROM python:3.12-slim\nUSER appuser\nUSER root\nHEALTHCHECK CMD true\n"
    findings_root = audit_dockerfile_content(explicit_root)
    assert any(f.rule_id == "CIS-DI-001" and "root" in f.title.lower() for f in findings_root)

    uid_zero = "FROM python:3.12-slim\nUSER 0:0\nHEALTHCHECK CMD true\n"
    findings_zero = audit_dockerfile_content(uid_zero)
    assert any(f.rule_id == "CIS-DI-001" for f in findings_zero)


def test_dockerfile_multistage_builder_root_final_nonroot_is_clean() -> None:
    content = """
    FROM python:3.12-slim AS builder
    RUN pip install --no-cache-dir flask

    FROM python:3.12-slim AS final
    RUN useradd --system appuser
    USER appuser
    HEALTHCHECK CMD true
    """
    findings = audit_dockerfile_content(content)
    assert findings == []


def test_dockerfile_base_image_pinning_rules() -> None:
    untagged = "FROM ubuntu\nUSER app\nHEALTHCHECK CMD true\n"
    assert any(f.rule_id == "CIS-DI-002" for f in audit_dockerfile_content(untagged))

    latest_tag = "FROM alpine:latest\nUSER app\nHEALTHCHECK CMD true\n"
    assert any(f.rule_id == "CIS-DI-002" for f in audit_dockerfile_content(latest_tag))

    registry_port_untagged = "FROM localhost:5000/myservice\nUSER app\nHEALTHCHECK CMD true\n"
    assert any(f.rule_id == "CIS-DI-002" for f in audit_dockerfile_content(registry_port_untagged))

    pinned_digest = (
        "FROM ubuntu@sha256:abcdef0123456789\n"
        "USER app\n"
        "HEALTHCHECK CMD true\n"
    )
    assert audit_dockerfile_content(pinned_digest) == []

    scratch_stage = "FROM scratch\nCOPY app /app\nUSER 1000\nHEALTHCHECK CMD true\n"
    assert audit_dockerfile_content(scratch_stage) == []


def test_dockerfile_add_vs_copy() -> None:
    local_add = "FROM alpine:3.20\nADD app.py /app/\nUSER guest\nHEALTHCHECK CMD true\n"
    local_findings = audit_dockerfile_content(local_add)
    assert any(f.rule_id == "CIS-DI-003" and f.severity == Severity.MEDIUM for f in local_findings)

    remote_add = (
        "FROM alpine:3.20\n"
        "ADD https://example.com/pkg.tgz /tmp/\n"
        "USER guest\n"
        "HEALTHCHECK CMD true\n"
    )
    remote_findings = audit_dockerfile_content(remote_add)
    assert any(f.rule_id == "CIS-DI-003" and f.severity == Severity.HIGH for f in remote_findings)


def test_dockerfile_pipe_to_shell_detection() -> None:
    curl_bash = (
        "FROM alpine:3.20\n"
        "RUN curl -fsSL https://example.com/install.sh | bash\n"
        "USER guest\nHEALTHCHECK CMD true\n"
    )
    assert any(f.rule_id == "CIS-DI-004" for f in audit_dockerfile_content(curl_bash))

    wget_sh = (
        "FROM alpine:3.20\n"
        "RUN wget -qO- https://example.com/setup.sh | sh\n"
        "USER guest\nHEALTHCHECK CMD true\n"
    )
    assert any(f.rule_id == "CIS-DI-004" for f in audit_dockerfile_content(wget_sh))

    safe_curl = (
        "FROM alpine:3.20\n"
        "RUN curl -fsSL https://example.com/file.txt -o /tmp/file.txt\n"
        "USER guest\nHEALTHCHECK CMD true\n"
    )
    assert not any(f.rule_id == "CIS-DI-004" for f in audit_dockerfile_content(safe_curl))


def test_dockerfile_secrets_in_env_and_arg() -> None:
    content = (
        "FROM python:3.12-slim\n"
        "ARG NPM_TOKEN=dummy_npm_token_value\n"
        "ENV API_PASSWORD=dummy_password_value APP_ENV=production PORT=8080\n"
        "ENV LEGACY_SECRET dummy_legacy_secret\n"
        "USER appuser\n"
        "HEALTHCHECK CMD true\n"
    )
    findings = audit_dockerfile_content(content)
    secret_findings = [f for f in findings if f.rule_id == "CIS-DI-005"]
    assert len(secret_findings) == 3
    assert all(f.severity == Severity.CRITICAL for f in secret_findings)
    # Raw secret values must be redacted in evidence.
    assert all("dummy_password_value" not in (f.evidence or "") for f in secret_findings)


def test_dockerfile_healthcheck_chmod_sudo_and_ports() -> None:
    content = (
        "FROM ubuntu:24.04\n"
        "RUN chmod -R 777 /app && sudo apt-get update\n"
        "EXPOSE 22/tcp 23 3389 8080\n"
        "USER nobody\n"
        "HEALTHCHECK NONE\n"
    )
    findings = audit_dockerfile_content(content)
    rule_ids = [f.rule_id for f in findings]
    assert "CIS-DI-006" in rule_ids
    assert "CIS-DI-007" in rule_ids
    assert "CIS-DI-007S" in rule_ids
    assert rule_ids.count("CIS-DI-008") == 3

    # Verify non-triggering word 'pseudo' and safe chmod 750.
    safe = (
        "FROM ubuntu:24.04\n"
        "RUN chmod 750 /app && echo pseudo\n"
        "EXPOSE 8443\n"
        "USER nobody\n"
        "HEALTHCHECK CMD true\n"
    )
    assert audit_dockerfile_content(safe) == []


# ---------------------------------------------------------------------------
# Docker Compose rule tests
# ---------------------------------------------------------------------------


def test_compose_insecure_flags_and_credentials() -> None:
    content = """
services:
  app:
    image: python:3.12-slim
    privileged: true
    network_mode: host
    pid: host
    ipc: host
    volumes:
      - type: bind
        source: /var/run/docker.sock
        target: /var/run/docker.sock
    environment:
      DB_PASSWORD: dummy_fixture_password
      SAFE_REF: ${SAFE_SECRET}
      PUBLIC_HOST: example.internal
"""
    findings = audit_compose_content(content)
    rule_ids = {f.rule_id for f in findings}
    expected = {
        "CIS-DC-001",
        "CIS-DC-002",
        "CIS-DC-003",
        "CIS-DC-004",
        "CIS-DC-005",
        "CIS-DC-006",
        "CIS-DC-007",
        "CIS-DC-008",
        "CIS-DC-009",
    }
    assert expected.issubset(rule_ids)
    # Only DB_PASSWORD should trigger CIS-DC-009, not ${SAFE_SECRET} or PUBLIC_HOST.
    cred_findings = [f for f in findings if f.rule_id == "CIS-DC-009"]
    assert len(cred_findings) == 1
    assert "DB_PASSWORD" in (cred_findings[0].evidence or "")


def test_compose_hardened_service_passes_cleanly() -> None:
    content = """
services:
  api:
    image: ghcr.io/example/api:1.4.2
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    environment:
      - API_TOKEN=${API_TOKEN}
      - PASSTHROUGH_VAR
      - LOG_LEVEL=info
"""
    findings = audit_compose_content(content)
    assert findings == []


def test_compose_invalid_yaml_handled_gracefully() -> None:
    findings = audit_compose_content("services:\n  web: [\n")
    assert len(findings) == 1
    assert findings[0].rule_id == "CIS-DC-000"


# ---------------------------------------------------------------------------
# Scorer, reports, and samples integration tests
# ---------------------------------------------------------------------------


def test_samples_audit_results_and_scoring() -> None:
    insecure_df = audit_dockerfile(SAMPLES_DIR / "Dockerfile.insecure")
    insecure_result = score_findings(
        insecure_df,
        target=str(SAMPLES_DIR / "Dockerfile.insecure"),
        audited_files=[str(SAMPLES_DIR / "Dockerfile.insecure")],
    )
    assert insecure_result.score < 50
    assert insecure_result.grade == "F"
    assert insecure_result.summary["critical"] >= 2
    assert insecure_result.summary["high"] >= 4

    hardened_df = audit_dockerfile(SAMPLES_DIR / "Dockerfile.hardened")
    hardened_result = score_findings(
        hardened_df,
        target=str(SAMPLES_DIR / "Dockerfile.hardened"),
        audited_files=[str(SAMPLES_DIR / "Dockerfile.hardened")],
    )
    assert hardened_df == []
    assert hardened_result.score == 100
    assert hardened_result.grade == "A"

    insecure_compose = audit_compose(SAMPLES_DIR / "docker-compose.insecure.yml")
    compose_rule_ids = {f.rule_id for f in insecure_compose}
    assert {"CIS-DC-001", "CIS-DC-005", "CIS-DC-009"}.issubset(compose_rule_ids)


def test_json_and_markdown_reports_structure() -> None:
    findings = audit_dockerfile(SAMPLES_DIR / "Dockerfile.insecure")
    result = score_findings(
        findings,
        target="samples/Dockerfile.insecure",
        audited_files=["samples/Dockerfile.insecure"],
    )

    json_text = generate_json_report(result)
    parsed = json.loads(json_text)
    assert parsed["score"] == result.score
    assert parsed["grade"] == result.grade
    assert len(parsed["findings"]) == len(findings)
    assert all("cis_reference" in item and "remediation" in item for item in parsed["findings"])

    md_text = generate_markdown_report(result)
    assert "# Docker Security Audit Report" in md_text
    assert "CIS Docker Benchmark" in md_text
    assert "**Remediation:**" in md_text


# ---------------------------------------------------------------------------
# CLI tests
# ---------------------------------------------------------------------------


def test_cli_formats_output_and_fail_on(tmp_path: Path) -> None:
    out_prefix = tmp_path / "reports" / "scan"

    # Both formats written + --fail-on critical triggers exit code 1 on insecure sample.
    exit_code = cli_main(
        [
            "audit",
            str(SAMPLES_DIR / "Dockerfile.insecure"),
            "--format",
            "both",
            "--output",
            str(out_prefix),
            "--fail-on",
            "critical",
        ]
    )
    assert exit_code == 1
    assert (tmp_path / "reports" / "scan.json").is_file()
    assert (tmp_path / "reports" / "scan.md").is_file()

    # Hardened Dockerfile passes with exit code 0 even with --fail-on low.
    clean_json = tmp_path / "clean.json"
    clean_exit = cli_main(
        [
            "audit",
            str(SAMPLES_DIR / "Dockerfile.hardened"),
            "--format",
            "json",
            "--output",
            str(clean_json),
            "--fail-on",
            "low",
        ]
    )
    assert clean_exit == 0
    clean_payload = json.loads(clean_json.read_text(encoding="utf-8"))
    assert clean_payload["score"] == 100


def test_cli_directory_scan_and_missing_target(tmp_path: Path) -> None:
    dir_out = tmp_path / "dir_report.json"
    exit_code = cli_main(
        [
            "audit",
            str(SAMPLES_DIR),
            "--format",
            "json",
            "--output",
            str(dir_out),
            "--fail-on",
            "high",
        ]
    )
    assert exit_code == 1
    payload = json.loads(dir_out.read_text(encoding="utf-8"))
    assert len(payload["audited_files"]) == 3

    missing_exit = cli_main(["audit", str(tmp_path / "does-not-exist")])
    assert missing_exit == 2


def test_python_module_entrypoint_help() -> None:
    proc = subprocess.run(
        [sys.executable, "-m", "docker_auditor", "--help"],
        cwd=str(PROJECT_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0
    assert "audit" in proc.stdout
