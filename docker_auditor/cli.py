"""Command-line interface for Docker Security Auditor."""

from __future__ import annotations

import argparse
from pathlib import Path
import re
import sys
from typing import Sequence

from docker_auditor.compose_audit import audit_compose
from docker_auditor.dockerfile_audit import audit_dockerfile
from docker_auditor.models import AuditResult, Finding, Severity
from docker_auditor.scorer import (
    TOOL_VERSION,
    generate_json_report,
    generate_markdown_report,
    has_blocking_findings,
    score_findings,
)

_SKIP_DIRS: frozenset[str] = frozenset(
    {".git", ".venv", "venv", "env", "node_modules", "__pycache__", ".pytest_cache"}
)
_COMPOSE_FILENAME_PATTERN = re.compile(r"^(?:docker-)?compose(?:\..+)?\.ya?ml$", re.IGNORECASE)


def _is_dockerfile(path: Path) -> bool:
    """Return True if ``path`` matches standard Dockerfile naming conventions."""
    name = path.name.lower()
    return name == "dockerfile" or name.startswith("dockerfile.") or name.endswith(".dockerfile")


def _is_compose_file(path: Path) -> bool:
    """Return True if ``path`` matches Docker Compose YAML naming conventions."""
    return bool(_COMPOSE_FILENAME_PATTERN.match(path.name))


def discover_targets(target_path: Path) -> tuple[list[Path], list[Path]]:
    """Discover Dockerfile and Compose targets from a file or directory path.

    Returns:
        Tuple of ``(dockerfiles, compose_files)``.
    """
    if target_path.is_file():
        if target_path.suffix.lower() in {".yml", ".yaml"} or _is_compose_file(target_path):
            return [], [target_path]
        return [target_path], []

    dockerfiles: list[Path] = []
    compose_files: list[Path] = []

    for item in sorted(target_path.rglob("*")):
        if not item.is_file():
            continue
        if any(part in _SKIP_DIRS for part in item.parts):
            continue
        if _is_compose_file(item):
            compose_files.append(item)
        elif _is_dockerfile(item):
            dockerfiles.append(item)

    return dockerfiles, compose_files


def run_audit(target_path: Path) -> AuditResult:
    """Run Dockerfile and Compose security audits against ``target_path``."""
    dockerfiles, compose_files = discover_targets(target_path)
    if not dockerfiles and not compose_files:
        raise FileNotFoundError(f"No Dockerfiles or Compose files found in '{target_path}'.")

    findings: list[Finding] = []
    audited_files: list[str] = []

    for df_path in dockerfiles:
        audited_files.append(str(df_path))
        findings.extend(audit_dockerfile(df_path))

    for compose_path in compose_files:
        audited_files.append(str(compose_path))
        findings.extend(audit_compose(compose_path))

    return score_findings(findings, target=str(target_path), audited_files=audited_files)


def _write_reports(
    result: AuditResult,
    fmt: str,
    output: Path | None,
) -> None:
    """Write JSON and/or Markdown reports to ``output`` or stdout."""
    json_text = generate_json_report(result) if fmt in {"json", "both"} else ""
    md_text = generate_markdown_report(result) if fmt in {"md", "both"} else ""

    if output is None:
        if fmt == "json":
            print(json_text)
        elif fmt == "md":
            print(md_text, end="")
        else:
            print(md_text)
            print("---\n")
            print(json_text)
        return

    if fmt == "json":
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json_text + "\n", encoding="utf-8")
    elif fmt == "md":
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(md_text, encoding="utf-8")
    else:
        if output.exists() and output.is_dir():
            json_path = output / "audit-report.json"
            md_path = output / "audit-report.md"
        elif output.suffix in {".json", ".md"}:
            json_path = output.with_suffix(".json")
            md_path = output.with_suffix(".md")
        else:
            json_path = Path(f"{output}.json")
            md_path = Path(f"{output}.md")

        json_path.parent.mkdir(parents=True, exist_ok=True)
        json_path.write_text(json_text + "\n", encoding="utf-8")
        md_path.write_text(md_text, encoding="utf-8")


def build_parser() -> argparse.ArgumentParser:
    """Construct the argument parser for ``docker-sec-auditor``."""
    parser = argparse.ArgumentParser(
        prog="docker-auditor",
        description="CIS Docker Benchmark-aligned security auditor for Dockerfiles and Compose files.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {TOOL_VERSION}",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    audit_parser = subparsers.add_parser(
        "audit",
        help="Audit a Dockerfile, Compose file, or directory.",
    )
    audit_parser.add_argument(
        "path",
        help="Path to a Dockerfile, docker-compose YAML file, or directory to scan.",
    )
    audit_parser.add_argument(
        "--format",
        choices=("json", "md", "both"),
        default="md",
        help="Output report format (default: md).",
    )
    audit_parser.add_argument(
        "--output",
        "-o",
        type=Path,
        default=None,
        help="Optional output file path (or stem/directory when --format both).",
    )
    audit_parser.add_argument(
        "--fail-on",
        choices=("low", "medium", "high", "critical"),
        default=None,
        help="Exit with code 1 if any finding meets or exceeds this severity.",
    )

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point returning process exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "audit":
        target = Path(args.path)
        if not target.exists():
            print(f"Error: target path does not exist: '{target}'", file=sys.stderr)
            return 2

        try:
            result = run_audit(target)
        except FileNotFoundError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2

        _write_reports(result, fmt=args.format, output=args.output)

        fail_threshold = Severity(args.fail_on) if args.fail_on else None
        if has_blocking_findings(result.findings, fail_threshold):
            return 1
        return 0

    return 2
