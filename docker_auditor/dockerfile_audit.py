"""Dockerfile parser and CIS Docker Benchmark-aligned security auditor."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
import re
import shlex

from docker_auditor.models import (
    Finding,
    Severity,
    detect_sensitive_key_value,
    mask_secret_value,
)

SENSITIVE_PORTS: dict[int, str] = {
    22: "SSH",
    23: "Telnet",
    3389: "RDP",
}

_PIPE_TO_SHELL_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"\b(?:curl|wget|fetch)\b[^|;\n]*\|\s*(?:sudo\s+)?(?:env\s+)?"
        r"(?:/[^\s|;]+/)?(?:ba|da|z|k|a)?sh\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:ba|da|z|k|a)?sh\s+<\(\s*(?:curl|wget|fetch)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\beval\s+[\"']?\$\(\s*(?:curl|wget|fetch)\b",
        re.IGNORECASE,
    ),
)

_CHMOD_PERMISSIVE_PATTERN = re.compile(
    r"\bchmod\s+(?:-[A-Za-z]+\s+)*(?:0?777|a\+rwx|\+777|a=rwx|o\+w)\b",
    re.IGNORECASE,
)

_SUDO_PATTERN = re.compile(
    r"(?:^|[;&|\s(])sudo(?:\s|$)",
    re.IGNORECASE,
)

_REMOTE_URL_PATTERN = re.compile(r"^(?:https?|ftp)://", re.IGNORECASE)


@dataclass(slots=True)
class DockerfileInstruction:
    """Represents a single logical Dockerfile instruction after line-continuation joining."""

    instruction: str
    arguments: str
    line: int
    raw: str


@dataclass(slots=True)
class DockerfileStage:
    """Represents a single build stage in a Dockerfile."""

    index: int
    base_image: str
    alias: str | None
    from_line: int
    instructions: list[DockerfileInstruction] = field(default_factory=list)


def _strip_quotes(value: str) -> str:
    """Strip matching surrounding single or double quotes from a token."""
    trimmed = value.strip()
    if len(trimmed) >= 2 and trimmed[0] == trimmed[-1] and trimmed[0] in {"'", '"'}:
        return trimmed[1:-1]
    return trimmed


def _split_shell_args(text: str) -> list[str]:
    """Split instruction arguments cleanly, falling back to whitespace split on malformed quotes."""
    try:
        return shlex.split(text)
    except ValueError:
        return text.split()


def parse_dockerfile(content: str) -> tuple[list[DockerfileInstruction], list[DockerfileStage]]:
    """Parse Dockerfile text into global instructions and build stages.

    Handles ``#`` comments (including comments inside multi-line continuations),
    custom ``# escape=...`` parser directives, ``\\`` line continuations, and
    multi-stage ``FROM ... AS ...`` blocks.
    """
    lines = content.splitlines()
    escape_char = "\\"

    # Check leading parser directives (only valid before any blank/comment/instruction).
    for line in lines:
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith("#"):
            directive = stripped[1:].strip()
            if directive.lower().startswith("escape="):
                candidate = directive.split("=", 1)[1].strip()
                if candidate in {"\\", "`"}:
                    escape_char = candidate
            continue
        break

    logical_instructions: list[DockerfileInstruction] = []
    idx = 0
    total = len(lines)

    while idx < total:
        raw_line = lines[idx]
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            idx += 1
            continue

        start_line = idx + 1
        parts: list[str] = []
        raw_parts: list[str] = []

        while idx < total:
            current = lines[idx]
            current_stripped = current.strip()

            # Comments inside a line continuation are ignored by Docker while keeping continuation.
            if parts and (not current_stripped or current_stripped.startswith("#")):
                idx += 1
                continue

            raw_parts.append(current)
            rstrip_line = current.rstrip()
            if rstrip_line.endswith(escape_char):
                parts.append(rstrip_line[: -len(escape_char)].rstrip())
                idx += 1
                continue

            parts.append(rstrip_line)
            idx += 1
            break

        joined = " ".join(part.strip() for part in parts if part.strip()).strip()
        if not joined:
            continue

        tokens = joined.split(None, 1)
        instr_name = tokens[0].upper()
        instr_args = tokens[1].strip() if len(tokens) > 1 else ""
        logical_instructions.append(
            DockerfileInstruction(
                instruction=instr_name,
                arguments=instr_args,
                line=start_line,
                raw="\n".join(raw_parts),
            )
        )

    global_instructions: list[DockerfileInstruction] = []
    stages: list[DockerfileStage] = []
    current_stage: DockerfileStage | None = None

    for instr in logical_instructions:
        if instr.instruction == "FROM":
            base_image, alias = _parse_from_arguments(instr.arguments)
            current_stage = DockerfileStage(
                index=len(stages),
                base_image=base_image,
                alias=alias,
                from_line=instr.line,
                instructions=[instr],
            )
            stages.append(current_stage)
        elif current_stage is None:
            global_instructions.append(instr)
        else:
            current_stage.instructions.append(instr)

    return global_instructions, stages


def _parse_from_arguments(arguments: str) -> tuple[str, str | None]:
    """Extract base image and optional stage alias from a FROM instruction."""
    tokens = arguments.split()
    filtered = [tok for tok in tokens if not tok.startswith("--")]
    if not filtered:
        return "", None
    base_image = filtered[0]
    alias: str | None = None
    if len(filtered) >= 3 and filtered[1].upper() == "AS":
        alias = filtered[2]
    return base_image, alias


def _parse_env_pairs(arguments: str) -> list[tuple[str, str]]:
    """Parse ``ENV KEY=VALUE ...`` or legacy ``ENV KEY VALUE`` into key-value pairs."""
    if not arguments:
        return []

    tokens = _split_shell_args(arguments)
    if not tokens:
        return []

    if "=" in tokens[0]:
        pairs: list[tuple[str, str]] = []
        for token in tokens:
            if "=" in token:
                key, val = token.split("=", 1)
                pairs.append((key, _strip_quotes(val)))
        return pairs

    # Legacy form: ENV KEY VALUE (single key with rest of line as value).
    first_split = arguments.split(None, 1)
    key = first_split[0]
    val = _strip_quotes(first_split[1]) if len(first_split) > 1 else ""
    return [(key, val)]


def _parse_arg_pair(arguments: str) -> tuple[str, str | None]:
    """Parse ``ARG NAME[=DEFAULT]`` into ``(name, default_or_none)``."""
    if not arguments:
        return "", None
    token = _split_shell_args(arguments)[0]
    if "=" in token:
        key, val = token.split("=", 1)
        return key.strip(), _strip_quotes(val)
    return token.strip(), None


def _parse_add_sources(arguments: str) -> list[str]:
    """Extract source arguments from an ``ADD`` instruction."""
    stripped = arguments.strip()
    if stripped.startswith("[") and stripped.endswith("]"):
        # JSON array syntax: ADD ["src1", "src2", "dest"]
        inner = stripped[1:-1]
        items = [_strip_quotes(part.strip()) for part in inner.split(",") if part.strip()]
        return items[:-1] if len(items) >= 2 else items

    tokens = _split_shell_args(arguments)
    positional = [tok for tok in tokens if not tok.startswith("--")]
    return positional[:-1] if len(positional) >= 2 else positional


def _check_base_image(
    base_image: str,
    line: int,
    file_path: str,
    known_aliases: set[str],
    stage_label: str,
) -> list[Finding]:
    """Check whether a FROM base image is unpinned or uses the mutable ``:latest`` tag."""
    if not base_image:
        return []

    lowered = base_image.lower()
    if lowered == "scratch" or lowered in known_aliases:
        return []

    # Digest-pinned images (e.g. python:3.12-slim@sha256:...) are immutable.
    if "@sha256:" in lowered or "@sha512:" in lowered:
        return []

    image_part = base_image.rsplit("/", 1)[-1]
    has_tag = ":" in image_part
    tag = image_part.split(":", 1)[1].lower() if has_tag else ""

    if not has_tag or tag == "latest":
        reason = "uses the mutable ':latest' tag" if tag == "latest" else "does not specify an image tag"
        suggested = f"{base_image.split(':')[0]}:<specific-version>@sha256:<digest>"
        return [
            Finding(
                rule_id="CIS-DI-002",
                title="Unpinned or ':latest' base image tag",
                severity=Severity.MEDIUM,
                cis_reference="CIS Docker Benchmark 4.2",
                description=(
                    f"Base image '{base_image}' {reason}. Mutable tags can introduce "
                    "unreviewed changes or supply-chain regressions across builds."
                ),
                remediation=f"FROM {suggested}",
                file_path=file_path,
                line=line,
                service=stage_label,
                evidence=f"FROM {base_image}",
            )
        ]

    return []


def _check_env_or_arg(
    instruction: DockerfileInstruction,
    file_path: str,
    stage_label: str | None,
) -> list[Finding]:
    """Check ``ENV`` and ``ARG`` instructions for exposed secrets or credentials."""
    findings: list[Finding] = []
    if instruction.instruction == "ENV":
        pairs: list[tuple[str, str | None]] = [(k, v) for k, v in _parse_env_pairs(instruction.arguments)]
    else:
        key, val = _parse_arg_pair(instruction.arguments)
        pairs = [(key, val)] if key else []

    for key, val in pairs:
        is_sensitive, reason = detect_sensitive_key_value(
            key,
            val,
            flag_empty_sensitive_key=True,
        )
        if is_sensitive:
            masked = mask_secret_value(val)
            findings.append(
                Finding(
                    rule_id="CIS-DI-005",
                    title=f"Secret or credential in {instruction.instruction} instruction",
                    severity=Severity.CRITICAL,
                    cis_reference="CIS Docker Benchmark 4.10",
                    description=(
                        f"Instruction {instruction.instruction} defines '{key}' ({reason}). "
                        "Secrets in ENV persist in the final image metadata, and ARG values "
                        "remain visible in image build history."
                    ),
                    remediation=(
                        "# Mount secrets at build time instead of ENV/ARG:\n"
                        "RUN --mount=type=secret,id=my_secret cat /run/secrets/my_secret"
                    ),
                    file_path=file_path,
                    line=instruction.line,
                    service=stage_label,
                    evidence=f"{instruction.instruction} {key}={masked}",
                )
            )
    return findings


def _check_run_instruction(
    instruction: DockerfileInstruction,
    file_path: str,
    stage_label: str,
) -> list[Finding]:
    """Check ``RUN`` instructions for pipe-to-shell, ``chmod 777``, and ``sudo``."""
    findings: list[Finding] = []
    cmd = instruction.arguments

    if any(pattern.search(cmd) for pattern in _PIPE_TO_SHELL_PATTERNS):
        findings.append(
            Finding(
                rule_id="CIS-DI-004",
                title="Unsafe pipe-to-shell download execution",
                severity=Severity.HIGH,
                cis_reference="CIS Docker Benchmark 4.7",
                description=(
                    "Piping remote content directly into a shell (e.g., curl | bash or "
                    "wget | sh) bypasses checksum/signature verification and risks "
                    "executing truncated or tampered scripts."
                ),
                remediation=(
                    "RUN curl -fsSL https://example.com/install.sh -o /tmp/install.sh \\\n"
                    '    && echo "<expected-sha256>  /tmp/install.sh" | sha256sum -c - \\\n'
                    "    && sh /tmp/install.sh \\\n"
                    "    && rm -f /tmp/install.sh"
                ),
                file_path=file_path,
                line=instruction.line,
                service=stage_label,
                evidence=cmd[:140],
            )
        )

    if _CHMOD_PERMISSIVE_PATTERN.search(cmd):
        findings.append(
            Finding(
                rule_id="CIS-DI-007",
                title="Overly permissive file permissions (chmod 777)",
                severity=Severity.HIGH,
                cis_reference="CIS Docker Benchmark 4.1",
                description=(
                    "Setting world-writable permissions (777 / a+rwx / o+w) allows any "
                    "process or user inside the container to tamper with files or binaries."
                ),
                remediation="RUN chmod 750 /app && chown -R appuser:appgroup /app",
                file_path=file_path,
                line=instruction.line,
                service=stage_label,
                evidence=cmd[:140],
            )
        )

    if _SUDO_PATTERN.search(cmd):
        findings.append(
            Finding(
                rule_id="CIS-DI-007S",
                title="Usage of 'sudo' inside Dockerfile RUN instruction",
                severity=Severity.MEDIUM,
                cis_reference="CIS Docker Benchmark 4.1",
                description=(
                    "Using 'sudo' inside container builds is unnecessary and introduces "
                    "privilege-escalation binaries into the image."
                ),
                remediation=(
                    "# Perform privileged setup before switching to the non-root USER,\n"
                    "# rather than installing or invoking sudo."
                ),
                file_path=file_path,
                line=instruction.line,
                service=stage_label,
                evidence=cmd[:140],
            )
        )

    return findings


def _check_add_instruction(
    instruction: DockerfileInstruction,
    file_path: str,
    stage_label: str,
) -> list[Finding]:
    """Check ``ADD`` instructions for remote URLs or local files where ``COPY`` suffices."""
    sources = _parse_add_sources(instruction.arguments)
    has_remote = any(_REMOTE_URL_PATTERN.match(src) for src in sources)

    if has_remote:
        return [
            Finding(
                rule_id="CIS-DI-003",
                title="Use of ADD with remote URL",
                severity=Severity.HIGH,
                cis_reference="CIS Docker Benchmark 4.9",
                description=(
                    "ADD fetching remote URLs does not verify cryptographic checksums "
                    "and prevents cleaning up intermediate files in a single layer."
                ),
                remediation=(
                    "RUN curl -fsSL https://example.com/archive.tar.gz -o /tmp/archive.tar.gz \\\n"
                    '    && echo "<sha256>  /tmp/archive.tar.gz" | sha256sum -c - \\\n'
                    "    && tar -xzf /tmp/archive.tar.gz -C /app \\\n"
                    "    && rm -f /tmp/archive.tar.gz"
                ),
                file_path=file_path,
                line=instruction.line,
                service=stage_label,
                evidence=f"ADD {instruction.arguments}",
            )
        ]

    return [
        Finding(
            rule_id="CIS-DI-003",
            title="Use of ADD instead of COPY for local files",
            severity=Severity.MEDIUM,
            cis_reference="CIS Docker Benchmark 4.9",
            description=(
                "ADD implicitly unpacks local tar archives and supports remote URLs. "
                "Prefer explicit COPY for copying local files."
            ),
            remediation=f"COPY {instruction.arguments}",
            file_path=file_path,
            line=instruction.line,
            service=stage_label,
            evidence=f"ADD {instruction.arguments}",
        )
    ]


def _check_expose_instruction(
    instruction: DockerfileInstruction,
    file_path: str,
    stage_label: str,
) -> list[Finding]:
    """Check ``EXPOSE`` instructions for sensitive management ports (22, 23, 3389)."""
    findings: list[Finding] = []
    for token in instruction.arguments.split():
        port_str = token.split("/", 1)[0]
        if not port_str.isdigit():
            continue
        port = int(port_str)
        if port in SENSITIVE_PORTS:
            proto_name = SENSITIVE_PORTS[port]
            findings.append(
                Finding(
                    rule_id="CIS-DI-008",
                    title=f"Exposing sensitive port {port} ({proto_name})",
                    severity=Severity.HIGH,
                    cis_reference="CIS Docker Benchmark 4.4",
                    description=(
                        f"Exposing port {port} ({proto_name}) expands the container's "
                        "network attack surface. Remote administration daemons should not "
                        "run inside application containers."
                    ),
                    remediation=(
                        "# Remove sensitive administrative ports and use container orchestrator\n"
                        "# exec/logs instead:\n"
                        "EXPOSE 8080"
                    ),
                    file_path=file_path,
                    line=instruction.line,
                    service=stage_label,
                    evidence=f"EXPOSE {instruction.arguments}",
                )
            )
    return findings


def _is_root_user_spec(user_spec: str) -> bool:
    """Return True if a ``USER`` argument resolves to root / UID 0."""
    cleaned = _strip_quotes(user_spec).strip()
    if not cleaned:
        return True
    user_part = cleaned.split(":", 1)[0].strip().lower()
    return user_part in {"root", "0"}


def audit_dockerfile_content(content: str, file_path: str = "Dockerfile") -> list[Finding]:
    """Audit Dockerfile source text and return all security findings."""
    global_instructions, stages = parse_dockerfile(content)
    findings: list[Finding] = []

    # Check global ARGs before first FROM.
    for instr in global_instructions:
        if instr.instruction in {"ENV", "ARG"}:
            findings.extend(_check_env_or_arg(instr, file_path, None))

    if not stages:
        return findings

    known_aliases: set[str] = set()
    stage_final_users: dict[str, str | None] = {}

    for stage in stages:
        stage_label = stage.alias or f"stage-{stage.index}"
        findings.extend(
            _check_base_image(
                stage.base_image,
                stage.from_line,
                file_path,
                known_aliases,
                stage_label,
            )
        )

        # Inherit USER if this stage builds FROM an earlier internal stage alias.
        effective_user: str | None = stage_final_users.get(stage.base_image.lower())

        for instr in stage.instructions:
            name = instr.instruction
            if name in {"ENV", "ARG"}:
                findings.extend(_check_env_or_arg(instr, file_path, stage_label))
            elif name == "RUN":
                findings.extend(_check_run_instruction(instr, file_path, stage_label))
            elif name == "ADD":
                findings.extend(_check_add_instruction(instr, file_path, stage_label))
            elif name == "EXPOSE":
                findings.extend(_check_expose_instruction(instr, file_path, stage_label))
            elif name == "USER":
                effective_user = instr.arguments.split()[0] if instr.arguments else ""

        if stage.alias:
            alias_lower = stage.alias.lower()
            known_aliases.add(alias_lower)
            stage_final_users[alias_lower] = effective_user
        stage_final_users[f"stage-{stage.index}"] = effective_user

    # Evaluate final runtime stage for USER and HEALTHCHECK.
    final_stage = stages[-1]
    final_label = final_stage.alias or f"stage-{final_stage.index}"
    final_user = stage_final_users.get(final_label.lower())

    last_user_line: int | None = None
    has_healthcheck = False
    healthcheck_disabled_line: int | None = None

    for instr in final_stage.instructions:
        if instr.instruction == "USER":
            last_user_line = instr.line
        elif instr.instruction == "HEALTHCHECK":
            if instr.arguments.strip().upper() == "NONE":
                has_healthcheck = False
                healthcheck_disabled_line = instr.line
            else:
                has_healthcheck = True

    if final_user is None:
        findings.append(
            Finding(
                rule_id="CIS-DI-001",
                title="Missing USER instruction (container runs as root)",
                severity=Severity.HIGH,
                cis_reference="CIS Docker Benchmark 4.1",
                description=(
                    "No non-root USER instruction is set in the final build stage. "
                    "Containers run as UID 0 (root) by default, increasing container "
                    "breakout impact."
                ),
                remediation=(
                    "RUN addgroup -S appgroup && adduser -S appuser -G appgroup\n"
                    "USER appuser"
                ),
                file_path=file_path,
                line=final_stage.from_line,
                service=final_label,
                evidence=f"FROM {final_stage.base_image}",
            )
        )
    elif _is_root_user_spec(final_user):
        findings.append(
            Finding(
                rule_id="CIS-DI-001",
                title="Container configured to run as root user",
                severity=Severity.HIGH,
                cis_reference="CIS Docker Benchmark 4.1",
                description=(
                    f"The final USER instruction sets '{final_user}', causing the "
                    "container process to execute with root privileges."
                ),
                remediation="USER appuser",
                file_path=file_path,
                line=last_user_line or final_stage.from_line,
                service=final_label,
                evidence=f"USER {final_user}",
            )
        )

    if not has_healthcheck:
        findings.append(
            Finding(
                rule_id="CIS-DI-006",
                title="Missing HEALTHCHECK instruction",
                severity=Severity.LOW,
                cis_reference="CIS Docker Benchmark 4.6",
                description=(
                    "No active HEALTHCHECK instruction is defined in the final stage. "
                    "Container engines cannot automatically detect unhealthy application states."
                ),
                remediation=(
                    "HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \\\n"
                    "    CMD curl -f http://localhost:8080/health || exit 1"
                ),
                file_path=file_path,
                line=healthcheck_disabled_line or final_stage.from_line,
                service=final_label,
                evidence="HEALTHCHECK NONE" if healthcheck_disabled_line else None,
            )
        )

    return findings


def audit_dockerfile(path: str | Path) -> list[Finding]:
    """Read and audit a Dockerfile on disk."""
    target = Path(path)
    content = target.read_text(encoding="utf-8")
    return audit_dockerfile_content(content, file_path=str(target))
