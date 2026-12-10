# Docker Security Auditor

A purely defensive, CIS Docker Benchmark-aligned static security analyzer for `Dockerfile`s and `docker-compose.yml` / `compose.yaml` manifests.

## Features

- **Dockerfile Auditing (`docker_auditor/dockerfile_audit.py`)**
  - Handles multi-stage builds (`FROM ... AS ...`), backslash (`\`) line continuations, interspersed comments, and `# escape=` directives.
  - Checks:
    - `CIS-DI-001` (HIGH): Missing `USER` instruction or running as `root` / UID `0` (CIS 4.1)
    - `CIS-DI-002` (MEDIUM): Unpinned or mutable `:latest` base image tag (CIS 4.2)
    - `CIS-DI-003` (MEDIUM/HIGH): Use of `ADD` instead of `COPY` for local files or remote URLs (CIS 4.9)
    - `CIS-DI-004` (HIGH): Unsafe pipe-to-shell patterns (`curl | bash`, `wget | sh`) (CIS 4.7)
    - `CIS-DI-005` (CRITICAL): Secrets, passwords, or tokens in `ENV` or `ARG` (CIS 4.10)
    - `CIS-DI-006` (LOW): Missing `HEALTHCHECK` or `HEALTHCHECK NONE` (CIS 4.6)
    - `CIS-DI-007` / `CIS-DI-007S` (HIGH/MEDIUM): Overly permissive `chmod 777` or `sudo` usage (CIS 4.1)
    - `CIS-DI-008` (HIGH): Exposing sensitive management ports (`22`, `23`, `3389`) (CIS 4.4)
- **Docker Compose Auditing (`docker_auditor/compose_audit.py`)**
  - Parses Compose YAML safely via `PyYAML`.
  - Checks:
    - `CIS-DC-001` (CRITICAL): `privileged: true` (CIS 5.4)
    - `CIS-DC-002` (HIGH): `network_mode: host` (CIS 5.9)
    - `CIS-DC-003` (HIGH): `pid: host` (CIS 5.15)
    - `CIS-DC-004` (HIGH): `ipc: host` (CIS 5.16)
    - `CIS-DC-005` (CRITICAL): Mounting `/var/run/docker.sock` (CIS 5.31)
    - `CIS-DC-006` (MEDIUM): Missing `read_only: true` (CIS 5.12)
    - `CIS-DC-007` (MEDIUM): Missing `cap_drop: [ALL]` (CIS 5.3)
    - `CIS-DC-008` (MEDIUM): Missing `security_opt: no-new-privileges:true` (CIS 5.25)
    - `CIS-DC-009` (HIGH): Hardcoded credentials in `environment` (CIS 5.10)
- **Compliance Scoring & Reporting (`docker_auditor/scorer.py`)**
  - Computes a `0–100` compliance score and letter grade (`A`–`F`).
  - Generates structured JSON and Markdown reports with CIS references and remediation snippets.

## Installation

```bash
pip install -r requirements.txt
```

## CLI Usage

```bash
# Audit a Dockerfile and print Markdown report to stdout
python -m docker_auditor audit samples/Dockerfile.insecure

# Audit a Docker Compose file and output JSON
python -m docker_auditor audit samples/docker-compose.insecure.yml --format json

# Audit a directory, write both JSON and Markdown reports, and fail CI on high+ findings
python -m docker_auditor audit samples/ --format both --output reports/audit --fail-on high

# Fail only on critical findings
python -m docker_auditor audit samples/Dockerfile.insecure --fail-on critical
```

## Running Tests

```bash
python -m pytest -v
```

## License

MIT License — Copyright (c) 2026 Buzan61
