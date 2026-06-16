"""Dockerfile auditor (module 10). Static analysis of pasted/uploaded Dockerfile."""
from __future__ import annotations

import re

from .base import ScanContext, write_json, write_lines


def _audit(text: str) -> list[dict]:
    lines = text.splitlines()
    findings: list[dict] = []
    has_user = False
    has_healthcheck = False
    from_count = 0
    pinned_apt = False

    def add(rule, sev, ln, evidence, rec):
        findings.append({"rule_id": rule, "severity": sev, "line": ln,
                         "evidence": evidence.strip()[:200], "recommendation": rec})

    for i, raw in enumerate(lines, 1):
        line = raw.strip()
        low = line.lower()
        if low.startswith("from"):
            from_count += 1
            if ":latest" in low or (re.match(r"from\s+\S+\s*$", low) and ":" not in low.split()[1]):
                add("DF001", "medium", i, line, "Pin base image to a specific digest/version, not latest.")
        if low.startswith("user"):
            has_user = True
        if low.startswith("healthcheck"):
            has_healthcheck = True
        if low.startswith("add ") and "http" in low:
            add("DF002", "medium", i, line, "Use COPY for local files; avoid ADD with remote URLs.")
        elif low.startswith("add "):
            add("DF003", "low", i, line, "Prefer COPY over ADD unless extraction is required.")
        if re.search(r"(curl|wget)\b.*\|\s*(sh|bash)", low):
            add("DF004", "high", i, line, "Do not pipe remote scripts into a shell.")
        if "apt-get upgrade" in low or "apt upgrade" in low:
            add("DF005", "low", i, line, "Avoid apt-get upgrade; pin packages for reproducible builds.")
        if re.search(r"\b(secret|password|token|api[_-]?key|aws_secret)\b\s*=", low) and (
                low.startswith("env") or low.startswith("arg")):
            add("DF006", "high", i, line, "Do not bake secrets into ENV/ARG; use build secrets / runtime injection.")
        if "chmod 777" in low or "chmod -r 777" in low:
            add("DF007", "medium", i, line, "Avoid world-writable permissions (777).")
        if "--privileged" in low:
            add("DF008", "high", i, line, "Do not use --privileged.")
        if re.search(r"\binstall\b.*\bsudo\b", low):
            add("DF009", "low", i, line, "Avoid installing sudo in containers.")
        if "apt-get install" in low and "=" in low:
            pinned_apt = True

    if not has_user:
        add("DF010", "high", 0, "no USER directive", "Add a non-root USER; containers default to root.")
    if not has_healthcheck:
        add("DF011", "low", 0, "no HEALTHCHECK", "Add a HEALTHCHECK instruction.")
    if from_count < 2:
        add("DF012", "info", 0, f"{from_count} FROM stage(s)",
            "Consider a multi-stage build to shrink the final image.")
    if "apt-get install" in text.lower() and not pinned_apt:
        add("DF013", "low", 0, "unpinned apt packages", "Pin apt package versions.")
    if "apt-get" in text.lower() and "rm -rf /var/lib/apt/lists" not in text.lower():
        add("DF014", "low", 0, "apt cache not cleaned", "Clean package manager cache to reduce image size.")
    return findings


def run(ctx: ScanContext) -> dict:
    out = ctx.out_dir
    text = ctx.pasted_dockerfile or ""
    findings = _audit(text)
    write_json(out / "dockerfile_findings.json", findings)
    write_lines(out / "dockerfile_report.txt",
                [f"[{f['severity'].upper()}] {f['rule_id']} (line {f['line']}): {f['recommendation']}"
                 for f in findings])
    return {"module": "dockerfile_auditor", "findings_count": len(findings),
            "findings": findings, "files": ["dockerfile_findings.json", "dockerfile_report.txt"]}
