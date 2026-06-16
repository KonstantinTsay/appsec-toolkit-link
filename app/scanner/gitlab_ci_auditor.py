"""GitLab CI auditor (module 9). Static analysis of .gitlab-ci.yml text."""
from __future__ import annotations

import re

import yaml

from .base import ScanContext, write_json, write_lines

SECURITY_TEMPLATES = ("sast", "dast", "dependency", "secret-detection", "container-scanning")


def _audit(text: str) -> list[dict]:
    findings: list[dict] = []
    lines = text.splitlines()

    def add(rule, sev, ln, evidence, rec):
        findings.append({"rule_id": rule, "severity": sev, "line": ln,
                         "evidence": evidence.strip()[:200], "recommendation": rec})

    for i, raw in enumerate(lines, 1):
        line = raw.strip()
        low = line.lower()
        if re.search(r"image:\s*\S+:latest", low) or re.search(r"image:\s*[\w./-]+\s*$", low) and ":" not in low.split("image:")[1]:
            add("CI001", "medium", i, line, "Pin CI image tags; avoid latest.")
        if "docker:dind" in low or "docker-in-docker" in low:
            add("CI002", "medium", i, line, "docker:dind needs care; prefer rootless/kaniko/buildah.")
        if "privileged: true" in low:
            add("CI003", "high", i, line, "Avoid privileged runners.")
        if re.search(r"(curl|wget)\b.*\|\s*(sh|bash)", low):
            add("CI004", "high", i, line, "Do not pipe remote scripts into a shell.")
        if re.search(r"\b(secret|password|token|api[_-]?key|aws_secret)\b\s*[:=]\s*['\"]?\w{8,}", low):
            add("CI005", "high", i, line, "Hardcoded secret; use masked/protected CI variables.")
        if re.search(r"echo\s+\$\w*token", low) or re.search(r"echo\s+\$\w*secret", low):
            add("CI006", "medium", i, line, "Do not echo secrets into job logs.")
        if "kubectl apply" in low and "-n " not in low and "--namespace" not in low:
            add("CI007", "medium", i, line, "Specify a namespace for kubectl apply.")
        if "tls_verify" in low and ("false" in low or "0" in low) or "insecure" in low and "true" in low:
            add("CI008", "high", i, line, "Do not disable TLS verification.")
        if low.startswith("only:") or low.startswith("except:"):
            add("CI010", "info", i, line, "Prefer rules: over only/except.")

    try:
        data = yaml.safe_load(text) or {}
    except yaml.YAMLError:
        data = {}

    if isinstance(data, dict):
        flat = json_lower(data)
        if not any(t in flat for t in SECURITY_TEMPLATES):
            add("CI011", "medium", 0, "no security scanning jobs",
                "Include SAST / Dependency Scanning / DAST templates.")
        for name, job in data.items():
            if isinstance(job, dict) and job.get("allow_failure") is True:
                if any(t in name.lower() for t in ("sast", "scan", "security", "dast")):
                    add("CI009", "medium", 0, f"job {name}: allow_failure",
                        "Security jobs should not allow_failure.")
            if isinstance(job, dict):
                arts = job.get("artifacts", {})
                paths = arts.get("paths", []) if isinstance(arts, dict) else []
                if any(".env" in str(p) for p in (paths or [])):
                    add("CI012", "high", 0, f"job {name}: artifact .env",
                        "Do not publish .env as an artifact.")
                cache = job.get("cache", {})
                cpaths = cache.get("paths", []) if isinstance(cache, dict) else []
                if any(".env" in str(p) for p in (cpaths or [])):
                    add("CI013", "medium", 0, f"job {name}: cache .env", "Do not cache .env files.")
    return findings


def json_lower(obj) -> str:
    import json
    return json.dumps(obj).lower()


def run(ctx: ScanContext) -> dict:
    out = ctx.out_dir
    findings = _audit(ctx.pasted_gitlab_ci or "")
    write_json(out / "gitlab_ci_findings.json", findings)
    write_lines(out / "gitlab_ci_report.txt",
                [f"[{f['severity'].upper()}] {f['rule_id']} (line {f['line']}): {f['recommendation']}"
                 for f in findings])
    return {"module": "gitlab_ci_auditor", "findings_count": len(findings),
            "findings": findings, "files": ["gitlab_ci_findings.json", "gitlab_ci_report.txt"]}
