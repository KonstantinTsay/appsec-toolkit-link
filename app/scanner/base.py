"""Shared helpers used by all scanner modules."""
from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx

from .safety import SafetyConfig, assert_target_allowed

RESULTS_ROOT = Path(os.getenv("RESULTS_DIR", "/app/results"))
UPLOADS_ROOT = Path(os.getenv("UPLOADS_DIR", "/app/uploads"))

USER_AGENT = "AppSec-Web-Toolkit/1.0 (+authorized-audit-only)"


@dataclass
class ScanContext:
    """Everything a module needs for a single run."""

    scan_id: str
    target_url: str = ""
    max_depth: int = 2
    max_pages: int = 200
    timeout: float = 15.0
    verify_ssl: bool = True
    headers: dict[str, str] = field(default_factory=dict)
    # Optional inputs for specific modules
    token: str = ""           # generic auth / GitLab private token
    project_id: str = ""
    branch: str = ""
    jwt_token: str = ""
    pasted_dockerfile: str = ""
    pasted_gitlab_ci: str = ""
    pasted_k8s: str = ""
    pasted_findings: str = ""
    findings_format: str = "nuclei"  # nuclei | zap | burp
    cfg: SafetyConfig = field(default_factory=SafetyConfig.from_env)

    @property
    def out_dir(self) -> Path:
        d = RESULTS_ROOT / self.scan_id
        d.mkdir(parents=True, exist_ok=True)
        return d

    def merged_headers(self) -> dict[str, str]:
        h = {"User-Agent": USER_AGENT}
        h.update(self.headers)
        return h


def make_client(ctx: ScanContext) -> httpx.Client:
    """An httpx client. SSRF checks are enforced per-request, not here."""
    return httpx.Client(
        timeout=ctx.timeout,
        verify=ctx.verify_ssl,
        follow_redirects=True,
        headers=ctx.merged_headers(),
    )


def safe_get(client: httpx.Client, url: str, ctx: ScanContext, method: str = "GET", **kw):
    """A request that re-validates the target before every call (defeats redirect SSRF)."""
    assert_target_allowed(url, ctx.cfg)
    return client.request(method, url, **kw)


def write_lines(path: Path, items) -> None:
    path.write_text("\n".join(str(i) for i in items) + ("\n" if items else ""), encoding="utf-8")


def write_json(path: Path, data: Any) -> None:
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")


def finding(type_: str, severity: str, **extra) -> dict:
    """Standard finding shape."""
    base = {"type": type_, "severity": severity}
    base.update(extra)
    return base


def mask_secret(value: str, head: int = 6, tail: int = 4) -> str:
    value = value.strip()
    if len(value) <= head + tail:
        return value[:1] + "***"
    return f"{value[:head]}***{value[-tail:]}"
