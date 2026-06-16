"""Kubernetes / actuator exposure scanner (module 7). GET/HEAD only, no exploitation."""
from __future__ import annotations

from urllib.parse import urljoin

from .base import ScanContext, finding, make_client, safe_get, write_json

PATHS = {
    "/metrics": "high",
    "/health": "low",
    "/healthz": "low",
    "/readyz": "low",
    "/livez": "low",
    "/actuator": "medium",
    "/actuator/env": "high",
    "/actuator/health": "low",
    "/actuator/metrics": "medium",
    "/prometheus": "medium",
    "/debug/pprof": "high",
    "/api/health": "low",
}


def run(ctx: ScanContext) -> dict:
    out = ctx.out_dir
    base = ctx.target_url.rstrip("/")
    findings: list[dict] = []
    status_map: dict[str, int] = {}

    with make_client(ctx) as client:
        for path, sev in PATHS.items():
            url = urljoin(base + "/", path.lstrip("/"))
            try:
                r = safe_get(client, url, ctx, method="GET")
            except Exception:
                continue
            status_map[path] = r.status_code
            if r.status_code in (200, 401, 403):
                findings.append(finding(
                    "exposed_endpoint", sev if r.status_code == 200 else "info",
                    url=url, status=r.status_code, path=path,
                    recommendation="Restrict operational/debug endpoints to internal networks.",
                ))

    write_json(out / "k8s_exposure.json", {"status_by_path": status_map, "findings": findings})
    write_json(out / "k8s_findings.json", findings)
    return {
        "module": "k8s_exposure",
        "target": ctx.target_url,
        "findings": findings,
        "files": ["k8s_exposure.json", "k8s_findings.json"],
    }
