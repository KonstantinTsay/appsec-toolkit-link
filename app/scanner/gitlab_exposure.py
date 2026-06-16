"""GitLab exposure scanner (module 6). Read-only, no exploitation."""
from __future__ import annotations

import csv
from urllib.parse import urljoin

from .base import ScanContext, finding, make_client, safe_get, write_json, write_lines

PUBLIC_PATHS = {
    "/users/sign_in": ("low", "login_exposed"),
    "/explore": ("low", "explore_exposed"),
    "/help": ("info", "help_exposed"),
    "/api/v4/version": ("medium", "version_endpoint_exposed"),
    "/api/v4/projects": ("medium", "public_project_listing"),
    "/api/v4/groups": ("medium", "public_group_listing"),
    "/api/graphql": ("low", "graphql_endpoint_exposed"),
    "/-/health": ("low", "health_endpoint_exposed"),
    "/-/readiness": ("low", "readiness_endpoint_exposed"),
    "/-/liveness": ("low", "liveness_endpoint_exposed"),
    "/-/metrics": ("high", "metrics_endpoint_exposed"),
    "/robots.txt": ("info", "robots_exposed"),
}


def run(ctx: ScanContext) -> dict:
    out = ctx.out_dir
    base = ctx.target_url.rstrip("/")
    findings: list[dict] = []
    exposure: dict[str, int] = {}

    with make_client(ctx) as client:
        for path, (sev, ftype) in PUBLIC_PATHS.items():
            url = urljoin(base + "/", path.lstrip("/"))
            try:
                r = safe_get(client, url, ctx, method="GET")
            except Exception:
                continue
            exposure[path] = r.status_code
            if r.status_code in (200, 401, 403):
                if r.status_code == 200 and sev != "info":
                    findings.append(finding(ftype, sev, url=url, status=r.status_code))
                elif sev == "info":
                    findings.append(finding(ftype, "info", url=url, status=r.status_code))

        projects: list[dict] = []
        if ctx.token:
            url = urljoin(base + "/", "api/v4/projects?membership=true&per_page=100")
            try:
                r = safe_get(client, url, ctx, headers={"PRIVATE-TOKEN": ctx.token})
                if r.status_code == 200 and isinstance(r.json(), list):
                    for p in r.json():
                        projects.append({
                            "id": p.get("id"),
                            "name": p.get("path_with_namespace") or p.get("name"),
                            "visibility": p.get("visibility"),
                            "default_branch": p.get("default_branch"),
                        })
            except Exception:
                pass

    write_json(out / "gitlab_exposure.json", {"status_by_path": exposure, "findings": findings})
    write_json(out / "gitlab_findings.json", findings)
    if projects:
        with (out / "gitlab_projects.csv").open("w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=["id", "name", "visibility", "default_branch"])
            w.writeheader()
            w.writerows(projects)

    return {
        "module": "gitlab_exposure",
        "target": ctx.target_url,
        "projects_listed": len(projects),
        "findings": findings,
        "files": ["gitlab_exposure.json", "gitlab_findings.json"]
                 + (["gitlab_projects.csv"] if projects else []),
    }
