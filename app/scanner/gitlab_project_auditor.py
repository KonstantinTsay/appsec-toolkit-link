"""GitLab project auditor (module 14).

Fetches key files via the GitLab API (no full clone) and runs the offline auditors.
"""
from __future__ import annotations

import base64
from urllib.parse import quote, urljoin

from . import dockerfile_auditor, gitlab_ci_auditor, k8s_manifest_auditor
from .base import ScanContext, make_client, safe_get, write_json

TARGET_FILES = {
    "Dockerfile": "dockerfile",
    "docker-compose.yml": "compose",
    ".gitlab-ci.yml": "gitlab_ci",
    "package.json": "deps",
    "requirements.txt": "deps",
    "pom.xml": "deps",
    "build.gradle": "deps",
    "go.mod": "deps",
    "pyproject.toml": "deps",
}


def _fetch_file(client, ctx, base, project_id, path, ref) -> str | None:
    enc = quote(path, safe="")
    url = urljoin(base + "/", f"api/v4/projects/{project_id}/repository/files/{enc}?ref={ref}")
    try:
        r = safe_get(client, url, ctx, headers={"PRIVATE-TOKEN": ctx.token})
        if r.status_code != 200:
            return None
        data = r.json()
        if data.get("encoding") == "base64":
            return base64.b64decode(data["content"]).decode("utf-8", "replace")
        return data.get("content")
    except Exception:
        return None


def run(ctx: ScanContext) -> dict:
    out = ctx.out_dir
    base = ctx.target_url.rstrip("/")
    ref = ctx.branch or "main"
    audit: dict = {"project_id": ctx.project_id, "branch": ref, "files_found": [], "modules": {}}
    all_findings: list[dict] = []

    if not ctx.token or not ctx.project_id:
        return {"module": "gitlab_project_auditor",
                "error": "Requires gitlab_url, project_id and a private token.",
                "findings": [], "files": []}

    with make_client(ctx) as client:
        # try main then master
        contents: dict[str, str] = {}
        for path in TARGET_FILES:
            text = _fetch_file(client, ctx, base, ctx.project_id, path, ref)
            if text is None and ref == "main":
                text = _fetch_file(client, ctx, base, ctx.project_id, path, "master")
            if text is not None:
                contents[path] = text
                audit["files_found"].append(path)

    def sub_ctx(**kw):
        c = ScanContext(scan_id=ctx.scan_id, cfg=ctx.cfg)
        for k, v in kw.items():
            setattr(c, k, v)
        return c

    if "Dockerfile" in contents:
        res = dockerfile_auditor._audit(contents["Dockerfile"])
        audit["modules"]["dockerfile"] = res
        all_findings += res
    if ".gitlab-ci.yml" in contents:
        res = gitlab_ci_auditor._audit(contents[".gitlab-ci.yml"])
        audit["modules"]["gitlab_ci"] = res
        all_findings += res
    # k8s manifests are not in the fixed file list above; scan any yaml-looking deps if present
    for path, text in contents.items():
        if path.endswith((".yaml", ".yml")) and path not in (".gitlab-ci.yml",):
            res = []
            k8s_manifest_auditor._audit_doc  # noqa
            import yaml as _yaml
            try:
                for d in _yaml.safe_load_all(text):
                    k8s_manifest_auditor._audit_doc(d, res)
            except Exception:
                pass
            if res:
                audit["modules"].setdefault("k8s", []).extend(res)
                all_findings += res

    audit["dependency_files"] = [p for p in contents if TARGET_FILES.get(p) == "deps"]

    write_json(out / "project_audit.json", audit)
    recs = sorted({f.get("recommendation", "") for f in all_findings if f.get("recommendation")})
    (out / "project_report.html").write_text(
        "<!doctype html><meta charset='utf-8'><title>Project audit</title>"
        "<style>body{font-family:system-ui;background:#0d1117;color:#e6edf3;padding:24px}"
        "li{margin:4px 0}</style>"
        f"<h1>Project {ctx.project_id} @ {ref}</h1>"
        f"<p>Files found: {', '.join(audit['files_found']) or 'none'}</p>"
        f"<h2>Recommendations ({len(recs)})</h2><ul>"
        + "".join(f"<li>{r}</li>" for r in recs) + "</ul>", encoding="utf-8")

    return {"module": "gitlab_project_auditor", "project_id": ctx.project_id,
            "files_found": audit["files_found"], "findings": all_findings,
            "recommendations": recs,
            "files": ["project_audit.json", "project_report.html"]}
