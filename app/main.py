"""AppSec Web Toolkit — FastAPI entrypoint."""
from __future__ import annotations

import io
import json
import sqlite3
import threading
import traceback
import uuid
import zipfile
from datetime import datetime, timezone
from pathlib import Path

from fastapi import FastAPI, Form, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, StreamingResponse
from fastapi.templating import Jinja2Templates

from .scanner.base import RESULTS_ROOT, ScanContext
from .scanner.report import build_report
from .scanner.registry import MODULES, ordered_modules
from .scanner.safety import SafetyConfig, is_target_allowed

APP_DIR = Path(__file__).parent
DB_PATH = RESULTS_ROOT / "history.db"

app = FastAPI(title="AppSec Web Toolkit")
templates = Jinja2Templates(directory=str(APP_DIR / "templates"))


def _now() -> str:
    return datetime.now(tz=timezone.utc).isoformat(timespec="seconds")


def db() -> sqlite3.Connection:
    RESULTS_ROOT.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    with db() as conn:
        conn.execute("""CREATE TABLE IF NOT EXISTS scans(
            scan_id TEXT PRIMARY KEY, target TEXT, modules TEXT, status TEXT,
            started_at TEXT, finished_at TEXT, error TEXT, severity_counts TEXT)""")


@app.on_event("startup")
def _startup() -> None:
    init_db()


def _update(scan_id: str, **fields) -> None:
    cols = ", ".join(f"{k}=?" for k in fields)
    with db() as conn:
        conn.execute(f"UPDATE scans SET {cols} WHERE scan_id=?",
                     (*fields.values(), scan_id))


def run_scan(scan_id: str, selected: list[str], ctx: ScanContext) -> None:
    """Runs in a background thread."""
    results: list[dict] = []
    error = None
    try:
        for mod_id, meta in ordered_modules():
            if mod_id not in selected:
                continue
            try:
                if meta["kind"] == "target":
                    ok, reason = is_target_allowed(ctx.target_url, ctx.cfg)
                    if not ok:
                        results.append({"module": meta["label"], "error": f"target blocked: {reason}",
                                        "findings": []})
                        continue
                results.append(meta["run"](ctx))
            except Exception as exc:  # one module failing must not kill the scan
                results.append({"module": meta["label"], "error": str(exc),
                                "trace": traceback.format_exc()[-800:], "findings": []})
        doc = build_report(scan_id, ctx.target_url, results, ctx.out_dir)
        _update(scan_id, status="done", finished_at=_now(),
                severity_counts=json.dumps(doc["severity_counts"]))
    except Exception as exc:  # pragma: no cover
        error = str(exc)
        _update(scan_id, status="error", finished_at=_now(), error=error)


@app.get("/", response_class=HTMLResponse)
def index(request: Request):
    cfg = SafetyConfig.from_env()
    with db() as conn:
        rows = conn.execute("SELECT * FROM scans ORDER BY started_at DESC LIMIT 50").fetchall()
    return templates.TemplateResponse("index.html", {
        "request": request,
        "modules": ordered_modules(),
        "runs": [dict(r) for r in rows],
        "allowed_domains": ", ".join(cfg.allowed_domains) or "(any — allowlist disabled)",
        "allow_private": cfg.allow_private,
    })


@app.post("/scan")
async def start_scan(
    request: Request,
    target_url: str = Form(""),
    max_depth: int = Form(2),
    max_pages: int = Form(200),
    timeout: float = Form(15.0),
    verify_ssl: str = Form("on"),
    auth_header: str = Form(""),
    token: str = Form(""),
    project_id: str = Form(""),
    branch: str = Form(""),
    jwt_token: str = Form(""),
    dockerfile_text: str = Form(""),
    gitlab_ci_text: str = Form(""),
    k8s_text: str = Form(""),
    findings_text: str = Form(""),
    findings_format: str = Form("nuclei"),
):
    form = await request.form()
    selected = [m for m in MODULES if form.get(f"module_{m}")]
    if not selected:
        return JSONResponse({"error": "Select at least one module."}, status_code=400)

    needs_target = any(MODULES[m]["kind"] == "target" for m in selected)
    if needs_target:
        if not target_url:
            return JSONResponse({"error": "target_url required for selected modules."}, status_code=400)
        ok, reason = is_target_allowed(target_url, SafetyConfig.from_env())
        if not ok:
            return JSONResponse({"error": f"Target rejected: {reason}"}, status_code=400)

    headers: dict[str, str] = {}
    if auth_header.strip() and ":" in auth_header:
        k, v = auth_header.split(":", 1)
        headers[k.strip()] = v.strip()

    scan_id = datetime.now().strftime("%Y%m%d-%H%M%S-") + uuid.uuid4().hex[:6]
    ctx = ScanContext(
        scan_id=scan_id, target_url=target_url.strip(),
        max_depth=max_depth, max_pages=max_pages, timeout=timeout,
        verify_ssl=(verify_ssl == "on"), headers=headers,
        token=token.strip(), project_id=project_id.strip(), branch=branch.strip(),
        jwt_token=jwt_token.strip(),
        pasted_dockerfile=dockerfile_text, pasted_gitlab_ci=gitlab_ci_text,
        pasted_k8s=k8s_text, pasted_findings=findings_text,
        findings_format=findings_format,
    )
    ctx.out_dir  # create folder eagerly

    with db() as conn:
        conn.execute(
            "INSERT INTO scans(scan_id,target,modules,status,started_at) VALUES(?,?,?,?,?)",
            (scan_id, target_url or "(offline)", ",".join(selected), "running", _now()))

    threading.Thread(target=run_scan, args=(scan_id, selected, ctx), daemon=True).start()
    return JSONResponse({"scan_id": scan_id, "status": "running"})


@app.get("/runs")
def runs():
    with db() as conn:
        rows = conn.execute("SELECT * FROM scans ORDER BY started_at DESC LIMIT 50").fetchall()
    return [dict(r) for r in rows]


@app.get("/report/{scan_id}", response_class=HTMLResponse)
def report(scan_id: str):
    path = RESULTS_ROOT / scan_id / "report.html"
    if not path.exists():
        return HTMLResponse("<p>Report not ready yet.</p>", status_code=404)
    return FileResponse(path)


@app.get("/download/{scan_id}")
def download(scan_id: str):
    folder = RESULTS_ROOT / scan_id
    if not folder.exists():
        return JSONResponse({"error": "unknown scan_id"}, status_code=404)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for p in folder.rglob("*"):
            if p.is_file():
                zf.write(p, p.relative_to(folder))
    buf.seek(0)
    return StreamingResponse(
        buf, media_type="application/zip",
        headers={"Content-Disposition": f'attachment; filename="{scan_id}.zip"'})


@app.get("/healthz")
def healthz():
    return {"status": "ok"}
