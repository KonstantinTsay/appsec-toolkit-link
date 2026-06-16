"""Internal asset mapper (module 13). Technical profile of a web app."""
from __future__ import annotations

import socket
import ssl
from urllib.parse import urlparse

from bs4 import BeautifulSoup

from .base import ScanContext, make_client, safe_get, write_json, write_lines

TECH_HINTS = {
    "nginx": "nginx", "apache": "Apache", "gunicorn": "Gunicorn", "uvicorn": "Uvicorn",
    "express": "Express", "kestrel": "ASP.NET Kestrel", "tomcat": "Tomcat",
    "php": "PHP", "asp.net": "ASP.NET", "next.js": "Next.js", "gitlab": "GitLab",
}


def _tls_info(host: str, timeout: float) -> dict:
    try:
        ctx_ssl = ssl.create_default_context()
        with socket.create_connection((host, 443), timeout=timeout) as sock:
            with ctx_ssl.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
        subject = dict(x[0] for x in cert.get("subject", []))
        issuer = dict(x[0] for x in cert.get("issuer", []))
        return {"subject_cn": subject.get("commonName"), "issuer_cn": issuer.get("commonName"),
                "not_after": cert.get("notAfter"), "not_before": cert.get("notBefore")}
    except Exception as exc:
        return {"error": str(exc)[:120]}


def run(ctx: ScanContext) -> dict:
    out = ctx.out_dir
    host = urlparse(ctx.target_url).hostname or ""
    profile: dict = {"target": ctx.target_url, "host": host}
    try:
        profile["ip"] = socket.gethostbyname(host)
    except Exception:
        profile["ip"] = None

    with make_client(ctx) as client:
        r = safe_get(client, ctx.target_url, ctx)
        profile["http_status"] = r.status_code
        profile["server"] = r.headers.get("Server")
        profile["x_powered_by"] = r.headers.get("X-Powered-By")
        profile["cookies"] = [c.split("=", 1)[0] for c in
                              (r.headers.get_list("set-cookie") if hasattr(r.headers, "get_list") else [])]
        profile["security_headers_present"] = [h for h in
            ("strict-transport-security", "content-security-policy", "x-frame-options",
             "x-content-type-options") if h in {k.lower() for k in r.headers}]
        soup = BeautifulSoup(r.text, "lxml")
        profile["title"] = soup.title.string.strip() if soup.title and soup.title.string else None

        blob = " ".join([str(r.headers), r.text[:4000]]).lower()
        profile["detected_technologies"] = sorted({label for key, label in TECH_HINTS.items() if key in blob})

        for path in ("/robots.txt", "/sitemap.xml"):
            try:
                rr = safe_get(client, ctx.target_url.rstrip("/") + path, ctx)
                profile[path.strip("/").replace(".", "_")] = (rr.status_code == 200)
            except Exception:
                profile[path.strip("/").replace(".", "_")] = False

    if urlparse(ctx.target_url).scheme == "https" and host:
        profile["tls"] = _tls_info(host, ctx.timeout)

    write_json(out / "asset_profile.json", profile)
    write_lines(out / "asset_report.txt",
                [f"{k}: {v}" for k, v in profile.items()])
    return {"module": "asset_mapper", "target": ctx.target_url, "profile": profile,
            "findings": [], "files": ["asset_profile.json", "asset_report.txt"]}
