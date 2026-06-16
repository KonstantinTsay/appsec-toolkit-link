"""Swagger/OpenAPI collector (module 3). Fixed path list, no brute force."""
from __future__ import annotations

import json
import re
from urllib.parse import urljoin

from .base import ScanContext, finding, make_client, safe_get, write_json, write_lines

PATHS = [
    "/swagger", "/swagger/", "/swagger-ui", "/swagger-ui.html",
    "/swagger.json", "/openapi.json", "/api-docs",
    "/v2/api-docs", "/v3/api-docs", "/docs", "/redoc",
]

SPEC_LINK = re.compile(r'["\'](/[^"\']*?(?:openapi|swagger)[^"\']*?\.json)["\']', re.I)


def _looks_like_spec(data: dict) -> bool:
    return isinstance(data, dict) and ("swagger" in data or "openapi" in data or "paths" in data)


def _describe(data: dict) -> dict:
    info = data.get("info", {}) if isinstance(data.get("info"), dict) else {}
    servers = [s.get("url") for s in data.get("servers", []) if isinstance(s, dict)]
    return {
        "title": info.get("title"),
        "version": info.get("version") or data.get("swagger") or data.get("openapi"),
        "basePath": data.get("basePath"),
        "servers": servers,
        "paths_count": len(data.get("paths", {})) if isinstance(data.get("paths"), dict) else 0,
    }


def run(ctx: ScanContext) -> dict:
    out = ctx.out_dir
    spec_dir = out / "swagger_specs"
    spec_dir.mkdir(exist_ok=True)
    found_urls: list[str] = []
    findings: list[dict] = []
    saved = 0

    with make_client(ctx) as client:
        candidates = [urljoin(ctx.target_url.rstrip("/") + "/", p.lstrip("/")) for p in PATHS]
        extra: set[str] = set()

        for url in candidates:
            try:
                r = safe_get(client, url, ctx)
            except Exception:
                continue
            if r.status_code != 200:
                continue
            ctype = r.headers.get("content-type", "").lower()
            body = r.text

            if "json" in ctype or body.lstrip().startswith("{"):
                try:
                    data = json.loads(body)
                except Exception:
                    data = None
                if isinstance(data, dict) and _looks_like_spec(data):
                    found_urls.append(url)
                    saved += 1
                    (spec_dir / f"spec_{saved}.json").write_text(
                        json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
                    findings.append(finding(
                        "openapi_spec_exposed", "info", url=url, details=_describe(data),
                        recommendation="Restrict public access to API specs if not intended.",
                    ))
                    continue
            # HTML page: look for a linked spec
            for m in SPEC_LINK.findall(body):
                extra.add(urljoin(url, m))
            if any(t in body.lower() for t in ("swagger-ui", "redoc", "openapi")):
                found_urls.append(url)
                findings.append(finding(
                    "api_docs_ui_exposed", "low", url=url,
                    recommendation="Confirm API documentation UI should be publicly reachable.",
                ))

        for url in extra:
            try:
                r = safe_get(client, url, ctx)
                data = r.json()
            except Exception:
                continue
            if _looks_like_spec(data):
                found_urls.append(url)
                saved += 1
                (spec_dir / f"spec_{saved}.json").write_text(
                    json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
                findings.append(finding(
                    "openapi_spec_exposed", "info", url=url, details=_describe(data),
                    recommendation="Restrict public access to API specs if not intended.",
                ))

    write_lines(out / "swagger_urls.txt", sorted(set(found_urls)))
    write_json(out / "swagger_findings.json", findings)
    return {
        "module": "swagger_collector",
        "target": ctx.target_url,
        "specs_saved": saved,
        "urls_found": len(set(found_urls)),
        "findings": findings,
        "files": ["swagger_urls.txt", "swagger_findings.json", "swagger_specs/"],
    }
