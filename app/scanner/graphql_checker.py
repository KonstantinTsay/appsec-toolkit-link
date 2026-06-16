"""GraphQL checker (module 4). Detects endpoints + introspection. No mutations."""
from __future__ import annotations

import json
from urllib.parse import urljoin

from .base import ScanContext, finding, make_client, safe_get, write_json, write_lines

PATHS = ["/graphql", "/api/graphql", "/graphiql", "/v1/graphql", "/v2/graphql"]
INTROSPECTION = {"query": "query { __schema { types { name } } }"}


def run(ctx: ScanContext) -> dict:
    out = ctx.out_dir
    found: list[str] = []
    findings: list[dict] = []
    schema_saved = False

    with make_client(ctx) as client:
        for p in PATHS:
            url = urljoin(ctx.target_url.rstrip("/") + "/", p.lstrip("/"))
            exists = False
            try:
                g = safe_get(client, url, ctx)
                if g.status_code in (200, 400, 405):
                    exists = True
            except Exception:
                pass
            try:
                post = safe_get(client, url, ctx, method="POST", json=INTROSPECTION)
            except Exception:
                if exists:
                    found.append(url)
                    findings.append(finding("graphql_endpoint_exposed", "low", url=url))
                continue

            body = post.text
            if post.status_code < 500 and ("__schema" in body or "data" in body or "errors" in body):
                exists = True
            if not exists:
                continue

            found.append(url)
            findings.append(finding(
                "graphql_endpoint_exposed", "low", url=url,
                recommendation="Confirm the GraphQL endpoint should be publicly reachable.",
            ))

            try:
                data = json.loads(body)
            except Exception:
                data = {}
            if isinstance(data, dict) and data.get("data", {}).get("__schema"):
                schema_saved = True
                (out / "graphql_schema.json").write_text(
                    json.dumps(data["data"], indent=2, ensure_ascii=False), encoding="utf-8")
                findings.append(finding(
                    "graphql_introspection_enabled", "medium", url=url,
                    recommendation="Disable introspection in production to reduce attack surface.",
                ))

    write_lines(out / "graphql.txt", sorted(set(found)))
    write_json(out / "graphql_findings.json", findings)
    return {
        "module": "graphql_checker",
        "target": ctx.target_url,
        "endpoints_found": len(set(found)),
        "introspection_schema_saved": schema_saved,
        "findings": findings,
        "files": ["graphql.txt", "graphql_findings.json"],
    }
