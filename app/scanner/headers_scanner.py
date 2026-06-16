"""Security headers scanner (module 5)."""
from __future__ import annotations

from .base import ScanContext, finding, make_client, safe_get, write_json, write_lines

CHECKS = {
    "strict-transport-security": {
        "severity": "high",
        "risk": "No HSTS: connections can be downgraded to HTTP (MITM).",
        "recommendation": "Add HSTS for HTTPS responses.",
        "example": "max-age=63072000; includeSubDomains; preload",
    },
    "content-security-policy": {
        "severity": "high",
        "risk": "No CSP: weaker defence-in-depth against XSS and data injection.",
        "recommendation": "Define a restrictive CSP and tighten iteratively.",
        "example": "default-src 'self'; object-src 'none'; frame-ancestors 'none'",
    },
    "x-frame-options": {
        "severity": "medium",
        "risk": "Page may be framed -> clickjacking.",
        "recommendation": "Set X-Frame-Options or CSP frame-ancestors.",
        "example": "DENY",
    },
    "x-content-type-options": {
        "severity": "low",
        "risk": "Browsers may MIME-sniff responses.",
        "recommendation": "Disable MIME sniffing.",
        "example": "nosniff",
    },
    "referrer-policy": {
        "severity": "low",
        "risk": "Referrer may leak sensitive URLs to third parties.",
        "recommendation": "Set a privacy-preserving referrer policy.",
        "example": "strict-origin-when-cross-origin",
    },
    "permissions-policy": {
        "severity": "low",
        "risk": "Powerful browser features not explicitly restricted.",
        "recommendation": "Disable unused features.",
        "example": "geolocation=(), camera=(), microphone=()",
    },
    "cross-origin-opener-policy": {
        "severity": "low",
        "risk": "Cross-origin window references not isolated.",
        "recommendation": "Enable cross-origin isolation.",
        "example": "same-origin",
    },
    "cross-origin-resource-policy": {
        "severity": "low",
        "risk": "Resources may be loaded cross-origin.",
        "recommendation": "Restrict who can embed resources.",
        "example": "same-origin",
    },
    "cross-origin-embedder-policy": {
        "severity": "low",
        "risk": "Cross-origin isolation incomplete.",
        "recommendation": "Require CORP/CORS for embedded resources.",
        "example": "require-corp",
    },
}


def _check_cookies(set_cookie_values: list[str], findings: list) -> None:
    for raw in set_cookie_values:
        low = raw.lower()
        name = raw.split("=", 1)[0].strip()
        missing = [flag for flag, token in
                   (("Secure", "secure"), ("HttpOnly", "httponly"), ("SameSite", "samesite"))
                   if token not in low]
        if missing:
            findings.append(finding(
                "insecure_cookie", "medium",
                cookie=name, missing_flags=missing,
                recommendation="Set Secure, HttpOnly and SameSite on session cookies.",
            ))


def run(ctx: ScanContext) -> dict:
    out = ctx.out_dir
    findings: list[dict] = []
    with make_client(ctx) as client:
        r = safe_get(client, ctx.target_url, ctx)
        present = {k.lower(): v for k, v in r.headers.items()}

    for header, meta in CHECKS.items():
        if header not in present:
            findings.append(finding(
                "missing_security_header", meta["severity"],
                header=header, risk=meta["risk"],
                recommendation=meta["recommendation"], example=meta["example"],
            ))

    cache = present.get("cache-control", "")
    if cache and not any(d in cache.lower() for d in ("no-store", "no-cache", "private")):
        findings.append(finding(
            "weak_cache_control", "low", header="cache-control", value=cache,
            recommendation="Use no-store for sensitive/authenticated pages.",
        ))

    raw_cookies = r.headers.get_list("set-cookie") if hasattr(r.headers, "get_list") else []
    _check_cookies(raw_cookies, findings)

    headers_dump = {"present_headers": dict(present), "findings": findings}
    write_json(out / "headers.json", headers_dump)
    write_json(out / "headers_findings.json", findings)
    write_lines(out / "headers_report.txt",
                [f"[{f['severity'].upper()}] {f.get('header', f['type'])}: {f.get('risk', f.get('recommendation',''))}"
                 for f in findings])

    return {
        "module": "headers_scanner",
        "target": ctx.target_url,
        "findings_count": len(findings),
        "findings": findings,
        "files": ["headers.json", "headers_findings.json", "headers_report.txt"],
    }
