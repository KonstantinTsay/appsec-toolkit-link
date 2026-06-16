"""JavaScript secret scanner (module 2). Reads js.txt from the crawler, masks values."""
from __future__ import annotations

import re

from .base import ScanContext, finding, make_client, mask_secret, safe_get, write_json, write_lines

# (label, severity, compiled regex). Patterns are conservative to limit noise.
PATTERNS = [
    ("AWS Access Key ID", "high", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("AWS Secret Access Key", "high", re.compile(r"(?i)aws_secret_access_key['\"\s:=]+([A-Za-z0-9/+=]{40})")),
    ("GitLab PAT", "high", re.compile(r"\bglpat-[0-9A-Za-z_-]{20,}\b")),
    ("GitHub Token", "high", re.compile(r"\bghp_[0-9A-Za-z]{36}\b")),
    ("JWT", "medium", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
    ("Bearer token", "medium", re.compile(r"(?i)bearer\s+([A-Za-z0-9._\-]{16,})")),
    ("Basic auth", "medium", re.compile(r"(?i)basic\s+([A-Za-z0-9+/=]{16,})")),
    ("Private key", "high", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    ("client_secret", "high", re.compile(r"(?i)client_secret['\"\s:=]+([A-Za-z0-9._\-]{12,})")),
    ("Generic API key", "medium", re.compile(r"(?i)(?:api[_-]?key|apikey)['\"\s:=]+([A-Za-z0-9._\-]{16,})")),
    ("Generic secret", "medium", re.compile(r"(?i)(?:secret|password|passwd|token)['\"\s:=]+([A-Za-z0-9._\-]{12,})")),
]


def _scan_text(text: str, url: str) -> list[dict]:
    out = []
    seen: set[tuple] = set()
    for label, severity, rx in PATTERNS:
        for m in rx.finditer(text):
            value = m.group(1) if m.groups() else m.group(0)
            key = (label, value[:24])
            if key in seen:
                continue
            seen.add(key)
            out.append(finding(
                "possible_secret", severity, url=url, pattern=label,
                masked_value=mask_secret(value),
                recommendation="Remove secret from client-side JavaScript and rotate it.",
            ))
    return out


def run(ctx: ScanContext) -> dict:
    out = ctx.out_dir
    js_file = out / "js.txt"
    js_urls = []
    if js_file.exists():
        js_urls = [u.strip() for u in js_file.read_text(encoding="utf-8").splitlines() if u.strip()]

    findings: list[dict] = []
    scanned = 0
    with make_client(ctx) as client:
        for url in js_urls[: ctx.cfg.max_global_pages]:
            try:
                r = safe_get(client, url, ctx)
            except Exception:
                continue
            if r.status_code != 200:
                continue
            scanned += 1
            findings.extend(_scan_text(r.text, url))

    write_json(out / "js_secrets.json", findings)
    write_lines(out / "js_secrets.txt",
                [f"[{f['severity'].upper()}] {f['pattern']} {f['masked_value']} @ {f['url']}" for f in findings])
    return {
        "module": "js_secret_scanner",
        "target": ctx.target_url,
        "js_files_scanned": scanned,
        "findings_count": len(findings),
        "findings": findings,
        "files": ["js_secrets.json", "js_secrets.txt"],
        "note": "Requires crawler js.txt; run Endpoint Discovery first.",
    }
