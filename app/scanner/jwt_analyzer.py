"""JWT analyzer (module 8). Decodes structure only. No secret cracking."""
from __future__ import annotations

import base64
import binascii
import json
from datetime import datetime, timezone

from .base import ScanContext, finding, write_json, write_lines

SENSITIVE_CLAIMS = {"password", "passwd", "secret", "ssn", "credit_card", "card", "pin", "private_key"}
WEAK_ALGS = {"HS256", "none"}


def _b64url(seg: str) -> dict:
    seg += "=" * (-len(seg) % 4)
    try:
        return json.loads(base64.urlsafe_b64decode(seg.encode()))
    except (binascii.Error, json.JSONDecodeError, ValueError):
        return {}


def _ts(value) -> str | None:
    try:
        return datetime.fromtimestamp(int(value), tz=timezone.utc).isoformat()
    except Exception:
        return None


def run(ctx: ScanContext) -> dict:
    out = ctx.out_dir
    token = ctx.jwt_token.strip()
    parts = token.split(".")
    findings: list[dict] = []

    if len(parts) != 3:
        analysis = {"valid_structure": False, "error": "Token does not have 3 parts."}
        write_json(out / "jwt_analysis.json", analysis)
        return {"module": "jwt_analyzer", "findings": [], "files": ["jwt_analysis.json"],
                "error": "invalid token structure"}

    header = _b64url(parts[0])
    payload = _b64url(parts[1])
    alg = header.get("alg")

    now = datetime.now(tz=timezone.utc)
    exp = payload.get("exp")
    iat = payload.get("iat")
    expired = None
    if exp:
        try:
            expired = int(exp) < now.timestamp()
        except Exception:
            expired = None

    if alg == "none":
        findings.append(finding("jwt_alg_none", "high", recommendation="Reject alg=none; require a real signature."))
    if alg in WEAK_ALGS and alg != "none":
        findings.append(finding("jwt_weak_alg", "medium", alg=alg,
                                recommendation="Prefer RS256/ES256 for multi-service / enterprise contexts."))
    if not exp:
        findings.append(finding("jwt_missing_exp", "medium", recommendation="Always set an exp claim."))
    elif iat and exp:
        try:
            lifetime_h = (int(exp) - int(iat)) / 3600
            if lifetime_h > 24:
                findings.append(finding("jwt_long_lifetime", "low", lifetime_hours=round(lifetime_h, 1),
                                        recommendation="Shorten token lifetime; use refresh tokens."))
        except Exception:
            pass
    leaked = sorted({c for c in payload if c.lower() in SENSITIVE_CLAIMS})
    if leaked:
        findings.append(finding("jwt_sensitive_payload", "medium", claims=leaked,
                                recommendation="Do not store sensitive data in JWT payloads (they are not encrypted)."))

    analysis = {
        "valid_structure": True,
        "header": header,
        "payload": payload,
        "alg": alg, "typ": header.get("typ"), "kid": header.get("kid"),
        "exp": exp, "exp_readable": _ts(exp) if exp else None,
        "iat": iat, "iat_readable": _ts(iat) if iat else None,
        "nbf": payload.get("nbf"), "nbf_readable": _ts(payload.get("nbf")) if payload.get("nbf") else None,
        "expired": expired,
        "findings": findings,
    }
    write_json(out / "jwt_analysis.json", analysis)
    write_lines(out / "jwt_report.txt",
                [f"alg={alg} typ={header.get('typ')} kid={header.get('kid')}",
                 f"expired={expired} exp={analysis['exp_readable']}"]
                + [f"[{f['severity'].upper()}] {f['type']}" for f in findings])
    return {"module": "jwt_analyzer", "alg": alg, "expired": expired,
            "findings": findings, "files": ["jwt_analysis.json", "jwt_report.txt"]}
