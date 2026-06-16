"""Findings generator (module 12). Normalize Burp/ZAP/Nuclei output into one report."""
from __future__ import annotations

import json
import xml.etree.ElementTree as ET

from .base import ScanContext, write_json

SEV_ORDER = ["critical", "high", "medium", "low", "info"]


def _norm_sev(value: str) -> str:
    v = (value or "").lower().strip()
    mapping = {"critical": "critical", "high": "high", "medium": "medium", "low": "low",
               "informational": "info", "information": "info", "info": "info",
               "1": "low", "2": "medium", "3": "high", "4": "critical", "0": "info",
               "unknown": "info"}
    return mapping.get(v, "info")


def _from_nuclei(text: str) -> list[dict]:
    out = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            d = json.loads(line)
        except json.JSONDecodeError:
            continue
        info = d.get("info", {})
        out.append({
            "title": info.get("name") or d.get("template-id"),
            "severity": _norm_sev(info.get("severity")),
            "confidence": "tool",
            "affected_url": d.get("matched-at") or d.get("host"),
            "evidence": d.get("extracted-results") or d.get("matcher-name") or "",
            "description": info.get("description", ""),
            "risk": "",
            "recommendation": info.get("remediation", ""),
            "references": info.get("reference", []),
            "source_tool": "nuclei",
        })
    return out


def _from_zap(text: str) -> list[dict]:
    out = []
    text = text.strip()
    if text.startswith("{"):
        data = json.loads(text)
        for site in data.get("site", []):
            for a in site.get("alerts", []):
                out.append({
                    "title": a.get("alert") or a.get("name"),
                    "severity": _norm_sev(a.get("riskdesc", a.get("risk", "")).split(" ")[0]),
                    "confidence": a.get("confidence", ""),
                    "affected_url": (a.get("instances", [{}]) or [{}])[0].get("uri", site.get("@name")),
                    "evidence": (a.get("instances", [{}]) or [{}])[0].get("evidence", ""),
                    "description": a.get("desc", ""),
                    "risk": a.get("riskdesc", ""),
                    "recommendation": a.get("solution", ""),
                    "references": [a.get("reference", "")],
                    "source_tool": "zap",
                })
        return out
    # XML
    root = ET.fromstring(text)
    for item in root.iter("alertitem"):
        def g(tag):
            el = item.find(tag)
            return el.text if el is not None else ""
        out.append({
            "title": g("alert") or g("name"),
            "severity": _norm_sev(g("riskcode") or g("riskdesc")),
            "confidence": g("confidence"),
            "affected_url": g("uri"),
            "evidence": g("evidence"),
            "description": g("desc"),
            "risk": g("riskdesc"),
            "recommendation": g("solution"),
            "references": [g("reference")],
            "source_tool": "zap",
        })
    return out


def _from_burp(text: str) -> list[dict]:
    out = []
    root = ET.fromstring(text)
    for issue in root.iter("issue"):
        def g(tag):
            el = issue.find(tag)
            return "".join(el.itertext()).strip() if el is not None else ""
        out.append({
            "title": g("name"),
            "severity": _norm_sev(g("severity")),
            "confidence": g("confidence"),
            "affected_url": (g("host") or "") + (g("path") or ""),
            "evidence": g("issueDetail"),
            "description": g("issueBackground"),
            "risk": "",
            "recommendation": g("remediationBackground"),
            "references": [g("references")],
            "source_tool": "burp",
        })
    return out


def _report_html(findings: list[dict], grouped: dict) -> str:
    rows = []
    for sev in SEV_ORDER:
        for f in grouped.get(sev, []):
            rows.append(
                f"<tr class='sev-{sev}'><td>{sev.upper()}</td><td>{_e(f['title'])}</td>"
                f"<td>{_e(f['affected_url'])}</td><td>{_e(f['source_tool'])}</td>"
                f"<td>{_e(f['recommendation'])}</td></tr>")
    counts = " ".join(f"{s}:{len(grouped.get(s, []))}" for s in SEV_ORDER)
    return (f"<!doctype html><meta charset='utf-8'><title>Findings</title>"
            f"<style>body{{font-family:system-ui;background:#0d1117;color:#e6edf3;padding:24px}}"
            f"table{{border-collapse:collapse;width:100%}}td,th{{border:1px solid #30363d;padding:6px;font-size:13px}}"
            f".sev-critical td{{color:#ff7b72}}.sev-high td{{color:#ffa657}}.sev-medium td{{color:#e3b341}}"
            f".sev-low td{{color:#58a6ff}}.sev-info td{{color:#8b949e}}</style>"
            f"<h1>Normalized findings</h1><p>{counts}</p>"
            f"<table><tr><th>Severity</th><th>Title</th><th>URL</th><th>Tool</th><th>Recommendation</th></tr>"
            f"{''.join(rows)}</table>")


def _report_md(grouped: dict) -> str:
    lines = ["# Normalized findings\n"]
    for sev in SEV_ORDER:
        items = grouped.get(sev, [])
        if not items:
            continue
        lines.append(f"\n## {sev.upper()} ({len(items)})\n")
        for f in items:
            lines.append(f"- **{f['title']}** — {f['affected_url']} ({f['source_tool']})")
            if f["recommendation"]:
                lines.append(f"  - Fix: {f['recommendation']}")
    return "\n".join(lines)


def _e(s) -> str:
    return (str(s or "")).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def run(ctx: ScanContext) -> dict:
    out = ctx.out_dir
    text = ctx.pasted_findings or ""
    fmt = (ctx.findings_format or "nuclei").lower()
    parsers = {"nuclei": _from_nuclei, "zap": _from_zap, "burp": _from_burp}
    try:
        findings = parsers.get(fmt, _from_nuclei)(text)
    except Exception as exc:
        return {"module": "findings_generator", "error": f"parse error: {exc}", "findings": [], "files": []}

    grouped: dict[str, list] = {s: [] for s in SEV_ORDER}
    for f in findings:
        grouped[f["severity"]].append(f)

    write_json(out / "normalized_findings.json", {"findings": findings,
               "counts": {s: len(grouped[s]) for s in SEV_ORDER}})
    (out / "report_findings.html").write_text(_report_html(findings, grouped), encoding="utf-8")
    (out / "report_findings.md").write_text(_report_md(grouped), encoding="utf-8")
    return {"module": "findings_generator", "source_format": fmt,
            "findings_count": len(findings),
            "counts": {s: len(grouped[s]) for s in SEV_ORDER},
            "findings": findings,
            "files": ["normalized_findings.json", "report_findings.html", "report_findings.md"]}
