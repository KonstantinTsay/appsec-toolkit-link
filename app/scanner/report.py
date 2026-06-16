"""Aggregate report.html + findings.json for a whole scan."""
from __future__ import annotations

from pathlib import Path

from .base import write_json

SEV_ORDER = ["critical", "high", "medium", "low", "info"]
SEV_COLORS = {"critical": "#ff7b72", "high": "#ffa657", "medium": "#e3b341",
              "low": "#58a6ff", "info": "#8b949e"}


def _e(s) -> str:
    return str(s if s is not None else "").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def build_report(scan_id: str, target: str, module_results: list[dict], out_dir: Path) -> dict:
    all_findings: list[dict] = []
    for res in module_results:
        for f in res.get("findings", []) or []:
            f = dict(f)
            f.setdefault("module", res.get("module"))
            all_findings.append(f)

    counts = {s: 0 for s in SEV_ORDER}
    for f in all_findings:
        sev = (f.get("severity") or "info").lower()
        counts[sev] = counts.get(sev, 0) + 1

    findings_doc = {
        "scan_id": scan_id,
        "target": target,
        "modules": [r.get("module") for r in module_results],
        "severity_counts": counts,
        "findings": all_findings,
        "module_summaries": [{k: v for k, v in r.items() if k != "findings"} for r in module_results],
    }
    write_json(out_dir / "findings.json", findings_doc)

    cards = "".join(
        f"<span class='pill' style='border-color:{SEV_COLORS[s]};color:{SEV_COLORS[s]}'>"
        f"{s.upper()} {counts.get(s,0)}</span>" for s in SEV_ORDER)

    rows = []
    sev_rank = {s: i for i, s in enumerate(SEV_ORDER)}
    for f in sorted(all_findings, key=lambda x: sev_rank.get((x.get("severity") or "info").lower(), 9)):
        sev = (f.get("severity") or "info").lower()
        detail = f.get("recommendation") or f.get("risk") or f.get("pattern") or ""
        loc = f.get("url") or f.get("resource") or f.get("header") or f.get("rule_id") or ""
        rows.append(
            f"<tr><td style='color:{SEV_COLORS.get(sev,'#8b949e')}'>{sev.upper()}</td>"
            f"<td>{_e(f.get('module'))}</td><td>{_e(f.get('type') or f.get('rule_id'))}</td>"
            f"<td class='mono'>{_e(loc)}</td><td>{_e(detail)}</td></tr>")

    html = f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>AppSec report — {_e(scan_id)}</title>
<style>
:root{{color-scheme:dark}}
body{{font-family:ui-sans-serif,system-ui,-apple-system,Segoe UI,Roboto,sans-serif;
background:#0d1117;color:#e6edf3;margin:0;padding:32px;line-height:1.5}}
.mono{{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px;color:#8b949e}}
h1{{font-size:20px;margin:0 0 4px}}
.muted{{color:#8b949e;font-size:13px}}
.pill{{display:inline-block;border:1px solid;border-radius:999px;padding:2px 10px;margin:8px 6px 0 0;
font-size:12px;font-weight:600;letter-spacing:.04em}}
table{{border-collapse:collapse;width:100%;margin-top:24px;font-size:13px}}
th,td{{border-bottom:1px solid #21262d;padding:8px 10px;text-align:left;vertical-align:top}}
th{{color:#8b949e;font-weight:600;font-size:11px;text-transform:uppercase;letter-spacing:.06em}}
tr:hover td{{background:#161b22}}
</style></head><body>
<h1>AppSec Web Toolkit — Report</h1>
<div class="muted">scan_id <span class="mono">{_e(scan_id)}</span> &middot; target <span class="mono">{_e(target)}</span> &middot; modules: {_e(', '.join(findings_doc['modules']))}</div>
<div>{cards}</div>
<table><thead><tr><th>Severity</th><th>Module</th><th>Type</th><th>Location</th><th>Detail</th></tr></thead>
<tbody>{''.join(rows) or '<tr><td colspan=5 class=muted>No findings recorded.</td></tr>'}</tbody></table>
</body></html>"""
    (out_dir / "report.html").write_text(html, encoding="utf-8")
    return findings_doc
