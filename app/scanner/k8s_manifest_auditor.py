"""Kubernetes manifest auditor (module 11). Static analysis of YAML manifests."""
from __future__ import annotations

import yaml

from .base import ScanContext, write_json, write_lines

DANGEROUS_CAPS = {"NET_ADMIN", "SYS_ADMIN", "ALL", "SYS_PTRACE", "NET_RAW"}


def _containers(spec: dict):
    out = []
    for key in ("containers", "initContainers"):
        for c in spec.get(key, []) or []:
            if isinstance(c, dict):
                out.append(c)
    return out


def _audit_doc(doc: dict, findings: list) -> None:
    if not isinstance(doc, dict):
        return
    kind = doc.get("kind", "?")
    name = (doc.get("metadata") or {}).get("name", "?")
    ref = f"{kind}/{name}"

    def add(rule, sev, rec, evidence=""):
        findings.append({"rule_id": rule, "severity": sev, "resource": ref,
                         "evidence": evidence, "recommendation": rec})

    # Locate pod spec
    spec = doc.get("spec", {}) or {}
    pod_spec = spec.get("template", {}).get("spec") if "template" in spec else spec
    if isinstance(pod_spec, dict):
        if pod_spec.get("hostNetwork") is True:
            add("K8S001", "high", "Disable hostNetwork.")
        if pod_spec.get("hostPID") is True:
            add("K8S002", "high", "Disable hostPID.")
        if pod_spec.get("hostIPC") is True:
            add("K8S003", "high", "Disable hostIPC.")
        if pod_spec.get("automountServiceAccountToken") is True:
            add("K8S004", "medium", "Set automountServiceAccountToken: false unless required.")
        for v in pod_spec.get("volumes", []) or []:
            if isinstance(v, dict) and "hostPath" in v:
                add("K8S005", "high", "Avoid hostPath volumes.", str(v.get("name")))
        pod_sc = pod_spec.get("securityContext", {}) or {}
        if pod_sc.get("runAsNonRoot") is not True:
            add("K8S006", "medium", "Set securityContext.runAsNonRoot: true.")

        for c in _containers(pod_spec):
            cn = c.get("name", "?")
            sc = c.get("securityContext", {}) or {}
            if sc.get("privileged") is True:
                add("K8S007", "high", f"container {cn}: drop privileged.")
            if sc.get("allowPrivilegeEscalation") is True:
                add("K8S008", "high", f"container {cn}: allowPrivilegeEscalation must be false.")
            if sc.get("runAsUser") == 0:
                add("K8S009", "high", f"container {cn}: do not run as root (uid 0).")
            if sc.get("readOnlyRootFilesystem") is not True:
                add("K8S010", "low", f"container {cn}: set readOnlyRootFilesystem: true.")
            caps = (sc.get("capabilities") or {}).get("add", []) or []
            bad = [c2 for c2 in caps if str(c2).upper() in DANGEROUS_CAPS]
            if bad:
                add("K8S011", "high", f"container {cn}: drop dangerous capabilities.", ",".join(bad))
            res = c.get("resources", {}) or {}
            if not res.get("requests") or not res.get("limits"):
                add("K8S012", "low", f"container {cn}: set resources requests/limits.")
            img = str(c.get("image", ""))
            if img.endswith(":latest") or (":" not in img and img):
                add("K8S013", "medium", f"container {cn}: pin image tag, not latest.", img)
            for env in c.get("env", []) or []:
                if isinstance(env, dict) and "value" in env and any(
                        k in env.get("name", "").lower() for k in ("secret", "password", "token", "key")):
                    add("K8S014", "high", f"container {cn}: secret in env value; use secretKeyRef.",
                        env.get("name"))

    if kind == "Service" and spec.get("type") in ("NodePort", "LoadBalancer"):
        add("K8S015", "low", "Confirm NodePort/LoadBalancer exposure is intended.", spec.get("type"))
    if kind == "Ingress":
        if not spec.get("tls"):
            add("K8S016", "medium", "Ingress without TLS.")


def run(ctx: ScanContext) -> dict:
    out = ctx.out_dir
    findings: list[dict] = []
    text = ctx.pasted_k8s or ""
    try:
        docs = list(yaml.safe_load_all(text))
    except yaml.YAMLError as exc:
        docs = []
        findings.append({"rule_id": "K8S000", "severity": "info", "resource": "-",
                         "evidence": str(exc)[:200], "recommendation": "Fix YAML before auditing."})
    for d in docs:
        _audit_doc(d, findings)

    write_json(out / "k8s_manifest_findings.json", findings)
    write_lines(out / "k8s_manifest_report.txt",
                [f"[{f['severity'].upper()}] {f['rule_id']} {f['resource']}: {f['recommendation']}"
                 for f in findings])
    return {"module": "k8s_manifest_auditor", "findings_count": len(findings),
            "findings": findings, "files": ["k8s_manifest_findings.json", "k8s_manifest_report.txt"]}
