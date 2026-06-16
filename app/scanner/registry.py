"""Registry of all scanner modules: id -> metadata + run callable."""
from __future__ import annotations

from . import (
    asset_mapper,
    crawler,
    dockerfile_auditor,
    findings_generator,
    gitlab_ci_auditor,
    gitlab_exposure,
    gitlab_project_auditor,
    graphql_checker,
    headers_scanner,
    js_secret_scanner,
    jwt_analyzer,
    k8s_exposure,
    k8s_manifest_auditor,
    swagger_collector,
)

# kind: "target" needs a target_url + SSRF check; "offline" uses pasted input only.
MODULES: dict[str, dict] = {
    "crawler": {"label": "Endpoint Discovery", "kind": "target", "run": crawler.run, "order": 1},
    "headers": {"label": "Security Headers Scanner", "kind": "target", "run": headers_scanner.run, "order": 2},
    "swagger": {"label": "Swagger Collector", "kind": "target", "run": swagger_collector.run, "order": 3},
    "graphql": {"label": "GraphQL Checker", "kind": "target", "run": graphql_checker.run, "order": 4},
    "js_secrets": {"label": "JS Secret Scanner", "kind": "target", "run": js_secret_scanner.run, "order": 5},
    "gitlab_exposure": {"label": "GitLab Exposure Scanner", "kind": "target", "run": gitlab_exposure.run, "order": 6},
    "k8s_exposure": {"label": "Kubernetes Exposure Scanner", "kind": "target", "run": k8s_exposure.run, "order": 7},
    "asset_mapper": {"label": "Asset Mapper", "kind": "target", "run": asset_mapper.run, "order": 8},
    "gitlab_project": {"label": "GitLab Project Auditor", "kind": "target", "run": gitlab_project_auditor.run, "order": 9},
    "jwt": {"label": "JWT Analyzer", "kind": "offline", "run": jwt_analyzer.run, "order": 10},
    "dockerfile": {"label": "Dockerfile Auditor", "kind": "offline", "run": dockerfile_auditor.run, "order": 11},
    "gitlab_ci": {"label": "GitLab CI Auditor", "kind": "offline", "run": gitlab_ci_auditor.run, "order": 12},
    "k8s_manifest": {"label": "Kubernetes Manifest Auditor", "kind": "offline", "run": k8s_manifest_auditor.run, "order": 13},
    "findings": {"label": "Findings Generator", "kind": "offline", "run": findings_generator.run, "order": 14},
}


def ordered_modules() -> list[tuple[str, dict]]:
    return sorted(MODULES.items(), key=lambda kv: kv[1]["order"])
