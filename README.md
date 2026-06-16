# AppSec Web Toolkit

Single web page to run **discovery / configuration-audit** AppSec checks against
**authorized** web applications. No exploitation — read-only requests, fixed path
lists (no brute force), no mutations, no signature cracking.

## Safety model

Every network module passes through `app/scanner/safety.py` before any request:

- Hard-blocks `127.0.0.0/8`, `169.254.0.0/16`, IPv6 loopback/link-local, and `localhost`.
- Blocks all private/reserved IPs unless `ALLOW_PRIVATE=true`.
- Enforces a domain allowlist via `ALLOWED_DOMAINS` (empty = allowlist disabled).
- Re-validates the target on every request (defeats redirect-based SSRF).

## Run

```bash
docker compose up --build
```

Then open: <http://localhost:8000>

Configure in `docker-compose.yml`:

```yaml
environment:
  # Empty = no host restriction (scan any site).
  # Comma-separated list (e.g. "example.com,api.example.com") restricts scope.
  ALLOWED_DOMAINS: ""
  ALLOW_PRIVATE: "false"   # "true" only to scan internal/private IP ranges
  MAX_GLOBAL_PAGES: "5000"
```

**Scope control.** By default `ALLOWED_DOMAINS` is empty, so any public host can be
targeted. For a scoped engagement, list the authorized domains — any host not
matching is rejected before a request is made. Regardless of settings, loopback
(`127.0.0.0/8`, `::1`) and link-local / cloud-metadata (`169.254.0.0/16`,
`169.254.169.254`) are **always** blocked.

### Example

Target `https://example.com`, select *Endpoint Discovery + Security Headers*,
click **Start scan**. Results land in:

```
./results/<scan_id>/
  links.txt forms.txt js.txt api.txt api_templates.txt
  findings.json report.html  (+ per-module json/txt)
```

Download a run as ZIP or open its report from the **Recent runs** table.

## Modules

| id | module | kind |
|----|--------|------|
| crawler | Endpoint Discovery | target |
| headers | Security Headers Scanner | target |
| swagger | Swagger/OpenAPI Collector | target |
| graphql | GraphQL Checker | target |
| js_secrets | JS Secret Scanner (reads crawler `js.txt`) | target |
| gitlab_exposure | GitLab Exposure Scanner | target |
| k8s_exposure | Kubernetes / actuator Exposure | target |
| asset_mapper | Asset Mapper | target |
| gitlab_project | GitLab Project Auditor (API) | target |
| jwt | JWT Analyzer | offline |
| dockerfile | Dockerfile Auditor | offline |
| gitlab_ci | GitLab CI Auditor | offline |
| k8s_manifest | Kubernetes Manifest Auditor | offline |
| findings | Findings Generator (Burp/ZAP/Nuclei) | offline |

`target` modules need `target_url` and pass SSRF/allowlist checks.
`offline` modules take pasted input (token, Dockerfile, YAML, JSONL, etc.).

> Run **Endpoint Discovery** before **JS Secret Scanner** in the same scan —
> the secret scanner reads the `js.txt` produced by the crawler.

## Local dev (without Docker)

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
export ALLOWED_DOMAINS="" ALLOW_PRIVATE=false RESULTS_DIR=$PWD/results UPLOADS_DIR=$PWD/uploads
uvicorn app.main:app --reload --port 8000
```

## Permissions / volumes

The container runs the app as an unprivileged user (`appsec`, uid 10001). The
bind-mounted `./results` and `./uploads` directories arrive owned by the host
user, so the image's entrypoint starts as root only to `chown` those two dirs to
`appsec`, then drops privileges via `gosu` before launching uvicorn. This is what
prevents the `sqlite3.OperationalError: unable to open database file` startup
failure. No host action is required — just `docker compose up --build`.

## Use responsibly

Only scan systems you own or are explicitly authorized to test.
