"""Endpoint discovery crawler (module 1).

Maps a web application: links, form actions, JS sources, API endpoints.
Same-domain only. Read-only GET. Respects a global page cap.
"""
from __future__ import annotations

import re
from collections import deque
from urllib.parse import urljoin, urlparse, urldefrag

from bs4 import BeautifulSoup

from .base import ScanContext, make_client, safe_get, write_json, write_lines
from .safety import is_target_allowed

SKIP_EXT = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico", ".bmp",
    ".mp4", ".webm", ".avi", ".mov", ".mp3", ".wav",
    ".zip", ".gz", ".tar", ".rar", ".7z",
    ".woff", ".woff2", ".ttf", ".eot", ".otf",
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
}

API_HINT = re.compile(r"/(api|graphql|rest|v\d+|gateway|service)s?(/|$)", re.I)
ID_SEG = re.compile(r"^(\d+|[0-9a-f]{8,}|[0-9a-f-]{20,})$", re.I)


def _normalize(base: str, href: str) -> str | None:
    if not href or href.startswith(("mailto:", "tel:", "javascript:", "data:", "#")):
        return None
    url = urljoin(base, href)
    url, _ = urldefrag(url)
    return url.rstrip("/") or url


def _same_domain(url: str, root_host: str) -> bool:
    h = (urlparse(url).hostname or "").lower()
    return h == root_host or h.endswith("." + root_host)


def _has_skip_ext(url: str) -> bool:
    path = urlparse(url).path.lower()
    return any(path.endswith(ext) for ext in SKIP_EXT)


def _templatize(url: str) -> str | None:
    """Replace id-like path segments with placeholders -> a template URL."""
    parsed = urlparse(url)
    segs = parsed.path.split("/")
    changed = False
    out = []
    for s in segs:
        if ID_SEG.match(s):
            out.append(":id")
            changed = True
        else:
            out.append(s)
    if not changed:
        return None
    return f"{parsed.scheme}://{parsed.netloc}{'/'.join(out)}"


def _seed_from_robots_sitemap(client, ctx, root) -> set[str]:
    seeds: set[str] = set()
    for path in ("/robots.txt", "/sitemap.xml"):
        url = root.rstrip("/") + path
        try:
            r = safe_get(client, url, ctx)
            if r.status_code != 200:
                continue
            if path.endswith("robots.txt"):
                for line in r.text.splitlines():
                    if line.lower().startswith("sitemap:"):
                        seeds.add(line.split(":", 1)[1].strip())
            else:
                for m in re.findall(r"<loc>(.*?)</loc>", r.text, re.I):
                    seeds.add(m.strip())
        except Exception:
            continue
    return {s for s in seeds if s.startswith("http")}


def run(ctx: ScanContext) -> dict:
    root = ctx.target_url
    root_host = (urlparse(root).hostname or "").lower()

    links: set[str] = set()
    forms: set[str] = set()
    js: set[str] = set()
    apis: set[str] = set()
    templates: set[str] = set()

    visited: set[str] = set()
    queue: deque[tuple[str, int]] = deque([(root, 0)])

    with make_client(ctx) as client:
        for seed in _seed_from_robots_sitemap(client, ctx, root):
            if _same_domain(seed, root_host):
                queue.append((seed, 1))

        while queue and len(visited) < min(ctx.max_pages, ctx.cfg.max_global_pages):
            url, depth = queue.popleft()
            if url in visited or depth > ctx.max_depth:
                continue
            if not _same_domain(url, root_host) or _has_skip_ext(url):
                continue
            ok, _ = is_target_allowed(url, ctx.cfg)
            if not ok:
                continue
            visited.add(url)
            try:
                r = safe_get(client, url, ctx)
            except Exception:
                continue
            ctype = r.headers.get("content-type", "")
            if "html" not in ctype.lower():
                continue
            soup = BeautifulSoup(r.text, "lxml")

            for a in soup.find_all("a", href=True):
                n = _normalize(url, a["href"])
                if not n or not _same_domain(n, root_host):
                    continue
                links.add(n)
                if API_HINT.search(n):
                    apis.add(n)
                    t = _templatize(n)
                    if t:
                        templates.add(t)
                if not _has_skip_ext(n) and depth + 1 <= ctx.max_depth:
                    queue.append((n, depth + 1))

            for f in soup.find_all("form"):
                action = _normalize(url, f.get("action") or url)
                if action:
                    method = (f.get("method") or "get").upper()
                    forms.add(f"{method} {action}")

            for s in soup.find_all("script", src=True):
                n = _normalize(url, s["src"])
                if n:
                    js.add(n)

    out = ctx.out_dir
    write_lines(out / "links.txt", sorted(links))
    write_lines(out / "forms.txt", sorted(forms))
    write_lines(out / "js.txt", sorted(js))
    write_lines(out / "api.txt", sorted(apis))
    write_lines(out / "api_templates.txt", sorted(templates))

    result = {
        "module": "crawler",
        "target": root,
        "pages_visited": len(visited),
        "links_count": len(links),
        "forms_count": len(forms),
        "js_count": len(js),
        "api_count": len(apis),
        "api_templates_count": len(templates),
        "files": ["links.txt", "forms.txt", "js.txt", "api.txt", "api_templates.txt"],
        "findings": [],
    }
    write_json(out / "crawler.json", result)
    return result
