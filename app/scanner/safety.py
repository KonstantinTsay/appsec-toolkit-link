"""
Safety layer: SSRF protection + domain allowlist.

Every outbound request made by a network module must first pass through
`assert_target_allowed`. This is the single choke point that keeps the toolkit
pointed only at authorised targets.
"""
from __future__ import annotations

import ipaddress
import os
import socket
from dataclasses import dataclass
from urllib.parse import urlparse


class TargetNotAllowed(Exception):
    """Raised when a target fails an SSRF / allowlist check."""


@dataclass
class SafetyConfig:
    allow_private: bool
    allowed_domains: list[str]
    max_global_pages: int

    @classmethod
    def from_env(cls) -> "SafetyConfig":
        domains = os.getenv("ALLOWED_DOMAINS", "").strip()
        allowed = [d.strip().lower() for d in domains.split(",") if d.strip()]
        return cls(
            allow_private=os.getenv("ALLOW_PRIVATE", "false").lower() == "true",
            allowed_domains=allowed,
            max_global_pages=int(os.getenv("MAX_GLOBAL_PAGES", "5000")),
        )


# Always-blocked networks regardless of ALLOW_PRIVATE.
_HARD_BLOCK = [
    ipaddress.ip_network("127.0.0.0/8"),     # loopback
    ipaddress.ip_network("169.254.0.0/16"),  # link-local / cloud metadata
    ipaddress.ip_network("::1/128"),         # IPv6 loopback
    ipaddress.ip_network("fe80::/10"),       # IPv6 link-local
]

_BLOCKED_HOSTNAMES = {"localhost", "localhost.localdomain", "metadata", "metadata.google.internal"}


def _host_is_allowlisted(host: str, allowed_domains: list[str]) -> bool:
    """Empty allowlist => allow any host (allowlist disabled).

    Otherwise host must equal, or be a subdomain of, an allowed domain.
    """
    if not allowed_domains:
        return True
    host = host.lower().rstrip(".")
    for dom in allowed_domains:
        if host == dom or host.endswith("." + dom):
            return True
    return False


def _resolve_ips(host: str) -> list[ipaddress._BaseAddress]:
    ips: list[ipaddress._BaseAddress] = []
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror as exc:  # pragma: no cover - DNS failure
        raise TargetNotAllowed(f"DNS resolution failed for {host!r}: {exc}") from exc
    for info in infos:
        addr = info[4][0]
        try:
            ips.append(ipaddress.ip_address(addr.split("%")[0]))
        except ValueError:
            continue
    return ips


def assert_target_allowed(url: str, cfg: SafetyConfig | None = None) -> str:
    """Validate a URL against SSRF rules + the domain allowlist.

    Returns the validated host on success, raises TargetNotAllowed otherwise.
    """
    cfg = cfg or SafetyConfig.from_env()
    parsed = urlparse(url)

    if parsed.scheme not in ("http", "https"):
        raise TargetNotAllowed(f"Only http/https schemes are permitted, got {parsed.scheme!r}.")

    host = (parsed.hostname or "").strip()
    if not host:
        raise TargetNotAllowed("URL has no host.")

    if host.lower() in _BLOCKED_HOSTNAMES:
        raise TargetNotAllowed(f"Hostname {host!r} is blocked.")

    if not _host_is_allowlisted(host, cfg.allowed_domains):
        raise TargetNotAllowed(
            f"Host {host!r} is not in ALLOWED_DOMAINS ({', '.join(cfg.allowed_domains)})."
        )

    for ip in _resolve_ips(host):
        for net in _HARD_BLOCK:
            if ip.version == net.version and ip in net:
                raise TargetNotAllowed(f"Resolved IP {ip} is in a hard-blocked range ({net}).")
        if not cfg.allow_private and (ip.is_private or ip.is_reserved or ip.is_loopback):
            raise TargetNotAllowed(
                f"Resolved IP {ip} is private/reserved and ALLOW_PRIVATE=false."
            )
    return host


def is_target_allowed(url: str, cfg: SafetyConfig | None = None) -> tuple[bool, str]:
    """Non-raising variant. Returns (ok, reason)."""
    try:
        assert_target_allowed(url, cfg)
        return True, "ok"
    except TargetNotAllowed as exc:
        return False, str(exc)
