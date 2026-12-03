from typing import Optional

from egress.parser import Config


def _normalize_host(host: str) -> str:
    """Normalize a host for private-route matching.

    Lowercase, strip one trailing dot, then strip a port:
    - bracketed IPv6 literal: strip the brackets and an optional
      :port after the closing bracket.
    - bare host: strip :port only when there is exactly one colon.
      A bare literal with 2+ colons is IPv6 and has no port.
    """
    if not host:
        return ""
    host = host.lower()
    if host.endswith("."):
        host = host[:-1]
    if host.startswith("[") and "]" in host:
        end = host.index("]")
        return host[1:end]
    if host.count(":") == 1:
        before, after = host.rsplit(":", 1)
        if after.isdigit():
            return before
    return host


def route_private(domain: str, config: Config) -> Optional[str]:
    return config.private_route.get(_normalize_host(domain))
