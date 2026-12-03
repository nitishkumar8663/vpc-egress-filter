from enum import Enum
import ipaddress

from egress.parser import Rule


class Match(Enum):
    NONE = 0
    EXACT = 1
    SUBDOMAIN = 2


def normalize_host(host: str) -> str:
    """Normalize a host for domain matching.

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


def is_ip_literal(host: str) -> bool:
    """True when the host is an IPv4 or IPv6 literal.

    Brackets are stripped first. A candidate with neither a dot nor
    a colon cannot be an IP literal, which keeps decimal-looking
    strings such as 2130706433 out. The rest is decided by
    ipaddress.ip_address, which rejects hex forms such as 0x7f.0.0.1.
    """
    if not host:
        return False
    candidate = host
    if candidate.startswith("[") and "]" in candidate:
        candidate = candidate[1:candidate.index("]")]
    if "." not in candidate and ":" not in candidate:
        return False
    try:
        ipaddress.ip_address(candidate)
        return True
    except ValueError:
        return False


def match_domain(domain: str, rules: list[Rule]) -> Match:
    """Match a domain against Rule dataclasses.

    EXACT for an exact rule match, SUBDOMAIN when the domain is a
    subdomain of a rule with subdomain true, NONE otherwise.
    An exact match beats a subdomain match regardless of rule order.
    IP literals never match domain rules.
    """
    normalized = normalize_host(domain)
    if not normalized:
        return Match.NONE
    if is_ip_literal(normalized):
        return Match.NONE
    best = Match.NONE
    for rule in rules:
        rule_domain = normalize_host(rule.domain)
        if not rule_domain:
            continue
        if normalized == rule_domain:
            return Match.EXACT
        if rule.subdomain and normalized.endswith("." + rule_domain):
            best = Match.SUBDOMAIN
    return best
