from dataclasses import dataclass
from enum import Enum
from ipaddress import ip_address

from egress.matcher import Match, is_ip_literal, match_domain, normalize_host
from egress.parser import Config
from egress.router import route_private
from egress.sinkhole import sinkhole_ip


class Verdict(Enum):
    ALLOW = "ALLOW"
    DENY = "DENY"
    ROUTE_PRIVATE = "ROUTE_PRIVATE"


@dataclass(frozen=True)
class Decision:
    verdict: Verdict
    resolved_ip: str | None


def decide(domain: str, config: Config) -> Decision:
    host = normalize_host(domain)
    if not host:
        return Decision(Verdict.DENY, sinkhole_ip(config))
    if is_ip_literal(host):
        host_ip = ip_address(host)
        if any(ip_address(allowed) == host_ip
               for allowed in config.ip_allow_list):
            return Decision(Verdict.ALLOW, None)
        return Decision(Verdict.DENY, sinkhole_ip(config))
    private_ip = route_private(host, config)
    if private_ip is not None:
        return Decision(Verdict.ROUTE_PRIVATE, private_ip)
    if match_domain(host, config.allow_list) != Match.NONE:
        return Decision(Verdict.ALLOW, None)
    return Decision(Verdict.DENY, sinkhole_ip(config))


def filter_domain(domain: str, config: Config) -> Verdict:
    return decide(domain, config).verdict
