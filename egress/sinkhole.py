from egress.parser import Config


def sinkhole_ip(config: Config) -> str:
    return config.sinkhole_ip


def resolve_blocked(domain: str, config: Config) -> str:
    return config.sinkhole_ip
