from egress.parser import parse_config
from egress.filter import decide, Verdict
from egress.errors import ConfigError

def main(argv=None):
    if argv is None:
        argv = []
    
    if len(argv) < 2 or argv[0] not in ('check', 'resolve'):
        print("Usage: egress check <domain> --config <path> | egress resolve <domain> --config <path>")
        return 2
    
    subcmd = argv[0]
    domain = None
    config_path = None
    
    i = 1
    while i < len(argv):
        arg = argv[i]
        if arg == '--config':
            if i + 1 < len(argv):
                config_path = argv[i + 1]
                i += 2
                continue
            else:
                return 2
        elif domain is None:
            domain = arg
        else:
            return 2
        i += 1
    
    if domain is None or not config_path:
        return 2
    
    try:
        config = parse_config(config_path)
    except ConfigError:
        return 2
    
    try:
        decision = decide(domain, config)
    except Exception:
        return 2
    
    if decision.verdict == Verdict.ALLOW:
        print(f"ALLOW {domain}")
        return 0
    elif decision.verdict == Verdict.ROUTE_PRIVATE:
        if subcmd == 'resolve':
            print(decision.resolved_ip)
        else:
            print(f"ROUTE_PRIVATE {domain} -> {decision.resolved_ip}")
        return 0
    elif decision.verdict == Verdict.DENY:
        if subcmd == 'resolve':
            print(config.sinkhole_ip)
        else:
            print(f"DENY {domain} -> {config.sinkhole_ip}")
        return 1
    else:
        return 2
