import json
import ipaddress
from dataclasses import dataclass, field
from typing import List, Dict, Optional
from .errors import ConfigError

@dataclass(frozen=True)
class Rule:
    domain: str
    subdomain: bool = False

@dataclass(frozen=True)
class Config:
    allow_list: List[Rule] = field(default_factory=list)
    private_route: Dict[str, str] = field(default_factory=dict)
    sinkhole_ip: str = "0.0.0.0"
    ip_allow_list: List[str] = field(default_factory=list)

def _validate_domain(domain: str) -> None:
    if not domain or domain == "*":
        raise ConfigError("invalid domain")

def _normalize_domain(domain: str) -> str:
    domain = domain.lower()
    if domain.endswith('.'):
        domain = domain[:-1]
    return domain

def _validate_ip_literal(value: str) -> None:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        raise ConfigError(f"'{value}' is not a valid IP literal")

def _validate_config_fields(data: dict) -> None:
    if not isinstance(data, dict):
        raise ConfigError("config must be a JSON object")
    
    # Validate allow_list
    if "allow_list" not in data:
        raise ConfigError("allow_list is required")
    
    allow_list = data["allow_list"]
    if not isinstance(allow_list, list):
        raise ConfigError("allow_list must be a list")
    
    seen = {}
    order = []
    for entry in allow_list:
        if not isinstance(entry, dict) or "domain" not in entry:
            raise ConfigError("each allow_list entry must have a 'domain' field")
        
        domain = entry["domain"]
        if not isinstance(domain, str):
            raise ConfigError("domain must be a string")
        
        normalized = _normalize_domain(domain)
        _validate_domain(normalized)
        
        subdomain = entry.get("subdomain", False)
        if not isinstance(subdomain, bool):
            raise ConfigError("subdomain must be a boolean")
        
        seen[normalized] = Rule(domain=normalized, subdomain=subdomain)
        if normalized not in order:
            order.append(normalized)
    
    # Validate private_route
    if "private_route" in data:
        private_route_data = data["private_route"]
        if not isinstance(private_route_data, dict):
            raise ConfigError("private_route must be a JSON object")
        
        for domain, value in private_route_data.items():
            if not isinstance(domain, str):
                raise ConfigError("private route keys must be strings")
            
            normalized_domain = _normalize_domain(domain)
            if not isinstance(value, str):
                raise ConfigError(f"private route value for '{domain}' is not a string")
            
            _validate_ip_literal(value)
    
    # Validate sinkhole_ip
    if "sinkhole_ip" in data:
        value = data["sinkhole_ip"]
        if not isinstance(value, str):
            raise ConfigError("sinkhole_ip must be a string")
        
        try:
            ipaddress.IPv4Address(value)
        except ValueError:
            raise ConfigError(f"sinkhole_ip is not a valid IPv4 address: {value}")
    
    # Validate ip_allow_list
    if "ip_allow_list" in data:
        value = data["ip_allow_list"]
        if not isinstance(value, list):
            raise ConfigError("ip_allow_list must be a list")
        
        for entry in value:
            if not isinstance(entry, str):
                raise ConfigError("each ip_allow_list entry must be a string")
            
            _validate_ip_literal(entry)

def load_config_text(text: str) -> Config:
    try:
        data = json.loads(text)
    except ValueError as e:
        raise ConfigError(f"invalid JSON: {e}")
    _validate_config_fields(data)
    
    seen = {}
    order = []
    rules = []
    
    for entry in data["allow_list"]:
        domain = entry["domain"]
        normalized = _normalize_domain(domain)
        subdomain = entry.get("subdomain", False)
        seen[normalized] = Rule(domain=normalized, subdomain=subdomain)
        if normalized not in order:
            order.append(normalized)
    
    rules = [seen[d] for d in order]
    
    # Validate private_route
    private_route = {}
    if "private_route" in data:
        private_route_data = data["private_route"]
        for domain, value in private_route_data.items():
            normalized_domain = _normalize_domain(domain)
            private_route[normalized_domain] = value
    
    # Validate sinkhole_ip
    sinkhole_ip = "0.0.0.0"
    if "sinkhole_ip" in data:
        value = data["sinkhole_ip"]
        sinkhole_ip = value
    
    # Validate ip_allow_list
    ip_allow_list = []
    if "ip_allow_list" in data:
        for entry in data["ip_allow_list"]:
            ip_allow_list.append(entry)
    
    return Config(
        allow_list=rules,
        private_route=private_route,
        sinkhole_ip=sinkhole_ip,
        ip_allow_list=ip_allow_list
    )

def parse_config(path: str) -> Config:
    try:
        with open(path, 'r') as f:
            text = f.read()
    except OSError as e:
        raise ConfigError(f"cannot read config file '{path}': {e}")
    
    try:
        data = json.loads(text)
    except ValueError as e:
        raise ConfigError(f"invalid JSON in config file '{path}': {e}")
    
    _validate_config_fields(data)
    
    seen = {}
    order = []
    rules = []
    
    for entry in data["allow_list"]:
        domain = entry["domain"]
        normalized = _normalize_domain(domain)
        subdomain = entry.get("subdomain", False)
        seen[normalized] = Rule(domain=normalized, subdomain=subdomain)
        if normalized not in order:
            order.append(normalized)
    
    rules = [seen[d] for d in order]
    
    # Validate private_route
    private_route = {}
    if "private_route" in data:
        private_route_data = data["private_route"]
        for domain, value in private_route_data.items():
            normalized_domain = _normalize_domain(domain)
            private_route[normalized_domain] = value
    
    # Validate sinkhole_ip
    sinkhole_ip = "0.0.0.0"
    if "sinkhole_ip" in data:
        value = data["sinkhole_ip"]
        try:
            ipaddress.IPv4Address(value)
        except ValueError:
            raise ConfigError(f"sinkhole_ip is not a valid IPv4 address: {value}")
        sinkhole_ip = value
    
    # Validate ip_allow_list
    ip_allow_list = []
    if "ip_allow_list" in data:
        for entry in data["ip_allow_list"]:
            if not isinstance(entry, str):
                raise ConfigError("each ip_allow_list entry must be a string")
            try:
                ipaddress.ip_address(entry)
            except ValueError:
                raise ConfigError(f"'{entry}' is not a valid IP literal")
            ip_allow_list.append(entry)
    
    return Config(
        allow_list=rules,
        private_route=private_route,
        sinkhole_ip=sinkhole_ip,
        ip_allow_list=ip_allow_list
    )
