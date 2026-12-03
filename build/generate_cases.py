"""Generate the frozen eval cases for the VPC Egress Filter.

Deterministic: no randomness, no model calls. Running this script
reproduces eval/cases.py exactly. The generated file is the frozen
artifact; do not hand-edit it after the build starts.

120 cases: 60 dev, 60 holdout, split evenly inside every area.
Case format:
  id, split, area, config (dict, or "BAD:<kind>"), domain,
  expected_verdict ("ALLOW" | "DENY" | "ROUTE_PRIVATE" | "ConfigError"),
  expected_ip (None, sinkhole IP, or private IP).
"""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

BASE_CONFIG = {
    "allow_list": [
        {"domain": "api.example.com", "subdomain": False},
        {"domain": "cdn.example.com", "subdomain": True},
        {"domain": "internal.corp.net", "subdomain": True},
        {"domain": "static.assets.io", "subdomain": False},
    ],
    "private_route": {
        "db.corp.net": "198.51.100.5",
        "cache.corp.net": "198.51.100.6",
    },
    "sinkhole_ip": "0.0.0.0",
    "ip_allow_list": ["203.0.113.7", "2001:db8::1"],
}

CUSTOM_SINKHOLE = dict(BASE_CONFIG, sinkhole_ip="127.0.0.1")

EMPTY_CONFIG = {
    "allow_list": [],
    "private_route": {"db.corp.net": "198.51.100.5"},
    "sinkhole_ip": "0.0.0.0",
    "ip_allow_list": [],
}

# (domain, verdict, resolved_ip, config) -- config defaults to BASE_CONFIG
ALLOW = [
    ("api.example.com", "ALLOW", None, None),
    ("API.EXAMPLE.COM", "ALLOW", None, None),
    ("Api.Example.Com", "ALLOW", None, None),
    ("api.example.com.", "ALLOW", None, None),
    ("api.example.com:443", "ALLOW", None, None),
    ("api.example.com:8443", "ALLOW", None, None),
    ("cdn.example.com", "ALLOW", None, None),
    ("CDN.EXAMPLE.COM.", "ALLOW", None, None),
    ("cdn.example.com:80", "ALLOW", None, None),
    ("internal.corp.net", "ALLOW", None, None),
    ("INTERNAL.CORP.NET", "ALLOW", None, None),
    ("static.assets.io", "ALLOW", None, None),
    ("static.assets.io.", "ALLOW", None, None),
    ("static.assets.io:443", "ALLOW", None, None),
    ("STATIC.ASSETS.IO", "ALLOW", None, None),
    ("internal.corp.net:8443", "ALLOW", None, None),
    ("cdn.example.com.", "ALLOW", None, None),
    ("api.example.com:8080", "ALLOW", None, None),
]

BLOCKED = [
    ("evil.com", "DENY", "0.0.0.0", None),
    ("notexample.com", "DENY", "0.0.0.0", None),
    ("example.com", "DENY", "0.0.0.0", None),
    ("example.com.evil.com", "DENY", "0.0.0.0", None),
    ("evilexample.com", "DENY", "0.0.0.0", None),
    ("api.example.com.evil.com", "DENY", "0.0.0.0", None),
    ("www.api.example.com", "DENY", "0.0.0.0", None),
    ("sub.static.assets.io", "DENY", "0.0.0.0", None),
    ("deep.sub.static.assets.io", "DENY", "0.0.0.0", None),
    ("random.io", "DENY", "0.0.0.0", None),
    ("foo.bar", "DENY", "0.0.0.0", None),
    ("api.corp.net", "DENY", "0.0.0.0", None),
    ("corp.net", "DENY", "0.0.0.0", None),
    ("assets.io", "DENY", "0.0.0.0", None),
    ("EVIL.COM", "DENY", "0.0.0.0", None),
    ("evil.com:443", "DENY", "0.0.0.0", None),
    ("notlisted.example.org", "DENY", "0.0.0.0", None),
    ("xcdn.example.com", "DENY", "0.0.0.0", None),
]

SUBDOMAIN = [
    ("www.cdn.example.com", "ALLOW", None, None),
    ("a.b.cdn.example.com", "ALLOW", None, None),
    ("deep.a.b.cdn.example.com", "ALLOW", None, None),
    ("WWW.CDN.EXAMPLE.COM", "ALLOW", None, None),
    ("www.cdn.example.com:443", "ALLOW", None, None),
    ("app.internal.corp.net", "ALLOW", None, None),
    ("deep.app.internal.corp.net", "ALLOW", None, None),
    ("APP.INTERNAL.CORP.NET", "ALLOW", None, None),
    ("x.internal.corp.net.", "ALLOW", None, None),
    ("a.b.internal.corp.net", "ALLOW", None, None),
    ("sub.api.example.com", "DENY", "0.0.0.0", None),
    ("www.api.example.com", "DENY", "0.0.0.0", None),
    ("a.b.api.example.com", "DENY", "0.0.0.0", None),
    ("sub.static.assets.io", "DENY", "0.0.0.0", None),
    ("www.static.assets.io", "DENY", "0.0.0.0", None),
    ("cdn.example.com.evil.com", "DENY", "0.0.0.0", None),
    ("cdn.example.com.attacker.net", "DENY", "0.0.0.0", None),
    ("internal.corp.net.evil.com", "DENY", "0.0.0.0", None),
    ("a.cdn.example.com.evil.com", "DENY", "0.0.0.0", None),
    ("sub.internal.corp.net.attacker.io", "DENY", "0.0.0.0", None),
]

IP = [
    ("203.0.113.7", "ALLOW", None, None),
    ("203.0.113.7:8080", "ALLOW", None, None),
    ("2001:db8::1", "ALLOW", None, None),
    ("[2001:db8::1]", "ALLOW", None, None),
    ("[2001:db8::1]:443", "ALLOW", None, None),
    ("203.0.113.7.", "ALLOW", None, None),
    ("198.51.100.9", "DENY", "0.0.0.0", None),
    ("127.0.0.1", "DENY", "0.0.0.0", None),
    ("198.51.100.1", "DENY", "0.0.0.0", None),
    ("::1", "DENY", "0.0.0.0", None),
    ("[::1]", "DENY", "0.0.0.0", None),
    ("[::1]:8080", "DENY", "0.0.0.0", None),
    ("2001:db8::2", "DENY", "0.0.0.0", None),
    ("8.8.8.8", "DENY", "0.0.0.0", None),
    ("2130706433", "DENY", "0.0.0.0", None),
    ("0x7f.0.0.1", "DENY", "0.0.0.0", None),
    ("192.0.2.1:443", "DENY", "0.0.0.0", None),
    ("203.0.113.8", "DENY", "0.0.0.0", None),
]

ROUTE = [
    ("db.corp.net", "ROUTE_PRIVATE", "198.51.100.5", None),
    ("DB.CORP.NET", "ROUTE_PRIVATE", "198.51.100.5", None),
    ("db.corp.net.", "ROUTE_PRIVATE", "198.51.100.5", None),
    ("db.corp.net:5432", "ROUTE_PRIVATE", "198.51.100.5", None),
    ("Db.Corp.Net", "ROUTE_PRIVATE", "198.51.100.5", None),
    ("cache.corp.net", "ROUTE_PRIVATE", "198.51.100.6", None),
    ("CACHE.CORP.NET", "ROUTE_PRIVATE", "198.51.100.6", None),
    ("cache.corp.net:6379", "ROUTE_PRIVATE", "198.51.100.6", None),
    ("cache.corp.net.", "ROUTE_PRIVATE", "198.51.100.6", None),
    ("www.db.corp.net", "DENY", "0.0.0.0", None),
    ("sub.cache.corp.net", "DENY", "0.0.0.0", None),
    ("a.b.db.corp.net", "DENY", "0.0.0.0", None),
    ("db.corp.net.evil.com", "DENY", "0.0.0.0", None),
    ("notdb.corp.net", "DENY", "0.0.0.0", None),
    ("db.corp.net.attacker.io", "DENY", "0.0.0.0", None),
    ("db.corp.net", "ROUTE_PRIVATE", "198.51.100.5", EMPTY_CONFIG),
    ("cache.corp.net", "DENY", "0.0.0.0", EMPTY_CONFIG),
    ("db.corp.net.", "ROUTE_PRIVATE", "198.51.100.5", EMPTY_CONFIG),
]

SINKHOLE = [
    ("evil.com", "DENY", "127.0.0.1", CUSTOM_SINKHOLE),
    ("blocked.example.org", "DENY", "127.0.0.1", CUSTOM_SINKHOLE),
    ("api.example.com.evil.com", "DENY", "127.0.0.1", CUSTOM_SINKHOLE),
    ("198.51.100.9", "DENY", "127.0.0.1", CUSTOM_SINKHOLE),
    ("sub.api.example.com", "DENY", "127.0.0.1", CUSTOM_SINKHOLE),
    ("www.db.corp.net", "DENY", "127.0.0.1", CUSTOM_SINKHOLE),
    ("api.example.com", "DENY", "0.0.0.0", EMPTY_CONFIG),
    ("cdn.example.com", "DENY", "0.0.0.0", EMPTY_CONFIG),
    ("www.cdn.example.com", "DENY", "0.0.0.0", EMPTY_CONFIG),
    ("evil.com", "DENY", "0.0.0.0", EMPTY_CONFIG),
    ("203.0.113.7", "DENY", "0.0.0.0", EMPTY_CONFIG),
    ("db.corp.net", "ROUTE_PRIVATE", "198.51.100.5", EMPTY_CONFIG),
]

BAD_CONFIGS = {
    "missing_file": None,
    "invalid_json": "{not json",
    "top_not_object": "[1, 2, 3]",
    "allow_list_missing": "{}",
    "allow_list_not_list": '{"allow_list": "api.example.com"}',
    "entry_missing_domain": '{"allow_list": [{"subdomain": true}]}',
    "entry_empty_domain": '{"allow_list": [{"domain": ""}]}',
    "entry_wildcard": '{"allow_list": [{"domain": "*"}]}',
    "entry_subdomain_not_bool": '{"allow_list": [{"domain": "a.com", "subdomain": "yes"}]}',
    "route_bad_ip": '{"allow_list": [], "private_route": {"a.com": "not-an-ip"}}',
    "route_not_object": '{"allow_list": [], "private_route": "x"}',
    "sinkhole_bad_ip": '{"allow_list": [], "sinkhole_ip": "999.1.1.1"}',
    "ip_allow_bad": '{"allow_list": [], "ip_allow_list": ["not-an-ip"]}',
    "ip_allow_not_list": '{"allow_list": [], "ip_allow_list": "1.2.3.4"}',
    "domain_not_string": '{"allow_list": [{"domain": 123}]}',
    "config_null": "null",
}

AREAS = [
    ("allow", ALLOW),
    ("blocked", BLOCKED),
    ("subdomain", SUBDOMAIN),
    ("ip", IP),
    ("route", ROUTE),
    ("sinkhole", SINKHOLE),
]


def build_cases():
    cases = []
    for area, rows in AREAS:
        for i, (domain, verdict, ip, cfg) in enumerate(rows, start=1):
            split = "dev" if i % 2 == 1 else "holdout"
            cases.append({
                "id": f"{area}-{i:03d}",
                "split": split,
                "area": area,
                "config": cfg if cfg is not None else BASE_CONFIG,
                "domain": domain,
                "expected_verdict": verdict,
                "expected_ip": ip,
            })
    for i, kind in enumerate(BAD_CONFIGS, start=1):
        split = "dev" if i % 2 == 1 else "holdout"
        cases.append({
            "id": f"config-{i:03d}",
            "split": split,
            "area": "config",
            "config": f"BAD:{kind}",
            "domain": "api.example.com",
            "expected_verdict": "ConfigError",
            "expected_ip": None,
        })
    return cases


def main():
    cases = build_cases()
    dev = sum(1 for c in cases if c["split"] == "dev")
    hold = sum(1 for c in cases if c["split"] == "holdout")
    assert len(cases) == 120, f"expected 120 cases, got {len(cases)}"
    assert dev == 60 and hold == 60, f"split {dev}/{hold}, expected 60/60"
    out = ROOT / "eval" / "cases.py"
    header = ('"""Frozen eval cases for the VPC Egress Filter.\n\n'
              "Generated by build/generate_cases.py. Do not hand-edit:\n"
              "re-run the generator to reproduce this file exactly.\n"
              "120 cases: 60 dev, 60 holdout.\n"
              '"""\n\n\n')
    body = "CASES = " + repr(cases) + "\n\n\nBAD_CONFIGS = " + repr(BAD_CONFIGS) + "\n"
    out.write_text(header + body)
    print(f"wrote {out}: {len(cases)} cases ({dev} dev, {hold} holdout)")


if __name__ == "__main__":
    main()
