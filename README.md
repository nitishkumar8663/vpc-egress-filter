# VPC Egress Filter CLI

This is a command-line interface for the VPC Egress Filter, which provides domain-based filtering and routing capabilities.

## Installation

To install this package, run from the repo root:

```
pip install .
```

The package is stdlib-only, so there are no dependencies to install.

## Usage

The CLI has two subcommands. `check <domain> --config <path>` prints whether a domain is allowed, denied, or routed. `resolve <domain> --config <path>` prints only the resolved IP for the domain.

## Examples

Using the demo config (`demo/config.json`):

```
$ python3 -m egress check google.com --config demo/config.json
ALLOW google.com

$ python3 -m egress resolve github.com --config demo/config.json
198.51.100.1

$ python3 -m egress check evil.com --config demo/config.json
DENY evil.com -> 0.0.0.0
```

`check` exits 0 for ALLOW and ROUTE_PRIVATE, 1 for DENY, 2 for a
missing domain or an unreadable config file.
