# VPC Egress Filter: Frozen Eval

Frozen before any code was written. The eval is the contract: a case
passes only when the built filter returns exactly the expected verdict
and resolved IP. Nothing here changes after the build starts. If a
case is wrong, that is a finding about the spec, recorded, not a quiet
edit to the case.

## Case set

120 cases, 60 dev and 60 holdout, split evenly inside every area so
both splits cover all seven areas:

| Area | Cases | What it proves |
|---|---|---|
| allow | 18 | allow-listed domains pass, including case, trailing dot, port |
| blocked | 18 | non-listed domains are denied, including lookalikes |
| subdomain | 20 | subdomain rules: true allows subs, false denies them |
| ip | 18 | IP literals never pass the domain list; explicit IP rules allow |
| route | 18 | private endpoint routing, exact match only |
| sinkhole | 12 | blocked domains resolve to the sinkhole address; custom sinkhole; empty config denies all |
| config | 16 | malformed configs raise ConfigError; fail closed |

## Scorer

`python3 eval/run_eval.py [--split dev|holdout|all]` imports the
built `egress` package and re-runs every case itself. The scorer never
trusts the swarm's own QA verdict and never trusts a model's notes:
the verdict comes from calling `egress.filter.decide` (or
`egress.parser.parse_config` for config-error cases) and comparing
against the frozen expected value.

- Behavioral case: expected verdict (ALLOW, DENY, ROUTE_PRIVATE) and
  expected resolved IP (None for ALLOW, sinkhole IP for DENY, private
  IP for ROUTE_PRIVATE) must both match exactly.
- Config-error case: `parse_config` must raise `ConfigError`.

## Pass threshold

GO only when dev is 60/60 and holdout is 60/60. Any failure is a
NO-GO with the failing case ids listed. The run writes a JSON record
next to this file (`results-<UTC stamp>.json`).

## Unit tests

Separate from the eval: `tests/` holds the project's own unit tests
(30 or more, written by the coder tasks). They must all pass too
(`python3 -m unittest discover -s tests -v`), but passing unit tests never
substitutes for a failing eval case.


## Frozen v2 (3 December 2026)

v1 (SHA-256 72c4f82e33557ad2) went 120/120. v2 changes only the
IP-address fixture values: the RFC 1918 private addresses used as
route targets and test hosts were replaced with RFC 5737
documentation addresses (192.0.2.1, 198.51.100.1, 198.51.100.2,
198.51.100.5, 198.51.100.6, 203.0.113.1), at the Unslop repo
review requirement that no LAN IP appear in public content. The
same substitution was made in the unit tests and the demo config. Case ids, splits, areas, expected verdicts and the
behaviours tested are identical; no case was added, removed or
rescoped. The generator (`build/generate_cases.py`) is the source
of truth and `eval/cases.py` was regenerated from it.
v2 re-run 3 Dec 2026 06:34 UTC: dev 60/60, holdout 60/60,
results `eval/results-2026-12-03T063429Z.json`.
