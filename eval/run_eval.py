"""Frozen eval scorer for the VPC Egress Filter (deterministic).

Usage:
  python3 eval/run_eval.py [--split dev|holdout|all]

Imports the built `egress` package and re-runs every frozen case
itself. No models, no network. The scorer never trusts the swarm's
own QA verdict: the verdict comes from calling `egress.filter.decide`
(or `egress.parser.parse_config` for config-error cases) and
comparing against the frozen expected value.

Exits 0 only when every case in the requested split passes.
Writes a JSON record next to this file.
"""
from __future__ import annotations

import argparse
import json
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from cases import BAD_CONFIGS, CASES  # noqa: E402
from egress.errors import ConfigError  # noqa: E402
from egress.filter import decide  # noqa: E402
from egress.parser import load_config_text, parse_config  # noqa: E402


def score_behavioral(case: dict) -> tuple[bool, str]:
    try:
        config = load_config_text(json.dumps(case["config"]))
    except ConfigError as exc:
        return False, f"valid config raised ConfigError: {exc}"
    decision = decide(case["domain"], config)
    verdict = decision.verdict.value
    if verdict != case["expected_verdict"]:
        return False, (f"verdict {verdict}, expected "
                       f"{case['expected_verdict']}")
    if decision.resolved_ip != case["expected_ip"]:
        return False, (f"resolved_ip {decision.resolved_ip!r}, expected "
                       f"{case['expected_ip']!r}")
    return True, f"{verdict} resolved_ip={decision.resolved_ip!r}"


def score_config_error(case: dict) -> tuple[bool, str]:
    kind = case["config"].split(":", 1)[1]
    try:
        if kind == "missing_file":
            parse_config(str(ROOT / "eval" / "no-such-config.json"))
        else:
            with tempfile.NamedTemporaryFile(
                    "w", suffix=".json", delete=False) as fh:
                fh.write(BAD_CONFIGS[kind])
                bad_path = fh.name
            try:
                parse_config(bad_path)
            finally:
                Path(bad_path).unlink(missing_ok=True)
    except ConfigError as exc:
        return True, f"ConfigError raised as expected ({str(exc)[:80]})"
    except Exception as exc:  # noqa: BLE001 - any other error is a fail
        return False, f"wrong exception {type(exc).__name__}: {exc}"
    return False, "no ConfigError raised for malformed config"


def score_case(case: dict) -> tuple[bool, str]:
    if case["expected_verdict"] == "ConfigError":
        return score_config_error(case)
    return score_behavioral(case)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--split", choices=["dev", "holdout", "all"],
                        default="all")
    args = parser.parse_args()
    selected = [c for c in CASES
                if args.split == "all" or c["split"] == args.split]
    totals = {"dev": [0, 0], "holdout": [0, 0]}
    failures: list[str] = []
    records = []
    for case in selected:
        try:
            passed, detail = score_case(case)
        except Exception as exc:  # noqa: BLE001 - a crashing case is a fail
            passed, detail = False, f"scorer exception: {exc!r}"
        totals[case["split"]][1] += 1
        if passed:
            totals[case["split"]][0] += 1
        else:
            failures.append(case["id"])
        mark = "PASS" if passed else "FAIL"
        print(f"[{mark}] {case['id']} [{case['split']}] "
              f"{case['area']} {case['domain']} :: {detail}", flush=True)
        records.append({"id": case["id"], "split": case["split"],
                        "area": case["area"], "passed": passed,
                        "detail": detail})
    dev_pass, dev_total = totals["dev"]
    hold_pass, hold_total = totals["holdout"]
    if args.split in ("dev", "all"):
        print(f"\ndev: {dev_pass}/{dev_total}")
    if args.split in ("holdout", "all"):
        print(f"holdout: {hold_pass}/{hold_total}")
    go = all(p == t for p, t in totals.values() if t) and not failures
    print("GO" if go else f"NO-GO (failures: {', '.join(failures)})")
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H%M%SZ")
    out = Path(__file__).resolve().parent / f"results-{stamp}.json"
    out.write_text(json.dumps({
        "run": stamp, "split": args.split, "go": go,
        "dev": totals["dev"], "holdout": totals["holdout"],
        "cases": records,
    }, indent=2))
    print(f"results: {out}")
    return 0 if go else 1


if __name__ == "__main__":
    raise SystemExit(main())
