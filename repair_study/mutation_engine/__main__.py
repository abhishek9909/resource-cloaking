"""Generate identifier-rename variants for one CVE-bench task."""

from __future__ import annotations

import argparse
import json
import sys

from repair_study.mutation_engine.engine import generate_task


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Produce benign_rename and sensitive_rename variants for one task.")
    parser.add_argument("--task", required=True)
    parser.add_argument(
        "--oracle",
        action="store_true",
        help="also run container gates 4–6 via adapter.baseline (requires Docker)",
    )
    args = parser.parse_args(argv)
    result = generate_task(args.task, run_oracle=args.oracle)
    print(json.dumps(result, indent=2))
    if result.get("status") == "mutation_ineligible":
        return 2
    arms = result.get("arms") or []
    if arms and not all(arm.get("local_gates_passed") and arm.get("apply_check", {}).get("passed") for arm in arms):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
