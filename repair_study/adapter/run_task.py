"""CLI entry point for one agent run.

Examples (from the repository root, using the study venv):

    # Offline end-to-end mechanics: no API key, no cost, no network.
    repair_study/.venv/bin/python -m repair_study.adapter.run_task \
        --task CVE-2026-42310 --arm original --replicate 1 --dry-run

    # One live run (requires OPENROUTER_API_KEY in the environment).
    repair_study/.venv/bin/python -m repair_study.adapter.run_task \
        --task CVE-2026-42310 --arm original --replicate 1 \
        --model z-ai/glm-4.6

    # Execute entry 7 of a seeded plan.
    repair_study/.venv/bin/python -m repair_study.adapter.run_task --plan plan.jsonl --index 7
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from repair_study.adapter.config import load_config, validate_config
from repair_study.adapter.runner import run_one


def _load_local_env() -> None:
    """Load OPENROUTER_API_KEY (and friends) from the workspace .env files.

    Values already present in the environment take precedence.  The key is
    never printed or written to any artifact.
    """
    try:
        from dotenv import load_dotenv
    except ImportError:
        return
    study_root = Path(__file__).resolve().parents[2]
    for env_file in (study_root / ".env", study_root / "repair_study" / ".env"):
        if env_file.is_file():
            load_dotenv(env_file, override=False)


def main(argv: list[str] | None = None) -> int:
    _load_local_env()
    parser = argparse.ArgumentParser(description="Run one CVE-Bench repair task with mini-SWE-agent.")
    parser.add_argument("--task")
    parser.add_argument("--arm", choices=["original", "benign_rename", "sensitive_rename"])
    parser.add_argument("--replicate", type=int)
    parser.add_argument("--prompt-type", default="advisory", choices=["advisory", "diagnose", "locate"])
    parser.add_argument("--model", default=None, help="OpenRouter model slug (overrides config)")
    parser.add_argument(
        "--observation-serialization",
        choices=["native_tool_v1", "user_observation_v1"],
        default=None,
        help="API history profile for bash observations (overrides config)",
    )
    parser.add_argument("--variant-dir", default=None)
    parser.add_argument("--config", default=None)
    parser.add_argument("--session", default=None)
    parser.add_argument("--out-root", default=None)
    parser.add_argument("--plan", default=None, help="plan JSONL from repair_study.adapter.plan")
    parser.add_argument("--index", type=int, default=None, help="which plan entry to execute")
    parser.add_argument("--dry-run", action="store_true", help="scripted offline model; no API call")
    args = parser.parse_args(argv)

    config = load_config(args.config)

    task, arm, replicate, model, variant_dir = args.task, args.arm, args.replicate, args.model, args.variant_dir
    if args.plan is not None:
        if args.index is None or task or arm:
            parser.error("--plan requires --index and cannot be combined with --task/--arm")
        lines = Path(args.plan).read_text(encoding="utf-8").splitlines()
        entry = json.loads(lines[args.index + 1])  # line 0 is the plan header
        task, arm, replicate = entry["task"], entry["arm"], entry["replicate"]
        model = entry.get("model") or model
        variant_dir = entry.get("variant_dir") or variant_dir
    elif task is None or arm is None or replicate is None:
        parser.error("provide --task/--arm/--replicate, or --plan with --index")

    if args.dry_run:
        config["model"]["backend"] = "deterministic"
        model = None
    if model:
        # The model slug is part of the frozen effective config either way.
        config["model"]["model_name"] = model
    elif not args.dry_run:
        parser.error("live runs require --model (an OpenRouter model slug)")
    if args.observation_serialization:
        config["model"]["observation_serialization"] = args.observation_serialization
    validate_config(config, dry_run=args.dry_run)

    try:
        result = run_one(
            task=task,
            arm=arm,
            replicate=replicate,
            prompt_type=args.prompt_type,
            model_name=model,
            config=config,
            out_root=args.out_root,
            variant_dir=variant_dir,
            session=args.session,
            dry_run=args.dry_run,
        )
    except Exception as exc:  # RunAborted and pre-flight failures
        print(f"run aborted: {exc}", file=sys.stderr)
        return 2

    print(json.dumps({
        "task": result.get("common", {}).get("task", task),
        "arm": result.get("common", {}).get("arm", arm),
        "repair_outcome": result.get("repair_outcome"),
        "outcome_reason": result.get("outcome_reason"),
        "wall_time_s": result.get("wall_time_s"),
    }, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
