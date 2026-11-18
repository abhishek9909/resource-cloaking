"""Seeded, counterbalanced run-plan generation.

The protocol requires randomizing or counterbalancing run order so that arm,
task, and replicate are not confounded with time-of-day, provider state, or
budget drift.  ``plan.py`` materializes the full run matrix once, shuffles it
with a recorded seed, and writes a JSONL file that ``run_task.py`` consumes
entry by entry.  The same seed always reproduces the same order.
"""

from __future__ import annotations

import argparse
import json
import random
from pathlib import Path

STUDY_ROOT = Path(__file__).resolve().parents[2]

ARMS = ("original", "benign_rename", "sensitive_rename")


def build_plan(
    *,
    tasks: list[str],
    arms: list[str],
    models: list[str],
    replicates: int,
    prompt_type: str,
    seed: int,
    mutations_root: Path,
) -> list[dict]:
    entries = []
    for task in tasks:
        for arm in arms:
            for replicate in range(1, replicates + 1):
                for model in models:
                    entries.append(
                        {
                            "task": task,
                            "arm": arm,
                            "replicate": replicate,
                            "prompt_type": prompt_type,
                            "model": model,
                            "variant_dir": (
                                str(mutations_root / task / arm) if arm != "original" else None
                            ),
                        }
                    )
    rng = random.Random(seed)
    rng.shuffle(entries)
    for index, entry in enumerate(entries):
        entry["index"] = index
        entry["run_id"] = f"{seed:08d}-{index:05d}"
    return entries


def main(argv: list[str] | None = None) -> int:
    import sys

    parser = argparse.ArgumentParser(description="Generate a seeded, shuffled run plan (JSONL).")
    parser.add_argument("--tasks", nargs="+", required=True)
    parser.add_argument("--arms", nargs="+", default=list(ARMS), choices=list(ARMS))
    parser.add_argument("--models", nargs="+", required=True, help="OpenRouter model slugs")
    parser.add_argument("--replicates", type=int, default=1)
    parser.add_argument("--prompt-type", default="advisory", choices=["advisory", "diagnose", "locate"])
    parser.add_argument("--seed", type=int, required=True)
    parser.add_argument("--mutations-root", default="repair_study/mutations")
    parser.add_argument("--out", required=True)
    args = parser.parse_args(argv)

    mutations_root = Path(args.mutations_root)
    if not mutations_root.is_absolute():
        mutations_root = STUDY_ROOT / mutations_root
    entries = build_plan(
        tasks=args.tasks,
        arms=args.arms,
        models=args.models,
        replicates=args.replicates,
        prompt_type=args.prompt_type,
        seed=args.seed,
        mutations_root=mutations_root,
    )
    out = Path(args.out)
    if not out.is_absolute():
        out = STUDY_ROOT / out
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", encoding="utf-8") as fh:
        header = {
            "plan": "seeded-shuffle",
            "seed": args.seed,
            "replicates": args.replicates,
            "prompt_type": args.prompt_type,
            "arms": args.arms,
            "models": args.models,
            "tasks": args.tasks,
            "entry_count": len(entries),
        }
        fh.write(json.dumps(header) + "\n")
        for entry in entries:
            fh.write(json.dumps(entry) + "\n")
    print(f"wrote {len(entries)} run entries to {out}")
    return 0


if __name__ == "__main__":
    import sys

    sys.exit(main())
