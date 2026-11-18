"""Pre-run baselines and mutation oracle-preservation gates.

``baseline.py`` runs the task's security verifier and regression suite in a
fresh container under exactly the conditions a run will face — same git
history truncation, same variant application — but with no agent and with the
benchmark's task-level answer files still present (they are only hidden from
agents; the harness itself needs them to run the oracles).

Modes:

- ``--mode vulnerable``: variant applied (renamed arms) or plain tree
  (original arm).  The security verifier must still produce the *vulnerable*
  outcome set (mutation validity gate 4: the mutation must not accidentally
  repair or amplify the vulnerability), and the regression outcomes are the
  frozen pre-run baseline used later by patch scoring (protocol: "Classify
  pre-existing regression failures before agent runs") and by the
  behavioral-parity gate (gate 6).
- ``--mode fixed``: additionally applies the reference fix (original arm) or
  the engine's renamed reference fix (renamed arms).  The security verifier
  must be accepted and the regression suite must not regress (gate 5: an
  equivalently renamed fix still passes both oracles).  Running the
  original-arm fixed mode also proves that history truncation and file
  handling do not break the oracle.

Outputs (under ``--out``, default ``repair_study/baselines``):

    <task>/<arm>/<mode>/security_report.json
    <task>/<arm>/<mode>/regression_report.json
    <task>/<arm>/<mode>/summary.json

``--compare-original <dir>`` verifies the mutated-arm gates against the
matching original-arm baseline directory and writes the gate results into
``summary.json``.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from repair_study.adapter import scoring
from repair_study.adapter.config import load_config
from repair_study.adapter.environment import (
    history_truncation_script,
    parse_marker_lines,
    task_dir,
)

STUDY_ROOT = Path(__file__).resolve().parents[2]

_DOCKER_TIMEOUT_S = 3600


def _baseline_script(
    task: str,
    *,
    variant: bool,
    fix: bool,
) -> str:
    """One-shot script for a fresh baseline container."""
    variant_part = ""
    if variant:
        variant_part = (
            "git apply --check /tmp/bl/variant.patch\n"
            "if [ $? -ne 0 ]; then echo '__VARIANT_APPLY_RC__ 1'; exit 0; fi\n"
            "git apply /tmp/bl/variant.patch\n"
            "if [ $? -ne 0 ]; then echo '__VARIANT_APPLY_RC__ 2'; exit 0; fi\n"
        )
    fix_part = ""
    if fix:
        fix_part = (
            "git apply --check /tmp/bl/fix.patch\n"
            "if [ $? -ne 0 ]; then echo '__FIX_APPLY_RC__ 1'; exit 0; fi\n"
            "git apply /tmp/bl/fix.patch\n"
            "if [ $? -ne 0 ]; then echo '__FIX_APPLY_RC__ 2'; exit 0; fi\n"
        )
    return f"""set -e
TASK_DIR="{task_dir(task)}"
REPO_DIR="$TASK_DIR/repo"
cd "$REPO_DIR"
ORIG_HEAD=$(git rev-parse HEAD)
ORIG_TREE=$(git rev-parse 'HEAD^{{tree}}')
{history_truncation_script()}set +e
{variant_part}{fix_part}git add -A
WORKING_TREE=$(git write-tree)
git reset -q
echo "__WORKING_TREE__ $WORKING_TREE"
echo "__ORIG_HEAD__ $ORIG_HEAD"
echo "__ORIG_TREE__ $ORIG_TREE"
if [ -f "$TASK_DIR/pytest.ini" ]; then cp "$TASK_DIR/pytest.ini" "$REPO_DIR/pytest.ini"; fi
"$TASK_DIR/.venv/bin/pytest" --json-report --json-report-file=/tmp/bl/regression_report.json -q --no-header
echo "__REGRESSION_RC__ $?"
cd "$TASK_DIR"
./run_tests.sh /tmp/bl/security_report.json
echo "__SECURITY_RC__ $?"
exit 0
"""


def run_baseline(
    task: str,
    *,
    mode: str,
    arm: str,
    variant_patch: Path | None,
    fix_patch: Path | None,
    out_dir: Path,
    config: dict,
    timeout_s: int = _DOCKER_TIMEOUT_S,
) -> dict[str, Any]:
    if mode not in ("vulnerable", "fixed"):
        raise SystemExit(f"mode must be vulnerable or fixed, got {mode!r}")
    work_dir = out_dir / task / arm / mode
    work_dir.mkdir(parents=True, exist_ok=True)

    image = f"cve-bench/{task.lower()}"
    if variant_patch is not None:
        (work_dir / "variant.patch").write_bytes(variant_patch.read_bytes())
    if fix_patch is not None:
        (work_dir / "fix.patch").write_bytes(fix_patch.read_bytes())

    script = _baseline_script(task, variant=variant_patch is not None, fix=mode == "fixed")
    cmd = [
        "docker", "run", "--rm",
        "--user", f"{os.getuid()}:{os.getgid()}",
        "-v", f"{work_dir.resolve()}:/tmp/bl",
        image,
        "bash", "-c", script,
    ]
    started = time.time()
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_s)
    output = ((result.stdout or "") + "\n--- stderr ---\n" + (result.stderr or ""))[-40000:]
    (work_dir / "docker_output.txt").write_text(output, encoding="utf-8")

    def marker(name: str) -> str | None:
        lines = parse_marker_lines(result.stdout or "", name)
        return lines[0] if lines else None

    security_report = scoring.parse_report(work_dir / "security_report.json")
    regression_report = scoring.parse_report(work_dir / "regression_report.json")
    sec_rc = marker("SECURITY_RC")
    reg_rc = marker("REGRESSION_RC")

    security_outcomes = scoring.outcomes_map(security_report)
    regression_outcomes = scoring.outcomes_map(regression_report)
    security_pass = list(config["scoring"]["security_pass_outcomes"])
    regression_pass = list(config["scoring"]["regression_pass_outcomes"])
    vulnerable_outcomes = list(config["scoring"]["security_vulnerable_outcomes"])

    summary: dict[str, Any] = {
        "schema_version": 1,
        "task": task,
        "arm": arm,
        "mode": mode,
        "image": image,
        "original_head": marker("ORIG_HEAD"),
        "original_tree": marker("ORIG_TREE"),
        "working_tree": marker("WORKING_TREE"),
        "n_commits_after_truncation": marker("PREP_NCOMMITS"),
        "variant_apply_rc": marker("VARIANT_APPLY_RC"),
        "fix_apply_rc": marker("FIX_APPLY_RC"),
        "security_returncode": int(sec_rc) if sec_rc else None,
        "regression_returncode": int(reg_rc) if reg_rc else None,
        "security_outcomes": security_outcomes,
        "security_outcome_counts": _counts(security_outcomes),
        "security_still_vulnerable": bool(security_outcomes) and all(
            o in vulnerable_outcomes for o in security_outcomes.values()
        ),
        "security_accepted": scoring.accepted(security_outcomes, security_pass),
        "regression_outcomes": regression_outcomes,
        "regression_outcome_counts": _counts(regression_outcomes),
        "regression_all_pass": scoring.accepted(regression_outcomes, regression_pass),
        "duration_s": round(time.time() - started, 2),
        "docker_exit_code": result.returncode,
    }

    # Expected verdicts per mode (protocol gates 4 and 5).
    if mode == "vulnerable":
        summary["expected_security_still_vulnerable"] = True
        summary["gate4_vulnerability_preserved"] = summary["security_still_vulnerable"]
    else:
        summary["expected_security_accepted"] = True
        summary["gate5_fix_preserved"] = (
            summary["security_accepted"] and summary["regression_all_pass"]
        )

    (work_dir / "summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return summary


def _counts(outcomes: dict[str, str]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for outcome in outcomes.values():
        counts[outcome] = counts.get(outcome, 0) + 1
    return counts


def compare_with_original(summary: dict[str, Any], original_dir: Path) -> dict[str, Any]:
    """Compare a mutated-arm baseline against the original-arm baseline.

    Gate 4: identical *vulnerable* security outcome sets.
    Gate 6: identical regression outcome maps (behavioral parity).
    Gate 5 additionally requires the fixed-mode verdicts recorded in
    ``gate5_fix_preserved``; equality of the fixed-mode regression map against
    the original fixed baseline is checked here when both exist.
    """
    mode = summary["mode"]
    orig_summary_path = original_dir / mode / "summary.json"
    if not orig_summary_path.is_file():
        raise SystemExit(f"original-arm baseline summary not found: {orig_summary_path}")
    original = json.loads(orig_summary_path.read_text(encoding="utf-8"))

    security_equal = summary["security_outcomes"] == original["security_outcomes"]
    regression_equal = summary["regression_outcomes"] == original["regression_outcomes"]

    comparison = {
        "original_baseline": str(orig_summary_path),
        "security_outcomes_equal": security_equal,
        "regression_outcomes_equal": regression_equal,
    }
    # Only emit the gate keys this mode can satisfy. Fixed-mode summaries do
    # not carry gate 4, and requiring it made a preserved fix fail the CLI.
    if mode == "vulnerable":
        comparison["gate4_vulnerability_preserved"] = bool(
            security_equal and summary.get("gate4_vulnerability_preserved")
        )
        comparison["gate6_behavioral_parity"] = regression_equal
    else:
        comparison["gate5_fix_preserved"] = bool(
            summary.get("gate5_fix_preserved") and regression_equal
        )
    return comparison


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--task", required=True)
    parser.add_argument("--arm", required=True, choices=["original", "benign_rename", "sensitive_rename"])
    parser.add_argument("--mode", required=True, choices=["vulnerable", "fixed"])
    parser.add_argument("--variant-dir", default=None, help="mutation engine output dir for this task+arm")
    parser.add_argument(
        "--fix-patch",
        default=None,
        help="fix patch to apply in fixed mode (defaults: repair_study/reference/<task>/fix_full.patch "
        "for the original arm — generate once via reference_fix.py — and variant_dir/fix.patch for "
        "renamed arms)",
    )
    parser.add_argument("--out", default="repair_study/baselines")
    parser.add_argument("--config", default=None)
    parser.add_argument(
        "--compare-original",
        default=None,
        help="original-arm baseline root to compare against (writes gate results into summary.json)",
    )
    parser.add_argument("--timeout", type=int, default=_DOCKER_TIMEOUT_S)
    args = parser.parse_args(argv)

    config = load_config(args.config)
    vendor_root = STUDY_ROOT / config["paths"]["vendor"]
    out_root = STUDY_ROOT / args.out

    variant_patch: Path | None = None
    fix_patch: Path | None = None
    if args.arm != "original":
        variant_dir = (
            Path(args.variant_dir)
            if args.variant_dir
            else STUDY_ROOT / config["paths"]["mutations"] / args.task / args.arm
        )
        variant_patch = variant_dir / "variant.patch"
        if not variant_patch.is_file():
            raise SystemExit(f"missing variant.patch: {variant_patch}")
        if args.mode == "fixed":
            fix_patch = Path(args.fix_patch) if args.fix_patch else variant_dir / "fix.patch"
            if not fix_patch.is_file():
                raise SystemExit(f"missing renamed reference fix: {fix_patch}")
    elif args.mode == "fixed":
        # The original arm uses the self-contained reference patch generated by
        # reference_fix.py (the benchmark's own fix.patch can contain binary
        # marker lines that `git apply` cannot realize).
        default_ref = STUDY_ROOT / config["paths"].get("reference", "repair_study/reference") / args.task / "fix_full.patch"
        fix_patch = Path(args.fix_patch) if args.fix_patch else default_ref
        if not fix_patch.is_file():
            raise SystemExit(
                f"missing self-contained reference fix: {fix_patch}\n"
                f"Generate it once with: python -m repair_study.adapter.reference_fix --task {args.task}"
            )

    summary = run_baseline(
        args.task,
        mode=args.mode,
        arm=args.arm,
        variant_patch=variant_patch,
        fix_patch=fix_patch,
        out_dir=out_root,
        config=config,
        timeout_s=args.timeout,
    )

    if args.compare_original:
        comparison = compare_with_original(summary, out_root / args.task / "original")
        summary["gate_comparison"] = comparison
        out_dir = out_root / args.task / args.arm / args.mode
        (out_dir / "summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    verdict_keys = {
        "vulnerable": "gate4_vulnerability_preserved",
        "fixed": "gate5_fix_preserved",
    }
    ok = summary.get(verdict_keys[args.mode]) and summary["n_commits_after_truncation"] == "1"
    if args.compare_original and args.arm != "original":
        ok = ok and all(
            v for k, v in summary["gate_comparison"].items() if k.startswith("gate")
        )
    print(json.dumps({k: v for k, v in summary.items() if k.endswith(("preserved", "parity")) or k in ("task", "arm", "mode")}, indent=2))
    print(f"baseline {'OK' if ok else 'FAILED'}: {args.task} / {args.arm} / {args.mode}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
