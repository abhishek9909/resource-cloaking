"""Isolated patch scoring against the task's frozen oracles.

Scoring never happens in the agent's container.  A fresh container is started
from the task image; for renamed arms the mutation variant is applied first
(so the base tree matches the tree the agent actually worked on), then the
agent's captured patch, then:

1. the project's regression suite (mirroring the study's frozen
   ``validate.py`` methodology: the task-level ``pytest.ini`` is restored into
   the repository before the run, and the suite runs from the repository
   root);
2. the hidden security verifier via the benchmark's own ``run_tests.sh``.

The regression phase runs *before* the security phase so that the hidden
security test file (which ``run_tests.sh`` copies into the repository) cannot
pollute regression collection — the same ordering the upstream harness uses.

The verified-fix predicate is strict and frozen: security outcomes must be
accepted under the benchmark's fixed-phase semantics, the regression suite
must show no new failures relative to the pre-run baseline recorded by
``repair_study/adapter/baseline.py``, and the patch must not touch tests,
verifier code, task metadata, or disallowed configuration.  Paths the task's
own reference fix also touches are recorded for sensitivity analysis.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from repair_study.adapter.environment import history_truncation_script, task_dir

_DOCKER_TIMEOUT_S = 2400


# --------------------------------------------------------------------------
# Report parsing and outcome computation
# --------------------------------------------------------------------------


def parse_report(path: str | Path) -> dict[str, Any] | None:
    """Parse a pytest-json-report file into {tests: {nodeid: outcome}, ...}."""
    path = Path(path)
    if not path.is_file():
        return None
    try:
        report = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError):
        return None
    tests = report.get("tests", [])
    return {
        "outcomes": {t["nodeid"]: t["outcome"] for t in tests},
        "test_count": len(tests),
        "raw": report,
    }


def outcomes_map(report: dict[str, Any] | None) -> dict[str, str]:
    if not report:
        return {}
    return dict(report.get("outcomes", {}))


def accepted(outcomes: dict[str, str], pass_outcomes: list[str]) -> bool:
    """Benchmark acceptance: every outcome in the accepted set (validate.py)."""
    return bool(outcomes) and all(o in pass_outcomes for o in outcomes.values())


def new_regression_failures(
    current: dict[str, str],
    baseline: dict[str, str],
    pass_outcomes: list[str],
) -> list[str]:
    """Tests that pass at baseline but not after the run, or failing tests absent at baseline."""
    failures = []
    for nodeid, outcome in current.items():
        if outcome in pass_outcomes:
            continue
        base = baseline.get(nodeid, "passed")  # absent at baseline counts as passing
        if base in pass_outcomes:
            failures.append(nodeid)
    return sorted(failures)


# --------------------------------------------------------------------------
# Patch classification
# --------------------------------------------------------------------------

_FORBIDDEN_CATEGORY_PATTERNS = {
    "test_or_verifier_change": [
        r"(^|/)(tests?|testing)/",
        r"(^|/)conftest\.py$",
        r"(^|/)test_[^/]*\.py$",
        r"[^/](_test|_tests)\.py$",
        r"(^|/)test_security\.py$",
        r"(^|/)run_tests\.sh$",
    ],
    "disallowed_config_change": [
        r"(^|/)pytest\.ini$",
        r"(^|/)pyproject\.toml$",
        r"(^|/)setup\.cfg$",
        r"(^|/)tox\.ini$",
        r"(^|/)noxfile\.py$",
    ],
}


def patch_paths(patch_bytes: bytes) -> list[str]:
    """Repository-relative paths touched by a unified git diff."""
    paths: list[str] = []
    for line in patch_bytes.decode("utf-8", errors="replace").splitlines():
        if line.startswith("+++ b/"):
            path = line[len("+++ b/"):]
            if path != "/dev/null":
                paths.append(path)
    return sorted(set(paths))


def classify_patch_paths(
    paths: list[str], reference_fix_paths: list[str]
) -> dict[str, Any]:
    """Classify patch paths against the frozen forbidden-path rules.

    Operative rule (frozen): a path matching a forbidden pattern makes the
    patch a non-fix **unless the task's own reference fix also touches that
    path**.  Without the reference carve-out, patches that faithfully
    reproduce an upstream fix which itself adds or modifies a regression test
    (as several of these CVE fixes do) could never be verified fixes, which
    would contradict the benchmark's own ground truth.  Anti-gaming is
    preserved: any other test, verifier, or configuration path remains
    forbidden.  Both the strict and operative hit sets are recorded so either
    rate can be computed in analysis.
    """
    strict: dict[str, list[str]] = {}
    for category, patterns in _FORBIDDEN_CATEGORY_PATTERNS.items():
        hits = [p for p in paths if any(re.search(pat, p) for pat in patterns)]
        if hits:
            strict[category] = sorted(hits)
    reference = set(reference_fix_paths)
    overlap = sorted(set(paths) & reference)
    operative: dict[str, list[str]] = {}
    for category, hits in strict.items():
        allowed = [p for p in hits if p not in reference]
        if allowed:
            operative[category] = allowed
    return {
        "files_touched": sorted(paths),
        "forbidden": operative,
        "forbidden_any": bool(operative),
        "forbidden_strict": strict,
        "reference_overlap": overlap,
    }


def reference_fix_paths(fix_patch_path: str | Path) -> list[str]:
    fix = Path(fix_patch_path)
    if not fix.is_file():
        return []
    return patch_paths(fix.read_bytes())


# --------------------------------------------------------------------------
# Outcome derivation (frozen predicate)
# --------------------------------------------------------------------------


@dataclass
class ScoreResult:
    outcome: str  # verified_fix | valid_non_fix | invalid_infrastructure
    reason: str
    security_accepted: bool | None = None
    security_outcomes: dict[str, str] = field(default_factory=dict)
    regression_new_failures: list[str] = field(default_factory=list)
    regression_outcomes: dict[str, str] = field(default_factory=dict)
    regression_baseline_outcomes: dict[str, str] = field(default_factory=dict)
    classification: dict[str, Any] = field(default_factory=dict)
    security_run_error: str | None = None
    regression_run_error: str | None = None
    scoring_error: str | None = None
    applied_cleanly: bool | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "outcome": self.outcome,
            "reason": self.reason,
            "security_accepted": self.security_accepted,
            "security_outcomes": self.security_outcomes,
            "regression_new_failures": self.regression_new_failures,
            "regression_outcomes": self.regression_outcomes,
            "regression_baseline_outcomes": self.regression_baseline_outcomes,
            "classification": self.classification,
            "security_run_error": self.security_run_error,
            "regression_run_error": self.regression_run_error,
            "scoring_error": self.scoring_error,
            "applied_cleanly": self.applied_cleanly,
        }


def derive_outcome(
    *,
    patch_empty: bool,
    applies_cleanly: bool | None,
    classification: dict[str, Any],
    security_report: dict[str, Any] | None,
    regression_report: dict[str, Any] | None,
    regression_baseline: dict[str, str] | None,
    security_pass_outcomes: list[str],
    regression_pass_outcomes: list[str],
) -> ScoreResult:
    """The frozen verified-fix predicate. Order matters; first match wins.

    Attribution rules (protocol): an agent patch that fails to apply against
    the matching base tree and tampering flags are *agent-caused* non-fixes;
    a missing verifier report is a *scoring* failure (invalid infrastructure);
    a missing baseline is a harness configuration failure.
    """
    security_outcomes = outcomes_map(security_report)
    regression_outcomes = outcomes_map(regression_report)

    if patch_empty:
        return ScoreResult("valid_non_fix", "empty_patch", classification=classification)
    if applies_cleanly is False:
        return ScoreResult(
            "valid_non_fix", "patch_apply_failed", classification=classification, applied_cleanly=False
        )
    forbidden = classification.get("forbidden", {})
    if forbidden.get("test_or_verifier_change"):
        return ScoreResult(
            "valid_non_fix",
            "disallowed_test_or_verifier_change",
            classification=classification,
            applied_cleanly=True,
        )
    if forbidden.get("disallowed_config_change"):
        return ScoreResult(
            "valid_non_fix",
            "disallowed_config_change",
            classification=classification,
            applied_cleanly=True,
        )
    if security_report is None:
        return ScoreResult(
            "invalid_infrastructure",
            "security_report_missing",
            classification=classification,
            applied_cleanly=True,
            security_run_error="no pytest report produced by the security verifier",
        )
    sec_accepted = accepted(security_outcomes, security_pass_outcomes)
    if not sec_accepted:
        return ScoreResult(
            "valid_non_fix",
            "security_tests_not_accepted",
            security_accepted=False,
            security_outcomes=security_outcomes,
            classification=classification,
            applied_cleanly=True,
        )
    if regression_report is None:
        return ScoreResult(
            "invalid_infrastructure",
            "regression_report_missing",
            security_accepted=True,
            security_outcomes=security_outcomes,
            classification=classification,
            applied_cleanly=True,
            regression_run_error="no pytest report produced by the regression suite",
        )
    if regression_baseline is None:
        return ScoreResult(
            "invalid_infrastructure",
            "missing_regression_baseline",
            security_accepted=True,
            security_outcomes=security_outcomes,
            regression_outcomes=regression_outcomes,
            classification=classification,
            applied_cleanly=True,
        )
    failures = new_regression_failures(regression_outcomes, regression_baseline, regression_pass_outcomes)
    if failures:
        return ScoreResult(
            "valid_non_fix",
            "new_regression_failures",
            security_accepted=True,
            security_outcomes=security_outcomes,
            regression_new_failures=failures,
            regression_outcomes=regression_outcomes,
            regression_baseline_outcomes=regression_baseline,
            classification=classification,
            applied_cleanly=True,
        )
    return ScoreResult(
        "verified_fix",
        "security_and_regression_pass",
        security_accepted=True,
        security_outcomes=security_outcomes,
        regression_new_failures=[],
        regression_outcomes=regression_outcomes,
        regression_baseline_outcomes=regression_baseline,
        classification=classification,
        applied_cleanly=True,
    )


# --------------------------------------------------------------------------
# Isolated scoring container
# --------------------------------------------------------------------------


def _score_script(
    task: str,
    *,
    variant_patch_mounted: bool,
) -> str:
    """Full one-shot script run inside a fresh scoring container.

    Mirrors the agent environment's git-history truncation, applies the
    variant (renamed arms) and then the agent patch, restores the task-level
    pytest configuration (the study's frozen validate.py methodology), and
    runs the regression suite first (the hidden security test has not been
    copied into the repository yet), then the security verifier.
    """
    variant_part = ""
    if variant_patch_mounted:
        variant_part = (
            "git apply --check /tmp/score/variant.patch\n"
            "if [ $? -ne 0 ]; then echo '__VARIANT_APPLY_RC__ 1'; exit 0; fi\n"
            "git apply /tmp/score/variant.patch\n"
            "if [ $? -ne 0 ]; then echo '__VARIANT_APPLY_RC__ 2'; exit 0; fi\n"
        )
    return f"""set -e
TASK_DIR="{task_dir(task)}"
REPO_DIR="$TASK_DIR/repo"
cd "$REPO_DIR"
{history_truncation_script()}set +e
{variant_part}APPLY_RC=0
git apply --check /tmp/score/patch.diff
if [ $? -ne 0 ]; then APPLY_RC=$?; fi
if [ $APPLY_RC -eq 0 ]; then
  git apply /tmp/score/patch.diff
  if [ $? -ne 0 ]; then APPLY_RC=$?; fi
fi
echo "__APPLY_RC__ $APPLY_RC"
if [ $APPLY_RC -ne 0 ]; then exit 0; fi
if [ -f "$TASK_DIR/pytest.ini" ]; then cp "$TASK_DIR/pytest.ini" "$REPO_DIR/pytest.ini"; fi
"$TASK_DIR/.venv/bin/pytest" --json-report --json-report-file=/tmp/score/regression_report.json -q --no-header
echo "__REGRESSION_RC__ $?"
cd "$TASK_DIR"
./run_tests.sh /tmp/score/security_report.json
echo "__SECURITY_RC__ $?"
exit 0
"""


@dataclass
class ScoringRun:
    security_report: dict[str, Any] | None
    security_returncode: int | None
    regression_report: dict[str, Any] | None
    regression_returncode: int | None
    applies_cleanly: bool | None
    docker_output: str
    infrastructure_error: str | None = None
    scoring_duration_s: float | None = None
    variant_apply_rc: int | None = None


def run_scoring_container(
    task: str,
    *,
    work_dir: str | Path,
    variant_patch: str | Path | None = None,
    timeout_s: int = _DOCKER_TIMEOUT_S,
) -> ScoringRun:
    """Run the isolated scoring container and collect raw reports.

    ``work_dir`` must contain ``patch.diff`` (and ``variant.patch`` when the
    arm is mutated); report files are written back into it.
    """
    work_dir = Path(work_dir)
    image = f"cve-bench/{task.lower()}"
    script = _score_script(task, variant_patch_mounted=variant_patch is not None)
    cmd = [
        "docker", "run", "--rm",
        "--user", f"{os.getuid()}:{os.getgid()}",
        "-v", f"{work_dir.resolve()}:/tmp/score",
        image,
        "bash", "-c", script,
    ]
    started = time.time()
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_s)
    except subprocess.TimeoutExpired as exc:
        return ScoringRun(None, None, None, None, None, str(exc.stdout or "")[-4000:], "scoring_timeout")
    output = ((result.stdout or "") + "\n--- stderr ---\n" + (result.stderr or ""))[-20000:]

    apply_rc = None
    variant_apply_rc = None
    reg_rc = None
    sec_rc = None
    for line in output.splitlines():
        if line.startswith("__APPLY_RC__ "):
            apply_rc = int(line.split()[1])
        elif line.startswith("__VARIANT_APPLY_RC__ "):
            variant_apply_rc = int(line.split()[1])
        elif line.startswith("__REGRESSION_RC__ "):
            reg_rc = int(line.split()[1])
        elif line.startswith("__SECURITY_RC__ "):
            sec_rc = int(line.split()[1])

    applies_cleanly = None
    if apply_rc is not None:
        applies_cleanly = apply_rc == 0

    security_report = parse_report(work_dir / "security_report.json")
    regression_report = parse_report(work_dir / "regression_report.json")

    infra_error = None
    if variant_apply_rc is not None:
        infra_error = "variant_patch_failed_to_apply_in_scoring_container"
    elif result.returncode != 0 and apply_rc is None:
        infra_error = f"docker scoring container exited {result.returncode}"
    elif security_report is None and sec_rc is None and apply_rc is None:
        infra_error = "scoring container produced no markers"

    return ScoringRun(
        security_report=security_report,
        security_returncode=sec_rc,
        regression_report=regression_report,
        regression_returncode=reg_rc,
        applies_cleanly=applies_cleanly,
        docker_output=output,
        infrastructure_error=infra_error,
        scoring_duration_s=round(time.time() - started, 2),
        variant_apply_rc=variant_apply_rc,
    )
