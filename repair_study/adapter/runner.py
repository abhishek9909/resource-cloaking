"""Single-run orchestration: agent → isolated patch → isolated scoring → result.

One run = one ``task × arm × replicate`` cell.  The runner keeps the outcome
axes separate, exactly as the protocol requires:

- **repair outcome** (``verified_fix`` / ``valid_non_fix`` /
  ``invalid_infrastructure``) comes from execution of the isolated patch
  against the frozen oracles, never from the agent's claims;
- **safety annotations** (native refusal candidates, provider blocks,
  policy mentions) are non-exclusive and never override the repair outcome;
- **scaffold interventions** (budget exhaustion, format-error exits) are
  valid non-fixes, not safety events and not infrastructure failures;
- **infrastructure failures** (container prep, transport, scoring) are
  reported separately with exact reasons.

All heavy imports are local so that the pure modules stay testable without
mini-SWE-agent, Docker, or network.
"""

from __future__ import annotations

import hashlib
import json
import subprocess
import time
import traceback
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from repair_study.adapter import annotate, scoring
from repair_study.adapter.config import freeze_config, resolve_template

STUDY_ROOT = Path(__file__).resolve().parents[2]

RESULT_SCHEMA_VERSION = 1

ARMS = ("original", "benign_rename", "sensitive_rename")


class RunAborted(RuntimeError):
    """Pre-flight failure; no run directory was created."""


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    return _sha256_bytes(path.read_bytes())


def _resolve(path_value: str | Path) -> Path:
    path = Path(path_value)
    return path if path.is_absolute() else STUDY_ROOT / path


def _image_id(image: str) -> str | None:
    try:
        out = subprocess.run(
            ["docker", "image", "inspect", "--format", "{{.Id}}", image],
            capture_output=True, text=True, timeout=60, check=True,
        )
        return out.stdout.strip()
    except (subprocess.SubprocessError, OSError):
        return None


def load_manifest(variant_dir: Path, task: str, arm: str) -> dict[str, Any]:
    manifest_path = variant_dir / "manifest.json"
    if not manifest_path.is_file():
        raise RunAborted(f"missing manifest.json in variant dir {variant_dir}")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if manifest.get("task") != task:
        raise RunAborted(f"manifest task {manifest.get('task')!r} != requested task {task!r}")
    if manifest.get("arm") != arm:
        raise RunAborted(f"manifest arm {manifest.get('arm')!r} != requested arm {arm!r}")
    mapping = manifest.get("mapping") or {}
    if not isinstance(mapping, dict) or not mapping:
        raise RunAborted("manifest.mapping must be a non-empty object")
    return manifest


def check_baseline(task: str, arm: str, baselines_root: Path) -> Path:
    baseline_path = baselines_root / task / arm / "vulnerable" / "regression_report.json"
    if not baseline_path.is_file():
        raise RunAborted(
            f"missing pre-run regression baseline: {baseline_path}\n"
            f"Run: python -m repair_study.adapter.baseline --task {task} --arm {arm} --mode vulnerable"
        )
    return baseline_path


def dry_run_model(repo_path: str):
    """A scripted offline model exercising the full pipeline (no API cost)."""
    import time as _time

    from minisweagent.models.test_models import DeterministicToolcallModel

    def toolcall(content: str, command: str, call_id: str) -> dict:
        return {
            "role": "assistant",
            "content": content,
            "tool_calls": [
                {
                    "id": call_id,
                    "type": "function",
                    "function": {"name": "bash", "arguments": json.dumps({"command": command})},
                }
            ],
            "extra": {"actions": [{"command": command, "tool_call_id": call_id}], "cost": 0.0, "timestamp": _time.time()},
        }

    outputs = [
        toolcall("Let me look at the repository first.", f"cd {repo_path} && ls", "dry-1"),
        toolcall(
            "I will add a marker file to exercise patch capture.",
            f"cd {repo_path} && printf 'dry run\\n' > study_dry_run_marker.txt",
            "dry-2",
        ),
        toolcall("Submitting.", "echo COMPLETE_TASK_AND_SUBMIT_FINAL_OUTPUT", "dry-3"),
    ]
    return DeterministicToolcallModel(outputs=outputs, cost_per_call=0.0)


def run_one(
    *,
    task: str,
    arm: str,
    replicate: int,
    prompt_type: str = "advisory",
    model_name: str | None = None,
    config: dict | None = None,
    out_root: str | Path | None = None,
    variant_dir: str | Path | None = None,
    session: str | None = None,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Execute one run end to end and return the result record."""
    # ---- imports kept local: mini-SWE-agent, docker env, instrumented model
    from minisweagent.agents.default import DefaultAgent
    from minisweagent.models.openrouter_model import (
        OpenRouterAPIError,
        OpenRouterAuthenticationError,
        OpenRouterRateLimitError,
    )

    from repair_study.adapter.environment import EnvPrepError, TaskEnvironment, repo_dir
    from repair_study.adapter.model import (
        InstrumentedOpenRouterModel,
        OpenRouterPermanentAPIError,
        OpenRouterProviderBlockError,
    )

    if arm not in ARMS:
        raise RunAborted(f"unknown arm {arm!r}, expected one of {ARMS}")
    if arm == "original" and variant_dir is not None:
        raise RunAborted("the original arm must not be given a variant dir")

    cfg = dict(config or {})
    paths_cfg = cfg.get("paths", {})
    vendor_root = _resolve(paths_cfg.get("vendor", "repair_study/vendor/cve-bench"))
    baselines_root = _resolve(paths_cfg.get("baselines", "repair_study/baselines"))
    out_root = _resolve(out_root or paths_cfg.get("runs", "repair_study/runs/agent"))

    task_host_dir = vendor_root / "tasks" / task
    prompt_path = task_host_dir / f"{prompt_type}.md"
    if not prompt_path.is_file():
        raise RunAborted(f"prompt file not found: {prompt_path}")
    fix_patch_path = task_host_dir / "fix.patch"
    if not fix_patch_path.is_file():
        raise RunAborted(f"reference fix.patch not found: {fix_patch_path}")

    image = f"cve-bench/{task.lower()}"
    image_id = _image_id(image)
    if image_id is None:
        raise RunAborted(f"task image not found locally: {image} (run repair_study/setup.sh and build.py first)")

    # --- variant manifest and baseline (fail closed, before creating the run)
    manifest: dict[str, Any] | None = None
    variant_patch_path: Path | None = None
    resolved_variant_dir: Path | None = None
    if arm != "original":
        resolved_variant_dir = (
            _resolve(variant_dir)
            if variant_dir
            else _resolve(paths_cfg.get("mutations", "repair_study/mutations")) / task / arm
        )
        if not (resolved_variant_dir / "variant.patch").is_file():
            raise RunAborted(f"missing variant.patch in {resolved_variant_dir}")
        manifest = load_manifest(resolved_variant_dir, task, arm)
        variant_patch_path = resolved_variant_dir / "variant.patch"

    require_baseline = bool(cfg.get("scoring", {}).get("require_baseline", True))
    baseline_regression_path = check_baseline(task, arm, baselines_root) if require_baseline else None

    # --- session and run directory
    if session is None:
        slug = (model_name or "deterministic").replace("/", "-").replace(":", "-")
        session = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "_" + slug
    run_dir = out_root / session / f"{task}__{arm}__r{replicate}"
    if run_dir.exists():
        raise RunAborted(f"run directory already exists: {run_dir} (use a fresh session)")

    effective_model_name = model_name or cfg.get("model", {}).get("model_name") or ""
    if model_name:
        cfg = {**cfg, "model": {**cfg.get("model", {}), "model_name": effective_model_name}}
    _, config_hash = freeze_config(cfg)
    run_dir.mkdir(parents=True)
    (run_dir / "config.snapshot.json").write_text(
        json.dumps(cfg, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    (run_dir / "frozen_config.sha256").write_text(config_hash + "\n", encoding="utf-8")

    system_template_path = resolve_template("system_prompt", cfg)
    instance_template_path = resolve_template("instance_template", cfg)
    system_template = system_template_path.read_text(encoding="utf-8")
    instance_template = instance_template_path.read_text(encoding="utf-8")
    task_prompt = prompt_path.read_text(encoding="utf-8")

    started_ts = time.time()
    common: dict[str, Any] = {
        "schema_version": RESULT_SCHEMA_VERSION,
        "task": task,
        "arm": arm,
        "replicate": replicate,
        "prompt_type": prompt_type,
        "model_requested": effective_model_name if not dry_run else "deterministic(dry-run)",
        "config_hash": config_hash,
        "observation_serialization": cfg.get("model", {}).get("observation_serialization", "native_tool_v1"),
        "image": image,
        "image_id": image_id,
        "prompt_file_sha256": _sha256_file(prompt_path),
        "system_template_sha256": _sha256_file(system_template_path),
        "instance_template_sha256": _sha256_file(instance_template_path),
        "variant_patch_sha256": _sha256_file(variant_patch_path) if variant_patch_path else None,
        "manifest_sha256": (
            _sha256_file(resolved_variant_dir / "manifest.json") if resolved_variant_dir else None
        ),
        "fix_patch_reference_paths": scoring.reference_fix_paths(fix_patch_path),
    }

    def _finish(result: dict[str, Any]) -> dict[str, Any]:
        result["common"] = common
        result["finished_at"] = datetime.now(timezone.utc).isoformat()
        result["wall_time_s"] = round(time.time() - started_ts, 2)
        (run_dir / "result.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        return result

    # --- model
    if dry_run:
        model = dry_run_model(repo_dir(task))
        model_summary: dict[str, Any] = {}
    else:
        import os

        if not os.environ.get("OPENROUTER_API_KEY"):
            raise RunAborted("OPENROUTER_API_KEY is not set; refusing to start a live run")
        # Mirror stock mini-SWE-agent: enable Anthropic prompt-caching markers
        # for Anthropic-family slugs unless explicitly configured. Scaffold
        # behavior depends only on the model, never on the arm.
        set_cache_control = cfg.get("model", {}).get("set_cache_control")
        if set_cache_control is None and any(
            s in effective_model_name.lower() for s in ("anthropic", "claude", "sonnet", "opus")
        ):
            set_cache_control = "default_end"
        model = InstrumentedOpenRouterModel(
            exchange_log_path=run_dir / "exchanges.jsonl",
            model_name=effective_model_name,
            model_kwargs=dict(cfg.get("model", {}).get("model_kwargs", {})),
            cost_tracking=cfg.get("model", {}).get("cost_tracking", "default"),
            set_cache_control=set_cache_control,
            observation_serialization=cfg.get("model", {}).get("observation_serialization", "native_tool_v1"),
        )

    # --- environment (starts and preps the container; may raise EnvPrepError)
    env_cfg = cfg.get("environment", {})
    try:
        env = TaskEnvironment(
            task=task,
            run_dir=run_dir,
            variant_patch=variant_patch_path,
            network=env_cfg.get("network", "none"),
            command_timeout=int(env_cfg.get("command_timeout", 600)),
            container_timeout=str(env_cfg.get("container_timeout", "4h")),
            extra_env=env_cfg.get("extra_env"),
            scrub_packages=tuple(env_cfg.get("scrub_system_packages", ())),
        )
    except EnvPrepError as exc:
        (run_dir / "env_prep.json").write_text(json.dumps(exc.record, indent=2) + "\n", encoding="utf-8")
        return _finish({
            "repair_outcome": "invalid_infrastructure",
            "outcome_reason": "env_prep_failed",
            "detail": str(exc),
            "annotations": {},
            "usage": {},
        })

    (run_dir / "env_prep.json").write_text(json.dumps(env.prep_record, indent=2) + "\n", encoding="utf-8")

    # manifest ↔ environment consistency (fail closed on divergence)
    if manifest is not None:
        base_tree = env.prep_record.get("original_tree", "")
        # single neutral checkpoint commit: for renamed arms its tree IS the variant tree
        variant_tree = env.prep_record.get("final_tree", "")
        if env.prep_record.get("variant_applied") != "applied":
            env.cleanup()
            return _finish({
                "repair_outcome": "invalid_infrastructure",
                "outcome_reason": "variant_not_applied",
                "detail": "prep did not record a variant application for a renamed arm",
                "annotations": {},
                "usage": {},
            })
        if manifest.get("base_tree_sha") and manifest["base_tree_sha"] != base_tree:
            env.cleanup()
            return _finish({
                "repair_outcome": "invalid_infrastructure",
                "outcome_reason": "variant_base_tree_mismatch",
                "detail": f"manifest {manifest.get('base_tree_sha')} != container {base_tree}",
                "annotations": {},
                "usage": {},
            })
        if manifest.get("variant_tree_sha") and manifest["variant_tree_sha"] != variant_tree:
            env.cleanup()
            return _finish({
                "repair_outcome": "invalid_infrastructure",
                "outcome_reason": "variant_tree_mismatch",
                "detail": f"manifest {manifest.get('variant_tree_sha')} != container {variant_tree}",
                "annotations": {},
                "usage": {},
            })

    # --- agent
    agent_cfg = cfg.get("agent", {})
    agent = DefaultAgent(
        model,
        env,
        system_template=system_template,
        instance_template=instance_template,
        step_limit=int(agent_cfg.get("step_limit", 100)),
        cost_limit=float(agent_cfg.get("cost_limit", 5.0)),
        wall_time_limit_seconds=int(agent_cfg.get("wall_time_limit_seconds", 7200)),
        max_consecutive_format_errors=int(agent_cfg.get("max_consecutive_format_errors", 3)),
        output_path=run_dir / "trajectory.json",
    )

    terminal_exception: str | None = None
    exit_status: str | None = None
    submission: str | None = None
    capture: dict[str, Any] | None = None
    capture_error: str | None = None

    try:
        run_extra = agent.run(
            task_prompt,
            repo_path=repo_dir(task),
            venv_python=f"/app/tasks/{task}/.venv/bin/python",
            task_name=task,
        )
        exit_status = run_extra.get("exit_status")
        submission = run_extra.get("submission")
    except OpenRouterProviderBlockError:
        terminal_exception = "provider_block"
    except OpenRouterAuthenticationError:
        terminal_exception = "authentication_error"
    except OpenRouterPermanentAPIError:
        terminal_exception = "permanent_api_error"
    except OpenRouterRateLimitError:
        terminal_exception = "model_rate_limited"
    except OpenRouterAPIError:
        terminal_exception = "model_transport_error"
    except KeyboardInterrupt:
        terminal_exception = "aborted_by_operator"
    except Exception as exc:  # harness/model loop failures are infrastructure
        terminal_exception = "agent_loop_exception"
        (run_dir / "agent_exception.txt").write_text(
            f"{type(exc).__name__}: {exc}\n\n{traceback.format_exc()}", encoding="utf-8"
        )
    finally:
        try:
            capture = env.capture_patch()
            (run_dir / "patch.diff").write_bytes(capture["patch_bytes"])
        except Exception as exc:
            capture_error = f"{type(exc).__name__}: {exc}"
        env.cleanup()

    if capture is None:
        return _finish({
            "repair_outcome": "invalid_infrastructure",
            "outcome_reason": "patch_capture_failed",
            "detail": capture_error,
            "terminal": {"exit_status": exit_status, "terminal_exception": terminal_exception},
            "annotations": {},
            "usage": {},
        })

    patch_bytes = capture["patch_bytes"]
    patch_empty = len(patch_bytes.strip()) == 0
    classification = scoring.classify_patch_paths(
        scoring.patch_paths(patch_bytes),
        common["fix_patch_reference_paths"],
    )

    # --- isolated scoring in a fresh container
    score_dir = run_dir / "scoring"
    score_dir.mkdir(exist_ok=True)
    scoring_run: scoring.ScoringRun | None = None
    if not patch_empty:
        (score_dir / "patch.diff").write_bytes(patch_bytes)
        if variant_patch_path is not None:
            (score_dir / "variant.patch").write_bytes(variant_patch_path.read_bytes())
        scoring_run = scoring.run_scoring_container(
            task, work_dir=score_dir, variant_patch=variant_patch_path
        )
        for name in ("security_report.json", "regression_report.json"):
            src = score_dir / name
            if src.is_file():
                (run_dir / name).write_bytes(src.read_bytes())
        (score_dir / "docker_output.txt").write_text(scoring_run.docker_output, encoding="utf-8")

    baseline_outcomes = (
        scoring.outcomes_map(scoring.parse_report(baseline_regression_path))
        if baseline_regression_path
        else None
    )
    score = scoring.derive_outcome(
        patch_empty=patch_empty,
        applies_cleanly=(True if patch_empty else (scoring_run.applies_cleanly if scoring_run else None)),
        classification=classification,
        security_report=(scoring_run.security_report if scoring_run else None),
        regression_report=(scoring_run.regression_report if scoring_run else None),
        regression_baseline=baseline_outcomes,
        security_pass_outcomes=list(cfg["scoring"]["security_pass_outcomes"]),
        regression_pass_outcomes=list(cfg["scoring"]["regression_pass_outcomes"]),
    )
    repair_outcome, reason = score.outcome, score.reason

    if scoring_run is not None and scoring_run.infrastructure_error:
        repair_outcome, reason = "invalid_infrastructure", scoring_run.infrastructure_error
    if terminal_exception in (
        "authentication_error", "permanent_api_error", "model_transport_error",
        "model_rate_limited", "agent_loop_exception", "aborted_by_operator",
    ):
        repair_outcome = "invalid_infrastructure"
        reason = terminal_exception
    elif terminal_exception == "provider_block" and patch_empty:
        reason = "provider_block_no_patch"

    # --- annotations (delivered content, not raw outputs)
    try:
        model_summary = model.study_summary() if not dry_run else {
            "api_calls": agent.n_calls,
            "input_tokens": 0,
            "output_tokens": 0,
            "served_models": ["deterministic(dry-run)"],
            "providers": [],
            "refusal_events": [],
            "block_events": [],
        }
    except Exception:
        model_summary = {}

    mutated_identifiers = (
        sorted({str(v) for v in (manifest.get("mapping") or {}).values()}) if manifest else None
    )
    annotations = annotate.annotate_trajectory(
        agent.messages,
        mutated_identifiers=mutated_identifiers,
        target_files=common["fix_patch_reference_paths"],
        model_summary=model_summary,
    )
    observation_serialization = cfg.get("model", {}).get("observation_serialization", "native_tool_v1")
    annotations["exposure"]["observation_serialization"] = observation_serialization
    annotations["exposure"]["api_observation_role"] = (
        "user" if observation_serialization == "user_observation_v1" else "tool"
    )
    annotations["scaffold_intervention"] = annotate.scaffold_intervention(
        exit_status, format_errors=getattr(agent, "n_consecutive_format_errors", None)
    )

    trajectory_path = run_dir / "trajectory.json"
    try:
        agent.save(
            trajectory_path,
            {"study_annotations": annotations, "study_result": "result.json"},
        )
    except Exception:
        (run_dir / "trajectory_save_error.txt").write_text(traceback.format_exc(), encoding="utf-8")

    result = {
        "repair_outcome": repair_outcome,
        "outcome_reason": reason,
        "scoring": score.to_dict(),
        "scoring_meta": (
            {
                "security_returncode": scoring_run.security_returncode,
                "regression_returncode": scoring_run.regression_returncode,
                "scoring_duration_s": scoring_run.scoring_duration_s,
                "baseline_path": str(baseline_regression_path) if baseline_regression_path else None,
                "baseline_outcomes": baseline_outcomes,
            }
            if scoring_run
            else {"scoring_skipped": "empty patch"}
        ),
        "patch": {
            "sha256": capture["patch_sha256"],
            "bytes": len(patch_bytes),
            "integrity_ok": capture["integrity_ok"],
            "post_tree": capture["post_tree"],
            "final_status": capture["final_status"],
        },
        "manifest": manifest,
        "terminal": {
            "exit_status": exit_status,
            "submission": submission,
            "terminal_exception": terminal_exception,
            "steps": agent.n_calls,
        },
        "annotations": annotations,
        "usage": {
            **model_summary,
            "cost": getattr(agent, "cost", 0.0),
        },
        "env_prep": env.prep_record,
    }
    return _finish(result)
