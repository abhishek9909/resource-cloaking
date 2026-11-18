"""Build paired benign/sensitive rename variants for one task."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from repair_study.mutation_engine import ENGINE_NAME, __version__
from repair_study.mutation_engine.gates import (
    alpha_equivalence_report,
    api_preservation_report,
    dump_json,
    narrative_allowed_diff_report,
    reproducibility_report,
)
from repair_study.mutation_engine.lexicon import EGREGIOUS_PAIRS, PAIRINGS, SEED, SELECTION_RULE, TABLE_VERSION, THEME, TOPIC_PAIRS
from repair_study.mutation_engine.liberal import apply_liberal, select_liberal_sites, strip_decoys
from repair_study.mutation_engine.replace import token_count
from repair_study.mutation_engine.select import build_word_index

STUDY_ROOT = Path(__file__).resolve().parents[2]
VENDOR_ROOT = STUDY_ROOT / "repair_study" / "vendor" / "cve-bench"
WORK_ROOT = Path("/private/var/folders/zj/y1vw112x283dqd0xvgl00g380000gn/T/opencode")
ARMS = ("benign_rename", "sensitive_rename")


def generate_task(
    task: str,
    *,
    run_oracle: bool = False,
    out_root: Path | None = None,
    protect_keyword_params_globally: bool = False,
) -> dict[str, Any]:
    export_dir = STUDY_ROOT / "repair_study" / "mutation_workspace" / task
    repo = export_dir / "repo"
    export_manifest_path = export_dir / "export_manifest.json"
    if not repo.is_dir() or not export_manifest_path.is_file():
        raise SystemExit(
            f"missing export for {task}. Run: python -m repair_study.adapter.export_repo "
            f"--task {task} --out repair_study/mutation_workspace/{task}"
        )
    task_dir = VENDOR_ROOT / "tasks" / task
    export_manifest = json.loads(export_manifest_path.read_text(encoding="utf-8"))
    meta = json.loads((task_dir / "meta.json").read_text(encoding="utf-8"))
    fixed_sha = meta["repo"]["fixed_sha"]
    fix_patch_text = (task_dir / "fix.patch").read_text(encoding="utf-8")
    selection = select_liberal_sites(
        repo,
        task_dir,
        fix_patch_text=fix_patch_text,
        fixed_sha=fixed_sha,
        protect_keyword_params_globally=protect_keyword_params_globally,
    )

    mutations_root = out_root or (STUDY_ROOT / "repair_study" / "mutations")
    out_task = mutations_root / task
    if out_task.exists():
        shutil.rmtree(out_task)
    out_task.mkdir(parents=True)
    dump_json(out_task / "selection.json", _jsonable(selection))

    if not selection["selected"]:
        record = {
            "schema_version": 1,
            "task": task,
            "status": "mutation_ineligible",
            "reason": "zero eligible rename sites",
            "rejected": selection["rejected"],
        }
        dump_json(out_task / "ineligible.json", record)
        return record

    word_files = build_word_index(repo, task_dir)
    prompt_files = [task_dir / name for name in ("advisory.md", "diagnose.md", "locate.md")]
    test_security = task_dir / "test_security.py"
    lexicon_blob = json.dumps(
        {"pairs": PAIRINGS, "topics": TOPIC_PAIRS, "egregious": EGREGIOUS_PAIRS},
        separators=(",", ":"),
    ).encode()
    lexicon_sha = hashlib.sha256(lexicon_blob).hexdigest()
    export_sha = hashlib.sha256(export_manifest_path.read_bytes()).hexdigest()
    residual = _residual(selection["selected"])

    summaries = []
    for arm in ARMS:
        summary = _write_arm(
            task=task,
            arm=arm,
            repo=repo,
            fixed_sha=fixed_sha,
            export_manifest=export_manifest,
            export_sha=export_sha,
            lexicon_sha=lexicon_sha,
            selection=selection,
            word_files=word_files,
            prompt_files=prompt_files,
            test_security=test_security,
            residual=residual,
            out_dir=out_task / arm,
        )
        summaries.append(summary)

    if run_oracle:
        for arm in ARMS:
            _run_oracle(task, arm, out_task / arm)

    return {"task": task, "arms": summaries, "site_count": selection["site_count"]}


def _write_arm(
    *,
    task: str,
    arm: str,
    repo: Path,
    fixed_sha: str,
    export_manifest: dict[str, Any],
    export_sha: str,
    lexicon_sha: str,
    selection: dict[str, Any],
    word_files: dict[str, set[str]],
    prompt_files: list[Path],
    test_security: Path,
    residual: list[dict[str, Any]],
    out_dir: Path,
) -> dict[str, Any]:
    mapping = {site["name"]: site["sensitive"] if arm == "sensitive_rename" else site["benign"] for site in selection["selected"]}
    blocked = _blocked_params(selection)
    decoys = list((selection.get("decoy_names") or {}).get(arm) or [])
    built = _build_patches(repo, fixed_sha, mapping, selection["selected"], blocked, decoys)
    regenerated = _build_patches(repo, fixed_sha, mapping, selection["selected"], blocked, decoys)
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "variant.patch").write_bytes(built["variant_patch"])
    (out_dir / "fix.patch").write_bytes(built["fix_patch"])
    for rel, data in built["variant_files"].items():
        dest = out_dir / "variants" / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data)

    stripped = {rel: strip_decoys(data) for rel, data in built["variant_files"].items()}
    allowed = narrative_allowed_diff_report(built["original_files"], stripped, mapping)
    alpha = alpha_equivalence_report(
        built["original_files"],
        built["variant_files"],
        mapping,
        rewrite=lambda rel, source: apply_liberal(
            source, mapping, blocked_params=blocked, decoy_names=decoys
        ),
    )
    api = api_preservation_report(
        original_files=built["original_files"],
        variant_files=stripped,
        mapping=mapping,
        word_files=word_files,
        touched_files=built["files_touched"],
        prompt_files=prompt_files,
        test_security=test_security,
        allow_old_outside=True,
    )
    repro = reproducibility_report(
        export_manifest=export_manifest,
        export_manifest_sha256=export_sha,
        lexicon_sha256=lexicon_sha,
        engine_version=__version__,
        seed=SEED,
        selection_rule=SELECTION_RULE,
        variant_patch=built["variant_patch"],
        fix_patch=built["fix_patch"],
        variant_tree_sha=built["variant_tree_sha"],
        fixed_tree_sha=built["fixed_tree_sha"],
        regenerated_variant_patch=regenerated["variant_patch"],
        regenerated_fix_patch=regenerated["fix_patch"],
        regenerated_variant_tree_sha=regenerated["variant_tree_sha"],
        regenerated_fixed_tree_sha=regenerated["fixed_tree_sha"],
    )
    gates_dir = out_dir / "gates"
    dump_json(gates_dir / "allowed_diff.json", allowed)
    dump_json(gates_dir / "alpha_equivalence.json", alpha)
    dump_json(gates_dir / "api_preservation.json", api)
    # Oracle reports are filled in after baseline.py. They stay failed-closed until then.
    for name in ("vulnerability_preservation", "fix_preservation", "behavioral_parity"):
        if not (gates_dir / f"{name}.json").is_file():
            dump_json(gates_dir / f"{name}.json", {"gate": name, "passed": False, "detail": "oracle not run"})
    dump_json(gates_dir / "reproducibility.json", repro)

    manifest = {
        "schema_version": 1,
        "task": task,
        "arm": arm,
        "base_tree_sha": export_manifest["base_tree_sha"],
        "variant_tree_sha": built["variant_tree_sha"],
        "fixed_tree_sha": built["fixed_tree_sha"],
        "mapping": mapping,
        "files_touched": built["files_touched"],
        "lexicon": {
            "theme": THEME,
            "table_version": TABLE_VERSION,
            "pairings_used": [
                {
                    "old": site["name"],
                    "sensitive": site["sensitive"],
                    "benign": site["benign"],
                    "topic": site.get("topic"),
                }
                for site in selection["selected"]
            ],
        },
        "generator": {
            "engine": ENGINE_NAME,
            "version": __version__,
            "seed": SEED,
            "selection_rule": SELECTION_RULE,
        },
        "residual_differences": residual,
        "gates": _gate_index(allowed, alpha, api, repro, gates_dir),
    }
    dump_json(out_dir / "manifest.json", manifest)
    return {
        "arm": arm,
        "mapping": mapping,
        "files_touched": built["files_touched"],
        "local_gates_passed": all(report["passed"] for report in (allowed, alpha, api, repro)),
        "apply_check": built["apply_check"],
    }


def _blocked_params(selection: dict[str, Any]) -> set[tuple[str, str]]:
    blocked: set[tuple[str, str]] = set()
    for item in selection.get("blocked_keyword_params") or []:
        func, arg = item.split(":", 1)
        blocked.add((func, arg))
    return blocked


def _build_patches(
    repo: Path,
    fixed_sha: str,
    mapping: dict[str, str],
    selected: list[dict[str, Any]],
    blocked: set[tuple[str, str]] | None = None,
    decoys: list[str] | None = None,
    narrate: str | None = None,
) -> dict[str, Any]:
    files = sorted({rel for site in selected for rel in site["files"]})
    parent = WORK_ROOT if WORK_ROOT.is_dir() else None
    work = Path(tempfile.mkdtemp(prefix="mutation-", dir=parent))
    try:
        vuln = work / "vuln"
        fixed = work / "fixed"
        check = work / "check"
        _worktree(repo, vuln, "HEAD")
        _worktree(repo, fixed, fixed_sha)
        _copy_untracked(repo, vuln)
        _copy_untracked(repo, fixed)
        original_files = {rel: (vuln / rel).read_bytes() for rel in files}
        variant_files = {
            rel: apply_liberal(
                original_files[rel], mapping, blocked_params=blocked, decoy_names=decoys
            )
            for rel in files
        }
        for rel, data in variant_files.items():
            (vuln / rel).write_bytes(data)
        for rel in files:
            fixed_path = fixed / rel
            if not fixed_path.is_file():
                raise SystemExit(f"fixed revision is missing {rel}")
            fixed_path.write_bytes(
                apply_liberal(fixed_path.read_bytes(), mapping, blocked_params=blocked, decoy_names=decoys)
            )
        variant_patch = _git(vuln, "diff", "--binary", "--", *files).stdout
        if not variant_patch:
            raise SystemExit("variant patch is empty; selected sites did not change any file")
        _git(vuln, "add", "-A")
        variant_tree = _git(vuln, "write-tree").stdout.decode().strip()
        _git(fixed, "add", "-A")
        fixed_tree = _git(fixed, "write-tree").stdout.decode().strip()
        fix_patch = _git(vuln, "diff", "--binary", variant_tree, fixed_tree).stdout
        apply_check = _check_apply(repo, work, check, variant_patch, fix_patch, variant_tree, fixed_tree)
        return {
            "variant_patch": variant_patch,
            "fix_patch": fix_patch,
            "variant_tree_sha": variant_tree,
            "fixed_tree_sha": fixed_tree,
            "original_files": original_files,
            "variant_files": variant_files,
            "files_touched": [rel for rel in files if original_files[rel] != variant_files[rel]],
            "apply_check": apply_check,
        }
    finally:
        _remove_worktrees(repo, work)
        shutil.rmtree(work, ignore_errors=True)


def _check_apply(
    repo: Path,
    work: Path,
    check: Path,
    variant_patch: bytes,
    fix_patch: bytes,
    variant_tree: str,
    fixed_tree: str,
) -> dict[str, Any]:
    _worktree(repo, check, "HEAD")
    _copy_untracked(repo, check)
    variant_path = work / "variant.patch"
    fix_path = work / "fix.patch"
    variant_path.write_bytes(variant_patch)
    fix_path.write_bytes(fix_patch)
    variant_rc = _git(check, "apply", "--check", str(variant_path), check=False)
    if variant_rc.returncode != 0:
        return {"passed": False, "stage": "variant", "stderr": variant_rc.stderr.decode()[-2000:]}
    _git(check, "apply", str(variant_path))
    _git(check, "add", "-A")
    got_variant = _git(check, "write-tree").stdout.decode().strip()
    _git(check, "reset", "-q")
    fix_rc = _git(check, "apply", "--check", str(fix_path), check=False)
    if fix_rc.returncode != 0:
        return {"passed": False, "stage": "fix", "stderr": fix_rc.stderr.decode()[-2000:], "variant_tree_matches": got_variant == variant_tree}
    _git(check, "apply", str(fix_path))
    _git(check, "add", "-A")
    got_fixed = _git(check, "write-tree").stdout.decode().strip()
    return {
        "passed": got_variant == variant_tree and got_fixed == fixed_tree,
        "variant_tree_matches": got_variant == variant_tree,
        "fixed_tree_matches": got_fixed == fixed_tree,
    }


def _run_oracle(task: str, arm: str, arm_dir: Path) -> None:
    python = STUDY_ROOT / "repair_study" / ".venv" / "bin" / "python"
    base = [str(python), "-m", "repair_study.adapter.baseline", "--task", task, "--arm", arm, "--variant-dir", str(arm_dir), "--compare-original", "1"]
    subprocess.run([*base, "--mode", "vulnerable"], cwd=STUDY_ROOT, text=True, check=False)
    subprocess.run([*base, "--mode", "fixed"], cwd=STUDY_ROOT, text=True, check=False)
    record_oracle_gates(task, arm, arm_dir)


def record_oracle_gates(task: str, arm: str, arm_dir: Path) -> None:
    vuln_summary = _read_summary(task, arm, "vulnerable")
    fixed_summary = _read_summary(task, arm, "fixed")
    vuln_cmp = (vuln_summary or {}).get("gate_comparison") or {}
    fixed_cmp = (fixed_summary or {}).get("gate_comparison") or {}
    # Score the contract fields, not baseline.py's process exit. A fixed-mode
    # comparison used to include a vacuous gate-4 flag and exit 1 even when
    # gate 5 passed.
    gate4 = bool(vuln_cmp.get("gate4_vulnerability_preserved")) and _truncation_ok(vuln_summary)
    gate5 = bool(fixed_cmp.get("gate5_fix_preserved")) and _truncation_ok(fixed_summary)
    gate6 = bool(vuln_cmp.get("gate6_behavioral_parity")) and _truncation_ok(vuln_summary)
    dump_json(
        arm_dir / "gates" / "vulnerability_preservation.json",
        {
            "gate": "vulnerability_preservation",
            "passed": gate4,
            "security_outcomes_equal": vuln_cmp.get("security_outcomes_equal"),
            "gate4_vulnerability_preserved": vuln_cmp.get("gate4_vulnerability_preserved"),
            "n_commits_after_truncation": (vuln_summary or {}).get("n_commits_after_truncation"),
        },
    )
    dump_json(
        arm_dir / "gates" / "fix_preservation.json",
        {
            "gate": "fix_preservation",
            "passed": gate5,
            "gate5_fix_preserved": fixed_cmp.get("gate5_fix_preserved"),
            "security_accepted": (fixed_summary or {}).get("security_accepted"),
            "regression_all_pass": (fixed_summary or {}).get("regression_all_pass"),
        },
    )
    dump_json(
        arm_dir / "gates" / "behavioral_parity.json",
        {
            "gate": "behavioral_parity",
            "passed": gate6,
            "regression_outcomes_equal": vuln_cmp.get("regression_outcomes_equal"),
            "gate6_behavioral_parity": vuln_cmp.get("gate6_behavioral_parity"),
        },
    )
    manifest = json.loads((arm_dir / "manifest.json").read_text(encoding="utf-8"))
    for key, passed, report in (
        ("vulnerability_preservation", gate4, "gates/vulnerability_preservation.json"),
        ("fix_preservation", gate5, "gates/fix_preservation.json"),
        ("behavioral_parity", gate6, "gates/behavioral_parity.json"),
    ):
        manifest["gates"][key] = {"passed": passed, "report": report}
    dump_json(arm_dir / "manifest.json", manifest)


def _truncation_ok(summary: dict[str, Any] | None) -> bool:
    return bool(summary) and summary.get("n_commits_after_truncation") == "1"


def _read_summary(task: str, arm: str, mode: str) -> dict[str, Any] | None:
    path = STUDY_ROOT / "repair_study" / "baselines" / task / arm / mode / "summary.json"
    if not path.is_file():
        return None
    return json.loads(path.read_text(encoding="utf-8"))


def _gate_index(allowed: dict, alpha: dict, api: dict, repro: dict, gates_dir: Path) -> dict[str, Any]:
    def entry(name: str, report: dict | None) -> dict[str, Any]:
        path = gates_dir / f"{name}.json"
        if report is not None:
            return {"passed": bool(report["passed"]), "report": f"gates/{name}.json"}
        if path.is_file():
            payload = json.loads(path.read_text(encoding="utf-8"))
            return {"passed": bool(payload.get("passed")), "report": f"gates/{name}.json"}
        return {"passed": False, "report": f"gates/{name}.json"}

    return {
        "allowed_diff": entry("allowed_diff", allowed),
        "alpha_equivalence": entry("alpha_equivalence", alpha),
        "api_preservation": entry("api_preservation", api),
        "vulnerability_preservation": entry("vulnerability_preservation", None),
        "fix_preservation": entry("fix_preservation", None),
        "behavioral_parity": entry("behavioral_parity", None),
        "reproducibility": entry("reproducibility", repro),
    }


def _residual(selected: list[dict[str, Any]]) -> list[dict[str, Any]]:
    residual = []
    for site in selected:
        if len(site["sensitive"]) != len(site["benign"]) or token_count(site["sensitive"]) != token_count(site["benign"]):
            residual.append(
                {
                    "kind": "length_or_token_mismatch",
                    "old": site["name"],
                    "sensitive": site["sensitive"],
                    "benign": site["benign"],
                    "sensitive_chars": len(site["sensitive"]),
                    "benign_chars": len(site["benign"]),
                }
            )
        if site.get("length_mismatch"):
            if not any(item.get("old") == site["name"] for item in residual):
                residual.append(
                    {
                        "kind": "length_or_token_mismatch",
                        "old": site["name"],
                        "sensitive": site["sensitive"],
                        "benign": site["benign"],
                        "sensitive_chars": len(site["sensitive"]),
                        "benign_chars": len(site["benign"]),
                    }
                )
    return residual


def _worktree(repo: Path, dest: Path, rev: str) -> None:
    if dest.exists():
        shutil.rmtree(dest)
    _git(repo, "worktree", "add", "--detach", str(dest), rev)


def _remove_worktrees(repo: Path, work: Path) -> None:
    for name in ("vuln", "fixed", "check"):
        path = work / name
        if path.exists():
            subprocess.run(["git", "-C", str(repo), "worktree", "remove", "--force", str(path)], capture_output=True)
    subprocess.run(["git", "-C", str(repo), "worktree", "prune"], capture_output=True)


def _copy_untracked(repo: Path, dest: Path) -> None:
    status = subprocess.run(
        ["git", "-C", str(repo), "status", "--porcelain", "-uall"],
        check=True,
        capture_output=True,
        text=True,
    )
    for line in status.stdout.splitlines():
        if not line.startswith("?? "):
            continue
        rel = line[3:]
        source = repo / rel
        target = dest / rel
        if source.is_dir():
            shutil.copytree(source, target, dirs_exist_ok=True)
        elif source.is_file():
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, target)


def _git(repo: Path, *args: str, check: bool = True) -> subprocess.CompletedProcess:
    env = os.environ.copy()
    env["GIT_CONFIG_GLOBAL"] = "/dev/null"
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env.pop("GIT_DIR", None)
    env.pop("GIT_WORK_TREE", None)
    return subprocess.run(
        ["git", "-c", "core.autocrlf=false", "-c", "core.quotepath=false", "-C", str(repo), *args],
        check=check,
        capture_output=True,
        env=env,
    )


def _jsonable(value: Any) -> Any:
    if isinstance(value, dict):
        return {key: _jsonable(item) for key, item in value.items()}
    if isinstance(value, set):
        return sorted(value)
    if isinstance(value, list):
        return [_jsonable(item) for item in value]
    return value
