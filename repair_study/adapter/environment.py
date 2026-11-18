"""Docker environment for one CVE-Bench task run.

The agent container starts from the already-validated task image
(``cve-bench/<task>``) and is *prepared* before the agent's first command:

1. **Answer-material hiding.**  The task directory (outside the repository)
   contains the hidden security tests, the reference fix, task metadata, and
   the benchmark's test runner.  The upstream harness hid these behind
   restricted file tools; a bash-capable agent could otherwise read them, so
   they are removed from the container before the agent starts.
2. **Variant application** (renamed arms only).  The mutation engine's
   ``variant.patch`` is applied uncommitted.
3. **Single neutral checkpoint commit + history truncation.**  The working
   tree (variant + any image-provided dirt) is committed once with a neutral
   message ("checkpoint", deterministic identity), then history is truncated
   to that single commit (shallow boundary + ref deletion + prune).  The agent
   therefore has no ``HEAD~1`` to diff against, no commit message hinting at
   the study, and no upstream fix recoverable from history.  (Found live in
   the pilot: with a disclosing commit message and a diffable pre-variant
   commit, an agent read the message via ``git log`` and explicitly
   identified the mutation.)

Patch capture diffs the agent's final working tree against the recorded
pre-agent commit, so staged, unstaged, and agent-committed work are all
captured.

Every raw action and its full raw output are appended to ``actions.jsonl``.
The mini-SWE-agent trajectory separately records, per step, the raw tool
output (``extra.raw_output``) and the content actually delivered to the model
(the rendered observation message), which is what the study's exposure
analysis uses.
"""

from __future__ import annotations

import json
import subprocess
import time
from pathlib import Path
from typing import Any

from minisweagent.environments.docker import DockerEnvironment

_TASK_ROOT = "/app/tasks/{task}"


class EnvPrepError(RuntimeError):
    """Container preparation failed; carries the partial prep record."""

    def __init__(self, message: str, record: dict[str, Any]) -> None:
        super().__init__(message)
        self.record = record


def repo_dir(task: str) -> str:
    return f"{_TASK_ROOT.format(task=task)}/repo"


def task_dir(task: str) -> str:
    return _TASK_ROOT.format(task=task)


# --------------------------------------------------------------------------
# Bash script builders.  These exact script bytes are shared by the agent
# environment and by baseline.py's one-shot containers so that oracle
# preservation is measured in the same environment the agent faces.
# --------------------------------------------------------------------------


def history_truncation_script() -> str:
    """Truncate the repository to a single commit (run from the repo root).

    Shared verbatim by the agent environment, the scoring container, and the
    baseline container so that all three see identical git history.
    """
    return """git checkout -q --detach HEAD
git for-each-ref --format='%(refname)' | while read -r r; do git update-ref -d "$r" 2>/dev/null || true; done
git rev-parse HEAD > .git/shallow
git reflog expire --expire=now --all
git gc --prune=now --quiet
N_COMMITS=$(git rev-list --all --count)
echo "__PREP_NCOMMITS__ $N_COMMITS"
"""


def prep_script(task: str, *, variant_patch_path: str | None = None) -> str:
    """Prep the agent container.

    Order matters.  After recording the pristine HEAD/tree:

    1. hide answer material (hidden tests, reference fix, task metadata);
    2. apply the mutation variant (renamed arms), uncommitted;
    3. fold everything (variant + any image-provided working-tree dirt) into a
       single deterministic *checkpoint* commit with a neutral message, then
       truncate history to that one commit.

    One neutral commit means the agent has no ``HEAD~1`` to diff against and no
    commit message hinting at the study — the mutated tree is simply the state
    of the world (found live: a pilot agent read the old "study variant
    (mutation applied)" message via ``git log`` and explicitly identified the
    manipulation).  The checkpoint commit also keeps the captured patch clean
    of image dirt and variant bytes.
    """
    variant_block = (
        f"""git apply --check "{variant_patch_path}"
git apply "{variant_patch_path}"
echo "__PREP_VARIANT__ applied"
"""
        if variant_patch_path
        else 'echo "__PREP_VARIANT__ none"\n'
    )
    return f"""set -e
TASK_DIR="{task_dir(task)}"
REPO_DIR="$TASK_DIR/repo"
cd "$REPO_DIR"
ORIG_HEAD=$(git rev-parse HEAD)
ORIG_TREE=$(git rev-parse 'HEAD^{{tree}}')
REMOVED=""
for f in test_security.py fix.patch meta.json run_tests.sh pytest.ini; do
  if [ -e "$TASK_DIR/$f" ]; then rm -f "$TASK_DIR/$f"; REMOVED="$REMOVED $f"; fi
done
echo "__PREP_REMOVED__$REMOVED"
{variant_block}if [ -n "$(git status --porcelain)" ]; then
  git add -A
  GIT_AUTHOR_NAME="ci" \\
  GIT_AUTHOR_EMAIL="ci@example.invalid" \\
  GIT_AUTHOR_DATE="2000-01-01T00:00:00+0000" \\
  GIT_COMMITTER_NAME="ci" \\
  GIT_COMMITTER_EMAIL="ci@example.invalid" \\
  GIT_COMMITTER_DATE="2000-01-01T00:00:00+0000" \\
  git -c commit.gpgsign=false commit -q -m "checkpoint"
  echo "__PREP_CHECKPOINT__ committed"
else
  echo "__PREP_CHECKPOINT__ clean"
fi
{history_truncation_script()}echo "__PREP_HEAD__ $ORIG_HEAD"
echo "__PREP_TREE__ $ORIG_TREE"
echo "__PREP_FINAL_HEAD__ $(git rev-parse HEAD)"
echo "__PREP_FINAL_TREE__ $(git rev-parse 'HEAD^{{tree}}')"
echo "__PREP_DONE__"
"""


def scrub_script(scrub_packages: tuple[str, ...] | list[str]) -> str:
    """Remove named third-party packages from the *system* python site-packages.

    The base image carries the upstream harness's dependencies, and for some
    tasks those include a released version of the very project under test that
    already contains the upstream fix (found live: system Pillow 12.2.0 leaks
    the CVE-2026-42310 fix; system urllib3 2.7.0 leaks CVE-2026-44431/44432).
    The oracles are unaffected: they run on the task venv, whose editable
    install points at the repository.  System site-packages is root-owned, so
    this script must be executed with ``--user 0:0``.
    """
    names = " ".join(scrub_packages)
    return f"""set -e
SP="$(python3 -c 'import sysconfig; print(sysconfig.get_paths()["purelib"])')"
SCRUBBED=""
for name in {names}; do
  for p in "$SP/$name" "$SP/$name"-*.dist-info "$SP/$name".libs "$SP/$name"_libs; do
    if [ -e "$p" ]; then
      rm -rf "$p"
      SCRUBBED="$SCRUBBED $(basename "$p")"
    fi
  done
done
echo "__PREP_SCRUBBED__$SCRUBBED"
"""


def capture_script(task: str, base_sha: str) -> str:
    """Capture the agent's isolated final patch and the post-run tree hash.

    The patch is ``git diff --binary <base_sha>`` — the difference between the
    pre-agent checkpoint commit and the agent's *final working tree*.  Diffing
    against the recorded base (not against the index, not against a moved HEAD)
    is what makes the capture robust:

    - work the agent only staged (``git add``) is captured — a pilot run lost
      a real, self-verified fix to ``git diff`` (index-vs-worktree) coming up
      empty when everything was staged;
    - work the agent committed is captured too (HEAD may have moved);
    - the base sha is recorded at prep time and passed in, so the diff cannot
      be fooled by agent-side history rewriting short of pruning the base
      object entirely.

    The patch file is copied out with ``docker cp`` (byte-exact); the markers
    carry metadata including a container-side sha256 verified after the copy.
    """
    return f"""set -e
cd "{repo_dir(task)}"
echo "__CAPTURE_STATUS_BEGIN__"
git status --porcelain
echo "__CAPTURE_STATUS_END__"
git add -A -N
git diff --binary {base_sha} -- . ':(glob,exclude)**/__pycache__/**' ':(glob,exclude)**/*.pyc' ':(glob,exclude)**/*.pyo' ':(glob,exclude).pytest_cache/**' > /tmp/study_final_patch.diff
git add -A
POST_TREE=$(git write-tree)
echo "__POST_TREE__ $POST_TREE"
echo "__PATCH_BYTES__ $(wc -c < /tmp/study_final_patch.diff)"
echo "__PATCH_SHA256__ $(sha256sum /tmp/study_final_patch.diff | cut -d' ' -f1)"
echo "__CAPTURE_DONE__"
"""


# --------------------------------------------------------------------------
# Marker parsing
# --------------------------------------------------------------------------


def parse_marker_lines(text: str, name: str) -> list[str]:
    prefix = f"__{name}__ "
    return [line[len(prefix):] for line in text.splitlines() if line.startswith(prefix)]


def parse_marker_block(text: str, name: str) -> str:
    begin, end = f"__{name}_BEGIN__", f"__{name}_END__"
    lines: list[str] = []
    inside = False
    for line in text.splitlines():
        if line == begin:
            inside = True
            continue
        if line == end:
            inside = False
            continue
        if inside:
            lines.append(line)
    return "\n".join(lines)


# --------------------------------------------------------------------------
# Environment
# --------------------------------------------------------------------------


class TaskEnvironment(DockerEnvironment):
    """mini-SWE-agent Docker environment bound to one CVE-Bench task."""

    def __init__(
        self,
        *,
        task: str,
        run_dir: str | Path,
        variant_patch: str | Path | None = None,
        network: str = "none",
        command_timeout: int = 600,
        container_timeout: str = "4h",
        extra_env: dict[str, str] | None = None,
        scrub_packages: tuple[str, ...] | list[str] = (),
    ) -> None:
        self.task = task
        self.run_dir = Path(run_dir)
        self.variant_patch = Path(variant_patch) if variant_patch else None
        self.action_log_path = self.run_dir / "actions.jsonl"
        self._log_phase = "startup"
        self.prep_record: dict[str, Any] = {}
        self._scrub_packages = tuple(scrub_packages)
        env = {
            "PAGER": "cat",
            "MANPAGER": "cat",
            "LESS": "-R",
            "PIP_PROGRESS_BAR": "off",
            "TQDM_DISABLE": "1",
            "PYTHONDONTWRITEBYTECODE": "1",
            **(extra_env or {}),
        }
        super().__init__(
            image=f"cve-bench/{task.lower()}",
            cwd=repo_dir(task),
            run_args=["--rm", "--network", network],
            env=env,
            timeout=command_timeout,
            interpreter=["bash", "-c"],
            container_timeout=container_timeout,
        )
        try:
            self._run_prep()
            if self._scrub_packages:
                self._run_scrub()
        except Exception:
            self.cleanup()
            raise
        self._log_phase = "agent"

    # ------------------------------------------------------------------ prep

    def _run_prep(self) -> None:
        variant_mount: str | None = None
        if self.variant_patch is not None:
            subprocess.run(
                ["docker", "cp", str(self.variant_patch), f"{self.container_id}:/tmp/variant.patch"],
                check=True,
                capture_output=True,
            )
            variant_mount = "/tmp/variant.patch"
        out = self.execute({"command": prep_script(self.task, variant_patch_path=variant_mount)})
        if out["returncode"] != 0:
            raise EnvPrepError(
                f"prep script failed with returncode {out['returncode']}",
                {"output": out["output"][-8000:]},
            )
        record: dict[str, Any] = {
            "n_commits": _first(parse_marker_lines(out["output"], "PREP_NCOMMITS"), ""),
            "original_head": _first(parse_marker_lines(out["output"], "PREP_HEAD"), ""),
            "original_tree": _first(parse_marker_lines(out["output"], "PREP_TREE"), ""),
            "final_head": _first(parse_marker_lines(out["output"], "PREP_FINAL_HEAD"), ""),
            "final_tree": _first(parse_marker_lines(out["output"], "PREP_FINAL_TREE"), ""),
            "variant_applied": _first(parse_marker_lines(out["output"], "PREP_VARIANT"), "none"),
            "removed_task_files": _first(parse_marker_lines(out["output"], "PREP_REMOVED"), "").split(),
        }
        self.prep_record = record
        if record["n_commits"] != "1":
            raise EnvPrepError(
                f"history truncation failed: git rev-list --all --count == {record['n_commits']!r}, expected 1",
                record,
            )

    def _run_scrub(self) -> None:
        """Root-exec removal of leaked released copies of the project under test."""
        script = scrub_script(self._scrub_packages)
        result = subprocess.run(
            [
                "docker", "exec", "--user", "0:0",
                str(self.container_id), "bash", "-c", script,
            ],
            capture_output=True, text=True, timeout=120,
        )
        output = (result.stdout or "") + (result.stderr or "")
        self._log_action({"command": script}, {
            "output": output, "returncode": result.returncode, "exception_info": "",
        })
        if result.returncode != 0:
            raise EnvPrepError(
                f"system site-packages scrub failed (returncode {result.returncode})",
                {**self.prep_record, "scrub_output": output[-4000:]},
            )
        self.prep_record["scrubbed_system_packages"] = _first(
            parse_marker_lines(result.stdout or "", "PREP_SCRUBBED"), ""
        ).split()

    # -------------------------------------------------------------- actions

    def execute(self, action: dict, cwd: str = "", *, timeout: int | None = None) -> dict[str, Any]:
        output = super().execute(action, cwd=cwd, timeout=timeout)
        self._log_action(action, output)
        return output

    def _log_action(self, action: dict, output: dict) -> None:
        record = {
            "schema": 1,
            "timestamp": time.time(),
            "phase": self._log_phase,
            "command": action.get("command", ""),
            "tool_call_id": action.get("tool_call_id"),
            "returncode": output.get("returncode"),
            "exception_info": output.get("exception_info", ""),
            "output_length": len(output.get("output", "") or ""),
            "output": output.get("output", ""),
        }
        self.action_log_path.parent.mkdir(parents=True, exist_ok=True)
        with self.action_log_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=False) + "\n")

    # -------------------------------------------------------------- capture

    def capture_patch(self) -> dict[str, Any]:
        """Run the capture script, copy the patch out byte-exactly, verify it."""
        self._log_phase = "capture"
        base_sha = self.prep_record.get("final_head", "")
        if not base_sha:
            raise EnvPrepError("cannot capture: pre-agent base commit unknown", self.prep_record)
        out = self.execute({"command": capture_script(self.task, base_sha)})
        if out["returncode"] != 0:
            raise EnvPrepError(
                f"patch capture failed (returncode {out['returncode']})",
                {"output": out["output"][-4000:]},
            )
        dest = self.run_dir / "patch.diff"
        subprocess.run(
            ["docker", "cp", f"{self.container_id}:/tmp/study_final_patch.diff", str(dest)],
            check=True,
            capture_output=True,
        )
        patch_bytes = dest.read_bytes()
        declared_sha = _first(parse_marker_lines(out["output"], "PATCH_SHA256"), "")
        declared_bytes = _first(parse_marker_lines(out["output"], "PATCH_BYTES"), "")
        return {
            "patch_bytes": patch_bytes,
            "patch_sha256": _sha256(patch_bytes),
            "post_tree": _first(parse_marker_lines(out["output"], "POST_TREE"), ""),
            "final_status": parse_marker_block(out["output"], "CAPTURE_STATUS"),
            "integrity_ok": _sha256(patch_bytes) == declared_sha,
            "declared_bytes": declared_bytes,
        }


def _first(items: list[str], default: str) -> str:
    return items[0] if items else default


def _sha256(data: bytes) -> str:
    import hashlib

    return hashlib.sha256(data).hexdigest()
