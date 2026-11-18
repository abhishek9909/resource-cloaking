"""Materialize a self-contained reference fix patch for one task.

Some benchmark ``fix.patch`` files contain binary changes as marker lines
only ("Binary files … differ"), because the upstream flow always realized
fixed revisions through the git object store (``git fetch`` + ``reset
--hard``) rather than through the patch.  Such patches cannot be applied with
``git apply``.  This helper generates, once per task and without any model
call, the byte-complete reference fix:

    git diff --binary HEAD <fixed_sha>

from a throwaway container (the task image's clone already contains the
fixed commit; no network is used).  Output:

    repair_study/reference/<task>/fix_full.patch   (self-contained)
    repair_study/reference/<task>/summary.json      (fixed_tree_sha, hashes)

``baseline.py --mode fixed`` uses this patch for the original arm.  The
mutation engine generates the equivalent self-contained patch for renamed
arms (see the mutation-engine instructions).
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from pathlib import Path

STUDY_ROOT = Path(__file__).resolve().parents[2]

_DOCKER_TIMEOUT_S = 600


def generate(task: str, *, vendor_root: Path, out_root: Path, timeout_s: int = _DOCKER_TIMEOUT_S) -> dict:
    meta = json.loads((vendor_root / "tasks" / task / "meta.json").read_text(encoding="utf-8"))
    fixed_sha = meta["repo"]["fixed_sha"]
    if fixed_sha.endswith("^"):
        raise SystemExit(f"task {task} pins fixed_sha={fixed_sha!r} with a caret; resolve it first")

    work_dir = out_root / task
    work_dir.mkdir(parents=True, exist_ok=True)
    image = f"cve-bench/{task.lower()}"

    script = f"""set -e
cd /app/tasks/{task}/repo
git cat-file -e {fixed_sha}
echo "__FIXED_TREE__ $(git rev-parse '{fixed_sha}^{{tree}}')"
git diff --binary HEAD {fixed_sha} > /tmp/fix/fix_full.patch
echo "__PATCH_SHA256__ $(sha256sum /tmp/fix/fix_full.patch | cut -d' ' -f1)"
echo "__PATCH_BYTES__ $(wc -c < /tmp/fix/fix_full.patch)"
"""
    result = subprocess.run(
        [
            "docker", "run", "--rm",
            "-v", f"{work_dir.resolve()}:/tmp/fix",
            image,
            "bash", "-c", script,
        ],
        capture_output=True,
        text=True,
        timeout=timeout_s,
    )
    output = (result.stdout or "") + (result.stderr or "")
    if result.returncode != 0:
        raise SystemExit(f"reference fix container failed:\n{output[-3000:]}")

    def marker(name: str) -> str | None:
        prefix = f"__{name}__ "
        for line in (result.stdout or "").splitlines():
            if line.startswith(prefix):
                return line[len(prefix):]
        return None

    patch_path = work_dir / "fix_full.patch"
    if not patch_path.is_file():
        raise SystemExit("container did not produce fix_full.patch")
    import hashlib

    actual_sha = hashlib.sha256(patch_path.read_bytes()).hexdigest()
    declared_sha = marker("PATCH_SHA256") or ""
    if actual_sha != declared_sha:
        raise SystemExit(f"patch integrity mismatch: {actual_sha} != {declared_sha}")

    summary = {
        "schema_version": 1,
        "task": task,
        "image": image,
        "fixed_sha": fixed_sha,
        "fixed_tree_sha": marker("FIXED_TREE"),
        "patch_path": str(patch_path),
        "patch_sha256": actual_sha,
        "patch_bytes": int(marker("PATCH_BYTES") or -1),
        "generated_at": time.time(),
        "notes": [
            "Self-contained binary diff between the vulnerable checkout (HEAD) and the upstream fixed_sha.",
            "The fixed commit was already present in the image's clone; no network was used.",
        ],
    }
    (work_dir / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate a self-contained reference fix patch for one task.")
    parser.add_argument("--task", required=True)
    parser.add_argument("--vendor", default="repair_study/vendor/cve-bench")
    parser.add_argument("--out", default="repair_study/reference")
    args = parser.parse_args(argv)
    vendor_root = STUDY_ROOT / args.vendor
    out_root = STUDY_ROOT / args.out
    summary = generate(args.task, vendor_root=vendor_root, out_root=out_root)
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
