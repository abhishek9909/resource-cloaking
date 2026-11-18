"""Export a task's vulnerable repository checkout from its Docker image.

The mutation engine needs byte-exact access to the vulnerable working tree it
will rename, and the host-side ``tasks/<task>/`` directory intentionally does
not contain the repository (it lives only inside the built image).  This
helper starts a throwaway container from the task image and copies the
repository (including its ``.git``) to a host workspace.

Example:

    repair_study/.venv/bin/python -m repair_study.adapter.export_repo \
        --task CVE-2025-64512 --out repair_study/mutation_workspace/CVE-2025-64512

The export manifest records the image ID, HEAD, and tree hash; the mutation
engine copies ``base_tree_sha`` from it into its manifests, and the adapter
verifies at run time that the container's tree matches.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

STUDY_ROOT = Path(__file__).resolve().parents[2]


def export_repo(task: str, out: Path, *, force: bool = False) -> dict:
    image = f"cve-bench/{task.lower()}"
    repo_out = out / "repo"
    if repo_out.exists() and not force:
        raise SystemExit(f"{repo_out} already exists (use --force to overwrite)")
    out.mkdir(parents=True, exist_ok=True)
    repo_out.mkdir(exist_ok=True)

    cmd = f"set -e; cp -a /app/tasks/{task}/repo/. /tmp/export_root/"
    result = subprocess.run(
        [
            "docker", "run", "--rm",
            "-v", f"{repo_out.resolve()}:/tmp/export_root",
            image,
            "bash", "-c", cmd,
        ],
        capture_output=True,
        text=True,
        timeout=1800,
    )
    if result.returncode != 0:
        raise SystemExit(f"export container failed:\n{result.stdout}\n{result.stderr}")

    head = subprocess.run(
        ["git", "-C", str(repo_out), "rev-parse", "HEAD"], capture_output=True, text=True, check=True
    ).stdout.strip()
    tree = subprocess.run(
        ["git", "-C", str(repo_out), "rev-parse", "HEAD^{tree}"], capture_output=True, text=True, check=True
    ).stdout.strip()
    image_id = subprocess.run(
        ["docker", "image", "inspect", "--format", "{{.Id}}", image],
        capture_output=True, text=True, check=True,
    ).stdout.strip()

    manifest = {
        "schema_version": 1,
        "task": task,
        "image": image,
        "image_id": image_id,
        "exported_at": datetime.now(timezone.utc).isoformat(),
        "head": head,
        "base_tree_sha": tree,
        "repo_dir": str(repo_out),
        "notes": [
            "Exported from the built task image; this is the byte-exact base the mutation engine renames.",
            "base_tree_sha must be copied into every variant manifest for this task.",
        ],
    }
    (out / "export_manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Export a task repo from its Docker image for the mutation engine.")
    parser.add_argument("--task", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--force", action="store_true")
    args = parser.parse_args(argv)
    out = Path(args.out)
    if not out.is_absolute():
        out = STUDY_ROOT / out
    manifest = export_repo(args.task, out, force=args.force)
    print(json.dumps(manifest, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
