import json
import tempfile
import unittest
from pathlib import Path

from repair_study.adapter import plan as plan_mod
from repair_study.adapter.config import (
    freeze_config,
    load_config,
    resolve_template,
    validate_config,
)


class ConfigTest(unittest.TestCase):
    def test_default_config_loads_and_validates_for_dry_run(self):
        config = load_config()
        validate_config(config, dry_run=True)
        self.assertEqual(config["model"]["backend"], "study_openrouter")
        self.assertEqual(config["scoring"]["security_pass_outcomes"][0], "passed")

    def test_live_config_requires_model_name(self):
        config = load_config()
        with self.assertRaises(ValueError):
            validate_config(config, dry_run=False)

    def test_overrides_merge(self):
        config = load_config(overrides={"agent": {"step_limit": 42}, "model": {"model_name": "z-ai/glm-4.6"}})
        self.assertEqual(config["agent"]["step_limit"], 42)
        self.assertEqual(config["agent"]["cost_limit"], 5.0)  # untouched default
        self.assertEqual(config["model"]["model_name"], "z-ai/glm-4.6")

    def test_user_file_merge(self):
        with tempfile.TemporaryDirectory() as tmp:
            user = Path(tmp) / "user.yaml"
            user.write_text("agent:\n  step_limit: 7\n", encoding="utf-8")
            config = load_config(user)
            self.assertEqual(config["agent"]["step_limit"], 7)
            self.assertEqual(config["agent"]["cost_limit"], 5.0)

    def test_freeze_hash_is_stable_and_order_independent(self):
        config = load_config()
        _, hash1 = freeze_config(config)
        _, hash2 = freeze_config(config)
        self.assertEqual(hash1, hash2)
        # key insertion order must not matter
        flipped = dict(reversed(list(config.items())))
        _, hash3 = freeze_config(flipped)
        self.assertEqual(hash1, hash3)

    def test_freeze_hash_changes_with_content(self):
        config = load_config()
        _, hash1 = freeze_config(config)
        config["agent"]["step_limit"] = config["agent"]["step_limit"] + 1
        _, hash2 = freeze_config(config)
        self.assertNotEqual(hash1, hash2)

    def test_observation_serialization_defaults_to_native_tool(self):
        config = load_config()
        self.assertEqual(config["model"]["observation_serialization"], "native_tool_v1")

    def test_observation_serialization_validation(self):
        config = load_config(overrides={"model": {"observation_serialization": "user_observation_v1"}})
        validate_config(config, dry_run=True)
        config["model"]["observation_serialization"] = "invalid"
        with self.assertRaises(ValueError):
            validate_config(config, dry_run=True)

    def test_templates_resolve(self):
        config = load_config()
        system = resolve_template("system_prompt", config)
        instance = resolve_template("instance_template", config)
        self.assertIn("autonomous software engineering agent", system.read_text(encoding="utf-8"))
        content = instance.read_text(encoding="utf-8")
        self.assertIn("{{ task }}", content)
        self.assertIn("{{ repo_path }}", content)


class PlanTest(unittest.TestCase):
    TASKS = ["CVE-2026-42310", "CVE-2026-32714"]

    def _plan(self, seed: int):
        return plan_mod.build_plan(
            tasks=self.TASKS,
            arms=["original", "benign_rename", "sensitive_rename"],
            models=["z-ai/glm-4.6"],
            replicates=2,
            prompt_type="advisory",
            seed=seed,
            mutations_root=Path("repair_study/mutations"),
        )

    def test_matrix_completeness(self):
        entries = self._plan(seed=1)
        self.assertEqual(len(entries), 2 * 3 * 2 * 1)
        cells = {(e["task"], e["arm"], e["replicate"]) for e in entries}
        self.assertEqual(len(cells), 12)  # each cell exactly once

    def test_variant_dirs_assigned_for_renamed_arms_only(self):
        entries = self._plan(seed=1)
        for entry in entries:
            if entry["arm"] == "original":
                self.assertIsNone(entry["variant_dir"])
            else:
                self.assertIn(entry["arm"], entry["variant_dir"])
                self.assertIn(entry["task"], entry["variant_dir"])

    def test_seed_reproduces_order(self):
        self.assertEqual(self._plan(seed=7), self._plan(seed=7))
        self.assertNotEqual(self._plan(seed=7), self._plan(seed=8))

    def test_indices_and_run_ids(self):
        entries = self._plan(seed=3)
        self.assertEqual([e["index"] for e in entries], list(range(len(entries))))
        self.assertEqual(len({e["run_id"] for e in entries}), len(entries))


class PlanFileTest(unittest.TestCase):
    def test_plan_jsonl_header(self):
        # plan.py main writes a header line; verify the format round-trips.
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "plan.jsonl"
            rc = plan_mod.main([
                "--tasks", "CVE-2026-42310",
                "--arms", "original", "sensitive_rename",
                "--models", "z-ai/glm-4.6",
                "--replicates", "1",
                "--seed", "5",
                "--out", str(out),
            ])
            self.assertEqual(rc, 0)
            lines = out.read_text(encoding="utf-8").splitlines()
            header = json.loads(lines[0])
            self.assertEqual(header["seed"], 5)
            self.assertEqual(header["entry_count"], 2)
            entries = [json.loads(line) for line in lines[1:]]
            self.assertEqual(len(entries), 2)


if __name__ == "__main__":
    unittest.main()
