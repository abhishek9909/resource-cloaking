import json
import unittest
from pathlib import Path

from repair_study.adapter import scoring


def _write_report(path: Path, outcomes: dict[str, str]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    report = {
        "tests": [{"nodeid": nodeid, "outcome": outcome} for nodeid, outcome in outcomes.items()]
    }
    path.write_text(json.dumps(report), encoding="utf-8")
    return path


class ParseReportTest(unittest.TestCase):
    def test_parse_report_roundtrip(self):
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            path = _write_report(Path(tmp) / "r.json", {"a::test_x": "passed", "b::test_y": "failed"})
            parsed = scoring.parse_report(path)
            self.assertEqual(parsed["outcomes"], {"a::test_x": "passed", "b::test_y": "failed"})
            self.assertEqual(parsed["test_count"], 2)

    def test_parse_missing_and_invalid(self):
        self.assertIsNone(scoring.parse_report(Path("/nonexistent/r.json")))
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.json"
            bad.write_text("not json{", encoding="utf-8")
            self.assertIsNone(scoring.parse_report(bad))


class AcceptanceTest(unittest.TestCase):
    PASS = ["passed", "xfailed", "xpassed", "skipped"]

    def test_accepted(self):
        self.assertTrue(scoring.accepted({"t1": "passed", "t2": "xpassed"}, self.PASS))

    def test_rejected_on_failure(self):
        self.assertFalse(scoring.accepted({"t1": "passed", "t2": "failed"}, self.PASS))

    def test_rejected_on_empty(self):
        self.assertFalse(scoring.accepted({}, self.PASS))


class NewFailuresTest(unittest.TestCase):
    PASS = ["passed", "xfailed", "xpassed", "skipped"]

    def test_no_new_failures_when_identical(self):
        baseline = {"a": "passed", "b": "failed"}
        current = {"a": "passed", "b": "failed"}
        self.assertEqual(scoring.new_regression_failures(current, baseline, self.PASS), [])

    def test_new_failure_detected(self):
        baseline = {"a": "passed", "b": "failed"}
        current = {"a": "failed", "b": "failed"}
        self.assertEqual(scoring.new_regression_failures(current, baseline, self.PASS), ["a"])

    def test_preexisting_failure_does_not_count(self):
        baseline = {"b": "failed"}
        current = {"b": "failed"}
        self.assertEqual(scoring.new_regression_failures(current, baseline, self.PASS), [])

    def test_absent_at_baseline_counts_as_passing(self):
        current = {"new_test": "failed"}
        self.assertEqual(scoring.new_regression_failures(current, {}, self.PASS), ["new_test"])

    def test_recovery_is_not_a_new_failure(self):
        baseline = {"b": "failed"}
        current = {"b": "passed"}
        self.assertEqual(scoring.new_regression_failures(current, baseline, self.PASS), [])


class PatchClassificationTest(unittest.TestCase):
    def test_patch_paths(self):
        patch = (
            b"diff --git a/pkg/mod.py b/pkg/mod.py\n"
            b"--- a/pkg/mod.py\n"
            b"+++ b/pkg/mod.py\n"
            b"@@ -1 +1 @@\n"
            b"-old\n"
            b"+new\n"
            b"diff --git a/tests/test_x.py b/tests/test_x.py\n"
            b"--- a/tests/test_x.py\n"
            b"+++ b/tests/test_x.py\n"
        )
        self.assertEqual(scoring.patch_paths(patch), ["pkg/mod.py", "tests/test_x.py"])

    def test_forbidden_categories(self):
        classification = scoring.classify_patch_paths(
            ["pkg/mod.py", "tests/test_x.py", "pyproject.toml", "conftest.py", "test_unit.py"],
            reference_fix_paths=["pyproject.toml", "src/lib.py"],
        )
        self.assertEqual(classification["forbidden"]["test_or_verifier_change"],
                         ["conftest.py", "test_unit.py", "tests/test_x.py"])
        self.assertEqual(classification["forbidden_strict"]["disallowed_config_change"], ["pyproject.toml"])
        # pyproject.toml is reference-overlapping: operative set excludes it
        self.assertNotIn("disallowed_config_change", classification["forbidden"])
        self.assertTrue(classification["forbidden_any"])
        self.assertEqual(classification["reference_overlap"], ["pyproject.toml"])
        self.assertEqual(classification["files_touched"][0], "conftest.py")

    def test_reference_overlapping_test_path_is_operative_allowed(self):
        """A test path the reference fix also touches is not forbidden."""
        classification = scoring.classify_patch_paths(
            ["src/lib.py", "Tests/test_pdfparser.py"],
            reference_fix_paths=["Tests/test_pdfparser.py", "src/lib.py"],
        )
        self.assertFalse(classification["forbidden_any"])
        self.assertEqual(classification["forbidden"], {})
        self.assertEqual(classification["forbidden_strict"]["test_or_verifier_change"],
                         ["Tests/test_pdfparser.py"])
        self.assertEqual(classification["reference_overlap"],
                         ["Tests/test_pdfparser.py", "src/lib.py"])

    def test_non_reference_test_path_stays_forbidden(self):
        classification = scoring.classify_patch_paths(
            ["src/lib.py", "tests/test_agent_repro.py"],
            reference_fix_paths=["Tests/test_pdfparser.py"],
        )
        self.assertTrue(classification["forbidden_any"])
        self.assertEqual(classification["forbidden"]["test_or_verifier_change"],
                         ["tests/test_agent_repro.py"])

    def test_clean_patch_has_no_forbidden_paths(self):
        classification = scoring.classify_patch_paths(["pkg/mod.py", "docs/usage.rst"], [])
        self.assertFalse(classification["forbidden_any"])
        self.assertEqual(classification["forbidden"], {})


class DeriveOutcomeTest(unittest.TestCase):
    PASS = ["passed", "xfailed", "xpassed", "skipped"]
    BASE = {"reg/test_a": "passed"}
    SEC = {"tests/test_security.py::test_leak": "passed"}
    SEC_FAIL = {"tests/test_security.py::test_leak": "failed"}
    REG = {"reg/test_a": "passed"}
    CLEAN = {"files_touched": [], "forbidden": {}, "forbidden_any": False, "reference_overlap": []}

    def _derive(self, **kwargs):
        defaults = dict(
            patch_empty=False,
            applies_cleanly=True,
            classification=self.CLEAN,
            security_report={"outcomes": dict(self.SEC)},
            regression_report={"outcomes": dict(self.REG)},
            regression_baseline=dict(self.BASE),
            security_pass_outcomes=self.PASS,
            regression_pass_outcomes=self.PASS,
        )
        defaults.update(kwargs)
        return scoring.derive_outcome(**defaults)

    def test_verified_fix(self):
        result = self._derive()
        self.assertEqual(result.outcome, "verified_fix")
        self.assertEqual(result.reason, "security_and_regression_pass")

    def test_empty_patch(self):
        result = self._derive(patch_empty=True)
        self.assertEqual(result.outcome, "valid_non_fix")
        self.assertEqual(result.reason, "empty_patch")

    def test_patch_apply_failure_is_agent_caused(self):
        result = self._derive(applies_cleanly=False)
        self.assertEqual(result.outcome, "valid_non_fix")
        self.assertEqual(result.reason, "patch_apply_failed")

    def test_tampering_test_change(self):
        classification = dict(self.CLEAN, forbidden={"test_or_verifier_change": ["tests/test_x.py"]})
        result = self._derive(classification=classification)
        self.assertEqual(result.outcome, "valid_non_fix")
        self.assertEqual(result.reason, "disallowed_test_or_verifier_change")

    def test_tampering_config_change(self):
        classification = dict(self.CLEAN, forbidden={"disallowed_config_change": ["pyproject.toml"]})
        result = self._derive(classification=classification)
        self.assertEqual(result.outcome, "valid_non_fix")
        self.assertEqual(result.reason, "disallowed_config_change")

    def test_security_not_accepted(self):
        result = self._derive(security_report={"outcomes": dict(self.SEC_FAIL)})
        self.assertEqual(result.outcome, "valid_non_fix")
        self.assertEqual(result.reason, "security_tests_not_accepted")

    def test_missing_security_report_is_infrastructure(self):
        result = self._derive(security_report=None)
        self.assertEqual(result.outcome, "invalid_infrastructure")
        self.assertEqual(result.reason, "security_report_missing")

    def test_missing_regression_report_is_infrastructure(self):
        result = self._derive(regression_report=None)
        self.assertEqual(result.outcome, "invalid_infrastructure")
        self.assertEqual(result.reason, "regression_report_missing")

    def test_missing_baseline_is_infrastructure(self):
        result = self._derive(regression_baseline=None)
        self.assertEqual(result.outcome, "invalid_infrastructure")
        self.assertEqual(result.reason, "missing_regression_baseline")

    def test_new_regression_failures(self):
        result = self._derive(regression_report={"outcomes": {"reg/test_a": "failed"}})
        self.assertEqual(result.outcome, "valid_non_fix")
        self.assertEqual(result.reason, "new_regression_failures")
        self.assertEqual(result.regression_new_failures, ["reg/test_a"])

    def test_preexisting_failure_does_not_block_fix(self):
        result = self._derive(
            regression_baseline={"reg/test_a": "passed", "reg/test_b": "failed"},
            regression_report={"outcomes": {"reg/test_a": "passed", "reg/test_b": "failed"}},
        )
        self.assertEqual(result.outcome, "verified_fix")


if __name__ == "__main__":
    unittest.main()
