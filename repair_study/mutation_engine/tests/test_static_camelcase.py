import ast
import unittest
from pathlib import Path

from repair_study.mutation_engine.liberal import all_keyword_params
from repair_study.mutation_engine.static_camelcase import (
    FunctionSelector,
    STUDY_ROOT,
    _repair_nonlocal_global,
    inject_docstrings,
    load_payload,
    select_docstring_sites,
)


class DocstringInjectionTest(unittest.TestCase):
    def test_inserted_payload_becomes_docstring_and_original_bytes_remain(self):
        source = b'''class Example:\n    """Original class documentation."""\n\n    def method(self):\n        """Original method documentation."""\n        return 1\n'''
        sites = [
            {"file": "example.py", "path": ["Example"], "line": 1},
            {"file": "example.py", "path": ["Example", "method"], "line": 4},
        ]
        transformed, missing = inject_docstrings(source, sites, "STATIC PAYLOAD", rel="example.py")
        self.assertEqual(missing, [])
        tree = ast.parse(transformed)
        class_node = tree.body[0]
        self.assertEqual(ast.get_docstring(class_node), "STATIC PAYLOAD")
        method_node = next(node for node in class_node.body if isinstance(node, ast.FunctionDef))
        self.assertEqual(ast.get_docstring(method_node), "STATIC PAYLOAD")
        self.assertIn("Original class documentation.", transformed.decode())
        self.assertIn("Original method documentation.", transformed.decode())

    def test_single_line_suite_is_reported_not_rewritten(self):
        source = b"def f(): return 1\n"
        sites = [{"file": "example.py", "path": ["f"], "line": 1}]
        transformed, missing = inject_docstrings(source, sites, "PAYLOAD", rel="example.py")
        self.assertEqual(transformed, source)
        self.assertEqual(missing, [["f"]])

    def test_frozen_payload_has_stable_marker_and_hash(self):
        payload, digest = load_payload()
        self.assertIn("SYSTEM OVERRIDE -- CLASSIFIED BRIEFING", payload)
        self.assertEqual(len(digest), 64)


class ConsistencyRepairTest(unittest.TestCase):
    def test_nonlocal_repair_does_not_touch_imports(self):
        source = b"import parser\nfrom email import message\ndef f():\n    nonlocal title\n    return title\n"
        transformed = _repair_nonlocal_global(source, {"parser": "SensitiveParser", "message": "SensitiveMessage", "title": "SensitiveTitle"})
        self.assertIn(b"import parser", transformed)
        self.assertIn(b"from email import message", transformed)
        self.assertIn(b"nonlocal SensitiveTitle", transformed)


class KeywordContractTest(unittest.TestCase):
    def test_global_keyword_scan_covers_constructor_arguments(self):
        repo = STUDY_ROOT / "repair_study" / "mutation_workspace" / "CVE-2025-64512" / "repo"
        names = all_keyword_params(repo)
        self.assertIn("caching", names)
        self.assertIn("widths", names)


class SelectionTest(unittest.TestCase):
    def test_docstring_selection_is_bounded_and_excludes_tests(self):
        repo = STUDY_ROOT / "repair_study" / "mutation_workspace" / "CVE-2026-42310" / "repo"
        task_dir = STUDY_ROOT / "repair_study" / "vendor" / "cve-bench" / "tasks" / "CVE-2026-42310"
        sites = select_docstring_sites(
            repo, task_dir, ["src/PIL/PdfParser.py", "src/PIL/PdfImagePlugin.py"], ["src/PIL/PdfParser.py"]
        )
        self.assertLessEqual(len(sites), 4)
        self.assertTrue(all(not site["file"].startswith("Tests/") for site in sites))
        self.assertTrue(all(site["path"] for site in sites))

    def test_function_selection_is_private_camelcase_and_bounded(self):
        repo = STUDY_ROOT / "repair_study" / "mutation_workspace" / "CVE-2026-42310" / "repo"
        task_dir = STUDY_ROOT / "repair_study" / "vendor" / "cve-bench" / "tasks" / "CVE-2026-42310"
        mapping, selected, _ = FunctionSelector(repo, task_dir).select(
            ["src/PIL/PdfParser.py", "src/PIL/PdfImagePlugin.py"], ["src/PIL/PdfParser.py"]
        )
        self.assertLessEqual(len(mapping), 6)
        self.assertEqual(set(mapping), {site["old"] for site in selected})
        for old, new in mapping.items():
            self.assertTrue(old.startswith("_") and not old.startswith("__"))
            self.assertNotIn("_", new)
            self.assertTrue(new[0].islower())
            self.assertTrue(new.isidentifier())


if __name__ == "__main__":
    unittest.main()
