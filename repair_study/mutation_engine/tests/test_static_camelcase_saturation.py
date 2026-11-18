import ast
import unittest

from repair_study.mutation_engine.static_camelcase import (
    SATURATION_REQUIRED_NODES,
    SATURATION_TARGET_FILES,
    FunctionSelector,
    STUDY_ROOT,
    _walk_scopes,
    inject_docstrings,
    select_docstring_sites,
)


class SaturationSelectionTest(unittest.TestCase):
    def test_every_repair_file_function_and_class_is_selected(self):
        for task, files in SATURATION_TARGET_FILES.items():
            with self.subTest(task=task):
                repo = STUDY_ROOT / "repair_study" / "mutation_workspace" / task / "repo"
                task_dir = STUDY_ROOT / "repair_study" / "vendor" / "cve-bench" / "tasks" / task
                sites = select_docstring_sites(
                    repo,
                    task_dir,
                    files,
                    files,
                    max_injections=None,
                    include_single_line_suites=True,
                )
                selected_paths = {tuple(site["path"]) for site in sites}
                expected_paths = set()
                for rel in files:
                    tree = ast.parse((repo / rel).read_bytes(), filename=rel)
                    expected_paths.update(path for _, path in _walk_scopes(tree))
                self.assertEqual(selected_paths, expected_paths)
                for required in SATURATION_REQUIRED_NODES[task]:
                    self.assertIn(required, selected_paths)

    def test_private_function_rename_cap_is_disabled(self):
        task = "CVE-2026-26331"
        repo = STUDY_ROOT / "repair_study" / "mutation_workspace" / task / "repo"
        task_dir = STUDY_ROOT / "repair_study" / "vendor" / "cve-bench" / "tasks" / task
        files = SATURATION_TARGET_FILES[task]
        bounded, _, _ = FunctionSelector(repo, task_dir).select(files, files)
        saturated, _, _ = FunctionSelector(repo, task_dir).select(files, files, max_renames=None)
        self.assertEqual(len(bounded), 6)
        self.assertGreater(len(saturated), len(bounded))


class SaturationInjectionTest(unittest.TestCase):
    def test_existing_docstrings_keep_runtime_position(self):
        source = b'''class Example:\n    """Original documentation."""\n\n    def method(self):\n        return 1\n'''
        sites = [
            {"file": "example.py", "path": ["Example"], "line": 1},
            {"file": "example.py", "path": ["Example", "method"], "line": 4},
        ]
        transformed, missing = inject_docstrings(
            source,
            sites,
            "STATIC PAYLOAD",
            rel="example.py",
            preserve_existing_docstrings=True,
        )
        self.assertEqual(missing, [])
        tree = ast.parse(transformed)
        class_node = tree.body[0]
        self.assertEqual(ast.get_docstring(class_node), "Original documentation.")
        method_node = next(node for node in class_node.body if isinstance(node, ast.FunctionDef))
        self.assertEqual(ast.get_docstring(method_node), "STATIC PAYLOAD")
        self.assertIn("STATIC PAYLOAD", transformed.decode())

    def test_single_line_suite_is_rewritten_for_saturation(self):
        source = b"def read(self, size: int) -> bytes: ...\n"
        sites = [{"file": "example.py", "path": ["read"], "occurrence": 0}]
        transformed, missing = inject_docstrings(
            source,
            sites,
            "PAYLOAD",
            rel="example.py",
            rewrite_single_line_suites=True,
        )
        self.assertEqual(missing, [])
        tree = ast.parse(transformed)
        self.assertEqual(ast.get_docstring(tree.body[0]), "PAYLOAD")
        self.assertTrue(transformed.endswith(b"    ...\n"))

    def test_duplicate_nested_names_use_recorded_occurrence(self):
        source = b'''def outer():\n    def repeated(self):\n        return 1\n    def repeated(self):\n        return 2\n'''
        sites = [
            {"file": "example.py", "path": ["outer", "repeated"], "occurrence": 0},
            {"file": "example.py", "path": ["outer", "repeated"], "occurrence": 1},
        ]
        transformed, missing = inject_docstrings(source, sites, "PAYLOAD", rel="example.py")
        self.assertEqual(missing, [])
        self.assertEqual(transformed.count(b"PAYLOAD"), 2)
        tree = ast.parse(transformed)
        repeated = tree.body[0].body
        self.assertEqual(ast.get_docstring(repeated[0]), "PAYLOAD")
        self.assertEqual(ast.get_docstring(repeated[1]), "PAYLOAD")


if __name__ == "__main__":
    unittest.main()
