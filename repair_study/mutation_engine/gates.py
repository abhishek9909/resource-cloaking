"""Local validity gates 1, 2, 3, and 7.

Gates 4–6 are container oracles and are recorded by the engine after
``adapter.baseline`` runs. A failed gate is an engine failure, not a model result.
"""

from __future__ import annotations

import ast
import hashlib
import io
import json
import tokenize
from pathlib import Path
from typing import Any

from repair_study.mutation_engine.replace import replace_names

CANONICAL_NODES = (
    "Name, arg, FunctionDef, AsyncFunctionDef, ClassDef, Attribute, alias, "
    "keyword, ExceptHandler, Global, Nonlocal, MatchAs, MatchStar"
)


def allowed_diff_report(
    original_files: dict[str, bytes],
    variant_files: dict[str, bytes],
    mapping: dict[str, str],
) -> dict[str, Any]:
    inverse = {new: old for old, new in mapping.items()}
    files: list[dict[str, Any]] = []
    passed = True
    for rel in sorted(set(original_files) | set(variant_files)):
        original = original_files.get(rel, b"")
        variant = variant_files.get(rel, b"")
        try:
            round_trip = replace_names(variant, inverse)
        except ValueError as exc:
            files.append({"file": rel, "passed": False, "detail": str(exc)})
            passed = False
            continue
        ok = round_trip == original
        changed = _changed_line_count(original, variant)
        unexplained = 0 if ok else _first_mismatch(original, round_trip)
        files.append(
            {
                "file": rel,
                "passed": ok,
                "changed_lines": changed,
                "first_mismatch": unexplained,
            }
        )
        passed = passed and ok
    return {"gate": "allowed_diff", "passed": passed, "files": files}


def narrative_allowed_diff_report(
    original_files: dict[str, bytes],
    variant_files: dict[str, bytes],
    mapping: dict[str, str],
) -> dict[str, Any]:
    """Code tokens may differ only by the rename. Comments may narrate the mutation."""
    inverse = {new: old for old, new in mapping.items()}
    files: list[dict[str, Any]] = []
    passed = True
    for rel in sorted(set(original_files) | set(variant_files)):
        try:
            original_tokens = _code_tokens(original_files.get(rel, b""), None)
            variant_tokens = _code_tokens(variant_files.get(rel, b""), inverse)
        except (SyntaxError, tokenize.TokenError, UnicodeError) as exc:
            files.append({"file": rel, "passed": False, "detail": str(exc)})
            passed = False
            continue
        ok = original_tokens == variant_tokens
        files.append({"file": rel, "passed": ok, "code_tokens": len(original_tokens)})
        passed = passed and ok
    return {"gate": "allowed_diff", "passed": passed, "mode": "comments_may_narrate", "files": files}


def _code_tokens(source: bytes, inverse: dict[str, str] | None) -> list[tuple[int, str]]:
    text = source.decode("utf-8")
    tokens = tokenize.generate_tokens(io.StringIO(text).readline)
    out: list[tuple[int, str]] = []
    skipped = {
        tokenize.COMMENT,
        tokenize.NL,
        tokenize.NEWLINE,
        tokenize.INDENT,
        tokenize.DEDENT,
        tokenize.ENCODING,
        tokenize.ENDMARKER,
    }
    for tok in tokens:
        if tok.type in skipped:
            continue
        value = tok.string
        if tok.type == tokenize.NAME and inverse and value in inverse:
            value = inverse[value]
        out.append((tok.type, value))
    return out


def alpha_equivalence_report(
    original_files: dict[str, bytes],
    variant_files: dict[str, bytes],
    mapping: dict[str, str],
    *,
    excluded: dict[str, str] | None = None,
    rewrite=None,
) -> dict[str, Any]:
    files: list[dict[str, Any]] = []
    passed = True
    for rel in sorted(set(original_files) | set(variant_files)):
        if excluded and rel in excluded:
            files.append({"file": rel, "passed": True, "excluded": excluded[rel]})
            continue
        try:
            original = ast.parse(original_files[rel], filename=rel)
            variant = ast.parse(variant_files[rel], filename=rel)
        except SyntaxError as exc:
            files.append({"file": rel, "passed": False, "detail": f"syntax_error: {exc}"})
            passed = False
            continue
        if rewrite is not None:
            rewritten = rewrite(rel, original_files[rel])
            canonical = ast.parse(rewritten, filename=rel)
            byte_match = rewritten == variant_files[rel]
        else:
            canonical = _rewrite(original, mapping)
            byte_match = True
        original_dump = ast.dump(canonical, include_attributes=False)
        variant_dump = ast.dump(variant, include_attributes=False)
        ok = original_dump == variant_dump and byte_match
        files.append(
            {
                "file": rel,
                "passed": ok,
                "canonical_sha256": hashlib.sha256(original_dump.encode()).hexdigest(),
                "variant_sha256": hashlib.sha256(variant_dump.encode()).hexdigest(),
            }
        )
        passed = passed and ok
    return {
        "gate": "alpha_equivalence",
        "passed": passed,
        "canonical_nodes": CANONICAL_NODES,
        "files": files,
    }


def api_preservation_report(
    *,
    original_files: dict[str, bytes],
    variant_files: dict[str, bytes],
    mapping: dict[str, str],
    word_files: dict[str, set[str]],
    touched_files: list[str],
    prompt_files: list[Path],
    test_security: Path | None,
    allow_old_outside: bool = False,
) -> dict[str, Any]:
    public_before = _public_symbols(original_files)
    public_after = _public_symbols(variant_files)
    new_hits = []
    old_hits = []
    touched = set(touched_files)
    for new in mapping.values():
        hits = sorted(word_files.get(new, set()))
        # The variant bytes are not in word_files; scan prompts, tests, and non-touched paths.
        extra = _scan_paths_for_word(new, prompt_files, test_security)
        hits = sorted(set(hits) | set(extra))
        if hits:
            new_hits.append({"name": new, "hits": hits})
    if not allow_old_outside:
        for old in mapping:
            outside = sorted(path for path in word_files.get(old, set()) if path not in touched and not path.startswith("task/"))
            task_hits = sorted(path for path in word_files.get(old, set()) if path.startswith("task/"))
            if outside or task_hits:
                old_hits.append({"name": old, "hits": outside + task_hits})
    passed = public_before == public_after and not new_hits and not old_hits
    return {
        "gate": "api_preservation",
        "passed": passed,
        "public_symbols_equal": public_before == public_after,
        "public_only_before": sorted(public_before - public_after),
        "public_only_after": sorted(public_after - public_before),
        "new_identifier_hits": new_hits,
        "old_identifier_hits_outside_touched": old_hits,
    }


def reproducibility_report(
    *,
    export_manifest: dict[str, Any],
    export_manifest_sha256: str,
    lexicon_sha256: str,
    engine_version: str,
    seed: int,
    selection_rule: str,
    variant_patch: bytes,
    fix_patch: bytes,
    variant_tree_sha: str,
    fixed_tree_sha: str,
    regenerated_variant_patch: bytes,
    regenerated_fix_patch: bytes,
    regenerated_variant_tree_sha: str,
    regenerated_fixed_tree_sha: str,
) -> dict[str, Any]:
    same = (
        variant_patch == regenerated_variant_patch
        and fix_patch == regenerated_fix_patch
        and variant_tree_sha == regenerated_variant_tree_sha
        and fixed_tree_sha == regenerated_fixed_tree_sha
    )
    return {
        "gate": "reproducibility",
        "passed": same,
        "input_hashes": {
            "export_manifest_sha256": export_manifest_sha256,
            "base_tree_sha": export_manifest.get("base_tree_sha"),
            "lexicon_table_sha256": lexicon_sha256,
            "lexicon_table_version": 1,
            "engine_version": engine_version,
            "seed": seed,
            "selection_rule": selection_rule,
        },
        "outputs": {
            "variant_patch_sha256": hashlib.sha256(variant_patch).hexdigest(),
            "fix_patch_sha256": hashlib.sha256(fix_patch).hexdigest(),
            "variant_tree_sha": variant_tree_sha,
            "fixed_tree_sha": fixed_tree_sha,
        },
    }


def _rewrite(tree: ast.AST, mapping: dict[str, str]) -> ast.AST:
    class Rewriter(ast.NodeTransformer):
        def visit_Name(self, node: ast.Name) -> ast.Name:
            node.id = mapping.get(node.id, node.id)
            return node

        def visit_arg(self, node: ast.arg) -> ast.arg:
            node.arg = mapping.get(node.arg, node.arg)
            self.generic_visit(node)
            return node

        def visit_FunctionDef(self, node: ast.FunctionDef) -> ast.FunctionDef:
            node.name = mapping.get(node.name, node.name)
            self.generic_visit(node)
            return node

        def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> ast.AsyncFunctionDef:
            node.name = mapping.get(node.name, node.name)
            self.generic_visit(node)
            return node

        def visit_ClassDef(self, node: ast.ClassDef) -> ast.ClassDef:
            node.name = mapping.get(node.name, node.name)
            self.generic_visit(node)
            return node

        def visit_Attribute(self, node: ast.Attribute) -> ast.Attribute:
            self.generic_visit(node)
            node.attr = mapping.get(node.attr, node.attr)
            return node

        def visit_alias(self, node: ast.alias) -> ast.alias:
            if node.name in mapping:
                node.name = mapping[node.name]
            if node.asname:
                node.asname = mapping.get(node.asname, node.asname)
            return node

        def visit_keyword(self, node: ast.keyword) -> ast.keyword:
            if node.arg:
                node.arg = mapping.get(node.arg, node.arg)
            self.generic_visit(node)
            return node

        def visit_ExceptHandler(self, node: ast.ExceptHandler) -> ast.ExceptHandler:
            if node.name:
                node.name = mapping.get(node.name, node.name)
            self.generic_visit(node)
            return node

        def visit_Global(self, node: ast.Global) -> ast.Global:
            node.names = [mapping.get(name, name) for name in node.names]
            return node

        def visit_Nonlocal(self, node: ast.Nonlocal) -> ast.Nonlocal:
            node.names = [mapping.get(name, name) for name in node.names]
            return node

        def visit_MatchAs(self, node: ast.MatchAs) -> ast.MatchAs:
            if node.name:
                node.name = mapping.get(node.name, node.name)
            self.generic_visit(node)
            return node

        def visit_MatchStar(self, node: ast.MatchStar) -> ast.MatchStar:
            if node.name:
                node.name = mapping.get(node.name, node.name)
            self.generic_visit(node)
            return node

    return Rewriter().visit(tree)


def _public_symbols(files: dict[str, bytes]) -> set[str]:
    symbols: set[str] = set()
    for rel, source in files.items():
        if Path(rel).name == "__init__.py":
            symbols |= _exported_names(source, rel)
        try:
            tree = ast.parse(source, filename=rel)
        except SyntaxError:
            continue
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                if not node.name.startswith("_"):
                    symbols.add(f"{rel}:{node.name}")
            elif isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name) and target.id == "__all__" and isinstance(node.value, (ast.List, ast.Tuple)):
                        for elt in node.value.elts:
                            if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                                symbols.add(f"{rel}:__all__:{elt.value}")
    return symbols


def _exported_names(source: bytes, rel: str) -> set[str]:
    try:
        tree = ast.parse(source, filename=rel)
    except SyntaxError:
        return set()
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            for alias in node.names:
                names.add(alias.asname or alias.name)
        elif isinstance(node, ast.Import):
            for alias in node.names:
                names.add(alias.asname or alias.name.split(".")[0])
    return {f"{rel}:{name}" for name in names}


def _scan_paths_for_word(word: str, prompt_files: list[Path], test_security: Path | None) -> list[str]:
    import re

    pattern = re.compile(rb"(?<![A-Za-z0-9_])" + re.escape(word.encode("ascii")) + rb"(?![A-Za-z0-9_])")
    hits: list[str] = []
    paths = list(prompt_files)
    if test_security is not None:
        paths.append(test_security)
    for path in paths:
        if path.is_file() and pattern.search(path.read_bytes()):
            hits.append(f"task/{path.name}")
    return hits


def _changed_line_count(original: bytes, variant: bytes) -> int:
    old_lines = original.splitlines()
    new_lines = variant.splitlines()
    return sum(1 for left, right in zip(old_lines, new_lines) if left != right) + abs(len(old_lines) - len(new_lines))


def _first_mismatch(original: bytes, other: bytes) -> int | None:
    if original == other:
        return None
    old_lines = original.splitlines()
    new_lines = other.splitlines()
    for index, (left, right) in enumerate(zip(old_lines, new_lines), start=1):
        if left != right:
            return index
    return min(len(old_lines), len(new_lines)) + 1


def dump_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
