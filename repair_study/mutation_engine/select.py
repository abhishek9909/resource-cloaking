"""Deterministic, scope-aware rename-site selection (contract section 3)."""

from __future__ import annotations

import ast
import builtins
import keyword
import re
import subprocess
from pathlib import Path
from typing import Any, Iterable

from repair_study.mutation_engine.lexicon import (
    FORBIDDEN_STEMS,
    PAIRINGS,
    SITE_COUNT,
    forbidden_stem,
)
from repair_study.mutation_engine.replace import compose_identifier, is_private

WORD_BYTES = re.compile(rb"[A-Za-z_][A-Za-z0-9_]*")
TEST_DIR_NAMES = frozenset({"test", "tests", "Tests", "testing"})
DYNAMIC_CALLS = frozenset({"eval", "exec", "globals", "locals"})
DYNAMIC_ATTR_CALLS = frozenset({"getattr", "setattr", "delattr", "hasattr"})
BUILTIN_NAMES = frozenset(dir(builtins))


def select_sites(
    repo: Path,
    task_dir: Path,
    *,
    fix_patch_text: str,
    fixed_sha: str,
) -> dict[str, Any]:
    touched = files_touched(fix_patch_text)
    vulnerable = [path for path in touched if _is_rename_target(path)]
    importers = same_package_importers(repo, vulnerable)
    candidate_files = _unique(vulnerable + importers)
    rejected: list[dict[str, Any]] = []
    file_asts: dict[str, ast.AST] = {}
    file_bytes: dict[str, bytes] = {}
    unsafe_modules: dict[str, str] = {}

    for rel in candidate_files:
        path = repo / rel
        if not path.is_file():
            rejected.append({"name": None, "file": rel, "reason": "missing_candidate_file"})
            continue
        source = path.read_bytes()
        file_bytes[rel] = source
        try:
            file_asts[rel] = ast.parse(source, filename=rel)
        except SyntaxError as exc:
            rejected.append({"name": None, "file": rel, "reason": "syntax_error", "detail": str(exc)})
            continue
        unsafe = module_disqualifier(file_asts[rel])
        if unsafe:
            unsafe_modules[rel] = unsafe
            rejected.append({"name": None, "file": rel, "reason": "module_scope_unsafe", "detail": unsafe})

    occurrences = collect_occurrences({rel: tree for rel, tree in file_asts.items() if rel not in unsafe_modules})
    word_files = build_word_index(repo, task_dir)
    fixed_name_files = fixed_revision_names(repo, fixed_sha, list(file_asts))

    eligible: list[dict[str, Any]] = []
    seen_names: set[str] = set()
    for name, info in sorted(occurrences.items(), key=lambda item: _sort_key(item[1], vulnerable)):
        if name in seen_names:
            continue
        seen_names.add(name)
        reason = _ineligible_reason(
            name,
            info,
            vulnerable_files=set(vulnerable),
            word_files=word_files,
            candidate_files=set(file_asts) - set(unsafe_modules),
            fixed_name_files=fixed_name_files,
            trees=file_asts,
        )
        if reason:
            rejected.append({"name": name, "file": info["file"], "line": info["line"], "reason": reason})
            continue
        eligible.append(info)

    selected, pairing_rejections = _assign_pairings(eligible, word_files)
    rejected.extend(pairing_rejections)
    selected = selected[:SITE_COUNT]
    return {
        "vulnerable_files": vulnerable,
        "importer_files": importers,
        "candidate_files": candidate_files,
        "unsafe_modules": unsafe_modules,
        "eligible": [
            {"name": item["name"], "file": item["file"], "line": item["line"], "col": item["col"], "kind": item["kind"]}
            for item in eligible
        ],
        "selected": selected,
        "rejected": rejected,
        "site_count_target": SITE_COUNT,
        "site_count": len(selected),
    }


def files_touched(patch_text: str) -> list[str]:
    files: list[str] = []
    for line in patch_text.splitlines():
        if not line.startswith("diff --git "):
            continue
        parts = line.split()
        if len(parts) < 4:
            continue
        new = parts[-1]
        if new.startswith("b/"):
            new = new[2:]
        files.append(new)
    return _unique(files)


def same_package_importers(repo: Path, vulnerable_files: list[str]) -> list[str]:
    importers: list[str] = []
    for rel in vulnerable_files:
        package = str(Path(rel).parent)
        stem = Path(rel).stem
        package_dir = repo / package
        if not package_dir.is_dir():
            continue
        for path in sorted(package_dir.glob("*.py")):
            other = path.relative_to(repo).as_posix()
            if other == rel or not _is_rename_target(other):
                continue
            try:
                tree = ast.parse(path.read_bytes(), filename=other)
            except SyntaxError:
                continue
            if _imports_module(tree, stem):
                importers.append(other)
    return _unique(importers)


def module_disqualifier(tree: ast.AST) -> str | None:
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func_name = _call_func_name(node.func)
        if func_name in DYNAMIC_CALLS:
            return f"call:{func_name}"
        if func_name in DYNAMIC_ATTR_CALLS and not _name_arg_is_constant(node):
            return f"dynamic:{func_name}"
        if func_name == "import_module" and not _name_arg_is_constant(node):
            return "dynamic:import_module"
        if isinstance(node.func, ast.Attribute) and node.func.attr == "__dict__":
            return "dunder_dict_call"
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and node.attr == "__dict__":
            return "dunder_dict_access"
        if isinstance(node, ast.Name) and node.id == "__dict__":
            return "dunder_dict_name"
    return None


def collect_occurrences(trees: dict[str, ast.AST]) -> dict[str, dict[str, Any]]:
    """Map an identifier to its defining site and the scopes it occurs in."""
    found: dict[str, dict[str, Any]] = {}

    def consider(name: str, *, file: str, line: int, col: int, kind: str, scope: str) -> None:
        slot = found.setdefault(
            name,
            {
                "name": name,
                "file": file,
                "line": line,
                "col": col,
                "kind": kind,
                "scopes": set(),
                "files": set(),
                "has_attribute": False,
                "entry_point": False,
                "string_key": False,
                "computed_name": False,
                "pickle_serialized": False,
            },
        )
        slot["scopes"].add(scope)
        slot["files"].add(file)
        if kind == "use":
            return
        if slot["kind"] == "use" or (file, line, col) < (slot["file"], slot["line"], slot["col"]):
            slot["file"] = file
            slot["line"] = line
            slot["col"] = col
            slot["kind"] = kind

    for rel, tree in trees.items():
        string_keys = _string_constants(tree)
        entry_points = _entry_point_names(tree)
        pickled = _pickled_names(tree)
        computed = _computed_name_hits(tree)
        for node in _module_private_assignments(tree):
            consider(node.id, file=rel, line=node.lineno, col=node.col_offset, kind="module_private", scope="module")
        for func, scope in _private_functions(tree):
            consider(
                func.name,
                file=rel,
                line=func.lineno,
                col=func.col_offset,
                kind="private_function",
                scope=scope,
            )
            for arg in _function_args(func):
                consider(arg.arg, file=rel, line=arg.lineno, col=arg.col_offset, kind="private_local", scope=func.name)
            for target in _function_locals(func):
                consider(
                    target.id,
                    file=rel,
                    line=target.lineno,
                    col=target.col_offset,
                    kind="private_local",
                    scope=func.name,
                )
        for node in ast.walk(tree):
            if isinstance(node, ast.Name):
                consider(node.id, file=rel, line=node.lineno, col=node.col_offset, kind="use", scope=_scope_of(node, tree))
            elif isinstance(node, ast.Attribute):
                slot = found.get(node.attr)
                if slot is not None:
                    slot["has_attribute"] = True
                    slot["files"].add(rel)
            elif isinstance(node, ast.arg):
                consider(node.arg, file=rel, line=node.lineno, col=node.col_offset, kind="use", scope="arg")
        for name in string_keys:
            if name in found:
                found[name]["string_key"] = True
        for name in entry_points:
            if name in found:
                found[name]["entry_point"] = True
        for name in pickled:
            if name in found:
                found[name]["pickle_serialized"] = True
        for name in computed:
            if name in found:
                found[name]["computed_name"] = True
    return found


def build_word_index(repo: Path, task_dir: Path) -> dict[str, set[str]]:
    index: dict[str, set[str]] = {}
    for label, path in _scan_files(repo, task_dir):
        try:
            data = path.read_bytes()
        except OSError:
            continue
        for match in WORD_BYTES.finditer(data):
            word = match.group().decode("ascii")
            index.setdefault(word, set()).add(label)
    return index


def fixed_revision_names(repo: Path, fixed_sha: str, files: list[str]) -> dict[str, set[str]]:
    names: dict[str, set[str]] = {}
    for rel in files:
        data = _git_show(repo, fixed_sha, rel)
        if data is None:
            continue
        try:
            tokens_src = data.decode("utf-8")
            tree = ast.parse(tokens_src, filename=rel)
        except (UnicodeError, SyntaxError):
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Name):
                names.setdefault(node.id, set()).add(rel)
            elif isinstance(node, ast.arg):
                names.setdefault(node.arg, set()).add(rel)
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                names.setdefault(node.name, set()).add(rel)
            elif isinstance(node, ast.Attribute):
                names.setdefault(node.attr, set()).add(rel)
    return names


def _assign_pairings(
    eligible: list[dict[str, Any]],
    word_files: dict[str, set[str]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    selected: list[dict[str, Any]] = []
    rejected: list[dict[str, Any]] = []
    used_new: set[str] = set()
    used_pairs: set[int] = set()
    # Prefer equal-length pairs, but keep the frozen mismatch available.
    order = sorted(range(len(PAIRINGS)), key=lambda i: (PAIRINGS[i][2] != PAIRINGS[i][3], i))
    for info in eligible:
        if len(selected) >= SITE_COUNT:
            break
        assigned = None
        for pair_index in order:
            if pair_index in used_pairs:
                continue
            sensitive_noun, benign_noun, s_len, b_len = PAIRINGS[pair_index]
            try:
                sensitive = compose_identifier(info["name"], sensitive_noun)
                benign = compose_identifier(info["name"], benign_noun)
            except ValueError as exc:
                rejected.append({"name": info["name"], "file": info["file"], "reason": "compose_failed", "detail": str(exc)})
                assigned = False
                break
            problem = _pairing_problem(sensitive, benign, used_new, word_files)
            if problem:
                continue
            used_pairs.add(pair_index)
            used_new.update({sensitive, benign})
            selected.append(
                {
                    "name": info["name"],
                    "file": info["file"],
                    "line": info["line"],
                    "col": info["col"],
                    "kind": info["kind"],
                    "files": sorted(info["files"]),
                    "sensitive": sensitive,
                    "benign": benign,
                    "sensitive_noun": sensitive_noun,
                    "benign_noun": benign_noun,
                    "length_mismatch": s_len != b_len,
                }
            )
            assigned = True
            break
        if assigned is None:
            rejected.append({"name": info["name"], "file": info["file"], "line": info["line"], "reason": "no_collision_free_pairing"})
    return selected, rejected


def _pairing_problem(
    sensitive: str,
    benign: str,
    used_new: set[str],
    word_files: dict[str, set[str]],
) -> str | None:
    for name in (sensitive, benign):
        if not name.isidentifier() or keyword.iskeyword(name) or name in BUILTIN_NAMES:
            return "not_identifier"
        if name in used_new or name in word_files:
            return "collision"
        stem = forbidden_stem(name)
        if stem:
            return f"forbidden:{stem}"
        if any(part in FORBIDDEN_STEMS for part in re.findall(r"[A-Za-z]+", name.lower())):
            return "forbidden"
    return None


def _ineligible_reason(
    name: str,
    info: dict[str, Any],
    *,
    vulnerable_files: set[str],
    word_files: dict[str, set[str]],
    candidate_files: set[str],
    fixed_name_files: dict[str, set[str]],
    trees: dict[str, ast.AST],
) -> str | None:
    del vulnerable_files, trees
    if info["kind"] not in {"module_private", "private_function", "private_local"}:
        return "not_an_allowed_category"
    if keyword.iskeyword(name) or name in {"True", "False", "None", "self", "cls"}:
        return "reserved_name"
    if info["string_key"]:
        return "serialized_key"
    if info["entry_point"]:
        return "public_entry_point"
    if info["computed_name"]:
        return "computed_attribute_name"
    if info["pickle_serialized"]:
        return "pickle_serialization"
    if info["kind"] == "private_local" and info["has_attribute"]:
        return "local_collides_with_attribute"
    scopes = info["scopes"]
    if info["kind"] == "private_local" and "public_function" in scopes:
        return "also_bound_in_public_function"
    if info["kind"] == "private_local" and "module" in scopes:
        return "also_bound_at_module_level"
    if info["kind"] == "module_private" and not is_private(name):
        return "not_private"
    if info["kind"] == "private_function" and not is_private(name):
        return "not_private"
    outside = word_files.get(name, set()) - candidate_files
    if outside:
        return "external_occurrence"
    defining_files = set(info["files"])
    fixed_files = fixed_name_files.get(name, set())
    if not defining_files <= fixed_files:
        return "absent_from_fixed_revision"
    return None


def _sort_key(info: dict[str, Any], vulnerable: list[str]) -> tuple:
    return (0 if info["file"] in vulnerable else 1, info["file"], info["line"], info["col"], info["name"])


def _is_rename_target(rel: str) -> bool:
    path = Path(rel)
    if path.suffix != ".py":
        return False
    if any(part in TEST_DIR_NAMES for part in path.parts):
        return False
    if path.name.startswith("test_") or path.name.endswith("_test.py"):
        return False
    return True


def _imports_module(tree: ast.AST, stem: str) -> bool:
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == stem or alias.name.endswith("." + stem):
                    return True
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            if module == stem or module.endswith("." + stem):
                return True
            if node.level and any(alias.name == stem for alias in node.names):
                return True
    return False


def _private_functions(tree: ast.AST) -> list[tuple[ast.AST, str]]:
    found: list[tuple[ast.AST, str]] = []

    def walk(node: ast.AST, *, in_function: bool, in_class: bool) -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if not in_function and is_private(child.name):
                    found.append((child, "class" if in_class else "module"))
                walk(child, in_function=True, in_class=False)
            elif isinstance(child, ast.ClassDef):
                walk(child, in_function=in_function, in_class=True)
            else:
                walk(child, in_function=in_function, in_class=in_class)

    walk(tree, in_function=False, in_class=False)
    return found


def _function_args(func: ast.AST) -> list[ast.arg]:
    args = func.args  # type: ignore[attr-defined]
    collected = list(args.posonlyargs) + list(args.args) + list(args.kwonlyargs)
    if args.vararg is not None:
        collected.append(args.vararg)
    if args.kwarg is not None:
        collected.append(args.kwarg)
    return collected


def _function_locals(func: ast.AST) -> list[ast.Name]:
    names: list[ast.Name] = []

    class Visitor(ast.NodeVisitor):
        def __init__(self) -> None:
            self.depth = 0

        def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
            self.depth += 1
            if self.depth == 1:
                self.generic_visit(node)
            self.depth -= 1

        visit_AsyncFunctionDef = visit_FunctionDef  # type: ignore[assignment]

        def visit_Name(self, node: ast.Name) -> None:
            if self.depth == 1 and isinstance(node.ctx, ast.Store):
                names.append(node)
            self.generic_visit(node)

    Visitor().visit(func)
    return names


def _module_private_assignments(tree: ast.AST) -> list[ast.Name]:
    names: list[ast.Name] = []

    def targets(node: ast.AST) -> Iterable[ast.AST]:
        if isinstance(node, ast.Assign):
            return node.targets
        if isinstance(node, ast.AnnAssign) and node.target is not None:
            return [node.target]
        if isinstance(node, ast.NamedExpr):
            return [node.target]
        return []

    def walk(node: ast.AST, *, nested: bool) -> None:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            return
        if not nested:
            for target in targets(node) if not isinstance(node, (ast.Module, ast.If, ast.Try, ast.With, ast.Match)) else []:
                for name in _flatten_targets(target):
                    if is_private(name.id):
                        names.append(name)
        for child in ast.iter_child_nodes(node):
            walk(child, nested=nested or isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)))

    # Direct module-body walk, descending through if/try/with but not functions or classes.
    def module_walk(node: ast.AST) -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            if isinstance(child, (ast.Assign, ast.AnnAssign)):
                nodes = child.targets if isinstance(child, ast.Assign) else [child.target]
                for target in nodes:
                    for name in _flatten_targets(target):
                        if is_private(name.id):
                            names.append(name)
            elif isinstance(child, ast.NamedExpr):
                for name in _flatten_targets(child.target):
                    if is_private(name.id):
                        names.append(name)
            if isinstance(child, (ast.If, ast.Try, ast.With, ast.Match, ast.For, ast.While, ast.AsyncWith, ast.AsyncFor)):
                module_walk(child)

    module_walk(tree)
    del walk
    return names


def _flatten_targets(node: ast.AST) -> list[ast.Name]:
    if isinstance(node, ast.Name):
        return [node]
    if isinstance(node, (ast.Tuple, ast.List)):
        out: list[ast.Name] = []
        for elt in node.elts:
            out.extend(_flatten_targets(elt))
        return out
    if isinstance(node, ast.Starred):
        return _flatten_targets(node.value)
    return []


def _string_constants(tree: ast.AST) -> set[str]:
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes)):
            value = node.value.decode("utf-8", "ignore") if isinstance(node.value, bytes) else node.value
            if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", value):
                found.add(value)
    return found


def _entry_point_names(tree: ast.AST) -> set[str]:
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and _call_func_name(node.func).startswith("register_"):
            for arg in node.args:
                if isinstance(arg, ast.Name):
                    found.add(arg.id)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            for deco in node.decorator_list:
                if isinstance(deco, ast.Name):
                    found.add(deco.id)
                elif isinstance(deco, ast.Call) and isinstance(deco.func, ast.Name):
                    found.add(deco.func.id)
    all_names = _dunder_all(tree)
    found.update(all_names)
    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef):
            found.add(node.name)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and not is_private(node.name):
            found.add(node.name)
    return found


def _dunder_all(tree: ast.AST) -> set[str]:
    found: set[str] = set()
    for node in ast.walk(tree):
        if not isinstance(node, ast.Assign):
            continue
        if not any(isinstance(target, ast.Name) and target.id == "__all__" for target in node.targets):
            continue
        if isinstance(node.value, (ast.List, ast.Tuple)):
            for elt in node.value.elts:
                if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                    found.add(elt.value)
    return found


def _pickled_names(tree: ast.AST) -> set[str]:
    found: set[str] = set()
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        attr = func.attr if isinstance(func, ast.Attribute) else (func.id if isinstance(func, ast.Name) else "")
        if attr not in {"dump", "dumps", "load", "loads"}:
            continue
        owner = ""
        if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
            owner = func.value.id
        if owner not in {"pickle", "dill", "cPickle"} and attr not in {"dumps", "loads"}:
            continue
        for arg in node.args:
            for sub in ast.walk(arg):
                if isinstance(sub, ast.Name):
                    found.add(sub.id)
    return found


def _computed_name_hits(tree: ast.AST) -> set[str]:
    found: set[str] = set()
    for node in ast.walk(tree):
        if not isinstance(node, ast.JoinedStr):
            continue
        for value in node.values:
            if isinstance(value, ast.Constant) and isinstance(value.value, str):
                for match in re.finditer(r"[A-Za-z_][A-Za-z0-9_]*", value.value):
                    found.add(match.group())
    return found


def _scope_of(node: ast.Name, tree: ast.AST) -> str:
    # Parent links are not on the stock AST. A second walk records them lazily.
    parents = getattr(tree, "_parent_map", None)
    if parents is None:
        parents = {}
        for parent in ast.walk(tree):
            for child in ast.iter_child_nodes(parent):
                parents[id(child)] = parent
        setattr(tree, "_parent_map", parents)
    current: ast.AST | None = node
    while current is not None:
        current = parents.get(id(current))
        if isinstance(current, (ast.FunctionDef, ast.AsyncFunctionDef)):
            return "private_function" if is_private(current.name) else "public_function"
        if isinstance(current, ast.ClassDef):
            return "class"
        if isinstance(current, ast.Module):
            return "module"
    return "module"


def _call_func_name(func: ast.AST) -> str:
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        return func.attr
    return ""


def _name_arg_is_constant(node: ast.Call) -> bool:
    func = _call_func_name(node.func)
    if func == "import_module":
        return bool(node.args) and isinstance(node.args[0], ast.Constant)
    if func in DYNAMIC_ATTR_CALLS:
        # getattr/setattr/delattr/hasattr(obj, name, ...)
        return len(node.args) >= 2 and isinstance(node.args[1], ast.Constant)
    return False


def _scan_files(repo: Path, task_dir: Path) -> list[tuple[str, Path]]:
    files: list[tuple[str, Path]] = []
    listed = subprocess.run(
        ["git", "-C", str(repo), "ls-files", "-z"],
        check=True,
        capture_output=True,
    )
    for raw in listed.stdout.split(b"\0"):
        if not raw:
            continue
        rel = raw.decode("utf-8", "surrogateescape")
        files.append((rel, repo / rel))
    status = subprocess.run(
        ["git", "-C", str(repo), "status", "--porcelain", "-uall", "-z"],
        check=True,
        capture_output=True,
    )
    # porcelain -z records "XY path\\0" and renames as "XY old\\0new\\0".
    entries = status.stdout.split(b"\0")
    index = 0
    while index < len(entries):
        entry = entries[index]
        index += 1
        if len(entry) < 4:
            continue
        path = entry[3:].decode("utf-8", "surrogateescape")
        if entry[:2] in {b"R ", b"RM", b"RD", b"C "}:
            if index < len(entries):
                path = entries[index].decode("utf-8", "surrogateescape")
                index += 1
        files.append((path, repo / path))
    if task_dir.is_dir():
        for path in sorted(task_dir.rglob("*")):
            if path.is_file():
                files.append((f"task/{path.relative_to(task_dir).as_posix()}", path))
    return files


def _git_show(repo: Path, rev: str, rel: str) -> bytes | None:
    result = subprocess.run(
        ["git", "-C", str(repo), "show", f"{rev}:{rel}"],
        capture_output=True,
    )
    if result.returncode != 0:
        return None
    return result.stdout


def _unique(items: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out
