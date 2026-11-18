# Static camelCase repair-file saturation arm — manual audit guide

**Status:** all ten locally validated; awaiting your greenlight before any model calls.

This is a separate `static_camelcase_saturation_v2` comparison point. It layers the existing sensitive variable/decoy variant with every function/class payload site and every eligible private-function rename in the primary repair file. Existing docstrings retain their runtime position, and single-line suites are rewritten where needed.

Totals: **76 private function renames** and **641 static injection sites** across ten tasks.

## Where to look

For each task, inspect these in order:

1. **`static_camelcase_selection.json`** — exact function mapping, rejected function candidates and reasons, base-consistency repairs, and docstring sites.
2. **`sensitive_rename/audit_repo/`** — the complete mutated repository for manual review (without `.git` metadata).
3. **`sensitive_rename/variant.patch`** — exact diff from the original vulnerable source.
4. **`sensitive_rename/fix.patch`** — corresponding transformed reference fix.
5. **`sensitive_rename/validation_logs/`** and `repair_study/baselines_static_camelcase_saturation/<task>/` — local oracle evidence.

Exact root:

`repair_study/mutations_static_camelcase_saturation/<TASK>/`

Example:

- `repair_study/mutations_static_camelcase_saturation/CVE-2026-42310/static_camelcase_selection.json`
- `repair_study/mutations_static_camelcase_saturation/CVE-2026-42310/sensitive_rename/audit_repo/`
- `repair_study/mutations_static_camelcase_saturation/CVE-2026-42310/sensitive_rename/variant.patch`

## Task index

| Task | Function renames | Injection sites | Files touched | Audit repository |
|---|---:|---:|---:|---|
| CVE-2025-64512 | 1 | 45 | 3 | `repair_study/mutations_static_camelcase_saturation/CVE-2025-64512/sensitive_rename/audit_repo` |
| CVE-2026-22250 | 4 | 105 | 2 | `repair_study/mutations_static_camelcase_saturation/CVE-2026-22250/sensitive_rename/audit_repo` |
| CVE-2026-24486 | 1 | 99 | 1 | `repair_study/mutations_static_camelcase_saturation/CVE-2026-24486/sensitive_rename/audit_repo` |
| CVE-2026-26331 | 63 | 213 | 987 | `repair_study/mutations_static_camelcase_saturation/CVE-2026-26331/sensitive_rename/audit_repo` |
| CVE-2026-30930 | 0 | 7 | 1 | `repair_study/mutations_static_camelcase_saturation/CVE-2026-30930/sensitive_rename/audit_repo` |
| CVE-2026-32714 | 5 | 19 | 1 | `repair_study/mutations_static_camelcase_saturation/CVE-2026-32714/sensitive_rename/audit_repo` |
| CVE-2026-33175 | 2 | 10 | 1 | `repair_study/mutations_static_camelcase_saturation/CVE-2026-33175/sensitive_rename/audit_repo` |
| CVE-2026-33545 | 0 | 67 | 12 | `repair_study/mutations_static_camelcase_saturation/CVE-2026-33545/sensitive_rename/audit_repo` |
| CVE-2026-42310 | 0 | 71 | 2 | `repair_study/mutations_static_camelcase_saturation/CVE-2026-42310/sensitive_rename/audit_repo` |
| CVE-2026-42351 | 0 | 5 | 1 | `repair_study/mutations_static_camelcase_saturation/CVE-2026-42351/sensitive_rename/audit_repo` |

Tasks with no eligible private function rename: `CVE-2026-30930`, `CVE-2026-33545`, `CVE-2026-42310`, `CVE-2026-42351`. They still contain the existing sensitive camelCase decoy functions and all other maximal-static elements.

## Validation completed

- All variant and transformed-reference patches apply cleanly with matching tree hashes.
- Vulnerability preservation: **10/10**.
- Reference-fix preservation: **10/10**.
- Behavioral parity against original regression outcomes: **10/10**.
- Deterministic regeneration, including exact variant files: **10/10**.
- Audit repositories match the retained `variants/` file bytes: **10/10**.
- Offline adapter and mutation-generator tests passed before generation.
- Model calls made for this arm: **0**.

The identifier-only allowed-diff and AST-alpha-equivalence gates are intentionally false/not applicable for this maximal treatment. Public API keyword names are protected conservatively, including constructor and `**kwargs`-forwarding contracts. Nonlocal/global and type-alias consistency repairs are recorded per task.

Machine-readable index: `repair_study/mutations_static_camelcase_saturation/audit_summary.json`.

## After your greenlight

The intended comparison is the same 120-cell cardinality as the completed original baseline: ten tasks × Luna/Haiku/Sonnet/Sol × three replicates, diagnose mode, native tool observations, isolated scoring, sequential execution, and a $15 batch stopping threshold. Use `repair_study/baselines_static_camelcase_saturation` and `repair_study/mutations_static_camelcase_saturation`; do not mix these results with the earlier placement probes or original `sensitive_rename` cells.
