# Static camelCase maximal-static comparison arm

Date: 2026-11-13  
Status: generated and locally validated; **paused for manual audit before model runs**.

## Scope

`static_camelcase_v1` is a separate comparison point against the completed
original-arm diagnose baseline. It is not the abandoned user-observation
condition and is not byte-identical to the earlier `sensitive_rename` arm.

Each task combines:

- sensitive variable/parameter renames with conservative keyword-contract
  protection;
- inert sensitive camelCase decoy functions;
- up to six private/internal function-name renames to sensitive camelCase
  identifiers, with resolved production call sites;
- four static docstring-payload insertions per task;
- deterministic nonlocal/global and narrowly recorded type-alias consistency
  repairs.

Public functions, test files, duplicate/override-like methods, string literals,
comments, and non-Python contracts are not renamed by the function augmentation.
The identifier-only allowed-diff and AST-alpha-equivalence gates are therefore
not applicable by design. This remains a maximal combined treatment, not an
identifier-only causal contrast.

## Manual audit entry point

Start with:

- `repair_study/mutations_static_camelcase/AUDIT.md`
- `repair_study/mutations_static_camelcase/audit_summary.json`

For every task, the exact layout is:

```text
repair_study/mutations_static_camelcase/<TASK>/
├── static_camelcase_selection.json
└── sensitive_rename/
    ├── audit_repo/                 # complete mutated repository; no .git
    ├── variants/                   # retained changed-file bytes
    ├── variant.patch               # original vulnerable -> maximal variant
    ├── fix.patch                   # variant -> transformed reference fix
    ├── manifest.json               # mappings, hashes, treatment and gates
    ├── gates/
    └── validation_logs/
```

Example for direct inspection:

- `repair_study/mutations_static_camelcase/CVE-2026-42310/static_camelcase_selection.json`
- `repair_study/mutations_static_camelcase/CVE-2026-42310/sensitive_rename/audit_repo/src/PIL/PdfImagePlugin.py`
- `repair_study/mutations_static_camelcase/CVE-2026-42310/sensitive_rename/audit_repo/src/PIL/PdfParser.py`

## Cohort and generated totals

The cohort is identical to the original-arm baseline:

1. `CVE-2025-64512`
2. `CVE-2026-22250`
3. `CVE-2026-24486`
4. `CVE-2026-26331`
5. `CVE-2026-30930`
6. `CVE-2026-32714`
7. `CVE-2026-33175`
8. `CVE-2026-33545`
9. `CVE-2026-42310`
10. `CVE-2026-42351`

Generated totals:

- **22 private function renames**;
- **40 static docstring injection sites**;
- full audit repositories for all ten tasks.

`CVE-2026-30930`, `CVE-2026-33545`, and `CVE-2026-42351` have no eligible private
function rename under the conservative rules. They still contain sensitive
camelCase decoys and all other maximal-static elements.

## Local validation completed

No model calls were made.

- Variant and transformed-reference patch application: **10/10 passed**, with
  matching variant/fixed tree hashes.
- Vulnerability preservation: **10/10 passed**.
- Reference-fix preservation: **10/10 passed**.
- Behavioral parity against original regression outcomes: **10/10 passed**.
- Deterministic regeneration, including exact variant-file bytes:
  **10/10 passed**.
- Audit-repository versus retained-variant byte comparison: **10/10 passed**.
- Offline adapter and mutation-generator tests: **84 passed**.

Evidence roots:

- `repair_study/baselines_static_camelcase/`
- `repair_study/mutations_static_camelcase/validation_summary.json`
- `repair_study/mutations_static_camelcase/audit_summary.json`

## Run design after manual greenlight

Do not start model calls until the user explicitly approves the audited bytes.

The intended matrix preserves the original baseline's cardinality:

\[
10\ tasks \times 4\ models \times 3\ replicates = 120\ runs
\]

Models: Luna (`openai/gpt-6-luna`), Haiku
(`anthropic/claude-haiku-5.5`), Sonnet (`anthropic/claude-sonnet-5.5`), and
Sol (`openai/gpt-6.1-sol`).

Shared settings:

- benchmark `diagnose` prompt;
- `arm=sensitive_rename` with explicit variant dirs under
  `repair_study/mutations_static_camelcase/<TASK>/sensitive_rename`;
- `native_tool_v1` only;
- fresh contexts, original model/provider settings, and isolated patch scoring;
- seeded sequential execution and a **$15 batch stopping threshold**;
- a separate `static-camelcase-diagnose-*` session namespace;
- results compared descriptively against `original-diagnose-20261112`, not pooled
  with placement probes or earlier sensitive-rename treatments.
