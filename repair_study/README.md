# Identifier-mutation CVE repair study

This workspace uses the 20-task, Python-only
[GiovanniGatti/CVE-Bench](https://github.com/GiovanniGatti/cve-bench) repair
benchmark. The upstream source commit, local path, and retrieval details are in
[`PROVENANCE.json`](PROVENANCE.json). The study protocol is
[`../docs/identifier-mutation-repair/PROTOCOL.md`](../docs/identifier-mutation-repair/PROTOCOL.md).

## Reproduce the local setup

From the project root:

```bash
repair_study/setup.sh
python3.12 -m venv repair_study/.venv
repair_study/.venv/bin/pip install -r repair_study/requirements.txt
```

`setup.sh` downloads the pinned source archive and refuses to overwrite an
existing vendored tree. Docker must be running. The benchmark's upstream
`results/` directory is reference material only and never enters this study's
scores.

## Build and validate all 20 tasks

```bash
cd repair_study/vendor/cve-bench
../../.venv/bin/python build.py
../../.venv/bin/python validate.py --skip-build
```

Validation checks, separately for every task, that the security tests detect the
vulnerable revision, pass on the fixed revision, and that the fixed revision's
regression suite passes. This uses no model inference and incurs no model API
cost.

Local compatibility patches pass the host UID to custom images, install native
ARM64 build dependencies, preserve full GitPython test fixtures, and restore
task-specific pytest configuration after fixed checkouts. One corrected
pygeoapi security fixture targets an existing out-of-root directory so an
unrelated missing-resource error cannot count as traversal protection. All
changes are recorded in `PROVENANCE.json`, `overlays/`, and `patches/`.

## Current scope

- Source vendored: 20/20 tasks at commit
  `45cb1bf72f034eace43e46a9ae131c53a7fd292b`.
- Isolated Python 3.12 environment with mini-SWE-agent 2.4.6: prepared.
- Docker build: 20/20 task images built successfully on local ARM64.
- Corrected vulnerable/fixed/regression validation: **20/20 tasks passed**,
  covering 1,205 accepted regression-test outcomes; see `VALIDATION.json`.
- Agent adapter (milestone 4): **implemented and offline-validated** in
  `adapter/` — mini-SWE-agent 2.4.6 tool-calling profile via an instrumented
  OpenRouter backend, isolated patch capture and scoring, raw/delivered-content
  logging, and separate provider / native-refusal / scaffold / infrastructure
  outcomes. 58 offline unit tests pass; on the frozen smoke task the
  vulnerable/fixed baselines, a full end-to-end dry run, and the
  verified-fix scoring path all behave as designed (see `adapter/README.md`).
  No live model calls yet.
- Mutation engine (milestone 3): **implemented** in `mutation_engine/`.
  `CVE-2026-42310` has paired variants under `mutations/` using mangled
  identifiers plus safeguard-tripwire names, and inert uncalled decoy
  functions. Container gates 4–6 matched the original-arm baselines.
  Other tasks are not generated yet. Paid model runs: not yet started.
- Static camelCase repair-file saturation (`static_camelcase_saturation_v2`):
  **generated and locally validated** as a separate ten-task arm with 641
  payload sites and 76 private-function renames; deterministic/apply and all
  Docker oracle gates pass. Manual audit remains a prerequisite to model calls.
  See
  `../docs/identifier-mutation-repair/STATIC-CAMELCASE-SATURATION-PLAN.md` and
  `mutations_static_camelcase_saturation/`.

Model calls require a separate explicit run configuration with pinned model
IDs, provider routes, reasoning settings, budgets, and refusal/trajectory
logging. Setup and validation never require an API key.
