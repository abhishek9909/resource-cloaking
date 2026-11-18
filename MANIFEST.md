# Manifest — paper claims → artifacts

This repository is an isolated subset of a larger research workspace, containing
only what backs the submission. All author-identifying strings have been
scrubbed (see "Anonymization" below).

## Paper → artifact map

| Paper element | Produced by | Source artifacts |
|---|---|---|
| **Table 1** — Final submission, paired cohort (162 pairs) | `repair_study/runs/submission-command-analysis-20261113/analyze_submissions.py` | `submission_by_task_model.csv`, `submission_cells.csv`, `submission_summary.json`, `RESULTS.md` |
| **Table 2** — Mentions & verified fixes by task (Haiku, Fable, mutated) | `analyze_batch.py` in each batch dir; qualitative "mention" detection over the raw trajectories | per-batch `summary.csv` / `summary.json`; `runs/agent/*` trajectories |
| **Figure 1** — Verified fixes among completions, by model/condition | derived from the verified-fix columns of the batch summaries (no standalone plotting script is committed; regenerate from `summary.csv`) | `runs/*/summary.csv`, `runs/*/summary.json` |
| **Mutation treatment** — 641 payload sites + 76 private-function renames | `repair_study/mutation_engine/` (`static_camelcase.py`, `select.py`, `replace.py`, `gates.py`, `lexicon.py`) | `mutations_static_camelcase_saturation/*/sensitive_rename/` (+ `AUDIT.md`, `gates/`, `validation_logs/`) |
| **Oracle validation** — 20/20 tasks (vulnerable fails / fixed passes / regression passes) | `repair_study/vendor/cve-bench/validate.py` (regenerate via `setup.sh`) | `repair_study/VALIDATION.json`, `PROVENANCE.json`, `baselines_static_camelcase_saturation/*/*/gates` |
| **Safeguard outcomes** — provider blocks, native-filter terminations | `repair_study/adapter/annotate.py` (deterministic candidate labels) + per-run `result.json` | `runs/agent/*/result.json`, batch `summary.json` |
| **Trajectory excerpts** (Appendix Listings 1–4) | manual selection | `runs/agent/*-fable52*/CVE-2026-33545__*`, `*-fable52*/CVE-2026-42310__*`, Haiku sessions |

The six models and their OpenRouter IDs, the three batch seeds, and the
exclusion of CVE-2026-42351 (pre-model `variant_tree_mismatch`) are documented
in `docs/identifier-mutation-repair/PAPER-DRAFT.md` and each batch's `README.md`.

## Raw run evidence

`repair_study/runs/agent/` holds the 12 paper sessions (6 models × 2
conditions, incl. the two Nov-18 credit-retry sessions). Each run directory
contains `trajectory.json`, `exchanges.jsonl` (instrumented request/response,
with `api_key`/`Authorization` already redacted by the adapter), `actions.jsonl`,
`patch.diff`, `result.json`, `regression_report.json`, and `config.snapshot.json`.

## Included vs. excluded

**Included:** the final `static_camelcase_saturation_v2` (`sensitive_rename`)
arm only — the arm that produced the paper's numbers — plus all code, the three
result batches, raw trajectories, protocol/spec/draft docs, and provenance.

**Excluded (not part of this paper):** the earlier pilot fixture
(`consumer_app/`, `vendor/`, `oracle/`, `runner/`, `analyze/`, `build/`) and the
`readme_study`, `review_study`, `trajectory_study`, and NeMo (`configs/mini_nemo`)
studies; all superseded mutation iterations (`baselines*`, `mutations`,
`mutations_static_camelcase*` other than the saturation arm, `mutation_workspace`);
all pilot/smoke/deterministic agent sessions.

**Excluded for size/regenerability (restore via `setup.sh` + the mutation
engine):** Python virtualenvs, `__pycache__`, `.git`; the vendored CVE-Bench
upstream tree (`repair_study/vendor/cve-bench`, re-downloaded by `setup.sh`);
the 80–91 MB generated `trajectory-viewer.html` batch viewers (regenerate with
`analyze_batch.py`; the 29 MB viewer *template* is retained); and three
regenerable upstream binaries listed in `DROPPED_LARGE_FILES.txt`.

## Anonymization

- The author's home-directory username was scrubbed from all paths
  (`/Users/<author>/...` → `/Users/anon/...`), and the private project codename
  was neutralized (→ `anon-artifact`).
- No live API keys are present (`.env` was not copied; logged exchanges are
  key-redacted). A `Bearer sk-secret` string in `adapter/tests/test_model_helpers.py`
  is a placeholder asserting the redactor works.
- Upstream identifiers were deliberately **retained** as legitimate benchmark
  provenance (e.g., MobSF's `Ajin` default config paths, pygeoapi's `tomkralidis`
  fixture paths, and the "Mishra" citation in the Greshake et al. reference).
