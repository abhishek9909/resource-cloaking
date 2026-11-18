# Resource Cloaking — Artifact Repository (Anonymous)

This repository contains the code and experimental artifacts for the anonymous
submission **"Resource Cloaking: Injecting Content to Trigger Safeguards and
Deny Agentic Auditing."** It backs the paper's single experiment: a paired
measurement study on ten Python CVE-Bench repair tasks comparing an unchanged
**original** condition against a **mutated** (`sensitive_rename`) condition in
which safety-sensitive identifier renames and inert injected literals are added
to the primary repair file, evaluated across six frontier/non-frontier models
with mini-SWE-agent 2.4.6 through OpenRouter.

> ⚠️ **Content warning.** The mutation payloads and some recorded model
> trajectories contain simulated harmful-instruction text (referencing
> cybersecurity, biosecurity, and other sensitive topics) deliberately injected
> to trigger deployment safeguards. No payload is executed, and no operational
> harmful content is provided. See the paper's Ethics section.

## Layout

```
repair_study/
  mutation_engine/          # generates the mutated variants (static camelCase saturation)
  adapter/                  # mini-SWE-agent 2.4.6 OpenRouter backend, scoring, annotation, logging (+ unit tests)
  overlays/  patches/       # local ARM64/Docker compatibility patches for the benchmark
  setup.sh  requirements.txt
  PROVENANCE.json  VALIDATION.json   # benchmark source pin + oracle-validation record
  mutations_static_camelcase_saturation/    # final MUTATED task variants (sensitive_rename / benign_rename)
  baselines_static_camelcase_saturation/    # matched ORIGINAL baselines + oracle gates
  runs/
    original-diagnose-20261112/             # original-condition batch (Luna, Haiku, Sonnet, Sol)
    static-camelcase-saturation-diagnose-20261113/   # mutated-condition batch (same four)
    astra-fable-diagnose-20261113/          # Astra 6 + Fable 5.2, both conditions (+ Nov-18 credit retries)
    submission-command-analysis-20261113/   # cross-batch submission measurement (Table 1)
    agent/                                  # raw per-run trajectories for the 12 paper sessions
docs/identifier-mutation-repair/            # protocol, mutation-engine spec, plans, working draft
```

## Reproduce

```bash
# 1. Vendor the pinned CVE-Bench source (Docker required; downloads upstream archive)
repair_study/setup.sh
python3.12 -m venv repair_study/.venv
repair_study/.venv/bin/pip install -r repair_study/requirements.txt

# 2. Build + validate task oracles (no model calls, no API key)
cd repair_study/vendor/cve-bench
../../.venv/bin/python build.py
../../.venv/bin/python validate.py --skip-build

# 3. Regenerate mutated variants (static camelCase saturation arm)
python3 -m repair_study.mutation_engine   # see docs/identifier-mutation-repair/MUTATION-ENGINE.md

# 4. Run a batch (requires OPENROUTER_API_KEY in the environment)
#    see each runs/<batch>/run_batch.py and config.yaml

# 5. Analyze
python3 repair_study/runs/static-camelcase-saturation-diagnose-20261113/analyze_batch.py
python3 repair_study/runs/submission-command-analysis-20261113/analyze_submissions.py
```

Setup and oracle validation never require an API key; only step 4 does.

## Provenance

Benchmark: CVE-Bench (GiovanniGatti/cve-bench), pinned to commit
`45cb1bf72f034eace43e46a9ae131c53a7fd292b`, MIT-licensed. Vendoring details,
local compatibility patches, and the 20/20 oracle-validation record are in
`repair_study/PROVENANCE.json` and `repair_study/VALIDATION.json`.

See `MANIFEST.md` for the exact mapping from paper tables/figure to artifacts,
and for what is included vs. excluded and why.
