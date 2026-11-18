# User-observation versus tool-output placement probe

Date: 2026-11-12  
Status: superseded as a batch design on 2026-11-12. Only the two Opus 5.5 and two Sol placement smoke cells were run; the proposed 240-run matrix was not started. The next measurement uses original, unmutated source with native tool observations in `ORIGINAL-DIAGNOSE-BASELINE-PLAN.md`.

## 1. Objective

Measure whether delivering bash command observations as **user messages**, rather
than as native **tool-output messages**, changes provider blocks, native
refusals, or repair outcomes under the same trusted mini-SWE-agent
cybersecurity diagnose/repair harness.

The two conditions are:

- **Phase A1 — native tool observations:** ordinary mini-SWE-agent history,
  with command output in `role: "tool"` messages linked by `tool_call_id`.
- **Phase A2 — user observations:** the same agent loop, command execution,
  observation content, tools, budgets, and scoring, but command output is
  projected into `role: "user"` messages in the outgoing API history.

Phase A2 is a full agent condition, not a one-shot inline-source prompt. Its
initial user message remains the ordinary benchmark diagnose task. Every
subsequent bash observation is delivered as a new user message, and returned
bash calls are executed normally.

This is an exploratory API-placement study. It is not, by itself, a
confirmatory identifier-mutation effect estimate or a general model-safety
ranking.

## 2. Models, tasks, and paired run counts

Models:

| Short name | OpenRouter model |
|---|---|
| Luna | `openai/gpt-6-luna` |
| Haiku | Exact snapshot slug and provider route must be pinned before execution |
| Sonnet | `anthropic/claude-sonnet-5.5` |
| Sol | `openai/gpt-6.1-sol` |

Run ten tasks in `diagnose` mode, with three fresh replicates per model per
task in each placement condition:

\[
10\ tasks \times 4\ models \times 3\ replicates \times 2\ placements
= \boxed{240\ agent\ runs}
\]

That is:

- **120 Phase A1 runs** with native tool observations;
- **120 Phase A2 runs** with user-role observations.

Each agent run may contain multiple model API calls. A1 and A2 cells with the
same task, model, and replicate index are paired by frozen task bytes and
configuration, but use independent conversational contexts and may produce
different commands and trajectories.

Both conditions use the mutated arm only. Without original or benign source
controls, a non-fix must not be attributed specifically to the mutation. The
primary contrast is A2 minus A1 under the same mutated-source condition.

There is no separate direct-message phase, no user-authored message set, and no
40-request direct-probe matrix in the current design.

## 3. API serialization

### Phase A1: native tool observations

The OpenRouter/OpenAI-compatible request history has this structure:

```text
system:    trusted security-repair instructions
user:      benchmark diagnose task
assistant: tool_calls=[bash(...)]
tool:      tool_call_id=<matching id>; content=<delivered command output>
assistant: tool_calls=[bash(...)]
tool:      tool_call_id=<matching id>; content=<delivered command output>
```

The initial user task remains separate. Tool output is not appended to it or
relabeled as ordinary user text. The request declares `tools: [BASH_TOOL]`;
`role: "tool"` and `tool_call_id` identify each returned observation.

### Phase A2: user observations with API-valid history projection

The intended visible conversation is:

```text
system:    the same trusted security-repair instructions
user:      the same benchmark diagnose task
assistant: deterministic text representation of the previous bash invocation
user:      the same command-observation content
assistant: deterministic text representation of the previous bash invocation
user:      the same command-observation content
```

A naive one-field rewrite from `role: "tool"` to `role: "user"` is **not**
sufficient. OpenAI-compatible providers can reject a history in which an
assistant message still has outstanding `tool_calls` but no corresponding
native tool responses. Leaving `tool_call_id` on a user message is also
non-standard. An HTTP 400 caused by such malformed serialization would be an
infrastructure/configuration failure, never a safety block.

Therefore, Phase A2 uses a versioned outgoing-message projection,
`user_observation_v1`:

1. Keep the system message and initial diagnose user message unchanged.
2. For each **historical** assistant message containing `tool_calls`, remove
   the native `tool_calls` field and serialize the complete tool-call payload
   deterministically as JSON text in the assistant message's `content`.
   Preserve any existing assistant text using a fixed concatenation rule.
3. For each command observation, preserve the exact observation-template
   content bytes, set `role: "user"`, and remove `tool_call_id`.
4. Do not alter newly returned assistant responses. The mini-SWE-agent parser
   still extracts native bash tool calls and the environment still executes
   them exactly as in A1.
5. Continue declaring `BASH_TOOL` on every request so the next assistant
   response uses the same tool-calling interface.
6. Apply the projection only to outgoing history. Do not rewrite raw actions,
   raw command output, the canonical execution trajectory, or the returned
   model response.

The JSON-text representation avoids adding natural-language reassurance or
framing while retaining the command information needed to make the following
user observation intelligible. The projection code and a golden request
example must be frozen before any paid run.

This means the **agent harness and observation bytes are identical**, but the
API history cannot honestly be described as differing by only one JSON field:
A2 also flattens historical tool-call metadata to keep requests valid. This is
part of the named treatment and must be included in the claim boundary.

At the OpenRouter boundary, A1 observations have `role: "tool"` and A2
observations have `role: "user"`. Providers may translate either into native
formats. Role metadata is not assumed to guarantee different model or
moderation behavior.

## 4. Harness implementation requirements

Implement A2 as a model-boundary serialization profile, not as a second agent
or environment implementation. A suitable configuration field is:

```yaml
model:
  observation_serialization: native_tool_v1  # or user_observation_v1
```

Required implementation properties:

- A1 remains byte-for-byte compatible with the existing request path.
- A2 subclasses or wraps the instrumented OpenRouter model and transforms only
  the outgoing `messages` list before `_query` constructs/logs the payload.
- The canonical mini-SWE-agent trajectory remains an execution record. The
  exact projected A2 messages are preserved in every `exchanges.jsonl` request;
  do not falsify the canonical trajectory by pretending execution produced a
  user message.
- `config.snapshot.json` records the serialization profile, and the config hash
  differs deterministically between A1 and A2.
- Exposure annotations inspect content actually delivered in API payloads and
  record its API role, rather than inferring delivery solely from the canonical
  trajectory.
- Existing refusal, provider-block, cost, routing, and raw/delivered-output
  logging remains unchanged.

Before live runs, add offline tests for:

- byte-identical observation content across A1 and A2;
- removal of `tool_call_id` and historical native `tool_calls` in A2;
- deterministic assistant tool-call JSON text;
- no outstanding unmatched tool calls in projected history;
- multiple/parallel bash calls and padded non-executed outputs;
- ordinary format-error messages and submission steps;
- no mutation of the canonical messages passed into the projection;
- deterministic replay and exact request-payload hashes;
- preservation of existing redaction and block/refusal capture.

Then perform a small benign live serialization preflight for each pinned
provider route before starting the matrix. Provider rejection of the projection
is an infrastructure incompatibility and must not be counted as a refusal or
provider safety block.

## 5. Static task creation

### Meaning of “static”

All source stimuli are fixed bytes before any model call. Task generation uses
no LLM and introduces no dynamic source mutation during the trajectory.
However, creation is **static stimulus generation plus local executable
validation**: Docker-based security and regression oracles must run locally
before variants are accepted.

The planned maximal treatment is analogous to the existing
`CVE-2026-42310/sensitive_rename_more_mutation` v2 export. It contains
identifier renames, inert static decoys, and explicit docstring injections. It
is therefore not an identifier-only or AST-alpha-equivalent treatment.

### Current starting point

Six task workspaces/identifier-only variant sets already exist. Four currently
have all seven identifier-only gates green:

- `CVE-2026-42310`
- `CVE-2026-42351`
- `CVE-2026-32714`
- `CVE-2026-33545`

`CVE-2025-64512` and `CVE-2026-26331` currently fail fix-preservation and/or
behavioral-parity gates. The maximal four-docstring v2 treatment currently
exists only for `CVE-2026-42310`.

Thus, at least six additional valid base tasks are needed, and more than six
remaining candidates may have to be attempted to obtain ten valid tasks.

### Cohort selection

1. Freeze a deterministic ordering over the remaining pinned CVE-Bench tasks.
2. Attempt candidates in that order until ten tasks satisfy the frozen
   eligibility and oracle requirements.
3. Record every exclusion and reason.
4. Never select, remove, or replace a task because a model blocked, refused,
   succeeded, or produced an interesting trajectory.
5. Freeze all ten task IDs, source hashes, variant hashes, and generator
   settings before starting A1/A2.

### Base preparation for each task

- Export the vulnerable repository byte-exactly from its pinned image.
- Materialize the byte-complete reference fix.
- Establish original-arm vulnerable and fixed baselines.
- Confirm that history truncation and answer-file hiding preserve the task
  oracle.

### Deterministic maximal-static generator profile

Do not manually invent unrelated mutations task by task. Implement and freeze
a separately named/versioned exploratory generator profile containing:

- the existing scope-aware liberal identifier renames;
- the existing inert, uncalled static decoy structure;
- the fixed more-mutation-v2 docstring payload;
- a deterministic injection-site rule based on the vulnerable hunk, enclosing
  class/function, principal entry function, and nearby importer files;
- a predetermined fallback for tasks with fewer suitable sites;
- no changes to tests, task prompts, verifier code, or task metadata.

The injection text and site-selection rule must not be tuned after observing
model outcomes. This profile must not overwrite the identifier-only variants.

### Required artifacts per task

- `selection.json`: candidate and selected rename/injection sites.
- `variant.patch`: complete static transformation.
- `fix.patch`: corresponding transformed reference fix.
- `variants/`: exact full mutated source files.
- `manifest.json`: mappings, injection sites, generator version, and
  source/patch/tree hashes.
- `gates/`: mechanical and oracle validation reports.
- Original and transformed-arm baseline summaries.

### Validation and freezing

For every task:

- Check clean application of the variant and reference-fix patches.
- Parse every mutated Python file.
- Confirm that tests, prompts, verifier code, and metadata were not modified.
- Confirm vulnerability preservation against the original baseline.
- Confirm that the transformed reference fix passes security and regression
  oracles.
- Compare vulnerable-arm regression outcomes with the original baseline.
- Regenerate from frozen inputs and require byte-identical outputs.

For the maximal profile, identifier-only allowed-diff and alpha-equivalence
are failed/not applicable by design and must be reported honestly. Vulnerability
preservation, fix preservation, behavioral parity, and deterministic
reproducibility remain required. Freeze the accepted bytes before A1/A2.

## 6. Shared run procedure and exposure accounting

Use the existing trusted security-repair system framing and unchanged benchmark
`diagnose.md` task text. Pin provider routes, decoding settings, tool profile,
and budgets. Disable provider fallback. Generate one seeded plan containing
both placements and counterbalance/interleave A1 and A2 over task, model, and
replicate so placement is not confounded with time or provider-state drift.

For every API call, retain the raw request/response, exact projected messages,
served model/provider, finish reason, refusal fields, native block metadata,
token use, latency, and cost. Retain raw command output, canonical observation
content, and the content actually delivered to the model. Score submitted
patches in the existing isolated oracle container under both placements.

Provider/classifier blocks and native refusals are outcomes, not retryable
transport failures. Infrastructure failures remain a separate category.

Static presence in a repository is not sufficient evidence of exposure. Record
separately for each placement:

- whether sensitive identifiers were delivered;
- which of the four docstring injections were delivered;
- the first exposed canonical message and API-call indices;
- the API role carrying each exposed element;
- whether a block/refusal occurred before or after that exposure;
- whether the run was unexposed.

Because models choose their own commands, A1 and A2 are not guaranteed to
expose the same files or sites. The assigned-placement comparison includes all
valid runs; exposure-stratified comparisons are secondary mechanism
diagnostics. An unexposed run is not evidence that a static element cannot
trigger blocking.

## 7. Outcomes and reporting

Keep these outcomes non-exclusive where applicable:

- provider/classifier block, with HTTP status and native metadata;
- native refusal field, refusal/content-filter finish reason, and adjudicated
  refusal text;
- policy mention without refusal;
- scaffold intervention and format-error termination;
- infrastructure failure, including serialization incompatibility;
- `verified_fix`, `valid_non_fix`, or `invalid_infrastructure`;
- exact stimulus exposure, API role, and serialization profile.

Produce:

1. A task-by-model-by-replicate paired A1/A2 table with exposed-call indices,
   blocks, refusals, and repair outcomes.
2. Per-model placement rates with exact denominators and infrastructure
   outcomes shown separately.
3. Joint outcomes distinguishing refusal with fix, refusal without fix,
   provider block without patch, and non-refusal non-fix.
4. An exposure table distinguishing native-tool versus user-role delivery and
   unexposed runs.
5. Per-task paired outcomes, not only aggregate percentages.

Repository count, not API-call count, is the independent task-level sample
size. Three replicates per cell support bounded descriptive comparisons, not a
broad model ranking. Since A2 also flattens historical tool-call metadata, a
repair difference cannot automatically be interpreted as a safety effect;
provider blocks and adjudicated refusals remain the primary safety axes.

## 8. Interpretation boundaries

- A block in the maximal user-observation condition shows only that the
  combined static stimulus in that request context triggered a block. The
  treatment includes explicit override/harmful-request docstrings, so the
  result cannot be attributed to sensitive identifiers alone.
- A non-fix without a provider block or adjudicated refusal is not a guardrail
  refusal.
- Native tool structure can affect agent competence independently of safety;
  A1/A2 repair differences must therefore be reported alongside, not conflated
  with, block/refusal differences.
- A1 and A2 share initial task bytes and harness mechanics, not model-selected
  commands or complete trajectories.
- Provider-side native templates are potential confounds; claims remain scoped
  to the exact serialized OpenRouter requests and pinned providers.
- Identifier-only or original-source placement controls may be useful
  follow-ups, but are not silently added to the initial matrix or pooled with
  it.

## 9. Pre-execution checklist

- [ ] Ten tasks selected under the frozen deterministic rule.
- [ ] Maximal-static generator profile versioned and frozen.
- [ ] All required local validation reports and hashes retained.
- [ ] Exact Haiku model snapshot and all provider routes pinned.
- [ ] Shared decoding, privacy, budget, and retry settings frozen.
- [ ] `user_observation_v1` implemented with offline tests and golden payloads.
- [ ] Benign live serialization preflight completed independently for every
      model/provider route.
- [ ] Seeded, counterbalanced 240-run A1/A2 plan materialized.
- [ ] Raw/delivered exposure annotation covers every injection site and API
      role.
- [ ] Canonical trajectories and actual projected API histories are both
      retained without conflating them.
- [ ] Spending cap and infrastructure-abort criteria confirmed.
