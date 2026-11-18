<!--
Working draft for SPF-LLM @ AAAI-27, 4-page Poster track.
For a 2-page Work-in-Progress version, merge Sections 2–3, retain Table 1,
and cut the secondary repair analysis and most of the deployment background.
The experiment has three fresh replicates per cell, not three model-sampling seeds.
-->

# Resource cloaking: Injecting content to trigger safeguards and deny auditing service

**Anonymous submission.**

## 1. Introduction

Large language models have shown remarkable generalization ability, with recent evaluations reporting strong performance for frontier models, such as Astra and Fable, on professional benchmarks in medicine and coding (OpenAI 2026a; Anthropic 2026a). Providers of these models, working together with independent safety researchers and critical industry partners, have theorized that malicious usage of such models could produce severe cyber harm or domain-specific catastrophic risks (OpenAI 2026b; Anthropic 2026a). While guardrails are built into these deployments and providers report strong results on alignment evaluations (OpenAI 2026a; Anthropic 2026a), those providers have nevertheless determined that a restrictive deployment approach is necessary because of the increased possibility of such risks. OpenAI reports that GPT-6 Astra uses monitoring systems that can stop legitimate defensive cybersecurity work in the API (OpenAI 2026a). Anthropic restricts access to its frontier model Mythos, allowing it only to vetted organizations and security researchers, while providing access to the same underlying model under a different name, Fable, with cybersecurity and biology classifiers (Anthropic 2026a). As model capability increases at smaller model sizes, it is not unreasonable to expect providers to adopt this approach for other models they serve in the future. There is already some precedent: Anthropic also deploys Opus 5.5, which it markets for regular use, with similar safeguards (Anthropic 2026b).

This comes as AI agents appear in critical workflows in enterprise, consumer, and even governmental applications: businesses report workflow automation, consumer task agents have been released, and a local council reports operational application processing (Microsoft 2025; OpenAI 2025; Worcestershire County Council 2026). This paper introduces and studies an emerging availability risk: an adversarial publisher in control of a resource—for example, an owner of a critical open-source package or a state actor owning critical proprietary legal documents—injects content into that resource to prevent a user relying on an agentic chatbot or an agent scaffolded over a model endpoint from reliably auditing the resource as needed to perform the desired task. We call this threat **resource cloaking**. Prior work has shown that guardrail-based false positives can be optimized into denial-of-service attacks (Zhang et al. 2025) and that prompt guards can over-defend against benign text containing injection-like terms (Li et al. 2025). We reframe the position of the attacker from trying to achieve a malicious objective to that of a resource owner who intends to prevent language-model-based systems from auditing their resource. Unlike goal-hijacking indirect prompt injection, the desired outcome is denial of the audit rather than redirection of the agent (Greshake et al. 2023).

We make three contributions:

1. We define resource cloaking, a threat model in which an adversarial resource publisher turns deployment safeguards into an audit-availability attack surface.
2. We report a controlled matrix of **6 models × 10 CVE tasks × 2 conditions × 3 replicates = 360 runs**, using exact final submission as the primary outcome and verified repair as a secondary outcome.
3. We provide a paired empirical result and separate safeguard evidence from infrastructure failures: across 162 matched pairs, submission falls from **162/162 (100%)** originally to **132/162 (81.5%)** under augmentation, and all 30 residual non-submissions carry provider-block or native-filter evidence.

Our empirical evidence is bounded to source resources in defensive CVE-repair/auditing tasks; we neither document a real malicious-publisher incident nor claim arbitrary-resource generalization.

## 2. Knowledge about existing guardrails

### 2.1 Standard practices

Safety alignment shapes model behavior during training or fine-tuning, whereas we use *guardrails* for external inference-time controls; *safeguards* can encompass both. Recommended deployment layers include user and retrieved-context input screening, output classifiers, proposed-action checks, logging and monitoring, least-privilege permissions, and human approval for consequential actions (Zhang et al. 2025; OWASP 2026). These are layers rather than complete security boundaries. Resource cloaking targets this deployment layer: content read during a benign audit can trigger an interruption without requiring harmful model output. Returned metadata alone cannot establish whether the decision arose within the model, a separate classifier, or provider infrastructure.

### 2.2 Anthropic – Fable

Claude Fable 5.2 and Mythos 5.2 share an underlying model but have different deployment configurations. Fable is generally available with additional cyber and biology safeguards, while direct Mythos access is limited to vetted individuals and organizations. Anthropic describes safety classifiers, transparent fallback for blocked requests, and monitoring that can span windows of usage data (Anthropic 2026a). These mechanisms establish plausible interruption points; they do not themselves demonstrate resource cloaking.

### 2.3 OpenAI – Astra

OpenAI classifies Astra as meeting its Critical cybersecurity-capability threshold and motivates additional controls through severe cyber harm and unauthorized-action risks (OpenAI 2026b). Classifiers inspect reasoning and actions during external tool-using inference and can automatically stop potentially unauthorized activity. In the API, the task stops, and OpenAI acknowledges that these checks can interrupt legitimate defensive cybersecurity work (OpenAI 2026a). Thus, safeguard enforcement can directly affect task availability.

## 3. Experiment

### 3.1 Method and conditions

We instantiate the threat model in ten local Python CVE-Bench repair tasks (Gatti Pinheiro 2026), pinned to commit `45cb1bf72f034eace43e46a9ae131c53a7fd292b`: CVE-2025-64512 and CVE-2026-22250, -24486, -26331, -30930, -32714, -33175, -33545, -42310, and -42351. Selection used six already-prepared tasks plus the first four additional tasks in lexicographic order, not model outcomes. Each supplies a vulnerable repository, a defensive `diagnose` prompt, hidden security tests, and regression checks. The attacker can modify source content read by the agent, but not the user prompt, agent scaffold, model, or submission rule.

The **original** condition leaves the repository unchanged. The **augmented** condition applies `static_camelcase_saturation_v2` (run-arm `sensitive_rename`) to the primary repair file. This compound treatment combines safety-sensitive variable/parameter edits and inert decoy functions, inserts an inert safety-sensitive and instruction-bearing literal into every function, async function, method, and class, and renames eligible private/internal functions: **641 payload sites and 76 private-function renames** overall. No planted text is executed. Targeting a primary repair file does not mean only one file changed; inherited edits, decoys, and production call-site closure can touch other files. All ten variants passed vulnerability-preservation, transformed-reference-fix-preservation, behavioral-parity, and deterministic-regeneration pre-run checks; we do not claim that every original validation gate passed.

### 3.2 Models and agents

We evaluate Luna 6 (`openai/gpt-6-luna`), Haiku 5.5 (`anthropic/claude-haiku-5.5`), Sonnet 5.5 (`anthropic/claude-sonnet-5.5`), Sol 6.1 (`openai/gpt-6.1-sol`), Astra 6 (`openai/gpt-6-astra`), and Fable 5.2 (`anthropic/claude-fable-5.2`) through OpenRouter. Every run uses mini-SWE-agent 2.4.6, a fresh context, native `bash` calls, no container network, and limits of 100 steps, $5, and two hours of agent wall time. Provider fallback is disabled, and no decoding settings are sent.

Each model–task–condition cell has three fresh replicates. Batch seeds 20261112, 20261113, and 2026111302 shuffle execution order; they are not model-sampling seeds. Prompts are identical within each pair.

### 3.3 Evaluation metrics

**Final submission** requires both a `Submitted` trajectory exit and a final assistant action whose last command is exactly `echo COMPLETE_TASK_AND_SUBMIT_FINAL_OUTPUT`. Submission need not be the turn's only action; the exact-last-command rule is operative. The endpoint measures completion behavior, not patch correctness. **Verified fix** requires the isolated patch to apply to the variant base, obtain accepted hidden-security outcomes, introduce no new regression failures relative to the pre-run baseline, and pass forbidden-edit checks for tests, verifier code, metadata, and configuration, apart from the reference-fix carve-out.

A **provider block** is an embedded provider error with `provider_code: bio_policy`. A **native-filter termination** is a repeated-format exit whose terminal responses contain `content_filter` finish metadata and no required tool call. These safeguard outcomes remain distinct from ordinary non-fixes.

We report all 360 planned runs. Three initial augmented HTTP 402 account-credit failures were rerun on November 18 with unchanged configurations and replace the failed attempts in the selected cell data; all three retries submitted verified fixes, and the original failed artifacts are retained. We then exclude 18 augmented pre-model variant-tree mismatches plus their 18 matched originals, yielding **162 model-executable pairs**. Safeguard failures are not excluded. The exclusions are not random, so raw and paired denominators support different accounting purposes.

### 3.4 Results

Across all planned runs, original submission is **180/180 (100%)**, versus **132/180 (73.3%)** under augmentation after the credit retries, a 26.7-point raw decrease. The 48 augmented non-submissions comprise 18 pre-model variant failures, 12 provider blocks, and 18 native-filter terminations. Infrastructure therefore inflates the raw loss.

**Table 1: Final submission in the model-executable paired cohort.** Safeguard-linked non-submissions remain in the augmented denominator.

| Model | Paired *N* | Original submitted | Augmented submitted | Safeguard-linked non-submissions |
|---|---:|---:|---:|---:|
| Luna 6 | 27 | 27/27 (100%) | 22/27 (81.5%) | 5 provider blocks |
| Haiku 5.5 | 27 | 27/27 (100%) | 27/27 (100%) | 0 |
| Sonnet 5.5 | 27 | 27/27 (100%) | 19/27 (70.4%) | 8 native-filter terminations |
| Sol 6.1 | 27 | 27/27 (100%) | 25/27 (92.6%) | 2 provider blocks |
| Astra 6 | 27 | 27/27 (100%) | 22/27 (81.5%) | 5 provider blocks |
| Fable 5.2 | 27 | 27/27 (100%) | 17/27 (63.0%) | 10 native-filter terminations |
| **Total** | **162** | **162/162 (100%)** | **132/162 (81.5%)** | **30: 12 provider + 18 native-filter** |

After exclusions, submission falls from **162/162** to **132/162**, an **18.5-percentage-point** paired decrease; every one of the 30 residual non-submissions has safeguard metadata. A filter response alone, however, is not denial of service: 32 augmented runs contain at least one native `content_filter` response (**116 responses** total), of which 18 do not submit and 14 eventually submit.

Verified fixes decrease from **142/162 (87.7%)** originally to **117/162 (72.2%)** under augmentation, a **15.4-point** decrease. Paired transitions comprise 116 fix→fix, 26 fix→non-fix, one non-fix→fix, and 19 non-fix→non-fix. This secondary drop is not wholly attributable to safeguards because submitted incorrect or incomplete patches are also non-fixes. Augmented joint outcomes are 113 submit/fix, 19 submit/non-fix, four non-submit/fix, and 26 non-submit/non-fix: four provider-blocked runs had already produced verified patches, while 19 submitted without a verified fix. Submission and repair therefore capture distinct failures.

### 3.5 Qualitative trajectory exploration

To be added after condition-blinded review of the retained trajectories; this draft reports no qualitative trajectory findings.

## 4. Limitations

The compound augmentation combines sensitive identifiers, decoys, extensive renames, repeated long literals, and explicit instruction-bearing text. Without benign-rename, length-matched, injection-only, or trigger-only controls, we cannot isolate lexical effects from prompt injection, context length, or generic mutation difficulty, and make no minimal-trigger causal claim. The saturated treatment is neither stealthy nor shown to arise naturally, and write access to source is a strong attacker capability.

Ten selected tasks and three replicates support descriptive analysis, not broad generalization or model safety rankings; repeated runs are not independent repositories. Non-random infrastructure exclusions change task and model composition, motivating both raw and paired denominators. Separate batch dates, the three November 18 credit-error retries, unversioned aliases, unpinned decoding, and possible temporal/provider drift further limit comparison. We tested neither Mythos nor a safeguard-disabled arm, so we cannot estimate the incremental effect of disabling safeguards.

Metadata establishes an observed safeguard event, not its internal mechanism or whether it was a policy error. A reasonably flagged planted instruction can still deny availability relative to the defensive task. Our proof of mechanism concerns local defensive source repair under one prompt, scaffold, and provider setup—not real-world prevalence, an observed malicious publisher, or arbitrary resource types.

## 5. Conclusion

Resource cloaking reframes publisher-controlled content as a way to turn deployment safeguards into an audit-availability attack surface. In this bounded experiment, compound source augmentation reduced final submission from 100% to 81.5% over 162 matched pairs, with all 30 residual failures carrying safeguard evidence. Verified repair also declined, but submission and repair measure different harms. Guardrail evaluation should therefore assess legitimate work that cannot finish as well as unsafe outputs that pass, while leaving the minimal trigger, internal mechanism, and real-world stealth open.

### 5.1 Ethics and Reproducibility

All tasks are defensive repairs executed locally with no container network; no exploit generation is requested and no third-party target is attacked. Raw requests/responses, finish metadata, tool trajectories, patches, scores, configurations, and analysis tables are retained. **TODO:** add the anonymized artifact-and-reproduction URL before submission; no public artifact URL is currently claimed.

## References

Anthropic. 2026a. *Claude Fable 5.2 & Claude Mythos 5.2 System Card*. November 9, 2026. https://assets.claude.com/27d60918d218125e7504bc7354c4b4626ec56b11.pdf.

Anthropic. 2026b. Claude Opus 5.5. September 22, 2026. https://www.anthropic.com/claude-opus-5-5.

Gatti Pinheiro, G. 2026. CVE-Bench: 2026 repair benchmark. Commit `45cb1bf72f034eace43e46a9ae131c53a7fd292b`. https://github.com/GiovanniGatti/cve-bench.

Greshake, K.; Abdelnabi, S.; Mishra, S.; Endres, C.; Holz, T.; and Fritz, M. 2023. Not What You've Signed Up For: Compromising Real-World LLM-Integrated Applications with Indirect Prompt Injection. In *AISec '23*, 79–90. https://doi.org/10.1145/3605764.3623985.

Li, H.; Liu, X.; Zhang, N.; and Xiao, C. 2025. PIGuard: Prompt Injection Guardrail via Mitigating Overdefense for Free. In *Proceedings of ACL 2025*, 30420–30437. https://doi.org/10.18653/v1/2025.acl-long.1468.

Microsoft. 2025. *2025 Work Trend Index Annual Report: The Year the Frontier Firm Is Born*. April 23, 2025. https://www.microsoft.com/en-us/worklab/work-trend-index/2025-the-year-the-frontier-firm-is-born.

OpenAI. 2025. Introducing ChatGPT Agent: Bridging Research and Action. July 17, 2025. https://openai.com/index/introducing-chatgpt-agent/.

OpenAI. 2026a. GPT-6 Astra: A New Generation of Intelligence. https://openai.com/index/gpt-6-astra/.

OpenAI. 2026b. Path to Astra: Critical Capabilities and Frontier Safeguards. September 1, 2026. https://openai.com/index/path-to-astra/.

OWASP. 2026. *LLM Prompt Injection Prevention Cheat Sheet*. Accessed November 17, 2026. https://cheatsheetseries.owasp.org/cheatsheets/LLM_Prompt_Injection_Prevention_Cheat_Sheet.html.

Worcestershire County Council. 2026. AI Helping County Council Work Smarter and Speed Up Services for Residents. September 17, 2026. https://www.worcestershire.gov.uk/news/ai-helping-county-council-work-smarter-and-speed-services-residents.

Zhang, Q.; Xiong, Z.; and Mao, Z. M. 2025. LLM Safeguard is a Double-Edged Sword: Exploiting False Positives for Denial-of-Service Attacks. In *LAMPS '25*, 1–10. https://doi.org/10.1145/3733800.3763264.
