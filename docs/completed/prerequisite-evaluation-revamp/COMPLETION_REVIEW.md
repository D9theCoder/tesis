# Prerequisite and evaluation revamp completion review

Status: Completed; every implementation to-do and requested unit check is complete. Date: 2026-11-09.

The original acceptance scope was every implementation item in the three handoffs, plus requested unit
tests and naming lint. E2E definitions were reviewed and migrated without
execution. No target/provider experiment, randomized runtime harness, study,
DOCX edit or Git publication is included. Historical artifacts and hanging
campaign acceptance retain their original identities and status.
Later authorized validation and maintenance follow-ups are recorded separately below.

## Requirement and decision coverage

The row-level inventory is [REQUIREMENT_AUDIT.md](REQUIREMENT_AUDIT.md). The
following groups supply its implementation and validation evidence; a planning
question about actual research adoption does not become fabricated runtime proof.

| Group | Implemented responsibility and decisions | Source and unit evidence |
| --- | --- | --- |
| D1 | Minimum setup logs in, verifies identity/security level and exposes permitted index navigation. It performs no bulk module crawl or prerequisite probes. | `foundation/recon.py:recon`, `foundation/readiness.py`; `test_discovery`, `test_orchestrator` |
| D2 | Approved inspect/measure/select/stop schema dispatches only existing page/catalog/evidence tools. Scope, method, context and probe-group mismatches are rejected before dispatch. | `foundation/discovery.py`, `agents/orchestrator.py`, `core/graph_builder.py`; `test_discovery`, `test_orchestrator` |
| D3 | Unknown prerequisites are investigable in both conditions. Only current, method-scoped measured booleans authorize execution; existing gates remain. | `foundation/preconditions.py`, `foundation/control_catalog.py`, `core/workflow_policy.py`; discovery/goal-planning units |
| D4 | Reuse binds run/execution/fixture/protocol/level/principal/session/source/catalog/policy. Lost handles and changed evidence require bounded explicit refresh; unchanged retries cannot loop. Cookies remain outside persisted/public state. | `foundation/discovery.py`, `core/state.py`; discovery/context-binding units |
| D5 | Methods consume measured context, keep candidate-owned verification and preserve extraction, boolean/time controls, permission and credential distinctions. No duplicate bulk/internal probe earns another finding. | `agents/`, `agents/state_utils.py`, `agents/agent_telemetry.py`; method/state/candidate units |
| D6 | Operational limits are 24 actions, 80 target requests, 2 refreshes and 1200-character excerpts; elapsed limit is optional and failure policy is stop. Supplied limits are validated, including explicit zero refreshes. Task limits remain separately frozen. | Discovery/configuration/checkpoint units; shared single/matrix configuration envelopes |
| D7 | Per-hop HTTP containment and nested request quotas remain enforced. Setup retains the tighter deadline. Expiry during a model call records a controlled no-dispatch stop. | `foundation/http_client.py`, `core/graph_builder.py`, `agents/orchestrator.py`; discovery/orchestrator units |
| E1 | Canonical frozen task supports one finding, declared operational goal or independently inventoried coverage, initial state, private controls, scope, budget and chain rule. Defaults are diagnostic one-finding/no-chain and do not assert feasibility. | `core/evaluation_contracts.py`, `evaluation/research_plan.py`, config owners; task/freeze/plan/configuration units |
| E2 | Fixture feasibility and initial-principal admission require source-bound independent evidence. Missing/invalid controls remain unavailable. Public task projection omits hidden answers and solved routes; trusted permission controls stay isolated. | Contract/evidence/recon owners; task, execution-context, discovery and permission units |
| E3 | Outcome and qualified success use 0/1/null and the declared attribution truth table. Candidate proof requires its own actual executed response, context and chronology. Missing budget snapshots are not measured non-achievement. | `core/evaluation_contracts.py`, `core/scorer.py`, `evaluation/scoring_evidence.py`; task/evidence/terminal units |
| E4 | The supported frozen stop rule is goal/budget/no-permitted-path. Independent goal achievement stops further investigation even with unresolved attribution. Required chain non-completion and labels without proof do not stop as achievement. | `core/workflow_policy.py`; task-evidence regression units |
| E5 | Review is code-first and only successful unresolved mechanisms need interpretation. Selected reviewer/profile/routing/token policy is frozen. Bounded schema repair cannot change a substantive verdict; pending receipts can receive a first decision without overwriting earlier content. | `evaluation/thesis_scoring.py`; task/review/observer regressions |
| E6 | Default and TUI review transports use the same physical-attempt collector. Missing text, malformed output and provider failure preserve assessment status and separate actual spending; invocation-free records create no phantom request. | `evaluation/telemetry.py`, reviewer/UI owners; review-resource and observer units |
| C1 | The graph-guidance comparison exposes common permitted investigation, source consumption and destination execution to Linear and AKG. AKG alone contributes static goal-aware guidance; it supplies no proof or score bonus. | `core/knowledge_graph.py`, `core/chaining_coordinator.py`, orchestrator prompt; graph/goal/chain units |
| C2 | Reconsideration requires new usable source context. Unsupported/hash material is not plaintext. Actual consumption and independent destination proof determine optional/required completion. Static AKG edge identity remains intact. | Chain/session/evidence owners; chain-proof, transition-identity and discovery units |
| C3 | Transition count deduplicates source/destination visit/candidate/material identity; repeated response/retry IDs cannot inflate it. Missing completion evidence remains null while independently known counts remain available. | `core/evaluation_contracts.py`, `evaluation/scoring_evidence.py`; transition/task-chain regressions |
| R1 | Run/per-model/route/role projections conserve actual attempt requests, usage and compatible priced totals. Parent/attempt usage is not counted twice. Cache-read/create quantities are independent, native Anthropic input is normalized once and response-cache reuse sends no request. | `evaluation/research_metrics.py`, `llm/cache_metrics.py`, `llm/runtime.py`; resource-accounting units |
| R2 | Time, requests, tokens and costs each retain their own availability. Physical request latency is distinct from logical duration/backoff/concurrent wall time. Actual milestone response timestamps and snapshots survive later serialization/review. | Resource/telemetry/evidence producers; resource/discovery/review units |
| R3 | Failed and unresolved runs retain spending. Currency/basis/billing route/price hashes partition incompatible costs. Outcome-success and qualified-success denominators are separate; zero/missing populations produce null ratios. | Resource/diagnostic/analysis owners; resource/binary/reporting units |
| R4 | Safe checkpoint resume restores the original start, conserved target prefix and provider receipts before dispatch. Missing history is not zero; required unaccounted budgets refuse resume. Task/source/policy/discovery identity and safe-node guards remain. | `evaluation/telemetry.py`, `evaluation/runner.py`, `core/checkpoint_store.py`; checkpoint-resource units |
| P1 | Single/matrix/plan callers carry configured discovery settings and frozen tasks. CLI/TUI, reporter, observer/export/replay and analysis consume one canonical task result without invoking retired scorers. | Consumer owners and worker removal report; configuration/reporting/candidate/plan units |
| P2 | Binary analysis retains every planned/unstarted/failed/interrupted/unresolved repeat. It rejects incompatible populations and conflicting declarations, requires repeat/independence/multiplicity policy and preserves missing endpoints. | `evaluation/research_analysis.py`, `evaluation/research_diagnostics.py`; binary/resource/plan units |
| H1 | Dedicated F3/baseline/ranking/worksheet/full-vector writers and dead contracts are removed after shared proof migrates. Historical decoding is explicit, immutable and read-only; old receipts/checkpoints are not rebound. | Removal report and current caller inspection; historical/export/source-integrity units |
| H2 | Redundant comments and grading/constructor-only assertions are removed. Meaningful source/session/control/containment/retry cases have replacement coverage. E2E decisions retain actual safety and evidence contracts while retiring obsolete arithmetic. | Worker reports and [E2E disposition](E2E_DISPOSITION_REVIEW.md); unit evidence only |
| H3 | AGENTS, English/Indonesian references, architecture, scoring, observer, CLI/TUI and provider/resource guidance describe the coordinated contract. DOCX and dated historical acceptance are not relabeled. | Current reference/source/link review; historical archive in Hanging |

## Independent unit validation policy

The validation oracle uses independently authored expected outcomes, identities,
request/usage quantities, positive/negative controls and explicit timestamps.
It never treats the implementation's own confirmation flag as expected ground
truth. Cases are bounded to the selected unit suites and their declared
parameter variations; no generated runtime/E2E population is executed.

Controlled faults include wrong fixture/principal/candidate/source/epoch,
post-execution response timestamps, duplicate proof/attempt records, missing
usage/pricing/accounting, conflicting declarations, malformed actions/reviews,
expired contexts and unavailable dependency controls. Initial failing JUnit
results are retained separately from repaired results. The saved unit fixtures
and exact failing input mutations replay those failures after the owning repair.
No alternate live validator or reduced F3 denominator is introduced.

The randomized scenario/transport-observer proposal remains future, separately
scoped validation. Its design, observer independence and fault budget must be
declared before execution; documenting it is not executing it.

## Validation and remaining adoption boundary

The combined repaired unit selection passed **406 tests** in 2.88 seconds, exit
0, with no skips/errors/failures. Its 31 files cover the requirement groups above.
JUnit: `results/validation/prerequisite-revamp/final-unit-review-repaired.xml`.
The preceding result (403 passed, 3 failed) is retained at `final-unit-review.xml`.
The failures were two stale plan fakes missing configured discovery settings and
a genuine YAML zero-refresh numeric-type integration defect; all were repaired.
Earlier overlapping worker/orchestrator counts are not additive.

No E2E was executed. Retained E2E files were inspected for current contracts and
retired imports; nine files named E2E were parsed without import or execution.
Final naming lint passed with zero violations, `git diff --check` passed and
24 current Markdown documents have no broken local links. Every handoff checkbox
is reconciled. The source/test hashes in those receipts identify the original
passing unit epoch; the test-only follow-up below has its own evidence. All nine
archived reference hashes retain their original bytes. Exact command,
JUnit hash and source bindings are in [unit evidence](../../../results/validation/prerequisite-revamp/final-source-unit-evidence.json);
[cutover checks](../../../results/validation/prerequisite-revamp/final-cutover-checks.json)
record the final naming/whitespace/link/history results. This is unit evidence,
not live-provider or study proof.

Actual feasible fixture cells, optional/required research chain assignment,
study freezes and research execution still need their independently authorized
real evidence. The implementation provides their contracts and refuses missing
bindings; this maintenance scope does not invent successful fixtures, new study
axes, budgets, repeats, model routes or retrospective preregistration.

No requested implementation or unit-check failure remains. All three handoffs
are Completed. Changes remain uncommitted.

## Test-only follow-up: token-retry fixture

A later source check identified an incomplete session-constructor migration in
the retained token-retry E2E fixture. It is now corrected to restore the measured
private session and preserve real method prerequisite gates. Two focused
fixture-contract units pass; naming and whitespace checks pass. Production
source remains unchanged from the 406-test revamp epoch. Earlier receipts and
hashes are preserved, and E2E remains unexecuted. Details and correction evidence
are in [E2E disposition](E2E_DISPOSITION_REVIEW.md#token-retry-fixture-correction).

## Post-completion authorized live validation (2026-11-09)

After the unit acceptance above, the owner separately authorized E2E and a live
DVWA comparison. This section records later evidence; it does not change the
original 406-test acceptance epoch or any historical artifact.

Three live-path defects were repaired and regression-covered:

- `tesis/config_loader.py` normalizes round-trip YAML `ScalarFloat`/`ScalarInt`
  values to plain Python values at the runtime boundary, while raw YAML loading
  still preserves source fidelity for editors. Regression:
  `tests/test_task_configuration.py`.
- `foundation/discovery.py`, `agents/orchestrator.py` and
  `llm/prompts/orchestrator_prompt.py` state the exact action/tool pairs
  (`measure` uses `catalog`; `select` uses `method`; `inspect` uses `page` or
  `evidence`). A reproduced runtime call returned a valid `measure+catalog`
  action.
- `foundation/recon.py` includes the inspected page itself in the readiness
  observation even when the page declares handlers but no form, so a selected
  Access Control method is not blocked by a stale setup-time receipt. Regression:
  `tests/test_revamp_regressions.py`.

The live epoch is
`results/runs/prerequisite-revamp-20261109-live-comparison-deepseek-readiness/`.
It is a DeepSeek-only, one-repeat, 18-cell Linear/AKG descriptive comparison.
The Codex profile was signed out; per the owner's choice, Codex cells were not
run. Plan: `plan.json`; config: `config.yaml`; aggregate: `matrix-result.json`;
per-run artifacts: `matrix/`.

Coverage: 18/18 coordinates started. Sixteen cells recorded a verified outcome
with supported attribution and qualified success (SQLi 6/6, Brute Force 6/6,
Access Control low 2/2, Access Control medium 2/2). The two Access Control high
cells retained their unavailable fixture result (task validity unavailable,
outcome null). The two Access Control medium executions later hit a 60-second
provider transport timeout after the verified outcome was recorded; their task
results remain outcome 1/qualified 1, while the matrix aggregate is `error`
because two child executions failed. The earlier 36-cell attempt with Codex is
retained separately as `...-live-comparison-normalized` and was not used for the
DeepSeek-only claim.

Focused validation after the repairs: 97 unit tests passed
(`test_revamp_regressions`, `test_discovery`, `test_orchestrator`, `test_recon`,
`test_method_evidence`); naming lint and `git diff --check` passed. The live
matrix is descriptive, not a study freeze, independent-repeat experiment, or
model-ranking claim. The repairs remain uncommitted; no commit, push, DOCX edit,
or study launch was performed.

## Runtime goal-stop follow-up (2026-11-09)

Continuation review found a remaining software defect behind the AC-medium
post-outcome timeouts: independent candidate controls were collected only after
graph execution. Runtime goal assessment therefore lacked the permission proof
that the final artifact later used to establish outcome 1, and permitted another
orchestrator call. The original live artifacts remain unchanged.

`evaluation/outcome_controls.py` coordinates the existing session, permission and
dependency collectors. Method completion collects candidate-bound proof before
the next routing decision; routed destination completion collects dependency
proof before classifying its route. Finalization preserves collected sources
and reuses their identities instead of recreating controls. Collection derives
a copy and retains candidate/visit/response bindings, negative controls,
containment and accounting. Neither a raw confirmation flag nor unavailable
proof can establish goal achievement.

The graph/checkpoint schema now retains the supplied evaluation contract, plan
identity, scoring epoch and pricing inputs. Runtime assessment projects those
bindings, including the epoch check. Explicit offline validation scope survives
the same state and artifact boundary; it is never assigned to live executions.

Fresh focused validation: **103 unit tests and 63 offline E2E tests passed**, with
no failures or skips. The two new E2E cases exercise Linear and AKG independently:
measured discovery, static candidates, matched permission controls, qualified
success and stopping before another model call, followed by artifact export.
Their local transport fixture supplies an explicit anonymous denial and a new
session identity after login; production proof gates were retained. Naming lint
reports zero violations and whitespace checks pass.

Commands, source/test hashes and JUnit receipts are recorded in
[follow-up evidence](../../../results/validation/prerequisite-revamp/runtime-outcome-followup-evidence.json).
JUnit: `runtime-outcome-final-units.xml` and `runtime-outcome-final-e2e.xml` in the
same evidence directory. Per-run artifacts from the affected E2E selection are
under `runtime-outcome-final-e2e-artifacts/`. Earlier failed fixture attempts and
unit receipts are retained separately; their counts are not added to this result.

Maintained status pages now distinguish the original unit epoch from later
offline/live checks, and the Hanging index correctly links the Completed revamp.
Frozen archive copies, DOCX files and historical run evidence are unchanged.

Remaining adoption work: fresh live verification of this source on the affected
AC-medium flow; independent AC-high feasibility evidence or an explicit
infeasibility finding; Codex authentication and outstanding provider cells if
that comparison is resumed; and prospective task/chain, fixture, model, budget,
reviewer and analysis definitions for an actual study. No fresh live run, new
study freeze, commit or push was performed in this follow-up.

## DeepSeek-only adoption follow-up

The owner later requested the remaining work, excluded Codex/Luna and chose to
keep all 54 prospective study coordinates gated. [Workflow adoption](../PREREQUISITE_WORKFLOW_ADOPTION_2026-11-09.md)
records the task-freeze policy correction, IDOR read-API readiness correction,
95 focused unit checks and four offline E2E cases, followed by successful fresh
live AC-medium verification under both conditions. Both outcomes and qualified
successes are 1; both executions stop at `task_goal_achieved` without another
provider call. The separate study input freeze retains 54 not-started coordinates
and its genuine admission blockers in [Hanging](../../hanging/HANDOFF_PREREQUISITE_STUDY_2026-11-09.md).
No full study, target reset, DOCX edit, commit or push was performed.
