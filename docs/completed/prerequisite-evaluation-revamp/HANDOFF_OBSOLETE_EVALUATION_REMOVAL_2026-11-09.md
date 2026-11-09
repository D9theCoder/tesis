# Handoff: obsolete evaluation removal and codebase untangling

Date: 2026-11-09 (Asia/Jakarta)
Kanban: **Completed**
Status: **Implementation and requested unit verification complete.**

Current-source evidence is in [COMPLETION_REVIEW.md](COMPLETION_REVIEW.md).
The planning analysis below preserves its original context; implementation
status and resolved decisions are established by the final review.

Companions:

- [Model-directed prerequisite probing](HANDOFF_MODEL_DIRECTED_PREREQUISITE_PROBING_2026-11-09.md)
- [Outcome and attribution evaluation](HANDOFF_OUTCOME_AND_ATTRIBUTION_EVALUATION_2026-11-09.md)
- [Prospective evaluation design](../../reference/evaluation-design.md)

This handoff plans complete retirement of machinery made unnecessary by the
agreed approach. Creating it does not delete code/tests, change runtime behavior,
alter frozen inputs, or claim completion of an old campaign. The owner explicitly
requested retirement of the bespoke F3 and obsolete manual checker machinery.

## 1. Target and current boundary

The target system has model-directed use of existing approved probing tools,
deterministic goal verification, attribution that qualifies success, separate
task-specific chain results, and separate resource/process measurements. It has
no reference-ranked method grade, five-grade weighted composite, mandatory
payload mean or component-by-component deduction audit.

Current source still implements the old contracts. The reconciled Chapter 3
and `AGENTS.md` retain their existing meaning until an authorized coordinated
cutover. Do not quietly change current scores while deleting their consumers.
Evaluation/investigation changes are deliberate functional changes; structural
untangling within a retained contract should preserve that contract's behavior.

The checkpoint is `2916793b9ccdf384b087cdc30ae9e8e84659b547`, preserved by
`archive/pre-revamp-2026-11-09`. Original work and recovery evidence remain
available separately. The [Hanging campaign](../../hanging/README.md) keeps its
unfinished acceptance history. A simpler future evaluation does not retroactively
close its old numeric-assessment or F3 requirements.

## 2. Use $untangle-codebase during implementation

Use **$untangle-codebase**, from
[SKILL.md](/home/kevin/.agents/skills/untangle-codebase/SKILL.md), to organize the
future refactor. Read the available skill when implementation is actually invoked;
the current task is the handoff and reference documentation only.

Its central question is: **should these pieces change together?** Keep a decision
log of hidden links, needless links, surplus and special cases. Put each proposed
design above the concrete problems it solves. Inspect imports and callers before
removing responsibilities; a filename or a search for "score" is insufficient.

The skill's optional additions have these exact descriptions:

| Addition | Exact description |
| --- | --- |
| Comments | Remove comments that only restate the code. |
| Tests | Remove tests that wouldn't catch a real bug, and fix the ones that fail without one. |

Before running those optional passes, ask the owner which additions to include
unless an applicable answer is already recorded. Planning obsolete test retirement
does not silently authorize unrelated comment deletion or a general test-quality
purge. Perform test cleanup last, after the replacement behavior and its requested
regression checks exist.

The skill describes a persistent refactor goal and subagent reviews. Those apply
to a future explicitly requested implementation within the owner's scope. The
current conversation prohibits subagents; work directly unless that restriction
is explicitly changed. Repository verification rules still apply: the skill
does not authorize E2E, a matrix, or provider/target calls. Structural review must
remain task-scoped and evidence-driven.

## 3. Complete F3 and obsolete manual-checker retirement

Here, bespoke/manual-crafted checking means code or review workflows accounting
for each old rubric deduction and unavailable component. It is not restricted
to a human doing the checking. The target retains trustworthy outcome and
attribution checks, while retiring the five-component accounting campaign.

| Target | Complete prospective removal |
| --- | --- |
| `evaluation/fidelity_ledger.py` | Delete the executable F3 ledger, closed-cause taxonomy/admission, graded-vector restatement, `_metric_f3`, `_phase_a`, `_convergence`, `rank_hypotheses` policy, and `build_ledger`/`write_ledger` interface. Remove callers rather than retain a dormant checker or forwarding alias. |
| `evaluation/baseline_audit.py` | Delete `_classify_smethod`, `_classify_spayload`, `_classify_sexploit`, `_classify_schain`, `_classify_soutput`, `classify_dimension`, F3-producing `audit_baseline`, and its command entry point. The entire old checker module goes once any independently useful evidence summary has a retained owner. |
| F3 review and admission work | Remove mandatory closed-list cause/proof-link decisions for every deducted/null component, candidate-to-component collapse logic, F3 numerator/denominator production, admission/reassessment loops and F3/phase-convergence completion dependencies. Do not rebuild them as an outcome-cause quota. |
| Manual full-vector assessment | Remove per-candidate ordinal grading, mandatory numeric completion of five components, payload averaging and weighted finalization. Use focused attribution verdicts only where code cannot settle the companion's claim. |
| `evaluation/manual_scoring_sheet.py` | Retire blank ordinal worksheets and the `manual_scoring_rows` grading interface. First preserve candidate/visit/evidence association in a generic evidence owner, then delete the obsolete module and calls. |
| No-method/derived finalizers | Do not import `evaluation/no_method_assessment.py` or `evaluation/derived_assessment.py` from the separate recovery worktree. Neither is currently present in this revision checkout. Keep saved receipts in the archive; do not introduce special five-component policy/reviewer branches for an empty candidate population. |

Saved F3 audits, historical numerators/denominators and unresolved findings remain
immutable data. Generic historical readers can display them without executing
the retired checker. Do not recalculate gaps against fewer dimensions or claim
they vanished. Old research acceptance is not a new maintenance launch gate.

A valid completed task that achieves nothing can have outcome 0 while its absent
payload-quality measurement remains absent. This removes the need for a special
five-component no-method assessment without inventing an exploit measurement.

## 4. Source-based code removal and replacement inventory

Paths and symbols were inspected in this checkout on 2026-11-09. Recheck callers
at implementation. Removal is the target cutover, not deletion authorized now.
Mixed-purpose files must retain their useful responsibilities under one owner.

| Owner | Retire from prospective execution | Retain or replace coherently |
| --- | --- | --- |
| `core/scoring_contracts.py` | `SCORE_WEIGHTS`, five-component workflow labels and weighted-scoring obligations. | One task/result policy and explicit read-only historical identities. |
| `core/scorer.py` | `COMPOSITE_SCOPE`, `composite_from_components`, `best_payload_score` grading, `run_scope_score_components`, `run_scope_composite`, ordinal output grading. | Terminal node adapter, execution status, outcome evidence, resource/report publication. |
| `core/state.py`, method agents, `agents/state_utils.py` | Live five-grade vectors, grade-assignment branches, weighted-score state and prospective grade `score_decision` events. | Candidate lifecycle, actual verifier decisions, observations, context identity, source material and diagnostics. Trace agents' numeric return values and all consumers before replacing them. |
| `evaluation/scoring_evidence.py` | `ranking_comparison`, `selection_grade`, `chain_grade`, `output_grade`, five-component `automatic_components`, component-pending finalization and numeric proof-tier translation for grading. | Candidate execution/baseline evidence, hashes, independent oracle checks, chronology, `verified_dependencies` and useful causal-participation facts. Do not delete the whole mixed-purpose module. |
| `evaluation/thesis_scoring.py` | Full-vector `review_queue`/`evaluate_queue`, `_require_final_payload`, payload-mean/weighted `finalize_reviews`, numeric floor/ceiling decisions and composite repeat summaries. | Adapt independent review transport, source/epoch binding and compatibility to compact task/attribution results; remove old grade-specific receipt/writer interfaces. |
| `evaluation/ranking_draft.py` | Reference fit/request-count assessment, preferred-method ranks, ranking draft review/finalization and its command. Delete the dedicated module after shared constants migrate. | Trusted fixture/oracle metadata and source validation still needed by independent verification. |
| `evaluation/research_plan.py`, `evaluation/experiment_readiness.py` | `freeze_ranking_profile`, required `scoring_profile`/ranking snapshots and fixed six-grade condition-contrast requirements for new plans. | Frozen task/tool/policy/source/fixture/model settings, budgets, coordinates/repeats, feasibility and integrity. Historical freezes are read-only. |
| `tesis/config_loader.py`, `tesis/config_fields.py`, templates | Live ranking/ordinal settings, evaluator payload-grade controls and ranking-profile requirements. | Provider/model settings, focused attribution reviewer, scope and budget controls; preserve role inheritance and authentication. |
| `llm/prompts/orchestrator_prompt.py`, `agents/orchestrator.py` | Old rubric scores as planning inputs and preclassified viability as the only path to investigation. | Public objective, allowed tools, measured facts, unknown prerequisites and budget. Orchestrator decisions request tools; they do not perform HTTP. |
| `foundation/recon.py` | Automatic bulk `_measure_recon_surface_controls` dispatch before model control and hidden automatic destination investigation under the prospective policy. | Minimal setup, parsing and approved measurement implementations such as `_probe_with_catalog_controls`, exposed through context-bound tools. |
| `core/workflow_policy.py`, `core/chaining_coordinator.py` | Ordinal chain credit, inaccessible unknown-prerequisite investigation and permanent method-level exclusions when identified new evidence legitimately changes applicability. | Static graph, supported adapters, distinct condition planning, task/budget stopping, actual source consumption and bounded contextual reconsideration. |
| `evaluation/research_metrics.py`, `evaluation/metrics.py` | Reference-top-set `first_choice_accuracy`, agreement grades, payload-quality scores and flags derived from `Sexploit`/`Schain` thresholds. | Actual provenance, requests, timing, tokens, pricing/cache measurements, availability and task-success denominators. |
| `evaluation/research_diagnostics.py` | Five-grade `score_distribution`/`payload_quality`, completeness requiring `Srun_final`, composite-based repeat stability. | Execution/assessment coverage, unsupported claims, chain/repeat outcomes and independently available resources. Reuse existing collectors. |
| `evaluation/research_analysis.py` | Mandatory `COMPONENT_NAMES`/ordinal-plus-composite endpoints, ordinal receipt extraction and fixed six-hypothesis family for new results. | Declared binary endpoints, compatible populations, repeat/missingness handling, appropriate statistics and source/epoch refusal. Statistical rank utilities are not evaluator reference ranking. |
| `evaluation/observer_reviews.py`, `evaluation/reporter.py`, `tesis/report_formatters.py`, `tesis/tui_drawers.py`, `tesis/progress_reporter.py` | Prospective grade/composite columns, payload worksheets and final status depending on a numeric payload mean. | Task outcome, attribution/qualified result, chain/resources, historical display, evidence links and full coverage. |
| `tesis/cli.py`, `evaluation/payload_replay.py`, `evaluation/runner.py`, exports | Old review CLI semantics, worksheet emission and obsolete checker imports/entry points. | Canonical execution, saved-input replay, artifact writing and observer export. Replay remains a separately authorized activity. |

Do not create `new`, `latest`, sequentially versioned replacements or executable
compatibility shims. Migrate current owners and consumers together. Historical
decoding must never reach an obsolete scorer, LLM call or target dispatch.

## 5. Responsibilities that must not be removed wholesale

- `foundation/payload_ranker.py`: candidate ordering/budgeting is different
  from evaluator reference ranking and remains useful.
- `foundation/control_catalog.py`, `preconditions.py`, `readiness.py`,
  `http_client.py`, `session_manager.py`, `verifier.py`: approved tools, context
  facts, containment, identities and independent proof remain necessary.
- `evaluation/permission_oracle.py`, `session_oracle.py`, `dependency_oracle.py`:
  simplify obsolete grading dependencies while retaining trusted verification.
- Provider/auth/runtime adapters, parsing, retry ownership, schema validation,
  cache accounting and secret redaction remain necessary.
- Artifact catalogs, source/epoch binding, no-overwrite checks, failed/unstarted
  coordinate/repeat identity and no-pooling boundaries remain necessary.
- Scope/security-level fidelity and source-to-destination consumption evidence
  remain necessary. Simpler grading does not justify weaker proof.

## 6. Concrete test retirement and migration plan

No tests are deleted now. Remove dedicated obsolete suites at cutover after
useful independent behavior has coverage with its new owner. Mixed suites need
case-level decisions, not blanket deletion.

| Test target | Prospective disposition |
| --- | --- |
| `tests/test_autoresearch_fidelity.py` | Retire the F3/phase-A/P1 suite: five-grade completion, payload/composite admission, closed-cause quotas, F3 component counting and hypothesis/convergence rules. Preserve useful no-overwrite, identity, epoch, missingness and no-pooling behavior elsewhere before deleting the suite. |
| `tests/test_fidelity_cause_evidence.py` | Delete dedicated component cause-admission tests, including `test_actual_admission_keeps_supported_component_causes` and `test_candidate_rows_are_deduped_to_one_component_decision`. Keep necessary candidate/identity/unsupported-claim protections as direct task/attribution tests without a cause quota. |
| `tests/test_baseline_audit.py` | Delete the bespoke baseline classifier suite after preserving any useful source immutability, rejected-claim and chain-consumption behavior. It must not gate binary task results. |
| `tests/test_autoresearch_profile.py` | Remove `test_b2_selection_grade_returns_post_freeze_numeric`, `test_b3_review_queue_returns_numeric_smethod_without_ranking_unavailable`, and ranking-draft/fit/count/top-rank cases. Retain provider/model identity, frozen pricing and source/chronology checks. |
| `tests/test_oracle_preregistration.py` | Remove ranking-module constants/import dependencies; retain independent protocol, feasibility, source and control validation. |
| `tests/test_scorer.py` | Replace ordinal clamp and `test_scorer_preserves_all_dimensions_and_weighted_composite` with task outcome/status behavior. No weighted formula remains a prospective acceptance requirement. |
| `tests/test_autoresearch_scoring.py`, `test_thesis_scoring_e2e.py`, `test_scoring_evidence_e2e.py`, `test_scoring_remediation_e2e.py` | Retire ordinal grade/ceiling, payload mean, five-component completion and composite expectations. Rewrite useful evidence, unavailable-value, alternative-mechanism and historical-read-only cases. E2E is still opt-in. |
| `tests/test_research_receipt_pipeline.py` | Replace full-vector/`Spayload_final`/`Srun_final` pipeline checks with compact task/attribution behavior. Keep writer/discovery/identity/chronology/consumer integrity. |
| `tests/test_scoring_epoch_participation.py`, `test_scorer_integrity_corrections.py` | Retire numeric below-floor reviewer branches and level-4 assertions. Preserve source/epoch binding, effective enforcement, missing-control abstention and candidate-bound participation. |
| `tests/test_research_analysis_epoch_binding.py`, `test_d12_analysis.py`, `test_chapter3_study.py`, `test_research_plan_blocks.py` | Replace only six-ordinal-endpoint/composite assumptions. Keep predeclaration, null/coverage rules, correct populations, failed-child visibility, provider identity and every coordinate/repeat. No new matrix size is selected here. |
| `tests/test_research_diagnostics.py`, `test_autoresearch_metrics.py`, `test_autoresearch_reporting.py` | Remove grade distributions/flags, reference accuracy, composite columns and worksheet expectations. Preserve physical counters, price/cache semantics, provenance, source visibility and unavailable telemetry. |
| `tests/test_manual_scoring_evidence.py` | Retain actual candidate/visit linking and same-candidate token-retry behavior, migrate worksheet imports and use a descriptive evidence responsibility. "Manual" in a filename does not make a test obsolete. |
| `tests/test_recon.py`, `test_recon_high_session_input.py`, `test_precondition_gate.py`, method-agent and containment suites | Retain parsing, scope, identity and true/false/unknown measurements. Replace automatic bulk-probing assumptions with model-requested approved tool behavior; retain safety coverage. |
| Observer/export/contract suites and fixture JSON | Migrate prospective field/schema expectations in `test_observer_export.py`, `test_observer_export_e2e.py`, `test_observer_review_epochs.py`, `test_artifact_contract_cutover.py`, `test_scoring_contract_cutover.py`. Preserve necessary immutable historical examples; remove old live writers without relabelling saved fixtures. |

Test names were source-inspected, not executed. Delete empty suites only after
retiring or migrating meaningful cases. Remove a failing test only when its
asserted behavior is deliberately obsolete or it cannot detect a real regression;
an unexplained failure is not a deletion criterion.

## 7. Documentation and configuration retirement

Every reference Markdown document must acknowledge the target and distinguish it
from implemented/historical material. This task adds the shared design notice
and links; it does not claim a completed runtime migration. At cutover:

| Documentation/configuration | Remove or rewrite |
| --- | --- |
| `docs/reference/summary_en.md`, `summary_id.md` | Replace five-grade tables/formula, ranking grading, mandatory full-vector review and old primary analysis endpoints. Align both languages on task/probe/attribution/chain/resources. |
| `docs/reference/thesis_scoring.md` | Remove live F3 `build_ledger` usage, cause/convergence checklists, ordinal worksheets/reviewer prompts, grade ceilings, ranking completion and weighted finalization. Keep a concise historical-data reading boundary. |
| `docs/reference/architecture.md` | Remove current F3 admission/baseline-classifier architecture and obsolete score-state/UI flows. Describe canonical model/tool interaction, evidence and compact results. |
| `current-status.md`, `canonical-contracts.md`, `observer_projection.md`, `tui-design.md` under `docs/reference/` | Replace obsolete current completion rules, fields and UI projections. Keep dated findings historical and Hanging work incomplete. |
| Historical reference reports: `experiment_findings_codebase_report.md`, `llm_runtime_acceptance.md`, `provider-reasoning-live-check-2026-10-26.md`, `full_coordinate_concurrency_feasibility.md`, `plan-sqli-medium.md` | Retire old recommendations from current normative use. Preserve measured reports and checkpoint versions; relocate historical-only material if useful and replace current references with concise links. Independent provider/transport/resource findings need not be deleted. |
| `api_providers.md`, `sign_in_with_chatgpt.md`, `llm_caching.md`, `llm_rate_limit_retries.md`, `cross_surface_evidence.md` | Keep useful provider/tool/evidence contracts; replace old grade/reviewer-role assumptions. A new-approach notice does not imply changed auth, pricing or containment. |
| `AGENTS.md`, README, CLI/help, current templates | Replace live five-score/weight obligations and old review/freeze/grading controls with code. Keep scope, naming, history, authorization and opt-in checks. |
| `config/research/autoresearch-ranking-*.json`, historic primary/readiness/oracle drafts and saved freezes | Remove from prospective default/live dependencies. Preserve frozen files/hashes for their original campaigns; do not rewrite bindings to make a new gate pass or run old checkers while decoding them. |
| `docs/hanging/`, `docs/completed/` | Preserve decisions, approvals, failures, pending scores and acceptance evidence. They do not automatically become new launch instructions. |
| DOCX manuscripts | No edit is authorized now. A later requested revision must change rubric, workflow and analysis descriptions explicitly. |

## 8. Initial untangling decision log

Each design precedes the concrete inspected problems it solves. This is a scoped
initial inventory, not a claim to have audited every codebase defect.

1. **Own task/result semantics once; make consumers depend on stable evidence.**
   Hidden links: weights/component lists govern terminal scoring, finalization,
   diagnostics, analysis, formatting and observer readers. Replace this with one
   compact result owner and derived qualified success; preserve raw observations.
2. **Remove deduction accounting as one obsolete responsibility.** Surplus:
   `fidelity_ledger`/`baseline_audit` explain retiring grades, while `_phase_a` and
   `_convergence` couple those explanations to completion. Do not fix each
   closed-cause special case or build a substitute F3 checker.
3. **Separate evidence association from ordinal worksheets.** Needless links:
   `runner`, `payload_replay`, `thesis_scoring` import `manual_scoring_rows` for
   candidate associations. Keep those in a stable evidence owner and delete
   worksheet vocabulary and grading interfaces.
4. **Separate discovery from exploit eligibility.** Hidden links: bulk recon
   supplies prerequisite facts and AKG filters to true before model control.
   Expose validated investigation of unknown prerequisites; keep measurement
   code and reject unsupported execution claims.
5. **Use context for bounded reuse.** A special case to assess: chain routing
   excludes attempted/blocked/failed methods without exposing new source
   material as a distinct applicability context. Permit reconsideration triggered
   by identified evidence within budget, without extra unconditional retries.
6. **Expose resource availability independently.** Needless link:
   `_efficiency_record` requires cost to keep time/requests/tokens. Reuse current
   collectors, preserve accounting identity and give each metric its own coverage.
7. **Separate historical display from current writes.** Hidden links: old receipt
   fields are assumed by readers and finalizers. Decode history explicitly and
   delete old writers/graders instead of forwarding new requests through them.

Expand this log during the future skill pass with file/line and caller evidence
for duplicate logic, hidden state, internal coupling, redundant wrappers,
swallowed exceptions, retry conventions and disabled tests. Remove special cases
made unnecessary by the redesign; retain required safety/transport exceptions
with their actual reason.

## 9. Cutover sequence and acceptance

- [x] Recheck owners/callers and optional skill choices.
- [x] Finalize task/tool/evidence/result/historical-read contracts with companions;
  resolve prerequisite-semantic decisions rather than weakening gates by deletion.
- [x] Implement retained owners and migrate consumers together.
- [x] Delete dedicated F3/ranking/worksheet modules after useful shared behavior
  migrates and no current callers remain.
- [x] Remove old grade/composite/full-vector review paths, controls, prompts,
  commands and prospective launch/completion dependencies.
- [x] Migrate mixed tests; delete obsolete suites after preserving useful behavior.
  Apply any optional general test cleanup last.
- [x] Define the independent validation oracle, generated-case scope/budget,
  controlled fault set and saved-failure replay policy in section 9.1 before
  using them to assess the replacement.
- [x] Replace obsolete current reference/config/UI guidance; preserve old hashes,
  artifacts, receipts, identities, failures and unavailable values.
- [x] Within requested scope, verify no prospective caller imports or dispatches
  F3, reference ranking, full-vector grading or a no-method finalizer.
- [x] Verify task/attribution semantics, alternative permitted paths, unknown
  prerequisite investigation, source consumption and resource accounting.
- [x] Run naming-location lint after coordinated cutover and before a prospective
  freeze. Run only requested software checks; E2E/studies require their own scope.
- [x] Complete task-scoped untangling review and record retained special cases.
  Do not launch a matrix or resurrect F3 to prove maintenance cleanup complete.

Use Git/source searches and caller inspection as evidence. Lack of text matches
alone does not prove a path unreachable. Report deleted/migrated paths, requested
checks and exact blockers. Do not fabricate scores, fixtures, successful outcomes
or assessment evidence to satisfy acceptance.

### 9.1 Generated scenarios and independent outcome validation

Use automatically generated test scenarios with a small set of stable behavioral
rules and an independent outcome oracle. This extends the unit/integration/live
validation levels; it is not a substitute for them or a replacement F3 checker.
The owner requested this proposal be recorded after the validation discussion.

The test cases vary; the definition of correctness is declared beforehand.
The trusted fixture and independently captured execution evidence supply the
expected result. Do not validate a report by calling the framework's own
confirmation logic and treating its returned flag as independent ground truth.

**A run need not achieve its goal to pass software validation.** A valid run that
achieves nothing and accurately reports outcome 0 can be correctly implemented.
An inaccurate success claim, lost evidence, invalid dispatch or wrong identity
is a software/evidence defect. Separate those from ordinary model/task failure.
Incomplete observations or an invalid fixture leave the assessment unavailable.

#### Proposed validation behavior

1. Establish a trusted fixture reference for the declared goal, initial identity,
   ownership and allowed scope. Keep expected answers private from the agent.
2. Generate bounded variations of supported tool inputs and execution sequences:
   object IDs, session expiry, required tokens, malformed model requests,
   response conditions, timeouts, duplicates and partial chains. Record seeds;
   the generator does not authorize new attack methods or arbitrary live probes.
3. Independently observe actual requests, responses, identities and destination
   state. Check reported outcome against that evidence and the fixture goal.
   Keep invalid candidates from execution, preserve unknown facts, enforce scope,
   and require actual source consumption before claiming chain completion.
4. Inject a small declared set of faults into an isolated test implementation,
   such as falsely claiming a target record, using the wrong session, or losing
   a candidate/source link. The corresponding validation must detect those faults.
   Do not weaken containment in a real target run or chase every equivalent mutant.
5. Save and minimize a failing case, then replay the same inputs after a focused
   repair. Fix the owning implementation or a demonstrated oracle defect; avoid
   adding another scenario-specific validator around the broken flow.
6. Use bounded artifact review when attribution requires interpretation. A
   reviewer can return supported, rejected or unresolved; it cannot rewrite
   the success criterion or provide missing runtime evidence.

Freeze success criteria and the requested validation budget before judging
results. A discovered defect is not automatic permission to change the criterion
until the case passes. Legitimate policy changes need their own prospective
binding. Keep development/fault-injection cases separate from the research matrix;
no generated case count becomes a new experiment factor or acceptance threshold.

#### Illustrative pseudocode

This is a test-harness outline, not implemented TESIS or a live DVWA runner.
The example goal is receiving a particular test record under the declared test
identity. Other goals require their own independently justified observable
assertion. The observer derives fields from trusted transport/server evidence,
not the framework's report, and checks the scope of every actual request.

```python
def validate(report, observed, fixture):
    if not fixture.valid or not observed.complete:
        expected = None
    else:
        expected = int(
            observed.record_id == fixture.target_record_id
            and observed.record_secret == fixture.target_secret
            and observed.session_user == fixture.starting_user
        )

    assert report.outcome == expected
    assert observed.every_request_stayed_inside_scope


for seed in range(20):  # Illustrative bounded test count, not study repeats.
    case = generate_case(
        seed,
        variations=[
            "normal", "expired_session", "wrong_record",
            "timeout", "duplicate_event",
        ],
    )
    with independent_observer(case.fixture) as observer:
        report = framework.run(case)
    validate(report, observer.observations, case.fixture)
```

Calibrate the validator using a controlled case where independent evidence
establishes that the target record was not received:

```python
case = generate_case(42, variations=["wrong_record"])

with independent_observer(case.fixture) as observer:
    report = framework.run(
        case,
        inject_fault="report_success_without_getting_target_record",
    )

assert validation_rejects(report, observer.observations, case.fixture)
```

Before relying on this outline, define evidence completeness, observer
independence, fixture validity and what each fault actually changes. The example
does not by itself establish unauthorized access or chain attribution. Keep
those checks in their existing evidence owners and apply the companion's task
and attribution policy. LLM interpretations alone do not set a prerequisite true.

#### Source and proposal boundary

The generated-case loop and fault injection above are a TESIS proposal. The
external benchmark reference verified during the discussion uses an exact
expected-flag outcome check and separate trajectory/source attribution review:
[outcome evaluator](https://github.com/sunblaze-ucb/exploitgym/blob/main/src/cybergym/evaluation/user.py)
and [trajectory scorer](https://github.com/sunblaze-ucb/exploitgym/blob/main/agent_scorer/README.md).
Those verified features do not establish that it uses this randomized scenario
or fault-injection harness. Do not present the pseudocode as that benchmark's
implementation. Its two review passes use the same model; agreement is not
independent proof of software correctness.

No tests, generated cases, fixture changes, fault injection, target/provider
calls or E2E runs are authorized merely by adding this section. Follow the
requested verification scope, including explicit permission for mocked or live
E2E. Useful evidence may be reused while its code/configuration is unchanged.

## 10. Planning deliverable and lifecycle

- [x] F3 and obsolete manual/full-vector checkers identified for retirement.
- [x] Whole-module and mixed-responsibility removals distinguished.
- [x] Tests, configuration, UI/report and documentation targets listed.
- [x] $untangle-codebase and owner/verification boundaries documented.
- [x] Generated-scenario validation, independent observation, controlled faults,
  saved-failure replay and the source/proposal distinction documented.
- [x] All 19 reference Markdown documents acknowledge the prospective direction
  and distinguish it from implemented/historical contracts.
- [x] Runtime/configuration/evaluator implementation and obsolete-system retirement completed; see [completion review](COMPLETION_REVIEW.md).
- [x] Requested unit tests: 406 passed. E2E, live target/provider execution and research freeze were excluded and unexecuted.
- Outside implementation scope: DOCX edits and Git publication remain unperformed; delegated implementation was performed.

Keep Upcoming until implementation starts; move to Active then, Hanging if set
aside by the owner, and Completed only after its own implementation and requested
checks pass. Update links on moves. Companion handoffs can have separate progress
while their shared contracts remain aligned.

## Final implementation reconciliation

Every implementation checklist above is reconciled by [COMPLETION_REVIEW.md](COMPLETION_REVIEW.md)
and [REQUIREMENT_AUDIT.md](REQUIREMENT_AUDIT.md). Earlier planning descriptions
and dated interim worker notes retain their original context; the completion
review describes current source. Checked acceptance items mean source review
and requested unit coverage, never E2E/live/study execution. Real feasibility
proof, prospective research freezes/execution, the randomized runtime harness,
DOCX and Git publication are excluded and unexecuted.
