# Evaluation worker decision log and report

Status: evaluation implementation and requested focused units complete; shared integration reviewed and completed by main. Scope: evaluation-owned code and unit tests only.
Owner authorized comments and test cleanup; no delegation, E2E (including mocked), target/provider calls, study, DOCX or Git publication.

## Designs recorded before edits

1. Own task/result policy in `core/evaluation_contracts.py` and terminal publication in `core/scorer.py`.
   - Hidden links: `core/scorer.py` imports numeric metric/vector contracts; `evaluation/scoring_evidence.py` imports rubric IDs and calls reviewer internals; `evaluation/thesis_scoring.py` imports ordinal worksheet rows.
   - Surplus: numeric selection/output/candidate/chain graders and full-vector finalization have no prospective responsibility.
2. Put candidate/visit association, JSON-pointer resolution and independent proof in the stable evidence owner.
   - Needless link: generic replay/candidate evidence depends on `manual_scoring_sheet` and `_candidate_proof` in the volatile reviewer module.
   - Retained special cases: session/permission proof requires independent controls; ambiguous historical links are unavailable; token retries belong to their original candidate.
3. Freeze validated task content, policy and source/fixture epoch before prospective execution; distinguish unavailable fixture proof from task failure.
   - Hidden links: research plans/readiness require reference-ranking profile and six ordinal analysis endpoints.
   - Retain coordinate/repeat/model/role/budget identity, no-overwrite and read-only historical plan decoding. No new successful fixture or study population is invented.
4. Use the same material adapters for Linear and AKG while keeping planning distinct.
   - Hidden links: `_chain_candidates` condition-gates Linear's continuation; attempted/blocked lists omit changed evidence contexts.
   - Retained special cases: plaintext versus hash credentials, nonadmin access-control identity, candidate-bound source/destination evidence, isolated dependency controls and unsupported static edges.
5. Review only unresolved attribution to the first independently verified successful path; enforce immutable source/policy/chronology and bounded schema repair.
   - Needless links: full-vector reviewer grades duplicate code judgments and depend on reference ranking.

## Integration contract (other owners)

- Canonical state fields: `task_spec: mapping`, `task_result: mapping`; named result fields `outcome_success`, `qualified_success`, `attribution`, `chain`.
- Agent prompts must use `core.evaluation_contracts.public_task_brief(task_spec)` only, never serialize private task controls.
- Terminal report entry point remains `core.scorer.build_score_report(state)`; scorer publishes compact `task_result`.
- `evaluation.scoring_evidence` owns candidate association and JSON pointer resolution; imports from ordinal worksheets/reviewer internals must migrate there.
- Discovery owns state/workflow policy; consumer owns artifacts/config/CLI/resources. Changes needed there will be recorded below without overwriting their files.

## Progress, validation and remaining work

Task/goal/result, independent-proof availability, focused review, plan freeze/readiness and shared continuation are implemented. No feasibility/research claim is made.
Future study, DOCX and Git actions are out of implementation scope, not executed checklist items.

## Concrete integration needs discovered during implementation

- Configuration/runner: use `task_catalog` keyed `surface:security_level` for planned execution, with each frozen `task_spec` assigned to its existing coordinate. Single-run config can use `task_spec`. `evaluation.research_plan.load_task_catalog` validates catalog content; `freeze_tasks` replaces the retired profile freeze endpoint. Keep all provider/model/role/budget settings. `_run_block` now passes `task_catalog` instead of `scoring_profile`.
- Terminal evidence: retain top-level/state `started_at`, fixture/target config, and `execution_evidence_complete` only when the writer can establish a complete retained run trace. Without this flag, stopped tasks lacking a verified goal remain unavailable. Evidence rows need `timestamp`, and `resource_snapshot` quantities for any configured task budgets other than elapsed time.
- Independent fixture input: private reference pins a source ID/hash from `scoring_oracles`. Its trusted document declares matching task/fixture/protocol, `initial_state_sha256`, `valid`, `feasible`, `observed_at` before freeze, and captured `feasibility_controls` with expected/observed truth and response hashes. No such successful fixture was fabricated. Missing independent proof remains unavailable and blocks future research launch, not implementation completion.
- Discovery state/planner: add `continuation_frontier`, `continuation_request`, `continuation_history` (append-only) and `execution_evidence_complete`. `continuation_request` is `{source, target_method, context_sha256}` chosen explicitly by Linear; AKG planning is separate. Unknown destination prerequisites require an approved model-requested tool measurement; coordinator no longer runs probes automatically. Use `continuation_context`/`reconsideration_allowed` from `core.chaining_coordinator` for changed-context visits.
- Method/session adapters: `agents/access_control/session.py:open_access_control_session` currently recognizes only source `authenticated_session`; it must also accept a route-bound `brute_force_confirmed` source using the same independently bound plaintext credentials, or the caller must normalize the source while retaining original proof. Discovery owns these callers. Hashes cannot be consumed as plaintext.
- Generic evidence callers: replace worksheet association with `candidate_evidence_rows`; replace reviewer `_resolve` with `resolve_pointer`; replace numeric `candidate_base == 3` with `candidate_verified` or `verified_execution_paths`. Old grading entry points are removed rather than forwarded. `origin_kind`, oracle validation/attachment, candidate lifecycle/identity/baseline functions, and independent dependency controls remain in `evaluation.scoring_evidence`.
- Review consumers: `review_queue` returns `task_result`, `review_required`, `review_context`, `evidence_refs`, `epoch_binding`; `finalize_reviews` returns one compact receipt with `task_result`, not workflow vectors. Decisions use a verdict and source/run/execution/binding/reference/chronology fields. Code-resolved tasks need no model call.
- Historical plans/assessments: use explicit `read_historical_plan` / `read_historical_assessment`. They preserve recorded data and cannot dispatch an obsolete grader or current execution.

Initial unit evidence: `.venv/bin/python -m pytest -q tests/test_task_evaluation.py --junitxml=results/validation/evaluation-unit.xml`: **52 passed**. Further assigned unit coverage/cleanup is in progress; no E2E or live calls were executed.

## Final design details and integration review queue

- Evaluation policy pins content hashes of its actual code owners. Task content, public brief, initial state, private reference, fixture/level and policy are frozen; conflicting state/config definitions are refused. Catalog cells must bind their fixture `security_level`; callers can pass `security_level` to `default_task_spec`.
- `path_budget_status` separates within/exceeded/unavailable. A missing budget snapshot cannot become failure; a positively known excess remains decisive. Task non-achievement needs a complete stopped record without unresolved executed goal proof. Private `goal_match` supports declared record/principal/action/session identity, and coverage requires a hash-bound private inventory.
- Required-chain success binds the first independently verified completing destination, rather than an earlier local finding. Unknown dependency/goal-budget proof remains unavailable while positively verified transition counts remain visible. Dependency collection accepts executed/unverified route records to avoid a circular requirement that independent proof exist before collection.
- AKG retains actual static edge targets in telemetry; Linear uses the same supported material adapter only after an explicit planner choice. Duplicate material/measurement labels do not change continuation context. Global task/visit budgets and fresh contexts bound reconsideration. Destination measurements remain model-requested.
- Reviewer prompt/schema/profile are source-bound. Code-resolved results need no reviewer configuration or request. Schema repair cannot change a recognized substantive verdict. Immutable content-addressed receipts permit a pending assessment's first decision while preventing later replacement. Telemetry retains actual call profile, timestamps, usage and logical duration; physical latency is explicitly unavailable unless captured independently.
- Generic candidate exports now include response, request, timing and verifier links; diagnostic replay uses fresh response ownership. Historical aliases never prove execution. `output_references_valid` and explicit fallback-use evidence were retained because current diagnostics need these generic facts.
- Removed unused `route_after_agent`, scalar chain rejection wrapper, ordinal/vector graders and swallowed obsolete reviewer keyword controls. A small direct import adjustment in `evaluation/multi_llm_runner.py` moved its contract dependency to `TASK_CONTRACT`; consumer owns the remaining matrix migration.

Exact remaining consumer integration issue: `evaluation.research_analysis._declaration` currently reads `research_config.declaration.research_design` or the full declaration. The existing plan format stores the actual design under `research_config.declaration.design`. Read that nested design (with explicit matching top-level declaration checks) and require its declared `repeat_handling` / pair-independence policy without inventing study assumptions. `test_research_plan_blocks::test_planned_model_identities_reach_offline_analysis` currently fails at this boundary. All 42 other migrated plan units pass; this failure is preserved, not deleted. The unit fixture can declare synthetic repeat/pair semantics once the caller reads the owning design correctly.

The consumer must retain the source/binding prefix plus assessment-content digest in receipt discovery, use returned `receipt_path`, and migrate any caller passing retired grade/vector kwargs. Discovery's `continuation_action_state` and request integration are now visible in source; final combined source/behavior review belongs to the shared owner.

## Test migration and E2E disposition

- `test_autoresearch_scoring`, `test_autoresearch_evidence`, `test_scorer`, `test_scorer_integrity_corrections`, `test_scoring_epoch_participation`, `test_chaining_coordinator`, and terminal-success tests were rewritten around observable task/proof/identity behavior. Deliberately retired assertions: numeric proof tiers/floors, five-vector completion, weighted arithmetic, unconditional Linear chain denial, and hidden destination probing. Retained/replaced checks: evidence ownership, missing controls, independent dependencies, permitted alternatives, scoped setup, readonly history, optimized-Python integrity, context/budget limits, source immutability and epoch compatibility.
- Added task, dependency and freeze unit suites for behavior absent from old ordinal tests. Plan units preserve existing coordinate/model/repeat axes, source/config hashes, failed child visibility, no overwrite and containment of output paths. Block-runner dependencies are replaced at their import boundary; no workflow graph, matrix, target or provider runs.
- Removed one constructor/constant-subset assertion and its obsolete `ranking_draft` import from the oracle unit suite; all substantive source/approval/control/chronology cases remain.
- Existing E2E source review is in `E2E_DISPOSITION_REVIEW.md`. Evaluation-related ordinal payload means, grade ceilings and mandatory vector review are obsolete; candidate/source/permission/session/dependency/chronology/export cases remain meaningful and must use compact proof/result APIs. Final E2E file migration is consumer-owned. **No E2E was executed.**

## Files and retained independent owners

Changed evaluation owners: `core/evaluation_contracts.py`, `core/scorer.py`, `core/scoring_contracts.py`, `core/chaining_coordinator.py`, `core/knowledge_graph.py`, `evaluation/scoring_evidence.py`, `evaluation/thesis_scoring.py`, `evaluation/research_plan.py`, `evaluation/experiment_readiness.py`, `evaluation/dependency_oracle.py`; the listed unit suites; this report and assigned outcome progress. A temporary necessary `core/state.py` import adjustment was superseded by discovery's own state cutover; its contents were not overwritten. `permission_oracle`, `session_oracle`, `oracle_preregistration`, `fixture_epoch` and `fixture_census` retain their generic independent-control/fixture responsibilities. Their existing source/hash/chronology rules were reviewed, not weakened.

Validation so far: task/review plus root regression and chain/integrity selection **91 passed**; continuation **12 passed**; generic evidence/terminal **12 passed**; migrated scorer suites **18 passed**; retained graph/oracle/fixture suites **33 passed**; task freeze/readiness **10 passed**; plan suite **42 passed, 1 consumer integration failure**. Commands/artifacts are under `results/validation/evaluation-*-unit.xml`. These selections overlap; counts must not be summed as independent tests. A final explicit combined selection will be recorded below. Naming guard: **0 project-owned naming violations** on inspected current source. Unrelated reporter invalid-escape warning belongs to consumer.

Future fixture feasibility campaigns, study freeze/execution, DOCX edits and Git publication are **out of implementation scope and unexecuted**. Historical artifacts, frozen identities and pre-existing documentation were preserved.

Final combined selection:

```bash
.venv/bin/python -m pytest -q tests/test_task_evaluation.py tests/test_task_evidence_regressions.py tests/test_task_chain_proof.py tests/test_task_freeze.py tests/test_autoresearch_scoring.py tests/test_autoresearch_evidence.py tests/test_scorer.py tests/test_scorer_integrity_corrections.py tests/test_scoring_epoch_participation.py tests/test_chaining_coordinator.py tests/test_chaining_coordinator_terminal_success.py tests/test_knowledge_graph.py tests/test_oracle_preregistration.py tests/test_fixture_epoch.py tests/test_research_plan_blocks.py --junitxml=results/validation/evaluation-worker-unit.xml
```

Result: **213 passed, 1 failed** in 2.36 seconds. The retained failure is the consumer-owned analysis design boundary described above (`declare_repeat_handling_before_analysis`). No E2E/matrix/graph/HTTP/provider execution occurred. Frozen-plan arithmetic tests isolate provider-matrix imports with a test-only fake. A subsequent small source change adds terminal publication chronology and carries fixture level into the scorer's config projection; its affected unit verification is recorded next.

## Final validation and resolved integration (supersedes interim pending status)

The consumer corrected the analysis reader to use the declaration's `design` mapping. The synthetic unit declarations now explicitly state repeat retention and matched-pair policy; this does not assert real study independence. The useful analysis test was migrated from obsolete model-contrast/ordinal output to all 108 retained unstarted coordinates, both model identities, NULL task results and no extra runs. It was not deleted.

All owning plan/readiness current config fields now use **`evaluation_contract`**, matching the consumer configuration. Prospective run summaries emit that contract and task-catalog digest rather than runtime/thesis grade epochs. Historical plan decoding is unchanged and read-only. Code-first configuration allows an unused empty AI-review profile; an unresolved task cannot invoke a reviewer without the source-bound selected profile.

Final exact combined command is the selection above, rerun after these changes: **216 passed in 2.35 seconds**, exit 0. Evidence: `results/validation/evaluation-worker-unit.xml`. Final `.venv/bin/python -m tesis.naming_guard`: **0 project-owned naming violations**. Scoped `git diff --check` also passes. The reporter invalid-escape warning is unrelated consumer-owned work.

No owned implementation to-do or requested focused unit failure remains. Remaining shared integration review: discovery should use `AttackKnowledgeGraph.goal_frontier(task_spec, observations, known_nodes)` for goal-relevant AKG selection hints (it currently uses public objective and shared continuation); keep Linear planning distinct. Final producer resource/trace completeness, E2E source disposition, consumer docs/exports and overall checklist reconciliation remain with their assigned owners. No E2E, live target/provider, research campaign, DOCX or Git action was performed by this worker.

## Main final coordinated review

Main completed discovery/public goal planning, resource/resume/reviewer/observer
consumers, source/chronology/transition regressions, current reference and E2E
source migration. All shared integration items above are resolved. The combined
31-file unit selection passes 406 tests; exact scope and evidence are in
[COMPLETION_REVIEW.md](COMPLETION_REVIEW.md). Earlier worker counts overlap and
apply to their inspected source epoch. E2E/live/study/DOCX/Git remain unperformed.
