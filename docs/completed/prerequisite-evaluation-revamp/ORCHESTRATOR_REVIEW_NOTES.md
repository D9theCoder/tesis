# Orchestrator review notes

Final source review and combined unit evidence are summarized in
[COMPLETION_REVIEW.md](COMPLETION_REVIEW.md). Earlier pending/failure notes below
are the preserved investigation history and are superseded by that review.

Status: Completed. All reproduced findings were repaired and reviewed; the dated investigation notes below are superseded by COMPLETION_REVIEW.md.

## Findings requiring coordinated review

1. `core/evaluation_contracts.path_within_budget` returns false for missing per-row resource snapshots; `assess_task` then may turn complete/stopped records into outcome 0. Missing budget evidence cannot prove out-of-budget failure or non-achievement. Separate within/exceeded/unavailable budget status; preserve null where a potentially qualifying observed path has unavailable accounting.
2. `assess_task` reads state/config/artifact task_spec in precedence order without rejecting conflicting producer bindings, and default diagnostic objective includes target_method but outcome path filtering currently ignores it. Validate matching frozen task identity across producers; preserve explicit target diagnostics/fallback rather than award another method silently.
3. `verified_execution_paths` currently validates an entire candidate/ref collection but publishes each individual ref as the successful row. Only publish the candidate-owned exploit/bypass response which actually satisfies the verifier; control or other unverified rows must not supply the first-success timestamp/resource snapshot.
4. New budget assessment needs candidate-time resource snapshots from actual execution producers, and milestones need actual event time rather than later artifact/reviewer time. `agents/state_utils.py` currently stamps normalized rows when its evidence update runs and does not capture resource_snapshot. Review discovery/consumer integration, complete both producers and consumers.
5. Current `core/scoring_contracts.py` imports TASK_CONTRACT from core.evaluation_contracts, which imports core.state; core.state still imports the removed runtime rubric constants. This is an in-progress coordinated import migration; verify no cycle or missing import remains once both owners finish.
6. `fixture_availability` validates private source content hashes and feasibility controls; keep controls evaluator-only and never accept a model-defined private reference/task update. Confirm initial_state public projection cannot expose privileged starting control answers.
7. `chain_result` must keep completion unavailable for missing destination/prerequisite/dependency proof and use task-specific dependency chains. A route-assessed flag alone must not establish a complete negative assessment of all required transition evidence.

## Repairs implemented by root

- `core/run_status.py` no longer imports reviewer internals or numeric candidate proof grades. Terminal finding classification uses generic executed candidate/verifier/oracle evidence while lifecycle remains distinct. Unit tests await coordinated import readiness; no result claimed.

## Unit cases to inspect or add if missing

- Confirmed method-owned response supports a finding; a marker/route alone cannot.
- Wrong visit/ref, control-only evidence, missing validation, malformed hash or no independent permission/session oracle cannot confirm.
- Request failure/incomplete measurements never become verified negative or task outcome 0 merely because a budget snapshot is absent.
- Task spec identity conflict or diagnostic target substitution cannot silently qualify success.
- Outcome 1/rejected => qualified 0; outcome 1/unresolved => qualified null; valid complete non-achievement => 0; unavailable fixture => null.
- Earliest proven execution path must have its own response/time/resource identity, even when a verifier cites an earlier control.
- Historical display must not call deleted checkers, reviewer transport or target dispatch.

- A unit run exposed eager package imports: importing generic evidence loaded legacy metrics/reporting and failed on removed ranking symbols. Repository caller inspection found no use of the package-level function exports. Root removed these unused exports instead of introducing forwarding/lazy aliases; callers import their owning module.

- Terminal metadata unit evidence: `.venv/bin/python -m pytest -q tests/test_terminal_evidence_status.py` => **15 passed**, no graph/HTTP/provider calls. Source-bound result saved at `results/validation/prerequisite-revamp/terminal-status-unit-result.json`. This does not validate the unfinished coordinated cutover.

## Reproduced evaluation gaps

Root added `tests/test_task_evidence_regressions.py` with independently authored offline unit controls (no framework/HTTP/provider execution). Command `.venv/bin/python -m pytest -q tests/test_task_evidence_regressions.py` produced **4 failed, 1 passed**. Failures reproduce findings 1, 2 and 3: missing budget accounting => 0; mismatched valid frozen config/state tasks accepted; forced diagnostic goal satisfied by another method; control response published as first success row. Evidence: `results/validation/prerequisite-revamp/task-regression-initial-result.json`. Root owns this regression file. Repair after evaluation owner settles, then rerun because the implementation changes. These are required behavior checks, not disposable obsolete tests.

- Source review of chain integration found a graph-path identity concern: `_chain_candidates()` merges generic continuation frontier fields over static edge fields, which can replace the static target for `brute_force_confirmed -> authenticated_session` with the consuming method. Preserve the actual static graph edge/path in AKG telemetry while generic Linear material continuation remains capability-based. Reevaluate after final producer integration.
- Root reviewed all existing `*e2e*.py` suite case names and recorded retention/migration decisions in `E2E_DISPOSITION_REVIEW.md`. This is source review, not E2E execution or final migration proof.

- Root repaired the four reproduced evaluation gaps using a single tri-state budget assessment, matching frozen task definitions, diagnostic target filtering and response-specific candidate verification. Expanded chain-budget regression keeps unknown completion null while retaining known verified transition counts.
- A rerun during discovery migration exposed the same eager-import defect in foundation/__init__.py: importing verifier loaded the removed recon entry point and generators. Caller inspection found no package-level function/class consumers. Root removed unused eager exports; callers import owning modules directly.

## Reviewed repairs and unit evidence

- The four initial outcome/evidence regressions now pass: unavailable budget accounting stays null, mismatched frozen producers are rejected, diagnostic goals retain their target and control rows cannot supply success timing. Known excess dominates missing unrelated accounting; missing chain budget proof preserves null completion and known transition count.
- Three focused-review regressions were reproduced and repaired: code-resolved tasks require no reviewer configuration, missing response text remains pending with telemetry, and a pending no-decision receipt can receive its first decision through immutable content-addressed assessment receipts. Explicit custom receipt paths retain their decisions. Substantive rereview still requires a declared dispute policy.
- Current focused command: `.venv/bin/python -m pytest -q tests/test_task_evidence_regressions.py tests/test_task_evaluation.py tests/test_terminal_evidence_status.py --junitxml=results/validation/prerequisite-revamp/task-unit-review.xml` => **77 passed**. This covers the indicated pure unit contracts only, not the still-in-progress discovery/consumer cutover or E2E.
- Consumer integration: review receipt filenames retain the source/binding prefix and add the assessment-content digest. `load_review_decisions` reads the bound receipt family, validates content/source/epoch and prevents substantive verdict replacement. Consumers should use returned `receipt_path` and source bindings, not assume a single mutable filename.
- Further reviewer policy review remains: enforce the frozen selected reviewer/profile and token ceiling, bind prompt/schema and physical call usage/latency to review overhead, reject obsolete swallowed keyword controls once consumers migrate, and validate saved telemetry source identity. No broad completion is inferred from the focused checks.

- Reviewer transport/profile unit review now covers actual invocation with missing text, selected provider/model/settings, token budget expansion, source-bound saved telemetry and base-URL routing. The routing regression initially failed; root added routing/extra request settings to frozen reviewer profile comparison, and the 14 focused regression cases pass. Source-root checks are in `results/validation/prerequisite-revamp/reviewer-binding-regressions.xml`.
- Owner steering: when a delegated worker hits a token rate limit, nudge its existing failed implementation thread first, then replace only if it cannot resume. Keep requested model/profile/medium settings. This retry is continuation of the same implementation, not a new delegate review.

## Observer and review-resource integration review

- Root reproduced pending + first reviewed receipt being called ambiguous by `discover_reviews`, then fixed semantic receipt deduplication and progression. Conflicting substantive decisions remain ambiguous. Receipt content drift is rejected independently of matching source/epoch identity. `tests/test_task_assessment_observer.py`: **3 passed**. No browser/graph/provider execution.
- Root reproduced `attach_review_resources` replacing assessment status (`schema_rejected`) with transport status (`responded`). It now preserves the assessment status and stores `transport_status` separately. Single no-SDK-retry invocation timing is explicitly labelled `single_provider_request_attempt` and the accounting test checks one request and compatible latency quantities.
- The initial latency test used a wrong field name and assumed invocation timing was unavailable. Source review established the collector brackets one SDK API request with retries disabled, the same attempt-level basis used by existing collectors; the oracle was corrected to check that declared basis and no double counting, rather than remove a legitimate measurement.
- Focused review/observer/resource command `.venv/bin/python -m pytest -q tests/test_review_resource_accounting.py tests/test_task_assessment_observer.py --junitxml=results/validation/prerequisite-revamp/review-observer-resource-units.xml` => **5 passed**. This does not establish live provider telemetry.
- Remaining integration: every review entry point must use the shared collector; invocation-free failure telemetry must not create a phantom physical request; source/epoch checks must bind saved overhead without overwriting decisions. Consumer worker still owns the overall resource/report migration.

## Discovery and method unit review

- Root inspected all deleted per-method unit case names and replacement `tests/test_method_evidence.py`. Extraction, generic HTML/permission ambiguity, repeatable boolean/time controls, brute-force credential provenance and parser behavior have replacement unit controls. Setup/login failure is now owned by minimal setup and context restoration; final migration review must keep that behavior covered.
- `.venv/bin/python -m pytest -q tests/test_discovery.py tests/test_method_evidence.py tests/test_state_utils.py --junitxml=results/validation/prerequisite-revamp/discovery-method-units.xml` => **61 passed**. The initial snapshot failure came from a pre-buffered MockTransport response without httpx elapsed metadata. Root changed the fixture to an unread ByteStream so the client populates native elapsed on read; production transport logic was unchanged. No graph/provider/live request execution.
- Worker concurrency is now capped at two. Evaluation completed; the repeated failed discovery nudges leave source intact, and a compact fresh discovery worker may occupy the released slot alongside removal/resources.

## Goal-aware planning integration

Root found `AttackKnowledgeGraph.goal_frontier` had no current callers. `llm/prompts/orchestrator_prompt.py` now publishes that frontier for AKG, using only permitted tools and method-scoped current statuses. The frontier takes per-method observations; shared `no_rate_limit` measurements cannot leak between dictionary and spray. Numeric/nonmeasurement values do not become eligible gates. Private references stay outside context and Linear retains common tools without graph hints. `.venv/bin/python -m pytest -q tests/test_goal_planning_context.py tests/test_discovery.py tests/test_knowledge_graph.py --junitxml=results/validation/prerequisite-revamp/goal-planning-units.xml` => **54 passed**. No graph/model/target calls.

The completed evaluation worker's source-bound combined report has 216 passing unit cases (XML inspected, no failures/errors/skips). Counts overlap root selections; they are not additive independent coverage. Its naming result applies to the source it inspected and needs renewal if remaining consumer changes invalidate naming locations.

## Current resume-accounting integration gap

Source inspection of `evaluation/runner.py` shows `http_request_accounting()` starts a blank counter and `started_at = _now_iso()` starts a new clock; partial checkpoint resume restores only `llm_call_receipts`. The saved state retains its original start and target counters, but graph handlers prefer the new live counter and final artifact timing uses the new local start. This can reset the target-request allowance, lose cumulative reporting and make a previously valid response precede the newly emitted artifact start. The owning consumer task must restore original start/target counters/provider receipts together before resumed dispatch, preserve unavailable accounting and resume guards, and keep task/budget/result timing consistent. Use pure restoration/snapshot/identity units, not a graph/CLI E2E. No old source or checkpoint bindings may be rewritten.

## Execution identity, chronology and transition identity repairs

- Root reproduced five admission defects: another run/execution/fixture/protocol could supply positive SQL evidence, and a declared starting principal mismatch was ignored. Current candidate proof checks context fields and requires live task identity; explicit initial principals require measured matching setup. Matching contexts remain accepted.
- Root reproduced post-execution responses being admitted and repeated response proofs being counted as separate transitions. Execution time now reads the published timing envelope and refuses conflicting clocks or responses after recorded end. Transition deduplication uses source/destination visit/candidate/material identity, preserving raw response proofs and choosing the earliest admissible completing response. Distinct request/retry IDs do not inflate transition counts.
- Focused evidence/chain selection: `tests/test_execution_context_bindings.py tests/test_chain_transition_identity.py tests/test_task_chain_proof.py tests/test_task_evaluation.py tests/test_task_evidence_regressions.py` => **102 passed**, source-bound XML `results/validation/prerequisite-revamp/context-chain-units.xml`.
- Root removed the unused executable `_execution_ready_seeds` alias after caller inspection; the canonical payload seed projection remains. Historical artifacts/bindings are unchanged.
- Root reproduced an ineligible selection being reported as a stopped/selected action rather than rejected. The discovery action result now keeps its rejection status independently of the run stop. The existing orchestrator cases are retained and this concrete behavior has an added unit.
