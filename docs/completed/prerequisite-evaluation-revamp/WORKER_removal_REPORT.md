# Removal, resource and consumer worker report

Status: assigned implementation, final main audit and handoff lifecycle
reconciliation complete; requested unit verification passes. Shared checkout; other
owners' edits are preserved. Main's final report supersedes interim worker epochs.
Scope: all assigned implementation and focused unit checks. Both untangle-codebase
comment and test cleanup are authorized; tests are handled last. No child agents,
E2E (including mocked), target/provider calls, studies, DOCX changes or Git publication.

## Designs recorded before edits

1. **Use the canonical task result and generic evidence at every current boundary.**
   - Hidden links: `evaluation/runner.py` imports removed scorer vector helpers and
     `manual_scoring_rows`; `payload_replay.py` also associates evidence through the
     ordinal worksheet. `research_metrics.py` imports deleted `ranking_comparison`
     and calls `automatic_components`. These consumers migrate to `task_spec`,
     `task_result`, `candidate_evidence_rows`, `resolve_pointer`, `candidate_verified`
     and `verified_execution_paths` from their owning modules.
   - Surplus: `_run_scope_scoring`, grade thresholds, component distributions,
     reference first-choice accuracy, F3/baseline/ranking/worksheet writers and
     prospective weighted finalization have no current responsibility.
2. **Retain the existing price and physical-request collectors; project independent readings.**
   - Hidden links: `research_metrics._usage_summary` couples all tokens to cache-read
     availability and treats missing cache-write as zero. `_cost` already handles
     schedule validation, actual route/model resolution and price modifiers; retain
     this calculator, price physical attempts once, and publish known subtotals.
   - Needless links: `research_diagnostics._efficiency_record` discards time and
     requests when cost is unavailable. Each metric instead retains its own unit,
     numerator, denominator, coverage and reason.
   - Retained special cases: SDK-hidden retries make exact physical request counts
     and latency unavailable; response-cache hits dispatch nothing; native Anthropic
     input excludes cache reads/writes while normalized totals include them.
3. **Preserve accounting and role identity through every aggregation.**
   - Hidden links: role/method summaries can miss an actual routed model; scalar
     micro-USD rollups lose currency, billing route, basis and price-schedule hash.
     Group actual provider/model/route/profile identities, derive compatible totals
     once, and partition incompatible costs. Include spending on failed runs and
     distinguish outcome-success from qualified-success denominators.
   - Reviewer receipts are separate assessment overhead, never experiment-model
     spending. Missing prices/usage cannot be inferred as zero or invoiced charges.
4. **Bind milestones to actual execution time and captured resources.**
   - Hidden links: later artifact/reviewer timestamps cannot establish time-to-goal;
     normalized candidate evidence currently lacks producer resource snapshots.
     Add the collector-facing snapshot owner, consume candidate-owned response
     timestamps/snapshots, and request discovery-owner producer integration without
     editing `agents/state_utils.py`, `core/state.py` or other live-owner files.
   - Retain unavailable/not-reached distinction and do not estimate overhead by
     subtracting concurrent call durations from elapsed wall time.
5. **Analyze declared binary outcomes without selecting successful repeats or pooling epochs.**
   - Hidden links: `research_analysis.COMPONENT_NAMES`, receipt vectors and six
     ordinal hypotheses drive every endpoint. Replace these with predeclared binary
     endpoints, all planned/failed/unstarted repeat rows, assessment coverage and
     compatible task/policy/fixture/source/budget populations. Historical documents
     remain read-only and cannot be rescored by a removed checker.
6. **Make read-only publication independent of review transport and obsolete writers.**
   - Needless links: `observer_reviews.py` imports removed reviewer internals and
     validates a weighted vector; `observer_export.py` calls `review_queue` while
     displaying artifacts. Readers use saved source-bound task results/reviews,
     validate immutable bindings and chronology locally, and never dispatch review
     or target work. Preserve raw historical fields in explicitly historical views.
   - `tesis/model_config.py`, loader/fields/templates, `method_matrix.py`, runners,
     TUI drawers/formatters and README/current references still require ranking or
     ordinal policy. Migrate those together while retaining provider inheritance,
     credentials, containment, independent oracle inputs and task freeze integrity.

## Cross-owner contracts (implementation reconciled by main)

- Discovery owns event-time evidence producers. Required row fields are actual
  request completion/verification timestamp and captured `resource_snapshot`
  (`elapsed_seconds`, `target_requests`, `provider_requests`, `tokens`, `visits`,
  `candidates`) with unavailable accounting kept null. A collector API will be
  recorded below after implementation.
- Evaluation owns budget tri-state, matching frozen task bindings, diagnostic
  target filtering, earliest successful response ownership and chain completeness
  issues from `ORCHESTRATOR_REVIEW_NOTES.md`; this worker does not overwrite them.
- Root-owned `core/run_status.py`, `evaluation/__init__.py` and
  `tests/test_terminal_evidence_status.py` are not edited.

## Implementation, validation and retirement evidence

Implementation and pure unit evidence are recorded below. No successful fixture,
fresh target/provider execution or study result is claimed. E2E definitions have
explicit retain/migrate/retire decisions and remain unexecuted. Current normative
references describe the implemented policy in both languages; historical records
and DOCX files remain intact.

### Additional concrete design before reviewer collector edits

- Saved `thesis_scoring.evaluate_queue` telemetry retains usage/native metadata but
  omits actual route/model identity, attempt duration and request counts. Consumer
  normalization alone cannot manufacture these fields. Keep review transport with
  the reviewer API and place invocation measurement in `evaluation.telemetry`:
  `reviewer_transport` captures each actual no-SDK-retry request, including failed
  attempts; `attach_review_resources` binds those records to saved review telemetry.
  The focused TUI uses this collector and never creates a receipt on browsing.
  Other reviewer entry points must call the same collector rather than infer
  spending or time from a delayed verdict timestamp.

### Dedicated source retirement decision

- Current-source caller inspection found no remaining imports of the four
  dedicated F3/baseline/reference-ranking/worksheet owners after runner/replay,
  metrics and observer migration. Generic candidate association and independent
  proof remain in `evaluation.scoring_evidence`.
- `evaluation/remaining_evidence.py` is an obsolete full-vector receipt/grade
  acceptance checker and was the observer reader's hidden import. Its useful
  source/no-overwrite/identity cases move to direct task/resource/reader units.
- `evaluation/contracts.py` contains only retired ordinal module/summary result
  types; `evaluation/rubric_document.py` contains the retired live DOCX rubric
  contract loader. They have no maintained runtime callers. Retire these dead
  responsibilities too; historical artifact/DOCX content is untouched.
- Tests still referencing these modules are handled in the final test pass,
  preserving meaningful independent evidence, containment, source binding and
  no-pooling cases before obsolete grading-only suites are removed.

### Prospective checkpoint consumer design

- `core/checkpoint_store.coordinate_fingerprint` still reads removed
  `scoring_rubric_version`/`scoring_profile`, so current tasks could share a resume
  identity despite different frozen goals or budgets. This consumer must bind
  `evaluation_contract` and the frozen `task_spec` content. Existing saved
  fingerprints/checkpoint rows are left unchanged; incompatible historical resume
  is refused rather than repaired with an alias or rewritten binding.
- Discovery now uses `snapshot_resources` directly in HTTP response receipts and
  preserves those fields through method evidence. The previously queued producer
  integration is implemented; source/time/resource alignment still needs the
  coordinated unit review. Runner artifact projection must retain discovery and
  continuation state, not merely the old handpicked grading-era fields.

## Final test-pass design and independent unit oracle

Before testing, the unit population is bounded to pure resource arithmetic,
canonical candidate association, read-only saved assessment/export, configuration
parsing and binary coverage/epoch/statistic helpers. No graph/agent/HTTP/provider/
CLI multi-component flow or TUI app harness is run as a unit.

- Resource expectations are authored independently from declared usage quantities
  and schedule prices: conserved per-model sums, cache inclusion exactly once,
  physical retry counts/latency, unavailable hidden dispatches and missing pricing,
  and failure spending. Fault cases deliberately drop usage, duplicate a parent,
  change a route/basis/currency/hash, or poison legacy score fields.
- Binary expectations are explicit source 0/1/null rows across planned repeats;
  expected coverage does not call the framework's confirmation routine. Controls
  include invalid/unstarted/failed/unresolved rows, source/task/epoch conflicts,
  duplicate repeats and missing endpoints without family-size shrinkage.
- Existing oracle/fixture/candidate/containment checks are reused within their
  actual scope. Saved failures are minimized in the owning unit; only affected
  checks are rerun after a concrete repair. No generated case becomes a study
  factor or successful fixture/research evidence.
- E2E definitions are source-reviewed against `E2E_DISPOSITION_REVIEW.md`, then
  retained/migrated/retired explicitly. They are never invoked in this task.

### Focused unit checkpoint and concrete repairs

- Resource/binary units initially yielded 25 passed, 1 failed because the unit
  declaration did not use the canonical frozen missingness policy. Corrected
  that fixture and draft template, preserving the validator; binary rerun passed 5.
- Generic candidate/report/catalog/nullability units passed 10. No method/graph/
  HTTP/provider calls or TUI app harness were executed.
- Expanded accounting/config units yielded 28 passed, 1 failed: retired `both`
  reviewer mode leaked a reviewer `ValueError` through the public config loader.
  Loader now preserves existing `ConfigError` and translates task/evaluation
  validation failures into it; only the affected configuration units were rerun.
- Existing reviewer/observer root repairs and their source-bound 5-unit evidence
  are retained. Do not overwrite the root's receipt progression/content-hash or
  assessment-versus-transport status repairs.

## Resume accounting and configured discovery integration (owner completion request)

Design recorded before edits:

- `run_single_engagement` starts blank HTTP accounting and a local start clock,
  then restores only provider receipts from a safe graph checkpoint. Restored
  state therefore loses the budget/report clock and conserved target prefix.
- Place pure checkpoint-resource validation/preparation next to the resource
  capture owner in `evaluation.telemetry`; apply the prepared original start,
  target counters and provider receipt prefix together before resumed dispatch.
  Validate graph-state task/run/execution/source/policy identities independently
  of the existing metadata and safe-node guards; mutate no saved binding/state.
- Conserved partial-attribution target totals remain usable without upgrading
  attribution. Missing history remains unavailable in snapshots and reports;
  a configured budget with unavailable prior accounting prevents resumed
  dispatch instead of granting a fresh allowance. Cumulative elapsed includes
  the original task start; a missing start never becomes fresh whole-run time.
- Add configured `discovery_settings` to resolved config, single/matrix caller
  envelopes, initial state and prospective checkpoint identity. Validate with
  the discovery owner's bounded settings API; do not silently replace a supplied
  configuration with defaults. No old checkpoints are patched for this cutover.
- Verify pure preparation/application/snapshot/identity helpers with completed
  receipt data and local counters/context only. No graph/CLI/E2E, target/provider
  dispatch, study or old checkpoint rewrite is authorized.

### Resume/discovery unit evidence

- `.venv/bin/python -m pytest -q tests/test_checkpoint_resource_resume.py
  --junitxml=results/validation/prerequisite-revamp/checkpoint-resource-resume-units.xml`
  => **14 passed**. Pure restoration/application/identity/counter/snapshot units;
  original task clock and target/provider/token prefixes remain cumulative;
  unavailable history, duplicate restore, wrong identities and counter corruption
  are covered. No graph/CLI/target/provider dispatch or checkpoint write.
- Combined resume/discovery/resource selection produced **47 passed, 1 failed**:
  the forwarding fixture used zero refreshes, rejected at the earlier source
  epoch used by that check. The current discovery validator supports
  `max_refreshes=0` to disable refresh. Changed the forwarding fixture to one
  refresh and reran the 5 affected configured-discovery cases; that change does
  not imply zero refresh is invalid under the final policy. Earlier passing
  accounting/resume evidence is not repeated solely for that fixture edit.
- Discovery settings now flow through config, `tesis.headless._common_kwargs`,
  single initialization, matrix config/children/unstarted records, method-matrix
  caller and the completed research-plan caller. Prospective checkpoint fingerprints
  bind task, discovery settings, source and policy; old stored hashes are untouched.
- Partial resume validates/prepares the saved prefix, restores it before stream
  dispatch, and refuses frozen-budget allowances with unavailable historical
  accounting. Rejected/unrestored prefixes cannot masquerade as a fresh zero-cost/
  zero-request run. Original start and elapsed/milestone resource meanings persist.

### Case-level obsolete test disposition

The replacement units exist and have passing evidence before this cleanup.

| Old suite | Retired assertions | Retained behavior / replacement |
| --- | --- | --- |
| `test_autoresearch_fidelity.py`, `test_fidelity_cause_evidence.py` | F3 causes/quotas, phase/convergence, numeric component admission | Source/no-overwrite/epoch/unavailable controls in evaluation-owned task freeze/evidence units and binary/resource units; no reduced F3 denominator |
| `test_baseline_audit.py` | Per-dimension cause classifiers, numeric ceilings, deduction taxonomy | Independent candidate/permission/dependency controls remain in their owners; source immutability and null/coverage units remain |
| `test_autoresearch_profile.py` | Reference fit/count/top-rank, numeric selection grades, ranking-draft freeze | Frozen task/fixture/source guards in evaluation-owned freeze units; declared price/route/hash/long-context behavior in `test_resource_accounting.py` |
| `test_autoresearch_metrics.py` | Runtime/graded component flags and candidate proof tiers | Conserved HTTP counters, empty/partial usage, route pricing, failed spending and independent coverage in resource units |
| `test_autoresearch_reporting.py` | Graded-first vectors, separate numeric workflows, blank worksheets | Superseded-source exclusion, identity, historical read-only values, compact task tables and explicit unavailable resources in `test_task_reporting.py` |
| `test_research_diagnostics.py` | Grade distributions/payload mean/composite repeat stability | Every planned/failed/unstarted/unresolved row, validity/assessment coverage and independent cost/time/request rollups in resource/binary units |
| `test_research_analysis_epoch_binding.py`, `test_d12_analysis.py`, `test_chapter3_study.py`, `test_chapter3_study_corrections.py` | Six ordinal endpoints, weighted receipt extraction and fixed ordinal hypotheses | Binary declaration/hash/repeat/missingness/epoch/multiplicity units; all-repeat and source-bound saved pipeline definitions retained as E2E without execution |
| `test_research_receipt_pipeline.py`, `test_chapter3_scoring_contracts.py` | Five-component completion, fractional payload means, weighted receipts and model-grade proofs | Generic writer/reader source integrity, task-result truth table, pricing and actual controls retained with current owners; saved task/attribution pipeline retained as E2E |
| `test_scoring_contract_cutover.py`, `test_observer_review_epochs.py` | Old numerical finalizer and grader-floor branches | Explicit historical reading without executable graders, source/epoch/content/chronology rejection and no-pooling controls in current assessment/evidence/root units |
| `test_manual_scoring_evidence.py` | Untyped text joins/worksheet blank-grade fields | Canonical candidate/method/visit/control association and immutability in `test_candidate_evidence.py`; actual same-candidate high-token retry moved to `test_candidate_retry_e2e.py`, never executed |
| `test_evaluator_profile_config.py` | Fake ordinal queue/rubric identity used to bypass historical guards; the only case imports the retired `THESIS_RUBRIC` constant | Actual source-bound selected profile, reasoning/token/routing rejection cases remain in root's `test_task_evidence_regressions.py`; explicit read-only history remains in current assessment units |

Existing live-worker edits in `test_autoresearch_scoring.py`, `test_research_plan_blocks.py`
and method/discovery-owned tests are preserved. Test deletion is based on deliberately
retired responsibilities, not an unexplained test failure. Existing historical JSON
fixtures and all saved evidence remain untouched.

## Final reconciliation designs (before remaining edits)

- `prepare_checkpoint_resources` fills a missing optional role split with live
  zero buckets, but `_captured_physical_totals` then treats that partial split as
  a contradictory whole-run count. Preserve the proven phase/run total, mark
  the role history unavailable and never upgrade attribution completeness.
  Refuse application after any new target work so restoration cannot erase it.
- `research_analysis._declaration` now reads the owning nested `design`, but
  silently prefers it over a conflicting top-level declaration. Validate all
  supplied declaration representations together; the frozen plan digest alone
  cannot resolve contradictory definitions.
- Saved review telemetry can exist without a finalized assessment. The observer
  currently drops that overhead, and its fallback reader overlooks the existing
  logical `duration_ms`. Select source/epoch-bound overhead independently of a
  verdict, preserve logical timing under its own label and skip invocation-free
  telemetry. Conflicting decisions remain ambiguous; overhead supplies no verdict.
- The default `thesis_scoring.evaluate_queue(..., invoke=None)` still constructs
  provider transport directly, while the TUI uses `reviewer_transport` and
  `attach_review_resources`. This is an evaluation-owner integration need: use
  the shared collector after frozen-profile/token validation and attach once.
  Main has explicitly taken this integration and its regression in
  `tests/test_review_resource_accounting.py`. The removal worker leaves those
  files to main; two saved-telemetry projection controls were added there before
  that ownership steering. No forwarding API is introduced.
- `config/task-study.json` uses descriptive prose for `scoring.final_source`,
  whereas readiness requires the canonical value `task_result`. Correct that
  value while retaining its draft/unfrozen status and absent independence proof.
- Retained runner E2E definitions still assign string task status; probe replay
  passes the removed `make_update(score=...)` and duplicates pointer resolution.
  Migrate to canonical results/evidence. Method fixtures must request explicit
  discovery actions instead of the retired `next_agent` model response. Mark
  these orchestration suites E2E and do not execute them.
- Current observer documentation must describe pending-to-first-decision receipt
  progression and independent saved overhead, matching root's receipt repairs.

The main review run reproduced one saved-overhead diagnostic gap: telemetry
files have execution identity in `epoch_binding`, but the observer's initial
candidate filter checks only a top-level execution ID. Match either declared
execution representation before validating the source/hash/epoch; wrong-source
telemetry for that execution then receives a diagnostic instead of being silently
skipped. Main owns the affected-case rerun and default-review entry-point tests.

The retained store-level corrupt-checkpoint unit still constructs ordinal
fingerprint inputs. Its case is preserved with current task/discovery/source
identity and a compact unavailable task result; no original DB/binding is edited.
The permission/dependency E2E fixture still carries unused numeric proof
annotations and an ordinal config label. Remove those annotations and use the
canonical contract while retaining every independent positive/negative control,
tamper case and source/consumption identity. No E2E is executed.

Final main review retained two plan-runner units whose `_block_config` fake
omitted the newly forwarded `discovery_settings`. Fill explicit bounded settings
in that fake; do not add a production default to hide missing configuration.
The YAML zero-refresh failure is a numeric-type integration defect: ruamel
roundtrip loads `0` as `ScalarInt`, while the primitive validator used exact
`type(value) is int`. Main owns accepting/normalizing non-bool numeric subclasses.

## Main final incorporation and review

Main incorporated this worker's removal/resource/consumer changes and took over
remaining report/lifecycle work after the complete source review and 406 passing
combined unit cases. The now-unneeded delegate was stopped before moving handoffs;
this records main's reviewed source and evidence, not a fabricated child completion.

All queued consumer integrations above are resolved: conserved resume accounting
and start time, configured discovery forwarding, independent saved review overhead,
wrong-source diagnostics, nested declaration agreement, current config/template
semantics, test retirement and current reference/E2E source migration. Main repaired
the shared default reviewer collector, goal-stop/deadline handling, YAML numeric
normalization and cross-surface current guidance. The original cross-surface
reference was archived without changing historical acceptance.

The combined requested unit selection passed 406 tests, exit 0, no failures,
errors or skips: `results/validation/prerequisite-revamp/final-unit-review-repaired.xml`.
Unit scope and requirement-level source/test evidence are in
[COMPLETION_REVIEW.md](COMPLETION_REVIEW.md). Counts overlap earlier worker runs.
Earlier pending/failing notes are preserved implementation history; the final
review supersedes them. No E2E/live/study/DOCX/Git publication occurred.
