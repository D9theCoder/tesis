# Runtime architecture

The canonical runtime graph is `core/graph_builder.py`. The current policy uses
model-directed approved investigation, fixed method agents and compact task
results. [Methodology](summary_en.md) and [metodologi](summary_id.md) describe the
same contract. Dated pre-cutover explanations are preserved in the
[reference archive](../hanging/prerequisite-evaluation-reference-archive-2026-11-09/README.md).

## Execution graph and responsibility boundaries

Minimal recon performs contained setup/parsing. The orchestrator chooses an
approved discovery request, a method, a permitted continuation or stop. Discovery
returns measurements to the orchestrator. Candidates then pass through builder,
validator and the selected fixed method agent. Method agents return partial
updates and invoke `foundation/verifier.py` internally. The chaining router
returns to orchestration, candidate preparation or the terminal scorer.

The discovery node owns tool dispatch; the orchestrator never performs HTTP.
`foundation/discovery.py` owns approved-action validation, session/context
identity, bounded refresh and evidence-aware reuse. `foundation/http_client.py`
checks every request and redirect, captures physical counters, request-time
resource receipts and containment events. Invalid candidate/tool input cannot
reach a target request. Unknown facts are investigable and remain unproven until
a valid measurement establishes them.

`core/state.py` owns monotonic evidence reducers and explicit fields for discovery,
continuation, selection, method visits and candidate lifecycle. Earlier failures
and controls remain available. Reconsideration is tied to changed evidence/context
rather than permanent method exclusion or unconditional retries.

## Task and result

`core/evaluation_contracts.py` owns task validation/freezing, agent-safe public
projection, outcome/qualified truth table, independent feasibility and task-specific
chain semantics. Trusted operator task specifications bind scope, objective,
initial state, fixture/private references, budget, stop policy, comparison and
attribution rules before execution. Private control answers cannot enter agent
context through config, prompts or review material.

The validated task stop rule uses canonical outcome success. Outcome 1 stops
execution even when attribution remains pending; a required chain must complete
before that outcome is available. Arbitrary stop-rule text cannot select behavior.

`core/scorer.py` is the terminal adapter. `build_score_report` produces one mapping
containing `task_result`, lifecycle and diagnostics. `evaluation/reporter.py`
publishes that result after execution proof/oracle links are retained, then
publishes independently available resources and research metrics. No current
producer emits a grade vector, ordinal worksheet or weighted composite.

Outcome 1 needs independent candidate-owned goal evidence within budget. Outcome
0 requires an assessable valid stopped task. Missing control, chronology, budget
or execution accounting remains unavailable. Attribution can qualify a verified
success without changing that observed outcome.

## Candidate and dependency evidence

`evaluation/scoring_evidence.py` owns `candidate_evidence_rows`, `resolve_pointer`,
`candidate_verified` and `verified_execution_paths`, together with generic
candidate/baseline/lifecycle/oracle functions. Candidate identity, method, visit,
response hash and validation association must agree. Control-only rows cannot
establish the successful path or supply its first-success time.

`core/chaining_coordinator.py` owns static and permitted material continuations.
Both primary conditions use approved source-consumption adapters. AKG planning
adds graph guidance; Linear does not lose the ability to consume discovered
material. Chain verification requires a compatible edge/adapter, independently
proved prerequisites, actual source consumption, chronological destination
execution and independent dependency controls. Route logs are not completion.

## Resource and telemetry publication

`llm/runtime.py` retains logical call receipts and physical attempt records with
provider/model/route/role, usage/native metadata, start/end times and request
latency. Response-cache hits dispatch nothing. Parent usage is not summed again
when attempt usage exists. Hidden SDK retries remain explicitly unavailable.

`evaluation.telemetry.resource_accounting` binds existing run collectors.
`snapshot_resources(state, timestamp=...)` is captured by HTTP response producers,
then preserved in method evidence. It reports elapsed seconds, contained target
requests, physical provider requests, tokens, visits and candidates independently.
Missing capture never becomes a zero or a retrospectively inferred milestone.

`evaluation/research_metrics.py` retains the price schedule validator/resolver and
cost calculator. It publishes per-actual-model and whole-run readings with units,
known subtotals, independent coverage and currency/basis/route/schedule identity.
`evaluation/research_diagnostics.py` partitions incompatible populations and costs,
includes unsuccessful-run spending and separates outcome/qualified cost per success.
Reviewer transport measurement stays in `evaluation.telemetry` and is saved with
focused review telemetry separately from attack-model expenditure.

## Artifact, replay and reader boundaries

`evaluation/runner.py` binds tasks to config/checkpoint identity and preserves
failed/interrupted evidence. Matrix consumers retain every planned repeat,
including unstarted children, and separate operational counts from compatible
research populations. `evaluation/payload_replay.py` revalidates saved inputs
before separately authorized method execution; it cannot call an obsolete scorer
or introduce a new provider call.

`evaluation/thesis_scoring.py` reads immutable execution sources and reviews only
unresolved successful-path attribution. Saved decisions cannot overwrite source
execution, change a frozen criterion or silently perform substantive reassessment.
Human and AI are alternative focused reviewer modes, not numeric vectors to combine.

`tesis/artifact_catalog.py`, `evaluation/observer_reviews.py` and
`evaluation/observer_export.py` are read-only publication paths. They validate
saved source/task/epoch identity and chronology locally. They do not create
review queues, dispatch provider/target work or execute historical checkers.
Historical grades remain explicitly labelled recorded data.

## Terminal interface and validation

`tesis.tui` remains the public facade and `tesis.tui_state.CONFIG_PATH` owns the
shared config path. Full-window settings retain provider/model inheritance,
independent reviewer settings and staged persistence. Results show lifecycle,
outcome, attribution/qualified status, chain and resource availability. Focused
review is a scrollable single-pane form, without candidate grade navigation.

Unit validation is task-scoped. Graph/browser/PTY or mocked/live E2E is opt-in;
no architecture description authorizes it. Source/config changes invalidate only
affected evidence. Historical campaign gaps remain historical, and missing study
readiness does not block implementing a maintenance correction.

## Checkpoint accounting

Before partial resumed dispatch, the runner validates the graph state's original
run/execution/task/source/policy identity and restores its start, conserved target
counter prefix and provider receipts together. Safe-resume node guards remain in
force. A required budget with unavailable prior accounting stops dispatch; missing
history is not a fresh allowance or zero consumption. Snapshots and final elapsed/
first-success reports use the original task start. Repeated restoration is refused
and old checkpoint bindings are never patched. Configured `discovery_settings`
travel through resolved config, single/matrix inputs, initial state and checkpoint
fingerprints; the discovery owner validates their bounds.
