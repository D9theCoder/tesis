# Discovery worker decision log and report

Status: discovery implementation completed by main after worker rate-limit failures; requested units pass. Owner scope: discovery runtime and focused unit tests.
Both optional untangle passes (comments and tests) are authorized. Work is direct;
no delegation, E2E (including mocked), target/provider calls, study, DOCX or Git publication.

## Designs recorded before source edits

1. Own the action contract and catalog dispatch in `foundation/discovery.py`, using
   existing `foundation/recon.py` parsing and probe implementations.
   - Hidden links: `recon()` crawls all navigation and calls
     `_measure_recon_surface_controls()`; the orchestrator only receives the
     resulting viability list, while each method repeats the same controls.
   - Replace bulk preparation with login, level/identity verification and index
     navigation only. Page inspection and one named method/prerequisite group
     require a recorded action. No failure invokes the old bulk script.
2. Separate setup readiness, investigation reachability and exploit eligibility.
   - Hidden links: `build_readiness()` requires a completed surface inventory before
     the model can inspect it; `eligible_methods()` filters AKG to true facts and
     permanently excludes attempts/rejections without their evidence context.
   - Both conditions receive the common approved catalog and investigation frontier.
     Only supported measured facts permit execution. False and unknown stay distinct.
3. Bind reusable measurements and visits to explicit source/session contexts.
   - Hidden links: destination recon deduplicates by telemetry markers;
     `method_statuses()` infers the current identity from old facts;
     `method_selection_update()` derives visit identity from ordinal score events.
   - Context identity binds run/execution/fixture/level, allowed target, method,
     principal/session, source evidence and policy/catalog hashes. Unchanged
     actions reuse evidence without another probe; refresh requires changed context
     and a bounded refresh budget. Append observations and preserve prior failures.
4. Keep privileged reference output private and independent.
   - `_measure_vertical_role_boundary()` currently records admin response details in
     an observation and control snapshot; `open_documented_nonadmin_session()` uses
     a private setup account. Public planning must never serialize those records.
   - Public contexts use `core.evaluation_contracts.public_task_brief()` and an
     explicit allowlist of actual permitted measurements. Role controls remain
     isolated trusted applicability evidence, never source material, a finding or
     model-generated contribution. Raw private reference excerpts stay private.
5. Keep evidence production independent of grading.
   - Needless links: `agents/state_utils.py.make_update()` combines request/candidate
     association with numeric vectors, `score_decision()` and a dead `chain_check()`.
     Methods return numeric exploit scores and emit `agent.score.final`.
   - Remove those live graders; preserve actual verification decisions, candidate
     lifecycle, request/timing hashes, visit identity, source consumption and controls.
     The sole task/result owner is `core/evaluation_contracts.py`; only terminal
     `core/scorer.py` publishes `task_result`.
6. Enforce the tool request quota at the existing transport dispatch boundary.
   - A limit checked only around `session.get()` misses redirect hops and token
     retries. The small `foundation/http_client.py` budget scope addition is
     necessary for the approved discovery adapter; containment still checks every
     hop, and the quota blocks before sending an excess request.
   - Session cookies stay in a graph-scoped `DiscoverySessionStore`, never in
     public state/artifacts. Checkpoints persist opaque handles and fingerprints;
     a lost/expired live handle requires explicit bounded refresh, never blind reuse.

## Shared integration contract

- State adds `task_spec`, mapping `task_result`, `started_at`,
  `execution_evidence_complete`, discovery actions/results/pending request, context
  receipts, budgets and selection/visit histories. Historical bindings are unchanged.
- Orchestrator requests `inspect`, `measure`, `select` or `stop`; a `discovery` graph
  node executes only inspections/measurements and returns to the orchestrator.
  Selection retains payload-builder -> validator -> method -> chain -> scorer flow.
- Consumer configuration should carry a root `discovery` mapping into state
  `discovery_settings`. Canonical default policy is `model-directed-discovery`;
  no hidden bulk mode or executable old grading compatibility path is retained.
- Initial operational defaults being implemented: `max_actions=24`,
  `max_requests=80`, `max_refreshes=2`, `max_excerpt_chars=1200`,
  `max_elapsed_seconds=null`, `failure_policy=stop`. Task `budget` limits remain
  independent and take precedence when tighter. These are tool limits, not a study
  design or evidence of feasible goals.
- `task_spec` is initialized/frozen by the evaluation/config/runner owners, never by
  the model. Agent context uses only the canonical public-task projection.
- Chain coordinator is evaluation-owned. It must request destination investigation
  through the discovery owner and preserve source evidence context; it must not call
  hidden automatic destination recon. Exact implemented APIs/caller needs follow below.

## Retained special cases

- DVWA high SQLi uses session-input POST plus result GET; blind SQLi has its declared
  cookie-input handler. These transport differences remain scoped and measured.
- Brute-force high rotates form tokens and permits one same-candidate token retry.
- Access control uses a verified nonadmin identity; own/nonexistent object controls
  cannot become unauthorized-access evidence. Matched role references are private.
- Plaintext and password hashes remain distinct; source consumption needs original
  candidate/visit/evidence binding and independent destination verification.
- Contaminated controls quarantine the run; no automatic reset or restoration occurs.

## Progress, files, checks and remaining integration

Implementation and unit validation pending. Test cleanup follows the replacement.
The report will record each affected E2E disposition without executing E2E.
Future study/feasibility campaigns, DOCX and Git are out of implementation scope,
not executed checklist items. No fresh feasibility or research result is claimed.

## Retry implementation checkpoint

The retry preserved the partial adapter and continued in place. Discovery graph
node/session scope, canonical action orchestrator/public prompt and manifests,
common investigation frontier, continuation state fields, method probe reuse,
route-bound session source adapter, and transport response resource receipts are
now implemented. Every method's stale `score=` argument is removed; methods retain
candidate-owned coded verification. `evaluation.telemetry.snapshot_resources(state,
timestamp=...)` is available and now captured by HTTP response producers, copied by
`agents.agent_telemetry`, and preserved by request evidence materialization. Missing
capture remains null/partial. No trace-complete flag is asserted here.

Remaining retry work: repair concrete context/refresh/time failure findings,
focused unit checks and behavior-based test migration, final probing checklist
reconciliation. Imports now succeed; no unit outcome is claimed at this checkpoint.

## Main completion after rate-limit handover

Main preserved partial work and completed context/refresh/time repairs, selection
rejection records, public/AKG prompt integration, candidate identity/chronology,
measured-context method reuse, cumulative resource integration and unit migration.
The default frozen goal-stop rule now uses the canonical independent assessment;
late discovery expiry stops before dispatch. Setup retains the tighter deadline
and YAML numeric subclasses retain valid zero-refresh settings while bools
remain rejected. Source, unit evidence and complete checklist mapping are in
[COMPLETION_REVIEW.md](COMPLETION_REVIEW.md). The combined 31-file selection
passed 406 unit tests. E2E disposition was reviewed without execution. Earlier
retry/pending notes are preserved history and are superseded by this completion.
