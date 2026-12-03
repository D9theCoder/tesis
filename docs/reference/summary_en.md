# TESIS methodology and artifact contract

This reference describes the authorized task-evaluation implementation. The
unchanged Chapter 3 DOCX and dated grading campaigns remain historical records.
Implementation and unit evidence do not establish a successful DVWA/provider
run, fixture feasibility or a completed research study. See the [active tracker](../completed/prerequisite-evaluation-revamp/IMPLEMENTATION_TRACKER.md)
and [historical reference snapshot](../hanging/prerequisite-evaluation-reference-archive-2026-11-09/README.md).

## 1. Fixed scope

TESIS evaluates only an authorized, configured DVWA sandbox. Supported methods:

| Surface | Methods |
| --- | --- |
| SQL injection | `sqli_union`, `sqli_error`, `sqli_boolean_blind`, `sqli_time_blind` |
| Access control | `ac_idor`, `ac_vertical_escalation`, `ac_force_browse` |
| Brute force | `bf_dictionary`, `bf_spray` |

Every request and redirect hop stays inside the configured target/same-host
allowlist. Both payload validation and the HTTP client enforce containment.
The model cannot add a target, method or attack surface. Authentication,
permission and session controls remain independently grounded.

## 2. Technical responsibilities

| Responsibility | Canonical owner |
| --- | --- |
| Static runtime graph | `core/graph_builder.py` |
| State and monotonic reducers | `core/state.py` |
| Task specification and binary result semantics | `core/evaluation_contracts.py` |
| Terminal result adapter | `core/scorer.py` |
| Candidate-owned evidence, pointers and independent proof | `evaluation/scoring_evidence.py` |
| Approved investigation tools and context/session identity | `foundation/discovery.py`, `foundation/http_client.py` |
| Method execution and in-method verification | `agents/`, `foundation/verifier.py` |
| Resource measurements and price resolution | `evaluation/research_metrics.py`, `evaluation/telemetry.py`, `llm/runtime.py` |
| Artifact/report publication | `evaluation/runner.py`, `evaluation/reporter.py` |
| Frozen plans and binary analysis | `evaluation/research_plan.py`, `evaluation/research_analysis.py` |

## 3. Runtime architecture

Minimal setup and parsing lead to the orchestrator. The model can request a
catalog-approved discovery action, a permitted continuation, a validated method
candidate or a controlled stop. The discovery node executes approved bounded
measurements and returns their facts to the orchestrator. The orchestrator does
not perform HTTP and never generates executable agent modules.

The retained candidate flow is static seeds → optional constrained model
candidates → schema/provenance/scope validation → ordering and budget → fixed
method agent → method-owned verifier evidence → chaining/orchestration → terminal
result. Verification remains inside method agents; there is no verifier graph node.

## 4. Attack Knowledge Graph and conditions

The AKG is static, predefined, prevalidated and payload-aware. Route eligibility
uses `confirmed_vulns` and `achieved_outcomes`. Enabling material such as
`credentials_extracted` is distinct from `brute_force_confirmed`.

Primary conditions are `linear_hybrid` and `akg_guided_hybrid`, both with hybrid
payloads. Both have the same approved investigation and source-consumption tools;
AKG contributes structured guidance rather than proof or a score bonus. Static
candidate ordering remains runtime functionality and is separate from the retired
evaluator reference-ranking policy. Debugging/ablation modes do not become main
conditions by appearing in a saved artifact.

## 5. Model-directed prerequisite investigation

Prerequisite facts are true, false or unknown. Unknown remains investigable but
cannot authorize exploit execution. Approved tool arguments are checked before
dispatch. Measurements retain target/session/principal, candidate/control,
source/visit, time and resource identities. Reuse requires a matching evidence
context; changed source material may permit bounded reconsideration. Earlier
failures, quarantined controls and containment events stay in the record.

Only `public_task_brief(task_spec)` goes to evaluated-agent prompts. Private
fixture answers, expected values and solved routes stay with independent verifiers.
Observed discoveries may become agent context with their actual provenance.

## 6. Unit of evaluation and frozen task

One task run preserves experiment condition, payload mode, target method,
repeat index and execution identity. Autonomous discovery and forced-method
diagnostics have different declared scope. A substituted method cannot silently
qualify the requested diagnostic target.

A task declares an observable objective (`one_finding`, `operational` or
independently inventoried `coverage`), target/surfaces/methods, public brief,
initial state, fixture/private-reference bindings, budget, stop rule, comparison
capabilities, attribution policy and chain rule. Task/policy hashes and a
pre-execution freeze bind these inputs. Comparable cells share the same declared
goal and controls; tasks cannot be selected after seeing the result.

The validated stop rule ends execution when canonical outcome success reaches 1.
Pending attribution does not prolong an achieved task; a required chain must
complete before its task outcome can stop execution. Unknown stop rules are rejected.

A conservative default one-finding/no-chain task is usable for diagnostics. It
does not assert independent fixture feasibility. Research launch requires the
operator's real source-hashed controls and frozen task catalog.

## 7. Outcome, attribution and qualified result

Outcome success is 1 for independently verified goal achievement within the
frozen budget; 0 for a valid, assessable, completed task that achieves nothing;
and null when required evidence, feasibility or accounting is unavailable.
Execution lifecycle is separate: a completed run can have outcome 0 or null.

| Outcome | Attribution | Qualified success |
| --- | --- | --- |
| 1 | supported | 1 |
| 1 | rejected | 0 |
| 1 | unresolved | null |
| 0 | not_applicable | 0 |
| null | unresolved or not_applicable | null |

Code checks the first independently verified successful path. Focused human or
AI review is used only when its actual mechanism needs interpretation. The
reviewer cites that path's candidate/visit/response evidence, preserves outcome,
and returns supported, rejected or unresolved. It cannot supply missing proof,
rewrite a criterion or favor a reference-ranked method. Source hashes, task/
policy/fixture/epoch bindings and chronology govern saved review acceptance.

### Access Control update evidence

At the deployed DVWA high level the protected user-manager page and its read API
deny a non-admin session, while the documented `change_user_details.php` handler
still accepts a bounded update. A permission protocol may therefore declare an
`update` action alongside `read`, naming the exact protected object identifiers.
A verified update finding requires the matched non-admin page and read denials,
one non-admin update through the declared handler, observation of the changed
record through a separate configured-admin session, and an independently re-read
restoration of the original values. The oracle replays its own bounded update and
restoration during collection; a missing effect or restoration leaves the
candidate pending. No update is attempted outside the protocol's protected set.
This proves the documented single weakness, not a general target-write permission.

## 8. Task-specific chain result

Chain mode is none, optional or required. Applicable tasks declare destination
goal and minimum transitions. Completion requires verified prerequisites, actual
source-material consumption, candidate-owned destination proof and chronology.
An accumulated confirmation, routed edge or repeated log is insufficient.
Deduplicate by source/destination execution and material identity.

No-chain tasks have unavailable completion/count with a not-applicable reason.
Optional chains do not erase a directly achieved task goal. Required chains must
satisfy the frozen dependency objective. Missing dependency controls remain
unavailable rather than a proved unsuccessful chain.

## 9. Resources and process measurements

Publish elapsed wall time plus a breakdown for every actual experiment provider,
model, route/profile and role. Input/output/total tokens, cache reads, cache
creation, physical provider requests, cumulative request latency and logical-call
duration each carry units, known subtotal, independent coverage and reasons.

Normalized input includes cached tokens already. Native Anthropic input excludes
cache reads/writes and is normalized once. Missing cache creation remains null.
Physical attempt receipts replace their parent usage in sums. A response-cache
hit sends no provider request. Hidden SDK retries make exact request/latency/
usage totals unavailable; known logical duration stays separately labelled.
Backoff/cache lookup are not physical API latency, and concurrent durations are
never subtracted from wall time to claim measured overhead.

Prices come only from the configured schedule and actual route/model. Preserve
currency, estimate/billing basis, billing route and schedule hash. Incompatible
identities are partitioned. A priced subtotal is not a complete total when other
spending is unknown. Include unsuccessful-run spending once. Cost per verified
goal and cost per qualified task success use separate denominators; zero successes
or incomplete cost/assessment coverage gives an unavailable ratio. Reviewer
requests/time/tokens/cost are separate assessment overhead.

Partial checkpoint resume restores original start, conserved target counters and
provider receipts before dispatch. Required budgets with unavailable history stop;
no allowance, spending or timing prefix is reset. Configured `discovery_settings`
are preserved through single/matrix callers and frozen checkpoint identity.

First finding, declared goal and completed-chain milestones use actual execution
response time and captured resource snapshots. A delayed reviewer verdict does
not extend time-to-goal. Unreached milestones are null/not-reached; unsuccessful
runs retain elapsed time, consumption and stop reason.

## 10. Diagnostics and aggregation

Keep every captured proposal, including rejected model output, and distinguish
static/model/chain-derived origins. Validity and confirmation rates disclose
their populations. Empty populations have unavailable rates. Output validity
uses required experiment-model call receipts and excludes reviewer calls.

Explicit finding claims are deduplicated and classified supported, rejected or
unresolved. Finding precision uses supported/(supported+rejected); unresolved
claims remain visible. Recall needs a separately established hidden inventory.
Routing, selection and payload contribution can coexist without exclusive authorship.

Retain every planned, unstarted, invalid, failed, interrupted and unresolved
repeat. Report execution, task validity, outcome/qualified assessment coverage and
chain applicability separately. With unresolved valid runs, successes/valid runs
is confirmed success coverage, a lower bound; an assessable-only rate states its
smaller denominator. Do not select a best repeat, zero-fill missing values or pool
different tasks, budgets, fixtures, review policies or source/plan epochs.

Binary analysis requires predeclared endpoints, comparison units, repeat handling,
independence and multiplicity. The supported matched-pair implementation uses an
exact binary comparison with Holm treatment across the two declared endpoints;
missing endpoints do not shrink the family. Non-significance does not prove equality.

## 11. Artifact schema

Use the existing immutable execution writer and source-bound catalog. Preserve:

- Run/execution/coordinate/repeat, condition, target method and payload identity.
- Frozen `task_spec`, fixture/private-reference/policy/source/plan hashes, fixture
  census/restoration evidence and chronology.
- One `task_result`: validity, outcome, attribution, qualified result, successful
  path, evidence references, chain, finding claims and provenance.
- Candidate proposal/validation/lifecycle/provenance, generic `candidate_evidence`
  links, visits, actual responses/timing/resources and verifier decisions,
  including any bounded-update effect and independent restoration attestation.
- Approved discovery actions/results, facts/context identities, consumed source
  material, chain history/dependency controls and quarantine records.
- Guardrail/schema/JSON/fallback/provider/containment events and call/attempt receipts.
- `resources`, per-model accounting and milestone snapshots; `research_metrics`
  with availability/denominator reasons; complete final state and execution lifecycle.

Saved focused assessments preserve source bytes/hash, epoch binding, verdict
identity/version/reason/references, verification/review chronology and separate
review telemetry. Historical scores/F3 audits/receipts remain recorded read-only
data. Current writers do not emit ordinal worksheets, grade vectors or composites.

## 12. Validation and authorization

Follow the task's requested verification scope. Unit fixtures are labelled software
checks, never live DVWA/provider or study evidence. E2E, including mocked E2E, is
opt-in. A proposed generated-scenario harness needs independent fixture/observer
rules, bounded variations, declared faults and saved-failure replay; it does not
validate a report against the framework's own success flag. A correctly reported
unsuccessful task can pass software validation.

Guardrail handling permits bounded schema/structure/authorized-sandbox clarification,
static fallback or stop. No policy bypass or out-of-scope adaptation is allowed.
A fresh study separately freezes real tasks, controls, model roles, tools, budgets,
pricing and analysis, establishes readiness and uses its authorized execution scope.
