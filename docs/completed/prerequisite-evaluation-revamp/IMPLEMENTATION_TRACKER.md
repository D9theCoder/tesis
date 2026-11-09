# Prerequisite and evaluation revamp implementation tracker

Status: Completed. Every implementation to-do is implemented and requested unit verification passes.
Worker concurrency stayed at the owner-selected limit; main completed discovery locally and reviewed the surviving consumer worker.
Validation: implementation and unit tests; do not execute E2E, live target/provider calls, or studies.
Optional untangling: both comments and tests selected. Remove only comments restating code; preserve external constraints. Test cleanup follows replacement implementation and meaningful unit coverage.
Existing uncommitted documentation edits are preserved. No commit, push, DOCX edit, or publication requested.

## Shared integration contract

- Runtime uses one `task_spec` and one `task_result` mapping, owned by `core/evaluation_contracts.py`; terminal `core/scorer.py` publishes `task_result`.
- Result fields: `outcome_success` (0/1/null), `qualified_success` (0/1/null), `attribution` (supported/rejected/unresolved/not_applicable), `chain`, identity/evidence/validity/diagnostics. Resource projection stays with existing research metrics owners.
- Discovery owner adds state fields and owns model/tool interaction. Evaluation owner may ask for additions in its own worker report rather than overwrite discovery-owned `core/state.py`.
- No legacy live grading aliases or dual implementations. Historical labels/artifacts stay immutable; historical reads cannot execute an old checker.
- No matrix/study parameters or successful fixtures invented. Conservative one-qualifying-finding and no-chain defaults may be executable, but missing independent feasibility stays unavailable. Explicit operational/coverage/chain specs require their own declared controls.
- Both conditions get common approved tools/material continuation; AKG contributes static guidance. Unknown is investigable and never asserted true to bypass execution gates.

## Ownership

1. Discovery worker: foundation recon/tools/preconditions/readiness and relevant method probe reuse, orchestrator/prompts, workflow policy, graph, state; probing handoff progress.
2. Evaluation worker: evaluation contracts/task specification, core scorer, scoring evidence and focused review, research plan/readiness/oracles, chain coordinator and knowledge graph; outcome handoff progress except resources/consumers/docs.
3. Removal/consumer worker: obsolete F3/baseline/ranking/worksheet deletion, runner/reporter/replay/export/readers, metrics/resources/analysis, CLI/config/TUI, current documentation; removal handoff and remaining outcome resources/consumer to-dos.

## Review queue

- [x] Discovery implementation and unit evidence reviewed.
- [x] Outcome, attribution, task freeze, chain implementation and unit evidence reviewed.
- [x] Obsolete callers removed, consumers/resources/docs migrated and unit evidence reviewed.
- [x] Cross-owner integration reviewed; every implementation checklist reconciled.
- [x] Naming guard passes for coordinated source.
- [x] Meaningful E2E coverage retention/retirement recorded without E2E execution.

## Decision log starting designs

- Place outcome and qualified-result semantics in one stable contract owner; remove repeated score weights/vectors across runtime, reviews, UI and reports.
- Separate candidate/visit evidence association from ordinal worksheets so replay/verification depend on evidence rather than reviewer formatting.
- Separate discovery reachability from exploit eligibility; model-requested catalog measurements resolve unknowns without relaxing gates.
- Use context-bound source/session evidence for reuse and reconsideration, preserving earlier failures and bounded visits.
- Give time/requests/tokens/cost independent coverage and accounting identity; unavailable price must not erase non-cost telemetry.
- Make historical display read-only and remove old executable graders, reference ranking, full-vector review and F3 admission paths.

Worker reports must extend concrete problem/caller evidence, retained special cases, files changed, unit commands/results and any unresolved to-do. Never mark an unexecuted experiment or study freeze complete.

## Orchestrator review repairs

- Root owns `core/run_status.py` and `tests/test_terminal_evidence_status.py` while workers own their original areas. Terminal finding classification is migrated from removed numeric proof tiers/reviewer internals to generic candidate execution and independent oracle/verifier evidence. Unit execution waits for the coordinated state/import migration; no test evidence claimed yet.
- Two removal/resource workers terminated on provider token-rate limits before implementation. Owner explicitly instructed retrying rate-limited workers; the latest retry uses the same profile. Do not replace live workers or switch models.

- Root unit review reproduced four evaluation-contract defects in `tests/test_task_evidence_regressions.py`; keep these acceptance cases and repair the owning paths before completing the revamp.

## Final reconciliation

See [COMPLETION_REVIEW.md](COMPLETION_REVIEW.md) for all requirement groups,
decisions, retained special cases and validation scope. Combined unit selection:
406 passed; counts from earlier worker selections overlap. Naming lint and
source/link/whitespace checks are recorded in the final validation evidence.
The original revamp epoch performed no E2E/live/study/DOCX/Git publication.
A later separately authorized DeepSeek-only live validation is recorded in
[COMPLETION_REVIEW.md](COMPLETION_REVIEW.md#post-completion-authorized-live-validation-2026-11-09);
it is not part of the 406-test epoch. Earlier pending entries below the initial
designs are preserved investigation history, not remaining work.

Continuation repaired delayed runtime outcome-proof collection and retained
plan/pricing inputs in graph/checkpoint state. Fresh validation passed 103 units
and 63 offline E2E tests. Current-source live verification remains unperformed;
see [runtime goal-stop follow-up](COMPLETION_REVIEW.md#runtime-goal-stop-follow-up-2026-11-09)
for the correction, evidence and remaining study-adoption boundary.

The subsequent [DeepSeek-only adoption](../PREREQUISITE_WORKFLOW_ADOPTION_2026-11-09.md)
completed current-source live AC-medium verification in both conditions.
The owner retained the full 54-coordinate study input freeze gated, with no
study execution. Its evidence and pending admission criteria are held separately.
