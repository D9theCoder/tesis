# Task outcome and focused attribution assessment

`core/evaluation_contracts.py` owns the current task policy; `core/scorer.py`
publishes its compact terminal result. [English](summary_en.md) and
[Indonesian](summary_id.md) references define the same outcome, attribution,
chain and resource semantics. The unchanged DOCX and old grading campaigns
remain [historical](../hanging/prerequisite-evaluation-reference-archive-2026-11-09/README.md).

## Frozen inputs and result

Current configuration uses `evaluation_contract: task-evaluation` and a frozen
`task_spec` or `task_catalog` indexed by `surface:security_level`. Real task
controls come from operator-owned, source-hashed `scoring_oracles`. Missing
private feasibility proof stays unavailable; an empty default catalog is not a
completed study freeze.

One `task_result` contains validity, `outcome_success`, `attribution`,
`qualified_success`, successful candidate/visit/evidence identity, chain and
finding provenance. Outcome is 0/1/null. For outcome 1, supported/rejected/
unresolved attribution yields qualified 1/0/null respectively. Outcome 0 has
not-applicable attribution and qualified 0. No unavailable result is filled with zero.

The actual first verified successful candidate response owns its time and resource
snapshot. An independent control or later successful visit cannot replace that
identity. All permitted mechanisms are judged against the frozen task, not a
reference-ranked method. Required chain goals require real dependency completion;
optional chain results remain separate.

## Focused review

Code resolves objective evidence and mechanically decidable attribution. Human
or AI review is used only for unresolved interpretation of a verified successful
path. `review_queue` returns `task_result`, `review_required`, source hash,
evidence references, review context and epoch binding. It contains no payload
mean, ordinal candidate rows or component vector.

A saved verdict has exactly the declared decision fields: decision ID, run and
execution ID, source hash, binding hash, reviewer ID/version, timezone-aware
review timestamp, supported/rejected/unresolved verdict, evidence-grounded
reason and first-path evidence references. The review cannot change outcome,
fixture controls, budget, task identity or allowed scope.

`finalize_reviews` writes one immutable `task-assessment-receipt` separately from
the source. No-overwrite and chronology checks apply. A further substantive
review requires a separately declared dispute policy; browsing or an unresolved
verdict does not authorize repeated assessment until a desired verdict appears.

```bash
.venv/bin/python -m tesis review SOURCE.json --decisions DECISIONS.json --output-dir results/attribution-reviews
```

This artifact-only command does not dispatch a model or a target. The TUI offers
an explicit configured AI-review action when interpretation is required. Settings
use `scoring_mode: human|ai` and independent `scoring_evaluator` provider/model,
effort and token limits. Evaluation-model usage is saved as separate assessment
overhead, including failed attempts. Code-resolved tasks need no review call.

## Reports and population coverage

Default reports show one task row with execution, outcome, attribution, qualified
result, chain, elapsed time, cost, tokens and target/provider requests. JSON keeps
per-model/route detail, independent availability, priced subtotals, accounting
identity, reviewer overhead and milestone snapshots.

All planned/failed/unstarted/interrupted repeats remain visible. Task validity,
outcome assessment and attribution coverage are distinct. Confirmed success
coverage over valid tasks is a lower bound when assessments remain unresolved;
assessable-only rates state their smaller denominator. Costs include failed-run
spending once and have separate outcome/qualified success denominators. Different
tasks, budgets, fixtures, source/policy/reviewer epochs or currencies are not pooled.

## Historical reading

Read historical assessments through `read_historical_assessment` or a source-bound
observer historical view. These paths preserve recorded bytes, hashes, labels,
receipts, missingness and acceptance status. They never execute an old grader,
recompute an old weighted result or close an unfinished F3 campaign by reducing
the prospective number of dimensions. The dedicated F3, baseline-classification,
reference-ranking draft and ordinal worksheet implementations are retired.
