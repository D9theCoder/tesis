# Read-only observer projection

`python -m tesis export-observer` exports saved execution and assessment data.
It never executes an experiment, calls a reviewer/provider/target, launches replay,
or executes an obsolete checker. Use explicit configured source/review roots;
references and symlinks must remain within those roots. The exporter hashes every
input and refuses changes during publication.

```bash
.venv/bin/python -m tesis export-observer --source-root runs=results/runs --review-root reviews=results/attribution-reviews --output results/observer.json
```

The unversioned `observer-projection` bundle contains inputs, roots, source hashes,
run/matrix identities, lifecycle/security status, diagnostics and complete coverage.
A current run publishes:

- One saved `task_result` with validity, outcome, attribution/qualified success,
  first successful path, chain, finding provenance and evidence references.
- One source-bound `assessment` when saved focused review exists. Explicit review
  root order chooses a compatible epoch. A pending receipt can receive its first
  decision in a separate immutable receipt; conflicting substantive decisions
  remain ambiguous.
- Recorded `resources`, per-actual-model routes, physical/logical accounting,
  cache-read/write quantities, independent coverage and separate review overhead.
- Recorded research metrics, workflow and bounded detail links.

Readers check source bytes/hash, run/execution identity, frozen task/policy/fixture/
epoch bindings, verdict truth table and verification/review chronology. Saved
review may qualify attribution; it cannot alter the source outcome, goal path or
chain. A missing/stale/ambiguous receipt stays visible with a reason.
Source-bound review telemetry remains available as separate overhead even when
no verdict receipt exists. It cannot supply an attribution decision. Logical
invocation duration stays distinct from measured physical request latency.

Every matrix child and planned status remains visible. Operational lifecycle
counts can be shown across children; binary/resource research summaries are
partitioned by compatible frozen populations. Unstarted, failed, interrupted and
unresolved repeats are neither dropped nor converted to successful outcomes.

Historical records have an explicit `historical_read_only` view carrying their
recorded values and policy identities. They are not rescored or relabelled as
current task results. Old grading gaps remain historical. The [pre-cutover
projection documentation](../hanging/prerequisite-evaluation-reference-archive-2026-11-09/observer_projection.md)
is retained for decoding old exported bundles.
