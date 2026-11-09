# Offline observer projection v1

**Prospective revision (not implemented):** Model-directed use of existing
approved probe tools, goal verification and attribution, with separate chain and
resource results. Reference-ranking grades, weighted `Srun`, bespoke F3 checkers
and full-vector assessment are planned for retirement. See [evaluation design](evaluation-design.md)
and [removal handoff](../active/prerequisite-evaluation-revamp/HANDOFF_OBSOLETE_EVALUATION_REMOVAL_2026-11-09.md). Existing runtime/historical material below
retains its recorded contract until the coordinated cutover.

TESIS owns `observer-projection.v1`. The companion [web handoff](../upcoming/HANDOFF_TESIS_WEB_ARTIFACT_RETRIEVAL_2026-10-12.md) consumes this additive contract at its server boundary. Consumer implementation and browser acceptance remain separate gates.

An operator invokes `python -m tesis export-observer --source-root ID=PATH --review-root EPOCH=PATH --output results/observer.json`. Repeat root arguments as needed. Source and review identifiers are unique across both lists. Review roots are declared in oldest-to-newest epoch order. Only declared roots are read; references resolve by real path, including symlinks. Output must be a new file under `results/` and cannot replace an input. Export performs no requests, provider calls, review finalization, or source writes.

The top level has `schema_version`, `artifact_type=observer_projection`, `generated_at`, `code_epoch` (SHA-256 per relevant Python source), `selection`, `roots`, `sources`, `runs`, `matrices`, `coverage`, `metrics`, and `diagnostics`. Roots expose identifier/kind/epoch order, never server absolute paths. `sources` binds every read input to `{root_id, path, sha256}` using original bytes. Consumers must verify these bindings before trusting derived metadata.

Each run has these groups:

| Group | Fields and semantics |
| --- | --- |
| `identity` | `execution_id`, nullable `run_id`, `matrix_execution_id`, zero-based `coordinate_index`, `coordinate_index_base=0`, condition, target/selected method, mode, repeat, provider/model/profile, surface/level, fingerprint, stored timing fields |
| `source` | Root-relative original-byte binding, schema, original status/task result, JSON `pointer` (empty for standalone; `/runs/N` for embedded child) |
| `execution` | Canonical status or null and reason; observer connection/heartbeat is separate |
| `security` | Canonical outcome and reason; separately source-bound historical analysis where explicitly selected |
| `runtime_scores` | Stored provisional scores, rubric/status/source; absent dimensions stay null |
| `thesis_review` | Independent Human/AI workflows: status, reason, component pending reasons, nullable components/finals, grades, numerator/denominator, bound receipt/status/ledger, timestamp, rubric/rule hash |
| `metrics` | Value, available, unavailable reason for each availability-tracked metric |
| `detail` | Root-relative trace/journal/snapshot/child locations, ownership and fallback source, candidate/verifier/evidence JSON pointers and availability |
| `diagnostics` | Missing/schema-invalid/unreadable detail, missing or stale review bindings, missing identity and ambiguous copies |

Matrix entries preserve the parent identity, source, canonical coverage and provider/group summaries separately from stored legacy totals. Coverage uses `aggregate_runs`: completed is not confirmed; unknown and skipped remain visible. Planned/unstarted counts come from stored cancellation metadata, never from completion aliases. Matrix parents are not counted as coordinates. Embedded-only members use their own evidence and the enclosing file hash; absent execution IDs stay null. Conflicting standalone copies are diagnosed and excluded from unique coverage rather than chosen arbitrarily.

Final receipt selection is per `(execution_id, source_sha256, scoring_mode)`: validate source/path/ID, frozen method/config/rubric/selection, candidate eligibility/evidence, formula and four-decimal arithmetic before choosing the latest stored timestamp with root/path tie resolution. A newer pending or invalid receipt cannot erase a valid final. Rule hashes identify the receipt's original scoring epoch, not the exporter's current epoch. Pending statuses use the latest declared eligible epoch. Legacy statuses without identity/timestamp require a unique source hash and a contained, validated decision ledger; directory spelling is never identity proof. Missing, stale, and unselected workflows keep null finals.

Current workflow captions identify both Human and AI as manual-assessment roles.
AI is not marked provisional merely because it is AI, and selecting AI creates
no human sign-off requirement. Either mode needs its own validated final receipt.
New grading uses `thesis-scoring` / `artifact-judge`; original historical sources
remain read-only and retain their original labels and anchored policies. A
runtime view's `view_contract=runtime-scoring` is a display responsibility, not a
rewrite of the original `rubric_version`: that field comes from recorded runtime
metadata and stays null when absent. Original stored status also stays null when
unknown. The [contract map](</home/kevin/coding/tesis/docs/reference/canonical-contracts.md>)
describes exact source-file/epoch compatibility checks.

`report.summary` wins for metrics, with the existing supported top-level fallback. Availability is explicit; null is not zero and legacy bare numeric placeholders are unavailable (`legacy_numeric`). Runtime scores remain explicitly provisional under `runtime-scoring`. Final payload is the eligible distinct-candidate mean, with fractional components and the unchanged thesis formula. Security classification exclusively reuses `core/run_status.py`.

Optional `--historical-analysis ROOT:RELATIVE_PATH` retains audit classifications and their byte binding independently of canonical outcomes. It requires matching execution ID, source path and source hash. An analysis label never changes canonical counts. Original matrix totals and original run status/task result remain visible.

New manifests retain v1 and add zero/one index declarations, model/profile, repeat, parent ID, stored timing, and relative detail references. Shared journal/snapshot locations are published only when present and owned by that invocation. Review status files add source path, execution/run IDs, selection and UTC generation time. JSON publication uses a unique same-directory temporary file followed by atomic replacement; journals remain append-only.

The producer acceptance and exact commands are recorded in the [completed producer handoff](../completed/HANDOFF_TESIS_ARTIFACT_EXPORT_2026-10-12.md#7-implemented-producer-contract-and-acceptance). `tests/fixtures/observer_projection/epoch7-example.json` is a sanitized four-outcome metadata excerpt, including pending/final AI workflows and a fractional payload mean. Its original-byte bindings are retained; source files are not bundled, so a consumer must distinguish fixture normalization from filesystem/source revalidation. Human and AI fractional finals are covered independently by the producer's focused review controls.

### Chapter 3 evidence additions (2026-10-28)

New run metadata exposes `experiment_block`, `target_method`, `repeat_index`, `policy_epoch`, `payload_policy_version`, `control_policy_version`, `budget_policy_version`, `experiment_policy_version`, `readiness`, `candidate_lifecycle`, `candidate_budget_receipts`, `selection_rejections`, `model_call_requirements`, `chain_assessment`, `observation_facts`, `precondition_status`, `control_events`, `quarantined_visits`, and `payload_generation_opportunities`. Consumers must display readiness as `ready|failed|unknown` with requested/observed level and structured reasons, not infer readiness from a run label. A missing readiness receipt is unknown, never ready.

Runtime aggregates group by provider, surface, level, mode, condition, block, target, fixture, protocol, and policy epoch; they never pool those axes. They also separate matrix-wide concurrency from per-run peak concurrency and summed role-call duration from wall time. Runtime composites are provisional `runtime-scoring` and must not appear as final thesis scores. Final values come only from validated Human/AI thesis receipts grouped with the public receipt compatibility key plus block/target/repeat; planned, failed, pending, unassessable, fallback, and unmatched counts remain visible. Missing values stay null; no consumer may substitute zero, a provisional component, or another epoch's score.

Correction additions (2026-10-28): expose `source_identity`/`source_hashes_sha256` (missing = provisional/unmatched, never shared `unset`), `fixture_restoration_evidence` + hash (authorized operator attestation only), `http_request_counters` (actual physical requests/retries/redirects/failures; distinguish `evidence_requests_total`), role+generation-only `payload_generation_opportunities`, separate `payload_validation_opportunities`, `payload_generation_opportunity_coverage` (recorded vs `generation_receipt_missing`, never a measured zero), `recorded_payload_policy` with its hash (historical replay identity; missing snapshot = unavailable, never revalidated against today's registry), verification-phase counters with `candidate_verification`/`independent_control` roles, and the full provider/model/surface/level/mode/condition/block/target/guardrail/fixture/protocol/policy/source/price grouping axes. Empty groups render null provisional means with reasons; provider-only rollups are operational counts (`score_aggregation="not_computed_pooled_coordinates"`). `READINESS_NOT_READY`/`RUN_QUARANTINED` retain failed/fixture_limited status and must not be shown as `LLM_NOT_CALLED`.
