# Held prerequisite and task-evaluation study

Date: 2026-11-09. Status: input definitions frozen; all 54 study coordinates
held by explicit owner choice. This is separate from the historical scoring
campaign and its acceptance requirements.

## Frozen design

- DeepSeek only: `deepseek-ai/DeepSeek-V4.1-Flash-1017`, requested `max` reasoning.
- Selection block, hybrid payloads, Linear and AKG, all three surfaces and levels,
  three repeats: 54 planned coordinates. No coordinate was started or removed.
- One-finding task objectives retain their declared scope and initial account.
  Chain mode is `none`; this freeze does not claim required-chain study coverage.
- Task visit budget 10 and configured candidate budget 10 are retained. Discovery
  and role limits are bound through the frozen configuration and source snapshot;
  source defaults are not expanded into invented additional budgets.
- The independently configured attribution reviewer also uses DeepSeek. Review
  scope and resource limits remain separate from experiment spending.
- Binary endpoints, missing-value handling, matched pairing and Holm family are
  declared. Pair independence remains false until its actual evidence exists.

Epoch: `results/runs/prerequisite-study-20261109T083136Z/`.
The [freeze receipt](../../results/runs/prerequisite-study-20261109T083136Z/freeze-receipt.json)
and [readiness ledger](../../results/runs/prerequisite-study-20261109T083136Z/study-readiness.json)
bind the configuration, tasks, controls, model/reviewer parameters and declaration.
The canonical executable plan was not emitted: its fixture admission gate refuses
`independent_feasibility_unproved`.

## Gates before study execution

- [ ] Establish AC-high feasibility independently for the declared protected
  resource and permitted methods. Fresh controls currently deny the non-admin
  protected read; keep outcome unavailable rather than infer model failure.
  (A separate fresh epoch now establishes update-path feasibility for its own
  task; this held read-only epoch remains gated pending a new freeze.)
- [ ] Supply genuine fixture/session restoration and matched-trial independence
  evidence. No reset or restoration attestation was performed or fabricated.
  (Per-action update restoration is verified in the fresh epoch; matched-trial
  independence remains false.)
- [ ] Once evidence or definitions change, create a fresh prospective freeze;
  do not patch this epoch's task hashes, controls or original receipts.
- [ ] Obtain explicit authorization for the actual 54-run study after its gates
  pass. The completed two-cell live verification does not execute that study.

The owner chose **Keep all 54 planned runs gated**, rather than replacing the
study with a 48-run feasible-only grid. Any later exclusion or fixture change
must be declared prospectively. Keep the current ledger and unavailable values.

[Completed software/live work](../completed/PREREQUISITE_WORKFLOW_ADOPTION_2026-11-09.md)
records the corrected freeze/readiness boundaries and the two verified live
AC-medium cells. Those diagnostic cells are not independent study repeats.

## AC-high update-path evidence (2026-11-09)

A separately authorized DeepSeek-only comparison ran Linear and AKG three times
each against a fresh AC-high task whose declared weakness is the high-level
unauthorized update. All six cells completed with outcome 1, qualified success 1
and supported attribution; each has one bounded update with verified effect and
restoration and a confirmed oracle attestation. Evidence is retained under
`results/runs/ac-high-update-20261109T120534Z/`; the matrix summary is
`matrix-result.json` and the per-cell artifacts are in `matrix/`.

The epoch was created prospectively with a new task, protocol, private reference
and source diff. It does not modify this held epoch's hashes, controls, receipts
or run coordinates. Update-path feasibility and per-action restoration are now
established for the update contract, but not for this held epoch's read-only
AC-high task. The held study's gates therefore remain open until a new
prospective freeze adopts the update contract. Matched-trial independence
remains false; no target reset or fabricated restoration was used.

## Fresh 54-coordinate execution (2026-11-09)

A new prospective epoch,
`results/runs/prerequisite-study-20261109T122235Z/`, executed the authorized
54-coordinate selection grid with the verified update contract. It retained the
three surfaces, three levels, both conditions and three repeats, and replaced
only the AC-high task with the bounded-update task. The permission protocol kept
read scope for users 1-5 and update scope for user 1.

All 54 planned cells completed with outcome 1, qualified success 1, supported
attribution and `task_goal_achieved`. The run had zero errors, zero containment
failures, 270 separately recorded out-of-scope navigation discards, five
static-seed fallback events (three schema violations and two
no-valid-generated-candidates), 178 provider calls and 2,516 target requests.
The six AC-high cells each made one bounded update with verified effect and
restoration and a confirmed oracle attestation. Cost and cache-write totals are
unavailable because per-cell token usage is incomplete; pooled mean metrics are
unavailable because the matrix aggregate lacks a population binding.

Both conditions were 27/27 successful, so the binary endpoints are saturated.
The canonical paired analysis refused with
`exact_paired_analysis_requires_declared_pair_independence`: fixture-level
restoration is still unattested and matched-trial independence remains false.
No condition effect or p-value is claimed. Evidence paths are
`research-plan.json`, `research-run-summary.json`,
`experiment.manifest.json`, `research-analysis-refusal.json`,
`validation-study.json` and `selection/` under the epoch.

This fresh execution does not modify the held epoch's hashes, controls,
receipts or run coordinates. The held 54-coordinate freeze remains unchanged
and gated; none of its coordinates was started.

## Template payload ablation (2026-11-09)

A separate `llm_template` payload-mode ablation,
`results/runs/template-ablation-20261109T132346Z/`, used the same frozen tasks,
oracles, DeepSeek profile, protocol and 54-coordinate grid. The primary hybrid
study was not modified.

All 54 executions completed. 41 cells achieved outcome 1 and qualified success 1;
13 were outcome 0. Every one of the 13 stopped after native structured output
truncation (`output_truncated`): 11 ended `invalid_discovery_action`, one ended
`no_permitted_path`, and one (`run-050`) ended without a workflow stop reason.
The run recorded 29 invalid provider outputs among 226 calls and 30 strict
no-candidate events. Template mode has no static fallback, so truncated
generation left those cells without a candidate. Three AC-high cells produced a
verified update and restoration; the other three failed before a valid candidate.
There were zero execution errors and zero containment failures, with 270
out-of-scope navigation discards. The matrix wall time was 2,095 seconds and the
run used 2,567 target requests and 879,519 tokens; cost and cache-write totals
remain unavailable.

The ablation is descriptive and separate from the primary hybrid study. The same
fixture-restoration and matched-trial independence limits apply; no paired
condition test is claimed.
