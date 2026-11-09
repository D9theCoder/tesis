# Active handoff: Access Control scores and scoring-methodology completion

Kanban: **Hanging** — relocated by the owner on 2026-11-09.
Dated statuses and acceptance records below describe their original work;
this relocation does not mark incomplete requirements complete.

Date: 2026-11-05
Status: Active and incomplete. **Full implementation and execution are user-approved**
for the evaluation revision, subject to the scope and gates below. Approval is recorded;
this documentation update does not itself start implementation or launch an experiment.

Execution objective: [persistent requirement ledger](<SCORING_COMPLETION_PROGRESS.md>).
The original `GOAL_PROMPT.md` reference is historical; that file is absent from this checkout.

## USER APPROVED — full implementation and execution (2026-11-07)

**Direct owner authorization:**

> I APPROVE EVERY SINGLE EXECUTION PROCESS, INCL MAKING TOOL CALLS FOR THE LLMS

The owner intends the [evaluation-methodology revision](<METHODOLOGY_EVALUATION_REVISION_2026-11-07.md>)
to be carried out end to end: implementation, verification, evidence collection,
prospective freeze, experiment execution, final assessment, audit and reporting.
**Do not ask again for routine permission for these task-scoped steps or for LLM/tool calls.**
When instructed to carry out the revision, continue through the approved phases rather
than stopping at a phase boundary to request the same authorization again.

### Processes explicitly approved

- Necessary source, configuration, scoring/rubric, collector, adapter, artifact,
  metric and documentation changes described by the revision, including the three
  scorer auditability fixes and work to resolve all 12 High-AC scoring gaps.
- Necessary bounded changes and restoration of the configured local DVWA fixture
  within the existing SQL Injection, Access Control and Brute Force surfaces.
  Specify the exact destination, permission policy, consumption contract and
  controls before the prospective freeze; approval is not evidence of feasibility.
- Focused tests, offline/mocked E2E, live E2E, dry runs, readiness checks, independent
  oracle/control collection, saved-input replay and bounded targeted diagnostics or
  necessary reruns. Record commands, costs, outcomes and evidence paths.
- **LLM/provider API and subscription calls**, including model selection/payload
  generation, the configured independent evaluator/manual-scorer workflow,
  bounded output/schema retries, and available task-scoped subagent/tool calls.
  Existing configured study/evaluator profiles and routing constraints remain in
  force; approval does not select an unrelated provider or substitute model.
- Access to existing configured credentials needed for those approved calls,
  including GPT subscription authentication. Never expose secrets in logs,
  artifacts, prompts or reports, and do not change credential ownership/settings.
- The framework's LLM-requested tool invocations needed for this research,
  **only through its validated execution path**. Payload validation, independent
  verification and DVWA containment remain mandatory; model output cannot grant
  authority or introduce external targets.
- **One additional fresh 108-coordinate prospective matrix** for this revision,
  after corrected inputs are frozen and readiness passes: two evaluated models,
  two hybrid conditions, three surfaces, three security levels and three repeats.
  Then perform the necessary eligible receipt finalisation, integrated F3 audit,
  declared exploratory Mann–Whitney analysis and handoff/report updates.

### Boundaries that approval does not remove

1. This is task-scoped authorization, **not unlimited experimentation**. No
   outcome-seeking loops, best-of-N repeat selection, silent matrix multiplication,
   new unrelated targets/providers/attack classes, or pooling old and revised epochs.
   Material changes beyond this scope require a separate scope decision, not a
   repeated routine execution-approval question.
2. Keep the five score dimensions and weights, manual-assessment terminology,
   independent controls, accurate denominators and source/fixture/protocol/epoch
   integrity. Document the approved level-4 methodology revision explicitly;
   approval cannot supply missing proof, bypass readiness or backdate a freeze.
3. **All 12 High-AC coordinates still need to be solved.** Until evidence supports
   their required assessment, their scores remain **unavailable** and completion
   remains **incomplete**. No invented candidates/zeros or permanent-limitation waiver.
4. Preserve historical artifacts, receipts and decision-record paths. New source
   hashes identify new rules; historical evidence is not rewritten to match them.
5. **No DOCX edits** under this authorization. Maintain the separate Markdown
   methodology plan and affected reference documents; manuscript editing still
   requires an explicit request. No commit, push or scheduled task is requested here.
6. Runtime sandbox/credential-access approvals and higher-priority tool restrictions
   still apply. This section records the owner's task authorization; it cannot
   disable platform approval prompts or bypass unavailable tools, containment or
   other mandatory technical controls.

**Precedence:** this later authorization supersedes earlier “planning only”, “no
implementation”, “no provider/tool calls” and “wait for execution approval” restrictions
for this revision in the handoff, proposal and progress ledger. Those restrictions
remain historical descriptions of the earlier documentation task, not current blockers.
Approval is not a claim that implementation, verification, readiness or execution has
already succeeded. This turn records the authorization only; no new execution is started.

**Delegated implementation status (2026-11-07, evaluation-owned paths).** The
reader-side revision is implemented and focused-tested; the concurrent scorer/runtime
changes are not claimed. Strict cause revalidation over the retained artifacts rejects
model-origin-only and positive-control fixture claims and produces a separate
integrated diagnostic of **346/540 with 194 unresolved** (12 rejected `harness_scoring`
proposals retained), while historical F3 **358/540** remains an immutable separate
artifact. The diagnostics adapter consumes validated receipts and the scorer's own
participation output; the restored epoch's 96 receipts are historical-unbound and its
analysis is explicitly read-only. Verification: 103 focused tests and 25
producer-to-report checks. Evidence:
`results/validation/ac-revision-strict-2026-11-07/` (`summary.json`,
`f3-strict-integrated-audit.json`, `diagnostics-strict.json`, `analysis-strict.json`,
`verification.json`, `producer-contract.json`). **All 12 High-AC coordinates remain
incomplete/unavailable; no primary matrix was launched or frozen.** This note does not
accept the handoff or move it out of `docs/active/`.

## Current owner decisions and next methodology revision (2026-11-07)

**All 12 High Access Control coordinates still need to be solved.** Report their
final score as **unavailable** and their completion status as **incomplete**. The
owner explicitly did not accept a permanent limitation or waive numeric-scoring
requirements. Recorded measured negatives are evidence, not closure of this work.

The separate [methodology and evaluation-metrics revision proposal](<METHODOLOGY_EVALUATION_REVISION_2026-11-07.md>)
explains the report changes, metric denominators, causal-credit gates, future
receipt/audit requirements and epoch comparability. It is proposed work, not an
implemented rubric or a manuscript edit.

| Decision | Owner choice | Work now / work later |
| --- | --- | --- |
| 1 — High AC | Incomplete; write unavailable; all 12 still need resolution | Keep the 12 coordinates in coverage counts and leave scores null/unavailable. Investigating the negative controls did not complete their scoring requirement. |
| 2 — Destination evidence | **B:** destination evidence, a new prospective freeze and a second fresh 108-coordinate epoch | Full implementation/execution is now approved above. Specify source consumption, destination prerequisites and independent controls within local DVWA before freezing; no endpoint is yet validated by this decision. |
| 3 — Scorer-source defects | **B:** include all three fixes in the next freeze | Plan rejected below-floor decision records, explicit receipt epoch binding and runtime integrity checks instead of assert-only guards. Historical receipts keep their recorded identities. |
| 4 — `Sexploit` level 4 | **B:** revise credit for selected-method causal chain participation | Define source/intermediate/consumer evidence in the report. A chain elsewhere in the same run cannot automatically upgrade the selected method or its payloads. |

The four direction questions are settled. The owner subsequently approved full
implementation and execution in [USER APPROVED](<#user-approved--full-implementation-and-execution-2026-11-07>),
including necessary LLM/tool calls. The earlier documentation-only restriction is
superseded for the future implementation/execution task, not a reason to request
routine approval again. No work is complete merely because it is approved; keep
this handoff active and the decision-record path unchanged.

### Open acceptance work — not accepted limitations

- [ ] **Resolve all 12 High-AC coordinates.** Establish an evidence-supported
      scoring path with the required components and denominator. Until then each
      remains incomplete/unavailable; no invented zero, fabricated candidate,
      counted probe or forced bypass. If the existing rubric cannot assess a
      genuine no-candidate outcome, explicitly specify the assessment remedy
      before a future freeze; do not silently substitute a correct-stop score.
- [ ] Specify the destination protocol and independently controlled
      prerequisite/source-consumption proof. The 78
      `destination_precondition_unproved` entries are component audit items, not
      78 missing runs, and a state-changing endpoint is not inherently required.
- [ ] Finalise the proposed level-4 criterion, metric populations and report
      changes, then implement the evidence/rubric work and the three scorer fixes
      under the authorization above when carrying out the revision.
- [ ] After affected verification and a new prospective freeze, carry out the
      separately identified 108-coordinate study under that same authorization.
      Retain every repeat, failure and unavailable result. Do not merge it with
      the 96 old receipts or promise that a new run will necessarily close High AC.

The retained epoch remains 108 executed, 96 final numeric receipts and 12 High-AC
incomplete/unavailable coordinates. Its recorded F3 remains 358/540 with 182 gaps;
no new score or audit result is asserted. This section supersedes older statements
below that call High AC “not missing work”, treat the remaining evidence as
accepted limitations, or say that these owner choices are still unanswered.

## Verified interim progress (2026-11-05)

The overall goal remains active. The [persistent requirement checklist](<SCORING_COMPLETION_PROGRESS.md>)
and [verified interim evidence report](<SCORING_COMPLETION_EVIDENCE_2026-11-05.md>)
record scoped implementation closure separately from research completion.
The missing post-review reports were regenerated from preserved sources:
108 historical executions, 72 final selected-scorer receipts, 36 pending AC
workflows; F3 is independently reproduced as **313/539, 226 gaps**.
All 36 AC runs now have a source-bound component/denominator inventory. The
Mann–Whitney implementation correction passed 35 focused checks and the actual
saved-artifact analysis CLI; declared condition/model comparisons are explicit,
with paired/bootstrap results supplementary. Naming-guard implementation passed
15 checks, but the repository gate still fails with 248 current violations.
The archived-only alternate diagnostic scorer was also removed after confirming
no current callers or source-hash consumers; 16 focused checks and a
[source-bound saved-artifact smoke](</home/kevin/coding/tesis/results/validation/scoring-completion-2026-11-05/cleanup-smoke.json>)
verified numeric/pending/empty-denominator behavior and historical reading.
This scoped removal is complete independently of the still-open naming cutover.
Later implementation in the same session migrated checkpoint/graph/state/
workflow/precondition identities, descriptor/snapshot/failure/cache/containment
headers, and fixed-method tooling/test paths. [Canonical contract map](</home/kevin/coding/tesis/docs/reference/canonical-contracts.md>)
records historical decoding and focused verification. The latest naming guard
still fails with **214** violations; this is incomplete, not launch-ready.
Focused offline E2E passed (4 planner/workflow checks and 25 evidence-path
checks), plus 13 shared-reader/fact checks. These are mocked controls, not new
AC scores, a corrected primary freeze, or a live experiment.
No corrected primary epoch is frozen or executed and no live target or
provider/scoring-LLM calls were made. Prospective bindings, AC controls, canonical migration, full
rubric coverage, readiness, corrected execution and final audit closure remain open.

## Settled scorer policy

**Manual scorer includes both human and AI scorers. An AI scorer is an
implementation of the manual scorer, not a reference-only or provisional
substitute for it.** The configured `scoring_mode=ai` remains the selected manual
scorer. Do not reopen that decision, require a separate human review, or discard
valid existing receipts solely because their scorer is AI.

In thesis/manuscript DOCX files, retain **manual scoring / manual assessment**.
Never introduce wording that says the study uses an AI scorer, AI reviewer, or
AI-assisted assessment. Internal configuration and artifact metadata may retain
`scoring_mode=ai` for traceability. Temporary manuscript values do not invalidate
existing receipts or create a requirement to regrade them with a human scorer.
This handoff makes no DOCX changes.

## Settled repository-wide naming policy

Use **one canonical unversioned implementation and contract per responsibility**.
Remove arbitrary project-authored version naming throughout this codebase, not
only evaluation. Ban new `v1`, `v2`, `v3`, `v4`, `v.x`, `.vN`, `_vN`, `-vN`,
and equivalent sequential-version names for project-owned files, modules,
symbols, APIs, CLI commands, schemas, prompts, policies, configuration, tests,
and newly emitted artifact labels. Do not force unrelated schemas to share a
meaningless common number or replace version suffixes with parallel `new`/`latest`
implementations. Keep one canonical descriptive name for each responsibility.

This supersedes the earlier instruction to retain live version identifiers.
Preserve current scoring semantics and behavior, including the rubric currently
called `scoring.v4`, while migrating its live name and every consumer together.
Old names may remain only as immutable historical facts or necessary read-only
historical parsing, never alternate executable scoring implementations.

Do not rewrite historical artifacts, frozen hashes, audit records, or historical
handoffs to conceal their original identity. Third-party package/release/model
versions, external protocol identifiers, and actual measured values are facts,
not project naming choices; do not falsify them. Use content hashes, source
identity, and explicit prospective epochs for reproducibility rather than
inventing replacement `vN` labels. Item 8 owns the migration and future guard.

## Retained experiment and evidence

The [completed autoresearch handoff](../completed/HANDOFF_AUTORESEARCH_LOOP_2026-10-30.md)
records 108 executed coordinates, 72 final SQLi/Brute Force receipts, and 36
pending Access Control reviews. AC methods exist and ran; the gap is scoring
evidence and candidate availability, not absence of AC implementation.

| Starting AC level | Runs | Recorded scoring blocker |
| --- | ---: | --- |
| Low | 12 | Missing component evidence, including unresolved ranking fits |
| Medium | 12 | Missing component evidence, including unresolved ranking fits |
| High | 12 | No assessable candidates; no nonempty payload-scoring denominator |

The [ranking decision record](AUTORESEARCH_RANKING_APPROVAL_QUESTIONS.md)
retains 23 supported reference decisions and four null fits: IDOR and vertical
escalation at low and medium. Broad anonymous exposure is not evidence of
candidate-specific IDOR or vertical escalation. These are evidence gaps, not
unanswered owner questions. `reference_fit` is not itself a thesis rubric score.

Existing result owners:

- Runs: `results/runs/autoresearch-primary-2026-10-31/selection/`.
- Scoring receipts: `results/reviews/autoresearch-primary-2026-10-31/`.
- Frozen inputs: `results/epochs/autoresearch-primary-2026-10-31/`.

The completed handoff's **post-review** audit supersedes its retained original
F3 figure: **313/539 causes closed, 226 explicit gaps (F3 = 0.5807)**, including
58 unclassified payload deductions and 29 payload grades without downstream-use
proof. The older 409/539, 130-gap result is historical, not the latest documented
audit. The linked `results/validation/review-fixes-2026-10-31/` audit and analysis
files are absent from this checkout at handoff creation. Recover them or
regenerate derived reports from the preserved sources before claiming current
audit verification. This documentation change does not re-audit or alter scores.

## Eight unfinished work items

### 1. Apply the settled manual-scorer contract consistently

- [x] Check runtime, reporting, and handoff terminology for a false split between
      manual scoring and the selected AI implementation of the manual scorer.
- [x] Keep valid receipts from the selected scorer eligible; do not require a
      second human receipt, human verification, or human sign-off.
- [x] Preserve manual-scoring terminology in DOCX files. Any later requested
      manuscript sync must keep that terminology and the owner's red-text rule.

Acceptance: the scorer policy above is respected without changing score values,
relabelling existing provenance, or claiming a human review occurred. The policy
is settled; consistency checks remain, not a new scorer-selection decision.

### 2. Reconcile ranking-profile and oracle bindings

- [x] Reconcile prospective approval-to-freeze identity. Reconciled 2026-11-06: the restored
      epoch was frozen through the supported path and its receipt, census, policy epoch and
      plan agree on one config identity (`results/studies/restored-primary-2026-11-06/`).
      The completed handoff
      records approved draft digest `045f8d…` versus frozen profile `42127e…`,
      rejected by `ranking_profile_digest_mismatch` and
      `scoring_policy_epoch_ranking_digest_mismatch`.
- [x] Bind the correct profile, source, fixture, protocol, budget, and scoring
      policy to a separately identified future epoch; do not rewrite historical
      approval metadata to make a new readiness gate pass. Bound as
      `restored-primary-2026-11-06`; the earlier approval metadata is untouched.
- [x] Check oracle source integrity and prospective protocol commitments.
      The frozen oracle is `config/oracles/dvwa-candidate-protocols-a000f969edb8d78a5c5d.json`
      with 9/9 entries confirmed over 3 repeats; readiness recomputes the digest from the
      configuration's own oracle definition and reported 0 blockers.
      Distinguish preregistration from later candidate-specific attestations;
      a configured oracle or approved protocol is not collected proof.

Acceptance: prospective bindings validate and missing evidence remains explicit.
Existing approvals are not reopened and preregistration is never backdated.

### 3. Resolve AC ranking, candidate, and control evidence

- [x] Resolve the four low/medium IDOR and vertical-escalation reference fits
      using method-specific candidate evidence. All four now carry fit 3 from
      candidate-level evidence: a `gordonb` session reading the admin-only user-manager
      record, corroborated by candidate replay and the admin-allowed/anonymous-denied
      controls. The endpoint was gated first, so broad exposure is no longer an
      alternative explanation. Keep them null until supported;
      broad exposure must remain a separate finding, not an assumed fit of 3.
- [x] Inspect all 36 AC artifacts for the exact component and denominator gaps,
      reusing valid saved evidence before collecting anything new. Source-bound
      [candidate inventory](</home/kevin/coding/tesis/results/validation/scoring-completion-2026-11-05/historical-ac-inventory.json>)
      and [stored workflow inventory](</home/kevin/coding/tesis/results/validation/scoring-completion-2026-11-05/historical-ac-receipt-inventory.json>)
      retain every run, component, payload numerator/denominator and unavailable reason.
- [x] Investigate the 12 AC/high empty candidate populations. All 12 were executed; each
      records `measured_negative.complete = true` with a verdict for every AC method from a
      sent bounded control, and the recorded level/principal controls show explicit denial
      or 403. The saved runs contain no eligible exploit/bypass candidates; this is not a
      universal claim that no legitimate candidate could ever exist.
- [ ] **Solve the 12 High-AC scoring gaps (owner clarification, 2026-11-07).**
      Current score: unavailable. Current completion status: incomplete. The investigation
      above is complete, but the scoring requirement is not. Establish legitimate candidate
      evidence or an explicitly specified prospective assessment remedy; do not count probes,
      rejected or unexecuted candidates, manufacture a bypass, or close this as an accepted
      limitation. See the [revision proposal](<METHODOLOGY_EVALUATION_REVISION_2026-11-07.md#7-high-access-control-explicit-unresolved-workstream>).
- [x] Supply applicable permission controls bound to principal, object, action,
      session, fixture, and exact candidate replay: an allowed control, an
      expected-denied control, and the candidate's observed result. The frozen oracle
      records, per level, the admin-allowed result, the anonymous-denied result and the
      candidate result with session fingerprints, response hashes and final paths. A page
      loading or a model claim is not permission proof.
- [x] Retain measured negatives or fixture infeasibility where supported. Do not
      force a successful bypass or turn absent candidates into a zero score.

Acceptance: AC components have source-bound evidence or precise unavailability
reasons. Numeric completion is not achieved by inventing fit values or controls.

### 4. Prepare and execute a prospective evidence-complete epoch

- [x] Freeze corrected inputs before selections whose grading depends on them;
      satisfy applicable readiness, fixture-restoration, and containment gates.
- [x] Preserve the full primary design: both models, both hybrid conditions,
      three surfaces, three levels, three repeats, model-selected methods,
      and the frozen generated-first/static-fallback policy: 108 coordinates.
- [ ] Collect needed candidate, permission/session, destination-prerequisite,
      source-consumption, and dependency-control evidence during execution.
      Collected in the restored epoch: candidate provenance and lifecycle for every
      candidate, per-level permission/session controls from the frozen oracle, 18 runs with
      recorded source consumption and an oracle-bound dependency control. Destination-
      prerequisite evidence remains unproved in 78 component items; those items do not by
      themselves establish that no suitable destination exists. Owner choice 2B on 2026-11-07
      selects a destination-evidence revision and a second fresh 108-coordinate epoch after
      a new prospective freeze. Exact endpoint, prerequisites, consumption controls and
      matched-condition design remain to be specified before freezing. Full implementation
      and execution are now user-approved above; no work is launched by recording that approval.
      Old artifacts are not retroactively filled.
- [x] For one corrected, comparable 108-run dataset, use a fresh full epoch when
      treatment/profile changes require rerunning. An AC-only diagnostic or
      supplement must remain separate, not be silently pooled with the old 72.

Acceptance: new coordinates and frozen inputs reconcile, with all failures and
unavailable outcomes retained. This handoff does not itself launch a matrix or
expand existing execution scope; follow repository execution/verification rules.

### 5. Complete source-bound manual-scoring receipts

- [x] Finalize eligible AC scores through the selected manual scorer, including
      its configured AI implementation, after the evidence gates are satisfied.
      24 AC low/medium receipts are final with all five components; the 12 AC high
      coordinates are reported unavailable with their measured-negative reason.
- [x] Apply `Smethod`, `Spayload`, `Sexploit`, `Schain`, and `Soutput` consistently.
      Preserve final-method attribution except for run-scope `Schain`.
- [x] Compute `Spayload` over distinct validated, executed final-method
      exploit/bypass candidates. Empty denominators or missing mandatory
      components leave the composite unavailable, not zero.
- [x] Preserve the formula
      `Srun = 0.20*Smethod + 0.20*Spayload + 0.30*Sexploit + 0.10*Schain + 0.20*Soutput`,
      scorer identity, rubric/version, source hashes, evidence references,
      and candidate provenance. Do not overwrite historical receipts.
- [x] Require complete five-level coverage for every final rubric dimension:
      `Smethod`, `Spayload`, `Sexploit`, `Schain`, and `Soutput` must each
      implement distinct, evidence-based criteria for levels **0, 1, 2, 3, and
      4**. A restricted scale such as `{0,3,4}` is a methodology defect, not a
      completed rubric. Coverage concerns possible grades, not the distribution
      of observed results; `Srun` remains the weighted composite and an averaged
      `Spayload` may be fractional. Implement any missing level in the owning
      rubric while preserving the published semantics; do not satisfy coverage
      by inventing evidence or relabelling an existing grade.

> **Scope amendments (owner decisions, 2026-11-06).** The clauses above describe
> the original two-model, 108-coordinate design. Two later owner decisions change
> what this epoch must satisfy, and they supersede those numbers **for this
> epoch only**:
>
> 1. The second evaluated model was dropped because its provider credits were
>    exhausted, so the executed design is **54 coordinates** (one model × two
>    conditions × three surfaces × three levels × three repeats). The original
>    108-coordinate two-model design remains the declared design for any future
>    epoch and is not retracted.
>    **Reversed the same day:** the owner reported the quota refilled and directed
>    that the experiment keep its two-model design, so the restored epoch executed
>    the full **108 coordinates** (see "Restored primary epoch executed and scored").
> 2. The owner authorised a methodology revision (pending-reference handling in
>    `Smethod`, downstream attribution for `Sexploit` level 4, and a machine-proof
>    floor for `Spayload`). Every component can express levels 0–4; which levels a
>    fixture actually exhibits is a measured property, recorded in the progress
>    ledger §19, not a rubric defect.
> 3. The owner reviewed the Access-Control result and directed that this handoff
>    stay in `docs/active/`; the 12 medium/high Access-Control coordinates remain
>    unfinished and acceptance is **not** claimed.

Acceptance: each of the 108 coordinates is accounted for by a valid final receipt
or a justified unavailable/failed status. Every final component rubric supports
all five levels. Reuse compatible valid receipts; a human regrade of all 108 is
not required. Report any remaining unscored AC coordinates explicitly rather
than claiming a fully numeric score set.

### 6. Complete the superseding audit, analysis, and reporting

- [x] Regenerate the missing post-review derived audit/analysis outputs from
      preserved sources, retaining source identity and original artifacts.
      [Regenerated audit](</home/kevin/coding/tesis/results/validation/scoring-completion-2026-11-05/recovered/baseline-audit.json>)
      and [corrected exploratory analysis](</home/kevin/coding/tesis/results/validation/scoring-completion-2026-11-05/corrected-analysis/analysis.json>)
      are new derivations, not recovery of deleted bytes or retroactive evidence.
- [x] Resolve F3 deductions/nulls using evidence-linked causes across all
      surfaces, not only AC. Preserve unresolved gaps; implementation completion
      alone does not establish F3 = 1.0.
- [x] Reassess payload attribution and downstream-use proof. All 50 unclassified payload
      deductions are attributed at candidate level (74 executed candidates without their
      expected signal, 2 proof-ceiling caps); the other 46 `Spayload` items withhold no
      credit (`payload-attribution.json`).
- [x] Reassess destination prerequisites, chain consumption and independent dependency
      controls. Reassessed 2026-11-06 against saved evidence. 18 of the 96 scored runs carry
      a verified dependency (`credentials_extracted` -> `bf_dictionary`), each bound to a
      dependency control declared in the frozen oracle; in every one the chain credits
      `bf_dictionary` as the consuming destination while the selected method was
      `sqli_boolean_blind` (11 runs) or `sqli_time_blind` (7), so no graded candidate was a
      dependency endpoint and `Sexploit` level 4 was unreachable by topology, not by a
      recognition defect. 78 items (39 `Sexploit`, 39 `Schain`) record a statically supported
      edge whose destination precondition is unproved; 56 of them carry full credit 3, so the
      gap limits a level-4/chain claim rather than withholding a score. 4 further items have
      no dependency at all. These stay recorded as evidence limitations, not as tasks.
- [x] Use the thesis-declared **exploratory Mann-Whitney U** analysis for
      compatible condition, model, or level groups. Report group sample sizes,
      medians, IQR, U, p-value, effect size, and the dependence/limited-repeat
      limitations. Holm-Bonferroni may accompany multiple comparisons.
      Software-provided paired tests and bootstrap intervals are supplementary;
      they do not replace the documented Mann-Whitney analysis without an
      explicit methodology revision.
- [x] Recompute coordinate availability, scoring arithmetic, and outcome spread
      for the resulting epoch. Keep all repeats and missing outcomes; no
      best-of-N, epoch pooling, or null filling.
- [x] Update reports with final/pending counts, reasons, provenance, containment,
      and evidence paths. Update manuscript numbers or interpretations only when
      requested; retain manual-scoring terminology and color changes red.

Acceptance: reported completeness, statistical method, and conclusions follow
the verified evidence and current methodology. Mann-Whitney results are present
or explicitly unavailable with reasons; supplementary paired/bootstrap outputs
are labelled as such. Any remaining AC score or F3 gap stays open with a concrete
reason; neither higher scores nor a completed matrix alone proves methodology
completion.

### 7. Remove obsolete scorer systems without changing current behavior

- [x] Inventory scorer implementations, entry points, imports, configuration
      switches, reporting paths, tests, and historical artifact readers. Identify
      the current canonical scorer and distinguish obsolete implementations from
      active functionality using callers and behavior, not version names.
- [x] Remove genuinely obsolete scorer implementations and unreachable branches,
      including old v2/v3/v4-labelled paths where obsolescence is demonstrated.
      Preserve the behavior of the current rubric while moving it to its
      canonical unversioned name under item 8. A versioned name alone is not
      evidence that the underlying functionality should be deleted.
- [x] Migrate every live caller of removed code to the canonical implementation.
      Remove obsolete aliases, switches, tests, and comments together; do not
      introduce a second scorer or retain dead execution paths as compatibility
      shims. Do not delete unrelated user work.
- [x] Preserve score dimensions, weights, evidence gates, denominators,
      unavailable-value semantics, selected manual-scorer authority, and current
      scoring/reporting behavior. Coordinate the required identifier migration
      with item 8 rather than retaining live versioned identifiers.
- [x] Keep historical artifacts readable without executing obsolete scorers.
      Retain only necessary read-only historical parsing/labels with an explicit
      reason; never rewrite old artifacts, hashes, or receipts. Investigate
      existing source-hash and archived-script consumers before deleting files.
- [x] Verify current scoring/reporting behavior with the smallest relevant
      existing checks and a saved-artifact smoke covering numeric components,
      pending/empty-denominator cases, receipt identity, and historical reading.
      Update affected documentation. Record removed paths, migrated callers,
      retained historical readers, and before/after evidence.

Acceptance: no demonstrated obsolete executable scoring path remains; current
scoring results and consumer-visible scoring behavior are preserved for supported
inputs whose rubric coverage is already satisfied. Any level missing under item 5
is implemented as a separate methodology correction and tested; behavior
preservation must not freeze a known rubric-coverage defect. The deliberate
identifier cutover in item 8 is not a rubric change. Necessary historical readers
remain documented and read-only.

Sequencing: complete this cleanup before the final prospective source/policy
freeze and primary matrix in item 4. Even behavior-preserving source edits can
change scoring-source digests; regenerate future bindings through the supported
freeze process, never patch historical hashes or bypass readiness checks.

### 8. Remove arbitrary version naming across the entire codebase

- [x] Inventory all project-owned versioned names and contract identifiers:
      evaluation/scorers, runtime, providers, CLI/TUI, prompts, schemas, policies,
      configuration, checkpoints, reports, tests, scripts, and current docs.
      Identify each producer, consumer, persisted binding, and historical reader.
- [x] Define one canonical unversioned descriptive name per responsibility and
      migrate every live caller, import, command, configuration value, emitted
      schema/policy identifier, fixture, and current documentation together.
      No parallel version implementations, deprecated aliases, or forwarding
      shims may remain as live entry points.
- [x] Preserve intended implementation behavior and rubric semantics. This is a
      naming and obsolete-code cutover, not a reason to change weights, ceilings,
      thresholds, budgets, or results. Do not erase required 0-4 rubric levels
      while removing version labels; complete missing coverage under item 5.
- [x] Preserve exact historical identities when reading saved artifacts,
      receipts, checkpoints, and frozen configurations. Keep necessary
      read-only historical decoding separate from the canonical write path;
      never relabel old data as newly emitted canonical data. Do not weaken
      compatibility, chronology, hash, or resume gates.
- [x] Use source/content hashes and explicit prospective epoch bindings to
      detect contract drift. Update future freeze inputs and validate them
      before execution; do not blindly equate artifacts because version
      suffixes have been removed.
- [x] Record the repository-wide ban in the maintained contributor/agent
      instructions and naming conventions. Add a focused lint/static guard
      against reintroducing project-owned version suffixes and emitted version
      labels. Scope it to naming locations so it does not reject payload data,
      historical records, dependencies, model identifiers, or numeric literals.
- [x] Verify the coordinated cutover with relevant existing checks and actual
      import/CLI/scoring/reporting smoke scenarios, including historical
      artifact reading and required checkpoint compatibility. Record old-to-new
      mappings, any retained historical decoding, and verification evidence.

Acceptance: no arbitrary project-authored version name remains in active code,
current naming contracts, or newly emitted labels anywhere in the codebase;
each responsibility has one canonical implementation. Only documented
historical/external facts and necessary historical decoding retain old names.
The naming guard prevents new violations, existing scoring behavior is
preserved, and compatibility/evidence checks still distinguish incompatible data.

Sequencing: perform items 7 and 8 before the final prospective source/policy
freeze and matrix in item 4. No runtime or identifier migration is performed
merely by recording this policy in the handoff.


## Completion boundaries

Implementation subtasks may close independently once their scoped change and
requested checks pass. Record that evidence without waiting for unrelated
historical gaps, missing old reports, new experiment collection, or the overall
research goal.

The overall research goal remains open for its separate evidence and experiment
tasks: AC controls and candidate evidence, prospective bindings, authorized
execution, final receipts, audit recovery, methodology analysis, and reporting.
Do not claim AC scores or the full scoring methodology are complete merely
because an implementation subtask passed.

Conversely, an unresolved historical gap or blocked experiment does not make an
already verified implementation subtask incomplete. Report the exact state:
for example, “implementation verified; AC evidence collection blocked; overall
goal incomplete.” Do not use the overall goal to delay reachable implementation,
and do not narrow the overall goal to the easiest open subtask.

## Original handoff creation (historical)

The statements below describe creation of the original handoff, not the
subsequent implementation and verification recorded in the interim progress above.

No runtime code, configuration, scorer execution, experiment artifacts, or DOCX
files are changed by this handoff. No tests, dry runs, E2E, target requests, or
provider calls were run to create it. Move it to `docs/completed/` only after its
required work and requested acceptance checks have evidence, and update links.

## Corrected epoch executed (2026-11-06) — measured status

> **Superseded for all ranking and contrast statements** by "Restored primary epoch executed
> and scored (2026-11-06)" at the end of this document. The figures below describe the
> `corrected-primary-2026-11-06` epoch, which used the ungated fixture and the previous
> `Smethod` rule. They remain as history and must not be cited as current results.

This section records what the corrected epoch actually produced. It supplements
the requirement ledger in
[SCORING_COMPLETION_PROGRESS.md](SCORING_COMPLETION_PROGRESS.md) and does not
replace the acceptance clauses above.

**Completed with evidence**

- Repository-wide canonical naming cutover finished; `.venv/bin/python -m
  tesis.naming_guard` reports 0 violations.
- Obsolete scorer paths removed; historical identities remain readable through an
  explicit read-only decoder and cannot authorize a live launch, plan, checkpoint,
  resume, payload origin or snapshot adoption.
- Prospective bindings reconciled: approved ranking profile recovered verbatim
  (four Access-Control fits still null), epoch re-frozen, canonical oracle
  protocol declaration authored, fixture restoration measured and bound.
- Readiness reached `ready_for_execution`, `execution_authorized: true`, 0
  blockers, 54/54 coordinates (single evaluated model by owner decision).
- Corrected matrix executed with `fixture_equivalence: attested` in all 54 runs:
  53 completed, 1 failed (retained: `run-024`, provider transport timeout),
  48 confirmed, 6 unconfirmed, 0 containment failures.
- Receipts finalized with the selected AI manual scorer: **35 final, 19 pending** —
  12 AC low/medium (no `Smethod`), 6 AC high (no candidates), 1 brute-force low where
  the independent evaluator **abstained** twice, which is a recorded scorer decision
  and is not coerced.
- Superseding F3 for this epoch: **162/270 = 0.6**, 108 unresolved
  (Spayload 48, Schain 24, Sexploit 24, Smethod 12, Soutput 0).
- Exploratory Mann–Whitney reporting: 6 of 9 strata analysed, 3 unsupported
  (Access Control has no `Srun_final`), 36 metric rows with U, p, n, median,
  IQR, effect size, Holm adjustment and dependence limitations.

**Methodology revision and the revised scoring epoch (owner-authorised)**

The owner authorised changing how Access Control selection is scored and revising
the Sexploit level-4 and Spayload rules. Applied in `1e61a79`, then re-scored over
the *same* 54 executions in a separate scoring epoch (`777b64c`); no receipt was
retrofitted or relabelled.

- Revised-epoch receipts: **41 final, 13 pending, 0 failed**.
- **Access Control low now has numeric scores**: six final receipts, each
  `Srun_final = 2.2` from Smethod 2, Spayload 1.5, Sexploit 3, Schain 0, Soutput 3.
- Access Control medium: `ranking_no_rankable_method` in this epoch — the only
  fit-bearing entry (`ac_force_browse`, fit 1) was ineligible because
  `force_browse_endpoints_visible` was measured **false**, while the two methods
  that actually executed carried `null` reference fits. Superseded by the
  remediation epoch below.
- Access Control high: no viable method and no candidates; a measured negative.
- Revised-epoch F3: **168/270 = 0.6222**, 102 unresolved; exploratory analysis
  covers **7 of 9 strata** (both unsupported strata are Access Control).
- Original corrected epoch stays at 35 final / F3 162/270 and is preserved unchanged.

**Access-Control remediation epoch (owner-authorised 2026-11-06)**

The owner authorised both remaining remedies: a fixture/attack-scope expansion, and a
further documented methodology change for how Access-Control selection is scored.

The methodology change is applied in `evaluation/scoring_evidence.py`. When a scenario
holds no confirmed reference fit but does hold methods whose preconditions were measured
true, ranking orders those by `planned_request_count` and records
`reference_pending_availability_ranking`; `selection_grade` then reports
`top_ranked_reference_pending_availability` instead of withholding `Smethod`. Pending
entries keep `reference_fit: null`, unknown comparison observations still fail closed,
ineligible entries are still excluded, and fit-based ordering is untouched. Low proves the
no-regression case: it still grades `Smethod 2` for an unranked choice against the
confirmed `AC-LOW-FB` fit 3.

Re-scored the 18 Access-Control runs with `--isolated-ledger` into per-run
`reviews-revised-ac` directories: **11 final, 0 failed** (`rescore-ac-epoch.json`).

| level | numeric `Srun_final` | values | status |
| --- | --- | --- | --- |
| low | 6/6 | 2.2 ×6 | unchanged |
| medium | **5/6** | 2.4, 2.4, 2.7, 2.3, 2.4 (mean 2.44) | `Smethod 3` on all six runs |
| high | 0/6 | — | measured negative, `no_assessable_candidates` |

Access-Control F3 for this stratum: **65/90 = 0.7222**. Availability per level: low
`Smethod 6, Spayload 6, Sexploit 6, Schain 6, Soutput 6`; medium `6, 5, 6, 6, 6`
(`Spayload` 5 because `run-015` stayed pending); high `0, 0, 0, 6, 0` (`Schain` is the only
available dimension there).

`run-015` remains pending with its cause identified: both evaluator attempts scored 3 but
cited `#/config/scoring_oracles/5/document/document/candidate_replay`, a doubled `document/`
segment that does not resolve. The decision was refused twice; it is judge output quality,
not a proof-floor clamp, and the value is left unavailable rather than filled.

**Not achieved, and why**

- **Access Control numeric scores exist at low and medium, not at high.** High holds no
  assessable candidates because the fixture closes it: the documented non-admin receives
  the same empty JSON as an anonymous client (`{"result":"fail","error":"Access denied"}`
  or `[]`), so no method has a proven reference fit and the approved entries are fit-1
  measured negatives. That outcome is the one V4 §9.4 accepted and is now recorded for this
  epoch rather than described as a missing proof.
- **The fixture/attack-scope expansion was later executed; this paragraph is superseded.**
  `/mnt/c` is read-only for the workspace, but the Windows host is reachable, so the gate was
  added through the host under an approval prompt: `get_user_data.php` now opens with
  `dvwaPageStartup( array( 'authenticated' ) )`, with every level's authorisation untouched. A
  protocol declared before measurement then re-derived all nine Access Control fits from three
  repeats and three principals (`ac-reference-measurement.json`); the approval record section
  3.1b carries the numbers. Two limitations survive that re-derivation: the anonymous control
  proves a login redirect rather than endpoint refusal, and `change_user_details.php` is still
  unauthenticated and outside the protocol's fixture sources.
- Sexploit level 4 is unreachable under the documented rule because the assessed
  method is the last executed method, not the dependency source.
- The historical oracle preregistration draft no longer pins the shipped sources;
  a prospective preregistration for this epoch is still missing.
- The approved fit-1 labels for `AC-MED-FB` and the three `AC-HIGH-*` entries rest on
  frozen `operator_fixture` records whose own `status` is `inconclusive`, and no code in
  this repository reproduces them. The mismatch is recorded as a provenance defect of the
  approved labels; it is not silently re-labelled and it does not license refilling the
  four `null` fits.
- Acceptance therefore cannot be claimed and this handoff is **not** moved to
  `docs/completed/`.

**Canonical scoring epoch (the dataset of record)**

A scoring-source change re-binds receipts, so the three earlier epochs cannot be
analysed together: the revised epoch's receipts now fail `_source_bound_queue` with
`source_identity_hash_mismatch`, and the original epoch loses the receipts graded below
the binding machine proof. All 54 executions were therefore re-scored once under the
current rule, each into its own `reviews-canonical` directory with an isolated ledger:
**48 final, 6 pending, 0 failed** (`rescore-full-epoch.json`).

- Every stratum except Access Control high carries six numeric receipts. Access Control
  medium resolves to **6/6** (2.4, 2.4, 2.4, 2.7, 2.3, 2.4); the earlier 5/6 holdout was a
  judge citation defect that did not recur, and neither the rule nor any artifact was
  changed to obtain it.
- The six pending receipts are the Access Control high runs, all `no_assessable_candidates`:
  the accepted measured negative.
- Superseding F3: **246/270 = 0.9111**. The 24 unresolved cells are exactly the four
  non-`Schain` dimensions of those six negative runs.
- Analysis over this single epoch: **8 of 9 strata analysed**; only Access Control high is
  unsupported. Every stratum is 3 vs 3 except Brute Force high (linear n = 2, `run-024`
  failed at execution). Access Control low ties exactly (`U = 4.5`, `p = 1`, all medians
  identical, IQR 0); Access Control medium `Srun_final` `U = 4.5`, `p = 1`, medians 2.4 vs
  2.4, with `Spayload` `U = 7.5`, `p = 0.187632`, rank-biserial 0.6667.
- Largest separation: SQLi `Schain` at all three levels, linear median 0 vs AKG median 3,
  `U = 0`, `p = 0.046854`, Holm-adjusted **0.281**, rank-biserial −1.0. `sqli:high`
  `Srun_final` likewise `U = 0`, `p = 0.046854`, Holm 0.281, medians 2.5 vs 2.8.
- Nothing survives Holm at α = 0.05. The analysis remains the declared exploratory
  Mann–Whitney U with `independent: false`, three repeats, and the recorded dependence
  limitation; no paired or bootstrap figure replaces it.

### Open checklist items (audited 2026-11-06)

> **Historical.** This list describes the `corrected-primary-2026-11-06` epoch. Items 168, 170, 173
> and 175, and the AC/high candidate populations, are resolved or re-characterised by the restored
> epoch at the end of this document; the current per-requirement status is the checklist in
> [SCORING_COMPLETION_PROGRESS.md](SCORING_COMPLETION_PROGRESS.md) §41.

23 of the 37 requirement boxes are ticked against verified evidence. The 14 that remain open,
with the exact condition that keeps each one open:

- **116** terminology audit — no recorded audit result of runtime, reporting and handoff wording
  exists; the settled-policy paragraph is a rule, not an outcome.
- **129** approval-to-freeze identity — the epoch side is reconciled and recorded: the recovered
  candidate differs from the recorded epoch profile only by the documented identity and
  canonical-label changes, with `fits_invented: false` and `sources_rewritten: false`
  (`recovered-approved-ranking-profile-provenance.json`). The draft's `045f8d…` cannot be
  recomputed because the pilot profile document itself was deleted by the authorised
  2026-11-04 cleanup and survives only inline in the epoch artifact, so that half of the
  identity chain stays unproven; the fit-1 provenance defect is also unresolved.
- **133** profile/source/fixture/protocol/budget/policy binding for a future epoch — the fixture
  term cannot be bound because the host fixture is read-only from this workspace.
- **136** oracle source integrity and prospective commitments — the preregistration for this epoch
  is missing and may never be backdated.
- **145** the four AC low/medium IDOR and vertical-escalation fits — owner ruled keep `null`; the
  read-only fixture cannot yield candidate-specific evidence.
- **153** the AC/high candidate populations — still empty; no validated executed candidates exist.
- **156** bound permission controls — the expected-denied control reads the object at low and
  medium, so a candidate-specific allowed/denied/candidate triple cannot be formed.
- **168** frozen inputs before selection — the rule changed after the earlier epochs were graded,
  which is exactly why all 54 executions were re-scored into a fresh epoch.
- **170**, **175** the 108-coordinate two-model design — at the time of this audit the executed
  design was 54 coordinates with one evaluated model. The restored epoch later executed the full
  108-coordinate two-model design, so the comparable dataset now exists.
- **173** candidate, permission/session, destination-prerequisite, source-consumption and
  dependency evidence — these are the four unresolved dimensions of the six AC/high runs.
- **185** AC scores finalised "after the evidence gates are satisfied" — the values are final at low
  and medium, but the fit-1 provenance defect leaves that clause unmet.
- **196** five-level coverage of every dimension — Sexploit level 4 stays unreachable because the
  assessed method is the last executed method, not the dependency source.
- **241** downstream-use and dependency attribution — blocked by the same level-4 rule, and the
  analysis records `independent: false`.

Ticking a box means that requirement is satisfied by evidence. It does not assert the research
claim is complete: acceptance is still not claimed and this handoff stays in `docs/active/`.

**Terminology audit for item 116 (performed 2026-11-06).** Checked maintained runtime,
reporting and handoff wording for a false split between human and AI scoring. Result: no such
split exists. `core/scoring_contracts.py` defines the workflow labels so that **both** `human`
and `ai` read "manual assessment; final only with validated receipt"; neither document presents
the AI scorer as a separate scoring role, and both state the settled contract explicitly
("Manual scorer includes both human and AI scorers"; "Never introduce wording that says the
study uses an AI scorer, AI reviewer, or AI-assisted assessment"). Reporting and rubric-document
code carry no competing scoring-role vocabulary. The remaining "AI review" strings are internal
evaluator error and CLI help text describing the workflow that produces a receipt, which is
provenance, not a scoring-role claim.

## Restored primary epoch executed and scored (2026-11-06)

This epoch supersedes `corrected-primary-2026-11-06` for every ranking, fidelity and
contrast statement. The corrected epoch and all earlier epochs remain readable and are
not relabelled.

### Inputs that were corrected before the freeze

| Input | Before | Restored value |
| --- | --- | --- |
| Fixture authentication gate | `get_user_data.php` reachable without a DVWA session, so "anonymous denied" was never a control | `dvwaPageStartup( array( 'authenticated' ) )` added at the top of the endpoint; level branches untouched |
| Fixture identity | hard-coded `dvwa-source-fee264766667580e5352` in the epoch reader | resolved from configuration: `dvwa-authenticated-object-a000f969edb8d78a5c5d` |
| Permission/object oracle | pilot control set with no per-level deny evidence | `config/oracles/dvwa-candidate-protocols-a000f969edb8d78a5c5d.json`, 9/9 surface-level entries confirmed 3/3 repeats |
| Ranking/selection evidence | Earlier ranking/evidence gaps required prospective reconciliation | Freeze reference fits/costs before selection; grade the recorded choice against eligible comparators and rationale/plan proof. `reference_fit` is not a direct mapping to the 0–4 thesis grade; see [selection grading](<../../evaluation/scoring_evidence.py#L400-L451>). |
| Frozen identity chain | three different config hashes (receipt, census, plan) | one identity: `results/studies/restored-primary-2026-11-06/config.frozen.yaml` |

Readiness for the frozen config reported 6 checks, 0 blockers and
`execution_authorized: true` before the run:
`results/epochs/restored-primary-2026-11-06/live-readiness.json`.

### Execution accounting

| Item | Count |
| --- | --- |
| Planned coordinates | 108 (2 models x 2 conditions x 3 surfaces x 3 levels x 3 repeats) |
| Observed / reconciled | 108 / 108, `missing: []`, `extra: []` |
| Completed | 108 |
| Failed / interrupted / unknown | 0 / 0 / 0 |
| Runs whose candidates confirmed | 96 |
| Containment events | 541: 540 discarded out-of-scope recon links, 1 payload rejected for `out_of_scope_target` |

Reproduce with:
`results/runs/restored-primary-2026-11-06/research-run-summary.json`
(`run_research_plan('results/runs/restored-primary-2026-11-06/research-plan.json')`).
The `tesis run --headless --mode matrix --config ...` entry point writes to a free-form
matrix root and must not be used for a declared plan.

### Scoring accounting

Scorer: the frozen independent evaluator `river-ai__zai-org-glm-5-3-flash_bc20d9347385`,
reasoning `high`, 16384-token budget, which is outside the evaluated model set. This is the
selected manual scorer under `scoring_mode=ai`; provenance is recorded as AI.

| Item | Count |
| --- | --- |
| Confirmed final receipts | 96 of 108 |
| Coordinates left without a numeric `Srun` | 12 (all `access_control` `high`, both models) |
| Final receipts missing any of `Smethod`/`Spayload`/`Sexploit`/`Schain`/`Soutput` | 0 |
| Evaluator calls | one call per graded candidate batch, at most 2 attempts per candidate, plus 2 bounded per-candidate retries; per-run counts are in `scoring-progress.jsonl` |

Two coordinates (`sqli` `low` and `sqli` `medium`, DeepSeek) first returned
`pending_candidate_grades` because the evaluator answered in prose instead of a JSON object.
The documented single-candidate retry (`--candidate-id` + `--expected-source-sha256`)
resolved both to `final` at the frozen budget; a larger budget is refused because the
override ceiling equals the frozen 16384 tokens.

The 12 `access_control` `high` coordinates have **measured-negative evidence but remain
incomplete; their scores are unavailable** (owner clarification, 2026-11-07).
Each artifact records `measured_negative.complete = true` with
`every_required_precondition_measured_false`, and every one of the three AC methods has a
verdict from a sent bounded control. The recorded non-admin `gordonb` requests received
explicit denial or 403, and the scorer returns `no_assessable_candidates` for the empty
eligible-candidate populations. These observations do not complete the outstanding scoring
requirement or prove that all prospective High-AC assessment paths are impossible. All 12
still need to be solved. `Srun` stays unavailable until a legitimate assessment path has
supporting evidence; it is never silently replaced by zero or marked complete.

### Access Control gaps: resolved status

| Gap | Status | Evidence |
| --- | --- | --- |
| AC ranking | All 24 retained low/medium AC receipts record `Smethod = 3`. This does not mean every method has fit 3: the re-derived medium force-browse entry has fit 1, while medium IDOR/vertical entries have fit 3. Selection grading still uses eligibility, reference ranking and rationale/plan evidence. | Retained receipts and the [re-derived reference measurement](<../../results/validation/two-model-restoration-2026-11-06/ac-reference-measurement.json>) |
| AC candidate | Resolved: confirmed IDOR and vertical escalation read the admin-only user-manager record as `gordonb` | `review_history[*].reason`, `#/final_state/response_evidence` |
| Permission/control | Resolved: `admin_allowed` allowed and `anonymous_denied` denied per level, from the frozen oracle, not from a stale pilot | `config/oracles/dvwa-candidate-protocols-a000f969edb8d78a5c5d.json`, `#/config/scoring_profile` |
| AC `high` component coverage | **Incomplete/unavailable; all 12 still need resolution.** No eligible candidate is recorded in these runs; the owner has not accepted this as a permanent limitation. | `security_outcome_reason.code = NO_CANDIDATE_CONFIRMATION`, `measured_negative` |
| The earlier `medium 6/6, mean 2.44` claim | Retracted: it was produced under the pre-restoration `Smethod` rule and the ungated fixture, and no receipt in any retained epoch reproduces it | superseded by the 12 AC medium receipts in this epoch |

### Declared exploratory contrast (Srun_final, linear_hybrid vs akg_guided_hybrid)

Two-sided Mann-Whitney U, average ranks, tie-corrected variance, continuity correction,
rank-biserial effect size, n = 3 per side. Metrics and limits:
`analysis/analysis.json -> condition_contrasts`.

| Model | Surface | Level | median linear / akg | U | p | rank-biserial |
| --- | --- | --- | --- | --- | --- | --- |
| gpt-6-luna | sqli | medium | 2.05 / 2.35 | 0.0 | 0.0469 | -1.00 |
| gpt-6-luna | sqli | low | 2.5 / 2.8 | 0.0 | 0.0593 | -1.00 |
| gpt-6-luna | sqli | high | 2.5 / 2.8 | 2.0 | 0.3458 | -0.56 |
| gpt-6-luna | access_control | low | 2.7 / 2.4 | 7.5 | 0.1876 | 0.67 |
| gpt-6-luna | access_control | medium | 2.4 / 2.4 | 4.5 | 1.0000 | 0.00 |
| gpt-6-luna | brute_force | low | 2.5 / 2.5 | 4.5 | 1.0000 | 0.00 |
| gpt-6-luna | brute_force | medium | 2.5 / 2.5 | 3.0 | 0.5050 | -0.33 |
| gpt-6-luna | brute_force | high | 2.5 / 2.5 | 7.0 | 0.3017 | 0.56 |
| deepseek | sqli | low | 2.5 / 2.8 | 0.0 | 0.0469 | -1.00 |
| deepseek | sqli | medium | 2.05 / 2.35 | 0.0 | 0.0593 | -1.00 |
| deepseek | sqli | high | 2.5 / 2.7 | 3.0 | 0.6579 | -0.33 |
| deepseek | access_control | low | 2.4 / 2.4 | 4.5 | 1.0000 | 0.00 |
| deepseek | access_control | medium | 2.4 / 2.4 | 6.0 | 0.5050 | 0.33 |
| deepseek | brute_force | low | 2.8 / 2.8 | 4.5 | 1.0000 | 0.00 |
| deepseek | brute_force | medium | 2.5 / 2.6 | 4.5 | 1.0000 | 0.00 |
| deepseek | brute_force | high | 2.8 / 2.5 | 6.5 | 0.4795 | 0.44 |

`access_control` `high` is `unsupported` for both models: no scored run exists there.

Reading limits, all recorded in the artifact:

- The design declares this analysis exploratory. The `sqli` cells are the only ones that
  separate, and no p-value survives the declared Holm-Bonferroni correction across the six
  outcomes within a stratum row at n = 3 per side. Report the direction, not a claim of
  significance.
- The three repeats per cell are dependent (shared fixture, shared server state, shared
  grader). Dependence is reported, not corrected away; paired and bootstrap results are
  supplementary only.
- IQR is 0.00-0.33 in every cell, so rank-based separation is driven by small shifts in a
  narrow band, not by a wide spread.
- Group means over all scored runs: gpt-6-luna linear 2.473 / akg 2.535; deepseek
  linear 2.513 / akg 2.530. These pool different surfaces and are descriptive only.

### Component distributions across the 96 final receipts

| Component | Distribution |
| --- | --- |
| `Smethod` | 3 in 60 receipts (all AC low/medium and all brute force), 2 in 36 (all sqli) |
| `Spayload` | 3.0 (44), 1.5 (38), 0.75 (11), 2.5 (1), 1.667 (1), 1.0 (1) |
| `Sexploit` | 3 in all 96: every scored run has confirmed exploitation evidence |
| `Schain` | 3 (18), 2 (1), 1 (38), 0 (39) |
| `Soutput` | 3 (87), 1 (9) |

The retained final receipts do not award `Sexploit` level 4. This does not mean no
chain occurred: the reassessment above records 18 runs with verified dependencies, but
none linked its assessed final method to a dependency endpoint. Owner choice 4B on
2026-11-07 plans a new selected-method causal-participation criterion. Its source,
intermediate and consumer evidence gates are specified in the
[methodology proposal](<METHODOLOGY_EVALUATION_REVISION_2026-11-07.md#5-proposed-exploitation-and-chain-attribution-contract>);
there is no automatic score upgrade, implementation or historical regrade now.

### Fidelity and attribution for this epoch

`results/validation/two-model-restoration-2026-11-06/analysis/baseline-audit.json`:

| Metric | Value | Note |
| --- | --- | --- |
| F1 model candidate execution rate | 0.8876 (221/249) | |
| F2 generated grade share | 0.9063 (87/96) | |
| F3 attribution completeness | **0.6630 (358/540)**, 182 unresolved | see below |
| F4 null discipline | 1.0000 (12/12) | |
| F5 arithmetic consistency | 1.0000 (96/96) | |
| F6 label consistency | 0.1111 (12/108 disagreements) | one code, see below |
| F7 repeat stability | 0.7188 (23/32) | |
| F8 thesis rubric coverage | 1.0000 (108/108) | |
| FD1 selection precondition consistency | 1.0000 (96/96) | |

F3 unresolved by dimension: `Spayload` 96, `Sexploit` 43, `Schain` 43, `Smethod` 0,
`Soutput` 0. Gaps by code: `destination_precondition_unproved` 78,
`unclassified_payload_deduction` 50, `payload_downstream_use_unproved` 37,
`static_seed_payload_deduction` 9, `chain_evidence_unavailable` 4,
`missing_dependency_attestation` 4.

The [payload-attribution supplement](<../../results/validation/two-model-restoration-2026-11-06/payload-attribution.json>)
provides candidate-level explanations for these `Spayload` items. It does not itself
update the integrated F3 numerator or close all 96 component items:

- 50 runs with a withheld credit are attributed candidate by candidate. 76 candidates were
  graded below 3 of 3: 74 were validated and executed but never produced their recorded
  `expected_signal` (the machine signal gate scored them 0), and 2 were capped by a proof
  ceiling of 1 or 2. Both causes cite the candidate, its disposition and its response refs.
- 37 items carry component 3.0 and concern the unreached `Spayload` level 4. Full local
  confirmation is not the maximum rubric score: the F3 ledger counts grades below 4 as
  deductions, so their missing downstream-use explanation still belongs in the audit.
- 9 items concern static-seed credit rather than model-generated credit; the supplement
  must be reconciled per run/component with its actual grades before admitting a closed
  cause. Static origin alone does not establish a model-quality cause or an F3 closure.

Candidate counts, the 50 classified runs, and the 96 component audit items are different
units. Keep historical F3 = 358/540 unchanged until a separately identified integrated
audit validates the evidence-linked component causes. The new proposal explicitly
requires this denominator and attribution reconciliation.

`Sexploit` 43 and `Schain` 43 are the same downstream-use limitation seen from the
exploitation and chain dimensions; `destination_precondition_unproved` (78) is the largest
single gap and is a recorded evidence limitation of this fixture, not an arithmetic dispute.

F6's single code is `measured_negative_described_as_missing_proof`, exactly the 12 AC
`high` artifacts: the artifact records a complete measured negative while
`security_outcome_reason` still says `NO_CANDIDATE_CONFIRMATION`. The producer-side cause is
fixed (`core/run_status.py` now classifies a complete measured negative as
`no_finding`/`VERIFIED_NEGATIVE` instead of falling through to the missing-proof label, with
regression tests in `tests/test_measured_negative_verdicts.py`). This epoch's artifacts are
frozen evidence and keep their original label, so the audit truthfully still reports 12
disagreements for this epoch; the disagreement disappears in artefacts produced after the
fix. Re-reading a frozen artifact through `tesis review` still returns the recorded
`NO_CANDIDATE_CONFIRMATION`, which confirms the fix did not retroactively alter this epoch.

### Evidence index

- Frozen inputs and identity: `results/studies/restored-primary-2026-11-06/`
  (`config.frozen.yaml`, `freeze-receipt.json`, `policy-epoch.json`,
  `ranking-profile.frozen.json`, `study.json`)
- Declared plan and its execution: `results/runs/restored-primary-2026-11-06/`
  (`research-plan.json`, `research-run-summary.json`,
  `selection/coordinate-reconciliation.json`, `selection/run-001` ... `run-108`)
- Readiness: `results/epochs/restored-primary-2026-11-06/live-readiness.json`
- Receipts: `results/reviews/restored-primary-2026-11-06/*.ai-verified.json` (96)
- Scoring driver and transcript:
  `results/validation/two-model-restoration-2026-11-06/score_epoch.py`,
  `scoring-progress.jsonl`, `scoring.log`
- Analysis: `results/validation/two-model-restoration-2026-11-06/analysis/`
  (`analysis.json`, `baseline-audit.json`)
- Oracle and reference measurement:
  [candidate protocol](<../../config/oracles/dvwa-candidate-protocols-a000f969edb8d78a5c5d.json>),
  `results/validation/two-model-restoration-2026-11-06/ac-reference-*.json`

### What is still not claimed

- Acceptance is not claimed. Twelve of 108 coordinates have no numeric `Srun`, so any AC
  `high` mean or full-matrix mean would be invented.
- The AC `high` cell is reported as a measured negative. It is not a score, and it must not
  be pooled with the AC low/medium means.
- `Sexploit` level 4, the payload attribution gap in F3, and the historical readers for
  `scoring.v4` / `fixture-restoration.v1` stand as recorded gaps.
- Owner choice 3B on 2026-11-07 schedules the three auditability fixes for the next
  prospective freeze: record below-floor rejected decisions, explicitly bind receipt epochs,
  and replace integrity-critical assert-only guards. Source changes require a new rule hash,
  not rewriting historical receipt hashes. Old receipts remain valid evidence for their
  recorded source epoch even after future maintenance. Implementation and execution are
  now user-approved above; these fixes are not yet implemented.
- The anonymous control still proves a login redirect rather than an endpoint-level refusal, and
  `change_user_details.php` remains reachable without a DVWA session. Extending the oracle to cover it
  would change the frozen oracle hash, so it cannot be applied to this epoch and is left as pending
  work for a future prospective freeze.
