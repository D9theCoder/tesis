# E2E coverage disposition review

Owner validation selection: implementations and unit tests. No E2E was executed. The owner asked us to decide which E2E coverage remains useful in the replacement. The following source-based decisions guide migration; the final retained/migrated sources were inspected after implementation.

| Existing suite | Decision and retained responsibility |
| --- | --- |
| `test_method_agents_e2e.py` | Retain method ground truth, failure controls, replay revalidation/IDs and external-target rejection. Replace numeric score assertions with verified task/evidence behavior. These cases protect execution/containment rather than the retired rubric. |
| `test_permission_chain_e2e.py` | Retain independent permission/resource/session bindings, ambiguous/transport-negative controls, causal dependency consumption, token/security-level controls, tamper rejection and read-only history. Migrate any obsolete grader imports while keeping actual proof rules. |
| `test_probe_replay_e2e.py` | Retain secret redaction and distinct revisited-visit candidate/probe/request identities. Replace worksheet-derived associations with canonical candidate evidence. |
| `test_observer_export_e2e.py` | Retain original source-byte immutability and review/export identity through CLI. Migrate compact outcome/attribution receipt/output fields. |
| `test_tui_model_matrix_runtime_e2e.py` | Retain partial child artifacts, failure visibility and matrix/provider/coordinate identity. The task does not run or expand this matrix test. |
| `test_scoring_evidence_e2e.py` | Retain frozen execution config, explicit synthetic-versus-live refusal, all pending repeats and independent session-control requirements. Replace ordinal grade/ceiling assumptions with task qualification/evidence availability. |
| `test_scoring_remediation_e2e.py` | Retain navigation containment classification, candidate-owned response links, forced-target identity and export completeness. Retire grade-specific zero arithmetic and rename/migrate behavior to task results. |
| `test_thesis_scoring_e2e.py` | Retire mandatory full-vector/ordinal payload mean and weighted-score expectations. Retain separate selected review identity, duplicate-source rejection, immutable source receipt and CLI/TUI equivalent focused attribution results. |
| `test_remaining_evidence_audit_e2e.py` | Retire ordinal/F3/full-vector coverage audit expectations. Preserve source-linked unavailable task assessments and meaningful current/historical receipt selection in compact assessment tests. |

## Required final review

- Each retained responsibility has a current test using the replacement owner, or the original relevant test remains unchanged where its API and behavior are still valid.
- No retired grader is imported by a retained E2E suite; history decoding cannot call the obsolete checker.
- Tests are not removed merely because migration creates an unexplained failure. Preserve real evidence/safety/identity cases; retire only assertions of deliberately removed grading behavior.
- Record final retained/migrated/deleted filenames in the removal worker report. E2E execution remains unperformed and outside this task's selected checks.

## Final source disposition

Retained execution, permission/session/dependency, candidate retry, observer,
replay, review and TUI/matrix responsibilities use current contracts. The
remaining-evidence ordinal/F3 audit suite is retired; useful identity/availability
checks are preserved in task/report/observer units. Consumer report lists each
obsolete suite and replacement. Current E2E source contains no retired scorer
imports; nine E2E-named files were parsed without import or execution. Runner
orchestration suites remain opt-in E2E. No E2E result is claimed.

## Token-retry fixture correction

Follow-up source review found that `test_candidate_retry_e2e.py` still patched
the method module's old session constructor and supplied no measured context.
The corrected fixture stores its upstream session privately, binds method-scoped
measurement evidence and patches the constructor used by the discovery session
restorer. Method execution retains the actual prerequisite/reuse gates.

The E2E definition checks two submissions with the same candidate identity,
newly fetched tokens, a rejected-token response followed by verified login, no
internal re-probe and final session closure for dictionary and spray methods.
The shared fixture setup has two passing isolated discovery-contract units,
which check context reuse, original-cookie restoration and no reauthentication.
Naming lint and whitespace checks pass. The E2E definition was parsed but not
executed; its passing status remains unestablished. Evidence:
[retry-fixture correction](../../../results/validation/prerequisite-revamp/retry-fixture-correction.json).

## Post-completion live follow-up

Later owner-authorized validation executed the retained offline E2E selection
(84 passed, one historical-artifact check skipped) and then a live DeepSeek-only
matrix. The live epoch and per-cell results are recorded in the
[completion review](COMPLETION_REVIEW.md#post-completion-authorized-live-validation-2026-11-09).
The two Access Control high cells remain fixture-limited; two Access Control
medium executions timed out after their verified outcomes. The earlier
"E2E remains unexecuted" statements describe the original unit-only epoch, not
this later validation.

## Runtime goal-stop follow-up

The later continuation passed 63 focused offline E2E tests, including two new
permission-goal cases for Linear and AKG. They exercise current discovery,
candidate execution, independent controls, goal stopping and artifact export.
Sources and JUnit evidence are recorded in the
[runtime goal-stop follow-up](COMPLETION_REVIEW.md#runtime-goal-stop-follow-up-2026-11-09).
This validation performed no live DVWA or provider execution.
