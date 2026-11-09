# Prerequisite workflow adoption and live verification

Date: 2026-11-09. Status: requested maintenance and focused live verification
complete; the owner explicitly keeps the prospective 54-run study gated.

## Scope and decisions

The owner requested the remaining prerequisite/evaluation work, then narrowed
the provider scope to DeepSeek only and chose to retain all 54 study coordinates
gated. No Codex/Luna inference was run. The pending TESIS sign-in was abandoned
and its shared browser tab closed. No target reset, fixture modification, DOCX
edit, commit or push was performed.

The live verification is two AC-medium cells, Linear and AKG, hybrid payloads,
one repeat, on `http://172.19.48.1/dvwa`. It is separate from the prospective
study and every earlier live comparison.

## Corrections and validation

- Task freezing now emits the policy field required by the runtime loader.
  Focused freeze/config/plan validation passed 66 unit tests.
- An IDOR catalog probe can establish readiness through its actual read API
  when the parent admin page is denied. The receipt requires the exact endpoint,
  method-owned independent control, response proof and positive measurement.
  Payload, prerequisite, permission, containment and quarantine gates remain.
- Orchestrator instructions explicitly require a short `reason_code` and
  distinguish selection from verified execution. Rejected runtime actions are
  retained for diagnosis and never dispatched.
- Focused discovery, readiness, prompt and orchestrator validation passed 95
  unit tests. Four offline E2E cases cover IDOR and vertical escalation under
  both conditions, independent permission controls, goal stopping and export.
  These counts overlap earlier selections and are not additive.
- Final configuration dry runs cover all three surfaces and the affected live
  configuration. Naming lint reports zero violations and whitespace checks pass.

JUnit and preparation evidence:
`results/validation/prerequisite-workflow-adoption/`. Earlier failed references,
configuration preparation and live attempts are preserved there or in their own
run directories. They are not included in the successful verification population.
The [adoption evidence index](../../results/validation/prerequisite-workflow-adoption/adoption-evidence.json)
binds the source snapshot, JUnit reports, final dry runs, live audit and held
study readiness record.

## Fresh live result

Epoch: `prerequisite-live-medium-20261109T083136Z`.
Both cells completed with outcome 1, qualified success 1, supported attribution
and stop reason `task_goal_achieved`. Each made three provider calls and 63
accounted target requests, including independent controls. Both recorded only
`deepseek-ai/DeepSeek-V4.1-Flash-1017` and requested `max` reasoning.

Artifact reassessment reproduces both results. Task, source and plan bindings
match. Neither cell made a provider call after its verified goal, and neither
recorded a real containment violation. Discarded external navigation remains
separate telemetry. Both successful paths used recorded generated seed mutations;
these two cases do not establish a general model ranking or independent-repeat
study result.

- [Live aggregate](../../results/runs/prerequisite-live-medium-20261109T083136Z/matrix-result.json)
- [Source/evidence audit](../../results/runs/prerequisite-live-medium-20261109T083136Z/live-evidence-audit.json)
- [Frozen live plan](../../results/runs/prerequisite-live-medium-20261109T083136Z/plan.json)
- Per-run artifacts: `results/runs/prerequisite-live-medium-20261109T083136Z/matrix/`.

## Study freeze and held gates

Epoch: `prerequisite-study-20261109T083136Z`. The input freeze contains all nine
task definitions, fixture references, chain mode `none`, DeepSeek model and
reviewer settings, configured budgets, pricing evidence and analysis declaration.
The selection-only grid is one model × three surfaces × three levels × two
conditions × three repeats = 54 planned runs. Every coordinate is retained as
not started.

Independent live references pass for eight surface/level cells. The AC-high
non-admin protected read is denied; feasibility stays unproved. It is not
reclassified as a model failure or silently removed. Fixture restoration and
independent matched-pair evidence are also absent. The canonical executable
study planner refuses admission at `independent_feasibility_unproved`; no
executable research plan or study execution is claimed.

- [Input freeze receipt](../../results/runs/prerequisite-study-20261109T083136Z/freeze-receipt.json)
- [54-coordinate readiness and held gates](../../results/runs/prerequisite-study-20261109T083136Z/study-readiness.json)
- [Held study handoff](../hanging/HANDOFF_PREREQUISITE_STUDY_2026-11-09.md)

Original artifacts, archive copies, earlier acceptance epochs and historical
study identities remain unchanged. The prospective input freeze does not renew
their acceptance or pool their measurements.
