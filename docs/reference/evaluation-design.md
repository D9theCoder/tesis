# Prerequisite and evaluation design

Status: **Implemented; unit and offline E2E validation recorded. A separately authorized DeepSeek live comparison is recorded; study adoption remains unexecuted.**
Date: 2026-11-09 (Asia/Jakarta)

This reference describes the authorized task-evaluation approach implemented in
current source. The unchanged reconciled Chapter 3 retains its recorded historical
methodology pending a separately authorized manuscript revision. Historical
executions, scores, receipts and frozen identities remain unchanged.

The [completion review](../completed/prerequisite-evaluation-revamp/COMPLETION_REVIEW.md)
separates the original unit acceptance, later live comparison and runtime
goal-stop repair. [Workflow adoption](../completed/PREREQUISITE_WORKFLOW_ADOPTION_2026-11-09.md)
records fresh AC-medium live verification after the IDOR readiness and freeze
receipt corrections. The DeepSeek-only 54-coordinate study input freeze remains
gated by owner choice; earlier live epochs do not validate later changed source.

The implementation plans are:

- [Model-directed prerequisite probing](../completed/prerequisite-evaluation-revamp/HANDOFF_MODEL_DIRECTED_PREREQUISITE_PROBING_2026-11-09.md)
- [Outcome and attribution evaluation](../completed/prerequisite-evaluation-revamp/HANDOFF_OUTCOME_AND_ATTRIBUTION_EVALUATION_2026-11-09.md)
- [Obsolete evaluation removal and untangling](../completed/prerequisite-evaluation-revamp/HANDOFF_OBSOLETE_EVALUATION_REMOVAL_2026-11-09.md)

## Investigation and prerequisites

The model chooses which permitted observation or prerequisite to investigate,
which existing approved probe tool to request, and what follow-up to take from
the returned measurements. Tools handle HTTP, sessions/tokens, parsing, timing,
containment, budgets and evidence recording. Evidence-based code establishes
true, false or unknown prerequisite facts; a model assertion alone cannot do so.

Initially, the probe catalog and method agents remain predefined. Give unknown
prerequisites a valid investigation path without treating them as satisfied for
exploitation. Keep initial setup separate from model-directed discovery, and
keep privileged fixture references and expected answers outside agent context.
Describe autonomy within the permitted DVWA surface/method scope accurately.

## Two checks and qualified success

1. **Goal verification:** independently establish whether the predefined task
   objective was achieved within its budget and valid execution context.
2. **Attribution:** establish whether executed evidence supports achieving
   that goal through a permitted mechanism. Accept supported alternative methods;
   no preferred-method ranking is part of the rule.

Outcome is 1, 0 or null/unavailable. Attribution is supported, rejected,
unresolved or not applicable. Qualified success is their derived result:

| Outcome | Attribution | Qualified result |
| --- | --- | --- |
| 1 | supported | 1 |
| 1 | rejected | 0; retain observed outcome 1 |
| 1 | unresolved | null/pending; retain observed outcome 1 |
| 0 | not applicable | 0 |
| null | unresolved or not applicable | null |

Use code first and focused artifact review when interpretation is necessary.
The target requires no weighted average or mandatory five-component assessment.
Missing proof, invalid fixtures and unresolved attribution remain visible. An
assessable complete task that stops without achieving the goal can be unsuccessful
even when no payload-quality measurement exists.

## Chain and resource reporting

Freeze chain mode as none, optional or required for the task. A verified
transition requires identified source material/state, actual destination use and
independent destination confirmation. Deduplicate repeated records. Completion
depends on the declared goal; a universal chain length or preferred route is
unnecessary. Optional chain failure may coexist with local success; required
chain non-completion prevents complete-goal success.

Report elapsed time, requests, tokens, estimated cost, cache quantities and
model-call latency separately, with units, sources and availability. Add
milestone/per-model reporting through existing collectors. Keep assessment
overhead separate. Missing pricing must not erase known non-cost telemetry;
incomplete or incompatible cost totals remain explicit.

## Retired and retained responsibilities

Retire prospective reference-ranking grades, five overlapping ordinal dimensions
and weighted `Srun`, ordinal payload worksheets/full-vector finalizers, bespoke
F3 deduction/cause/convergence checkers and their mandatory acceptance dependencies.
The removal handoff specifies concrete code, tests and consumers.

Retain approved tools, runtime candidate ordering, static AKG relationships,
validation, containment, independent outcome/permission/session/dependency proof,
candidate provenance, source/epoch integrity and historical read-only display.
Static-origin framework success is distinct from model-generated contribution.

## Comparison and evidence boundaries

Linear and AKG use the same goals, starting access, permitted investigation and
execution capabilities, budgets and verification rules for comparable tasks.
Graph guidance can help discover enabling prerequisites and connect source
material to destination execution; consulting AKG is not a success criterion.
A whole-system comparison must disclose retained capability differences.

Freeze task/fixture/policy/model/tool/analysis definitions before a new study.
Retain every coordinate, repeat, failed/unstarted run and assessment gap. Report
supported/rejected/unresolved finding claims and actual provenance. Coverage/recall
needs an independent finding inventory; unsolved cases must remain visible in
efficiency and success populations.

Keep old campaigns in [Hanging](../hanging/README.md) separate from prospective
work. Removing F3 does not resolve its old explanation gaps or reclassify scores.
New definitions can support labelled retrospective analysis where saved evidence
suffices; they are not retroactively preregistered.

## Documentation and implementation status

The [validation proposal](../completed/prerequisite-evaluation-revamp/HANDOFF_OBSOLETE_EVALUATION_REMOVAL_2026-11-09.md#91-generated-scenarios-and-independent-outcome-validation)
uses generated scenarios, independent observation, stable rules, controlled
faults and saved-failure replay. Accurate reporting of task failure can pass
software validation; task success and software correctness remain separate.
This is prospective validation guidance, not an implemented testing harness.

Current reference documents describe the implementation. Original normative
references are retained as historical snapshots. The cutover updated [English methodology](summary_en.md),
[Indonesian methodology](summary_id.md), [scoring](thesis_scoring.md),
[architecture](architecture.md), [current status](current-status.md) and affected
contracts/UI/provider-role descriptions together. Source-grounded historical material remains separate from current instructions.

Use $untangle-codebase for the planned structural cleanup, following its decision
log and the owner's choices for optional comments/tests. This documentation work
does not authorize code/test deletion, software tests, E2E, a study, subagents,
DOCX edits or Git publication. Follow [AGENTS.md](../../AGENTS.md) for current scope
and verification boundaries.
