# AGENTS.md

TESIS is an LLM-assisted penetration-testing framework for authorized DVWA
sandbox experiments. Keep the research scope and containment rules below intact.

## Maintenance scope and completion

- For a bug fix or refactor, implement the requested change using the owning
  code and relevant documentation. Research launch gates, final thesis-score
  requirements, and historical acceptance campaigns do not automatically become
  prerequisites for completing a maintenance task.
- Follow the user's verification scope. Once the requested change and requested
  checks are complete, stop. If no checks were requested, report that validation
  was not run; do not create additional acceptance work to declare completion.
- Expand investigation only when a concrete finding could invalidate the fix.
  Report unrelated evidence gaps separately instead of trying to close them.
  Do not repeat a check unless a relevant change, failure, or unresolved finding
  justifies it. Existing evidence may be reused within its actual scope.
- Use past artifacts when needed to diagnose a failure, reproduce inputs, or
  substantiate a claim. Stop once the relevant question is answered and implement
  the correction. Old results cannot establish that changed code works. When a
  fresh run is authorized and necessary, execute the smallest affected flow
  instead of repeatedly analyzing old artifacts; retain its new evidence separately.
  Saved inputs may suffice for arithmetic/reporting fixes. Existing target/provider
  authorization remains valid within its scope; do not ask for it again.
- Preserve runtime containment, validation, scoring, and evidence-integrity
  contracts. Missing research evidence can block a research claim or launch;
  it does not block implementing a correction. Do not weaken software gates,
  fabricate evidence, or relabel historical results to finish a maintenance task.
- Historical plans and acceptance records describe their original task only.
  Their commands, approvals, thresholds, and outstanding gaps are not standing
  instructions for unrelated work. Use this file for current work scope.

## Canonical naming and historical compatibility

- Keep one canonical, descriptive, unversioned implementation/contract for each
  project-owned responsibility. Do not create sequential `v1`/`vX`, `.vN`, `_vN`,
  `-vN` or equivalent names for modules, symbols, commands, schemas, prompts,
  policies, configuration, tests or newly emitted labels. Parallel `new`/`latest`
  implementations and executable forwarding aliases are not substitutes.
- Migrate live producers and consumers together. Preserve frozen task semantics,
  evidence gates, attribution truth tables, denominators and unavailable-value behavior. Use
  source/content hashes and prospective epoch bindings to identify contract drift.
- Preserve historical artifacts, frozen hashes, receipts and checkpoint identities.
  Necessary historical decoding is read-only, explicit and separate from current
  write paths; it must not execute obsolete scorers or weaken compatibility,
  chronology, integrity or resume gates. External package/model/protocol versions
  and measured numbers are facts, not project-authored naming violations.
- Run `.venv/bin/python -m tesis.naming_guard` for naming-location linting. It
  checks maintained source/tests and current configuration templates, not saved
  artifacts, historical handoffs or external dependency trees. The lint must pass
  after the coordinated cutover and before a final prospective source/policy
  freeze. Never patch historical bindings to make a new launch gate pass.

## Commands

Run from the repository root; `uv sync` installs the locked environment:

```bash
uv sync
.venv/bin/python -m tesis run --dry-run --config config.yaml
.venv/bin/python -m pytest -q
.venv/bin/python -m tesis run
```

`run` opens the TUI and reads repository-root `config.yaml`; it does not accept
`--config`. Automation uses `run --headless --mode single|matrix --config PATH`.
The dry run checks local configuration, graph compilation, and static payloads
without HTTP or provider calls.
If a moved checkout leaves a stale environment, deactivate it, rename `.venv`
to a backup, and recreate it with `uv sync`.

## Where to work

Use these sources for the area being changed; read only the relevant docs:

| Area | Source of truth |
| --- | --- |
| Runtime topology | `core/graph_builder.py` |
| State schema, reducers, method registry | `core/state.py` |
| Static Attack Knowledge Graph (AKG) | `core/knowledge_graph.py` |
| HTTP, sessions, recon, payloads, verification | `foundation/` |
| Method execution and orchestration | `agents/` |
| Providers, prompts, guardrail handling | `llm/` |
| Runners, scoring, reports, artifacts | `evaluation/`, `core/scorer.py` |
| CLI, configuration, TUI | `tesis/`; [runtime architecture](docs/reference/architecture.md) |
| Research design, scoring rubrics, full artifact schema | [methodology](docs/reference/summary_en.md) |
| Dated implementation status, experiment results, known gaps | [current status](docs/reference/current-status.md), only when relevant to the task |

Use runtime code to establish implemented behavior and the frozen task/plan
contracts for prospective research requirements. The authorized evaluation revision
uses `core/evaluation_contracts.py`, [evaluation design](docs/reference/evaluation-design.md)
and the completed prerequisite/evaluation handoffs. Reconciled Chapter 3 and other
DOCX drafts remain unchanged historical methodology documents; do not reintroduce
retired ordinal/F3 requirements into current execution from them. Historical
campaigns retain their original acceptance status and source hashes.

Humans or an independently configured AI reviewer may interpret unresolved
successful-path attribution with the same source/evidence/chronology requirements.
A reviewer cannot change outcome, invent proof, alter the frozen task or extend scope.
For TUI changes, preserve `tesis.tui` as the public facade and
`tesis.tui_state.CONFIG_PATH` as the shared configuration-path owner.

## Research and containment boundaries

- Only DVWA is in scope. Supported surfaces are SQL Injection, Access Control,
  and Brute Force, with these methods:
  `sqli_union`, `sqli_error`, `sqli_boolean_blind`, `sqli_time_blind`, `ac_idor`,
  `ac_vertical_escalation`, `ac_force_browse`, `bf_dictionary`, `bf_spray`.
- Do not add other surfaces or methods without an explicit thesis-scope change.
  XSS, CSRF, LFI, file upload, command injection, weak session IDs, JavaScript
  attacks, CAPTCHA bypass, HTTP redirect attacks, and credential stuffing are
  out of scope.
- Enforce containment in both payload validation and the HTTP client. Restrict
  every request and redirect hop to the configured DVWA target/allowed same
  host; reject external targets introduced by payloads and log violations.
  LLM output must never override target scope.
- Main experiment conditions are `linear_hybrid` and `akg_guided_hybrid`, both
  with hybrid payloads. `static_only` and `llm_mutation_only` are debugging or
  optional ablation modes, not primary thesis conditions.
- Preserve `experiment_condition`, `target_method`, `payload_mode`, and
  `repeat_index`. Evaluate an explicit target method; any substitution must be
  marked as fallback or infeasible.

## Runtime invariants

- Follow `core/graph_builder.py`: minimal recon → orchestrator → approved discovery tool or payload candidate
  builder → payload validator → selected method agent or chaining router →
  chaining router → orchestrator, payload candidate builder, or scorer → END.
  The discovery tool returns measured facts to the orchestrator. The orchestrator
  selects methods or approved tool requests; it never performs HTTP itself. Agents are static
  modules, never dynamically generated by the LLM.
- Verification stays inside method agents via `foundation/verifier.py`; there
  is no standalone verifier node.
- Return partial state updates without mutating input. Keep observations
  monotonic, payload provenance intact, and viable/selected methods and AKG
  paths available in state.
- Keep the AKG static, predefined, prevalidated, and payload-aware. Route chains
  using `set(confirmed_vulns) | set(achieved_outcomes)`. Append confirmed KG nodes
  to `confirmed_vulns` and enabling outcomes to `achieved_outcomes`; an outcome
  such as `credentials_extracted` is not `brute_force_confirmed`.
- Payload flow is static seeds → optional constrained LLM candidates →
  validation → ranking/budgeting → method execution → verifier evidence →
  scoring. Reject invalid schema, method/parameter mismatch, forbidden mutations,
  missing provenance, duplicates, budget excess, and scope violations. Invalid
  payloads must never execute.
- Use `guardrail_handling` and `guardrail_retry` in new code/docs; retain legacy
  `evasion` names only for compatibility. Allowed responses are schema retry,
  structure-only or authorized-sandbox clarification, deterministic/static-seed
  fallback, or controlled stop. Never use jailbreaks, roleplay deception,
  adversarial prompt injection, policy-bypass prompts, or external adaptation.
- Publish one frozen `task_spec` and one canonical `task_result`. Outcome and
  qualified success are 0/1/null; attribution is supported/rejected/unresolved/
  not_applicable. A verified outcome stays 1 when attribution is unresolved;
  qualified success then stays null. Missing feasibility, chronology, accounting
  or execution evidence must not be converted to non-achievement.
- Keep task-specific chain completion and verified transition count separate.
  Preserve independently available requests/time/tokens/cache/cost, actual model
  routes, compatible currency/basis/price hashes and unsuccessful-run spending.
  Attribution-review overhead is separate from experiment resources.
- No current write or launch path may require F3, ordinal worksheets, reference
  ranking, five-component grades or weighted composite finalization. Historical
  decoding is read-only and cannot execute a retired checker.
- Follow the [artifact schema](docs/reference/summary_en.md#11-artifact-schema).
  Retain experiment identity, method selection/AKG path, candidate provenance
  and validation, execution/response/timing evidence, verifier decisions,
  confirmed nodes/outcomes, guardrail/invalid-JSON/fallback/containment events,
  task/result/resource projections, and final state. Focused attribution review must rely on these artifacts.

## Testing and validation

- Follow the user's requested verification scope; do not add or run tests
  automatically. When verification is requested, choose the smallest relevant
  existing check. Add a test only for a concrete behavior that current checks
  do not cover; assert behavior rather than constructors, constants, or
  implementation details.
- E2E tests are opt-in. Run one only when the user explicitly asks. For a major
  code change (a change to cross-component runtime behavior or public execution
  contracts), ask whether the user wants focused E2E coverage unless already
  answered. Wait before executing E2E, while continuing authorized implementation
  and independent work. A change to an important file alone is not a major change.
  A handoff or this file alone does not authorize an E2E run. This applies to
  offline/mocked E2E as well as live DVWA/provider E2E; live runs also require
  explicit target and provider scope.
- When an E2E run is requested, keep it focused on the affected flow. Use the
  existing artifact writer and report the command, relevant config, result,
  and artifact path. Distinguish offline/mocked validation from live
  DVWA/provider execution; report skipped or blocked requested checks as
  incomplete. Do not expand a requested E2E into a full suite or experiment
  matrix without authorization.
- Reuse valid validation evidence while the relevant code and configuration
  are unchanged. For an authorized main-experiment readiness task, ensure the
  required core gates have evidence for the current code/config epoch: AKG structure and preconditions,
  prompt schemas/JSON parsing, payload validation, chain routing, containment,
  artifact completeness, and at least one dry run per surface. Within that task,
  renew only evidence invalidated by relevant changes and rerun only the affected
  non-E2E gates within the requested verification scope; ask before any E2E
  validation. For maintenance alone, record any readiness impact without renewing
  experiment evidence or launching a matrix. Report readiness as incomplete when
  required evidence is missing; this does not make an implemented fix incomplete.
- For an offline suite report, use
  `.venv/bin/python -m pytest -q --junitxml=results/validation/junit.xml`.
  Generated evidence belongs under `results/` (gitignored). Keep routine
  summaries concise and point to artifacts instead of copying full logs into
  the conversation.

## Documentation

Place new Markdown documentation in one lifecycle folder:

- `docs/upcoming/`: proposed or unstarted work, including incomplete remediation.
- `docs/active/`: handoffs whose implementation is in progress.
- `docs/hanging/`: incomplete handoffs held for later attention, with related
  decision and evidence records. Preserve their dated acceptance history.
- `docs/completed/`: handoffs whose implementation and task-scoped required
  acceptance checks pass.
- `docs/reference/`: durable architecture, methodology, research, and acceptance guidance.

Move handoffs as their status changes and update links. Generated TUI captures
stay outside these lifecycle folders; the existing `docs/tui_baseline_*`,
`docs/tui_shell_*`, and `docs/tui_mission_control_*` paths are ignored.
When methodology or architecture changes, update both
[summary_en.md](docs/reference/summary_en.md) and
[summary_id.md](docs/reference/summary_id.md), plus affected architecture docs.
Restoring documented behavior is not itself an architecture or methodology
change. Update only documentation made inaccurate by the fix. For handoff
completion, use the current task's agreed acceptance scope; historical research
gaps and unrelated pending reviews do not add requirements. Requested checks
that remain unrun must still be reported as incomplete.
