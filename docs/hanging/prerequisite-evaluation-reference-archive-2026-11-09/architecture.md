# Interactive Runtime Architecture

**Prospective revision (not implemented):** Model-directed use of existing
approved probe tools, goal verification and attribution, with separate chain and
resource results. Reference-ranking grades, weighted `Srun`, bespoke F3 checkers
and full-vector assessment are planned for retirement. See [evaluation design](evaluation-design.md)
and [removal handoff](../active/prerequisite-evaluation-revamp/HANDOFF_OBSOLETE_EVALUATION_REMOVAL_2026-11-09.md). Existing runtime/historical material below
retains its recorded contract until the coordinated cutover.

## Maintenance scope

For dated implementation status, experiment outcomes, and historical limitations,
see [current-status.md](current-status.md). Read those records when relevant;
they are not prerequisites for every implementation task.

This document describes runtime behavior and contracts. Apply
[AGENTS.md](../../AGENTS.md#maintenance-scope-and-completion) to code-maintenance
scope: implementing a correction does not require renewing experiment evidence,
finalizing thesis receipts, or repeating historical acceptance campaigns.
Preserve the runtime gates described here; distinguish completion of the requested
fix from readiness to launch research or support a thesis claim. A fix restoring
documented behavior does not by itself change the architecture or methodology.

## Entry point and screens

`python -m tesis run` starts `TesisApp`. For automation, the same entry point
accepts `--headless` and coordinate flags, for example
`python -m tesis run --headless --mode matrix --condition akg_guided_hybrid`.
Headless execution uses the same runners and artifact schema without opening
Textual; network-backed runs should be pointed at an authorized DVWA sandbox.
The app and headless layer read the repository-root `config.yaml` by default.

The optional `openai_codex_auth` provider authenticates through `tesis auth` and
the official SIWC public-client OAuth flow. `llm/siwc/storage.py` owns protected
local account records and refresh serialization; `oauth.py` owns discovery,
PKCE, signed identity validation, refresh, revocation, and account model catalogs.
`provider.py` adapts public Responses SSE to the existing LangChain/runtime
contract without changing graph orchestration. Credentials are resolved at
dispatch and remain outside YAML and experiment artifacts. Settings fetches
available models in a worker, saves a selected server slug into the chosen
profile, and retains `tesis.tui_state.CONFIG_PATH` as the configuration owner.
See [setup, limitations, and validation](sign_in_with_chatgpt.md).

`tesis/provider_registry.py` expands the optional `api_providers` mapping into
one stable named model profile per selected provider/model. Existing `models`
entries retain their keys. `config_fields` offers these profiles to launch and
matrix selectors; matrix dispatch resolves their underlying adapter while
preserving separate coordinate identities. `tui_providers.py` owns the API-key
provider form and sends catalog results through Textual messages from daemon
workers. `llm/model_catalog.py` owns authenticated, paginated model discovery.
`provider_settings.py` validates staged settings, writes keys to the colocated
`.env`, and atomically replaces YAML containing environment references. Settings
saves run in a daemon worker. `llm/reasoning.py` normalizes effort names and
resolves exact-model YAML catalogs after provider metadata. Per-model
`model_options` override provider-wide effort defaults. Catalog metadata is
removed before SDK construction. `tui_reasoning.py` owns the reusable selector,
red unknown-model warning, fallback choices, and asynchronous support probe.
Probe results are bound to the effort and effective connection; changing either
invalidates acceptance. See [API providers and models](api_providers.md).

`llm/openai_chat.py` extends the existing ChatOpenAI conversion hooks to preserve
gateway `reasoning_content` and typed `reasoning_details` for complete responses
and streamed deltas. It does not combine reasoning with answer content or alter
requests. `llm/reasoning_evidence.py` extracts nullable trace and summary text
with native source fields; encrypted content is excluded. The runtime redacts
and saves this evidence in physical attempt records and per-call performance,
including returned invalid/incomplete responses. The evaluator saves the same
fields in its review receipts. Cache hits add no new reasoning evidence.
The SIWC adapter retains returned summaries separately from answer text. This
capture support does not change streaming defaults or the SIWC compatibility
failures documented in the [live check](provider-reasoning-live-check-2026-10-26.md).

The independent `scoring_evaluator.provider` uses the same provider/model profile
IDs as launch and matrix selectors. `config_loader` resolves its model and
connection from the profile, retaining provider identity separately from the
execution `adapter`. `thesis_scoring.evaluate_queue` dispatches that adapter;
the frozen evaluator includes its selected identity and effective connection.
Legacy inline and `model_profile` evaluator configurations retain their resolved
shape. The Settings **AI evaluator** section stages a profile selection, review
mode, and independent limits into YAML; the existing settings worker validates
and saves them. A different Codex evaluator model is staged in a separate profile.
An unverified explicit effort starts a benign provider support probe before
Apply/Start can proceed. Saving does not invoke the scorer or providers.

Useful automation flags include `--condition`, `--target-method`,
`--providers`, `--levels`, `--surfaces`, `--payload-modes`, `--repeats`,
`--candidate-budget`, `--iterations`, `--model-profile`, `--output-dir`, and
`--json`. Lists are comma-separated, so the thesis matrix can be launched as:

```bash
python -m tesis run --headless --mode matrix \
  --condition akg_guided_hybrid --providers openai_compatible \
  --levels low,medium,high --surfaces sqli,access_control,brute_force \
  --payload-modes hybrid,llm_mutation_only --repeats 1 --json
```

```text
Experiment workspace
├── Single experiment setup ─┐
├── Experiment matrix setup ─┴── Runtime dashboard ── In-app summary
├── Full-window Settings (categories + masked round-trip YAML)
├── Recent results ── Result detail ── Export
├── Framework validation
├── Centered keyboard help and framework information
└── Exit
```

Tab and Shift+Tab cycle interactive panels and controls. Arrow keys navigate
lists, tabs, action rows, and viewports; Enter activates the selection. Ctrl+P
opens the command list, whose selection also responds to arrows while its
filter input retains typing focus. Ctrl+F1 opens a centered help popup. Escape
closes the current overlay, Ctrl+Q exits the idle workspace, and Ctrl+C requests
cooperative runtime cancellation. Wide terminals show a narrow pipeline beside
runs and detail panes; smaller terminals switch between single panes using
tabs or Alt+1-4. Settings fills the window; other inspections are centered
dialogs. Plan and Review display approved model/configuration fields and the
effective API protocol rather than model-object representations. Live rendering
is bounded; the complete execution log remains in the artifact. See the
[design and keyboard contract](tui-design.md) for layout rules and the current
validation scope.

Workspace navigation preserves the mission screen beneath Settings, Run, and
Results, so closing a workspace restores its visible parent. Settings arrows
follow visible fields and actions, and category navigation remembers the last
focused field. Text editing and list navigation retain their native behavior.

## Separation of concerns

Thesis grading is a post-execution artifact consumer in
`evaluation/thesis_scoring.py`; see the [scorebook](thesis_scoring.md). The launch
drawer and headless config freeze `scoring_mode`, `scoring_evaluator`,
`scoring_rubric_version`, evaluator-only ranking profile, fixture/protocol identity
and operator oracle sources before
execution and include them in the experiment fingerprint. Results → Enter →
Review payload evidence opens `ReviewDrawer`, exported through `tesis.tui`.
It reads `tesis.tui_state.CONFIG_PATH`, performs disk/evaluator work in workers,
and shows independent human/AI pending or final states. A human grade or fresh
evaluator call cannot change the source artifact, payload validation, method
execution, verifier or graph. Human and AI receipts are separate derived files;
the original runtime composite is labeled historical/provisional. The local
`python -m tesis review` command uses the same grading path. No DVWA request is
part of review; optional evaluator calls use only the matching frozen profile.
`evaluation/scoring_evidence.py` validates v4 ranking snapshots, independent
oracle contracts, causal use and call-level output references. The method-agent
verifier checks fixture attestations from saved sources; it adds no verifier node
or target requests. Shared selection/evidence helpers export snapshots, source
hashes and call context. Passive weak-chain receipts never unlock AKG nodes or
change routing. Missing ranking/oracle proof remains pending or partial. V2
provisional routing scores and historical v3 review rules remain distinct.
The orchestrator validates optional reason references and plan fields before
accepting output; native chain plans require source, target and target-agent
bindings. Output fallback credit is scoped to its role/visit. Repeat comparison
fingerprints oracle protocol metadata and retains execution-specific oracle
proof in receipts, using the same grouping for pending review sidecars.
New receipts additionally carry `receipt_contract: epoch-bound-receipt` and an
explicit `epoch_binding` over experiment/scoring epoch, plan, config, fixture,
oracle protocol, rules and source execution. `epoch_sha256` is the repeat-invariant
population key; `source_execution_sha256` is per receipt. Readers reject tampered
or mixed-epoch populations, while historical unbound receipts remain readable
only for their recorded epoch. Below-floor evaluator grades are never clamped or
accepted; they append structured rejected-decision events and leave the candidate
pending.
Calibrated ranking entries retain `reference_status`, `reference_fit` (1..3 or
null for pending), and `reference_reason`. Eligible pending competitors block
ranking assessment; the selector receives no additional calibration guidance.
An explicitly enabled operator `dvwa_candidate_session.v1` protocol invokes
`evaluation/session_oracle.py` before artifact export. Brute Force request events
capture the original session fingerprint through `foundation/session_manager.py`.
The collector uses only the raw validated executed candidate in memory, performs
fresh contained DVWA session controls, and adds hash-bound sources to an artifact
copy. It never changes graph state, method verdicts, nodes or chain routing.
Missing or failed controls retain partial proof. Export then attaches valid oracle
references through the existing offline verifier contract. Review itself performs
no target HTTP; historical artifacts are not enriched or rewritten.
Access Control candidate-permission evidence binds a response to its candidate,
principal, session, object and action, then checks it against allowed and denied
controls on the same object. The causal-dependency oracle separately verifies
that source material was consumed and that the downstream result changes between
matched with-source and without-source controls. `Sexploit` level 4 uses the same
strict dependency records but requires the **assessed selected method's own
candidate** to be the source, an evidenced intermediate (incoming destination
evidence reused as the outgoing source of a second verified transition), or the
verified consumer. The receipt records the participation role, dependency and
control references and exact lineage. A completed route that references the
selected candidate without that verified join is conflicting lineage, not level 4.
An authenticated session can
route to either `ac_idor` or `ac_force_browse`; response visibility alone does
not prove a permission bypass or a completed dependency.
CLI and TUI share a validated source-local decisions ledger, so reopening a
CLI-finalized review preserves its final state. Execution-specific evaluator
telemetry and previous receipt/ledger/status versions are retained; discovery
excludes these sidecars and archives. Results triage scrolls beneath a row-selectable
table, while Export/Review actions remain visible at 80×24 and 60×24.
Selecting an older custom-directory receipt carries its path into review for
source-validated history recovery and preserves its receipt/telemetry directory.

The Textual layer does not execute graph nodes directly. Its daemon worker
calls `tesis.headless.run_resolved` with the resolved configuration, selected
mode, cancellation token, and UI event sink. Headless execution uses the same
function. It forwards model profiles, runtime roles, experiment identity, and
execution limits to the existing single or matrix runner, and owns the artifact
layout, redacted journal, descriptor heartbeat, and terminal result. Runtime
and evaluation modules do not import Textual.

The launcher forwards the resolved DVWA username and password to each runner.
`foundation.session_manager.dvwa_credentials` owns coordinate-local login
defaults in a context variable, including the later oracle collection scope.
Recon and method sessions use those defaults; an explicitly requested fixture
principal still takes precedence. Credentials are not placed in graph state or
checkpoints. Test launchers write to temporary output directories so synthetic
Gemini fixtures do not enter the operator's results index.

For matrices, `matrix.run.*` events update coordinate rows; child `run.*`
lifecycle events cannot reset or finish the parent. The returned aggregate
determines the final UI, journal, and descriptor status, including errors and
cancellation. Descriptor terminalization also stops its heartbeat sink so a
later event cannot rewrite the descriptor as active.

```text
LangGraph / provider callbacks / evaluation telemetry
                         │
                         ▼
             normalized RunEvent stream
                         │
             central secret redaction
                         │
                         ▼
           thread-safe Textual messages
                         │
     ┌───────────┬─────────────┬─────────────┐
     ▼           ▼             ▼             ▼
 task rail   model trace    telemetry    failure/matrix
```

The runtime event contract covers lifecycle, model start/token/completion,
graph-state transitions, candidate generation and validation, method probes,
verification, scores, guardrails, fallbacks, containment, exceptions, and
matrix coordinates. Providers that expose streaming callbacks produce token
events; a completed response remains available when streaming is absent.

## TUI module boundaries

`tesis.tui` is the public import root and a small facade for `TesisApp`,
`run_tui`, and the supported names in `__all__`. The implementation lives in
flat sibling modules so callers keep the same public entry point while each
module has a focused responsibility:

- `tesis.tui_security` owns secret redaction, URL sanitization, and safe error
  formatting.
- `tesis.tui_state` owns shared paths, TUI state types, and the run-event
  reducer. It has no Textual dependency.
- `tesis.tui_commands` owns the command registry, navigation and terminal-size
  policy, shared drawer base, and command launcher.
- `tesis.tui_forms` owns launch and settings forms, including configuration
  editing.
- `tesis.tui_drawers` owns coordinate, evidence, failure, trace, result,
  doctor, plan, help, and about views.
- `tesis.tui_mission` owns the mission screen, live rendering, event delivery,
  and runtime cancellation.
- `tesis.tui_widgets` owns shared keyboard tables, tabs, action rows, the
  command-filter input, plain text checkbox/selection markers, structured
  settings rows and fields, and approved model/configuration summaries.
- `tesis.tui_config` owns screen-local configuration and draft projection
  caches. File metadata, environment, overrides, and referenced scoring JSON
  invalidate cached resolution. Execution requests use fresh canonical loading.
- `tesis.tui_choices` owns visible-query single/multiple choice sheets.
- `tesis.tui_rows` and `tesis.tui_editors` own browse rows and temporary typed
  editors, retaining native field identities and messages for existing resolvers.
- `tesis.tui_filters` owns short filter child pages shared by saved/live lists.

Named root navigation reuses screen instances. Dirty outgoing editors can refuse
navigation; Back restoration uses screen and row identities, without a fixed
stack depth. Settings maintains one round-trip configuration draft plus bounded
child drafts. Confirmed row edits stage values; Save includes unconfirmed form
values or reports validation failure. Authentication remains immediate and
credentials remain outside YAML. See [the keyboard contract](tui-design.md).

Dashboard navigation reuses unchanged content. Live events update the UI state
in order; display work and inspection observers are coalesced to at most 30 Hz.
Tables update changed cells rather than clearing all rows. Launch previews and
YAML draft projections debounce independently of input, and animations are
disabled. See [responsiveness and profiling scope](tui-design.md#responsiveness).

State and security modules provide the shared lower-level helpers. Screen,
drawer, and launcher links that would otherwise create import cycles use
method-local imports, keeping the top-level TUI import graph acyclic. Public
exports remain available through `tesis.tui`; moved private helpers are
imported from their owning module.

`tui_state.CONFIG_PATH` is the single owner of the config path; forms,
drawers, and the mission screen read `tesis.tui_state.CONFIG_PATH` at use
time, so rebinding that attribute redirects every TUI reader.
`tesis.tui.CONFIG_PATH` is an import-compatible snapshot binding, not a
synchronized view: it is bound once when the facade imports, so after the owner
is rebound the facade name still reads the original default; assigning to the
facade attribute rebinds only that facade name, and the owner and TUI readers
remain unchanged. Facade assignment is not a supported override and the facade
never forwards it; no duplicate path state exists to emulate one. The explicit
`config_path` argument of `tesis.config_loader` serves direct loader callers
only and is not a TUI-wide override, because TUI readers pass
`tui_state.CONFIG_PATH` themselves. A caller that needs runtime-reconfigurable
TUI paths needs a designed config-path API, not an implicit alias.

## Cancellation

`CancellationToken` is cooperative and thread-safe. Ctrl+C first copies selected
text or cancels a local operation. In an active experiment it sets the token;
a second experiment cancellation closes the TUI immediately. Idle exit is
explicit: Ctrl+Q respects active work and unsaved drafts, while Ctrl+Alt+Q
provides deliberate force exit. Long-running TUI tasks use daemon
threads and stop posting UI messages during shutdown, so a blocked provider or
HTTP operation cannot hold the terminal process open.
The active LLM or HTTP request is not interrupted unsafely; when it returns,
the graph iterator closes, the latest safe state becomes a `cancelled`
artifact, and matrix scheduling stops before the next coordinate.

Doctor uses a separate CLI subprocess, managed by a Textual async worker, so
Escape or a rerun can stop even a blocked check. Both output streams are captured
to keep SDK logs out of the terminal display. Closing kills the local subprocess;
reopening creates a new one and rereads `tui_state.CONFIG_PATH`. Already submitted
remote requests may still finish at the service. Its result list scrolls inside
the drawer, with controls kept visible and technical details hidden by default.

Settings **ChatGPT accounts** uses a separate CLI subprocess for sign-in,
sign-out, and local account-status reads. Sign-in streams JSON progress events
with a one-time browser URL stripped of any retained identity token. Canceling
or closing Settings stops the sign-in process and loopback listener; sign-out
keeps Settings open until local clearing finishes. Account operations update
private SIWC storage immediately, independently of the YAML Save action.
Authentication changes invalidate in-flight model-catalog results.

## Configuration

`tesis/config_fields.py` declares field types, categories, choices, aliases,
constraints, and secret metadata. Choices come from provider, state, payload,
surface, security-level, and method registries. The loader and TUI forms use
this schema.

`ruamel.yaml` loads and saves in round-trip mode so ordering, comments, nested
model blocks, and unknown keys survive typed edits. Advanced YAML is parsed and
fully validated before replacement of `config.yaml`. Blank secret controls do
not overwrite existing values, environment references remain supported, and a
literal secret requires an explicit warning acknowledgement.

When multiple named profiles exist under `models`, headless runs can select
one profile for both standard LLM roles with `--model-profile PROFILE`; the
same override is available as `TESIS_MODEL_PROFILE`. TUI run setup exposes the
same selector. Role-specific profile flags remain available for deliberately
different orchestrator and payload-generator models.

Flat runtime aliases are normalized within each YAML/environment/CLI layer
before the layers are merged. Explicit CLI controls win. Configured profile
adapters determine launcher provider choices. The launch form preserves each
role's reasoning value until the operator explicitly chooses a shared effort
or clears both role overrides. Token limits resolve at coordinate dispatch:
explicit role limit, then profile limit, then 8,192 tokens for explicit
reasoning or the historical role default. `max_tokens_default` distinguishes a
loader suggestion from an explicit role limit. Evaluator configuration freezes
the effective profile options before execution; existing review sources retain
their original configuration binding.

One LLM record represents one logical call. `attempt_records` retains each
native or JSON-prompt dispatch, including failure details and elapsed time;
`attempts` and `provider_dispatches` count those dispatches. Cache hits count
zero. Provider SDK retries default to zero for all adapters. If SDK retries are
explicitly enabled, `provider_requests` is null and
`provider_request_count_unknown_calls` preserves the uncertainty.
`known_provider_requests` counts only requests with exact evidence. These
fields are also aggregated across matrix children. Doctor validates the
requested config path before loading and includes evaluator reasoning in its
offline forwarding check; service availability still requires explicit live
probes.

The shared runtime retries transient HTTP 429 / structured rate-limit errors
up to three times, using exponential backoff (10, 20, 40 seconds plus jitter)
and provider retry headers. A 120-second window bounds when another retry may
start; request timeouts still bound individual dispatches. Global settings
`llm_runtime.rate_limit_retries` and `llm_runtime.rate_limit_retry_budget_s`
configure this policy across providers. Optional model extras take precedence.
The loader validates these controls, and headless, single, matrix, research-plan,
and runtime Doctor paths forward them into the runtime. Resolved settings remain
in coordinate artifacts and model fingerprints.
Each retry adds an `attempt_records` entry and preserves the preceding error,
`retry_reason`, and `retry_delay_s`; `llm.retrying` emits the wait. Billing/quota
exhaustion is terminal. SDK retry overrides retain sole ownership, preserving
unknown physical-request counts. These controls never enter provider requests.
The runtime retains its concurrency slot during backoff. Direct evaluator
calls do not pass through this policy. See [rate-limit retries](llm_rate_limit_retries.md).

Provider prompt caching and saved-response caching have separate accounting.
`llm_performance_summary.cache_hit_rate` is the token-weighted provider
cache-read input / total input ratio, with null for incomplete usage or unknown
SDK retries. `response_cache_hit_rate` reports coordinate-local saved-response
reuse. Physical attempts are counted once, and matrix rates use combined token
totals. `provider_usage_raw` preserves counters omitted by SDK normalization.
The `cache_metrics_version` marker distinguishes this contract from older local
hit-rate artifacts. See [LLM caching](llm_caching.md) for fields and migration.

Saved answers and same-key request locks belong to one coordinate only.
Client factories disable LangChain's global response cache. Keys include the
actual output schema, and hits are copied and revalidated. Parallel coordinates
still make independent calls; only provider input-prefix computation may be
reused across them. Prompts put fixed instructions and reusable context before
changing state, with the layout recorded by prompt manifests version `2.0.0`.

## Artifact service and identity

`ArtifactRepository` recursively indexes readable JSON without binding widgets
to historical layouts. It supports old deterministic single artifacts, newer
single artifacts, matrix containers, filtering, sorting, lookup, and duplicate
fingerprint groups; malformed files are ignored individually.

- `execution_id` uniquely names a physical execution and its artifact/sidecars.
- `run_id` remains the logical experiment coordinate for analysis compatibility.
- `config_fingerprint` hashes canonical effective setup after removing secrets,
  timestamps, execution identity, repeat index, and output paths.

New TUI and headless executions are allocated below `results/runs` using a
collision-safe dated directory: `single-run-YYYY-MM-DD` for one run and
`matrix-YYYY-MM-DD` for a matrix. A same-day collision adds `-2`, `-3`, and so
on. Matrix children use sequence plus coordinate names such as
`run-001-openai_compatible-sqli-low-hybrid`, and each experiment directory
contains an `experiment.manifest.json` index. Existing flat artifacts are left
untouched and remain discoverable recursively.

## Preserved security and research architecture

The user interface does not alter the canonical graph topology, static AKG,
method-agent registry, payload validation, containment, verifier behavior, or
scoring formula:

```text
START → recon → orchestrator → payload_candidate_builder → payload_validator
      → selected method agent → chaining_router
      → orchestrator | payload_candidate_builder | scorer → END
```

## Method verification and replay

Workflow control uses `method-workflow`, `exploitation-state`,
`execution-checkpoint`, and `execution-graph`. The
[canonical-contract mapping](</home/kevin/coding/tesis/docs/reference/canonical-contracts.md>)
records historical names and read-only decoding. Removing a suffix does not
make an old checkpoint compatible with a new source epoch.
An iteration reserves one method visit before payload preparation, including
direct chain and fallback selections. Execution does not charge a second visit.
Preparation failure consumes its reservation and is recorded in
`preparation_failures`; it does not count as entered-method coverage. Automatic
selection excludes attempted, blocked, failed, and preparation-failed methods.
Chain routing also requires a supported source-consumption adapter, destination
viability, and route-bound source evidence and credentials.
When a proved plaintext SQLi source enables `bf_dictionary` but `no_rate_limit`
is unknown, the router first measures it with at most two benign credential
controls against the fixed DVWA brute-force module. This reconnaissance runs
inside the shared HTTP gate, retains probe/containment telemetry, and does not
reserve a method visit or establish an exploit. Negative or unavailable evidence
cannot unlock the destination; an inconclusive probe is not repeated in the run.

`impact` stops at a high-impact outcome; `coverage` continues until its threshold
or another terminal condition. Method coverage uses unique entered methods over
the configured surface's complete canonical method set, or the explicit target
method alone. This denominator stays fixed across primary conditions. The
optional artifact/event `workflow` object exposes the protocol, visit count and
limit, policy, target, method coverage, and stop reason. TESIS Web displays these
separately from matrix-coordinate coverage and retains legacy iteration labels.

Candidate and validation histories remain append-only. Validation receipts own
a visit ID; `active_payload_candidates[method]` holds the current visit's ordered
accepted IDs. Execution and routing use that active set, while old evidence
references keep their original validation indices. Static AKG consumers reuse
one frozen, prevalidated topology and receive independent payload profiles.

Fresh durable executions allocate a new graph thread. Coordinate metadata points
to the actual thread used for explicit resume and binds the effective role/model
settings, stop rules, scoring inputs, fixture and protocol. Older checkpoint
contracts fail closed. Large audit entries are content-addressed once under
`checkpoint-audit/` beside SQLite; the serializer verifies and restores them for
snapshots, pending writes, and resume. Retain that directory with its database.
Restored model receipts preserve execution/call identity and count as prior work;
they do not emit new provider-call events or trigger new requests.

Method agents retain their own verification boundary. The shared update records
every decision; the runner preserves graph history and sanitized validated
`method_execution_inputs`. Replay uses `evaluation.payload_replay` to revalidate
an unchanged queue against fresh sessions without provider calls. Rejected or
changed queues stop before HTTP and diagnostic artifacts link the source/code
hashes. The candidate history remains append-only; executable queues follow the
ordered validation receipts. Replay compares membership, values, provenance,
and budget independently of fresh ranking, retains saved execution order, and
applies the `ExploitationState` reducers to method and scorer updates.
Revalidation restores receipt ownership for the saved active visit and
narrows that visit's active IDs when replaying a subset. Earlier-visit receipts
keep their original indices. Completed checkpoint resumes write `.resume.json`
receipts, which both TUI artifact scanners and TESIS Web exclude from run lists.
Checkpoint resume starts its event cursor after historical receipts, so only fresh
validation can capture another pre-execution input.
Replay manual sheets contain only candidates linked to fresh response evidence,
with `manual_scoring_scope: fresh_replay_execution`. Historical scores and
evidence remain in the reduced final state and linked source artifact; a rejected
replay queue produces no manual rows. The export helper is included in code hashes.

The frozen scoring.v4 matrix exposed an ablation limitation: mutation-only
agents can emit internal probe responses without candidate IDs, and nine saved
queues lacked the probe stage required for replay. Revalidation stopped these
queues before HTTP. Nine matched hybrid controls retained complete queues and
ran with zero provider calls. This evidence gap remains documented in the
[completed, scope-limited acceptance handoff](../completed/HANDOFF_SCORING_V4_RANKING_ORACLE_ACCEPTANCE_2026-10-10.md);
saved inputs must not be supplemented with fresh seeds during replay.

Recon, destination and method visits freeze versioned, bounded detection
controls in `probe_controls`, including approved seed-derived and synthetic
controls. Their recorded scope, hashes, budgets and validation receipts persist
in checkpoints and method-input snapshots. Control IDs survive principal-specific
resolution and link request evidence to the matching frozen validation; failed
transport cannot establish a negative precondition. Independent detection
controls and candidate-derived verification controls stay outside exploit
candidate budgets and scoring denominators. Replay revalidates recorded
controls and the saved candidate queue without fresh provider calls, rejecting
tampering before HTTP. Missing historical controls remain incomplete.

Permission oracle coverage requires allowed and denied controls for the assessed
object/action, with independently matching principal identities. Controls may
use different principals with known permission decisions on that resource.
Unrelated controls cannot establish permission proof.

Oracle collection preserves the original principal and session fingerprints.
Fresh session replay identities belong to `candidate_replay`; collectors do not
overwrite execution receipts. Frozen protocols and collected sources are
distinguished before scheduling controls, so repeating collection does not send
more requests. Collected verdicts must resolve to their hash-validated frozen
parent protocol. Conflicting attestations remain unassessed.

Explicit permission denials and rejected credentials can carry independent
`negative_attestations`, linked by `negative_oracle_ref`. Permission negatives
require the exact candidate resource, explicit DVWA read-API or HTTP 403 denial, verified
principal, allowed admin and denied anonymous controls. Session negatives
require an explicit credential rejection in the original execution response,
rejection in a fresh session and a separately verified valid identity. Token
errors, CAPTCHA and unevaluated forms cannot establish credential rejection.
Missing markers, failed transport and disagreement between execution and replay
remain pending. Negative evidence never enables an AKG route. Dependency
collectors retain failed controls, including destinations available without the
source, without awarding causal credit. Extracted plaintext can be controlled
at the dictionary-login destination. When extraction returns multiple pairs,
controls and material fingerprints use the exact pair parsed from the consumed
destination candidate; password hashes remain unconsumable.

Current permission evidence is verified only under the canonical
`permission-outcome-bound` semantics. The producer and consumer share one
outcome classifier: transport failure, HTTP 5xx and ambiguous responses are not
denials, and a login redirect is recognised only with a successful page or
redirect status. A recorded prospective plan identity independently requires
current semantics, so removing or changing the document's own marker cannot
select the weaker historical path. Legacy documents without the current outcome
fields decode read-only only when their frozen epoch/source identity, fixture/
protocol and parent protocol binding are present; a recorded HTTP 5xx or a
denied label on a login URL is refused there too.

The permission collector recognizes explicitly frozen user IDs and literal
dot-segment path aliases when they resolve to the same HTTPX request path. It
keeps the original object identity in the receipt. Force-browse visits suppress
repeated requests for those equivalent paths. A source-bound destination probe
measures missing Access Control eligibility in a fresh non-admin session before
selecting a chain; it is independently validated, bounded and logged, and does
not earn exploit credit. The configured protocol in `config/oracles/` is pinned
to the locally verified fixture and must be re-established for another fixture.
When multiple routes branch from a source, `akg_path` retains its connected
traversal; the separate branch is recorded in `current_chain` and the route's
`chain_history` rather than introducing an edge that does not exist in the AKG.

## Scoring evidence and route completion

The `runtime-scoring` contract uses the existing provisional scorer, five
component dimensions and weighted `Srun`. The published weights and contract
identities have one owner in [scoring_contracts.py](</home/kevin/coding/tesis/core/scoring_contracts.py>);
final `thesis-scoring` receipts remain independently evidence-gated. Common
selection grading records forced, model/orchestrator, deterministic fallback and
AKG route origins before execution, with destination-surface viability and a
visit ID. Agents emit candidate-specific verified grades at their existing
verification boundaries. Shared updates append verifier and scoring decisions,
preserving winning candidate/exploitation evidence and later negative decisions.
The post-method router reads merged outcomes and records route lifecycle and
dependency receipts. Actual source consumption plus downstream confirmation
earns destination chain credit; hashes, unrelated static logins, and visibility
without a permission oracle retain zero.

Output events carry producer and method/visit scope. Discarded recon navigation
and external page references remain observable without an output penalty.
Payload/request/redirect violations
stay blocked; the HTTP wrapper captures violations even if an agent handles the
exception. Output aggregation uses minimum within a method, including run-wide
HTTP penalties. Composite entries are recomputed from stored components.
`state.v2` identifies the changed reducer/checkpoint contract.

Terminal exports retain sanitized chain, credential, attempt and payload inputs,
scoring decisions, verifier history and response/timing evidence. Route metadata
uses telemetry `payload`. Manual rows point to the receipt and verifier earning
a candidate maximum, with later decisions separate. Fresh diagnostic replay rows
remain limited to fresh evidence. Historical derived repairs remain linked to
source hashes in their saved artifacts, with missing legacy terminal inputs
explicitly retained as gaps. The archived-only alternate rescoring implementation
was removed on 2026-11-05; historical reading uses the maintained artifact and
receipt readers, not execution of the old repair algorithm.

Error SQLi recognizes the complete DVWA `<pre>` duplicate-entry envelope for
`dvwa0` or `dvwa1` and `group_key`, alongside XPath and structured credential
leaks. Generic duplicate values, other keys, prose, and failed HTTP responses
receive no duplicate-entry extraction credit.

Profile ranking records `candidate_budget_exceeded` for valid candidates that
do not fit the executable queue. Their provenance remains available, execution
is excluded, and manual scores remain null.

Boolean false-branch extraction also requires a complementary true response
from the same expression, because suppressed SQL errors share DVWA's missing-ID
body. Unrecognized or failed complementary controls receive no extraction
credit. Timing verification shares the validator's bounded numeric `SLEEP`
parser, including exponents, signs, decimal forms, and normalized comments.
Comments retain token separation, so `AND/**/SLEEP(3)` is measured correctly
and an oversized delay with the same spelling is rejected before transport.

High regular SQLi uses POST to `sqli/session-input.php` followed by GET of
`sqli/`; failed submissions stop the transaction. High blind SQLi sets the
encoded `id` cookie and GETs `sqli_blind/`. Brute-force confirmation requires
HTTP 200, accepted tokens, and login content. Recon measures bounded credential
probes before asserting `no_rate_limit`, and does not label admin low privilege.
The current access-control agents lack an independent authorization control;
content-only observations remain unverified (score at most 2) and do not emit
confirmed nodes/outcomes.

A terminal orchestrator stop can clear the active selection. The scorer uses
the last method verifier decision in that case, retaining its selected-method
identity and all six score dimensions without another execution. A stop before
any method executes remains an empty result.

Low/medium brute-force probes require both threefold relative latency and
100 ms absolute growth for timing-based throttle inference. Explicit throttle
responses still stop execution; high-level random delay is excluded from the
relative heuristic.

## Terminal status contract

`core/run_status.py` owns canonical validation, conservative evidence
classification, legacy reads, and matrix status mapping. Typed fields live in
`core/state.py`; checkpoint snapshots retain them. The graph topology and
method execution behavior are unchanged.

`execution_status` is `completed`, `failed`, or `interrupted`.
`security_outcome` is `confirmed`, `no_finding`, `unconfirmed`, or `fixture_limited`.
Separate structured reasons carry `code`, `detail`, and `evidence_refs`.
The runner classifies exported evidence after applicable oracle evidence is
attached. Scorer/orchestrator/chaining updates may carry preliminary evidence
classification; the terminal artifact is authoritative. Method error handlers
retain typed failure metadata through `make_update` even before response
evidence exists. Classification includes candidate-linked complementary control
references and retains uncertainty for tried candidates missing responses.
Cancellation reducers consume the launcher's canonical terminal fields and
refresh the evidence region. Existing verifier
thresholds, proof ceilings, and final scoring gates remain in effect.

A normal terminal point without confirmation is a completed execution. Provider,
target request, unexpected runtime/resume, and primary artifact failures remain
failed; explicit cancellation remains interrupted. A later error retains earlier
method evidence, so failure and confirmation can coexist. A skipped coordinate
has null execution status and does not count as an executed outcome.

Both fields flow through run/failure artifacts, reports, matrix child events and
aggregates, manifests, journals, descriptors, and review receipts. TUI lifecycle
indicators follow execution, with the security result and its reason displayed
separately. The matrix parent keeps its identity and cannot be terminalized by
child `run.*` events.

`status=success|error|cancelled` remains a lifecycle compatibility alias.
Legacy `task_result` and `incomplete_reason` remain available to older consumers.
Historical artifacts are never rewritten; a legacy incomplete error needs a
normal terminal trace, complete required provider calls, and no failed request
evidence before it can be attributed to completed execution. Unknown attribution
remains null/unknown. See [the artifact contract](summary_en.md#execution-status-and-security-outcome)
and [the Indonesian contract](summary_id.md#status-eksekusi-dan-hasil-keamanan).

## Offline observer projection

[`observer-projection.v1`](observer_projection.md) is the additive transport contract for the web observer. `ArtifactRepository.catalog()` exposes `tesis/artifact_catalog.py` without changing existing TUI discovery APIs. The catalog reads explicitly configured source/review roots, checks real-path containment, hashes original bytes, retains standalone/embedded child membership, and reports ambiguous identities and unavailable detail files. Reviews and sidecars are never coordinate records.

`evaluation/observer_reviews.py` validates separate Human/AI workflows using existing evidence/decision readers, frozen config/method/rubric bindings, and receipt arithmetic. `evaluation/observer_export.py` serializes grouped metadata with the current `core/run_status.py` classifier and `evaluation/metrics.py` readers. The CLI is `python -m tesis export-observer`; it makes no HTTP/provider calls, performs no scoring finalization, and publishes only a new derived file under `results/`. Classifier/code hashes and all input byte hashes identify the export epoch. The web observer reads the projection and revalidates sources; it never launches the exporter.

`write_json_report` publishes primary, manifest, matrix and review JSON with a unique same-directory temporary file, flush/fsync and atomic replacement. Failure preserves the previous complete file and propagates the exception. Existing descriptor publication and append-only runtime journals retain their contracts. Manifests now declare parent identity and available invocation-owned journal/snapshot references with one-based indexes; the DTO uses explicit zero-based coordinate indexes.

## Chapter 3 epoch and evidence fields (2026-10-28)

New execution artifacts add a non-rewriting identity layer. The root carries `experiment_block` (`selection|forced`), `policy_epoch` (`epoch_id`, policy/payload/control/budget/workflow/graph/state/schema versions, optional `source_hashes_sha256`), `payload_policy_version`, `control_policy_version`, `budget_policy_version`, `experiment_policy_version`, `readiness`, `candidate_lifecycle`, `candidate_budget_receipts`, `selection_rejections`, `model_call_requirements`, `chain_assessment`, `control_events`, `quarantined_visits`, `payload_generation_opportunities`, `scoring_policy`, and `score_epoch`. The frozen `config` repeats the block, scoring policy epoch, token price schedule, source hash, policy versions, `scoring_policy_version`, and `metrics_epoch`. `timing` separates `wall_time_ms`, `summed_role_call_duration_ms`, and `non_call_overhead_ms`. Root `composite_score_status` is `runtime-provisional`; `thesis_scoring_status` remains `pending_review` until a separate validated final thesis receipt exists. No historical artifact is rewritten or silently upgraded.

`readiness` is a fail-closed receipt with requested/observed level, authentication, endpoints/token, fixture/protocol, session, setup state, structured reasons, and fixture-restoration equivalence. `candidate_lifecycle` is append-only (`generated|valid|queued|executed|stopped_before_execution|budget_excluded|rejected`) and `candidate_budget_receipts` is derived per method/visit; detection/verification controls have their own request budgets. `selection_rejections` records a rejected forced/automatic choice with `decision_origin` and `candidate_set_source`. `model_call_requirements` binds required roles to method/visit/call, and `chain_assessment` separates `not_run`/`insufficient_evidence` from a proved absence. `observation_facts` and derived `precondition_status` keep scoped history; endpoint discovery alone is not proof.

Matrix aggregates never average across conditions, blocks, payload modes, targets, fixtures, protocols, or policy epochs: the group key contains those axes plus the recorded policy epoch, and the aggregate declares its grouping and provisional score epoch. Runtime aggregates are operational only; thesis summaries consume compatible final Human/AI receipts through the public `receipt_compatibility_key`, keep planned/error/pending/unassessable counts, and never zero-fill. The artifact repository exposes `experiment_condition`, `experiment_block`, `target_method`, `repeat_index`, and `policy_epoch` filters without changing legacy discovery.

Offline validation is limited to configuration, graph/AKG compilation, payload-mode contracts, template coverage, and prompt/schema manifests. Live readiness, DVWA state, provider availability, and fixture restoration require separate authorized evidence. `token_price_schedule` accepts `input_per_million`/`output_per_million` and optional cache categories, is validated by `evaluation.research_metrics.validate_token_price_schedule`, and is never inferred from a historical epoch.

The two-block study is declared by `config/research/chapter3_study.json` and operated by `evaluation/research_plan.py` (`freeze-profile`, `plan`, `run`) with `evaluation/research_analysis.py` (`chapter3-analysis.v3`, `compare_receipts` grouping, declared exploratory condition/model Mann–Whitney comparisons and supplementary paired statistics). The same commands are exposed as `python -m tesis study …`. Plans freeze config/profile/oracle/price/policy/source/fixture/protocol identities and refuse drift. The separate fixed-method coverage planner is [method_matrix.py](</home/kevin/coding/tesis/evaluation/method_matrix.py>); its two-payload-mode design is not the declared two-model primary experiment. Historical artifacts remain unchanged.

The 2026-10-31 primary-study declaration
`config/research/autoresearch-primary-study-2026-10-31.json` declares only the
selection block: two pinned max-reasoning models, all surfaces and levels,
both hybrid conditions and three repeats (108 coordinates). `research_plan`
supports this declaration and the default two-block study. Epoch manifests
resolve aggregate references relative to the manifest directory, including
aggregates stored inside a block directory.

Readiness requires the configured profile digest and policy epoch to match the
approved declaration, a valid prospective oracle commitment, and live evidence
bound to the exact frozen config digest. Later per-run oracle proof is assessed
separately. Unreadable output roots and directories masquerading as allowed
pre-execution files block readiness. Fixture-equivalence attestations require
complete successful census coverage; matching omissions are not equivalence.
The offline reporters do not collect target or provider evidence.

### Correction release fields (2026-10-28)

`READINESS_NOT_READY` and `RUN_QUARANTINED` are explicit no-call terminal reasons; they retain `execution_status=failed`/`security_outcome=fixture_limited` and are never rewritten to `LLM_NOT_CALLED`. A target-request failure is scoped to the final visit's own candidate exploit/bypass evidence; unrelated controls and earlier visits remain independent limitations. Hybrid provider-generation failures stay operational model-component failures, with the independent security outcome preserved.

Every normal runner/headless artifact carries `source_identity` from the shared `chapter3-source-identity.v1` helper (`identity_version`, `config_sha256`, `source_hashes_sha256`) and `source_hashes_sha256`; missing identity is explicitly provisional, never an `unset` shared epoch. `fixture_restoration_evidence` (`fixture-restoration.v1` operator attestation) and its `fixture_restoration_sha256` are threaded config → runner state → recon/readiness; one shared projection (`tesis.config_fields.normalize_fixture_documents`) accepts a raw document, a list of documents, or a `{"by_level": {...}}` envelope and selects the coordinate's level. Plan provenance (`identity_sha256`, `source_path`, `sha256`) stays outside the attested document, and any such key inside it is rejected. Absence/mismatch leaves restoration `unknown`, pairs unmatched, and never calls a reset endpoint. A quarantined visit is terminal for the current run: an authorized `fixture-restoration.v1` attestation is still required for any continuation, and the runner does not auto-clear quarantine.

Artifacts also carry `recorded_payload_policy` (payload policy version plus the hash-pinned `template.<method>.<level>` registry snapshot), on the artifact root, `final_state`, and each frozen `method_execution_inputs[*].state`. Historical replay validation consumes that recorded snapshot; a missing snapshot is a precise unavailable result, never a re-validation against today's mutable registry. `payload_generation_opportunities` is filtered to `role="payload_generator"` and `receipt_stage="generation"`; `payload_generation_opportunity_coverage` distinguishes recorded coverage from `generation_receipt_missing`, so validation-only evidence is never read as a measured zero opportunities. `http_request_counters` (policy `http-accounting.v1`) carries actual physical request/retry/redirect/failure totals by phase/role/method; evidence-row counts are separate. `payload_generation_opportunities` is generation-stage only and deduplicated by `opportunity_id`; `payload_validation_opportunities` is separate.

Matrix aggregation groups by provider, model, surface, level, mode, condition, block, target, guardrail policy, fixture, protocol, policy versions, source hash, and frozen price-schedule hash. Runtime module-score sums and means appear only under `legacy_runtime` (`mean_module_score_sum`, `score_epoch="runtime-provisional (legacy)"`); empty groups use null with `legacy_runtime.unavailable_reason="no_completed_runs"`. Provider-only rollups and the overall `totals` object are operational counts only (`score_aggregation="not_computed_pooled_coordinates"`), with no pooled metric means. Oracle/verification HTTP is tagged `phase="verification"` with `candidate_verification` or `independent_control` roles inside the same run-scoped counter. Doctor checks only configured single/matrix coordinates; the all-registry template/prompt audit is separate. The derived DOCX replaces only rubric Tables 3.5–3.11; the Markdown revision is the full methodology and DOCX visual layout is unverified.

### Offline score reporting and fidelity (2026-10-31)

New grading is pinned to `thesis-scoring`, rejecting conflicting declarations
instead of selecting an obsolete viable-flag scorer. Known original
`scoring.v4` sources retain a read-only view; neither evaluator nor finalizer may
write under that historical identity. Runtime decisions remain provisional.
Current `scoring-policy` writes pin six ordered source files, including the
shared formula/identity owner, historical-fact registry and verifier. Historical
four-file policies retain their original independent source/epoch anchors;
labels alone never prove compatibility. Original artifact digests remain
separate historical provenance. See the
[contract map](</home/kevin/coding/tesis/docs/reference/canonical-contracts.md>).

`observer_export` publishes primary `graded_scores` and separate legacy
`runtime_scores`, with Human and AI manual-assessment workflows kept distinct.
Recomputed review metrics/policy are labelled `review_queue_current_sources`;
the original artifact's metric/policy documents remain `recorded_artifact`.
Validated pending workflows can expose their reviewed payload mean without a
final composite or receipt. Reviewer score columns are blank; runtime values
live only in `runtime_legacy`. Never-run placeholders have null scores/rates
and explicit unavailable reasons.

Catalogue and repository discovery exclude `_superseded_*` paths, preserving
the archived files. `evaluation/fidelity_ledger.py` is a callable offline
reader/writer, not a runner: it reports component/pending evidence, F1–F8,
final-selection FD1, a separate all-selection metadata census, and the P1
hypothesis order. Unknown causes remain unresolved. Offline readiness never
claims fresh-epoch convergence; synthetic B1–B3 controls never enter run tables.

Request metric readers distinguish conserved physical counts from incomplete
role attribution; the HTTP transport and its recorded capture status are not
changed. Freeze/build/verify reject empty price schedules, and the frozen
config embeds the resolved schedule rather than rebasing a source-relative
JSON filename. This does not supply research ranking judgements or prices.

### Aggregation readers, F3 admission and diagnostics (2026-11-07)

**Receipt epoch population.** `thesis_scoring` emits `receipt_contract:
epoch-bound-receipt` with an `epoch_binding`. `epoch_sha256` is the
repeat-invariant population key; `source_execution_sha256` is per receipt.
`research_analysis` reads that binding and refuses an aggregation row that mixes
bound and historical-unbound receipts or contains different `epoch_sha256`
values. Each receipt is also checked against the plan's experiment epoch, plan
digest, source execution hash, scoring rule/epoch and frozen fixture/protocol.
`source_execution_sha256` is validated per receipt against its own execution
artifact; it is never required to equal another repeat's hash. A prospective plan
sets `epoch_binding_required: true` (or
`receipt_epoch_binding.required: true`) or embeds a six-outcome condition-contrast
declaration; its receipts must carry the frozen `plan_sha256`, and an unbound
receipt, missing plan identity or mismatched plan digest is refused before
aggregation. `build_research_plan` emits the canonical
`epoch_binding_required: true` marker on every new plan, and `verify_plan`
refuses a current-version plan that omits it; historical plans are not
backfilled. Any bound receipt, even under a plan without the prospective marker,
must also match the plan digest and experiment epoch. Historical plans without
the marker remain `historical_read_only`: their unbound receipts are readable in
their recorded epoch but cannot satisfy a current plan. `refuse_epoch_pooling`
refuses a caller that supplies more than one declared epoch to one aggregate.
Historical unbound receipts never become current receipts and are never pooled
across epochs.

**F3 cause admission.** `fidelity_ledger.cause_evidence_problem` is the admission
boundary. A cause needs proof links that substantiate that cause and its
relationship to the deducted run/component/method/candidate/visit/route/control;
a resolved pointer, a bare component value, a pending reason with no scoring
record, an absent control, a candidate count, model provenance/origin alone, a
generic status or a control that succeeded is insufficient. `model_output_quality`
requires a specific evaluated-model output defect (invalid/unparseable output,
unresolved decision references, a failed structural repair or an unusable-output
fallback), a recorded model selection below the ranked/eligible comparison, or a
generated candidate rejected before execution; the defect must belong to the
selected method/candidate scope when the deduction is method-scoped.
`fixture_infeasible` requires a complete measured negative whose required
verdicts are all negative, all assessed edges closed by static AKG or proved
source-material evidence, or a denial bound to principal, object/action,
independent policy, matched positive control and response; a numeric component in
the same run contradicts a measured-negative null. A completed successful route
is never an ordering defect, a bare method-labelled denial is never fixture
neutralisation, and a ceiling bound to another dimension is never proof for this
component. The optional `dimension` argument binds the cause to the deducted
run/component. Decisions collapse to one per (run, component); additional
candidate-level rows become secondary causes and proof links. `baseline_audit`
retains a rejected proposal under `accounting.rejected_causes` and leaves the
component unresolved. Historical F3 figures are not rewritten.

**Supplementary diagnostics.** `research_diagnostics.build_diagnostics` computes
coverage, score distribution, local-exploit, participation, chain-depth, payload,
control, output, efficiency and repeat-stability readings with explicit units,
numerators, denominators, provenance and unavailable reasons. The maintained
producer adapter is `research_diagnostics.diagnostic_record`: it accepts one
analysis observation plus the saved execution artifact, its receipt and the
scorer's `review_queue`. It validates the receipt shape, five finite in-range components,
positive integer denominator, candidate-grade mean, `numerator`,
`Spayload_final`, `Spayload` component, weighted `Srun` arithmetic under the
declared four-decimal rounding, execution identity and source hash before the
receipt can count as final. A pending, unvalidated or identity-mismatched
receipt is refused. The adapter preserves recorded experiment/plan/source/
execution/coordinate/repeat identity through aggregation; a conflicting recorded
epoch or plan identity is refused, an exact duplicate execution is deduplicated,
and duplicate coordinate/repeat conflicts or mixed-epoch records are explicitly
excluded and listed. `final_score_coverage` cannot exceed its planned denominator
or go negative. Historical unbound receipts remain readable as explicitly
read-only evidence; the adapter never invents a plan or backfills an epoch.

Candidate denominators deduplicate by candidate ID per coordinate and require
explicit `eligible: true`; static seeds are not generated/model output. Generated
validity comes from artifact provenance plus dispositions and is cross-checked
against the model-candidate execution rate. Participation comes from the scorer's
`review_queue.causal_participation`: `verified`, `not_participating` and
`conflicting_lineage` are complete assessments, `unavailable` and
`local_proof_below_3` stay unavailable, and a locally unassessable coordinate is
reported outside the participation denominator. Control events are
denominator-scoped to sent requests with physical telemetry; detection signals,
explicit denials, redirects, no-signal, control errors and unknowns are separate,
and a run-level measured negative is reported separately. Output roles exclude
evaluator-only records; invalid JSON and invalid output are distinct. Efficiency
uses only complete validated receipt telemetry; a missing telemetry field is
unavailable, never zero, and a reported request/token subtotal is explicitly
scoped to executions with complete telemetry. These readings never enter `Srun`
and never replace the declared rank-sum family.

**Cross-owner producer requirements.** A prospective receipt can bind a plan only
if the runner records `research_plan_identity: {plan_sha256, epoch_id}` (or
`plan_identity`) in the execution artifact, or embeds the frozen `research_plan`.
The runner must also preserve the artifact fields the adapter reads
(`payload_provenance`, `candidate_dispositions`, `control_events`,
`llm_performance`, `chain_assessment`, `chain_history`). The scorer must expose
`components`, `candidates`, `component_evidence_refs`, `selection_evidence` and
`causal_participation` in `review_queue`, and emit `receipt_contract` plus
`epoch_binding` in new receipts. The reader does not infer a plan identity from a
directory or recompute scorer participation for reporting.

**Rank-sum family and integrity guards.** Condition and model contrasts consume a
source-bound six-outcome family declaration from the frozen plan's
`research_config` (path plus SHA-256, exact family fields). Analysis re-hashes the
declared source, requires the plan timestamp to precede the earliest final
receipt, and refuses a prospective plan with a missing, mismatched or late
declaration. A historical plan without such a declaration is reported as
`historical_unverified` and labelled a recomputation diagnostic; no software flag
or arbitrary nonempty text is treated as preregistration. Reports carry raw and
adjusted p, actual n, medians, inclusive-quartile IQR and signed rank-biserial
effect. Missing p-values keep null adjusted values and never shrink the declared
family size; Holm uses family size six and an unavailable hypothesis never
receives adjusted significance. Paired Wilcoxon and bootstrap intervals remain
separate supplementary families. Grader-identity helpers in `research_analysis`
use explicit unavailable/mismatch returns rather than assertions, so optimised
execution cannot silently treat a malformed identity as compatible. Scorer
finalisation guards remain the scorer owner's contract; tests that use `assert`
as preconditions are not production integrity guards.
