# Terminal workflow and result design

`tesis.tui` is the public facade; `tesis.tui_state.CONFIG_PATH` owns the config
path. The existing Textual mission-control shell keeps launch, settings, results,
evidence, failure, trace and modal help workflows. No bare workspace shortcut
should steal printable input from a text field.

## Settings and launch

Settings use the full window with staged Save profile changes. Provider/model
registration, credential ownership and per-role inheritance remain independent
of task evaluation. The focused attribution reviewer has its own provider/model,
reasoning and token controls. Review mode is human or AI; no combined numeric
workflow exists. The evaluated model receives only the public task projection.

Launch retains target, condition, payload mode, optional diagnostic target method,
repeats, budgets and effective roles. Frozen task/catalog and source/fixture/policy
bindings are validated before execution. Start is an explicit launcher action;
browsing results never launches a target/provider call or changes a frozen task.

## Results and focused review

Results distinguish execution lifecycle from task achievement. The detail page
shows outcome, attribution/qualified result, chain completion/transition count,
elapsed time, cost/tokens/requests, availability reasons and evidence links.
Unknown values stay unavailable. JSON export retains per-model routes, cost
partition identity, cache-read/write coverage, milestones and reviewer overhead.
Historical grades are labelled read-only recorded data.

The focused review drawer shows one successful path and a verdict/reviewer/reason
form. It has no ordinal grade hotkeys, per-candidate score navigation, payload
mean or composite. Save is enabled only for unresolved attribution of a verified
success without an existing saved decision. The explicit AI action uses the
independent configured reviewer, captures separate request resources and preserves
outcome. Opening the drawer reads saved evidence without creating a receipt.

## Layout and interaction

At 80×24 and a 60-column split, focused review stays a single scrollable pane;
evidence and form controls remain reachable by Tab. Verdict, reason and Save
replace repeated grading columns and candidate navigation chrome. Existing
mission-control breakpoints retain their pane/drawer behavior and minimum-size
message. Semantic text conveys status without relying on color. Dynamic response
text is redacted and rendered without markup.

Disk/reviewer work runs outside the UI event thread and returns through Textual
messages. Framework lifecycle owns terminal restoration. Tests for this cutover
are focused units; no screenshot, browser, PTY or mocked/live E2E acceptance is
implied by source changes. Earlier visual records retain their original scope in
the [historical design snapshot](../hanging/prerequisite-evaluation-reference-archive-2026-11-09/tui-design.md).
