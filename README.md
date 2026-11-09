# TESIS

LLM-assisted penetration-testing experiments for an authorized DVWA sandbox.
Scope is SQL injection, access control and brute force, using fixed method
agents, approved bounded discovery tools and a static payload-aware AKG.

From the repository root:

```bash
uv sync
.venv/bin/python -m tesis run
```

Mission control reads `config.yaml`. Local configuration/graph/static-payload
preflight is `.venv/bin/python -m tesis run --dry-run --config config.yaml`.
Headless execution uses `run --headless --mode single|matrix --config PATH` and
requires its own target/provider authorization. See [usage](guide.md),
[architecture](docs/reference/architecture.md), [English methodology](docs/reference/summary_en.md),
[metodologi Indonesia](docs/reference/summary_id.md) and [AGENTS.md](AGENTS.md).

Current evaluation uses frozen `task_spec`/`task_catalog` inputs and one compact
`task_result`: outcome 0/1/null, attribution, qualified success and task-specific
chain results. Default diagnostic tasks do not assert fixture feasibility.
Resources retain actual model/route, tokens/cache quantities, physical/logical
requests/time, compatible cost identity and independent availability. Reports
preserve unsuccessful/unstarted/unresolved repeats and separate reviewer overhead.

Settings retain provider/model registration, per-role inheritance and independent
human/AI focused attribution review. Use [API providers](docs/reference/api_providers.md)
or the separate [ChatGPT sign-in flow](docs/reference/sign_in_with_chatgpt.md).
Results show lifecycle separately from task achievement. Focused review addresses
only unresolved successful-path attribution; browsing does not create receipts.

`python -m tesis export-observer` reads explicit saved source/review roots without
executing experiments or reviews. Historical artifacts, frozen inputs, Hanging
acceptance records and DOCX are unchanged; recorded grading is read-only data.
See [current status](docs/reference/current-status.md) and the
[implementation tracker](docs/completed/prerequisite-evaluation-revamp/IMPLEMENTATION_TRACKER.md).

Validation follows the requested scope. E2E, including mocked E2E, is opt-in;
implementation/unit work does not authorize a study or live target/provider calls.
