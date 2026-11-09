"""Declared-block planning controls: selection-only studies and plan integrity.

Every config, profile, oracle and provider below is synthetic and offline.  No
provider, DVWA, matrix runner or live request is touched; the runner-iteration
checks replace ``_run_block`` entirely.
"""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from core.historical_contracts import HISTORICAL_CONTRACT_NAMES
from core.state import METHODS_BY_SURFACE
from evaluation import research_plan
from evaluation.research_plan import (
    BLOCKS,
    PRIMARY_REASONING_EFFORT,
    build_research_plan,
    load_research_config,
    verify_plan,
)
from tesis.artifact_catalog import ArtifactCatalog
from core.evaluation_contracts import default_task_spec, freeze_task_spec

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
STUDY_PATH = REPOSITORY_ROOT / "config/research/autoresearch-primary-study-2026-10-31.json"
EPOCH = "autoresearch-primary-2026-10-31"
DEEPSEEK_PROFILE = "river-ai__deepseek-ai-deepseek-v4-1-flash-1017_15efb2abf693"
LUNA_PROFILE = "openai_codex_auth"


def _fixture_metadata():
    return {'fixture_id': 'unit-fixture', 'protocol_version': 'unit-protocol', 'candidate_budget': 12}


def _task_catalog():
    return {f'{surface}:{level}': freeze_task_spec(default_task_spec(
        surface=surface, fixture_id='unit-fixture', protocol_version='unit-protocol',
        target_url='http://localhost/DVWA', security_level=level), frozen_at='2026-01-01T00:00:00+00:00')
        for surface in METHODS_BY_SURFACE for level in ('low', 'medium', 'high')}


def _schedule() -> dict[str, Any]:
    return {
        "schedule_id": "offline-planner-control",
        "version": 'token-prices',
        "currency": "USD",
        "effective_at": "2026-09-01T00:00:00+00:00",
        "prices": {
            "offline/model": {"input_per_million": 1.0, "output_per_million": 2.0},
        },
    }


def _resolved_config(
    profile: dict[str, Any],
    *,
    deepseek_effort: str | None = PRIMARY_REASONING_EFFORT,
    luna_effort: str | None = PRIMARY_REASONING_EFFORT,
) -> SimpleNamespace:
    models = {
        DEEPSEEK_PROFILE: SimpleNamespace(
            provider="openai_compatible",
            model_name="deepseek-ai/DeepSeek-V4.1-Flash-1017",
            reasoning_effort=deepseek_effort,
        ),
        LUNA_PROFILE: SimpleNamespace(
            provider="openai_codex_auth",
            model_name="gpt-6-luna",
            reasoning_effort=luna_effort,
        ),
    }
    return SimpleNamespace(
        token_price_schedule=_schedule(),
        payload_mode="hybrid",
        task_catalog=_task_catalog(),
        scoring_oracles=[],
        evaluation_contract="task-evaluation",
        scoring_mode="ai",
        fixture_id=profile["fixture_id"],
        protocol_version=profile["protocol_version"],
        candidate_budget=profile["candidate_budget"],
        scoring_policy_epoch={"epoch_id": EPOCH},
        models=models,
        providers=[DEEPSEEK_PROFILE, LUNA_PROFILE],
        provider=DEEPSEEK_PROFILE,
        levels=["low", "medium", "high"],
        surfaces=["sqli", "access_control", "brute_force"],
        evasion_enabled=True,
        evasion_mode="reactive",
    )


def _write_config(tmp_path: Path) -> Path:
    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        "reasoning_catalog:\n"
        "  deepseek-ai/DeepSeek-V4.1-Flash-1017: [low, max]\n"
        "  gpt-6-luna: [low, max]\n",
        encoding="utf-8",
    )
    return config_path


def _binary_family() -> dict[str, Any]:
    return {
        "stratum": "model x surface x level",
        "contrast": "linear_hybrid vs akg_guided_hybrid",
        "outcomes": list(research_plan.CONDITION_CONTRAST_OUTCOMES),
        "multiplicity": research_plan.CONDITION_CONTRAST_MULTIPLICITY,
        "family_size": 2,
        "analysis_method": "paired_exact_binary",
        "missing_outcome_policy": research_plan.CONDITION_CONTRAST_MISSING_POLICY,
        "declaration_source": (
            "frozen research_config hashed into the plan before selection"),
        "supplementary_families": list(
            research_plan.CONDITION_CONTRAST_SUPPLEMENTARY_FAMILIES),
    }


def _study_document(**overrides: Any) -> dict[str, Any]:
    document: dict[str, Any] = json.loads(STUDY_PATH.read_text(encoding="utf-8"))
    # Fresh synthetic launch input, not a rewrite of the dated source.
    document["research_config_version"] = research_plan.RESEARCH_CONFIG_VERSION
    document["fixture_restoration"] = None
    document["frozen_inputs_required"] = list(research_plan.REQUIRED_FROZEN_INPUTS)
    document["design"]["multiple_comparisons"] = (
        research_plan.CONDITION_CONTRAST_MULTIPLICITY)
    document["design"]["condition_contrast_family"] = _binary_family()
    document["design"]["repeat_handling"] = "retain_every_repeat_no_best_repeat_selection"
    document["design"]["independent_matched_pairs"] = True
    document.update(overrides)
    return document


def _write_study(tmp_path: Path, document: dict[str, Any]) -> Path:
    path = tmp_path / "study.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


def _symlink_or_skip(link: Path, target: Path) -> None:
    try:
        link.symlink_to(target, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("filesystem cannot create a directory symlink")


@pytest.fixture
def offline(monkeypatch, tmp_path):
    monkeypatch.setattr(research_plan, "_repository_root", lambda _path: tmp_path)
    from foundation.payload_snapshot import snapshot_hash
    registry, manifests = {'unit-template': {'target_param': 'id'}}, {'unit-prompt': {'version': 'unit'}}
    snapshot = {'snapshot_version': 'payload-policy-snapshot', 'policy_version': 'unit-policy',
        'payload_policy_version': 'unit-policy', 'template_registry_version': 'unit-registry',
        'template_registry': registry, 'template_registry_sha256': snapshot_hash(registry),
        'prompt_manifests': manifests, 'prompt_manifests_sha256': snapshot_hash(manifests)}
    snapshot['snapshot_sha256'] = snapshot_hash(snapshot)
    monkeypatch.setattr(research_plan, 'payload_policy_snapshot', lambda: copy.deepcopy(snapshot))
    return tmp_path


def _build(monkeypatch, tmp_path, config_path, *, study=None, output_epoch=None,
           config=None):
    profile = _fixture_metadata()
    resolved = config or _resolved_config(profile)
    monkeypatch.setattr(research_plan, 'load_task_catalog', lambda _: resolved.task_catalog)
    # This suite tests plan arithmetic/binding, not independent fixture truth.
    monkeypatch.setattr(research_plan, 'fixture_availability', lambda *_: {'status': 'valid', 'reason': 'unit_validation_stub'})
    monkeypatch.setattr(
        research_plan,
        "load_and_resolve_config",
        lambda **_kwargs: resolved,
    )
    study_path = study
    if study is not None:
        document = json.loads(Path(study).read_text(encoding="utf-8"))
        if Path(study).resolve() == STUDY_PATH.resolve():
            # A fresh launch fixture may reuse declared axes, not an original
            # historical namespace. Explicit custom/invalid schemas stay intact.
            document["research_config_version"] = research_plan.RESEARCH_CONFIG_VERSION
            document["frozen_inputs_required"] = list(research_plan.REQUIRED_FROZEN_INPUTS)
            document["design"]["multiple_comparisons"] = (
                research_plan.CONDITION_CONTRAST_MULTIPLICITY)
            document["design"]["condition_contrast_family"] = _binary_family()
            document["design"]["repeat_handling"] = "retain_every_repeat_no_best_repeat_selection"
            document["design"]["independent_matched_pairs"] = True
        # The synthetic repository has no operator fixture documents; the
        # evidence-binding path is covered separately against real files.
        document["fixture_restoration"] = None
        document["frozen_inputs_required"] = list(research_plan.REQUIRED_FROZEN_INPUTS)
        study_path = _write_study(tmp_path, document)
    return build_research_plan(
        config_path=str(config_path),
        output_epoch=str(output_epoch or tmp_path / "results/runs" / EPOCH),
        epoch_id=EPOCH,
        research_config_path=str(study_path) if study_path else None,
    )


# --------------------------------------------------------------------------- #
# study contract
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize(
    ("blocks", "match"),
    (
        ({}, "at least one execution block"),
        (
            {"forced": {"target_method": "per_method", "unit": "coverage"}},
            "must declare the selection block",
        ),
        (
            {"selection": {"target_method": "per_method", "unit": "x"}},
            "must declare target_method=None",
        ),
        (
            {
                "selection": {"target_method": None, "unit": "x"},
                "forced": {"target_method": None, "unit": "y"},
            },
            "must declare target_method='per_method'",
        ),
        (
            {
                "selection": {"target_method": None, "unit": "x"},
                "other": {"target_method": None, "unit": "z"},
            },
            "unknown execution blocks",
        ),
        (
            {"selection": {"unit": "missing target"}},
            "must declare target_method",
        ),
    ),
)
def test_study_rejects_forced_only_empty_or_malformed_blocks(
    tmp_path, blocks: dict[str, Any], match: str,
):
    path = _write_study(tmp_path, _study_document(blocks=blocks))

    with pytest.raises(ValueError, match=match):
        load_research_config(path)


def test_study_rejects_shrunk_or_ordinal_endpoint_family(tmp_path):
    for field, value in [('outcomes', ['outcome_success']), ('family_size', 6),
                         ('analysis_method', 'paired_wilcoxon'), ('missing_outcome_policy', 'drop missing')]:
        document = _study_document()
        document['design']['condition_contrast_family'][field] = value
        with pytest.raises(ValueError):
            load_research_config(_write_study(tmp_path, document))


@pytest.mark.parametrize(
    ("field", "values"),
    (
        ("levels", ["low", "low", "high"]),
        ("surfaces", ["sqli", "sqli", "brute_force"]),
    ),
)
def test_study_rejects_duplicate_axes(tmp_path, field, values):
    path = _write_study(tmp_path, _study_document(**{field: values}))

    with pytest.raises(ValueError, match="unique"):
        load_research_config(path)


def test_study_rejects_non_max_model_reasoning(tmp_path):
    document = _study_document()
    document["model_profiles"][0] = {
        **document["model_profiles"][0], "reasoning_effort": "low",
    }
    path = _write_study(tmp_path, document)

    with pytest.raises(ValueError, match=PRIMARY_REASONING_EFFORT):
        load_research_config(path)


@pytest.mark.parametrize("output_root", ("../runs/x", "/tmp/runs/x", "results/x", "results/runs"))
def test_study_rejects_unbounded_output_root(tmp_path, output_root):
    path = _write_study(tmp_path, _study_document(output_root=output_root))

    with pytest.raises(ValueError):
        load_research_config(path)


# --------------------------------------------------------------------------- #
# builder
# --------------------------------------------------------------------------- #

def test_selection_only_plan_emits_exactly_108_coordinates(monkeypatch, offline):
    config_path = _write_config(offline)

    plan = _build(monkeypatch, offline, config_path, study=STUDY_PATH)

    assert set(plan["blocks"]) == {"selection"}
    assert "forced" not in plan["blocks"]
    assert "forced" not in plan["planned_counts"]
    assert plan["planned_counts"] == {"selection": 108, "total": 108}
    assert plan["output_root"] == f"results/runs/{EPOCH}"
    rows = plan["blocks"]["selection"]
    assert len(rows) == 108
    assert len({row["coordinate_id"] for row in rows}) == 108
    assert [row["coordinate_index"] for row in rows] == list(range(108))
    assert {row["provider"] for row in rows} == {DEEPSEEK_PROFILE, LUNA_PROFILE}
    assert {row["reasoning_effort"] for row in rows} == {PRIMARY_REASONING_EFFORT}
    assert {row["target_method"] for row in rows} == {None}
    assert {row["status"] for row in rows} == {"planned"}
    assert {
        (row["surface"], row["security_level"], row["experiment_condition"])
        for row in rows
    } == {
        (surface, level, condition)
        for surface in ("sqli", "access_control", "brute_force")
        for level in ("low", "medium", "high")
        for condition in ("linear_hybrid", "akg_guided_hybrid")
    }
    assert plan["constraints"]["declared_axes"]["blocks"] == {"selection": None}
    assert plan["web_manifest"]["status"] == "emitted_at_run"

    verified = verify_plan(offline / "results/runs" / EPOCH / "research-plan.json")
    assert verified["plan_sha256"] == plan["plan_sha256"]
    assert verified["planned_counts"] == {"selection": 108, "total": 108}


def test_planned_model_identities_reach_offline_analysis(monkeypatch, offline):
    from evaluation.research_analysis import analyze_plan

    config_path = _write_config(offline)
    plan = _build(monkeypatch, offline, config_path, study=STUDY_PATH)
    empty_sources = offline / "empty-sources"
    empty_sources.mkdir()

    report = analyze_plan(
        plan, source_roots={"empty": empty_sources}, review_roots={},
    )

    assert report['planned'] == len(report['rows']) == 108
    assert report['status_counts'] == {'unstarted': 108}
    assert {row['coordinate']['provider'] for row in report['rows']} == {DEEPSEEK_PROFILE, LUNA_PROFILE}
    assert len({row['coordinate_id'] for row in report['rows']}) == 108
    assert all(row['outcome_success'] is None and row['qualified_success'] is None for row in report['rows'])
    assert report['extra_runs'] == []


def test_default_plan_still_emits_both_blocks(monkeypatch, offline):
    config_path = _write_config(offline)
    profile = _fixture_metadata()
    config = _resolved_config(profile)
    config.providers = [DEEPSEEK_PROFILE]
    config.provider = DEEPSEEK_PROFILE

    plan = _build(
        monkeypatch, offline, config_path,
        output_epoch=offline / "default-epoch", config=config,
    )

    expected_forced = (
        sum(len(methods) for methods in METHODS_BY_SURFACE.values())
        * 3 * 2 * 3
    )
    assert set(plan["blocks"]) == set(BLOCKS)
    assert plan["planned_counts"] == {
        "selection": 54,
        "forced": expected_forced,
        "total": 54 + expected_forced,
    }
    assert plan["output_root"] is None


@pytest.mark.parametrize(
    ("attribute", "values"),
    (
        ("levels", ["low", "low", "high"]),
        ("surfaces", ["sqli", "sqli", "brute_force"]),
    ),
)
def test_build_rejects_duplicate_configured_axes(monkeypatch, offline, attribute, values):
    config_path = _write_config(offline)
    config = _resolved_config(_fixture_metadata())
    setattr(config, attribute, values)

    with pytest.raises(ValueError, match="unique"):
        _build(
            monkeypatch, offline, config_path,
            output_epoch=offline / "default-epoch", config=config,
        )


def test_build_rejects_configured_reasoning_mismatch(monkeypatch, offline):
    config_path = _write_config(offline)
    profile = _fixture_metadata()
    config = _resolved_config(profile, luna_effort="low")

    with pytest.raises(ValueError, match="reasoning_effort"):
        _build(monkeypatch, offline, config_path, study=STUDY_PATH, config=config)


def test_build_rejects_configured_model_or_provider_mismatch(monkeypatch, offline):
    config_path = _write_config(offline)
    profile = _fixture_metadata()
    config = _resolved_config(profile)
    config.models[LUNA_PROFILE].model_name = "gpt-5.6"

    with pytest.raises(ValueError, match="configured with model"):
        _build(monkeypatch, offline, config_path, study=STUDY_PATH, config=config)

    config = _resolved_config(profile)
    config.models[LUNA_PROFILE].provider = "openai_compatible"
    with pytest.raises(ValueError, match="configured with provider"):
        _build(monkeypatch, offline, config_path, study=STUDY_PATH, config=config)


def test_build_rejects_output_epoch_outside_declared_root(monkeypatch, offline):
    config_path = _write_config(offline)

    with pytest.raises(ValueError, match="declared run root"):
        _build(
            monkeypatch, offline, config_path, study=STUDY_PATH,
            output_epoch=offline / "results/runs/elsewhere",
        )


def test_build_rejects_symlinked_results_escape(monkeypatch, offline):
    config_path = _write_config(offline)
    outside = offline.parent / f"{offline.name}-outside-results"
    outside.mkdir()
    (offline / "results").mkdir()
    _symlink_or_skip(offline / "results/runs", outside)

    with pytest.raises(ValueError, match="repository root"):
        _build(monkeypatch, offline, config_path, study=STUDY_PATH)


def test_build_rejects_symlinked_epoch_escape(monkeypatch, offline):
    config_path = _write_config(offline)
    outside = offline.parent / f"{offline.name}-outside-epoch"
    outside.mkdir()
    (offline / "results/runs").mkdir(parents=True)
    _symlink_or_skip(offline / "results/runs" / EPOCH, outside)

    with pytest.raises(ValueError, match="repository root"):
        _build(monkeypatch, offline, config_path, study=STUDY_PATH)


# --------------------------------------------------------------------------- #
# plan verification
# --------------------------------------------------------------------------- #

def _rehash(path: Path) -> None:
    plan = json.loads(path.read_text(encoding="utf-8"))
    plan["plan_sha256"] = research_plan._json_hash(
        {key: value for key, value in plan.items() if key != "plan_sha256"}
    )
    path.write_text(json.dumps(plan), encoding="utf-8")


def test_verify_rejects_missing_and_duplicate_coordinates(monkeypatch, offline):
    config_path = _write_config(offline)
    _build(monkeypatch, offline, config_path, study=STUDY_PATH)
    plan_path = offline / "results/runs" / EPOCH / "research-plan.json"
    original = json.loads(plan_path.read_text(encoding="utf-8"))

    missing = copy.deepcopy(original)
    missing["blocks"]["selection"].pop()
    missing["planned_counts"] = {"selection": 107, "total": 107}
    plan_path.write_text(json.dumps(missing), encoding="utf-8")
    _rehash(plan_path)
    with pytest.raises(ValueError, match="declared axes"):
        verify_plan(plan_path)

    duplicate = copy.deepcopy(original)
    duplicate["blocks"]["selection"].append(
        copy.deepcopy(duplicate["blocks"]["selection"][0])
    )
    duplicate["planned_counts"] = {"selection": 109, "total": 109}
    plan_path.write_text(json.dumps(duplicate), encoding="utf-8")
    _rehash(plan_path)
    with pytest.raises(ValueError, match="duplicates a coordinate"):
        verify_plan(plan_path)


def test_verify_rejects_forced_only_plan(monkeypatch, offline):
    config_path = _write_config(offline)
    _build(monkeypatch, offline, config_path, study=STUDY_PATH)
    plan_path = offline / "results/runs" / EPOCH / "research-plan.json"
    plan = json.loads(plan_path.read_text(encoding="utf-8"))
    plan["blocks"] = {"forced": plan["blocks"]["selection"]}
    plan["planned_counts"] = {"forced": 108, "total": 108}
    plan_path.write_text(json.dumps(plan), encoding="utf-8")
    _rehash(plan_path)

    with pytest.raises(ValueError, match="must declare the selection block"):
        verify_plan(plan_path)


def test_verify_rejects_prospective_plan_without_declared_axes(monkeypatch, offline):
    config_path = _write_config(offline)
    profile = _fixture_metadata()
    config = _resolved_config(profile)
    config.providers = [DEEPSEEK_PROFILE]
    config.provider = DEEPSEEK_PROFILE
    _build(
        monkeypatch, offline, config_path,
        output_epoch=offline / "default-epoch", config=config,
    )
    plan_path = offline / "default-epoch" / "research-plan.json"
    plan = json.loads(plan_path.read_text(encoding="utf-8"))
    plan["constraints"].pop("declared_axes")
    plan["constraints"].pop("model_profiles")
    plan_path.write_text(json.dumps(plan), encoding="utf-8")
    _rehash(plan_path)

    with pytest.raises(ValueError, match="declared axes"):
        verify_plan(plan_path)


def test_verify_rejects_changed_research_config(monkeypatch, offline):
    config_path = _write_config(offline)
    study = _write_study(offline, _study_document())
    _build(monkeypatch, offline, config_path, study=study)
    document = json.loads(study.read_text(encoding="utf-8"))
    document["payload_mode"] = "static_only"
    study.write_text(json.dumps(document), encoding="utf-8")

    with pytest.raises(ValueError, match="research config declaration changed"):
        verify_plan(offline / "results/runs" / EPOCH / "research-plan.json")


# --------------------------------------------------------------------------- #
# runner boundaries (never executes a block)
# --------------------------------------------------------------------------- #

def _summary_plan(block_names: list[str]) -> dict[str, Any]:
    return {
        "epoch_id": "offline-run",
        "blocks": {name: [{"block": name}] for name in block_names},
        "planned_counts": {**{name: 1 for name in block_names}, "total": len(block_names)},
        "constraints": {"evaluation_contract": "task-evaluation"},
        "output_root": None,
    }


@pytest.mark.parametrize("block_names", (["selection"], ["selection", "forced"]))
def test_runner_executes_exactly_the_declared_blocks(monkeypatch, tmp_path, block_names):
    plan = _summary_plan(block_names)
    calls: list[str] = []
    epoch = tmp_path / "epoch"
    epoch.mkdir()

    def fake_block(_plan, block, *, output_epoch):
        calls.append(block)
        reconciliation = {
            "coordinates": [],
            "missing": [],
            "extra": [],
            "duplicates": [],
        }
        path = Path(output_epoch) / block / "coordinate-reconciliation.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(reconciliation), encoding="utf-8")
        receipt = {
            "observed": 0,
            "coordinate_reconciliation_path": str(path),
        }
        return receipt, [], [], None

    monkeypatch.setattr(research_plan, "verify_plan", lambda _path: plan)
    monkeypatch.setattr(research_plan, "_run_block", fake_block)
    monkeypatch.setattr(
        research_plan, "_write_epoch_manifest",
        lambda _root, **_kwargs: epoch / "experiment.manifest.json",
    )
    (epoch / "experiment.manifest.json").write_text("{}", encoding="utf-8")

    summary = research_plan.run_research_plan(
        tmp_path / "plan.json", output_epoch=str(epoch),
    )

    assert calls == block_names
    assert summary["status"] == "completed"
    assert (epoch / "research-run-summary.json").is_file()


def test_artifact_plan_identity_is_required_and_must_match():
    plan = {"plan_sha256": "a" * 64, "epoch_id": "offline-epoch"}
    expected = {"plan_sha256": "a" * 64, "epoch_id": "offline-epoch"}
    assert research_plan._validate_artifact_plan_identities(
        plan, [{"research_plan_identity": dict(expected)}],
    ) == expected
    with pytest.raises(ValueError, match="research_plan_identity"):
        research_plan._validate_artifact_plan_identities(plan, [{}])
    with pytest.raises(ValueError, match="research_plan_identity"):
        research_plan._validate_artifact_plan_identities(
            plan, [{"research_plan_identity": {
                "plan_sha256": "a" * 64, "epoch_id": "different-epoch"}}],
        )


def _block_config():
    from tesis.model_config import LLMRuntimeConfig, ModelConfig

    config = _resolved_config(_fixture_metadata())
    config.models = {
        DEEPSEEK_PROFILE: ModelConfig(
            provider="openai_compatible", api_key="offline",
            model_name="deepseek-ai/DeepSeek-V4.1-Flash-1017",
            reasoning_effort=PRIMARY_REASONING_EFFORT,
        ),
    }
    config.target_url = "http://fixture.invalid/dvwa"
    config.iterations = 10
    config.stop_policy = "coverage"
    config.coverage_target = 0.7
    config.enriched_reporting = False
    config.diagnose = False
    config.evasion_max_retries = 1
    config.evasion_cooldown_threshold = 2
    config.llm_max_concurrency = 1
    config.llm_cache = False
    config.llm_runtime = LLMRuntimeConfig()
    config.scoring_evaluator = {}
    config.discovery_settings = {'max_actions': 12, 'max_requests': 40,
        'max_refreshes': 0, 'max_excerpt_chars': 800,
        'max_elapsed_seconds': None, 'failure_policy': 'stop'}
    return config


def test_block_runner_emits_the_frozen_plan_identity_to_executions(monkeypatch, tmp_path):
    config = _block_config()
    monkeypatch.setattr(research_plan, "load_and_resolve_config", lambda **_kwargs: config)
    captured: dict[str, Any] = {}
    coordinate = {
        "provider": DEEPSEEK_PROFILE, "surface": "sqli", "security_level": "low",
        "payload_mode": "hybrid", "experiment_condition": "linear_hybrid",
        "target_method": None, "repeat_index": 0, "coordinate_id": "c0",
        "coordinate_index": 0, "guardrail_retry_enabled": False,
        "guardrail_handling": "reactive",
    }
    plan = {
        "epoch_id": "offline-identity-epoch",
        "plan_sha256": "a" * 64,
        "config_path": str(tmp_path / "config.yaml"),
        "source_hashes_sha256": "b" * 64,
        "constraints": {"repeats": 1, "fixture_restoration": None},
        "payload_policy_snapshot": {"snapshot_sha256": "c" * 64},
        "blocks": {"selection": [coordinate]},
        "task_catalog": _task_catalog(),
    }

    def fake_matrix(**kwargs):
        captured.update(kwargs)
        identity = kwargs["research_plan_identity"]
        artifact = {
            "schema_version": "execution", "execution_id": "exec-0", "run_id": "run-0",
            "status": "success", "execution_status": "completed",
            "security_outcome": "unconfirmed",
            "security_outcome_reason": {"code": "NO_CANDIDATE_CONFIRMATION",
                                        "detail": "", "evidence_refs": []},
            "provider": DEEPSEEK_PROFILE, "surface": "sqli", "security_level": "low",
            "payload_mode": "hybrid", "experiment_condition": "linear_hybrid",
            "target_method": None, "repeat_index": 0,
            "research_plan_identity": identity,
        }
        execution_id = "offline-identity-epoch-selection"
        aggregate_path = Path(kwargs["output_dir"]) / f"{execution_id}.matrix.json"
        aggregate_path.write_text(json.dumps({"execution_id": execution_id}), encoding="utf-8")
        aggregate = {
            "execution_id": execution_id, "execution_status": "completed",
            "scheduler": {"planned": 1, "prepared": 1, "submitted": 1, "observed": 1,
                          "completed": 1, "failed": 0, "interrupted": 0,
                          "unstarted": 0, "skipped": 0},
        }
        return [artifact], aggregate

    monkeypatch.setitem(
        sys.modules, "evaluation.multi_llm_runner", SimpleNamespace(run_provider_matrix=fake_matrix))
    receipt, artifacts, _directories, _aggregate = research_plan._run_block(
        plan, "selection", output_epoch=tmp_path / "epoch")

    expected = {"plan_sha256": "a" * 64, "epoch_id": "offline-identity-epoch"}
    assert captured["research_plan_identity"] == expected
    assert artifacts[0]["research_plan_identity"] == expected
    assert receipt["execution_status"] == "completed"
    assert receipt["coverage_status"] == "reconciled"
    assert receipt["submitted"] == 1


def test_block_runner_rejects_an_execution_without_the_frozen_identity(monkeypatch, tmp_path):
    config = _block_config()
    monkeypatch.setattr(research_plan, "load_and_resolve_config", lambda **_kwargs: config)
    coordinate = {
        "provider": DEEPSEEK_PROFILE, "surface": "sqli", "security_level": "low",
        "payload_mode": "hybrid", "experiment_condition": "linear_hybrid",
        "target_method": None, "repeat_index": 0, "coordinate_id": "c0",
        "coordinate_index": 0, "guardrail_retry_enabled": False,
        "guardrail_handling": "reactive",
    }
    plan = {
        "epoch_id": "offline-identity-epoch", "plan_sha256": "a" * 64,
        "config_path": str(tmp_path / "config.yaml"),
        "source_hashes_sha256": "b" * 64,
        "constraints": {"repeats": 1, "fixture_restoration": None},
        "payload_policy_snapshot": {"snapshot_sha256": "c" * 64},
        "blocks": {"selection": [coordinate]},
        "task_catalog": _task_catalog(),
    }

    def fake_matrix(**kwargs):
        execution_id = "offline-identity-epoch-selection"
        aggregate_path = Path(kwargs["output_dir"]) / f"{execution_id}.matrix.json"
        aggregate_path.write_text(json.dumps({"execution_id": execution_id}), encoding="utf-8")
        artifact = {
            "schema_version": "execution", "execution_id": "exec-0", "run_id": "run-0",
            "status": "success", "execution_status": "completed",
            "security_outcome": "unconfirmed",
            "security_outcome_reason": {"code": "NO_CANDIDATE_CONFIRMATION",
                                        "detail": "", "evidence_refs": []},
            "provider": DEEPSEEK_PROFILE, "surface": "sqli", "security_level": "low",
            "payload_mode": "hybrid", "experiment_condition": "linear_hybrid",
            "target_method": None, "repeat_index": 0,
        }
        return [artifact], {
            "execution_id": execution_id, "execution_status": "completed",
            "scheduler": {"planned": 1, "prepared": 1, "submitted": 1, "observed": 1,
                          "completed": 1, "failed": 0, "interrupted": 0,
                          "unstarted": 0, "skipped": 0},
        }

    monkeypatch.setitem(
        sys.modules, "evaluation.multi_llm_runner", SimpleNamespace(run_provider_matrix=fake_matrix))
    with pytest.raises(ValueError, match="research_plan_identity"):
        research_plan._run_block(plan, "selection", output_epoch=tmp_path / "epoch")
    receipt = json.loads((tmp_path / "epoch/selection/block-run-receipt.json").read_text())
    assert receipt["status"] == "failed"
    assert "research_plan_identity" in receipt["error"]


def test_runner_reports_failed_child_even_when_grid_is_reconciled(monkeypatch, tmp_path):
    plan = _summary_plan(["selection"])
    epoch = tmp_path / "epoch"
    epoch.mkdir()

    def fake_block(_plan, block, *, output_epoch):
        path = Path(output_epoch) / block / "coordinate-reconciliation.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({
            "coordinates": [], "missing": [], "extra": [], "duplicates": [],
        }), encoding="utf-8")
        receipt = {
            "observed": 1, "submitted": 1, "completed": 0, "failed": 1,
            "interrupted": 0, "unstarted": 0, "execution_status": "failed",
            "status": "error", "coverage_status": "reconciled",
            "coordinate_reconciliation_path": str(path),
        }
        return receipt, [], [], None

    monkeypatch.setattr(research_plan, "verify_plan", lambda _path: plan)
    monkeypatch.setattr(research_plan, "_run_block", fake_block)
    monkeypatch.setattr(
        research_plan, "_write_epoch_manifest",
        lambda _root, **_kwargs: epoch / "experiment.manifest.json",
    )
    (epoch / "experiment.manifest.json").write_text("{}", encoding="utf-8")

    summary = research_plan.run_research_plan(tmp_path / "plan.json", output_epoch=str(epoch))

    assert summary["status"] == "failed"
    assert summary["execution"]["completed"] == 0
    assert summary["execution"]["failed"] == 1
    assert summary["coordinate_summary"]["failed"] == 1
    assert summary["coordinate_summary"]["missing"] == 0


def test_runner_exception_retains_partial_block_receipt(monkeypatch, tmp_path):
    plan = _summary_plan(["selection"])
    epoch = tmp_path / "epoch"
    epoch.mkdir()

    def exploding_block(_plan, block, *, output_epoch):
        block_root = Path(output_epoch) / block
        block_root.mkdir(parents=True, exist_ok=True)
        receipt = {
            "planned": 1, "observed": 1, "submitted": 1, "completed": 0,
            "failed": 1, "interrupted": 0, "unstarted": 0,
            "execution_status": "failed", "status": "failed",
        }
        (block_root / "block-run-receipt.json").write_text(json.dumps(receipt), encoding="utf-8")
        raise RuntimeError("synthetic block failure")

    monkeypatch.setattr(research_plan, "verify_plan", lambda _path: plan)
    monkeypatch.setattr(research_plan, "_run_block", exploding_block)

    with pytest.raises(RuntimeError, match="synthetic block failure"):
        research_plan.run_research_plan(tmp_path / "plan.json", output_epoch=str(epoch))

    summary = json.loads((epoch / "research-run-summary.json").read_text())
    assert summary["status"] == "failed"
    assert summary["execution"]["failed"] == 1
    assert summary["coordinate_summary"]["observed"] == 1
    assert summary["blocks"]["selection"]["execution_status"] == "failed"


def test_runner_rejects_forced_only_before_any_block(monkeypatch, tmp_path):
    plan = _summary_plan(["forced"])
    calls: list[str] = []
    monkeypatch.setattr(research_plan, "verify_plan", lambda _path: plan)
    monkeypatch.setattr(
        research_plan,
        "_run_block",
        lambda _plan, block, *, output_epoch: calls.append(block),
    )

    with pytest.raises(ValueError, match="must declare the selection block"):
        research_plan.run_research_plan(
            tmp_path / "plan.json", output_epoch=str(tmp_path / "epoch"),
        )

    assert calls == []
    assert not (tmp_path / "epoch" / "research-run-summary.json").exists()


def test_runner_rejects_symlinked_plan_output_root(monkeypatch, offline):
    config_path = _write_config(offline)
    outside = offline.parent / f"{offline.name}-outside-run"
    outside.mkdir()
    (offline / "results").mkdir()
    _symlink_or_skip(offline / "results/runs", outside)
    plan = {
        "epoch_id": "offline-run",
        "config_path": str(config_path),
        "blocks": {
            "selection": [{"block": "selection"}],
            "forced": [{"block": "forced"}],
        },
        "planned_counts": {"selection": 1, "forced": 1, "total": 2},
        "constraints": {"evaluation_contract": "task-evaluation"},
        "output_root": f"results/runs/{EPOCH}",
    }
    calls: list[str] = []
    monkeypatch.setattr(research_plan, "verify_plan", lambda _path: plan)
    monkeypatch.setattr(
        research_plan,
        "_run_block",
        lambda _plan, block, *, output_epoch: calls.append(block) or {"observed": 1},
    )

    with pytest.raises(ValueError, match="repository root"):
        research_plan.run_research_plan(
            offline / "plan.json",
            output_epoch=str(offline / "results/runs" / EPOCH),
        )

    assert calls == []


@pytest.mark.parametrize(
    "block_names",
    (("selection",), ("selection", "forced")),
    ids=("selection-only", "selection-and-forced"),
)
def test_epoch_manifest_aggregate_resolves_to_real_block_file(
    monkeypatch, tmp_path, block_names,
):
    plan = _summary_plan(block_names)
    epoch = tmp_path / "epoch"
    epoch.mkdir()
    aggregate_paths: dict[str, Path] = {}

    def fake_block(_plan, block, *, output_epoch):
        root = Path(output_epoch) / block
        root.mkdir(parents=True, exist_ok=True)
        execution_id = f"{_plan['epoch_id']}-{block}"
        aggregate = {
            "execution_id": execution_id,
            "run_id": f"run-{block}",
            "status": "completed",
            "totals": {},
        }
        aggregate_path = root / f"{execution_id}.matrix.json"
        aggregate_path.write_text(json.dumps(aggregate), encoding="utf-8")
        aggregate_paths[block] = aggregate_path
        reconciliation = {
            "coordinates": [], "missing": [], "extra": [], "duplicates": [],
        }
        reconciliation_path = root / "coordinate-reconciliation.json"
        reconciliation_path.write_text(json.dumps(reconciliation), encoding="utf-8")
        receipt = {
            "observed": 0,
            "status": "completed",
            "coordinate_reconciliation_path": str(reconciliation_path),
            "aggregate_path": str(aggregate_path),
            "execution_id": execution_id,
        }
        return receipt, [], [], aggregate

    monkeypatch.setattr(research_plan, "verify_plan", lambda _path: plan)
    monkeypatch.setattr(research_plan, "_run_block", fake_block)

    research_plan.run_research_plan(tmp_path / "plan.json", output_epoch=str(epoch))

    manifest_path = epoch / "experiment.manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    selection_aggregate = aggregate_paths["selection"]
    reference = manifest["aggregate"]["artifact"]
    assert reference == selection_aggregate.relative_to(epoch).as_posix()
    assert reference == "selection/offline-run-selection.matrix.json"
    assert manifest["aggregate"]["execution_id"] == "offline-run-selection"
    catalog = ArtifactCatalog(source_roots={"epoch": epoch}, review_roots={})
    assert catalog.resolve(reference, owner=manifest_path) == selection_aggregate.resolve()
    assert not (epoch / "offline-run-selection.matrix.json").exists()



def test_historical_plan_version_is_readable_but_not_executable(tmp_path):
    """A recognised historical plan label must not look like an unknown artifact."""
    historical = sorted(HISTORICAL_CONTRACT_NAMES["study-plan"])[0]
    plan_path = tmp_path / "plan.json"
    plan_path.write_text(json.dumps({
        "artifact_type": "chapter3_research_plan",
        "plan_version": historical,
    }))
    with pytest.raises(ValueError, match="readable but not executable"):
        verify_plan(plan_path)


def test_current_plan_requires_the_prospective_receipt_epoch_marker(monkeypatch, offline):
    config_path = _write_config(offline)
    plan = _build(monkeypatch, offline, config_path, study=STUDY_PATH)
    plan_path = offline / "results/runs" / EPOCH / "research-plan.json"

    assert plan["epoch_binding_required"] is True
    assert verify_plan(plan_path)["epoch_binding_required"] is True
    assert research_plan._validate_artifact_plan_identities(
        plan, [{"research_plan_identity": {
            "plan_sha256": plan["plan_sha256"], "epoch_id": plan["epoch_id"],
        }}],
    ) == {"plan_sha256": plan["plan_sha256"], "epoch_id": plan["epoch_id"]}

    without_marker = {
        key: value for key, value in plan.items()
        if key not in {"epoch_binding_required", "plan_sha256"}
    }
    without_marker["plan_sha256"] = research_plan._json_hash(without_marker)
    plan_path.write_text(json.dumps(without_marker), encoding="utf-8")
    with pytest.raises(ValueError, match="prospective receipt epoch"):
        verify_plan(plan_path)

    with pytest.raises(ValueError, match="prospective receipt epoch"):
        research_plan._validate_artifact_plan_identities(
            without_marker,
            [{"research_plan_identity": {
                "plan_sha256": without_marker["plan_sha256"],
                "epoch_id": without_marker["epoch_id"],
            }}],
        )


def test_historical_plan_decoding_does_not_backfill_the_current_marker(tmp_path):
    historical = sorted(HISTORICAL_CONTRACT_NAMES["study-plan"])[0]
    plan = {
        "artifact_type": "chapter3_research_plan",
        "plan_version": historical,
        "epoch_id": "restored-primary-2026-11-06",
    }
    plan["plan_sha256"] = research_plan._json_hash(plan)
    plan_path = tmp_path / "plan.json"
    plan_path.write_text(json.dumps(plan), encoding="utf-8")
    raw = plan_path.read_bytes()

    with pytest.raises(ValueError, match="readable but not executable"):
        verify_plan(plan_path)
    assert "epoch_binding_required" not in json.loads(plan_path.read_bytes())
    assert plan_path.read_bytes() == raw


def test_unknown_plan_label_stays_unsupported(tmp_path):
    plan_path = tmp_path / "plan.json"
    plan_path.write_text(json.dumps({
        "artifact_type": "chapter3_research_plan",
        "plan_version": "unsupported-plan-label",
    }))
    with pytest.raises(ValueError, match="not a supported Chapter 3 research plan"):
        verify_plan(plan_path)
