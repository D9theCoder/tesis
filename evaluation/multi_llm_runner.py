"""Stage 6 matrix runner across providers, surfaces, and security levels."""

from __future__ import annotations

from core.run_status import terminal_status, lifecycle_alias, EXECUTION_STATUSES, SECURITY_OUTCOMES, reason as status_reason, matrix_terminal_status

from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from collections.abc import Mapping
from datetime import datetime, timezone
from pathlib import Path
from statistics import mean
from threading import Lock
from time import perf_counter
from typing import Any, Callable

from core.state import METHODS_BY_SURFACE, SECURITY_LEVELS
from core.evaluation_contracts import TASK_CONTRACT
from core.payload_policy import (
    BUDGET_POLICY_VERSION,
    CONTROL_POLICY_VERSION,
    EXPERIMENT_POLICY_VERSION,
    PAYLOAD_POLICY_VERSION,
    is_supported_payload_mode,
    mode_display_label,
)
from evaluation.metrics import aggregate_runs
from evaluation.research_metrics import SCORING_POLICY_VERSION
from evaluation.scoring_evidence import evidence_hash
from evaluation.reporter import write_json_report
from foundation.http_client import HTTP_PHASES, HTTP_ROLES
from llm.cache_metrics import cache_performance_summary
from llm.provider import SUPPORTED_PROVIDERS, provider_capabilities
from llm.runtime import LLMRuntime, RoleSettings, provider_request_summary
from tesis.artifact_repository import config_fingerprint, new_execution_id
from tesis.config_fields import fixture_evidence_envelope
from tesis.runtime_events import CancellationToken, RunEvent, RuntimeEventSink, redact_secrets

from evaluation.runner import (
    _validated_research_plan_identity,
    default_source_hashes_sha256,
    default_source_identity,
    fixture_evidence_for_level,
    generation_opportunity_coverage,
    recorded_payload_policy_snapshot,
    run_single_engagement,
)


_EXPERIMENT_CONDITIONS = frozenset({"linear_hybrid", "akg_guided_hybrid"})
_GUARDRAIL_MODES = frozenset({"reactive", "proactive", "disabled"})


def _serialize_role_configs(
    role_configs: dict[str, RoleSettings | dict[str, Any]] | None,
) -> dict[str, dict[str, Any]]:
    """Return JSON-safe role settings for matrix and coordinate artifacts."""
    serialized: dict[str, dict[str, Any]] = {}
    for role, value in (role_configs or {}).items():
        if isinstance(value, RoleSettings):
            serialized[str(role)] = {
                "model_profile": value.model_profile,
                "model_name": value.model_name,
                "temperature": value.temperature,
                "max_tokens": value.max_tokens,
                "structured_output": value.structured_output,
                "reasoning_effort": value.reasoning_effort,
                "max_tokens_default": value.max_tokens_default,
            }
        elif isinstance(value, dict):
            serialized[str(role)] = dict(value)
    return serialized


def _llm_performance_summary_defaults() -> dict[str, Any]:
    """Return the empty telemetry shape used by non-started coordinates."""
    return {
        "calls": 0,
        **provider_request_summary([]),
        **cache_performance_summary([]),
        "invalid_outputs": 0,
        "invalid_output_rate": None,
        "invalid_output_rate_status": "no_calls",
        "peak_llm_concurrency": 0,
        "peak_dvwa_node_concurrency": 0,
        "by_role": {},
        "time_by_role_ms": {},
    }


def _count_event_values(value: Any) -> int:
    """Count an event collection or an already-materialized event count."""
    if value is None:
        return 0
    if isinstance(value, (list, tuple, set, dict)):
        return len(value)
    try:
        return max(0, int(value))
    except (TypeError, ValueError):
        return 0


def _artifact_audit_counts(artifact: dict[str, Any]) -> dict[str, int]:
    """Extract audit counters without dropping evidence from failed runs."""
    final_state = artifact.get("final_state")
    if not isinstance(final_state, dict):
        final_state = {}
    report_summary = artifact.get("report", {}).get("summary", {})
    if not isinstance(report_summary, dict):
        report_summary = {}
    performance_summary = artifact.get("llm_performance_summary", {})
    if not isinstance(performance_summary, dict):
        performance_summary = {}

    def first_present(*keys: str) -> int:
        for source in (artifact, final_state, report_summary, performance_summary):
            for key in keys:
                if key in source:
                    return _count_event_values(source.get(key))
        return 0

    containment_value = next(
        (
            source.get("containment_events")
            for source in (artifact, final_state, report_summary)
            if "containment_events" in source
        ),
        [],
    )
    containment_rows = containment_value if isinstance(containment_value, list) else []
    from evaluation.containment import containment_summary
    containment = containment_summary(containment_rows)
    containment_failures = containment["attack_relevant"]

    return {
        "invalid_json_events": first_present("invalid_json_events", "invalid_outputs"),
        "fallback_events": first_present("fallback_events"),
        "containment_events": first_present("containment_events"),
        # Attack-relevant violations only; navigation discards are reported on
        # their own line so the two are never added together (D11).
        "containment_failures": containment_failures,
        "containment_navigation_discards": containment["navigation_discards"],
        "containment_summary": containment,
        "guardrail_activations": first_present(
            "guardrail_activations", "guardrail_activation_count"
        ),
    }


def _run_single_with_payload_kwargs(kwargs: dict[str, Any]) -> dict:
    try:
        return run_single_engagement(**kwargs)
    except TypeError as exc:
        optional_compat = {
            "payload_mode",
            "candidate_budget",
            "event_sink",
            "cancellation_token",
            "execution_id",
            "experiment_condition",
            "experiment_block",
            "target_method",
            "scoring_policy_epoch",
            "token_price_schedule",
            "fixture_restoration_evidence",
            "payload_policy_snapshot",
            "source_hashes_sha256",
            "research_plan_identity",
            "llm_runtime",
            "llm_role_configs",
            "model_profiles",
            "llm_cache_enabled",
            "resume",
            "checkpoint_dir",
            "experiment_id",
        }
        # Checkpoint opt-in must never be silently dropped: only default-valued
        # flags (resume=False, dir/id None) may be stripped for legacy
        # signatures. Explicit values re-raise instead of running uncheckpointed.
        default_valued_only = {"resume": False, "checkpoint_dir": None, "experiment_id": None}
        rejected = {key for key in optional_compat if key in kwargs and key in str(exc)}
        if not rejected:
            raise
        legacy_kwargs = dict(kwargs)
        for key in rejected:
            if key in default_valued_only and legacy_kwargs[key] != default_valued_only[key]:
                raise
            legacy_kwargs.pop(key, None)
        return _run_single_with_payload_kwargs(legacy_kwargs)


def _build_matrix_aggregate(artifacts: list[dict[str, Any]], *, matrix_max_llm_concurrency=None, payload_policy_snapshot=None) -> dict[str, Any]:
    """Keep every child and partition binary/resource summaries by frozen identity."""
    from collections import defaultdict
    grouped = defaultdict(list)
    for artifact in artifacts:
        config = artifact.get('config') or {}
        grouped[str(config.get('provider') or 'unreported')].append(artifact)
    totals = aggregate_runs(artifacts)
    for key in ('invalid_json_events', 'fallback_events', 'containment_events', 'containment_failures', 'containment_navigation_discards', 'guardrail_activations'):
        totals[key] = sum(_artifact_audit_counts(artifact)[key] for artifact in artifacts)
    performance = [row for artifact in artifacts for row in artifact.get('llm_performance', []) if isinstance(row, dict)]
    by_role = {}
    for row in performance:
        role = str(row.get('role') or 'unreported')
        by_role[role] = by_role.get(role, 0) + int(row.get('call_duration_ms') or 0)
    return {'schema_version': 'matrix-execution', 'generated_at': datetime.now(timezone.utc).isoformat(),
            'recorded_payload_policy': payload_policy_snapshot or recorded_payload_policy_snapshot(),
            'matrix': {key: sorted({str((artifact.get('config') or {}).get(field)) for artifact in artifacts})
                       for key, field in [('providers', 'provider'), ('security_levels', 'security_level'), ('surfaces', 'surface'),
                                         ('payload_modes', 'payload_mode'), ('experiment_conditions', 'experiment_condition'), ('experiment_blocks', 'experiment_block')]},
            'totals': totals, 'by_provider': {key: aggregate_runs(rows) for key, rows in grouped.items()},
            'llm_performance_summary': {'calls': len(performance), 'invalid_outputs': sum(row.get('parse_status') in {'invalid', 'incomplete'} for row in performance),
                **provider_request_summary(performance), **cache_performance_summary(performance),
                'time_by_role_ms': by_role, 'matrix_max_llm_concurrency': matrix_max_llm_concurrency},
            'runs': artifacts, 'pooling_policy': 'compatible_task_policy_fixture_budget_source_epochs_only'}


def run_provider_matrix(
    *,
    target_url: str,
    providers: list[str] | None = None,
    security_levels: list[str] | None = None,
    surfaces: list[str] | None = None,
    payload_modes: list[str] | None = None,
    repeats: int = 1,
    max_iterations: int = 30,
    candidate_budget: int = 5,
    stop_policy: str = "impact",
    coverage_target: float = 0.70,
    enriched_reporting: bool = False,
    diagnose: bool = False,
    output_dir: str | None = None,
    include_aggregate: bool = False,
    evasion_enabled: bool = False,
    evasion_mode: str = "reactive",
    evasion_max_retries: int = 3,
    evasion_cooldown_threshold: int = 5,
    live_display: bool = False,
    model_configs: dict[str, dict[str, Any]] | None = None,
    event_sink: RuntimeEventSink | None = None,
    cancellation_token: CancellationToken | None = None,
    execution_id: str | None = None,
    experiment_condition: str = "linear_hybrid",
    target_method: str | None = None,
    experiment_block: str | None = None,
    experiment_conditions: list[str] | None = None,
    method_level_matrix: bool = False,
    guardrail_configurations: list[tuple[bool, str]] | None = None,
    run_output_dir_factory: Callable[[dict[str, Any], int], str | Path] | None = None,
    llm_max_concurrency: int = 1,
    llm_cache_enabled: bool = False,
    llm_role_configs: dict[str, RoleSettings | dict[str, Any]] | None = None,
    llm_runtime: LLMRuntime | None = None,
    llm_cache: bool | None = None,
    llm_cache_scope: str | None = None,
    role_configs: dict[str, RoleSettings | dict[str, Any]] | None = None,
    llm_runtime_config: dict[str, Any] | None = None,
    resume: bool = False,
    checkpoint_dir: str | None = None,
    experiment_id: str | None = None,
    scoring_mode: str = "human",
    scoring_evaluator: dict[str, Any] | None = None,
    evaluation_contract: str = "task-evaluation",
    task_spec: dict[str, Any] | None = None,
    task_catalog: dict[str, Any] | None = None,
    discovery_settings: dict[str, Any] | None = None,
    scoring_oracles: list[dict[str, Any]] | None = None,
    scoring_policy_epoch: dict[str, Any] | None = None,
    token_price_schedule: dict[str, Any] | None = None,
    fixture_restoration_evidence: dict[str, Any] | None = None,
    payload_policy_snapshot: dict[str, Any] | None = None,
    source_hashes_sha256: str | None = None,
    research_plan_identity: dict[str, Any] | None = None,
    fixture_id: str | None = None,
    protocol_version: str | None = None,
    dvwa_username: str = "admin",
    dvwa_password: str = "password",
) -> list[dict] | tuple[list[dict], dict[str, Any]]:
    """Run a deterministic matrix over all requested DVWA experiment axes.

    By default this preserves the historical provider × surface × level ×
    payload-mode matrix.  Set ``method_level_matrix=True`` to expand each
    surface to its supported static methods, and pass the two thesis conditions
    and guardrail configurations explicitly when executing the full experiment.
    Every coordinate is recorded in the individual artifact configuration.
    """
    if evaluation_contract != TASK_CONTRACT:
        raise ValueError('Matrix launches require the canonical task-evaluation contract')
    from foundation.discovery import discovery_settings as resolve_discovery_settings
    if discovery_settings is not None and not isinstance(discovery_settings, Mapping):
        raise ValueError('discovery_settings must be a mapping')
    discovery_settings = resolve_discovery_settings({'discovery_settings': discovery_settings})
    research_plan_identity = _validated_research_plan_identity(research_plan_identity)
    if llm_role_configs is None:
        llm_role_configs = role_configs
    if llm_runtime_config:
        if not llm_role_configs and isinstance(llm_runtime_config.get("roles"), dict):
            llm_role_configs = llm_runtime_config["roles"]
        if llm_runtime_config.get("max_concurrency") is not None and llm_max_concurrency == 1:
            llm_max_concurrency = int(llm_runtime_config["max_concurrency"])
        if llm_cache_scope is None and llm_cache is None and llm_runtime_config.get("cache_scope") is not None:
            llm_cache_scope = str(llm_runtime_config["cache_scope"])
    if llm_cache is not None:
        llm_cache_enabled = bool(llm_cache)
    if llm_cache_scope is not None:
        llm_cache_enabled = str(llm_cache_scope).strip().lower() == "run"
    effective_cache_scope = (
        str(llm_cache_scope).strip().lower()
        if llm_cache_scope is not None
        else ("run" if llm_cache_enabled else "none")
    )

    chosen_providers = sorted(providers or [
        name for name in SUPPORTED_PROVIDERS
        if not provider_capabilities(name).requires_explicit_selection
    ])
    chosen_levels = sorted(security_levels or list(SECURITY_LEVELS))
    chosen_surfaces = sorted(surfaces or ["sqli", "access_control", "brute_force"])
    chosen_payload_modes = sorted(payload_modes or ["static_only", "hybrid"])
    unsupported_modes = [mode for mode in chosen_payload_modes if not is_supported_payload_mode(mode)]
    if unsupported_modes:
        raise ValueError(f"unsupported payload modes: {', '.join(unsupported_modes)}")
    chosen_conditions = sorted({
        str(condition).strip().lower()
        for condition in (experiment_conditions or [experiment_condition])
    })
    if not chosen_conditions or any(condition not in _EXPERIMENT_CONDITIONS for condition in chosen_conditions):
        raise ValueError(
            "experiment_conditions must contain only linear_hybrid or akg_guided_hybrid"
        )
    if not 1 <= int(llm_max_concurrency) <= 4:
        raise ValueError("llm_max_concurrency must be between 1 and 4")
    if target_method and method_level_matrix:
        raise ValueError("target_method and method_level_matrix cannot be used together")
    from tesis.model_config import EXPERIMENT_BLOCKS

    block = str(
        experiment_block or ("forced" if (target_method or method_level_matrix) else "selection")
    ).strip().lower()
    if block not in EXPERIMENT_BLOCKS:
        raise ValueError(f"experiment_block must be one of {EXPERIMENT_BLOCKS}")
    if block == "selection" and (target_method or method_level_matrix):
        raise ValueError("selection-block matrices must not force a target method or expand every method")
    if block == "forced" and not (target_method or method_level_matrix):
        raise ValueError("forced-block matrices require target_method or method_level_matrix")
    scoring_policy_epoch = dict(scoring_policy_epoch or {})
    token_price_schedule = dict(token_price_schedule or {})
    fixture_restoration_evidence = fixture_evidence_envelope(fixture_restoration_evidence)
    from evaluation.runner import resolve_recorded_payload_policy

    recorded_payload_policy = resolve_recorded_payload_policy(payload_policy_snapshot)
    recorded_policy_sha256 = (
        str(recorded_payload_policy.get("snapshot_sha256") or "")
        if isinstance(recorded_payload_policy, Mapping)
        else ""
    ) or evidence_hash(recorded_payload_policy)
    if source_hashes_sha256 is None:
        source_hashes_sha256 = default_source_hashes_sha256()
    if target_method and any(target_method not in METHODS_BY_SURFACE.get(surface, []) for surface in chosen_surfaces):
        raise ValueError("target_method must be valid for every selected surface")

    requested_guardrails = guardrail_configurations or [(evasion_enabled, evasion_mode)]
    chosen_guardrails = sorted({
        (bool(enabled), str(mode).strip().lower())
        for enabled, mode in requested_guardrails
    })
    if not chosen_guardrails or any(mode not in _GUARDRAIL_MODES for _, mode in chosen_guardrails):
        raise ValueError("guardrail configurations must use reactive, proactive, or disabled mode")

    coordinates: list[dict[str, Any]] = []
    for provider in chosen_providers:
        for surface in chosen_surfaces:
            methods = (
                list(METHODS_BY_SURFACE[surface])
                if method_level_matrix
                else [target_method]
            )
            for level in chosen_levels:
                for payload_mode in chosen_payload_modes:
                    for condition in chosen_conditions:
                        for method in methods:
                            for guardrail_enabled, guardrail_mode in chosen_guardrails:
                                for repeat_index in range(repeats):
                                    coordinates.append({
                                        "provider": provider,
                                        "surface": surface,
                                        "security_level": level,
                                        "payload_mode": payload_mode,
                                        "experiment_condition": condition,
                                        "experiment_block": block,
                                        "target_method": method,
                                        "guardrail_retry_enabled": guardrail_enabled,
                                        "guardrail_handling": guardrail_mode,
                                        "repeat_index": repeat_index,
                                        "experiment_policy_version": EXPERIMENT_POLICY_VERSION,
                                        "payload_policy_version": PAYLOAD_POLICY_VERSION,
                                        "policy_epoch_id": scoring_policy_epoch.get("epoch_id"),
                                    })

    cancellation_token = cancellation_token or CancellationToken()
    matrix_execution_id = execution_id or new_execution_id()
    total_runs = len(coordinates)

    event_lock = Lock()

    def emit(event_type: str, *, message: str, data: dict[str, Any]) -> None:
        if event_sink is not None:
            with event_lock:
                event_sink.emit(RunEvent(
                    event_type=event_type,
                    execution_id=matrix_execution_id,
                    message=message,
                    data=data,
                ))

    class _SerializedSink:
        def emit(self, event: RunEvent) -> None:
            if event_sink is not None:
                with event_lock:
                    event_sink.emit(event)

    child_event_sink = _SerializedSink() if event_sink is not None else None

    matrix_started_clock = perf_counter()
    emit("matrix.started", message="Experiment matrix started", data={"total": total_runs})

    serialized_role_configs = _serialize_role_configs(llm_role_configs)
    matrix_config = {
        "evaluation_contract": evaluation_contract,
        "discovery_settings": dict(discovery_settings),
        "task_spec": task_spec or {}, "task_catalog": task_catalog or None, "scoring_oracles": scoring_oracles or [],
        "scoring_policy_epoch": scoring_policy_epoch, "token_price_schedule": token_price_schedule,
        "source_hashes_sha256": source_hashes_sha256,
        "source_identity_version": default_source_identity().get("identity_version"),
        "source_config_sha256": default_source_identity().get("config_sha256"),
        "fixture_restoration_evidence": fixture_restoration_evidence,
        "fixture_restoration_sha256": (
            evidence_hash(fixture_restoration_evidence) if fixture_restoration_evidence else None
        ),
        "fixture_id": fixture_id, "protocol_version": protocol_version,
        "experiment_block": block,
        "experiment_policy_version": EXPERIMENT_POLICY_VERSION,
        "payload_policy_version": PAYLOAD_POLICY_VERSION,
        "recorded_payload_policy_sha256": recorded_policy_sha256,
        "control_policy_version": CONTROL_POLICY_VERSION,
        "budget_policy_version": BUDGET_POLICY_VERSION,
        "scoring_mode": scoring_mode,
        "scoring_evaluator": redact_secrets(scoring_evaluator or {}),
        "target_url": target_url,
        "providers": chosen_providers,
        "security_levels": chosen_levels,
        "surfaces": chosen_surfaces,
        "payload_modes": chosen_payload_modes,
        "experiment_conditions": chosen_conditions,
        "method_level_matrix": method_level_matrix,
        "target_method": target_method,
        "guardrail_configurations": [
            {"enabled": enabled, "mode": mode}
            for enabled, mode in chosen_guardrails
        ],
        "repeats": repeats,
        "max_iterations": max_iterations,
        "candidate_budget": candidate_budget,
        "llm_max_concurrency": int(llm_max_concurrency),
        "llm_cache_enabled": bool(llm_cache_enabled),
        "llm_cache_scope": effective_cache_scope,
        "cache_scope": effective_cache_scope,
        "llm_role_configs": serialized_role_configs,
        "model_configs": redact_secrets(model_configs or {}),
        "model_profiles": redact_secrets(model_configs or {}),
    }

    runtime_service = llm_runtime or LLMRuntime(
        max_concurrency=int(llm_max_concurrency), rate_limit_config=llm_runtime_config,
    )
    owns_runtime = llm_runtime is None

    def finalize_aggregate(status: str) -> tuple[list[dict], dict[str, Any]]:
        aggregate = _build_matrix_aggregate(
            artifacts,
            matrix_max_llm_concurrency=int(runtime_service.max_concurrency),
            payload_policy_snapshot=recorded_payload_policy,
        )
        aggregate["llm_performance_summary"].update({
            "peak_llm_concurrency": runtime_service.peak_llm_concurrency,
            "peak_dvwa_node_concurrency": runtime_service.peak_http_concurrency,
        })
        # A cancelled matrix must remain cancelled even when a child returned
        # an error, while a completed matrix cannot be reported successful if
        # any child failed.  The TUI presents this aggregate status as the
        # matrix result, so derive it from the authoritative child artifacts.
        if cancellation_token.is_cancelled or status == "cancelled":
            status = "cancelled"
        elif any(terminal_status(artifact)["execution_status"] == "failed" for artifact in artifacts):
            status = "error"
        matrix_fields = matrix_terminal_status(artifacts, interrupted=status == "cancelled",
            interruption_reason=cancellation_token.reason or "")
        status = lifecycle_alias(matrix_fields["execution_status"])
        scheduler_fields = scheduler_summary()
        aggregate.update({
            "execution_id": matrix_execution_id,
            "run_id": "matrix-" + config_fingerprint(matrix_config).split(":", 1)[-1][:12],
            "status": status,
            "planned_runs": total_runs,
            "observed_runs": len(artifacts),
            "not_started_runs": scheduler_fields["unstarted"],
            "scheduler": scheduler_fields,
            "matrix_wall_time_ms": int((perf_counter() - matrix_started_clock) * 1000),
            **matrix_fields,
            "config": matrix_config,
            "config_fingerprint": config_fingerprint(matrix_config),
        })
        aggregate["cancellation"] = {
            "requested": bool(cancellation_token.is_cancelled or status == "cancelled"),
            "reason": cancellation_token.reason if cancellation_token.is_cancelled else None,
            "completed_runs": len(artifacts),
            "total_runs": total_runs,
            "not_started_runs": scheduler_fields["unstarted"],
        }
        if output_dir:
            write_json_report(Path(output_dir) / f"{matrix_execution_id}.matrix.json", aggregate)
        return artifacts, aggregate

    prepared: list[tuple[int, dict[str, Any], str | None, str]] = []
    for index, coordinate in enumerate(coordinates):
        coordinate_output_dir = output_dir
        if run_output_dir_factory is not None:
            coordinate_output_dir = str(run_output_dir_factory(coordinate, index))
        prepared.append((index, coordinate, coordinate_output_dir, new_execution_id()))

    scheduler: dict[int, dict[str, Any]] = {
        index: {
            "coordinate_index": index,
            "coordinate_id": coordinate.get("coordinate_id"),
            "axes": dict(coordinate),
            "state": "prepared",
            "execution_id": prepared[index][3],
            "execution_status": None,
            "run_id": None,
            "failure": None,
        }
        for index, coordinate, _directory, _execution_id in prepared
    }
    submitted_count = 0

    def scheduler_summary() -> dict[str, Any]:
        """Report actual scheduler states, never inferred from allocations."""
        states = [row["state"] for row in scheduler.values()]
        counts = {state: states.count(state) for state in (
            "prepared", "submitted", "completed", "failed", "interrupted",
            "skipped", "unstarted", "observed",
        )}
        return {
            "planned": total_runs,
            "prepared": len(prepared),
            "submitted": submitted_count,
            "observed": len([item for item in ordered_artifacts if item is not None]),
            "completed": counts["completed"],
            "failed": counts["failed"],
            "interrupted": counts["interrupted"],
            "skipped": counts["skipped"],
            "unstarted": counts["unstarted"],
            "prepared_not_submitted": counts["prepared"],
            "coordinate_states": [scheduler[index] for index in sorted(scheduler)],
        }

    def _artifact_execution_status(artifact: Mapping[str, Any]) -> str | None:
        if artifact.get("status") == "skipped":
            return None
        return terminal_status(artifact)["execution_status"]

    ordered_artifacts: list[dict[str, Any] | None] = [None] * total_runs

    def empty_artifact(coordinate, run_execution_id, *, status, reason):
        from evaluation.research_metrics import build_resource_report, compute_run_metrics
        from core.evaluation_contracts import fixture_availability
        selected_task = (task_catalog or {}).get(f"{coordinate['surface']}:{coordinate['security_level']}") or task_spec or {}
        provider = str(coordinate['provider'])
        model_config = (model_configs or {}).get(provider) or {}
        config = {**coordinate, 'provider': provider, 'model': model_config.get('model_name'),
            'target_url': target_url, 'task_spec': selected_task, 'evaluation_contract': evaluation_contract,
            'discovery_settings': dict(discovery_settings),
            'scoring_oracles': scoring_oracles or [], 'scoring_policy_epoch': scoring_policy_epoch or {},
            'token_price_schedule': token_price_schedule or {}, 'source_hashes_sha256': source_hashes_sha256,
            'research_plan_identity': research_plan_identity, 'fixture_id': fixture_id, 'protocol_version': protocol_version,
            'scoring_mode': scoring_mode, 'scoring_evaluator': redact_secrets(scoring_evaluator or {})}
        result = {'contract': TASK_CONTRACT, 'outcome_success': None, 'qualified_success': None,
            'attribution': 'unresolved', 'validity': {'status': 'unavailable', 'reason': 'coordinate_not_started'},
            'chain': {'mode': selected_task.get('chain', {}).get('mode', 'none'), 'completed': None,
                      'status': 'unavailable', 'verified_transition_count': None}, 'outcome_reason': reason}
        fields = terminal_status({'status': status}, execution_status='interrupted' if status == 'cancelled' else 'failed' if status == 'error' else None,
                                 execution_reason=status_reason('CANCELLED' if status == 'cancelled' else 'RUNNER_EXCEPTION', reason) if status != 'skipped' else None)
        artifact = {'schema_version': 'execution', 'execution_id': run_execution_id,
            'run_id': f"{provider}-{coordinate['surface']}-{coordinate['security_level']}-{coordinate['repeat_index']}",
            'status': status, **fields, 'config': config, 'task_result': result, 'task_spec': selected_task,
            'research_plan_identity': research_plan_identity, 'source_hashes_sha256': source_hashes_sha256,
            'llm_required': False, 'llm_performance': [], 'llm_performance_summary': _llm_performance_summary_defaults(),
            'candidate_evidence': [], 'final_state': {'task_spec': selected_task, 'task_result': result,
                'candidate_lifecycle': [], 'payload_provenance': {}, 'payload_validation_results': {},
                'discovery_settings': dict(discovery_settings),
                'response_evidence': [], 'method_visits': [], 'model_call_requirements': [],
                'execution_evidence_complete': False}, 'timing': {}, 'execution_log': [], 'error': reason}
        artifact['config_fingerprint'] = config_fingerprint(config)
        artifact['resources'] = build_resource_report(artifact)
        metrics = compute_run_metrics(artifact)
        artifact['research_metrics'] = metrics
        artifact['report'] = {'task_result': result, 'summary': {**metrics['values'],
            'metric_availability': metrics['availability'], 'metric_unavailable_reason': metrics['unavailable_reason'], **fields}}
        return artifact

    def skipped_artifact(coordinate: dict[str, Any], run_execution_id: str) -> dict[str, Any]:
        provider = str(coordinate["provider"])
        return empty_artifact(
            coordinate,
            run_execution_id,
            status="skipped",
            reason=f"Unsupported provider: {provider}",
        )

    def cancelled_artifact(
        coordinate: dict[str, Any], run_execution_id: str, reason: str,
    ) -> dict[str, Any]:
        return empty_artifact(
            coordinate,
            run_execution_id,
            status="cancelled",
            reason=reason,
        )

    def execute_coordinate(
        coordinate: dict[str, Any], coordinate_output_dir: str | None, run_execution_id: str
    ) -> dict[str, Any]:
        provider = str(coordinate["provider"])
        run_kwargs = {
            "evaluation_contract": evaluation_contract,
        "discovery_settings": dict(discovery_settings),
        "task_spec": task_spec or {}, "task_catalog": task_catalog or None, "scoring_oracles": scoring_oracles or [],
        "scoring_policy_epoch": scoring_policy_epoch, "token_price_schedule": token_price_schedule,
        "fixture_restoration_evidence": fixture_restoration_evidence,
        "payload_policy_snapshot": recorded_payload_policy,
        "source_hashes_sha256": source_hashes_sha256,
        "research_plan_identity": research_plan_identity,
        "fixture_id": fixture_id, "protocol_version": protocol_version,
        "scoring_mode": scoring_mode,
            "scoring_evaluator": scoring_evaluator or {},
            "target_url": target_url,
            "dvwa_username": dvwa_username,
            "dvwa_password": dvwa_password,
            "security_level": coordinate["security_level"],
            "llm_provider": provider,
            "surface": coordinate["surface"],
            "payload_mode": coordinate["payload_mode"],
            "max_iterations": max_iterations,
            "candidate_budget": candidate_budget,
            "repeat_index": coordinate["repeat_index"],
            "stop_policy": stop_policy,
            "coverage_target": coverage_target,
            "enriched_reporting": enriched_reporting,
            "diagnose": diagnose,
            "evasion_enabled": coordinate["guardrail_retry_enabled"],
            "evasion_mode": coordinate["guardrail_handling"],
            "evasion_max_retries": evasion_max_retries,
            "evasion_cooldown_threshold": evasion_cooldown_threshold,
            "output_dir": coordinate_output_dir,
            "live_display": live_display,
            "model_config": (model_configs or {}).get(provider),
            "event_sink": child_event_sink,
            "cancellation_token": cancellation_token,
            "execution_id": run_execution_id,
            "experiment_condition": coordinate["experiment_condition"],
            "experiment_block": coordinate["experiment_block"],
            "target_method": coordinate["target_method"],
            "llm_runtime": runtime_service,
            "llm_role_configs": llm_role_configs or {},
            "model_profiles": model_configs or {},
            "llm_cache_enabled": llm_cache_enabled,
            "resume": resume,
            "checkpoint_dir": checkpoint_dir,
            "experiment_id": experiment_id,
        }
        return _run_single_with_payload_kwargs(run_kwargs)

    next_to_submit = 0
    futures: dict[Future[dict[str, Any]], tuple[int, dict[str, Any]]] = {}
    interrupted = False

    def record_future_result(
        future: Future[dict[str, Any]], index: int, coordinate: dict[str, Any],
    ) -> None:
        """Store one future result, preserving an auditable cancel artifact."""

        nonlocal interrupted
        try:
            artifact = future.result()
        except KeyboardInterrupt:
            interrupted = True
            cancellation_token.cancel("keyboard interrupt")
            artifact = cancelled_artifact(
                coordinate,
                prepared[index][3],
                cancellation_token.reason or "keyboard interrupt",
            )
        except BaseException as exc:
            scheduler[index].update({
                "state": "failed",
                "execution_status": "failed",
                "failure": {"error": f"{type(exc).__name__}: {exc}"},
            })
            if not cancellation_token.is_cancelled and not interrupted:
                raise
            artifact = cancelled_artifact(
                coordinate,
                prepared[index][3],
                f"{type(exc).__name__}: {exc}",
            )
        ordered_artifacts[index] = artifact
        state = "skipped" if artifact.get("status") == "skipped" else (
            _artifact_execution_status(artifact) or "observed")
        scheduler[index].update({
            "state": state,
            "execution_status": _artifact_execution_status(artifact),
            "run_id": artifact.get("run_id"),
            "failure": artifact.get("failure"),
        })
        completed = sum(item is not None for item in ordered_artifacts)
        failure = artifact.get("failure")
        failure_class = failure.get("failure_class") if isinstance(failure, dict) else None
        finished_data: dict[str, Any] = {
            **coordinate,
            "coordinate_index": index,
            "coordinate_execution_id": prepared[index][3],
            "run_id": artifact.get("run_id"),
            "selected_method": artifact.get("selected_method"),
            "confirmed_vulns": redact_secrets(list(artifact.get("confirmed_vulns") or [])),
            "achieved_outcomes": redact_secrets(list(artifact.get("achieved_outcomes") or [])),
            "task_result": artifact.get("task_result"),
            **terminal_status(artifact),
            "status": artifact.get("status", "unknown"),
            "completed": completed,
            "total": total_runs,
        }
        if failure_class:
            finished_data["failure_class"] = failure_class
        emit("matrix.run.finished", message="Matrix coordinate finished", data=finished_data)

    def shutdown_executor(executor: ThreadPoolExecutor) -> None:
        """Wait for safe worker boundaries even when Ctrl-C repeats."""

        nonlocal interrupted
        while True:
            try:
                executor.shutdown(wait=True)
                return
            except KeyboardInterrupt:
                interrupted = cancellation_token.cancel("keyboard interrupt") or interrupted

    executor = ThreadPoolExecutor(
        max_workers=int(llm_max_concurrency),
        thread_name_prefix="tesis-coordinate",
    )
    try:
        while next_to_submit < total_runs or futures:
            while (
                next_to_submit < total_runs
                and len(futures) < int(llm_max_concurrency)
                and not cancellation_token.is_cancelled
            ):
                index, coordinate, coordinate_output_dir, run_execution_id = prepared[next_to_submit]
                next_to_submit += 1
                provider = str(coordinate["provider"])
                adapter = str(((model_configs or {}).get(provider) or {}).get("provider", provider))
                if adapter not in SUPPORTED_PROVIDERS:
                    ordered_artifacts[index] = skipped_artifact(coordinate, run_execution_id)
                    scheduler[index].update({
                        "state": "skipped",
                        "execution_status": None,
                        "failure": {"error": f"Unsupported provider: {adapter}"},
                    })
                    continue
                completed = sum(item is not None for item in ordered_artifacts)
                emit("matrix.run.started", message="Starting matrix coordinate", data={
                    **coordinate,
                    "coordinate_index": index,
                    "coordinate_execution_id": run_execution_id,
                    "completed": completed, "total": total_runs,
                })
                scheduler[index]["state"] = "submitted"
                submitted_count += 1
                future = executor.submit(
                    execute_coordinate, coordinate, coordinate_output_dir, run_execution_id
                )
                futures[future] = (index, coordinate)

            if not futures:
                break
            try:
                completed_futures, _ = wait(tuple(futures), return_when=FIRST_COMPLETED)
            except KeyboardInterrupt:
                interrupted = True
                cancellation_token.cancel("keyboard interrupt")
                break
            for future in sorted(completed_futures, key=lambda item: futures[item][0]):
                index, coordinate = futures.pop(future)
                record_future_result(future, index, coordinate)
                if interrupted:
                    break
            if interrupted:
                break
    except KeyboardInterrupt:
        interrupted = True
        cancellation_token.cancel("keyboard interrupt")
    except BaseException as exc:  # unexpected scheduler failure must stay auditable
        shutdown_executor(executor)
        for future, (index, coordinate) in sorted(
            list(futures.items()), key=lambda item: item[1][0]
        ):
            try:
                record_future_result(future, index, coordinate)
            except BaseException as child_exc:
                scheduler[index].update({
                    "state": "failed", "execution_status": "failed",
                    "failure": {"error": f"{type(child_exc).__name__}: {child_exc}"},
                })
        futures.clear()
        for row in scheduler.values():
            if row["state"] == "prepared":
                row["state"] = "unstarted"
        artifacts = [artifact for artifact in ordered_artifacts if artifact is not None]
        try:
            _partial_artifacts, partial_aggregate = finalize_aggregate("error")
            partial_aggregate["scheduler"]["error"] = f"{type(exc).__name__}: {exc}"
            if output_dir:
                write_json_report(
                    Path(output_dir) / f"{matrix_execution_id}.scheduler-partial.json",
                    {
                        "artifact_type": "matrix_scheduler_partial",
                        "execution_id": matrix_execution_id,
                        "error": f"{type(exc).__name__}: {exc}",
                        "scheduler": partial_aggregate["scheduler"],
                    },
                )
        except BaseException:  # preserve the original scheduler exception
            pass
        raise
    finally:
        shutdown_executor(executor)

    # A KeyboardInterrupt can arrive while waiting or while consuming a
    # completed future.  The executor is now drained, so collect every active
    # future before writing the partial aggregate instead of losing it.
    if interrupted or cancellation_token.is_cancelled:
        for future, (index, coordinate) in sorted(
            futures.items(), key=lambda item: item[1][0]
        ):
            record_future_result(future, index, coordinate)
        futures.clear()

    for row in scheduler.values():
        if row["state"] == "prepared":
            row["state"] = "unstarted"
    artifacts = [artifact for artifact in ordered_artifacts if artifact is not None]
    if cancellation_token.is_cancelled:
        emit("matrix.cancelled", message="Matrix cancellation acknowledged", data={
            "completed": len(artifacts), "total": total_runs,
        })

    if include_aggregate:
        artifacts, aggregate = finalize_aggregate("cancelled" if cancellation_token.is_cancelled else "success")
        emit("matrix.finished", message="Experiment matrix finished", data={
            **aggregate.get("totals", {}),
            "status": aggregate["status"],
            "completed": len(artifacts), "total": total_runs,
            "cancellation": aggregate["cancellation"],
        })
        if owns_runtime:
            runtime_service.close()
        return artifacts, aggregate
    emit("matrix.finished", message="Experiment matrix finished", data={"completed": len(artifacts)})
    if owns_runtime:
        runtime_service.close()
    return artifacts
