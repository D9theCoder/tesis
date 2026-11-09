"""Availability-aware readings and task-run aggregation."""
from __future__ import annotations
from collections import Counter
import math
from core.run_status import terminal_status, EXECUTION_STATUSES, SECURITY_OUTCOMES
from evaluation.research_metrics import RESEARCH_METRIC_NAMES
NOT_COMPUTED = 'not_computed'
UNAVAILABLE_METRICS = ('elapsed_seconds', 'physical_requests_total', 'provider_requests', 'input_tokens', 'output_tokens', 'experiment_cost')
RATE_METRICS = ('payload_validity_rate', 'model_payload_validity_rate', 'output_validity_rate', 'finding_precision')
_IMPACT_SEVERITY_ORDER = ('brute_force_confirmed', 'credentials_extracted', 'access_control_bypassed', 'database_extracted', 'data_extracted')
def rate_metric(numerator, denominator, *, reason="no_denominator"):
    """Return (value, available, reason) for one rate without inventing zero."""
    if not isinstance(denominator, int) or isinstance(denominator, bool) or denominator <= 0:
        return None, False, reason
    if not isinstance(numerator, int) or isinstance(numerator, bool) or numerator < 0:
        return None, False, "invalid_numerator"
    return round(numerator / denominator, 6), True, None


def aggregate_research_metrics(summaries: list[dict], names=RESEARCH_METRIC_NAMES) -> dict:
    """Aggregate every research metric with availability and reasons preserved."""
    return {name: aggregate_metric(summaries, name) for name in names}


def metric_reading(summary: dict, name: str) -> tuple[float | None, bool, str | None]:
    """Dual-read one availability-tracked metric from a score summary dict.

    Returns (value, available, reason). New artifacts carry explicit
    ``metric_availability``/``metric_unavailable_reason`` maps alongside null
    values; legacy artifacts carry a bare numeric (0.0) with no maps and are
    treated as unavailable with reason ``"legacy_numeric"``. Explicit
    ``True`` availability returns the stored value coerced to float.
    """
    if not isinstance(summary, dict):
        return None, False, NOT_COMPUTED
    availability = summary.get("metric_availability")
    reasons = summary.get("metric_unavailable_reason")
    if isinstance(availability, dict) and name in availability:
        available = bool(availability[name])
        if available:
            value = summary.get(name)
            # ponytail: fail closed — available + null/non-numeric/nonfinite is
            # a producer bug; never hand None/inf/nan to arithmetic.
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                reason = reasons.get(name) if isinstance(reasons, dict) else None
                return None, False, str(reason or NOT_COMPUTED)
            if not math.isfinite(value):
                reason = reasons.get(name) if isinstance(reasons, dict) else None
                return None, False, str(reason or "nonfinite")
            return float(value), True, None
        reason = reasons.get(name) if isinstance(reasons, dict) else None
        return None, False, str(reason or NOT_COMPUTED)
    value = summary.get(name)
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None, False, NOT_COMPUTED
    # ponytail: legacy numeric artifacts read as unavailable, not zero.
    return None, False, "legacy_numeric"


def format_metric(summary: dict, name: str) -> str:
    """Render one availability-tracked metric for display.

    Available readings render as a compact number; anything unavailable
    renders as ``"N/A"``. Never formats ``None`` as a number and never
    converts ``null`` back to ``0.0``.
    """
    value, available, _reason = metric_reading(summary, name)
    if available and value is not None:
        return f"{value:g}"
    return "N/A"


def aggregate_metric(summaries: list[dict], name: str) -> dict:
    """Aggregate one availability-tracked metric across score summaries.

    Only available readings contribute to the mean; unavailable readings are
    counted by reason, never averaged as zero. An all-unavailable aggregate
    reports ``mean=None`` (rendered as ``N/A``), not ``0.0``.
    """
    values: list[float] = []
    reasons: dict[str, int] = {}
    for summary in summaries:
        value, available, reason = metric_reading(summary, name)
        if available and value is not None:
            values.append(value)
        else:
            key = str(reason or NOT_COMPUTED)
            reasons[key] = reasons.get(key, 0) + 1
    return {
        "n_available": len(values),
        "n_unavailable": sum(reasons.values()),
        "mean": round(sum(values) / len(values), 4) if values else None,
        "unavailable_reasons": reasons,
    }


def artifact_summary(artifact: dict) -> dict:
    """Return the score-summary mapping for a run artifact.

    Prefers the nested ``report.summary``; stub nested summaries (skipped or
    cancelled coordinates) carry no metric keys, so top-level metric keys
    backfill them instead of being shadowed. The nested mapping wins on
    conflict; flattened artifacts without a nested summary return as-is.
    """
    if not isinstance(artifact, dict):
        return {}
    report = artifact.get("report")
    nested = report.get("summary") if isinstance(report, dict) else None
    if not isinstance(nested, dict):
        return artifact
    base = {
        key: artifact[key]
        for key in (*UNAVAILABLE_METRICS, *RATE_METRICS, "metric_availability", "metric_unavailable_reason")
        if key in artifact
    }
    if not base:
        return nested
    return {**base, **nested}


def highest_impact_outcome(confirmed: list[str], achieved: list[str]) -> str | None:
    """Handles highest impact outcome behavior for this module.

    Args:
        confirmed: Value used by this function.
        achieved: Value used by this function."""
    known = set(confirmed) | set(achieved)
    for outcome in _IMPACT_SEVERITY_ORDER:
        if outcome in known:
            return outcome
    return None


def payload_validity_rate(validation_results: dict[str, list[dict]]) -> tuple[float | None, str | None]:
    """Return the fraction of payload validation rows accepted as valid.

    Args:
        validation_results: Per-method validation records returned by the
            payload validator.

    Returns:
        ``(value, unavailable_reason)``. An empty row population is `None`
        with reason ``"no_validation_rows"``; a measured all-invalid
        population is a legitimate `0.0`.
    """
    rows = [
        row
        for results in validation_results.values()
        for row in results
        if isinstance(row, dict)
    ]
    if not rows:
        return None, "no_validation_rows"
    return sum(1 for row in rows if row.get("valid") is True) / len(rows), None


def guardrail_activation_rate(guardrail_activations: list[dict], total_iterations: int) -> tuple[float | None, str | None]:
    """Handles guardrail activation rate behavior for this module.

    Args:
        guardrail_activations: Value used by this function.
        total_iterations: Value used by this function.

    Returns:
        ``(value, unavailable_reason)``. Zero iterations is no denominator, so
        the reading is `None` with reason ``"no_iterations"``.
    """
    if total_iterations <= 0:
        return None, "no_iterations"
    return min(len(guardrail_activations) / total_iterations, 1.0), None



def aggregate_runs(run_artifacts: list[dict]) -> dict:
    from evaluation.research_diagnostics import build_diagnostics, population_identity
    statuses = [terminal_status(row) for row in run_artifacts]
    diagnostics = build_diagnostics(run_artifacts)
    identities = [population_identity(row) for row in run_artifacts]
    compatible = bool(identities) and not any(missing for _, missing in identities) and len({str(identity) for identity, _ in identities}) == 1
    metrics = aggregate_research_metrics([artifact_summary(row) for row in run_artifacts])
    if not compatible:
        for metric in metrics.values():
            metric.update(mean=None, reason='population_binding_missing_or_incompatible')
    return {'total_runs': len(run_artifacts),
            'completed_runs': sum(s['execution_status'] == 'completed' for s in statuses),
            'execution_status_counts': {key: sum(s['execution_status'] == key for s in statuses) for key in EXECUTION_STATUSES},
            'execution_unknown_runs': sum(s['execution_status'] is None for s in statuses),
            'security_outcome_counts': {key: sum(s['security_outcome'] == key for s in statuses) for key in SECURITY_OUTCOMES},
            'confirmed_runs': sum(s['security_outcome'] == 'confirmed' for s in statuses),
            'error_runs': sum(s['execution_status'] == 'failed' for s in statuses),
            'skipped_runs': sum(row.get('status') == 'skipped' for row in run_artifacts),
            'cancelled_runs': sum(s['execution_status'] == 'interrupted' for s in statuses),
            'task_diagnostics': diagnostics,
            'metrics': metrics}
