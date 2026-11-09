"""Deterministic eligibility, method-visit budgets, and stopping rules."""

from __future__ import annotations

from typing import Any

from core.knowledge_graph import get_attack_knowledge_graph
from core.state import METHODS_BY_SURFACE, WORKFLOW_PROTOCOL_VERSION
ITERATION_UNIT = "method_visit"


def eligible_methods(state: dict, surface: str | None = None) -> list[str]:
    """Common investigation frontier; exploit gates still require measured truth."""
    from foundation.discovery import permitted_methods, discovery_context_id
    methods = permitted_methods(state)
    if surface:
        methods = [m for m in methods if m in METHODS_BY_SURFACE.get(surface, [])]
    exhausted_contexts = {(r.get("method"), r.get("context_id")) for r in
                           [*state.get("method_visits", []), *state.get("selection_rejections", []), *state.get("preparation_failures", [])]
                          if r.get("context_id")}
    return [m for m in methods if (m, discovery_context_id(state, m)) not in exhausted_contexts]


def method_coverage(state: dict) -> dict[str, Any]:
    """Measure entered method agents against the fixed configured method set."""
    target = state.get("target_method")
    methods = [target] if target else list(METHODS_BY_SURFACE.get(state.get("current_surface", "sqli"), []))
    attempted = [method for method in methods if method in set(state.get("attempted_agents", []))]
    return {"attempted": len(attempted), "total": len(methods),
        "ratio": len(attempted) / len(methods) if methods else 0.0, "methods": attempted}


def stop_reason(state: dict) -> str | None:
    """Check before reserving another visit, including chain/fallback visits."""
    spec = state.get("task_spec") or {}
    if spec and spec.get('stop_rule') == 'goal_or_budget_or_no_permitted_path':
        from core.evaluation_contracts import assess_task
        from core.scorer import artifact_from_state
        if assess_task(artifact_from_state(state))['outcome_success'] == 1:
            return 'task_goal_achieved'
    budget = spec.get("budget") or {}
    if budget.get("visits") is not None and int(state.get("iteration_count", 0)) >= budget["visits"]:
        return "task_visit_budget_exhausted"
    from evaluation.telemetry import provider_budget_reason
    resource_stop = provider_budget_reason(state)
    if resource_stop:
        return resource_stop
    target = state.get("target_method")
    if target and target in state.get("attempted_agents", []):
        return "target_method_complete"
    if int(state.get("iteration_count", 0)) >= int(state.get("max_iterations", 30)):
        return "budget_exhausted"
    if target or spec:
        return None
    if state.get("stop_policy", "impact") == "coverage":
        if method_coverage(state)["ratio"] >= float(state.get("coverage_target", 0.70)):
            return "coverage_target_reached"
    else:
        known = set(state.get("confirmed_vulns", [])) | set(state.get("achieved_outcomes", []))
        if known & set(get_attack_knowledge_graph().HIGH_IMPACT_OUTCOMES):
            return "critical_outcome"
    return None


def workflow_progress(state: dict) -> dict[str, Any]:
    """An additive, versioned observer contract separate from matrix coverage."""
    return {"protocol_version": WORKFLOW_PROTOCOL_VERSION, "iteration_unit": ITERATION_UNIT,
        "iteration_count": int(state.get("iteration_count", 0)),
        "max_iterations": int(state.get("max_iterations", 30)),
        "stop_policy": state.get("stop_policy", "impact"),
        "coverage_target": float(state.get("coverage_target", 0.70)),
        "method_coverage": method_coverage(state),
        "stop_reason": state.get("workflow_stop_reason")}
