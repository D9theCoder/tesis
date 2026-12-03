"""Prompt builder for orchestration decisions (method selection)."""

from __future__ import annotations

from llm.prompts.context import context_json


def build_orchestrator_prompt(
    *,
    current_surface: str,
    viable_methods: list[str],
    observations: dict[str, bool],
    attempted_agents: list[str],
    blocked_agents: list[str],
    failure_agents: list[str],
    scores: dict[str, int],
    method_scores: dict[str, int] | None = None,
    confirmed_vulns: list[str],
    achieved_outcomes: list[str],
    security_level: str,
    payload_mode: str = "static_only",
    iteration_count: int,
    max_iterations: int,
) -> str:
    """Builds orchestrator prompt for framework execution.

    Args:
        current_surface: Value used by this function.
        viable_methods: Value used by this function.
        observations: Value used by this function.
        attempted_agents: Value used by this function.
        blocked_agents: Value used by this function.
        failure_agents: Value used by this function.
        scores: Value used by this function.
        method_scores: Value used by this function.
        confirmed_vulns: Value used by this function.
        achieved_outcomes: Value used by this function.
        security_level: Value used by this function.
        payload_mode: Value used by this function.
        iteration_count: Value used by this function.
        max_iterations: Value used by this function."""
    remaining = max(max_iterations - iteration_count, 0)

    stable = {
        "surface": current_surface,
        "security_level": security_level,
        "payload_mode": payload_mode,
        "viable_methods": viable_methods,
    }
    changing = {
        "attempted_methods": attempted_agents,
        "blocked_methods": blocked_agents,
        "failed_methods": failure_agents,
        "observations": observations,
        "scores": scores,
        "method_scores": method_scores or {},
        "confirmed_findings": confirmed_vulns,
        "achieved_outcomes": achieved_outcomes,
        "remaining_iterations": remaining,
    }
    return (
        "Select one next_agent from viable_methods, preferring an unattempted method "
        "whose precondition observation in observations is true. Never select a method "
        "whose corresponding observation is false (e.g. do not pick ac_force_browse when "
        "force_browse_endpoints_visible is false, ac_idor when object_ids_enumerable is "
        "false, or ac_vertical_escalation when role_based_access_present is false). "
        "Include reason_refs listing ONLY observation keys whose value in observations is "
        'true (never cite false keys), and include plan (e.g. {"kind":"continue_same_surface"} '
        'or {"kind":"stop_at_budget"}). '
        'Return only JSON matching {"next_agent":"method-id","reason_code":"best_viable",'
        '"reason_refs":["obs_key"],"plan":{"kind":"continue_same_surface"}}.\n'
        f"Context: {context_json(stable, changing)}"
    )
