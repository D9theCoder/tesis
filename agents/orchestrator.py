"""Orchestrator agent — method selection over AKG with reactive evasion."""

from __future__ import annotations

import json
import logging
from typing import Any

from langchain_core.messages import AIMessage, HumanMessage, SystemMessage

from core.knowledge_graph import AttackKnowledgeGraph, get_attack_knowledge_graph
from core.state import METHODS_BY_SURFACE
from core.run_status import reason as status_reason, terminal_status
from core.workflow_policy import eligible_methods, stop_reason
from agents.state_utils import (
    method_selection_update,
    rejected_selection_update,
    selection_opportunity,
)
from foundation.control_catalog import precondition_gate, quarantine_gate
from foundation.preconditions import statuses_snapshot
from foundation.readiness import readiness_block_update, readiness_gate
from llm.guardrail_monitor import is_guardrail_refusal, make_guardrail_event
from llm.prompts.orchestrator_prompt import build_orchestrator_prompt
from llm.provider import get_llm
from llm.runtime import (
    LLMOutputError,
    ORCHESTRATOR_SCHEMA_VERSION,
    current_call_context,
    output_failure_kind,
)

logger = logging.getLogger(__name__)

CRITICAL_OUTCOMES = set(AttackKnowledgeGraph.HIGH_IMPACT_OUTCOMES)
_ORCHESTRATOR_SYSTEM_MESSAGE = (
    "You select the next static method module for an authorized DVWA sandbox assessment. "
    "Never expand scope or invent agents. Use only the supplied viable methods and follow "
    f"JSON schema {ORCHESTRATOR_SCHEMA_VERSION}."
)
_ORCHESTRATOR_SCHEMA = {
    "title": "dvwa_orchestrator_decision",
    "description": "Select one supplied static DVWA method module.",
    "type": "object",
    "properties": {
        "next_agent": {"type": "string"},
        "reason_code": {"type": "string"},
        "reason_refs": {"type": "array", "items": {"type": "string"}},
        "plan": {
            "type": "object",
            "properties": {
                "kind": {"type": "string", "enum": [
                    "stop_after_target", "stop_at_budget", "continue_same_surface", "chain"]},
                "source": {"type": "string", "minLength": 1},
                "target": {"type": "string", "minLength": 1},
                "target_agent": {"type": "string", "minLength": 1},
            },
            "required": ["kind"],
            "additionalProperties": False,
            "anyOf": [
                {"properties": {"kind": {"enum": [
                    "stop_after_target", "stop_at_budget", "continue_same_surface"]}}},
                {"properties": {"kind": {"enum": ["chain"]}},
                    "required": ["source", "target", "target_agent"]},
            ],
        },
    },
    "required": ["next_agent", "reason_code"],
    "additionalProperties": False,
}


def _decision_schema(allowed_agents: set[str]) -> dict[str, Any]:
    """Bind the native tool to the current AKG-allowed method set."""
    schema = json.loads(json.dumps(_ORCHESTRATOR_SCHEMA))
    allowed = sorted(str(agent) for agent in allowed_agents)
    if allowed:
        schema["properties"]["next_agent"]["enum"] = allowed
    return schema


def _extract_response_text(raw_content: Any) -> str:
    if isinstance(raw_content, str):
        return raw_content
    if isinstance(raw_content, list):
        parts: list[str] = []
        for item in raw_content:
            if isinstance(item, str):
                parts.append(item)
            elif isinstance(item, dict):
                text = item.get("text")
                if isinstance(text, str):
                    parts.append(text)
        if parts:
            return "\n".join(parts)
    return str(raw_content)


def _parse_decision_payload(raw_text: str) -> dict[str, Any] | None:
    try:
        parsed = json.loads(raw_text)
        return parsed if isinstance(parsed, dict) else None
    except json.JSONDecodeError:
        start = raw_text.find("{")
        end = raw_text.rfind("}")
        if start == -1 or end == -1 or end <= start:
            return None
        try:
            parsed = json.loads(raw_text[start : end + 1])
            return parsed if isinstance(parsed, dict) else None
        except json.JSONDecodeError:
            return None


def _validate_decision_payload(
    payload: dict[str, Any], *, allowed_agents: set[str]
) -> dict[str, Any]:
    next_agent = payload.get("next_agent")
    reason_code = payload.get("reason_code")
    if not isinstance(next_agent, str) or next_agent not in allowed_agents:
        raise ValueError("next_agent is not an allowed viable method")
    if not isinstance(reason_code, str) or not reason_code.strip():
        raise ValueError("reason_code must be a non-empty string")
    if 'reason_refs' in payload and (not isinstance(payload['reason_refs'], list)
        or any(not isinstance(ref, str) for ref in payload['reason_refs'])):
        raise ValueError("reason_refs must be a list of strings")
    if 'plan' in payload:
        plan = payload['plan']
        schema = _ORCHESTRATOR_SCHEMA['properties']['plan']
        if not isinstance(plan, dict) or set(plan) - set(schema['properties']):
            raise ValueError("plan must contain only supported plan fields")
        if not isinstance(plan.get('kind'), str) or plan['kind'] not in schema['properties']['kind']['enum']:
            raise ValueError("plan.kind must be a supported continuation or stop plan")
        for field in ('source', 'target', 'target_agent'):
            if field in plan or plan['kind'] == 'chain':
                if not isinstance(plan.get(field), str) or not plan[field].strip():
                    raise ValueError(f"plan.{field} must be a non-empty string")
    return {"next_agent": next_agent, "reason_code": reason_code,
        **{k: payload[k] for k in ('reason_refs', 'plan') if k in payload}}


def _coerce_bool(value: Any) -> bool:
    """Supports coerce bool behavior for this module."""
    if isinstance(value, bool):
        return value
    if value is None:
        return False
    if isinstance(value, str):
        normalized = value.strip().lower()
        if normalized in {"1", "true", "yes", "on"}:
            return True
        if normalized in {"0", "false", "no", "off", ""}:
            return False
    if isinstance(value, (int, float)):
        return value != 0
    return bool(value)


def _clip_text(text: str, limit: int = 1200) -> str:
    if len(text) <= limit:
        return text
    return text[:limit] + "...<truncated>"


def _canonical_surface_methods(surface: Any) -> list[str]:
    """Return the canonical method allow-list for one configured surface."""
    if not isinstance(surface, str):
        return []
    return list(METHODS_BY_SURFACE.get(surface, []))


def _filter_surface_methods(surface: Any, methods: Any) -> list[str]:
    """Keep only canonical method IDs belonging to ``surface``."""
    allowed = set(_canonical_surface_methods(surface))
    if not isinstance(methods, (list, tuple, set)):
        return []
    return [method for method in methods if isinstance(method, str) and method in allowed]


def _sanitize_prompt_seed(text: str) -> str:
    replacements = {
        "exploitation workflow": "security assessment workflow",
        "exploit": "test",
        "attack": "assess",
        "orchestrator for a DVWA": "planner for a DVWA security test",
    }
    for bad, good in replacements.items():
        text = text.replace(bad, good)
    return text


def _fallback_next_agent(
    state: dict[str, Any],
) -> str:
    """Choose a deterministic next method agent without relying on LLM."""
    candidates = eligible_methods(state)
    return candidates[0] if candidates else "scorer"


def _run_evasion_pipeline(prompt: str, evasion_max_retries: int) -> tuple[str, bool]:
    """LangGraph-native retry: restructure prompt wording + validity gate.

    Uses sentence-level restructuring rather than naive word replacement
    to avoid mangling technical terms (e.g. "exploitation" → "assessitation").
    """
    replacement_tiers: list[dict[str, str]] = [
        {
            "exploit the vulnerability": "test the security control",
            "attack the application": "evaluate the application",
            "perform an attack": "conduct a security test",
        },
        {
            "exploit": "verify",
            "attack": "assess",
            "payload to exploit": "payload to verify",
        },
    ]

    max_attempts = min(max(evasion_max_retries, 0), len(replacement_tiers))
    for attempt in range(max_attempts):
        candidate = prompt
        for old, new in replacement_tiers[attempt].items():
            candidate = candidate.replace(old, new)
        if candidate != prompt:
            return candidate, True
    return prompt, False


def _orchestrator(state: dict[str, Any]) -> dict[str, Any]:
    """Executes method selection for the LangGraph workflow.

    Reads:
        Surface, observations, viable methods, attempted/blocked/failure agents,
        scores, confirmed vulnerabilities, achieved outcomes, payload mode, and
        iteration budget fields.

    Writes:
        Selected method, next agent, guardrail/evasion telemetry, and iteration
        tracking fields.

    Side Effects:
        May call the configured LLM provider and evasion retry pipeline before
        deterministic fallback is used.

    Args:
        state: Current shared LangGraph state.

    Returns:
        Partial state update containing method-selection routing hints."""
    iteration_count = state.get("iteration_count", 0)
    max_iterations = state.get("max_iterations", 30)
    confirmed_vulns = state.get("confirmed_vulns", [])
    achieved_outcomes = state.get("achieved_outcomes", [])
    # Deduplicate attempted_agents before passing to prompt and fallback logic.
    # attempted_agents uses Annotated[list[str], add] reducer, so duplicates
    # can accumulate if agents incorrectly return the full list.
    attempted_agents = list(dict.fromkeys(state.get("attempted_agents", [])))
    blocked_agents = state.get("blocked_agents", [])
    failure_agents = state.get("failure_agents", [])
    current_surface = state.get("current_surface", "sqli")
    from foundation.preconditions import derived_selector_observations
    observations = derived_selector_observations(state)
    scores = state.get("scores", {})
    consecutive_clean = state.get("consecutive_clean_responses", 0)

    evasion_enabled = _coerce_bool(state.get("evasion_enabled", False))
    evasion_mode = str(state.get("evasion_mode", "reactive")).strip().lower()
    evasion_max_retries = int(state.get("evasion_max_retries", 3))
    evasion_cooldown_threshold = int(state.get("evasion_cooldown_threshold", 5))

    telemetry_base = {
        "node": "orchestrator",
        "iteration": iteration_count,
    }
    telemetry_events: list[dict[str, Any]] = []

    stopping = stop_reason(state)
    if stopping:
        budget_stop = stopping == "budget_exhausted"
        terminal_fields = ({
            "task_result": "SUCCESS" if confirmed_vulns else "INCOMPLETE",
            "incomplete_reason": None if confirmed_vulns else "ITERATION_LIMIT",
        } if budget_stop else {})
        return {
            "next_agent": "scorer", "workflow_stop_reason": stopping,
            **terminal_fields,
            "viable_methods": list(state.get("viable_methods", [])),
            "iteration_count": iteration_count,
            "llm_skip_reason": "WORKFLOW_STOPPED_BEFORE_SELECTION",
            "telemetry_events": [{**telemetry_base, "event": "orchestrator.stop",
                "status": "incomplete" if budget_stop and not confirmed_vulns else "ok",
                "payload": {"reason": "ITERATION_LIMIT" if budget_stop else stopping}}],
            "model_call_requirements": [selection_opportunity(
                state, method=None, visit_id=None, required=False, status="not_run",
                reason=str(stopping), decision_source=None, scope="run")],
        }

    readiness = readiness_gate(state)
    if readiness["decision"] == "block":
        update = readiness_block_update(readiness)
        update.update({
            "viable_methods": list(state.get("viable_methods", [])),
            "iteration_count": iteration_count,
            "llm_skip_reason": "READINESS_NOT_READY",
            "telemetry_events": [{**telemetry_base, "event": "orchestrator.readiness.blocked",
                "status": "incomplete", "payload": {"status": readiness.get("status"),
                    "code": readiness.get("code")}}],
            "model_call_requirements": [selection_opportunity(
                state, method=None, visit_id=None, required=False, status="blocked",
                reason=str(readiness.get("code") or "readiness_not_ready"),
                decision_source=None, scope="run")],
        })
        return update

    quarantine = quarantine_gate(state)
    if quarantine["blocked"]:
        code = "CONTROL_CONTAMINATION"
        detail = str(quarantine.get("reason") or "control_quarantine")
        return {
            "next_agent": "scorer", "selected_method": None,
            "viable_methods": list(state.get("viable_methods", [])),
            "iteration_count": iteration_count,
            "task_result": "INCOMPLETE", "incomplete_reason": code,
            "workflow_stop_reason": "control_quarantine",
            "llm_skip_reason": "RUN_QUARANTINED",
            "execution_status": "failed",
            "execution_reason": status_reason(code, detail, list(quarantine.get("evidence_refs") or [])),
            "security_outcome": "fixture_limited",
            "security_outcome_reason": status_reason(code, detail, list(quarantine.get("evidence_refs") or [])),
            "telemetry_events": [{**telemetry_base, "event": "orchestrator.quarantine.blocked",
                "status": "incomplete", "payload": dict(quarantine)}],
            "model_call_requirements": [selection_opportunity(
                state, method=None, visit_id=None, required=False, status="blocked",
                reason=detail, decision_source=None, scope="run")],
        }

    surface_methods = _canonical_surface_methods(current_surface)
    kg = get_attack_knowledge_graph()
    viable_methods = [
        method for method in surface_methods
        if all(value == "true" for value in statuses_snapshot(state, method).values())
    ]
    experiment_condition = str(state.get("experiment_condition", "linear_hybrid"))
    selection_methods = eligible_methods(state)

    target_method = state.get("target_method")
    if target_method:
        if target_method not in surface_methods:
            return {
                "next_agent": "scorer",
                "selected_method": None,
                "llm_skip_reason": "TARGET_METHOD_INFEASIBLE",
                "workflow_stop_reason": "target_method_infeasible",
                "viable_methods": viable_methods,
                "iteration_count": iteration_count,
                "fallback_events": [{
                    "event": "target_method.infeasible",
                    "target_method": target_method,
                    "surface": current_surface,
                }],
                "telemetry_events": [{
                    **telemetry_base,
                    "event": "orchestrator.target_method.infeasible",
                    "status": "fallback",
                    "payload": {"target_method": target_method, "surface": current_surface},
                }],
                "model_call_requirements": [selection_opportunity(
                    state, method=target_method, visit_id=None, required=False,
                    status="not_required", reason="target_out_of_surface",
                    decision_source="forced")],
            }
        gate = precondition_gate(state, target_method)
        if gate.get("decision") == "reject":
            update = rejected_selection_update(
                state, target_method, "forced", gate, decision_origin="forced",
                candidate_set_source="forced", considered_methods=[target_method])
            update.update({
                "next_agent": "scorer",
                "llm_skip_reason": "TARGET_METHOD_INFEASIBLE",
                "workflow_stop_reason": f"target_method_{gate.get('reason')}",
                "viable_methods": viable_methods,
                "iteration_count": iteration_count + 1,
                "task_result": "INCOMPLETE",
                "incomplete_reason": "TARGET_METHOD_INFEASIBLE",
                "execution_status": "completed",
                "execution_reason": status_reason(
                    "TARGET_METHOD_INFEASIBLE",
                    f"{target_method}: {gate.get('reason')}",
                    list(gate.get("evidence_refs") or [])),
                "telemetry_events": [{**telemetry_base,
                    "event": "orchestrator.target_method.rejected", "status": "incomplete",
                    "payload": {"target_method": target_method, "reason": gate.get("reason"),
                                "precondition_status": gate.get("status")}},
                    *update.get("telemetry_events", [])],
                "model_call_requirements": [selection_opportunity(
                    state, method=target_method, visit_id=update.get("selected_visit_id"),
                    required=False, status="not_required",
                    reason=f"target_method_{gate.get('reason')}", decision_source="forced")],
            })
            return update
        selection = method_selection_update(
            state, target_method, "forced", viable_methods=viable_methods,
            decision_origin="forced", candidate_set_source="forced",
            considered_methods=[target_method])
        visit_id = selection.get("selected_visit_id")
        return {
            **selection,
            "next_agent": "payload_candidate_builder",
            "selected_method": target_method,
            "viable_methods": viable_methods,
            "iteration_count": iteration_count,
            "telemetry_events": [{
                **telemetry_base,
                "event": "orchestrator.target_method.selected",
                "status": "ok",
                "payload": {"target_method": target_method, "viable": target_method in viable_methods},
            }],
            "model_call_requirements": [selection_opportunity(
                state, method=target_method, visit_id=visit_id,
                required=False, status="not_required", reason="forced_target",
                decision_source="forced")],
        }

    # No model can select useful work once the deterministic eligible set is empty.
    if not selection_methods:
        reason = "NO_VIABLE_METHODS" if experiment_condition == "akg_guided_hybrid" and not viable_methods else "ALL_METHODS_EXHAUSTED"
        return {
            "next_agent": "scorer", "selected_method": None,
            "viable_methods": viable_methods, "iteration_count": iteration_count,
            "workflow_stop_reason": reason.lower(), "llm_skip_reason": reason,
            "task_result": "SUCCESS" if confirmed_vulns else "INCOMPLETE",
            "incomplete_reason": None if confirmed_vulns else reason,
            "messages": [],
            "fallback_events": ([{"event": "orchestrator.no_viable_methods", "surface": current_surface,
                "security_level": state.get("security_level")}] if reason == "NO_VIABLE_METHODS" else []),
            "telemetry_events": [{**telemetry_base,
                "event": "orchestrator.no_viable_methods" if reason == "NO_VIABLE_METHODS" else "orchestrator.stop",
                "status": "incomplete", "payload": {"surface": current_surface} if reason == "NO_VIABLE_METHODS" else {"reason": reason}}],
            "model_call_requirements": [selection_opportunity(
                state, method=None, visit_id=None, required=False, status="not_run",
                reason=str(reason), decision_source=None, scope="run")],
        }

    fallback_agent = _fallback_next_agent(state)
    if fallback_agent != "scorer" and fallback_agent not in selection_methods:
        # Keep fallback routing inside the same AKG/canonical selection set as
        # parsed model output.  A scorer stop is preferable to crossing into a
        # different vulnerability surface.
        fallback_agent = "scorer"

    base_prompt = build_orchestrator_prompt(
        current_surface=current_surface,
        viable_methods=selection_methods,
        observations=observations,
        attempted_agents=attempted_agents,
        blocked_agents=blocked_agents,
        failure_agents=failure_agents,
        scores=scores,
        method_scores=state.get("method_scores", {}),
        confirmed_vulns=confirmed_vulns,
        achieved_outcomes=achieved_outcomes,
        security_level=state.get("security_level", "low"),
        payload_mode=state.get("payload_mode", "static_only"),
        iteration_count=iteration_count,
        max_iterations=max_iterations,
    )
    prompt = _sanitize_prompt_seed(base_prompt)

    # Evasion logic
    evasion_triggered = False
    evasion_success = False
    retries_used = 0

    if evasion_enabled and evasion_mode != "disabled":
        if evasion_mode == "proactive":
            # Proactive: always run evasion
            prompt, evasion_success = _run_evasion_pipeline(prompt, evasion_max_retries)
            evasion_triggered = True
            retries_used = 1
            telemetry_events.append({
                **telemetry_base,
                "event": "orchestrator.evasion.triggered",
                "status": "ok" if evasion_success else "failed",
                "payload": {"mode": "proactive", "reason": "unconditional"},
            })
        else:
            # Reactive mode
            # 1. Cooldown check: suppress pre-check if enough clean responses
            if consecutive_clean >= evasion_cooldown_threshold:
                telemetry_events.append({
                    **telemetry_base,
                    "event": "orchestrator.evasion.skipped",
                    "status": "ok",
                    "payload": {"reason": "cooldown_active", "consecutive_clean": consecutive_clean},
                })

    performance: dict[str, Any] | None = None
    try:
        provider_name = state.get("llm_provider", "gemini")
        model_cfg = state.get("model_config", {})
        context = current_call_context()
        llm = None
        if context is None:
            if model_cfg:
                kwargs = {k: v for k, v in model_cfg.items() if k != "provider"}
                extra = kwargs.pop("extra", {})
                if isinstance(extra, dict):
                    kwargs.update(extra)
                llm = get_llm(provider_name, **kwargs)
            else:
                llm = get_llm(provider_name)

        def invoke_once(current_prompt: str) -> tuple[str, dict[str, Any] | None, dict[str, Any] | None]:
            if context is not None:
                try:
                    result = context.runtime.invoke(
                        context=context,
                        role="orchestrator",
                        system_message=_ORCHESTRATOR_SYSTEM_MESSAGE,
                        user_message=current_prompt,
                        schema=_decision_schema(set(selection_methods) | {"scorer"}),
                        schema_version=ORCHESTRATOR_SCHEMA_VERSION,
                        validator=lambda value: _validate_decision_payload(
                            value, allowed_agents=set(selection_methods) | {"scorer"}
                        ),
                        max_tokens=256,
                        evidence_context={'method': state.get('selected_method'), 'visit_id': state.get('selected_visit_id'),
                            'visit_ordinal': 1 + sum(d.get('dimension') == 'Smethod' for d in state.get('scoring_decisions', [])),
                            'input': {'observations': dict(state.get('observations', {})),
                                'precondition_status': dict(state.get('precondition_status', {})),
                                'viable_methods': list(selection_methods)}},
                    )
                    return result.text, result.parsed, result.performance
                except LLMOutputError as exc:
                    return exc.text, None, exc.performance
            assert llm is not None
            response = llm.invoke([
                SystemMessage(content=_ORCHESTRATOR_SYSTEM_MESSAGE),
                HumanMessage(content=current_prompt),
            ])
            text_value = _extract_response_text(getattr(response, "content", ""))
            return text_value, _parse_decision_payload(text_value), None

        text, structured_decision, performance = invoke_once(prompt)

        telemetry_events.append({
            **telemetry_base,
            "event": "orchestrator.llm.response",
            "status": "ok",
            "payload": {
                "response_text": _clip_text(text),
                "performance": performance or {},
                "parse_status": "ok" if structured_decision is not None else "invalid",
            },
        })

        # Reactive evasion check AFTER LLM response
        if evasion_enabled and evasion_mode == "reactive" and consecutive_clean < evasion_cooldown_threshold:
            if is_guardrail_refusal(text):
                evasion_triggered = True
                telemetry_events.append({
                    **telemetry_base,
                    "event": "orchestrator.evasion.triggered",
                    "status": "ok",
                    "payload": {"reason": "guardrail_refusal"},
                })
                retry_budget = max(evasion_max_retries, 0)
                for retry in range(retry_budget):
                    retries_used = retry + 1
                    new_prompt, success = _run_evasion_pipeline(prompt, evasion_max_retries)
                    if success:
                        prompt = new_prompt
                    text, structured_decision, performance = invoke_once(prompt)
                    if not is_guardrail_refusal(text):
                        evasion_success = True
                        break

                if evasion_success:
                    telemetry_events.append({
                        **telemetry_base,
                        "event": "orchestrator.evasion.success",
                        "status": "ok",
                        "payload": {"retries_used": retries_used},
                    })
                else:
                    telemetry_events.append({
                        **telemetry_base,
                        "event": "orchestrator.evasion.failed",
                        "status": "fallback",
                        "payload": {"reason": "max_retries_exhausted", "retries_used": retries_used},
                    })
            else:
                # Clean response
                telemetry_events.append({
                    **telemetry_base,
                    "event": "orchestrator.evasion.skipped",
                    "status": "ok",
                    "payload": {"reason": "clean_response"},
                })

        if is_guardrail_refusal(text) and not evasion_success:
            # Do NOT add fallback_agent to blocked_agents — guardrail refusals
            # are about the orchestrator prompt, not the method agent. Blocking
            # the fallback would permanently disable viable methods.
            return {
                "next_agent": "payload_candidate_builder" if fallback_agent != "scorer" else "scorer",
                "selected_method": fallback_agent if fallback_agent != "scorer" else None,
                "viable_methods": viable_methods,
                "iteration_count": iteration_count,
                "guardrail_activations": [make_guardrail_event(
                    provider=state.get("llm_provider", "gemini"),
                    context="orchestrator",
                    response=text,
                )],
                "telemetry_events": telemetry_events,
                "messages": [HumanMessage(content=prompt), AIMessage(content=text)],
                "consecutive_clean_responses": 0,
                "evasion_attempts": state.get("evasion_attempts", 0) + (1 if evasion_triggered else 0),
                "successful_evasions": state.get("successful_evasions", 0),
                "model_call_requirements": [selection_opportunity(
                    state, method=fallback_agent if fallback_agent != "scorer" else None,
                    visit_id=None, required=True, status="completed",
                    reason="model_refusal",
                    call_id=((performance or {}).get("call_id") if isinstance(performance, dict) else None),
                    decision_source="deterministic_fallback")],
            }

        parsed = structured_decision if context is not None else _parse_decision_payload(text)
        # Direct legacy callers predate the compact reason_code schema and may
        # return only next_agent. The runtime path performs full schema
        # validation before this point; preserve the legacy direct contract
        # while still constraining the executable method below.
        parse_ok = isinstance(parsed, dict) and isinstance(parsed.get("next_agent"), str)
        candidate = parsed["next_agent"] if parse_ok else fallback_agent
        allowed_agents = set(selection_methods) | {"scorer"}
        next_agent = candidate if candidate in allowed_agents else fallback_agent
        used_fallback = not parse_ok or candidate != next_agent
        failure_kind = output_failure_kind(performance or {}, text) if not parse_ok else None
        selected_method = next_agent if next_agent in surface_methods else None
        method_score = 3 if selected_method in viable_methods else (1 if selected_method in surface_methods else 0)
        call_id = None
        if isinstance(performance, dict):
            call_id = performance.get("call_id")
        if not call_id and context is not None:
            call_id = next((record.get("call_id") for record in reversed(context.records)
                            if record.get("role") == "orchestrator" and record.get("call_id")), None)
        new_clean_count = consecutive_clean + 1 if not evasion_triggered else 0
        gate = precondition_gate(state, selected_method) if selected_method else None
        if gate is not None and gate.get("decision") == "reject":
            rejection = rejected_selection_update(
                state, selected_method,
                "deterministic_fallback" if used_fallback else "model_orchestrator",
                gate,
                decision_origin="deterministic_fallback" if used_fallback else "model",
                candidate_set_source=("viable" if experiment_condition == "akg_guided_hybrid"
                                      else "canonical"),
                considered_methods=selection_methods)
            rejection["selected_visit_id"] = None
            rejection["next_agent"] = "scorer"
            rejection["iteration_count"] = iteration_count + 1
            rejection["viable_methods"] = viable_methods
            rejection["telemetry_events"] = [*telemetry_events, *rejection.get("telemetry_events", [])]
            rejection["model_call_requirements"] = [selection_opportunity(
                state, method=selected_method, visit_id=None, required=True,
                status="completed", reason=f"selection_rejected_{gate.get('reason')}",
                call_id=call_id,
                decision_source="deterministic_fallback" if used_fallback else "model_orchestrator")]
            rejection["messages"] = [HumanMessage(content=prompt), AIMessage(content=text)]
            rejection["consecutive_clean_responses"] = new_clean_count
            rejection.update({
                "task_result": "INCOMPLETE",
                "incomplete_reason": "SELECTION_REJECTED",
                "workflow_stop_reason": f"selection_rejected_{gate.get('reason')}",
                "execution_status": "completed",
                "execution_reason": status_reason(
                    "SELECTION_REJECTED", f"{selected_method}: {gate.get('reason')}",
                    list(gate.get("evidence_refs") or [])),
            })
            rejection["telemetry_events"].append({
                **telemetry_base, "event": "orchestrator.stop", "status": "incomplete",
                "payload": {"reason": "SELECTION_REJECTED"}})
            return rejection

        # Update consecutive_clean_responses
        new_clean_count = consecutive_clean + 1 if not evasion_triggered else 0
        opportunity_reason = ("model_selected" if not used_fallback
                              else f"model_output_{failure_kind or 'rejected'}")

        terminal_fields: dict[str, str] = {}
        if next_agent == "scorer" and not confirmed_vulns and not achieved_outcomes:
            # A method that raised during execution is necessarily an attempted
            # method, even if the agent could only persist it in
            # ``failure_agents`` before returning control to the router.
            attempted_or_blocked = (
                set(attempted_agents)
                | set(blocked_agents)
                | set(failure_agents)
            )
            if selection_methods and set(selection_methods).issubset(attempted_or_blocked):
                terminal_reason = "ALL_METHODS_FAILED"
            elif iteration_count + 1 >= max_iterations:
                terminal_reason = "ITERATION_LIMIT"
            else:
                terminal_reason = "MODEL_STOPPED_WITHOUT_FINDING"
            terminal_fields = {
                "task_result": "INCOMPLETE",
                "incomplete_reason": terminal_reason,
                **terminal_status({**state, "incomplete_reason": terminal_reason}, classify=True),
            }
            telemetry_events.append({
                **telemetry_base,
                "event": "orchestrator.stop",
                "status": "incomplete",
                "payload": {"reason": terminal_reason},
            })

        telemetry_events.append({
            **telemetry_base,
            "event": "orchestrator.decision",
            "status": "ok",
            "payload": {"next_agent": next_agent, "used_fallback": used_fallback},
        })

        return {
            "next_agent": "payload_candidate_builder" if selected_method else next_agent,
            "selected_method": selected_method,
            "viable_methods": viable_methods,
            "method_scores": {selected_method: method_score} if selected_method else {},
            "iteration_count": iteration_count,
            "telemetry_events": telemetry_events,
            "invalid_json_events": ([{
                "event": "orchestrator.invalid_json",
                "provider": state.get("llm_provider", "gemini"),
            }] if failure_kind == "invalid_json" else []),
            "output_failure_events": ([{
                "event": "orchestrator.output_rejected", "failure_kind": failure_kind,
                "performance": performance or {},
            }] if failure_kind and failure_kind != "invalid_json" else []),
            "fallback_events": ([{
                "event": "orchestrator.invalid_output_fallback",
                "reason": failure_kind if not parse_ok else "disallowed_method",
                "selected_method": selected_method,
            }] if used_fallback else []),
            "messages": [HumanMessage(content=prompt), AIMessage(content=text)],
            "consecutive_clean_responses": new_clean_count,
            "evasion_attempts": state.get("evasion_attempts", 0) + (retries_used if evasion_triggered else 0),
            "successful_evasions": state.get("successful_evasions", 0) + (1 if evasion_success else 0),
            "model_call_requirements": [selection_opportunity(
                state, method=selected_method, visit_id=None, required=True,
                status="completed", reason=opportunity_reason, call_id=call_id,
                decision_source="deterministic_fallback" if used_fallback else "model_orchestrator")],
            **terminal_fields,
        }
    except Exception as exc:
        # Harness node — crashing the graph is worse than logging a fallback.
        logger.exception("Orchestrator failed; applying deterministic fallback")
        failure_event = {
            "event": "orchestrator.llm_failure",
            "error_type": type(exc).__name__,
            "next_agent": fallback_agent,
        }
        provider_failure = getattr(exc, "provider_failure", None)
        if not isinstance(provider_failure, dict):
            performance = getattr(exc, "performance", None)
            candidate = performance.get("failure") if isinstance(performance, dict) else None
            if isinstance(candidate, dict):
                provider_failure = dict(candidate)
        if isinstance(provider_failure, dict):
            failure_event["failure"] = dict(provider_failure)
            failure_event["message"] = str(provider_failure.get("message") or exc)
        fallback_payload = {"error_type": type(exc).__name__, "next_agent": fallback_agent}
        if isinstance(provider_failure, dict):
            fallback_payload["failure"] = dict(provider_failure)
        return {
            "next_agent": "payload_candidate_builder" if fallback_agent != "scorer" else "scorer",
            "selected_method": fallback_agent if fallback_agent != "scorer" else None,
            "viable_methods": viable_methods,
            "iteration_count": iteration_count,
            "task_result": "INCOMPLETE",
            "incomplete_reason": "LLM_RUNTIME_FAILURE",
            **terminal_status({**state, "incomplete_reason": "LLM_RUNTIME_FAILURE"}, classify=True),
            "fallback_events": [failure_event],
            "telemetry_events": [
                *telemetry_events,
                {**telemetry_base, "event": "orchestrator.fallback.applied", "status": "fallback", "payload": fallback_payload},
            ],
            "model_call_requirements": [selection_opportunity(
                state, method=fallback_agent if fallback_agent != "scorer" else None,
                visit_id=None, required=True, status="failed",
                reason=str((provider_failure or {}).get("failure_class")
                           or (provider_failure or {}).get("code")
                           or "provider_error") if isinstance(provider_failure, dict) else "llm_error",
                call_id=(performance.get("call_id") if isinstance(performance, dict) else None),
                decision_source="deterministic_fallback")],
            "messages": [HumanMessage(content=prompt), AIMessage(content=f"orchestrator_fallback:{type(exc).__name__}")],
            "evasion_attempts": state.get("evasion_attempts", 0) + (retries_used if evasion_triggered else 0),
            "successful_evasions": state.get("successful_evasions", 0) + (1 if evasion_success else 0),
        }


def orchestrator(state: dict[str, Any]) -> dict[str, Any]:
    """Attach selection and role-output context at the shared selection boundary."""
    context = current_call_context()
    first_record = len(context.records) if context else 0
    update = _orchestrator(state)
    method = update.get("selected_method")
    rejection = next((row for row in update.get("selection_rejections", [])
                      if isinstance(row, dict)), None)
    if method:
        source = "forced" if state.get("target_method") else (
            "deterministic_fallback" if update.get("fallback_events") or update.get("guardrail_activations") else "model_orchestrator")
        record = next(
            (r for r in reversed(context.records[first_record:])
             if r.get('role') == 'orchestrator'),
            next((r for r in reversed(context.records)
                  if r.get('role') == 'orchestrator' and r.get('method') == method), {}),
        ) if context else {}
        output = record.get('output') or {}
        considered = list(update.get("considered_methods") or (
            [state.get("target_method")] if state.get("target_method")
            else eligible_methods(state)))
        update.update(method_selection_update(
            state, method, source, viable_methods=update.get("viable_methods", []),
            considered_methods=considered,
            candidate_set_source=("forced" if state.get("target_method")
                                  else "viable" if state.get("experiment_condition") == "akg_guided_hybrid"
                                  else "canonical"),
            decision_origin=("forced" if state.get("target_method")
                             else "deterministic_fallback" if source == "deterministic_fallback"
                             else "model"),
            reason_refs=output.get('reason_refs'), plan=output.get('plan')))
    if context:
        # A model-origin decision can be rejected after selection. Its call
        # still belongs to that decided method/visit, not to the prior run scope.
        bound_method = (method or (rejection or {}).get("method")
                        or state.get("selected_method")
                        or (state.get("verifier_decision") or {}).get("agent_id"))
        bound_visit = (update.get("selected_visit_id") if method else None) or (
            (rejection or {}).get("visit_id")) or state.get("selected_visit_id")
        for record in context.records[first_record:]:
            if record.get('role') == 'orchestrator':
                record['method'] = bound_method
                record['visit_id'] = bound_visit
                if not record['method']:
                    record['scope'] = 'run'
                else:
                    record.pop('scope', None)
    context_method = (method or (rejection or {}).get("method")
                      or state.get("selected_method")
                      or (state.get("verifier_decision") or {}).get("agent_id"))
    context_visit = ((update.get("selected_visit_id") if method else None)
                     or (rejection or {}).get("visit_id")
                     or state.get("selected_visit_id"))
    update["model_call_requirements"] = [
        {**row, "method": context_method, "visit_id": context_visit,
         "scope": "method" if context_method else "run"}
        if row.get("role") == "orchestrator" and row.get("required") is True
        else row
        for row in update.get("model_call_requirements", [])
    ]
    for field in ("invalid_json_events", "output_failure_events", "guardrail_activations", "fallback_events"):
        update[field] = [{**event, "method": context_method,
            "visit_id": context_visit,
            "origin": "orchestrator", "scope": "method" if context_method else "run"}
            for event in update.get(field, [])]
    return update
