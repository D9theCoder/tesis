"""LangGraph workflow assembly (3-surface deep-method)."""

from __future__ import annotations

import logging
from functools import wraps
from typing import Literal

from langgraph.graph import END, START, StateGraph

from agents.orchestrator import orchestrator
from agents.sqli.sqli_union_agent import sqli_union_agent
from agents.sqli.sqli_error_agent import sqli_error_agent
from agents.sqli.sqli_boolean_blind_agent import sqli_boolean_blind_agent
from agents.sqli.sqli_time_blind_agent import sqli_time_blind_agent
from agents.access_control.ac_idor_agent import ac_idor_agent
from agents.access_control.ac_vertical_escalation_agent import ac_vertical_escalation_agent
from agents.access_control.ac_force_browse_agent import ac_force_browse_agent
from agents.brute_force.bf_dictionary_agent import bf_dictionary_agent
from agents.brute_force.bf_spray_agent import bf_spray_agent
from agents.state_utils import validated_payload_candidates
from core.chaining_coordinator import chaining_router_node
from core.state import ExploitationState
from foundation.payload_generator import payload_candidate_builder_node
from foundation.payload_validator import payload_validator_node
from foundation.recon import recon
from foundation.discovery import DiscoverySessionStore, discovery_session_scope, discovery_node, discovery_settings, discovery_deadline, _remaining_requests
from foundation.http_client import target_request_budget, response_resource_scope, TargetRequestBudgetExceeded
from datetime import datetime, timezone
from time import monotonic
from foundation.http_client import (
    capture_containment_events,
    http_request_counters,
    request_scope,
    snapshot_http_request_counters,
)
from llm.runtime import serialized_dvwa_node, current_call_context
from tesis.runtime_events import redact_secrets


GRAPH_BUILD_VERSION = "execution-graph"

RUNTIME_AGENT_NODE_NAMES: tuple[str, ...] = (
    "sqli_union",
    "sqli_error",
    "sqli_boolean_blind",
    "sqli_time_blind",
    "ac_idor",
    "ac_vertical_escalation",
    "ac_force_browse",
    "bf_dictionary",
    "bf_spray",
)

RUNTIME_AGENT_HANDLERS = {
    "sqli_union": sqli_union_agent,
    "sqli_error": sqli_error_agent,
    "sqli_boolean_blind": sqli_boolean_blind_agent,
    "sqli_time_blind": sqli_time_blind_agent,
    "ac_idor": ac_idor_agent,
    "ac_vertical_escalation": ac_vertical_escalation_agent,
    "ac_force_browse": ac_force_browse_agent,
    "bf_dictionary": bf_dictionary_agent,
    "bf_spray": bf_spray_agent,
}


def _serialized_http_handler(handler, store):
    """Wrap a complete node that uses HTTP in the matrix-wide DVWA gate."""
    @wraps(handler)
    def wrapped(state):
        name = str(getattr(handler, "__name__", ""))
        phase = "recon" if name == "recon" else (
            "destination" if name == "chaining_router_node" else "method")
        method = name if name in RUNTIME_AGENT_HANDLERS else state.get("selected_method")
        task_budget = (state.get("task_spec") or {}).get("budget") or {}
        requests = task_budget.get("target_requests")
        counters = http_request_counters() or state.get("http_request_counters") or {}
        remaining = max(0, requests - int(counters.get("total_requests", 0))) if requests is not None else 2**63 - 1
        deadline = None
        if name == "recon":
            remaining = min(remaining, _remaining_requests(state))
            deadline = discovery_deadline(state)
        if task_budget.get("elapsed_seconds") is not None:
            try:
                started = datetime.fromisoformat(str(state.get("started_at")))
                task_deadline = monotonic() + task_budget["elapsed_seconds"] - (datetime.now(timezone.utc) - started).total_seconds()
                deadline = min(deadline, task_deadline) if deadline is not None else task_deadline
            except (TypeError, ValueError):
                deadline = monotonic()
        with discovery_session_scope(store), response_resource_scope(state), request_scope(phase=phase, method=method):
            with serialized_dvwa_node(), capture_containment_events() as events, target_request_budget(remaining, deadline=deadline) as quota:
                try:
                    update = handler(state)
                except TargetRequestBudgetExceeded:
                    update = {"next_agent": "scorer", "workflow_stop_reason": "task_transport_budget_exhausted"}
                if quota["exhausted"]:
                    update.update(next_agent="scorer", workflow_stop_reason="task_transport_budget_exhausted")
        if name == "recon":
            budget = state.get("discovery_budget") or {}
            update["discovery_budget"] = {**budget, "target_requests": int(budget.get("target_requests", 0)) + quota["used"],
                                          "started_at": budget.get("started_at") or datetime.now(timezone.utc).isoformat()}
        update["http_request_counters"] = (
            http_request_counters() or snapshot_http_request_counters())
        recorded = list(update.get("containment_events", []))
        for event in events:
            if event not in recorded:
                recorded.append({**event, "method": state.get("selected_method"),
                    "visit_id": state.get("selected_visit_id")})
        if recorded:
            update["containment_events"] = recorded
        return update

    return wrapped


def _record_model_calls(handler):
    """Persist completed node-owned call receipts for attributable continuation."""
    @wraps(handler)
    def wrapped(state):
        context = current_call_context()
        offset = len(context.records) if context else 0
        from evaluation.telemetry import provider_budget_scope, provider_budget_reason, TaskProviderBudgetExceeded
        reason = provider_budget_reason(state)
        if reason:
            return {'next_agent': 'scorer', 'workflow_stop_reason': reason}
        try:
            with provider_budget_scope(state):
                update = handler(state)
        except TaskProviderBudgetExceeded as exc:
            update = {'next_agent': 'scorer', 'workflow_stop_reason': exc.reason}
        if context and len(context.records) > offset:
            update["llm_call_receipts"] = redact_secrets(context.records[offset:])
        return update
    return wrapped


def route_from_orchestrator(state: ExploitationState) -> Literal["discovery", "chaining_router", "payload_candidate_builder", "scorer"]:
    """Routes from orchestrator output to payload preparation or termination.

    Args:
        state: Current shared LangGraph state after method selection.

    Returns:
        Name of the next graph node or `END` when execution should stop."""
    next_agent = state.get("next_agent", "scorer")
    if next_agent in {"discovery", "chaining_router", "payload_candidate_builder", "scorer"}:
        return next_agent
    if next_agent in RUNTIME_AGENT_NODE_NAMES:
        return "payload_candidate_builder"
    logging.getLogger(__name__).warning("Unknown next_agent %r — falling back to scorer", next_agent)
    return "scorer"


def route_from_payload_validator(state: ExploitationState) -> str:
    """Routes validated payload output to the selected method agent or chaining router.

    Args:
        state: Current shared LangGraph state after candidate validation.

    Returns:
        Method node name or `chaining_router` when no method can run."""
    selected = state.get("selected_method") or state.get("next_agent")
    if selected in RUNTIME_AGENT_NODE_NAMES:
        candidates = validated_payload_candidates(state, selected)
        if candidates:
            return selected
    if state.get("next_agent") == "scorer":
        return "scorer"
    return "chaining_router"


def route_from_chaining_router(state: ExploitationState) -> Literal["payload_candidate_builder", "orchestrator", "scorer"]:
    """Routes chaining-router decisions to orchestrator, candidate building, scorer, or end.

    Args:
        state: Current shared LangGraph state after chain evaluation.

    Returns:
        Next graph node name or `END`."""
    next_agent = state.get("next_agent", "scorer")
    if next_agent in RUNTIME_AGENT_NODE_NAMES:
        return "payload_candidate_builder"
    if next_agent in {"orchestrator", "scorer"}:
        return next_agent
    return "scorer"


# NOTE: llm_provider and surface are accepted for API compatibility but currently
# do not alter graph topology. Future per-surface or per-provider customization
# may use these parameters.
def build_framework(llm_provider: str = "gemini", surface: str = "sqli", checkpointer=None):
    """Builds the LangGraph execution graph for the DVWA framework.

    Args:
        llm_provider: Provider name accepted for API compatibility.
        surface: Initial surface name accepted for API compatibility.
        checkpointer: Optional LangGraph checkpointer. Defaults to a
            process-local `MemorySaver` (tests, dry runs). Pass an
            experiment-local `SqliteSaver` for durable runs. Topology is
            unchanged either way.

    Returns:
        Compiled graph with recon, orchestration, payload, method-agent, chaining,
        and scoring nodes wired according to the runtime topology."""
    # Lazy import to avoid circular dependency: scorer imports from core.state
    # which is imported by graph_builder.
    from core.scorer import scorer
    store = DiscoverySessionStore()
    def scoped_decision(state):
        with discovery_session_scope(store), response_resource_scope(state):
            return _record_model_calls(orchestrator)(state)
    graph = StateGraph(ExploitationState)
    graph.add_node("discovery", _serialized_http_handler(discovery_node, store))
    graph.add_conditional_edges("discovery", lambda state: "scorer" if state.get("next_agent") == "scorer" else "orchestrator", {"scorer": "scorer", "orchestrator": "orchestrator"})
    graph.add_node("recon", _serialized_http_handler(recon, store))
    graph.add_node("orchestrator", scoped_decision)
    graph.add_node("payload_candidate_builder", _record_model_calls(payload_candidate_builder_node))
    graph.add_node("payload_validator", payload_validator_node)
    graph.add_node("chaining_router", _serialized_http_handler(chaining_router_node, store))
    graph.add_node("scorer", scorer)
    for name in RUNTIME_AGENT_NODE_NAMES:
        graph.add_node(name, _serialized_http_handler(RUNTIME_AGENT_HANDLERS[name], store))
        graph.add_edge(name, "chaining_router")
    graph.add_edge(START, "recon")
    graph.add_edge("recon", "orchestrator")
    graph.add_conditional_edges("orchestrator", route_from_orchestrator)
    graph.add_edge("payload_candidate_builder", "payload_validator")
    graph.add_conditional_edges("payload_validator", route_from_payload_validator,
        {node: node for node in (*RUNTIME_AGENT_NODE_NAMES, "scorer", "chaining_router")})
    graph.add_conditional_edges("chaining_router", route_from_chaining_router)
    graph.add_edge("scorer", END)
    from langgraph.checkpoint.memory import MemorySaver
    return graph.compile(checkpointer=MemorySaver() if checkpointer is None else checkpointer)
