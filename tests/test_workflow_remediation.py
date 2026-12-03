"""Graph-level visit-budget contract; no external I/O."""

from copy import deepcopy

from agents.state_utils import make_update, method_selection_update
from core.graph_builder import RUNTIME_AGENT_HANDLERS, build_framework
from core.state import new_default_state
from tests.support import READY_RECEIPT


def test_one_visit_budget_stops_the_graph_after_one_method(monkeypatch):
    """A one-visit budget admits one method visit and then stops before another."""
    monkeypatch.setattr("core.graph_builder.recon", lambda state: {
        "readiness": deepcopy(READY_RECEIPT),
        "observations": {},
        "next_agent": "orchestrator",
    })
    received = []

    def orchestrator(state):
        if state.get("selected_method"):
            return {"next_agent": "scorer", "workflow_stop_reason": "budget_exhausted"}
        return {
            **method_selection_update(state, "sqli_union", "forced"),
            "next_agent": "payload_candidate_builder",
        }

    def method(state):
        received.append(deepcopy(state))
        return make_update(state=state, module_name="sqli_union", tried_payloads=[])

    monkeypatch.setattr("core.graph_builder.orchestrator", orchestrator)
    monkeypatch.setitem(RUNTIME_AGENT_HANDLERS, "sqli_union", method)

    result = build_framework().invoke(
        {**new_default_state(), "max_iterations": 1, "current_surface": "sqli"},
        config={"configurable": {"thread_id": "bounded"}},
    )

    assert len(received) == 1
    assert result["iteration_count"] == 1
    assert result["workflow_stop_reason"] == "budget_exhausted"
