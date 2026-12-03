"""Regression tests for AC role-boundary scope, oracle chain refresh, and orchestrator evidence refs."""

from __future__ import annotations

import json
from types import SimpleNamespace
from unittest.mock import MagicMock

from agents.orchestrator import orchestrator
from core.chaining_coordinator import refresh_chain_assessment_with_oracles
from evaluation.scoring_evidence import chain_availability, output_references_valid
from foundation.preconditions import derive_precondition_status, make_observation_fact
from foundation.recon import _measure_vertical_role_boundary
from llm.prompts.orchestrator_prompt import build_orchestrator_prompt
from llm.runtime import _CURRENT_CONTEXT, CoordinateCallContext, LLMCallResult, LLMRuntime, RoleSettings


def _fake_protocol_source() -> dict:
    from evaluation.scoring_evidence import evidence_hash

    doc = {
        "fixture_id": "dvwa-test",
        "protocol_version": "ranking-session-acceptance",
        "oracle_protocol": {
            "kind": "dvwa_candidate_permission",
            "enabled": True,
            "protected_paths": ["/vulnerabilities/authbypass/"],
            "path_signals": {
                "/vulnerabilities/authbypass/": [
                    "This page should only be accessible by the admin user"
                ]
            },
        },
    }
    return {
        "source_id": "test-permission-protocol",
        "origin": "operator_fixture",
        "sha256": evidence_hash(doc),
        "document": doc,
    }


def test_role_boundary_fact_persists_across_new_agent_session_same_principal():
    admin_session = MagicMock()
    admin_session.get.return_value = SimpleNamespace(
        status_code=200,
        url="http://172.19.48.1/dvwa/vulnerabilities/authbypass/",
        text="This page should only be accessible by the admin user",
    )
    nonadmin_session = MagicMock()
    nonadmin_session.get.return_value = SimpleNamespace(
        status_code=403,
        url="http://172.19.48.1/dvwa/vulnerabilities/authbypass/",
        text="Unauthorised",
    )
    state = {
        "fixture_id": "dvwa-test",
        "protocol_version": "ranking-session-acceptance",
        "security_level": "high",
        "scoring_oracles": [_fake_protocol_source()],
        "readiness": {"session": {"principal": "admin", "fingerprint": "admin-fp"}},
    }
    update = _measure_vertical_role_boundary(
        state,
        admin_session=admin_session,
        admin_principal="admin",
        admin_fingerprint="admin-fp",
        nonadmin_session=nonadmin_session,
        nonadmin_principal="gordonb",
        nonadmin_fingerprint="recon-nonadmin-fp",
        level="high",
    )
    assert update["precondition_status"]["role_based_access_present"] == "true"
    facts = update["observation_facts"]
    assert facts[0]["scope"]["session_scope"] == "run"

    # Simulate ac_vertical_escalation_agent opening a fresh non-admin session
    # for the same principal (new PHPSESSID / fingerprint).
    new_session_state = {
        **state,
        "observation_facts": facts,
        "method_principals": {"ac_vertical_escalation": "gordonb"},
        "method_session_fingerprints": {"ac_vertical_escalation": "agent-fresh-nonadmin-fp"},
    }
    assert derive_precondition_status(
        new_session_state, keys=["role_based_access_present"], method="ac_vertical_escalation"
    )["role_based_access_present"] == "true"

    # Wrong principal must still be rejected.
    wrong_principal_state = {
        **new_session_state,
        "method_principals": {"ac_vertical_escalation": "smithy"},
    }
    assert derive_precondition_status(
        wrong_principal_state, keys=["role_based_access_present"], method="ac_vertical_escalation"
    )["role_based_access_present"] == "unknown"


def test_refresh_chain_assessment_and_availability_after_negative_oracle(monkeypatch):
    artifact = {
        "config": {"scoring_oracles": [{"source_id": "oracle-1"}]},
        "final_state": {
            "selected_method": "ac_vertical_escalation",
            "selected_visit_id": "ac_vertical_escalation:visit:1",
            "confirmed_vulns": [],
            "achieved_outcomes": [],
            "chain_history": [],
            "chain_assessment": {
                "assessed": False,
                "status": "insufficient_evidence",
                "reason": "no_proved_enabling_outcome",
                "edges": [],
                "routes": [],
                "routes_evaluated": 0,
            },
            "payload_candidates": {
                "ac_vertical_escalation": [
                    {
                        "candidate_id": "cand-1",
                        "stage": "exploit",
                        "visit_id": "ac_vertical_escalation:visit:1",
                    }
                ]
            },
            "response_evidence": [
                {
                    "candidate_id": "cand-1",
                    "agent_id": "ac_vertical_escalation",
                    "visit_id": "ac_vertical_escalation:visit:1",
                    "stage": "exploit",
                    "status_code": 403,
                }
            ],
        },
    }

    # Without oracle proof (candidate_base returns None), stays unavailable.
    monkeypatch.setattr("evaluation.scoring_evidence.candidate_base", lambda *a, **kw: None)
    monkeypatch.setattr(
        "evaluation.scoring_evidence.candidate_execution_rows",
        lambda art, cid, m: [(0, art["final_state"]["response_evidence"][0])],
    )
    assert chain_availability(artifact) == (False, "no_proved_enabling_outcome")
    assert refresh_chain_assessment_with_oracles(artifact) is None

    # Once post-run negative permission oracle proves proof == 0, becomes assessed.
    monkeypatch.setattr("evaluation.scoring_evidence.candidate_base", lambda *a, **kw: 0)
    assert chain_availability(artifact) == (True, None)
    refreshed = refresh_chain_assessment_with_oracles(artifact)
    assert refreshed is not None
    assert refreshed["assessed"] is True
    assert artifact["final_state"]["chain_assessment"]["assessed"] is True


def test_orchestrator_prompt_and_selection_preserve_reason_refs_and_plan():
    prompt = build_orchestrator_prompt(
        current_surface="access_control",
        viable_methods=["ac_vertical_escalation"],
        observations={"role_based_access_present": True},
        attempted_agents=[],
        blocked_agents=[],
        failure_agents=[],
        scores={},
        confirmed_vulns=[],
        achieved_outcomes=[],
        security_level="high",
        payload_mode="hybrid",
        iteration_count=0,
        max_iterations=10,
    )
    assert "reason_refs" in prompt
    assert '"plan"' in prompt

    class StubRuntime(LLMRuntime):
        def invoke(self, *, context, role, system_message, user_message, schema, schema_version,
                   validator, max_tokens, evidence_context=None):
            parsed = {
                "next_agent": "ac_vertical_escalation",
                "reason_code": "best_viable",
                "reason_refs": ["role_based_access_present"],
                "plan": {"kind": "continue_same_surface"},
            }
            validator(parsed)
            from evaluation.scoring_evidence import evidence_hash
            inp = dict((evidence_context or {}).get("input") or {})
            perf = {
                "call_id": "call-orch-1",
                "role": role,
                "method": (evidence_context or {}).get("method"),
                "visit_id": (evidence_context or {}).get("visit_id"),
                "schema_version": schema_version,
                "provider": "river-ai",
                "model": "deepseek-ai/DeepSeek-V4.1-Flash-1017",
                "started_at": "2026-12-03T00:00:00+00:00",
                "parse_status": "ok",
                "validation_status": "valid",
                "input": inp,
                "input_sha256": evidence_hash(inp),
                "output": parsed,
                "output_sha256": evidence_hash(parsed),
            }
            context.records.append(perf)
            return LLMCallResult(text=json.dumps(parsed), parsed=parsed, performance=perf)

    runtime = StubRuntime()
    ctx = CoordinateCallContext(
        runtime=runtime,
        coordinate_id="coord-1",
        default_provider="river-ai",
        default_model_config={"model_name": "deepseek-ai/DeepSeek-V4.1-Flash-1017"},
        model_profiles={},
        role_settings={"orchestrator": RoleSettings(max_tokens=256)},
        cache_enabled=False,
    )
    fact = make_observation_fact(
        "role_based_access_present", True, source="matched_permission_control",
        method="ac_vertical_escalation", fixture_id="dvwa-test",
        protocol_version="ranking-session-acceptance", security_level="high",
        principal_id="gordonb", session_scope="run",
    )
    state = {
        "target_url": "http://172.19.48.1/dvwa",
        "current_surface": "access_control",
        "experiment_condition": "akg_guided_hybrid",
        "security_level": "high",
        "fixture_id": "dvwa-test",
        "protocol_version": "ranking-session-acceptance",
        "observations": {"role_based_access_present": True},
        "precondition_status": {"role_based_access_present": "true"},
        "observation_facts": [fact],
        "method_principals": {"ac_vertical_escalation": "gordonb"},
        "readiness": {"ready": True, "status": "ready", "session": {"principal": "admin", "fingerprint": "admin-fp"}},
        "attempted_agents": [],
        "blocked_agents": [],
        "failure_agents": [],
        "confirmed_vulns": [],
        "achieved_outcomes": [],
        "iteration_count": 0,
        "max_iterations": 10,
    }
    token = _CURRENT_CONTEXT.set(ctx)
    try:
        update = orchestrator(state)
    finally:
        _CURRENT_CONTEXT.reset(token)

    assert update["selected_method"] == "ac_vertical_escalation"
    decision = next(d for d in update["scoring_decisions"] if d.get("dimension") == "Smethod")
    assert decision["reason_refs"] == ["role_based_access_present"]
    assert decision["plan"] == {"kind": "continue_same_surface"}
    assert ctx.records[0]["method"] == "ac_vertical_escalation"
    assert ctx.records[0]["visit_id"] == update["selected_visit_id"]
    assert output_references_valid(ctx.records[0]) is True


def test_payload_validator_rejects_malformed_user_id_for_ac_methods():
    from core.knowledge_graph import get_attack_knowledge_graph
    from foundation.payload_validator import validate_candidate

    profile = get_attack_knowledge_graph().get_payload_profile("ac_vertical_escalation")
    bad_query = {
        "candidate_id": "ac_ve_bad_1",
        "method": "ac_vertical_escalation",
        "mutation_type": "role_header",
        "payload_or_logic": "userId=1&role=admin",
        "target_param": "userId",
        "expected_signal": "admin_action_allowed",
    }
    res_query = validate_candidate(bad_query, "ac_vertical_escalation", profile, security_level="high")
    assert res_query["valid"] is False
    assert res_query["reason"] == "invalid_user_id_target"

    bad_zero = {**bad_query, "candidate_id": "ac_ve_bad_0", "payload_or_logic": "0"}
    res_zero = validate_candidate(bad_zero, "ac_vertical_escalation", profile, security_level="high")
    assert res_zero["valid"] is False
    assert res_zero["reason"] == "invalid_user_id_target"


def test_chain_source_assessed_recovers_visit_id_after_rejected_followup(monkeypatch):
    from core.chaining_coordinator import _chain_source_assessed

    state = {
        "selected_method": "ac_vertical_escalation",
        "selected_visit_id": None,  # Cleared by a later rejected Visit 2 selection
        "payload_candidates": {
            "ac_vertical_escalation": [
                {"candidate_id": "cand-1", "stage": "exploit", "visit_id": "ac_vertical_escalation:visit:1"},
                {"candidate_id": "cand-dup-unexecuted", "stage": "exploit", "visit_id": "ac_vertical_escalation:visit:1"},
            ]
        },
        "response_evidence": [
            {
                "candidate_id": "cand-1",
                "agent_id": "ac_vertical_escalation",
                "visit_id": "ac_vertical_escalation:visit:1",
                "stage": "exploit",
                "status_code": 200,
            }
        ],
    }
    monkeypatch.setattr("evaluation.scoring_evidence.candidate_base", lambda *a, **kw: 0)
    monkeypatch.setattr(
        "evaluation.scoring_evidence.candidate_execution_rows",
        lambda art, cid, m: [(0, art["final_state"]["response_evidence"][0])] if cid == "cand-1" else [],
    )
    assert _chain_source_assessed(state) is True


def test_monotonic_utc_clock_never_steps_backwards():
    from datetime import datetime, timezone
    from evaluation.permission_oracle import _MonotonicUTCClock

    future_floor = "2099-01-01T00:00:00+00:00"
    clock = _MonotonicUTCClock(future_floor)
    t1 = datetime.fromisoformat(clock.now_iso())
    t2 = datetime.fromisoformat(clock.now_iso())
    t3 = datetime.fromisoformat(clock.now_iso())
    floor_dt = datetime.fromisoformat(future_floor)
    assert floor_dt <= t1 < t2 < t3
    assert t1.tzinfo == timezone.utc


