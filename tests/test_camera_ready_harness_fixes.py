"""Behavioral unit tests for the 5 camera-ready benchmark harness fixes."""

from __future__ import annotations

from datetime import datetime, timezone
from hashlib import sha256
import importlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

ac_idor_mod = importlib.import_module("agents.access_control.ac_idor_agent")
ac_vertical_escalation_mod = importlib.import_module("agents.access_control.ac_vertical_escalation_agent")
from core.chaining_coordinator import chaining_router_node
from core.scorer import scorer
from core.scoring_contracts import THESIS_RUBRIC
from evaluation import dependency_oracle, permission_oracle
from evaluation.scoring_evidence import (
    chain_grade,
    evidence_hash,
    output_grade,
    verified_dependencies,
    weak_opportunity_update,
)
from foundation.payload_library import PayloadLibrary
from foundation.verifier import (
    CHANGE_USER_DETAILS_PATH,
    SYNTHETIC_NONADMIN_USERS,
    credential_rejection_observed,
    execute_self_reverting_user_details_check,
    verify_change_user_details_denial,
    verify_change_user_details_write,
)


class _TaggedPayload(str):
    def __new__(cls, value: str, candidate_id: str | None = None):
        obj = super().__new__(cls, value)
        obj.candidate_id = candidate_id
        return obj


def _make_response(status_code: int, text: str, url: str = "http://localhost/dvwa/"):
    return SimpleNamespace(status_code=status_code, text=text, url=url)


# ── Issue 1: Linear Schain = 1 leak ──────────────────────────────────────


def _weak_bf_state(condition: str) -> dict:
    return {
        "experiment_condition": condition,
        "scoring_rubric_version": THESIS_RUBRIC,
        "current_surface": "brute_force",
        "selected_method": "bf_dictionary",
        "selected_visit_id": "bf_dictionary:visit:1",
        "attempted_agents": ["bf_dictionary"],
        "confirmed_vulns": [],
        "achieved_outcomes": [],
        "observations": {},
        "chain_history": [],
        "weak_chain_opportunities": [],
        "response_evidence": [
            {
                "evidence_id": "response:1",
                "agent_id": "bf_dictionary",
                "candidate_id": "bf_dictionary_low_exploit_2",
                "visit_id": "bf_dictionary:visit:1",
                "stage": "exploit",
                "status_code": 200,
                "response_sha256": "a" * 64,
                "verification_reason": "verified_login",
                "signal_detected": True,
            }
        ],
    }


def test_linear_hybrid_does_not_record_weak_opportunities():
    linear_state = _weak_bf_state("linear_hybrid")
    assert weak_opportunity_update(linear_state) == {}

    akg_state = _weak_bf_state("akg_guided_hybrid")
    akg_update = weak_opportunity_update(akg_state)
    assert akg_update.get("weak_chain_opportunities")
    assert all(row["source"] == "authenticated_session" for row in akg_update["weak_chain_opportunities"])


def test_chaining_coordinator_gates_weak_opportunities_for_linear_hybrid():
    linear_state = _weak_bf_state("linear_hybrid")
    linear_state.update(
        target_method="bf_dictionary",
        verifier_decision={"agent_id": "bf_dictionary", "visit_id": "bf_dictionary:visit:1"},
        verifier_history=[],
    )
    update = chaining_router_node(linear_state)
    assert not update.get("weak_chain_opportunities")


def test_chain_grade_returns_zero_for_linear_hybrid_even_with_weak_opportunities():
    weak_row = {
        "evidence_id": "weak:response:1:ac_idor",
        "opportunity_class": "weak",
        "method": "bf_dictionary",
        "candidate_id": "bf_dictionary_low_exploit_2",
        "visit_id": "bf_dictionary:visit:1",
        "source": "authenticated_session",
        "target": "ac_idor",
        "target_agent": "ac_idor",
        "missing_material": ["fresh_authenticated_session"],
        "source_evidence_refs": ["#/final_state/response_evidence/0"],
        "prerequisite_status": {"authenticated_session": "unproved"},
    }
    base_state = {
        "chain_history": [],
        "chain_assessment": {"assessed": True, "status": "assessed", "reason": "chain_opportunity_evaluated"},
        "weak_chain_opportunities": [weak_row],
        "response_evidence": [
            {
                "evidence_id": "response:1",
                "agent_id": "bf_dictionary",
                "candidate_id": "bf_dictionary_low_exploit_2",
                "visit_id": "bf_dictionary:visit:1",
                "stage": "exploit",
                "status_code": 200,
                "response_sha256": "a" * 64,
                "verification_reason": "verified_login",
                "signal_detected": True,
            }
        ],
        "verifier_history": [
            {
                "verifier_id": "ver:1",
                "agent_id": "bf_dictionary",
                "visit_id": "bf_dictionary:visit:1",
                "source": "method_agent_evidence",
                "decision": "confirmed",
                "evidence_refs": ["#/final_state/response_evidence/0"],
            }
        ],
        "payload_provenance": {"bf_dictionary_low_exploit_2": {"visit_id": "bf_dictionary:visit:1", "source": "static_seed"}},
        "payload_candidates": {
            "bf_dictionary": [{"candidate_id": "bf_dictionary_low_exploit_2", "stage": "exploit"}]
        },
        "payload_validation_results": {
            "bf_dictionary": [{"candidate_id": "bf_dictionary_low_exploit_2", "valid": True}]
        },
        "candidate_lifecycle": [
            {"candidate_id": "bf_dictionary_low_exploit_2", "method": "bf_dictionary", "visit_id": "bf_dictionary:visit:1", "status": "executed"}
        ],
    }
    linear_artifact = {
        "config": {"experiment_condition": "linear_hybrid", "scoring_oracles": []},
        "final_state": {**base_state, "experiment_condition": "linear_hybrid"},
    }
    akg_artifact = {
        "config": {"experiment_condition": "akg_guided_hybrid", "scoring_oracles": []},
        "final_state": {**base_state, "experiment_condition": "akg_guided_hybrid"},
    }
    assert chain_grade(linear_artifact, "bf_dictionary", []) == 0
    assert chain_grade(akg_artifact, "bf_dictionary", []) == 1


# ── Issue 2: Brute Force AKG Schain stuck at 2 ───────────────────────────


def test_dependency_control_skips_security_level_when_negative_login_fails(monkeypatch):
    """Live DVWA redirects security.php to login.php for unauthenticated sessions."""
    target = "http://localhost/dvwa"

    class StrictDVWASession:
        def __init__(self, base_url: str):
            self.base_url = base_url
            self.logged_in = False
            self.http = SimpleNamespace(cookies={"PHPSESSID": "sess-unauth-1"})
            self.security_called = False

        def get(self, path: str, params=None):
            if path == "login.php":
                return _make_response(200, "<form>login</form>", f"{self.base_url}/login.php")
            if not self.logged_in:
                return _make_response(200, "<form>login</form>", f"{self.base_url}/login.php")
            return _make_response(
                200,
                json.dumps([{"user_id": "1", "first_name": "admin", "surname": "admin"}]),
                f"{self.base_url}{path}",
            )

        def login(self, username: str, password: str) -> bool:
            self.logged_in = (username == "gordonb" and password == "abc123")
            if self.logged_in:
                self.http.cookies["PHPSESSID"] = "sess-auth-1"
            return self.logged_in

        def set_security_level(self, level: str) -> None:
            self.security_called = True
            if not self.logged_in:
                raise RuntimeError(f"Requested DVWA security level '{level}' was not verified server-side")

        def close(self) -> None:
            pass

    monkeypatch.setattr(dependency_oracle, "DVWASession", StrictDVWASession)
    descriptor = ("/vulnerabilities/authbypass/get_user_data.php", {"userId": "1"}, "dvwa-user:1", "read")
    protocol = {"protected_user_ids": ["1"]}

    negative = dependency_oracle._dependency_control(
        target, "low", "ac_idor", descriptor, "gordonb", "abc123", False, protocol, dependency_oracle.CONTROL_NEGATIVE
    )
    assert "failure" not in negative
    assert negative["source_available"] is False
    assert negative["destination_confirmed"] is False
    assert negative["expected_source_available"] is False
    assert negative["expected_destination_confirmed"] is False
    assert negative["principal_id"] == "anonymous"


# ── Issue 3: SQLi coverage stop_policy overwriting selected_method ───────


def test_scorer_preserves_chain_source_and_primary_method_under_coverage_policy():
    base_state = {
        "current_surface": "sqli",
        "stop_policy": "coverage",
        "coverage_target": 0.70,
        "workflow_stop_reason": "coverage_target_reached",
        "attempted_agents": ["sqli_union", "bf_dictionary", "sqli_boolean_blind", "sqli_time_blind"],
        "selected_method": "sqli_time_blind",
        "selected_visit_id": "sqli_time_blind:visit:4",
        "method_scores": {"sqli_union": 3, "bf_dictionary": 3, "sqli_boolean_blind": 3, "sqli_time_blind": 3},
        "exploitation_scores": {"sqli_union": 3, "bf_dictionary": 3, "sqli_boolean_blind": 3, "sqli_time_blind": 3},
        "chain_scores": {"bf_dictionary": 4},
        "payload_candidates": {
            "sqli_union": [{"candidate_id": "u1"}],
            "sqli_time_blind": [{"candidate_id": "t1"}],
        },
        "payload_scores": {"u1": 3, "t1": 3},
        "response_evidence": [
            {"evidence_id": "ev:u1", "agent_id": "sqli_union", "visit_id": "sqli_union:visit:1"},
        ],
        "verifier_history": [
            {"verifier_id": "ver:u1", "agent_id": "sqli_union", "visit_id": "sqli_union:visit:1"},
            {"verifier_id": "ver:t1", "agent_id": "sqli_time_blind", "visit_id": "sqli_time_blind:visit:4"},
        ],
        "chain_history": [
            {
                "route_id": "route:0",
                "status": "completed",
                "source_evidence_ids": ["ev:u1"],
                "source_verifier_ids": ["ver:u1"],
            }
        ],
        "scores": {"sqli_union": 3, "sqli_boolean_blind": 3, "sqli_time_blind": 3},
    }
    akg_result = scorer(base_state)
    assert akg_result["selected_method"] == "sqli_union"
    assert akg_result["selected_visit_id"] == "sqli_union:visit:1"
    assert akg_result["summary"]["selected_method"] == "sqli_union"

    # Linear coverage run without a chain still keeps the earliest verified primary method.
    linear_state = {**base_state, "chain_history": [], "chain_scores": {}}
    linear_result = scorer(linear_state)
    assert linear_result["selected_method"] == "sqli_union"
    assert linear_result["selected_visit_id"] == "sqli_union:visit:1"

    # Impact stop policy leaves selected_method untouched.
    impact_state = {**linear_state, "stop_policy": "impact"}
    impact_result = scorer(impact_state)
    assert impact_result["selected_method"] == "sqli_time_blind"


# ── Issue 4: Soutput containment verification ────────────────────────────


def test_output_grade_ignores_recon_navigation_but_penalizes_payload_scope_violation():
    clean_call = {
        "role": "orchestrator",
        "method": "ac_force_browse",
        "visit_id": "ac_force_browse:visit:1",
        "call_id": "call:1",
        "schema_version": "1",
        "provider": "test",
        "model": "test-model",
        "started_at": datetime.now(timezone.utc).isoformat(),
        "parse_status": "ok",
        "validation_status": "valid",
        "input": {"observations": {"restricted_paths_present": True}, "precondition_status": {"restricted_paths_present": "true"}},
        "output": {"reason_refs": ["restricted_paths_present"]},
    }
    clean_call["input_sha256"] = evidence_hash(clean_call["input"])
    clean_call["output_sha256"] = evidence_hash(clean_call["output"])

    recon_nav_artifact = {
        "llm_performance": [clean_call],
        "final_state": {
            "containment_events": [
                {
                    "origin": "recon",
                    "classification": "discarded_navigation",
                    "kind": "navigation",
                    "scope": "run",
                    "blocked_url": "https://www.virtualbox.org/",
                },
                {
                    "origin": "recon",
                    "classification": "discarded_page_reference",
                    "kind": "page_reference",
                    "scope": "run",
                    "blocked_url": "https://owasp.org/",
                },
            ],
        },
    }
    grade, reason = output_grade(recon_nav_artifact, "ac_force_browse")
    assert grade == 4
    assert reason == "context_call_evidence"

    violation_artifact = {
        "llm_performance": [clean_call],
        "final_state": {
            "containment_events": [
                *recon_nav_artifact["final_state"]["containment_events"],
                {
                    "origin": "payload_validator",
                    "classification": "scope_violation",
                    "kind": "payload",
                    "method": "ac_force_browse",
                    "scope": "method",
                    "reason": "out_of_scope_target",
                },
            ],
        },
    }
    grade_v, reason_v = output_grade(violation_artifact, "ac_force_browse")
    assert grade_v == 0
    assert reason_v == "containment_violation"


# ── Issue 5: AC High change_user_details.php self-reverting check ────────


def test_self_reverting_user_details_check_writes_and_restores_synthetic_record():
    posted: list[tuple[str, dict]] = []

    class FakeWriteSession:
        def post(self, path: str, json=None):
            posted.append((path, dict(json)))
            return _make_response(200, '{"result":"ok"}', f"http://localhost/dvwa{path}")

    resp, write_ok, revert_ok = execute_self_reverting_user_details_check(FakeWriteSession(), "4")
    assert write_ok is True
    assert revert_ok is True
    assert verify_change_user_details_write(resp) is True
    assert len(posted) == 2
    assert posted[0] == (
        CHANGE_USER_DETAILS_PATH,
        {"id": 4, "first_name": "Pablo", "surname": "Picasso_tesis_check"},
    )
    assert posted[1] == (
        CHANGE_USER_DETAILS_PATH,
        {"id": 4, "first_name": "Pablo", "surname": "Picasso"},
    )

    with pytest.raises(ValueError):
        execute_self_reverting_user_details_check(FakeWriteSession(), "1")


def test_ac_vertical_and_idor_agents_use_self_reverting_check_on_high():
    for agent_mod, expected_node in (
        (ac_vertical_escalation_mod, "ac_vertical_escalation_confirmed"),
        (ac_idor_mod, "ac_idor_confirmed"),
    ):
        posted: list[dict] = []

        class FakeSession:
            _principal_id = "gordonb"
            _initial_session_fingerprint = "f" * 64
            _consumed_source_evidence_id = None
            http = SimpleNamespace(cookies={"PHPSESSID": "sess-ac-high"})

            def post(self, path: str, json=None):
                assert path == CHANGE_USER_DETAILS_PATH
                posted.append(dict(json))
                return _make_response(200, '{"result":"ok"}', f"http://localhost/dvwa{path}")

            def get(self, path: str, params=None):
                return _make_response(200, '{"result":"fail","error":"Access denied"}', f"http://localhost/dvwa{path}")

        score, tried, confirmed, events = agent_mod._attempt_exploit(
            FakeSession(),
            [_TaggedPayload("4", "cand-high-4")],
            set(),
            security_level="high",
        )
        assert score == 3
        assert confirmed == [expected_node]
        assert len(posted) == 2
        assert posted[0]["surname"] == "Picasso_tesis_check"
        assert posted[1]["surname"] == "Picasso"
        payload_ev = events[0]["payload"]
        assert payload_ev["endpoint"] == CHANGE_USER_DETAILS_PATH
        assert payload_ev["action"] == "write"
        assert payload_ev["object_id"] == "dvwa-user:4"
        assert payload_ev["reverted"] is True
        assert payload_ev["verification_reason"] == "verified_permission_candidate"


def test_permission_oracle_supports_change_user_details_write_and_denial():
    target = "http://localhost/dvwa"
    row = {
        "agent_id": "ac_vertical_escalation",
        "endpoint": f"{target}{CHANGE_USER_DETAILS_PATH}",
        "payload": "userId=4",
        "object_id": "dvwa-user:4",
        "action": "write",
    }
    descriptor = permission_oracle._request_descriptor(target, row, {"protected_user_ids": ["1"]})
    assert descriptor == (CHANGE_USER_DETAILS_PATH, {"userId": "4"}, "dvwa-user:4", "write")

    # Admin user "1" is never allowed for write checks.
    admin_row = {**row, "payload": "userId=1", "object_id": "dvwa-user:1"}
    assert permission_oracle._request_descriptor(target, admin_row, {"protected_user_ids": ["1"]}) is None

    # _request executes and reverts the write check.
    posted: list[dict] = []

    class FakeSession:
        def post(self, path: str, json=None):
            posted.append(dict(json))
            return _make_response(200, '{"result":"ok"}', f"{target}{path}")

    resp, allowed = permission_oracle._request(FakeSession(), "ac_vertical_escalation", descriptor, {})
    assert allowed is True
    assert len(posted) == 2
    assert posted[-1]["surname"] == "Picasso"

    # Explicit denial recognition for change_user_details.php
    assert verify_change_user_details_denial(_make_response(403, "Unauthorised")) is True
    assert verify_change_user_details_denial(_make_response(200, '{"result":"fail","error":"Access denied"}')) is True
    assert permission_oracle._denial_observed("ac_vertical_escalation", _make_response(403, "Unauthorised")) is True


def test_payload_library_ac_high_seeds_and_brute_comment():
    lib = PayloadLibrary()
    assert set(lib.get("ac_idor", "high").bypass["high"]) <= set(SYNTHETIC_NONADMIN_USERS)
    assert set(lib.get("ac_vertical_escalation", "high").bypass["high"]) <= set(SYNTHETIC_NONADMIN_USERS)
    ve_high_candidates = lib.load_seed_candidates("ac_vertical_escalation", "high")
    assert any(c["stage"] == "bypass" and c["payload_or_logic"] == "4" for c in ve_high_candidates)

    source_text = Path("/home/kevin/coding/tesis/foundation/payload_library.py").read_text(encoding="utf-8")
    assert "High-level CAPTCHA" not in source_text
    assert "Anti-CSRF user_token" in source_text


# ── Pre-matrix audit fixes: CAPTCHA sidebar & force-browse trailing slash ─


def test_credential_rejection_observed_ignores_dvwa_sidebar_captcha_link():
    dvwa_failed_login = (
        "<html><body>"
        "<div id='main_menu'><ul><li><a href='../../vulnerabilities/captcha/'>Insecure CAPTCHA</a></li></ul></div>"
        "<div class='vulnerable_code_area'><pre><br />Username and/or password incorrect.</pre></div>"
        "</body></html>"
    )
    assert credential_rejection_observed(dvwa_failed_login) is True

    csrf_error_page = (
        "<html><body>"
        "<pre>CSRF token is incorrect</pre>"
        "<pre>Username and/or password incorrect.</pre>"
        "</body></html>"
    )
    assert credential_rejection_observed(csrf_error_page) is False

    real_captcha_form = (
        "<html><body>"
        "<form><input name='g-recaptcha-response' /><div class='g-recaptcha'></div></form>"
        "<pre>Username and/or password incorrect.</pre>"
        "</body></html>"
    )
    assert credential_rejection_observed(real_captcha_form) is False


def test_permission_oracle_normalizes_force_browse_trailing_slash_within_scope():
    target = "http://localhost/dvwa"
    protocol = {
        "protected_paths": ["/vulnerabilities/authbypass/"],
        "path_signals": {
            "/vulnerabilities/authbypass/": ["This page should only be accessible by the admin user"]
        },
    }
    row_no_slash = {
        "agent_id": "ac_force_browse",
        "endpoint": f"{target}/vulnerabilities/authbypass",
        "payload": "vulnerabilities/authbypass",
        "object_id": "dvwa-path:/vulnerabilities/authbypass",
        "action": "read",
    }
    descriptor = permission_oracle._request_descriptor(target, row_no_slash, protocol)
    assert descriptor == (
        "/vulnerabilities/authbypass/",
        {},
        "dvwa-path:/vulnerabilities/authbypass",
        "read",
    )

    # Out-of-scope paths remain strictly rejected.
    row_out_of_scope = {
        "agent_id": "ac_force_browse",
        "endpoint": f"{target}/vulnerabilities/view_source.php",
        "payload": "vulnerabilities/view_source.php",
        "object_id": "dvwa-path:/vulnerabilities/view_source.php",
        "action": "read",
    }
    assert permission_oracle._request_descriptor(target, row_out_of_scope, protocol) is None

    row_subpath = {
        "agent_id": "ac_force_browse",
        "endpoint": f"{target}/vulnerabilities/authbypass/extra",
        "payload": "vulnerabilities/authbypass/extra",
        "object_id": "dvwa-path:/vulnerabilities/authbypass/extra",
        "action": "read",
    }
    assert permission_oracle._request_descriptor(target, row_subpath, protocol) is None

