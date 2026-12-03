"""Matched role-boundary applicability controls.

These are offline controls over the current recon measurement path. Applicability
is true only for a verified non-admin explicitly denied the declared admin-only
page while the known-admin reference is allowed at the same level. A bare denial,
a login redirect, a server error or a missing positive reference is unknown,
never a measured false and never an exploit.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from evaluation.scoring_evidence import evidence_hash
from foundation import recon

FIXTURE = "offline-role-boundary-fixture"
PROTOCOL = "offline-role-boundary-protocol"
TARGET = "http://fixture.invalid/dvwa"
PAGE = "/vulnerabilities/authbypass/"
MARKER = "This page should only be accessible by the admin user"


def permission_source():
    document = {
        "fixture_id": FIXTURE,
        "protocol_version": PROTOCOL,
        "oracle_protocol": {
            "kind": "dvwa_candidate_permission",
            "enabled": True,
            "protected_paths": [PAGE],
            "path_signals": {PAGE: [MARKER]},
            "allow_broad_exposure": True,
        },
    }
    return {
        "source_id": "fixture-permission",
        "origin": "operator_fixture",
        "document": document,
        "sha256": evidence_hash(document),
    }


class PageSession:
    def __init__(self, principal: str, *, status: int, body: str,
                 final_path: str = PAGE):
        self.principal = principal
        self.calls: list[tuple[str, dict]] = []
        self._status = status
        self._body = body
        self._final_path = final_path

    def get(self, path, params=None):
        self.calls.append((str(path), dict(params or {})))
        return SimpleNamespace(
            status_code=self._status,
            text=self._body,
            url=f"{TARGET}/{self._final_path.lstrip('/')}",
        )


def state():
    return {
        "target_url": TARGET,
        "fixture_id": FIXTURE,
        "protocol_version": PROTOCOL,
        "security_level": "high",
        "current_surface": "access_control",
        "target_method": "ac_vertical_escalation",
        "execution_id": "exec-role-boundary",
        "scoring_oracles": [permission_source()],
        "observation_facts": [],
        "observations": {},
        "precondition_status": {},
        "control_events": [],
        "method_principals": {},
        "method_session_fingerprints": {},
        "attempted_agents": [],
    }


def measure(admin: PageSession, nonadmin: PageSession, **overrides):
    values = {
        "admin_principal": "admin",
        "admin_fingerprint": "fingerprint-admin",
        "nonadmin_principal": "gordonb",
        "nonadmin_fingerprint": "fingerprint-gordonb",
        "level": "high",
    }
    values.update(overrides)
    return recon._measure_vertical_role_boundary(
        state(), admin, values["admin_principal"], values["admin_fingerprint"],
        nonadmin, values["nonadmin_principal"], values["nonadmin_fingerprint"],
        values["level"],
    )


def test_allowed_admin_and_explicit_nonadmin_denial_measure_applicability():
    admin = PageSession("admin", status=200, body=f"<p>{MARKER}</p>")
    nonadmin = PageSession("gordonb", status=403, body="Unauthorised")
    update = measure(admin, nonadmin)

    fact = update["observation_facts"][0]
    assert fact["key"] == "role_based_access_present"
    assert fact["value"] is True
    assert fact["source"] == "matched_permission_control"
    assert update["precondition_status"]["role_based_access_present"] == "true"
    assert update["method_principals"]["ac_vertical_escalation"] == "gordonb"
    events = update["control_events"]
    assert len(events) == 2
    assert {event["control_class"] for event in events} == {"detection"}
    assert {event["establishes_exploit"] for event in events} == {False}
    assert {event["control_outcome"] for event in events} == {"allowed", "denied"}
    assert {event["principal_id"] for event in events} == {"admin", "gordonb"}
    assert {event["security_level"] for event in events} == {"high"}
    assert all(event["final_url"] == f"{TARGET}{PAGE}" for event in events)
    # The page control is dispatched to the declared policy path, not as a
    # userId value substituted into the user-record API.
    assert admin.calls == [(PAGE, {})]
    assert nonadmin.calls == [(PAGE, {})]
    assert update["probe_controls"]["applicability_probe:ac_vertical_escalation"][
        "quarantined"] is False


def test_nonadmin_allowed_page_is_a_measured_false_boundary():
    admin = PageSession("admin", status=200, body=f"<p>{MARKER}</p>")
    nonadmin = PageSession("gordonb", status=200, body=f"<p>{MARKER}</p>")
    update = measure(admin, nonadmin)
    assert update["observation_facts"][0]["value"] is False
    assert update["precondition_status"]["role_based_access_present"] == "false"


@pytest.mark.parametrize(
    "nonadmin",
    [
        PageSession("gordonb", status=500, body="Server error"),
        PageSession("gordonb", status=302, body="Login", final_path="login.php"),
        PageSession("gordonb", status=200, body="<p>Nothing to see</p>"),
    ],
    ids=("server-error", "login-redirect", "ambiguous-body"),
)
def test_bare_denial_redirect_or_error_does_not_prove_applicability(nonadmin):
    admin = PageSession("admin", status=200, body=f"<p>{MARKER}</p>")
    update = measure(admin, nonadmin)
    assert update["observation_facts"][0]["value"] is None
    assert update["precondition_status"]["role_based_access_present"] == "unknown"
    assert all(event["control_outcome"] != "denied" for event in update["control_events"])


def test_missing_admin_positive_reference_stays_unknown():
    admin = PageSession("admin", status=302, body="Login", final_path="login.php")
    nonadmin = PageSession("gordonb", status=403, body="Unauthorised")
    update = measure(admin, nonadmin)
    assert update["observation_facts"][0]["value"] is None
    assert update["precondition_status"]["role_based_access_present"] == "unknown"


def test_nonadmin_session_must_be_a_distinct_valid_principal():
    admin = PageSession("admin", status=200, body=f"<p>{MARKER}</p>")
    nonadmin = PageSession("admin", status=403, body="Unauthorised")
    assert measure(admin, nonadmin, nonadmin_principal="admin") == {}


def test_protocol_identity_mismatch_skips_the_control():
    admin = PageSession("admin", status=200, body=f"<p>{MARKER}</p>")
    nonadmin = PageSession("gordonb", status=403, body="Unauthorised")
    mutated = state()
    mutated["fixture_id"] = "different-fixture"
    assert recon._measure_vertical_role_boundary(
        mutated, admin, "admin", "fingerprint-admin",
        nonadmin, "gordonb", "fingerprint-gordonb", "high",
    ) == {}
