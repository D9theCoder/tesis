"""Retained high-security retry/identity flow; E2E, not executed in this task."""
import importlib
from copy import deepcopy
from types import SimpleNamespace
import pytest
from foundation import discovery
from tests.support import ready_state, measured_session_state
pytestmark = pytest.mark.e2e

@pytest.mark.parametrize("method", ["bf_dictionary", "bf_spray"])
def test_high_security_token_retry_retains_the_same_candidate_identity(monkeypatch, method):
    module = importlib.import_module(f"agents.brute_force.{method}_agent")
    state = ready_state(method, level="high")
    state.update(target_url="http://localhost/dvwa", run_id="retry-run",
                 execution_id="retry-execution", fixture_id="retry-fixture", protocol_version="retry-protocol")
    candidate = next(row for row in state["payload_candidates"][method]
                     if row["payload_or_logic"] == "admin:password")
    candidate_id = candidate["candidate_id"]
    state["payload_candidates"] = {method: [candidate]}

    class Session:
        def __init__(self, _target=None):
            self.requests = []
            self.attempts = self.tokens = 0
            self.closed = False
            self._principal_id = self._username = "admin"
            self.http = SimpleNamespace(cookies={}, get=self.get, set_cookie=self.set_cookie)

        def set_cookie(self, name, value, domain="", path="/"):
            self.http.cookies[name] = value

        def observed_security_level(self):
            return "high"

        def close(self):
            self.closed = True

        def _extract_user_token(self, body):
            self.tokens += 1
            return f"local-test-token-{self.tokens}"

        def get(self, path, params=None):
            self.requests.append((path, deepcopy(params)))
            if path == "index.php":
                return SimpleNamespace(text="Username: admin")
            body = "No match"
            if params and params.get("username") == "admin":
                self.attempts += 1
                body = "CSRF token is incorrect" if self.attempts == 1 else "Welcome to the password protected area"
            return SimpleNamespace(status_code=200, text=body, elapsed_ms=10)

    initial = Session()
    initial.set_cookie("PHPSESSID", "fixture-admin")
    store = discovery.DiscoverySessionStore()
    state = measured_session_state(state, method, initial, store)
    restored = Session()
    monkeypatch.setattr(discovery, "DVWASession", lambda _target: restored)
    monkeypatch.setattr(module, "_probe_preconditions", lambda *_args, **_kwargs: pytest.fail("unexpected internal reprobe"))
    with discovery.discovery_session_scope(store):
        update = getattr(module, f"{method}_agent")(state)
    attempts = [r for r in update["response_evidence"] if r["stage"] == "exploit"]
    assert len(attempts) == 2
    assert all(r["candidate_id"] == candidate_id for r in attempts)
    assert attempts[0]["verification_status"] == "not_confirmed"
    assert attempts[1]["verification_status"] == "confirmed"
    submissions = [params for _path, params in restored.requests if params and "username" in params]
    assert [p["user_token"] for p in submissions] == ["local-test-token-1", "local-test-token-2"]
    assert all(p["username"] == "admin" and p["password"] == "password" for p in submissions)
    assert restored.http.cookies["PHPSESSID"] == "fixture-admin"
    assert restored.closed
