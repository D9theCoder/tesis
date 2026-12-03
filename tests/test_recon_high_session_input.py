"""Focused tests for high-security SQLi session-input discovery."""

from unittest.mock import MagicMock


from foundation.recon import inspect_page
from tests.support import ready_state

BASE_URL = "http://localhost/dvwa/"
SQLI_URL = f"{BASE_URL}vulnerabilities/sqli/"
SESSION_INPUT_URL = f"{SQLI_URL}session-input.php"


def _response(text: str, *, status_code: int = 200, headers: dict | None = None) -> MagicMock:
    response = MagicMock()
    response.text = text
    response.status_code = status_code
    response.headers = headers or {}
    response.url = SQLI_URL
    return response


def _mock_session(sqli_body: str, security_level: str) -> MagicMock:
    session = MagicMock()
    session.http.base_url = BASE_URL
    session.http.cookies = {"PHPSESSID": "fixture-session"}
    session.observed_security_level.return_value = security_level

    sqli_result = _response(sqli_body)
    session_input_result = _response("session input endpoint")

    def get(path: str, *args, **kwargs):
        path_text = str(path).split("?", 1)[0].split("#", 1)[0]
        if path_text.endswith("session-input.php"):
            return session_input_result
        if path_text.rstrip("/").endswith("vulnerabilities/sqli"):
            return sqli_result
        raise AssertionError(f"unexpected recon request: {path!r}")

    session.http.get.side_effect = get
    return session


def _run_inspection(sqli_body: str, security_level: str):
    session = _mock_session(sqli_body, security_level)
    state = ready_state("sqli_union", level=security_level)
    state.update({
        "target_url": "http://localhost/dvwa",
        "security_level": security_level,
        "current_surface": "sqli",
        "target_method": "sqli_union",
    })
    context = {
        "method": "sqli_union",
        "context_id": "context:fixture-inspection",
        "principal_id": "admin",
        "source_evidence_ids": [],
    }
    update = inspect_page(
        state, session, SQLI_URL, action_id="inspect-session-input", context=context)
    return update, session


def test_high_sqli_popup_markup_registers_contained_post_endpoint():
    """A popup/JS reference should add the high-SQLi POST endpoint."""
    sqli_body = """
    <form action="" method="get"><input name="id"></form>
    <script>function openInput() { popUp('session-input.php'); }</script>
    """

    update, session = _run_inspection(sqli_body, "high")

    discovered = [
        endpoint for endpoint in update["endpoints"]
        if endpoint["url"] == SESSION_INPUT_URL
    ]
    assert len(discovered) == 1
    assert discovered[0]["method"] == "post"
    assert discovered[0]["params"] == ["id"]
    assert discovered[0]["module_name"] == "sqli"
    session.http.get.assert_any_call(SESSION_INPUT_URL)
