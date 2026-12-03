"""DVWA session manager — authentication, security level, and cookie management.

Handles the full DVWA login lifecycle including CSRF token extraction,
session validation, and security level configuration. Exposes an
authenticated session to downstream recon and agent modules via the
shared HTTPClient.
"""

from __future__ import annotations

import json
import logging
import re
from contextlib import contextmanager
from contextvars import ContextVar
from hashlib import sha256
from typing import Any, Iterator

from bs4 import BeautifulSoup

from foundation.http_client import HTTPClient, RequestResult, TransportError, RequestTimeoutError, http_accounted

logger = logging.getLogger(__name__)

# Valid DVWA security levels (canonical contract from core/state.py)
VALID_LEVELS = ("low", "medium", "high")
_DVWA_CREDENTIALS: ContextVar[tuple[str, str]] = ContextVar(
    "dvwa_credentials", default=("admin", "password"),
)


@contextmanager
def dvwa_credentials(username: str, password: str) -> Iterator[None]:
    """Scope lab login defaults to one coordinate without putting secrets in state."""
    token = _DVWA_CREDENTIALS.set((username, password))
    try:
        yield
    finally:
        _DVWA_CREDENTIALS.reset(token)


def session_fingerprint(session) -> str | None:
    """Identify a DVWA session without exporting its authentication cookie."""
    cookies = getattr(getattr(session, 'http', None), 'cookies', {})
    cookie = cookies.get('PHPSESSID')
    return sha256(cookie.encode()).hexdigest() if isinstance(cookie, str) and cookie else None


def _dvwa_identity(html: str) -> str | None:
    """Read the authenticated identity from DVWA navigation without retaining HTML."""
    text = BeautifulSoup(html, "html.parser").get_text(" ", strip=True)
    match = re.search(r"Username:\s*([A-Za-z0-9_.-]+)\b", text)
    return match.group(1) if match else None


def parse_security_level_page(html: str) -> str | None:
    """Return the server-selected security level from the settings page."""
    soup = BeautifulSoup(html, "html.parser")
    select = soup.select_one("select[name='security']")
    if select:
        selected = select.find("option", attrs={"selected": True})
        if selected is None:
            selected = select.find("option", selected=True)
        value = (selected.get("value") if selected is not None else "") or ""
        if str(value).lower() in VALID_LEVELS:
            return str(value).lower()
    match = re.search(r"security level.*?\b(low|medium|high)\b", str(html).lower())
    return match.group(1) if match else None


def open_verified_principal_session(
    base_url: str,
    username: str,
    password: str,
    security_level: str | None = None,
) -> tuple[DVWASession, str, str]:
    """Open a fresh DVWA session and verify its identity against the request."""
    if not username or not password:
        raise ValueError("A fixture principal and credential are required")
    session = DVWASession(base_url)
    try:
        session.http.get("login.php")
        initial_fingerprint = session_fingerprint(session)
        if not initial_fingerprint or not session.login(username, password):
            raise ValueError("Fixture principal authentication failed")
        observed = _dvwa_identity(session.http.get("index.php").text)
        if observed != username:
            raise ValueError("Fixture principal identity did not match")
        if security_level:
            session.set_security_level(security_level)
        session._initial_session_fingerprint = initial_fingerprint
        session._principal_id = observed
        return session, observed, initial_fingerprint
    except Exception:
        session.close()
        raise


def open_documented_nonadmin_session(
    base_url: str,
    security_level: str | None = None,
) -> tuple[DVWASession, str, str]:
    """Open a fresh session for the existing non-admin account documented by DVWA.

    The account is read from the fixture's admin-only policy page in memory.
    Missing policy text, missing example credentials, failed authentication, or
    an identity mismatch fail closed. The returned tuple is the live session,
    verified principal ID, and pre-login session fingerprint; credentials are
    never returned or logged.
    """
    administrator = DVWASession(base_url)
    username: str | None = None
    password: str | None = None
    try:
        if not administrator.login():
            raise ValueError("Unable to read the documented non-admin fixture account")
        policy_response = administrator.http.get("/vulnerabilities/authbypass/")
        policy_text = BeautifulSoup(policy_response.text, "html.parser").get_text(" ", strip=True)
        if "This page should only be accessible by the admin user" not in policy_text:
            raise ValueError("Unable to read the documented non-admin fixture account")
        example = re.search(r"for example\s+([A-Za-z0-9_.-]+)\s*/\s*([^\s<]+)", policy_text, re.I)
        if not example:
            raise ValueError("Unable to read the documented non-admin fixture account")
        username, password = example.groups()
        if not username or username.lower() == "admin" or not password:
            raise ValueError("Unable to read the documented non-admin fixture account")
    finally:
        administrator.close()

    try:
        return open_verified_principal_session(base_url, username, password, security_level)
    finally:
        # Do not keep credentials reachable through a longer-lived frame.
        password = None


def open_configured_principal_session(base_url: str, security_level: str | None = None):
    """Verify the configured fixture account without exporting its credentials."""
    username, password = _DVWA_CREDENTIALS.get()
    return open_verified_principal_session(base_url, username, password, security_level)


class DVWASession:
    """Manages authentication, cookies, and security level for DVWA.

    This class wraps a persistent ``HTTPClient`` with DVWA-specific login
    and security-level logic. It must be used as a context manager or closed
    explicitly to release HTTP connections.

    Usage::

        session = DVWASession("http://localhost/dvwa")
        session.login("admin", "password")
        session.set_security_level("low")
        result = session.http.get("vulnerabilities/sqli/")
        session.close()

    Or as a context manager::

        with DVWASession("http://localhost/dvwa") as session:
            session.login()
            session.set_security_level("medium")
            ...

    Args:
        base_url: Root URL of the DVWA instance.
            Defaults to ``http://localhost/dvwa``.
    """

    _principal_id: str | None = None
    _initial_session_fingerprint: str | None = None
    _consumed_source_evidence_id: str | None = None

    def __init__(self, base_url: str = "http://localhost/dvwa") -> None:
        """Supports init behavior for this module."""
        self.http = HTTPClient(base_url)
        self._logged_in = False
        self._security_level: str = "low"
        self._username: str = ""

    # ── Authentication ───────────────────────────────────────────

    @staticmethod
    def _extract_user_token(html: str) -> str | None:
        """Extract the ``user_token`` CSRF field from a DVWA HTML page.

        Args:
            html: Raw HTML response text.

        Returns:
            The token value if found, else ``None``.
        """
        soup = BeautifulSoup(html, "html.parser")
        token_el = soup.select_one("input[name='user_token']")
        if token_el and token_el.get("value"):
            return token_el["value"]
        return None

    @http_accounted(phase="token")
    def login(self, username: str | None = None, password: str | None = None) -> bool:
        """Authenticate to DVWA and persist the session.

        Follows the DVWA login flow:
        1. ``GET /login.php`` → extract ``user_token``.
        2. ``POST /login.php`` with credentials + token.
        3. Verify success via redirect/content signals.

        Args:
            username: DVWA username.
            password: DVWA password.

        Returns:
            ``True`` if login succeeded, ``False`` otherwise.

        Raises:
            TransportError: On network failures.
            RequestTimeoutError: On timeouts.
        """
        configured_username, configured_password = _DVWA_CREDENTIALS.get()
        username = configured_username if username is None else username
        password = configured_password if password is None else password
        # Step 1: Fetch login page and extract CSRF token
        login_page = self.http.get("login.php")
        token = self._extract_user_token(login_page.text)

        # Step 2: POST credentials with token
        payload: dict[str, Any] = {
            "username": username,
            "password": password,
            "Login": "Login",
        }
        if token:
            payload["user_token"] = token

        resp = self.http.post("login.php", data=payload)

        # Step 3: Verify successful authentication
        body_lower = resp.text.lower()
        current_url = resp.url.lower()

        # DVWA redirects to index.php on success OR shows "logout" link
        logged_out_indicator = "username and/or password incorrect"
        if logged_out_indicator in body_lower:
            self._logged_in = False
            logger.warning("Login failed for user %r: credentials rejected", username)
            return False

        # Additional negative indicator: explicit login-failed message
        failure_indicators = [
            "login failed",
            "invalid username",
            "invalid password",
        ]
        if any(ind in body_lower for ind in failure_indicators):
            self._logged_in = False
            logger.warning("Login failed for user %r: explicit failure message in response", username)
            return False

        # Successful login indicators
        if ("logout" in body_lower) or ("index.php" in current_url):
            self._logged_in = True
            self._username = username
            logger.info("Login successful for user %r", username)

            # Apply security level cookie after successful login
            self._apply_security_level_cookie()
            return True

        # Ambiguous response — treat as failure
        self._logged_in = False
        logger.warning(
            "Login result ambiguous for user %r (status=%d, url=%s)",
            username,
            resp.status_code,
            resp.url,
        )
        return False

    # ── Security Level ────────────────────────────────────────────

    @property
    def security_level(self) -> str:
        """Current DVWA security level (``"low"``, ``"medium"``, ``"high"``)."""
        return self._security_level

    @http_accounted(phase="token")
    def set_security_level(self, level: str) -> None:
        """Set DVWA security level and persist it via cookie + form submission.

        This method:
        1. Validates the level against known values.
        2. Sets the ``security`` cookie on the HTTP client.
        3. Submits DVWA's security form to persist the change server-side.

        Args:
            level: One of ``"low"``, ``"medium"``, ``"high"``.

        Raises:
            ValueError: If *level* is not a valid DVWA security level.
            RuntimeError: If the requested level cannot be verified server-side.
        """
        normalized = level.lower().strip()
        if normalized not in VALID_LEVELS:
            raise ValueError(
                f"Invalid security level {level!r}. "
                f"Must be one of: {', '.join(VALID_LEVELS)}"
            )

        self._security_level = normalized
        self._apply_security_level_cookie()
        if not self._submit_security_form(normalized):
            raise RuntimeError(
                f"Requested DVWA security level {normalized!r} was not verified server-side"
            )

    @http_accounted(phase="token")
    def observed_security_level(self) -> str | None:
        """Return the authoritative server-side level, or ``None`` if unverified.

        A cookie or a local cached value is never accepted as proof.
        """
        try:
            resp = self.http.get("security.php")
        except (TransportError, RequestTimeoutError):
            return None
        observed = parse_security_level_page(resp.text)
        if observed in VALID_LEVELS:
            self._security_level = observed
            return observed
        return None

    def detect_security_level(self) -> str:
        """Detect the current DVWA security level from page content or cookie.

        This legacy helper keeps the historical cookie fallback for callers
        that are not readiness evidence. Readiness uses
        :meth:`observed_security_level`, which never accepts a cookie as proof.

        Returns:
            Detected security level string (normalized to ``"low"`` if unknown).
        """
        observed = self.observed_security_level()
        if observed is not None:
            return observed
        sec_cookie = self.http.cookies.get("security")
        if sec_cookie and sec_cookie.lower() in VALID_LEVELS:
            self._security_level = sec_cookie.lower()
            return self._security_level
        return self._security_level

    # ── Convenience HTTP methods ─────────────────────────────────

    def get(self, path: str, params: dict | None = None) -> RequestResult:
        """Send an authenticated GET request (delegates to ``self.http``).

        Args:
            path: Relative URL path.
            params: Optional query parameters.

        Returns:
            ``RequestResult`` from the underlying HTTP client.
        """
        kwargs: dict[str, Any] = {}
        if params:
            kwargs["params"] = params
        return self.http.get(path, **kwargs)

    def post(
        self,
        path: str,
        data: dict | None = None,
        files: dict | None = None,
    ) -> RequestResult:
        """Send an authenticated POST request (delegates to ``self.http``).

        Args:
            path: Relative URL path.
            data: Form data payload.
            files: Multipart file upload payload.

        Returns:
            ``RequestResult`` from the underlying HTTP client.
        """
        kwargs: dict[str, Any] = {}
        if data:
            kwargs["data"] = data
        if files:
            kwargs["files"] = files
        return self.http.post(path, **kwargs)

    def post_json(self, path: str, body: dict) -> RequestResult:
        """Send one contained JSON POST request.

        DVWA handlers such as ``change_user_details.php`` read
        ``php://input`` and reject form encoding, so the raw JSON body and
        content type must travel together. Containment stays in the shared
        HTTP client.
        """
        if not isinstance(body, dict):
            raise ValueError("JSON request body must be an object")
        return self.http.post(
            path,
            content=json.dumps(body, sort_keys=True, separators=(",", ":")),
            headers={"Content-Type": "application/json"},
        )

    # ── Context manager ──────────────────────────────────────────

    def close(self) -> None:
        """Close the underlying HTTP client and release connections."""
        self.http.close()

    def __enter__(self) -> "DVWASession":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    # ── Properties ────────────────────────────────────────────────

    @property
    def is_logged_in(self) -> bool:
        """Whether the session has been successfully authenticated."""
        return self._logged_in

    # ── Internals ────────────────────────────────────────────────

    def _apply_security_level_cookie(self) -> None:
        """Set the security cookie to match the current level."""
        from urllib.parse import urlparse
        base_url = self.http.base_url
        if isinstance(base_url, str):
            parsed = urlparse(base_url)
            domain = parsed.hostname or "localhost"
            self.http.set_cookie("security", self._security_level, domain=domain)
        else:
            self.http.set_cookie("security", self._security_level)

    @http_accounted(phase="token")
    def _submit_security_form(self, level: str) -> bool:
        """Submit DVWA's security settings form to persist the level server-side.

        This ensures the PHP session also respects the security level,
        not just the cookie.

        Returns:
            True if the form was submitted successfully, False otherwise.
        """
        try:
            # Fetch security page to get CSRF token
            sec_page = self.http.get("security.php")
            token = self._extract_user_token(sec_page.text)

            payload: dict[str, Any] = {
                "security": level,
                "seclev_submit": "Submit",
            }
            if token:
                payload["user_token"] = token

            self.http.post("security.php", data=payload)
            # Persisting the form is not proof; verify the server-side state.
            observed = self.observed_security_level()
            if observed != level:
                logger.warning(
                    "Security level form submission did not persist level %r (observed %r)",
                    level, observed,
                )
                return False
            logger.info("Security level set to %r (server-side state verified)", level)
            return True

        except (TransportError, RequestTimeoutError) as exc:
            logger.warning("Failed to submit security level form for level %r: %s", level, exc)
            return False


# Backward-compatible alias used by earlier docs/plans.
DVWASessionManager = DVWASession
