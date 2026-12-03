"""Candidate-bound, read-only Access Control controls for the DVWA fixture."""
from __future__ import annotations

from copy import deepcopy
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
import logging
import re
import time
from urllib.parse import urlparse

from bs4 import BeautifulSoup

from agents.state_utils import candidate_evidence_payloads, normalize_force_browse_path
from evaluation.scoring_evidence import evidence_hash, validate_sources
from foundation.session_manager import (
    DVWASession,
    open_configured_principal_session,
    open_documented_nonadmin_session,
    open_verified_principal_session,
    session_fingerprint,
)
from foundation.http_client import http_accounted
from foundation.verifier import (
    CHANGE_USER_DETAILS_PATH,
    PERMISSION_CONTROL_SEMANTICS,
    SYNTHETIC_NONADMIN_USERS,
    execute_self_reverting_user_details_check,
    fixture_attestation_valid,
    permission_candidate_outcome_problem,
    permission_control_outcome,
    permission_control_outcome_problem,
    permission_same_origin,
    permission_url_is_login,
    verify_change_user_details_denial,
)


_AC_METHODS = {"ac_idor", "ac_vertical_escalation", "ac_force_browse"}
_USER_METHODS = {"ac_idor", "ac_vertical_escalation"}
_ADMIN_ONLY_POLICY = "This page should only be accessible by the admin user"

logger = logging.getLogger(__name__)


def _body_hash(response) -> str:
    return sha256(str(getattr(response, "text", "")).encode()).hexdigest()


def _final_url(response) -> str:
    return str(getattr(response, "url", "") or "")


def _control_outcome(
    method: str,
    response,
    *,
    resource_visible: bool,
    target: str,
    protocol: dict | None = None,
) -> dict:
    """Classify one control response; error pages are never denials."""
    return permission_control_outcome(
        status_code=getattr(response, "status_code", None),
        final_url=_final_url(response),
        target=target,
        resource_visible=bool(resource_visible),
        denial_observed=_denial_observed(method, response),
    )


def _protocol_source(sources: list[dict]) -> dict | None:
    matches = [source for source in sources if source["document"].get("oracle_protocol", {}).get("kind")
        == 'dvwa_candidate_permission' and source["document"]["oracle_protocol"].get("enabled") is True
        and "status" not in source["document"]]
    if not matches:
        return None
    if len(matches) != 1:
        raise ValueError("Permission collection requires exactly one enabled protocol")
    return matches[0]


def _request_descriptor(target: str, row: dict, protocol: dict) -> tuple[str, dict, str, str] | None:
    parsed_target, parsed_endpoint = urlparse(target), urlparse(str(row.get("endpoint") or ""))
    if (parsed_endpoint.scheme, parsed_endpoint.hostname, parsed_endpoint.port) != (
        parsed_target.scheme, parsed_target.hostname, parsed_target.port
    ):
        return None
    base_path = parsed_target.path.rstrip("/")
    if base_path and not (parsed_endpoint.path == base_path or parsed_endpoint.path.startswith(base_path + "/")):
        return None
    relative_path = parsed_endpoint.path[len(base_path):] if base_path else parsed_endpoint.path
    if not relative_path.startswith("/"):
        relative_path = "/" + relative_path
    method = row.get("agent_id")
    if method in _USER_METHODS:
        match = re.fullmatch(r"userId\s*=\s*(\d+)", str(row.get("payload") or ""), re.I)
        if relative_path == CHANGE_USER_DETAILS_PATH:
            allowed_write_ids = protocol.get("protected_write_user_ids")
            if allowed_write_ids is not None:
                if not isinstance(allowed_write_ids, list) or not all(
                    isinstance(value, str) and value in SYNTHETIC_NONADMIN_USERS
                    for value in allowed_write_ids
                ):
                    return None
                write_ids = set(allowed_write_ids)
            else:
                write_ids = set(SYNTHETIC_NONADMIN_USERS)
            if parsed_endpoint.query or not match or match.group(1) not in write_ids:
                return None
            protected_id = match.group(1)
            object_id = f"dvwa-user:{protected_id}"
            if row.get("object_id") != object_id or row.get("action") != "write":
                return None
            return relative_path, {"userId": protected_id}, object_id, "write"
        expected_path = "/vulnerabilities/authbypass/get_user_data.php"
        protected_ids = protocol.get("protected_user_ids", [str(protocol.get("protected_user_id", "1"))])
        if (not isinstance(protected_ids, list) or not all(isinstance(value, str) and value.isdecimal() for value in protected_ids)
                or relative_path != expected_path or parsed_endpoint.query or not match or match.group(1) not in protected_ids):
            return None
        protected_id = match.group(1)
        object_id = f"dvwa-user:{protected_id}"
        if row.get("object_id") != object_id:
            return None
        return relative_path, {"userId": protected_id}, object_id, "read"
    if method == "ac_force_browse":
        protected_paths = protocol.get("protected_paths", [])
        canonical_path = normalize_force_browse_path(relative_path)
        if parsed_endpoint.query:
            return None
        matched_protocol_path = next(
            (
                p for p in protected_paths
                if isinstance(p, str)
                and (p == canonical_path or (p.rstrip("/") and p.rstrip("/") == canonical_path.rstrip("/")))
            ),
            None,
        )
        if matched_protocol_path is None:
            return None
        object_id = row.get("object_id")
        if not isinstance(object_id, str) or not object_id.startswith("dvwa-path:/"):
            return None
        object_path = normalize_force_browse_path(object_id[len("dvwa-path:"):])
        payload_path = normalize_force_browse_path("/" + str(row.get("payload") or "").lstrip("/"))
        normalized_target = matched_protocol_path.rstrip("/") or "/"
        if ((object_path.rstrip("/") or "/") != normalized_target
                or (payload_path.rstrip("/") or "/") != normalized_target):
            return None
        return matched_protocol_path, {}, object_id, "read"
    return None


def _resource_visible(method: str, path: str, params: dict, response, protocol: dict) -> bool:
    if response.status_code != 200:
        return False
    body = str(response.text)
    if method in _USER_METHODS:
        try:
            decoded = json.loads(body)
        except (TypeError, ValueError):
            return False
        records = decoded if isinstance(decoded, list) else [decoded] if isinstance(decoded, dict) else []
        requested_id = str(params.get("userId", ""))
        return any(isinstance(record, dict)
            and next((str(record[key]) for key in ("user_id", "userId", "id") if record.get(key) is not None), None) == requested_id
            and (requested_id != "1" or "admin" in " ".join(str(v) for v in record.values()).lower())
            for record in records)
    signal_map = protocol.get("path_signals", {})
    signals = signal_map.get(path, [])
    text = BeautifulSoup(body, "html.parser").get_text(" ", strip=True).lower()
    return bool(signals) and any(str(signal).lower() in text for signal in signals)


def _request(session, method: str, descriptor: tuple[str, dict, str, str], protocol: dict):
    path, params, _, action = descriptor
    if action == "write" and path == CHANGE_USER_DETAILS_PATH:
        response, write_ok, _revert_ok = execute_self_reverting_user_details_check(
            session, str(params.get("userId", ""))
        )
        return response, write_ok
    response = session.get(path, params=params) if params else session.get(path)
    return response, _resource_visible(method, path, params, response, protocol)


def _denial_observed(method: str, response) -> bool:
    """Recognize the fixture's explicit API denial, never absent markers."""
    if method == "ac_force_browse" and response.status_code == 403:
        return str(response.text).strip().lower() in {"unauthorised", "unauthorized"}
    if method not in _USER_METHODS:
        return False
    if verify_change_user_details_denial(response):
        return True
    if response.status_code != 200:
        return False
    try:
        body = json.loads(response.text)
    except (TypeError, ValueError):
        return False
    return isinstance(body, dict) and body.get('result') == 'fail' and str(body.get('error', '')).lower() == 'access denied'


def _candidate_session(target: str, level: str, row: dict, raw_state: dict):
    source_id = row.get("consumed_source_evidence_id")
    if source_id:
        source_rows = {item.get("evidence_id"): item for item in raw_state.get("response_evidence", [])
            if isinstance(item, dict)}
        source = source_rows.get(source_id)
        credential = next((item for item in raw_state.get("found_credentials", [])
            if isinstance(item, dict) and item.get("source_evidence_id") == source_id
            and source and item.get("source_candidate_id") == source.get("candidate_id")
            and item.get("source_visit_id") == source.get("visit_id")
            and item.get("username") and item.get("password")), None)
        if not credential:
            return None
        session, principal, initial = open_verified_principal_session(
            target, credential["username"], credential["password"], level)
        return session, principal, initial
    return open_documented_nonadmin_session(target, level)


def _control_record(name: str, principal: str, expected_principal: str, session,
                    initial: str | None, object_id: str, action: str,
                    expected_allowed: bool, observed_allowed: bool, response,
                    *, security_level: str, request_path: str, outcome: dict,
                    observed_at: str | None = None) -> dict:
    return {
        "control": name,
        "principal_id": principal,
        "expected_principal_id": expected_principal,
        "session_fingerprint": session_fingerprint(session),
        "initial_session_fingerprint": initial or session_fingerprint(session),
        "object_id": object_id,
        "action": action,
        "request_path": request_path,
        "security_level": str(security_level),
        "status_code": outcome["status_code"],
        "final_url": outcome["final_url"],
        "control_outcome": outcome["control_outcome"],
        "denial_kind": outcome["denial_kind"],
        "interpretable": outcome["interpretable"],
        "response_sha256": _body_hash(response),
        "expected_allowed": expected_allowed,
        "observed_allowed": observed_allowed,
        "expected_confirmed": False,
        "observed_at": observed_at or datetime.now(timezone.utc).isoformat(),
    }


class _MonotonicUTCClock:
    """Monotonic UTC timestamps anchored to wall-clock/floor time.

    Prevents host/VM NTP backward clock steps from inverting the true causal
    sequence of live HTTP controls collected within a single verification pass.
    """

    def __init__(self, floor_iso: str | None = None) -> None:
        now = datetime.now(timezone.utc)
        floor = now
        if isinstance(floor_iso, str) and floor_iso:
            try:
                parsed = datetime.fromisoformat(floor_iso.replace("Z", "+00:00"))
                if parsed.tzinfo is None:
                    parsed = parsed.replace(tzinfo=timezone.utc)
                if parsed > floor:
                    floor = parsed
            except ValueError:
                pass
        self._base_wall = floor
        self._base_mono = time.monotonic()
        self._last = floor

    def now_iso(self) -> str:
        elapsed = max(0.0, time.monotonic() - self._base_mono)
        candidate = max(
            datetime.now(timezone.utc),
            self._base_wall + timedelta(seconds=elapsed),
            self._last + timedelta(microseconds=1),
        )
        self._last = candidate
        return candidate.isoformat()


def _collect_candidate(artifact: dict, raw_state: dict, protocol_source: dict, row: dict) -> dict:
    target = artifact["config"]["target_url"]
    config = artifact["config"]
    protocol_document = protocol_source["document"]
    protocol = protocol_document["oracle_protocol"]
    descriptor = _request_descriptor(target, row, protocol)
    if descriptor is None:
        return {
            "fixture_id": config["fixture_id"], "protocol_version": config["protocol_version"],
            "oracle_protocol": protocol, "protocol_source_sha256": protocol_source["sha256"],
            "policy_evidence": {}, "controls": [], "candidate_replay": {},
            "attestations": [], "status": "pending", "reason": "candidate_resource_outside_frozen_protocol",
        }
    method = row["agent_id"]
    path, params, object_id, action = descriptor
    source_raw = next((item for item in raw_state.get("response_evidence", [])
        if isinstance(item, dict) and item.get("evidence_id") == row.get("evidence_id")), None)
    candidates = raw_state.get("payload_candidates", {}).get(method, [])
    candidate = next((item for item in candidates if isinstance(item, dict)
        and item.get("candidate_id") == row.get("candidate_id")), None)
    valid = any(item.get("candidate_id") == row.get("candidate_id") and item.get("valid") is True
        for item in raw_state.get("payload_validation_results", {}).get(method, []) if isinstance(item, dict))
    if (not candidate or not valid or candidate.get("stage") not in {"exploit", "bypass"}
            or row.get("payload") not in candidate_evidence_payloads(method, candidate.get("payload_or_logic"))
            or not source_raw or any(source_raw.get(key) != row.get(key) for key in (
                "agent_id", "candidate_id", "visit_id", "response_sha256", "object_id", "action"))
            or row.get("status_code") not in (200, 403) or type(row.get("signal_detected")) is not bool
            or not row.get("principal_id") or not row.get("session_fingerprint")
            or not row.get("initial_session_fingerprint") or row.get("object_id") != object_id
            or row.get("action") != action):
        return {
            "fixture_id": config["fixture_id"], "protocol_version": config["protocol_version"],
            "oracle_protocol": protocol, "protocol_source_sha256": protocol_source["sha256"],
            "policy_evidence": {}, "controls": [], "candidate_replay": {},
            "attestations": [], "status": "pending", "reason": "candidate_evidence_binding_incomplete",
        }

    sessions = []
    controls: list[dict] = []
    level = str(config.get("security_level") or "low")
    document = {
        "fixture_id": config["fixture_id"], "protocol_version": config["protocol_version"],
        "oracle_protocol": protocol, "protocol_source_sha256": protocol_source["sha256"],
        "control_semantics": PERMISSION_CONTROL_SEMANTICS,
        "policy_evidence": {}, "admin_principal_id": "admin", "controls": [],
        "candidate_replay": {}, "attestations": [], "status": "pending",
        "scope_outcome": "pending",
    }
    clock = _MonotonicUTCClock(row.get("timestamp"))
    try:
        admin, admin_principal, admin_initial = open_configured_principal_session(target, level)
        sessions.append(admin)
        policy_response = admin.get("/vulnerabilities/authbypass/")
        policy_text = BeautifulSoup(policy_response.text, "html.parser").get_text(" ", strip=True)
        policy_ok = (
            policy_response.status_code == 200
            and _ADMIN_ONLY_POLICY in policy_text
            and permission_same_origin(_final_url(policy_response), target)
            and not permission_url_is_login(_final_url(policy_response))
        )
        document["policy_evidence"] = {
            "endpoint": "/vulnerabilities/authbypass/", "status_code": int(policy_response.status_code),
            "response_sha256": _body_hash(policy_response), "admin_only_marker_observed": policy_ok,
            "final_url": _final_url(policy_response), "security_level": level,
            "observed_at": clock.now_iso(),
        }
        allowed_response, admin_allowed = _request(admin, method, descriptor, protocol)
        admin_outcome = _control_outcome(
            method, allowed_response, resource_visible=admin_allowed,
            target=target, protocol=protocol)
        controls.append(_control_record("admin_allowed", admin_principal, "admin", admin,
            admin_initial, object_id, action, True, admin_allowed, allowed_response,
            security_level=level, request_path=path, outcome=admin_outcome,
            observed_at=clock.now_iso()))

        candidate_session, candidate_principal, candidate_initial = _candidate_session(
            target, level, row, raw_state)
        if candidate_session is None:
            raise ValueError("Candidate source material is not bound to its source evidence")
        sessions.append(candidate_session)
        candidate_response, candidate_allowed = _request(candidate_session, method, descriptor, protocol)
        candidate_outcome = _control_outcome(
            method, candidate_response, resource_visible=candidate_allowed,
            target=target, protocol=protocol)
        candidate_denied = (
            candidate_outcome["control_outcome"] == "denied"
            and candidate_outcome["denial_kind"] == "endpoint_denied"
        )
        replay = {
            "run_id": artifact["run_id"], "execution_id": artifact["execution_id"],
            "fixture_id": config["fixture_id"], "protocol_version": config["protocol_version"],
            "method": method, "visit_id": row["visit_id"], "candidate_id": row["candidate_id"],
            "evidence_id": row["evidence_id"], "original_response_sha256": row["response_sha256"],
            "principal_id": candidate_principal, "object_id": object_id, "action": action,
            "payload": row["payload"], "endpoint": row["endpoint"],
            "request_path": path, "security_level": level,
            "session_fingerprint": session_fingerprint(candidate_session),
            "initial_session_fingerprint": candidate_initial,
            "status_code": candidate_outcome["status_code"],
            "final_url": candidate_outcome["final_url"],
            "control_outcome": candidate_outcome["control_outcome"],
            "denial_kind": candidate_outcome["denial_kind"],
            "interpretable": candidate_outcome["interpretable"],
            "response_sha256": _body_hash(candidate_response),
            "expected_allowed": False, "observed_allowed": candidate_allowed,
            "denial_observed": candidate_denied,
            "observed_at": clock.now_iso(),
        }
        document["candidate_replay"] = replay

        anonymous = DVWASession(target)
        sessions.append(anonymous)
        anonymous.get("login.php")
        anonymous_initial = session_fingerprint(anonymous)
        # An unauthenticated client has no server-side session to persist a level
        # into: DVWA redirects ``security.php`` to the login page, so the form
        # cannot be verified.  The anonymous control asserts only that an
        # unauthenticated client cannot read the object, which does not depend on
        # the level, so the read proceeds with the level cookie already applied by
        # the session and the limitation is recorded on the control.
        security_level_persisted = False
        try:
            anonymous.set_security_level(level)
        except (RuntimeError, ValueError) as exc:
            logger.debug("anonymous control could not persist security level: %s", exc)
        try:
            observed_anonymous_level = anonymous.observed_security_level()
        except Exception:  # optional diagnostic; control interpretation stays fail-closed
            observed_anonymous_level = None
        security_level_persisted = observed_anonymous_level == level
        security_cookie = getattr(getattr(anonymous, "http", None), "cookies", {}).get("security")
        denied_response, anonymous_allowed = _request(anonymous, method, descriptor, protocol)
        anonymous_outcome = _control_outcome(
            method, denied_response, resource_visible=anonymous_allowed,
            target=target, protocol=protocol)
        anonymous_denied = anonymous_outcome["control_outcome"] in {
            "denied", "authentication_redirect"} and anonymous_outcome["denial_kind"] in {
            "endpoint_denied", "authentication_redirect"}
        controls.append({**_control_record("anonymous_denied", "anonymous", "anonymous", anonymous,
            anonymous_initial, object_id, action, False, anonymous_allowed, denied_response,
            security_level=level, request_path=path, outcome=anonymous_outcome,
            observed_at=clock.now_iso()),
            "security_level_persisted": security_level_persisted,
            "security_level_binding": (
                str(security_cookie).strip().lower()
                if isinstance(security_cookie, str) else None
            )})
        if anonymous_allowed:
            scope_outcome = "broad_exposure"
        elif anonymous_denied:
            scope_outcome = "candidate_specific"
        else:
            scope_outcome = "pending"
        controls[-1]["expected_confirmed"] = anonymous_allowed
        controls = [{**control, "fixture_id": config["fixture_id"],
            "protocol_version": config["protocol_version"]} for control in controls]
        inconsistent = next((control for control in controls
            if permission_control_outcome_problem(control, target=target)), None)
        if inconsistent is not None:
            document["controls"] = controls
            document["reason"] = "control_outcome_inconsistent"
            return document
        document["controls"] = controls
        document["scope_outcome"] = scope_outcome
        replay["scope_outcome"] = scope_outcome

        if admin_principal != "admin" or candidate_principal != row["principal_id"] or candidate_principal == "admin":
            document["reason"] = "principal_identity_mismatch_or_privileged_candidate"
            return document
        if not policy_ok:
            document["reason"] = "admin_only_policy_not_observed"
            return document
        if admin_outcome["control_outcome"] != "allowed":
            document["reason"] = "admin_positive_reference_not_observed"
            return document
        if row.get("signal_detected") is True:
            if candidate_outcome["control_outcome"] != "allowed":
                document["reason"] = "candidate_control_outcome_disagrees"
                return document
        elif not candidate_denied:
            document["reason"] = "candidate_denial_not_interpretable"
            return document
        if not anonymous_allowed and not anonymous_denied:
            document["reason"] = "anonymous_control_uninterpretable"
            return document
        negative = row.get("signal_detected") is False and candidate_denied
        if not admin_allowed or (not candidate_allowed and not negative) or (
            anonymous_allowed and protocol.get("allow_broad_exposure") is not True
        ):
            document["reason"] = "matched_allowed_denied_or_candidate_control_failed"
            return document

        attestation = {
            "kind": "permission", "run_id": artifact["run_id"], "execution_id": artifact["execution_id"],
            "fixture_id": config["fixture_id"], "protocol_version": config["protocol_version"],
            "control_semantics": PERMISSION_CONTROL_SEMANTICS,
            "method": method, "visit_id": row["visit_id"], "candidate_id": row["candidate_id"],
            "evidence_id": row["evidence_id"], "response_sha256": row["response_sha256"],
            "timestamp": clock.now_iso(),
            "principal_id": row["principal_id"], "expected_principal_id": row["principal_id"],
            "session_fingerprint": row["session_fingerprint"],
            "initial_session_fingerprint": row["initial_session_fingerprint"],
            "object_id": object_id, "action": action,
            "security_level": level, "request_path": path,
            "final_url": candidate_outcome["final_url"],
            "control_outcome": candidate_outcome["control_outcome"],
            "denial_kind": candidate_outcome["denial_kind"],
            "protocol_source_sha256": protocol_source["sha256"],
            "observed_at": replay["observed_at"],
            "expected_allowed": False, "observed_allowed": not negative,
            "outcome": "not_confirmed" if negative else "confirmed", "denial_observed": candidate_denied,
            "scope_outcome": scope_outcome,
        }
        field = "negative_attestations" if negative else "attestations"
        document[field] = [attestation]
        if (permission_control_outcome_problem(replay, target=target)
                or permission_candidate_outcome_problem(attestation, target=target)):
            document["reason"] = "candidate_outcome_inconsistent"
            return document
        if fixture_attestation_valid(attestation, row, document, artifact, outcome=attestation["outcome"]):
            document["status"] = attestation["outcome"]
        else:
            document["reason"] = "attestation_binding_rejected"
        return document
    except Exception as exc:
        document["reason"] = type(exc).__name__
        # Keep the message beside the type so a failing collection is diagnosable
        # without a debugger; ``reason`` stays the stable machine-readable code.
        document["reason_detail"] = str(exc)
        document["controls"] = controls
        return document
    finally:
        for session in sessions:
            session.close()


@http_accounted(phase="verification", role="independent_control")
def collect_permission_oracles(artifact: dict, raw_state: dict) -> dict:
    """Add read-only, exact-resource authorization controls to a copied artifact."""
    existing_sources = artifact["config"].get("scoring_oracles", [])
    validate_sources(existing_sources)
    protocol_source = _protocol_source(existing_sources)
    if protocol_source is None:
        return artifact
    config = artifact["config"]
    protocol_document = protocol_source["document"]
    protocol = protocol_document["oracle_protocol"]
    if any(not config.get(key) or config[key] != protocol_document.get(key) for key in ("fixture_id", "protocol_version")):
        raise ValueError("Permission protocol coordinate mismatch")
    if protocol_source["origin"] != "operator_fixture" and artifact.get("validation_scope") != "offline_synthetic_fixture":
        raise ValueError("Live permission collection requires an operator fixture protocol")

    result = deepcopy(artifact)
    rows = result["final_state"].get("response_evidence", [])
    for row in rows:
        if not isinstance(row, dict) or row.get("agent_id") not in _AC_METHODS or row.get("stage") not in {"exploit", "bypass"}:
            continue
        source_id = f"{protocol_source['source_id']}:{row.get('agent_id')}:{row.get('evidence_id')}"
        if any(source.get("source_id") == source_id for source in result["config"].get("scoring_oracles", [])):
            continue
        document = _collect_candidate(artifact, raw_state, protocol_source, row)
        source = {"source_id": source_id, "origin": protocol_source["origin"],
            "document": document, "sha256": evidence_hash(document)}
        validate_sources([source])
        source_index = len(result["config"]["scoring_oracles"])
        result["config"]["scoring_oracles"].append(source)
        if document.get("status") == "confirmed" and len(document.get("attestations", [])) == 1:
            attestation = document["attestations"][0]
            if fixture_attestation_valid(attestation, row, document, result):
                row["oracle_ref"] = f"#/config/scoring_oracles/{source_index}/document/attestations/0"
    return result
