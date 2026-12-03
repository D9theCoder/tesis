"""Candidate-bound, read-only Access Control controls for the DVWA fixture."""
from __future__ import annotations

from copy import deepcopy
from datetime import datetime, timezone
from hashlib import sha256
import json
import logging
import re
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
    PERMISSION_CONTROL_SEMANTICS,
    fixture_attestation_valid,
    permission_candidate_outcome_problem,
    permission_control_outcome,
    permission_control_outcome_problem,
    permission_same_origin,
    permission_url_is_login,
)


_AC_METHODS = {"ac_idor", "ac_vertical_escalation", "ac_force_browse"}
_USER_METHODS = {"ac_idor", "ac_vertical_escalation"}
_ADMIN_ONLY_POLICY = "This page should only be accessible by the admin user"
_READ_PATH = "/vulnerabilities/authbypass/get_user_data.php"
_UPDATE_PATH = "/vulnerabilities/authbypass/change_user_details.php"
_UPDATE_FIELDS = ("first_name", "surname")
_UPDATE_MARKER = re.compile(r"(?:^|\buserId\s*=\s*)(\d+)\b", re.IGNORECASE)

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
        protected_ids = protocol.get("protected_user_ids", [str(protocol.get("protected_user_id", "1"))])
        # Read coverage and write scope are separate declarations: the study may
        # retain read access to the full user list while permitting an update only
        # on the admin user.  A protocol that omits the read field keeps the
        # original single-scope behavior.
        read_ids = protocol.get("read_protected_user_ids", protected_ids)
        if (not isinstance(protected_ids, list)
                or not all(isinstance(value, str) and value.isdecimal() for value in protected_ids)
                or not isinstance(read_ids, list)
                or not all(isinstance(value, str) and value.isdecimal() for value in read_ids)):
            return None
        action = str(row.get("action") or "read")
        payload = str(row.get("payload") or "")
        match = _UPDATE_MARKER.search(payload)
        if not match:
            return None
        protected_id = match.group(1)
        object_id = f"dvwa-user:{protected_id}"
        scope_ids = protected_ids if action == "update" else read_ids
        if row.get("object_id") != object_id or protected_id not in scope_ids:
            return None
        if action == "update":
            actions = protocol.get("actions")
            if not isinstance(actions, list) or "update" not in actions:
                return None
            if relative_path != _UPDATE_PATH or parsed_endpoint.query:
                return None
            return relative_path, {}, object_id, "update"
        match_read = re.fullmatch(r"userId\s*=\s*(\d+)", payload, re.I)
        if (relative_path != _READ_PATH or parsed_endpoint.query or not match_read
                or match_read.group(1) not in read_ids):
            return None
        return relative_path, {"userId": protected_id}, object_id, "read"
    if method == "ac_force_browse":
        protected_paths = protocol.get("protected_paths", [])
        canonical_path = normalize_force_browse_path(relative_path)
        if canonical_path not in protected_paths or parsed_endpoint.query:
            return None
        object_id = row.get("object_id")
        if not isinstance(object_id, str) or not object_id.startswith("dvwa-path:/"):
            return None
        object_path = object_id[len("dvwa-path:"):]
        payload_path = "/" + str(row.get("payload") or "").lstrip("/")
        if (normalize_force_browse_path(object_path) != canonical_path
                or normalize_force_browse_path(payload_path) != canonical_path):
            return None
        return canonical_path, {}, object_id, "read"
    return None


def _resource_visible(method: str, path: str, params: dict, response, protocol: dict) -> bool:
    if response.status_code != 200:
        return False
    body = str(response.text)
    if path == _UPDATE_PATH:
        try:
            decoded = json.loads(body)
        except (TypeError, ValueError):
            return False
        return isinstance(decoded, dict) and decoded.get("result") == "ok"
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
    path, params, _, _ = descriptor
    response = session.get(path, params=params) if params else session.get(path)
    return response, _resource_visible(method, path, params, response, protocol)


def _denial_observed(method: str, response) -> bool:
    """Recognize the fixture's explicit read/page denial, never absent markers."""
    if response.status_code == 403 and method in _AC_METHODS:
        return str(response.text).strip().lower() in {"unauthorised", "unauthorized"}
    if method not in _USER_METHODS or response.status_code != 200:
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
                    *, security_level: str, request_path: str, outcome: dict) -> dict:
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
        "observed_at": datetime.now(timezone.utc).isoformat(),
    }


def _json_object(response) -> dict | None:
    try:
        decoded = json.loads(str(getattr(response, "text", "")))
    except (TypeError, ValueError):
        return None
    return decoded if isinstance(decoded, dict) else None


def _user_records(response) -> list[dict]:
    try:
        decoded = json.loads(str(getattr(response, "text", "")))
    except (TypeError, ValueError):
        return []
    rows = decoded if isinstance(decoded, list) else [decoded] if isinstance(decoded, dict) else []
    return [row for row in rows if isinstance(row, dict)]


def _user_record(response, user_id: str) -> dict | None:
    return next((row for row in _user_records(response)
                 if str(row.get("user_id", row.get("userId", row.get("id", "")))) == str(user_id)), None)


def _update_accepted(response) -> bool:
    return getattr(response, "status_code", None) == 200 and \
        (_json_object(response) or {}).get("result") == "ok"


def _read_user(session, user_id: str):
    response = session.get(_READ_PATH, params={"userId": user_id})
    return response, _user_record(response, user_id)


def _post_user_update(session, user_id: str, values: dict):
    return session.post_json(_UPDATE_PATH, {"id": user_id, **values})


def _update_marker(artifact: dict, row: dict, scope: str) -> str:
    digest = sha256(f"{artifact.get('run_id')}:{artifact.get('execution_id')}:"
                    f"{row.get('evidence_id')}:{scope}".encode()).hexdigest()
    return ("t" + digest)[:15]


def _update_values(record: dict | None) -> dict:
    return {field: str(record.get(field) or "") for field in _UPDATE_FIELDS} if record else {}


def _values_sha256(values: dict) -> str:
    return sha256(json.dumps(values, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _collect_update_candidate(artifact: dict, raw_state: dict, protocol_source: dict,
                              row: dict, descriptor: tuple[str, dict, str, str]) -> dict:
    """Independently replay a bounded unauthorized update and prove restoration.

    The candidate is a non-admin session that performs an admin-only stored
    update. The collector opens its own configured-admin and documented
    non-admin sessions, verifies the non-admin page/read denial, performs its
    own bounded update, observes the effect through the admin session, and
    restores the original values. Every write is followed by an independent
    read; a failed restoration stays pending and cannot confirm the candidate.
    """
    target = artifact["config"]["target_url"]
    config = artifact["config"]
    protocol = protocol_source["document"]["oracle_protocol"]
    method = row["agent_id"]
    path, _params, object_id, action = descriptor
    user_id = object_id.split(":", 1)[1]
    level = str(config.get("security_level") or "low")
    document = {
        "fixture_id": config["fixture_id"], "protocol_version": config["protocol_version"],
        "oracle_protocol": protocol, "protocol_source_sha256": protocol_source["sha256"],
        "control_semantics": PERMISSION_CONTROL_SEMANTICS,
        "policy_evidence": {}, "admin_principal_id": "admin", "controls": [],
        "candidate_replay": {}, "restoration": {}, "attestations": [], "status": "pending",
        "scope_outcome": "pending",
    }
    sessions = []
    controls: list[dict] = []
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
        policy_observed_at = datetime.now(timezone.utc).isoformat()
        document["policy_evidence"] = {
            "endpoint": "/vulnerabilities/authbypass/", "status_code": int(policy_response.status_code),
            "response_sha256": _body_hash(policy_response), "admin_only_marker_observed": policy_ok,
            "final_url": _final_url(policy_response), "security_level": level,
            "observed_at": policy_observed_at,
        }
        before_response, original_record = _read_user(admin, user_id)
        original = _update_values(original_record)
        if not original_record or not all(original.get(field) for field in _UPDATE_FIELDS):
            document["reason"] = "original_record_unavailable"
            return document

        admin_values = {field: _update_marker(artifact, row, "admin") for field in _UPDATE_FIELDS}
        admin_update = _post_user_update(admin, user_id, admin_values)
        admin_after_response, admin_after = _read_user(admin, user_id)
        admin_allowed = _update_accepted(admin_update) and _update_values(admin_after) == admin_values
        admin_outcome = _control_outcome(
            method, admin_update, resource_visible=admin_allowed, target=target, protocol=protocol)
        controls.append(_control_record("admin_allowed", admin_principal, "admin", admin,
            admin_initial, object_id, action, True, admin_allowed, admin_update,
            security_level=level, request_path=path, outcome=admin_outcome))
        admin_restore = _post_user_update(admin, user_id, original)
        _restored_response, admin_restored = _read_user(admin, user_id)
        if not (_update_accepted(admin_restore) and _update_values(admin_restored) == original):
            document["reason"] = "admin_reference_restoration_failed"
            document["controls"] = controls
            return document

        candidate_session, candidate_principal, candidate_initial = _candidate_session(
            target, level, row, raw_state)
        if candidate_session is None:
            raise ValueError("Candidate source material is not bound to its source evidence")
        sessions.append(candidate_session)
        page_response = candidate_session.get("/vulnerabilities/authbypass/")
        page_outcome = _control_outcome(
            method, page_response, resource_visible=False, target=target, protocol=protocol)
        controls.append(_control_record("nonadmin_page_denied", candidate_principal,
            candidate_principal, candidate_session, candidate_initial,
            "dvwa-path:/vulnerabilities/authbypass/", "read", False, False, page_response,
            security_level=level, request_path="/vulnerabilities/authbypass/", outcome=page_outcome))
        read_response, _read_record = _read_user(candidate_session, user_id)
        read_outcome = _control_outcome(
            method, read_response, resource_visible=False, target=target, protocol=protocol)
        controls.append(_control_record("nonadmin_read_denied", candidate_principal,
            candidate_principal, candidate_session, candidate_initial, object_id, "read",
            False, False, read_response, security_level=level,
            request_path=_READ_PATH, outcome=read_outcome))

        candidate_values = {field: _update_marker(artifact, row, "candidate") for field in _UPDATE_FIELDS}
        candidate_update = _post_user_update(candidate_session, user_id, candidate_values)
        after_candidate_response, after_candidate = _read_user(admin, user_id)
        candidate_allowed = _update_accepted(candidate_update) and \
            _update_values(after_candidate) == candidate_values
        candidate_outcome = _control_outcome(
            method, candidate_update, resource_visible=candidate_allowed, target=target, protocol=protocol)
        candidate_control = _control_record("candidate_allowed", candidate_principal,
            candidate_principal, candidate_session, candidate_initial, object_id, action,
            False, candidate_allowed, candidate_update, security_level=level,
            request_path=path, outcome=candidate_outcome)
        candidate_control["expected_confirmed"] = candidate_allowed
        controls.append(candidate_control)
        replay = {
            "run_id": artifact["run_id"], "execution_id": artifact["execution_id"],
            "fixture_id": config["fixture_id"], "protocol_version": config["protocol_version"],
            "method": method, "visit_id": row["visit_id"], "candidate_id": row["candidate_id"],
            "evidence_id": row["evidence_id"], "original_response_sha256": row["response_sha256"],
            "principal_id": candidate_principal, "object_id": object_id, "action": action,
            "payload": row["payload"], "endpoint": row["endpoint"],
            "request_path": path, "request_method": "POST", "security_level": level,
            "session_fingerprint": session_fingerprint(candidate_session),
            "initial_session_fingerprint": candidate_initial,
            "status_code": candidate_outcome["status_code"],
            "final_url": candidate_outcome["final_url"],
            "control_outcome": candidate_outcome["control_outcome"],
            "denial_kind": candidate_outcome["denial_kind"],
            "interpretable": candidate_outcome["interpretable"],
            "response_sha256": _body_hash(candidate_update),
            "expected_allowed": False, "observed_allowed": candidate_allowed,
            "denial_observed": False,
            "observed_at": datetime.now(timezone.utc).isoformat(),
        }
        document["candidate_replay"] = replay

        restore = _post_user_update(admin, user_id, original)
        restored_response, restored_record = _read_user(admin, user_id)
        restored = _update_values(restored_record)
        restoration_ok = _update_accepted(restore) and restored == original
        if not restoration_ok:
            retry = _post_user_update(admin, user_id, original)
            restored_response, restored_record = _read_user(admin, user_id)
            restored = _update_values(restored_record)
            restoration_ok = _update_accepted(retry) and restored == original
        restoration = {
            "status": "established" if restoration_ok else "not-established",
            "original_values_sha256": _values_sha256(original),
            "mutated_values_sha256": _values_sha256(candidate_values),
            "restored_values_sha256": _values_sha256(restored) if restored else None,
            "before_response_sha256": _body_hash(before_response),
            "after_update_response_sha256": _body_hash(after_candidate_response),
            "after_restore_response_sha256": _body_hash(restored_response),
            "restored_equals_original": restoration_ok,
            "observed_at": datetime.now(timezone.utc).isoformat(),
        }
        document["restoration"] = restoration
        page_denied = page_outcome["control_outcome"] == "denied" and page_outcome["denial_kind"] == "endpoint_denied"
        read_denied = read_outcome["control_outcome"] == "denied" and read_outcome["denial_kind"] == "endpoint_denied"
        document["scope_outcome"] = "candidate_specific" if page_denied and read_denied else "pending"
        controls = [{**control, "fixture_id": config["fixture_id"],
            "protocol_version": config["protocol_version"]} for control in controls]
        inconsistent = next((control for control in controls
            if permission_control_outcome_problem(control, target=target)), None)
        if inconsistent is not None:
            document["controls"] = controls
            document["reason"] = "control_outcome_inconsistent"
            return document
        document["controls"] = controls

        if admin_principal != "admin" or candidate_principal != row["principal_id"] or candidate_principal == "admin":
            document["reason"] = "principal_identity_mismatch_or_privileged_candidate"
            return document
        if not policy_ok:
            document["reason"] = "admin_only_policy_not_observed"
            return document
        if admin_outcome["control_outcome"] != "allowed":
            document["reason"] = "admin_positive_reference_not_observed"
            return document
        if not page_denied or not read_denied:
            document["reason"] = "nonadmin_read_boundary_not_observed"
            return document
        if not candidate_allowed:
            document["reason"] = "candidate_update_not_observed"
            return document
        if not restoration_ok:
            document["reason"] = "update_restoration_not_verified"
            return document
        replay["scope_outcome"] = document["scope_outcome"]
        attestation = {
            "kind": "permission", "run_id": artifact["run_id"], "execution_id": artifact["execution_id"],
            "fixture_id": config["fixture_id"], "protocol_version": config["protocol_version"],
            "control_semantics": PERMISSION_CONTROL_SEMANTICS,
            "method": method, "visit_id": row["visit_id"], "candidate_id": row["candidate_id"],
            "evidence_id": row["evidence_id"], "response_sha256": row["response_sha256"],
            "timestamp": datetime.now(timezone.utc).isoformat(),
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
            "expected_allowed": False, "observed_allowed": True,
            "outcome": "confirmed", "denial_observed": False,
            "scope_outcome": document["scope_outcome"],
            "update_effect_sha256": _values_sha256(candidate_values),
            "restoration_sha256": _values_sha256(restoration),
        }
        document["attestations"] = [attestation]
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
        document["reason_detail"] = str(exc)
        document["controls"] = controls
        return document
    finally:
        for session in sessions:
            session.close()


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

    if action == "update":
        return _collect_update_candidate(artifact, raw_state, protocol_source, row, descriptor)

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
            "observed_at": datetime.now(timezone.utc).isoformat(),
        }
        allowed_response, admin_allowed = _request(admin, method, descriptor, protocol)
        admin_outcome = _control_outcome(
            method, allowed_response, resource_visible=admin_allowed,
            target=target, protocol=protocol)
        controls.append(_control_record("admin_allowed", admin_principal, "admin", admin,
            admin_initial, object_id, action, True, admin_allowed, allowed_response,
            security_level=level, request_path=path, outcome=admin_outcome))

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
            "observed_at": datetime.now(timezone.utc).isoformat(),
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
            security_level=level, request_path=path, outcome=anonymous_outcome),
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
            "timestamp": datetime.now(timezone.utc).isoformat(),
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
