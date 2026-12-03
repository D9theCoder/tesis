"""Approved, context-bound discovery actions over the existing DVWA tools.

The planner supplies decisions, never HTTP code, observations or session data.
Cookies live in a graph-scoped store; checkpoint state contains opaque handles.
Losing that store requires a recorded refresh instead of silently reusing facts.
"""
from __future__ import annotations

from collections.abc import Mapping
from contextlib import contextmanager
from contextvars import ContextVar
from copy import deepcopy
from datetime import datetime, timezone
from hashlib import sha256
import json
import math
from time import monotonic
from typing import Any
from urllib.parse import urljoin, urlparse
from uuid import uuid4

from core.state import METHODS_BY_SURFACE
from foundation.control_catalog import catalog_rows, catalog_sha256, quarantine_gate
from foundation.http_client import (
    ContainmentError, TargetRequestBudgetExceeded, TransportError,
    RequestTimeoutError, http_request_counters, request_scope, target_request_budget,
)
from foundation.preconditions import precondition_keys_for_method, statuses_snapshot
from foundation.session_manager import DVWASession, _dvwa_identity, session_fingerprint
from tesis.runtime_events import redact_secrets

DISCOVERY_POLICY = "model-directed-discovery"
DEFAULT_DISCOVERY_SETTINGS = {
    "max_actions": 24, "max_requests": 80, "max_refreshes": 2,
    "max_excerpt_chars": 1200, "max_elapsed_seconds": None, "failure_policy": "stop",
}
METHOD_PAGES = {
    **{m: "vulnerabilities/sqli/" for m in ("sqli_union", "sqli_error")},
    **{m: "vulnerabilities/sqli_blind/" for m in ("sqli_boolean_blind", "sqli_time_blind")},
    **{m: "vulnerabilities/authbypass/" for m in METHODS_BY_SURFACE["access_control"]},
    **{m: "vulnerabilities/brute/" for m in METHODS_BY_SURFACE["brute_force"]},
}
_SESSION_STORE: ContextVar[DiscoverySessionStore | None] = ContextVar("discovery_sessions", default=None)


def _hash(value: Any) -> str:
    return sha256(json.dumps(value, sort_keys=True, separators=(",", ":"),
                             ensure_ascii=False, allow_nan=False).encode()).hexdigest()


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


class DiscoveryContextUnavailable(ValueError):
    """A measured context cannot safely be restored for another request."""


class DiscoverySessionStore:
    """Private transport state owned by one graph, partitioned by execution."""

    def __init__(self) -> None:
        self._sessions: dict[tuple[str, str], dict] = {}

    @staticmethod
    def _run(state: Mapping[str, Any]) -> str:
        return _hash({k: state.get(k) for k in ("run_id", "execution_id", "target_url", "fixture_id", "protocol_version")})

    def remember(self, state: Mapping[str, Any], session: Any, *, handle: str | None = None) -> str:
        handle = handle or uuid4().hex
        cookies = getattr(getattr(session, "http", None), "cookies", {})
        jar = getattr(cookies, "jar", None)
        rows = ([{"name": c.name, "value": c.value, "domain": c.domain, "path": c.path}
                 for c in jar] if jar is not None else
                [{"name": k, "value": v, "domain": "", "path": "/"} for k, v in dict(cookies).items()])
        self._sessions[(self._run(state), handle)] = {
            "cookies": rows, "fingerprint": session_fingerprint(session),
            "principal": getattr(session, "_principal_id", None) or getattr(session, "_username", None),
            "initial": getattr(session, "_initial_session_fingerprint", None),
            "source": getattr(session, "_consumed_source_evidence_id", None),
            "level": state.get("security_level", "low"),
        }
        return handle

    def available(self, state: Mapping[str, Any], context: Mapping[str, Any]) -> bool:
        stored = self._sessions.get((self._run(state), str(context.get("session_handle") or "")))
        return bool(not context.get("invalidated") and stored and stored["fingerprint"] and
                    stored["fingerprint"] == context.get("session_fingerprint") and
                    stored["principal"] == context.get("principal_id") and
                    stored["level"] == state.get("security_level", "low"))

    def restore(self, state: Mapping[str, Any], context: Mapping[str, Any]) -> DVWASession:
        if not self.available(state, context):
            raise DiscoveryContextUnavailable("discovery_session_unavailable")
        stored = self._sessions[(self._run(state), str(context["session_handle"]))]
        session = DVWASession(str(state["target_url"]))
        for cookie in stored["cookies"]:
            session.http.set_cookie(**cookie)
        session._logged_in = True
        session._username = stored["principal"]
        session._principal_id = stored["principal"]
        session._security_level = stored["level"]
        session._initial_session_fingerprint = stored["initial"]
        session._consumed_source_evidence_id = stored["source"]
        return session


@contextmanager
def discovery_session_scope(store: DiscoverySessionStore):
    token = _SESSION_STORE.set(store)
    try:
        yield store
    finally:
        _SESSION_STORE.reset(token)


def remember_setup_session(state: Mapping[str, Any], session: Any, principal: str | None) -> dict:
    store = _SESSION_STORE.get()
    return {"session_handle": store.remember(state, session) if store else None,
            "principal_id": principal, "session_fingerprint": session_fingerprint(session),
            "security_level": state.get("security_level", "low"), "observed_at": _now()}


def discovery_settings(state: Mapping[str, Any]) -> dict:
    supplied = state.get("discovery_settings") or {}
    if not isinstance(supplied, Mapping) or set(supplied) - set(DEFAULT_DISCOVERY_SETTINGS):
        raise ValueError("unsupported discovery settings")
    result = {**DEFAULT_DISCOVERY_SETTINGS, **supplied}
    for key in ("max_actions", "max_requests", "max_refreshes", "max_excerpt_chars"):
        if not isinstance(result[key], int) or isinstance(result[key], bool) or result[key] < (0 if key == "max_refreshes" else 1):
            raise ValueError(f"{key} must be a bounded integer")
        result[key] = int(result[key])
    if result["max_actions"] > 1000 or result["max_requests"] > 10000 or result["max_refreshes"] > 10 or result["max_excerpt_chars"] > 8192:
        raise ValueError("discovery settings exceed supported bounds")
    elapsed = result["max_elapsed_seconds"]
    if elapsed is not None and (not isinstance(elapsed, (int, float)) or isinstance(elapsed, bool) or not math.isfinite(elapsed) or elapsed <= 0):
        raise ValueError("max_elapsed_seconds must be a positive duration or null")
    if result["failure_policy"] != "stop":
        raise ValueError("discovery failure_policy must be stop")
    return result


def permitted_methods(state: Mapping[str, Any]) -> list[str]:
    spec = state.get("task_spec") or {}
    methods = (spec.get("scope") or {}).get("methods") if isinstance(spec, Mapping) else None
    if methods is None:
        methods = METHODS_BY_SURFACE.get(str(state.get("current_surface", "sqli")), [])
    canonical = {m for group in METHODS_BY_SURFACE.values() for m in group}
    result = [m for m in methods if isinstance(m, str) and m in canonical]
    target = state.get("target_method")
    return [target] if target in result else [] if target else result


def source_context(state: Mapping[str, Any], method: str) -> dict:
    route = state.get("active_chain_route") or {}
    explicit = (state.get("discovery_sources") or {}).get(method) or {}
    source_ids = (route.get("source_evidence_ids", []) if route.get("target_agent") == method
                  else explicit.get("source_evidence_ids", []))
    source_ids = sorted(set(str(i) for i in source_ids))
    rows = {str(r.get("evidence_id")): r for r in state.get("response_evidence", []) if isinstance(r, Mapping)}
    bindings = [{k: rows.get(i, {}).get(k) for k in
                 ("evidence_id", "response_sha256", "candidate_id", "visit_id", "principal_id", "session_fingerprint")}
                for i in source_ids]
    return {"source_evidence_ids": source_ids, "source_sha256": _hash(bindings),
            "source_available": all(i in rows and rows[i].get("response_sha256") and
                                    rows[i].get("candidate_id") and rows[i].get("visit_id") for i in source_ids)}


def _context_basis(state: Mapping[str, Any], method: str) -> dict:
    spec = state.get("task_spec") or {}
    trusted_reference = None
    if method == "ac_vertical_escalation":
        from foundation.recon import _permission_protocol_source
        reference = _permission_protocol_source(state)
        trusted_reference = reference[0].get("sha256") if reference else None
    return {"trusted_reference_sha256": trusted_reference, **{k: state.get(k) for k in ("target_url", "run_id", "execution_id", "fixture_id", "protocol_version", "security_level")},
            "method": method, "policy": DISCOVERY_POLICY,
            "policy_epoch": deepcopy(state.get("policy_epoch") or {}),
            "task_sha256": spec.get("task_sha256") if isinstance(spec, Mapping) else None,
            "catalog_sha256": catalog_sha256(method, str(state.get("security_level", "low"))),
            **source_context(state, method)}


def continuation_action_state(state: Mapping[str, Any], payload: Any) -> tuple[dict, dict]:
    continuation = payload.get("continuation") if isinstance(payload, Mapping) else None
    if continuation is None:
        return dict(state), {}
    from core.chaining_coordinator import continuation_frontier
    if not isinstance(continuation, Mapping) or set(continuation) != {"source", "target_method", "context_sha256"}:
        raise ValueError("invalid continuation selection")
    method = payload.get("method")
    if method != continuation.get("target_method"):
        raise ValueError("continuation destination mismatch")
    match = next((r for r in continuation_frontier(dict(state))
                  if r["source"] == continuation["source"] and r["target_agent"] == method
                  and r["context_sha256"] == continuation["context_sha256"]), None)
    if match is None:
        raise ValueError("continuation context unavailable")
    from core.chaining_coordinator import _source_decisions
    decisions = _source_decisions(dict(state), str(continuation["source"]))
    refs = list(dict.fromkeys(ref for d in decisions for ref in d.get("evidence_refs", [])))
    ids = []
    for ref in refs:
        row = public_evidence(state, ref)
        if row and row.get("evidence_id"):
            ids.append(row["evidence_id"])
    if not ids:
        raise ValueError("continuation source evidence unavailable")
    source = {**dict(continuation), "source_evidence_ids": sorted(set(ids)), "source_evidence_refs": refs}
    sources = {**dict(state.get("discovery_sources") or {}), method: source}
    return {**dict(state), "discovery_sources": sources, "active_chain_route": None}, {"discovery_sources": {method: source}, "active_chain_route": None}


def continuation_choices(state: Mapping[str, Any]) -> list[dict]:
    from core.chaining_coordinator import continuation_frontier
    choices = []
    for row in continuation_frontier(dict(state)):
        if row["target_agent"] not in permitted_methods(state):
            continue
        choice = {"source": row["source"], "target_method": row["target_agent"], "context_sha256": row["context_sha256"]}
        try:
            scoped, _ = continuation_action_state(state, {"method": row["target_agent"], "continuation": choice})
        except ValueError:
            continue
        choices.append({**choice, "context_id": discovery_context_id(scoped, row["target_agent"]),
                        "refresh_required": context_refresh_required(scoped, row["target_agent"]),
                        "destination_status": row["destination_status"]})
    return choices


def discovery_deadline(state: Mapping[str, Any]) -> float | None:
    settings = discovery_settings(state)
    limits = []
    if settings["max_elapsed_seconds"] is not None:
        limits.append(settings["max_elapsed_seconds"] - float((state.get("discovery_budget") or {}).get("elapsed_seconds", 0)))
    task_limit = ((state.get("task_spec") or {}).get("budget") or {}).get("elapsed_seconds")
    if task_limit is not None:
        try:
            start = datetime.fromisoformat(str(state.get("started_at")))
            if start.tzinfo is None:
                raise ValueError("naive start")
            limits.append(float(task_limit) - (datetime.now(timezone.utc) - start).total_seconds())
        except (TypeError, ValueError):
            limits.append(0.0)
    return monotonic() + min(limits) if limits else None


def discovery_context_id(state: Mapping[str, Any], method: str) -> str:
    current = (state.get("discovery_contexts") or {}).get(method) or {}
    basis = _context_basis(state, method)
    if not current.get("invalidated") and current.get("basis_sha256") == _hash(basis):
        return str(current["context_id"])
    return "context:" + _hash(basis)


def context_refresh_required(state: Mapping[str, Any], method: str) -> bool:
    current = (state.get("discovery_contexts") or {}).get(method) or {}
    if not current:
        return False
    store = _SESSION_STORE.get()
    return current.get("basis_sha256") != _hash(_context_basis(state, method)) or not store or not store.available(state, current)


def approved_tools(state: Mapping[str, Any]) -> list[dict]:
    level = str(state.get("security_level", "low"))
    return [{"method": method, "prerequisites": precondition_keys_for_method(method),
             "probe_group": f"catalog:{method}", "catalog_sha256": catalog_sha256(method, level),
             "available": bool(catalog_rows(method, level)) or method == "ac_vertical_escalation", "page": _page_url(state, method),
             "context_id": discovery_context_id(state, method),
             "refresh_required": context_refresh_required(state, method),
             "status": statuses_snapshot(state, method)} for method in permitted_methods(state)]


def _page_url(state: Mapping[str, Any], method: str) -> str:
    return urljoin(str(state.get("target_url") or "").rstrip("/") + "/", METHOD_PAGES[method])


def _allowed_inspection_urls(state: Mapping[str, Any], method: str) -> set[str]:
    page = _page_url(state, method)
    allowed = {page}
    for row in state.get("endpoints", []):
        url = str(row.get("url") or "")
        if url.startswith(page) and not urlparse(url).query and not urlparse(url).fragment:
            allowed.add(url)
    return allowed


def discovery_action_schema(state: Mapping[str, Any]) -> dict:
    methods = permitted_methods(state)
    return {"title": "dvwa_discovery_action", "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["inspect", "measure", "select", "stop"],
                           "description": "inspect reads an approved page or saved evidence; measure runs one catalog probe; select hands an eligible method to execution; stop ends investigation."},
                "tool": {"type": "string", "enum": ["page", "evidence", "catalog", "method", "stop"],
                         "description": "Pair with action: inspect uses page or evidence; measure uses catalog; select uses method; stop uses stop."},
                "method": {"type": "string", "enum": methods},
                "prerequisite": {"type": "string", "description": "Only for measure with tool=catalog."},
                "probe_group": {"type": "string", "description": "Use catalog:<method> for measure with tool=catalog."},
                "endpoint": {"type": "string", "description": "Only for inspect with tool=page."},
                "context_id": {"type": "string", "description": "Use the exact context_id supplied for the chosen method."},
                "evidence_ref": {"type": "string", "description": "Only for inspect with tool=evidence."},
                "refresh": {"type": "boolean"},
                "reason_code": {"type": "string", "minLength": 1, "maxLength": 240},
                "reason_refs": {"type": "array", "items": {"type": "string"}, "maxItems": 8},
                "continuation": {"type": "object", "properties": {"source": {"type": "string"}, "target_method": {"type": "string", "enum": methods}, "context_sha256": {"type": "string"}}, "required": ["source", "target_method", "context_sha256"], "additionalProperties": False}},
            "required": ["action", "tool", "reason_code"], "additionalProperties": False}


def validate_discovery_action(state: Mapping[str, Any], payload: Any) -> dict:
    if not isinstance(payload, Mapping):
        raise ValueError("discovery action must be an object")
    for name in ("endpoint", "context_id", "prerequisite", "probe_group", "evidence_ref"):
        if name in payload and (not isinstance(payload[name], str) or len(payload[name]) > 2048):
            raise ValueError("discovery argument must be a bounded string")
    state, _ = continuation_action_state(state, payload)
    common = {"action", "tool", "reason_code", "reason_refs"}
    action, tool = payload.get("action"), payload.get("tool")
    if not isinstance(action, str) or not isinstance(tool, str):
        raise ValueError("action and tool must be strings")
    fields = {("inspect", "page"): {"method", "endpoint", "context_id", "refresh", "continuation"},
              ("inspect", "evidence"): {"evidence_ref"},
              ("measure", "catalog"): {"method", "prerequisite", "probe_group", "context_id", "refresh", "continuation"},
              ("select", "method"): {"method", "context_id", "continuation"}, ("stop", "stop"): set()}
    allowed = fields.get((action, tool))
    if allowed is None or set(payload) - (common | allowed):
        raise ValueError("unsupported discovery action, tool or arguments")
    reason = payload.get("reason_code")
    if not isinstance(reason, str) or not reason.strip() or len(reason) > 240:
        raise ValueError("reason_code must be a short non-empty string")
    refs = payload.get("reason_refs", [])
    if not isinstance(refs, list) or len(refs) > 8 or any(not isinstance(r, str) or len(r) > 400 for r in refs):
        raise ValueError("reason_refs must be bounded strings")
    if "refresh" in payload and type(payload["refresh"]) is not bool:
        raise ValueError("refresh must be boolean")
    if action in {"measure", "select"}:
        method = payload.get("method")
        if not isinstance(method, str) or method not in permitted_methods(state):
            raise ValueError("method is outside the declared task scope")
        if payload.get("context_id") != discovery_context_id(state, method):
            raise ValueError("discovery context identity mismatch")
        if action == "measure" and not catalog_rows(method, str(state.get("security_level", "low"))) and method != "ac_vertical_escalation":
            raise ValueError("requested catalog is unavailable")
        if action == "measure" and (payload.get("prerequisite") not in precondition_keys_for_method(method)
                                    or payload.get("probe_group") != f"catalog:{method}"):
            raise ValueError("prerequisite or probe group does not match method")
    elif action == "inspect" and tool == "page":
        method = payload.get("method")
        if method is not None:
            if not isinstance(method, str) or method not in permitted_methods(state):
                raise ValueError("method is outside the declared task scope")
            if payload.get("context_id") not in (None, discovery_context_id(state, method)):
                raise ValueError("discovery context identity mismatch")
            if payload.get("endpoint") not in _allowed_inspection_urls(state, method):
                raise ValueError("inspection endpoint is outside the approved catalog")
        else:
            # A page inspection is a surface read, not a method decision; the
            # endpoint may belong to any permitted method's approved page.
            approved = set()
            for candidate_method in permitted_methods(state):
                approved.update(_allowed_inspection_urls(state, candidate_method))
            if payload.get("endpoint") not in approved:
                raise ValueError("inspection endpoint is outside the approved catalog")
    if tool == "evidence" and not public_evidence(state, payload.get("evidence_ref")):
        raise ValueError("evidence reference is missing, private or not agent-visible")
    if "continuation" in payload:
        continuation_action_state(state, payload)
    return deepcopy(dict(payload))


def request_discovery_action(state: Mapping[str, Any], payload: Any, *, origin: str, call_id: str | None = None) -> dict:
    if discovery_stop_reason(state):
        raise ValueError(discovery_stop_reason(state))
    validated = validate_discovery_action(state, payload)
    action_id = f"discovery:{state.get('execution_id') or state.get('run_id') or 'run'}:{len(state.get('discovery_actions', [])) + 1}"
    row = {**validated, "action_id": action_id, "origin": origin, "model_call_id": call_id,
           "requested_at": _now(), "policy": DISCOVERY_POLICY,
           "target_url": state.get("target_url"), "run_id": state.get("run_id"), "execution_id": state.get("execution_id")}
    return {"discovery_actions": [row], "discovery_request": row,
            "next_agent": "discovery" if validated["action"] in {"inspect", "measure"} else "orchestrator"}


def public_evidence(state: Mapping[str, Any], reference: Any) -> dict | None:
    if not isinstance(reference, str):
        return None
    rows = list(state.get("response_evidence", []))
    selected = None
    prefix = "#/final_state/response_evidence/"
    if reference.startswith(prefix) and reference[len(prefix):].isdigit():
        index = int(reference[len(prefix):])
        selected = rows[index] if index < len(rows) else None
    else:
        selected = next((r for r in rows if r.get("evidence_id") == reference), None)
    if not isinstance(selected, Mapping) or selected.get("visibility") == "evaluator_only" or selected.get("origin") in {"independent_oracle", "private_reference"}:
        return None
    if selected.get("origin") != "discovery_tool" and selected.get("identity_kind") != "candidate":
        return None
    return {k: deepcopy(selected[k]) for k in ("evidence_id", "response_excerpt", "response_sha256", "method", "visit_id", "candidate_id", "origin") if k in selected}


def _public_excerpt(text: Any, limit: int) -> str:
    from bs4 import BeautifulSoup
    soup = BeautifulSoup(str(text or ""), "html.parser")
    for hidden in soup.select("input[type=hidden], input[type=password]"):
        hidden.attrs.pop("value", None)
    return str(redact_secrets(soup.get_text(" ", strip=True)))[:limit]


def compact_result(state: Mapping[str, Any], result: Mapping[str, Any]) -> dict:
    keys = ("action_id", "action", "tool", "method", "prerequisite", "status", "reason",
            "context_id", "requested_context_id", "evidence_refs", "resource_use", "facts", "origin")
    return {k: deepcopy(result[k]) for k in keys if k in result}


def _remaining_requests(state: Mapping[str, Any]) -> int:
    settings = discovery_settings(state)
    spent = int((state.get("discovery_budget") or {}).get("target_requests", 0))
    remaining = max(0, settings["max_requests"] - spent)
    task_budget = (state.get("task_spec") or {}).get("budget") or {}
    live = http_request_counters() or state.get("http_request_counters") or {}
    if task_budget.get("target_requests") is not None:
        remaining = min(remaining, max(0, int(task_budget["target_requests"]) - int(live.get("total_requests", 0))))
    return remaining


def discovery_stop_reason(state: Mapping[str, Any]) -> str | None:
    settings = discovery_settings(state)
    if len(state.get("discovery_actions", [])) >= settings["max_actions"]:
        return "discovery_action_budget_exhausted"
    if _remaining_requests(state) <= 0:
        return "discovery_request_budget_exhausted"
    deadline = discovery_deadline(state)
    if deadline is not None and monotonic() >= deadline:
        return "discovery_time_budget_exhausted"
    return None


def _validate_session(session: Any, state: Mapping[str, Any], context: Mapping[str, Any]) -> None:
    with request_scope(phase="token", role="detection_control"):
        observed = _dvwa_identity(session.http.get("index.php").text)
        level = session.observed_security_level()
    if observed != context.get("principal_id") or session_fingerprint(session) != context.get("session_fingerprint") or level != state.get("security_level", "low"):
        raise DiscoveryContextUnavailable("discovery_session_identity_or_level_changed")


def _open_context(state: Mapping[str, Any], method: str, *, refresh: bool = False) -> tuple[Any, dict, dict]:
    store = _SESSION_STORE.get()
    if store is None:
        raise DiscoveryContextUnavailable("discovery_session_store_unavailable")
    basis = _context_basis(state, method)
    if not basis["source_available"]:
        raise DiscoveryContextUnavailable("source_evidence_unavailable")
    current = (state.get("discovery_contexts") or {}).get(method) or {}
    changed = context_refresh_required(state, method)
    if current and not changed:
        if refresh:
            raise DiscoveryContextUnavailable("unchanged_context_refresh_rejected")
        session = store.restore(state, current)
        try:
            _validate_session(session, state, current)
        except Exception:
            session.close()
            raise
        return session, dict(current), {}
    if current and not refresh:
        raise DiscoveryContextUnavailable("context_refresh_required")
    count = int((state.get("discovery_refreshes") or {}).get(method, 0))
    if current and sum(int(v) for v in (state.get("discovery_refreshes") or {}).values()) >= discovery_settings(state)["max_refreshes"]:
        raise DiscoveryContextUnavailable("context_refresh_budget_exhausted")
    if method.startswith("ac_"):
        from agents.access_control.session import open_access_control_session
        session, principal, initial, consumed = open_access_control_session(dict(state), method, str(state.get("security_level", "low")))
        session._principal_id, session._initial_session_fingerprint = principal, initial
        session._consumed_source_evidence_id = consumed
    else:
        setup = state.get("discovery_setup_context") or {}
        if not current and store.available(state, setup):
            session = store.restore(state, setup)
            principal = setup["principal_id"]
        else:
            from foundation.session_manager import open_configured_principal_session
            session, principal, _ = open_configured_principal_session(str(state["target_url"]), str(state.get("security_level", "low")))
    fingerprint = session_fingerprint(session)
    if not principal or not fingerprint:
        session.close()
        raise DiscoveryContextUnavailable("session_identity_unavailable")
    handle = store.remember(state, session)
    context = {**basis, "basis_sha256": _hash(basis), "principal_id": principal,
               "session_fingerprint": fingerprint, "session_handle": handle,
               "created_at": _now()}
    context["context_id"] = "context:" + _hash({k: v for k, v in context.items() if k not in {"session_handle", "created_at"}})
    update = {"discovery_contexts": {method: context}, "method_principals": {method: principal},
              "method_session_fingerprints": {method: fingerprint}}
    if current:
        update["discovery_refreshes"] = {method: count + 1}
    return session, context, update


def open_method_session(state: Mapping[str, Any], method: str) -> Any:
    """Restore the exact measured context; do not probe or silently reauthenticate."""
    context = (state.get("discovery_contexts") or {}).get(method) or {}
    if not reusable_measurement(state, method):
        raise DiscoveryContextUnavailable("method_prerequisite_context_unavailable")
    store = _SESSION_STORE.get()
    if store is None:
        raise DiscoveryContextUnavailable("discovery_session_store_unavailable")
    session = store.restore(state, context)
    try:
        _validate_session(session, state, context)
    except Exception:
        session.close()
        raise
    return session


def close_method_session(state: Mapping[str, Any], method: str, session: Any) -> None:
    context = (state.get("discovery_contexts") or {}).get(method) or {}
    store = _SESSION_STORE.get()
    try:
        if store and context.get("session_handle"):
            store.remember(state, session, handle=context["session_handle"])
    finally:
        session.close()


def reusable_measurement(state: Mapping[str, Any], method: str) -> dict | None:
    context = (state.get("discovery_contexts") or {}).get(method) or {}
    if not context or context_refresh_required(state, method):
        return None
    for result in reversed(state.get("discovery_results", [])):
        if (result.get("action") == "measure" and result.get("method") == method and
                result.get("context_id") == context["context_id"] and result.get("status") in {"measured", "reused"} and
                result.get("catalog_sha256") == context["catalog_sha256"] and result.get("evidence_refs")):
            return dict(result)
    return None


def method_probe_reuse(state: Mapping[str, Any], method: str) -> tuple[dict, list[dict]]:
    measurement = reusable_measurement(state, method)
    statuses = statuses_snapshot(state, method)
    if not measurement or not statuses or any(value != "true" for value in statuses.values()):
        raise DiscoveryContextUnavailable("method_prerequisite_measurement_unavailable")
    row = {"method": method, "visit_id": state.get("selected_visit_id"),
           "context_id": measurement["context_id"], "action_id": measurement["action_id"],
           "evidence_refs": list(measurement["evidence_refs"]), "status": "reused", "at": _now()}
    return {"precondition_status": {**dict(state.get("precondition_status") or {}), **statuses}}, [
        {"node": method, "event": "agent.prerequisite.reused", "payload": row, "status": "ok"}]


def _inspect_page(state: Mapping[str, Any], action: Mapping[str, Any], session: Any, context: Mapping[str, Any]) -> dict:
    from foundation.recon import inspect_page
    return inspect_page(dict(state), session, str(action["endpoint"]), action_id=str(action["action_id"]), context=dict(context))


def _measure(state: Mapping[str, Any], action: Mapping[str, Any], session: Any, context: Mapping[str, Any]) -> dict:
    from foundation.recon import measure_prerequisite
    return measure_prerequisite(dict(state), session, str(action["method"]), context=dict(context), action_id=str(action["action_id"]))


def discovery_node(state: Mapping[str, Any]) -> dict:
    """Dispatch one validated pending tool action and return measured follow-up."""
    action = state.get("discovery_request")
    if not isinstance(action, Mapping):
        return {"next_agent": "scorer", "workflow_stop_reason": "discovery_request_missing"}
    already = next((r for r in state.get("discovery_results", []) if r.get("action_id") == action.get("action_id")), None)
    if already:
        return {"discovery_request": None, "next_agent": "orchestrator"}
    started = monotonic()
    result = {"action_id": action.get("action_id"), "action": action.get("action"), "tool": action.get("tool"),
              "method": action.get("method"), "prerequisite": action.get("prerequisite"),
              "requested_context_id": action.get("context_id"), "origin": action.get("origin"),
              "endpoint": action.get("endpoint"), "evidence_ref": action.get("evidence_ref"),
              "requested_at": action.get("requested_at"), "status": "failed", "reason": "tool_not_executed",
              "evidence_refs": [], "facts": [], "resource_use": {"target_requests": 0, "elapsed_seconds": 0.0}}
    update: dict[str, Any] = {"discovery_request": None, "next_agent": "orchestrator"}
    session = None
    quota = {"used": 0, "exhausted": False}
    resolved_method = action.get("method")
    try:
        state, source_update = continuation_action_state(state, action)
        update.update(source_update)
        validated = validate_discovery_action(state, {k: action[k] for k in discovery_action_schema(state)["properties"] if k in action})
        if validated["action"] not in {"inspect", "measure"}:
            raise ValueError("only observation tools may execute in discovery_node")
        resolved_method = validated.get("method") or action.get("method")
        if validated["action"] == "inspect" and validated.get("tool") == "page" and not resolved_method:
            endpoint = str(validated.get("endpoint") or "")
            matches = [candidate for candidate in permitted_methods(state)
                       if endpoint in _allowed_inspection_urls(state, candidate)]
            if not matches:
                raise ValueError("inspection method unavailable")
            resolved_method = matches[0]
            result["method"] = resolved_method
        if quarantine_gate(state)["blocked"]:
            raise DiscoveryContextUnavailable("control_quarantine")
        settings = discovery_settings(state)
        remaining = _remaining_requests(state)
        if len(state.get("discovery_actions", [])) > settings["max_actions"] or remaining <= 0:
            raise TargetRequestBudgetExceeded("discovery_budget_exhausted")
        previous = next((r for r in reversed(state.get("discovery_results", []))
                         if r.get("action") == action["action"] and r.get("method") == resolved_method and
                         r.get("context_id") == action.get("context_id") and
                         r.get("tool") == action.get("tool") and
                         r.get("prerequisite") == action.get("prerequisite") and
                         r.get("endpoint") == action.get("endpoint") and r.get("evidence_ref") == action.get("evidence_ref") and r.get("status") in {"measured", "inspected", "reused"}), None)
        if previous and not action.get("refresh") and (not resolved_method or not context_refresh_required(state, resolved_method)):
            if previous["status"] == "reused":
                raise DiscoveryContextUnavailable("unchanged_action_repetition")
            result.update(status="reused", reason="same_action_context", context_id=previous.get("context_id"),
                          evidence_refs=deepcopy(previous["evidence_refs"]), facts=deepcopy(previous["facts"]),
                          catalog_sha256=previous.get("catalog_sha256"))
        elif action["tool"] == "evidence":
            evidence = public_evidence(state, action["evidence_ref"])
            result.update(status="inspected", reason="saved_evidence_excerpt", evidence_refs=[action["evidence_ref"]],
                          facts=[{"excerpt": _public_excerpt(evidence.get("response_excerpt"), settings["max_excerpt_chars"])}])
        else:
            deadline = discovery_deadline(state)
            with target_request_budget(remaining, deadline=deadline) as quota:
                current = (state.get("discovery_contexts") or {}).get(str(resolved_method))
                if current and action.get("refresh"):
                    update["discovery_refreshes"] = {resolved_method: int((state.get("discovery_refreshes") or {}).get(resolved_method, 0)) + 1}
                session, context, context_update = _open_context(state, str(resolved_method), refresh=bool(action.get("refresh")))
                update.update(context_update)
                scoped = {**dict(state), **context_update}
                if action["action"] == "inspect":
                    measured = _inspect_page(scoped, action, session, context)
                    status = "inspected" if measured.get("discovery_tool_reason") == "page_inspected" else "unavailable"
                else:
                    measured = _measure(scoped, action, session, context)
                    status = "measured"
                update.update(measured)
                result.update(context_id=context["context_id"], catalog_sha256=context["catalog_sha256"],
                              status=status, reason=measured.get("discovery_tool_reason", "tool_completed"),
                              evidence_refs=list(measured.get("discovery_evidence_refs", [])),
                              facts=deepcopy(measured.get("discovery_public_facts", [])))
                if quarantine_gate({**dict(state), **update})["blocked"]:
                    update.update(next_agent="scorer", workflow_stop_reason="control_quarantine")
                if quota["exhausted"]:
                    raise TargetRequestBudgetExceeded("discovery_budget_exhausted")
    except ContainmentError as exc:
        result.update(status="rejected", reason="containment_violation")
        update["containment_events"] = [*update.get("containment_events", []), exc.as_event()]
        update.update(next_agent="scorer", workflow_stop_reason="discovery_containment_violation")
    except TargetRequestBudgetExceeded:
        result.update(status="stopped", reason="discovery_budget_exhausted")
        update.update(next_agent="scorer", workflow_stop_reason="discovery_budget_exhausted")
    except (DiscoveryContextUnavailable, ValueError) as exc:
        result.update(status="rejected", reason=str(exc))
        if str(exc) in {"discovery_session_unavailable", "discovery_session_identity_or_level_changed"}:
            current = (state.get("discovery_contexts") or {}).get(str(resolved_method))
            if current:
                update["discovery_contexts"] = {resolved_method: {**current, "invalidated": True}}
        if str(exc) not in {"context_refresh_required", "discovery_session_unavailable", "discovery_session_identity_or_level_changed"}:
            update.update(next_agent="scorer", workflow_stop_reason="discovery_action_rejected")
    except (TransportError, RequestTimeoutError, RuntimeError, OSError) as exc:
        result.update(status="failed", reason=type(exc).__name__)
        update.update(next_agent="scorer", workflow_stop_reason="discovery_transport_failure", execution_status="failed")
    finally:
        if session is not None:
            close_method_session({**dict(state), **update}, str(resolved_method), session)
    result["completed_at"] = _now()
    result["request_sha256"] = _hash({k: action[k] for k in discovery_action_schema(state)["properties"] if k in action})
    result["resource_use"] = {"target_requests": quota["used"], "elapsed_seconds": max(0.0, monotonic() - started),
                              "model_call_id": action.get("model_call_id"), "accounting": "physical_target_dispatch"}
    budget = state.get("discovery_budget") or {}
    update["discovery_budget"] = {"actions_used": len(state.get("discovery_actions", [])),
                                  "target_requests": int(budget.get("target_requests", 0)) + quota["used"],
                                  "elapsed_seconds": float(budget.get("elapsed_seconds", 0)) + result["resource_use"]["elapsed_seconds"]}
    update["discovery_results"] = [result]
    update["telemetry_events"] = [*update.get("telemetry_events", []), {"node": "discovery", "event": "discovery.tool.completed",
                                   "status": result["status"], "payload": compact_result(state, result)}]
    for key in ("discovery_tool_reason", "discovery_evidence_refs", "discovery_public_facts"):
        update.pop(key, None)
    return update
