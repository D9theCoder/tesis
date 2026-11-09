"""Bounded, reusable LLM runtime with coordinate-local cache and telemetry."""

from __future__ import annotations

import hashlib
import json
from copy import deepcopy
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from threading import BoundedSemaphore, Condition, Lock
from time import perf_counter, sleep
from typing import Any, Callable, Iterator, Mapping

from langchain_core.messages import HumanMessage, SystemMessage

from core.payload_policy import (
    PAYLOAD_SCHEMA_VERSION,
    PAYLOAD_TEMPLATE_SCHEMA_VERSION,
)
from llm.cache_metrics import cache_performance_summary
from llm.diagnostics import (
    classify_failure,
    enrich_provider_exception,
    provider_error_details,
    redact_diagnostic_text,
    sanitize_endpoint,
)
from llm.provider import get_llm, provider_capabilities
from llm.reasoning_evidence import reasoning_evidence
from llm.rate_limit import RateLimitPolicy


ORCHESTRATOR_SCHEMA_VERSION = 'method-selection-schema'
# PAYLOAD_SCHEMA_VERSION and PAYLOAD_TEMPLATE_SCHEMA_VERSION are owned by
# ``core.payload_policy`` and re-exported here for the prompt manifests and
# generation call sites.


def output_failure_kind(performance: dict, text: str = "") -> str:
    """Classify returned-output failures without manufacturing JSON syntax errors."""
    if performance.get("parse_status") == "incomplete":
        return "incomplete_response"
    if performance.get("error_type") == "JSONDecodeError":
        return "invalid_json"
    if "native" in str(performance.get("structured_output_mode", "")) and "did not return an object" in str(performance.get("error_message", "")):
        return "response_mode_mismatch"
    if performance:
        return "schema_violation"
    try:
        json.loads(text)
    except json.JSONDecodeError:
        return "invalid_json"
    return "schema_violation"


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _secret_key(name: str) -> bool:
    lowered = name.lower()
    return any(marker in lowered for marker in ("key", "secret", "token", "password"))


def _response_cache_key(
    *, coordinate_id: str, role: str, fingerprint: str, schema: Mapping[str, Any],
    schema_version: str, system_message: str, user_message: str, max_tokens: int,
    config: Mapping[str, Any], structured_output: str,
) -> str:
    """Identify a complete request inside one coordinate, including its schema."""
    return "sha256:" + hashlib.sha256(_canonical({
        "coordinate_id": coordinate_id,
        "role": role,
        "model": fingerprint,
        "schema": dict(schema),
        "schema_version": schema_version,
        "system": system_message,
        "user": user_message,
        "max_tokens": max_tokens,
        "temperature": config.get("temperature", 0),
        "structured_output": structured_output,
        "reasoning_effort": config.get("reasoning_effort"),
    }).encode("utf-8")).hexdigest()


def _tool_call_arguments(raw: Any) -> Mapping[str, Any] | None:
    """Return decoded first native tool-call arguments when LangChain omits parsed."""
    calls = getattr(raw, "tool_calls", None)
    if not isinstance(calls, list) or not calls:
        return None
    first = calls[0]
    if not isinstance(first, Mapping):
        return None
    arguments = first.get("args")
    if isinstance(arguments, Mapping):
        return arguments
    if isinstance(arguments, str):
        try:
            decoded = json.loads(arguments)
        except json.JSONDecodeError:
            return None
        return decoded if isinstance(decoded, Mapping) else None
    return None


def _finish_reason(response: Any) -> str:
    metadata = getattr(response, "response_metadata", {})
    if not isinstance(metadata, Mapping):
        return ""
    return str(metadata.get("finish_reason") or "").strip().lower()


def _incomplete_reason(response: Any) -> str | None:
    """Return an explicit provider completion-limit reason, if reported."""
    finish_reason = _finish_reason(response)
    if finish_reason in {"length", "max_tokens", "max_output_tokens", "content_filter"}:
        return finish_reason

    metadata = getattr(response, "response_metadata", {})
    additional = getattr(response, "additional_kwargs", {})
    sources = [
        source
        for source in (metadata, additional, response if isinstance(response, Mapping) else None)
        if isinstance(source, Mapping)
    ]
    for source in sources:
        status = str(source.get("status") or "").strip().lower()
        details = source.get("incomplete_details")
        reason = details.get("reason") if isinstance(details, Mapping) else None
        if status == "incomplete":
            return str(reason or "provider_reported_incomplete").strip().lower()

    status = str(getattr(response, "status", "") or "").strip().lower()
    details = getattr(response, "incomplete_details", None)
    reason = details.get("reason") if isinstance(details, Mapping) else getattr(details, "reason", None)
    if status == "incomplete":
        return str(reason or "provider_reported_incomplete").strip().lower()
    return None


def _response_text(content: Any) -> str:
    """Normalize chat and Responses API content blocks to plain text."""
    if not isinstance(content, list):
        return str(content)
    text_blocks: list[str] = []
    for item in content:
        if isinstance(item, str):
            text_blocks.append(item)
            continue
        if not isinstance(item, Mapping):
            continue
        block_type = str(item.get("type") or "").strip().lower()
        if block_type and block_type not in {"text", "output_text"}:
            continue
        text = item.get("text")
        if isinstance(text, str):
            text_blocks.append(text)
        elif isinstance(text, Mapping) and isinstance(text.get("value"), str):
            text_blocks.append(text["value"])
    return "\n".join(text_blocks)


def _reasoning_token_evidence(usage: Mapping[str, Any]) -> dict[str, Any] | None:
    """Return explicit provider-reported reasoning tokens, when available."""
    candidates = (
        ("reasoning_tokens",),
        ("reasoning",),
        ("output_token_details", "reasoning"),
        ("output_token_details", "reasoning_tokens"),
        ("output_tokens_details", "reasoning_tokens"),
        ("completion_tokens_details", "reasoning_tokens"),
    )
    for path in candidates:
        value: Any = usage
        for key in path:
            if not isinstance(value, Mapping) or key not in value:
                break
            value = value[key]
        else:
            if isinstance(value, bool):
                continue
            try:
                tokens = int(value)
            except (TypeError, ValueError):
                continue
            if tokens >= 0:
                return {
                    "tokens": tokens,
                    "source": "provider_usage." + ".".join(path),
                }
    return None


def model_fingerprint(config: Mapping[str, Any]) -> str:
    """Return a non-reversible fingerprint without exposing model credentials."""
    safe: dict[str, Any] = {}
    for key, value in config.items():
        if _secret_key(str(key)):
            digest = hashlib.sha256(str(value).encode("utf-8")).hexdigest()[:12]
            safe[str(key)] = f"secret:{digest}"
        elif isinstance(value, Mapping):
            safe[str(key)] = model_fingerprint(value)
        else:
            safe[str(key)] = value
    return "sha256:" + hashlib.sha256(_canonical(safe).encode("utf-8")).hexdigest()


def provider_request_summary(rows: list[dict[str, Any]]) -> dict[str, Any]:
    """Keep known dispatch counts separate from unobservable SDK retries."""
    dispatched = [row for row in rows if not row.get("cache_hit")]
    unknown = sum(row.get("provider_requests") is None for row in dispatched)
    known = sum(int(row.get("provider_requests") or 0) for row in dispatched)
    return {
        "provider_dispatches": sum(int(row.get("provider_dispatches", row.get("attempts", 1)))
                                   for row in dispatched),
        "provider_requests": None if unknown else known,
        "known_provider_requests": known,
        "provider_request_count_unknown_calls": unknown,
    }


@dataclass(frozen=True, slots=True)
class RoleSettings:
    """Resolved overrides for one runtime role."""

    model_profile: str | None = None
    model_name: str | None = None
    temperature: float | None = None
    max_tokens: int | None = None
    reasoning_effort: str | None = None
    structured_output: str = "auto"
    total_deadline_s: float | None = None
    max_tokens_default: bool = False


@dataclass(frozen=True, slots=True)
class ModelCallSpec:
    """Immutable resolved plan for one logical model call (adapter, no dispatch change).

    ``configured_max_retries`` and ``effective_max_retries`` retain explicit SDK
    retry settings; the default is zero. ``retry_owner`` is ``"sdk"`` only when
    retries are configured; otherwise runtime rate-limit retries own dispatch.
    ``total_deadline_s`` is
    recorded but NOT enforced until telemetry proves attempt accounting.
    """

    role: str
    provider: str
    model: str
    model_profile: str
    system_message: str
    user_message: str
    schema: dict[str, Any]
    schema_version: str
    max_tokens: int
    temperature: Any
    reasoning_effort: Any
    structured_output: str
    structured_output_method: str
    endpoint: str | None
    timeout_s: float | int | None
    configured_max_retries: int
    effective_max_retries: int
    retry_owner: str
    rate_limit_retries: int
    rate_limit_retry_budget_s: float
    total_deadline_s: float | None
    coordinate_id: str
    call_id: str
    prompt_hash: str
    cache_key: str
    model_fingerprint: str

    def serialized_request(self) -> dict[str, Any]:
        """Return the redacted, JSON-safe request view shared with result parity."""
        return {
            "role": self.role,
            "provider": self.provider,
            "model": self.model,
            "model_profile": self.model_profile,
            "coordinate_id": self.coordinate_id,
            "call_id": self.call_id,
            "schema_version": self.schema_version,
            "max_tokens": self.max_tokens,
            "temperature": self.temperature,
            "reasoning_effort": self.reasoning_effort,
            "structured_output": self.structured_output,
            "structured_output_method": self.structured_output_method,
            "endpoint": self.endpoint,
            "timeout_s": self.timeout_s,
            "configured_max_retries": self.configured_max_retries,
            "effective_max_retries": self.effective_max_retries,
            "retry_owner": self.retry_owner,
            "rate_limit_retries": self.rate_limit_retries,
            "rate_limit_retry_budget_s": self.rate_limit_retry_budget_s,
            "total_deadline_s": self.total_deadline_s,
            "prompt_hash": self.prompt_hash,
            "cache_key": self.cache_key,
            "model_fingerprint": self.model_fingerprint,
        }


@dataclass(frozen=True, slots=True)
class AttemptMetadata:
    """One recorded application-level dispatch, including retries and fallbacks."""

    attempt_id: str
    status: str
    elapsed_ms: int
    provider_request_id: str | None = None
    provider_usage: dict[str, Any] | None = None
    failure_class: str | None = None
    may_have_been_billed: bool = False


@dataclass(frozen=True, slots=True)
class ModelCallResult:
    """Immutable parity view: serialized request + outcome + attempt metadata."""

    spec: ModelCallSpec
    ok: bool
    text: str
    parsed: dict[str, Any] | None
    performance: dict[str, Any]
    attempts: tuple[AttemptMetadata, ...]

    def serialized(self) -> dict[str, Any]:
        return {
            "request": self.spec.serialized_request(),
            "ok": self.ok,
            "text": self.text,
            "parsed": dict(self.parsed) if self.parsed is not None else None,
            "performance": dict(self.performance),
            "attempts": [dict(
                attempt_id=a.attempt_id, status=a.status, elapsed_ms=a.elapsed_ms,
                provider_request_id=a.provider_request_id,
                provider_usage=dict(a.provider_usage or {}),
                failure_class=a.failure_class,
                may_have_been_billed=a.may_have_been_billed,
            ) for a in self.attempts],
        }

def build_model_call_spec(
    *,
    context: "CoordinateCallContext",
    role: str,
    system_message: str,
    user_message: str,
    schema: Mapping[str, Any],
    schema_version: str,
    max_tokens: int,
    call_id: str,
) -> "ModelCallSpec":
    """Resolve one immutable call plan with the same inputs as ``invoke``."""
    provider, config, settings = context.role_config(role, max_tokens=max_tokens)
    retry_policy = RateLimitPolicy.from_config(config)
    fingerprint = model_fingerprint({"provider": provider, **dict(config)})
    try:
        structured_method = provider_capabilities(provider).structured_output_method
    except ValueError:
        structured_method = "function_calling" if provider == "openai_compatible" else "json_schema"
    configured_retries = _numeric_setting(config.get("max_retries"), default=0) or 0
    prompt_hash = "sha256:" + hashlib.sha256(
        _canonical({"system": system_message, "user": user_message}).encode("utf-8")
    ).hexdigest()
    cache_key = _response_cache_key(
        coordinate_id=context.coordinate_id, role=role, fingerprint=fingerprint,
        schema=schema, schema_version=schema_version, system_message=system_message,
        user_message=user_message, max_tokens=max_tokens, config=config,
        structured_output=settings.structured_output,
    )
    return ModelCallSpec(
        role=role,
        provider=provider,
        model=str(config.get("model_name") or config.get("model") or "unknown"),
        model_profile=str(settings.model_profile or context.default_provider or provider),
        system_message=system_message,
        user_message=user_message,
        schema=dict(schema),
        schema_version=schema_version,
        max_tokens=int(config.get("max_tokens") or max_tokens),
        temperature=config.get("temperature", 0),
        reasoning_effort=config.get("reasoning_effort"),
        structured_output=settings.structured_output,
        structured_output_method=structured_method,
        endpoint=sanitize_endpoint(config.get("base_url") or config.get("endpoint")),
        timeout_s=_numeric_setting(config.get("timeout", config.get("request_timeout"))),
        configured_max_retries=int(configured_retries),
        effective_max_retries=int(configured_retries),
        retry_owner="sdk" if configured_retries else "runtime" if retry_policy.retries else "none",
        rate_limit_retries=retry_policy.retries,
        rate_limit_retry_budget_s=retry_policy.budget_s,
        total_deadline_s=settings.total_deadline_s,
        coordinate_id=context.coordinate_id,
        call_id=call_id,
        prompt_hash=prompt_hash,
        cache_key=cache_key,
        model_fingerprint=fingerprint,
    )


def build_model_call_result(
    *,
    spec: "ModelCallSpec",
    ok: bool,
    text: str,
    parsed: dict[str, Any] | None,
    performance: Mapping[str, Any],
    attempts: tuple["AttemptMetadata", ...] | None = None,
) -> "ModelCallResult":
    """Wrap a call outcome, retaining physical dispatch metadata when available."""
    perf = dict(performance)
    if attempts is None and isinstance(perf.get("attempt_records"), list):
        attempts = tuple(AttemptMetadata(
            attempt_id=row["attempt_id"],
            status=row["status"],
            elapsed_ms=int(row.get("elapsed_ms") or 0),
            provider_request_id=(row.get("diagnostic") or {}).get("request_id"),
            provider_usage=row.get("provider_usage"),
            failure_class=(row.get("diagnostic") or {}).get("failure_class"),
            may_have_been_billed=row["status"] == "responded",
        ) for row in perf["attempt_records"])
    if attempts is None:
        parse_status = str(perf.get("parse_status") or ("ok" if ok else "provider_error"))
        failure = perf.get("failure")
        failure_class = perf.get("failure_class")
        if failure_class is None and isinstance(failure, Mapping):
            failure_class = failure.get("failure_class")
        usage = perf.get("provider_usage")
        attempts = (AttemptMetadata(
            attempt_id=f"{spec.call_id}:attempt-1",
            status="ok" if ok else parse_status,
            elapsed_ms=int(perf.get("elapsed_ms") or perf.get("call_duration_ms") or 0),
            provider_request_id=perf.get("request_id"),
            provider_usage=dict(usage) if isinstance(usage, Mapping) else None,
            failure_class=failure_class,
            may_have_been_billed=bool(text) or parse_status in {"ok", "invalid", "incomplete"},
        ),)
    return ModelCallResult(
        spec=spec,
        ok=bool(ok),
        text=text,
        parsed=dict(parsed) if parsed is not None else None,
        performance=perf,
        attempts=attempts,
    )


@dataclass(slots=True)
class LLMCallResult:
    """Validated model result plus non-sensitive performance metadata."""

    text: str
    parsed: dict[str, Any]
    performance: dict[str, Any]


class LLMOutputError(ValueError):
    """A completed provider response that failed JSON/schema validation."""

    def __init__(self, message: str, *, text: str = "", performance: Mapping[str, Any] | None = None) -> None:
        super().__init__(message)
        self.text = text
        self.performance = dict(performance or {})
        provider_failure = self.performance.get("failure")
        self.provider_failure = dict(provider_failure) if isinstance(provider_failure, Mapping) else None


def _numeric_setting(value: Any, *, default: float | int | None = None) -> float | int | None:
    """Normalize provider timeout/retry settings without leaking SDK objects."""
    if value is None or value == "":
        return default
    try:
        number = float(value)
    except (TypeError, ValueError):
        return default
    if number.is_integer():
        return int(number)
    return number


def build_failure_envelope(
    record: Mapping[str, Any],
    *,
    run_id: str | None = None,
) -> dict[str, Any]:
    """Build the canonical redacted provider failure object from one record."""
    status_code = record.get("http_status")
    if status_code is None:
        status_code = record.get("status_code")
    cause_type = record.get("cause_type")
    error_type = record.get("error_type")
    parse_status = record.get("parse_status")
    raw_message = record.get("error_message")
    if raw_message is None:
        raw_message = record.get("message")
    if raw_message is None and error_type:
        raw_message = str(error_type)
    message = redact_diagnostic_text(raw_message, limit=800)
    failure_class = str(record.get("failure_class") or "").strip()
    if not failure_class:
        failure_class = classify_failure(
            parse_status=str(parse_status or ""),
            status_code=status_code,
            error_type=str(error_type or ""),
            cause_type=str(cause_type or ""),
            message=message,
        )
    failure: dict[str, Any] = {
        "failure_class": failure_class,
        "provider": redact_diagnostic_text(record.get("provider") or "unknown", limit=120),
        "model": redact_diagnostic_text(record.get("model") or "unknown", limit=200),
        "model_profile": redact_diagnostic_text(
            record.get("model_profile") or record.get("provider") or "unknown",
            limit=120,
        ),
        "role": redact_diagnostic_text(record.get("role") or "unknown", limit=120),
        "coordinate_id": redact_diagnostic_text(record.get("coordinate_id") or "unknown", limit=240),
        "call_id": redact_diagnostic_text(record.get("call_id") or "unknown", limit=300),
        "endpoint": sanitize_endpoint(record.get("endpoint")),
        "timeout_s": record.get("timeout_s"),
        "attempts": record.get("attempts") if record.get("attempts") is not None else 1,
        "max_retries": record.get("max_retries") if record.get("max_retries") is not None else 0,
        "elapsed_ms": record.get("elapsed_ms")
        if record.get("elapsed_ms") is not None
        else record.get("call_duration_ms", 0),
        "error_type": error_type,
        "cause_type": cause_type,
        "http_status": status_code,
        "status_code": status_code,
        "request_id": record.get("request_id"),
        "parse_status": parse_status,
        "message": message or "provider call failed without an error message",
        "remediation": redact_diagnostic_text(
            record.get("remediation") or "Check the provider profile, endpoint, and credential, then retry.",
            limit=800,
        ),
    }
    if run_id is not None:
        failure["run_id"] = redact_diagnostic_text(run_id, limit=240)
    return failure


@dataclass(slots=True)
class CoordinateCallContext:
    """Cache and telemetry isolated to one experiment matrix coordinate."""

    runtime: "LLMRuntime"
    coordinate_id: str
    default_provider: str
    default_model_config: dict[str, Any]
    model_profiles: dict[str, dict[str, Any]]
    role_settings: dict[str, RoleSettings]
    cache_enabled: bool
    activity_callback: Callable[[str, dict[str, Any]], None] | None = None
    cache: dict[str, tuple[str, dict[str, Any]]] = field(default_factory=dict)
    records: list[dict[str, Any]] = field(default_factory=list)
    _lock: Lock = field(default_factory=Lock, repr=False)
    _call_sequence: int = field(default=0, init=False, repr=False)
    _cache_locks: dict[str, Lock] = field(default_factory=dict, init=False, repr=False)

    @contextmanager
    def response_cache_lease(self, cache_key: str) -> Iterator[None]:
        """Coordinate identical requests only within this context, before LLM slots."""
        if not self.cache_enabled:
            yield
            return
        with self._lock:
            lock = self._cache_locks.setdefault(cache_key, Lock())
        with lock:
            yield

    def role_config(self, role: str, *, max_tokens: int | None) -> tuple[str, dict[str, Any], RoleSettings]:
        settings = self.role_settings.get(role, RoleSettings())
        profile = settings.model_profile or self.default_provider
        if settings.model_profile and profile not in self.model_profiles:
            raise ValueError(f"Unknown model profile: {profile}")
        base = dict(self.model_profiles.get(profile) or self.default_model_config)
        provider = str(base.pop("provider", profile or self.default_provider)).strip().lower()
        extra = base.pop("extra", {})
        if isinstance(extra, Mapping):
            base.update(extra)
        base.setdefault("rate_limit_retries", self.runtime.rate_limit_policy.retries)
        base.setdefault("rate_limit_retry_budget_s", self.runtime.rate_limit_policy.budget_s)
        if settings.model_name:
            base["model_name"] = settings.model_name
        if settings.temperature is not None:
            base["temperature"] = settings.temperature
        if settings.reasoning_effort is not None:
            base["reasoning_effort"] = settings.reasoning_effort
        if settings.max_tokens is not None and not settings.max_tokens_default:
            resolved_tokens = settings.max_tokens
        else:
            resolved_tokens = base.get("max_tokens") or base.get("max_output_tokens")
            if resolved_tokens is None:
                resolved_tokens = 8192 if base.get("reasoning_effort") else max_tokens
        if resolved_tokens is not None:
            base["max_tokens"] = int(resolved_tokens)
        from evaluation.telemetry import provider_budget_active
        if provider_budget_active():
            base['max_retries'] = 0
        return provider, base, settings

    def append_record(self, record: dict[str, Any]) -> None:
        with self._lock:
            self.records.append(record)

    def next_call_id(self, role: str) -> str:
        """Return a coordinate-local identifier for one logical model call."""
        with self._lock:
            self._call_sequence += 1
            return f"{self.coordinate_id}:{role}:{self._call_sequence}"

    def restore_receipts(self, receipts: list[dict[str, Any]]) -> None:
        """Restore completed provider work without dispatching or emitting calls."""
        seen = set()
        sequence = 0
        for row in receipts:
            call_id = row.get("call_id")
            if (row.get("coordinate_id") != self.coordinate_id or not isinstance(call_id, str)
                    or call_id in seen or not call_id.startswith(f"{self.coordinate_id}:")):
                raise ValueError("Saved provider receipt has incompatible or duplicate identity")
            seen.add(call_id)
            sequence = max(sequence, int(call_id.rsplit(":", 1)[-1]))
        with self._lock:
            if self.records:
                raise ValueError("Provider receipts must be restored before new calls")
            self.records.extend(deepcopy(receipts))
            self._call_sequence = sequence

    def emit_activity(
        self,
        event_type: str,
        *,
        call_id: str,
        record: Mapping[str, Any],
    ) -> None:
        """Forward safe runtime lifecycle data without replayable prompt text."""
        callback = self.activity_callback
        if callback is None:
            return
        data = {
            "source": "llm_runtime",
            "provider": record.get("provider"),
            "model": record.get("model"),
            "model_profile": record.get("model_profile"),
            "role": record.get("role"),
            "coordinate_id": record.get("coordinate_id"),
            "call_id": call_id,
            "endpoint": record.get("endpoint"),
            "timeout_s": record.get("timeout_s"),
            "attempts": record.get("attempts"),
            "provider_dispatches": record.get("provider_dispatches"),
            "provider_requests": record.get("provider_requests"),
            "max_retries": record.get("max_retries"),
            "retry_owner": record.get("retry_owner"),
            "rate_limit_retries": record.get("rate_limit_retries"),
            "rate_limit_retry_budget_s": record.get("rate_limit_retry_budget_s"),
            "retry_delay_s": record.get("retry_delay_s"),
            "retry_reason": record.get("retry_reason"),
            "prompt_hash": record.get("prompt_hash"),
            "model_fingerprint": record.get("model_fingerprint"),
            "cache_hit": bool(record.get("cache_hit")),
            "queue_wait_ms": int(record.get("queue_wait_ms", 0) or 0),
            "call_duration_ms": int(record.get("call_duration_ms", 0) or 0),
            "elapsed_ms": int(record.get("elapsed_ms", 0) or 0),
            "structured_output_mode": record.get("structured_output_mode"),
            "parse_status": record.get("parse_status"),
            "reasoning_effort_requested": record.get("reasoning_effort_requested"),
        }
        if event_type == "llm.completed":
            data["provider_usage"] = dict(record.get("provider_usage") or {})
            data["provider_usage_raw"] = dict(record.get("provider_usage_raw") or {})
            if record.get("reasoning_token_evidence") is not None:
                data["reasoning_token_evidence"] = dict(record["reasoning_token_evidence"])
            if record.get("structured_output_fallback") is not None:
                data["structured_output_fallback"] = dict(record["structured_output_fallback"])
        elif event_type == "llm.failed":
            data["error_type"] = record.get("error_type")
            if record.get("provider_usage"):
                data["provider_usage"] = dict(record["provider_usage"])
            if record.get("provider_usage_raw"):
                data["provider_usage_raw"] = dict(record["provider_usage_raw"])
            if record.get("reasoning_token_evidence") is not None:
                data["reasoning_token_evidence"] = dict(record["reasoning_token_evidence"])
            if record.get("structured_output_fallback") is not None:
                data["structured_output_fallback"] = dict(record["structured_output_fallback"])
            for key in (
                "status_code",
                "http_status",
                "request_id",
                "cause_type",
                "error_message",
                "incomplete_reason",
                "remediation",
                "failure_class",
                "failure",
            ):
                if record.get(key) is not None:
                    data[key] = record[key]
        try:
            callback(event_type, data)
        except Exception:
            # Telemetry must not turn a completed provider response into a
            # runtime failure.  The performance record remains authoritative.
            return

    def performance_summary(self) -> dict[str, Any]:
        with self._lock:
            rows = [dict(row) for row in self.records]
        calls = len(rows)
        invalid = sum(
            str(row.get("parse_status")) in {"invalid", "incomplete"}
            for row in rows
        )
        by_role: dict[str, dict[str, Any]] = {}
        for row in rows:
            role = str(row.get("role", "unknown"))
            payload = by_role.setdefault(role, {"calls": 0, "cache_hits": 0, "duration_ms": 0})
            payload["calls"] += 1
            payload["cache_hits"] += int(bool(row.get("cache_hit")))
            payload["duration_ms"] += int(row.get("call_duration_ms", 0) or 0)
        for role, payload in by_role.items():
            payload.update(cache_performance_summary([row for row in rows if row.get("role", "unknown") == role]))
        return {
            "calls": calls,
            **provider_request_summary(rows),
            **cache_performance_summary(rows),
            "invalid_outputs": invalid,
            "invalid_output_rate": round(invalid / calls, 4) if calls else 0.0,
            "peak_llm_concurrency": self.runtime.peak_llm_concurrency,
            "peak_dvwa_node_concurrency": self.runtime.peak_http_concurrency,
            "by_role": by_role,
        }


_CURRENT_CONTEXT: ContextVar[CoordinateCallContext | None] = ContextVar(
    "tesis_llm_coordinate_context", default=None
)


def current_call_context() -> CoordinateCallContext | None:
    return _CURRENT_CONTEXT.get()


class _ClientPool:
    def __init__(self, maximum: int, factory: Callable[[], Any]) -> None:
        self.maximum = maximum
        self.factory = factory
        self.idle: list[Any] = []
        self.clients: list[Any] = []
        self.condition = Condition()

    @contextmanager
    def lease(self) -> Iterator[Any]:
        with self.condition:
            while not self.idle and len(self.clients) >= self.maximum:
                self.condition.wait()
            if self.idle:
                client = self.idle.pop()
            else:
                client = self.factory()
                self.clients.append(client)
        try:
            yield client
        finally:
            with self.condition:
                self.idle.append(client)
                self.condition.notify()


class LLMRuntime:
    """Matrix-scoped client pool and synchronization service."""

    def __init__(self, *, max_concurrency: int = 1,
                 rate_limit_config: Mapping[str, Any] | None = None) -> None:
        if not 1 <= int(max_concurrency) <= 4:
            raise ValueError("llm max concurrency must be between 1 and 4")
        self.max_concurrency = int(max_concurrency)
        self.rate_limit_policy = RateLimitPolicy.from_config(rate_limit_config or {})
        self._llm_slots = BoundedSemaphore(self.max_concurrency)
        self._http_slots = BoundedSemaphore(1)
        self._pool_lock = Lock()
        self._pools: dict[tuple[str, str], _ClientPool] = {}
        self._capabilities: dict[tuple[str, str], bool] = {}
        self._counter_lock = Lock()
        self._active_llm = 0
        self._active_http = 0
        self.peak_llm_concurrency = 0
        self.peak_http_concurrency = 0

    @contextmanager
    def coordinate(
        self,
        *,
        coordinate_id: str,
        default_provider: str,
        default_model_config: Mapping[str, Any] | None = None,
        model_profiles: Mapping[str, Mapping[str, Any]] | None = None,
        role_settings: Mapping[str, RoleSettings | Mapping[str, Any]] | None = None,
        cache_enabled: bool = False,
        activity_callback: Callable[[str, dict[str, Any]], None] | None = None,
    ) -> Iterator[CoordinateCallContext]:
        resolved_roles = {
            role: value if isinstance(value, RoleSettings) else RoleSettings(**dict(value))
            for role, value in (role_settings or {}).items()
        }
        context = CoordinateCallContext(
            runtime=self,
            coordinate_id=coordinate_id,
            default_provider=default_provider,
            default_model_config=dict(default_model_config or {}),
            model_profiles={key: dict(value) for key, value in (model_profiles or {}).items()},
            role_settings=resolved_roles,
            cache_enabled=bool(cache_enabled),
            activity_callback=activity_callback,
        )
        token = _CURRENT_CONTEXT.set(context)
        try:
            yield context
        finally:
            _CURRENT_CONTEXT.reset(token)

    @contextmanager
    def http_lease(self) -> Iterator[None]:
        self._http_slots.acquire()
        with self._counter_lock:
            self._active_http += 1
            self.peak_http_concurrency = max(self.peak_http_concurrency, self._active_http)
        try:
            yield
        finally:
            with self._counter_lock:
                self._active_http -= 1
            self._http_slots.release()

    def _pool(self, role: str, provider: str, config: Mapping[str, Any]) -> tuple[_ClientPool, str]:
        fingerprint = model_fingerprint({"provider": provider, **dict(config)})
        key = (role, fingerprint)
        with self._pool_lock:
            pool = self._pools.get(key)
            if pool is None:
                pool = _ClientPool(
                    self.max_concurrency,
                    lambda: get_llm(provider, **dict(config)),
                )
                self._pools[key] = pool
        return pool, fingerprint

    @staticmethod
    def _raw_usage(response: Any) -> dict[str, Any]:
        """Retain native counters that normalized SDK usage can omit."""
        metadata = getattr(response, "response_metadata", None)
        if isinstance(metadata, Mapping):
            usage = metadata.get("token_usage") or metadata.get("usage")
            if isinstance(usage, Mapping):
                return dict(usage)
        if isinstance(response, Mapping) and isinstance(response.get("usage"), Mapping):
            return dict(response["usage"])
        return {}

    @staticmethod
    def _usage(response: Any) -> dict[str, Any]:
        usage = getattr(response, "usage_metadata", None)
        if isinstance(usage, Mapping):
            return dict(usage)
        metadata = getattr(response, "response_metadata", None)
        if isinstance(metadata, Mapping):
            token_usage = metadata.get("token_usage") or metadata.get("usage")
            if isinstance(token_usage, Mapping):
                return dict(token_usage)
        return {}

    @staticmethod
    def _structured_output_unsupported(exc: BaseException) -> bool:
        status_code = getattr(exc, "status_code", None)
        if status_code is None:
            status_code = getattr(getattr(exc, "response", None), "status_code", None)
        try:
            normalized_status = int(status_code) if status_code is not None else None
        except (TypeError, ValueError):
            normalized_status = None
        if normalized_status is not None and normalized_status not in {400, 404, 422}:
            return False
        text = str(exc).lower()
        if any(marker in text for marker in (
            "api key", "authentication", "unauthorized", "forbidden", "rate limit",
            "timeout", "connection", "dns", "name resolution",
        )):
            return False
        return any(marker in text for marker in (
            "response_format", "json_schema", "structured output", "structured_output",
            "tool_choice", "function_calling",
        )) and any(marker in text for marker in (
            "unsupported", "not support", "unknown", "invalid", "not available"
        ))

    def preflight_structured_output(
        self,
        *,
        context: CoordinateCallContext,
        role: str,
        schema: Mapping[str, Any],
        max_tokens: int,
    ) -> bool:
        """Validate local client support without making a provider request."""
        provider, config, settings = context.role_config(role, max_tokens=max_tokens)
        pool, fingerprint = self._pool(role, provider, config)
        key = (role, fingerprint)
        if settings.structured_output not in {"auto", "native"}:
            self._capabilities[key] = False
            return False
        with pool.lease() as client:
            factory = getattr(client, "with_structured_output", None)
            if not callable(factory):
                self._capabilities[key] = False
                return False
            try:
                method = provider_capabilities(provider).structured_output_method
            except ValueError:
                method = "function_calling" if provider == "openai_compatible" else "json_schema"
            try:
                factory(
                    dict(schema),
                    method=method,
                    # OpenAI-compatible gateways often spend substantially
                    # more reasoning tokens when strict tool schemas are
                    # enabled.  The runtime validator remains authoritative.
                    strict=False if method == "function_calling" else True,
                    include_raw=True,
                )
            except (AttributeError, NotImplementedError, TypeError, ValueError):
                if settings.structured_output == "native":
                    raise
                self._capabilities[key] = False
                return False
        self._capabilities[key] = True
        return True

    def invoke(
        self,
        *,
        context: CoordinateCallContext,
        role: str,
        system_message: str,
        user_message: str,
        schema: dict[str, Any],
        schema_version: str,
        validator: Callable[[dict[str, Any]], dict[str, Any]],
        max_tokens: int,
        evidence_context: dict[str, Any] | None = None,
    ) -> LLMCallResult:
        """Deduplicate same-context requests without sharing answers across coordinates."""
        provider, config, settings = context.role_config(role, max_tokens=max_tokens)
        fingerprint = model_fingerprint({"provider": provider, **dict(config)})
        cache_key = _response_cache_key(
            coordinate_id=context.coordinate_id, role=role, fingerprint=fingerprint,
            schema=schema, schema_version=schema_version, system_message=system_message,
            user_message=user_message, max_tokens=max_tokens, config=config,
            structured_output=settings.structured_output,
        )
        with context.response_cache_lease(cache_key):
            return self._invoke(
                context=context, role=role, system_message=system_message,
                user_message=user_message, schema=schema, schema_version=schema_version,
                validator=validator, max_tokens=max_tokens, evidence_context=evidence_context,
            )

    def _invoke(
        self,
        *,
        context: CoordinateCallContext,
        role: str,
        system_message: str,
        user_message: str,
        schema: dict[str, Any],
        schema_version: str,
        validator: Callable[[dict[str, Any]], dict[str, Any]],
        max_tokens: int,
        evidence_context: dict[str, Any] | None = None,
    ) -> LLMCallResult:
        from datetime import datetime, timezone
        from evaluation.scoring_evidence import evidence_hash
        from tesis.runtime_events import redact_secrets
        evidence_context = dict(evidence_context or {})
        safe_input = redact_secrets(evidence_context.get('input', {}))
        from evaluation.telemetry import provider_budget_active, enforce_provider_budget, TaskProviderBudgetExceeded
        provider, config, settings = context.role_config(role, max_tokens=max_tokens)
        retry_policy = RateLimitPolicy.from_config(config)
        pool, fingerprint = self._pool(role, provider, config)
        model = str(config.get("model_name") or config.get("model") or "unknown")
        model_profile = str(settings.model_profile or context.default_provider or provider)
        endpoint = sanitize_endpoint(config.get("base_url") or config.get("endpoint"))
        timeout_s = _numeric_setting(
            config.get("timeout", config.get("request_timeout")),
        )
        max_retries = _numeric_setting(config.get("max_retries"), default=0)
        reasoning_effort = config.get("reasoning_effort")
        call_id = context.next_call_id(role)
        prompt_hash = "sha256:" + hashlib.sha256(
            _canonical({"system": system_message, "user": user_message}).encode("utf-8")
        ).hexdigest()
        cache_key = _response_cache_key(
            coordinate_id=context.coordinate_id, role=role, fingerprint=fingerprint,
            schema=schema, schema_version=schema_version, system_message=system_message,
            user_message=user_message, max_tokens=max_tokens, config=config,
            structured_output=settings.structured_output,
        )
        base_record = {
            'method': evidence_context.get('method'), 'visit_id': evidence_context.get('visit_id'),
            'schema_version': schema_version, 'started_at': datetime.now(timezone.utc).isoformat(),
            'input': safe_input, 'input_sha256': evidence_hash(safe_input),
            'validation_status': 'pending', 'attempt': evidence_context.get('attempt', 1),
            "prompt_hash": prompt_hash,
            "role": role,
            "provider": provider,
            "model": model,
            "model_profile": model_profile,
            "call_id": call_id,
            "coordinate_id": context.coordinate_id,
            "endpoint": endpoint,
            "timeout_s": timeout_s,
            "attempts": 0,
            "attempt_records": [],
            "provider_dispatches": 0,
            "provider_requests": 0,
            "max_retries": max_retries,
            "rate_limit_retries": retry_policy.retries,
            "rate_limit_retry_budget_s": retry_policy.budget_s,
            "retry_owner": "sdk" if max_retries else "runtime" if retry_policy.retries else "none",
            "model_fingerprint": fingerprint,
            "cache_hit": False,
            "queue_wait_ms": 0,
            "call_duration_ms": 0,
            "elapsed_ms": 0,
            "structured_output_mode": "json_prompt",
            "parse_status": "pending",
            "failure_class": None,
            "error_type": None,
            "cause_type": None,
            "status_code": None,
            "http_status": None,
            "request_id": None,
            "error_message": None,
            "remediation": None,
            "provider_usage": {},
            "provider_usage_raw": {},
            "reasoning_effort_requested": reasoning_effort,
            "reasoning_token_evidence": None,
            **reasoning_evidence(None),
        }
        try:
            capabilities = provider_capabilities(provider)
        except ValueError:
            capabilities = None
        if capabilities and capabilities.unsupported_request_fields:
            base_record["provider_request_constraints"] = {
                "unsupported_fields": list(capabilities.unsupported_request_fields),
            }
            if endpoint is None:
                base_record["endpoint"] = capabilities.default_endpoint
        cached = context.cache.get(cache_key) if context.cache_enabled else None
        if cached is not None:
            try:
                parsed = validator(deepcopy(cached[1]))
                if not isinstance(parsed, dict):
                    raise ValueError("cached output must validate to an object")
            except (KeyError, TypeError, ValueError):
                del context.cache[cache_key]
                cached = None
        if cached is not None:
            text = cached[0]
            safe_output = redact_secrets(parsed)
            record = {**base_record, "cache_hit": True, "parse_status": "ok", 'validation_status': 'valid',
                'output': safe_output, 'output_sha256': evidence_hash(safe_output)}
            if role == 'orchestrator':
                record['method'] = parsed.get('next_agent') if parsed.get('next_agent') != 'scorer' else evidence_context.get('method')
                if evidence_context.get('visit_ordinal') and parsed.get('next_agent') != 'scorer':
                    record['visit_id'] = f"{record['method']}:visit:{evidence_context['visit_ordinal']}"
            context.emit_activity("llm.started", call_id=call_id, record=record)
            context.append_record(record)
            context.emit_activity("llm.completed", call_id=call_id, record=record)
            return LLMCallResult(text=text, parsed=deepcopy(parsed), performance=record)

        queued_at = perf_counter()
        self._llm_slots.acquire()
        acquired_at = perf_counter()
        with self._counter_lock:
            self._active_llm += 1
            self.peak_llm_concurrency = max(self.peak_llm_concurrency, self._active_llm)
        context.emit_activity(
            "llm.started",
            call_id=call_id,
            record={
                **base_record,
                "queue_wait_ms": int((acquired_at - queued_at) * 1000),
                "structured_output_mode": "pending",
            },
        )
        response: Any = None
        text = ""
        mode = "json_prompt"
        output_incomplete = False
        incomplete_reason: str | None = None
        structured_output_fallback: dict[str, Any] | None = None
        attempt_records: list[dict[str, Any]] = []

        def dispatch_once(client: Any, dispatch_mode: str) -> Any:
            enforce_provider_budget(context, attempt_records)
            attempt = {"attempt_id": f"{call_id}:attempt-{len(attempt_records) + 1}",
                       "structured_output_mode": dispatch_mode, "status": "started",
                       "started_at": datetime.now(timezone.utc).isoformat()}
            attempt_records.append(attempt)
            started = perf_counter()
            try:
                result = client.invoke([
                    SystemMessage(content=system_message), HumanMessage(content=user_message),
                ])
                raw = result.get("raw") if isinstance(result, Mapping) else result
                attempt.update(status="responded", provider_usage=self._usage(raw),
                               provider_usage_raw=redact_secrets(self._raw_usage(raw), known_secrets=config.get("api_key")),
                               **redact_secrets(reasoning_evidence(raw), known_secrets=config.get("api_key")))
                return result
            except Exception as exc:
                diagnostic = provider_error_details(exc, provider=provider, model=model,
                    role=role, coordinate_id=context.coordinate_id)
                attempt.update(status="provider_error", diagnostic=diagnostic)
                raise
            finally:
                attempt["elapsed_ms"] = int((perf_counter() - started) * 1000)
                attempt["ended_at"] = datetime.now(timezone.utc).isoformat()

        rate_limit_retry_count = 0

        def dispatch(client: Any, dispatch_mode: str) -> Any:
            nonlocal rate_limit_retry_count
            while True:
                try:
                    return dispatch_once(client, dispatch_mode)
                except Exception as exc:
                    if isinstance(exc, TaskProviderBudgetExceeded):
                        raise
                    attempt = attempt_records[-1]
                    if provider_budget_active():
                        try:
                            enforce_provider_budget(context, attempt_records)
                        except TaskProviderBudgetExceeded:
                            raise exc
                    delay = retry_policy.delay(
                        exc, status_code=attempt["diagnostic"].get("status_code"),
                        retry_index=rate_limit_retry_count,
                        elapsed_s=perf_counter() - acquired_at,
                    )
                    if delay is None:
                        raise
                    attempt["retry_reason"] = "rate_limit"
                    attempt["retry_delay_s"] = delay
                    rate_limit_retry_count += 1
                    context.emit_activity("llm.retrying", call_id=call_id, record={
                        **base_record, **attempt_fields(),
                        "retry_delay_s": delay, "retry_reason": "rate_limit",
                    })
                    sleep(delay)
                    if perf_counter() - acquired_at >= retry_policy.budget_s:
                        attempt["retry_budget_exhausted"] = True
                        raise

        def attempt_fields() -> dict[str, Any]:
            return {"attempts": len(attempt_records), "attempt_records": list(attempt_records),
                    "provider_dispatches": len(attempt_records),
                    "provider_requests": None if max_retries and attempt_records else len(attempt_records)}

        try:
            capability_key = (role, fingerprint)
            native_allowed = settings.structured_output in {"auto", "native"}
            native_supported = self._capabilities.get(capability_key)
            if native_supported is None:
                native_supported = (
                    self.preflight_structured_output(
                        context=context,
                        role=role,
                        schema=schema,
                        max_tokens=max_tokens,
                    )
                    if native_allowed
                    else False
                )
                self._capabilities[capability_key] = native_supported
            with pool.lease() as client:
                started_at = perf_counter()
                if native_supported:
                    try:
                        structured_method = provider_capabilities(provider).structured_output_method
                    except ValueError:
                        structured_method = "function_calling" if provider == "openai_compatible" else "json_schema"
                    mode = f"native_{structured_method}"
                    try:
                        structured = client.with_structured_output(
                            schema,
                            method=structured_method,
                            strict=False if structured_method == "function_calling" else True,
                            include_raw=True,
                        )
                    except (AttributeError, NotImplementedError, TypeError, ValueError):
                        if settings.structured_output != "auto":
                            raise
                        self._capabilities[capability_key] = False
                        native_supported = False
                        mode = "json_prompt_fallback"
                    if native_supported:
                        try:
                            response = dispatch(structured, mode)
                        except Exception as exc:
                            if (
                                settings.structured_output == "auto"
                                and self._structured_output_unsupported(exc)
                            ):
                                structured_output_fallback = provider_error_details(
                                    exc,
                                    provider=provider,
                                    model=model,
                                    role=role,
                                    coordinate_id=context.coordinate_id,
                                )
                                self._capabilities[capability_key] = False
                                native_supported = False
                                mode = "json_prompt_fallback"
                            else:
                                raise
                    if not native_supported:
                        response = dispatch(client, mode)
                        incomplete_reason = _incomplete_reason(response)
                        output_incomplete = incomplete_reason is not None
                        content = getattr(response, "content", response)
                        text = _response_text(content)
                        if output_incomplete:
                            raise ValueError("provider reported incomplete output")
                        parsed_raw = json.loads(text)
                        if not isinstance(parsed_raw, dict):
                            raise ValueError("structured output must be a JSON object")
                        parsed = validator(parsed_raw)
                        usage_source = response
                    else:
                        raw = response.get("raw") if isinstance(response, Mapping) else None
                        parsed_raw = response.get("parsed") if isinstance(response, Mapping) else response
                        if raw is not None:
                            raw_content = getattr(raw, "content", "")
                            text = _response_text(raw_content) if raw_content is not None else ""
                            incomplete_reason = _incomplete_reason(raw)
                            output_incomplete = incomplete_reason is not None
                            if not isinstance(parsed_raw, Mapping):
                                parsed_raw = _tool_call_arguments(raw)
                            if not text and not isinstance(parsed_raw, Mapping):
                                refusal = getattr(raw, "additional_kwargs", {}).get("refusal")
                                if refusal:
                                    text = str(refusal)
                            if (
                                not isinstance(parsed_raw, Mapping)
                                and settings.structured_output == "auto"
                                and parsed_raw is None
                                and text
                                and not output_incomplete
                            ):
                                # Narrow AUTO-only compat: some gateways return
                                # the object as complete text with empty tool
                                # calls while the wrapper reports parsed=None.
                                # Validate that same text without another call.
                                tool_calls = getattr(raw, "tool_calls", None)
                                invalid_calls = getattr(raw, "invalid_tool_calls", None)
                                extra_kwargs = getattr(raw, "additional_kwargs", None)
                                refusal = extra_kwargs.get("refusal") if isinstance(extra_kwargs, Mapping) else None
                                if not tool_calls and not invalid_calls and not refusal:
                                    try:
                                        text_object = json.loads(text)
                                    except json.JSONDecodeError:
                                        text_object = None
                                    if isinstance(text_object, dict):
                                        parsed_raw = text_object
                                        mode = f"{mode}_text"
                                        structured_output_fallback = {
                                            "fallback": "native_text",
                                            "reason": "native wrapper returned parsed=None with complete JSON text; validated raw text without an extra provider call",
                                        }
                        if output_incomplete:
                            raise ValueError("native structured output was truncated")
                        if not isinstance(parsed_raw, Mapping):
                            message = (
                                "native structured output was truncated"
                                if output_incomplete
                                else "native structured output did not return an object"
                            )
                            raise ValueError(message)
                        text = text or _canonical(dict(parsed_raw))
                        parsed = validator(dict(parsed_raw))
                        usage_source = raw
                else:
                    response = dispatch(client, mode)
                    incomplete_reason = _incomplete_reason(response)
                    output_incomplete = incomplete_reason is not None
                    content = getattr(response, "content", response)
                    text = _response_text(content)
                    if output_incomplete:
                        raise ValueError("provider reported incomplete output")
                    parsed_raw = json.loads(text)
                    if not isinstance(parsed_raw, dict):
                        raise ValueError("structured output must be a JSON object")
                    parsed = validator(parsed_raw)
                    usage_source = response
                duration_ms = int((perf_counter() - started_at) * 1000)
        except TaskProviderBudgetExceeded as exc:
            record = {**base_record, **attempt_fields(), 'parse_status': 'budget_stopped',
                      'validation_status': 'not_attempted', 'budget_stop_reason': exc.reason,
                      'ended_at': datetime.now(timezone.utc).isoformat(),
                      'elapsed_ms': int((perf_counter() - acquired_at) * 1000)}
            if attempt_records and attempt_records[-1]['status'] == 'provider_error':
                diagnostic = attempt_records[-1]['diagnostic']
                record.update(parse_status='provider_error', error_type=diagnostic.get('error_type'),
                              status_code=diagnostic.get('status_code'), error_message=diagnostic.get('message'))
                record['failure'] = build_failure_envelope(record)
            context.append_record(record)
            context.emit_activity('llm.completed', call_id=call_id, record=record)
            raise
        except Exception as exc:
            incomplete = output_incomplete or type(exc).__name__ == "LengthFinishReasonError"
            elapsed_ms = int((perf_counter() - acquired_at) * 1000)
            failure_usage_source = (
                response.get("raw") if isinstance(response, Mapping) else response
            )
            failure_usage = self._usage(failure_usage_source)
            diagnostic = None
            parse_rejected = bool(text) or (response is not None and not incomplete)
            if not text and not incomplete and not parse_rejected:
                diagnostic = provider_error_details(
                    exc,
                    provider=provider,
                    model=model,
                    role=role,
                    coordinate_id=context.coordinate_id,
                    endpoint=endpoint,
                    model_profile=model_profile,
                    timeout_s=timeout_s,
                    attempts=len(attempt_records),
                    max_retries=max_retries,
                    elapsed_ms=elapsed_ms,
                )
            record = {
                **base_record,
                **attempt_fields(),
                "ended_at": datetime.now(timezone.utc).isoformat(),
                'validation_status': 'invalid',
                'output_sha256': evidence_hash(redact_secrets(text)),
                "queue_wait_ms": int((acquired_at - queued_at) * 1000),
                "call_duration_ms": elapsed_ms,
                "elapsed_ms": elapsed_ms,
                "structured_output_mode": mode,
                "parse_status": (
                    "incomplete" if incomplete else "invalid" if parse_rejected else "provider_error"
                ),
                "error_type": type(exc).__name__,
                "provider_usage": failure_usage,
                "provider_usage_raw": redact_secrets(self._raw_usage(failure_usage_source), known_secrets=config.get("api_key")),
                "reasoning_token_evidence": _reasoning_token_evidence(failure_usage),
                **redact_secrets(reasoning_evidence(failure_usage_source), known_secrets=config.get("api_key")),
            }
            if incomplete:
                reason = incomplete_reason or "provider_output_limit"
                record["incomplete_reason"] = reason
                record["error_message"] = redact_diagnostic_text(str(exc)) or (
                    f"Provider returned incomplete output ({reason})."
                )
                record["remediation"] = (
                    "Increase max_tokens/max_output_tokens for this role or reduce the "
                    "requested structured response size, then retry the coordinate."
                )
            elif parse_rejected:
                # A provider answered, but JSON/schema validation rejected the
                # response. Keep this distinct from transport/provider errors;
                # the provider may already have billed the request.
                record["error_message"] = redact_diagnostic_text(str(exc)) or (
                    "Provider response did not satisfy the required JSON schema."
                )
                record["remediation"] = (
                    "Check the response schema and prompt format; the provider answered, "
                    "so fix parsing/schema compatibility before retrying."
                )
            if structured_output_fallback is not None:
                record["structured_output_fallback"] = structured_output_fallback
            if diagnostic is not None:
                record.update({
                    "status_code": diagnostic.get("status_code"),
                    "http_status": diagnostic.get("status_code"),
                    "request_id": diagnostic.get("request_id"),
                    "cause_type": diagnostic.get("cause_type"),
                    "error_message": diagnostic["message"],
                    "remediation": diagnostic["remediation"],
                })
                if "provider_response" in diagnostic:
                    record["provider_response"] = diagnostic["provider_response"]
            record["failure_class"] = classify_failure(
                parse_status=record["parse_status"],
                status_code=record.get("status_code"),
                error_type=record.get("error_type"),
                cause_type=record.get("cause_type"),
                message=record.get("error_message"),
            )
            failure = build_failure_envelope(record)
            record["failure"] = failure
            context.append_record(record)
            context.emit_activity("llm.failed", call_id=call_id, record=record)
            try:
                setattr(exc, "provider_failure", dict(failure))
            except (AttributeError, TypeError):
                pass
            if text or incomplete:
                message = str(exc)
                if incomplete:
                    message = (
                        f"LLM response was incomplete ({record['incomplete_reason']}). "
                        f"{record['remediation']} Cause: {type(exc).__name__}: {exc}"
                    )
                raise LLMOutputError(message, text=text, performance=record) from exc
            if diagnostic is not None:
                enrich_provider_exception(exc, diagnostic)
            raise
        finally:
            with self._counter_lock:
                self._active_llm -= 1
            self._llm_slots.release()

        provider_usage = self._usage(usage_source)
        record = {
            **base_record,
            **attempt_fields(),
            "ended_at": datetime.now(timezone.utc).isoformat(),
            'validation_status': 'valid', 'output': redact_secrets(parsed),
            'output_sha256': evidence_hash(redact_secrets(parsed)),
            "queue_wait_ms": int((acquired_at - queued_at) * 1000),
            "call_duration_ms": duration_ms,
            "elapsed_ms": duration_ms,
            "structured_output_mode": mode,
            "parse_status": "ok",
            "provider_usage": provider_usage,
            "provider_usage_raw": redact_secrets(self._raw_usage(usage_source), known_secrets=config.get("api_key")),
            "reasoning_token_evidence": _reasoning_token_evidence(provider_usage),
            **redact_secrets(reasoning_evidence(usage_source), known_secrets=config.get("api_key")),
        }
        if role == 'orchestrator':
            record['method'] = parsed.get('next_agent') if parsed.get('next_agent') != 'scorer' else evidence_context.get('method')
            if evidence_context.get('visit_ordinal') and parsed.get('next_agent') != 'scorer':
                record['visit_id'] = f"{record['method']}:visit:{evidence_context['visit_ordinal']}"
        if structured_output_fallback is not None:
            record["structured_output_fallback"] = structured_output_fallback
        context.append_record(record)
        if context.cache_enabled:
            context.cache[cache_key] = (text, deepcopy(parsed))
        context.emit_activity("llm.completed", call_id=call_id, record=record)
        return LLMCallResult(text=text, parsed=parsed, performance=record)

    def close(self) -> None:
        """Best-effort cleanup for clients that expose a synchronous close hook."""
        with self._pool_lock:
            pools = list(self._pools.values())
            self._pools.clear()
        for pool in pools:
            for client in pool.clients:
                close = getattr(client, "close", None)
                if callable(close):
                    close()


@contextmanager
def serialized_dvwa_node() -> Iterator[None]:
    """Serialize recon and method-node HTTP activity for an active coordinate."""
    context = current_call_context()
    if context is None:
        yield
        return
    with context.runtime.http_lease():
        yield


__all__ = [
    "AttemptMetadata",
    "build_failure_envelope",
    "build_model_call_result",
    "build_model_call_spec",
    "CoordinateCallContext",
    "LLMCallResult",
    "LLMOutputError",
    "LLMRuntime",
    "ModelCallResult",
    "ModelCallSpec",
    "ORCHESTRATOR_SCHEMA_VERSION",
    "PAYLOAD_SCHEMA_VERSION",
    "PAYLOAD_TEMPLATE_SCHEMA_VERSION",
    "RoleSettings",
    "current_call_context",
    "model_fingerprint",
    "serialized_dvwa_node",
]
