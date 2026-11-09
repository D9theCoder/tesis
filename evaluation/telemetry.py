
"""Run events and event-time resource snapshots from existing collectors."""
from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path
from typing import Any
import json


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def stable_sha256(text: str) -> str:
    return "sha256:" + sha256(text.encode("utf-8")).hexdigest()


@dataclass(slots=True)
class TelemetryEvent:
    """Single telemetry event recorded during framework execution."""
    seq: int
    ts: str
    iteration: int
    node: str
    event_type: str
    status: str
    payload: dict[str, Any]


class RunTelemetry:
    """Telemetry container for events collected during one run."""
    def __init__(self, run_id: str):
        self.run_id = run_id
        self._seq = 0
        self.events: list[TelemetryEvent] = []

    def emit(
        self,
        *,
        iteration: int,
        node: str,
        event_type: str,
        status: str,
        payload: dict[str, Any],
        ts: str | None = None,
    ) -> None:
        self._seq += 1
        self.events.append(
            TelemetryEvent(
                seq=self._seq,
                ts=ts or utc_now_iso(),
                iteration=int(iteration),
                node=str(node),
                event_type=str(event_type),
                status=str(status),
                payload=dict(payload),
            )
        )

    def extend_from_state_events(self, state_events: list[dict[str, Any]]) -> None:
        for item in state_events:
            if not isinstance(item, dict):
                continue
            iteration = int(item.get("iteration", 0) or 0)
            node = str(item.get("node", "runtime"))
            event_type = str(item.get("event") or item.get("event_type") or "runtime.event")
            status = str(item.get("status", "ok"))

            payload: dict[str, Any]
            explicit_payload = item.get("payload")
            if isinstance(explicit_payload, dict):
                payload = dict(explicit_payload)
                for key, value in item.items():
                    if key in {"iteration", "node", "event", "event_type", "status", "payload"}:
                        continue
                    payload[key] = value
            else:
                payload = {
                    k: v
                    for k, v in item.items()
                    if k not in {"iteration", "node", "event", "event_type", "status"}
                }

            self.emit(
                iteration=iteration,
                node=node,
                event_type=event_type,
                status=status,
                payload=payload,
                ts=item.get("timestamp") or item.get("ts"),
            )

    def as_dict_list(self) -> list[dict[str, Any]]:
        return [asdict(event) for event in self.events]

    def write_jsonl(self, path: str | Path) -> Path:
        out_path = Path(path)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        with out_path.open("w", encoding="utf-8") as handle:
            for event in self.events:
                handle.write(json.dumps(asdict(event), sort_keys=True) + "\n")
        return out_path


_RESOURCE_CAPTURE: ContextVar[dict[str, Any] | None] = ContextVar('tesis_resource_capture', default=None)
_PROVIDER_BUDGET_STATE: ContextVar[dict[str, Any] | None] = ContextVar('tesis_provider_budget_state', default=None)


class TaskProviderBudgetExceeded(RuntimeError):
    def __init__(self, reason):
        self.reason = reason
        super().__init__(reason)


@contextmanager
def provider_budget_scope(state):
    token = _PROVIDER_BUDGET_STATE.set(state)
    try:
        yield
    finally:
        _PROVIDER_BUDGET_STATE.reset(token)


def provider_budget_active():
    state = _PROVIDER_BUDGET_STATE.get() or {}
    budget = (state.get('task_spec') or {}).get('budget') or {}
    return any(field in budget for field in ('provider_requests', 'tokens'))


def provider_budget_reason(state, *, context=None, pending_attempts=()):
    """Check conserved completed receipts plus physical attempts of the current call."""
    from evaluation.research_metrics import physical_attempts, _usage_summary
    from llm.runtime import current_call_context
    budget = (state.get('task_spec') or {}).get('budget') or {}
    if not any(field in budget for field in ('provider_requests', 'tokens')):
        return None
    context = context or current_call_context()
    calls = list(state.get('llm_call_receipts') or [])
    if context:
        with context._lock:
            current = [dict(row) for row in context.records]
        current_ids = {row.get('call_id') for row in current if row.get('call_id')}
        calls = [row for row in calls if not row.get('call_id') or row['call_id'] not in current_ids] + current
    if pending_attempts:
        calls.append({'attempt_records': list(pending_attempts), 'provider_requests': len(pending_attempts),
                      'provider_dispatches': len(pending_attempts), 'max_retries': 0})
    sources, requests, exact = physical_attempts(calls)
    exact &= (_RESOURCE_CAPTURE.get() or {}).get('provider_history_available', True)
    if 'provider_requests' in budget:
        if requests >= budget['provider_requests']:
            return 'task_provider_request_budget_exhausted'
        if not exact:
            return 'task_provider_request_budget_unavailable'
    if 'tokens' in budget:
        usage = _usage_summary(sources)
        if usage['totals']['total'] >= budget['tokens']:
            return 'task_token_budget_exhausted'
        if not exact or usage['coverage']['total'] != requests:
            return 'task_token_budget_unavailable'
    return None


def enforce_provider_budget(context, pending_attempts):
    state = _PROVIDER_BUDGET_STATE.get()
    if state is not None:
        reason = provider_budget_reason(state, context=context, pending_attempts=pending_attempts)
        if reason:
            raise TaskProviderBudgetExceeded(reason)


@contextmanager
def resource_accounting(*, started_at, http_counter, call_context):
    """Bind run collectors while evidence producers capture actual event time."""
    capture = {'started_at': started_at, 'http_counter': http_counter,
               'call_context': call_context, 'provider_history_available': True}
    token = _RESOURCE_CAPTURE.set(capture)
    try:
        yield capture
    finally:
        _RESOURCE_CAPTURE.reset(token)


def snapshot_resources(state: dict[str, Any] | None = None, *, timestamp: str | None = None) -> dict[str, Any]:
    """Capture counters at a producer event; absent capture remains unavailable.

    Producers call this when an executed response or verifier event is created.
    Later artifact/review consumers must not invent an earlier snapshot.
    """
    from foundation.http_client import snapshot_http_request_counters
    from evaluation.research_metrics import _captured_physical_totals, physical_attempts, _usage_summary
    from datetime import datetime
    state = state or {}
    capture = _RESOURCE_CAPTURE.get()
    at = timestamp or utc_now_iso()
    result = {'captured_at': at, 'elapsed_seconds': None, 'target_requests': None,
              'provider_requests': None, 'tokens': None,
              'visits': len(state['method_visits']) if isinstance(state.get('method_visits'), list) else None,
              'candidates': len(state['payload_provenance']) if isinstance(state.get('payload_provenance'), dict) else None,
              'capture_status': 'unavailable'}
    if capture is None:
        result['reason'] = 'run_resource_capture_unavailable'
        return result
    try:
        elapsed = (datetime.fromisoformat(at) - datetime.fromisoformat(capture['started_at'])).total_seconds()
        result['elapsed_seconds'] = elapsed if elapsed >= 0 else None
    except (TypeError, ValueError):
        pass
    counters = snapshot_http_request_counters(capture['http_counter'])
    result['target_requests'] = _captured_physical_totals(counters)[0]
    context = capture['call_context']
    with context._lock:
        calls = [dict(row) for row in context.records]
    sources, count, exact = physical_attempts(calls)
    exact &= capture.get('provider_history_available', True)
    result['provider_requests'] = count if exact else None
    usage = _usage_summary(sources)
    result['tokens'] = usage['totals']['total'] if exact and usage['coverage']['total'] == count else None
    result['known_provider_requests'] = count
    result['known_tokens'] = usage['totals']['total']
    result['capture_status'] = 'complete' if all(result[key] is not None for key in
        ('elapsed_seconds', 'target_requests', 'provider_requests', 'tokens', 'visits', 'candidates')) else 'partial'
    return result


def reviewer_transport(evaluator: dict[str, Any]):
    """Return the configured review invocation and its separate physical receipts."""
    from time import perf_counter
    from uuid import uuid4
    from llm.provider import get_llm
    from tesis.runtime_events import redact_secrets
    runtime = dict(evaluator)
    options = {key: value for key, value in runtime.items() if key not in
               {'provider', 'adapter', 'model', 'model_profile', 'max_attempts'}}
    options['max_retries'] = 0
    invoke = get_llm(runtime.get('adapter', runtime['provider']), model_name=runtime['model'], **options).invoke
    records = []
    def measured(messages):
        started = utc_now_iso()
        clock = perf_counter()
        record = {'call_id': str(uuid4()), 'provider': runtime['provider'], 'model': runtime['model'],
                  'model_profile': runtime.get('model_profile'), 'route': runtime.get('model_profile') or runtime['provider'],
                  'role': 'attribution_reviewer', 'max_retries': 0, 'provider_requests': 1, 'provider_dispatches': 1,
                  'started_at': started, 'provider_usage': {}, 'provider_usage_raw': {}, 'status': 'started',
                  'latency_basis': 'single_provider_request_attempt'}
        try:
            response = invoke(messages)
            metadata = getattr(response, 'response_metadata', {}) or {}
            record.update(provider_usage=redact_secrets(getattr(response, 'usage_metadata', {}) or {}),
                          provider_usage_raw=redact_secrets(metadata.get('token_usage') or metadata.get('usage') or {}),
                          observed_model=metadata.get('model_name') or metadata.get('model'), status='responded')
            return response
        except Exception as exc:
            record.update(status='provider_error', error_type=type(exc).__name__)
            raise
        finally:
            record['ended_at'] = utc_now_iso()
            record['elapsed_ms'] = int((perf_counter() - clock) * 1000)
            record['call_duration_ms'] = record['elapsed_ms']
            record['attempt_records'] = [{key: record[key] for key in ('started_at', 'ended_at', 'elapsed_ms', 'provider_usage', 'provider_usage_raw', 'status')}]
            records.append(record)
    return measured, records


def attach_review_resources(evaluated: dict[str, Any], records: list[dict[str, Any]]) -> None:
    """Bind captured review attempt resources without altering verdict evidence."""
    from copy import deepcopy
    telemetry = evaluated.get('telemetry') or []
    if len(telemetry) != len(records):
        raise ValueError('review resource receipts do not match captured invocation attempts')
    for entry, record in zip(telemetry, records):
        entry.update({key: deepcopy(value) for key, value in record.items() if key != 'status'})
        entry['transport_status'] = record.get('status')


def prepare_checkpoint_resources(state: dict[str, Any], *, coordinate: dict[str, Any],
                                 run_id: str, execution_id: str, resumed_at: str) -> dict[str, Any]:
    """Validate and copy a checkpoint's accounting prefix without external work."""
    from collections.abc import Mapping
    from copy import deepcopy
    from core.evaluation_contracts import aware_time, validate_task_spec
    from evaluation.research_metrics import _captured_physical_totals, physical_attempts, _usage_summary
    from foundation.http_client import HTTP_PHASES, HTTP_ROLES, HTTP_ACCOUNTING_POLICY_VERSION
    if not isinstance(state, Mapping):
        raise ValueError('checkpoint resource state is missing')
    for key, expected in [('run_id', run_id), ('execution_id', execution_id),
                          ('source_hashes_sha256', coordinate.get('source_hashes_sha256')),
                          ('policy_epoch', coordinate.get('policy_epoch'))]:
        if state.get(key) != expected or key != 'policy_epoch' and expected is None:
            raise ValueError(f'checkpoint resource {key} identity mismatch')
    task = validate_task_spec(state.get('task_spec'))
    if task != coordinate.get('task_spec'):
        raise ValueError('checkpoint resource task specification mismatch')
    from foundation.discovery import discovery_settings
    if discovery_settings({'discovery_settings': state.get('discovery_settings')}) != coordinate.get('discovery_settings'):
        raise ValueError('checkpoint resource discovery settings mismatch')
    resume_time = aware_time(resumed_at)
    started_at = state.get('started_at')
    elapsed = None
    if started_at is not None:
        start = aware_time(started_at)
        if not aware_time(task['frozen_at']) <= start <= resume_time:
            raise ValueError('checkpoint task start chronology mismatch')
        elapsed = (resume_time - start).total_seconds()
    counters = state.get('http_request_counters')
    counters = deepcopy(dict(counters)) if isinstance(counters, Mapping) else {}
    status = counters.get('capture_status')
    total, _phases, reason = _captured_physical_totals(counters)
    if status in {'complete', 'partial'} and total is None:
        raise ValueError(f'checkpoint target counter integrity failure:{reason}')
    if counters.get('policy_version') not in (None, HTTP_ACCOUNTING_POLICY_VERSION):
        raise ValueError('checkpoint HTTP accounting policy mismatch')
    target_available = total is not None and counters.get('resume_history_available') is not False
    unknown_fields = set(counters.get('resume_unknown_fields') or [])
    for name in ('total_requests', 'retries', 'redirect_hops', 'failed_requests', 'unattributed_requests'):
        value = counters.get(name)
        if type(value) is not int or value < 0:
            unknown_fields.add(name)
            counters[name] = 0
    for name, keys in [('by_phase', HTTP_PHASES), ('by_role', HTTP_ROLES)]:
        value = counters.get(name)
        if not isinstance(value, dict) or any(type(v) is not int or v < 0 for v in value.values()):
            unknown_fields.add(name)
            counters[name] = {key: 0 for key in keys}
    if not isinstance(counters.get('per_method'), dict):
        unknown_fields.add('per_method')
        counters['per_method'] = {}
    counters['complete'] = bool(counters.get('complete', status == 'complete')) and target_available and not unknown_fields
    counters['resume_history_available'] = target_available
    counters['resume_unknown_fields'] = sorted(unknown_fields)
    if not target_available:
        counters['resume_accounting_reason'] = reason or 'prior_target_accounting_unavailable'
    receipts = state.get('llm_call_receipts')
    receipts_available = isinstance(receipts, list)
    receipts = deepcopy(receipts) if receipts_available else []
    seen = set()
    for row in receipts:
        if not isinstance(row, Mapping):
            raise ValueError('checkpoint provider receipt is malformed')
        call_id = row.get('call_id')
        if not isinstance(call_id, str) or not call_id.startswith(f'{execution_id}:') or call_id in seen or row.get('coordinate_id') != execution_id:
            raise ValueError('checkpoint provider receipt identity mismatch')
        try:
            if int(call_id.rsplit(':', 1)[-1]) < 1:
                raise ValueError('nonpositive sequence')
        except ValueError as exc:
            raise ValueError('checkpoint provider receipt sequence is invalid') from exc
        seen.add(call_id)
    sources, requests, exact = physical_attempts(receipts)
    usage = _usage_summary(sources)
    provider_available = receipts_available and exact
    tokens_available = provider_available and usage['coverage']['total'] == requests
    values = {'elapsed_seconds': elapsed, 'target_requests': total if target_available else None,
              'provider_requests': requests if provider_available else None,
              'tokens': usage['totals']['total'] if tokens_available else None,
              'visits': len(state['method_visits']) if isinstance(state.get('method_visits'), list) else None,
              'candidates': len(state['payload_provenance']) if isinstance(state.get('payload_provenance'), Mapping) else None}
    unavailable = [name for name in task['budget'] if values.get(name) is None]
    return {'started_at': started_at, 'elapsed_seconds': elapsed, 'http_counter': counters,
            'provider_receipts': receipts, 'provider_history_available': receipts_available,
            'history': {'target_requests_available': target_available, 'provider_receipts_available': receipts_available,
                        'started_at_available': elapsed is not None, 'restored': values},
            'unavailable_budget_fields': unavailable}


def apply_checkpoint_resources(prepared: dict[str, Any], *, http_counter: dict[str, Any] | None,
                               call_context: Any, resource_capture: dict[str, Any]) -> None:
    """Restore one validated prefix before dispatch; saved checkpoints stay intact."""
    from copy import deepcopy
    if http_counter is None:
        raise ValueError('cannot restore checkpoint target accounting without a live collector')
    if call_context.records or resource_capture.get('checkpoint_restored'):
        raise ValueError('checkpoint resources must be restored before new provider work')
    if any(http_counter.get(key, 0) != 0 for key in
           ('total_requests', 'retries', 'redirect_hops', 'failed_requests', 'unattributed_requests')):
        raise ValueError('checkpoint resources must be restored before new target work')
    call_context.restore_receipts(prepared['provider_receipts'])
    http_counter.clear()
    http_counter.update(deepcopy(prepared['http_counter']))
    resource_capture.update(started_at=prepared['started_at'],
                            provider_history_available=prepared['provider_history_available'], checkpoint_restored=True)


def elapsed_milliseconds(started_at: str | None, ended_at: str) -> int | None:
    """Whole-task wall time includes the original checkpoint start and downtime."""
    from core.evaluation_contracts import aware_time
    if started_at is None:
        return None
    try:
        elapsed = (aware_time(ended_at) - aware_time(started_at)).total_seconds()
    except (TypeError, ValueError):
        return None
    return int(elapsed * 1000) if elapsed >= 0 else None
