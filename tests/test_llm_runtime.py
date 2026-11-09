"""Tests for bounded role-based LLM execution and coordinate isolation."""

from __future__ import annotations

import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import pytest

from llm.runtime import LLMOutputError, LLMRuntime, RoleSettings


SCHEMA = {
    "type": "object",
    "properties": {"value": {"type": "string"}},
    "required": ["value"],
}


class _Response:
    def __init__(self, content: str, *, finish_reason: str | None = None) -> None:
        self.content = content
        self.usage_metadata = {"input_tokens": 3, "output_tokens": 2}
        self.response_metadata = (
            {"finish_reason": finish_reason} if finish_reason is not None else {}
        )


class _FakeClient:
    def __init__(self, *, contents: list[str], gate=None, counters=None) -> None:
        self.contents = contents
        self.gate = gate
        self.counters = counters
        self.calls = 0

    def invoke(self, messages):
        del messages
        self.calls += 1
        if self.counters is not None:
            with self.counters["lock"]:
                self.counters["active"] += 1
                self.counters["peak"] = max(self.counters["peak"], self.counters["active"])
            if self.gate is not None:
                self.gate.wait(timeout=2)
            with self.counters["lock"]:
                self.counters["active"] -= 1
        value = self.contents[min(self.calls - 1, len(self.contents) - 1)]
        return _Response(value)


def _validator(payload):
    if not isinstance(payload.get("value"), str):
        raise ValueError("value is required")
    return {"value": payload["value"]}


def _invoke(runtime, context, *, schema_version='schema-control'):
    return runtime.invoke(
        context=context,
        role="orchestrator",
        system_message="stable system",
        user_message="compact capsule",
        schema=SCHEMA,
        schema_version=schema_version,
        validator=_validator,
        max_tokens=32,
    )


def test_cache_reuses_only_valid_output_within_one_coordinate(monkeypatch):
    client = _FakeClient(contents=[json.dumps({"value": "ok"})])
    monkeypatch.setattr("llm.runtime.get_llm", lambda *_args, **_kwargs: client)
    runtime = LLMRuntime(max_concurrency=1)

    with runtime.coordinate(
        coordinate_id="one",
        default_provider="openai",
        role_settings={"orchestrator": RoleSettings(structured_output="json_prompt")},
        cache_enabled=True,
    ) as context:
        first = _invoke(runtime, context)
        second = _invoke(runtime, context)

    assert first.parsed == second.parsed == {"value": "ok"}
    assert client.calls == 1
    assert context.records[0]["cache_hit"] is False
    assert context.records[1]["cache_hit"] is True


@pytest.mark.parametrize('budget,reason', [({'provider_requests': 1}, 'task_provider_request_budget_exhausted'),
                                         ({'tokens': 5}, 'task_token_budget_exhausted')])
def test_frozen_budget_prevents_a_second_physical_call(monkeypatch, budget, reason):
    from evaluation.telemetry import provider_budget_scope, TaskProviderBudgetExceeded
    client = _FakeClient(contents=['{"value":"ok"}'])
    settings = []
    def factory(*args, **kwargs):
        settings.append(kwargs)
        return client
    monkeypatch.setattr('llm.runtime.get_llm', factory)
    runtime = LLMRuntime(max_concurrency=1)
    with runtime.coordinate(coordinate_id='budget-unit', default_provider='openai',
        model_profiles={'openai': {'max_retries': 9}},
        role_settings={'orchestrator': RoleSettings(structured_output='json_prompt')}) as context:
        with provider_budget_scope({'task_spec': {'budget': budget}}):
            assert _invoke(runtime, context).parsed == {'value': 'ok'}
            with pytest.raises(TaskProviderBudgetExceeded) as stopped:
                _invoke(runtime, context)
            assert stopped.value.reason == reason
    assert client.calls == 1
    assert all(config['max_retries'] == 0 for config in settings)
    assert sum(record['provider_requests'] for record in context.records) == 1
    runtime.close()


def test_request_budget_counts_runtime_retry_before_retry_dispatch(monkeypatch):
    from evaluation.telemetry import provider_budget_scope
    class RateLimited(_FakeClient):
        def invoke(self, messages):
            self.calls += 1
            error = RuntimeError('rate limited')
            error.status_code = 429
            raise error
    client = RateLimited(contents=[])
    monkeypatch.setattr('llm.runtime.get_llm', lambda *_args, **_kw: client)
    runtime = LLMRuntime(max_concurrency=1, rate_limit_config={'rate_limit_retries': 3, 'rate_limit_retry_budget_s': 10})
    with runtime.coordinate(coordinate_id='retry-budget-unit', default_provider='openai',
        role_settings={'orchestrator': RoleSettings(structured_output='json_prompt')}) as context:
        with provider_budget_scope({'task_spec': {'budget': {'provider_requests': 1}}}):
            with pytest.raises(RuntimeError):
                _invoke(runtime, context)
    assert client.calls == 1
    assert context.records[0]['provider_requests'] == 1
    assert len(context.records[0]['attempt_records']) == 1
    runtime.close()


def test_invalid_output_is_not_cached_and_schema_version_invalidates(monkeypatch):
    client = _FakeClient(contents=["not-json", '{"value":"ok"}', '{"value":"new"}'])
    monkeypatch.setattr("llm.runtime.get_llm", lambda *_args, **_kwargs: client)
    runtime = LLMRuntime(max_concurrency=1)
    with runtime.coordinate(
        coordinate_id="one",
        default_provider="openai",
        role_settings={"orchestrator": RoleSettings(structured_output="json_prompt")},
        cache_enabled=True,
    ) as context:
        with pytest.raises(LLMOutputError):
            _invoke(runtime, context)
        assert _invoke(runtime, context).parsed == {"value": "ok"}
        assert _invoke(runtime, context, schema_version='schema-alternate-shape').parsed == {"value": "new"}
    assert client.calls == 3


def test_json_prompt_finish_reason_marks_truncated_json_incomplete(monkeypatch):
    class Client(_FakeClient):
        def invoke(self, messages):
            del messages
            self.calls += 1
            if self.calls == 1:
                return _Response('{"value":"', finish_reason="length")
            return _Response('{"value":"ok"}')

    client = Client(contents=[])
    monkeypatch.setattr("llm.runtime.get_llm", lambda *_args, **_kwargs: client)
    runtime = LLMRuntime(max_concurrency=1)
    with runtime.coordinate(
        coordinate_id="one",
        default_provider="openai",
        role_settings={"orchestrator": RoleSettings(structured_output="json_prompt")},
        cache_enabled=True,
    ) as context:
        with pytest.raises(LLMOutputError) as caught:
            _invoke(runtime, context)
        assert caught.value.performance["parse_status"] == "incomplete"
        assert _invoke(runtime, context).parsed == {"value": "ok"}

    assert client.calls == 2


def test_http_gate_is_serial_across_coordinate_contexts():
    runtime = LLMRuntime(max_concurrency=2)
    counters = {"active": 0, "peak": 0}
    lock = threading.Lock()

    def worker(index: int):
        with runtime.coordinate(coordinate_id=str(index), default_provider="openai"):
            with runtime.http_lease():
                with lock:
                    counters["active"] += 1
                    counters["peak"] = max(counters["peak"], counters["active"])
                time.sleep(0.03)
                with lock:
                    counters["active"] -= 1

    with ThreadPoolExecutor(max_workers=2) as executor:
        list(executor.map(worker, range(2)))

    assert counters["peak"] == runtime.peak_http_concurrency == 1
