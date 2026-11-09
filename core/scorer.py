"""Terminal task evaluation. Raw execution evidence remains immutable."""
from __future__ import annotations
from core.evaluation_contracts import assess_task
from datetime import datetime, timezone


def artifact_from_state(state):
    config = dict(state.get('config') or {})
    for key in ('task_spec', 'target_url', 'fixture_id', 'protocol_version', 'security_level', 'scoring_oracles',
                'research_plan_identity', 'provider', 'model', 'target_method', 'repeat_index',
                'experiment_condition', 'payload_mode', 'evaluation_contract',
                'scoring_policy_epoch', 'token_price_schedule'):
        if key in state:
            config[key] = state[key]
    return {'config': config, 'final_state': state,
            **{key: state[key] for key in ('run_id', 'execution_id', 'started_at', 'start_time',
                 'ended_at', 'end_time', 'validation_scope', 'research_plan_identity') if key in state}}


def build_score_report(state):
    result = assess_task(artifact_from_state(state))
    return {'task_result': result, 'execution_status': state.get('execution_status'),
            'summary': dict(state.get('summary') or {}),
            'diagnostics': {key: state.get(key) for key in ('containment_events', 'invalid_json_events',
                'guardrail_activations', 'fallback_events', 'preparation_failures', 'verifier_history',
                'candidate_lifecycle', 'workflow_stop_reason')}}


def scorer(state):
    report = build_score_report(state)
    report['task_result']['published_at'] = datetime.now(timezone.utc).isoformat()
    return {'task_result': report['task_result'], 'score_report': report, 'next_agent': '__end__'}
