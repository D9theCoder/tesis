"""Process diagnostics from execution evidence, independent of task outcome."""
from __future__ import annotations


def diagnose_quality(state: dict) -> dict:
    methods = list(dict.fromkeys(state.get('attempted_agents') or []))
    decisions = state.get('verifier_history') or []
    return {'attempted_methods': methods, 'method_visits': len(state.get('method_visits') or []),
            'confirmed_verifier_decisions': sum(row.get('decision') == 'confirmed' for row in decisions),
            'rejected_proposals': sum(row.get('valid') is False for rows in (state.get('payload_validation_results') or {}).values() for row in rows),
            'stop_reason': state.get('workflow_stop_reason') or state.get('incomplete_reason'),
            'execution_evidence_complete': state.get('execution_evidence_complete')}
