"""Compact public context for the canonical discovery action contract."""
from __future__ import annotations
from llm.prompts.context import context_json


def build_orchestrator_prompt(*, state: dict) -> str:
    from core.evaluation_contracts import public_task_brief
    from foundation.discovery import approved_tools, compact_result, discovery_settings, continuation_choices
    from core.workflow_policy import eligible_methods
    stable = {'task': public_task_brief(state['task_spec']) if state.get('task_spec') else {'status': 'unavailable'},
              'surface': state.get('current_surface'), 'security_level': state.get('security_level'),
              'payload_mode': state.get('payload_mode'), 'tool_limits': discovery_settings(state)}
    changing = {'tools': approved_tools(state), 'selectable_methods': eligible_methods(state),
                'recent_results': [compact_result(state, r) for r in state.get('discovery_results', [])[-4:]],
                'continuation': continuation_choices(state), 'budget_used': state.get('discovery_budget') or {},
                'remaining_visits': max(0, state.get('max_iterations', 30) - state.get('iteration_count', 0))}
    if state.get('experiment_condition') == 'akg_guided_hybrid':
        from core.knowledge_graph import get_attack_knowledge_graph
        from foundation.preconditions import statuses_snapshot
        known = set(state.get('confirmed_vulns', [])) | set(state.get('achieved_outcomes', []))
        graph = get_attack_knowledge_graph()
        methods = [row['method'] for row in changing['tools']]
        specification = state.get('task_spec') or {}
        planning = {'scope': {'methods': methods}, 'objective': specification.get('objective', {}),
                    'chain': specification.get('chain', {})}
        changing['akg_frontier'] = graph.goal_frontier(planning,
            {method: statuses_snapshot(state, method) for method in methods}, known)
        changing['akg_guidance'] = [r for node in sorted(known) for r in graph.get_next_actions(node)
                                    if r.get('target_agent') in set(methods)]
    return ('Request one permitted action. Use its exact context_id and catalog group. '
            'For continuation, use the supplied {source,target_method,context_sha256}; measure in that source context before selecting. '
            'Inspect saved evidence by reference when needed. False and unknown do not permit exploit execution. '
            'Stop on exhausted budget or unsupported investigation. Return only the JSON action.\nContext: '
            + context_json(stable, changing))
